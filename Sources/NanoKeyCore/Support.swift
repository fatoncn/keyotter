import CBSM
import Darwin
import Foundation

public struct NanoKeyError: LocalizedError, Equatable {
    public let message: String
    public init(_ message: String) { self.message = message }
    public var errorDescription: String? { message }

    static func posix(_ action: String) -> NanoKeyError {
        NanoKeyError("\(action)失败：\(String(cString: strerror(errno)))")
    }
}

/// Holds a secret in one buffer that is zeroed on `wipe()` and on deallocation.
/// Reads after a wipe throw, so locking also stops requests that are already in flight.
public final class SecretBuffer: @unchecked Sendable {
    private let lock = NSLock()
    private let memory: UnsafeMutableRawBufferPointer
    private var wiped = false

    private init(byteCount: Int) {
        memory = .allocate(byteCount: byteCount, alignment: 1)
    }

    public convenience init(_ bytes: UnsafeRawBufferPointer) {
        self.init(byteCount: bytes.count)
        memory.copyMemory(from: bytes)
    }

    /// Copies `data` and zeroes the original storage.
    public convenience init(consuming data: inout Data) {
        self.init(byteCount: data.count)
        data.copyBytes(to: memory)
        data.wipe()
    }

    deinit {
        wipe()
        memory.deallocate()
    }

    public func withBytes<T>(_ body: (UnsafeRawBufferPointer) throws -> T) throws -> T {
        lock.lock()
        defer { lock.unlock() }
        guard !wiped else { throw NanoKeyError("NanoKey 已锁定") }
        return try body(UnsafeRawBufferPointer(memory))
    }

    public func copy() throws -> SecretBuffer { try withBytes { SecretBuffer($0) } }

    public func wipe() {
        lock.lock()
        defer { lock.unlock() }
        wiped = true
        if let base = memory.baseAddress { memset_s(base, memory.count, 0, memory.count) }
    }
}

extension Data {
    /// Zeroes the bytes in place. Only effective while no other copy of this value exists.
    public mutating func wipe() {
        withUnsafeMutableBytes { bytes in
            if let base = bytes.baseAddress { _ = memset_s(base, bytes.count, 0, bytes.count) }
        }
        removeAll()
    }
}

/// Seconds on a clock that keeps running during sleep and ignores wall-clock changes.
public func monotonicNow() -> TimeInterval {
    TimeInterval(clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW)) / 1e9
}

public enum DisplayText {
    static let commandLimit = 800

    /// Makes an untrusted string safe to show: control, bidi and other invisible characters are
    /// spelled out, and arguments containing spaces or quotes are quoted so boundaries are clear.
    /// Line breaks and tabs are ordinary in inline scripts, so they get a compact visible form.
    public static func argument(_ text: String) -> String {
        let singleLine = text.replacingOccurrences(of: "\r\n", with: "\n")
            .replacingOccurrences(of: "\n", with: " ⏎ ").replacingOccurrences(of: "\r", with: " ⏎ ")
            .replacingOccurrences(of: "\t", with: " ")
        let visible = plain(singleLine)
        let needsQuotes = visible.isEmpty || visible.contains { $0 == " " || $0 == "'" || $0 == "\"" }
        return needsQuotes ? "'" + visible.replacingOccurrences(of: "'", with: "'\\''") + "'" : visible
    }

    public static func plain(_ text: String) -> String {
        var result = ""
        for scalar in text.unicodeScalars {
            switch scalar.properties.generalCategory {
            case .control, .format, .lineSeparator, .paragraphSeparator, .privateUse, .unassigned:
                result += "\\u{" + String(scalar.value, radix: 16) + "}"
            case .spaceSeparator where scalar != " ":
                result += "\\u{" + String(scalar.value, radix: 16) + "}"
            default:
                result.unicodeScalars.append(scalar)
            }
        }
        return result
    }

    public static func command(_ arguments: [String]) -> String {
        arguments.map(argument).joined(separator: " ")
    }

    /// Keeps both ends of an overlong command and says how much is missing in between.
    public static func shortened(_ command: String) -> String {
        guard command.count > commandLimit else { return command }
        return "\(command.prefix(500)) …[已省略 \(command.count - 700) 字符]… \(command.suffix(200))"
    }
}

/// Variables that make an interpreter, shell, loader or common tool run code chosen by whoever set
/// them. An approved command must not inherit these from its caller.
public enum SanitizedEnvironment {
    /// `BASH_FUNC_` carries exported shell functions, which can replace any command in a bash script.
    private static let prefixes = ["DYLD_", "LD_", "BASH_FUNC_"]
    private static let names: Set<String> = [
        "BASH_ENV", "ENV", "ZDOTDIR", "SHELLOPTS", "BASHOPTS", "CDPATH", "GLOBIGNORE", "IFS", "PS4",
        "PYTHONSTARTUP", "PYTHONHOME", "PYTHONPATH", "NODE_OPTIONS", "RUBYOPT", "RUBYLIB",
        "PERL5OPT", "PERL5LIB", "PERLLIB", "JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS",
        "GIT_SSH_COMMAND", "GIT_EXEC_PATH", "GIT_CONFIG_PARAMETERS",
        "OPENSSL_CONF", "OPENSSL_ENGINES", "OPENSSL_MODULES"
    ]

    public static func isDangerous(_ name: String) -> Bool {
        names.contains(name) || prefixes.contains { name.hasPrefix($0) }
    }

    /// Removes dangerous variables from this process, or every variable when `pristine`.
    /// Reads the raw block, because Foundation may omit entries that are not valid UTF-8.
    public static func apply(pristine: Bool) {
        var names: [[CChar]] = []
        var entry = _NSGetEnviron()!.pointee!
        while let pointer = entry.pointee {
            if let separator = strchr(pointer, Int32(UInt8(ascii: "="))) {
                names.append(Array(UnsafeBufferPointer(start: pointer, count: separator - pointer)) + [0])
            }
            entry += 1
        }
        for name in names where pristine || isDangerous(String(cString: name)) { unsetenv(name) }
    }
}

/// Finds the file that will really run, the way a shell would, so it can be shown and then executed as is.
public enum ExecutableResolver {
    /// - Returns: a canonical absolute path, or nil when nothing suitable exists.
    public static func resolve(_ program: String, searchPath: String) -> String? {
        if program.contains("/") { return canonical(program) }
        // An empty PATH entry means the current directory.
        for directory in searchPath.split(separator: ":", omittingEmptySubsequences: false) {
            if let path = canonical((directory.isEmpty ? "." : directory) + "/" + program) { return path }
        }
        return nil
    }

    public static func isExecutableFile(_ path: String) -> Bool {
        var info = stat()
        return stat(path, &info) == 0 && info.st_mode & S_IFMT == S_IFREG && access(path, X_OK) == 0
    }

    private static func canonical(_ path: String) -> String? {
        guard isExecutableFile(path), let resolved = realpath(path, nil) else { return nil }
        defer { free(resolved) }
        return String(cString: resolved)
    }
}

/// Reads small files without following a final symlink, blocking on a FIFO, or exceeding a size limit.
struct RegularFile {
    let data: Data
    let mode: mode_t
    private let handle: FileHandle

    /// - Returns: nil when the file does not exist.
    init?(path: String, maximumSize: Int, ownerOnly: Bool = false) throws {
        let fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        if fd < 0, errno == ENOENT { return nil }
        guard fd >= 0 else { throw NanoKeyError.posix("打开 \(path) ") }
        handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG else { throw NanoKeyError("不是普通文件：\(path)") }
        guard !ownerOnly || (info.st_uid == geteuid() && info.st_mode & 0o077 == 0) else {
            throw NanoKeyError("文件必须归当前用户所有且权限为 0600：\(path)")
        }
        mode = info.st_mode & 0o777
        data = try handle.read(upToCount: maximumSize + 1) ?? Data()
        guard data.count <= maximumSize else { throw NanoKeyError("文件超过 \(maximumSize / 1024) KiB：\(path)") }
    }

    func setMode(_ mode: mode_t) throws {
        guard fchmod(handle.fileDescriptor, mode) == 0 else { throw NanoKeyError.posix("设置文件权限") }
    }
}

public enum AtomicFile {
    /// Writes to a temporary sibling, then renames. Without `replacing`, an existing target is an error.
    /// Callers only ever pass ciphertext or public data here.
    public static func write(_ data: Data, to path: String, mode: mode_t, replacing: Bool) throws {
        let temporary = temporarySibling(of: path)
        let fd = open(temporary, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw NanoKeyError.posix("创建临时文件") }
        defer { unlink(temporary) }
        do {
            defer { close(fd) }
            try FileHandle(fileDescriptor: fd, closeOnDealloc: false).write(contentsOf: data)
            guard fchmod(fd, mode) == 0, fsync(fd) == 0 else { throw NanoKeyError.posix("写入文件") }
        }
        try move(temporary, to: path, replacing: replacing)
    }

    static func temporarySibling(of path: String) -> String {
        let directory = (path as NSString).deletingLastPathComponent
        return (directory as NSString).appendingPathComponent(".nanokey-\(UUID().uuidString).tmp")
    }

    static func move(_ source: String, to path: String, replacing: Bool) throws {
        guard renamex_np(source, path, replacing ? 0 : UInt32(RENAME_EXCL)) == 0 else {
            throw errno == EEXIST ? NanoKeyError("文件已存在：\(path)") : NanoKeyError.posix("替换文件")
        }
    }
}
