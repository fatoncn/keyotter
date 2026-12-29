import CBSM
import Darwin
import Foundation

public struct KeyOtterError: LocalizedError, Equatable {
    public let message: String
    /// How the call log files it.
    public let outcome: AuditResult
    public init(_ message: String, outcome: AuditResult = .error) {
        self.message = message
        self.outcome = outcome
    }
    public var errorDescription: String? { message }

    /// Pass `code` when anything runs between the failed call and this one, because that may change `errno`.
    static func posix(_ action: String, code: Int32 = errno) -> KeyOtterError {
        KeyOtterError("\(action)失败：\(String(cString: strerror(code)))")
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

    convenience init(text: String) {
        var data = Data(text.utf8)
        self.init(consuming: &data)
    }

    deinit {
        wipe()
        memory.deallocate()
    }

    public func withBytes<T>(_ body: (UnsafeRawBufferPointer) throws -> T) throws -> T {
        lock.lock()
        defer { lock.unlock() }
        guard !wiped else { throw KeyOtterError("KeyOtter 已锁定", outcome: .locked) }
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

/// From the password database rather than `$HOME`, so a caller's environment cannot redirect it.
public func userHomeDirectory() -> String {
    getpwuid(geteuid()).map { String(cString: $0.pointee.pw_dir) } ?? NSHomeDirectory()
}

/// The canonical form of an existing path.
func canonicalPath(_ path: String) -> String? {
    guard let resolved = realpath(path, nil) else { return nil }
    defer { free(resolved) }
    return String(cString: resolved)
}

public enum DisplayText {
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

    /// The start and end of a post-quantum public key, which has about 2,000 characters. Others are shown in full.
    public static func recipient(_ recipient: String) -> String {
        recipient.count > 72 ? "\(recipient.prefix(20))…\(recipient.suffix(12))" : recipient
    }

    /// Drops the middle of a long name, because both ends tell names apart.
    static func shortened(_ text: String, to limit: Int) -> String {
        guard limit > 0 else { return "" }
        guard text.count > limit else { return text }
        return "\(text.prefix(limit / 2))…\(text.suffix(limit - limit / 2 - 1))"
    }

    public static func command(_ arguments: [String]) -> String {
        arguments.map(argument).joined(separator: " ")
    }

    /// Whether `path` is `directory` or lies below it. Both must be canonical.
    static func isPath(_ path: String, inside directory: String) -> Bool {
        path == directory || path.hasPrefix(directory == "/" ? "/" : directory + "/")
    }

    /// Short enough for one line: `~` for the home directory, and an ellipsis for the middle of a deep path.
    public static func path(_ path: String, home: String = userHomeDirectory()) -> String {
        var parts = path.split(separator: "/").map(String.init)
        var root = "/"
        if isPath(path, inside: home) {
            if path == home { return "~" }
            root = "~/"
            parts.removeFirst(home.split(separator: "/").count)
        }
        if parts.count > 4 { parts.replaceSubrange(1..<(parts.count - 2), with: ["…"]) }
        return plain(root + parts.joined(separator: "/"))
    }
}

/// Variables that make an interpreter, shell, loader or common tool run code chosen by whoever set
/// them. An approved command must not inherit these from its caller.
public enum SanitizedEnvironment {
    /// `BASH_FUNC_` carries exported shell functions, which can replace any command in a bash script.
    private static let prefixes = ["DYLD_", "LD_", "BASH_FUNC_", "GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_"]
    private static let names: Set<String> = [
        "BASH_ENV", "ENV", "ZDOTDIR", "FPATH", "SHELLOPTS", "BASHOPTS", "CDPATH", "GLOBIGNORE", "IFS", "PS4",
        "PYTHONSTARTUP", "PYTHONHOME", "PYTHONPATH", "PYTHONUSERBASE", "NODE_OPTIONS", "NODE_PATH", "RUBYOPT", "RUBYLIB",
        "PERL5OPT", "PERL5LIB", "PERLLIB", "PERL5DB", "JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS",
        "GIT_SSH_COMMAND", "GIT_EXEC_PATH", "GIT_CONFIG_PARAMETERS",
        "GIT_SSH", "GIT_CONFIG_COUNT", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM",
        "OPENSSL_CONF", "OPENSSL_ENGINES", "OPENSSL_MODULES"
    ]

    public static func isDangerous(_ name: String) -> Bool {
        names.contains(name) || prefixes.contains { name.hasPrefix($0) }
    }

    /// Removes dangerous variables from this process, or every variable when `pristine`.
    /// Reads the raw block, because Foundation may omit entries that are not valid UTF-8.
    public static func apply(pristine: Bool) {
        guard var entry = _NSGetEnviron()?.pointee else { return }
        var names: [[CChar]] = []
        while let pointer = entry.pointee {
            if let separator = strchr(pointer, Int32(UInt8(ascii: "="))) {
                names.append(Array(UnsafeBufferPointer(start: pointer, count: separator - pointer)) + [0])
            }
            entry += 1
        }
        for name in names where pristine || isDangerous(String(cString: name)) { unsetenv(name) }
    }
}

/// A program located before asking. `launchPath` is what gets executed: its directory is canonical, but a
/// final symlink is kept, because Python finds its virtual environment through it. `realTarget` is the file
/// behind that link, which the user must see too.
public struct ResolvedExecutable: Codable, Equatable, Sendable {
    public let launchPath: String
    public let realTarget: String

    /// False once either path leads elsewhere, e.g. because the link was swapped while the user was deciding.
    public var isCurrent: Bool { ExecutableResolver.resolve(launchPath, searchPath: "") == self }
}

/// Finds the file that will run, the way a shell would, so it can be shown and then executed as is.
public enum ExecutableResolver {
    /// - Returns: nil when nothing suitable exists.
    public static func resolve(_ program: String, searchPath: String) -> ResolvedExecutable? {
        if program.contains("/") { return locate(program) }
        guard !searchPath.isEmpty else { return nil }
        // An empty entry in a longer PATH means the current directory.
        for directory in searchPath.split(separator: ":", omittingEmptySubsequences: false) {
            if let found = locate((directory.isEmpty ? "." : directory) + "/" + program) { return found }
        }
        return nil
    }

    static func isExecutableFile(_ path: String) -> Bool {
        var info = stat()
        return stat(path, &info) == 0 && info.st_mode & S_IFMT == S_IFREG && access(path, X_OK) == 0
    }

    private static func locate(_ path: String) -> ResolvedExecutable? {
        guard isExecutableFile(path), let separator = path.lastIndex(of: "/") else { return nil }
        let name = path[path.index(after: separator)...]
        guard !name.isEmpty, name != ".", name != "..", let parent = canonicalPath(String(path[...separator])) else { return nil }
        let launchPath = (parent == "/" ? "" : parent) + "/" + name
        guard let target = canonicalPath(launchPath), isExecutableFile(target) else { return nil }
        return ResolvedExecutable(launchPath: launchPath, realTarget: target)
    }
}

/// Reads small files without following a final symlink, blocking on a FIFO, or exceeding a size limit.
struct RegularFile {
    let data: Data
    let mode: mode_t
    let owner: uid_t
    private let handle: FileHandle

    /// - Returns: nil when the file does not exist.
    init?(path: String, maximumSize: Int, ownerOnly: Bool = false) throws {
        let fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        if fd < 0, errno == ENOENT { return nil }
        guard fd >= 0 else { throw KeyOtterError.posix("打开 \(path)") }
        handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG else { throw KeyOtterError("不是普通文件：\(path)") }
        guard !ownerOnly || (info.st_uid == geteuid() && info.st_mode & 0o077 == 0) else {
            throw KeyOtterError("文件必须归当前用户所有且权限为 0600：\(path)")
        }
        mode = info.st_mode & 0o777
        owner = info.st_uid
        data = try handle.read(upToCount: maximumSize + 1) ?? Data()
        guard data.count <= maximumSize else { throw KeyOtterError("文件超过 \(maximumSize / 1024) KiB：\(path)") }
    }

    func setMode(_ mode: mode_t) throws {
        guard fchmod(handle.fileDescriptor, mode) == 0 else { throw KeyOtterError.posix("设置文件权限") }
    }
}

enum FileLock {
    /// Waits about two seconds rather than forever: the app also locks on its main thread, which has to react when
    /// the screen is locked. Closing `fd` unlocks.
    ///
    /// The clock decides, not the number of attempts: a loaded system can stretch every sleep several times over.
    static func acquire(
        _ fd: Int32, _ what: String, timeout: TimeInterval = 2, sleep: (useconds_t) -> Void = { _ = usleep($0) }
    ) throws {
        let deadline = monotonicNow() + timeout
        while true {
            // Before looking at the clock, so that a sleep that ends too late is still followed by one last attempt.
            if flock(fd, LOCK_EX | LOCK_NB) == 0 { return }
            guard errno == EWOULDBLOCK || errno == EINTR else { throw KeyOtterError.posix("锁定\(what)") }
            let remaining = deadline - monotonicNow()
            guard remaining > 0 else { throw KeyOtterError("\(what)正在被其他程序修改，请稍后重试") }
            sleep(max(1, useconds_t(min(remaining, 0.02) * 1_000_000)))
        }
    }
}

public enum AtomicFile {
    /// Writes to a temporary sibling, then renames. Without `replacing`, an existing target is an error.
    /// Callers only ever pass ciphertext, public data or `config` values here.
    public static func write(_ data: Data, to path: String, mode: mode_t, replacing: Bool) throws {
        let temporary = temporarySibling(of: path)
        let fd = open(temporary, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw KeyOtterError.posix("创建临时文件") }
        defer { unlink(temporary) }
        do {
            defer { close(fd) }
            try FileHandle(fileDescriptor: fd, closeOnDealloc: false).write(contentsOf: data)
            guard fchmod(fd, mode) == 0, fsync(fd) == 0 else { throw KeyOtterError.posix("写入文件") }
        }
        try move(temporary, to: path, replacing: replacing)
    }

    static func temporarySibling(of path: String) -> String {
        let directory = (path as NSString).deletingLastPathComponent
        return (directory as NSString).appendingPathComponent(".keyotter-\(UUID().uuidString).tmp")
    }

    static func move(_ source: String, to path: String, replacing: Bool) throws {
        guard renamex_np(source, path, replacing ? 0 : UInt32(RENAME_EXCL)) == 0 else {
            throw errno == EEXIST ? KeyOtterError("文件已存在：\(path)") : KeyOtterError.posix("替换文件")
        }
    }
}
