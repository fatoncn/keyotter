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
    mutating func wipe() {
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
    /// Makes an untrusted string safe to show: control, bidi and other invisible characters are
    /// spelled out, and arguments containing spaces or quotes are quoted so boundaries are clear.
    public static func argument(_ text: String) -> String {
        let visible = plain(text)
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
