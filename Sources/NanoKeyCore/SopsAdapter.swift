import Darwin
import Foundation

/// One read of a vault. The bytes whose key names were shown to the user are the bytes that get decrypted.
public struct VaultFile: Sendable {
    static let maximumSize = 1 << 20
    public let path: String
    public let format: VaultFormat
    public let keys: [String]
    let data: Data

    public init(path requested: String) throws {
        guard let resolved = realpath(requested, nil) else { throw NanoKeyError("找不到保险库：\(requested)") }
        defer { free(resolved) }
        path = String(cString: resolved)
        format = try VaultFormat(path: path)
        let fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { throw NanoKeyError.posix("打开保险库") }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG else { throw NanoKeyError("保险库不是普通文件：\(path)") }
        data = try handle.read(upToCount: Self.maximumSize + 1) ?? Data()
        guard data.count <= Self.maximumSize else { throw NanoKeyError("保险库超过 1 MiB：\(path)") }
        keys = try SopsKeyParser.keys(in: data, format: format)
    }
}

/// Hands the master key to `nanokey --internal-sops-key`, but only when that helper is a direct
/// child of a sops process this agent started itself.
public final class SopsKeyBroker: @unchecked Sendable {
    private struct Session {
        let sops: ProcessIdentity
        let secret: SecretBuffer
        let expiresAt: TimeInterval
    }

    private let lock = NSLock()
    private var sessions: [String: Session] = [:]

    public init() {}

    static func makeNonce() -> String {
        (0..<4).map { _ in String(format: "%016llx", UInt64.random(in: .min ... .max)) }.joined()
    }

    /// Spawns while holding the lock, so a fast helper cannot arrive before the PID is registered.
    func register(nonce: String, secret: SecretBuffer, lifetime: TimeInterval, spawn: () throws -> pid_t) throws {
        lock.lock()
        defer { lock.unlock() }
        let pid = try spawn()
        guard let (identity, _) = ProcessInspector.identity(of: pid) else { return }
        sessions[nonce] = Session(sops: identity, secret: secret, expiresAt: monotonicNow() + lifetime)
    }

    func remove(nonce: String) {
        lock.lock()
        defer { lock.unlock() }
        sessions[nonce] = nil
    }

    public func key(nonce: String, helper: Peer) throws -> SecretBuffer {
        lock.lock()
        defer { lock.unlock() }
        guard let session = sessions[nonce], session.expiresAt > monotonicNow(),
              ProcessInspector.identity(of: helper.pid)?.ppid == session.sops.pid,
              ProcessInspector.identity(of: session.sops.pid)?.0 == session.sops,
              helper.isCurrent
        else { throw NanoKeyError("取钥请求未通过校验") }
        return try session.secret.copy()
    }

    /// Kills every running sops and drops its key.
    func invalidateAll() {
        lock.lock()
        defer { lock.unlock() }
        for session in sessions.values {
            if ProcessInspector.identity(of: session.sops.pid)?.0 == session.sops { kill(session.sops.pid, SIGKILL) }
        }
        sessions.removeAll()
    }
}

public struct SopsAdapter: Sendable {
    static let timeout: TimeInterval = 10
    private let sopsPath: String?
    private let helperPath: String
    private let helperEnvironment: [String: String]

    /// - Parameter helperPath: the `nanokey` binary sops runs to fetch the key.
    public init(helperPath: String = "", sopsPath: String? = nil, helperEnvironment: [String: String] = [:]) {
        self.helperPath = helperPath
        self.sopsPath = sopsPath
        self.helperEnvironment = helperEnvironment
    }

    static func locate(_ tool: String) throws -> String {
        let path = ProcessInfo.processInfo.environment["PATH"] ?? ""
        let directories = path.split(separator: ":").map(String.init).filter { $0.hasPrefix("/") }
        for directory in directories + ["/opt/homebrew/bin", "/usr/local/bin"] {
            let candidate = directory + "/" + tool
            if access(candidate, X_OK) == 0 { return candidate }
        }
        throw NanoKeyError("找不到 \(tool)，请先安装：brew install sops age")
    }

    // MARK: age keys

    public func generateMasterKey() throws -> SecretBuffer {
        var output = try Subprocess(try Self.locate("age-keygen"), [], environment: [:]).run()
        defer { output.wipe() }
        return try Self.masterKey(in: output)
    }

    /// Accepts a bare key or the contents of an age identity file holding exactly one key.
    public static func masterKey(in data: Data) throws -> SecretBuffer {
        let lines = data.split { $0 == 0x0A || $0 == 0x0D }.filter { $0.first != UInt8(ascii: "#") }
        guard lines.count == 1, var line = lines.first.map({ Data($0) }), line.starts(with: Data("AGE-SECRET-KEY-1".utf8)),
              line.allSatisfy({ $0 > 0x20 && $0 < 0x7F })
        else { throw NanoKeyError("不是有效的恢复码：应为一行 AGE-SECRET-KEY-1…") }
        return SecretBuffer(consuming: &line)
    }

    public func recipient(for secret: SecretBuffer) throws -> String {
        let input = try secret.withBytes { Data($0) }
        let output = try Subprocess(try Self.locate("age-keygen"), ["-y"], environment: [:], input: input).run()
        let recipient = String(decoding: output, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        guard recipient.hasPrefix("age1"), recipient.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber) })
        else { throw NanoKeyError("无法从恢复码推导公钥") }
        return recipient
    }

    // MARK: vaults

    public static func validate(key: String, value: String) throws {
        guard isEnvironmentName(key) else { throw NanoKeyError("键名只能包含字母、数字和下划线，且不能以数字开头") }
        // sops stores such keys in plain text, or treats them as its own metadata.
        guard !key.hasSuffix("_unencrypted"), key != "sops", !key.hasPrefix("sops_") else {
            throw NanoKeyError("键名与 SOPS 的保留名冲突：\(key)")
        }
        guard !value.isEmpty, !value.contains("\0") else { throw NanoKeyError("密钥值不能为空，也不能包含 NUL") }
        guard value.utf8.count <= VaultFile.maximumSize / 4 else { throw NanoKeyError("密钥值过大") }
    }

    static func isEnvironmentName(_ name: String) -> Bool {
        guard let first = name.utf8.first, !(48...57).contains(first) else { return false }
        return name.utf8.allSatisfy { $0 == 95 || (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) }
    }

    /// Creates a new vault. Needs only the public recipient, so no approval and no running agent.
    public func createVault(at path: String, key: String, value: String, recipient: String) throws {
        try Self.validate(key: key, value: value)
        let format = try VaultFormat(path: path)
        let encrypted = try sops(
            ["encrypt", "--age", recipient, "--input-type", "json", "--output-type", format.rawValue,
             "--filename-override", (path as NSString).lastPathComponent],
            input: JSONEncoder().encode([key: value])
        ).run()
        try Self.requireEncrypted(key, in: encrypted, format: format)
        try AtomicFile.write(encrypted, to: path, mode: 0o600, replacing: false)
    }

    func decrypt(_ vault: VaultFile, secret: SecretBuffer, broker: SopsKeyBroker) throws -> [String: String] {
        var output = try runWithKey(
            ["decrypt", "--input-type", vault.format.rawValue, "--output-type", "json"],
            input: vault.data, secret: secret, broker: broker
        )
        defer { output.wipe() }
        guard let object = try JSONSerialization.jsonObject(with: output) as? [String: Any],
              Set(object.keys) == Set(vault.keys)
        else { throw NanoKeyError("解密结果与保险库里列出的键名不一致：\(vault.path)") }
        return try object.mapValues { value in
            switch value {
            case let string as String: return string
            case let number as NSNumber:
                return CFGetTypeID(number) == CFBooleanGetTypeID() ? (number.boolValue ? "true" : "false") : number.stringValue
            case is NSNull: return ""
            default: throw NanoKeyError("只支持顶层键值：\(vault.path)")
            }
        }
    }

    /// Edits a ciphertext copy next to the vault, then renames it into place.
    func update(_ vault: VaultFile, key: String, value: String, secret: SecretBuffer, broker: SopsKeyBroker) throws {
        try Self.validate(key: key, value: value)
        var info = stat()
        guard stat(vault.path, &info) == 0 else { throw NanoKeyError.posix("读取保险库") }
        let copy = AtomicFile.temporarySibling(of: vault.path)
        try AtomicFile.write(vault.data, to: copy, mode: 0o600, replacing: false)
        defer { unlink(copy) }
        let encodedValue = try JSONEncoder().encode(value)
        let type = vault.format.rawValue
        _ = try runWithKey(
            ["set", "--input-type", type, "--output-type", type, "--value-stdin", copy, "[\"\(key)\"]"],
            input: encodedValue, secret: secret, broker: broker
        )
        try Self.requireEncrypted(key, in: Data(contentsOf: URL(fileURLWithPath: copy)), format: vault.format)
        guard try VaultFile(path: vault.path).data == vault.data else { throw NanoKeyError("保险库在写入期间被其他程序修改，请重试") }
        guard chmod(copy, info.st_mode & 0o777) == 0 else { throw NanoKeyError.posix("设置文件权限") }
        try AtomicFile.move(copy, to: vault.path, replacing: true)
    }

    /// Refuses to store a value that sops left in plain text, e.g. because of a vault's own encryption rules.
    private static func requireEncrypted(_ key: String, in data: Data, format: VaultFormat) throws {
        guard try SopsKeyParser.entries(in: data, format: format).contains(.init(name: key, isEncrypted: true)) else {
            throw NanoKeyError("sops 没有加密「\(key)」，已放弃写入")
        }
    }

    private func runWithKey(
        _ arguments: [String], input: Data, secret: SecretBuffer, broker: SopsKeyBroker
    ) throws -> Data {
        let nonce = SopsKeyBroker.makeNonce()
        // sops splits this with shell quoting rules but never runs a shell.
        let quotedHelper = "'" + helperPath.replacingOccurrences(of: "'", with: "'\\''") + "'"
        var environment = helperEnvironment
        environment["SOPS_AGE_KEY_CMD"] = "\(quotedHelper) --internal-sops-key \(nonce)"
        let process = try sops(arguments, input: input, extraEnvironment: environment)
        defer { broker.remove(nonce: nonce) }
        return try process.run { spawn in
            try broker.register(nonce: nonce, secret: secret, lifetime: Self.timeout, spawn: spawn)
        }
    }

    /// The environment is built from scratch and HOME is empty: inherited SOPS_* variables, key files
    /// and SSH identities must not take part. `--config /dev/null` keeps a `.sops.yaml` near the vault
    /// from replacing recipients or turning encryption off.
    private func sops(_ arguments: [String], input: Data, extraEnvironment: [String: String] = [:]) throws -> Subprocess {
        var environment = ["HOME": "/var/empty", "PATH": "/usr/bin:/bin", "SOPS_DISABLE_VERSION_CHECK": "1"]
        environment.merge(extraEnvironment) { $1 }
        return Subprocess(
            try sopsPath ?? Self.locate("sops"), ["--config", "/dev/null"] + arguments,
            environment: environment, input: input
        )
    }
}

/// Runs a tool with a private environment, input over a pipe, and a hard timeout.
struct Subprocess {
    private let path: String
    private let arguments: [String]
    private let environment: [String: String]
    private let input: Data

    init(_ path: String, _ arguments: [String], environment: [String: String], input: Data = Data()) {
        self.path = path
        self.arguments = arguments
        self.environment = environment
        self.input = input
    }

    func run(
        timeout: TimeInterval = SopsAdapter.timeout, around: ((() throws -> pid_t) throws -> Void)? = nil
    ) throws -> Data {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: path)
        process.arguments = arguments
        process.environment = environment
        process.currentDirectoryURL = URL(fileURLWithPath: "/")
        let (stdin, stdout) = (Pipe(), Pipe())
        process.standardInput = stdin
        process.standardOutput = stdout
        // Error text can quote its input, so it is dropped rather than forwarded.
        process.standardError = FileHandle.nullDevice
        let exited = DispatchSemaphore(value: 0)
        process.terminationHandler = { _ in exited.signal() }

        let spawn = { () throws -> pid_t in
            try process.run()
            return process.processIdentifier
        }
        if let around { try around(spawn) } else { _ = try spawn() }

        let writer = stdin.fileHandleForWriting
        _ = fcntl(writer.fileDescriptor, F_SETNOSIGPIPE, 1)
        DispatchQueue.global().async { [input] in
            try? writer.write(contentsOf: input)
            try? writer.close()
        }
        nonisolated(unsafe) var output = Data()
        let drained = DispatchSemaphore(value: 0)
        DispatchQueue.global().async {
            output = (try? stdout.fileHandleForReading.readToEnd()) ?? Data()
            drained.signal()
        }

        let tool = (path as NSString).lastPathComponent
        let deadline = DispatchTime.now() + timeout
        guard drained.wait(timeout: deadline) == .success, exited.wait(timeout: deadline) == .success else {
            if process.isRunning { kill(process.processIdentifier, SIGKILL) }
            throw NanoKeyError("\(tool) 超过 \(Int(timeout)) 秒未完成，已终止")
        }
        guard process.terminationStatus == 0, process.terminationReason == .exit else {
            output.wipe()
            throw NanoKeyError("\(tool) 执行失败（退出码 \(process.terminationStatus)）")
        }
        return output
    }
}
