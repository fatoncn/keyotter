import CryptoKit
import Darwin
import Foundation

/// One read of a vault. The bytes whose key names were shown to the user are the bytes that get decrypted.
public struct VaultFile: Sendable {
    static let maximumSize = 1 << 20
    public let path: String
    /// Where the requested name itself is: `path`, or the link that leads there.
    let requestedPath: String
    public let format: VaultFormat
    public let keys: [String]
    /// What the plain comments right above a variable say about it. Nothing vouches for them.
    let comments: [String: KeyMeta]
    /// The age public keys the file says it is encrypted to.
    public let recipients: [String]
    /// Also considers the requested name: a link called `prod.yaml` is production wherever it leads.
    public let tier: EnvironmentTier
    let data: Data
    let mode: mode_t
    /// Identifies these exact bytes, to notice later changes.
    var digest: Data { Data(SHA256.hash(data: data)) }

    public init(path requested: String) throws {
        guard let resolved = realpath(requested, nil) else { throw KeyOtterError("找不到保险库：\(requested)") }
        defer { free(resolved) }
        path = String(cString: resolved)
        let name = (requested as NSString).lastPathComponent
        let parent = (requested as NSString).deletingLastPathComponent
        requestedPath = canonicalPath(parent.isEmpty ? "." : parent).map { ($0 == "/" ? "" : $0) + "/" + name } ?? path
        tier = max(EnvironmentTier(vaultPath: path), EnvironmentTier(vaultPath: requested))
        format = try VaultFormat(path: path)
        guard let file = try RegularFile(path: path, maximumSize: Self.maximumSize) else {
            throw KeyOtterError("找不到保险库：\(requested)")
        }
        data = file.data
        mode = file.mode
        let contents = try SopsKeyParser.contents(of: data, format: format)
        keys = contents.entries.map(\.name)
        recipients = contents.recipients
        comments = Dictionary(uniqueKeysWithValues: contents.entries.lazy.filter { !$0.meta.isEmpty }.map { ($0.name, $0.meta) })
    }

    /// Like `tier`, and in `directory`, a vault directory, every directory above the requested name counts too.
    func tier(in directory: String?) -> EnvironmentTier {
        let relative = directory.flatMap { VaultBinding.relativePath(of: requestedPath, below: $0) }
        return relative.map(EnvironmentTier.isProduction(relativePath:)) == true ? .prod : tier
    }
}

/// Hands the master key to `keyotter --internal-sops-key`, but only when that helper is a direct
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
        else { throw KeyOtterError("取钥请求未通过校验") }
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

    /// - Parameter helperPath: the `keyotter` binary sops runs to fetch the key.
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
        throw KeyOtterError("找不到 \(tool)，请先安装：brew install sops age")
    }

    // MARK: age keys

    public func generateMasterKey() throws -> SecretBuffer {
        var output = try Subprocess(try Self.locate("age-keygen"), [], environment: [:]).run()
        defer { output.wipe() }
        return try Self.masterKey(in: output)
    }

    /// `PQ` marks the post-quantum keys that `age-keygen` creates by default since 1.4.
    private static let keyPrefixes = ["AGE-SECRET-KEY-1", "AGE-SECRET-KEY-PQ-1"].map { Data($0.utf8) }

    /// Accepts a bare key or the contents of an age identity file holding exactly one key.
    public static func masterKey(in data: Data) throws -> SecretBuffer {
        let lines = data.split { $0 == 0x0A || $0 == 0x0D }.filter { $0.first != UInt8(ascii: "#") }
        guard lines.count == 1, var line = lines.first.map({ Data($0) }), keyPrefixes.contains(where: line.starts),
              line.allSatisfy({ $0 > 0x20 && $0 < 0x7F })
        else { throw KeyOtterError("不是有效的恢复码：应为一行 AGE-SECRET-KEY-1… 或 AGE-SECRET-KEY-PQ-1…") }
        return SecretBuffer(consuming: &line)
    }

    public func recipient(for secret: SecretBuffer) throws -> String {
        let output = try Subprocess(try Self.locate("age-keygen"), ["-y"], environment: [:], input: secret).run()
        let recipient = String(decoding: output, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        guard recipient.hasPrefix("age1"), recipient.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber) })
        else { throw KeyOtterError("无法从恢复码推导公钥") }
        return recipient
    }

    // MARK: vaults

    public static func validate(key: String, value: String) throws {
        guard isEnvironmentName(key) else { throw KeyOtterError("键名只能包含字母、数字和下划线，且不能以数字开头") }
        // sops stores such keys in plain text, or treats them as its own metadata.
        guard !key.hasSuffix("_unencrypted"), key != "sops", !key.hasPrefix("sops_") else {
            throw KeyOtterError("键名与 SOPS 的保留名冲突：\(key)")
        }
        guard !value.isEmpty, !value.contains("\0") else { throw KeyOtterError("密钥值不能为空，也不能包含 NUL") }
        guard value.utf8.count <= VaultFile.maximumSize / 4 else { throw KeyOtterError("密钥值过大") }
    }

    static func isEnvironmentName(_ name: String) -> Bool {
        guard let first = name.utf8.first, !(48...57).contains(first) else { return false }
        return name.utf8.allSatisfy { $0 == 95 || (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) }
    }

    /// Creates a new vault. Needs only the public recipient, so no approval and no running agent.
    public func createVault(at path: String, key: String, value: String, recipient: String) throws {
        try Self.validate(key: key, value: value)
        let format = try VaultFormat(path: path)
        var plain = try JSONEncoder().encode([key: value])
        let input = SecretBuffer(consuming: &plain)
        defer { input.wipe() }
        let encrypted = try sops(
            ["encrypt", "--age", recipient, "--input-type", "json", "--output-type", format.rawValue,
             "--filename-override", (path as NSString).lastPathComponent],
            input: input
        ).run()
        try Self.requireEncrypted(key, in: encrypted, format: format)
        try AtomicFile.write(encrypted, to: path, mode: 0o600, replacing: false)
    }

    func decrypt(_ vault: VaultFile, secret: SecretBuffer, broker: SopsKeyBroker) throws -> [String: String] {
        var output = try runWithKey(
            ["decrypt", "--input-type", vault.format.rawValue, "--output-type", "json"],
            input: vault.data.withUnsafeBytes { SecretBuffer($0) }, secret: secret, broker: broker
        )
        defer { output.wipe() }
        guard let object = try JSONSerialization.jsonObject(with: output) as? [String: Any],
              Set(object.keys) == Set(vault.keys)
        else { throw KeyOtterError("解密结果与保险库里列出的键名不一致：\(vault.path)") }
        return try object.mapValues { value in
            switch value {
            case let string as String: return string
            case let number as NSNumber:
                return CFGetTypeID(number) == CFBooleanGetTypeID() ? (number.boolValue ? "true" : "false") : number.stringValue
            case is NSNull: return ""
            default: throw KeyOtterError("只支持顶层键值：\(vault.path)")
            }
        }
    }

    /// The value of one variable, whatever its type. `sops --extract` is no alternative: it decrypts the whole
    /// file too, and fails for numbers, booleans and names with quotes or brackets.
    func decryptSingleKey(_ vault: VaultFile, key: String, secret: SecretBuffer, broker: SopsKeyBroker) throws -> String {
        guard let value = try decrypt(vault, secret: secret, broker: broker)[key] else {
            throw KeyOtterError("保险库里没有「\(DisplayText.plain(key))」")
        }
        try Self.validateFill(value, of: key)
        return value
    }

    static func validateFill(_ value: String, of key: String) throws {
        guard !value.isEmpty else { throw KeyOtterError("「\(DisplayText.plain(key))」的值为空，没有可填入的内容") }
        guard !value.contains("\0") else { throw KeyOtterError("「\(DisplayText.plain(key))」的值包含 NUL，无法填入") }
    }

    func update(_ vault: VaultFile, key: String, value: String, secret: SecretBuffer, broker: SopsKeyBroker) throws {
        try Self.validate(key: key, value: value)
        var plain = try JSONEncoder().encode(value)
        let input = SecretBuffer(consuming: &plain)
        defer { input.wipe() }
        try edit(vault, vault.data, "set", ["--value-stdin"], key: key, input: input, secret: secret, broker: broker) {
            try Self.requireEncrypted(key, in: $0, format: vault.format)
            return true
        }
    }

    /// Deletes a variable with the comments that describe it, and the file along with its last one: an empty vault would only be in the way of a new one.
    /// - Parameter proceed: the last chance to stop, right before the vault changes.
    func remove(_ vault: VaultFile, key: String, secret: SecretBuffer, broker: SopsKeyBroker, proceed: () throws -> Void = {}) throws {
        let data = try SopsKeyParser.removingMeta(of: key, from: vault.data, format: vault.format)
        try edit(vault, data, "unset", [], key: key, input: SecretBuffer(text: ""), secret: secret, broker: broker, proceed: proceed) {
            let left = try SopsKeyParser.contents(of: $0, format: vault.format).entries.map(\.name)
            guard left == vault.keys.filter({ $0 != key }) else { throw KeyOtterError("sops 没有正确删除「\(key)」，已放弃写入") }
            return !left.isEmpty
        }
    }

    /// Deletes a whole vault, provided that it still is what was read.
    static func delete(_ vault: VaultFile, proceed: () throws -> Void) throws {
        try requireUnchanged(vault)
        try proceed()
        guard unlink(vault.path) == 0 else { throw KeyOtterError.posix("删除保险库") }
    }

    private static func requireUnchanged(_ vault: VaultFile) throws {
        guard try VaultFile(path: vault.path).data == vault.data else { throw KeyOtterError("保险库在写入期间被其他程序修改，请重试") }
    }

    /// Edits `data`, a ciphertext copy, next to the vault, then renames it into place, or deletes the vault when `check`
    /// returns false.
    private func edit(
        _ vault: VaultFile, _ data: Data, _ command: String, _ options: [String], key: String, input: SecretBuffer, secret: SecretBuffer,
        broker: SopsKeyBroker, proceed: () throws -> Void = {}, check: (Data) throws -> Bool
    ) throws {
        let copy = AtomicFile.temporarySibling(of: vault.path)
        try AtomicFile.write(data, to: copy, mode: 0o600, replacing: false)
        defer { unlink(copy) }
        let type = vault.format.rawValue
        _ = try runWithKey(
            [command, "--input-type", type, "--output-type", type] + options + [copy, "[\"\(key)\"]"],
            input: input, secret: secret, broker: broker
        )
        guard let updated = try RegularFile(path: copy, maximumSize: VaultFile.maximumSize) else {
            throw KeyOtterError("sops 没有生成结果文件")
        }
        let isKept = try check(updated.data)
        guard isKept else { return try Self.delete(vault, proceed: proceed) }
        try Self.requireUnchanged(vault)
        try updated.setMode(vault.mode)
        try proceed()
        try AtomicFile.move(copy, to: vault.path, replacing: true)
    }

    /// Refuses to store a value that sops left in plain text, e.g. because of a vault's own encryption rules.
    private static func requireEncrypted(_ key: String, in data: Data, format: VaultFormat) throws {
        guard try SopsKeyParser.contents(of: data, format: format).entries.contains(where: { $0.name == key && $0.isEncrypted }) else {
            throw KeyOtterError("sops 没有加密「\(key)」，已放弃写入")
        }
    }

    private func runWithKey(
        _ arguments: [String], input: SecretBuffer, secret: SecretBuffer, broker: SopsKeyBroker
    ) throws -> Data {
        let nonce = SopsKeyBroker.makeNonce()
        // sops splits this with shell quoting rules but never runs a shell.
        let quotedHelper = "'" + helperPath.replacingOccurrences(of: "'", with: "'\\''") + "'"
        var environment = helperEnvironment
        environment["SOPS_AGE_KEY_CMD"] = "\(quotedHelper) --internal-sops-key \(nonce)"
        let process = try sops(arguments, input: input, extraEnvironment: environment)
        defer { broker.remove(nonce: nonce) }
        return try process.run(explain: Self.explain) { spawn in
            try broker.register(nonce: nonce, secret: secret, lifetime: Self.timeout, spawn: spawn)
        }
    }

    /// Recognises the one failure worth its own message. The text itself is never passed on.
    private static func explain(status: Int32, errorText: Data) -> String? {
        // sops wraps the sentence to the width of a terminal and draws a line in front of it.
        let words = String(decoding: errorText, as: UTF8.self).split { $0.isWhitespace || $0 == "|" }.joined(separator: " ")
        guard status == 128, words.contains("identity did not match any of the recipients") else { return nil }
        return "主密钥与保险库的收件人不匹配，无法解密：文件实际加密给了另一把主密钥（文件里写的收件人可能被改过）"
    }

    /// The environment is built from scratch and HOME is empty: inherited SOPS_* variables, key files
    /// and SSH identities must not take part. `--config /dev/null` keeps a `.sops.yaml` near the vault
    /// from replacing recipients or turning encryption off.
    private func sops(_ arguments: [String], input: SecretBuffer, extraEnvironment: [String: String] = [:]) throws -> Subprocess {
        var environment = ["HOME": "/var/empty", "PATH": "/usr/bin:/bin", "SOPS_DISABLE_VERSION_CHECK": "1"]
        environment.merge(extraEnvironment) { $1 }
        return Subprocess(
            try sopsPath ?? Self.locate("sops"), ["--config", "/dev/null"] + arguments,
            environment: environment, input: input
        )
    }
}

/// Collects a tool's output across threads. After `discard()`, late output is wiped instead of kept.
private final class OutputBox: @unchecked Sendable {
    private let lock = NSLock()
    private var data = Data()
    private var isDiscarded = false

    func store(_ output: inout Data) {
        lock.withLock { if isDiscarded { output.wipe() } else { swap(&data, &output) } }
    }

    func take() -> Data {
        lock.withLock {
            var result = Data()
            swap(&data, &result)
            return result
        }
    }

    func discard() {
        lock.withLock {
            isDiscarded = true
            data.wipe()
        }
    }
}

/// Runs a tool with a private environment, input over a pipe, and a hard timeout. The input stays in its
/// `SecretBuffer` all the way to the pipe, so whoever owns the buffer decides when it is wiped.
struct Subprocess {
    private let path: String
    private let arguments: [String]
    private let environment: [String: String]
    private let input: SecretBuffer?

    init(_ path: String, _ arguments: [String], environment: [String: String], input: SecretBuffer? = nil) {
        self.path = path
        self.arguments = arguments
        self.environment = environment
        self.input = input
    }

    /// - Parameter explain: turns a failure's exit code and error text into a message. Error text can quote its
    ///   input, so without this it is not even read, and it must not be repeated.
    func run(
        timeout: TimeInterval = SopsAdapter.timeout, explain: ((Int32, Data) -> String?)? = nil,
        around: ((() throws -> pid_t) throws -> Void)? = nil
    ) throws -> Data {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: path)
        process.arguments = arguments
        process.environment = environment
        process.currentDirectoryURL = URL(fileURLWithPath: "/")
        let (stdin, stdout, stderr) = (Pipe(), Pipe(), explain.map { _ in Pipe() })
        process.standardInput = stdin
        process.standardOutput = stdout
        process.standardError = stderr ?? FileHandle.nullDevice
        let exited = DispatchSemaphore(value: 0)
        process.terminationHandler = { _ in exited.signal() }

        let spawn = { () throws -> pid_t in
            try process.run()
            return process.processIdentifier
        }
        if let around { try around(spawn) } else { _ = try spawn() }

        let (writer, reader) = (stdin.fileHandleForWriting, stdout.fileHandleForReading)
        _ = fcntl(writer.fileDescriptor, F_SETNOSIGPIPE, 1)
        // Without our own copy of the read end, a dead tool turns a blocked write into an error.
        try? stdin.fileHandleForReading.close()
        DispatchQueue.global().async { [input] in
            try? input?.withBytes { try Self.write($0, to: writer.fileDescriptor) }
            try? writer.close()
        }
        let (output, errors) = (OutputBox(), OutputBox())
        let (drained, drainedErrors) = (DispatchSemaphore(value: 0), DispatchSemaphore(value: 0))
        DispatchQueue.global().async {
            var data = (try? reader.readToEnd()) ?? Data()
            output.store(&data)
            drained.signal()
        }
        if let errorReader = stderr?.fileHandleForReading {
            DispatchQueue.global().async {
                var data = (try? errorReader.readToEnd()) ?? Data()
                errors.store(&data)
                drainedErrors.signal()
            }
        }
        defer { errors.discard() }

        let tool = (path as NSString).lastPathComponent
        let deadline = DispatchTime.now() + timeout
        guard drained.wait(timeout: deadline) == .success, exited.wait(timeout: deadline) == .success else {
            if process.isRunning { kill(process.processIdentifier, SIGKILL) }
            output.discard()
            throw KeyOtterError("\(tool) 超过 \(Int(timeout)) 秒未完成，已终止")
        }
        guard process.terminationStatus == 0, process.terminationReason == .exit else {
            output.discard()
            if let explain, drainedErrors.wait(timeout: .now() + 1) == .success {
                var text = errors.take()
                defer { text.wipe() }
                if let message = explain(process.terminationStatus, text) { throw KeyOtterError(message) }
            }
            throw KeyOtterError("\(tool) 执行失败（退出码 \(process.terminationStatus)）")
        }
        return output.take()
    }

    private static func write(_ bytes: UnsafeRawBufferPointer, to fd: Int32) throws {
        var offset = 0
        while offset < bytes.count {
            let count = Darwin.write(fd, bytes.baseAddress! + offset, bytes.count - offset)
            if count < 0, errno == EINTR { continue }
            guard count > 0 else { throw KeyOtterError("写入子进程失败") }
            offset += count
        }
    }
}
