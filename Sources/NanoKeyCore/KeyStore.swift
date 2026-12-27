import Darwin
import Foundation

/// User preferences, kept next to the keystore. Holds no secrets.
public struct NanoKeyConfig: Codable, Equatable, Sendable {
    public var defaultVaultDir: String?
}

/// The NanoKey data directory: `keystore.json`, `config.json` and the agent socket.
public struct KeyStore: Sendable {
    public let directory: String
    public var keystorePath: String { directory + "/keystore.json" }
    public var configPath: String { directory + "/config.json" }
    public var socketPath: String { directory + "/agent.sock" }

    public init(directory: String) { self.directory = directory }

    /// Uses the password database rather than `$HOME`, so a caller's environment cannot redirect it.
    public static var standard: KeyStore {
        #if DEBUG
        if let override = getenv("NANOKEY_DATA_DIR") { return KeyStore(directory: String(cString: override)) }
        #endif
        let home = getpwuid(geteuid()).map { String(cString: $0.pointee.pw_dir) } ?? NSHomeDirectory()
        return KeyStore(directory: home + "/Library/Application Support/NanoKey")
    }

    public func prepareDirectory() throws {
        if try directoryExists() { return }
        try FileManager.default.createDirectory(
            atPath: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700]
        )
        guard try directoryExists() else { throw NanoKeyError("创建数据目录失败：\(directory)") }
    }

    /// False when missing; throws when it exists but others could have tampered with it.
    private func directoryExists() throws -> Bool {
        var info = stat()
        if lstat(directory, &info) != 0 {
            guard errno == ENOENT else { throw NanoKeyError.posix("读取数据目录") }
            return false
        }
        guard info.st_mode & S_IFMT == S_IFDIR, info.st_uid == geteuid(), info.st_mode & 0o077 == 0 else {
            throw NanoKeyError("数据目录必须是归当前用户所有、权限 0700 的真实目录：\(directory)")
        }
        return true
    }

    private func read<T: Decodable>(_ type: T.Type, from path: String) throws -> T? {
        guard try directoryExists(), let file = try RegularFile(path: path, maximumSize: 64 << 10, ownerOnly: true) else { return nil }
        do {
            return try JSONDecoder().decode(type, from: file.data)
        } catch {
            throw NanoKeyError("文件内容损坏：\(path)")
        }
    }

    public func load() throws -> SealedKey? { try read(SealedKey.self, from: keystorePath) }

    public func loadConfig() throws -> NanoKeyConfig { try read(NanoKeyConfig.self, from: configPath) ?? NanoKeyConfig() }

    /// Sets the default vault directory to the canonical form of an existing one, or clears it.
    @discardableResult
    public func setDefaultVaultDirectory(_ requested: String?) throws -> String? {
        var config = NanoKeyConfig()
        if let requested {
            var info = stat()
            guard let resolved = realpath(requested, nil) else { throw NanoKeyError("目录不存在：\(requested)") }
            defer { free(resolved) }
            guard stat(resolved, &info) == 0, info.st_mode & S_IFMT == S_IFDIR else { throw NanoKeyError("不是目录：\(requested)") }
            config.defaultVaultDir = String(cString: resolved)
        }
        try prepareDirectory()
        try AtomicFile.write(JSONEncoder().encode(config), to: configPath, mode: 0o600, replacing: true)
        return config.defaultVaultDir
    }

    /// A bare file name belongs to the default vault directory if there is one; anything with a slash
    /// is relative to the current directory as usual.
    public func vaultPath(for argument: String) throws -> String {
        if !argument.contains("/"), let directory = try loadConfig().defaultVaultDir { return directory + "/" + argument }
        return URL(fileURLWithPath: argument).path
    }

    /// Seals a master key. Never overwrites: losing the old keystore would strand every existing vault.
    @discardableResult
    public func create(secret: SecretBuffer, sealer: KeySealer, sops: SopsAdapter) throws -> SealedKey {
        try prepareDirectory()
        guard try load() == nil else { throw NanoKeyError("已经初始化过，不会覆盖现有主密钥：\(keystorePath)") }
        let sealed = try sealer.seal(secret, recipient: sops.recipient(for: secret))
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        try AtomicFile.write(encoder.encode(sealed), to: keystorePath, mode: 0o600, replacing: false)
        return sealed
    }
}
