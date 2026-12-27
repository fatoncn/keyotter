import Darwin
import Foundation

/// The NanoKey data directory: `keystore.json` plus the agent socket.
public struct KeyStore: Sendable {
    public let directory: String
    public var keystorePath: String { directory + "/keystore.json" }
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
        var info = stat()
        if lstat(directory, &info) != 0 {
            try FileManager.default.createDirectory(
                atPath: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700]
            )
            guard lstat(directory, &info) == 0 else { throw NanoKeyError.posix("读取数据目录") }
        }
        guard info.st_mode & S_IFMT == S_IFDIR, info.st_uid == geteuid(), info.st_mode & 0o077 == 0 else {
            throw NanoKeyError("数据目录必须是归当前用户所有、权限 0700 的真实目录：\(directory)")
        }
    }

    public func load() throws -> SealedKey? {
        guard FileManager.default.fileExists(atPath: keystorePath) else { return nil }
        return try JSONDecoder().decode(SealedKey.self, from: Data(contentsOf: URL(fileURLWithPath: keystorePath)))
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
