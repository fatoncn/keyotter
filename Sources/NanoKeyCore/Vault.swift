import Darwin
import Foundation

/// Everything under one vault path: the encrypted file, the `config` variables stored for it, or both.
public struct Vault: Sendable {
    /// Canonical, also when there is no file.
    public let path: String
    public let file: VaultFile?
    public let levels: FileRisk
    public var configs: [String: String] { levels.configs }
    public var keys: [String] { (file?.keys ?? []) + configs.keys.sorted() }

    /// - Parameter isNew: whether it may turn out to hold nothing yet.
    public init(path requested: String, config: NanoKeyConfig, isNew: Bool = false) throws {
        if RiskPolicy.exists(requested) {
            let file = try VaultFile(path: requested)
            (path, self.file, levels) = (file.path, file, try FileRisk(file, config: config))
        } else {
            if isNew { _ = try VaultFormat(path: requested) }
            path = try Self.canonicalPath(ofMissing: requested)
            file = nil
            levels = try FileRisk(path: path, tier: EnvironmentTier(vaultPath: path), config: config)
            guard isNew || !levels.configs.isEmpty else { throw NanoKeyError("找不到保险库：\(requested)") }
            try levels.requireUsualSpelling()
        }
        try levels.requireNoConflict(with: file?.keys ?? [])
    }

    static func canonicalPath(ofMissing path: String) throws -> String {
        let absolute = URL(fileURLWithPath: path).path
        var (existing, missing) = (absolute, [String]())
        while NanoKeyCore.canonicalPath(existing) == nil, existing != "/" {
            // A link that leads nowhere has no place to stand for.
            guard !RiskPolicy.exists(existing) else { throw NanoKeyError("无法打开：\(DisplayText.plain(existing))") }
            missing.insert((existing as NSString).lastPathComponent, at: 0)
            existing = (existing as NSString).deletingLastPathComponent
        }
        guard !missing.contains(".."), !missing.contains("."), let parent = NanoKeyCore.canonicalPath(existing) else {
            throw NanoKeyError("找不到保险库：\(path)")
        }
        return (parent == "/" ? "" : parent) + "/" + missing.joined(separator: "/")
    }

    /// Encrypts a `config` variable into the file that does not exist yet, under the level in `change`. As for any new
    /// vault, the public key is enough.
    public func encryptIntoNewFile(_ value: String, _ change: RiskChange, recipient: String, sops: SopsAdapter) throws {
        guard let key = change.key else { return }
        try SopsAdapter.validate(key: key, value: value)
        try Self.withDirectory(for: path) {
            try levels.moveFromConfig(change) {
                try sops.createVault(at: path, key: key, value: value, recipient: recipient)
            } undo: { unlink(path) }
        }
    }

    /// Creates whatever is missing of the directory for a new vault, and takes it away again when `body` leaves it empty.
    public static func withDirectory(for path: String, _ body: () throws -> Void) throws {
        var missing: [String] = []
        // The parent of a relative path ends in "", which never exists and is its own parent.
        var directory = (URL(fileURLWithPath: path).path as NSString).deletingLastPathComponent
        while !directory.isEmpty, directory != "/", !RiskPolicy.exists(directory) {
            missing.append(directory)
            directory = (directory as NSString).deletingLastPathComponent
        }
        var created: [String] = []
        // Only removes a directory while it is empty.
        defer { created.reversed().forEach { rmdir($0) } }
        for directory in missing.reversed() {
            if mkdir(directory, 0o700) == 0 { created.append(directory) } else if errno != EEXIST {
                throw NanoKeyError.posix("创建目录 \(DisplayText.plain(directory)) ")
            }
        }
        try body()
    }
}

/// The variables that one `run` asks for, and where each of them is kept.
public struct VaultSelection {
    /// Only those that contribute something, in the order in which they are applied.
    let vaults: [Vault]
    private let wanted: Set<String>

    public init(files: [String], only: [String]?, config: NanoKeyConfig) throws {
        guard !files.isEmpty else { throw NanoKeyError("缺少 --file") }
        // Later files win, so a repeated one keeps its last position.
        var seen = Set<String>()
        let vaults = Array(try files.map { try Vault(path: $0, config: config) }.reversed().filter { seen.insert($0.path).inserted }.reversed())
        let wanted = only.map(Set.init) ?? Set(vaults.flatMap(\.keys))
        if let missing = wanted.subtracting(vaults.flatMap(\.keys)).sorted().first { throw NanoKeyError("保险库里没有「\(missing)」") }
        if let invalid = wanted.first(where: { !SopsAdapter.isEnvironmentName($0) }) {
            throw NanoKeyError("「\(DisplayText.plain(invalid))」不能用作环境变量名，请用 --only 排除")
        }
        // A vault that contributes nothing is neither shown, decrypted nor covered by the approval.
        self.vaults = vaults.filter { !wanted.isDisjoint(with: $0.keys) }
        self.wanted = wanted
        guard !self.vaults.isEmpty else { throw NanoKeyError("保险库里没有可注入的键") }
        guard !self.vaults.contains(where: { configs(in: $0).values.contains { $0.contains("\0") } }) else { throw Self.unusable }
    }

    static let unusable = NanoKeyError("密钥值包含 NUL，无法注入")

    /// Those that need the master key.
    var encrypted: [(file: VaultFile, keys: [String], levels: FileRisk)] {
        vaults.compactMap { vault in
            guard let file = vault.file else { return nil }
            let keys = file.keys.filter(wanted.contains)
            return keys.isEmpty ? nil : (file, keys, vault.levels)
        }
    }

    public var isConfigOnly: Bool { encrypted.isEmpty }
    var hasConfigs: Bool { vaults.contains { !configs(in: $0).isEmpty } }

    private func configs(in vault: Vault) -> [String: String] { vault.configs.filter { wanted.contains($0.key) } }

    /// - Parameter decrypted: by vault path.
    public func values(decrypted: [String: [String: String]] = [:]) -> [String: String] {
        vaults.reduce(into: [:]) { result, vault in
            result.merge(configs(in: vault)) { $1 }
            result.merge(decrypted[vault.path] ?? [:]) { $1 }
        }
    }

    public func describe(in event: inout AuditEvent, config: NanoKeyConfig) {
        event.vault = vaults.map { config.label(ofVault: $0.path) }.joined(separator: ", ")
        event.keys = wanted.sorted()
        event.risk = vaults.flatMap { vault in vault.keys.filter(wanted.contains).map { vault.levels.level(of: $0) } }.max()
    }
}
