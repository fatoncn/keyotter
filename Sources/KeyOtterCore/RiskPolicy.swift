import Darwin
import Foundation

/// How carefully a variable is guarded, lowest first. `config` is not a secret at all: such a variable is stored in
/// plain text in `.keyotter.json`, and nobody is asked before it is read or written, only the log. Grants for `asset` variables are short, never reach a whole
/// host and end when the screen locks; approved `standard` reads outlive a lock.
public enum RiskLevel: String, Codable, Comparable, CaseIterable, Sendable {
    case config, standard, asset

    public var title: String {
        switch self {
        case .config: "配置"
        case .standard: "普通"
        case .asset: "资产类"
        }
    }

    private var rank: Int {
        switch self {
        case .config: 0
        case .standard: 1
        case .asset: 2
        }
    }

    public static func < (left: Self, right: Self) -> Bool { left.rank < right.rank }
}

/// Sets the level of one variable, or of the whole file when `key` is nil. A nil `level` removes the setting.
public struct RiskChange: Codable, Equatable, Sendable {
    public let key: String?
    public let level: RiskLevel?

    public init(key: String?, level: RiskLevel?) {
        self.key = key
        self.level = level
    }
}

/// `.keyotter.json` at the top of a vault directory: the levels that differ from the default, the variables of level
/// `config` with their values, and what people call each variable. Holds no secrets and is meant to be committed with the vaults.
struct RiskPolicy: Codable, Equatable, Sendable {
    static let fileName = ".keyotter.json"
    /// Its name before v1.0.0, when the app was called NanoKey. Never read, only looked for.
    static let legacyFileName = ".nanokey.json"
    static let maximumSize = 1 << 20
    private static let version = 1

    /// By the vault's canonical path relative to the vault directory.
    var files: [String: RiskLevel] = [:]
    var keys: [String: [String: RiskLevel]] = [:]
    /// Values in plain text. Being in here is what makes a variable `config`; `files` and `keys` never say so.
    var configs: [String: [String: String]] = [:]
    /// Names and descriptions, never empty ones.
    private(set) var meta: [String: [String: KeyMeta]] = [:]

    private enum CodingKeys: String, CodingKey, CaseIterable { case version, files, keys, configs, meta }

    init() {}

    init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        guard try values.decode(Int.self, forKey: .version) == Self.version else { throw KeyOtterError("不支持的版本") }
        files = try values.decodeIfPresent([String: RiskLevel].self, forKey: .files) ?? [:]
        keys = try values.decodeIfPresent([String: [String: RiskLevel]].self, forKey: .keys) ?? [:]
        configs = try values.decodeIfPresent([String: [String: String]].self, forKey: .configs) ?? [:]
        meta = try (values.decodeIfPresent([String: [String: KeyMeta]].self, forKey: .meta) ?? [:])
            .mapValues { $0.filter { !$0.value.isEmpty } }.filter { !$0.value.isEmpty }
        guard !files.values.contains(.config), !keys.values.contains(where: { $0.values.contains(.config) }) else {
            throw KeyOtterError("配置只能写在 configs 里")
        }
        for (file, values) in configs {
            guard (try? VaultFormat(path: file)) != nil else { throw KeyOtterError("configs 里的路径不是保险库文件名：\(DisplayText.plain(file))") }
            if let key = values.keys.first(where: { keys[file]?[$0] != nil }) {
                throw KeyOtterError("「\(DisplayText.plain(key))」同时是配置又设置了等级")
            }
        }
    }

    func encode(to encoder: Encoder) throws {
        var values = encoder.container(keyedBy: CodingKeys.self)
        try values.encode(Self.version, forKey: .version)
        if !files.isEmpty { try values.encode(files, forKey: .files) }
        if !keys.isEmpty { try values.encode(keys, forKey: .keys) }
        if !configs.isEmpty { try values.encode(configs, forKey: .configs) }
        if !meta.isEmpty { try values.encode(meta, forKey: .meta) }
    }

    /// For the levels of encrypted variables, so a variable that was `config` no longer is.
    mutating func apply(_ change: RiskChange, to file: String) {
        guard let key = change.key else { return files[file] = change.level }
        setConfig(nil, for: key, in: file)
        keys[file, default: [:]][key] = change.level
        if keys[file]?.isEmpty == true { keys[file] = nil }
    }

    mutating func setConfig(_ value: String?, for key: String, in file: String) {
        configs[file, default: [:]][key] = value
        if configs[file]?.isEmpty == true { configs[file] = nil }
        guard value != nil else { return }
        keys[file]?[key] = nil
        if keys[file]?.isEmpty == true { keys[file] = nil }
    }

    mutating func setMeta(_ value: KeyMeta, for key: String, in file: String) {
        meta[file, default: [:]][key] = value.isEmpty ? nil : value
        if meta[file]?.isEmpty == true { meta[file] = nil }
    }

    /// Forgets everything about one variable, or with nil about the whole file. The level of a file stays when only a variable goes.
    mutating func forget(_ key: String?, in file: String) {
        guard let key else { return (files[file], keys[file], configs[file], meta[file]) = (nil, nil, nil, nil) }
        apply(RiskChange(key: key, level: nil), to: file)
        setMeta(KeyMeta(), for: key, in: file)
    }

    /// Forgets variables of `file` that are neither encrypted in it, as `keys` are, nor `config`.
    mutating func pruneMeta(of file: String, keeping keys: [String]) {
        guard let known = meta[file] else { return }
        let left = known.filter { keys.contains($0.key) || configs[file]?[$0.key] != nil }
        meta[file] = left.isEmpty ? nil : left
    }

    func configVaults(missingIn directory: String) -> [String] {
        configs.filter { !$0.value.isEmpty && !Self.exists(directory + "/" + $0.key) }.keys.sorted()
    }

    /// Also true for a link that leads nowhere.
    static func exists(_ path: String) -> Bool {
        var info = stat()
        return lstat(path, &info) == 0
    }

    /// Like `exists`, for when a wrong "no" would do harm: not being able to tell is an error.
    static func isPresent(_ path: String) throws -> Bool {
        var info = stat()
        if lstat(path, &info) == 0 { return true }
        guard errno == ENOENT else { throw KeyOtterError.posix("检查 \(DisplayText.plain(path)) ") }
        return false
    }

    // MARK: File

    /// Only a missing file means "no settings". Anything unreadable is an error, because treating it as empty would
    /// silently lower every variable marked `asset`. So is a file by the earlier name, even next to a current one: it may
    /// hold levels and `config` values that the current one lacks.
    static func load(from directory: String) throws -> (policy: RiskPolicy, file: RegularFile?) {
        let path = directory + "/" + fileName
        if try isPresent(directory + "/" + legacyFileName) {
            throw KeyOtterError(try isPresent(path)
                ? "\(legacyFileName) 和 \(fileName) 同时存在，请先核对并把旧文件的内容合并到 \(fileName)，再删除 \(legacyFileName) 并提交：\(DisplayText.plain(directory))"
                : "检测到旧版策略文件 \(legacyFileName)，请先在密钥库中执行 git mv \(legacyFileName) \(fileName) 并提交（不在 Git 里时用 mv）：\(DisplayText.plain(directory))")
        }
        guard let file = try RegularFile(path: path, maximumSize: maximumSize) else { return (RiskPolicy(), nil) }
        guard file.owner == geteuid(), file.mode & 0o022 == 0 else {
            throw KeyOtterError("危险等级设置必须归当前用户所有，且其他人不能写入（可执行 chmod go-w）：\(DisplayText.plain(path))")
        }
        do {
            let object = try JSONSerialization.jsonObject(with: file.data) as? [String: Any] ?? [:]
            guard Set(object.keys).isSubset(of: CodingKeys.allCases.map(\.rawValue)) else { throw KeyOtterError("有无法识别的字段") }
            let policy = try JSONDecoder().decode(RiskPolicy.self, from: file.data)
            try policy.validatePaths(in: directory)
            return (policy, file)
        } catch {
            let reason = (error as? KeyOtterError).map { "（\($0.message)）" } ?? ""
            throw KeyOtterError("危险等级设置损坏，已停止操作，请修复或从 Git 还原\(reason)：\(DisplayText.plain(path))")
        }
    }

    /// A path in another spelling, e.g. typed by hand in the wrong case, would never match and its setting would be lost.
    private func validatePaths(in directory: String) throws {
        for path in Set(files.keys).union(keys.keys).union(configs.keys).union(meta.keys) {
            let isRelative = !path.isEmpty && !path.split(separator: "/", omittingEmptySubsequences: false).contains { ["", ".", ".."].contains($0) }
            guard isRelative, canonicalPath(directory + "/" + path).map({ $0 == directory + "/" + path }) ?? true else {
                throw KeyOtterError("路径与磁盘上的写法不一致：\(DisplayText.plain(path))")
            }
        }
    }

    /// The app and the CLI take turns. Locks the directory itself, so that no lock file ends up in the repository.
    /// - Parameters:
    ///   - prepare: runs when nothing but writing the file is left to go wrong, also when it would stay the same.
    ///   - finish: runs while still locked, also when the file stays the same. When it fails, the file is put back as it was.
    static func update(
        in directory: String, _ change: (inout RiskPolicy) throws -> Void, prepare: () throws -> Void = {}, finish: () throws -> Void = {}
    ) throws {
        let fd = open(directory, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        guard fd >= 0 else { throw KeyOtterError.posix("打开密钥库目录") }
        defer { close(fd) }
        try FileLock.acquire(fd, "危险等级设置")
        var (policy, file) = try load(from: directory)
        let before = policy
        try change(&policy)
        guard policy != before else {
            try prepare()
            return try finish()
        }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        let (data, path) = (try encoder.encode(policy) + Data("\n".utf8), directory + "/" + fileName)
        // It could be written, but never be read again.
        guard data.count <= maximumSize else {
            throw KeyOtterError("\(fileName) 写入后会超过 \(maximumSize / 1024) KiB，已放弃写入：\(DisplayText.plain(path))")
        }
        try prepare()
        // Public like the names in the vaults, and Git checks files out with this mode.
        try AtomicFile.write(data, to: path, mode: file?.mode ?? 0o644, replacing: true)
        do { try finish() } catch {
            do {
                if let file {
                    try AtomicFile.write(file.data, to: path, mode: file.mode, replacing: true)
                } else if unlink(path) != 0 { throw KeyOtterError.posix("删除 \(fileName)") }
            } catch let failure {
                throw KeyOtterError("\(error.localizedDescription)；\(fileName) 也没能恢复原状（\(failure.localizedDescription)），请从 Git 还原")
            }
            throw error
        }
    }
}

/// What `.keyotter.json`, or else the plain comments of the vault, call the variables of existing grants. Nothing is decrypted. For
/// display only: what cannot be read means no names here, because a grant has to stay visible to be revoked. Everything that goes
/// by the levels keeps failing instead.
struct SavedKeyNames {
    private let config: KeyOtterConfig
    private let load: (String) throws -> RiskPolicy
    /// By vault directory, so that each one is read once. Nil for one that could not be read.
    private var policies: [String: RiskPolicy?] = [:]
    private let loadComments: (String) -> [String: KeyMeta]?
    /// The same by vault file, which is only read when `.keyotter.json` leaves out a name.
    private var comments: [String: [String: KeyMeta]?] = [:]

    init(
        config: KeyOtterConfig, load: @escaping (String) throws -> RiskPolicy = { try RiskPolicy.load(from: $0).policy },
        loadComments: @escaping (String) -> [String: KeyMeta]? = { (try? VaultFile(path: $0))?.comments }
    ) {
        (self.config, self.load, self.loadComments) = (config, load, loadComments)
    }

    /// - Parameter path: canonical.
    mutating func names(of keys: some Sequence<String>, inVault path: String) -> [String: String] {
        let (keys, saved) = (Array(keys), savedMeta(ofVault: path))
        var names: [String: String] = keys.reduce(into: [:]) { $0[$1] = saved[$1]?.name }
        let unnamed = keys.filter { names[$0] == nil }
        guard !unnamed.isEmpty else { return names }
        let file = canonicalPath(path) ?? path
        let found = comments[file] ?? loadComments(file)
        comments[file] = .some(found)
        for key in unnamed { names[key] = found?[key]?.name }
        return names
    }

    private mutating func savedMeta(ofVault path: String) -> [String: KeyMeta] {
        guard let root = config.vault(containing: path).map({ canonicalPath($0.path) ?? $0.path }) else { return [:] }
        let policy = policies[root] ?? (try? load(root))
        policies[root] = .some(policy)
        return VaultBinding.relativePath(of: path, below: root).flatMap { policy?.meta[$0] } ?? [:]
    }
}

/// The levels of the variables in one vault: a variable's own setting, else the file's, else the default.
public struct FileRisk: Sendable {
    public enum Source: Sendable {
        case standard, file, key

        public var title: String {
            switch self {
            case .standard: "默认"
            case .file: "文件设置"
            case .key: "键设置"
            }
        }
    }

    private let directory: String
    private let path: String
    private let defaultLevel: RiskLevel
    private var policy: RiskPolicy
    /// Only files in a bound vault directory can have settings.
    public let isConfigurable: Bool

    public init(_ vault: VaultFile, config: KeyOtterConfig) throws {
        // A link may be in another vault directory than the file it leads to.
        let directory = config.vault(containing: vault.requestedPath).map { canonicalPath($0.path) ?? $0.path }
        try self.init(path: vault.path, tier: vault.tier(in: directory), config: config)
    }

    /// For a vault that may not exist yet.
    public init(path: String, tier: EnvironmentTier, config: KeyOtterConfig) throws {
        let directory = config.vault(containing: path).map { canonicalPath($0.path) ?? $0.path }
        try self.init(path: path, tier: tier, directory: directory, policy: directory.map { try RiskPolicy.load(from: $0).policy })
    }

    init(path: String, tier: EnvironmentTier, directory: String?, policy: RiskPolicy?) {
        let relative = directory.flatMap { VaultBinding.relativePath(of: path, below: $0) }
        self.directory = directory ?? ""
        self.path = relative ?? path
        self.policy = policy ?? RiskPolicy()
        isConfigurable = relative != nil
        defaultLevel = tier == .prod || relative.map(EnvironmentTier.isProduction(relativePath:)) == true ? .asset : .standard
    }

    /// The level of one variable, or with nil the one that variables without a setting of their own get.
    public func level(of key: String?) -> RiskLevel { resolve(key).level }

    public func resolve(_ key: String?) -> (level: RiskLevel, source: Source) {
        if let key, configs[key] != nil { return (.config, .key) }
        if let key, let level = policy.keys[path]?[key] { return (level, .key) }
        if let level = policy.files[path] { return (level, .file) }
        return (defaultLevel, .standard)
    }

    /// The values of the variables of level `config`.
    public var configs: [String: String] { policy.configs[path] ?? [:] }

    /// What to call a variable. Each field comes from `.keyotter.json`, or else from the comments of the vault.
    public func meta(of key: String, in file: VaultFile?) -> KeyMeta {
        (policy.meta[path]?[key] ?? KeyMeta()).filled(from: file?.comments[key])
    }

    /// The part of `meta(of:in:)` that `.keyotter.json` holds.
    public func savedMeta(of key: String) -> KeyMeta { policy.meta[path]?[key] ?? KeyMeta() }

    /// The level that `change` leads to.
    public func level(after change: RiskChange) -> RiskLevel {
        guard change.level != .config else { return .config }
        var after = self
        after.policy.apply(change, to: path)
        return after.level(of: change.key)
    }

    /// One name with two values, e.g. after merging two branches: neither may win silently. Says where in full, because
    /// several vault directories may hold the same relative path.
    func requireNoConflict(with keys: [String]) throws {
        if let key = keys.first(where: { configs[$0] != nil }) {
            throw KeyOtterError("「\(DisplayText.plain(key))」既在 \(RiskPolicy.fileName) 的 configs 里，又在加密的保险库里，已停止操作，请删掉其中一个：\(DisplayText.plain(directory + "/" + path))")
        }
    }

    /// On a case-insensitive volume, `Web/dev.yaml` and `web/dev.yaml` would become one file later on.
    func requireUsualSpelling() throws {
        let known = Set(policy.configs.keys).union(policy.files.keys).union(policy.keys.keys).union(policy.meta.keys)
        if let other = known.first(where: { $0 != path && $0.lowercased() == path.lowercased() }) {
            throw KeyOtterError("已经有只差大小写的保险库 \(DisplayText.plain(other))，请使用同一种写法")
        }
    }

    public func requireConfigurable(_ what: String = "危险等级") throws {
        guard isConfigurable else {
            throw KeyOtterError("\(what)只能用于已绑定密钥库里的文件，请先绑定它所在的目录（keyotter config --bind-vault <密钥库> --vault-dir <目录>）：\(DisplayText.plain(path))")
        }
    }

    /// The variables that `change` lowers, or nil when there are none. Empty when only variables added to the file
    /// later would be affected. `keys` are the encrypted ones: nothing is given away by storing a new one as `config`.
    public func lowered(by change: RiskChange, keys: [String]) -> [String]? {
        if change.level == .config { return change.key.flatMap { keys.contains($0) ? [$0] : nil } }
        var after = self
        after.policy.apply(change, to: path)
        let drops = { (key: String?) in after.level(of: key) < level(of: key) }
        let added = [change.key].compactMap { $0 }.filter { !keys.contains($0) }
        let lowered = (keys + added).filter(drops)
        return lowered.isEmpty && !drops(nil) ? nil : lowered
    }

    /// Saves `change`. Refuses to lower anything that is not in `approved`, whatever happened to the files meanwhile.
    public func apply(_ change: RiskChange, approved: [String]? = nil) throws {
        try requireConfigurable()
        let keys = try encryptedKeys()
        try RiskPolicy.update(in: directory) { policy in
            guard change.level != .config, change.key.map({ policy.configs[path]?[$0] == nil }) ?? true else { throw Self.changed }
            var current = self
            current.policy = policy
            if let lowered = current.lowered(by: change, keys: keys) {
                guard let approved, Set(lowered).isSubset(of: approved) else { throw Self.changed }
            }
            policy.apply(change, to: path)
            policy.pruneMeta(of: path, keeping: keys)
        }
    }

    // MARK: Names

    /// Saves what to call a variable, once `store` has written its value. When that fails, nothing is saved; when saving
    /// fails, `undo` takes the value back.
    public func saveMeta(_ change: MetaChange, of key: String, after store: () throws -> Void = {}, undo: () -> Void = {}) throws {
        try requireConfigurable("名称和描述")
        try update(after: { _ in try store() }, undo: undo) { policy in
            let keys = try encryptedKeys()
            guard keys.contains(key) || policy.configs[path]?[key] != nil else { throw Self.changed }
            set(change, of: key, in: &policy)
            policy.pruneMeta(of: path, keeping: keys)
        }
    }

    private func set(_ change: MetaChange, of key: String, in policy: inout RiskPolicy) {
        policy.setMeta(change.applied(to: policy.meta[path]?[key] ?? KeyMeta()), for: key, in: path)
    }

    /// Runs `store` while the settings are locked and known to be readable, then changes them.
    private func update(after store: (RiskPolicy) throws -> Void, undo: () -> Void, _ change: (inout RiskPolicy) throws -> Void) throws {
        var isStored = false
        do {
            try RiskPolicy.update(in: directory) { policy in
                try store(policy)
                isStored = true
                try change(&policy)
            }
        } catch {
            if isStored { undo() }
            throw error
        }
    }

    // MARK: config

    private static let changed = KeyOtterError("危险等级设置或保险库刚刚被修改，请重试")

    private func encryptedKeys() throws -> [String] {
        let file = directory + "/" + path
        return RiskPolicy.exists(file) ? try VaultFile(path: file).keys : []
    }

    /// Stores a variable that is `config` already, or new.
    /// - Parameter log: puts the write on record once it is sure to be allowed. When that fails, nothing is stored.
    public func saveConfig(_ key: String, _ value: String, meta: MetaChange = MetaChange(), log: () throws -> Void) throws {
        try requireConfigurable()
        try RiskPolicy.update(in: directory, { policy in
            let keys = try encryptedKeys()
            guard !keys.contains(key) else { throw Self.changed }
            policy.setConfig(value, for: key, in: path)
            set(meta, of: key, in: &policy)
            policy.pruneMeta(of: path, keeping: keys)
        }, prepare: log)
    }

    /// Turns an encrypted variable into `config`. When `remove` cannot take it out of the vault, nothing has changed.
    /// - Parameter comment: what the vault's comments say about it, which `remove` takes away.
    func moveToConfig(_ key: String, _ value: String, meta: MetaChange = MetaChange(), comment: KeyMeta?, remove: () throws -> Void) throws {
        try requireConfigurable()
        try RiskPolicy.update(in: directory, { policy in
            let keys = try encryptedKeys()
            policy.setConfig(value, for: key, in: path)
            policy.setMeta((policy.meta[path]?[key] ?? KeyMeta()).filled(from: comment), for: key, in: path)
            set(meta, of: key, in: &policy)
            policy.pruneMeta(of: path, keeping: keys)
        }, finish: remove)
    }

    /// Whether there is anything about one variable, or with nil about the file.
    func hasSettings(of key: String?) -> Bool {
        var after = policy
        after.forget(key, in: path)
        return after != policy
    }

    /// What must stay with an encrypted file that may come back: without it, the file's variables would be `standard`.
    /// In the order in which to show it. Nil stands for the file itself.
    var assetSettings: [String?] {
        (policy.files[path] == .asset ? [nil] : []) + (policy.keys[path] ?? [:]).filter { $0.value == .asset }.keys.sorted()
    }

    static let outdated = KeyOtterError("保险库或危险等级刚刚有变动，没有删除，请重新执行 keyotter rm 确认最新状态")

    /// Deletes one variable, or with nil the whole vault, along with its settings. Refuses when what goes is no longer what
    /// these levels say, because that is what the user has agreed to.
    /// - Parameters:
    ///   - keys: every variable that goes.
    ///   - log: puts the deletion on record once it is sure to be allowed. When that fails, nothing is deleted.
    ///   - delete: takes what is encrypted out of the vault. When it fails, the settings are put back.
    func remove(_ key: String?, keys: [String], log: () throws -> Void, delete: () throws -> Void) throws {
        guard isConfigurable else {
            try log()
            return try delete()
        }
        try RiskPolicy.update(in: directory, { policy in
            var current = self
            current.policy = policy
            let isAsShown = key.map { current.configs[$0] == nil && current.level(of: $0) <= level(of: $0) }
                ?? (Set(current.configs.keys) == Set(configs.keys) && keys.allSatisfy { current.level(of: $0) == level(of: $0) })
            guard isAsShown else { throw Self.outdated }
            policy.forget(key, in: path)
        }, prepare: log, finish: delete)
    }

    /// Deletes a `config` variable, or with nil the settings of a vault without a file. Refuses when something encrypted has
    /// come up meanwhile, which only the app may delete.
    /// - Parameters:
    ///   - isApproved: whether the user has agreed to lose `assetSettings`. Without that, there must be none.
    ///   - check: refuses while the encrypted file is only missing, see `VaultRepository.requireNotMissing`.
    public func removeConfig(_ key: String?, isApproved: Bool = false, check: () throws -> Void, log: () throws -> Void) throws {
        try requireConfigurable()
        try RiskPolicy.update(in: directory, { policy in
            try check()
            var current = self
            current.policy = policy
            if key == nil { guard current.assetSettings == (isApproved ? assetSettings : []) else { throw Self.outdated } }
            let left = policy.configs[path] ?? [:]
            guard try key.map({ try left[$0] != nil && !encryptedKeys().contains($0) })
                ?? (!RiskPolicy.exists(directory + "/" + path) && Set(left.keys) == Set(configs.keys)) else { throw Self.outdated }
            policy.forget(key, in: path)
        }, prepare: log)
    }

    /// Gives a `config` variable the level in `change`. Its plain value goes only after `encrypt` has stored it;
    /// `undo` takes that back when the settings cannot be saved.
    func moveFromConfig(_ change: RiskChange, meta: MetaChange = MetaChange(), encrypt: () throws -> Void, undo: () -> Void) throws {
        guard let key = change.key, change.level != .config else { throw Self.changed }
        try update(after: { policy in
            guard policy.configs[path]?[key] == configs[key] else { throw Self.changed }
            try encrypt()
        }, undo: undo) { policy in
            policy.apply(change, to: path)
            set(meta, of: key, in: &policy)
            policy.pruneMeta(of: path, keeping: try encryptedKeys())
        }
    }
}
