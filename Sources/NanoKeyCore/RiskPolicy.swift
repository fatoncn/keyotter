import Darwin
import Foundation

/// How carefully a variable is guarded, lowest first. Grants for `asset` variables are short, never reach a whole
/// host and end when the screen locks; approved `standard` reads outlive a lock.
public enum RiskLevel: String, Codable, Comparable, CaseIterable, Sendable {
    case standard, asset

    public var title: String { self == .asset ? "资产类" : "普通" }

    public static func < (left: Self, right: Self) -> Bool { left == .standard && right == .asset }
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

/// `.nanokey.json` at the top of a vault directory: the levels that differ from the default. Holds no secrets and is
/// meant to be committed with the vaults.
struct RiskPolicy: Codable, Equatable, Sendable {
    static let fileName = ".nanokey.json"
    private static let version = 1

    /// By the vault's canonical path relative to the vault directory.
    var files: [String: RiskLevel] = [:]
    var keys: [String: [String: RiskLevel]] = [:]

    private enum CodingKeys: String, CodingKey, CaseIterable { case version, files, keys }

    init() {}

    init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        guard try values.decode(Int.self, forKey: .version) == Self.version else { throw NanoKeyError("不支持的版本") }
        files = try values.decodeIfPresent([String: RiskLevel].self, forKey: .files) ?? [:]
        keys = try values.decodeIfPresent([String: [String: RiskLevel]].self, forKey: .keys) ?? [:]
    }

    func encode(to encoder: Encoder) throws {
        var values = encoder.container(keyedBy: CodingKeys.self)
        try values.encode(Self.version, forKey: .version)
        if !files.isEmpty { try values.encode(files, forKey: .files) }
        if !keys.isEmpty { try values.encode(keys, forKey: .keys) }
    }

    mutating func apply(_ change: RiskChange, to file: String) {
        guard let key = change.key else { return files[file] = change.level }
        keys[file, default: [:]][key] = change.level
        if keys[file]?.isEmpty == true { keys[file] = nil }
    }

    // MARK: File

    /// Only a missing file means "no settings". Anything unreadable is an error, because treating it as empty would
    /// silently lower every variable marked `asset`.
    static func load(from directory: String) throws -> (policy: RiskPolicy, mode: mode_t?) {
        let path = directory + "/" + fileName
        guard let file = try RegularFile(path: path, maximumSize: 1 << 20) else { return (RiskPolicy(), nil) }
        guard file.owner == geteuid(), file.mode & 0o022 == 0 else {
            throw NanoKeyError("危险等级设置必须归当前用户所有，且其他人不能写入（可执行 chmod go-w）：\(DisplayText.plain(path))")
        }
        do {
            let object = try JSONSerialization.jsonObject(with: file.data) as? [String: Any] ?? [:]
            guard Set(object.keys).isSubset(of: CodingKeys.allCases.map(\.rawValue)) else { throw NanoKeyError("有无法识别的字段") }
            let policy = try JSONDecoder().decode(RiskPolicy.self, from: file.data)
            try policy.validatePaths(in: directory)
            return (policy, file.mode)
        } catch {
            let reason = (error as? NanoKeyError).map { "（\($0.message)）" } ?? ""
            throw NanoKeyError("危险等级设置损坏，已停止操作，请修复或从 Git 还原\(reason)：\(DisplayText.plain(path))")
        }
    }

    /// A path in another spelling, e.g. typed by hand in the wrong case, would never match and its setting would be lost.
    private func validatePaths(in directory: String) throws {
        for path in Set(files.keys).union(keys.keys) {
            let isRelative = !path.isEmpty && !path.split(separator: "/", omittingEmptySubsequences: false).contains { ["", ".", ".."].contains($0) }
            guard isRelative, canonicalPath(directory + "/" + path).map({ $0 == directory + "/" + path }) ?? true else {
                throw NanoKeyError("路径与磁盘上的写法不一致：\(DisplayText.plain(path))")
            }
        }
    }

    /// The app and the CLI take turns. Locks the directory itself, so that no lock file ends up in the repository.
    static func update(in directory: String, _ change: (inout RiskPolicy) throws -> Void) throws {
        let fd = open(directory, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        guard fd >= 0 else { throw NanoKeyError.posix("打开密钥库目录") }
        defer { close(fd) }
        var attempts = 0
        while flock(fd, LOCK_EX | LOCK_NB) != 0 {
            guard errno == EWOULDBLOCK || errno == EINTR else { throw NanoKeyError.posix("锁定危险等级设置") }
            attempts += 1
            guard attempts < 100 else { throw NanoKeyError("危险等级设置正在被其他程序修改，请稍后重试") }
            usleep(20_000)
        }
        var (policy, mode) = try load(from: directory)
        let before = policy
        try change(&policy)
        guard policy != before else { return }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        // Public like the names in the vaults, and Git checks files out with this mode.
        try AtomicFile.write(encoder.encode(policy) + Data("\n".utf8), to: directory + "/" + fileName, mode: mode ?? 0o644, replacing: true)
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

    public init(_ vault: VaultFile, config: NanoKeyConfig) throws {
        // A link may be in another vault directory than the file it leads to.
        let directory = config.vault(containing: vault.requestedPath).map { canonicalPath($0.path) ?? $0.path }
        try self.init(path: vault.path, tier: vault.tier(in: directory), config: config)
    }

    /// For a vault that may not exist yet.
    public init(path: String, tier: EnvironmentTier, config: NanoKeyConfig) throws {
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
        if let key, let level = policy.keys[path]?[key] { return (level, .key) }
        if let level = policy.files[path] { return (level, .file) }
        return (defaultLevel, .standard)
    }

    public func requireConfigurable() throws {
        guard isConfigurable else {
            throw NanoKeyError("危险等级只能用于已绑定密钥库里的文件，请先绑定它所在的目录（nanokey config --vault-dir 或 --bind-vault）：\(DisplayText.plain(path))")
        }
    }

    /// The variables that `change` takes from `asset` to `standard`, or nil when it lowers nothing. Empty when only
    /// variables added to the file later would be affected.
    public func lowered(by change: RiskChange, keys: [String]) -> [String]? {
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
        let keys = try VaultFile(path: directory + "/" + path).keys
        try RiskPolicy.update(in: directory) { policy in
            var current = self
            current.policy = policy
            if let lowered = current.lowered(by: change, keys: keys) {
                guard let approved, Set(lowered).isSubset(of: approved) else { throw NanoKeyError("危险等级设置或保险库刚刚被修改，请重试") }
            }
            policy.apply(change, to: path)
        }
    }
}
