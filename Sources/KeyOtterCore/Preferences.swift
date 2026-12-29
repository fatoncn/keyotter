import Darwin
import Foundation

/// How long an approval other than a one-time one stays valid, shortest first.
public enum GrantDuration: CaseIterable, Comparable, Sendable {
    case halfHour, oneDay, sevenDays, ninetyDays, oneYear, always

    /// Preselected unless the user prefers another one. Requests it is too long for get the longest they allow.
    public static let standard = GrantDuration.sevenDays
    /// The longest a grant for `asset` variables or for writing may last.
    public static let strictLimit = GrantDuration.halfHour

    /// Nil for `always`.
    public var finiteSeconds: Int? {
        switch self {
        case .halfHour: 1800
        case .oneDay: 86400
        case .sevenDays: 604_800
        case .ninetyDays: 7_776_000
        case .oneYear: 31_536_000
        case .always: nil
        }
    }

    /// Infinite for `always`, which must not be converted to an integer.
    public var seconds: TimeInterval { finiteSeconds.map(TimeInterval.init) ?? .infinity }

    public var title: String {
        switch self {
        case .halfHour: "30 分钟"
        case .oneDay: "24 小时"
        case .sevenDays: "7 天"
        case .ninetyDays: "90 天"
        case .oneYear: "365 天"
        case .always: "始终允许"
        }
    }

    /// For the command line, the call log and `grants.json`.
    public var shortName: String {
        switch self {
        case .halfHour: "30m"
        case .oneDay: "24h"
        case .sevenDays: "7d"
        case .ninetyDays: "90d"
        case .oneYear: "365d"
        case .always: "always"
        }
    }

    public init?(shortName: String) {
        guard let match = Self.allCases.first(where: { $0.shortName == shortName }) else { return nil }
        self = match
    }

    public init?(finiteSeconds: Int) {
        guard let match = Self.allCases.first(where: { $0.finiteSeconds == finiteSeconds }) else { return nil }
        self = match
    }
}

/// The four choices for the preselected duration. `longTerm` follows `GrantLimit`.
public enum DefaultGrantDuration: CaseIterable, Equatable, Sendable {
    case halfHour, oneDay, sevenDays, longTerm

    public static let standard = DefaultGrantDuration.sevenDays

    /// Seconds saved in `config.json` for a fixed choice; nil for `longTerm`.
    public var finiteSeconds: Int? {
        switch self {
        case .halfHour: GrantDuration.halfHour.finiteSeconds
        case .oneDay: GrantDuration.oneDay.finiteSeconds
        case .sevenDays: GrantDuration.sevenDays.finiteSeconds
        case .longTerm: nil
        }
    }

    public var shortName: String {
        switch self {
        case .halfHour: "30m"
        case .oneDay: "24h"
        case .sevenDays: "7d"
        case .longTerm: "max"
        }
    }

    public var title: String {
        switch self {
        case .halfHour: "30 分钟"
        case .oneDay: "24 小时"
        case .sevenDays: "7 天"
        case .longTerm: "长期"
        }
    }

    public func title(for limit: GrantLimit) -> String {
        self == .longTerm ? "长期（\(limit.title)）" : title
    }

    public func duration(for limit: GrantLimit) -> GrantDuration {
        switch self {
        case .halfHour: .halfHour
        case .oneDay: .oneDay
        case .sevenDays: .sevenDays
        case .longTerm: limit.duration
        }
    }

    public init?(shortName: String) {
        guard let match = Self.allCases.first(where: { $0.shortName == shortName }) else { return nil }
        self = match
    }

    public init?(finiteSeconds: Int) {
        guard let match = Self.allCases.first(where: { $0.finiteSeconds == finiteSeconds }) else { return nil }
        self = match
    }
}

/// The longest that reads of `standard` variables may be approved for. Everything else ends at `GrantDuration.strictLimit`.
public enum GrantLimit: String, Codable, CaseIterable, Sendable {
    case ninetyDays = "90d", oneYear = "365d", always

    public static let standard = GrantLimit.ninetyDays

    public var duration: GrantDuration {
        switch self {
        case .ninetyDays: .ninetyDays
        case .oneYear: .oneYear
        case .always: .always
        }
    }

    public var title: String { duration.title }

    /// The longest approval for such a request.
    public func longest(for risk: RiskLevel, _ operation: VaultOperation) -> GrantDuration {
        risk < .asset && operation == .read ? duration : .strictLimit
    }
}

/// A directory of vaults and the only master key its files may be encrypted to.
public struct VaultBinding: Codable, Equatable, Sendable {
    public let name: String
    /// Canonical when it was bound.
    public let path: String
    public let key: String

    public init(name: String, path: String, key: String) {
        self.name = name
        self.path = path
        self.key = key
    }

    /// Whether an absolute path, or the directory it would be created in, lies in this directory.
    public func contains(_ path: String) -> Bool {
        Self.relativePath(of: KeyStore.canonicalAncestor(of: path), below: self.path) != nil
    }

    /// `path` relative to `directory`, "" for the directory itself, or nil when it lies elsewhere. `realpath` keeps
    /// the caller's spelling on a case-insensitive volume, so this also compares the directories themselves:
    /// `Work-Secrets/` must not pass for a place outside `work-secrets/`. `path` must be canonical, but need not exist.
    static func relativePath(of path: String, below directory: String) -> String? {
        let root = canonicalPath(directory) ?? directory
        if DisplayText.isPath(path, inside: root) { return String(path.dropFirst(root == "/" ? 1 : root.count + 1)) }
        var (target, info) = (stat(), stat())
        guard stat(root, &target) == 0 else { return nil }
        var parents = path.split(separator: "/").map(String.init)
        var below: [String] = []
        while let last = parents.popLast() {
            let candidate = "/" + (parents + [last]).joined(separator: "/")
            if stat(candidate, &info) == 0, info.st_dev == target.st_dev, info.st_ino == target.st_ino {
                return below.reversed().joined(separator: "/")
            }
            below.append(last)
        }
        return nil
    }
}

/// User preferences, kept next to the keystore. Holds no secrets.
public struct KeyOtterConfig: Codable, Equatable, Sendable {
    /// Scopes the user may have preselected. A request that does not allow the preferred one starts at a narrower one.
    public static let selectableScopes = GrantScope.allCases
    public static let standardScope = GrantScope.project

    /// Every vault directory. Use `allVaults` to read them.
    public private(set) var vaults: [VaultBinding]?
    /// The name of the vault directory to read from and run with when nothing else says which.
    /// Use `effectiveDefaultVault` to read it.
    public var defaultVault: String?
    /// The fixed duration preselected in the approval window. Use `defaultGrantDuration` for it.
    public var grantDurationSeconds: Int?
    /// Set instead of the seconds when the preference is `longTerm`.
    private var grantDurationLongTerm: Bool?
    /// Use `grantLimit` to read it.
    public var maxGrantDuration: GrantLimit?
    /// Use `preselectedScope` to read it.
    public var defaultScope: GrantScope?
    /// Use `usesQuickFillHotKey` to read it.
    public var quickFillHotKeyEnabled: Bool?
    /// Use `restoresGrantsOnLaunch` to read it.
    public var restoreGrantsOnLaunch: Bool?

    public init() {}

    /// A preference that is missing, damaged or unknown falls back to its default instead of making
    /// the whole file unreadable.
    public init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        // Unlike a preference, a lost binding could send a secret to the wrong key, so damage is an error.
        vaults = try values.decodeIfPresent([VaultBinding].self, forKey: .vaults)
        defaultVault = try? values.decode(String.self, forKey: .defaultVault)
        grantDurationSeconds = (try? values.decode(Int.self, forKey: .grantDurationSeconds))
            .flatMap(DefaultGrantDuration.init(finiteSeconds:))?.finiteSeconds
        grantDurationLongTerm = try? values.decode(Bool.self, forKey: .grantDurationLongTerm)
        maxGrantDuration = try? values.decode(GrantLimit.self, forKey: .maxGrantDuration)
        defaultScope = try? values.decode(GrantScope.self, forKey: .defaultScope)
        quickFillHotKeyEnabled = try? values.decode(Bool.self, forKey: .quickFillHotKeyEnabled)
        restoreGrantsOnLaunch = try? values.decode(Bool.self, forKey: .restoreGrantsOnLaunch)
    }

    public var usesQuickFillHotKey: Bool { quickFillHotKeyEnabled ?? true }

    /// Whether the app asks for Touch ID right after it starts, instead of when a saved grant is first used.
    public var restoresGrantsOnLaunch: Bool { restoreGrantsOnLaunch ?? true }

    /// The chosen preference; `longTerm` resolves dynamically to `grantLimit.duration`.
    public var defaultGrantDuration: DefaultGrantDuration {
        get {
            if let grantDurationSeconds {
                return grantDurationLongTerm == true ? .standard : .init(finiteSeconds: grantDurationSeconds) ?? .standard
            }
            return grantDurationLongTerm == true ? .longTerm : .standard
        }
        set { (grantDurationSeconds, grantDurationLongTerm) = (newValue.finiteSeconds, newValue == .longTerm ? true : nil) }
    }

    /// The concrete preselected duration for a `standard` read.
    public var grantDuration: GrantDuration { defaultGrantDuration.duration(for: grantLimit) }

    public var grantLimit: GrantLimit { maxGrantDuration ?? .standard }

    public var grantDurationTitle: String { defaultGrantDuration.title(for: grantLimit) }

    public var preselectedScope: GrantScope { defaultScope ?? Self.standardScope }

    // MARK: Vault directories

    /// In the order in which they were bound.
    public var allVaults: [VaultBinding] { vaults ?? [] }

    /// The chosen one, or else the first. Nil only when there is none at all.
    public var effectiveDefaultVault: VaultBinding? { allVaults.first { $0.name == defaultVault } ?? allVaults.first }

    public mutating func chooseDefaultVault(_ name: String) throws {
        let names = allVaults.map(\.name)
        guard names.contains(name) else {
            throw KeyOtterError("没有名为「\(DisplayText.plain(name))」的密钥库，可选的密钥库：\(names.isEmpty ? "无" : names.joined(separator: "、"))")
        }
        defaultVault = name
    }

    public func vault(named name: String) throws -> VaultBinding {
        if let vault = allVaults.first(where: { $0.name == name }) { return vault }
        throw KeyOtterError("没有名为「\(DisplayText.plain(name))」的密钥库，可用 keyotter status 查看已绑定的密钥库")
    }

    /// The vault directory that holds `path`, which must be canonical.
    public func vault(containing path: String) -> VaultBinding? {
        allVaults.first { VaultBinding.relativePath(of: path, below: $0.path) != nil }
    }

    /// Never changes an existing binding: its files would suddenly belong to another key.
    public mutating func bind(_ vault: VaultBinding) throws {
        if let existing = allVaults.first(where: { $0.name == vault.name }) {
            guard existing != vault else { return }
            throw KeyOtterError("密钥库「\(vault.name)」已绑定到 \(DisplayText.plain(existing.path))（主密钥 \(existing.key)），请先解除：keyotter config --unbind-vault \(vault.name)")
        }
        vaults = allVaults + [vault]
    }

    /// `<vault directory>:<relative path>` as in `keyotter list --all`, or the path itself.
    public func label(ofVault path: String) -> String {
        for vault in allVaults {
            if let relative = VaultBinding.relativePath(of: path, below: vault.path) { return vault.name + ":" + relative }
        }
        return path
    }

    public mutating func unbind(_ name: String) throws {
        _ = try vault(named: name)
        vaults?.removeAll { $0.name == name }
        if vaults?.isEmpty == true { vaults = nil }
        if !allVaults.contains(where: { $0.name == defaultVault }) { defaultVault = nil }
    }

    func validate() throws {
        let all = allVaults
        for vault in all {
            try KeyStore.validate(name: vault.name)
            try KeyStore.validate(name: vault.key)
        }
        for (index, vault) in all.enumerated() {
            for other in all[(index + 1)...] {
                guard vault.name != other.name else { throw KeyOtterError("密钥库名称重复：\(vault.name)") }
                guard VaultBinding.relativePath(of: vault.path, below: other.path) == nil,
                      VaultBinding.relativePath(of: other.path, below: vault.path) == nil
                else { throw KeyOtterError("密钥库「\(vault.name)」和「\(other.name)」的目录相同或互相包含，每个密钥库要有独立的目录") }
            }
        }
        if let grantDurationSeconds, DefaultGrantDuration(finiteSeconds: grantDurationSeconds) == nil {
            throw KeyOtterError("默认预选时长只能是 \(DefaultGrantDuration.allCases.map(\.title).joined(separator: "、"))")
        }
    }
}
