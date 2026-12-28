import Foundation

/// One variable in one vault of a bound directory. Names only; nothing is decrypted to learn it.
public struct VaultKeyEntry: Equatable, Hashable, Sendable {
    public let vaultRelativePath: String
    /// Canonical.
    public let fullPath: String
    public let keyName: String
    public let tier: EnvironmentTier
    public let risk: RiskLevel
    /// The bound directory that `vaultRelativePath` starts from.
    public let vaultName: String
    /// What people call it, and what it is for.
    public let displayName: String?
    public let description: String?

    public init(
        vaultRelativePath: String, fullPath: String, keyName: String, tier: EnvironmentTier, risk: RiskLevel = .standard,
        vaultName: String = KeyStore.defaultName, displayName: String? = nil, description: String? = nil
    ) {
        self.displayName = displayName
        self.description = description
        self.vaultName = vaultName
        self.vaultRelativePath = vaultRelativePath
        self.fullPath = fullPath
        self.keyName = keyName
        self.tier = tier
        self.risk = risk
    }
}

/// A variable that was filled in before. Never holds its value.
public struct RecentKeyRecord: Codable, Equatable, Sendable {
    public static let maximumCount = 5
    /// Relative to the default vault directory, or canonical when the vault lies elsewhere, so that equal
    /// paths in two vault directories stay apart.
    public let vaultPath: String
    public let key: String
    public let usedAt: Date
}

/// Every variable name in the bound vault directories. Building it needs neither the master key nor Touch ID.
public struct VaultIndex: Sendable {
    /// The default directory in canonical form; nil when none is set.
    public let directory: String?
    /// The names of all bound directories.
    public let vaultNames: [String]
    public let entries: [VaultKeyEntry]
    private let searchable: [(key: String, name: String, path: String, description: String)]

    /// Whether an entry has to say which directory it is from.
    public var showsVaultNames: Bool { vaultNames.contains { $0 != KeyStore.defaultName } }

    public init(directory: String?, entries: [VaultKeyEntry], vaultNames: [String]? = nil) {
        self.directory = directory
        self.entries = entries
        let vaultNames = vaultNames ?? (directory == nil ? [] : [KeyStore.defaultName])
        self.vaultNames = vaultNames
        let showsVaultNames = vaultNames.contains { $0 != KeyStore.defaultName }
        searchable = entries.map {
            (
                Self.folded($0.keyName), Self.folded($0.displayName ?? ""),
                Self.folded((showsVaultNames ? $0.vaultName + "/" : "") + $0.vaultRelativePath), Self.folded($0.description ?? "")
            )
        }
    }

    /// Files that are not readable SOPS vaults are left out, and so are directories that are gone, e.g. on a
    /// disk that is not connected. Throws when no directory is left, or when risk settings are damaged or
    /// contradict a vault.
    public static func build(from store: KeyStore) throws -> VaultIndex {
        let config = try store.loadConfig()
        let bindings = config.allVaults
        let lists = bindings.map { binding in Result { try store.listVaults(in: binding) } }
        if let first = lists.first, !lists.contains(where: { (try? $0.get()) != nil }) { _ = try first.get() }
        var entries: [VaultKeyEntry] = []
        for (binding, list) in zip(bindings, lists) {
            guard let paths = try? list.get() else { continue }
            let directory = canonicalPath(binding.path) ?? binding.path
            let policy = try RiskPolicy.load(from: directory).policy
            for relative in paths {
                guard let vault = try? VaultFile(path: binding.path + "/" + relative) else { continue }
                let risk = FileRisk(path: vault.path, tier: vault.tier(in: directory), directory: directory, policy: policy)
                try risk.requireNoConflict(with: vault.keys)
                entries += (vault.keys + risk.configs.keys.sorted()).map {
                    let meta = risk.meta(of: $0, in: vault)
                    return VaultKeyEntry(
                        vaultRelativePath: relative, fullPath: vault.path, keyName: $0, tier: vault.tier, risk: risk.level(of: $0),
                        vaultName: binding.name, displayName: meta.name, description: meta.description
                    )
                }
            }
            for relative in policy.configVaults(missingIn: directory) {
                entries += (policy.configs[relative] ?? [:]).keys.sorted().map {
                    let meta = policy.meta[relative]?[$0]
                    return VaultKeyEntry(
                        vaultRelativePath: relative, fullPath: directory + "/" + relative, keyName: $0,
                        tier: EnvironmentTier(vaultPath: relative), risk: .config, vaultName: binding.name,
                        displayName: meta?.name, description: meta?.description
                    )
                }
            }
        }
        let directory = config.defaultVaultDir.map { canonicalPath($0) ?? $0 }
        return VaultIndex(directory: directory, entries: entries, vaultNames: bindings.map(\.name))
    }

    /// The recorded variables that still exist, in the order of the records.
    public func recent(_ records: [RecentKeyRecord]) -> [VaultKeyEntry] {
        var result: [VaultKeyEntry] = []
        for record in records {
            let path = record.vaultPath.hasPrefix("/") ? record.vaultPath : (directory ?? "") + "/" + record.vaultPath
            // Links inside the directory give one vault several names, so the recorded one goes first.
            guard let entry = entries.first(where: {
                          $0.vaultName == KeyStore.defaultName && $0.vaultRelativePath == record.vaultPath && $0.keyName == record.key
                      })
                      ?? entries.first(where: { $0.fullPath == path && $0.keyName == record.key }),
                  !result.contains(entry) else { continue }
            result.append(entry)
        }
        return Array(result.prefix(RecentKeyRecord.maximumCount))
    }

    // MARK: Search

    /// Every word of the query has to match the variable, what people call it, its description or its vault. Best matches first; equal ones keep
    /// the order of `entries`.
    public func search(_ query: String, limit: Int = 50) -> [VaultKeyEntry] {
        let words = Self.folded(query).split(whereSeparator: \.isWhitespace).map(String.init)
        guard !words.isEmpty else { return [] }
        var matches: [(offset: Int, score: Int)] = []
        for (offset, candidate) in searchable.enumerated() {
            let scores = words.compactMap { Self.score($0, in: candidate) }
            if scores.count == words.count { matches.append((offset, scores.reduce(0, +))) }
        }
        matches.sort { ($1.score, $0.offset) < ($0.score, $1.offset) }
        return matches.prefix(limit).map { entries[$0.offset] }
    }

    private static func score(_ word: String, in entry: (key: String, name: String, path: String, description: String)) -> Int? {
        if entry.key.hasPrefix(word) || entry.name.hasPrefix(word) { return 4 }
        if entry.key.contains(word) || entry.name.contains(word) { return 3 }
        if entry.path.contains(word) || entry.description.contains(word) { return 2 }
        // Not in the descriptions: most words can be picked out of a long sentence.
        return [entry.key, entry.name, entry.path].contains { isSubsequence(word, of: $0) } ? 1 : nil
    }

    private static func isSubsequence(_ word: String, of text: String) -> Bool {
        var rest = Substring(word)
        for character in text where character == rest.first { rest.removeFirst() }
        return rest.isEmpty
    }

    private static func folded(_ text: String) -> String {
        text.folding(options: [.caseInsensitive, .diacriticInsensitive, .widthInsensitive], locale: nil)
    }
}
