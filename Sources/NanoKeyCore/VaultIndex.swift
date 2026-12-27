import Foundation

/// One variable in one vault of the default directory. Names only; nothing is decrypted to learn it.
public struct VaultKeyEntry: Equatable, Hashable, Sendable {
    public let vaultRelativePath: String
    /// Canonical.
    public let fullPath: String
    public let keyName: String
    public let tier: EnvironmentTier

    public init(vaultRelativePath: String, fullPath: String, keyName: String, tier: EnvironmentTier) {
        self.vaultRelativePath = vaultRelativePath
        self.fullPath = fullPath
        self.keyName = keyName
        self.tier = tier
    }
}

/// A variable that was filled in before. Never holds its value.
public struct RecentKeyRecord: Codable, Equatable, Sendable {
    public static let maximumCount = 5
    /// Relative to the default vault directory, or canonical when the vault lies elsewhere.
    public let vaultPath: String
    public let key: String
    public let usedAt: Date
}

/// Every variable name in the default vault directory. Building it needs neither the master key nor Touch ID.
public struct VaultIndex: Sendable {
    /// Canonical; nil when no default directory is set.
    public let directory: String?
    public let entries: [VaultKeyEntry]
    private let searchable: [(key: String, path: String)]

    public init(directory: String?, entries: [VaultKeyEntry]) {
        self.directory = directory
        self.entries = entries
        searchable = entries.map { (Self.folded($0.keyName), Self.folded($0.vaultRelativePath)) }
    }

    /// Files that are not readable SOPS vaults are left out. Throws when the default directory is gone.
    public static func build(from store: KeyStore) throws -> VaultIndex {
        // Without a default, `listVaults` would list the app's working directory.
        guard let configured = try store.loadConfig().defaultVaultDir else { return VaultIndex(directory: nil, entries: []) }
        let vaults = try store.listVaults()
        guard let root = canonicalPath(configured) else { throw NanoKeyError("默认保险库目录不存在：\(configured)") }
        let entries = vaults.flatMap { relative -> [VaultKeyEntry] in
            guard let vault = try? VaultFile(path: root + "/" + relative) else { return [] }
            return vault.keys.map {
                VaultKeyEntry(vaultRelativePath: relative, fullPath: vault.path, keyName: $0, tier: vault.tier)
            }
        }
        return VaultIndex(directory: root, entries: entries)
    }

    /// The recorded variables that still exist, in the order of the records.
    public func recent(_ records: [RecentKeyRecord]) -> [VaultKeyEntry] {
        var result: [VaultKeyEntry] = []
        for record in records {
            let path = record.vaultPath.hasPrefix("/") ? record.vaultPath : (directory ?? "") + "/" + record.vaultPath
            // Links inside the directory give one vault several names, so the recorded one goes first.
            guard let entry = entries.first(where: { $0.vaultRelativePath == record.vaultPath && $0.keyName == record.key })
                      ?? entries.first(where: { $0.fullPath == path && $0.keyName == record.key }),
                  !result.contains(entry) else { continue }
            result.append(entry)
        }
        return Array(result.prefix(RecentKeyRecord.maximumCount))
    }

    // MARK: Search

    /// Every word of the query has to match the variable or its vault. Best matches first; equal ones keep
    /// the order of `entries`.
    public func search(_ query: String, limit: Int = 50) -> [VaultKeyEntry] {
        let words = Self.folded(query).split(whereSeparator: \.isWhitespace).map(String.init)
        guard !words.isEmpty else { return [] }
        var matches: [(offset: Int, score: Int)] = []
        for (offset, candidate) in searchable.enumerated() {
            let scores = words.compactMap { Self.score($0, key: candidate.key, path: candidate.path) }
            if scores.count == words.count { matches.append((offset, scores.reduce(0, +))) }
        }
        matches.sort { ($1.score, $0.offset) < ($0.score, $1.offset) }
        return matches.prefix(limit).map { entries[$0.offset] }
    }

    private static func score(_ word: String, key: String, path: String) -> Int? {
        if key.hasPrefix(word) { return 4 }
        if key.contains(word) { return 3 }
        if path.contains(word) { return 2 }
        return isSubsequence(word, of: key) || isSubsequence(word, of: path) ? 1 : nil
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
