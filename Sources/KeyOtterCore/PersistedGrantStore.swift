import CryptoKit
import Darwin
import Foundation

/// One variable of an approved `standard` read, as kept in `grants.json`. Holds no secret: neither a value nor a key.
/// Nothing in it counts until its signature has been checked with the unsealed master key.
struct GrantRecord: Codable, Equatable, Sendable {
    /// Shared by the variables of one grant, and the id of that grant while it is in memory.
    let grantID: String
    let recordID: String
    let uid: UInt32
    /// Digest of the sealed master key of this Mac.
    let seal: Data
    let keyName: String
    let recipient: String
    /// The bound directory the vault was in, if any.
    let vaultName: String?
    let vaultRoot: String?
    let vaultPath: String
    let vaultDigest: Data
    let key: String
    /// `project` or `host`.
    let scope: GrantScope
    /// The code requirement for the host.
    let host: Data
    /// Only for `project`.
    let directory: String?
    /// Seconds since 1970.
    let issued: Int64
    /// By duration: for the approved one, and for each lower limit the user could set later, when no master key is at
    /// hand to sign anything. Lowering the limit deletes the longer ones.
    var signatures: [String: Data] = [:]
    /// When it was issued on the clock that the wall clock's changes do not touch. Not saved.
    var approvedAt: TimeInterval = 0
    /// Only for `host`: the launch agent that the grant is for, instead of everything that `host` runs. Versions before 1.4.0 ignore
    /// the field, but its signature does not fit a record without it.
    var launchAgent: LaunchAgentBinding?

    private enum CodingKeys: String, CodingKey {
        case grantID, recordID, uid, seal, keyName, recipient, vaultName, vaultRoot, vaultPath, vaultDigest, key, scope, host, directory, issued, signatures, launchAgent
    }

    /// The longest one that is left.
    var duration: GrantDuration { signatures.keys.compactMap(GrantDuration.init(shortName:)).max() ?? .strictLimit }

    /// How long it still lasts, by whichever clock says less. Infinite for `always`.
    func remaining(now: TimeInterval, wall: TimeInterval) -> TimeInterval {
        min(approvedAt + duration.seconds - now, TimeInterval(issued) + duration.seconds - wall)
    }

    func target(owner: ProcessIdentity) -> GrantTarget {
        if let launchAgent { return .launchAgent(owner: owner, binding: launchAgent) }
        return directory.map { .project(owner: owner, directory: $0) } ?? .host(owner)
    }

    /// Whether both belong to one grant.
    func isSameGrant(as other: GrantRecord) -> Bool {
        (keyName, vaultPath, vaultName) == (other.keyName, other.vaultPath, other.vaultName) && (vaultDigest, host) == (other.vaultDigest, other.host)
            && (scope, directory, launchAgent) == (other.scope, other.directory, other.launchAgent)
    }

    func isBound(in config: KeyOtterConfig) -> Bool {
        let vault = config.vault(containing: vaultPath)
        return vault?.name == vaultName && vault?.path == vaultRoot
    }

    fileprivate var isValid: Bool {
        !grantID.isEmpty && !recordID.isEmpty && uid == geteuid() && seal.count == 32 && vaultDigest.count == 32 && vaultPath.hasPrefix("/")
            && (vaultName == nil) == (vaultRoot == nil) && !key.isEmpty && HostSignature.compiled(host) != nil && (0...(1 << 40)).contains(issued)
            && (scope == .project ? directory?.hasPrefix("/") == true : scope == .host && directory == nil)
            && (launchAgent == nil || (scope == .host && launchAgent?.isValid == true))
            && !signatures.isEmpty && signatures.allSatisfy { GrantDuration(shortName: $0.key) != nil && $0.value.count == 32 }
    }

    /// What is signed: every field in a fixed order, each with its length, so that no two records share an encoding.
    fileprivate func payload(lasting duration: GrantDuration) -> Data {
        var data = Data()
        func add(_ bytes: Data) {
            withUnsafeBytes(of: UInt32(bytes.count).bigEndian) { data.append(contentsOf: $0) }
            data.append(bytes)
        }
        func add(_ text: String) { add(Data(text.utf8)) }
        func add(_ number: Int64) { add(withUnsafeBytes(of: number.bigEndian) { Data($0) }) }
        func add(optional text: String?) {
            data.append(text == nil ? 0 : 1)
            if let text { add(text) }
        }
        // Records of launch agents are signed as another version. The others must stay as they are, or every grant given before ends.
        add(Int64(launchAgent == nil ? 1 : 2))
        for text in [grantID, recordID] { add(text) }
        add(Int64(uid))
        add(seal)
        for text in [keyName, recipient] { add(text) }
        add(optional: vaultName)
        add(optional: vaultRoot)
        add(vaultPath)
        add(vaultDigest)
        for text in [VaultOperation.read.rawValue, RiskLevel.standard.rawValue, key, scope.rawValue] { add(text) }
        add(host)
        add(optional: directory)
        add(issued)
        add(duration.shortName)
        data.append(duration.finiteSeconds == nil ? 0 : 1)
        if let seconds = duration.finiteSeconds { add(issued + Int64(seconds)) }
        if let launchAgent {
            for text in [launchAgent.domain, launchAgent.label, launchAgent.plistPath] { add(text) }
            add(launchAgent.plistDigest)
            add(Int64(launchAgent.targets.count))
            for target in launchAgent.targets {
                for text in [target.declaredPath, target.resolvedPath] { add(text) }
                add(target.sha256)
            }
        }
        return data
    }
}

extension SealedKey {
    /// Of all fields, each with its length. Another Mac has another one, even for the same master key.
    var digest: Data {
        var hash = SHA256()
        for field in [Data(recipient.utf8), seKeyRepresentation, ephemeralPublicKey, sealedMasterKey] {
            withUnsafeBytes(of: UInt32(field.count).bigEndian) { hash.update(bufferPointer: $0) }
            hash.update(data: field)
        }
        return Data(hash.finalize())
    }
}

/// Signs and checks records with a key derived from a master key. Lives only as long as one call that has the master key
/// unsealed; CryptoKit zeroes the derived key when it goes.
struct GrantAuthenticator {
    private let key: SymmetricKey

    init(_ secret: SecretBuffer, _ sealed: SealedKey) throws {
        key = try secret.withBytes {
            HKDF<SHA256>.deriveKey(
                inputKeyMaterial: SymmetricKey(data: $0), salt: sealed.digest, info: Data("KeyOtter local read grants HMAC v1".utf8), outputByteCount: 32
            )
        }
    }

    func sign(_ record: inout GrantRecord, lasting duration: GrantDuration) {
        for duration in Set([duration] + GrantLimit.allCases.map(\.duration).filter { $0 < duration }) {
            record.signatures[duration.shortName] = Data(HMAC<SHA256>.authenticationCode(for: record.payload(lasting: duration), using: key))
        }
    }

    func isAuthentic(_ record: GrantRecord) -> Bool {
        !record.signatures.isEmpty && record.signatures.allSatisfy { name, code in
            GrantDuration(shortName: name).map { HMAC<SHA256>.isValidAuthenticationCode(code, authenticating: record.payload(lasting: $0), using: key) } ?? false
        }
    }
}

/// Everything that belongs in `grants.json`, whether its values are in memory or not. While the app runs, this is the
/// truth and the file only follows. Not thread-safe; `AgentService` serialises access.
struct PersistedGrants {
    static let maximumCount = 2000
    private(set) var records: [GrantRecord] = []
    /// Changes whenever the file has to.
    private(set) var revision = 0

    /// - Parameter revision: not 0 when the file is known to hold something else.
    init(_ records: [GrantRecord] = [], revision: Int = 0) { (self.records, self.revision) = (records, revision) }

    /// Approving a variable again never shortens it. Records of other contents of the vault are useless from now on.
    mutating func add(_ added: [GrantRecord]) {
        guard !added.isEmpty else { return }
        revision += 1
        for record in added {
            records.removeAll { $0.vaultPath == record.vaultPath && $0.vaultDigest != record.vaultDigest }
            if let index = records.firstIndex(where: { $0.key == record.key && $0.isSameGrant(as: record) }) {
                let old = records[index]
                if old.seal == record.seal, old.approvedAt + old.duration.seconds > record.approvedAt + record.duration.seconds { continue }
                records.remove(at: index)
            }
            records.append(record)
        }
        records.removeFirst(max(0, records.count - Self.maximumCount))
    }

    @discardableResult
    mutating func remove(where isRemoved: (GrantRecord) -> Bool) -> Bool {
        let count = records.count
        records.removeAll(where: isRemoved)
        if records.count < count { revision += 1 }
        return records.count < count
    }

    /// Leaves each record what it would have got under this limit when it was approved.
    @discardableResult
    mutating func tighten(to limit: GrantDuration) -> Bool {
        var isChanged = false
        for index in records.indices where records[index].duration > limit {
            records[index].signatures = records[index].signatures.filter { GrantDuration(shortName: $0.key).map { $0 <= limit } ?? false }
            isChanged = true
        }
        if isChanged { revision += 1 }
        return remove { $0.signatures.isEmpty } || isChanged
    }

    @discardableResult
    mutating func removeExpired(now: TimeInterval, wall: TimeInterval) -> Bool { remove { $0.remaining(now: now, wall: wall) <= 0 } }

    @discardableResult
    mutating func removeOutdated(vaultPath: String, vaultDigest: Data, level: (String) -> RiskLevel) -> Bool {
        remove { $0.vaultPath == vaultPath && ($0.vaultDigest != vaultDigest || level($0.key) > .standard) }
    }
}

/// `grants.json`. The app reads it once, when it starts, and only writes it afterwards.
struct GrantFile {
    private struct Contents: Codable {
        var version = 1
        var records: [GrantRecord]
    }

    private static let maximumSize = 16 << 20
    let store: KeyStore

    /// Throws for a file that KeyOtter cannot have written like this. Still says nothing about who wrote the records.
    func load() throws -> [GrantRecord] {
        guard try store.exists(store.directory) else { return [] }
        let fd = open(store.grantsPath, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        if fd < 0, errno == ENOENT { return [] }
        guard fd >= 0 else { throw KeyOtterError.posix("打开授权状态文件") }
        let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        var info = stat()
        guard fstat(fd, &info) == 0, AuditLog.isPrivate(info) else {
            throw KeyOtterError("授权状态文件必须是归当前用户所有、权限 0600、没有硬链接的普通文件")
        }
        guard info.st_size <= Self.maximumSize, let data = try file.read(upToCount: Self.maximumSize),
              let contents = try? JSONDecoder().decode(Contents.self, from: data), contents.version == 1,
              contents.records.count <= PersistedGrants.maximumCount, contents.records.allSatisfy(\.isValid),
              Set(contents.records.map(\.recordID)).count == contents.records.count
        else { throw KeyOtterError("授权状态文件内容损坏") }
        return contents.records
    }

    func save(_ records: [GrantRecord]) throws {
        guard !records.isEmpty else { return try delete() }
        try store.prepareDirectory()
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        try AtomicFile.write(encoder.encode(Contents(records: records)), to: store.grantsPath, mode: 0o600, replacing: true)
    }

    func delete() throws {
        guard unlink(store.grantsPath) == 0 || errno == ENOENT else { throw KeyOtterError.posix("删除授权状态文件") }
    }
}

/// For the CLI, and only while the app is not running: otherwise the app has the last word. Each returns false, without having
/// done anything, when the app runs after all, and throws when that cannot be told.
extension KeyStore {
    /// The app takes the lock before it listens and reads the file, so it cannot start while `body` runs.
    private func whileAppIsOff(_ body: () throws -> Void) throws -> Bool {
        try withGrantsLock {
            guard try !UnixSocket.isListening(socketPath) else { return false }
            try body()
            return true
        }
    }

    public func deleteSavedGrants() throws -> Bool { try whileAppIsOff { try GrantFile(store: self).delete() } }

    /// Applies the limit and the bindings to what the app will find when it starts, and drops what is over by then.
    /// - Parameter wall: seconds since 1970, by default those once it is this one's turn.
    public func applyConfigToSavedGrants(wall: TimeInterval? = nil) throws -> Bool {
        try whileAppIsOff {
            let file = GrantFile(store: self)
            guard let records = try? file.load() else { return try file.delete() }
            let config = try loadConfig()
            var grants = PersistedGrants(records)
            grants.tighten(to: config.grantLimit.duration)
            grants.remove { !$0.isBound(in: config) }
            // `approvedAt` is 0 for all of them, so only the wall clock counts.
            grants.removeExpired(now: 0, wall: wall ?? Date().timeIntervalSince1970)
            if grants.revision > 0 { try file.save(grants.records) }
        }
    }
}
