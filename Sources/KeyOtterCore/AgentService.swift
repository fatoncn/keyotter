import Darwin
import Foundation
import os

/// The agent behind `KeyOtter.app`: answers CLI requests, asks for approval, and holds an unlocked
/// master key only while a grant that uses it is active. Approved `standard` reads do not: they keep
/// their own values, which is why they can outlive a screen lock.
public final class AgentService: @unchecked Sendable {
    public let approvals: ApprovalQueue
    /// Called off the main thread whenever `status` may have changed.
    public var onChange: (@Sendable () -> Void)?
    /// Called on every lock, whoever asked for it, on the thread that asked.
    public var onLock: (@Sendable () -> Void)?

    private let store: KeyStore
    private let sealer: KeySealer
    private let sops: SopsAdapter
    private let trust: @Sendable (Peer) -> Bool
    private let approvalTimeout: TimeInterval
    private let readChain: @Sendable (pid_t) -> [ProcessNode]
    private let now: () -> TimeInterval
    private let wallNow: () -> TimeInterval
    private let broker = SopsKeyBroker()
    private let writeLock = NSLock()
    private let gitSync: VaultGitSync
    private let applicationNames: ApplicationNames
    private let launchAgents: LaunchAgentInspector

    private let lock = NSLock()
    private var policy: SessionPolicyStore
    /// What `grants.json` holds, or will as soon as `saveGrants` has run.
    private var persisted = PersistedGrants()
    /// Held while the file is written. Always taken in this order: `saveLock`, the lock file of `withGrantsLock`, `lock`.
    /// Nothing else is waited for in between, and neither of the first two is ever taken with `lock` held.
    private let saveLock = NSLock()
    private var savedRevision = 0
    /// Set with `saveLock` held once `grants.json` belongs to the CLI and the next start.
    private var hasHandedOver = false
    /// The master keys seen last, by name, to notice when that changes.
    private var knownKeys: [String: String] = [:]
    /// By the name of the master key.
    private var unlockedKeys: [String: SecretBuffer] = [:]
    private var inFlight: [ObjectIdentifier: SecretBuffer] = [:]
    private var lockGeneration = 0
    /// The master keys, by name, that were unsealed to restore saved grants since the last lock.
    private var unsealedKeysInGeneration: Set<String> = []
    /// More than one when a quick fill and an approval ask at the same time.
    private var pendingUnseals: [ObjectIdentifier: UnsealCancellation] = [:]
    private var server: SocketServer?
    private var expiryTimer: DispatchSourceTimer?

    /// - Parameter trust: whether a connecting process is the genuine `keyotter` CLI. Without this check the
    ///   command line shown to the user would only be a claim made by whoever connected.
    public convenience init(
        store: KeyStore, sealer: KeySealer, sops: SopsAdapter, trust: @escaping @Sendable (Peer) -> Bool,
        applicationNames: ApplicationNames = ApplicationNames { _ in nil }
    ) {
        self.init(
            store: store, sealer: sealer, sops: sops, trust: trust, approvalTimeout: 600, now: monotonicNow,
            readChain: { ProcessInspector.chain(from: $0) }, applicationNames: applicationNames
        )
    }

    init(
        store: KeyStore, sealer: KeySealer, sops: SopsAdapter, trust: @escaping @Sendable (Peer) -> Bool,
        approvalTimeout: TimeInterval, now: @escaping () -> TimeInterval,
        wallNow: @escaping () -> TimeInterval = { Date().timeIntervalSince1970 },
        readChain: @escaping @Sendable (pid_t) -> [ProcessNode], gitSync: VaultGitSync = VaultGitSync(),
        applicationNames: ApplicationNames = ApplicationNames { _ in nil }, launchAgents: LaunchAgentInspector = LaunchAgentInspector()
    ) {
        self.store = store
        self.sealer = sealer
        self.sops = sops
        self.trust = trust
        self.approvalTimeout = approvalTimeout
        self.readChain = readChain
        self.now = now
        self.wallNow = wallNow
        self.gitSync = gitSync
        self.applicationNames = applicationNames
        self.launchAgents = launchAgents
        policy = SessionPolicyStore(now: now)
        approvals = ApprovalQueue(now: now)
    }

    public func start() throws {
        try store.prepareDirectory()
        gitSync.onChange = { [weak self] in self?.onChange?() }
        // From one moment to the next, for the CLI: before, it changes the file and this waits; afterwards it finds the socket
        // and waits for an answer, which it gets once the file has been read.
        let (server, loadError) = try store.withGrantsLock { (try SocketServer(path: store.socketPath), loadGrants()) }
        self.server = server
        if let loadError { appRecord(.integrity).fail(loadError) }
        server.start { [weak self] in self?.serve($0) }
        let timer = DispatchSource.makeTimerSource(queue: .global())
        timer.schedule(deadline: .now() + 15, repeating: 15)
        timer.setEventHandler { [weak self] in self?.refresh() }
        timer.resume()
        expiryTimer = timer
        // After the socket is there: until then the CLI changes the preferences without telling anyone.
        revalidateGrants()
        refreshSync()
    }

    public func stop() {
        expiryTimer?.cancel()
        // `grants.json` stays for the next start. Once the socket is gone the CLI may change it, so nothing is written any more.
        saveLock.withLock {
            hasHandedOver = true
            guard let server else { return }
            do {
                let error = try store.withGrantsLock {
                    defer { server.stop() }
                    return writeGrants().error
                }
                if let error { Self.logger.error("save failed: \(error.localizedDescription, privacy: .public)") }
            } catch {
                Self.logger.error("handover failed: \(error.localizedDescription, privacy: .public)")
                server.stop()
            }
        }
        lockDown { policy, _ in policy.removeAll() }
    }

    // MARK: State

    /// Everything in memory that `status` shows, as it was at one moment.
    private struct Snapshot {
        let now: TimeInterval
        let wall: TimeInterval
        let active: [SessionGrant]
        /// What was approved before a restart and has not been used since.
        let dormant: [GrantRecord]
        /// The names of the master keys in memory.
        let unlocked: Set<String>
    }

    private typealias Programs = [Data: (identifier: String, name: String?)]

    public var status: AgentStatus {
        let (keys, syncs, snapshot) = (masterKeys(), gitSync.statuses(config), snapshot())
        // Looking for applications may take a while, so `lock` is not held any more.
        let programs = programs(of: Set(snapshot.active.compactMap(\.requirement)).union(snapshot.dormant.map(\.host)))
        var names = SavedKeyNames(config: config)
        return AgentStatus(
            state: keys.isEmpty ? .uninitialized : (snapshot.unlocked.isEmpty ? .locked : .unlocked),
            keys: keys.map { .init(name: $0.name, recipient: $0.recipient, isUnlocked: snapshot.unlocked.contains($0.name)) },
            grants: activeGrants(snapshot, programs, &names) + dormantGrants(snapshot, programs, &names), syncs: syncs
        )
    }

    private func snapshot() -> Snapshot {
        lock.withLock {
            let (now, wall, active) = (now(), wallNow(), policy.active)
            let dormant = dormantRecords(besides: active, now: now, wall: wall)
            return Snapshot(now: now, wall: wall, active: active, dormant: dormant, unlocked: Set(unlockedKeys.keys))
        }
    }

    /// Those with an identifier, by their code requirement.
    private func programs(of requirements: Set<Data>) -> Programs {
        var programs: Programs = [:]
        for requirement in requirements {
            guard let identifier = HostSignature.identifier(of: requirement) else { continue }
            programs[requirement] = (identifier, applicationNames.name(of: identifier))
        }
        return programs
    }

    private func activeGrants(_ snapshot: Snapshot, _ programs: Programs, _ names: inout SavedKeyNames) -> [AgentStatus.Grant] {
        snapshot.active.map {
            let owner = $0.target.owner
            let isGone = $0.requirement != nil && ProcessInspector.identity(of: owner.pid)?.0 != owner
            return AgentStatus.Grant(
                id: $0.id, scope: $0.target.scope, label: $0.label, ownerPID: isGone ? 0 : owner.pid,
                keyName: $0.keyName, vaultName: $0.vaultName, vaultPath: $0.vaultPath, operation: $0.operation, keys: $0.allowedKeys.sorted(),
                secondsLeft: Self.wholeSeconds($0.expiresAt - snapshot.now), hasMixedExpiries: $0.hasMixedExpiries, risk: $0.risk,
                isUnlimited: $0.expiresAt == .infinity ? true : nil, programIdentifier: $0.target.task == nil ? $0.requirement.flatMap { programs[$0]?.identifier } : nil,
                isLaunchAgent: $0.target.task == nil ? nil : true, keyNames: names.names(of: $0.allowedKeys, inVault: $0.vaultPath)
            )
        }
    }

    /// Named after the program's signature, because nothing in the file has been checked yet.
    private func dormantGrants(_ snapshot: Snapshot, _ programs: Programs, _ names: inout SavedKeyNames) -> [AgentStatus.Grant] {
        Dictionary(grouping: snapshot.dormant, by: \.grantID).sorted { $0.key < $1.key }.map { id, records in
            let (first, left) = (records[0], Set(records.map { $0.remaining(now: snapshot.now, wall: snapshot.wall).rounded() }))
            return AgentStatus.Grant(
                id: id, scope: first.scope, label: Self.label(of: first, program: programs[first.host]?.name),
                ownerPID: 0, keyName: first.keyName, vaultName: first.vaultName, vaultPath: first.vaultPath, operation: .read, keys: records.map(\.key).sorted(),
                secondsLeft: Self.wholeSeconds(left.max() ?? 0), hasMixedExpiries: left.count > 1, isUnlimited: left.contains(.infinity) ? true : nil, isDormant: true,
                programIdentifier: first.launchAgent == nil ? programs[first.host]?.identifier : nil, isLaunchAgent: first.launchAgent == nil ? nil : true,
                keyNames: names.names(of: records.map(\.key), inVault: first.vaultPath)
            )
        }
    }

    /// The saved variables that are still approved but not in memory. Call with `lock` held.
    private func dormantRecords(besides active: [SessionGrant], now: TimeInterval, wall: TimeInterval) -> [GrantRecord] {
        let inMemory = Dictionary(active.map { ($0.id, $0.allowedKeys) }) { $0.union($1) }
        return persisted.records.filter { $0.remaining(now: now, wall: wall) > 0 && inMemory[$0.grantID]?.contains($0.key) != true }
    }

    /// For a grant whose program is not at hand.
    /// - Parameter program: what the application calls itself, if it was found.
    private static func label(of record: GrantRecord, program: String?) -> String {
        if let task = record.launchAgent { return task.title }
        let program = program ?? HostSignature.name(of: record.host)
        return record.directory.map { "项目 \(DisplayText.plain(($0 as NSString).lastPathComponent))（\(program)）" } ?? "整个 \(program)"
    }

    /// 0 for a grant without an end, which no integer can express.
    private static func wholeSeconds(_ time: TimeInterval) -> Int { time.isFinite ? max(0, Int(time)) : 0 }

    /// Read afresh every time, because the CLI may change it. An unreadable file means defaults.
    public var config: KeyOtterConfig { (try? store.loadConfig()) ?? KeyOtterConfig() }

    /// - Returns: false when the change is saved and in force, but `grants.json` still holds more than it allows.
    @discardableResult
    public func updateConfig(_ change: (inout KeyOtterConfig) throws -> Void) throws -> Bool {
        let isSaved = applyPreferences(try store.updateConfig(change))
        onChange?()
        return isSaved
    }

    /// - Returns: the recovery code of the new master key, to be shown once.
    public func createVault(name: String, directory: String) throws -> SecretBuffer {
        let secret = try store.createVault(name: name, directory: directory, sealer: sealer, sops: sops).secret
        onChange?()
        return secret
    }

    /// Binds a directory that exists to the master key with this recovery code.
    public func attachVault(with secret: SecretBuffer, name: String, directory: String) throws {
        try store.attachVault(secret: secret, name: name, directory: directory, sealer: sealer, sops: sops)
        onChange?()
    }

    public var auditLog: AuditLog { store.auditLog }

    /// For what the person at the app does. The caller is the app itself.
    private func appRecord(_ action: AuditAction) -> AuditRecord {
        AuditRecord(.app, action, chain: readChain(getpid()), log: store.auditLog)
    }

    /// Drops every grant, saved ones included, and every master key, withdraws a pending Touch ID prompt, cancels waiting requests and
    /// stops decryptions in progress.
    @discardableResult
    public func lockNow() -> Revocation {
        let isSaved = lockDown { policy, persisted in
            policy.removeAll()
            persisted.remove { _ in true }
        }.isSaved
        let record = appRecord(.lock)
        if isSaved { record.save() } else { record.fail(unsavedError) }
        return isSaved ? .done : .notSaved
    }

    /// What came of taking back grants.
    public enum Revocation: Sendable {
        case done, notFound
        /// Gone from memory, but `grants.json` could be neither updated nor deleted. Every later change tries again.
        case notSaved
    }

    private var unsavedError: KeyOtterError {
        KeyOtterError("内存中授权已收回，但磁盘记录未能更新/删除（\(DisplayText.plain(store.grantsPath))），重启后可能恢复。请检查数据目录权限并重试，或执行 keyotter revoke --all")
    }

    /// For a locked or sleeping screen and a switch to another user: like `lockNow()`, but approved `standard` reads
    /// stay valid. They need no master key, so every one of those is wiped all the same.
    public func lockForScreenSleep() {
        // One lock of the screen arrives as several events. Only the one that took something away is worth a line.
        guard lockDown({ policy, _ in policy.removeForScreenLock() }).isChanged else { return }
        let record = appRecord(.lock)
        record.event.target = "screen_lock"
        record.save()
    }

    /// - Returns: whether there was a grant or a master key to drop, and whether `grants.json` is up to date.
    @discardableResult
    private func lockDown(_ removeGrants: (inout SessionPolicyStore, inout PersistedGrants) -> Void) -> (isChanged: Bool, isSaved: Bool) {
        let (unseals, isChanged) = lock.withLock {
            lockGeneration += 1
            unsealedKeysInGeneration.removeAll()
            let (grants, hadKeys) = (policy.active.count, !unlockedKeys.isEmpty)
            removeGrants(&policy, &persisted)
            inFlight.values.forEach { $0.wipe() }
            unlockedKeys.values.forEach { $0.wipe() }
            unlockedKeys.removeAll()
            return (Array(pendingUnseals.values), hadKeys || policy.active.count < grants)
        }
        unseals.forEach { $0.cancel() }
        broker.invalidateAll()
        approvals.cancelAll()
        // Before the file, which may have to wait for the CLI.
        onLock?()
        let isSaved = saveGrants()
        onChange?()
        return (isChanged, isSaved)
    }

    /// Revokes one grant, or all of them when `id` is nil.
    @discardableResult
    public func revoke(id: String?) -> Revocation { revoke(id: id, appRecord(.revoke)).result }

    private func revoke(id: String?, _ record: AuditRecord) -> (result: Revocation, error: KeyOtterError?) {
        let config = config
        let found = lock.withLock {
            defer { wipeIfIdle() }
            let saved = persisted.records.filter { $0.grantID == id }
            let grant = policy.active.first { $0.id == id }
            if let path = grant?.vaultPath ?? saved.first?.vaultPath {
                record.event.vault = config.label(ofVault: path)
                // Some of its variables may be in memory and others not restored yet.
                record.event.keys = Set(saved.map(\.key)).union(grant?.allowedKeys ?? []).sorted()
                (record.event.risk, record.event.scope) = (grant?.risk ?? .standard, grant?.target.scope ?? saved.first?.scope)
            }
            guard let id else {
                policy.removeAll()
                persisted.remove { _ in true }
                return true
            }
            let wasSaved = persisted.remove { $0.grantID == id }
            return policy.revoke(id: id) || wasSaved
        }
        let isSaved = saveGrants()
        onChange?()
        let error = !found ? KeyOtterError("没有这条授权：\(id ?? "")") : isSaved ? nil : unsavedError
        if let error { record.fail(error) } else { record.save() }
        return (!found ? .notFound : isSaved ? .done : .notSaved, error)
    }

    /// Runs periodically: drops grants that expired or whose process is gone, and notices a master key created by the CLI.
    func refresh(isAlive: (ProcessIdentity) -> Bool = { ProcessInspector.identity(of: $0.pid)?.0 == $0 }) {
        _ = masterKeys()
        if let config = try? store.loadConfig() { applyPreferences(config) }
        let isChanged = lock.withLock {
            let hasExpired = policy.removeExpired()
            let hasExited = policy.removeExited(isAlive: isAlive)
            return wipeIfIdle() || hasExpired || hasExited
        }
        saveGrants()
        if isChanged { onChange?() }
    }

    // MARK: Saved grants

    /// - Returns: why the file was deleted instead, for the call log, which is not to be waited for in here.
    private func loadGrants() -> Error? {
        do {
            let (records, now, wall) = (try GrantFile(store: store).load(), now(), wallNow())
            let loaded = records.map { record in
                var record = record
                record.approvedAt = now - max(0, wall - TimeInterval(record.issued))
                return record
            }
            lock.withLock { persisted = PersistedGrants(loaded) }
            return nil
        } catch {
            // A file that is still there counts as not saved, so that nobody is told it is gone and every later save tries again.
            if (try? GrantFile(store: store).delete()) == nil { lock.withLock { persisted = PersistedGrants(revision: savedRevision + 1) } }
            return error
        }
    }

    private static let logger = Logger(subsystem: "com.fatoncn.keyotter", category: "grants")

    /// Writes `grants.json` if something changed. Never with `lock` held.
    /// - Returns: false when the file may still hold something that is no longer approved. The next call tries again.
    @discardableResult
    private func saveGrants() -> Bool {
        saveLock.withLock {
            guard lock.withLock({ persisted.revision }) != savedRevision else { return true }
            guard !hasHandedOver else { return false }
            do {
                let (isSaved, error) = try store.withGrantsLock(writeGrants)
                if let error { Self.logger.error("save failed: \(error.localizedDescription, privacy: .public)") }
                return isSaved
            } catch {
                Self.logger.error("lock failed: \(error.localizedDescription, privacy: .public)")
                return false
            }
        }
    }

    /// Call with `saveLock` and the lock file held.
    /// - Returns: also what went wrong, to be logged without the lock file, even if deleting the file made up for it.
    private func writeGrants() -> (isSaved: Bool, error: Error?) {
        let (records, revision) = lock.withLock { (persisted.records, persisted.revision) }
        guard revision != savedRevision else { return (true, nil) }
        let file = GrantFile(store: store)
        var failure: Error?
        do { try file.save(records) } catch {
            failure = error
            // Asking again after a restart is better than allowing what was revoked.
            guard (try? file.delete()) != nil else { return (false, error) }
        }
        savedRevision = revision
        return (true, failure)
    }

    /// Applies the limit and the bindings to every grant there is, and drops what has expired.
    /// - Returns: whether `grants.json` is up to date.
    @discardableResult
    private func applyPreferences(_ config: KeyOtterConfig) -> Bool {
        let isChanged = lock.withLock {
            let limit = config.grantLimit.duration
            let changes = [
                policy.tighten(to: limit.seconds), policy.removeRebound(config), persisted.tighten(to: limit),
                persisted.remove { !$0.isBound(in: config) }, persisted.removeExpired(now: now(), wall: wallNow())
            ]
            return wipeIfIdle() || changes.contains(true)
        }
        let isSaved = saveGrants()
        if isChanged { onChange?() }
        return isSaved
    }

    /// Compares every grant with the preferences, the master keys and the vaults as they are now: the CLI changes some of
    /// them by itself. A vault that cannot be read right now may be on a volume that is not mounted yet.
    /// - Returns: whether the preferences were applied and `grants.json` is up to date.
    @discardableResult
    private func revalidateGrants() -> Bool {
        guard let config = try? store.loadConfig() else { return false }
        applyPreferences(config)
        if let keys = try? store.loadKeys() {
            let seals = Dictionary(uniqueKeysWithValues: keys.map { ($0.name, $0.sealed.digest) })
            lock.withLock { _ = persisted.remove { seals[$0.keyName] != $0.seal } }
        }
        let paths = lock.withLock { Set(policy.active.map(\.vaultPath) + persisted.records.map(\.vaultPath)) }
        for path in paths where (try? VaultFile(path: path)) != nil { dropOutdatedGrants(for: path, config: config) }
        return saveGrants()
    }

    /// Wipes each master key that no grant needs any more. Call with `lock` held.
    @discardableResult
    private func wipeIfIdle() -> Bool {
        let needed = Set(policy.active.filter { !$0.outlivesScreenLock }.map(\.keyName))
        let idle = unlockedKeys.filter { !needed.contains($0.key) }
        for (name, secret) in idle {
            secret.wipe()
            unlockedKeys[name] = nil
        }
        return !idle.isEmpty
    }

    /// Read afresh every time, because the CLI adds keys without telling the agent.
    private func masterKeys() -> [MasterKey] {
        let keys = (try? store.loadKeys(skippingUnreadable: true)) ?? []
        let found = Dictionary(uniqueKeysWithValues: keys.map { ($0.name, $0.recipient) })
        let isNew = lock.withLock {
            defer { knownKeys = found }
            return found != knownKeys
        }
        if isNew { onChange?() }
        return keys
    }

    // MARK: Git

    /// Looks at the repositories of the vault directories again, in the background.
    public func refreshSync() {
        DispatchQueue.global(qos: .utility).async { [weak self] in
            guard let self else { return }
            gitSync.refresh(config)
        }
    }

    /// Commits and pushes what failed before. Returns at once. What deletes something stays until `push(_:)`.
    public func retrySync(vaultName: String) { gitSync.retry(vaultName, config) }

    /// Puts on record that the person at the app wants a vault directory pushed. Without that, nothing happens.
    private func requireSyncRecord(_ vaultName: String) throws -> AuditRecord {
        let record = appRecord(.sync)
        record.event.vault = vaultName
        try record.require()
        return record
    }

    /// What to show the person at the app before pushing a vault directory. Nil when nothing needs to be confirmed. Runs git.
    /// Throws when the log cannot be written, before earlier writes are committed.
    public func pushToConfirm(vaultName: String) throws -> PendingPush? {
        _ = try requireSyncRecord(vaultName)
        guard let vault = try? config.vault(named: vaultName), let pending = try? gitSync.pending(vault) else { return nil }
        return pending.push != nil && pending.deletions.needsConfirmation ? pending : nil
    }

    /// Pushes what the person at the app has confirmed.
    public func push(_ confirmed: PendingPush) throws {
        let vault = try config.vault(named: confirmed.vaultName)
        let record = try requireSyncRecord(vault.name)
        do { _ = try gitSync.push(confirmed, of: vault, isConfirmed: true) } catch {
            record.fail(error)
            throw error
        }
    }

    /// Goes along with one write: whether it may push, and what came of that.
    private final class PushIntent {
        let isAllowed: Bool
        private(set) var notice: String?
        init(_ isAllowed: Bool) { self.isAllowed = isAllowed }

        func record(_ change: VaultChange, _ config: KeyOtterConfig, _ gitSync: VaultGitSync) {
            notice = gitSync.record(change, config, pushes: isAllowed)
        }

        var response: AgentResponse { notice.map(AgentResponse.notice) ?? .done }
    }

    // MARK: Requests

    private func serve(_ fd: Int32) {
        guard let peer = try? Peer(socket: fd), peer.euid == geteuid() else { return }
        guard trust(peer) else {
            try? Frame.send(AgentResponse.failure("拒绝连接：调用方不是配套版本的 keyotter"), to: fd)
            return
        }
        guard var request = try? Frame.receive(AgentRequest.self, from: fd) else { return }
        var push = PushIntent(true)
        if case .noPush(let write) = request, write.isWrite { (request, push) = (write, PushIntent(false)) }
        if case .sopsKey(let nonce) = request {
            guard let key = try? broker.key(nonce: nonce, helper: peer) else { return }
            defer { key.wipe() }
            try? key.withBytes { try Frame.send($0, to: fd) }
            return
        }
        let action: AuditAction
        switch request {
        case .status, .sopsKey:
            // The CLI also asks this to announce that it changed something.
            let areGrantsSaved = revalidateGrants()
            gitSync.refresh(config)
            var status = status
            status.areGrantsSaved = areGrantsSaved
            try? Frame.send(AgentResponse.status(status), to: fd)
            return
        case .sync(let change):
            push.record(change, config, gitSync)
            try? Frame.send(push.response, to: fd)
            return
        case .noPush: return
        case .run: action = .read
        case .set: action = .write
        case .risk: action = .risk
        case .remove: action = .remove
        case .push: action = .sync
        case .revoke: action = .revoke
        case .lock: action = .lock
        }
        let record = AuditRecord(.agent, action, chain: readChain(peer.pid), log: store.auditLog)
        do {
            try Frame.send(try respond(to: request, push, from: peer, on: fd, record), to: fd)
        } catch {
            // Also when the answer could not be delivered, as a second line.
            if action != .revoke { record.fail(error) }
            try? Frame.send(AgentResponse.failure(error.localizedDescription), to: fd)
        }
    }

    private func respond(
        to request: AgentRequest, _ push: PushIntent, from peer: Peer, on fd: Int32, _ record: AuditRecord
    ) throws -> AgentResponse {
        switch request {
        case .status, .sopsKey, .sync, .noPush: throw KeyOtterError("内部请求")
        case .lock:
            lockDown { policy, _ in policy.removeForScreenLock() }
            record.save()
        case .revoke(let id): if let error = revoke(id: id, record).error { throw error }
        case .run(let files, let only, let executable, let pristine, let hints):
            return .environment(try run(
                files, only: only, executable: executable, pristine: pristine, hints: hints, peer: peer, fd: fd, record
            ))
        case .set(let file, let key, let value, let meta, let risk, let hints):
            try set(file, key: key, value: value, meta: meta ?? MetaChange(), risk: risk, hints: hints, push, peer: peer, fd: fd, record)
        case .risk(let file, let change, let hints):
            try setRisk(of: file, change, hints: hints, push, peer: peer, fd: fd, record)
        case .remove(let file, let key, let hints):
            try remove(key, from: file, hints: hints, push, peer: peer, fd: fd, record)
        case .push(let vault, let allowsDeletions, let hints):
            return .pushed(try self.push(vault, allowsDeletions: allowsDeletions, hints: hints, peer: peer, fd: fd, record))
        }
        return push.response
    }

    private func run(
        _ files: [String], only: [String]?, executable: ResolvedExecutable, pristine: Bool, hints: RequestHints,
        peer: Peer, fd: Int32, _ record: AuditRecord
    ) throws -> [String: String] {
        record.event.vault = files.joined(separator: ", ")
        record.event.target = (executable.launchPath as NSString).lastPathComponent
        let config = try store.loadConfig()
        let selection = try VaultSelection(files: files, only: only, config: config)
        selection.describe(in: &record.event, config: config)
        let chain = try callerChain(peer)
        guard let command = CommandSplit(Array(chain[0].argv.dropFirst())).command, let typed = command.first, !typed.isEmpty
        else { throw KeyOtterError("缺少要执行的命令") }
        let path = executable.launchPath
        guard path.hasPrefix("/"), !path.unicodeScalars.contains(where: { $0.properties.generalCategory == .control }),
              executable.isCurrent
        else { throw KeyOtterError("要执行的不是有效的可执行文件") }

        // Only what is encrypted needs a key and an approval.
        let encrypted = selection.encrypted
        let vaults = encrypted.map(\.file)
        let choices = try vaults.map { try store.key(toOpen: $0, config: config) }
        guard let key = choices.first?.key else {
            try record.requireConfigAccess()
            return selection.values()
        }
        if let other = choices.first(where: { $0.key.name != key.name }) {
            throw KeyOtterError("一次 run 只能使用一把主密钥，这些保险库分属「\(key.name)」和「\(other.key.name)」，请按密钥库分开执行")
        }
        let risk = encrypted.flatMap { $0.keys.map($0.levels.level) }.max() ?? .standard
        let summaries = zip(encrypted, choices).map { vault, choice in
            Self.summary(of: vault.file, vault.keys, vault.levels, in: choice.vault)
        }
        let request = ApprovalRequest(
            operation: .read, vaults: summaries, tier: vaults.map(\.tier).max() ?? .general, risk: risk,
            command: [path] + Array(command.dropFirst()),
            typedName: typed == path ? nil : typed,
            resolvedTarget: executable.realTarget == path ? nil : executable.realTarget, pristine: pristine,
            chain: chain, origin: launchOrigin(of: chain, peer), hints: hints, bindings: config.allVaults, keyName: key.name, recipient: key.recipient,
            grantDuration: config.grantDuration, grantLimit: config.grantLimit, defaultScope: config.preselectedScope
        )
        if selection.hasConfigs { try record.verify() }
        let decrypt = { [sops, broker] (secret: SecretBuffer, wanted: [String: Set<String>]) throws -> VaultValues in
            var result: VaultValues = [:]
            for vault in vaults {
                let values = try sops.decrypt(vault, secret: secret, broker: broker).filter { wanted[vault.path]?.contains($0.key) == true }
                guard !values.values.contains(where: { $0.contains("\0") }) else { throw VaultSelection.unusable }
                result[vault.path] = values
            }
            return result
        }
        let values = try withApproval(request, of: vaults, sealed: key.sealed, peer: peer, fd: fd, record, needsLog: selection.hasConfigs, restoring: decrypt) {
            try decrypt($0, Dictionary(uniqueKeysWithValues: encrypted.map { ($0.file.path, Set($0.keys)) }))
        }
        // A restored grant is on record already.
        if !selection.hasConfigs, record.event.auth != .restored { record.save() }
        return selection.values(decrypted: values)
    }

    private func set(
        _ file: String, key: String, value: String, meta: MetaChange, risk: RiskLevel?, hints: RequestHints, _ push: PushIntent, peer: Peer, fd: Int32,
        _ record: AuditRecord
    ) throws {
        record.event.vault = file
        try SopsAdapter.validate(key: key, value: value)
        record.event.keys = [key]
        let config = try store.loadConfig()
        let known = try Vault(path: file, config: config, isNew: true)
        let (path, levels, isConfig) = (known.path, known.levels, known.configs[key] != nil)
        record.event.vault = config.label(ofVault: path)
        record.event.risk = risk ?? levels.level(of: key)
        if risk != nil { try levels.requireConfigurable() }
        try known.requireName(of: key, with: meta)
        let chain = try callerChain(peer)
        let storesPlainText = record.event.risk == .config
        if storesPlainText, known.file?.keys.contains(key) != true {
            try levels.saveConfig(key, value, meta: meta, log: record.requireConfigAccess)
            return push.record(VaultChange(.set, vault: path, key: key, touchesFile: false, touchesSettings: true), config, gitSync)
        }
        guard let vault = known.file else { throw KeyOtterError("找不到保险库：\(file)") }
        let (masterKey, binding) = try store.key(toOpen: vault, config: config)
        let change = risk.map { RiskChange(key: key, level: $0) }
        if storesPlainText || (isConfig && change != nil) { try gitSync.requireMovable(path, config) }
        let lowered = change.flatMap { levels.lowered(by: $0, keys: vault.keys) }
        let shownRisk = max(levels.level(of: key), risk ?? .standard, .standard)
        let request = ApprovalRequest(
            operation: .write, vaults: [Self.summary(of: vault, [key], levels, in: binding, meta: meta, risk: shownRisk)], tier: vault.tier,
            risk: shownRisk, lowersRisk: lowered != nil, storesPlainText: storesPlainText, command: chain[0].argv, chain: chain, origin: launchOrigin(of: chain, peer), hints: hints, bindings: config.allVaults,
            keyName: masterKey.name, recipient: masterKey.recipient,
            grantDuration: config.grantDuration, grantLimit: config.grantLimit, defaultScope: config.preselectedScope
        )
        // A step that fails after the value is stored does not take it back.
        var isStored = false
        defer {
            if isStored {
                let touchesSettings = storesPlainText || isConfig || risk != nil || !meta.isEmpty
                push.record(VaultChange(.set, vault: path, key: key, touchesFile: true, touchesSettings: touchesSettings), config, gitSync)
            }
        }
        _ = try withApproval(request, of: [vault], sealed: masterKey.sealed, peer: peer, fd: fd, record) { secret in
            if storesPlainText {
                try moveToConfig(key, meta, in: path, levels, masterKey, secret, config) { _ in value }
                isStored = true
                return [:]
            }
            if isConfig, let change {
                try moveFromConfig(change, value, meta, in: path, levels, masterKey, secret, config)
                isStored = true
                return [:]
            }
            // The value is never stored under a lower level than the user chose, even if one of the two steps fails.
            if let change, lowered == nil { try levels.apply(change) }
            try writeLock.withLock {
                let current = try reload(path, config, masterKey)
                guard current.levels.configs[key] == nil else { throw KeyOtterError("「\(key)」在等待确认期间被改成了配置，请重试") }
                let store = { [sops, broker] in try sops.update(current.file, key: key, value: value, secret: secret, broker: broker) }
                // Outside every vault directory there is no place for a name.
                guard levels.isConfigurable, !meta.isEmpty else { return try store() }
                try levels.saveMeta(meta, of: key, after: store) { Self.restore(current.file) }
            }
            isStored = true
            dropOutdatedGrants(for: path, config: config)
            if let change, let lowered { try levels.apply(change, approved: lowered) }
            return [:]
        }
        record.save()
    }

    /// What the approval window shows of one vault.
    /// - Parameters:
    ///   - meta: what the caller wants to call the variables from now on.
    ///   - risk: the level they will have, when that is not the current one.
    private static func summary(
        of vault: VaultFile, _ keys: [String], _ levels: FileRisk, in binding: VaultBinding?, meta: MetaChange = MetaChange(), risk: RiskLevel? = nil
    ) -> VaultSummary {
        let shown = keys.map { ($0, meta.applied(to: levels.meta(of: $0, in: vault))) }.filter { !$0.1.isEmpty }
        return VaultSummary(
            path: vault.path, keys: keys, vaultName: binding?.name, meta: Dictionary(uniqueKeysWithValues: shown),
            assetKeys: Set(keys.filter { (risk ?? levels.level(of: $0)) == .asset })
        )
    }

    private static func restore(_ vault: VaultFile) {
        try? AtomicFile.write(vault.data, to: vault.path, mode: vault.mode, replacing: true)
    }

    /// Reads a vault again under the write lock: another write may have finished while this one was waiting.
    private func reload(_ path: String, _ config: KeyOtterConfig, _ masterKey: MasterKey) throws -> (file: VaultFile, levels: FileRisk) {
        let vault = try Vault(path: path, config: config)
        guard let file = vault.file else { throw KeyOtterError("找不到保险库：\(path)") }
        guard file.recipients.contains(masterKey.recipient) else { throw KeyOtterError("保险库在等待确认期间换了收件人，请重试") }
        return (file, vault.levels)
    }

    /// Stores an encrypted variable in plain text, then deletes it from the vault.
    private func moveToConfig(
        _ key: String, _ meta: MetaChange = MetaChange(), in path: String, _ levels: FileRisk, _ masterKey: MasterKey, _ secret: SecretBuffer,
        _ config: KeyOtterConfig, value: (VaultFile) throws -> String
    ) throws {
        try writeLock.withLock {
            // Again: the rules may have changed while the user was asked.
            try gitSync.requireMovable(path, config)
            let current = try reload(path, config, masterKey).file
            let value = try value(current)
            try SopsAdapter.validate(key: key, value: value)
            try levels.moveToConfig(key, value, meta: meta, comment: current.comments[key]) { try sops.remove(current, key: key, secret: secret, broker: broker) }
        }
        dropOutdatedGrants(for: path, config: config)
    }

    /// Encrypts a `config` variable into its vault, then deletes the plain value.
    private func moveFromConfig(
        _ change: RiskChange, _ value: String, _ meta: MetaChange = MetaChange(), in path: String, _ levels: FileRisk, _ masterKey: MasterKey,
        _ secret: SecretBuffer, _ config: KeyOtterConfig
    ) throws {
        guard let key = change.key else { return }
        try writeLock.withLock {
            // Again: the rules may have changed while the user was asked.
            try gitSync.requireMovable(path, config)
            let current = try reload(path, config, masterKey).file
            try levels.moveFromConfig(change, meta: meta) {
                try sops.update(current, key: key, value: value, secret: secret, broker: broker)
            } undo: { Self.restore(current) }
        }
        dropOutdatedGrants(for: path, config: config)
    }

    /// Wipes the values that a write has just replaced instead of waiting for the next read. When the vault cannot be
    /// read back, all of its grants go.
    private func dropOutdatedGrants(for path: String, config: KeyOtterConfig) {
        let vault = try? VaultFile(path: path)
        let levels = vault.flatMap { try? FileRisk($0, config: config) }
        let isChanged = lock.withLock {
            let isOutdated = if let vault { removeOutdated(path, vault.digest) { levels?.level(of: $0) ?? .asset } } else {
                [policy.removeAll(of: path), persisted.remove { $0.vaultPath == path }].contains(true)
            }
            return wipeIfIdle() || isOutdated
        }
        saveGrants()
        if isChanged { onChange?() }
    }

    /// Call with `lock` held.
    private func removeOutdated(_ path: String, _ digest: Data, level: (String) -> RiskLevel) -> Bool {
        let isOutdated = policy.removeOutdated(vaultPath: path, vaultDigest: digest, level: level)
        return persisted.removeOutdated(vaultPath: path, vaultDigest: digest, level: level) || isOutdated
    }

    private func setRisk(
        of file: String, _ change: RiskChange, hints: RequestHints, _ push: PushIntent, peer: Peer, fd: Int32, _ record: AuditRecord
    ) throws {
        record.event.vault = file
        let config = try store.loadConfig()
        let known = try Vault(path: file, config: config)
        let levels = known.levels
        record.event.vault = config.label(ofVault: known.path)
        record.event.keys = [change.key].compactMap { $0 }
        record.event.risk = levels.level(after: change)
        try levels.requireConfigurable()
        // A level that was raised behind the app's back has ended its grants for good, even if it is lowered now.
        if known.file != nil { dropOutdatedGrants(for: known.path, config: config) }
        let value = change.key.flatMap { known.configs[$0] }
        let toConfig = change.level == .config
        if toConfig {
            guard let key = change.key else { throw KeyOtterError("不能把整个文件设为配置，请指明键名") }
            guard value == nil else { return }
            guard known.keys.contains(key) else { throw KeyOtterError("保险库里没有「\(DisplayText.plain(key))」") }
        }
        if toConfig || value != nil { try gitSync.requireMovable(known.path, config) }
        let lowered = levels.lowered(by: change, keys: known.file?.keys ?? [])
        var isStored = false
        defer {
            if isStored {
                let touchesFile = toConfig || value != nil
                push.record(VaultChange(.risk, vault: known.path, key: change.key, touchesFile: touchesFile, touchesSettings: true), config, gitSync)
            }
        }
        if value == nil, lowered == nil {
            try levels.apply(change)
            isStored = true
            if known.file != nil { dropOutdatedGrants(for: known.path, config: config) }
            return record.save()
        }
        guard let vault = known.file else { throw KeyOtterError("找不到保险库：\(file)") }
        let (masterKey, binding) = try store.key(toOpen: vault, config: config)
        let chain = try callerChain(peer)
        if let value {
            // Changes the vault like any other write.
            let request = ApprovalRequest(
                operation: .write, vaults: [Self.summary(of: vault, record.event.keys, levels, in: binding, risk: levels.level(after: change))], tier: vault.tier,
                risk: levels.level(after: change), command: chain[0].argv, chain: chain, origin: launchOrigin(of: chain, peer), hints: hints, bindings: config.allVaults,
                keyName: masterKey.name, recipient: masterKey.recipient,
                grantDuration: config.grantDuration, grantLimit: config.grantLimit, defaultScope: config.preselectedScope
            )
            _ = try withApproval(request, of: [vault], sealed: masterKey.sealed, peer: peer, fd: fd, record) { secret in
                try moveFromConfig(change, value, in: vault.path, levels, masterKey, secret, config)
                isStored = true
                return [:]
            }
            return record.save()
        }
        let approved = lowered ?? []
        let shown = approved.isEmpty ? vault.keys : approved
        let request = ApprovalRequest(
            operation: .risk, vaults: [Self.summary(of: vault, shown, levels, in: binding)], tier: vault.tier,
            risk: toConfig ? shown.map(levels.level).max() : .asset, lowersRisk: true, storesPlainText: toConfig, command: chain[0].argv, chain: chain, origin: launchOrigin(of: chain, peer), hints: hints, bindings: config.allVaults,
            keyName: masterKey.name, recipient: masterKey.recipient, grantLimit: config.grantLimit
        )
        _ = try withApproval(request, of: [vault], sealed: masterKey.sealed, peer: peer, fd: fd, record) { secret in
            if toConfig, let key = change.key {
                try moveToConfig(key, in: vault.path, levels, masterKey, secret, config) {
                    try sops.decryptSingleKey($0, key: key, secret: secret, broker: broker)
                }
            } else {
                try levels.apply(change, approved: approved)
            }
            isStored = true
            return [:]
        }
        record.save()
    }

    /// Deletes a variable, or with nil the whole vault with its settings. Whatever is encrypted takes an approval of its own.
    private func remove(
        _ key: String?, from file: String, hints: RequestHints, _ push: PushIntent, peer: Peer, fd: Int32, _ record: AuditRecord
    ) throws {
        (record.event.vault, record.event.keys) = (file, [key].compactMap { $0 })
        let config = try store.loadConfig()
        var known = try Vault(path: file, config: config, isNew: true)
        // A link from elsewhere says nothing about the settings that the file it leads to has in its own vault directory.
        if !known.levels.isConfigurable, config.vault(containing: known.path) != nil { known = try Vault(path: known.path, config: config) }
        let (path, levels) = (known.path, known.levels)
        record.event.vault = config.label(ofVault: path)
        let keys = try known.keysToRemove(key)
        (record.event.keys, record.event.risk) = (keys, keys.map(levels.level).max())
        let chain = try callerChain(peer)
        let requireCaller = { if Self.isDisconnected(fd) { throw Self.abandonedError } }
        guard let vault = known.file, known.isEncrypted(key) else {
            let checkGit = { [gitSync] in try gitSync.requireNotMissing(path, config) }
            try checkGit()
            if known.takesApproval(toRemove: key) {
                try removeAssetSettings(of: known, keys, chain, config, hints: hints, peer: peer, fd: fd, record, check: checkGit)
            } else {
                try levels.removeConfig(key, check: checkGit) {
                    try record.requireConfigAccess(requireCaller)
                    try requireCaller()
                }
            }
            return push.record(VaultChange(.rm, vault: path, key: key, touchesFile: false, touchesSettings: true), config, gitSync)
        }
        let (masterKey, binding) = try store.key(toOpen: vault, config: config)
        // An empty vault would only be in the way of a new one.
        let removesFile = key == nil || vault.keys == keys
        let name = DisplayText.plain(config.label(ofVault: path))
        let fact = switch key {
        case nil: "整个文件 \(name)（\(vault.keys.count) 个加密变量" + (known.configs.isEmpty ? "" : "、\(known.configs.count) 个配置") + "）及其全部设置"
        case let key?: "\(name) 里的 \(DisplayText.plain(key))" + (removesFile ? "。它是最后一个加密变量，文件会一并删除" : "")
        }
        let request = ApprovalRequest(
            operation: .remove, vaults: [Self.summary(of: vault, keys, levels, in: binding)], tier: vault.tier,
            risk: max(record.event.risk ?? .standard, .standard), removesFile: removesFile, facts: [fact],
            command: chain[0].argv, chain: chain, origin: launchOrigin(of: chain, peer), hints: hints, bindings: config.allVaults, keyName: masterKey.name, recipient: masterKey.recipient, grantLimit: config.grantLimit
        )
        var change: VaultChange?
        defer { if let change { push.record(change, config, gitSync) } }
        _ = try withApproval(request, of: [vault], sealed: masterKey.sealed, peer: peer, fd: fd, record) { secret in
            try writeLock.withLock {
                let (current, currentLevels) = try reload(path, config, masterKey)
                // Exactly what was shown: a whole file must not have changed, and a variable must not have become the last one.
                // `levels`, which were shown as well, are compared once the settings are locked.
                let isAsShown = key.map { current.keys.contains($0) && (current.keys == [$0]) == removesFile } ?? (current.data == vault.data)
                guard isAsShown else { throw FileRisk.outdated }
                let touchesSettings = currentLevels.hasSettings(of: key)
                // Not everything below needs the key, but a lock stops all of it. The same goes for a caller that has left,
                // which may happen while this waits for the settings, for the log or for sops.
                let proceed = {
                    try secret.withBytes { _ in }
                    try requireCaller()
                }
                try levels.remove(key, keys: keys) {
                    try record.require(proceed)
                    try proceed()
                } delete: {
                    guard let key else { return try SopsAdapter.delete(current, proceed: proceed) }
                    try sops.remove(current, key: key, secret: secret, broker: broker, proceed: proceed)
                }
                change = VaultChange(.rm, vault: path, key: key, touchesFile: true, touchesSettings: touchesSettings)
            }
            dropOutdatedGrants(for: path, config: config)
            return [:]
        }
    }

    /// Forgets the settings of an encrypted file that is gone. Should it come back, from a backup or another branch, its
    /// `asset` variables would be `standard`, so this takes the same approval as lowering them.
    private func removeAssetSettings(
        of vault: Vault, _ keys: [String], _ chain: [ProcessNode], _ config: KeyOtterConfig, hints: RequestHints, peer: Peer, fd: Int32,
        _ record: AuditRecord, check: () throws -> Void
    ) throws {
        guard let binding = config.vault(containing: vault.path) else { throw KeyOtterError("找不到保险库：\(DisplayText.plain(vault.path))") }
        let masterKey = try store.key(named: binding.key)
        record.event.risk = .asset
        let marked = VaultDeletions.list(vault.levels.assetSettings.map { $0 ?? "整个文件" })
        let meta = keys.map { ($0, vault.meta(of: $0)) }.filter { !$0.1.isEmpty }
        let request = ApprovalRequest(
            operation: .remove, vaults: [VaultSummary(path: vault.path, keys: keys, vaultName: binding.name, meta: Dictionary(uniqueKeysWithValues: meta))],
            tier: EnvironmentTier(vaultPath: vault.path), risk: .asset, removesFile: true,
            facts: ["\(DisplayText.plain(config.label(ofVault: vault.path))) 的全部设置，加密文件已不在磁盘上", "一并清除资产类标记：\(marked)。文件以后恢复时，这些标记不会回来"],
            command: chain[0].argv, chain: chain, origin: launchOrigin(of: chain, peer), hints: hints, bindings: config.allVaults, keyName: masterKey.name, recipient: masterKey.recipient, grantLimit: config.grantLimit
        )
        _ = try withApproval(request, of: [], sealed: masterKey.sealed, peer: peer, fd: fd, record) { secret in
            let proceed = {
                try secret.withBytes { _ in }
                if Self.isDisconnected(fd) { throw Self.abandonedError }
            }
            try writeLock.withLock {
                try vault.levels.removeConfig(nil, isApproved: true, check: check) {
                    try record.require(proceed)
                    try proceed()
                }
            }
            return [:]
        }
    }

    /// Pushes a vault directory for `keyotter sync` and waits for it. Deletions take an approval of their own.
    /// - Returns: how many commits there were.
    private func push(_ name: String, allowsDeletions: Bool, hints: RequestHints, peer: Peer, fd: Int32, _ record: AuditRecord) throws -> Int {
        record.event.vault = name
        let config = try store.loadConfig()
        let vault = try config.vault(named: name)
        // Before anything happens: `pending` commits what failed to be committed earlier.
        try record.require()
        let pending = try gitSync.pending(vault)
        try pending.requireAllowed(deletions: allowsDeletions)
        let isConfirmed = pending.push != nil && pending.deletions.needsConfirmation
        if isConfirmed {
            let (masterKey, chain) = (try store.key(named: vault.key), try callerChain(peer))
            let request = ApprovalRequest(
                operation: .push, vaults: [VaultSummary(path: vault.path, keys: [], vaultName: name)], tier: .general, facts: pending.facts,
                command: chain[0].argv, chain: chain, origin: launchOrigin(of: chain, peer), hints: hints, bindings: config.allVaults, keyName: masterKey.name, recipient: masterKey.recipient, grantLimit: config.grantLimit
            )
            // The key itself has no part in this, so it is gone before the network comes in.
            _ = try withApproval(request, of: [], sealed: masterKey.sealed, peer: peer, fd: fd, record) { _ in [:] }
            try record.require { if Self.isDisconnected(fd) { throw Self.abandonedError } }
        }
        return try gitSync.push(pending, of: vault, isConfirmed: isConfirmed)
    }

    private func callerChain(_ peer: Peer) throws -> [ProcessNode] {
        let chain = readChain(peer.pid)
        guard !chain.isEmpty, peer.isCurrent else { throw KeyOtterError("无法核实调用方进程") }
        return chain
    }

    /// Asks launchd whose process this is, and reads the files of a launch agent. Grants for those files as they were before end here.
    private func launchOrigin(of chain: [ProcessNode], _ peer: Peer?) -> LaunchOrigin {
        let origin = launchAgents.origin(of: chain) {
            let again = readChain(chain[0].identity.pid)
            guard Self.isSame(chain, again, peer), again.count >= 2 else { return false }
            return chain[chain.count - 2].argv == again[again.count - 2].argv
        }
        switch origin {
        case .ordinary, .refused(_, job: nil): break
        case .task(_, let binding):
            let job = LaunchAgentJob(domain: binding.domain, label: binding.label)
            dropTasks(AuditRecord(.agent, .integrity, chain: chain, log: store.auditLog)) { $0.isSameJob(as: job) && $0 != binding }
        case .refused(_, let job?): dropTasks(AuditRecord(.agent, .integrity, chain: chain, log: store.auditLog)) { $0.isSameJob(as: job) }
        }
        return origin
    }

    /// Forgets the grants of launch agents whose files changed, saved ones included, and says so in the call log.
    private func dropTasks(_ record: AuditRecord, where isChanged: (LaunchAgentBinding) -> Bool) {
        let (paths, keys) = lock.withLock { () -> (Set<String>, Set<String>) in
            let grants = policy.active.filter { $0.target.task.map(isChanged) == true }
            let records = persisted.records.filter { $0.launchAgent.map(isChanged) == true }
            policy.removeTasks(where: isChanged)
            persisted.remove { $0.launchAgent.map(isChanged) == true }
            return (Set(grants.map(\.vaultPath) + records.map(\.vaultPath)), Set(grants.flatMap(\.allowedKeys) + records.map(\.key)))
        }
        guard !paths.isEmpty else { return }
        saveGrants()
        let config = config
        record.event.vault = paths.map { config.label(ofVault: $0) }.sorted().joined(separator: ", ")
        record.event.keys = keys.sorted()
        record.fail(KeyOtterError("启动任务的 plist 或目标脚本已改动，授权已作废，需要重新批准"))
        onChange?()
    }

    // MARK: Quick fill

    /// What the quick-fill panel offers. Reads names only, so it neither decrypts nor prompts.
    public func quickFillIndex() throws -> VaultIndex { try VaultIndex.build(from: store) }

    /// Changes on every lock, before the lock takes any other effect. Work that began earlier compares it to
    /// notice a lock on any thread at once, without waiting for `onLock` to reach the main queue.
    public var currentLockGeneration: Int { lock.withLock { lockGeneration } }

    public var recentKeys: [RecentKeyRecord] { store.loadRecentKeys() }

    /// - Parameter target: the name of the app that will get the value.
    public func quickFillRecord(target: String?) -> AuditRecord {
        let record = appRecord(.quickFill)
        record.event.target = target
        return record
    }

    /// Decrypts one variable for the person at the keyboard. Blocks on a Touch ID prompt of its own every time:
    /// it neither uses nor creates grants, and the master key does not outlive the call. A `config` variable needs
    /// neither, but is on record before it is returned. How the fill ends is for the caller to log.
    public func decryptKeyForQuickFill(vaultPath: String, key: String, _ record: AuditRecord? = nil) throws -> String {
        let record = record ?? quickFillRecord(target: nil)
        let generation = lock.withLock { lockGeneration }
        record.event.vault = vaultPath
        let config = try store.loadConfig()
        let known = try Vault(path: vaultPath, config: config)
        record.event.vault = config.label(ofVault: known.path)
        guard known.keys.contains(key) else { throw KeyOtterError("保险库里没有「\(DisplayText.plain(key))」") }
        (record.event.keys, record.event.risk) = ([key], known.levels.level(of: key))
        if let value = known.configs[key] {
            try SopsAdapter.validateFill(value, of: key)
            try record.requireConfigAccess()
            try? store.recordRecentKey(vaultPath: known.path, key: key)
            return value
        }
        guard let vault = known.file else { throw KeyOtterError("找不到保险库：\(vaultPath)") }
        let masterKey = try store.key(toOpen: vault, config: config).key
        // The same name often exists in several environments and vault directories.
        let label = ApprovalSummary.label(forVault: vault.path, in: config.allVaults)
        let secret = try unseal(
            masterKey.sealed, reason: "填入密钥 \(DisplayText.plain(key))（\(label.name) · 主密钥 \(masterKey.name)）",
            timeout: min(approvalTimeout, 120), generation: generation
        )
        record.event.auth = .touchID
        defer {
            secret.wipe()
            lock.withLock { inFlight[ObjectIdentifier(secret)] = nil }
        }
        // From here on `lockNow()` wipes the key, which makes the decryption fail.
        try lock.withLock {
            guard generation == lockGeneration else { throw Self.lockedError }
            inFlight[ObjectIdentifier(secret)] = secret
        }
        let value = try sops.decryptSingleKey(vault, key: key, secret: secret, broker: broker)
        guard lock.withLock({ generation == lockGeneration }) else { throw Self.lockedError }
        // Forgetting to list it next time is no reason to withhold it now.
        try? store.recordRecentKey(vaultPath: vault.path, key: key)
        return value
    }

    // MARK: Approval

    private static let lockedError = KeyOtterError("请求已取消：KeyOtter 被锁定", outcome: .locked)
    private static let abandonedError = KeyOtterError("调用方已退出", outcome: .cancelled)

    /// Decrypted values by vault path. Empty for operations that read none.
    private typealias VaultValues = [String: [String: String]]

    /// Returns what an earlier approval covers, or asks and runs `body` with the master key, which is wiped
    /// afterwards, or earlier by a lock. All of it happens before the next request in the queue gets its turn, so
    /// that one can use the grant.
    /// - Parameters:
    ///   - needsLog: writes `record` itself, and gives neither values nor a grant when that fails.
    ///   - decrypt: some variables of `vaults`, by path. Set for what a saved grant may cover.
    private func withApproval(
        _ request: ApprovalRequest, of vaults: [VaultFile], sealed: SealedKey, peer: Peer, fd: Int32, _ record: AuditRecord, needsLog: Bool = false,
        restoring decrypt: ((SecretBuffer, [String: Set<String>]) throws -> VaultValues)? = nil,
        _ body: (SecretBuffer) throws -> VaultValues
    ) throws -> VaultValues {
        let generation = lock.withLock { lockGeneration }
        let isAbandoned: @Sendable () -> Bool = { Self.isDisconnected(fd) }
        func reuse() throws -> VaultValues? {
            let values = try reuseGrants(for: request, of: vaults, peer, body)
            guard let values else { return nil }
            record.event.auth = .grant
            if needsLog { try record.require() }
            return values
        }
        return try reuse() ?? approvals.perform(
            request, timeout: approvalTimeout, isAbandoned: isAbandoned,
            shortcut: {
                if let values = try reuse() { return values }
                guard let decrypt else { return nil }
                return try restoreGrants(for: request, of: vaults, sealed, peer, generation: generation, isAbandoned: isAbandoned, record, decrypt)
            },
            authorize: { scope, duration, remaining in
                let reason = ApprovalSummary(request).authenticationReason
                // Whoever allows it at the last moment still has time for Touch ID.
                let timeout = max(remaining, min(approvalTimeout, 60))
                let secret = try unseal(sealed, reason: reason, timeout: timeout, generation: generation, isAbandoned: isAbandoned)
                defer { finish(with: secret) }
                // Touch ID may have succeeded just before the prompt was withdrawn. Nobody is left to act for.
                if isAbandoned() { throw Self.abandonedError }
                (record.event.auth, record.event.result) = (.touchID, .granted)
                (record.event.scope, record.event.duration) = (scope, scope == .once ? nil : duration.shortName)
                let target = try admit(secret, for: request, scope: scope, duration: duration, peer, generation: generation)
                let values = try body(secret)
                if needsLog { try record.require() }
                if let target {
                    let requirement = persistentRequirement(for: target, request, peer)
                    if target.task == nil || requirement != nil {
                        try addGrants(to: target, for: request, of: vaults, values, lasting: duration, secret, sealed, requirement, generation: generation)
                    }
                }
                return values
            }
        )
    }

    private func finish(with secret: SecretBuffer) {
        secret.wipe()
        lock.withLock { inFlight[ObjectIdentifier(secret)] = nil }
    }

    /// - Parameter isAbandoned: must not block. Never called again once this has returned.
    private func unseal(
        _ sealed: SealedKey, reason: String, timeout: TimeInterval, generation: Int, isAbandoned: @escaping @Sendable () -> Bool = { false }
    ) throws -> SecretBuffer {
        if isAbandoned() { throw Self.abandonedError }
        let cancellation = UnsealCancellation()
        try lock.withLock {
            guard generation == lockGeneration else { throw Self.lockedError }
            pendingUnseals[ObjectIdentifier(cancellation)] = cancellation
        }
        defer { lock.withLock { pendingUnseals[ObjectIdentifier(cancellation)] = nil } }
        let watch = CallerWatch(isAbandoned: isAbandoned, cancellation)
        defer { watch.stop() }
        let start = monotonicNow()
        do {
            return try sealer.unseal(sealed, reason: reason, timeout: timeout, cancellation: cancellation)
        } catch {
            guard lock.withLock({ generation == lockGeneration }) else { throw Self.lockedError }
            if watch.hasFired || isAbandoned() { throw Self.abandonedError }
            // Otherwise it looks as if the user had cancelled.
            throw monotonicNow() - start < timeout ? error : KeyOtterError("等待 Touch ID 确认超时，已自动取消", outcome: .timeout)
        }
    }

    /// Nil when the user has to be asked. Compares everything with how it is now: the caller, the vaults and the levels.
    private func reuseGrants(
        for request: ApprovalRequest, of vaults: [VaultFile], _ peer: Peer?, _ body: (SecretBuffer) throws -> VaultValues
    ) throws -> VaultValues? {
        guard !request.isOneTime, lock.withLock({ !policy.active.isEmpty }) else { return nil }
        let config = try store.loadConfig()
        applyPreferences(config)
        // Only a host that is not the very process a grant was given to has to prove what it is.
        let paths = Set(vaults.map(\.path))
        let requirements = lock.withLock {
            Set(policy.active.filter { paths.contains($0.vaultPath) && $0.target.owner != request.caller.host?.identity }.compactMap(\.requirement))
        }
        guard let caller = currentCaller(request, peer, requirements) else { return nil }
        let files = try currentFiles(request, vaults, config)
        let isRead = request.operation == .read
        let (values, secret, isChanged) = lock.withLock { () -> (VaultValues?, SecretBuffer?, Bool) in
            var isChanged = false
            for file in files where removeOutdated(file.path, file.digest, level: file.own.level) {
                isChanged = true
            }
            if isChanged { wipeIfIdle() }
            var (values, needsKey) = (VaultValues(), false)
            for file in files {
                guard file.isCurrent || !isRead, let covered = policy.coverage(
                    of: file.levels, for: caller, keyName: request.keyName, vaultPath: file.path, operation: request.operation,
                    vaultDigest: isRead ? file.digest : Data()
                ) else { return (nil, nil, isChanged) }
                for (key, cached) in covered {
                    let value = try? cached?.withBytes { String(decoding: $0, as: UTF8.self) }
                    needsKey = needsKey || value == nil
                    values[file.path, default: [:]][key] = value
                }
            }
            guard needsKey else { return (values, nil, isChanged) }
            guard let secret = try? unlockedKeys[request.keyName]?.copy() else { return (nil, nil, isChanged) }
            inFlight[ObjectIdentifier(secret)] = secret
            return (nil, secret, isChanged)
        }
        saveGrants()
        if isChanged { onChange?() }
        guard let secret else { return values }
        defer { finish(with: secret) }
        return try body(secret)
    }

    /// The caller as it is now: the chain may have been read minutes ago if the request was queued. Nil when it is gone.
    /// - Parameter requirements: to check the host against, which must be the same process before and after.
    private func currentCaller(_ request: ApprovalRequest, _ peer: Peer?, _ requirements: Set<Data>) -> CallerContext? {
        let client = request.chain[0].identity
        let chain = readChain(client.pid)
        guard chain.first?.identity == client, peer?.isCurrent != false else { return nil }
        var caller = CallerContext(chain: chain, home: request.home, origin: launchOrigin(of: chain, peer))
        guard let host = caller.host, !requirements.isEmpty else { return caller }
        caller.hostRequirements = requirements.filter { HostSignature.isSatisfied($0, by: host) }
        return caller.hostRequirements.isEmpty || Self.isSame(chain, readChain(client.pid), peer) ? caller : nil
    }

    /// Whether two looks at a caller saw the same processes, programs and working directory, and none of it can have been
    /// another process than the one that is connected.
    static func isSame(_ first: [ProcessNode], _ second: [ProcessNode], _ peer: Peer?) -> Bool {
        peer?.isCurrent != false && first.count == second.count && first.first?.cwd == second.first?.cwd
            && zip(first, second).allSatisfy { ($0.identity, $0.ppid, $0.path) == ($1.identity, $1.ppid, $1.path) }
    }

    private typealias CurrentFile = (file: VaultFile, path: String, digest: Data, isCurrent: Bool, own: FileRisk, levels: [String: RiskLevel])

    /// The vaults of a request as they are now, with the levels that a grant has to be good for.
    private func currentFiles(_ request: ApprovalRequest, _ vaults: [VaultFile], _ config: KeyOtterConfig) throws -> [CurrentFile] {
        try zip(vaults, request.vaults).map { vault, summary in
            let current = try VaultFile(path: vault.path)
            // The requested name may be a link that counts as production, which says nothing about the vault's other grants.
            let (requested, own) = (try FileRisk(vault, config: config), try FileRisk(current, config: config))
            // `set --risk asset` asks for more than the current level, and a grant for less must not cover that.
            let least = request.operation == .write ? request.risk : .standard
            let levels = Dictionary(uniqueKeysWithValues: summary.keys.map { ($0, max(requested.level(of: $0), least)) })
            return (current, vault.path, current.digest, current.digest == vault.digest, own, levels)
        }
    }

    // MARK: Restoring saved grants

    /// No process has this identity, so that the host's signature decides who may use a saved grant.
    private static let nobody = ProcessIdentity(pid: 0, startSec: 0, startUsec: 0)

    /// The saved grants that this caller may use for the vaults of its request, or nil unless they cover all of it.
    /// - Returns: also which of them it takes. The others would spare the next request another Touch ID.
    private func usableRecords(
        for request: ApprovalRequest, of vaults: [VaultFile], _ sealed: SealedKey, _ peer: Peer?
    ) throws -> (records: [GrantRecord], needed: Set<String>, caller: CallerContext)? {
        let paths = Set(vaults.map(\.path))
        let hosts = lock.withLock { Set(persisted.records.filter { paths.contains($0.vaultPath) }.map(\.host)) }
        guard !hosts.isEmpty else { return nil }
        let config = try store.loadConfig()
        applyPreferences(config)
        guard let caller = currentCaller(request, peer, hosts), caller.task != nil || !caller.hostRequirements.isEmpty else { return nil }
        let (files, seal) = (try currentFiles(request, vaults, config), sealed.digest)
        for file in files {
            guard file.isCurrent, try store.key(toOpen: file.file, config: config).key == MasterKey(name: request.keyName, sealed: sealed) else { return nil }
        }
        let result = lock.withLock { () -> ([GrantRecord], Set<String>)? in
            let (now, wall) = (now(), wallNow())
            var (records, needed) = ([GrantRecord](), Set<String>())
            for file in files {
                _ = removeOutdated(file.path, file.digest, level: file.own.level)
                let usable = persisted.records.filter {
                    $0.vaultPath == file.path && $0.keyName == request.keyName && $0.recipient == sealed.recipient && $0.seal == seal
                        && TimeInterval($0.issued) <= wall && $0.remaining(now: now, wall: wall) > 0
                        && caller.isCovered(by: $0.target(owner: Self.nobody), requirement: $0.host)
                }
                for (key, level) in file.levels {
                    let covering = usable.filter { $0.key == key }
                    guard level <= .standard, let record = covering.max(by: { $0.remaining(now: now, wall: wall) < $1.remaining(now: now, wall: wall) })
                    else { return nil }
                    needed.insert(record.recordID)
                }
                records += usable
            }
            return (records, needed)
        }
        saveGrants()
        return result.map { ($0.0, $0.1, caller) }
    }

    /// Brings back what was approved before the app was restarted: one Touch ID, no approval window. Nil when the user has to be
    /// asked as if nothing had been saved. A refused or abandoned Touch ID is an error instead, and changes nothing.
    private func restoreGrants(
        for request: ApprovalRequest, of vaults: [VaultFile], _ sealed: SealedKey, _ peer: Peer?, generation: Int, isAbandoned: @escaping @Sendable () -> Bool,
        _ record: AuditRecord, _ decrypt: (SecretBuffer, [String: Set<String>]) throws -> VaultValues
    ) throws -> VaultValues? {
        guard request.operation == .read, request.risk < .asset, let found = try usableRecords(for: request, of: vaults, sealed, peer) else { return nil }
        record.event.auth = .restored
        // Spares the user a Touch ID for something that could not be put on record.
        try record.verify()
        let summary = ApprovalSummary(request)
        let names = request.vaults.map { summary.label(for: $0).name }.joined(separator: "、")
        let paths = Set(vaults.map(\.path))
        let hasOthers = lock.withLock {
            dormantRecords(besides: policy.active, now: now(), wall: wallNow()).contains { $0.keyName == request.keyName && !paths.contains($0.vaultPath) }
        }
        let extent = hasOthers ? "及同主密钥其他已保存" : "已批准"
        let secret = try unseal(
            sealed, reason: "恢复「\(DisplayText.shortened(names, to: 60))」\(extent)的普通读取授权（主密钥 \(request.keyName)）",
            timeout: min(approvalTimeout, 60), generation: generation, isAbandoned: isAbandoned
        )
        defer { finish(with: secret) }
        if isAbandoned() { throw Self.abandonedError }
        // Before anything else: so far the file could say whatever it liked.
        let forged = try lock.withLock { () -> [GrantRecord] in
            guard generation == lockGeneration else { throw Self.lockedError }
            inFlight[ObjectIdentifier(secret)] = secret
            unsealedKeysInGeneration.insert(request.keyName)
            let authenticator = try GrantAuthenticator(secret, sealed)
            return found.records.filter { !authenticator.isAuthentic($0) }
        }
        let forgedIDs = Set(forged.map(\.recordID))
        if !forged.isEmpty {
            let isNeeded = !forgedIDs.isDisjoint(with: found.needed)
            if isNeeded { finish(with: secret) }
            discard(forged, AuditRecord(.agent, .integrity, chain: request.chain, log: store.auditLog))
            if isNeeded {
                record.event.auth = .none
                return nil
            }
        }
        // Touch ID took a while.
        let verified = Set(found.records.map(\.recordID)).subtracting(forgedIDs)
        guard let current = try usableRecords(for: request, of: vaults, sealed, peer), current.needed.isSubset(of: verified), let host = current.caller.host else {
            record.event.auth = .none
            return nil
        }
        let records = current.records.filter { verified.contains($0.recordID) }
        let values = try decrypt(secret, Dictionary(grouping: records, by: \.vaultPath).mapValues { Set($0.map(\.key)) })
        if isAbandoned() { throw Self.abandonedError }
        // Decrypting and waiting for the log both take time, in which the limit may be lowered or a grant run out.
        applyPreferences(try store.loadConfig())
        try record.require { try withValid(current.needed, generation) { _, _, _ in } }
        let usable = Set(records.map(\.recordID))
        try withValid(current.needed, generation) { valid, now, wall in
            for record in valid where usable.contains(record.recordID) {
                guard let value = values[record.vaultPath]?[record.key] else { continue }
                let target = record.target(owner: host.identity)
                policy.add(
                    target, label: current.caller.label(for: target), keyName: record.keyName, vaultName: record.vaultName, vaultPath: record.vaultPath,
                    operation: .read, keys: [record.key], lifetime: record.remaining(now: now, wall: wall), vaultDigest: record.vaultDigest,
                    values: [record.key: SecretBuffer(text: value)], requirement: record.host, age: now - record.approvedAt, id: record.grantID
                )
            }
        }
        onChange?()
        // Spares the user another Touch ID for the same master key. What goes wrong is on record and is not this request's problem.
        var ignored: Error?
        _ = try? restoreFiles(of: MasterKey(name: request.keyName, sealed: sealed), with: secret, generation, &ignored)
        guard lock.withLock({ generation == lockGeneration }) else { throw Self.lockedError }
        return Dictionary(uniqueKeysWithValues: request.vaults.map { vault in (vault.path, (values[vault.path] ?? [:]).filter { vault.keys.contains($0.key) }) })
    }

    /// Runs `body` with `lock` held if KeyOtter was not locked and none of the needed grants revoked or over in the meantime.
    /// - Parameter body: gets every record that is still good, as it is now, and the time on both clocks.
    private func withValid(_ needed: Set<String>, _ generation: Int, _ body: ([GrantRecord], TimeInterval, TimeInterval) -> Void) throws {
        try lock.withLock {
            guard generation == lockGeneration else { throw Self.lockedError }
            let (now, wall) = (now(), wallNow())
            let valid = persisted.records.filter { $0.remaining(now: now, wall: wall) > 0 }
            guard needed.isSubset(of: valid.map(\.recordID)) else { throw KeyOtterError("授权在恢复期间被收回或已到期，请重试", outcome: .cancelled) }
            body(valid, now, wall)
        }
    }

    /// Forgets records whose signature is wrong, and says so in the call log.
    private func discard(_ forged: [GrantRecord], _ record: AuditRecord) {
        let ids = Set(forged.map(\.recordID))
        lock.withLock { _ = persisted.remove { ids.contains($0.recordID) } }
        saveGrants()
        let config = config
        record.event.vault = Set(forged.map { config.label(ofVault: $0.vaultPath) }).sorted().joined(separator: ", ")
        record.event.keys = forged.map(\.key)
        record.fail(KeyOtterError("grants.json 里的授权与批准时不一致，已作废 \(forged.count) 条，需要重新批准"))
        onChange?()
    }

    // MARK: Restoring saved grants without a request

    private typealias DormantFile = (file: VaultFile, records: [GrantRecord])

    /// Brings back every saved grant that is not in memory, with one Touch ID for each master key that has any. Blocks until that is
    /// done, and takes its turn in the queue: a request that arrives meanwhile waits and then finds the grants in memory.
    /// Nobody gets a value here. Who may use a grant is checked for every request, as for any other grant.
    ///
    /// Throws when the user refuses, does not answer or locks KeyOtter, and asks for no further master key then. What has not been
    /// restored stays saved for the first read. A vault that cannot be decrypted does not hold up the others; its error comes at the end,
    /// even if the user refuses the next master key.
    /// - Parameter automatic: whether nobody asked for it. Leaves out each master key that was already unsealed for saved grants since
    ///   the last lock: whatever it did not bring back then would only cost another Touch ID.
    /// - Returns: how many variables came back, which is the number of records in `grants.json`, not of grants. 0 without asking
    ///   when there was nothing to restore.
    @discardableResult
    public func restoreDormantGrants(automatic: Bool = false) throws -> Int {
        let generation = lock.withLock { lockGeneration }
        let attempt = appRecord(.read)
        attempt.event.auth = .restored
        // On record already, for its vault.
        var failure: Error?
        let count: Int
        do {
            count = try approvals.performTask(timeout: approvalTimeout) { try restoreDormantGrants(automatic, generation, attempt, &failure) }
        } catch {
            attempt.fail(error)
            // A refusal must not hide what went wrong before it. A lock ends everything.
            throw lock.withLock { generation == lockGeneration } ? failure ?? error : error
        }
        if let failure { throw failure }
        return count
    }

    private func restoreDormantGrants(_ automatic: Bool, _ generation: Int, _ attempt: AuditRecord, _ failure: inout Error?) throws -> Int {
        revalidateGrants()
        let bound = try store.loadConfig().allVaults.map(\.key)
        let keys = try store.loadKeys(skippingUnreadable: true).sorted {
            (bound.firstIndex(of: $0.name) ?? bound.count, $0.name) < (bound.firstIndex(of: $1.name) ?? bound.count, $1.name)
        }
        var (count, isLogVerified) = (0, false)
        for key in keys where !(automatic && lock.withLock { unsealedKeysInGeneration.contains(key.name) }) {
            let files = try dormantFiles(of: key)
            guard !files.isEmpty else { continue }
            // Spares the user a Touch ID for something that could not be put on record.
            if !isLogVerified { try attempt.verify() }
            isLogVerified = true
            count += try restore(files, with: key, generation, &failure)
        }
        guard lock.withLock({ generation == lockGeneration }) else { throw Self.lockedError }
        return count
    }

    /// What this master key could bring back now, by vault. Everything is compared with how it is now, except for the signatures.
    /// A vault that cannot be read may be on a volume that is not mounted yet, so its records stay.
    private func dormantFiles(of key: MasterKey) throws -> [DormantFile] {
        let config = try store.loadConfig()
        applyPreferences(config)
        let seal = key.sealed.digest
        let records = lock.withLock {
            let (now, wall) = (now(), wallNow())
            // A clock from before the approval proves nothing.
            return dormantRecords(besides: policy.active, now: now, wall: wall).filter {
                $0.keyName == key.name && $0.recipient == key.recipient && $0.seal == seal && TimeInterval($0.issued) <= wall
            }
        }
        var files: [DormantFile] = []
        for (path, records) in Dictionary(grouping: records, by: \.vaultPath).sorted(by: { $0.key < $1.key }) {
            guard let file = try? VaultFile(path: path), file.path == path else { continue }
            guard let levels = try? FileRisk(file, config: config) else { continue }
            let isChanged = lock.withLock { removeOutdated(path, file.digest, level: levels.level) }
            saveGrants()
            if isChanged { onChange?() }
            guard (try? store.key(toOpen: file, config: config).key) == key else { continue }
            let usable = records.filter { $0.vaultDigest == file.digest && levels.level(of: $0.key) <= .standard }
            if !usable.isEmpty { files.append((file, usable)) }
        }
        return files
    }

    /// - Returns: how many records came back.
    private func restore(_ files: [DormantFile], with key: MasterKey, _ generation: Int, _ failure: inout Error?) throws -> Int {
        let bindings = config.allVaults
        var names: [String] = []
        for name in files.map({ ApprovalSummary.label(forVault: $0.file.path, in: bindings).name }) where !names.contains(name) { names.append(name) }
        let shown = DisplayText.shortened(names.joined(separator: "、"), to: 60)
        let secret = try unseal(
            key.sealed, reason: "恢复「\(shown)」已保存的普通读取授权（主密钥 \(key.name)）", timeout: min(approvalTimeout, 60), generation: generation
        )
        defer { finish(with: secret) }
        // Before any file is read, so that a lock wipes it at once.
        try lock.withLock {
            guard generation == lockGeneration else { throw Self.lockedError }
            inFlight[ObjectIdentifier(secret)] = secret
            unsealedKeysInGeneration.insert(key.name)
        }
        return try restoreFiles(of: key, with: secret, generation, &failure)
    }

    /// Brings back whatever the unsealed master key can, compared with how everything is now: Touch ID took a while.
    /// `secret` must be in `inFlight` already.
    /// - Parameter failure: becomes the first error of a vault that could not be decrypted, unless there was one before. Each is put on record here.
    /// - Returns: how many records came back.
    private func restoreFiles(of key: MasterKey, with secret: SecretBuffer, _ generation: Int, _ failure: inout Error?) throws -> Int {
        let files = try dormantFiles(of: key)
        // Before anything else: so far the file could say whatever it liked.
        let records = files.flatMap(\.records)
        let authentic = try lock.withLock { () -> Set<String> in
            guard generation == lockGeneration else { throw Self.lockedError }
            let authenticator = try GrantAuthenticator(secret, key.sealed)
            return Set(records.filter(authenticator.isAuthentic).map(\.recordID))
        }
        let forged = records.filter { !authentic.contains($0.recordID) }
        if !forged.isEmpty { discard(forged, appRecord(.integrity)) }
        // Only now can the paths in them be trusted enough to read what is there.
        let tasks = Set(records.filter { authentic.contains($0.recordID) }.compactMap(\.launchAgent))
        let changed = tasks.filter { !launchAgents.isCurrent($0) }
        if !changed.isEmpty { dropTasks(appRecord(.integrity), where: changed.contains) }

        var count = 0
        defer { if count > 0 { onChange?() } }
        for (file, records) in files {
            let verified = records.filter { authentic.contains($0.recordID) && $0.launchAgent.map(changed.contains) != true }
            guard !verified.isEmpty else { continue }
            let wanted = Set(verified.map(\.key))
            let values: [String: String]
            do {
                values = try sops.decrypt(file, secret: secret, broker: broker).filter { wanted.contains($0.key) }
                guard !values.values.contains(where: { $0.contains("\0") }) else { throw VaultSelection.unusable }
            } catch {
                guard lock.withLock({ generation == lockGeneration }) else { throw Self.lockedError }
                restoreRecord(of: verified, self.config).fail(error)
                failure = failure ?? error
                continue
            }
            count += try activate(verified, values, generation)
        }
        return count
    }

    /// For saved variables of one vault that nobody asked for right now.
    private func restoreRecord(of records: [GrantRecord], _ config: KeyOtterConfig) -> AuditRecord {
        let record = appRecord(.read)
        (record.event.auth, record.event.risk) = (.restored, .standard)
        record.event.vault = records.first.map { config.label(ofVault: $0.vaultPath) }
        record.event.keys = Set(records.map(\.key)).sorted()
        return record
    }

    /// Puts decrypted variables of one vault in memory, once that is on record.
    /// - Returns: how many. Those that were revoked or ran out in the meantime are left out.
    private func activate(_ verified: [GrantRecord], _ values: [String: String], _ generation: Int) throws -> Int {
        // Looking for applications may take a while, so it comes before the checks and without `lock`.
        let programs = programs(of: Set(verified.map(\.host)))
        // Decrypting took time, in which the limit may have been lowered or a grant revoked.
        let config = try store.loadConfig()
        applyPreferences(config)
        let ids = Set(verified.map(\.recordID))
        let current = try lock.withLock {
            // A lock may have taken all of them, which is not the same as nothing to restore.
            guard generation == lockGeneration else { throw Self.lockedError }
            return persisted.records.filter { ids.contains($0.recordID) && values[$0.key] != nil }
        }
        guard !current.isEmpty else { return 0 }
        let needed = Set(current.map(\.recordID))
        try restoreRecord(of: current, config).require { try withValid(needed, generation) { _, _, _ in } }
        try withValid(needed, generation) { valid, now, wall in
            for record in valid where needed.contains(record.recordID) {
                guard let value = values[record.key] else { continue }
                policy.add(
                    record.target(owner: Self.nobody),
                    label: Self.label(of: record, program: programs[record.host]?.name), keyName: record.keyName,
                    vaultName: record.vaultName, vaultPath: record.vaultPath, operation: .read, keys: [record.key],
                    lifetime: record.remaining(now: now, wall: wall), vaultDigest: record.vaultDigest, values: [record.key: SecretBuffer(text: value)],
                    requirement: record.host, age: now - record.approvedAt, id: record.grantID
                )
            }
        }
        return needed.count
    }

    /// The code requirement by which later instances of the host may use this grant, or nil for one that stays in memory and
    /// ends with its owner: everything but `project` and `host` reads of `standard` variables, a host whose signature proves nothing,
    /// and the `host` scope of a program that runs just any script, unless it is that of a launch agent, which says which script.
    private func persistentRequirement(for target: GrantTarget, _ request: ApprovalRequest, _ peer: Peer?) -> Data? {
        guard request.operation == .read, request.risk < .asset, target.scope == .project || target.scope == .host else { return nil }
        let pid = request.chain[0].identity.pid
        let chain = readChain(pid)
        let caller = CallerContext(chain: chain, home: request.home, origin: launchOrigin(of: chain, peer))
        guard let host = caller.host, host.identity == target.owner, caller.target(for: target.scope) == target,
              let requirement = HostSignature.requirement(of: host), Self.isSame(chain, readChain(pid), peer)
        else { return nil }
        let isGeneric = SessionAnchor.isGeneric(host.name) || SessionAnchor.isGeneric(HostSignature.name(of: requirement))
        return target.scope == .host && target.task == nil && isGeneric ? nil : requirement
    }

    /// Checks the user's decision again, because the window could have offered something by mistake.
    /// - Returns: who gets a grant, or nil for a one-time approval.
    private func admit(
        _ secret: SecretBuffer, for request: ApprovalRequest, scope: GrantScope, duration: GrantDuration, _ peer: Peer?, generation: Int
    ) throws -> GrantTarget? {
        // Nor may its files be others than those the user was shown.
        if scope != .once, let target = request.caller.target(for: scope), target.task != nil, currentCaller(request, peer, [])?.target(for: scope) != target {
            throw KeyOtterError("启动任务的进程、plist 或目标脚本在确认期间发生变化，未授权，请重试")
        }
        // It may have been lowered while the window was open.
        let limit = try store.loadConfig().grantLimit
        return try lock.withLock {
            guard generation == lockGeneration else { throw Self.lockedError }
            inFlight[ObjectIdentifier(secret)] = secret
            guard scope != .once else { return nil }
            guard request.allows(scope), let target = request.caller.target(for: scope),
                  ProcessInspector.identity(of: target.owner.pid)?.0 == target.owner
            else { throw KeyOtterError("无法授予所选范围的授权：对应的进程已退出，或该范围不可用") }
            guard request.allows(duration) else {
                throw KeyOtterError("无法授予所选时长的授权：资产类密钥和写入最长 \(GrantDuration.strictLimit.title)，普通读取最长 \(request.grantLimit.title)")
            }
            guard duration <= limit.longest(for: request.risk, request.operation) else {
                throw KeyOtterError("无法授予所选时长的授权：当前偏好限制普通读取最长 \(limit.title)，请重试")
            }
            return target
        }
    }

    /// Grants nothing if KeyOtter was locked since the request arrived.
    private func addGrants(
        to target: GrantTarget, for request: ApprovalRequest, of vaults: [VaultFile], _ values: VaultValues, lasting duration: GrantDuration,
        _ secret: SecretBuffer, _ sealed: SealedKey, _ requirement: Data?, generation: Int
    ) throws {
        let isRead = request.operation == .read
        let usesCache = isRead && request.risk < .asset
        let directory: String? = if case .project(_, let directory) = target { directory } else { nil }
        try lock.withLock {
            guard generation == lockGeneration else { return }
            for (vault, summary) in zip(vaults, request.vaults) {
                let cached = usesCache ? (values[vault.path] ?? [:]).mapValues(SecretBuffer.init(text:)) : [:]
                let binding = request.bindings.first { $0.name == summary.vaultName }
                let record = { [now, wallNow] (key: String, id: String) in
                    GrantRecord(
                        grantID: id, recordID: UUID().uuidString, uid: geteuid(), seal: sealed.digest, keyName: request.keyName, recipient: sealed.recipient,
                        vaultName: binding?.name, vaultRoot: binding?.path, vaultPath: vault.path, vaultDigest: vault.digest, key: key, scope: target.scope,
                        host: requirement ?? Data(), directory: directory, issued: Int64(wallNow()), approvedAt: now(), launchAgent: target.task
                    )
                }
                // A grant that has not been used since the restart goes on under its own id, so that revoking it takes all of it.
                let known = requirement.flatMap { _ in persisted.records.first { $0.isSameGrant(as: record("", "")) }?.grantID }
                let id = policy.add(
                    target, label: request.caller.label(for: target), keyName: request.keyName, vaultName: summary.vaultName,
                    vaultPath: vault.path, operation: request.operation, keys: Set(summary.keys), lifetime: duration.seconds,
                    risk: request.risk, vaultDigest: isRead ? vault.digest : Data(), values: cached, requirement: requirement, id: known
                )
                guard requirement != nil, usesCache else { continue }
                let authenticator = try GrantAuthenticator(secret, sealed)
                persisted.add(summary.keys.map { key in
                    var record = record(key, id)
                    authenticator.sign(&record, lasting: duration)
                    return record
                })
            }
            if !usesCache, unlockedKeys[request.keyName] == nil { unlockedKeys[request.keyName] = try secret.copy() }
        }
        // Also covers a limit that was lowered since `admit`.
        if let config = try? store.loadConfig() { applyPreferences(config) } else { saveGrants() }
        onChange?()
    }

    private static func isDisconnected(_ fd: Int32) -> Bool {
        var byte: UInt8 = 0
        let count = recv(fd, &byte, 1, MSG_PEEK | MSG_DONTWAIT)
        return count == 0 || (count < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
    }
}

/// Withdraws a pending authentication prompt when the caller goes away.
private final class CallerWatch: @unchecked Sendable {
    private let lock = NSLock()
    private let timer = DispatchSource.makeTimerSource(queue: .global())
    private var (isStopped, isAbandoned) = (false, false)

    init(isAbandoned check: @escaping @Sendable () -> Bool, _ cancellation: UnsealCancellation) {
        timer.schedule(deadline: .now() + 0.2, repeating: 0.2)
        timer.setEventHandler { [weak self] in
            guard let self, fires(check) else { return }
            timer.cancel()
            cancellation.cancel()
        }
        timer.resume()
    }

    var hasFired: Bool { lock.withLock { isAbandoned } }

    /// Checks under the lock, so that after `stop` nothing reads a descriptor that may be closed and in use again.
    private func fires(_ check: () -> Bool) -> Bool {
        lock.withLock {
            guard !isStopped, !isAbandoned, check() else { return false }
            isAbandoned = true
            return true
        }
    }

    func stop() {
        lock.withLock { isStopped = true }
        timer.cancel()
    }
}

/// Splits `keyotter run <options> -- <command>`. The agent applies it to the caller's kernel-reported
/// arguments and the CLI to its own, so the approved command is the one that runs.
public struct CommandSplit {
    public let options: [String]
    public let command: [String]?

    public init(_ arguments: [String]) {
        let separator = arguments.firstIndex(of: "--")
        options = Array(arguments[..<(separator ?? arguments.endIndex)])
        command = separator.map { Array(arguments[($0 + 1)...]) }
    }
}
