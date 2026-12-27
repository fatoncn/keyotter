import Darwin
import Foundation

/// The agent behind `NanoKey.app`: answers CLI requests, asks for approval, and holds an unlocked
/// master key only while a grant that uses it is active. Approved `standard` reads do not: they keep
/// their own values, which is why they can outlive a screen lock.
public final class AgentService: @unchecked Sendable {
    public let approvals = ApprovalQueue()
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
    private let broker = SopsKeyBroker()
    private let writeLock = NSLock()

    private let lock = NSLock()
    private var policy: SessionPolicyStore
    /// The master keys seen last, by name, to notice when that changes.
    private var knownKeys: [String: String] = [:]
    /// By the name of the master key.
    private var unlockedKeys: [String: SecretBuffer] = [:]
    private var inFlight: [ObjectIdentifier: SecretBuffer] = [:]
    private var lockGeneration = 0
    /// More than one when a quick fill and an approval ask at the same time.
    private var pendingUnseals: [ObjectIdentifier: UnsealCancellation] = [:]
    private var server: SocketServer?
    private var expiryTimer: DispatchSourceTimer?

    /// - Parameter trust: whether a connecting process is the genuine `nanokey` CLI. Without this check the
    ///   command line shown to the user would only be a claim made by whoever connected.
    public convenience init(
        store: KeyStore, sealer: KeySealer, sops: SopsAdapter, trust: @escaping @Sendable (Peer) -> Bool
    ) {
        self.init(
            store: store, sealer: sealer, sops: sops, trust: trust, approvalTimeout: 120, now: monotonicNow,
            readChain: { ProcessInspector.chain(from: $0) }
        )
    }

    init(
        store: KeyStore, sealer: KeySealer, sops: SopsAdapter, trust: @escaping @Sendable (Peer) -> Bool,
        approvalTimeout: TimeInterval, now: @escaping () -> TimeInterval,
        readChain: @escaping @Sendable (pid_t) -> [ProcessNode]
    ) {
        self.store = store
        self.sealer = sealer
        self.sops = sops
        self.trust = trust
        self.approvalTimeout = approvalTimeout
        self.readChain = readChain
        self.now = now
        policy = SessionPolicyStore(now: now)
    }

    public func start() throws {
        try store.prepareDirectory()
        server = try SocketServer(path: store.socketPath) { [weak self] in self?.serve($0) }
        let timer = DispatchSource.makeTimerSource(queue: .global())
        timer.schedule(deadline: .now() + 15, repeating: 15)
        timer.setEventHandler { [weak self] in self?.refresh() }
        timer.resume()
        expiryTimer = timer
    }

    public func stop() {
        expiryTimer?.cancel()
        server?.stop()
        lockNow()
    }

    // MARK: State

    public var status: AgentStatus {
        let keys = masterKeys()
        return lock.withLock {
            let now = now()
            let grants = policy.active.map {
                AgentStatus.Grant(
                    id: $0.id, scope: $0.target.scope, label: $0.label, ownerPID: $0.target.owner.pid,
                    keyName: $0.keyName, vaultName: $0.vaultName, vaultPath: $0.vaultPath, operation: $0.operation, keys: $0.allowedKeys.sorted(), secondsLeft: max(0, Int($0.expiresAt - now)), hasMixedExpiries: $0.hasMixedExpiries, risk: $0.risk
                )
            }
            let state: AgentStatus.State = keys.isEmpty ? .uninitialized : (unlockedKeys.isEmpty ? .locked : .unlocked)
            return AgentStatus(
                state: state,
                keys: keys.map { .init(name: $0.name, recipient: $0.recipient, isUnlocked: unlockedKeys[$0.name] != nil) },
                grants: grants
            )
        }
    }

    /// Read afresh every time, because the CLI may change it. An unreadable file means defaults.
    public var config: NanoKeyConfig { (try? store.loadConfig()) ?? NanoKeyConfig() }

    public func updateConfig(_ change: (inout NanoKeyConfig) throws -> Void) throws {
        try store.updateConfig(change)
        onChange?()
    }

    /// Seals a new master key and, with `vaultDirectory`, binds that directory to it.
    public func initialize(
        with secret: SecretBuffer, name: String = KeyStore.defaultName, vaultDirectory: String? = nil
    ) throws {
        try store.create(secret: secret, sealer: sealer, sops: sops, name: name, vaultDirectory: vaultDirectory)
        onChange?()
    }

    /// Drops every grant and every master key, withdraws a pending Touch ID prompt, cancels waiting requests and stops decryptions in progress.
    public func lockNow() { lockDown { $0.removeAll() } }

    /// For a locked or sleeping screen and a switch to another user: like `lockNow()`, but approved `standard` reads
    /// stay valid. They need no master key, so every one of those is wiped all the same.
    public func lockForScreenSleep() { lockDown { $0.removeForScreenLock() } }

    private func lockDown(_ removeGrants: (inout SessionPolicyStore) -> Void) {
        let unseals = lock.withLock {
            lockGeneration += 1
            removeGrants(&policy)
            inFlight.values.forEach { $0.wipe() }
            unlockedKeys.values.forEach { $0.wipe() }
            unlockedKeys.removeAll()
            return Array(pendingUnseals.values)
        }
        unseals.forEach { $0.cancel() }
        broker.invalidateAll()
        approvals.cancelAll()
        onLock?()
        onChange?()
    }

    /// Revokes one grant, or all of them when `id` is nil.
    @discardableResult
    public func revoke(id: String?) -> Bool {
        let found = lock.withLock {
            defer { wipeIfIdle() }
            guard let id else {
                policy.removeAll()
                return true
            }
            return policy.revoke(id: id)
        }
        onChange?()
        return found
    }

    /// Runs periodically: drops grants that expired or whose process is gone, and notices a master key created by the CLI.
    func refresh(isAlive: (ProcessIdentity) -> Bool = { ProcessInspector.identity(of: $0.pid)?.0 == $0 }) {
        _ = masterKeys()
        let isChanged = lock.withLock {
            let hasExpired = policy.removeExpired()
            let hasExited = policy.removeExited(isAlive: isAlive)
            return wipeIfIdle() || hasExpired || hasExited
        }
        if isChanged { onChange?() }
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

    // MARK: Requests

    private func serve(_ fd: Int32) {
        guard let peer = try? Peer(socket: fd), peer.euid == geteuid() else { return }
        guard trust(peer) else {
            try? Frame.send(AgentResponse.failure("拒绝连接：调用方不是配套版本的 nanokey"), to: fd)
            return
        }
        guard let request = try? Frame.receive(AgentRequest.self, from: fd) else { return }
        if case .sopsKey(let nonce) = request {
            guard let key = try? broker.key(nonce: nonce, helper: peer) else { return }
            defer { key.wipe() }
            try? key.withBytes { try Frame.send($0, to: fd) }
            return
        }
        do {
            try Frame.send(try respond(to: request, from: peer, on: fd), to: fd)
        } catch {
            try? Frame.send(AgentResponse.failure(error.localizedDescription), to: fd)
        }
    }

    private func respond(to request: AgentRequest, from peer: Peer, on fd: Int32) throws -> AgentResponse {
        switch request {
        case .status: return .status(status)
        case .lock:
            lockNow()
            return .done
        case .revoke(let id):
            guard revoke(id: id) else { throw NanoKeyError("没有这条授权：\(id ?? "")") }
            return .done
        case .run(let files, let only, let executable, let pristine, let hints):
            return .environment(try run(
                files, only: only, executable: executable, pristine: pristine, hints: hints, peer: peer, fd: fd
            ))
        case .set(let file, let key, let value, let risk, let hints):
            try set(file, key: key, value: value, risk: risk, hints: hints, peer: peer, fd: fd)
            return .done
        case .risk(let file, let change, let hints):
            try setRisk(of: file, change, hints: hints, peer: peer, fd: fd)
            return .done
        case .sopsKey: throw NanoKeyError("内部请求")
        }
    }

    private func run(
        _ files: [String], only: [String]?, executable: ResolvedExecutable, pristine: Bool, hints: RequestHints,
        peer: Peer, fd: Int32
    ) throws -> [String: String] {
        guard !files.isEmpty else { throw NanoKeyError("缺少 --file") }
        // Later files win, so a repeated one keeps its last position.
        var seen = Set<String>()
        var vaults = Array(try files.map(VaultFile.init(path:)).reversed().filter { seen.insert($0.path).inserted }.reversed())
        let config = try store.loadConfig()
        let choices = try vaults.map { try store.key(toOpen: $0, config: config) }
        guard let key = choices.first?.key else { throw NanoKeyError("缺少 --file") }
        if let other = choices.first(where: { $0.key.name != key.name }) {
            throw NanoKeyError("一次 run 只能使用一把主密钥，这些保险库分属「\(key.name)」和「\(other.key.name)」，请按密钥库分开执行")
        }
        let vaultNames = Dictionary(uniqueKeysWithValues: zip(vaults, choices).map { ($0.path, $1.vault?.name) })
        let wanted = only.map(Set.init) ?? Set(vaults.flatMap(\.keys))
        if let missing = wanted.subtracting(vaults.flatMap(\.keys)).sorted().first {
            throw NanoKeyError("保险库里没有「\(missing)」")
        }
        if let invalid = wanted.first(where: { !SopsAdapter.isEnvironmentName($0) }) {
            throw NanoKeyError("「\(DisplayText.plain(invalid))」不能用作环境变量名，请用 --only 排除")
        }
        // A vault that contributes nothing is neither shown, decrypted nor covered by the approval.
        vaults.removeAll { wanted.isDisjoint(with: $0.keys) }
        guard !vaults.isEmpty else { throw NanoKeyError("保险库里没有可注入的键") }
        let risk = try vaults.flatMap { vault in
            let levels = try FileRisk(vault, config: config)
            return vault.keys.filter(wanted.contains).map(levels.level)
        }.max() ?? .standard
        let summaries = vaults.map { VaultSummary(path: $0.path, keys: $0.keys.filter(wanted.contains), vaultName: vaultNames[$0.path] ?? nil) }
        let chain = try callerChain(peer)
        guard let command = CommandSplit(Array(chain[0].argv.dropFirst())).command, let typed = command.first, !typed.isEmpty
        else { throw NanoKeyError("缺少要执行的命令") }
        let path = executable.launchPath
        guard path.hasPrefix("/"), !path.unicodeScalars.contains(where: { $0.properties.generalCategory == .control }),
              executable.isCurrent
        else { throw NanoKeyError("要执行的不是有效的可执行文件") }
        let request = ApprovalRequest(
            operation: .read, vaults: summaries, tier: vaults.map(\.tier).max() ?? .general, risk: risk,
            command: [path] + Array(command.dropFirst()),
            typedName: typed == path ? nil : typed,
            resolvedTarget: executable.realTarget == path ? nil : executable.realTarget, pristine: pristine,
            chain: chain, hints: hints, bindings: config.allVaults, keyName: key.name, recipient: key.recipient,
            grantDuration: config.grantDuration, defaultScope: config.preselectedScope
        )
        let values = try withApproval(request, of: vaults, sealed: key.sealed, fd: fd) { secret in
            var result: VaultValues = [:]
            for vault in vaults {
                let values = try sops.decrypt(vault, secret: secret, broker: broker).filter { wanted.contains($0.key) }
                guard !values.values.contains(where: { $0.contains("\0") }) else { throw NanoKeyError("密钥值包含 NUL，无法注入") }
                result[vault.path] = values
            }
            return result
        }
        return vaults.reduce(into: [:]) { result, vault in result.merge(values[vault.path] ?? [:]) { $1 } }
    }

    private func set(
        _ file: String, key: String, value: String, risk: RiskLevel?, hints: RequestHints, peer: Peer, fd: Int32
    ) throws {
        try SopsAdapter.validate(key: key, value: value)
        let vault = try VaultFile(path: file)
        let path = vault.path
        let config = try store.loadConfig()
        let (masterKey, binding) = try store.key(toOpen: vault, config: config)
        let levels = try FileRisk(vault, config: config)
        if risk != nil { try levels.requireConfigurable() }
        let change = risk.map { RiskChange(key: key, level: $0) }
        let lowered = change.flatMap { levels.lowered(by: $0, keys: vault.keys) }
        let chain = try callerChain(peer)
        let request = ApprovalRequest(
            operation: .write, vaults: [VaultSummary(path: path, keys: [key], vaultName: binding?.name)], tier: vault.tier,
            risk: max(levels.level(of: key), risk ?? .standard), lowersRisk: lowered != nil, command: chain[0].argv, chain: chain, hints: hints, bindings: config.allVaults,
            keyName: masterKey.name, recipient: masterKey.recipient,
            grantDuration: config.grantDuration, defaultScope: config.preselectedScope
        )
        _ = try withApproval(request, of: [vault], sealed: masterKey.sealed, fd: fd) { secret in
            // The value is never stored under a lower level than the user chose, even if one of the two steps fails.
            if let change, lowered == nil { try levels.apply(change) }
            // Read again under the lock: another write may have finished while this one was waiting.
            try writeLock.withLock {
                let current = try VaultFile(path: path)
                guard current.recipients.contains(masterKey.recipient) else { throw NanoKeyError("保险库在等待确认期间换了收件人，请重试") }
                try sops.update(current, key: key, value: value, secret: secret, broker: broker)
            }
            dropOutdatedGrants(for: path, config: config)
            if let change, let lowered { try levels.apply(change, approved: lowered) }
            return [:]
        }
    }

    /// Wipes the values that a write has just replaced instead of waiting for the next read. When the vault cannot be
    /// read back, all of its grants go.
    private func dropOutdatedGrants(for path: String, config: NanoKeyConfig) {
        let vault = try? VaultFile(path: path)
        let levels = vault.flatMap { try? FileRisk($0, config: config) }
        let isChanged = lock.withLock {
            let isOutdated = policy.removeOutdated(vaultPath: path, vaultDigest: vault?.digest ?? Data()) { levels?.level(of: $0) ?? .asset }
            return wipeIfIdle() || isOutdated
        }
        if isChanged { onChange?() }
    }

    private func setRisk(of file: String, _ change: RiskChange, hints: RequestHints, peer: Peer, fd: Int32) throws {
        let vault = try VaultFile(path: file)
        let config = try store.loadConfig()
        let levels = try FileRisk(vault, config: config)
        try levels.requireConfigurable()
        guard let lowered = levels.lowered(by: change, keys: vault.keys) else { return try levels.apply(change) }
        let (masterKey, binding) = try store.key(toOpen: vault, config: config)
        let chain = try callerChain(peer)
        let shown = lowered.isEmpty ? vault.keys : lowered
        let request = ApprovalRequest(
            operation: .risk, vaults: [VaultSummary(path: vault.path, keys: shown, vaultName: binding?.name)], tier: vault.tier,
            risk: .asset, lowersRisk: true, command: chain[0].argv, chain: chain, hints: hints, bindings: config.allVaults,
            keyName: masterKey.name, recipient: masterKey.recipient
        )
        _ = try withApproval(request, of: [vault], sealed: masterKey.sealed, fd: fd) { _ in
            try levels.apply(change, approved: lowered)
            return [:]
        }
    }

    private func callerChain(_ peer: Peer) throws -> [ProcessNode] {
        let chain = readChain(peer.pid)
        guard !chain.isEmpty, peer.isCurrent else { throw NanoKeyError("无法核实调用方进程") }
        return chain
    }

    // MARK: Quick fill

    /// What the quick-fill panel offers. Reads names only, so it neither decrypts nor prompts.
    public func quickFillIndex() throws -> VaultIndex { try VaultIndex.build(from: store) }

    /// Changes on every lock, before the lock takes any other effect. Work that began earlier compares it to
    /// notice a lock on any thread at once, without waiting for `onLock` to reach the main queue.
    public var currentLockGeneration: Int { lock.withLock { lockGeneration } }

    public var recentKeys: [RecentKeyRecord] { store.loadRecentKeys() }

    /// Decrypts one variable for the person at the keyboard. Blocks on a Touch ID prompt of its own every time:
    /// it neither uses nor creates grants, and the master key does not outlive the call.
    public func decryptKeyForQuickFill(vaultPath: String, key: String) throws -> String {
        let generation = lock.withLock { lockGeneration }
        let vault = try VaultFile(path: vaultPath)
        guard vault.keys.contains(key) else { throw NanoKeyError("保险库里没有「\(DisplayText.plain(key))」") }
        let config = try store.loadConfig()
        let masterKey = try store.key(toOpen: vault, config: config).key
        // The same name often exists in several environments and vault directories.
        let label = ApprovalSummary.label(forVault: vault.path, in: config.allVaults)
        let secret = try unseal(
            masterKey.sealed, reason: "填入密钥 \(DisplayText.plain(key))（\(label.name) · 主密钥 \(masterKey.name)）",
            timeout: approvalTimeout, generation: generation
        )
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

    private static let lockedError = NanoKeyError("请求已取消：NanoKey 被锁定")

    /// Decrypted values by vault path. Empty for operations that read none.
    private typealias VaultValues = [String: [String: String]]

    /// Returns what an earlier approval covers, or asks and runs `body` with the master key, which is wiped
    /// afterwards, or earlier by a lock. All of it happens before the next request in the queue gets its turn, so
    /// that one can use the grant.
    private func withApproval(
        _ request: ApprovalRequest, of vaults: [VaultFile], sealed: SealedKey, fd: Int32, _ body: (SecretBuffer) throws -> VaultValues
    ) throws -> VaultValues {
        let generation = lock.withLock { lockGeneration }
        return try reuseGrants(for: request, of: vaults, body) ?? approvals.perform(
            request, timeout: approvalTimeout, isAbandoned: { Self.isDisconnected(fd) },
            shortcut: { try reuseGrants(for: request, of: vaults, body) },
            authorize: { scope, duration, remaining in
                let reason = ApprovalSummary(request).authenticationReason
                let secret = try unseal(sealed, reason: reason, timeout: remaining, generation: generation)
                defer { finish(with: secret) }
                let target = try admit(secret, for: request, scope: scope, duration: duration, generation: generation)
                let values = try body(secret)
                if let target {
                    try addGrants(to: target, for: request, of: vaults, values, lasting: duration, secret, generation: generation)
                }
                return values
            }
        )
    }

    private func finish(with secret: SecretBuffer) {
        secret.wipe()
        lock.withLock { inFlight[ObjectIdentifier(secret)] = nil }
    }

    private func unseal(
        _ sealed: SealedKey, reason: String, timeout: TimeInterval, generation: Int
    ) throws -> SecretBuffer {
        let cancellation = UnsealCancellation()
        try lock.withLock {
            guard generation == lockGeneration else { throw Self.lockedError }
            pendingUnseals[ObjectIdentifier(cancellation)] = cancellation
        }
        defer { lock.withLock { pendingUnseals[ObjectIdentifier(cancellation)] = nil } }
        do {
            return try sealer.unseal(sealed, reason: reason, timeout: timeout, cancellation: cancellation)
        } catch {
            throw lock.withLock { generation == lockGeneration } ? error : Self.lockedError
        }
    }

    /// Nil when the user has to be asked. Compares everything with how it is now: the caller, the vaults and the levels.
    private func reuseGrants(
        for request: ApprovalRequest, of vaults: [VaultFile], _ body: (SecretBuffer) throws -> VaultValues
    ) throws -> VaultValues? {
        guard !request.lowersRisk, lock.withLock({ !policy.active.isEmpty }) else { return nil }
        // The chain may have been read minutes ago if the request was queued, and so may the vaults.
        let chain = readChain(request.chain[0].identity.pid)
        guard chain.first?.identity == request.chain[0].identity else { return nil }
        let caller = CallerContext(chain: chain, home: request.home)
        let config = try store.loadConfig()
        let files = try zip(vaults, request.vaults).map { vault, summary in
            let current = try VaultFile(path: vault.path)
            // The requested name may be a link that counts as production, which says nothing about the vault's other grants.
            let (requested, own) = (try FileRisk(vault, config: config), try FileRisk(current, config: config))
            // `set --risk asset` asks for more than the current level, and a grant for less must not cover that.
            let least = request.operation == .write ? request.risk : .standard
            let levels = Dictionary(uniqueKeysWithValues: summary.keys.map { ($0, max(requested.level(of: $0), least)) })
            return (path: vault.path, digest: current.digest, isCurrent: current.digest == vault.digest, own: own, levels: levels)
        }
        let isRead = request.operation == .read
        let (values, secret, isChanged) = lock.withLock { () -> (VaultValues?, SecretBuffer?, Bool) in
            var isChanged = false
            for file in files where policy.removeOutdated(vaultPath: file.path, vaultDigest: file.digest, level: file.own.level) {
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
        if isChanged { onChange?() }
        guard let secret else { return values }
        defer { finish(with: secret) }
        return try body(secret)
    }

    /// Checks the user's decision again, because the window could have offered something by mistake.
    /// - Returns: who gets a grant, or nil for a one-time approval.
    private func admit(
        _ secret: SecretBuffer, for request: ApprovalRequest, scope: GrantScope, duration: GrantDuration, generation: Int
    ) throws -> GrantTarget? {
        try lock.withLock {
            guard generation == lockGeneration else { throw Self.lockedError }
            inFlight[ObjectIdentifier(secret)] = secret
            guard scope != .once else { return nil }
            guard request.allows(scope), let target = request.caller.target(for: scope),
                  ProcessInspector.identity(of: target.owner.pid)?.0 == target.owner
            else { throw NanoKeyError("无法授予所选范围的授权：对应的进程已退出，或该范围不可用") }
            guard request.allows(duration) else {
                throw NanoKeyError("无法授予所选时长的授权：资产类密钥和写入最长 \(GrantDuration.strictLimit.title)")
            }
            return target
        }
    }

    /// Grants nothing if NanoKey was locked since the request arrived.
    private func addGrants(
        to target: GrantTarget, for request: ApprovalRequest, of vaults: [VaultFile], _ values: VaultValues, lasting duration: GrantDuration,
        _ secret: SecretBuffer, generation: Int
    ) throws {
        let isRead = request.operation == .read
        let usesCache = isRead && request.risk == .standard
        try lock.withLock {
            guard generation == lockGeneration else { return }
            for (vault, summary) in zip(vaults, request.vaults) {
                let cached = usesCache ? (values[vault.path] ?? [:]).mapValues(SecretBuffer.init(text:)) : [:]
                policy.add(
                    target, label: request.caller.label(for: target), keyName: request.keyName, vaultName: summary.vaultName,
                    vaultPath: vault.path, operation: request.operation, keys: Set(summary.keys), lifetime: duration.seconds,
                    risk: request.risk, vaultDigest: isRead ? vault.digest : Data(), values: cached
                )
            }
            if !usesCache, unlockedKeys[request.keyName] == nil { unlockedKeys[request.keyName] = try secret.copy() }
        }
        onChange?()
    }

    private static func isDisconnected(_ fd: Int32) -> Bool {
        var byte: UInt8 = 0
        let count = recv(fd, &byte, 1, MSG_PEEK | MSG_DONTWAIT)
        return count == 0 || (count < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
    }
}

/// Splits `nanokey run <options> -- <command>`. The agent applies it to the caller's kernel-reported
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
