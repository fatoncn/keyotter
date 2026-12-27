import Darwin
import Foundation

/// The agent behind `NanoKey.app`: answers CLI requests, asks for approval, and holds an unlocked
/// master key only while at least one grant for that very key is active.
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
            let now = monotonicNow()
            let grants = policy.active.map {
                AgentStatus.Grant(
                    id: $0.id, scope: $0.target.scope, label: $0.label, ownerPID: $0.target.owner.pid,
                    keyName: $0.keyName, vaultName: $0.vaultName, vaultPath: $0.vaultPath, operation: $0.operation, keys: $0.allowedKeys.sorted(), secondsLeft: max(0, Int($0.expiresAt - now)), hasMixedExpiries: $0.hasMixedExpiries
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
    public func lockNow() {
        let unseals = lock.withLock {
            lockGeneration += 1
            policy.removeAll()
            inFlight.values.forEach { $0.wipe() }
            wipeIfIdle()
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

    /// Runs periodically: drops expired grants, and notices a master key created by the CLI.
    func refresh() {
        _ = masterKeys()
        let wasUnlocked = lock.withLock {
            policy.removeExpired()
            defer { wipeIfIdle() }
            return !unlockedKeys.isEmpty
        }
        if wasUnlocked { onChange?() }
    }

    /// Wipes each master key that no grant needs any more. Call with `lock` held.
    private func wipeIfIdle() {
        let needed = Set(policy.active.map(\.keyName))
        for (name, secret) in unlockedKeys where !needed.contains(name) {
            secret.wipe()
            unlockedKeys[name] = nil
        }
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
        case .set(let file, let key, let value, let hints):
            try set(file, key: key, value: value, hints: hints, peer: peer, fd: fd)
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
        let summaries = vaults.map { VaultSummary(path: $0.path, keys: $0.keys.filter(wanted.contains), vaultName: vaultNames[$0.path] ?? nil) }
        let chain = try callerChain(peer)
        guard let command = CommandSplit(Array(chain[0].argv.dropFirst())).command, let typed = command.first, !typed.isEmpty
        else { throw NanoKeyError("缺少要执行的命令") }
        let path = executable.launchPath
        guard path.hasPrefix("/"), !path.unicodeScalars.contains(where: { $0.properties.generalCategory == .control }),
              executable.isCurrent
        else { throw NanoKeyError("要执行的不是有效的可执行文件") }
        let request = ApprovalRequest(
            operation: .read, vaults: summaries, tier: vaults.map(\.tier).max() ?? .general, command: [path] + Array(command.dropFirst()),
            typedName: typed == path ? nil : typed,
            resolvedTarget: executable.realTarget == path ? nil : executable.realTarget, pristine: pristine,
            chain: chain, hints: hints, bindings: config.allVaults, keyName: key.name, recipient: key.recipient,
            grantDuration: config.grantDuration, defaultScope: config.preselectedScope
        )
        return try withApprovedKey(request, sealed: key.sealed, fd: fd) { secret in
            var result: [String: String] = [:]
            for vault in vaults {
                let values = try sops.decrypt(vault, secret: secret, broker: broker).filter { wanted.contains($0.key) }
                guard !values.values.contains(where: { $0.contains("\0") }) else { throw NanoKeyError("密钥值包含 NUL，无法注入") }
                result.merge(values) { $1 }
            }
            return result
        }
    }

    private func set(_ file: String, key: String, value: String, hints: RequestHints, peer: Peer, fd: Int32) throws {
        try SopsAdapter.validate(key: key, value: value)
        let vault = try VaultFile(path: file)
        let path = vault.path
        let config = try store.loadConfig()
        let (masterKey, binding) = try store.key(toOpen: vault, config: config)
        let chain = try callerChain(peer)
        let request = ApprovalRequest(
            operation: .write, vaults: [VaultSummary(path: path, keys: [key], vaultName: binding?.name)], tier: vault.tier,
            command: chain[0].argv, chain: chain, hints: hints, bindings: config.allVaults,
            keyName: masterKey.name, recipient: masterKey.recipient,
            grantDuration: config.grantDuration, defaultScope: config.preselectedScope
        )
        try withApprovedKey(request, sealed: masterKey.sealed, fd: fd) { secret in
            // Read again under the lock: another write may have finished while this one was waiting.
            try writeLock.withLock {
                let current = try VaultFile(path: path)
                guard current.recipients.contains(masterKey.recipient) else { throw NanoKeyError("保险库在等待确认期间换了收件人，请重试") }
                try sops.update(current, key: key, value: value, secret: secret, broker: broker)
            }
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

    /// Runs `body` with a private copy of the master key that is wiped afterwards, or earlier by `lockNow()`.
    private func withApprovedKey<T>(
        _ request: ApprovalRequest, sealed: SealedKey, fd: Int32, _ body: (SecretBuffer) throws -> T
    ) throws -> T {
        let generation = lock.withLock { lockGeneration }
        let secret = try approvedByGrant(request) ?? approvals.perform(
            request, timeout: approvalTimeout, isAbandoned: { Self.isDisconnected(fd) },
            shortcut: { approvedByGrant(request) },
            authorize: { scope, remaining in
                let reason = ApprovalSummary(request).authenticationReason
                let secret = try unseal(sealed, reason: reason, timeout: remaining, generation: generation)
                try admit(secret, for: request, scope: scope, generation: generation)
                return secret
            }
        )
        defer {
            secret.wipe()
            lock.withLock { inFlight[ObjectIdentifier(secret)] = nil }
        }
        return try body(secret)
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

    private func approvedByGrant(_ request: ApprovalRequest) -> SecretBuffer? {
        // The chain may have been read minutes ago if the request was queued.
        let chain = readChain(request.chain[0].identity.pid)
        guard chain.first?.identity == request.chain[0].identity else { return nil }
        let caller = CallerContext(chain: chain, home: request.home)
        return lock.withLock {
            guard request.vaults.allSatisfy({
                      policy.allows(
                          caller, keyName: request.keyName, vaultPath: $0.path, operation: request.operation, keys: Set($0.keys)
                      )
                  }),
                  let secret = try? unlockedKeys[request.keyName]?.copy()
            else { return nil }
            inFlight[ObjectIdentifier(secret)] = secret
            return secret
        }
    }

    private func admit(
        _ secret: SecretBuffer, for request: ApprovalRequest, scope: GrantScope, generation: Int
    ) throws {
        try lock.withLock {
            guard generation == lockGeneration else {
                secret.wipe()
                throw Self.lockedError
            }
            if scope != .once {
                guard request.allows(scope), let target = request.caller.target(for: scope),
                      ProcessInspector.identity(of: target.owner.pid)?.0 == target.owner
                else {
                    secret.wipe()
                    throw NanoKeyError("无法授予所选范围的授权：对应的进程已退出，或该范围不可用")
                }
                for vault in request.vaults {
                    policy.add(
                        target, label: request.caller.label(for: target), keyName: request.keyName, vaultName: vault.vaultName,
                        vaultPath: vault.path, operation: request.operation, keys: Set(vault.keys),
                        lifetime: request.grantDuration.seconds
                    )
                }
                if unlockedKeys[request.keyName] == nil { unlockedKeys[request.keyName] = try secret.copy() }
            }
            inFlight[ObjectIdentifier(secret)] = secret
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
