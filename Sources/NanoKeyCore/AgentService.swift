import Darwin
import Foundation

/// The agent behind `NanoKey.app`: answers CLI requests, asks for approval, and holds the unlocked
/// master key only while at least one session grant is active.
public final class AgentService: @unchecked Sendable {
    public let approvals = ApprovalQueue()
    /// Called off the main thread whenever `status` may have changed.
    public var onChange: (@Sendable () -> Void)?

    private let store: KeyStore
    private let sealer: KeySealer
    private let sops: SopsAdapter
    private let trust: @Sendable (Peer) -> Bool
    private let approvalTimeout: TimeInterval
    private let broker = SopsKeyBroker()
    private let writeLock = NSLock()

    private let lock = NSLock()
    private var policy: SessionPolicyStore
    private var sealed: SealedKey?
    private var unlockedKey: SecretBuffer?
    private var inFlight: [ObjectIdentifier: SecretBuffer] = [:]
    private var lockGeneration = 0
    private var server: SocketServer?
    private var expiryTimer: DispatchSourceTimer?

    /// - Parameter trust: whether a connecting process is the genuine `nanokey` CLI. Without this check the
    ///   command line shown to the user would only be a claim made by whoever connected.
    public init(
        store: KeyStore, sealer: KeySealer, sops: SopsAdapter, trust: @escaping @Sendable (Peer) -> Bool,
        approvalTimeout: TimeInterval = 120, now: @escaping () -> TimeInterval = monotonicNow
    ) {
        self.store = store
        self.sealer = sealer
        self.sops = sops
        self.trust = trust
        self.approvalTimeout = approvalTimeout
        policy = SessionPolicyStore(now: now)
    }

    public func start() throws {
        try store.prepareDirectory()
        server = try SocketServer(path: store.socketPath) { [weak self] in self?.serve($0) }
        let timer = DispatchSource.makeTimerSource(queue: .global())
        timer.schedule(deadline: .now() + 15, repeating: 15)
        timer.setEventHandler { [weak self] in self?.dropExpired() }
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
        let sealed = try? sealedKey()
        return lock.withLock {
            let now = monotonicNow()
            let grants = policy.active.map {
                AgentStatus.Grant(
                    id: $0.id, anchorName: $0.anchorName, anchorPID: $0.anchor.pid, vaultPath: $0.vaultPath,
                    operation: $0.operation, secondsLeft: max(0, Int($0.expiresAt - now))
                )
            }
            let state: AgentStatus.State = sealed == nil ? .uninitialized : (unlockedKey == nil ? .locked : .unlocked)
            return AgentStatus(state: state, recipient: sealed?.recipient, grants: grants)
        }
    }

    public func initialize(with secret: SecretBuffer) throws {
        try store.create(secret: secret, sealer: sealer, sops: sops)
        onChange?()
    }

    /// Drops every grant and key, cancels waiting requests and stops decryptions in progress.
    public func lockNow() {
        lock.withLock {
            lockGeneration += 1
            policy.removeAll()
            inFlight.values.forEach { $0.wipe() }
            wipeIfIdle()
        }
        broker.invalidateAll()
        approvals.cancelAll()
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

    private func dropExpired() {
        let wasUnlocked = lock.withLock {
            policy.removeExpired()
            defer { wipeIfIdle() }
            return unlockedKey != nil
        }
        if wasUnlocked { onChange?() }
    }

    /// Call with `lock` held.
    private func wipeIfIdle() {
        guard policy.active.isEmpty else { return }
        unlockedKey?.wipe()
        unlockedKey = nil
    }

    private func sealedKey() throws -> SealedKey? {
        try lock.withLock {
            if sealed == nil { sealed = try store.load() }
            return sealed
        }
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
        case .run(let files, let only): return .environment(try run(files, only: only, peer: peer, fd: fd))
        case .set(let file, let key, let value):
            try set(file, key: key, value: value, peer: peer, fd: fd)
            return .done
        case .sopsKey: throw NanoKeyError("内部请求")
        }
    }

    private func run(_ files: [String], only: [String]?, peer: Peer, fd: Int32) throws -> [String: String] {
        guard !files.isEmpty else { throw NanoKeyError("缺少 --file") }
        let vaults = try files.map(VaultFile.init(path:))
        let wanted = only.map(Set.init) ?? Set(vaults.flatMap(\.keys))
        if let missing = wanted.subtracting(vaults.flatMap(\.keys)).sorted().first {
            throw NanoKeyError("保险库里没有「\(missing)」")
        }
        if let invalid = wanted.first(where: { !SopsAdapter.isEnvironmentName($0) }) {
            throw NanoKeyError("「\(DisplayText.plain(invalid))」不能用作环境变量名，请用 --only 排除")
        }
        let summaries = vaults.map { VaultSummary(path: $0.path, keys: $0.keys.filter(wanted.contains)) }
        let chain = try callerChain(peer)
        guard let command = CommandSplit(chain[0].argv).command, !command.isEmpty else { throw NanoKeyError("缺少要执行的命令") }
        let request = ApprovalRequest(
            operation: .read, vaults: summaries, command: command, cwd: chain[0].cwd,
            chain: chain, anchor: SessionAnchor.select(from: chain)
        )
        return try withApprovedKey(request, fd: fd) { secret in
            var result: [String: String] = [:]
            for vault in vaults {
                let values = try sops.decrypt(vault, secret: secret, broker: broker).filter { wanted.contains($0.key) }
                guard !values.values.contains(where: { $0.contains("\0") }) else { throw NanoKeyError("密钥值包含 NUL，无法注入") }
                result.merge(values) { $1 }
            }
            return result
        }
    }

    private func set(_ file: String, key: String, value: String, peer: Peer, fd: Int32) throws {
        try SopsAdapter.validate(key: key, value: value)
        let path = try VaultFile(path: file).path
        let chain = try callerChain(peer)
        let request = ApprovalRequest(
            operation: .write, vaults: [VaultSummary(path: path, keys: [key])], command: chain[0].argv,
            cwd: chain[0].cwd, chain: chain, anchor: SessionAnchor.select(from: chain)
        )
        try withApprovedKey(request, fd: fd) { secret in
            // Read again under the lock: another write may have finished while this one was waiting.
            try writeLock.withLock {
                try sops.update(VaultFile(path: path), key: key, value: value, secret: secret, broker: broker)
            }
        }
    }

    private func callerChain(_ peer: Peer) throws -> [ProcessNode] {
        let chain = ProcessInspector.chain(from: peer.pid)
        guard !chain.isEmpty, peer.isCurrent else { throw NanoKeyError("无法核实调用方进程") }
        return chain
    }

    // MARK: Approval

    /// Runs `body` with a private copy of the master key that is wiped afterwards, or earlier by `lockNow()`.
    private func withApprovedKey<T>(_ request: ApprovalRequest, fd: Int32, _ body: (SecretBuffer) throws -> T) throws -> T {
        guard let sealed = try sealedKey() else { throw NanoKeyError("还没有主密钥，请先在 NanoKey 菜单栏里初始化") }
        let generation = lock.withLock { lockGeneration }
        let secret = try approvedBySession(request) ?? approvals.perform(
            request, timeout: approvalTimeout, isAbandoned: { Self.isDisconnected(fd) },
            shortcut: { approvedBySession(request) },
            authorize: { decision, remaining in
                let reason = "允许 \(request.anchor?.name ?? request.chain[0].name) 使用保险库密钥"
                let secret = try sealer.unseal(sealed, reason: reason, timeout: remaining)
                try admit(secret, for: request, decision: decision, generation: generation)
                return secret
            }
        )
        defer {
            secret.wipe()
            lock.withLock { inFlight[ObjectIdentifier(secret)] = nil }
        }
        return try body(secret)
    }

    private func approvedBySession(_ request: ApprovalRequest) -> SecretBuffer? {
        // The chain may have been read minutes ago if the request was queued.
        let chain = ProcessInspector.chain(from: request.chain[0].identity.pid)
        guard chain.first?.identity == request.chain[0].identity else { return nil }
        return lock.withLock {
            guard request.vaults.allSatisfy({ policy.allows(chain, vaultPath: $0.path, operation: request.operation) }),
                  let secret = try? unlockedKey?.copy()
            else { return nil }
            inFlight[ObjectIdentifier(secret)] = secret
            return secret
        }
    }

    private func admit(
        _ secret: SecretBuffer, for request: ApprovalRequest, decision: ApprovalDecision, generation: Int
    ) throws {
        try lock.withLock {
            guard generation == lockGeneration else {
                secret.wipe()
                throw NanoKeyError("请求已取消：NanoKey 被锁定")
            }
            if decision == .session {
                guard let anchor = request.anchor, ProcessInspector.node(anchor.identity.pid)?.identity == anchor.identity
                else {
                    secret.wipe()
                    throw NanoKeyError("会话进程已退出，无法授予会话授权")
                }
                for vault in request.vaults { policy.add(anchor: anchor, vaultPath: vault.path, operation: request.operation) }
                if unlockedKey == nil { unlockedKey = try secret.copy() }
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
