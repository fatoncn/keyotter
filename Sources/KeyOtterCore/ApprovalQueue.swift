import Foundation

public struct VaultSummary: Equatable, Sendable {
    public let path: String
    public let keys: [String]
    /// The bound directory it lies in, if any.
    public var vaultName: String?
    /// What to call the variables, as far as known. The same name in another vault has its own.
    public var meta: [String: KeyMeta] = [:]
    /// Those of level `asset`.
    public var assetKeys: Set<String> = []
}

/// What the user is asked to verify. Everything except `vaults` and `hints` comes from the kernel.
public struct ApprovalRequest: Identifiable, Sendable {
    public let id = UUID()
    public let operation: VaultOperation
    public let vaults: [VaultSummary]
    public let tier: EnvironmentTier
    /// The highest level among the requested variables.
    public let risk: RiskLevel
    /// Approving also lowers the level of the variables.
    public let lowersRisk: Bool
    /// Approving decrypts the variables for good and stores them as `config`.
    public let storesPlainText: Bool
    /// Approving deletes the whole file, not just the variables.
    public let removesFile: Bool
    /// What exactly is about to happen, line by line, where the variables alone do not tell. Safe to display.
    public let facts: [String]
    /// For a read, the first element is the absolute path that will be executed, not the name that was typed.
    public let command: [String]
    /// The typed name, when it differs from that path.
    public let typedName: String?
    /// The file behind that path, when it is a symlink.
    public let resolvedTarget: String?
    public let pristine: Bool
    public let chain: [ProcessNode]
    public let caller: CallerContext
    public let hints: RequestHints
    /// The bound directories, for naming the vaults.
    public let bindings: [VaultBinding]
    /// The master key that opens every vault of this request.
    public let keyName: String
    public let recipient: String?
    /// Preselected; the user's preference, or the longest that this request allows.
    public let grantDuration: GrantDuration
    /// The user's limit for reads of `standard` variables when the request was made.
    public let grantLimit: GrantLimit
    /// Preselected when the caller does not ask for a scope.
    public let defaultScope: GrantScope
    public let home: String

    init(
        operation: VaultOperation, vaults: [VaultSummary], tier: EnvironmentTier, risk: RiskLevel? = nil, lowersRisk: Bool = false, storesPlainText: Bool = false, removesFile: Bool = false, facts: [String] = [],
        command: [String],
        typedName: String? = nil, resolvedTarget: String? = nil, pristine: Bool = false, chain: [ProcessNode], origin: LaunchOrigin = .ordinary,
        hints: RequestHints = RequestHints(), bindings: [VaultBinding] = [],
        keyName: String, recipient: String? = nil, grantDuration: GrantDuration = .standard, grantLimit: GrantLimit = .standard, defaultScope: GrantScope = KeyOtterConfig.standardScope,
        home: String = userHomeDirectory()
    ) {
        self.operation = operation
        self.vaults = vaults
        self.tier = tier
        let risk = risk ?? (tier == .prod ? .asset : .standard)
        self.risk = risk
        self.lowersRisk = lowersRisk
        self.storesPlainText = storesPlainText
        (self.removesFile, self.facts) = (removesFile, facts)
        self.command = command
        self.typedName = typedName
        self.resolvedTarget = resolvedTarget
        self.pristine = pristine
        self.chain = chain
        caller = CallerContext(chain: chain, home: home, origin: origin)
        self.hints = hints
        self.bindings = bindings
        self.keyName = keyName
        self.recipient = recipient
        self.grantLimit = grantLimit
        self.grantDuration = min(grantDuration, grantLimit.longest(for: risk, operation))
        self.defaultScope = defaultScope
        self.home = home
    }

    /// Lowering a level and deleting are never repeated unseen: no earlier grant covers them, and they leave none.
    public var isOneTime: Bool { lowersRisk || operation == .remove || operation == .push }

    public func allows(_ scope: GrantScope) -> Bool {
        // `asset` variables are never opened up to everything a host runs.
        // A launch agent runs unattended, so writes are not either.
        scope == .once || (!isOneTime && caller.target(for: scope) != nil && !(scope == .host && risk == .asset) && !(caller.task != nil && operation != .read))
    }

    /// The four duration buttons in the approval window; the fourth follows `grantLimit`.
    public var durationOptions: [GrantDuration] { [.halfHour, .oneDay, .sevenDays, grantLimit.duration] }

    public func allows(_ duration: GrantDuration) -> Bool { !isOneTime && duration <= grantLimit.longest(for: risk, operation) }

    /// The preselected scope: what the caller asked for or the user prefers, or the nearest narrower one that is available.
    /// `asset` variables always start at a one-time approval, and so do writes unless the caller asks: the preference is about reading.
    public var initialScope: GrantScope {
        guard risk != .asset, !isOneTime else { return .once }
        let preferred = hints.scope ?? (operation == .write ? .once : defaultScope)
        let wanted = GrantScope.allCases.prefix { $0 != preferred } + [preferred]
        return wanted.last(where: allows) ?? .once
    }
}

public enum ApprovalDecision: Equatable, Sendable {
    case deny
    /// The duration means nothing for `once`.
    case allow(GrantScope, GrantDuration)
}

/// Strict FIFO: one request is presented at a time, and it stays at the head until authentication
/// has finished. The time to read a request starts when it is presented, but ends at `longestWait` after it was
/// queued at the latest. Callers block on their own thread. Authentication and what follows it come on top.
public final class ApprovalQueue: @unchecked Sendable {
    /// Called off the main thread with the request to present, or nil when the current one is done.
    public var onPresent: (@Sendable (ApprovalRequest?) -> Void)?

    private final class Entry {
        let id: UUID
        var decision: ApprovalDecision?
        var cancelled = false
        init(id: UUID) { self.id = id }
    }

    private static let capacity = 16
    private let condition = NSCondition()
    private var entries: [Entry] = []

    private let now: () -> TimeInterval

    public init(now: @escaping () -> TimeInterval = monotonicNow) { self.now = now }

    /// How long a request may stay in the queue altogether. Without a limit, a full queue that nobody answers
    /// would keep its callers for hours.
    static func longestWait(for timeout: TimeInterval) -> TimeInterval { max(timeout * 6, timeout >= 60 ? 3600 : 0) }

    /// - Parameters:
    ///   - timeout: how long the user has to decide, from the moment the request is presented.
    ///   - shortcut: returns a result without asking, e.g. when an earlier approval now covers this request.
    ///   - authorize: runs after the user allowed the request; receives the time left.
    func perform<T>(
        _ request: ApprovalRequest, timeout: TimeInterval, isAbandoned: () -> Bool,
        shortcut: () throws -> T?, authorize: (GrantScope, GrantDuration, TimeInterval) throws -> T
    ) throws -> T {
        let latest = now() + Self.longestWait(for: timeout)
        var deadline = latest
        let entry = Entry(id: request.id)
        var presented = false

        try enqueue(entry)
        defer {
            // Dismiss before leaving the queue, so the next request cannot be presented first.
            if presented { onPresent?(nil) }
            leave(entry)
        }

        while true {
            condition.lock()
            let (isHead, decision, cancelled) = (entries.first === entry, entry.decision, entry.cancelled)
            condition.unlock()

            if cancelled { throw Self.cancelledError }
            let remaining = deadline - now()
            if remaining <= 0 { throw Self.timeoutError }
            if isAbandoned() { throw KeyOtterError("调用方已退出", outcome: .cancelled) }
            if isHead {
                switch decision {
                case .deny: throw KeyOtterError("用户拒绝了请求", outcome: .denied)
                case .allow(let scope, let duration): return try authorize(scope, duration, remaining)
                case nil: break
                }
                if !presented {
                    if let result = try shortcut() { return result }
                    presented = true
                    deadline = min(now() + timeout, latest)
                    onPresent?(request)
                }
            }

            condition.lock()
            let isReady = entry.cancelled || (entries.first === entry && (entry.decision != nil || !presented))
            if !isReady { condition.wait(until: Date(timeIntervalSinceNow: min(0.2, deadline - now()))) }
            condition.unlock()
        }
    }

    /// Runs `work` when its turn comes, without presenting anything: nothing else in the queue asks for Touch ID in the
    /// meantime, and what comes after it can use its result.
    /// - Parameter timeout: how long to wait for the turn. `work` takes as long as it takes.
    func performTask<T>(timeout: TimeInterval, _ work: () throws -> T) throws -> T {
        let deadline = now() + timeout
        let entry = Entry(id: UUID())
        try enqueue(entry)
        defer { leave(entry) }
        while true {
            condition.lock()
            let (isHead, cancelled) = (entries.first === entry, entry.cancelled)
            let remaining = deadline - now()
            if !isHead, !cancelled, remaining > 0 { condition.wait(until: Date(timeIntervalSinceNow: min(0.2, remaining))) }
            condition.unlock()
            if cancelled { throw Self.cancelledError }
            if remaining <= 0 { throw Self.timeoutError }
            if isHead { return try work() }
        }
    }

    private static let cancelledError = KeyOtterError("请求已取消：KeyOtter 被锁定", outcome: .locked)
    private static let timeoutError = KeyOtterError("等待确认超时，已自动拒绝", outcome: .timeout)

    private func enqueue(_ entry: Entry) throws {
        condition.lock()
        defer { condition.unlock() }
        guard entries.count < Self.capacity else { throw KeyOtterError("等待确认的请求过多，请稍后再试") }
        entries.append(entry)
    }

    private func leave(_ entry: Entry) {
        condition.lock()
        entries.removeAll { $0 === entry }
        condition.broadcast()
        condition.unlock()
    }

    /// Only the first decision for the request at the head counts.
    public func decide(_ id: UUID, _ decision: ApprovalDecision) {
        condition.lock()
        defer { condition.unlock() }
        guard let head = entries.first, head.id == id, head.decision == nil else { return }
        head.decision = decision
        condition.broadcast()
    }

    /// Whether nobody is waiting for a decision or for Touch ID.
    public var isEmpty: Bool { count == 0 }

    var count: Int {
        condition.lock()
        defer { condition.unlock() }
        return entries.count
    }

    func cancelAll() {
        condition.lock()
        entries.forEach { $0.cancelled = true }
        condition.broadcast()
        condition.unlock()
    }
}
