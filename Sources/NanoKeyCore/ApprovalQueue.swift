import Foundation

public struct VaultSummary: Equatable, Sendable {
    public let path: String
    public let keys: [String]
    /// The bound directory it lies in, if any.
    public var vaultName: String?
}

/// What the user is asked to verify. Everything except `vaults` and `hints` comes from the kernel.
public struct ApprovalRequest: Identifiable, Sendable {
    public let id = UUID()
    public let operation: VaultOperation
    public let vaults: [VaultSummary]
    public let tier: EnvironmentTier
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
    /// How long the grant lasts, limited for production and fixed when the request arrives so that the user gets what the window says.
    public let grantDuration: GrantDuration
    /// Preselected when the caller does not ask for a scope.
    public let defaultScope: GrantScope
    public let home: String

    init(
        operation: VaultOperation, vaults: [VaultSummary], tier: EnvironmentTier, command: [String],
        typedName: String? = nil, resolvedTarget: String? = nil, pristine: Bool = false, chain: [ProcessNode],
        hints: RequestHints = RequestHints(), bindings: [VaultBinding] = [],
        keyName: String = KeyStore.defaultName, recipient: String? = nil, grantDuration: GrantDuration = .standard, defaultScope: GrantScope = NanoKeyConfig.standardScope,
        home: String = userHomeDirectory()
    ) {
        self.operation = operation
        self.vaults = vaults
        self.tier = tier
        self.command = command
        self.typedName = typedName
        self.resolvedTarget = resolvedTarget
        self.pristine = pristine
        self.chain = chain
        caller = CallerContext(chain: chain, home: home)
        self.hints = hints
        self.bindings = bindings
        self.keyName = keyName
        self.recipient = recipient
        self.grantDuration = grantDuration.limited(for: tier)
        self.defaultScope = defaultScope
        self.home = home
    }

    public func allows(_ scope: GrantScope) -> Bool {
        // Production secrets are never opened up to everything a host runs.
        scope == .once || (caller.target(for: scope) != nil && !(scope == .host && tier == .prod))
    }

    /// The preselected scope: what the caller asked for or the user prefers, or the nearest narrower one that is available.
    /// Production always starts at a one-time approval.
    public var initialScope: GrantScope {
        guard tier != .prod else { return .once }
        let preferred = hints.scope ?? defaultScope
        let wanted = GrantScope.allCases.prefix { $0 != preferred } + [preferred]
        return wanted.last(where: allows) ?? .once
    }
}

public enum ApprovalDecision: Equatable, Sendable {
    case deny
    case allow(GrantScope)
}

/// Strict FIFO: one request is presented at a time, and it stays at the head until authentication
/// has finished. Callers block on their own thread and always return by the deadline.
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

    public init() {}

    /// - Parameters:
    ///   - shortcut: returns a result without asking, e.g. when an earlier approval now covers this request.
    ///   - authorize: runs after the user allowed the request; receives the time left.
    func perform<T>(
        _ request: ApprovalRequest, timeout: TimeInterval, isAbandoned: () -> Bool,
        shortcut: () -> T?, authorize: (GrantScope, TimeInterval) throws -> T
    ) throws -> T {
        let deadline = monotonicNow() + timeout
        let entry = Entry(id: request.id)
        var presented = false

        condition.lock()
        guard entries.count < Self.capacity else {
            condition.unlock()
            throw NanoKeyError("等待确认的请求过多，请稍后再试")
        }
        entries.append(entry)
        condition.unlock()

        defer {
            // Dismiss before leaving the queue, so the next request cannot be presented first.
            if presented { onPresent?(nil) }
            condition.lock()
            entries.removeAll { $0 === entry }
            condition.broadcast()
            condition.unlock()
        }

        while true {
            condition.lock()
            let (isHead, decision, cancelled) = (entries.first === entry, entry.decision, entry.cancelled)
            condition.unlock()

            if cancelled { throw NanoKeyError("请求已取消：NanoKey 被锁定") }
            let remaining = deadline - monotonicNow()
            if remaining <= 0 { throw NanoKeyError("等待确认超时，已自动拒绝") }
            if isAbandoned() { throw NanoKeyError("调用方已退出") }
            if isHead {
                switch decision {
                case .deny: throw NanoKeyError("用户拒绝了请求")
                case .allow(let scope): return try authorize(scope, remaining)
                case nil: break
                }
                if !presented {
                    if let result = shortcut() { return result }
                    presented = true
                    onPresent?(request)
                }
            }

            condition.lock()
            let isReady = entry.cancelled || (entries.first === entry && (entry.decision != nil || !presented))
            if !isReady { condition.wait(until: Date(timeIntervalSinceNow: min(0.2, remaining))) }
            condition.unlock()
        }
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
