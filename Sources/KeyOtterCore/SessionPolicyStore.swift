import Foundation

public enum VaultOperation: String, Codable, Sendable {
    case read, write
    /// Changes nothing but risk levels.
    case risk
    /// Deletes variables, or a whole vault. Never covered by a grant, not even one for writes.
    case remove
    /// Publishes commits that delete something. Never covered by a grant either.
    case push
}

/// Decides which process a "this session" approval is bound to.
public enum SessionAnchor {
    private static let hostNames: Set<String> = [
        "launchd", "orca", "terminal", "iterm2", "ghostty", "warp", "wezterm", "wezterm-gui", "wezterm-mux-server",
        "alacritty", "kitty", "tmux", "screen", "zellij", "cursor", "code", "visual studio code", "electron",
        "xcode", "finder", "sshd"
    ]
    private static let shells: Set<String> = ["sh", "zsh", "bash", "dash", "fish"]
    /// `login` sits between Terminal or iTerm2 and the user's shell.
    private static let launchers: Set<String> = ["keyotter", "env", "timeout", "gtimeout", "nohup", "nice", "login"]
    private static let agents: Set<String> = ["claude", "codex", "antigravity", "gemini", "aider", "opencode", "goose"]
    private static let interpreters = ["node", "bun", "deno", "python"]
    private static let otherInterpreters: Set<String> = ["csh", "tcsh", "ksh", "ruby", "perl", "php", "osascript", "java"]

    /// A program that runs whatever it is given, so that its signature says nothing about what that is.
    /// - Parameter name: of the executable, or its signing identifier.
    static func isGeneric(_ name: String) -> Bool {
        let name = name.lowercased()
        // "com.apple.zsh" and "bash-5555494…" as well as "python3.13", whose dot must not count.
        let candidates = [name, name.split(separator: ".").last.map(String.init) ?? "", name.split(separator: "-").first.map(String.init) ?? ""]
        return candidates.contains { name in
            shells.contains(name) || launchers.contains(name) || otherInterpreters.contains(name) || interpreters.contains(where: name.hasPrefix)
        }
    }

    /// A process that may carry several unrelated sessions. Besides known names this covers anything
    /// shipped inside a GUI app bundle, and anything started directly by launchd (daemons, tmux servers, detached hosts).
    static func isHost(_ node: ProcessNode) -> Bool {
        let name = node.name.lowercased()
        if node.identity.pid == 1 || node.ppid <= 1 || node.path.isEmpty { return true }
        if hostNames.contains(name) || name.hasPrefix("itermserver") { return true }
        return applicationPath(of: node) != nil
    }

    /// The outermost application bundle, without ".app". Interpreters shipped as Python.app inside a framework,
    /// and Xcode's command-line tools, are ordinary command-line processes and belong to none.
    private static func applicationPath(of node: ProcessNode) -> String? {
        guard let bundle = node.path.range(of: ".app/Contents/"), !node.path[..<bundle.lowerBound].contains(".framework/"),
              !node.path[bundle.upperBound...].hasPrefix("Developer/") else { return nil }
        return String(node.path[..<bundle.lowerBound])
    }

    /// A known program that people work in, which settles that launchd did not start the caller as a job of its own.
    static func isInteractiveHost(_ node: ProcessNode) -> Bool {
        let (name, application) = (node.name.lowercased(), applicationName(of: node).lowercased())
        if node.identity.pid == 1 { return false }
        return hostNames.contains(name) || hostNames.contains(application) || ["iterm", "wezterm", "sshd"].contains(where: name.hasPrefix) || family(of: node) == "orca"
    }

    /// One-shot layers whose lifetime is a single command.
    static func isWrapper(_ node: ProcessNode) -> Bool {
        let name = node.name.lowercased()
        return launchers.contains(name) || (shells.contains(name) && runsInlineCommand(node.argv))
    }

    private static func runsInlineCommand(_ argv: [String]) -> Bool {
        var arguments = argv.dropFirst()
        while let argument = arguments.popFirst(), argument.hasPrefix("-") || argument.hasPrefix("+") {
            if argument == "--" || argument == "-" { return false }
            if argument == "--command" || argument.hasPrefix("--command=") { return true }
            if ["--rcfile", "--init-file", "-rcfile"].contains(argument) {
                _ = arguments.popFirst()
                continue
            }
            if argument.hasPrefix("--") { continue }
            if argument.hasPrefix("-"), argument.contains("c") { return true }
            if argument.hasSuffix("o") || argument.hasSuffix("O") { _ = arguments.popFirst() }
        }
        return false
    }

    /// A coding agent. The executable name is not enough: installers may name the file after its version,
    /// and script-based agents run as `node <script>`. The arguments are chosen by the process itself,
    /// but claiming to be an agent can only move the anchor inwards, to a narrower grant.
    static func isAgent(_ node: ProcessNode) -> Bool { agentName(of: node) != nil }

    private static func agentName(of node: ProcessNode) -> String? {
        [node.name, node.argv.first, interpretedProgram(node)].compactMap { $0 }.lazy.map {
            var name = ($0 as NSString).lastPathComponent.lowercased()
            for suffix in [".js", ".mjs", ".cjs"] where name.hasSuffix(suffix) { name.removeLast(suffix.count) }
            return name
        }.first(where: agents.contains)
    }

    /// For headlines: "Claude" for a coding agent, otherwise the executable's name.
    static func displayName(of node: ProcessNode) -> String {
        agentName(of: node)?.capitalized ?? DisplayText.plain(node.name)
    }

    /// The script or module an interpreter was started with, skipping the interpreter's own options.
    private static func interpretedProgram(_ node: ProcessNode) -> String? {
        let name = node.name.lowercased()
        guard interpreters.contains(where: name.hasPrefix) else { return nil }
        let isPython = name.hasPrefix("python")
        let inlineCode: Set<String> = isPython ? ["-c"] : ["-e", "--eval", "-p", "--print"]
        let takesValue: Set<String> = isPython
            ? ["-W", "-X"] : ["-r", "--require", "--import", "--loader", "--experimental-loader"]
        var arguments = node.argv.dropFirst()
        while let argument = arguments.popFirst() {
            if inlineCode.contains(argument) { return nil }
            if argument == "--" || (isPython && argument == "-m") { return arguments.first }
            if takesValue.contains(argument) {
                _ = arguments.popFirst()
            } else if !argument.hasPrefix("-") {
                return argument
            }
        }
        return nil
    }

    /// The first entry is the verified CLI, which itself lives inside KeyOtter.app and is never a host.
    static func session(of chain: [ProcessNode]) -> ArraySlice<ProcessNode> {
        let end = chain.dropFirst().firstIndex(where: isHost) ?? chain.endIndex
        return chain[..<end]
    }

    /// The process to bind to, or nil when only a one-time approval is safe. Prefers a coding agent, then
    /// the outermost process below the host, because inner ones such as `npm` or `make` end with the command.
    public static func select(from chain: [ProcessNode]) -> ProcessNode? {
        let session = session(of: chain)
        let candidates = session.dropFirst()  // never the client itself
        if let agent = candidates.last(where: isAgent) { return agent }
        if let worker = candidates.last(where: { !isWrapper($0) }) { return worker }
        // Only wrappers below the host: bind to the one directly beneath it.
        return session.count < chain.count ? candidates.last : nil
    }

    /// The application, multiplexer or orchestrator around the session, or nil when there is only launchd.
    /// Applications put helpers between themselves and a session, often one per session, so this climbs
    /// to the outermost process of the same application.
    static func host(of chain: [ProcessNode]) -> ProcessNode? {
        guard var index = chain.dropFirst().firstIndex(where: isHost) else { return nil }
        while index + 1 < chain.endIndex, isHost(chain[index + 1]), family(of: chain[index + 1]) == family(of: chain[index]) {
            index += 1
        }
        let host = chain[index]
        return host.identity.pid == 1 || host.name.isEmpty ? nil : host
    }

    /// The outermost bundle's name, or the executable's name for a host that is not an application.
    static func hostName(of node: ProcessNode) -> String {
        let name = applicationName(of: node)
        switch family(of: node) {
        case "orca": return "Orca"
        case "iterm", "iterm2": return "iTerm2"
        default: return DisplayText.plain(name.hasPrefix("iTermServer") ? "iTerm2" : name)
        }
    }

    private static func applicationName(of node: ProcessNode) -> String {
        applicationPath(of: node).map { ($0 as NSString).lastPathComponent } ?? node.name
    }

    /// "Orca" and "Orca Agents" are one application.
    private static func family(of node: ProcessNode) -> String {
        applicationName(of: node).lowercased().split { $0 == " " || $0 == "-" }.first.map(String.init) ?? ""
    }
}

/// How far one approval reaches, narrowest first.
public enum GrantScope: String, Codable, CaseIterable, Sendable {
    case once, session, project, host

    public var title: String {
        switch self {
        case .once: "仅本次"
        case .session: "当前会话"
        case .project: "当前项目"
        case .host: "整个应用"
        }
    }
}

/// What a grant is bound to. `once` leaves no grant, so it has no target.
public enum GrantTarget: Hashable, Sendable {
    case session(ProcessIdentity)
    /// Callers below `owner` (the host, or the session when there is no host) working inside `directory`.
    case project(owner: ProcessIdentity, directory: String)
    case host(ProcessIdentity)
    /// The processes of one launch agent, for as long as none of its files changes. In the place of `host`.
    case launchAgent(owner: ProcessIdentity, binding: LaunchAgentBinding)

    var owner: ProcessIdentity {
        switch self {
        case .session(let owner), .project(let owner, _), .host(let owner), .launchAgent(let owner, _): owner
        }
    }

    var task: LaunchAgentBinding? { if case .launchAgent(_, let binding) = self { binding } else { nil } }

    func withOwner(_ owner: ProcessIdentity) -> GrantTarget {
        switch self {
        case .session: .session(owner)
        case .project(_, let directory): .project(owner: owner, directory: directory)
        case .host: .host(owner)
        case .launchAgent(_, let binding): .launchAgent(owner: owner, binding: binding)
        }
    }

    public var scope: GrantScope {
        switch self {
        case .session: .session
        case .project: .project
        case .host, .launchAgent: .host
        }
    }
}

/// Where a request comes from, derived only from a freshly read kernel process chain.
public struct CallerContext: Sendable {
    public let anchor: ProcessNode?
    public let host: ProcessNode?
    public let cwd: String?
    /// The working directory, when it is specific enough to stand for a project.
    public let projectDirectory: String?
    /// `ordinary` unless somebody looked, which only the agent does.
    public let origin: LaunchOrigin
    private let session: Set<ProcessIdentity>
    /// Whether launchd started the CLI itself, or a script became it.
    private let isLaunchedDirectly: Bool
    /// The code requirements that the running host was just found to satisfy.
    var hostRequirements: Set<Data> = []

    public init(chain: [ProcessNode], home: String = userHomeDirectory(), origin: LaunchOrigin = .ordinary) {
        self.origin = origin
        if case .task(let root, _) = origin {
            (anchor, host, isLaunchedDirectly) = (nil, root, root.identity == chain.first?.identity)
        } else {
            (anchor, host, isLaunchedDirectly) = (SessionAnchor.select(from: chain), SessionAnchor.host(of: chain), false)
        }
        cwd = chain.first?.cwd
        projectDirectory = Self.projectDirectory(cwd, home: home)
        session = Set(SessionAnchor.session(of: chain).map(\.identity))
    }

    /// The launch agent it belongs to, once that is certain.
    public var task: LaunchAgentBinding? { if case .task(_, let binding) = origin { binding } else { nil } }

    /// Nil for directories that unrelated work shares: system and temporary ones, the home directory and its
    /// parents, and the folders in it where files from everywhere end up.
    static func projectDirectory(_ cwd: String?, home: String) -> String? {
        guard let cwd, cwd.hasPrefix("/") else { return nil }
        let depth = cwd.split(separator: "/").count
        guard depth >= 3, cwd != "/private/var/tmp", !DisplayText.isPath(home, inside: cwd) else { return nil }
        // Every user's `$TMPDIR` is /private/var/folders/xx/yyyy/T.
        let isTemporary = ["/private/var/folders", "/var/folders"].contains { DisplayText.isPath(cwd, inside: $0) }
        guard !isTemporary || depth > 6 else { return nil }
        if home.hasPrefix("/") {
            guard !["/Desktop", "/Library", "/Documents"].contains(where: { cwd == home + $0 }),
                  !["/Downloads", "/Library/Caches", "/Public"].contains(where: { DisplayText.isPath(cwd, inside: home + $0) })
            else { return nil }
        }
        return cwd
    }

    public func target(for scope: GrantScope) -> GrantTarget? {
        switch origin {
        case .ordinary: break
        case .refused: return nil
        case .task(let root, let binding): return scope == .host ? .launchAgent(owner: root.identity, binding: binding) : nil
        }
        switch scope {
        case .once: return nil
        case .session: return anchor.map { .session($0.identity) }
        case .project:
            guard let owner = host ?? anchor, let projectDirectory else { return nil }
            return .project(owner: owner.identity, directory: projectDirectory)
        case .host: return host.map { .host($0.identity) }
        }
    }

    /// - Parameter requirement: lets another instance of the same program take the owner's place.
    func isCovered(by target: GrantTarget, requirement: Data? = nil) -> Bool {
        let isSameProgram = host != nil && requirement.map(hostRequirements.contains) == true
        // Neither kind of caller ever uses a grant of the other.
        if case .launchAgent(let owner, let binding) = target {
            // The CLI has proved what it is before it was let in, and may have been updated since the approval.
            return binding == task && (isLaunchedDirectly || isSameProgram || host?.identity == owner)
        }
        guard origin == .ordinary else { return false }
        switch target {
        case .session(let owner): return session.contains(owner)
        case .project(let owner, let directory):
            guard let cwd, isSameProgram || host?.identity == owner || session.contains(owner) else { return false }
            return DisplayText.isPath(cwd, inside: directory)
        case .host(let owner): return isSameProgram || host?.identity == owner
        case .launchAgent: return false
        }
    }

    /// Who a grant covers, for the menu and `keyotter status`.
    func label(for target: GrantTarget) -> String {
        let hostName = host.map(SessionAnchor.hostName)
        switch target {
        case .session: return (anchor.map(SessionAnchor.displayName) ?? "") + " 会话"
        case .project(_, let directory):
            let name = DisplayText.plain((directory as NSString).lastPathComponent)
            return "项目 \(name)（\(hostName ?? anchor.map(SessionAnchor.displayName) ?? "")）"
        case .host: return "整个 \(hostName ?? "")"
        case .launchAgent(_, let binding): return binding.title
        }
    }
}

public struct SessionGrant: Identifiable, Sendable {
    public let id: String
    public fileprivate(set) var target: GrantTarget
    public let label: String
    /// Set for a grant that outlives its owner: any running program that satisfies this may use it.
    let requirement: Data?
    /// The master key this grant may use.
    public let keyName: String
    /// The bound directory the vault was in when it was approved.
    public let vaultName: String?
    public let vaultPath: String
    public let operation: VaultOperation
    /// The highest level in the approved request.
    public let risk: RiskLevel
    /// The vault's bytes when a read was approved. Empty for writes, which change them.
    let vaultDigest: Data
    /// The approved values, only for `standard` reads. They make the master key unnecessary.
    fileprivate(set) var cachedValues: [String: SecretBuffer]
    /// When each approved key expires. Every key keeps the time it was approved for.
    public fileprivate(set) var keyExpiries: [String: TimeInterval]
    /// When the approval behind each expiry was given.
    fileprivate var keyApprovals: [String: TimeInterval]

    public var allowedKeys: Set<String> { Set(keyExpiries.keys) }
    /// When the last key expires, and the grant with it.
    public var expiresAt: TimeInterval { keyExpiries.values.max() ?? 0 }
    public var hasMixedExpiries: Bool { Set(keyExpiries.values).count > 1 }
    /// Such a grant is served from `cachedValues` and stays valid while the screen is locked.
    public var outlivesScreenLock: Bool { risk < .asset && operation == .read }

    fileprivate mutating func drop(_ keys: some Sequence<String>) {
        for key in keys {
            cachedValues.removeValue(forKey: key)?.wipe()
            keyExpiries[key] = nil
            keyApprovals[key] = nil
        }
    }
}

/// In-memory approvals. Not thread-safe; `AgentService` serialises access.
public struct SessionPolicyStore {
    /// For callers that name no duration: the longest that is allowed for every level and operation.
    public static let lifetime = GrantDuration.strictLimit.seconds
    private var grants: [SessionGrant] = []
    private let now: () -> TimeInterval

    public init(now: @escaping () -> TimeInterval = monotonicNow) { self.now = now }

    /// Approving more keys for the same target, master key, vault, operation and level adds them to the existing grant.
    /// Approving a key again never shortens it, and with the same end the latest approval counts, as in `PersistedGrants`.
    /// A grant for other contents of the vault is replaced.
    /// - Parameters:
    ///   - lifetime: from now on, infinite for one without an end.
    ///   - age: how long ago it was approved.
    ///   - id: for a new grant.
    /// - Returns: the grant's id.
    @discardableResult
    public mutating func add(
        _ target: GrantTarget, label: String, keyName: String, vaultName: String? = nil, vaultPath: String,
        operation: VaultOperation, keys: Set<String>, lifetime: TimeInterval = Self.lifetime,
        risk: RiskLevel = .standard, vaultDigest: Data = Data(), values: [String: SecretBuffer] = [:],
        requirement: Data? = nil, age: TimeInterval = 0, id: String? = nil
    ) -> String {
        removeExpired()
        let expiresAt = now() + lifetime
        let expiries = Dictionary(uniqueKeysWithValues: keys.map { ($0, expiresAt) })
        let isSame = { (grant: SessionGrant) in
            grant.keyName == keyName && grant.requirement == requirement && grant.vaultName == vaultName
                && (grant.target == target || (requirement != nil && grant.target.withOwner(target.owner) == target))
                && grant.vaultPath == vaultPath && grant.operation == operation && grant.risk == risk
        }
        remove { isSame($0) && $0.vaultDigest != vaultDigest }
        if let index = grants.firstIndex(where: isSame) {
            grants[index].target = target
            for key in keys {
                let (expiry, approval) = (grants[index].keyExpiries[key] ?? -.infinity, now() - age)
                guard expiry <= expiresAt else { continue }
                let latest = expiry == expiresAt ? max(approval, grants[index].keyApprovals[key] ?? approval) : approval
                (grants[index].keyExpiries[key], grants[index].keyApprovals[key]) = (expiresAt, latest)
            }
            for (key, value) in values { grants[index].cachedValues.updateValue(value, forKey: key)?.wipe() }
            return grants[index].id
        }
        let id = id ?? UUID().uuidString.prefix(8).lowercased()
        grants.append(SessionGrant(
            id: id, target: target, label: label, requirement: requirement, keyName: keyName,
            vaultName: vaultName, vaultPath: vaultPath, operation: operation, risk: risk, vaultDigest: vaultDigest,
            cachedValues: values, keyExpiries: expiries, keyApprovals: expiries.mapValues { _ in now() - age }
        ))
        return id
    }

    /// The requested keys with their cached values, or with nil where the master key is needed. Nil unless grants
    /// cover every key at its current level and, for a read, the vault's current bytes.
    /// `caller` must come from a chain freshly read from the kernel for this very request.
    func coverage(
        of keys: [String: RiskLevel], for caller: CallerContext, keyName: String, vaultPath: String, operation: VaultOperation,
        vaultDigest: Data = Data()
    ) -> [String: SecretBuffer?]? {
        let covering = active.filter {
            $0.keyName == keyName && $0.vaultPath == vaultPath && $0.operation == operation && $0.vaultDigest == vaultDigest
                && caller.isCovered(by: $0.target, requirement: $0.requirement)
        }
        var result: [String: SecretBuffer?] = [:]
        for (key, risk) in keys {
            let grants = covering.filter { $0.risk >= risk && $0.allowedKeys.contains(key) }
            guard !grants.isEmpty else { return nil }
            result.updateValue(grants.lazy.compactMap { $0.cachedValues[key] }.first, forKey: key)
        }
        return result
    }

    /// The grants that still cover something, with only the keys that have not expired.
    public var active: [SessionGrant] {
        let now = now()
        return grants.compactMap { grant in
            var grant = grant
            grant.keyExpiries = grant.keyExpiries.filter { $0.value > now }
            return grant.keyExpiries.isEmpty ? nil : grant
        }
    }

    /// Like every removal below, wipes the cached values at once and tells whether anything was removed.
    @discardableResult
    public mutating func removeExpired() -> Bool {
        let now = now()
        return drop { grant in grant.keyExpiries.filter { $0.value <= now }.map(\.key) }
    }

    /// Applies a new limit to approved `standard` reads, counted from when each key was approved.
    @discardableResult
    mutating func tighten(to limit: TimeInterval) -> Bool {
        var isChanged = false
        for index in grants.indices where grants[index].outlivesScreenLock {
            for (key, expiry) in grants[index].keyExpiries {
                guard let approval = grants[index].keyApprovals[key], approval + limit < expiry else { continue }
                grants[index].keyExpiries[key] = approval + limit
                isChanged = true
            }
        }
        return removeExpired() || isChanged
    }

    /// Drops the grants for vaults that belong to another vault directory than when they were approved, or to none.
    @discardableResult
    mutating func removeRebound(_ config: KeyOtterConfig) -> Bool {
        drop { config.vault(containing: $0.vaultPath)?.name == $0.vaultName ? [] : Array($0.keyExpiries.keys) }
    }

    /// Drops the grants of sessions and hosts that are gone. Nothing can use those any more, unless another instance may.
    @discardableResult
    mutating func removeExited(isAlive: (ProcessIdentity) -> Bool) -> Bool {
        drop { $0.requirement != nil || isAlive($0.target.owner) ? [] : Array($0.keyExpiries.keys) }
    }

    /// Drops what no longer matches a vault: reads of other contents, and keys whose level was raised since.
    @discardableResult
    mutating func removeOutdated(vaultPath: String, vaultDigest: Data, level: (String) -> RiskLevel) -> Bool {
        drop { grant in
            guard grant.vaultPath == vaultPath else { return [] }
            if grant.operation == .read, grant.vaultDigest != vaultDigest { return Array(grant.keyExpiries.keys) }
            return grant.keyExpiries.keys.filter { level($0) > grant.risk }
        }
    }

    /// Drops the grants of launch agents that are not what they were.
    @discardableResult
    mutating func removeTasks(where isRemoved: (LaunchAgentBinding) -> Bool) -> Bool {
        drop { $0.target.task.map(isRemoved) == true ? Array($0.keyExpiries.keys) : [] }
    }

    /// Drops every grant for a vault that is gone, writes included: they must not open a new file in its place.
    @discardableResult
    mutating func removeAll(of vaultPath: String) -> Bool {
        drop { $0.vaultPath == vaultPath ? Array($0.keyExpiries.keys) : [] }
    }

    private mutating func drop(_ keys: (SessionGrant) -> [String]) -> Bool {
        var isChanged = false
        for index in grants.indices {
            let dropped = keys(grants[index])
            grants[index].drop(dropped)
            isChanged = isChanged || !dropped.isEmpty
        }
        grants.removeAll { $0.keyExpiries.isEmpty }
        return isChanged
    }

    private mutating func remove(where isRemoved: (SessionGrant) -> Bool) {
        _ = drop { isRemoved($0) ? Array($0.keyExpiries.keys) : [] }
    }

    @discardableResult
    public mutating func revoke(id: String) -> Bool {
        let before = grants.count
        remove { $0.id == id }
        return grants.count < before
    }

    public mutating func removeAll() { remove { _ in true } }

    /// Everything but approved `standard` reads.
    mutating func removeForScreenLock() { remove { !$0.outlivesScreenLock } }
}
