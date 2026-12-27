import Foundation

public enum VaultOperation: String, Codable, Sendable {
    case read, write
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
    private static let launchers: Set<String> = ["nanokey", "env", "timeout", "gtimeout", "nohup", "nice", "login"]
    private static let agents: Set<String> = ["claude", "codex", "antigravity", "gemini", "aider", "opencode", "goose"]
    private static let interpreters = ["node", "bun", "deno", "python"]

    /// A process that may carry several unrelated sessions. Besides known names this covers anything
    /// shipped inside a GUI app bundle, and anything started directly by launchd (daemons, tmux servers, detached hosts).
    static func isHost(_ node: ProcessNode) -> Bool {
        let name = node.name.lowercased()
        if node.identity.pid == 1 || node.ppid <= 1 || node.path.isEmpty { return true }
        if hostNames.contains(name) || name.hasPrefix("itermserver") { return true }
        guard let bundle = node.path.range(of: ".app/Contents/") else { return false }
        // Interpreters shipped as Python.app inside a framework, and Xcode's command-line tools,
        // are ordinary command-line processes.
        return !node.path[..<bundle.lowerBound].contains(".framework/")
            && !node.path[bundle.upperBound...].hasPrefix("Developer/")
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
    static func isAgent(_ node: ProcessNode) -> Bool {
        var candidates = [node.name] + node.argv.prefix(1)
        if interpreters.contains(where: node.name.lowercased().hasPrefix) { candidates += node.argv.dropFirst().prefix(1) }
        return candidates.contains {
            let name = ($0 as NSString).lastPathComponent.lowercased()
            return agents.contains(name.hasSuffix(".js") ? String(name.dropLast(3)) : name)
        }
    }

    /// The first entry is the verified CLI, which itself lives inside NanoKey.app and is never a host.
    static func session(of chain: [ProcessNode]) -> ArraySlice<ProcessNode> {
        let end = chain.dropFirst().firstIndex(where: isHost) ?? chain.endIndex
        return chain[..<end]
    }

    /// The process to bind to, or nil when only a one-time approval is safe. Prefers a coding agent, then
    /// the outermost process below the host, because inner ones such as `npm` or `make` end with the command.
    public static func select(from chain: [ProcessNode]) -> ProcessNode? {
        let session = session(of: chain)
        if let agent = session.last(where: isAgent) { return agent }
        if let worker = session.last(where: { !isWrapper($0) }) { return worker }
        // Only wrappers below the host: bind to the one directly beneath it, never to the client itself.
        return session.count > 1 && session.count < chain.count ? session.last : nil
    }
}

public struct SessionGrant: Identifiable, Equatable, Sendable {
    public let id: String
    public let anchor: ProcessIdentity
    public let anchorName: String
    public let vaultPath: String
    public let operation: VaultOperation
    public let expiresAt: TimeInterval
}

/// In-memory session approvals. Not thread-safe; `AgentService` serialises access.
public struct SessionPolicyStore {
    public static let lifetime: TimeInterval = 2 * 60 * 60
    private var grants: [SessionGrant] = []
    private let now: () -> TimeInterval

    public init(now: @escaping () -> TimeInterval = monotonicNow) { self.now = now }

    public mutating func add(anchor: ProcessNode, vaultPath: String, operation: VaultOperation) {
        grants.removeAll { $0.anchor == anchor.identity && $0.vaultPath == vaultPath && $0.operation == operation }
        grants.append(SessionGrant(
            id: UUID().uuidString.prefix(8).lowercased(), anchor: anchor.identity, anchorName: anchor.name,
            vaultPath: vaultPath, operation: operation, expiresAt: now() + Self.lifetime
        ))
    }

    /// `chain` must be freshly read from the kernel for this very request.
    public func allows(_ chain: [ProcessNode], vaultPath: String, operation: VaultOperation) -> Bool {
        let live = Set(SessionAnchor.session(of: chain).map(\.identity))
        return active.contains {
            live.contains($0.anchor) && $0.vaultPath == vaultPath && $0.operation == operation
        }
    }

    public var active: [SessionGrant] { grants.filter { $0.expiresAt > now() } }

    public mutating func removeExpired() { grants = active }

    @discardableResult
    public mutating func revoke(id: String) -> Bool {
        let before = grants.count
        grants.removeAll { $0.id == id }
        return grants.count < before
    }

    public mutating func removeAll() { grants.removeAll() }
}
