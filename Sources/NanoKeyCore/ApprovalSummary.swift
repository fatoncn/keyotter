import Foundation

/// The wording of the approval window's first screen: short, free of PIDs and long paths. Whatever is
/// shortened here is shown in full in the window's details. Every string is safe to display.
public struct ApprovalSummary {
    public struct VaultLabel: Equatable {
        public let name: String
        /// Not in the default vault directory, so its name must not be mistaken for a vault that is.
        public let isExternal: Bool
    }

    private static let systemDirectories = ["/usr/bin", "/bin", "/usr/sbin", "/sbin", "/opt/homebrew", "/usr/local"]
    /// Usual as well, but shown with their path. Not all of /System: the writable data volume is mounted below it.
    private static let otherUsualDirectories = [
        "/System/Library", "/System/Applications", "/System/Cryptexes", "/Applications", "/nix/store"
    ]
    /// Where version managers and installers put a user's tools, relative to the home directory.
    private static let userToolDirectories = [
        ".local/bin", ".local/share", ".nvm", ".fnm", ".volta", ".asdf", ".mise", ".cargo/bin", ".rustup", ".bun",
        ".pyenv", ".rbenv", "go/bin", "Library/pnpm", "Applications"
    ]
    private let request: ApprovalRequest

    public init(_ request: ApprovalRequest) { self.request = request }

    // MARK: Who

    /// The program behind the request, e.g. "Claude".
    public var principal: String {
        let parent = request.chain.dropFirst().first { $0.identity.pid != 1 && !$0.name.isEmpty }
        return (request.caller.anchor ?? parent ?? request.chain.first).map(SessionAnchor.displayName) ?? "未知程序"
    }

    public var title: String { "\(principal) 请求\(request.operation == .write ? "写入" : "使用")密钥" }

    public var hostName: String? { request.caller.host.map(SessionAnchor.hostName) }

    public var source: String {
        let place: String = if let project = request.caller.projectDirectory, !Self.isTemporary(project) {
            DisplayText.plain((project as NSString).lastPathComponent)
        } else {
            request.caller.cwd.map(shortPath) ?? "工作目录未知"
        }
        return "\(hostName ?? principal) · \(place)"
    }

    // MARK: What

    public func label(for vault: VaultSummary) -> VaultLabel {
        Self.label(forVault: vault.path, defaultDirectory: request.defaultVaultDirectory, home: request.home)
    }

    /// `<default>/project/dev.yaml` becomes "project / dev"; anything elsewhere keeps its path.
    public static func label(
        forVault path: String, defaultDirectory: String?, home: String = userHomeDirectory()
    ) -> VaultLabel {
        guard let defaultDirectory, path.hasPrefix(defaultDirectory + "/") else {
            return VaultLabel(name: DisplayText.path(path, home: home), isExternal: true)
        }
        let relative = (String(path.dropFirst(defaultDirectory.count + 1)) as NSString).deletingPathExtension
        let name = relative.split(separator: "/").joined(separator: " / ")
        return VaultLabel(name: DisplayText.plain(name), isExternal: false)
    }

    public var command: String {
        guard let program = request.command.first else { return "" }
        let name = request.operation == .write ? "nanokey" : programName(program)
        let arguments = request.command.dropFirst().map { $0.hasPrefix("/") ? shortPath($0) : $0 }
        // Two lines are visible; the limit only keeps huge scripts out of the layout.
        return String(DisplayText.command([name] + arguments).prefix(400))
    }

    private func programName(_ path: String) -> String {
        let name = (path as NSString).lastPathComponent
        if Self.systemDirectories.contains(where: { DisplayText.isPath(path, inside: $0) }) { return name }
        guard let directory = trustedDirectory, DisplayText.isPath(path, inside: directory) else { return shortPath(path) }
        let relative = String(path.dropFirst(directory.count + 1))
        return relative == ".venv/bin/" + name ? ".venv/" + name : relative
    }

    /// The program, or the file behind it when it is a link, is neither installed in a usual place nor part of
    /// the project. A link counts by itself too: Python loads the packages found next to it.
    public var hasUnusualProgram: Bool {
        guard request.operation == .read else { return false }
        var usual = Self.systemDirectories + Self.otherUsualDirectories + [trustedDirectory].compactMap { $0 }
        if request.home.hasPrefix("/") { usual += Self.userToolDirectories.map { request.home + "/" + $0 } }
        return [request.command.first, request.resolvedTarget].compactMap { $0 }.contains { path in
            // The whole data volume is reachable below /System/Volumes. `realpath` keeps the caller's spelling
            // on a case-insensitive volume, so the comparison has to ignore case.
            path.lowercased().hasPrefix("/system/volumes/") || !usual.contains { DisplayText.isPath(path, inside: $0) }
        }
    }

    /// The caller chooses its working directory, so `/`, `/tmp` or `~` must not vouch for what is below it.
    private var trustedDirectory: String? { request.caller.projectDirectory }

    // MARK: How far

    public func title(of scope: GrantScope) -> String {
        scope == .host ? hostName.map { "整个 \($0)" } ?? "整个宿主" : scope.title
    }

    public func note(for scope: GrantScope) -> String {
        let count = Set(request.vaults.flatMap(\.keys)).count
        let use = "\(request.operation == .write ? "写" : "读")这 \(count) 个变量"
        let duration = request.grantDuration.title
        switch scope {
        case .once: return "仅放行这一次命令，执行后立即清内存。"
        case .session: return "\(duration)内当前 \(principal) 会话\(use)免弹窗，锁屏即失效。"
        case .project:
            let name = DisplayText.plain(((request.caller.projectDirectory ?? "") as NSString).lastPathComponent)
            return "\(duration)内 \(hostName ?? principal) 下 \(name) 内的会话\(use)免弹窗，锁屏即失效。"
        case .host: return "⚠️ \(duration)内 \(hostName ?? "宿主") 所有窗口/项目\(use)均免弹窗，锁屏即失效。"
        }
    }

    public func confirmation(for scope: GrantScope) -> String {
        scope == .once ? "Touch ID 单次放行" : "Touch ID 放行 (\(request.grantDuration.shortName))"
    }

    private func shortPath(_ path: String) -> String { DisplayText.path(path, home: request.home) }

    private static func isTemporary(_ path: String) -> Bool {
        ["/tmp", "/private/tmp", "/var", "/private/var"].contains { DisplayText.isPath(path, inside: $0) }
    }
}

/// Short texts about active grants, shared by the menu and `nanokey status`.
extension AgentStatus.Grant {
    public func summary(defaultDirectory: String?) -> String {
        let vault = ApprovalSummary.label(forVault: vaultPath, defaultDirectory: defaultDirectory).name
        let shown = keys.prefix(3).map(DisplayText.plain).joined(separator: ", ")
        let more = keys.count > 3 ? " +\(keys.count - 3)" : ""
        let action = operation == .write ? "写入 " : ""
        return "\(label) · \(action)\(vault) [\(shown)\(more)] · \(hasMixedExpiries ? "最长剩" : "剩") \(timeLeft)"
    }

    private var timeLeft: String {
        let (hours, minutes) = (secondsLeft / 60).quotientAndRemainder(dividingBy: 60)
        if hours == 0 { return "\(minutes) 分钟" }
        return "\(hours) 小时" + (minutes == 0 ? "" : " \(minutes) 分钟")
    }
}

extension AgentStatus {
    /// Says what is protected right now. "Locked" and "unlocked" were read as the state of the vaults.
    public var headline: String {
        if state == .uninitialized { return "未初始化" }
        return grants.isEmpty ? "受保护中 · 无活动免弹授权" : "免弹授权中（\(grants.count) 条）"
    }
}
