import Foundation

/// The wording of the approval window's first screen: short, free of PIDs and long paths. Whatever is
/// shortened here is shown in full in the window's details. Every string is safe to display.
public struct ApprovalSummary {
    public struct VaultLabel: Equatable {
        public let name: String
        /// Not in a bound vault directory, so its name must not be mistaken for a vault that is.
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

    public var title: String {
        switch request.operation {
        case .read: "\(principal) 请求使用密钥"
        case .write: "\(principal) 请求写入密钥" + (request.lowersRisk ? "并降低等级" : "")
        case .risk: "\(principal) 请求降低危险等级"
        case .remove: "\(principal) 请求删除" + (request.removesFile ? "整个密钥文件" : "密钥")
        case .push: "\(principal) 请求推送含删除的改动"
        }
    }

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
        Self.label(forVault: vault.path, in: request.bindings, home: request.home)
    }

    /// `project/dev.yaml` in a vault directory becomes "project / dev", or "work · project / dev" when "work" is not the
    /// only one; anything elsewhere keeps its path.
    public static func label(forVault path: String, in bindings: [VaultBinding], home: String = userHomeDirectory()) -> VaultLabel {
        for binding in bindings {
            guard let relative = VaultBinding.relativePath(of: path, below: binding.path) else { continue }
            return VaultLabel(name: name(ofVault: relative, in: bindings.count > 1 ? binding.name : nil), isExternal: false)
        }
        return VaultLabel(name: DisplayText.path(path, home: home), isExternal: true)
    }

    public static func name(ofVault relativePath: String, in vaultName: String?) -> String {
        let parts = (relativePath as NSString).deletingPathExtension.split(separator: "/")
        return (vaultName.map { $0 + " · " } ?? "") + DisplayText.plain(parts.joined(separator: " / "))
    }

    private var variableCount: Int { request.vaults.map(\.keys.count).reduce(0, +) }

    public var overview: String { "共 \(request.vaults.count) 个保险库 · \(variableCount) 个变量" }

    /// For a name that is in several vaults, of which only one value reaches the command.
    public var overlapNote: String? {
        Set(request.vaults.flatMap(\.keys)).count < variableCount ? "同名变量以后面的文件为准" : nil
    }

    /// Which vault directory and master key are at stake, e.g. "密钥库 work · 主密钥 work".
    public var keySource: String {
        var names: [String] = []
        for vault in request.vaults {
            let name = vault.vaultName ?? "未绑定"
            if !names.contains(name) { names.append(name) }
        }
        return "密钥库 \(names.joined(separator: "、")) · 主密钥 \(request.keyName)"
    }

    /// What the system's Touch ID prompt says.
    public var authenticationReason: String {
        let action = switch request.operation {
        case .remove: request.removesFile ? "删除整个密钥文件" : "删除密钥"
        case .push: "推送含删除的改动"
        case _ where request.storesPlainText: "把密钥改为明文配置"
        default: request.lowersRisk ? "把资产类密钥降为普通" : "使用保险库密钥"
        }
        return "允许 \(principal) \(action)（\(keySource)）"
    }

    public var command: String {
        guard let program = request.command.first else { return "" }
        let name = request.operation != .read ? "keyotter" : programName(program)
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

    /// Shown in red below the choices.
    public var warning: String? {
        if request.operation == .remove { return "删除后 KeyOtter 无法恢复，只能从 Git 历史或备份找回，请核对名称和文件后再放行。" }
        if request.operation == .push { return "推送后，其他设备拉取时也会删掉这些内容，请核对后再放行。" }
        if request.storesPlainText { return "改为配置后，值以明文存进 .keyotter.json 并随 Git 同步，之后读写都不再确认，请核对后再放行。" }
        if request.lowersRisk { return "降为普通后，免弹授权\(request.grantLimit == .always ? "可以不限时长" : "最长 \(request.grantLimit.title)")，锁屏也不清空，请核对后再放行。" }
        return request.risk == .asset ? "这是资产类密钥，锁屏即清空授权，请核对命令后再放行。" : nil
    }

    public func note(for scope: GrantScope, lasting duration: GrantDuration) -> String {
        // Lowering a level is only ever approved once, whatever scope is asked about.
        if request.operation == .risk { return "仅确认这一次危险等级修改，不保留免弹授权，验证后立即清内存。" }
        if request.operation == .remove { return "仅放行这一次删除，不保留免弹授权，执行后立即清内存。" }
        if request.operation == .push { return "仅确认这一次推送，不保留免弹授权，验证后立即清内存。" }
        if request.lowersRisk { return "仅放行这一次写入并降低等级，不保留免弹授权，执行后立即清内存。" }
        let use = "\(request.operation == .write ? "写" : "读")这 \(variableCount) 个变量"
        let duration = duration == .always ? "始终允许" : "\(duration.title)内"
        let end = request.risk < .asset && request.operation == .read ? "锁屏与休眠继续有效。" : "锁屏即失效。"
        switch scope {
        case .once: return "仅放行这一次命令，执行后立即清内存。"
        case .session: return "\(duration)当前 \(principal) 会话\(use)免弹窗，\(end)"
        case .project:
            let name = DisplayText.plain(((request.caller.projectDirectory ?? "") as NSString).lastPathComponent)
            return "\(duration) \(hostName ?? principal) 下 \(name) 内的会话\(use)免弹窗，\(end)"
        case .host: return "⚠️ \(duration) \(hostName ?? "宿主") 所有窗口/项目\(use)均免弹窗，\(end)"
        }
    }

    public func confirmation(for scope: GrantScope, lasting duration: GrantDuration) -> String {
        scope == .once ? "Touch ID 单次放行" : "Touch ID 放行 (\(duration == .always ? duration.title : duration.shortName))"
    }

    private func shortPath(_ path: String) -> String { DisplayText.path(path, home: request.home) }

    private static func isTemporary(_ path: String) -> Bool {
        ["/tmp", "/private/tmp", "/var", "/private/var"].contains { DisplayText.isPath(path, inside: $0) }
    }
}

/// Short texts about active grants for `keyotter status`, and shorter ones for the menu.
extension AgentStatus.Grant {
    public func summary(in bindings: [VaultBinding]) -> String {
        let shown = keys.prefix(3).map(DisplayText.plain).joined(separator: ", ")
        let more = keys.count > 3 ? " +\(keys.count - 3)" : ""
        return "\(label) · \(action)\(vaultLabel(in: bindings)) [\(shown)\(more)]\(riskNote) · \(time)"
    }

    /// The longest `compactSummary`, in characters.
    static let compactLimit = 48

    /// For the menu, whose width follows its longest item: variables are counted, only the largest unit of time is
    /// shown, and the names share what is left of `compactLimit`.
    public func compactSummary(in bindings: [VaultBinding]) -> String {
        var variables = "（\(keys.count) 项）"
        if keys.count == 1 {
            let key = DisplayText.plain(keys[0])
            variables = " [\(key.count > 14 ? key.prefix(12) + "…" : key)]"
        }
        let end = "\(variables)\(riskNote) · \(time.split(separator: " ").prefix(3).joined(separator: " "))"
        let vault = vaultLabel(in: bindings)
        let room = max(0, Self.compactLimit - " · \(action)\(end)".count)
        let labelRoom = min(label.count, max(room - vault.count, room * 2 / 5))
        return "\(DisplayText.shortened(label, to: labelRoom)) · \(action)\(DisplayText.shortened(vault, to: room - labelRoom))\(end)"
    }

    private func vaultLabel(in bindings: [VaultBinding]) -> String { ApprovalSummary.label(forVault: vaultPath, in: bindings).name }
    private var action: String { operation == .write ? "写入 " : "" }
    private var riskNote: String { (risk == .asset ? " · 资产类" : "") + (isDormant == true ? " · 待恢复" : "") }
    private var time: String {
        if isUnlimited == true { return hasMixedExpiries ? "部分始终允许" : "始终允许" }
        return "\(hasMixedExpiries ? "最长剩" : "剩") \(timeLeft)"
    }
    /// The process it is bound to. One that a later instance of the same program can use may have none.
    public var ownerNote: String { ownerPID > 0 ? "PID \(ownerPID)" : isDormant == true ? "重启前批准，可从菜单或首次读取时用 Touch ID 恢复" : "按应用签名匹配" }

    /// The level and what it means for this grant.
    public var lockNote: String { "\(risk.title)，\(risk < .asset && operation == .read ? "锁屏后仍有效" : "锁屏即失效")" }

    private var timeLeft: String {
        let (hours, minutes) = (secondsLeft / 60).quotientAndRemainder(dividingBy: 60)
        if hours >= 24 { return "\(hours / 24) 天" + (hours % 24 == 0 ? "" : " \(hours % 24) 小时") }
        if hours == 0 { return "\(minutes) 分钟" }
        return "\(hours) 小时" + (minutes == 0 ? "" : " \(minutes) 分钟")
    }
}

extension AgentStatus {
    /// Says what is protected right now. "Locked" and "unlocked" were read as the state of the vaults.
    public var headline: String {
        if state == .uninitialized { return "未初始化" }
        let dormant = grants.count { $0.isDormant == true }
        let note = dormant > 0 ? "\(dormant) 条授权待恢复" : nil
        if dormant == grants.count { return "受保护中 · \(note ?? "无活动免弹授权")" }
        return "免弹授权中（\(grants.count - dormant) 条）" + (note.map { " · " + $0 } ?? "")
    }
}
