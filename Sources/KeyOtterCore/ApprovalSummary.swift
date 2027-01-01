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
        if let task = request.caller.task { return "启动任务 \(DisplayText.plain(task.label))" }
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
        if let task = request.caller.task { return "LaunchAgent · \(shortPath(task.plistPath))" }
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
        guard let (binding, relative) = location(ofVault: path, in: bindings) else {
            return VaultLabel(name: DisplayText.path(path, home: home), isExternal: true)
        }
        return VaultLabel(name: name(ofVault: relative, in: bindings.count > 1 ? binding.name : nil), isExternal: false)
    }

    fileprivate static func location(ofVault path: String, in bindings: [VaultBinding]) -> (binding: VaultBinding, relativePath: String)? {
        for binding in bindings {
            if let relative = VaultBinding.relativePath(of: path, below: binding.path) { return (binding, relative) }
        }
        return nil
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
        if scope == .host, request.caller.task != nil { return "此启动任务" }
        return scope == .host ? hostName.map { "整个 \($0)" } ?? "整个宿主" : scope.title
    }

    /// Why a launch agent, or what looks like one, cannot get this scope. Nil when the reason is another one.
    public func launchReason(against scope: GrantScope) -> String? {
        switch request.caller.origin {
        case .ordinary: nil
        case .refused(let reason, _): "只能单次放行：\(reason)"
        case .task where scope != .host: "启动任务只能选「仅本次」或「此启动任务」"
        case .task where request.risk == .asset: "资产类密钥禁止长期授权给启动任务，只能单次放行"
        case .task: "启动任务的写入只能单次放行"
        }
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
        case .host:
            if let task = request.caller.task { return "⚠️ \(duration)此启动任务（\(DisplayText.plain(task.label))，plist 与目标脚本未改动时）\(use)免弹窗，\(end)" }
            return "⚠️ \(duration) \(hostName ?? "宿主") 所有窗口/项目\(use)均免弹窗，\(end)"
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

/// A vault's path for the menu: `work:web/dev`, without "work:" when that is the only vault directory. The file's name and its
/// directory tell vaults apart, so both stay, if need be without their middle.
private struct CompactPath {
    private let vaultName: String
    private let parts: [String]
    /// "/" for a path from the root, which only a file outside every vault directory has.
    private let root: String
    /// From the full path to the one with only the file's own directory, where "…/" stands for the outer ones.
    private let folded: [String]

    init(_ path: String, in bindings: [VaultBinding]) {
        let location = ApprovalSummary.location(ofVault: path, in: bindings)
        let prefix = location.map { bindings.count > 1 ? $0.binding.name + ":" : "" } ?? ""
        let full = location.map { DisplayText.plain(($0.relativePath as NSString).deletingPathExtension) } ?? DisplayText.path(path)
        let parts = full.split(separator: "/").map(String.init)
        (vaultName, self.parts, root) = (prefix, parts, location == nil && full.hasPrefix("/") ? "/" : "")
        folded = [prefix + full] + parts.indices.dropFirst().dropLast().filter { parts[$0] != "…" }.map { prefix + "…/" + parts[$0...].joined(separator: "/") }
    }

    /// - Parameter limit: for a path that cannot do with `preferred`.
    func fitted(to limit: Int, preferred: Int) -> String {
        if let path = folded.first(where: { $0.count <= min(limit, preferred) }) { return path }
        if let shortest = folded.last, shortest.count <= limit { return shortest }
        let mark = parts.count > 2 ? "…/" : root
        let names = [String(vaultName.dropLast())] + parts.suffix(2)
        var widths = names.map(\.count)
        // The longest one gives way, and the separators stay.
        var excess = vaultName.count - widths[0] + mark.count + widths.reduce(0, +) + names.count - 2 - limit
        while excess > 0, let longest = widths.indices.max(by: { widths[$0] < widths[$1] }), widths[longest] > 1 {
            widths[longest] -= 1
            excess -= 1
        }
        let short = zip(names, widths).map { DisplayText.shortened($0, to: $1) }
        return (vaultName.isEmpty ? "" : short[0] + ":") + mark + short.dropFirst().joined(separator: "/")
    }
}

/// Texts about active grants. `keyotter status`, the tool tips and the submenus show every variable; the titles in the menu,
/// whose width follows its longest item, are cut.
extension AgentStatus.Grant {
    public func summary(in bindings: [VaultBinding]) -> String {
        let variables = namedKeys { "\($0) (\($1))" }.joined(separator: ", ")
        return "\(label) · \(action)\(vaultLabel(in: bindings)) [\(variables)]\(riskNote) · \(timeDescription)"
    }

    /// Every variable, as `pair` writes its name and its identifier, or just the identifier without a name.
    public func namedKeys(_ pair: (_ name: String, _ key: String) -> String) -> [String] {
        keys.map { key in keyNames[key].map { pair($0, DisplayText.plain(key)) } ?? DisplayText.plain(key) }
    }

    /// The longest title in the menu, and the longest path that goes before the name of a variable, in characters.
    static let (titleLimit, pathLimit) = (72, 42)

    /// For a row below the title of its group, which already says who is covered. Only the largest unit of time is shown.
    public func groupRowSummary(in bindings: [VaultBinding]) -> String {
        let end = "\(riskNote) · \(timeDescription.split(separator: " ").prefix(3).joined(separator: " "))"
        let room = max(0, Self.titleLimit - "\(action) · \(end)".count)
        let path = CompactPath(vaultPath, in: bindings).fitted(to: room - keySummary(0).count, preferred: Self.pathLimit)
        return "\(action)\(path) · \(keySummary(room - path.count))\(end)"
    }

    /// The first name that fits together with its variable. Else the one with the most room for its name, which keeps at least four
    /// characters, before a whole variable if possible or one with at least seven. Else the number of variables, or the only one.
    private func keySummary(_ limit: Int) -> String {
        let more = keys.count > 1 ? " 等 \(keys.count) 项" : ""
        for key in keys {
            guard let name = keyNames[key] else { continue }
            let text = "\(name) [\(DisplayText.plain(key))]\(more)"
            if text.count <= limit { return text }
        }
        let room = limit - " []\(more)".count
        let named = keys.compactMap { key in keyNames[key].map { (name: $0, key: DisplayText.plain(key)) } }
        for shortestKey in [Int.max, 8] {
            let fitting = named.map { ($0.name, $0.key, width: min($0.name.count, room - min($0.key.count, shortestKey))) }
                .filter { $0.width >= min($0.0.count, 5) }
            guard let (name, key, width) = fitting.max(by: { $0.width < $1.width }) else { continue }
            return "\(Self.start(of: name, to: width)) [\(Self.start(of: key, to: room - width))]\(more)"
        }
        guard keys.count == 1 else { return "（\(keys.count) 项）" }
        return "[\(Self.start(of: DisplayText.plain(keys[0]), to: max(5, limit - 2)))]"
    }

    private static func start(of text: String, to limit: Int) -> String { text.count > limit ? text.prefix(limit - 1) + "…" : text }

    /// Cuts the name in "整个 name", "任务 name" or "项目 name（program）", not the word before it. The program is cut only when next to
    /// nothing is left of the project, and never loses just one of its brackets.
    fileprivate static func shortenedLabel(_ label: String, to limit: Int) -> String {
        guard label.count > limit, let space = label.firstIndex(of: " ") else { return shortenedComponent(label, to: limit) }
        let (kind, name) = (label[...space], String(label[label.index(after: space)...]))
        guard ["项目 ", "整个 ", "任务 "].contains(String(kind)), limit >= kind.count + 3 else { return shortenedComponent(label, to: limit) }
        if kind == "项目 ", let bracket = openingBracket(in: name) {
            let (project, program) = (String(name[..<bracket]), String(name[name.index(after: bracket)...].dropLast()))
            let room = limit - kind.count - 2
            let shortProject = shortenedComponent(project, to: max(3, room - program.count))
            guard room > shortProject.count else { return kind + shortenedComponent(project, to: limit - kind.count) }
            let shortProgram = shortenedComponent(program, to: room - shortProject.count)
            // The program may have lost more than it had to, which leaves room for more of the project.
            let longerProject = shortenedComponent(project, to: room - shortProgram.count)
            return "\(kind)\(longerProject.count > shortProject.count ? longerProject : shortProject)（\(shortProgram)）"
        }
        return kind + shortenedComponent(name, to: limit - kind.count)
    }

    /// Leaves out what is in brackets at the end first, and never leaves one bracket without the other.
    private static func shortenedComponent(_ text: String, to limit: Int) -> String {
        guard text.count > limit else { return text }
        if let bracket = openingBracket(in: text), bracket > text.startIndex { return shortenedComponent(String(text[..<bracket]), to: limit) }
        var result = Array(DisplayText.shortened(text, to: limit))
        var (open, unmatched): ([Int], [Int]) = ([], [])
        for (index, character) in result.enumerated() {
            if character == "（" { open.append(index) }
            if character == "）", open.popLast() == nil { unmatched.append(index) }
        }
        for index in (open + unmatched).sorted(by: >) { result.remove(at: index) }
        return String(result)
    }

    /// The one that belongs to the closing bracket at the end. Both names may have brackets of their own.
    private static func openingBracket(in name: String) -> String.Index? {
        guard name.hasSuffix("）") else { return nil }
        var depth = 0
        return name.indices.last {
            depth += name[$0] == "）" ? 1 : name[$0] == "（" ? -1 : 0
            return depth == 0
        }
    }

    private func vaultLabel(in bindings: [VaultBinding]) -> String { ApprovalSummary.label(forVault: vaultPath, in: bindings).name }
    private var action: String { operation == .write ? "写入 " : "" }
    private var riskNote: String { (risk == .asset ? " · 资产类" : "") + (isDormant == true ? " · 待恢复" : "") }
    public var timeDescription: String {
        if isUnlimited == true { return hasMixedExpiries ? "部分始终允许" : "始终允许" }
        return "\(hasMixedExpiries ? "最长剩" : "剩") \(timeLeft)"
    }
    /// The process it is bound to. One that a later instance of the same program can use may have none.
    public var ownerNote: String { ownerPID > 0 ? "PID \(ownerPID)" : isDormant == true ? "重启前批准，可从菜单或首次读取时用 Touch ID 恢复" : isLaunchAgent == true ? "按 plist 与脚本哈希匹配" : "按应用签名匹配" }

    /// The level and what it means for this grant.
    public var lockNote: String { "\(risk.title)，\(risk < .asset && operation == .read ? "锁屏后仍有效" : "锁屏即失效")" }

    /// Names the program exactly where `label` shows only what its application calls itself.
    public var programNote: String? {
        guard let id = programIdentifier, !label.hasSuffix(" \(id)"), !label.hasSuffix("（\(id)）") else { return nil }
        return "程序标识 \(id)"
    }

    private var timeLeft: String {
        let (hours, minutes) = (secondsLeft / 60).quotientAndRemainder(dividingBy: 60)
        if hours >= 24 { return "\(hours / 24) 天" + (hours % 24 == 0 ? "" : " \(hours % 24) 小时") }
        if hours == 0 { return "\(minutes) 分钟" }
        return "\(hours) 小时" + (minutes == 0 ? "" : " \(minutes) 分钟")
    }
}

/// The grants that cover the same program, project or job.
public struct GrantGroup {
    /// Active ones first.
    public let grants: [AgentStatus.Grant]
    var isActive: Bool { grants.first?.isDormant != true }

    /// Cut like the rows; each grant's submenu has the whole label.
    public var title: String {
        let count = "（\(grants.count) 条）"
        return AgentStatus.Grant.shortenedLabel(grants[0].label, to: AgentStatus.Grant.titleLimit - count.count) + count
    }
}

extension AgentStatus {
    /// For the menu, in an order that does not depend on when something was approved.
    public var grantGroups: [GrantGroup] {
        let order = { (grant: Grant) in (grant.isDormant == true ? 1 : 0, grant.vaultName ?? "", grant.vaultPath, grant.id) }
        return Dictionary(grouping: grants, by: \.label).sorted { $0.key < $1.key }
            .map { GrantGroup(grants: $0.value.sorted { order($0) < order($1) }) }
            .reduce(into: [[], []]) { $0[$1.isActive ? 0 : 1].append($1) }.flatMap { $0 }
    }

    /// Says what is protected right now. "Locked" and "unlocked" were read as the state of the vaults.
    public var headline: String {
        if state == .uninitialized { return "未初始化" }
        let dormant = grants.count { $0.isDormant == true }
        let note = dormant > 0 ? "\(dormant) 条授权待恢复" : nil
        if dormant == grants.count { return "受保护中 · \(note ?? "无活动免弹授权")" }
        return "免弹授权中（\(grants.count - dormant) 条）" + (note.map { " · " + $0 } ?? "")
    }
}
