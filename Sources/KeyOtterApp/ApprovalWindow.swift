import AppKit
import KeyOtterCore
import SwiftUI

/// Presents the request at the head of the queue above all other windows, on every space.
@MainActor
final class ApprovalWindow: NSObject, NSWindowDelegate {
    private let queue: ApprovalQueue
    private var panel: NSPanel?
    private var requestID: UUID?
    private let willShow: () -> Void
    /// Replaceable so that tests show nothing.
    var present: @MainActor (NSPanel) -> Void = {
        NSApp.activate(ignoringOtherApps: true)
        $0.makeKeyAndOrderFront(nil)
        $0.orderFrontRegardless()
        NSSound.beep()
    }

    init(queue: ApprovalQueue, willShow: @escaping () -> Void) {
        self.queue = queue
        self.willShow = willShow
        super.init()
        queue.onPresent = { [weak self] request in
            // The main queue keeps present and dismiss in order; separate Tasks would not guarantee that.
            DispatchQueue.main.async {
                MainActor.assumeIsolated {
                    if let request { self?.show(request) } else { self?.dismiss() }
                }
            }
        }
    }

    private func show(_ request: ApprovalRequest) {
        willShow()
        requestID = request.id
        let style: NSWindow.StyleMask = [.titled, .closable, .utilityWindow]
        let titleBar = NSPanel.frameRect(forContentRect: .zero, styleMask: style).height
        let view = ApprovalView(request: request, maximumHeight: Self.screen.height - titleBar) { [queue] in queue.decide(request.id, $0) }
        let host = NSHostingController(rootView: view)
        let panel = NSPanel(contentViewController: host)
        panel.styleMask = style
        Self.fit(panel, to: host)
        panel.title = "KeyOtter"
        panel.level = .modalPanel
        panel.hidesOnDeactivate = false
        // An error message on the screen must not make a request unanswerable.
        panel.worksWhenModal = true
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        panel.delegate = self
        panel.center()
        self.panel = panel
        present(panel)
    }

    /// A new panel is one point wide until SwiftUI resizes it, which on macOS 15 may be after it has been centered and presented.
    static func fit(_ panel: NSPanel, to host: NSHostingController<some View>) {
        panel.setContentSize(host.sizeThatFits(in: NSSize(width: ApprovalView.width, height: .greatestFiniteMagnitude)))
    }

    static var screen: NSRect { NSScreen.main?.visibleFrame ?? NSRect(x: 0, y: 0, width: 1280, height: 720) }

    /// Opening the details makes the window grow, which must not push the buttons off the screen.
    func windowDidResize(_ notification: Notification) {
        guard let panel else { return }
        let origin = Self.origin(of: panel.frame, on: panel.screen?.visibleFrame ?? Self.screen)
        if origin != panel.frame.origin { panel.setFrameOrigin(origin) }
    }

    /// Where a window has to be so that all of it shows. The bottom, with the buttons, matters most.
    static func origin(of frame: NSRect, on screen: NSRect) -> NSPoint {
        NSPoint(x: frame.minX, y: max(screen.minY, min(frame.minY, screen.maxY - frame.height)))
    }

    private func dismiss() {
        requestID = nil
        panel?.orderOut(nil)
        panel = nil
    }

    /// Closing the window is a refusal.
    func windowShouldClose(_ sender: NSWindow) -> Bool {
        if let requestID { queue.decide(requestID, .deny) }
        return false
    }
}

/// The first screen answers who, what and where, and lists every variable. Everything it shortens is in the details,
/// which open by themselves when something about the request is out of the ordinary.
struct ApprovalView: View {
    static let width: CGFloat = 520
    /// Longer lists scroll.
    private static let listHeight: CGFloat = 290

    let request: ApprovalRequest
    let decide: (ApprovalDecision) -> Void
    private let maximumHeight: CGFloat
    private let summary: ApprovalSummary
    @State private var scope: GrantScope
    @State private var duration: GrantDuration
    @State private var showsDetails: Bool
    @State private var decided = false

    init(
        request: ApprovalRequest, scope: GrantScope? = nil, duration: GrantDuration? = nil, showsDetails: Bool? = nil,
        maximumHeight: CGFloat = .infinity,
        decide: @escaping (ApprovalDecision) -> Void
    ) {
        self.request = request
        self.decide = decide
        self.maximumHeight = maximumHeight
        summary = ApprovalSummary(request)
        _scope = State(initialValue: scope ?? request.initialScope)
        _duration = State(initialValue: duration ?? request.grantDuration)
        _showsDetails = State(initialValue: showsDetails ?? summary.hasUnusualProgram)
    }

    var body: some View {
        CappedHeight(maximum: maximumHeight) { content }.frame(width: Self.width)
    }

    /// When the screen is too low for all of it, only the two scrolling parts shrink.
    private var content: some View {
        VStack(alignment: .leading, spacing: 16) {
            header.fixedSize(horizontal: false, vertical: true)
            card
            details
            VStack(alignment: .leading, spacing: 8) {
                scopePicker
                durationPicker
                note
                if let warning = summary.warning { Text(warning).font(.caption.bold()).foregroundStyle(.red) }
            }
            .fixedSize(horizontal: false, vertical: true)
            HStack {
                Button("拒绝", role: .cancel) { choose(.deny) }.keyboardShortcut(.cancelAction)
                Spacer()
                Button { choose(.allow(scope, duration)) } label: {
                    // `.borderedProminent` keeps its white text but loses its fill while the window is not key.
                    Label(summary.confirmation(for: scope, lasting: duration), systemImage: "touchid")
                        .font(.body.weight(.medium)).foregroundStyle(Color.white)
                        .padding(.horizontal, 16).frame(minHeight: 32)
                        .background(Color.accentColor, in: .capsule)
                        .contentShape(.capsule)
                }
                .buttonStyle(.plain)
            }
            .controlSize(.large)
            .fixedSize(horizontal: false, vertical: true)
        }
        .disabled(decided)
        .padding(20)
    }

    // MARK: First screen

    private var header: some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack(spacing: 8) {
                Image(systemName: "key.fill").foregroundStyle(.secondary)
                Text(verbatim: summary.title).font(.title3.bold()).lineLimit(1).truncationMode(.middle)
                Spacer(minLength: 8)
                TierBadge(tier: request.tier, risk: request.risk, prodTitle: "PROD · 生产")
            }
            if let reason = request.hints.reason {
                Text(verbatim: "“\(reason)”").font(.callout).foregroundStyle(.secondary).lineLimit(1).help(reason)
            }
        }
    }

    private var card: some View {
        VStack(alignment: .leading, spacing: 0) {
            row("密钥") {
                if request.operation != .push { Text(verbatim: summary.overview).font(.callout.bold()) }
                if let note = summary.overlapNote { Text(note).font(.caption).foregroundStyle(.orange) }
                Text(verbatim: summary.keySource).font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
            }
            Divider()
            if !request.facts.isEmpty {
                row(request.operation == .push ? "推送" : "删除") {
                    ForEach(request.facts, id: \.self) { Text(verbatim: $0).font(.callout.bold()).lineLimit(4).help($0) }
                }
                Divider()
            }
            if request.operation != .push {
                variables
                Divider()
            }
            row("执行") {
                Text(verbatim: summary.command).font(.system(.callout, design: .monospaced)).lineLimit(2)
                if summary.hasUnusualProgram {
                    Text("⚠️ 非常规程序路径").font(.caption.bold()).foregroundStyle(.orange)
                }
            }
            Divider()
            row("来源") { Text(verbatim: summary.source).font(.callout).lineLimit(1).truncationMode(.middle) }
        }
        .padding(.horizontal, 14)
        .background(Color.primary.opacity(0.04), in: .rect(cornerRadius: 10))
        .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(Color.primary.opacity(0.08)))
    }

    private func row(_ title: String, @ViewBuilder content: () -> some View) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Text(title).font(.callout).foregroundStyle(.secondary).frame(width: 44, alignment: .leading)
            VStack(alignment: .leading, spacing: 7, content: content).frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(.vertical, 11)
        .fixedSize(horizontal: false, vertical: true)
    }

    // MARK: Variables

    /// All of them: nobody can agree to what is only counted.
    @ViewBuilder private var variables: some View {
        let rows = request.vaults.enumerated().flatMap { index, vault in
            [Row(vault: index, key: nil)] + vault.keys.indices.map { Row(vault: index, key: $0) }
        }
        ScrollView {
            // Laying out thousands of rows at once would take seconds, but only the plain stack knows its height.
            if rows.count > 100 {
                LazyVStack(alignment: .leading, spacing: 9) { ForEach(rows, id: \.self, content: row) }.padding(.vertical, 11)
            } else {
                VStack(alignment: .leading, spacing: 9) { ForEach(rows, id: \.self, content: row) }.padding(.vertical, 11)
            }
        }
        .overlayScrollers()
        .frame(idealHeight: rows.count > 100 ? Self.listHeight : nil, maxHeight: Self.listHeight)
    }

    /// The heading of a vault, or one of its variables.
    private struct Row: Hashable {
        let vault: Int
        let key: Int?
    }

    @ViewBuilder private func row(_ row: Row) -> some View {
        let vault = request.vaults[row.vault]
        if let key = row.key { variable(vault.keys[key], in: vault) } else { heading(vault).padding(.top, row.vault > 0 ? 8 : 0) }
    }

    private func heading(_ vault: VaultSummary) -> some View {
        let label = summary.label(for: vault)
        return HStack(spacing: 6) {
            Text(verbatim: label.name).font(.callout.bold()).lineLimit(1).truncationMode(.middle)
            if label.isExternal { CapsuleLabel(title: "外部文件", text: .orange, fill: .orange.opacity(0.12)) }
            Spacer(minLength: 8)
            Text("\(vault.keys.count) 个变量").font(.caption).foregroundStyle(.secondary).fixedSize()
        }
    }

    private func variable(_ key: String, in vault: VaultSummary) -> some View {
        let meta = vault.meta[key]
        let (name, description) = (meta?.name.map(DisplayText.plain), meta?.description.map(DisplayText.plain))
        let code = Text(verbatim: DisplayText.plain(key))
        let badge = vault.assetKeys.contains(key) ? CapsuleLabel(title: "资产类", text: .white, fill: .red) : nil
        return VStack(alignment: .leading, spacing: 2) {
            if let name {
                // Side by side if both fit, else below each other: neither is ever cut.
                ViewThatFits(in: .horizontal) {
                    HStack(alignment: .firstTextBaseline, spacing: 6) {
                        Text(verbatim: name).font(.callout.weight(.medium)).lineLimit(1)
                        badge
                        Spacer(minLength: 12)
                        code.font(.caption.monospaced()).foregroundStyle(.secondary).lineLimit(1)
                    }
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(alignment: .firstTextBaseline, spacing: 6) {
                            Text(verbatim: name).font(.callout.weight(.medium))
                            badge
                        }
                        code.font(.caption.monospaced()).foregroundStyle(.secondary)
                    }
                }
            } else {
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    code.font(.callout.monospaced())
                    badge
                    Spacer(minLength: 12)
                    Text("未填名称").font(.caption).foregroundStyle(.tertiary).fixedSize()
                }
            }
            if let description {
                Text(verbatim: description).font(.caption).foregroundStyle(.secondary).lineLimit(2).help(description)
            } else if name == nil {
                Text("未填写说明").font(.caption).foregroundStyle(.tertiary)
            }
        }
        .fixedSize(horizontal: false, vertical: true)
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .combine)
    }

    // MARK: Scope and duration

    private var scopePicker: some View {
        SegmentRow(
            options: GrantScope.allCases, selection: $scope, title: summary.title(of:), tint: { $0 == .host ? .orange : .accentColor },
            isAvailable: request.allows, unavailableReason: unavailableReason
        )
    }

    /// Always there, so that choosing a scope does not move the buttons. A one-time approval has no duration.
    private var durationPicker: some View {
        SegmentRow(
            options: request.durationOptions, selection: $duration, title: \.title, tint: { _ in .accentColor },
            isAvailable: { scope != .once && request.allows($0) }, unavailableReason: unavailableReason
        )
    }

    /// As high as the longest text any available choice would show, within reason, so that a long project name does not move the buttons.
    private var note: some View {
        ZStack(alignment: .topLeading) {
            ForEach(GrantScope.allCases.filter(request.allows), id: \.self) { Text(summary.note(for: $0, lasting: .strictLimit)).lineLimit(2).hidden() }
            Text(summary.note(for: scope, lasting: duration)).foregroundStyle(scope == .host ? Color.orange : Color.secondary)
        }
        .font(.caption).fixedSize(horizontal: false, vertical: true)
    }

    private var oneTimeReason: String? {
        guard request.isOneTime else { return nil }
        if request.lowersRisk { return "降低危险等级只能单次放行" }
        return request.operation == .push ? "含删除的推送只能单次放行" : "删除只能单次放行"
    }

    func unavailableReason(_ option: GrantScope) -> String {
        if let oneTimeReason { return oneTimeReason }
        if let reason = summary.launchReason(against: option) { return reason }
        if option == .host, request.risk == .asset { return "资产类密钥禁止授予整个宿主范围" }
        return option == .project ? "当前工作目录不是独立项目目录" : ""
    }

    func unavailableReason(_ option: GrantDuration) -> String {
        if let oneTimeReason { return oneTimeReason }
        if !request.allows(option) {
            let limit = GrantDuration.strictLimit.title
            if request.risk < .asset, request.operation == .read { return "当前偏好限制普通读取最长 \(request.grantLimit.title)" }
            return request.risk == .asset ? "资产类密钥免弹时长最长 \(limit)" : "写入授权最长 \(limit)"
        }
        return "仅本次放行不留授权，无需选择时长"
    }

    private func choose(_ decision: ApprovalDecision) {
        decided = true
        decide(decision)
    }

    // MARK: Details

    private var details: some View {
        DisclosureGroup(isExpanded: $showsDetails) {
            ScrollView {
                ApprovalDetails(request: request).frame(maxWidth: .infinity, alignment: .leading).padding(10)
            }
            .overlayScrollers()
            // Leaves most of a low screen to the variables, which take whatever is left.
            .frame(maxHeight: min(200, maximumHeight * 0.18))
            .background(Color.primary.opacity(0.03), in: .rect(cornerRadius: 8))
            .padding(.top, 8)
        } label: {
            // The label itself does not toggle the group on macOS.
            Text("查看完整路径与进程链").font(.callout).foregroundStyle(.secondary)
                .contentShape(.rect).onTapGesture { showsDetails.toggle() }
        }
    }
}

/// Every fact behind the first screen, unabridged and selectable.
struct ApprovalDetails: View {
    let request: ApprovalRequest

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            section("保险库") {
                ForEach(Array(request.vaults.enumerated()), id: \.offset) { _, vault in
                    code(DisplayText.plain(vault.path))
                    if !vault.keys.isEmpty { code(vault.keys.map(DisplayText.plain).joined(separator: ", ")) }
                    // The list on the first screen cuts long descriptions.
                    ForEach(vault.keys.filter { vault.meta[$0]?.description != nil }, id: \.self) { key in
                        code("\(DisplayText.plain(key))：\(DisplayText.plain(vault.meta[key]?.description ?? ""))")
                    }
                }
            }
            section("主密钥") {
                code(request.keyName)
                if let recipient = request.recipient { code(DisplayText.recipient(recipient)) }
            }
            section("执行程序") {
                code(DisplayText.plain(request.operation == .read ? request.command.first ?? "" : request.chain.first?.path ?? ""))
                if let target = request.resolvedTarget { code("链接指向 → " + DisplayText.plain(target)) }
                if let typedName = request.typedName { code("输入的命令名：" + DisplayText.argument(typedName)) }
            }
            section("完整命令") { code(DisplayText.command(request.command)) }
            if request.operation == .read {
                section("环境变量") {
                    Text(request.pristine ? "纯净环境（--pristine），不继承任何变量" : "继承调用方环境，已去除注入类变量").font(.caption)
                }
            }
            section("工作目录") { code(request.caller.cwd.map(DisplayText.plain) ?? "无法读取") }
            if let task = request.caller.task { launchAgent(task) }
            section("进程链（由内向外）") {
                ForEach(Array(request.chain.enumerated()), id: \.offset) { _, node in process(node) }
            }
        }
    }

    private func process(_ node: ProcessNode) -> some View {
        let role: String? = switch node.identity {
        case request.caller.anchor?.identity: "当前会话"
        case request.caller.host?.identity: request.caller.task == nil ? "宿主" : "启动任务"
        default: nil
        }
        return VStack(alignment: .leading, spacing: 2) {
            HStack(spacing: 6) {
                Text(verbatim: node.label).font(.caption.bold()).textSelection(.enabled)
                if let role { Text(role).font(.caption2.bold()).foregroundStyle(.orange) }
            }
            code(node.path.isEmpty ? "无法读取路径" : DisplayText.plain(node.path))
            if !node.argv.isEmpty { code(DisplayText.command(node.argv)) }
        }
        .padding(.bottom, 4)
    }

    private func launchAgent(_ task: LaunchAgentBinding) -> some View {
        section("启动任务（LaunchAgent）") {
            code("Label：\(DisplayText.plain(task.label))")
            file(task.plistPath, task.plistDigest)
            ForEach(Array(task.targets.enumerated()), id: \.offset) { _, target in
                file(target.declaredPath, target.sha256)
                if target.resolvedPath != target.declaredPath { code("链接指向 → " + DisplayText.plain(target.resolvedPath)) }
            }
        }
    }

    private func file(_ path: String, _ digest: Data) -> some View {
        code("\(DisplayText.plain(path))\nSHA-256 \(digest.prefix(8).map { String(format: "%02x", $0) }.joined())…")
    }

    private func section(_ title: String, @ViewBuilder content: () -> some View) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(title).font(.caption2).foregroundStyle(.secondary)
            content()
        }
    }

    private func code(_ text: String) -> some View {
        Text(verbatim: text).font(.caption.monospaced()).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
    }
}

/// A segmented `Picker` cannot disable single segments, so this draws its own.
struct SegmentRow<Option: Hashable>: View {
    let options: [Option]
    @Binding var selection: Option
    let title: (Option) -> String
    let tint: (Option) -> Color
    let isAvailable: (Option) -> Bool
    let unavailableReason: (Option) -> String

    var body: some View {
        HStack(spacing: 2) {
            ForEach(options, id: \.self) { option in
                let (isSelected, isAvailable) = (option == selection, isAvailable(option))
                Button { selection = option } label: {
                    Text(verbatim: title(option)).font(.callout.weight(isSelected ? .semibold : .regular))
                        .lineLimit(1).truncationMode(.middle)
                        .padding(.horizontal, 4)
                        .frame(maxWidth: .infinity, minHeight: 26)
                        .foregroundStyle(isAvailable && isSelected ? Color.white : Color.primary.opacity(isAvailable ? 0.85 : 0.25))
                        .background(
                            !isSelected ? .clear : isAvailable ? tint(option) : Color.primary.opacity(0.07), in: .rect(cornerRadius: 6)
                        )
                        .contentShape(.rect)
                }
                .buttonStyle(.plain)
                .disabled(!isAvailable)
                .help(isAvailable ? "" : unavailableReason(option))
                .accessibilityAddTraits(isSelected ? .isSelected : [])
            }
        }
        .padding(2)
        .background(Color.primary.opacity(0.07), in: .rect(cornerRadius: 8))
    }
}

struct TierBadge: View {
    let tier: EnvironmentTier
    let risk: RiskLevel
    var prodTitle = "PROD"

    var body: some View {
        switch tier {
        case _ where risk == .asset: CapsuleLabel(title: tier == .prod ? "PROD · 资产类" : "资产类", text: .white, fill: .red)
        case _ where risk == .config: CapsuleLabel(title: "配置", text: .secondary, fill: .secondary.opacity(0.15))
        case .prod: CapsuleLabel(title: prodTitle, text: .white, fill: .red)
        case .staging: CapsuleLabel(title: "STAGING", text: .orange, fill: .orange.opacity(0.15))
        case .dev: CapsuleLabel(title: "DEV", text: .teal, fill: .teal.opacity(0.15))
        case .general: EmptyView()
        }
    }
}

struct CapsuleLabel: View {
    let title: String
    let text: Color
    let fill: Color

    var body: some View {
        Text(title).font(.caption.bold()).foregroundStyle(text).fixedSize()
            .padding(.horizontal, 8).padding(.vertical, 3).background(fill, in: .capsule)
    }
}

/// As high as its content would like to be, up to a limit. `frame(maxHeight:)` would take all of the limit when offered it.
struct CappedHeight: Layout {
    let maximum: CGFloat

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let size = subviews[0].sizeThatFits(ProposedViewSize(width: proposal.width, height: nil))
        return size.height <= maximum ? size : subviews[0].sizeThatFits(ProposedViewSize(width: proposal.width, height: maximum))
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        subviews[0].place(at: bounds.origin, proposal: ProposedViewSize(bounds.size))
    }
}

extension View {
    /// The other style, which a mouse or a system setting asks for, draws a white track that stands out in dark mode.
    func overlayScrollers() -> some View { background(OverlayScrollers()) }
}

private struct OverlayScrollers: NSViewRepresentable {
    final class Finder: NSView {
        private var observer: NSObjectProtocol?

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            apply()
            // AppKit goes back to the system's style whenever that changes.
            observer = observer ?? NotificationCenter.default.addObserver(
                forName: NSScroller.preferredScrollerStyleDidChangeNotification, object: nil, queue: .main
            ) { [weak self] _ in
                DispatchQueue.main.async { self?.apply() }
            }
        }

        override func layout() {
            super.layout()
            apply()
        }

        deinit { if let observer { NotificationCenter.default.removeObserver(observer) } }

        /// The scroll view lies next to this one, in front of it.
        func apply() {
            var ancestor = superview
            while let view = ancestor {
                let found = Self.scrollViews(in: view)
                if !found.isEmpty { return found.forEach { $0.scrollerStyle = .overlay } }
                ancestor = view.superview
            }
        }

        private static func scrollViews(in view: NSView) -> [NSScrollView] {
            if let view = view as? NSScrollView { return [view] }
            return view.subviews.flatMap(scrollViews)
        }
    }

    func makeNSView(context: Context) -> Finder { Finder() }
    func updateNSView(_ view: Finder, context: Context) { view.apply() }
}
