import AppKit
import NanoKeyCore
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
        let view = ApprovalView(request: request) { [queue] in queue.decide(request.id, $0) }
        let panel = NSPanel(contentViewController: NSHostingController(rootView: view))
        panel.styleMask = [.titled, .closable, .utilityWindow]
        panel.title = "NanoKey"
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

/// The first screen answers who, what and where in a few words. Everything it shortens is in the details,
/// which open by themselves when something about the request is out of the ordinary.
struct ApprovalView: View {
    private static let visibleVaults = 3
    private static let visibleKeys = 6

    let request: ApprovalRequest
    let decide: (ApprovalDecision) -> Void
    private let summary: ApprovalSummary
    @State private var scope: GrantScope
    @State private var duration: GrantDuration
    @State private var showsDetails: Bool
    @State private var decided = false

    init(
        request: ApprovalRequest, scope: GrantScope? = nil, duration: GrantDuration? = nil, showsDetails: Bool? = nil,
        decide: @escaping (ApprovalDecision) -> Void
    ) {
        self.request = request
        self.decide = decide
        summary = ApprovalSummary(request)
        _scope = State(initialValue: scope ?? request.initialScope)
        _duration = State(initialValue: duration ?? request.grantDuration)
        let isUnusual = summary.hasUnusualProgram || request.vaults.count > Self.visibleVaults
        _showsDetails = State(initialValue: showsDetails ?? isUnusual)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            header
            card
            details
            VStack(alignment: .leading, spacing: 8) {
                scopePicker
                durationPicker
                note
                if let warning = summary.warning { Text(warning).font(.caption.bold()).foregroundStyle(.red) }
            }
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
        }
        .disabled(decided)
        .padding(20)
        .frame(width: 470)
        .fixedSize(horizontal: false, vertical: true)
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
                ForEach(Array(request.vaults.prefix(Self.visibleVaults).enumerated()), id: \.offset) { vault($1) }
                if request.vaults.count > Self.visibleVaults {
                    Text("另有 \(request.vaults.count - Self.visibleVaults) 个保险库，见下方详情").font(.caption).foregroundStyle(.orange)
                }
                Text(verbatim: summary.keySource).font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
            }
            Divider()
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
    }

    @ViewBuilder private func vault(_ vault: VaultSummary) -> some View {
        let label = summary.label(for: vault)
        HStack(spacing: 6) {
            Text(verbatim: label.name).font(.callout.bold()).lineLimit(1).truncationMode(.middle)
            if label.isExternal { CapsuleLabel(title: "外部文件", text: .orange, fill: .orange.opacity(0.12)) }
        }
        FlowLayout(spacing: 6) {
            ForEach(Array(vault.keys.prefix(Self.visibleKeys).enumerated()), id: \.offset) { chip(DisplayText.plain($1)) }
            if vault.keys.count > Self.visibleKeys { chip("+\(vault.keys.count - Self.visibleKeys) 项") }
        }
    }

    private func chip(_ text: String) -> some View {
        Text(verbatim: text).font(.caption.monospaced()).lineLimit(1).truncationMode(.middle)
            .padding(.horizontal, 7).padding(.vertical, 3)
            // With several vaults, long names share a line so that the window stays on the screen.
            .frame(maxWidth: request.vaults.count > 1 ? 172 : nil)
            .background(Color.primary.opacity(0.07), in: .rect(cornerRadius: 5))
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
            options: GrantDuration.allCases, selection: $duration, title: \.title, tint: { _ in .accentColor },
            isAvailable: { scope != .once && request.allows($0) }, unavailableReason: unavailableReason
        )
    }

    /// As high as the longest text any available choice would show, within reason, so that a long project name does not move the buttons.
    private var note: some View {
        ZStack(alignment: .topLeading) {
            ForEach(GrantScope.allCases.filter(request.allows), id: \.self) { Text(summary.note(for: $0, lasting: .halfHour)).lineLimit(2).hidden() }
            Text(summary.note(for: scope, lasting: duration)).foregroundStyle(scope == .host ? Color.orange : Color.secondary)
        }
        .font(.caption).fixedSize(horizontal: false, vertical: true)
    }

    private func unavailableReason(_ option: GrantScope) -> String {
        if request.lowersRisk { return "降低危险等级只能单次放行" }
        if option == .host, request.risk == .asset { return "资产类密钥禁止授予整个宿主范围" }
        return option == .project ? "当前工作目录不是独立项目目录" : ""
    }

    private func unavailableReason(_ option: GrantDuration) -> String {
        if request.lowersRisk { return "降低危险等级只能单次放行" }
        if !request.allows(option) {
            let limit = GrantDuration.strictLimit.title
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
            .frame(maxHeight: 200)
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
                    code(vault.keys.map(DisplayText.plain).joined(separator: ", "))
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
            section("进程链（由内向外）") {
                ForEach(Array(request.chain.enumerated()), id: \.offset) { _, node in process(node) }
            }
        }
    }

    private func process(_ node: ProcessNode) -> some View {
        let role: String? = switch node.identity {
        case request.caller.anchor?.identity: "当前会话"
        case request.caller.host?.identity: "宿主"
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

/// Lays out views left to right and wraps like text.
struct FlowLayout: Layout {
    let spacing: CGFloat

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        arrange(subviews, width: proposal.width ?? .infinity).size
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        for (view, frame) in zip(subviews, arrange(subviews, width: bounds.width).frames) {
            view.place(
                at: CGPoint(x: bounds.minX + frame.minX, y: bounds.minY + frame.minY), proposal: ProposedViewSize(frame.size)
            )
        }
    }

    private func arrange(_ subviews: Subviews, width: CGFloat) -> (frames: [CGRect], size: CGSize) {
        var frames: [CGRect] = []
        var (x, y, lineHeight, usedWidth) = (CGFloat(0), CGFloat(0), CGFloat(0), CGFloat(0))
        for view in subviews {
            var size = view.sizeThatFits(.unspecified)
            if size.width > width { size = view.sizeThatFits(ProposedViewSize(width: width, height: nil)) }
            if x > 0, x + size.width > width {
                x = 0
                y += lineHeight + spacing
                lineHeight = 0
            }
            frames.append(CGRect(origin: CGPoint(x: x, y: y), size: size))
            usedWidth = max(usedWidth, x + size.width)
            lineHeight = max(lineHeight, size.height)
            x += size.width + spacing
        }
        return (frames, CGSize(width: usedWidth, height: y + lineHeight))
    }
}
