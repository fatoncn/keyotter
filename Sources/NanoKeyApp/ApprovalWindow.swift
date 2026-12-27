import AppKit
import NanoKeyCore
import SwiftUI

/// Presents the request at the head of the queue above all other windows, on every space.
@MainActor
final class ApprovalWindow: NSObject, NSWindowDelegate {
    private let queue: ApprovalQueue
    private var panel: NSPanel?
    private var requestID: UUID?

    init(queue: ApprovalQueue) {
        self.queue = queue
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
        requestID = request.id
        let view = ApprovalView(request: request) { [queue] in queue.decide(request.id, $0) }
        let panel = NSPanel(contentViewController: NSHostingController(rootView: view))
        panel.styleMask = [.titled, .closable, .utilityWindow]
        panel.title = "NanoKey"
        panel.level = .modalPanel
        panel.hidesOnDeactivate = false
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        panel.delegate = self
        panel.center()
        self.panel = panel
        NSApp.activate(ignoringOtherApps: true)
        panel.makeKeyAndOrderFront(nil)
        panel.orderFrontRegardless()
        NSSound.beep()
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

struct ApprovalView: View {
    let request: ApprovalRequest
    let decide: (ApprovalDecision) -> Void
    @State private var decided = false
    @State private var showsFullCommand = false

    private var isWrite: Bool { request.operation == .write }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Label(isWrite ? "请求写入保险库" : "请求读取密钥", systemImage: "key.fill").font(.title3.bold())
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    section(isWrite ? "保险库与将写入的键" : "保险库与将注入的变量") {
                        ForEach(Array(request.vaults.enumerated()), id: \.offset) { _, vault in
                            code(DisplayText.plain(vault.path))
                            Text(vault.keys.map(DisplayText.plain).joined(separator: "、")).font(.callout.bold())
                        }
                    }
                    section("将执行的命令") { command }
                    section("工作目录") { code(request.cwd.map(DisplayText.plain) ?? "无法读取") }
                    section("调用进程链（由内向外）") {
                        ForEach(Array(request.chain.enumerated()), id: \.offset) { _, node in process(node) }
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .frame(height: 470)
            Text(sessionNote).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            HStack {
                Button("拒绝", role: .cancel) { choose(.deny) }.keyboardShortcut(.cancelAction)
                Spacer()
                Button("仅允许本次（Touch ID）") { choose(.once) }
                Button("本会话允许 · 2 小时（Touch ID）") { choose(.session) }.disabled(request.anchor == nil)
            }
            .disabled(decided)
        }
        .padding(18)
        .frame(width: 580)
    }

    private var sessionNote: String {
        guard let anchor = request.anchor else { return "没有找到可以安全绑定的会话进程，只能单次允许。" }
        let action = isWrite ? "写入上述保险库的任意键" : "读取上述保险库的全部变量并执行任意命令"
        return "选择「本会话允许」后，\(anchor.label) 及其子进程 2 小时内可以\(action)，不再询问；锁屏即失效。"
    }

    @ViewBuilder private var command: some View {
        let full = DisplayText.command(request.command)
        let short = DisplayText.shortened(full)
        code(showsFullCommand ? full : short)
        if full != short {
            Button(showsFullCommand ? "收起" : "命令过长，显示全文") { showsFullCommand.toggle() }.buttonStyle(.link)
        }
        if let target = request.resolvedTarget {
            Text(verbatim: "实际执行文件：\(DisplayText.plain(target))").font(.callout.bold()).foregroundStyle(.orange)
                .textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
        }
        if let typedName = request.typedName {
            Text(verbatim: "输入的命令名：\(DisplayText.argument(typedName))").font(.caption)
        }
        if request.operation == .read {
            Text(request.pristine ? "纯净环境 (--pristine)" : "继承调用方环境（已剥离注入类环境变量）")
                .font(.caption).foregroundStyle(.secondary)
        }
    }

    private func choose(_ decision: ApprovalDecision) {
        decided = true
        decide(decision)
    }

    private func section(_ title: String, @ViewBuilder content: () -> some View) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            Text(title).font(.caption).foregroundStyle(.secondary)
            content()
        }
    }

    private func code(_ text: String) -> some View {
        Text(text).font(.system(.callout, design: .monospaced)).textSelection(.enabled)
            .fixedSize(horizontal: false, vertical: true)
    }

    private func process(_ node: ProcessNode) -> some View {
        let isAnchor = node.identity == request.anchor?.identity
        return VStack(alignment: .leading, spacing: 2) {
            HStack {
                Text(verbatim: node.label).font(.callout.bold())
                if isAnchor { Text("会话锚点").font(.caption.bold()).foregroundStyle(.orange) }
            }
            Text(DisplayText.plain(node.path)).font(.caption.monospaced()).foregroundStyle(.secondary)
            if !node.argv.isEmpty {
                Text(DisplayText.shortened(DisplayText.command(node.argv))).font(.caption.monospaced()).lineLimit(2).truncationMode(.middle)
            }
        }
        .padding(6)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(isAnchor ? Color.orange.opacity(0.15) : Color.primary.opacity(0.04), in: .rect(cornerRadius: 6))
    }
}
