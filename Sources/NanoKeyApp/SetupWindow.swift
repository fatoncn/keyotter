import AppKit
import NanoKeyCore
import SwiftUI

/// Puts the recovery code on the clipboard briefly, and removes it only while it is still ours.
@MainActor
final class RecoveryClipboard {
    private let pasteboard: NSPasteboard
    private var ownedChange: Int?

    init(pasteboard: NSPasteboard = .general) { self.pasteboard = pasteboard }

    func copy(_ code: String, lifetime: TimeInterval = 60) {
        pasteboard.clearContents()
        pasteboard.setString(code, forType: .string)
        // Ask clipboard managers not to record it.
        for marker in ["org.nspasteboard.ConcealedType", "org.nspasteboard.TransientType"] {
            pasteboard.setString("", forType: NSPasteboard.PasteboardType(marker))
        }
        let change = pasteboard.changeCount
        ownedChange = change
        DispatchQueue.main.asyncAfter(deadline: .now() + lifetime) { [weak self] in
            if self?.ownedChange == change { self?.clearIfOwned() }
        }
    }

    /// Covers every way to lock: the menu, the screen lock and `nanokey lock`. A lock on the main thread
    /// clears at once, which matters when the app is quitting; other threads have to hop over.
    func clearOnLock(of service: AgentService) {
        service.onLock = { [weak self] in
            if Thread.isMainThread {
                MainActor.assumeIsolated { self?.clearIfOwned() }
            } else {
                DispatchQueue.main.async { self?.clearIfOwned() }
            }
        }
    }

    func clearIfOwned() {
        if let ownedChange, pasteboard.changeCount == ownedChange { pasteboard.clearContents() }
        ownedChange = nil
    }
}

@MainActor
final class SetupWindow: NSObject, NSWindowDelegate {
    enum Mode { case generate, importCode }
    private let service: AgentService
    private let clipboard: RecoveryClipboard
    private var window: NSWindow?

    init(service: AgentService, clipboard: RecoveryClipboard) {
        self.service = service
        self.clipboard = clipboard
    }

    func windowWillClose(_ notification: Notification) { window = nil }

    func show(_ mode: Mode) {
        window?.close()
        let view = SetupView(mode: mode, service: service, clipboard: clipboard) { [weak self] in self?.window?.close() }
        let window = NSWindow(contentViewController: NSHostingController(rootView: view))
        window.styleMask = [.titled, .closable]
        window.title = mode == .generate ? "初始化 NanoKey" : "导入恢复码"
        window.isReleasedWhenClosed = false
        window.delegate = self
        // Keeps the recovery code out of screenshots and screen recordings.
        window.sharingType = .none
        window.center()
        self.window = window
        NSApp.activate(ignoringOtherApps: true)
        window.makeKeyAndOrderFront(nil)
    }
}

struct SetupView: View {
    let mode: SetupWindow.Mode
    let service: AgentService
    let clipboard: RecoveryClipboard
    let close: () -> Void
    @State private var input = ""
    @State private var recoveryCode: String?
    @State private var finished = false
    @State private var error: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            if let recoveryCode {
                Text("恢复码只显示这一次").font(.title3.bold())
                Text("请抄到纸上或存进密码本。换机、重置或 NanoKey 数据丢失后，只有它能解密你的保险库。")
                Text(recoveryCode).font(.system(.body, design: .monospaced)).textSelection(.enabled)
                    .padding(10).background(Color.primary.opacity(0.06), in: .rect(cornerRadius: 6))
                HStack {
                    Button("复制（60 秒后清除）") { clipboard.copy(recoveryCode) }
                    Spacer()
                    Button("我已保存") { close() }
                }
            } else if finished {
                Text("主密钥已导入，并由安全隔区封存。")
                HStack { Spacer(); Button("完成") { close() } }
            } else {
                Text(mode == .generate
                    ? "将生成新的 age 主密钥，由本机安全隔区封存，解封需要通过 Touch ID 或登录密码。"
                    : "粘贴 AGE-SECRET-KEY-1… 恢复码，它会由本机安全隔区封存。")
                if mode == .importCode { SecureField("AGE-SECRET-KEY-1…", text: $input) }
                HStack {
                    Spacer()
                    Button(mode == .generate ? "生成" : "导入", action: submit)
                        .keyboardShortcut(.defaultAction)
                        .disabled(mode == .importCode && input.isEmpty)
                }
            }
            if let error { Text(error).foregroundStyle(.red) }
        }
        .fixedSize(horizontal: false, vertical: true)
        .padding(18)
        .frame(width: 480)
        .onDisappear { recoveryCode = nil }
    }

    private func submit() {
        do {
            switch mode {
            case .generate:
                let secret = try SopsAdapter().generateMasterKey()
                try service.initialize(with: secret)
                recoveryCode = try secret.withBytes { String(decoding: $0, as: UTF8.self) }
            case .importCode:
                var data = Data(input.utf8)
                defer { data.wipe() }
                try service.initialize(with: SopsAdapter.masterKey(in: data))
                input = ""
                finished = true
            }
            error = nil
        } catch {
            self.error = error.localizedDescription
        }
    }
}
