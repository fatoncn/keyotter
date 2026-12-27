import AppKit
import NanoKeyCore
import SwiftUI

@MainActor
final class SetupWindow: NSObject, NSWindowDelegate {
    enum Mode { case generate, importCode }
    private let service: AgentService
    private let clipboard: SecureClipboard
    private let willShow: () -> Void
    private var window: NSWindow?
    var isOpen: Bool { window != nil }
    /// Replaceable so that tests show nothing.
    var present: @MainActor (NSWindow) -> Void = {
        NSApp.activate(ignoringOtherApps: true)
        $0.makeKeyAndOrderFront(nil)
    }

    init(service: AgentService, clipboard: SecureClipboard, willShow: @escaping () -> Void) {
        self.service = service
        self.clipboard = clipboard
        self.willShow = willShow
    }

    func windowWillClose(_ notification: Notification) { window = nil }

    /// - Parameter isNamed: for a master key besides the default one, which needs a name.
    func show(_ mode: Mode, isNamed: Bool = false) {
        willShow()
        window?.close()
        let view = SetupView(mode: mode, isNamed: isNamed, service: service, clipboard: clipboard) { [weak self] in self?.window?.close() }
        let window = NSWindow(contentViewController: NSHostingController(rootView: view))
        window.styleMask = [.titled, .closable]
        window.title = isNamed ? (mode == .generate ? "新建其他主密钥" : "导入其他恢复码") : (mode == .generate ? "初始化 NanoKey" : "导入恢复码")
        window.isReleasedWhenClosed = false
        window.delegate = self
        // Keeps the recovery code out of screenshots and screen recordings.
        window.sharingType = .none
        window.center()
        self.window = window
        present(window)
    }
}

struct SetupView: View {
    let mode: SetupWindow.Mode
    var isNamed = false
    let service: AgentService
    let clipboard: SecureClipboard
    let close: () -> Void
    @State private var input = ""
    @State private var name = ""
    @State private var directory: String?
    @State private var recoveryCode: String?
    @State private var finished = false
    @State private var error: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            if let recoveryCode {
                Text("恢复码只显示这一次").font(.title3.bold())
                Text("请抄到纸上或存进密码本。换机、重置或 NanoKey 数据丢失后，只有它能解密用\(isNamed ? "主密钥「\(name)」" : "这把主密钥")加密的保险库。")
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
                    : "粘贴 AGE-SECRET-KEY-1… 或 AGE-SECRET-KEY-PQ-1… 恢复码，它会由本机安全隔区封存。")
                if isNamed { nameAndDirectory }
                if mode == .importCode { SecureField("AGE-SECRET-KEY-…", text: $input) }
                HStack {
                    Spacer()
                    Button(mode == .generate ? "生成" : "导入", action: submit)
                        .keyboardShortcut(.defaultAction)
                        .disabled((mode == .importCode && input.isEmpty) || (isNamed && name.isEmpty))
                }
            }
            if let error { Text(error).foregroundStyle(.red) }
        }
        .fixedSize(horizontal: false, vertical: true)
        .padding(18)
        .frame(width: 480)
        .onDisappear { recoveryCode = nil }
    }

    @ViewBuilder private var nameAndDirectory: some View {
        TextField("主密钥名称，如 work（小写字母、数字、_ 和 -）", text: $name)
        HStack {
            Text(verbatim: directory.map { "密钥库目录：\(DisplayText.path($0))" } ?? "密钥库目录：未选择（可稍后绑定）")
                .lineLimit(1).truncationMode(.middle)
            Spacer()
            if directory != nil { Button("清除") { directory = nil } }
            Button("选择文件夹…", action: chooseDirectory)
        }
        Text("选择后，这个目录会成为与主密钥同名的密钥库，里面的文件只用这把主密钥加密。").font(.caption).foregroundStyle(.secondary)
    }

    private func chooseDirectory() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = false
        panel.canChooseDirectories = true
        panel.canCreateDirectories = true
        panel.message = "选择或新建存放保险库文件的目录"
        panel.prompt = "选择"
        // Not modal: approval requests have to stay answerable while it is open.
        panel.begin { if $0 == .OK { directory = panel.url?.path } }
    }

    private func submit() {
        let name = isNamed ? name : KeyStore.defaultName
        do {
            switch mode {
            case .generate:
                let secret = try SopsAdapter().generateMasterKey()
                try service.initialize(with: secret, name: name, vaultDirectory: directory)
                recoveryCode = try secret.withBytes { String(decoding: $0, as: UTF8.self) }
            case .importCode:
                var data = Data(input.utf8)
                defer { data.wipe() }
                try service.initialize(with: SopsAdapter.masterKey(in: data), name: name, vaultDirectory: directory)
                input = ""
                finished = true
            }
            error = nil
        } catch {
            self.error = error.localizedDescription
        }
    }
}
