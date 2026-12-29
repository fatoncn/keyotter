import AppKit
import KeyOtterCore
import SwiftUI

@MainActor
final class SetupWindow: NSObject, NSWindowDelegate {
    private let service: AgentService
    private let clipboard: SecureClipboard
    private let willShow: () -> Void
    private var window: NSWindow?
    private(set) var model: SetupModel?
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

    func windowWillClose(_ notification: Notification) {
        model?.onResize = nil
        model?.stopChoosing()
        model?.forgetSecrets()
        (window, model) = (nil, nil)
    }

    func show(_ mode: SetupModel.Mode) {
        willShow()
        // The menu must not take away a recovery code that nobody has saved yet.
        if let window, model?.recoveryCode != nil { return present(window) }
        window?.close()
        let model = SetupModel(mode: mode, service: service)
        let host = NSHostingController(rootView: SetupView(model: model, clipboard: clipboard) { [weak self] in self?.window?.close() })
        // Sized by `fit` alone: SwiftUI may do it only after the window has been centered and presented.
        host.sizingOptions = []
        let window = NSWindow(contentViewController: host)
        window.styleMask = [.titled, .closable]
        window.title = mode.title
        window.isReleasedWhenClosed = false
        window.delegate = self
        // Keeps the recovery code out of screenshots and screen recordings.
        window.sharingType = .none
        Self.fit(window, to: host)
        window.center()
        model.onResize = { [weak window, weak host] in
            // SwiftUI learns of the change only after this call.
            DispatchQueue.main.async {
                MainActor.assumeIsolated {
                    if let window, let host { Self.fit(window, to: host) }
                }
            }
        }
        (self.window, self.model) = (window, model)
        present(window)
    }

    /// Gives the window the height that its content needs now. The title bar stays where it is, unless the window would leave the screen.
    /// - Parameter screen: what the window may cover; by default, that of its own screen.
    static func fit(_ window: NSWindow, to host: NSHostingController<SetupView>, on screen: NSRect? = nil) {
        // A new view reads the model as it is now. On macOS 15, `host` may still answer with the size of its last layout
        // while the window is not on the screen. The new view is in no window, so it neither takes the focus nor disappears.
        let size = NSHostingView(rootView: host.rootView).fittingSize
        var frame = window.frameRect(forContentRect: NSRect(origin: .zero, size: size))
        let screen = screen ?? window.screen?.visibleFrame ?? ApprovalWindow.screen
        frame.size.height = min(frame.height, screen.height)
        frame.origin = NSPoint(x: window.frame.minX, y: window.frame.maxY - frame.height)
        frame.origin = ApprovalWindow.origin(of: frame, on: screen)
        window.setFrame(frame, display: true)
    }
}

/// What the user has entered so far, and how it went.
@MainActor
final class SetupModel: ObservableObject {
    enum Mode {
        case create, attach
        var title: String { self == .create ? "新建密钥库" : "接入已有密钥库" }
    }

    let mode: Mode
    private let service: AgentService
    /// Called when the content may need another height.
    var onResize: (() -> Void)?
    @Published private(set) var directory: String?
    @Published private(set) var name = ""
    @Published var recoveryInput = ""
    /// Of the new master key. Shown once.
    @Published private(set) var recoveryCode: String? { didSet { onResize?() } }
    @Published private(set) var isAttached = false { didSet { onResize?() } }
    @Published private(set) var error: String? { didSet { onResize?() } }
    private var hasEditedName = false
    /// Whether the vault is there. What is shown of it no longer changes.
    private var isDone = false
    /// Closes the folder dialog, which does not block the window and so can outlive the form.
    var dismissPanel: (() -> Void)?

    init(mode: Mode, service: AgentService) {
        self.mode = mode
        self.service = service
    }

    var isNameAcceptable: Bool { name.isEmpty || KeyStore.isValidKeyName(name) }
    var canSubmit: Bool {
        directory != nil && !name.isEmpty && isNameAcceptable && (mode == .create || !recoveryInput.isEmpty)
    }

    func choose(directory path: String) {
        guard !isDone else { return }
        directory = path
        if !hasEditedName { name = KeyStore.suggestedName(forDirectory: path) }
    }

    /// Text fields also report the text they were given, which is not an edit.
    func edit(name: String) {
        guard !isDone, name != self.name else { return }
        (self.name, hasEditedName) = (name, true)
    }

    func submit() {
        guard !isDone, canSubmit, let directory else { return }
        stopChoosing()
        do {
            switch mode {
            case .create:
                let secret = try service.createVault(name: name, directory: directory)
                defer { secret.wipe() }
                isDone = true
                recoveryCode = try secret.withBytes { String(decoding: $0, as: UTF8.self) }
            case .attach:
                var data = Data(recoveryInput.utf8)
                defer { data.wipe() }
                let secret = try SopsAdapter.masterKey(in: data)
                defer { secret.wipe() }
                try service.attachVault(with: secret, name: name, directory: directory)
                isDone = true
                recoveryInput = ""
                isAttached = true
            }
            error = nil
        } catch {
            self.error = error.localizedDescription
        }
    }

    func stopChoosing() {
        let dismiss = dismissPanel
        dismissPanel = nil
        dismiss?()
    }

    func forgetSecrets() {
        recoveryCode = nil
        recoveryInput = ""
    }
}

struct SetupView: View {
    static let width: CGFloat = 480

    @ObservedObject var model: SetupModel
    let clipboard: SecureClipboard
    let close: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            if let recoveryCode = model.recoveryCode {
                Text("恢复码只显示这一次").font(.title3.bold())
                Text("密钥库「\(model.name)」已建好。请把恢复码抄到纸上或存进密码本：换机、重置或 KeyOtter 数据丢失后，只有它能解密这个密钥库。")
                Text(recoveryCode).font(.system(.body, design: .monospaced)).textSelection(.enabled)
                    .padding(10).background(Color.primary.opacity(0.06), in: .rect(cornerRadius: 6))
                HStack {
                    Button("复制（60 秒后清除）") { clipboard.copy(recoveryCode) }
                    Spacer()
                    Button("我已保存") { close() }
                }
            } else if model.isAttached {
                Text("密钥库「\(model.name)」已接入").font(.title3.bold())
                Text("主密钥已导入，并由本机安全隔区封存。")
                HStack { Spacer(); Button("完成") { close() }.keyboardShortcut(.defaultAction) }
            } else {
                form
            }
            if let error = model.error {
                let text = Text(verbatim: error).foregroundStyle(.red).textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true).frame(maxWidth: .infinity, alignment: .leading)
                // It can quote paths and names from the directory.
                CappedHeight(maximum: 120) { ViewThatFits(in: .vertical) { text; ScrollView { text } } }
            }
        }
        .fixedSize(horizontal: false, vertical: true)
        .padding(18)
        .frame(width: Self.width)
        .onDisappear { model.forgetSecrets() }
    }

    @ViewBuilder private var form: some View {
        Text(model.mode == .create
            ? "一个密钥库就是一个目录加一把专属主密钥。主密钥现在生成，由本机安全隔区封存，解封需要通过 Touch ID 或登录密码。"
            : "选择已克隆或复制到本机的密钥库目录，再填写它的恢复码。主密钥会由本机安全隔区封存。")
        VStack(alignment: .leading, spacing: 6) {
            Text("密钥库目录").font(.headline)
            HStack {
                Text(verbatim: model.directory.map { DisplayText.path($0) } ?? "未选择")
                    .foregroundStyle(model.directory == nil ? .secondary : .primary)
                    .lineLimit(1).truncationMode(.middle)
                    .help(model.directory.map(DisplayText.plain) ?? "")
                Spacer()
                Button("选择文件夹…", action: chooseDirectory)
            }
        }
        VStack(alignment: .leading, spacing: 6) {
            Text("密钥库名称").font(.headline)
            TextField("如 personal、work", text: Binding { model.name } set: { model.edit(name: $0) })
                .textFieldStyle(.roundedBorder)
            Text("小写字母、数字、_ 和 -，以字母或数字开头，最长 32 个字符。主密钥与密钥库同名。")
                .font(.caption).foregroundStyle(model.isNameAcceptable ? Color.secondary : .red)
        }
        if model.mode == .attach {
            VStack(alignment: .leading, spacing: 6) {
                Text("恢复码").font(.headline)
                SecureField("AGE-SECRET-KEY-1… 或 AGE-SECRET-KEY-PQ-1…", text: $model.recoveryInput)
                    .textFieldStyle(.roundedBorder)
            }
        }
        HStack {
            Spacer()
            Button(model.mode == .create ? "创建并生成主密钥" : "导入并接入密钥库", action: model.submit)
                .keyboardShortcut(.defaultAction)
                .disabled(!model.canSubmit)
        }
    }

    private func chooseDirectory() {
        model.stopChoosing()
        let panel = NSOpenPanel()
        panel.canChooseFiles = false
        panel.canChooseDirectories = true
        panel.canCreateDirectories = model.mode == .create
        panel.message = model.mode == .create ? "选择或新建存放保险库文件的目录" : "选择已有的密钥库目录"
        panel.prompt = "选择"
        model.dismissPanel = { [weak panel] in panel?.cancel(nil) }
        // Not modal: approval requests have to stay answerable while it is open.
        panel.begin { [model] in
            if $0 == .OK, let path = panel.url?.path { model.choose(directory: path) }
        }
    }
}
