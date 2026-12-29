import AppKit
import Carbon.HIToolbox
import KeyOtterCore
import SwiftUI

/// The app that gets the secret, captured before the panel appears.
@MainActor
struct FillTarget {
    /// For the call log.
    var name: String?
    let isFrontmost: () -> Bool
    let activate: () -> Void
}

/// Everything quick fill does to other apps, replaceable so that tests never paste anywhere.
@MainActor
struct FillEnvironment {
    /// Never asks for the permission: without it, quick fill only copies.
    var canPaste: () -> Bool = { AXIsProcessTrusted() }
    var target: () -> FillTarget? = {
        guard let app = NSWorkspace.shared.frontmostApplication, app.processIdentifier != getpid() else { return nil }
        return FillTarget(
            name: app.localizedName,
            isFrontmost: { NSWorkspace.shared.frontmostApplication?.processIdentifier == app.processIdentifier },
            activate: { app.activate() }
        )
    }
    var paste: () -> Void = {
        for isDown in [true, false] {
            let event = CGEvent(keyboardEventSource: nil, virtualKey: CGKeyCode(kVK_ANSI_V), keyDown: isDown)
            event?.flags = .maskCommand
            event?.post(tap: .cgAnnotatedSessionEventTap)
        }
    }
    var present: (QuickFillPanel) -> Void = { $0.present() }
    var notify: (_ text: String, _ duration: TimeInterval) -> Void = { Toast.show($0, for: $1) }
}

/// Finds a secret by name, asks for Touch ID, and hands the value to the app the user came from.
@MainActor
final class QuickFillController: NSObject, NSWindowDelegate {
    static let copyLifetime: TimeInterval = 30
    /// Apps read the clipboard some time after ⌘V arrives.
    static let pasteLifetime: TimeInterval = 2

    private let service: AgentService
    private let clipboard: SecureClipboard
    var environment: FillEnvironment
    private let willShow: () -> Void
    private var panel: QuickFillPanel?
    private var target: FillTarget?
    private var isFilling = false
    /// Open, or waiting for Touch ID.
    var isActive: Bool { panel != nil || isFilling }

    init(service: AgentService, clipboard: SecureClipboard, environment: FillEnvironment? = nil, willShow: @escaping () -> Void = {}) {
        self.service = service
        self.clipboard = clipboard
        self.environment = environment ?? FillEnvironment()
        self.willShow = willShow
    }

    func toggle() {
        if panel == nil { show() } else { close() }
    }

    func show() {
        // While Touch ID is waiting, another panel would only cover it.
        guard panel == nil, !isFilling else { return }
        willShow()
        target = environment.target()
        let model = QuickFillModel(pastes: target != nil && environment.canPaste())
        let panel = QuickFillPanel(model: model) { [weak self] in self?.perform($0) }
        panel.delegate = self
        self.panel = panel
        load(into: model, onlyConfigs: service.status.state == .uninitialized)
        environment.present(panel)
    }

    func close() {
        let panel = panel
        self.panel = nil  // first, because ordering out resigns key, which calls this again
        panel?.orderOut(nil)
    }

    /// Clicking anywhere else, or an approval request.
    func windowDidResignKey(_ notification: Notification) { close() }

    /// Reads up to 500 files, so not on the main thread.
    /// - Parameter onlyConfigs: without a master key, nothing else can be filled in.
    private func load(into model: QuickFillModel, onlyConfigs: Bool) {
        DispatchQueue.global(qos: .userInitiated).async { [service] in
            let content: QuickFillModel.Content
            do {
                let index = try service.quickFillIndex()
                let configs = VaultIndex(directory: index.directory, entries: index.entries.filter { $0.risk == .config }, vaultNames: index.vaultNames)
                content = !onlyConfigs || index.vaultNames.isEmpty ? .index(index, recent: service.recentKeys)
                    : configs.entries.isEmpty ? .failure("密钥库的主密钥还没有导入本机。\n请在 KeyOtter 菜单栏的「密钥库 → 接入已有密钥库…」里导入。")
                    : .index(configs, recent: service.recentKeys)
            } catch {
                content = .failure(error.localizedDescription)
            }
            DispatchQueue.main.async { model.content = content }
        }
    }

    private func perform(_ command: QuickFillCommand) {
        guard let model = panel?.model else { return }
        switch command {
        case .move(let offset): model.moveSelection(by: offset)
        case .close: close()
        case .fill(let copyOnly):
            guard let entry = model.selectedEntry else { return }
            close()
            fill(entry, into: target, copyOnly: copyOnly)
        }
    }

    // MARK: Filling

    func fill(
        _ entry: VaultKeyEntry, into target: FillTarget?, copyOnly: Bool, completion: @escaping @MainActor () -> Void = {}
    ) {
        guard !isFilling else { return }
        isFilling = true
        let generation = service.currentLockGeneration
        // Waits for Touch ID, so not on the main thread.
        DispatchQueue.global(qos: .userInitiated).async { [service] in
            let record = service.quickFillRecord(target: target?.name)
            let result = Result { try service.decryptKeyForQuickFill(vaultPath: entry.fullPath, key: entry.keyName, record) }
            if case .failure(let error) = result { record.fail(error) }
            Task { @MainActor in
                switch result {
                case .success(let value):
                    record.event.result = await self.deliver(value, of: entry, to: target, copyOnly: copyOnly, generation: generation)
                    record.save()
                case .failure(let error):
                    if !isAuthenticationCancelled(error) { self.environment.notify(error.localizedDescription, 4) }
                }
                self.isFilling = false
                completion()
            }
        }
    }

    private func deliver(
        _ value: String, of entry: VaultKeyEntry, to target: FillTarget?, copyOnly: Bool, generation: Int
    ) async -> AuditResult {
        // `keyotter lock` arrives on another thread and clears the clipboard only a moment later.
        guard service.currentLockGeneration == generation else { return .locked }
        if let target, !copyOnly, environment.canPaste() {
            clipboard.copy(value, lifetime: Self.pasteLifetime)
            target.activate()
            let isFrontmost = await waitUntilFrontmost(target)
            // Locked, or something else was copied: the clipboard no longer holds what should be pasted.
            guard service.currentLockGeneration == generation else { return .locked }
            guard clipboard.isOwned else { return .aborted }
            if isFrontmost {
                environment.paste()
                return .pasted
            }
            // Pasting now would type the secret into some other app.
        }
        clipboard.copy(value, lifetime: Self.copyLifetime)
        target?.activate()
        environment.notify("✓ 已复制 \(DisplayText.plain(entry.keyName))（30 秒后自动清空，按 ⌘V 粘贴）", 1.8)
        return .copied
    }

    private func waitUntilFrontmost(_ target: FillTarget) async -> Bool {
        let deadline = monotonicNow() + 0.3
        while !target.isFrontmost() {
            guard monotonicNow() < deadline else { return false }
            try? await Task.sleep(for: .milliseconds(20))
        }
        return true
    }
}

enum QuickFillCommand: Equatable {
    case move(Int), fill(copyOnly: Bool), close

    /// nil for keys that belong to the search field.
    init?(keyCode: Int, modifiers: NSEvent.ModifierFlags) {
        let modifiers = modifiers.intersection([.command, .option, .control, .shift])
        switch keyCode {
        case kVK_UpArrow where modifiers.isEmpty: self = .move(-1)
        case kVK_DownArrow where modifiers.isEmpty: self = .move(1)
        case kVK_Return where modifiers.isEmpty, kVK_ANSI_KeypadEnter where modifiers.isEmpty: self = .fill(copyOnly: false)
        case kVK_Return where modifiers == .option, kVK_ANSI_KeypadEnter where modifiers == .option: self = .fill(copyOnly: true)
        case kVK_Escape: self = .close
        default: return nil
        }
    }
}

/// Takes keystrokes without activating KeyOtter, so the app below stays the active one.
final class QuickFillPanel: NSPanel {
    let model: QuickFillModel
    private let perform: (QuickFillCommand) -> Void

    init(model: QuickFillModel, perform: @escaping (QuickFillCommand) -> Void) {
        self.model = model
        self.perform = perform
        super.init(
            contentRect: NSRect(origin: .zero, size: QuickFillView.size), styleMask: [.borderless, .nonactivatingPanel],
            backing: .buffered, defer: true
        )
        contentView = NSHostingView(rootView: QuickFillView(model: model) { perform(.fill(copyOnly: false)) })
        isReleasedWhenClosed = false
        isOpaque = false
        backgroundColor = .clear
        hasShadow = true
        level = .floating
        hidesOnDeactivate = false
        collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .transient]
        // Keeps the names out of screenshots and screen recordings.
        sharingType = .none
    }

    override var canBecomeKey: Bool { true }

    func present() {
        if let screen = NSScreen.main?.visibleFrame {
            setFrameOrigin(NSPoint(x: screen.midX - frame.width / 2, y: screen.maxY - screen.height * 0.2 - frame.height))
        }
        // Creates the search field, which has to exist before the panel becomes key.
        contentView?.layoutSubtreeIfNeeded()
        makeKeyAndOrderFront(nil)
        orderFrontRegardless()
    }

    override func sendEvent(_ event: NSEvent) {
        // While an input method is composing, these keys choose its candidates.
        let isComposing = (firstResponder as? NSTextView)?.hasMarkedText() ?? false
        if event.type == .keyDown, !isComposing,
           let command = QuickFillCommand(keyCode: Int(event.keyCode), modifiers: event.modifierFlags) {
            return perform(command)
        }
        super.sendEvent(event)
    }
}

@MainActor
final class QuickFillModel: ObservableObject {
    enum Content {
        case loading
        case index(VaultIndex, recent: [RecentKeyRecord])
        case failure(String)
    }

    /// Whether ↵ will paste, or only copy.
    let pastes: Bool
    @Published var content = Content.loading { didSet { refresh() } }
    @Published var query = "" { didSet { if query != oldValue { refresh() } } }
    @Published private(set) var title = ""
    @Published private(set) var entries: [VaultKeyEntry] = []
    /// Shown instead of the list.
    @Published private(set) var hint: String?
    @Published var selection = 0

    init(pastes: Bool) { self.pastes = pastes }

    var selectedEntry: VaultKeyEntry? { entries.indices.contains(selection) ? entries[selection] : nil }

    var showsVaultNames: Bool {
        if case .index(let index, _) = content { return index.showsVaultNames }
        return false
    }

    func moveSelection(by offset: Int) { selection = max(0, min(entries.count - 1, selection + offset)) }

    private func refresh() {
        (title, entries, hint, selection) = ("", [], nil, 0)
        switch content {
        case .loading: break
        case .failure(let message): hint = message
        case .index(let index, _) where index.vaultNames.isEmpty:
            hint = "还没有密钥库。\n请在 KeyOtter 菜单栏里选择「新建密钥库…」或「接入已有密钥库…」。"
        case .index(let index, _) where index.entries.isEmpty:
            hint = "密钥库里还没有密钥。\n可以用 keyotter set 添加。"
        case .index(let index, let recent):
            if !query.allSatisfy(\.isWhitespace) {
                entries = index.search(query)
                title = "搜索结果"
                if entries.isEmpty { hint = "没有匹配的密钥" }
                return
            }
            entries = index.recent(recent)
            title = "最近使用"
            if entries.isEmpty {
                entries = Array(index.entries.prefix(RecentKeyRecord.maximumCount))
                title = "密钥库预览（输入关键词搜索）"
            }
        }
    }
}

struct QuickFillView: View {
    static let size = NSSize(width: 460, height: 350)

    @ObservedObject var model: QuickFillModel
    let fill: () -> Void

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                Image(systemName: "magnifyingglass").foregroundStyle(.secondary)
                SearchField(text: $model.query, placeholder: "搜索密钥或项目…")
            }
            .font(.title3).padding(.horizontal, 16).frame(height: 50)
            Divider()
            if let hint = model.hint {
                Text(verbatim: hint).foregroundStyle(.secondary).multilineTextAlignment(.center)
                    .padding(24).frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                list
            }
            Divider()
            Text(model.pastes ? "↵ 自动填入 · ⌥↵ 仅复制 · Esc 关闭" : "↵ 安全复制（30 秒后自动清空，按 ⌘V 粘贴）· Esc 关闭")
                .font(.caption).foregroundStyle(.secondary).frame(maxWidth: .infinity).frame(height: 30)
        }
        .frame(width: Self.size.width, height: Self.size.height)
        .background(Color(nsColor: .windowBackgroundColor))
        .clipShape(.rect(cornerRadius: 12))
        .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(Color.primary.opacity(0.15)))
    }

    private var list: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(model.title).font(.caption).foregroundStyle(.secondary).padding(.horizontal, 10).padding(.top, 8)
            ScrollViewReader { scroller in
                ScrollView {
                    LazyVStack(spacing: 2) {
                        ForEach(Array(model.entries.enumerated()), id: \.offset) { offset, entry in
                            row(entry, isSelected: offset == model.selection)
                                .onTapGesture {
                                    model.selection = offset
                                    fill()
                                }
                        }
                    }
                }
                .onChange(of: model.selection) { scroller.scrollTo(model.selection) }
            }
        }
        .padding(.horizontal, 8).padding(.bottom, 6)
        .frame(maxHeight: .infinity)
    }

    private func row(_ entry: VaultKeyEntry, isSelected: Bool) -> some View {
        HStack(spacing: 8) {
            VStack(alignment: .leading, spacing: 1) {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    if let name = entry.displayName {
                        Text(verbatim: DisplayText.plain(name)).font(.body.weight(.medium)).truncationMode(.tail)
                        Text(verbatim: DisplayText.plain(entry.keyName)).font(.caption.monospaced()).opacity(0.7)
                    } else {
                        Text(verbatim: DisplayText.plain(entry.keyName)).font(.system(.body, design: .monospaced).weight(.medium))
                    }
                }
                .foregroundStyle(isSelected ? Color.white : Color.primary).truncationMode(.middle)
                Text(verbatim: Self.subtitle(entry, showsVault: model.showsVaultNames)).font(.caption).truncationMode(.tail)
                    .foregroundStyle(isSelected ? Color.white.opacity(0.85) : Color.secondary)
            }
            .lineLimit(1)
            Spacer(minLength: 8)
            // The tinted badges would vanish on the selection color.
            TierBadge(tier: entry.tier, risk: entry.risk).background(isSelected ? Color.white : .clear, in: .capsule)
        }
        .padding(.horizontal, 10).frame(height: 42)
        .background(isSelected ? Color.accentColor : .clear, in: .rect(cornerRadius: 7))
        .contentShape(.rect)
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(isSelected ? [.isButton, .isSelected] : .isButton)
    }

    static func subtitle(_ entry: VaultKeyEntry, showsVault: Bool) -> String {
        vaultName(entry, showsVault: showsVault) + (entry.description.map { " · " + DisplayText.plain($0) } ?? "")
    }

    /// "webapp / dev" for `webapp/dev.yaml`, or "work · webapp / dev" when there are several vault directories.
    static func vaultName(_ entry: VaultKeyEntry, showsVault: Bool) -> String {
        ApprovalSummary.name(ofVault: entry.vaultRelativePath, in: showsVault ? entry.vaultName : nil)
    }
}

/// Takes the keyboard as soon as it is in a window; SwiftUI's own field needs an active app for that.
private struct SearchField: NSViewRepresentable {
    @Binding var text: String
    let placeholder: String

    final class Field: NSTextField {
        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            guard let window else { return }
            window.initialFirstResponder = self
            // Too late for `initialFirstResponder` if the window is key already.
            if window.firstResponder === window { window.makeFirstResponder(self) }
        }
    }

    final class Coordinator: NSObject, NSTextFieldDelegate {
        var text: Binding<String>
        init(text: Binding<String>) { self.text = text }
        func controlTextDidChange(_ notification: Notification) {
            if let field = notification.object as? NSTextField { text.wrappedValue = field.stringValue }
        }
    }

    func makeCoordinator() -> Coordinator { Coordinator(text: $text) }

    func makeNSView(context: Context) -> Field {
        let field = Field()
        field.placeholderString = placeholder
        field.font = .preferredFont(forTextStyle: .title3)
        field.isBordered = false
        field.drawsBackground = false
        field.focusRingType = .none
        field.usesSingleLineMode = true
        field.cell?.isScrollable = true
        field.delegate = context.coordinator
        return field
    }

    func updateNSView(_ field: Field, context: Context) {
        context.coordinator.text = $text
        // Replacing the text would end an input method's composition.
        guard (field.currentEditor() as? NSTextView)?.hasMarkedText() != true else { return }
        if field.stringValue != text { field.stringValue = text }
    }
}

/// A short message that takes neither focus nor clicks.
@MainActor
enum Toast {
    private static var panel: NSPanel?

    static func show(_ text: String, for duration: TimeInterval) {
        panel?.orderOut(nil)
        let panel = NSPanel(contentRect: .zero, styleMask: [.borderless, .nonactivatingPanel], backing: .buffered, defer: true)
        let controller = NSHostingController(rootView: ToastView(text: text))
        let size = controller.sizeThatFits(in: ToastView.maximumSize)
        panel.contentView = controller.view
        panel.setContentSize(size)
        panel.isReleasedWhenClosed = false
        panel.isOpaque = false
        panel.backgroundColor = .clear
        panel.level = .floating
        panel.hidesOnDeactivate = false
        panel.ignoresMouseEvents = true
        panel.sharingType = .none
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .transient]
        if let screen = NSScreen.main?.visibleFrame {
            panel.setFrameOrigin(NSPoint(x: screen.midX - panel.frame.width / 2, y: screen.minY + screen.height * 0.15))
        }
        panel.orderFrontRegardless()
        self.panel = panel
        DispatchQueue.main.asyncAfter(deadline: .now() + duration) {
            panel.orderOut(nil)
            if self.panel === panel { self.panel = nil }
        }
    }
}

struct ToastView: View {
    static let maximumSize = NSSize(width: 450, height: 200)
    let text: String

    var body: some View {
        Text(verbatim: text).font(.callout.weight(.medium)).foregroundStyle(.white).lineLimit(3)
            .padding(.horizontal, 16).padding(.vertical, 10)
            .background(Color.black.opacity(0.82), in: .rect(cornerRadius: 10))
    }
}
