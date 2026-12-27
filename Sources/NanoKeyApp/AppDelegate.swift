import AppKit
import NanoKeyCore

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate {
    private var service: AgentService!
    private var approvalWindow: ApprovalWindow!
    private let clipboard = RecoveryClipboard()
    private lazy var setupWindow = SetupWindow(service: service, clipboard: clipboard)
    private let statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)

    func applicationDidFinishLaunching(_ notification: Notification) {
        do {
            try startService()
        } catch {
            NSApp.activate(ignoringOtherApps: true)
            let alert = NSAlert()
            alert.messageText = "NanoKey 无法启动"
            alert.informativeText = error.localizedDescription
            alert.runModal()
            NSApp.terminate(nil)
            return
        }
        NSApp.mainMenu = Self.editMenu()
        let menu = NSMenu()
        menu.delegate = self
        menu.autoenablesItems = false
        statusItem.menu = menu
        refreshIcon()
        observeLockEvents()
    }

    func applicationWillTerminate(_ notification: Notification) {
        service?.stop()  // locks, which also clears the clipboard
    }

    private func startService() throws {
        let store = KeyStore.standard
        let cliPath = try InstallLayout.cliPath()
        let cli = try CodeIdentity(binary: cliPath)
        var helperEnvironment: [String: String] = [:]
        #if DEBUG
        helperEnvironment["NANOKEY_DATA_DIR"] = store.directory
        #endif
        service = AgentService(
            store: store, sealer: SecureEnclaveKeySealer(requireUserPresence: true),
            sops: SopsAdapter(helperPath: cliPath, helperEnvironment: helperEnvironment), trust: { cli.matches($0) }
        )
        approvalWindow = ApprovalWindow(queue: service.approvals)
        service.onChange = { [weak self] in
            Task { @MainActor in self?.refreshIcon() }
        }
        clipboard.clearOnLock(of: service)
        try service.start()
    }

    private func observeLockEvents() {
        let workspace = NSWorkspace.shared.notificationCenter
        for name in [
            NSWorkspace.screensDidSleepNotification, NSWorkspace.willSleepNotification,
            NSWorkspace.sessionDidResignActiveNotification
        ] {
            workspace.addObserver(self, selector: #selector(lockNow), name: name, object: nil)
        }
        DistributedNotificationCenter.default().addObserver(
            self, selector: #selector(lockNow), name: Notification.Name("com.apple.screenIsLocked"), object: nil,
            suspensionBehavior: .deliverImmediately
        )
    }

    private func refreshIcon() { showIcon(for: service.status.state) }

    private func showIcon(for state: AgentStatus.State) {
        let (symbol, label) = switch state {
        case .uninitialized: ("key", "NanoKey：未初始化")
        case .locked: ("lock.fill", "NanoKey：已锁定")
        case .unlocked: ("lock.open.fill", "NanoKey：已解锁")
        }
        statusItem.button?.image = NSImage(systemSymbolName: symbol, accessibilityDescription: label)
        statusItem.button?.toolTip = label
    }

    // MARK: Menu

    func menuNeedsUpdate(_ menu: NSMenu) {
        let status = service.status
        showIcon(for: status.state)
        menu.removeAllItems()
        let title = switch status.state {
        case .uninitialized: "未初始化"
        case .locked: "已锁定"
        case .unlocked: "已解锁 · \(status.grants.count) 条活动会话授权"
        }
        menu.addItem(withTitle: title, action: nil, keyEquivalent: "").isEnabled = false
        menu.addItem(.separator())

        if status.state == .uninitialized {
            add("初始化新密钥…", #selector(showGenerate), to: menu)
            add("导入恢复码…", #selector(showImport), to: menu)
        } else {
            for grant in status.grants {
                let vault = DisplayText.plain((grant.vaultPath as NSString).lastPathComponent)
                let operation = grant.operation == .read ? "读取" : "写入"
                let name = "\(DisplayText.plain(grant.anchorName))(\(grant.anchorPID)) \(operation) \(vault)"
                let item = add("撤销 \(name) · 剩 \(grant.secondsLeft / 60) 分钟", #selector(revokeGrant), to: menu)
                item.representedObject = grant.id
                item.toolTip = DisplayText.plain(grant.vaultPath)
            }
            if !status.grants.isEmpty { add("全部撤销", #selector(revokeAll), to: menu) }
            add("立即锁定", #selector(lockNow), to: menu)
        }
        menu.addItem(.separator())
        menu.addItem(withTitle: "退出 NanoKey", action: #selector(NSApplication.terminate), keyEquivalent: "q")
    }

    @discardableResult
    private func add(_ title: String, _ action: Selector, to menu: NSMenu) -> NSMenuItem {
        let item = menu.addItem(withTitle: title, action: action, keyEquivalent: "")
        item.target = self
        return item
    }

    @objc private func showGenerate() { setupWindow.show(.generate) }
    @objc private func showImport() { setupWindow.show(.importCode) }
    @objc private func revokeGrant(_ sender: NSMenuItem) { service.revoke(id: sender.representedObject as? String) }
    @objc private func revokeAll() { service.revoke(id: nil) }
    @objc private func lockNow() { service.lockNow() }

    /// Never visible for a menu-bar app, but without it ⌘V does nothing in text fields.
    private static func editMenu() -> NSMenu {
        let edit = NSMenu(title: "编辑")
        edit.addItem(withTitle: "剪切", action: #selector(NSText.cut), keyEquivalent: "x")
        edit.addItem(withTitle: "拷贝", action: #selector(NSText.copy), keyEquivalent: "c")
        edit.addItem(withTitle: "粘贴", action: #selector(NSText.paste), keyEquivalent: "v")
        edit.addItem(withTitle: "全选", action: #selector(NSText.selectAll), keyEquivalent: "a")
        let main = NSMenu()
        main.addItem(withTitle: "NanoKey", action: nil, keyEquivalent: "").submenu = NSMenu()
        main.addItem(withTitle: "编辑", action: nil, keyEquivalent: "").submenu = edit
        return main
    }
}
