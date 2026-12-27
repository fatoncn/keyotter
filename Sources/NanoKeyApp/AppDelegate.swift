import AppKit
import NanoKeyCore

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate {
    private var service: AgentService!
    private var approvalWindow: ApprovalWindow!
    private let clipboard = RecoveryClipboard()
    private lazy var setupWindow = SetupWindow(service: service, clipboard: clipboard)
    /// Lazy, so that building a menu in a test does not put an icon into the menu bar.
    private lazy var statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)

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

    private func refreshIcon() { showIcon(for: service.status) }

    private func showIcon(for status: AgentStatus) {
        let symbol = status.state == .uninitialized ? "key" : status.grants.isEmpty ? "lock.fill" : "lock.open.fill"
        let label = "NanoKey：\(status.headline)"
        statusItem.button?.image = NSImage(systemSymbolName: symbol, accessibilityDescription: label)
        statusItem.button?.toolTip = label
    }

    // MARK: Menu

    func menuNeedsUpdate(_ menu: NSMenu) {
        let status = service.status
        showIcon(for: status)
        fill(menu, for: status, defaultDirectory: service.defaultVaultDirectory)
    }

    func fill(_ menu: NSMenu, for status: AgentStatus, defaultDirectory: String?) {
        menu.removeAllItems()
        let title = status.state == .uninitialized ? "NanoKey：\(status.headline)" : status.headline
        menu.addItem(withTitle: title, action: nil, keyEquivalent: "").isEnabled = false
        if status.state != .uninitialized, let defaultDirectory {
            let path = DisplayText.path(defaultDirectory)
            menu.addItem(withTitle: "默认密钥库：\(path)", action: nil, keyEquivalent: "").isEnabled = false
        }
        menu.addItem(.separator())

        if status.state == .uninitialized {
            add("初始化新密钥…", #selector(showGenerate), to: menu)
            add("导入恢复码…", #selector(showImport), to: menu)
            menu.addItem(.separator())
        } else if !status.grants.isEmpty {
            for grant in status.grants {
                let item = add(grant.summary(defaultDirectory: defaultDirectory), #selector(revokeGrant), to: menu)
                item.representedObject = grant.id
                let keys = grant.keys.map(DisplayText.plain).joined(separator: ", ")
                item.toolTip = "点按撤销这一条\n\(DisplayText.plain(grant.vaultPath))\n\(keys)\nPID \(grant.ownerPID)"
            }
            menu.addItem(.separator())
            add("收回全部免弹授权（清内存）", #selector(lockNow), key: "l", to: menu)
            menu.addItem(.separator())
        }
        menu.addItem(withTitle: "退出 NanoKey", action: #selector(NSApplication.terminate), keyEquivalent: "q")
    }

    @discardableResult
    private func add(_ title: String, _ action: Selector, key: String = "", to menu: NSMenu) -> NSMenuItem {
        let item = menu.addItem(withTitle: title, action: action, keyEquivalent: key)
        item.target = self
        return item
    }

    @objc private func showGenerate() { setupWindow.show(.generate) }
    @objc private func showImport() { setupWindow.show(.importCode) }
    @objc private func revokeGrant(_ sender: NSMenuItem) { service.revoke(id: sender.representedObject as? String) }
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
