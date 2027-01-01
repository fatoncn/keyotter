import AppKit
import KeyOtterCore
import ServiceManagement

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate {
    private var service: AgentService!
    /// The only one: `AgentService.onLock` has room for a single listener.
    private let clipboard: SecureClipboard
    private let pasteboard: NSPasteboard
    private let hotKey: HotKeyManager
    private var terminationSignal: TerminationSignalHandler?
    /// Only used on the main thread, so that a second click does not queue a second Touch ID.
    private(set) var isRestoringGrants = false
    lazy var approvalWindow = ApprovalWindow(queue: service.approvals) { [weak self] in self?.updateReminder.dismiss() }
    lazy var setupWindow = SetupWindow(service: service, clipboard: clipboard) { [weak self] in self?.updateReminder.dismiss() }
    lazy var quickFill = QuickFillController(service: service, clipboard: clipboard) { [weak self] in self?.updateReminder.dismiss() }
    lazy var auditLogWindow = AuditLogWindow(log: service.auditLog) { [weak self] in self?.updateReminder.dismiss() }
    lazy var updateReminder = UpdateReminder(current: UpdateChecker.currentVersion(Bundle.main.infoDictionary)) { [weak self] in
        self?.isBusy ?? true
    }
    /// Replaceable so that tests show nothing.
    lazy var confirmPush: @MainActor (PendingPush) -> Bool = { [weak self] in self?.askToPush($0) ?? false }
    lazy var showError: @MainActor (_ title: String, _ text: String) -> Void = { [weak self] in self?.showAlert($0, $1) }
    /// Lazy, so that building a menu in a test does not put an icon into the menu bar.
    private lazy var statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)

    /// Tests pass their own service, pasteboard and key combination; the app creates its service after launch.
    init(service: AgentService? = nil, pasteboard: NSPasteboard = .general, hotKey: HotKeyManager? = nil) {
        self.service = service
        self.pasteboard = pasteboard
        self.hotKey = hotKey ?? HotKeyManager()
        clipboard = SecureClipboard(pasteboard: pasteboard)
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        do {
            try startService()
        } catch {
            NSApp.activate(ignoringOtherApps: true)
            let alert = NSAlert()
            alert.messageText = "KeyOtter 无法启动"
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
        hotKey.onPress = { [weak self] in self?.quickFill.toggle() }
        applyHotKeyPreference()
        terminationSignal = TerminationSignalHandler(queue: .main) {
            MainActor.assumeIsolated { NSApp.terminate(nil) }
        }
        let bundleURL = Bundle.main.bundleURL
        if bundleURL.pathExtension == "app", Bundle.main.bundleIdentifier == SelfUpdater.expectedBundleIdentifier {
            DispatchQueue.global(qos: .utility).async {
                SelfUpdater.cleanupStaleArtifacts(beside: bundleURL)
                SelfUpdater.cleanupStaleStagingDirectories()
            }
        }
        updateReminder.start()
        restoreGrantsOnLaunch()
    }

    /// Whoever is not there or does not want to is asked again when a saved grant is first used, so nothing is said about it.
    func restoreGrantsOnLaunch() {
        if service.config.restoresGrantsOnLaunch { restoreGrants(automatic: true) }
    }

    /// - Parameter automatic: whether nobody asked for it. Then nobody hears of a failure either.
    private func restoreGrants(automatic: Bool) {
        guard !isRestoringGrants else { return }
        isRestoringGrants = true
        DispatchQueue.global(qos: .userInitiated).async { [weak self, service = service!] in
            var failure: String?
            do { try service.restoreDormantGrants(automatic: automatic) } catch where Self.isWorthTelling(error) { failure = error.localizedDescription } catch {}
            DispatchQueue.main.async { [failure] in
                self?.isRestoringGrants = false
                if !automatic, let failure { self?.showError("无法恢复已保存授权", failure) }
            }
        }
    }

    /// Not when the user, the screen lock or the time limit ended it.
    nonisolated static func isWorthTelling(_ error: Error) -> Bool {
        let outcome = (error as? KeyOtterError)?.outcome
        return !isAuthenticationCancelled(error) && ![.cancelled, .denied, .timeout, .locked].contains(outcome)
    }

    /// Whether an approval request, quick fill, a setup window, the call log or another dialog is waiting for the user.
    var isBusy: Bool {
        !service.approvals.isEmpty || quickFill.isActive || setupWindow.isOpen || auditLogWindow.isOpen
            || NSApplication.shared.modalWindow != nil
    }

    func applicationWillTerminate(_ notification: Notification) {
        terminationSignal?.stop()
        terminationSignal = nil
        hotKey.setEnabled(false)
        guard service != nil else { return }
        updateReminder.stop()
        quickFill.close()
        service.stop()  // locks, which also clears the clipboard
    }

    private func startService() throws {
        let store = KeyStore.standard
        let cliPath = try InstallLayout.cliPath()
        let cli = try CodeIdentity(binary: cliPath)
        var helperEnvironment: [String: String] = [:]
        #if DEBUG
        helperEnvironment["KEYOTTER_DATA_DIR"] = store.directory
        #endif
        service = AgentService(
            store: store, sealer: SecureEnclaveKeySealer(requireUserPresence: true),
            sops: SopsAdapter(helperPath: cliPath, helperEnvironment: helperEnvironment), trust: { cli.matches($0) },
            applicationNames: ApplicationNames { NSWorkspace.shared.urlForApplication(withBundleIdentifier: $0) }
        )
        _ = approvalWindow  // created now, because it has to be listening before the first request
        service.onChange = { [weak self] in
            Task { @MainActor in self?.refreshIcon() }
        }
        clipboard.clearOnLock(of: service)
        try service.start()
    }

    func observeLockEvents() {
        let workspace = NSWorkspace.shared.notificationCenter
        for name in [
            NSWorkspace.screensDidSleepNotification, NSWorkspace.willSleepNotification,
            NSWorkspace.sessionDidResignActiveNotification
        ] {
            workspace.addObserver(self, selector: #selector(lockForScreenSleep), name: name, object: nil)
        }
        DistributedNotificationCenter.default().addObserver(
            self, selector: #selector(lockForScreenSleep), name: Notification.Name("com.apple.screenIsLocked"), object: nil,
            suspensionBehavior: .deliverImmediately
        )
    }

    private func applyHotKeyPreference() { hotKey.setEnabled(service.config.usesQuickFillHotKey) }

    private func refreshIcon() { showIcon(for: service.status) }

    private func showIcon(for status: AgentStatus) {
        let label = "KeyOtter：\(status.headline)"
        statusItem.button?.image = OtterIconRenderer.image(for: Self.iconState(for: status), accessibilityDescription: label)
        statusItem.button?.toolTip = label
    }

    /// Goes by the grants, not by whether a master key is in memory: `standard` reads stay approved while the screen is locked.
    static func iconState(for status: AgentStatus) -> OtterIconRenderer.State {
        status.state != .uninitialized && status.grants.contains { $0.isDormant != true } ? .active : .locked
    }

    // MARK: Menu

    func menuNeedsUpdate(_ menu: NSMenu) {
        let status = service.status
        showIcon(for: status)
        // For the next time: running git would hold up the menu.
        service.refreshSync()
        // Tries again if another app held the combination before.
        applyHotKeyPreference()
        fill(
            menu, for: status, config: service.config, hotKey: hotKey.state, startsAtLogin: SMAppService.mainApp.status == .enabled,
            version: Self.versionTitle(Bundle.main.infoDictionary)
        )
    }

    /// Builds the menu from its arguments alone, so that tests need neither a login item nor a bundle.
    func fill(
        _ menu: NSMenu, for status: AgentStatus, config: KeyOtterConfig, hotKey: HotKeyManager.State, startsAtLogin: Bool,
        version: String
    ) {
        menu.removeAllItems()
        let isInitialized = status.state != .uninitialized
        addNote(isInitialized ? status.headline : "KeyOtter：\(status.headline)", to: menu)
        menu.addItem(.separator())

        // `config` variables need no master key.
        if isInitialized || !config.allVaults.isEmpty {
            addQuickFill(hotKey, to: menu)
            menu.addItem(.separator())
        }

        if !status.grants.isEmpty {
            addGrants(status, in: config.allVaults, to: menu)
            menu.addItem(.separator())
        }
        let isBlank = !isInitialized && config.allVaults.isEmpty
        if isBlank { addSetup(to: menu) }
        if !config.allVaults.isEmpty { addSync(status.syncs, to: addSubmenu("云同步：" + VaultSyncStatus.headline(status.syncs), to: menu)) }
        if !isBlank { addVaults(status, config, to: addSubmenu("密钥库", to: menu)) }
        addPreferences(config, startsAtLogin: startsAtLogin, to: addSubmenu("偏好设置", to: menu))
        add("查看调用日志…", #selector(showAuditLog), to: addSubmenu("其他", to: menu))
        menu.addItem(.separator())
        addNote(version, to: menu)
        add("检查更新…", #selector(checkForUpdates), to: menu)
        menu.addItem(withTitle: "退出 KeyOtter", action: #selector(NSApplication.terminate), keyEquivalent: "q")
    }

    /// By who is covered: up to six grants are listed right here, more of them one level down. Revoking takes a click in the
    /// submenu of a grant, so that a slip on a row does nothing.
    private func addGrants(_ status: AgentStatus, in vaults: [VaultBinding], to menu: NSMenu) {
        let (groups, limit) = (status.grantGroups, 6)
        // By what revoking goes by. The other part of a grant may be in another group.
        let parts = Dictionary(grouping: status.grants, by: \.id)
        let add = { (grant: AgentStatus.Grant, menu: NSMenu) in
            self.addGrant(grant, besides: parts[grant.id]?.filter { $0.isDormant != grant.isDormant } ?? [], in: vaults, to: menu)
        }
        if status.grants.count <= limit {
            for group in groups {
                addNote(group.title, to: menu)
                for grant in group.grants { add(grant, menu) }
            }
        } else {
            let shown = groups.count > limit ? limit - 1 : groups.count
            let more = groups.count > shown ? NSMenu() : nil
            for (index, group) in groups.enumerated() {
                let submenu = addSubmenu(group.title, to: index < shown ? menu : more ?? menu)
                for grant in group.grants { add(grant, submenu) }
            }
            if let more { addSubmenu("更多授权分组（另 \(groups.count - shown) 组）", more, to: menu) }
        }
        let management = addSubmenu("授权管理与收回", to: menu)
        if status.grants.contains(where: { $0.isDormant == true }) { self.add("立即恢复已保存授权", #selector(restoreSavedGrants), to: management) }
        self.add("收回全部免弹授权（含已保存）", #selector(lockNow), key: "l", to: management)
    }

    /// - Parameter others: what goes together with it, because only some of the variables of a saved grant are in memory.
    private func addGrant(_ grant: AgentStatus.Grant, besides others: [AgentStatus.Grant], in vaults: [VaultBinding], to menu: NSMenu) {
        let (path, time) = (DisplayText.plain(grant.vaultPath), grant.timeDescription)
        let details = addSubmenu(grant.groupRowSummary(in: vaults), to: menu)
        addNote("范围：\(grant.label)\(grant.programNote.map { " · " + $0 } ?? "")", to: details)
        addNote("文件：\(path)", to: details)
        addNote("有效期：\(time)\(grant.isDormant == true ? "（待恢复）" : "")", to: details)
        addNote("策略：\(grant.lockNote) · \(grant.ownerNote)", to: details)
        details.addItem(.separator())
        addNote("已授权密钥（\(grant.keys.count) 项）", to: details)
        for key in grant.namedKeys({ "\($0)（\($1)）" }) { addNote(key, to: details) }
        details.addItem(.separator())
        let notes = others.map {
            let variables = $0.namedKeys { "\($0)（\($1)）" }.joined(separator: "、")
            return "将一并收回\($0.isDormant == true ? "待恢复" : "已生效")的 \($0.keys.count) 项：\(variables)"
        }
        for note in notes { addNote(note, to: details) }
        add("收回此条授权", #selector(revokeGrant), to: details).representedObject = grant.id

        guard let item = menu.items.last else { return }
        item.representedObject = grant.id
        let lines = [grant.label, grant.programNote, path, time, "危险等级 \(grant.lockNote)", "主密钥 \(grant.keyName)", grant.ownerNote]
        item.toolTip = (lines.compactMap { $0 } + grant.namedKeys { "\($0) (\($1))" }.map { "• " + $0 } + notes).joined(separator: "\n")
    }

    private func addQuickFill(_ hotKey: HotKeyManager.State, to menu: NSMenu) {
        let note = switch hotKey {
        case .off, .active: ""
        case .conflict: "（快捷键被占用）"
        case .failed(let status): "（快捷键注册失败：\(status)）"
        }
        let item = add("快速填密…" + note, #selector(showQuickFill), to: menu)
        if hotKey == .active {
            item.keyEquivalent = "k"
            item.keyEquivalentModifierMask = [.option, .command]
        }
    }

    /// On the first level, so that nobody takes a vault for pushed that is not.
    private func addSync(_ syncs: [VaultSyncStatus], to menu: NSMenu) {
        for sync in syncs {
            addNote("\(sync.vaultName)：\(sync.note)", to: menu)
            guard [.failed, .held, .pending].contains(sync.state) else { continue }
            let title = (sync.state == .failed ? "重试同步 " : "立即推送 ") + sync.vaultName + (sync.state == .held ? "…" : "")
            let item = add(title, #selector(retrySync), to: menu)
            item.representedObject = sync.vaultName
            item.isEnabled = !sync.isPushing
        }
        if !syncs.isEmpty { menu.addItem(.separator()) }
        add("刷新同步状态", #selector(refreshSync), to: menu)
    }

    private func addSetup(to menu: NSMenu) {
        add("新建密钥库…", #selector(showCreateVault), to: menu)
        add("接入已有密钥库…", #selector(showAttachVault), to: menu)
    }

    private func addVaults(_ status: AgentStatus, _ config: KeyOtterConfig, to menu: NSMenu) {
        for vault in config.allVaults {
            // By the key it is bound to, which need not have its name. Another key's would encrypt to the wrong one.
            guard let key = status.keys.first(where: { $0.name == vault.key }) else {
                addNote("复制公钥：\(vault.name)（未导入主密钥）", to: menu)
                continue
            }
            let item = add("复制公钥：\(vault.name)（age1…）", #selector(copyRecipient), to: menu)
            item.representedObject = key.recipient
            item.toolTip = "主密钥 \(key.name)"
        }
        for key in status.keys where !config.allVaults.contains(where: { $0.key == key.name }) {
            let item = add("未绑定主密钥 \(key.name)（复制公钥）", #selector(copyRecipient), to: menu)
            item.representedObject = key.recipient
            item.toolTip = "它还没有密钥库目录，可在终端绑定：\(KeyStore.bindingCommand(forKey: key.name))"
        }
        menu.addItem(.separator())
        if let current = config.effectiveDefaultVault {
            let choices = addSubmenu("默认密钥库：\(current.name)", to: menu)
            for vault in config.allVaults {
                let item = add("\(vault.name)：\(DisplayText.path(vault.path))", #selector(chooseDefaultVault), to: choices)
                item.representedObject = vault.name
                item.state = vault.name == current.name ? .on : .off
            }
            choices.addItem(.separator())
            addNote("不写 -v 时，读取和运行用它；多个密钥库时写入仍要指明", to: choices)
        }
        for vault in config.allVaults {
            let item = add("在访达中打开 \(vault.name)：\(DisplayText.path(vault.path))", #selector(revealVaultDirectory), to: menu)
            item.representedObject = vault.path
            item.toolTip = "主密钥 \(vault.key)"
        }
        if !config.allVaults.isEmpty { menu.addItem(.separator()) }
        addSetup(to: menu)
    }

    private func addPreferences(_ config: KeyOtterConfig, startsAtLogin: Bool, to menu: NSMenu) {
        let durations = addSubmenu("默认预选时长：\(config.grantDurationTitle)", to: menu)
        for duration in DefaultGrantDuration.allCases {
            let item = add(
                duration.title(for: config.grantLimit) + (duration == .standard ? "（默认）" : ""),
                #selector(setGrantDuration), to: durations
            )
            item.representedObject = duration
            item.state = duration == config.defaultGrantDuration ? .on : .off
        }
        durations.addItem(.separator())
        addNote("资产类密钥和写入最长 \(GrantDuration.strictLimit.title)", to: durations)

        let limits = addSubmenu("最长授权上限：\(config.grantLimit.title)", to: menu)
        for limit in GrantLimit.allCases {
            let item = add(limit.title + (limit == .standard ? "（默认）" : ""), #selector(setGrantLimit), to: limits)
            item.representedObject = limit
            item.state = limit == config.grantLimit ? .on : .off
        }
        limits.addItem(.separator())
        addNote("只用于普通变量的读取；调低后，已有授权按批准时间立即收紧", to: limits)

        let scopes = addSubmenu("默认预选范围：\(config.preselectedScope.title)", to: menu)
        for scope in KeyOtterConfig.selectableScopes {
            let isStandard = scope == KeyOtterConfig.standardScope
            let item = add(scope.title + (isStandard ? "（默认）" : ""), #selector(setDefaultScope), to: scopes)
            item.representedObject = scope
            item.state = scope == config.preselectedScope ? .on : .off
        }
        scopes.addItem(.separator())
        addNote("普通读取按此范围预选；写入未指定 --scope 时默认预选仅本次", to: scopes)
        addNote("资产类密钥始终预选仅本次，且不可选整个应用", to: scopes)

        menu.addItem(.separator())
        add("启用全局快捷键（⌥⌘K）", #selector(toggleHotKey), to: menu).state = config.usesQuickFillHotKey ? .on : .off
        add("启动时自动恢复已保存授权", #selector(toggleRestoreOnLaunch), to: menu).state = config.restoresGrantsOnLaunch ? .on : .off
        add("登录时自动启动", #selector(toggleLoginItem), to: menu).state = startsAtLogin ? .on : .off
    }

    static func versionTitle(_ info: [String: Any]?) -> String {
        let version = ["KeyOtterDisplayVersion", "CFBundleShortVersionString"].lazy.compactMap { info?[$0] as? String }.first
        return version.map { "KeyOtter v\($0)" } ?? "KeyOtter 开发版"
    }

    @discardableResult
    private func add(_ title: String, _ action: Selector, key: String = "", to menu: NSMenu) -> NSMenuItem {
        let item = menu.addItem(withTitle: title, action: action, keyEquivalent: key)
        item.target = self
        return item
    }

    private func addNote(_ title: String, to menu: NSMenu) {
        menu.addItem(withTitle: title, action: nil, keyEquivalent: "").isEnabled = false
    }

    @discardableResult
    private func addSubmenu(_ title: String, _ submenu: NSMenu = NSMenu(), to menu: NSMenu) -> NSMenu {
        submenu.autoenablesItems = false
        menu.addItem(withTitle: title, action: nil, keyEquivalent: "").submenu = submenu
        return submenu
    }

    // MARK: Actions

    @objc private func showQuickFill() { quickFill.show() }
    @objc private func showAuditLog() { auditLogWindow.show() }
    @objc private func showCreateVault() { setupWindow.show(.create) }
    @objc private func showAttachVault() { setupWindow.show(.attach) }
    @objc private func revokeGrant(_ sender: NSMenuItem) { report(service.revoke(id: sender.representedObject as? String)) }
    @objc private func restoreSavedGrants() { restoreGrants(automatic: false) }
    @objc private func lockNow() { report(service.lockNow()) }
    @objc private func lockForScreenSleep() { service.lockForScreenSleep() }
    @objc private func checkForUpdates() { updateReminder.checkManually() }

    /// Otherwise the menu would look as if everything were gone.
    private func report(_ result: AgentService.Revocation) {
        guard result == .notSaved else { return }
        showError("磁盘上的授权记录没有更新", "内存中授权已收回，但磁盘记录未能更新/删除，重启后可能恢复。请检查数据目录权限并重试，或执行 keyotter revoke --all。")
    }

    /// The public half of a master key: anyone may see it, and it can only encrypt.
    @objc private func copyRecipient(_ sender: NSMenuItem) {
        guard let recipient = sender.representedObject as? String else { return }
        pasteboard.clearContents()
        pasteboard.setString(recipient, forType: .string)
    }

    @objc private func revealVaultDirectory(_ sender: NSMenuItem) {
        guard let directory = sender.representedObject as? String else { return }
        if !NSWorkspace.shared.selectFile(nil, inFileViewerRootedAtPath: directory) {
            showError("无法打开密钥库目录", "请确认目录仍然存在：\(DisplayText.path(directory))")
        }
    }

    @objc private func chooseDefaultVault(_ sender: NSMenuItem) {
        guard let name = sender.representedObject as? String else { return }
        updateConfig { try $0.chooseDefaultVault(name) }
    }

    @objc private func retrySync(_ sender: NSMenuItem) {
        guard let name = sender.representedObject as? String else { return }
        // Whatever the menu says: something may have been deleted since it was filled.
        DispatchQueue.global(qos: .userInitiated).async { [weak self, service = service!] in
            let report = { @Sendable (error: Error) in
                let reason = error.localizedDescription
                DispatchQueue.main.async { self?.showError("没有推送密钥库 \(name)", reason) }
            }
            do {
                guard let pending = try service.pushToConfirm(vaultName: name) else { return service.retrySync(vaultName: name) }
                DispatchQueue.main.async {
                    guard self?.confirmPush(pending) == true else { return }
                    DispatchQueue.global(qos: .userInitiated).async { do { try service.push(pending) } catch { report(error) } }
                }
            } catch { report(error) }
        }
    }

    private func askToPush(_ pending: PendingPush) -> Bool {
        updateReminder.dismiss()
        NSApp.activate(ignoringOtherApps: true)
        return Self.pushAlert(pending).runModal() == .alertSecondButtonReturn
    }

    /// Return cancels: whoever confirms this has to mean it.
    static func pushAlert(_ pending: PendingPush) -> NSAlert {
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = "确认推送含删除的改动？"
        alert.informativeText = pending.facts.joined(separator: "\n") + "\n\n推送后，其他设备拉取时也会删掉这些内容。"
        alert.addButton(withTitle: "取消")
        alert.addButton(withTitle: "确认推送")
        return alert
    }

    @objc private func refreshSync() { service.refreshSync() }

    @objc private func setGrantDuration(_ sender: NSMenuItem) {
        guard let duration = sender.representedObject as? DefaultGrantDuration else { return }
        updateConfig { $0.defaultGrantDuration = duration }
    }

    @objc private func setGrantLimit(_ sender: NSMenuItem) {
        guard let limit = sender.representedObject as? GrantLimit else { return }
        updateConfig { $0.maxGrantDuration = limit }
    }

    @objc private func setDefaultScope(_ sender: NSMenuItem) {
        updateConfig { $0.defaultScope = sender.representedObject as? GrantScope }
    }

    @objc private func toggleHotKey() {
        updateConfig { $0.quickFillHotKeyEnabled = !$0.usesQuickFillHotKey }
        applyHotKeyPreference()
    }

    /// For the next start. What is saved now can be restored from the menu.
    @objc private func toggleRestoreOnLaunch() { updateConfig { $0.restoreGrantsOnLaunch = !$0.restoresGrantsOnLaunch } }

    private func updateConfig(_ change: (inout KeyOtterConfig) throws -> Void) {
        do {
            guard try !service.updateConfig(change) else { return }
            showError("磁盘上的授权记录没有更新", "设置已保存，并已应用到内存中的授权，但磁盘记录未能更新/删除。请检查数据目录权限并重试，或执行 keyotter revoke --all。")
        } catch { showError("无法保存设置", error.localizedDescription) }
    }

    @objc private func toggleLoginItem() {
        let item = SMAppService.mainApp
        do {
            if item.status == .enabled { return try item.unregister() }
            if item.status != .requiresApproval { try item.register() }
            // The user turned it off in System Settings before, and only they can turn it on again there.
            if item.status == .requiresApproval { SMAppService.openSystemSettingsLoginItems() }
        } catch {
            showError("无法更改登录时自动启动", "\(error.localizedDescription)\n\n也可以在「系统设置 → 通用 → 登录项」里手动设置。")
        }
    }

    private func showAlert(_ title: String, _ text: String) {
        updateReminder.dismiss()
        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = title
        alert.informativeText = text
        alert.runModal()
    }

    /// Never visible for a menu-bar app, but without it ⌘V does nothing in text fields.
    private static func editMenu() -> NSMenu {
        let edit = NSMenu(title: "编辑")
        edit.addItem(withTitle: "剪切", action: #selector(NSText.cut), keyEquivalent: "x")
        edit.addItem(withTitle: "拷贝", action: #selector(NSText.copy), keyEquivalent: "c")
        edit.addItem(withTitle: "粘贴", action: #selector(NSText.paste), keyEquivalent: "v")
        edit.addItem(withTitle: "全选", action: #selector(NSText.selectAll), keyEquivalent: "a")
        let main = NSMenu()
        main.addItem(withTitle: "KeyOtter", action: nil, keyEquivalent: "").submenu = NSMenu()
        main.addItem(withTitle: "编辑", action: nil, keyEquivalent: "").submenu = edit
        return main
    }
}
