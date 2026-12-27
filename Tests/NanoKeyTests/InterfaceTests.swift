import AppKit
import Carbon.HIToolbox
import SwiftUI
import XCTest
@testable import NanoKeyApp
@testable import NanoKeyCore

/// Lays the interface out without ever showing a window.
@MainActor
final class InterfaceTests: XCTestCase {
    private func request(tier: String, scope: GrantScope?, reason: String?, command: [String], target: String?) -> ApprovalRequest {
        let project = "/Users/demo/projects/webapp"
        let path = "/Users/demo/vaults/webapp/\(tier).yaml"
        let invocation = ["nanokey", "run", "-p", "webapp", "-e", tier, "--"] + command
        return ApprovalRequest(
            operation: .read, vaults: [.init(path: path, keys: ["API_TOKEN", "DB_URL"])], tier: EnvironmentTier(vaultPath: path),
            command: command, resolvedTarget: target,
            chain: [
                processNode(56181, 56180, "/Applications/NanoKey.app/Contents/Helpers/nanokey", invocation, cwd: project),
                processNode(56180, 7294, "/bin/zsh", ["/bin/zsh", "-c", invocation.joined(separator: " ")], cwd: project),
                processNode(7294, 812, "/opt/homebrew/bin/antigravity", ["antigravity"], cwd: project),
                processNode(812, 1, "/Applications/Orca.app/Contents/MacOS/Orca", ["Orca"], cwd: "/"),
                processNode(1, 0, "/sbin/launchd", ["/sbin/launchd"])
            ],
            hints: RequestHints(scope: scope, reason: reason), bindings: [VaultBinding(name: "default", path: "/Users/demo/vaults", key: "default")], home: "/Users/demo"
        )
    }

    private func size(_ view: some View) -> NSSize { NSHostingView(rootView: view).fittingSize }

    func testApprovalWindowIsCompactInEveryState() {
        let pnpm = "/opt/homebrew/Cellar/pnpm/10.0.0/libexec/bin/pnpm.cjs"
        let dev = request(
            tier: "dev", scope: .session, reason: "运行本地集成测试", command: ["/opt/homebrew/bin/pnpm", "test:integration"], target: pnpm
        )
        let prod = request(
            tier: "prod", scope: .host, reason: "发布新版本", command: ["/opt/homebrew/bin/pnpm", "run", "deploy"], target: pnpm
        )
        let collapsed = size(ApprovalView(request: dev) { _ in })
        XCTAssertEqual(collapsed.width, 470)
        XCTAssertLessThan(collapsed.height, 470)
        XCTAssertLessThan(size(ApprovalView(request: prod) { _ in }).height, 490)
        XCTAssertEqual(size(ApprovalView(request: dev, scope: .host) { _ in }), collapsed, "choosing a scope must not move the buttons")
        let expanded = size(ApprovalView(request: dev, showsDetails: true) { _ in })
        XCTAssertGreaterThan(expanded.height, collapsed.height + 150)
        XCTAssertLessThan(expanded.height, collapsed.height + 230)

        // An unusual program opens the details by itself.
        let unusual = request(tier: "dev", scope: nil, reason: nil, command: ["/private/tmp/evil/python3"], target: nil)
        XCTAssertGreaterThan(size(ApprovalView(request: unusual) { _ in }).height, collapsed.height + 100)
    }

    func testVaultAndKeyAreNamedOnTheFirstScreen() {
        let bindings = [
            VaultBinding(name: "default", path: "/Users/demo/vaults", key: "default"),
            VaultBinding(name: "work", path: "/Users/demo/work-secrets", key: "work")
        ]
        let summary = { (path: String, vaultName: String?) in
            let vault = VaultSummary(path: path, keys: ["A"], vaultName: vaultName)
            let request = ApprovalRequest(
                operation: .read, vaults: [vault], tier: EnvironmentTier(vaultPath: path), command: ["/usr/bin/true"],
                chain: [processNode(9, 8, "/x/nanokey"), processNode(8, 1, "/x/claude", ["claude"])], bindings: bindings,
                keyName: "work", recipient: "age1work", home: "/Users/demo"
            )
            return (ApprovalSummary(request).label(for: vault), ApprovalSummary(request))
        }
        let (dev, inside) = summary("/Users/demo/work-secrets/api/dev.yaml", "work")
        XCTAssertEqual(dev, .init(name: "work · api / dev", isExternal: false))
        XCTAssertEqual(inside.keySource, "密钥库 work · 主密钥 work")
        XCTAssertEqual(inside.authenticationReason, "允许 Claude 使用保险库密钥（密钥库 work · 主密钥 work）")
        let (file, outside) = summary("/Users/demo/x/dev.yaml", nil)
        XCTAssertTrue(file.isExternal)
        XCTAssertEqual(outside.keySource, "密钥库 未绑定 · 主密钥 work")
    }

    /// A post-quantum public key has about 2,000 characters, which once pushed the command out of sight.
    func testLongPublicKeysAreShortenedInTheDetails() {
        let classic = "age1" + String(repeating: "q", count: 58)
        let postQuantum = "age1pq1" + String(repeating: "x", count: 1940) + "abcdefghijkl"
        XCTAssertEqual(DisplayText.recipient(classic), classic)
        XCTAssertEqual(DisplayText.recipient(postQuantum), "age1pq1xxxxxxxxxxxxx…abcdefghijkl")
        let height = { (recipient: String) in
            let request = ApprovalRequest(
                operation: .read, vaults: [VaultSummary(path: "/Users/demo/work-secrets/api/dev.yaml", keys: ["A"], vaultName: "work")],
                tier: .dev, command: ["/usr/bin/true"], chain: [processNode(9, 8, "/x/nanokey")], keyName: "work", recipient: recipient, home: "/Users/demo"
            )
            return self.size(ApprovalDetails(request: request).frame(width: 410)).height
        }
        XCTAssertEqual(height(postQuantum), height(classic))
    }

    func testSetupAsksForANameOnlyWhenNeeded() {
        let service = AgentService(
            store: KeyStore(directory: "/nonexistent"), sealer: InMemoryKeySealer(), sops: SopsAdapter(), trust: { _ in false }
        )
        let height = { (isNamed: Bool) in
            self.size(SetupView(
                mode: .generate, isNamed: isNamed, service: service, clipboard: SecureClipboard(pasteboard: .withUniqueName()), close: {}
            )).height
        }
        XCTAssertGreaterThan(height(true), height(false) + 50)
    }

    /// Long and numerous values must not push the buttons off the screen.
    func testHostileRequestKeepsTheWindowSmall() {
        let long = String(repeating: "很长LONG_", count: 60)
        let vaults = (0..<20).map { VaultSummary(path: "/Users/demo/x/\(long)\($0)/dev.yaml", keys: (0..<50).map { "\(long)\($0)" }) }
        let request = ApprovalRequest(
            operation: .read, vaults: vaults, tier: .prod, command: ["/usr/bin/\(long)"] + Array(repeating: long, count: 50),
            chain: [processNode(9, 8, "/x/nanokey", cwd: "/Users/demo/\(long)"), processNode(8, 7, "/x/\(long)")],
            hints: RequestHints(reason: long), home: "/Users/demo"
        )
        let size = self.size(ApprovalView(request: request, showsDetails: false) { _ in })
        XCTAssertEqual(size.width, 470)
        XCTAssertLessThan(size.height, 850)
    }
}

/// Builds the menu and performs its items without a menu bar, a login item, a panel or the user's clipboard.
@MainActor
final class MenuTests: XCTestCase {
    private let menu = NSMenu()
    private let grant = AgentStatus.Grant(
        id: "1", scope: .session, label: "Claude 会话", ownerPID: 7, keyName: "default", vaultName: "default", vaultPath: "/Users/demo/vaults/web/dev.yaml",
        operation: .read, keys: ["A", "B", "C", "D"], secondsLeft: 600
    )

    private func fill(
        _ state: AgentStatus.State = .locked, keys: [String] = ["default"], grants: [AgentStatus.Grant] = [], config: NanoKeyConfig = NanoKeyConfig(),
        hotKey: HotKeyManager.State = .active, startsAtLogin: Bool = false, delegate: AppDelegate? = nil
    ) {
        let status = AgentStatus(state: state, keys: state == .uninitialized ? [] : keys.map {
            .init(name: $0, recipient: $0 == "default" ? "age1demo" : "age1\($0)", isUnlocked: false)
        }, grants: grants)
        (delegate ?? AppDelegate()).fill(
            menu, for: status, config: config, hotKey: hotKey, startsAtLogin: startsAtLogin, version: "NanoKey v9.9.9"
        )
    }

    private func titles(_ menu: NSMenu) -> [String] { menu.items.filter { !$0.isSeparatorItem }.map(\.title) }

    private func item(_ title: String, in menu: NSMenu? = nil) throws -> NSMenuItem {
        try XCTUnwrap((menu ?? self.menu).items.first { $0.title.hasPrefix(title) }, title)
    }

    private func submenu(_ title: String) throws -> NSMenu { try XCTUnwrap(item(title).submenu) }

    private func checked(_ menu: NSMenu) -> [String] { menu.items.filter { $0.state == .on }.map(\.title) }

    private let preferences = [
        "默认密钥库：未设置", "默认预选时长", "默认预选范围", "启用全局快捷键（⌥⌘K）", "登录时自动启动", "查看调用日志…", "NanoKey v9.9.9", "退出 NanoKey"
    ]

    func testStructureInEveryState() throws {
        fill(.uninitialized)
        XCTAssertEqual(titles(menu), ["NanoKey：未初始化", "初始化新密钥…", "导入恢复码…"] + preferences)
        fill(.locked)
        XCTAssertEqual(titles(menu), ["受保护中 · 无活动免弹授权", "快速填密…", "复制公钥（age1…）", "新建其他主密钥…", "导入其他恢复码…"] + preferences)

        var config = NanoKeyConfig()
        config.defaultVaultDir = "/Users/demo/vaults"
        fill(.unlocked, grants: [grant], config: config)
        XCTAssertEqual(Array(titles(menu).prefix(8)), [
            "免弹授权中（1 条）", "快速填密…", "Claude 会话 · web / dev [A, B, C +1] · 剩 10 分钟", "收回全部免弹授权（清内存）",
            "复制公钥（age1…）", "新建其他主密钥…", "导入其他恢复码…", "默认密钥库：\(DisplayText.path("/Users/demo/vaults"))"
        ])
        XCTAssertEqual(try item("收回").keyEquivalent, "l")
        XCTAssertEqual(try item("退出").keyEquivalent, "q")
        XCTAssertFalse(try item("NanoKey v").isEnabled)
        for (previous, next) in zip(menu.items, menu.items.dropFirst()) {
            XCTAssertFalse(previous.isSeparatorItem && next.isSeparatorItem, "no doubled separators")
        }
    }

    func testEveryKeyAndDirectoryHasAnItem() throws {
        var config = NanoKeyConfig()
        config.defaultVaultDir = "/Users/demo/vaults"
        try config.bind(VaultBinding(name: "work", path: "/Users/demo/work-secrets", key: "work"))
        fill(keys: ["default", "work"], config: config)
        XCTAssertEqual(try item("复制公钥：work").representedObject as? String, "age1work")
        XCTAssertEqual(try item("复制公钥：default").representedObject as? String, "age1demo")
        let others = try submenu("其他密钥库")
        XCTAssertEqual(others.items.map { $0.representedObject as? String }, ["/Users/demo/work-secrets"])
        XCTAssertTrue(others.items[0].title.hasPrefix("在访达中打开 work："))
    }

    func testVaultDirectoryItems() throws {
        fill()
        var vaults = try submenu("默认密钥库")
        XCTAssertEqual(titles(vaults), ["选择默认密钥库目录…", "在访达中打开", "清除默认目录"])
        XCTAssertFalse(vaults.autoenablesItems, "AppKit would enable every item again")
        XCTAssertEqual(vaults.items.map(\.isEnabled), [true, false, false])
        var config = NanoKeyConfig()
        config.defaultVaultDir = "/Users/demo/vaults"
        fill(config: config)
        vaults = try submenu("默认密钥库")
        XCTAssertEqual(vaults.items.map(\.isEnabled), [true, true, true])
    }

    func testCheckmarks() throws {
        fill()
        XCTAssertEqual(titles(try submenu("默认预选时长")), ["30 分钟", "2 小时（默认）", "8 小时", "24 小时", "7 天", "资产类密钥和写入最长 2 小时"])
        XCTAssertFalse(try item("资产类", in: submenu("默认预选时长")).isEnabled)
        XCTAssertEqual(checked(try submenu("默认预选时长")), ["2 小时（默认）"])
        XCTAssertEqual(titles(try submenu("默认预选范围")), ["仅本次", "当前会话（默认）", "资产类密钥始终预选仅本次"])
        XCTAssertEqual(checked(try submenu("默认预选范围")), ["当前会话（默认）"])
        XCTAssertFalse(try item("资产类", in: submenu("默认预选范围")).isEnabled)
        XCTAssertEqual(try item("登录时自动启动").state, .off)

        var config = NanoKeyConfig()
        (config.grantDurationSeconds, config.defaultScope) = (28800, .once)
        fill(config: config, startsAtLogin: true)
        XCTAssertEqual(checked(try submenu("默认预选时长")), ["8 小时"])
        XCTAssertEqual(checked(try submenu("默认预选范围")), ["仅本次"])
        XCTAssertEqual(try item("登录时自动启动").state, .on)
    }

    func testQuickFillItemShowsTheStateOfTheHotKey() throws {
        fill()
        XCTAssertEqual(try item("快速填密…").keyEquivalent, "k")
        XCTAssertEqual(try item("快速填密…").keyEquivalentModifierMask, [.option, .command])
        XCTAssertEqual(try item("启用全局快捷键").state, .on)

        fill(hotKey: .conflict)
        XCTAssertEqual(try item("快速填密…").title, "快速填密…（快捷键被占用）")
        XCTAssertEqual(try item("快速填密…").keyEquivalent, "")
        XCTAssertTrue(try item("快速填密…").isEnabled, "the menu still opens the panel")

        var config = NanoKeyConfig()
        config.quickFillHotKeyEnabled = false
        fill(config: config, hotKey: .off)
        XCTAssertEqual(try item("快速填密…").title, "快速填密…")
        XCTAssertEqual(try item("快速填密…").keyEquivalent, "")
        XCTAssertEqual(try item("启用全局快捷键").state, .off)
    }

    func testItemsDoWhatTheySay() throws {
        var template = Array("/private/tmp/nk-XXXXXX".utf8CString)
        let directory = String(cString: try XCTUnwrap(mkdtemp(&template)))
        defer { try? FileManager.default.removeItem(atPath: directory) }
        let store = KeyStore(directory: directory)
        try store.updateConfig { $0.defaultVaultDir = directory }
        let service = AgentService(store: store, sealer: InMemoryKeySealer(), sops: SopsAdapter(), trust: { _ in false })
        let pasteboard = NSPasteboard.withUniqueName()
        defer { pasteboard.releaseGlobally() }
        let hotKey = HotKeyManager(keyCode: kVK_F19, modifiers: controlKey | optionKey | shiftKey | cmdKey)
        defer { hotKey.setEnabled(false) }
        let delegate = AppDelegate(service: service, pasteboard: pasteboard, hotKey: hotKey)
        let perform = { (item: NSMenuItem) in
            _ = (item.target as? NSObject)?.perform(try XCTUnwrap(item.action), with: item)
            self.fill(config: service.config, delegate: delegate)
        }
        fill(config: service.config, delegate: delegate)

        try perform(item("复制公钥"))
        XCTAssertEqual(pasteboard.string(forType: .string), "age1demo")

        try perform(item("30 分钟", in: submenu("默认预选时长")))
        XCTAssertEqual(try store.loadConfig().grantDuration, .halfHour)
        XCTAssertEqual(checked(try submenu("默认预选时长")), ["30 分钟"])
        try perform(item("仅本次", in: submenu("默认预选范围")))
        XCTAssertEqual(try store.loadConfig().preselectedScope, .once)
        XCTAssertEqual(try store.loadConfig().defaultVaultDir, directory, "other preferences stay")
        try perform(item("启用全局快捷键"))
        XCTAssertFalse(try store.loadConfig().usesQuickFillHotKey)
        XCTAssertEqual(hotKey.state, .off)
        try perform(item("启用全局快捷键"))
        XCTAssertTrue(try store.loadConfig().usesQuickFillHotKey)
        XCTAssertNotEqual(hotKey.state, .off, "takes effect without a restart")
        try perform(item("清除", in: submenu("默认密钥库")))
        XCTAssertNil(try store.loadConfig().defaultVaultDir)
        XCTAssertEqual(try store.loadConfig().grantDuration, .halfHour)
    }

    func testVersionTitle() {
        XCTAssertEqual(AppDelegate.versionTitle(["CFBundleShortVersionString": "0.3.0"]), "NanoKey v0.3.0")
        XCTAssertEqual(
            AppDelegate.versionTitle(["CFBundleShortVersionString": "0.3.0", "NanoKeyDisplayVersion": "0.3.0-beta.1"]),
            "NanoKey v0.3.0-beta.1"
        )
        for info in [nil, [:]] as [[String: Any]?] { XCTAssertEqual(AppDelegate.versionTitle(info), "NanoKey 开发版") }
    }
}
