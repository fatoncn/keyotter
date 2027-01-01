import AppKit
import Carbon.HIToolbox
import SwiftUI
import XCTest
@testable import KeyOtterApp
@testable import KeyOtterCore

/// Lays the interface out without ever showing a window.
@MainActor
final class InterfaceTests: XCTestCase {
    private func request(tier: String, scope: GrantScope?, reason: String?, command: [String], target: String?) -> ApprovalRequest {
        let project = "/Users/demo/projects/webapp"
        let path = "/Users/demo/vaults/webapp/\(tier).yaml"
        let invocation = ["keyotter", "run", "-p", "webapp", "-e", tier, "--"] + command
        return ApprovalRequest(
            operation: .read, vaults: [.init(path: path, keys: ["API_TOKEN", "DB_URL"])], tier: EnvironmentTier(vaultPath: path),
            command: command, resolvedTarget: target,
            chain: [
                processNode(56181, 56180, "/Applications/KeyOtter.app/Contents/Helpers/keyotter", invocation, cwd: project),
                processNode(56180, 7294, "/bin/zsh", ["/bin/zsh", "-c", invocation.joined(separator: " ")], cwd: project),
                processNode(7294, 812, "/opt/homebrew/bin/antigravity", ["antigravity"], cwd: project),
                processNode(812, 1, "/Applications/Orca.app/Contents/MacOS/Orca", ["Orca"], cwd: "/"),
                processNode(1, 0, "/sbin/launchd", ["/sbin/launchd"])
            ],
            hints: RequestHints(scope: scope, reason: reason), bindings: [VaultBinding("default", "/Users/demo/vaults")], keyName: "default", home: "/Users/demo"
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
        XCTAssertEqual(collapsed.width, 520)
        XCTAssertLessThan(collapsed.height, 550)
        XCTAssertLessThan(size(ApprovalView(request: prod) { _ in }).height, 570)
        XCTAssertEqual(dev.durationOptions, [.halfHour, .oneDay, .sevenDays, .ninetyDays])
        for limit in GrantLimit.allCases {
            let limited = ApprovalRequest(
                operation: .read, vaults: dev.vaults, tier: dev.tier, command: dev.command, resolvedTarget: dev.resolvedTarget,
                chain: dev.chain, hints: dev.hints, bindings: dev.bindings, keyName: dev.keyName, grantLimit: limit, home: dev.home
            )
            XCTAssertEqual(limited.durationOptions, [.halfHour, .oneDay, .sevenDays, limit.duration])
            XCTAssertEqual(size(ApprovalView(request: limited) { _ in }), collapsed, "single-row 4-tier height stays compact for \(limit.rawValue)")
        }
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
                chain: [processNode(9, 8, "/x/keyotter"), processNode(8, 1, "/x/claude", ["claude"])], bindings: bindings,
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
                tier: .dev, command: ["/usr/bin/true"], chain: [processNode(9, 8, "/x/keyotter")], keyName: "work", recipient: recipient, home: "/Users/demo"
            )
            return self.size(ApprovalDetails(request: request).frame(width: 410)).height
        }
        XCTAssertEqual(height(postQuantum), height(classic))
    }

    /// Long and numerous values must not push the buttons off the screen.
    func testHostileRequestKeepsTheWindowSmall() {
        let long = String(repeating: "很长LONG_", count: 60)
        let vaults = (0..<20).map { VaultSummary(path: "/Users/demo/x/\(long)\($0)/dev.yaml", keys: (0..<50).map { "\(long)\($0)" }) }
        let request = ApprovalRequest(
            operation: .read, vaults: vaults, tier: .prod, command: ["/usr/bin/\(long)"] + Array(repeating: long, count: 50),
            chain: [processNode(9, 8, "/x/keyotter", cwd: "/Users/demo/\(long)"), processNode(8, 7, "/x/\(long)")],
            hints: RequestHints(reason: long), keyName: "default", home: "/Users/demo"
        )
        let size = self.size(ApprovalView(request: request, showsDetails: false) { _ in })
        XCTAssertEqual(size.width, 520)
        XCTAssertLessThan(size.height, 850)
    }
}

/// Builds the menu and performs its items without a menu bar, a login item, a panel or the user's clipboard.
@MainActor
final class MenuTests: XCTestCase {
    private let menu = NSMenu()
    private func fill(
        _ state: AgentStatus.State = .locked, keys: [String] = ["default"], grants: [AgentStatus.Grant] = [], config: KeyOtterConfig = KeyOtterConfig(),
        hotKey: HotKeyManager.State = .active, startsAtLogin: Bool = false, delegate: AppDelegate? = nil,
        syncs: [VaultSyncStatus] = []
    ) {
        let status = AgentStatus(state: state, keys: state == .uninitialized ? [] : keys.map {
            .init(name: $0, recipient: $0 == "default" ? "age1demo" : "age1\($0)", isUnlocked: false)
        }, grants: grants, syncs: syncs)
        (delegate ?? AppDelegate()).fill(
            menu, for: status, config: config, hotKey: hotKey, startsAtLogin: startsAtLogin, version: "KeyOtter v9.9.9"
        )
    }

    private func titles(_ menu: NSMenu) -> [String] { menu.items.filter { !$0.isSeparatorItem }.map(\.title) }

    private func item(_ title: String, in menu: NSMenu? = nil) throws -> NSMenuItem {
        try XCTUnwrap((menu ?? self.menu).items.first { $0.title.hasPrefix(title) }, title)
    }

    private func submenu(_ title: String, in menu: NSMenu? = nil) throws -> NSMenu { try XCTUnwrap(item(title, in: menu).submenu) }
    private func preferences() throws -> NSMenu { try submenu("偏好设置") }
    private func vaults() throws -> NSMenu { try submenu("密钥库") }

    private func checked(_ menu: NSMenu) -> [String] { menu.items.filter { $0.state == .on }.map(\.title) }

    private func assertIsTidy(_ menu: NSMenu, line: UInt = #line) {
        XCTAssertFalse(menu.items.first?.isSeparatorItem ?? true, line: line)
        XCTAssertFalse(menu.items.last?.isSeparatorItem ?? true, line: line)
        for (previous, next) in zip(menu.items, menu.items.dropFirst()) {
            XCTAssertFalse(previous.isSeparatorItem && next.isSeparatorItem, "no doubled separators", line: line)
        }
        for case let submenu? in menu.items.map(\.submenu) {
            XCTAssertFalse(submenu.autoenablesItems, "AppKit would enable every item again", line: line)
            assertIsTidy(submenu, line: line)
        }
    }

    private func grants(_ count: Int, label: (Int) -> String = { _ in "整个 Orca" }) -> [AgentStatus.Grant] {
        (0..<count).map {
            .init(
                id: "\($0)", scope: .host, label: label($0), ownerPID: 7, keyName: "default", vaultName: "default",
                vaultPath: "/Users/demo/vaults/app\($0)/staging.yaml", operation: .read, keys: ["A", "B", "C"], secondsLeft: 604799
            )
        }
    }

    private func ids(_ menu: NSMenu) -> [String] { menu.items.compactMap { $0.representedObject as? String } }

    private let demoConfig = {
        var config = KeyOtterConfig()
        try! config.bind(VaultBinding("default", "/Users/demo/vaults"))
        return config
    }()
    private let setup = ["新建密钥库…", "接入已有密钥库…"]
    private let bottom = ["密钥库", "偏好设置", "其他", "KeyOtter v9.9.9", "检查更新…", "退出 KeyOtter"]

    func testStructureInEveryState() throws {
        fill(.uninitialized)
        XCTAssertEqual(titles(menu), ["KeyOtter：未初始化"] + setup + bottom.dropFirst())
        XCTAssertEqual(try setup.map { try XCTUnwrap(item($0).action) }, ["showCreateVault", "showAttachVault"].map(NSSelectorFromString))
        assertIsTidy(menu)
        // `config` variables can be filled without a master key.
        fill(.uninitialized, config: demoConfig)
        XCTAssertEqual(titles(menu), ["KeyOtter：未初始化", "快速填密…", "云同步：检查中…"] + bottom)
        XCTAssertEqual(titles(try vaults()), ["复制公钥：default（未导入主密钥）", "默认密钥库：default", "在访达中打开 default：/Users/demo/vaults"] + setup)
        XCTAssertFalse(try item("复制公钥", in: vaults()).isEnabled)
        assertIsTidy(menu)

        fill(.locked)
        XCTAssertEqual(titles(menu), ["受保护中 · 无活动免弹授权", "快速填密…"] + bottom)
        XCTAssertEqual(menu.items.map(\.isSeparatorItem), [false, true, false, true, false, false, false, true, false, false, false])
        XCTAssertEqual(try item("退出").keyEquivalent, "q")
        XCTAssertEqual(titles(try submenu("其他")), ["查看调用日志…"])
        XCTAssertEqual(try item("查看调用日志…", in: submenu("其他")).action, NSSelectorFromString("showAuditLog"))
        XCTAssertFalse(try item("KeyOtter v").isEnabled)
        XCTAssertTrue(try item("检查更新…").isEnabled)
        assertIsTidy(menu)
    }

    func testUpToSixGrantsAreListedBelowWhoIsCovered() throws {
        for count in 1...6 {
            fill(.unlocked, grants: grants(count), config: demoConfig)
            let rows = (0..<count).map { "app\($0)/staging · （3 项） · 剩 6 天" }
            let head = ["免弹授权中（\(count) 条）", "快速填密…", "整个 Orca（\(count) 条）"]
            XCTAssertEqual(titles(menu), head + rows + ["授权管理与收回", "云同步：检查中…"] + bottom)
            XCTAssertFalse(try item("整个 Orca").isEnabled)
            XCTAssertEqual(ids(menu), (0..<count).map { "\($0)" })
            let management = try submenu("授权管理与收回")
            XCTAssertEqual(titles(management), ["收回全部免弹授权（含已保存）"])
            XCTAssertEqual(try item("收回全部", in: management).keyEquivalent, "l")
            XCTAssertEqual(try item("收回全部", in: management).keyEquivalentModifierMask, .command)
            assertIsTidy(menu)
        }
        fill(.unlocked, grants: grants(4) { $0 % 2 == 0 ? "项目 web（Orca）" : "整个 Orca" }, config: demoConfig)
        let rows = ["整个 Orca（2 条）", "app1/staging", "app3/staging", "项目 web（Orca）（2 条）", "app0/staging", "app2/staging"]
        XCTAssertEqual(titles(menu).dropFirst(2).prefix(6).map { $0.components(separatedBy: " · ")[0] }, rows)
        fill(.unlocked, config: demoConfig)
        XCTAssertFalse(titles(menu).contains { $0.contains("授权管理") || $0.contains("整个 Orca") })
        assertIsTidy(menu)
    }

    func testMoreGrantsAreOneLevelDown() throws {
        for (count, groupCount) in [(7, 1), (17, 3), (12, 6), (7, 7), (20, 9)] {
            fill(.unlocked, grants: grants(count) { "任务 com.example.job\($0 % groupCount)" }, config: demoConfig)
            let expected = (0..<groupCount).map { group in (0..<count).filter { $0 % groupCount == group }.map { "\($0)" } }
            let groupTitles = expected.enumerated().map { "任务 com.example.job\($0.offset)（\($0.element.count) 条）" }
            let shown = groupCount > 6 ? 5 : groupCount
            let overflow = groupCount > 6 ? ["更多授权分组（另 \(groupCount - 5) 组）"] : []
            let head = ["免弹授权中（\(count) 条）", "快速填密…"]
            XCTAssertEqual(titles(menu), head + groupTitles.prefix(shown) + overflow + ["授权管理与收回", "云同步：检查中…"] + bottom)
            XCTAssertEqual(ids(menu), [], "no grant on the first level")
            let more = try overflow.first.map { try submenu($0) }
            if let more { XCTAssertEqual(titles(more), Array(groupTitles.dropFirst(5))) }
            for (index, title) in groupTitles.enumerated() {
                let group = try submenu(title, in: index < shown ? menu : more)
                XCTAssertEqual(Set(ids(group)), Set(expected[index]))
                XCTAssertTrue(group.items.allSatisfy { $0.submenu != nil })
            }
            assertIsTidy(menu)
        }
    }

    func testTheSubmenuOfAGrantShowsEverything() throws {
        let keys = ["API_TOKEN", "DB_URL", "E2E_SECRET", "MAIL_PASSWORD", "WEBHOOK_URL"]
        let names = ["API_TOKEN": "接口令牌", "DB_URL": "测试库连接串", "MAIL_PASSWORD": "邮箱授权码", "WEBHOOK_URL": "告警\u{202E}地址"]
        for isDormant in [false, true] {
            let grant = AgentStatus.Grant(
                id: "g", scope: .host, label: "整个 IDE", ownerPID: 0, keyName: "default", vaultName: "default",
                vaultPath: "/Users/demo/vaults/web/staging.yaml", operation: .read, keys: keys, secondsLeft: 87 * 86400 + 17 * 3600, hasMixedExpiries: true,
                isDormant: isDormant ? true : nil, programIdentifier: "com.example.ide", keyNames: names
            )
            fill(.locked, grants: [grant], config: demoConfig)
            let row = try item("web/staging · 接口令牌 [API_TOKEN] 等 5 项")
            XCTAssertEqual(row.action, #selector(NSMenu.submenuAction), "AppKit's own for a row that only opens its submenu")
            XCTAssertTrue(row.isEnabled)
            let details = try XCTUnwrap(row.submenu)
            let owner = isDormant ? "重启前批准，可从菜单或首次读取时用 Touch ID 恢复" : "按应用签名匹配"
            let facts = [
                "范围：整个 IDE · 程序标识 com.example.ide", "文件：/Users/demo/vaults/web/staging.yaml",
                "有效期：最长剩 87 天 17 小时" + (isDormant ? "（待恢复）" : ""), "策略：普通，锁屏后仍有效 · " + owner
            ]
            let listed = ["接口令牌（API_TOKEN）", "测试库连接串（DB_URL）", "E2E_SECRET", "邮箱授权码（MAIL_PASSWORD）", "告警\\u{202e}地址（WEBHOOK_URL）"]
            XCTAssertEqual(titles(details), facts + ["已授权密钥（5 项）"] + listed + ["收回此条授权"])
            XCTAssertEqual(details.items.filter(\.isEnabled).filter { !$0.isSeparatorItem }.map(\.title), ["收回此条授权"])
            XCTAssertEqual(details.items.indices.filter { details.items[$0].isSeparatorItem }, [4, 11])
            let revoke = try item("收回此条授权", in: details)
            XCTAssertEqual(revoke.action, NSSelectorFromString("revokeGrant:"))
            XCTAssertEqual(revoke.representedObject as? String, "g")
            let lines = [
                "整个 IDE", "程序标识 com.example.ide", "/Users/demo/vaults/web/staging.yaml", "最长剩 87 天 17 小时", "危险等级 普通，锁屏后仍有效",
                "主密钥 default", owner, "• 接口令牌 (API_TOKEN)", "• 测试库连接串 (DB_URL)", "• E2E_SECRET", "• 邮箱授权码 (MAIL_PASSWORD)",
                "• 告警\\u{202e}地址 (WEBHOOK_URL)"
            ]
            XCTAssertEqual(row.toolTip?.components(separatedBy: "\n"), lines)
            assertIsTidy(menu)
        }
    }

    /// Only some of the variables of a saved grant may be back in memory, and the two parts may even have different labels.
    func testBothPartsOfAGrantSayWhatIsRevokedWithThem() throws {
        let build = { (id: String, label: String, keys: [String], names: [String: String], isDormant: Bool) in
            AgentStatus.Grant(
                id: id, scope: .host, label: label, ownerPID: 0, keyName: "default", vaultName: "default", vaultPath: "/Users/demo/vaults/web/\(id).yaml",
                operation: .read, keys: keys, secondsLeft: 604799, isDormant: isDormant ? true : nil, keyNames: names
            )
        }
        let active = build("both", "整个 IDE", ["THREE"], ["THREE": "三号"], false)
        let dormant = build("both", "整个 com.example.ide", ["ONE", "TWO"], ["ONE": "一号"], true)
        let single = build("single", "整个 IDE", ["FOUR"], [:], false)
        let notes = ["将一并收回待恢复的 2 项：一号（ONE）、TWO", "将一并收回已生效的 1 项：三号（THREE）"]
        for extra in [0, 6] {
            let more = (0..<extra).map { build("extra\($0)", "整个 IDE", ["A"], [:], false) }
            fill(.locked, grants: [active, dormant, single] + more, config: demoConfig)
            let rows = (menu.items + menu.items.flatMap { $0.submenu?.items ?? [] }).filter { $0.submenu != nil && $0.representedObject is String }
            XCTAssertEqual(rows.count, 3 + extra)
            for row in rows {
                let isDormant = row.title.contains("待恢复")
                let expected = row.representedObject as? String == "both" ? [notes[isDormant ? 1 : 0]] : []
                let details = try XCTUnwrap(row.submenu)
                XCTAssertEqual(titles(details).filter { $0.contains("一并收回") }, expected)
                XCTAssertEqual(Array(titles(details).suffix(expected.count + 1)), expected + ["收回此条授权"])
                if let note = expected.first { XCTAssertFalse(try item(note, in: details).isEnabled) }
                XCTAssertEqual(row.toolTip?.components(separatedBy: "\n").filter { $0.contains("一并收回") }, expected)
            }
            assertIsTidy(menu)
        }
    }

    func testSavedGrantsCanBeRestoredFromTheMenu() throws {
        for count in [1, 3, 8] {
            var grants = grants(count)
            fill(.locked, grants: grants, config: demoConfig)
            XCTAssertFalse(titles(try submenu("授权管理与收回")).contains("立即恢复已保存授权"), "all of them are in memory")
            grants[0] = .init(
                id: "0", scope: .host, label: "整个 Orca", ownerPID: 0, keyName: "default", vaultName: "default",
                vaultPath: "/Users/demo/vaults/app0/staging.yaml", operation: .read, keys: ["A"], secondsLeft: 604799, isDormant: true
            )
            fill(.locked, grants: grants, config: demoConfig)
            XCTAssertEqual(titles(try submenu("授权管理与收回")), ["立即恢复已保存授权", "收回全部免弹授权（含已保存）"])
            XCTAssertFalse(titles(menu).contains("立即恢复已保存授权"))
            let rows = count > 6 ? try submenu("整个 Orca（8 条）") : menu
            let row = try item("app0/staging · [A] · 待恢复", in: rows)
            XCTAssertEqual(row.representedObject as? String, ids(rows).last, "after the active ones")
            XCTAssertTrue(row.toolTip?.contains("\n重启前批准，可从菜单或首次读取时用 Touch ID 恢复\n") == true)
            assertIsTidy(menu)
        }
    }

    func testCommandLReachesTheSubmenu() throws {
        _ = NSApplication.shared  // dispatches key equivalents
        let directory = try makeTestDirectory()
        defer { try? FileManager.default.removeItem(atPath: directory) }
        let service = AgentService(
            store: KeyStore(directory: directory), sealer: InMemoryKeySealer(), sops: SopsAdapter(), trust: { _ in false }
        )
        let pasteboard = NSPasteboard.withUniqueName()
        defer { pasteboard.releaseGlobally() }
        let delegate = AppDelegate(service: service, pasteboard: pasteboard)
        // Built here and handed to the menu directly: nothing is typed.
        let commandL = try XCTUnwrap(NSEvent.keyEvent(
            with: .keyDown, location: .zero, modifierFlags: .command, timestamp: 0, windowNumber: 0, context: nil,
            characters: "l", charactersIgnoringModifiers: "l", isARepeat: false, keyCode: 37
        ))
        for count in [1, 2, 6, 7] {
            fill(.unlocked, grants: grants(count), config: demoConfig, delegate: delegate)
            let generation = service.currentLockGeneration
            XCTAssertTrue(menu.performKeyEquivalent(with: commandL), "\(count)")
            XCTAssertEqual(service.currentLockGeneration, generation + 1, "\(count)")
        }
    }

    /// The longest item sets the width of a menu, so nothing a caller chooses may stretch it.
    func testLongNamesDoNotStretchTheMenu() throws {
        let long = String(repeating: "很长LONG_", count: 40)
        let grants = (0..<4).map {
            AgentStatus.Grant(
                id: "\($0)", scope: .project, label: "项目 \(long)（Orca）", ownerPID: 7, keyName: "default", vaultName: nil,
                vaultPath: "/Users/demo/\(long)/\(long)/dev\($0).yaml", operation: .write, keys: $0 == 0 ? [long] : (0..<30).map { "\(long)\($0)" },
                secondsLeft: 7199, hasMixedExpiries: $0 > 0, risk: .asset
            )
        }
        fill(.unlocked, grants: grants, config: demoConfig)
        let rows = menu.items.filter { $0.representedObject is String }
        XCTAssertEqual(rows.count, 4)
        for row in rows {
            XCTAssertLessThanOrEqual(row.title.count, 72, row.title)
            let grant = try XCTUnwrap(grants.first { $0.id == row.representedObject as? String })
            for detail in [grant.label, grant.vaultPath, grant.keys.map { "• " + $0 }.joined(separator: "\n"), "资产类，锁屏即失效", "主密钥 default", "PID 7"] {
                XCTAssertTrue(row.toolTip?.contains(detail) == true, "the tool tip has everything")
            }
        }
        for title in titles(menu) { XCTAssertLessThanOrEqual(title.count, 72, title) }
        fill(.unlocked, grants: grants + grants, config: demoConfig)
        for title in titles(menu) { XCTAssertLessThanOrEqual(title.count, 72, title) }
    }

    func testTheToolTipKeepsTheIdentifierBehindAnApplicationName() throws {
        let toolTip = { [self] (label: String, identifier: String?) in
            var grant = AgentStatus.Grant(
                id: "1", scope: .host, label: label, ownerPID: 0, keyName: "default", vaultName: "default", vaultPath: "/Users/demo/vaults/web/dev.yaml",
                operation: .read, keys: ["A"], secondsLeft: 7199, isDormant: true
            )
            grant.programIdentifier = identifier
            fill(.locked, grants: [grant], config: demoConfig)
            return try XCTUnwrap(menu.items.first { $0.representedObject as? String == "1" }?.toolTip).components(separatedBy: "\n")
        }
        for label in ["整个 IDE", "项目 web（IDE）", "项目 com.example.ide（IDE）"] {
            XCTAssertEqual(try toolTip(label, "com.example.ide")[0...1], [label, "程序标识 com.example.ide"])
        }
        for (label, identifier) in [("整个 com.example.ide", "com.example.ide"), ("项目 web（com.example.ide）", "com.example.ide"), ("整个 构建 0123abcd", nil)] {
            XCTAssertEqual(try toolTip(label, identifier)[0...1], [label, "/Users/demo/vaults/web/dev.yaml"], "said once")
        }
    }

    func testKeysAndVaults() throws {
        fill(config: demoConfig)
        XCTAssertEqual(titles(try vaults()), [
            "复制公钥：default（age1…）", "默认密钥库：default", "在访达中打开 default：/Users/demo/vaults"
        ] + setup)

        var config = demoConfig
        try config.bind(VaultBinding(name: "work", path: "/Users/demo/work-secrets", key: "work"))
        fill(keys: ["default", "work"], config: config)
        XCTAssertEqual(titles(try vaults()), [
            "复制公钥：default（age1…）", "复制公钥：work（age1…）", "默认密钥库：default", "在访达中打开 default：/Users/demo/vaults", "在访达中打开 work：/Users/demo/work-secrets"
        ] + setup)
        XCTAssertEqual(try vaults().items.compactMap { $0.representedObject as? String }, ["age1demo", "age1work", "/Users/demo/vaults", "/Users/demo/work-secrets"])
        XCTAssertEqual(try item("在访达中打开 work", in: vaults()).toolTip, "主密钥 work")
        assertIsTidy(menu)

        var choices = try submenu("默认密钥库", in: vaults())
        let note = "不写 -v 时，读取和运行用它；多个密钥库时写入仍要指明"
        XCTAssertEqual(titles(choices), ["default：/Users/demo/vaults", "work：/Users/demo/work-secrets", note])
        XCTAssertEqual(checked(choices), ["default：/Users/demo/vaults"])
        XCTAssertFalse(try item(note, in: choices).isEnabled)
        config.defaultVault = "work"
        fill(keys: ["default", "work"], config: config)
        choices = try submenu("默认密钥库：work", in: vaults())
        XCTAssertEqual(checked(choices), ["work：/Users/demo/work-secrets"])

        fill()
        XCTAssertEqual(titles(try vaults()), ["未绑定主密钥 default（复制公钥）"] + setup)
        XCTAssertEqual(try item("未绑定", in: vaults()).representedObject as? String, "age1demo")
        XCTAssertTrue(try XCTUnwrap(item("未绑定", in: vaults()).toolTip).contains("keyotter config --bind-vault default --vault-dir <目录>"))
        assertIsTidy(menu)
    }

    /// The names of a vault and its key can differ, and either can be there without the other.
    func testPublicKeysFollowTheBindingAndNotTheName() throws {
        var config = demoConfig
        try config.bind(VaultBinding(name: "team", path: "/Users/demo/team", key: "work"))
        try config.bind(VaultBinding(name: "gone", path: "/Users/demo/gone", key: "lost"))
        fill(keys: ["work", "team", "gone"], config: config)
        let rows = try vaults().items.prefix { !$0.isSeparatorItem }
        XCTAssertEqual(rows.map(\.title), [
            "复制公钥：default（未导入主密钥）", "复制公钥：team（age1…）", "复制公钥：gone（未导入主密钥）", "未绑定主密钥 team（复制公钥）", "未绑定主密钥 gone（复制公钥）"
        ])
        XCTAssertEqual(rows.map { $0.representedObject as? String }, [nil, "age1work", nil, "age1team", "age1gone"])
        XCTAssertEqual(rows.map(\.isEnabled), [false, true, false, true, true])
        XCTAssertEqual(rows[1].toolTip, "主密钥 work")
        assertIsTidy(menu)
    }

    func testCloudSync() throws {
        let everyState: [(sync: VaultSyncStatus, note: String, retry: String?)] = [
            (.init(vaultName: "a", place: .unknown), "检查中…", nil),
            (.init(vaultName: "b", place: .notGit), "仅本地（未初始化 Git）", nil),
            (.init(vaultName: "c", place: .noRemote), "仅本地（未绑定远端仓库）", nil),
            (.init(vaultName: "d", unpushed: 1, isPushing: true), "正在推送…", nil),
            (.init(vaultName: "e", unpushed: 2, failure: "推送失败：无法连接远端"), "推送失败：无法连接远端（2 个提交待推送）", "重试同步 e"),
            (.init(vaultName: "f", isPushing: true, failure: "提交失败：x"), "提交失败：x，正在推送…", "重试同步 f"),
            (.init(vaultName: "g", unpushed: 3), "有 3 个提交待推送", "立即推送 g"),
            (.init(vaultName: "h"), "已与远端同步", nil),
            (.init(vaultName: "i", unpushed: 4, deletions: "删 1 个文件 / 2 个键"), "待确认推送：删 1 个文件 / 2 个键，已暂停自动推送（4 个提交待推送）", "立即推送 i…")
        ]
        fill(config: demoConfig, syncs: everyState.map(\.sync))
        var menu = try submenu("云同步")
        XCTAssertEqual(titles(menu), everyState.flatMap { ["\($0.sync.vaultName)：\($0.note)", $0.retry].compactMap { $0 } } + ["刷新同步状态"])
        for item in menu.items where item.title.contains("：") { XCTAssertFalse(item.isEnabled, item.title) }
        let retries = menu.items.filter { $0.representedObject != nil }
        XCTAssertEqual(retries.map(\.isEnabled), [true, false, true, true])
        XCTAssertEqual(retries.map { $0.representedObject as? String }, ["e", "f", "g", "i"])
        XCTAssertTrue(try item("刷新同步状态", in: menu).isEnabled)
        assertIsTidy(self.menu)
        let order = titles(self.menu)
        XCTAssertEqual(order.firstIndex { $0.hasPrefix("云同步") }.map { order[$0 + 1] }, "密钥库")
        XCTAssertFalse(titles(try vaults()).contains { $0.contains("同步") || $0.contains("推送") }, "only in one place")

        let title = { [self] (names: String) throws -> String in
            fill(config: demoConfig, syncs: everyState.map(\.sync).filter { names.contains($0.vaultName) })
            return try item("云同步").title
        }
        for (names, headline) in [
            ("abcdegh", "e 同步失败"), ("defgh", "2 个库同步失败"), ("abcdgh", "正在推送…"), ("abcgh", "g 待推送（3）"), ("abcghi", "i 待确认推送（含删除，待推 4）"), ("di", "正在推送…"), ("ei", "e 同步失败"),
            ("abch", "检查中…"), ("bc", "未绑定远端仓库"), ("bch", "1/3 已同步（2 个仅本地）"), ("h", "已全部同步"), ("", "检查中…")
        ] { XCTAssertEqual(try title(names), "云同步：" + headline, names) }
        fill(config: demoConfig, syncs: ["x", "y"].map { .init(vaultName: $0, unpushed: 1) })
        XCTAssertEqual(try item("云同步").title, "云同步：2 个库待推送")

        fill(config: demoConfig)
        menu = try submenu("云同步")
        XCTAssertEqual(titles(menu), ["刷新同步状态"])
        fill()
        XCTAssertFalse(titles(self.menu).contains { $0.contains("云同步") }, "no vault, nothing to sync")
    }

    func testPreferences() throws {
        fill()
        XCTAssertEqual(titles(try preferences()), ["默认预选时长：7 天", "最长授权上限：90 天", "默认预选范围：当前项目", "启用全局快捷键（⌥⌘K）", "启动时自动恢复已保存授权", "登录时自动启动"])
        XCTAssertEqual(try preferences().items.map(\.isSeparatorItem), [false, false, false, true, false, false, false])
        var durations = try submenu("默认预选时长", in: preferences())
        XCTAssertEqual(titles(durations), ["30 分钟", "24 小时", "7 天（默认）", "长期（90 天）", "资产类密钥和写入最长 30 分钟"])
        let limits = try submenu("最长授权上限", in: preferences())
        XCTAssertEqual(titles(limits), ["90 天（默认）", "365 天", "始终允许", "只用于普通变量的读取；调低后，已有授权按批准时间立即收紧"])
        XCTAssertEqual(checked(limits), ["90 天（默认）"])
        XCTAssertEqual(checked(durations), ["7 天（默认）"])
        XCTAssertFalse(try item("资产类", in: durations).isEnabled)
        var scopes = try submenu("默认预选范围", in: preferences())
        XCTAssertEqual(titles(scopes), ["仅本次", "当前会话", "当前项目（默认）", "整个应用", "普通读取按此范围预选；写入未指定 --scope 时默认预选仅本次", "资产类密钥始终预选仅本次，且不可选整个应用"])
        XCTAssertEqual(checked(scopes), ["当前项目（默认）"])
        XCTAssertFalse(try item("资产类", in: scopes).isEnabled)
        XCTAssertEqual(checked(try preferences()), ["启用全局快捷键（⌥⌘K）", "启动时自动恢复已保存授权"])

        var config = KeyOtterConfig()
        (config.grantDurationSeconds, config.defaultScope, config.restoreGrantsOnLaunch) = (86400, .host, false)
        fill(config: config, startsAtLogin: true)
        XCTAssertEqual(titles(try preferences()).prefix(3), ["默认预选时长：24 小时", "最长授权上限：90 天", "默认预选范围：整个应用"])
        durations = try submenu("默认预选时长", in: preferences())
        scopes = try submenu("默认预选范围", in: preferences())
        XCTAssertEqual(checked(durations), ["24 小时"])
        XCTAssertEqual(checked(scopes), ["整个应用"])
        XCTAssertEqual(checked(try preferences()), ["启用全局快捷键（⌥⌘K）", "登录时自动启动"])

        config.defaultGrantDuration = .longTerm
        for limit in GrantLimit.allCases {
            config.maxGrantDuration = limit
            fill(config: config)
            XCTAssertEqual(titles(try preferences()).prefix(2), ["默认预选时长：长期（\(limit.title)）", "最长授权上限：\(limit.title)"])
            durations = try submenu("默认预选时长", in: preferences())
            XCTAssertEqual(titles(durations), ["30 分钟", "24 小时", "7 天（默认）", "长期（\(limit.title)）", "资产类密钥和写入最长 30 分钟"])
            XCTAssertEqual(checked(durations), ["长期（\(limit.title)）"])
        }
    }

    func testQuickFillItemShowsTheStateOfTheHotKey() throws {
        fill()
        XCTAssertEqual(try item("快速填密…").keyEquivalent, "k")
        XCTAssertEqual(try item("快速填密…").keyEquivalentModifierMask, [.option, .command])
        XCTAssertEqual(try item("启用全局快捷键", in: preferences()).state, .on)

        fill(hotKey: .conflict)
        XCTAssertEqual(try item("快速填密…").title, "快速填密…（快捷键被占用）")
        XCTAssertEqual(try item("快速填密…").keyEquivalent, "")
        XCTAssertTrue(try item("快速填密…").isEnabled, "the menu still opens the panel")

        var config = KeyOtterConfig()
        config.quickFillHotKeyEnabled = false
        fill(config: config, hotKey: .off)
        XCTAssertEqual(try item("快速填密…").title, "快速填密…")
        XCTAssertEqual(try item("快速填密…").keyEquivalent, "")
        XCTAssertEqual(try item("启用全局快捷键", in: preferences()).state, .off)
    }

    func testItemsDoWhatTheySay() throws {
        let directory = try makeTestDirectory()
        defer { try? FileManager.default.removeItem(atPath: directory) }
        let store = KeyStore(directory: directory)
        for name in ["/own", "/work"] { try FileManager.default.createDirectory(atPath: directory + name, withIntermediateDirectories: false) }
        try store.bind("default", directory + "/own")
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

        try perform(item("复制公钥", in: vaults()))
        XCTAssertEqual(pasteboard.string(forType: .string), "age1demo")

        try perform(item("30 分钟", in: submenu("默认预选时长", in: preferences())))
        XCTAssertEqual(try store.loadConfig().defaultGrantDuration, .halfHour)
        XCTAssertEqual(try store.loadConfig().grantDuration, .halfHour)
        XCTAssertEqual(checked(try submenu("默认预选时长", in: preferences())), ["30 分钟"])
        try perform(item("长期（90 天）", in: submenu("默认预选时长", in: preferences())))
        XCTAssertEqual(try store.loadConfig().defaultGrantDuration, .longTerm)
        XCTAssertEqual(try store.loadConfig().grantDuration, .ninetyDays)
        XCTAssertEqual(titles(try preferences())[0], "默认预选时长：长期（90 天）")
        for (title, limit) in [("始终允许", GrantLimit.always), ("365 天", .oneYear), ("90 天", .ninetyDays)] {
            try perform(item(title, in: submenu("最长授权上限", in: preferences())))
            XCTAssertEqual(try store.loadConfig().grantLimit, limit)
            XCTAssertEqual(try store.loadConfig().defaultGrantDuration, .longTerm, "longTerm stays selected across limit changes")
            XCTAssertEqual(try store.loadConfig().grantDuration, limit.duration, "resolves dynamically to the new limit")
            XCTAssertEqual(titles(try preferences())[0], "默认预选时长：长期（\(limit.title)）")
            XCTAssertEqual(checked(try submenu("默认预选时长", in: preferences())), ["长期（\(limit.title)）"])
            XCTAssertEqual(checked(try submenu("最长授权上限", in: preferences())).count, 1)
        }
        try perform(item("仅本次", in: submenu("默认预选范围", in: preferences())))
        XCTAssertEqual(try store.loadConfig().preselectedScope, .once)
        try perform(item("整个应用", in: submenu("默认预选范围", in: preferences())))
        XCTAssertEqual(try store.loadConfig().preselectedScope, .host)
        XCTAssertEqual(checked(try submenu("默认预选范围", in: preferences())), ["整个应用"])
        XCTAssertEqual(try store.loadConfig().allVaults, [VaultBinding("default", directory + "/own")], "other preferences stay")
        try perform(item("启用全局快捷键", in: preferences()))
        XCTAssertFalse(try store.loadConfig().usesQuickFillHotKey)
        XCTAssertEqual(hotKey.state, .off)
        try perform(item("启用全局快捷键", in: preferences()))
        XCTAssertTrue(try store.loadConfig().usesQuickFillHotKey)
        XCTAssertNotEqual(hotKey.state, .off, "takes effect without a restart")
        for isOn in [false, true] {
            try perform(item("启动时自动恢复已保存授权", in: preferences()))
            XCTAssertEqual(try store.loadConfig().restoresGrantsOnLaunch, isOn)
            XCTAssertEqual(try item("启动时自动恢复已保存授权", in: preferences()).state, isOn ? .on : .off)
        }
        // Neither the directory nor the binding of any vault changes, so nothing can conflict.
        try store.bind("work", directory + "/work")
        let before = try store.loadConfig()
        fill(config: service.config, delegate: delegate)
        try perform(item("work：", in: submenu("默认密钥库：default", in: vaults())))
        XCTAssertEqual(try store.loadConfig().defaultVault, "work")
        XCTAssertEqual(try store.loadConfig().allVaults, before.allVaults)
        XCTAssertTrue(checked(try submenu("默认密钥库：work", in: vaults()))[0].hasPrefix("work："))
        try perform(item("default：", in: submenu("默认密钥库：work", in: vaults())))
        XCTAssertEqual(try store.loadConfig().effectiveDefaultVault?.name, "default")
    }

    func testVersionTitle() {
        XCTAssertEqual(AppDelegate.versionTitle(["CFBundleShortVersionString": "0.3.0"]), "KeyOtter v0.3.0")
        XCTAssertEqual(
            AppDelegate.versionTitle(["CFBundleShortVersionString": "0.3.0", "KeyOtterDisplayVersion": "0.3.0-beta.1"]),
            "KeyOtter v0.3.0-beta.1"
        )
        for info in [nil, [:]] as [[String: Any]?] { XCTAssertEqual(AppDelegate.versionTitle(info), "KeyOtter 开发版") }
    }
}
