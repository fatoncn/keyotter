import AppKit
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
            hints: RequestHints(scope: scope, reason: reason), defaultVaultDirectory: "/Users/demo/vaults", home: "/Users/demo"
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
        XCTAssertLessThan(collapsed.height, 430)
        XCTAssertLessThan(size(ApprovalView(request: prod) { _ in }).height, 450)
        XCTAssertEqual(size(ApprovalView(request: dev, scope: .host) { _ in }), collapsed, "choosing a scope must not move the buttons")
        let expanded = size(ApprovalView(request: dev, showsDetails: true) { _ in })
        XCTAssertGreaterThan(expanded.height, collapsed.height + 150)
        XCTAssertLessThan(expanded.height, collapsed.height + 230)

        // An unusual program opens the details by itself.
        let unusual = request(tier: "dev", scope: nil, reason: nil, command: ["/private/tmp/evil/python3"], target: nil)
        XCTAssertGreaterThan(size(ApprovalView(request: unusual) { _ in }).height, collapsed.height + 100)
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
        XCTAssertLessThan(size.height, 800)
    }

    func testMenuSaysWhatIsProtected() {
        let menu = NSMenu()
        let titles = { (status: AgentStatus) in
            AppDelegate().fill(menu, for: status, defaultDirectory: userHomeDirectory() + "/vaults")
            return menu.items.filter { !$0.isSeparatorItem }.map(\.title)
        }
        XCTAssertEqual(
            titles(AgentStatus(state: .uninitialized, recipient: nil, grants: [])),
            ["NanoKey：未初始化", "初始化新密钥…", "导入恢复码…", "退出 NanoKey"]
        )
        XCTAssertEqual(
            titles(AgentStatus(state: .locked, recipient: "age1", grants: [])),
            ["受保护中 · 无活动免弹授权", "默认密钥库：~/vaults", "退出 NanoKey"]
        )
        let grant = AgentStatus.Grant(
            id: "1", scope: .session, label: "Claude 会话", ownerPID: 7, vaultPath: userHomeDirectory() + "/vaults/web/dev.yaml",
            operation: .read, keys: ["A", "B", "C", "D"], secondsLeft: 600
        )
        XCTAssertEqual(titles(AgentStatus(state: .unlocked, recipient: "age1", grants: [grant])), [
            "活动免弹授权：1 条（锁屏即清）", "默认密钥库：~/vaults", "Claude 会话 · web / dev [A, B, C +1] · 剩 10 分钟",
            "收回全部免弹授权（清内存）", "退出 NanoKey"
        ])
        XCTAssertEqual(menu.items.first { $0.title.hasPrefix("收回") }?.keyEquivalent, "l")
    }
}
