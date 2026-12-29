import SwiftUI
import XCTest
@testable import KeyOtterApp
@testable import KeyOtterCore

/// `keyotter rm`, `--no-push`, `keyotter sync` and the pushes that wait for a person. Real `git`, `sops`, `keyotter` and socket;
/// only Touch ID and the windows are replaced.
class RemovalTestCase: GitTestCase {
    let presented = Recorder<ApprovalRequest>()
    private(set) var service: AgentService!
    var policy: String { work + "/.keyotter.json" }
    var sync: VaultSyncStatus { service.status.syncs.first { $0.vaultName == "work" }! }

    override func tearDownWithError() throws {
        service?.stop()
        try super.tearDownWithError()
    }

    /// - Parameter decision: nil leaves every request open.
    func startService(deciding decision: ApprovalDecision? = .once, sealer: KeySealer? = nil) throws {
        service = AgentService(
            store: store, sealer: sealer ?? self.sealer, sops: SopsAdapter(helperPath: Self.cliPath, helperEnvironment: ["KEYOTTER_DATA_DIR": directory]),
            trust: { _ in true }, approvalTimeout: 20, now: monotonicNow,
            readChain: { pid in
                let chain = ProcessInspector.chain(from: pid)
                guard let end = chain.firstIndex(where: { $0.identity.pid == getpid() }) else { return chain }
                return Array(chain[..<end]) + [ProcessNode(identity: chain[end].identity, ppid: 1, path: "/Applications/Host.app/Contents/MacOS/Host")]
            },
            gitSync: VaultGitSync(environment: environment, pushTimeout: 10)
        )
        decide(decision)
        try service.start()
    }

    func decide(_ decision: ApprovalDecision?) {
        service.approvals.onPresent = { [presented, approvals = service.approvals] request in
            guard let request else { return }
            presented.append(request)
            if let decision { approvals.decide(request.id, decision) }
        }
    }

    @discardableResult
    func keyotter(_ arguments: String..., input: String = "v", with extra: [String: String] = [:], expecting status: Int32 = 0, line: UInt = #line) throws -> Output {
        let output = try start(Self.cliPath, arguments, input: input, environment: environment.merging(extra) { $1 })()
        XCTAssertEqual(output.status, status, output.stderr, line: line)
        return output
    }

    func set(_ file: String, _ key: String, _ options: String..., line: UInt = #line) throws {
        let output = try start(Self.cliPath, ["set", "-v", "work", "--file", file, "--name", "名称-" + key] + options + [key], input: "v", environment: environment)()
        XCTAssertEqual(output.status, 0, output.stderr, line: line)
    }

    func commitByHand(_ subject: String) throws {
        try git("-c", "user.name=x", "-c", "user.email=x@localhost", "commit", "--quiet", "-m", subject)
    }

    func waitForPush(line: UInt = #line) throws {
        try waitUntil("everything at the remote", line: line) { try subjects(bare) == subjects() && (service == nil || sync.state == .synced) }
    }

    /// Long enough for a push that must not happen: here they take a fraction of that.
    func assertNotPushed(_ count: Int, line: UInt = #line) throws {
        usleep(700_000)
        XCTAssertEqual(try subjects(bare).count, count, line: line)
    }

    func keys(_ file: String) throws -> [String] { try VaultFile(path: work + "/" + file).keys }
    func exists(_ file: String) -> Bool { FileManager.default.fileExists(atPath: work + "/" + file) }
    func settings() throws -> RiskPolicy { try RiskPolicy.load(from: work).policy }
    func removals() throws -> [AuditEvent] { try store.auditLog.entries(limit: 100).events.filter { $0.action == .remove } }
}

final class RemovalTests: RemovalTestCase {
    func testEncryptedVariablesAndTheFileWithTheLastOne() throws {
        try setUpBothKeys()
        try makeRepository(work, remote: bare)
        try startService()
        try makeDirectory(work + "/web")
        for key in ["ONE", "TWO"] { try set("web/dev.yaml", key, "--risk", "asset") }
        try waitForPush()
        let count = presented.values.count
        let output = try keyotter("rm", "-v", "work", "-p", "web", "-e", "dev", "ONE", "--reason", "canary-reason")
        XCTAssertEqual([output.stdout, output.stderr], ["已删除 ONE\n", ""])
        XCTAssertEqual(try keys("web/dev.yaml"), ["TWO"])
        XCTAssertEqual(Array(try XCTUnwrap(settings().keys["web/dev.yaml"]).keys), ["TWO"])
        XCTAssertEqual(try settings().meta["web/dev.yaml"].map { Array($0.keys) }, ["TWO"])
        XCTAssertEqual(try subjects().first, "keyotter: rm web/dev.yaml (ONE)")
        XCTAssertEqual(try files(), ["M .keyotter.json", "M web/dev.yaml"])
        try waitForPush()

        let request = try XCTUnwrap(presented.values.last)
        XCTAssertEqual(presented.values.count, count + 1)
        XCTAssertEqual(request.operation, .remove)
        XCTAssertEqual(GrantScope.allCases.filter(request.allows), [.once])
        XCTAssertEqual(GrantDuration.allCases.filter(request.allows), [])
        XCTAssertEqual(request.vaults[0].keys, ["ONE"])
        XCTAssertEqual(request.vaults[0].assetKeys, ["ONE"])
        XCTAssertEqual(request.vaults[0].meta["ONE"]?.name, "名称-ONE")
        XCTAssertEqual(request.facts, ["work:web/dev.yaml 里的 ONE"])
        XCTAssertEqual(request.hints.reason, "canary-reason")

        try keyotter("rm", "-v", "work", "-p", "web", "-e", "dev", "TWO")
        XCTAssertEqual(presented.values.last?.facts, ["work:web/dev.yaml 里的 TWO。它是最后一个加密变量，文件会一并删除"])
        XCTAssertFalse(exists("web/dev.yaml"))
        XCTAssertEqual(try settings(), RiskPolicy())
        XCTAssertEqual(try files(), ["M .keyotter.json", "D web/dev.yaml"])
        XCTAssertEqual(try removals().map(\.keys), [["ONE"], ["TWO"]])
        XCTAssertEqual(try removals().map(\.auth), [.touchID, .touchID])
        XCTAssertFalse(try String(contentsOfFile: store.auditLog.path, encoding: .utf8).contains("canary-reason"))
    }

    func testAWholeFileGoesWithEverythingAboutIt() throws {
        try setUpBothKeys()
        try makeRepository(work, remote: bare)
        try startService()
        try set("a.yaml", "ONE")
        try set("a.yaml", "URL", "--risk", "config")
        try set("b.yaml", "OTHER", "--risk", "asset")
        try keyotter("risk", "-v", "work", "--file", "a.yaml", "asset")
        let other = try settings().meta["b.yaml"]
        decide(.deny)
        XCTAssertTrue(try keyotter("rm", "-v", "work", "--file", "a.yaml", "--all", expecting: 1).stderr.contains("用户拒绝了请求"))
        XCTAssertTrue(exists("a.yaml"))
        decide(.once)
        try keyotter("rm", "-v", "work", "--file", "a.yaml", "--all")
        XCTAssertEqual(presented.values.last?.vaults[0].keys, ["ONE", "URL"])
        XCTAssertEqual(presented.values.last?.facts, ["整个文件 work:a.yaml（1 个加密变量、1 个配置）及其全部设置"])
        XCTAssertFalse(exists("a.yaml"))
        let left = try settings()
        XCTAssertNil(left.files["a.yaml"] ?? left.configs["a.yaml"].map { _ in .config })
        XCTAssertEqual(left.meta, ["b.yaml": try XCTUnwrap(other)])
        XCTAssertEqual(left.keys, ["b.yaml": ["OTHER": .asset]])
        XCTAssertEqual(try subjects().first, "keyotter: rm a.yaml")
        XCTAssertEqual(try files(), ["M .keyotter.json", "D a.yaml"])
    }

    /// Neither a prompt nor the app, but always a line in the log.
    func testConfigNeedsNoApproval() throws {
        try setUpBothKeys()
        try makeRepository(work, remote: bare)
        for isRunning in [false, true] {
            if isRunning { try startService() }
            for key in ["A", "B", "C"] { try set("conf.yaml", key, "--risk", "config") }
            try waitForPush()
            try keyotter("rm", "-v", "work", "--file", "conf.yaml", "A")
            XCTAssertEqual(try settings().configs["conf.yaml"]?.keys.sorted(), ["B", "C"])
            XCTAssertEqual(try settings().meta["conf.yaml"]?.keys.sorted(), ["B", "C"])
            XCTAssertEqual(try subjects().first, "keyotter: rm conf.yaml (A)")
            try waitForPush()

            // Without the log nothing is deleted.
            let before = try Data(contentsOf: URL(fileURLWithPath: policy))
            XCTAssertEqual(chmod(store.auditLog.path, 0o644), 0)
            XCTAssertTrue(try keyotter("rm", "-v", "work", "--file", "conf.yaml", "B", expecting: 1).stderr.contains("无法写入调用日志，已拒绝删除"))
            XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: policy)), before)
            XCTAssertEqual(chmod(store.auditLog.path, 0o600), 0)

            let output = try keyotter("rm", "-v", "work", "--file", "conf.yaml", "--all")
            XCTAssertTrue(output.stderr.contains("自动推送已暂停（删 0 个文件 / 2 个键）"), output.stderr)
            XCTAssertEqual(try settings(), RiskPolicy())
            XCTAssertEqual(try subjects().first, "keyotter: rm conf.yaml")
            XCTAssertEqual(try removals().suffix(2).map(\.keys), [["A"], ["B", "C"]])
            XCTAssertEqual(try removals().suffix(2).map(\.auth), [.configFree, .configFree])
            try git("push", "--quiet", "origin", "main")
        }
        XCTAssertEqual(presented.values.count, 0)
    }

    func testAnEncryptedDeletionIsLoggedFirst() throws {
        try setUpBothKeys()
        try startService()
        for key in ["ONE", "TWO"] { try set("a.yaml", key) }
        XCTAssertEqual(chmod(store.auditLog.path, 0o644), 0)
        for target in ["ONE", "--all"] {
            XCTAssertTrue(try keyotter("rm", "-v", "work", "--file", "a.yaml", target, expecting: 1).stderr.contains("已拒绝删除"))
            XCTAssertEqual(try keys("a.yaml"), ["ONE", "TWO"])
            XCTAssertEqual(try settings().meta["a.yaml"]?.count, 2, "put back")
        }
    }

    func testMistakesDeleteNothingAndAskNobody() throws {
        try setUpBothKeys()
        try makeRepository(work, remote: bare)
        for key in ["ONE", "TWO"] { try set("c.yaml", key, "--risk", "config") }
        try set("a.yaml", "ONE")
        let count = try subjects().count
        XCTAssertTrue(try keyotter("rm", "-v", "work", "--file", "a.yaml", "ONE", expecting: 1).stderr.contains("KeyOtter.app 没有运行"))
        XCTAssertTrue(try keyotter("rm", "-v", "work", "--file", "a.yaml", "--all", expecting: 1).stderr.contains("KeyOtter.app 没有运行"))
        for isRunning in [false, true] {
            if isRunning { try startService() }
            for arguments in [["--file", "a.yaml", "NONE"], ["--file", "c.yaml", "NONE"], ["--file", "none.yaml", "ONE"], ["--file", "none.yaml", "--all"]] {
                let output = try start(Self.cliPath, ["rm", "-v", "work"] + arguments, environment: environment)()
                XCTAssertEqual(output.status, 1, "\(arguments)")
                XCTAssertTrue(output.stderr.hasPrefix("keyotter: "), output.stderr)
            }
            for arguments in [[], ["--all", "ONE"], ["ONE", "TWO"], ["--al"]] {
                XCTAssertEqual(try start(Self.cliPath, ["rm", "-v", "work", "--file", "a.yaml"] + arguments, environment: environment)().status, 2, "\(arguments)")
            }
            XCTAssertTrue(try keyotter("rm", "--file", "a.yaml", "ONE", expecting: 1).stderr.contains("rm 必须用 -v <密钥库>"))
        }
        // The app does not rely on the CLI for this.
        let client = AgentClient(socketPath: store.socketPath) { _ in true }
        for (file, key) in [("a.yaml", "NONE" as String?), ("none.yaml", nil)] {
            guard case .failure = try client.send(.remove(file: work + "/" + file, key: key, hints: RequestHints())) else { return XCTFail("not refused") }
        }
        XCTAssertEqual(presented.values.count, 0)
        XCTAssertEqual(try subjects().count, count)
        XCTAssertEqual(try keys("a.yaml"), ["ONE"])
    }

    /// A grant that covers writes says nothing about deleting, and approving a deletion leaves no grant.
    func testNoGrantCoversADeletion() throws {
        try setUpBothKeys()
        try startService(deciding: .allow(.host, .twoHours))
        for key in ["ONE", "TWO", "THREE"] { try set("a.yaml", key) }
        for (index, scope) in [GrantScope.session, .project, .host].enumerated() {
            service.revoke(id: nil)
            decide(.allow(scope, .twoHours))
            // Below one shell, so that the session is the same for all of them.
            let script = """
            for i in 1 2; do printf w | "$0" set -v work --file a.yaml ONE || exit 9; done
            "$0" rm -v work --file a.yaml ONE
            :
            """
            let before = presented.values.count
            let output = try start("/bin/sh", ["-c", script, Self.cliPath], environment: environment, directory: work)()
            XCTAssertEqual(presented.values.suffix(from: before).map(\.operation), [.write, .remove], "\(index) \(output.stderr)")
            XCTAssertTrue(service.status.grants.contains { $0.operation == .write && $0.keys == ["ONE"] }, "the second write used it")
            // Even a window that offers more by mistake cannot turn it into a grant.
            XCTAssertTrue(output.stderr.contains("无法授予所选范围的授权"), output.stderr)
            XCTAssertEqual(try keys("a.yaml"), ["ONE", "TWO", "THREE"])
        }
        decide(.once)
        let count = presented.values.count
        for key in ["ONE", "TWO"] { try keyotter("rm", "-v", "work", "--file", "a.yaml", key) }
        XCTAssertEqual(presented.values.count, count + 2, "one prompt each")
        XCTAssertFalse(service.status.grants.contains { $0.operation != .write })
    }

    func testACallerThatLeavesDeletesNothing() throws {
        /// Succeeds even though the prompt was withdrawn, as Touch ID can at the last moment.
        final class LateSealer: KeySealer, @unchecked Sendable {
            let inner: KeySealer
            let onUnseal: () -> Void
            let withdrawn = Recorder<Void>()
            init(_ inner: KeySealer, _ onUnseal: @escaping () -> Void) { (self.inner, self.onUnseal) = (inner, onUnseal) }
            func seal(_ secret: SecretBuffer, recipient: String) throws -> SealedKey { try inner.seal(secret, recipient: recipient) }
            func unseal(_ sealed: SealedKey, reason: String, timeout: TimeInterval, cancellation: UnsealCancellation) throws -> SecretBuffer {
                cancellation.onCancel { [withdrawn] in withdrawn.append(()) }
                onUnseal()
                let deadline = monotonicNow() + 5
                while withdrawn.values.isEmpty, monotonicNow() < deadline { usleep(10_000) }
                return try inner.unseal(sealed, reason: reason, timeout: timeout, cancellation: cancellation)
            }
        }
        try setUpBothKeys()
        for key in ["ONE", "TWO"] { try createOrAdd(key) }
        let killCaller = { [presented] in _ = presented.values.last.map { kill($0.chain[0].identity.pid, SIGKILL) } }
        for (index, target) in ["ONE", "--all"].enumerated() {
            for isLate in [false, true] {
                service?.stop()
                let late = LateSealer(sealer, killCaller)
                try startService(deciding: isLate ? .once : nil, sealer: late)
                let count = presented.values.count
                let finish = try start(Self.cliPath, ["rm", "-v", "work", "--file", "a.yaml", target], environment: environment)
                waitUntil("the request") { presented.values.count == count + 1 }
                if !isLate { killCaller() }
                _ = finish()
                waitUntil("the end of the request") { service.approvals.isEmpty }
                XCTAssertEqual(late.withdrawn.values.count, isLate ? 1 : 0, "Touch ID does not stay open for nobody")
                XCTAssertEqual(try keys("a.yaml"), ["ONE", "TWO"], "\(target) \(isLate)")
                waitUntil("the log") { (try? removals().count) == index * 2 + (isLate ? 2 : 1) }
                XCTAssertEqual(try removals().last?.result, .cancelled)
            }
        }
    }

    private func createOrAdd(_ key: String) throws {
        if service == nil { try startService() }
        try set("a.yaml", key)
    }

    /// Whoever approved the whole file saw what was in it then.
    func testWhatChangedMeanwhileIsNotDeleted() throws {
        try setUpBothKeys()
        try startService()
        try set("a.yaml", "ONE")
        let late = try Data(contentsOf: URL(fileURLWithPath: work + "/a.yaml"))
        try set("a.yaml", "TWO")
        let path = work + "/a.yaml"
        for target in ["ONE", "--all"] {
            let before = try Data(contentsOf: URL(fileURLWithPath: path))
            service.approvals.onPresent = { [approvals = service.approvals] in
                guard let request = $0 else { return }
                try? late.write(to: URL(fileURLWithPath: path))
                approvals.decide(request.id, .once)
            }
            XCTAssertTrue(try keyotter("rm", "-v", "work", "--file", "a.yaml", target, expecting: 1).stderr.contains("没有删除，请重试"))
            XCTAssertEqual(try keys("a.yaml"), ["ONE"])
            try before.write(to: URL(fileURLWithPath: path))
        }
    }

    @MainActor
    func testTheWindowSaysWhatGoes() {
        let request = { (operation: VaultOperation, removesFile: Bool, facts: [String]) in
            ApprovalRequest(
                operation: operation, vaults: [.init(path: "/v/web/dev.yaml", keys: ["ONE"], vaultName: "work", assetKeys: ["ONE"])], tier: .dev,
                removesFile: removesFile, facts: facts, command: ["keyotter", "rm"], chain: [processNode(9, 1, "/x/keyotter")],
                bindings: [VaultBinding("work", "/v")], keyName: "work", home: "/h"
            )
        }
        for (request, title, reason) in [
            (request(.remove, false, ["a"]), "请求删除密钥", "删除只能单次放行"),
            (request(.remove, true, ["a"]), "请求删除整个密钥文件", "删除只能单次放行"),
            (request(.push, false, ["a", "b"]), "请求推送含删除的改动", "含删除的推送只能单次放行")
        ] {
            let summary = ApprovalSummary(request)
            XCTAssertTrue(summary.title.hasSuffix(title), summary.title)
            XCTAssertTrue(summary.authenticationReason.contains(String(title.dropFirst(2))), summary.authenticationReason)
            XCTAssertNotNil(summary.warning)
            XCTAssertTrue(request.isOneTime)
            XCTAssertEqual(request.initialScope, .once)
            XCTAssertTrue(GrantScope.allCases.allSatisfy { summary.note(for: $0, lasting: .twoHours).contains("不保留免弹授权") })
            let view = ApprovalView(request: request) { _ in }
            XCTAssertEqual([view.unavailableReason(GrantScope.host), view.unavailableReason(GrantDuration.halfHour)], [reason, reason])
            XCTAssertEqual(NSHostingView(rootView: view).fittingSize.width, 520)
        }
    }
}
