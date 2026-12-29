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
    func startService(deciding decision: ApprovalDecision? = .once, sealer: KeySealer? = nil, sopsPath: String? = nil) throws {
        service = AgentService(
            store: store, sealer: sealer ?? self.sealer, sops: SopsAdapter(helperPath: Self.cliPath, sopsPath: sopsPath, helperEnvironment: ["KEYOTTER_DATA_DIR": directory]),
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
    /// Runs `action` while a request is on screen, then approves.
    func whileAsked(_ action: @escaping () -> Void) {
        service.approvals.onPresent = { [presented, approvals = service.approvals] in
            guard let request = $0 else { return }
            presented.append(request)
            action()
            approvals.decide(request.id, .once)
        }
    }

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
        try startService(deciding: .allow(.host, .halfHour))
        for key in ["ONE", "TWO", "THREE"] { try set("a.yaml", key) }
        for (index, scope) in [GrantScope.session, .project, .host].enumerated() {
            service.revoke(id: nil)
            decide(.allow(scope, .halfHour))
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

    /// Approved, but still waiting for the settings or for the log when the caller goes.
    func testACallerThatLeavesWhileTheAppWaitsForALockDeletesNothing() throws {
        try setUpBothKeys()
        try startService()
        for key in ["ONE", "TWO"] { try set("a.yaml", key) }
        try set("a.yaml", "FLAG", "--risk", "config")
        let (vault, saved) = (try Data(contentsOf: URL(fileURLWithPath: work + "/a.yaml")), try Data(contentsOf: URL(fileURLWithPath: policy)))
        for path in [store.directory + "/.audit.lock", work] {
            for target in ["ONE", "--all", "FLAG"] {
                let (unseals, count) = (sealer.recipients.values.count, try removals().count)
                let lock = open(path, O_RDONLY | O_CLOEXEC)
                XCTAssertEqual(flock(lock, LOCK_EX), 0)
                let caller = try spawn(
                    Self.cliPath, ["keyotter", "rm", "-v", "work", "--file", "a.yaml", target], environment: ["KEYOTTER_DATA_DIR=" + directory, "HOME=" + home]
                )
                if target != "FLAG" { waitUntil("Touch ID") { sealer.recipients.values.count > unseals } }
                usleep(400_000)
                kill(caller, SIGKILL)
                var status: Int32 = 0
                XCTAssertEqual(waitpid(caller, &status, 0), caller)
                XCTAssertEqual(status & 0x7f, SIGKILL, "it was still waiting")
                XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: work + "/a.yaml")), vault)
                close(lock)
                waitUntil("the log") { (try? removals().count) ?? 0 > count }
                usleep(300_000)
                XCTAssertEqual(try removals().dropFirst(count).map(\.result), [.cancelled], "\(path) \(target)")
                XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: work + "/a.yaml")), vault, "\(path) \(target)")
                XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: policy)), saved, "\(path) \(target)")
            }
        }
    }

    /// Everything is settled but the last step, so the settings have to be put back.
    func testACallerThatLeavesWhileSopsRunsDeletesNothing() throws {
        try setUpBothKeys()
        let (slow, started) = (directory + "/sops", directory + "/started")
        try write("#!/bin/sh\ncase \"$*\" in *unset*) /usr/bin/touch '\(started)'; /bin/sleep 1;; esac\nexec '\(try SopsAdapter.locate("sops"))' \"$@\"\n", to: slow)
        XCTAssertEqual(chmod(slow, 0o700), 0)
        try startService(sopsPath: slow)
        for key in ["ONE", "TWO"] { try set("a.yaml", key, "--risk", "asset") }
        let saved = try settings()
        for isLast in [false, true] {
            if isLast {
                try keyotter("rm", "-v", "work", "--file", "a.yaml", "TWO")
                XCTAssertEqual(unlink(started), 0)
            }
            let before = isLast ? try settings() : saved
            let count = try removals().count
            let finish = try start(Self.cliPath, ["rm", "-v", "work", "--file", "a.yaml", "ONE"], environment: environment)
            waitUntil("sops") { FileManager.default.fileExists(atPath: started) }
            XCTAssertNotEqual(try settings(), before)
            _ = presented.values.last.map { kill($0.chain[0].identity.pid, SIGKILL) }
            _ = finish()
            waitUntil("the end") { (try? removals().last?.result) == .cancelled && (try? removals().count) == count + 2 }
            XCTAssertEqual(try keys("a.yaml"), isLast ? ["ONE"] : ["ONE", "TWO"])
            XCTAssertEqual(try settings(), before)
            XCTAssertEqual(unlink(started), 0)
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
            XCTAssertTrue(try keyotter("rm", "-v", "work", "--file", "a.yaml", target, expecting: 1).stderr.contains("没有删除，请重新执行 keyotter rm"))
            XCTAssertEqual(try keys("a.yaml"), ["ONE"])
            try before.write(to: URL(fileURLWithPath: path))
        }
    }

    /// Whoever approved deleting a `standard` variable has not agreed to deleting an `asset` one.
    func testALevelRaisedMeanwhileStopsTheDeletion() throws {
        try setUpBothKeys()
        for target in ["ONE", "--all"] {
            service?.stop()
            try startService()
            for key in ["ONE", "TWO"] { try set("a.yaml", key) }
            try keyotter("risk", "-v", "work", "--file", "a.yaml", "ONE", "default")
            let vault = try Data(contentsOf: URL(fileURLWithPath: work + "/a.yaml"))
            whileAsked { [self] in _ = try? start(Self.cliPath, ["risk", "-v", "work", "--file", "a.yaml", "ONE", "asset"], environment: environment)() }
            let refused = try keyotter("rm", "-v", "work", "--file", "a.yaml", target, expecting: 1)
            XCTAssertTrue(refused.stderr.contains("请重新执行 keyotter rm 确认最新状态"), refused.stderr)
            XCTAssertEqual(presented.values.last?.risk, .standard)
            XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: work + "/a.yaml")), vault)
            XCTAssertEqual(try settings().keys["a.yaml"], ["ONE": .asset])
            XCTAssertEqual(try removals().last?.result, .error)

            if target == "--all" {
                whileAsked { [self] in
                    _ = try? start(Self.cliPath, ["set", "-v", "work", "--file", "a.yaml", "--name", "x", "--risk", "config", "FLAG"], input: "v", environment: environment)()
                }
                try keyotter("rm", "-v", "work", "--file", "a.yaml", target, expecting: 1)
                XCTAssertEqual(try settings().configs["a.yaml"], ["FLAG": "v"])
                XCTAssertTrue(exists("a.yaml"))
            }
            decide(.once)
            try keyotter("rm", "-v", "work", "--file", "a.yaml", target)
            XCTAssertEqual(presented.values.last?.vaults[0].assetKeys, ["ONE"])
            XCTAssertEqual(try removals().last?.risk, .asset)
        }
    }

    /// The settings are where the file is, not where a link to it is.
    func testALinkFromElsewhereShowsTheRealLevel() throws {
        try setUpBothKeys()
        try startService()
        for key in ["ONE", "TWO"] { try set("a.yaml", key, "--risk", "asset") }
        XCTAssertEqual(symlink(work + "/a.yaml", directory + "/link.yaml"), 0)
        try keyotter("rm", "--file", directory + "/link.yaml", "ONE")
        XCTAssertEqual(presented.values.last?.vaults[0].assetKeys, ["ONE"])
        XCTAssertEqual(try keys("a.yaml"), ["TWO"])
        XCTAssertEqual(try settings().keys["a.yaml"], ["TWO": .asset])
    }

    /// Git can bring the file back, and then it must still be `asset`.
    func testAMissingFileThatGitStillHasKeepsItsLevels() throws {
        try setUpBothKeys()
        try makeRepository(work, remote: bare)
        try startService()
        try set("a.yaml", "ONE", "--risk", "asset")
        try set("a.yaml", "FLAG", "--risk", "config")
        try waitForPush()
        let (saved, count, asked) = (try settings(), try subjects().count, presented.values.count)
        for isRunning in [true, false] {
            if !isRunning { service.stop() }
            for isStaged in [false, true] {
                if isStaged { try git("rm", "--quiet", "a.yaml") } else { XCTAssertEqual(unlink(work + "/a.yaml"), 0) }
                for target in ["--all", "FLAG"] {
                    let refused = try keyotter("rm", "-v", "work", "--file", "a.yaml", target, expecting: 1)
                    XCTAssertTrue(refused.stderr.contains("Git 仍跟踪它") && refused.stderr.contains("git restore"), refused.stderr)
                }
                if isRunning {
                    // The app does not rely on the CLI for this.
                    let answer = try AgentClient(socketPath: store.socketPath) { _ in true }.send(.remove(file: work + "/a.yaml", key: nil, hints: RequestHints()))
                    guard case .failure(let message) = answer else { return XCTFail("not refused") }
                    XCTAssertTrue(message.contains("git restore"), message)
                }
                XCTAssertEqual(try settings(), saved)
                try git("restore", "--staged", "--worktree", "a.yaml")
                XCTAssertTrue(try keyotter("risk", "-v", "work", "--file", "a.yaml", "ONE").stdout.contains("asset 资产类（键设置）"))
            }
        }
        XCTAssertEqual(try subjects().count, count)
        XCTAssertEqual(presented.values.count, asked)
    }

    /// Without Git it can still come back from a backup, so losing the mark takes an approval.
    func testLevelsOfAMissingFileTakeAnApproval() throws {
        try setUpBothKeys()
        for isWholeFile in [false, true] {
            try startService()
            try set("a.yaml", "ONE")
            try keyotter("risk", "-v", "work", "--file", "a.yaml", isWholeFile ? "asset" : "ONE", isWholeFile ? "--reason" : "asset", isWholeFile ? "x" : "--no-push")
            try set("a.yaml", "FLAG", "--risk", "config")
            XCTAssertEqual(unlink(work + "/a.yaml"), 0)
            let saved = try settings()
            service.stop()
            XCTAssertTrue(try keyotter("rm", "-v", "work", "--file", "a.yaml", "--all", expecting: 1).stderr.contains("KeyOtter.app 没有运行"))
            XCTAssertEqual(try settings(), saved)

            try startService(deciding: .deny)
            try keyotter("rm", "-v", "work", "--file", "a.yaml", "--all", expecting: 1)
            // What came up while the user was asked was not shown.
            whileAsked { [self] in _ = try? RiskPolicy.update(in: work) { $0.keys["a.yaml", default: [:]]["LATER"] = .asset } }
            XCTAssertTrue(try keyotter("rm", "-v", "work", "--file", "a.yaml", "--all", expecting: 1).stderr.contains("请重新执行 keyotter rm"))
            try RiskPolicy.update(in: work) { $0 = saved }
            decide(.once)
            let count = presented.values.count
            try keyotter("rm", "-v", "work", "--file", "a.yaml", "--all")
            XCTAssertEqual(presented.values.count, count + 1)
            let request = try XCTUnwrap(presented.values.last)
            XCTAssertEqual([request.operation == .remove, request.isOneTime, request.risk == .asset], [true, true, true])
            XCTAssertEqual(request.facts.last, "一并清除资产类标记：\(isWholeFile ? "整个文件" : "ONE")。文件以后恢复时，这些标记不会回来")
            XCTAssertEqual(try settings(), RiskPolicy())
            XCTAssertEqual(try removals().last?.auth, .touchID)
            service.stop()

            // Set after the CLI has looked.
            try RiskPolicy.update(in: work) { $0.setConfig("v", for: "FLAG", in: "a.yaml") }
            let early = try Vault(path: work + "/a.yaml", config: store.loadConfig()).levels
            try RiskPolicy.update(in: work) { $0.files["a.yaml"] = .asset }
            XCTAssertThrowsError(try early.removeConfig(nil, check: {}, log: {})) { XCTAssertEqual($0 as? KeyOtterError, FileRisk.outdated) }
            try RiskPolicy.update(in: work) { $0 = RiskPolicy() }
        }
    }

    /// Every approval path passes the active grant limit so the disabled fourth option matches the user's setting.
    func testApprovalRequestsFollowNonDefaultGrantLimit() throws {
        try setUpBothKeys()
        try makeRepository(work, remote: bare)
        try startService()
        try set("a.yaml", "ONE")
        try set("a.yaml", "TWO")
        try set("a.yaml", "FLAG", "--risk", "config")
        try set("b.yaml", "GONE")
        try waitForPush()
        try keyotter("rm", "-v", "work", "--file", "b.yaml", "--all")
        try keyotter("set", "-v", "default", "--file", "gone.yaml", "--name", "名称-SECRET", "--risk", "asset", "SECRET")
        XCTAssertEqual(unlink(personal + "/gone.yaml"), 0)

        decide(.deny)
        for limit in [GrantLimit.oneYear, .always] {
            _ = try service.updateConfig {
                $0.maxGrantDuration = limit
                $0.defaultGrantDuration = .longTerm
            }
            let config = try store.loadConfig()
            XCTAssertEqual(config.grantLimit, limit)

            let beforeWrite = presented.values.count
            try keyotter("risk", "-v", "work", "--file", "a.yaml", "FLAG", "standard", expecting: 1)
            XCTAssertEqual(presented.values.count, beforeWrite + 1)
            let fromConfig = try XCTUnwrap(presented.values.last)
            XCTAssertEqual(fromConfig.operation, .write)
            XCTAssertFalse(fromConfig.isOneTime)
            XCTAssertEqual(fromConfig.grantLimit, limit)
            XCTAssertEqual(fromConfig.durationOptions, [.halfHour, .oneDay, .sevenDays, config.grantLimit.duration])
            XCTAssertEqual(fromConfig.durationOptions.last, config.grantLimit.duration)
            XCTAssertEqual(fromConfig.grantDuration, .strictLimit)
            XCTAssertEqual(GrantDuration.allCases.filter(fromConfig.allows), [.halfHour])
            XCTAssertFalse(fromConfig.allows(config.grantLimit.duration))

            let beforeRemove = presented.values.count
            try keyotter("rm", "-v", "work", "--file", "a.yaml", "ONE", expecting: 1)
            XCTAssertEqual(presented.values.count, beforeRemove + 1)
            let removal = try XCTUnwrap(presented.values.last)
            XCTAssertEqual(removal.operation, .remove)
            XCTAssertTrue(removal.isOneTime)
            XCTAssertFalse(removal.removesFile)
            XCTAssertEqual(removal.grantLimit, limit)
            XCTAssertEqual(removal.durationOptions, [.halfHour, .oneDay, .sevenDays, config.grantLimit.duration])
            XCTAssertEqual(removal.durationOptions.last, config.grantLimit.duration)
            XCTAssertEqual(GrantScope.allCases.filter(removal.allows), [.once])
            XCTAssertEqual(GrantDuration.allCases.filter(removal.allows), [])
            XCTAssertFalse(removal.allows(config.grantLimit.duration))

            let beforeMissing = presented.values.count
            try keyotter("rm", "-v", "default", "--file", "gone.yaml", "--all", expecting: 1)
            XCTAssertEqual(presented.values.count, beforeMissing + 1)
            let missing = try XCTUnwrap(presented.values.last)
            XCTAssertEqual(missing.operation, .remove)
            XCTAssertTrue(missing.isOneTime)
            XCTAssertTrue(missing.removesFile)
            XCTAssertEqual(missing.risk, .asset)
            XCTAssertTrue(missing.facts.contains { $0.contains("加密文件已不在磁盘上") })
            XCTAssertEqual(missing.grantLimit, limit)
            XCTAssertEqual(missing.durationOptions, [.halfHour, .oneDay, .sevenDays, config.grantLimit.duration])
            XCTAssertEqual(missing.durationOptions.last, config.grantLimit.duration)
            XCTAssertEqual(GrantScope.allCases.filter(missing.allows), [.once])
            XCTAssertEqual(GrantDuration.allCases.filter(missing.allows), [])
            XCTAssertFalse(missing.allows(config.grantLimit.duration))

            let beforePush = presented.values.count
            try keyotter("sync", "-v", "work", "--allow-delete", expecting: 1)
            XCTAssertEqual(presented.values.count, beforePush + 1)
            let push = try XCTUnwrap(presented.values.last)
            XCTAssertEqual(push.operation, .push)
            XCTAssertTrue(push.isOneTime)
            XCTAssertEqual(push.grantLimit, limit)
            XCTAssertEqual(push.durationOptions, [.halfHour, .oneDay, .sevenDays, config.grantLimit.duration])
            XCTAssertEqual(push.durationOptions.last, config.grantLimit.duration)
            XCTAssertEqual(GrantScope.allCases.filter(push.allows), [.once])
            XCTAssertEqual(GrantDuration.allCases.filter(push.allows), [])
            XCTAssertFalse(push.allows(config.grantLimit.duration))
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
            XCTAssertTrue(GrantScope.allCases.allSatisfy { summary.note(for: $0, lasting: .halfHour).contains("不保留免弹授权") })
            let view = ApprovalView(request: request) { _ in }
            XCTAssertEqual([view.unavailableReason(GrantScope.host), view.unavailableReason(GrantDuration.halfHour)], [reason, reason])
            XCTAssertEqual(NSHostingView(rootView: view).fittingSize.width, 520)
        }
    }
}
