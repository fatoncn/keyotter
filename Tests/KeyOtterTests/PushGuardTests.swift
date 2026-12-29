import XCTest
@testable import KeyOtterApp
@testable import KeyOtterCore

/// Writes that do not push, and `keyotter sync`.
final class ManualPushTests: RemovalTestCase {
    func testNothingIsPushedWhenTheCallerSaysSo() throws {
        try setUpBothKeys()
        try makeRepository(work, remote: bare)
        for isRunning in [false, true] {
            if isRunning { try startService() }
            try set("a.yaml", isRunning ? "NEW" : "ONE")
            try waitForPush()
            let count = try subjects(bare).count
            let no = ["KEYOTTER_NO_PUSH": " True\n"]
            try keyotter("set", "-v", "work", "--file", "b\(isRunning).yaml", "--name", "x", "--no-push", "ONE")
            try keyotter("set", "-v", "work", "--file", "c.yaml", "--name", "x", "--risk", "config", "K\(isRunning ? 1 : 0)", with: ["KEYOTTER_NO_PUSH": "1"])
            try keyotter("meta", "-v", "work", "--file", "a.yaml", "ONE", "--desc", "d\(isRunning)", with: no)
            try keyotter("risk", "-v", "work", "--file", "a.yaml", "ONE", "asset", "--no-push")
            try keyotter("rm", "-v", "work", "--file", "c.yaml", "K\(isRunning ? 1 : 0)", with: ["KEYOTTER_NO_PUSH": "yes"])
            var commits = 5
            if isRunning {
                // These take the master key, so the app writes and would push.
                try keyotter("set", "-v", "work", "--file", "a.yaml", "ONE", "--no-push")
                try keyotter("risk", "-v", "work", "--file", "a.yaml", "ONE", "standard", with: no)
                try keyotter("set", "-v", "work", "--file", "a.yaml", "--name", "x", "GONE", "--no-push")
                try keyotter("rm", "-v", "work", "--file", "a.yaml", "GONE", "--no-push")
                commits = 8  // the level was `asset` already
            }
            XCTAssertEqual(try subjects().count, count + commits)
            try assertNotPushed(count)
            if isRunning { XCTAssertEqual(sync.note, "有 8 个提交待推送") }
            // Is about writes only, and asking by hand comes first.
            let output = try keyotter("sync", "-v", "work", with: ["KEYOTTER_NO_PUSH": "1"])
            XCTAssertEqual([output.stdout, output.stderr], ["work：已推送 \(commits) 个提交\n", ""])
            XCTAssertEqual(try subjects(bare), try subjects())
            XCTAssertEqual(try keyotter("sync", "-v", "work").stdout, "work：已与远端同步\n")
            for value in ["0", "false", "NO", ""] {
                try keyotter("meta", "-v", "work", "--file", "a.yaml", "ONE", "--desc", "e\(isRunning)\(value)", with: ["KEYOTTER_NO_PUSH": value])
                try waitForPush()
            }
        }
    }

    func testATypoInTheVariableIsAMistake() throws {
        try setUpBothKeys()
        try set("a.yaml", "ONE", "--risk", "config")
        let before = try settings()
        for value in ["ture", "2"] {
            for arguments in [["set", "--name", "x", "TWO"], ["meta", "ONE", "--desc", "d"], ["risk", "ONE", "asset"], ["rm", "ONE"], ["rm", "ONE", "--no-push"]] {
                let output = try start(
                    Self.cliPath, [arguments[0], "-v", "work", "--file", "a.yaml"] + arguments.dropFirst(), input: "v", environment: ["KEYOTTER_NO_PUSH": value]
                )()
                XCTAssertEqual(output.status, 2, "\(arguments)")
                XCTAssertTrue(output.stderr.contains("KEYOTTER_NO_PUSH 只能是"), output.stderr)
            }
        }
        XCTAssertEqual(try settings(), before)
    }

    /// `--reason $EMPTY --no-push`, as a script may put it together, must not turn into a push.
    func testAForgottenValueDoesNotSwallowTheSwitch() throws {
        try setUpBothKeys()
        try makeRepository(work, remote: bare)
        for key in ["ONE", "TWO"] { try set("a.yaml", key, "--risk", "config") }
        try waitForPush()
        let (saved, count) = (try settings(), try subjects().count)
        let vault = ["-v", "work", "--file", "a.yaml"]
        // Typed, and without `+` inside the literal: older compilers give up on inferring it.
        func onVault(_ command: String, _ rest: [String]) -> [String] { [command] + vault + rest }
        let cases: [(String, [String])] = [
            ("--reason", onVault("set", ["--name", "x", "--reason", "--no-push", "ONE"])),
            ("--scope", onVault("set", ["--name", "x", "--scope", "--no-push", "ONE"])),
            ("--risk", onVault("set", ["--name", "x", "--risk", "--no-push", "ONE"])),
            ("--name", onVault("set", ["--name", "--no-push", "ONE"])),
            ("--file", ["set", "-v", "work", "--file", "--no-push", "--name", "x", "ONE"]),
            ("-v", ["set", "-v", "--no-push", "--file", "a.yaml", "--name", "x", "ONE"]),
            ("-p", ["set", "-v", "work", "-p", "--no-push", "-e", "dev", "--name", "x", "ONE"]),
            ("-e", ["set", "-v", "work", "-p", "web", "-e", "--no-push", "--name", "x", "ONE"]),
            ("--reason", onVault("risk", ["ONE", "asset", "--reason", "--no-push"])),
            ("--reason", onVault("rm", ["ONE", "--reason", "--no-push"])),
            ("--reason", onVault("rm", ["--reason", "--no-push", "ONE", "--all"])),
            ("--reason", onVault("rm", ["--reason", "--all", "ONE"])),
            ("--desc", onVault("meta", ["ONE", "--desc", "--no-push"])),
            ("--name", onVault("meta", ["ONE", "--name", "--clear-desc", "x"])),
            ("--reason", ["sync", "-v", "work", "--reason", "--allow-delete", "x"]),
            ("-v", ["sync", "-v", "--all"]),
            ("--reason", onVault("run", ["--reason", "--pristine", "--", "/usr/bin/true"]))
        ]
        for (option, arguments) in cases {
            let output = try start(Self.cliPath, arguments, input: "v", environment: environment)()
            XCTAssertEqual(output.status, 2, "\(arguments)")
            XCTAssertTrue(output.stderr.hasPrefix("keyotter: \(option) 缺少取值\n"), "\(arguments) \(output.stderr.prefix(100))")
        }
        XCTAssertEqual(try settings(), saved)
        XCTAssertEqual(try subjects().count, count)
    }

    /// Unlike the pushes that follow a write, which go on without the log.
    func testNothingIsSyncedWithoutTheLog() throws {
        try setUpBothKeys()
        try makeRepository(work, remote: bare)
        let syncs = { [store] () throws -> [AuditEvent] in try store.auditLog.entries(limit: 100).events.filter { $0.action == .sync } }
        for isRunning in [false, true] {
            if isRunning { try startService() }
            try set("a.yaml", "ONE", "--no-push")
            if isRunning {
                // A commit to make up for, which must not happen either.
                try write("", to: work + "/.git/MERGE_HEAD")
                try keyotter("meta", "-v", "work", "--file", "a.yaml", "ONE", "--desc", "d")
                XCTAssertEqual(unlink(work + "/.git/MERGE_HEAD"), 0)
            }
            let (pushed, committed, logged) = (try subjects(bare).count, try subjects().count, try syncs().count)
            XCTAssertEqual(chmod(store.auditLog.path, 0o644), 0)
            let refused = try keyotter("sync", "-v", "work", expecting: 1)
            XCTAssertTrue(refused.stderr.contains("无法写入调用日志，已拒绝同步"), refused.stderr)
            if isRunning { XCTAssertThrowsError(try service.pushToConfirm(vaultName: "work")) }
            XCTAssertEqual(try subjects(bare).count, pushed)
            XCTAssertEqual(try subjects().count, committed)
            XCTAssertEqual(chmod(store.auditLog.path, 0o600), 0)
            try keyotter("sync", "-v", "work")
            XCTAssertEqual(try subjects(bare), try subjects())
            XCTAssertEqual(try syncs().dropFirst(logged).map(\.source), [isRunning ? .agent : .cli])
            XCTAssertEqual(try syncs().last?.vault, "work")
        }

        // Broken while the user is asked, by the CLI and in the menu.
        try keyotter("rm", "-v", "work", "--file", "a.yaml", "--all")
        let count = try subjects(bare).count
        let pending = try XCTUnwrap(service.pushToConfirm(vaultName: "work"))
        whileAsked { [store] in chmod(store.auditLog.path, 0o644) }
        XCTAssertTrue(try keyotter("sync", "-v", "work", "--allow-delete", expecting: 1).stderr.contains("已拒绝同步"))
        XCTAssertThrowsError(try service.push(pending))
        XCTAssertEqual(try subjects(bare).count, count)
        try git("push", "--quiet", "origin", "main")
        try set("b.yaml", "ONE")
        try waitForPush()
    }

    /// An app from before 1.2.0 ignores fields it does not know. It must not push all the same, so it must not understand the request.
    func testAnEarlierAppRefusesInsteadOfPushing() throws {
        enum EarlierRequest: Codable {
            case set(file: String, key: String, value: String, meta: MetaChange?, risk: RiskLevel?, hints: RequestHints)
            case risk(file: String, change: RiskChange, hints: RequestHints)
            case sync(VaultChange)
        }
        let change = VaultChange(.set, vault: "/v/a.yaml", key: "K", touchesFile: true, touchesSettings: false)
        let writes: [AgentRequest] = [
            .set(file: "/v/a.yaml", key: "K", value: "v", meta: nil, risk: nil, hints: RequestHints()),
            .risk(file: "/v/a.yaml", change: RiskChange(key: "K", level: .asset), hints: RequestHints()), .sync(change)
        ]
        for write in writes {
            XCTAssertNoThrow(try JSONDecoder().decode(EarlierRequest.self, from: JSONEncoder().encode(write)))
            let data = try JSONEncoder().encode(AgentRequest.noPush(write))
            XCTAssertThrowsError(try JSONDecoder().decode(EarlierRequest.self, from: data))
            guard case .noPush = try JSONDecoder().decode(AgentRequest.self, from: data) else { return XCTFail("lost on the way") }
        }

        // Such an app hangs up. The write is done, but the CLI neither commits nor pushes past it.
        try setUpBothKeys()
        try makeRepository(work, remote: bare)
        let server = try SocketServer(path: store.socketPath) { fd in _ = try? Frame.receive(EarlierRequest.self, from: fd) }
        let output = try keyotter("set", "-v", "work", "--file", "a.yaml", "--name", "x", "--no-push", "ONE")
        server.stop()
        XCTAssertTrue(output.stderr.contains("已写入，但 Git 同步没有完成"), output.stderr)
        XCTAssertEqual(try subjects(), [])
        XCTAssertEqual(try keys("a.yaml"), ["ONE"])
    }

    func testWhichVaultsAreSynced() throws {
        try setUpBothKeys()
        try makeRepository(work, remote: bare)
        try makeRepository(personal, remote: directory + "/personal.git")
        for isRunning in [false, true] {
            if isRunning { try startService() }
            for vault in ["work", "default"] { try keyotter("set", "-v", vault, "--file", "a\(isRunning).yaml", "--name", "x", "--no-push", "ONE") }
            for arguments in [["sync"], ["sync", "-v", "work", "--all"], ["sync", "work"]] {
                XCTAssertEqual(try start(Self.cliPath, arguments, environment: environment)().status, 2, "\(arguments)")
            }
            XCTAssertTrue(try keyotter("sync", expecting: 2).stderr.contains("请用 -v <密钥库> 指定要同步的密钥库，或用 --all"))
            let inside = try start(Self.cliPath, ["sync"], environment: environment, directory: work)()
            XCTAssertEqual(inside.stdout, "work：已推送 1 个提交\n", inside.stderr)
            XCTAssertEqual(try keyotter("sync", "--all").stdout, "default：已推送 1 个提交\nwork：已与远端同步\n")
            XCTAssertEqual(try subjects(directory + "/personal.git"), try subjects(personal))
        }
        XCTAssertEqual(rename(bare, bare + "-away"), 0)
        try keyotter("set", "-v", "work", "--file", "z.yaml", "--name", "x", "--no-push", "ONE")
        let failed = try keyotter("sync", "--all", expecting: 1)
        XCTAssertEqual(failed.stdout, "default：已与远端同步\n")
        XCTAssertTrue(failed.stderr.contains("work：推送失败：找不到远端仓库"), failed.stderr)
        XCTAssertEqual(sync.failure, "推送失败：找不到远端仓库", "the menu knows as well")
        XCTAssertEqual(rename(bare + "-away", bare), 0)

        try git("remote", "remove", "origin", in: personal)
        XCTAssertEqual(try keyotter("sync", "--all").stdout, "default：仅本地（未绑定远端仓库），已跳过\nwork：已推送 1 个提交\n")
        XCTAssertTrue(try keyotter("sync", "-v", "default", expecting: 1).stderr.contains("无法推送"))
        XCTAssertEqual(try keyotter("config", "--unbind-vault", "default").status, 0)
        XCTAssertEqual(try keyotter("sync").stdout, "work：已与远端同步\n", "the only one")
    }
}

/// Commits that delete something wait for a person.
final class PushGuardTests: RemovalTestCase {
    private var repository: VaultRepository { get throws { try XCTUnwrap(VaultRepository(work, environment: environment)) } }

    /// `a.yaml` with three variables and `b.yaml` with one, all at the remote.
    private func setUpVaults() throws {
        try setUpBothKeys()
        try makeRepository(work, remote: bare)
        if service == nil { try startService() }
        for key in ["ONE", "TWO", "THREE"] { try set("a.yaml", key) }
        try set("b.yaml", "ONE")
        try waitForPush()
    }

    func testAFileDeletedByHandIsNotPublishedByTheNextWrite() throws {
        try setUpVaults()
        for isRunning in [true, false] {
            if !isRunning { service.stop() }
            let count = try subjects(bare).count
            let gone = isRunning ? "b.yaml" : "c.yaml"
            if !isRunning {
                try keyotter("set", "-v", "work", "--file", gone, "--name", "x", "--no-push", "ONE")
                try git("push", "--quiet", "origin", "main")
            }
            let pushed = isRunning ? count : count + 1
            try git("rm", "--quiet", gone)
            try commitByHand("by hand")
            let output = try keyotter("set", "-v", "work", "--file", "conf.yaml", "--name", "x", "--risk", "config", "FLAG\(isRunning)")
            XCTAssertEqual(output.stdout, "已明文写入配置 FLAG\(isRunning)\n")
            XCTAssertEqual(output.stderr.split(separator: "\n").count, 1, output.stderr)
            XCTAssertTrue(output.stderr.contains("自动推送已暂停（删 1 个文件 / 1 个键）"), output.stderr)
            XCTAssertTrue(output.stderr.contains("keyotter sync -v work"), output.stderr)
            XCTAssertEqual(try subjects().first, "keyotter: set conf.yaml (FLAG\(isRunning))", "committed all the same")
            try assertNotPushed(pushed)
            // Not even when it is asked for directly.
            let head = try git("rev-parse", "HEAD")
            try keyotter("--internal-git-push", "work", head, "refs/heads/main", "origin", "refs/heads/main", expecting: 1)
            XCTAssertEqual(try subjects(bare).count, pushed)
            if isRunning {
                XCTAssertEqual(sync.state, .held)
                XCTAssertNil(sync.failure)
                XCTAssertEqual(VaultSyncStatus.headline([sync]), "work 待确认推送（含删除，待推 2）")
                XCTAssertTrue(try cli("status").stdout.contains("\n云同步 work：待确认推送：删 1 个文件 / 1 个键，已暂停自动推送（2 个提交待推送）\n"))
                service.retrySync(vaultName: "work")
                try assertNotPushed(pushed)
                waitUntil("the end of the retry") { sync.state == .held }
            }
            try git("push", "--quiet", "origin", "main")
        }
    }

    func testAFileMissingFromTheDirectoryHoldsUpEverything() throws {
        try setUpVaults()
        let count = try subjects(bare).count
        for isStaged in [false, true] {
            if isStaged { try git("rm", "--quiet", "b.yaml") } else { XCTAssertEqual(unlink(work + "/b.yaml"), 0) }
            let output = try keyotter("meta", "-v", "work", "--file", "a.yaml", "ONE", "--desc", "d\(isStaged)")
            XCTAssertTrue(output.stderr.contains("自动推送已暂停（工作区有 1 个文件被删但未提交）"), output.stderr)
            XCTAssertEqual(try files(), ["M .keyotter.json"])
            try assertNotPushed(count)
            for options in [[], ["--allow-delete"]] {
                let refused = try start(Self.cliPath, ["sync", "-v", "work"] + options, environment: environment)()
                XCTAssertEqual(refused.status, 1)
                XCTAssertTrue(refused.stderr.contains("b.yaml") && refused.stderr.contains("git restore"), refused.stderr)
            }
            XCTAssertEqual(try subjects(bare).count, count)
            try git("restore", "--staged", "--worktree", "b.yaml")
            try keyotter("sync", "-v", "work")
            XCTAssertEqual(try subjects(bare), try subjects())
            try git("push", "--quiet", "--force", "origin", "HEAD~1:main")
        }
        XCTAssertFalse(presented.values.contains { $0.operation == .push })
    }

    func testOneVariableGoesAlongAndTwoDoNot() throws {
        try setUpVaults()
        let first = try keyotter("rm", "-v", "work", "--file", "a.yaml", "ONE")
        XCTAssertEqual(first.stderr, "")
        try waitForPush()

        // Moving a variable to `config` and back deletes nothing.
        let moved = try keyotter("risk", "-v", "work", "--file", "a.yaml", "TWO", "config", "--no-push")
        XCTAssertEqual(moved.stderr, "")
        XCTAssertEqual(try repository.deletions(of: repository.currentPush()), VaultDeletions())
        try keyotter("risk", "-v", "work", "--file", "a.yaml", "TWO", "standard")
        try waitForPush()

        let count = try subjects(bare).count
        try set("a.yaml", "FOUR")
        try set("conf.yaml", "FLAG", "--risk", "config")
        try waitForPush()
        // One is encrypted and one is not. Together they are two.
        try keyotter("rm", "-v", "work", "--file", "a.yaml", "FOUR", "--no-push")
        XCTAssertEqual(sync.state, .pending)
        let second = try keyotter("rm", "-v", "work", "--file", "conf.yaml", "FLAG")
        XCTAssertTrue(second.stderr.contains("自动推送已暂停（删 0 个文件 / 2 个键）"), second.stderr)
        try assertNotPushed(count + 2)
        XCTAssertEqual(try repository.deletions(of: repository.currentPush()).keys, ["a.yaml (FOUR)", "conf.yaml (FLAG)"])
        XCTAssertEqual(sync.state, .held)
    }

    func testDeletionsArePublishedOnceTouchIDConfirmsThem() throws {
        try setUpVaults()
        try keyotter("rm", "-v", "work", "--file", "b.yaml", "--all")
        let count = try subjects(bare).count
        let refused = try keyotter("sync", "-v", "work", expecting: 1)
        for part in ["删除 1 个文件：b.yaml", "净删 1 个键：b.yaml (ONE)", "--allow-delete"] { XCTAssertTrue(refused.stderr.contains(part), refused.stderr) }
        XCTAssertFalse(presented.values.contains { $0.operation == .push })
        decide(.deny)
        try keyotter("sync", "-v", "work", "--allow-delete", expecting: 1)
        decide(.session)
        try keyotter("sync", "-v", "work", "--allow-delete", expecting: 1)
        XCTAssertEqual(try subjects(bare).count, count)

        let unseals = sealer.recipients.values.count
        decide(.once)
        let output = try keyotter("sync", "-v", "work", "--allow-delete", "--reason", "清理")
        XCTAssertEqual(output.stdout, "work：已推送 1 个提交\n", output.stderr)
        XCTAssertEqual(try subjects(bare), try subjects())
        XCTAssertEqual(sealer.recipients.values.count, unseals + 1)
        let request = try XCTUnwrap(presented.values.last)
        XCTAssertEqual(request.operation, .push)
        XCTAssertEqual(request.facts, ["密钥库 work → origin 的 main 分支", "待推送 1 个提交", "删除 1 个文件：b.yaml", "净删 1 个键：b.yaml (ONE)"])
        XCTAssertEqual(request.hints.reason, "清理")
        XCTAssertEqual(sync.state, .synced)
        XCTAssertEqual(try store.auditLog.entries(limit: 1).events.map(\.action), [.sync])

        // Without the app nobody can be asked.
        try keyotter("rm", "-v", "work", "--file", "a.yaml", "--all")
        service.stop()
        XCTAssertTrue(try keyotter("sync", "-v", "work", expecting: 1).stderr.contains("删除 1 个文件：a.yaml"))
        XCTAssertTrue(try keyotter("sync", "-v", "work", "--allow-delete", expecting: 1).stderr.contains("KeyOtter.app 没有运行"))
        XCTAssertEqual(try subjects(bare).count, count + 1)
    }

    /// What was confirmed is what goes, not what has been added since.
    func testAConfirmationCoversNothingElse() throws {
        try setUpVaults()
        try keyotter("rm", "-v", "work", "--file", "b.yaml", "--all")
        let pending = try XCTUnwrap(service.pushToConfirm(vaultName: "work"))
        let count = try subjects(bare).count
        XCTAssertEqual(unlink(work + "/a.yaml"), 0)
        XCTAssertThrowsError(try service.push(pending))
        XCTAssertEqual(try subjects(bare).count, count)
        try git("restore", "a.yaml")
        try git("rm", "--quiet", "a.yaml")
        try commitByHand("more")
        try service.push(pending)
        XCTAssertEqual(try git("rev-parse", "main", in: bare), try git("rev-parse", "HEAD~1"), "without the later commit")
        XCTAssertEqual(sync.state, .held)
    }

    /// Not having pushed must not pass for having pushed.
    func testATargetThatGoesWhileTheUserIsAskedIsAnError() throws {
        try setUpVaults()
        try keyotter("rm", "-v", "work", "--file", "b.yaml", "--all")
        let (count, pending) = (try subjects(bare).count, try XCTUnwrap(service.pushToConfirm(vaultName: "work")))
        let git = { [self] (arguments: [String]) in _ = try? start("/usr/bin/git", ["-C", work] + arguments, environment: environment)() }
        for (change, undo) in [
            (["remote", "rename", "origin", "gone"], ["remote", "rename", "gone", "origin"]),
            (["config", "branch.main.remote", "."], ["config", "--unset", "branch.main.remote"])
        ] {
            whileAsked { git(change) }
            let output = try keyotter("sync", "-v", "work", "--allow-delete", expecting: 1)
            XCTAssertEqual(output.stdout, "")
            XCTAssertTrue(output.stderr.contains("没有推送"), output.stderr)
            XCTAssertThrowsError(try service.push(pending), "the menu says so as well")
            XCTAssertEqual(try store.auditLog.entries(limit: 1).events.map(\.result), [.error])
            XCTAssertEqual(try subjects(bare).count, count)
            git(undo)
        }
        // Pushed by hand meanwhile: nothing is left to do, and that is fine.
        whileAsked { git(["push", "--quiet", "origin", "main"]) }
        XCTAssertEqual(try keyotter("sync", "-v", "work", "--allow-delete").stdout, "work：已与远端同步\n")
        XCTAssertEqual(try subjects(bare), try subjects())
    }

    /// With nothing known of the remote branch, every deletion on the way counts.
    func testABranchThatIsNewAtTheRemote() throws {
        try setUpBothKeys()
        try makeRepository(work, remote: bare)
        for key in ["ONE", "TWO"] { try set("a.yaml", key, "--risk", "config", "--no-push") }
        try set("b.yaml", "ONE", "--no-push")
        XCTAssertEqual(try repository.deletions(of: repository.currentPush()), VaultDeletions())
        try git("rm", "--quiet", "b.yaml")
        try commitByHand("by hand")
        XCTAssertEqual(try repository.deletions(of: repository.currentPush()).files, ["b.yaml"])
        let output = try keyotter("meta", "-v", "work", "--file", "a.yaml", "ONE", "--desc", "d")
        XCTAssertTrue(output.stderr.contains("自动推送已暂停"), output.stderr)
        try assertNotPushed(0)
    }

    func testNamesAreComparedWithoutDecrypting() throws {
        try setUpVaults()
        // A damaged vault has lost all of its variables, and a rename is a deletion for whoever goes by the name.
        try write("broken", to: work + "/a.yaml")
        try git("mv", "b.yaml", "renamed.yaml")
        XCTAssertEqual(try repository.deletions(of: nil).uncommitted, ["b.yaml"])
        try git("add", ".")
        try commitByHand("by hand")
        let unseals = sealer.recipients.values.count
        let found = try repository.deletions(of: repository.currentPush())
        XCTAssertEqual(found.files, ["b.yaml"])
        XCTAssertEqual(found.keys, ["a.yaml (ONE)", "a.yaml (THREE)", "a.yaml (TWO)", "b.yaml (ONE)"])
        XCTAssertEqual(sealer.recipients.values.count, unseals)
    }

    func testARemoteAddressIsNeverShown() {
        let push = VaultPush(commit: "c", branch: "refs/heads/main", remote: "https://user:canary@example.invalid/x.git", remoteBranch: "refs/heads/main")
        let facts = PendingPush(vaultName: "work", push: push, count: 1, deletions: VaultDeletions(files: (0..<30).map { "f\($0)\n.yaml" })).facts
        XCTAssertEqual(facts[0], "密钥库 work → 远端 的 main 分支")
        XCTAssertFalse(facts.joined().contains("canary") || facts.joined().contains("\n"))
        XCTAssertTrue(facts[2].hasSuffix(" 等 30 个"))
    }

    @MainActor
    func testTheMenuAsksOnlyWhenSomethingIsDeleted() async throws {
        try setUpVaults()
        let delegate = AppDelegate(service: service, pasteboard: NSPasteboard.withUniqueName())
        let asked = Recorder<PendingPush>()
        nonisolated(unsafe) var answer = false
        delegate.confirmPush = { asked.append($0); return answer }
        let click = { [self] (title: String) in
            let menu = NSMenu()
            delegate.fill(menu, for: service.status, config: service.config, hotKey: .off, startsAtLogin: false, version: "")
            let syncs = try XCTUnwrap(menu.items.first { $0.title.hasPrefix("云同步：") }?.submenu)
            let item = try XCTUnwrap(syncs.items.first { $0.title == title }, title)
            _ = delegate.perform(try XCTUnwrap(item.action), with: item)
        }
        let eventually = { (what: String, condition: () throws -> Bool) async throws in
            let deadline = monotonicNow() + 15
            while try !condition() {
                guard monotonicNow() < deadline else { return XCTFail("timed out: \(what)") }
                try await Task.sleep(nanoseconds: 20_000_000)
            }
        }
        try keyotter("meta", "-v", "work", "--file", "a.yaml", "ONE", "--desc", "d", "--no-push")
        try click("立即推送 work")
        try await eventually("a plain push") { try self.subjects(self.bare) == self.subjects() && self.sync.state == .synced }
        XCTAssertEqual(asked.values.count, 0)

        try keyotter("rm", "-v", "work", "--file", "b.yaml", "--all")
        let count = try subjects(bare).count
        try click("立即推送 work…")
        try await eventually("the question") { asked.values.count == 1 }
        try await Task.sleep(nanoseconds: 700_000_000)
        XCTAssertEqual(try subjects(bare).count, count, "cancelled")
        let alert = AppDelegate.pushAlert(asked.values[0])
        XCTAssertEqual(alert.buttons.map(\.title), ["取消", "确认推送"])
        for part in ["work", "main", "待推送 1 个提交", "b.yaml"] { XCTAssertTrue(alert.informativeText.contains(part), alert.informativeText) }
        answer = true
        try click("立即推送 work…")
        try await eventually("the push") { try self.subjects(self.bare) == self.subjects() && self.sync.state == .synced }
    }
}
