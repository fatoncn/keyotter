import XCTest
@testable import KeyOtterApp
@testable import KeyOtterCore

/// Real `git` with bare repositories next to the vaults as remotes. Nothing here uses the network or the user's Git settings.
class GitTestCase: MultiKeyTestCase {
    var home: String { directory + "/home" }
    var bare: String { directory + "/origin.git" }
    var environment: [String: String] { ["HOME": home] }

    override func setUpWithError() throws {
        try super.setUpWithError()
        try makeDirectory(home)
    }

    @discardableResult
    func git(_ arguments: String..., in place: String? = nil, expecting status: Int32 = 0, line: UInt = #line) throws -> String {
        let output = try start("/usr/bin/git", ["-C", place ?? work] + arguments, environment: environment)()
        XCTAssertEqual(output.status, status, output.stderr, line: line)
        return output.stdout.trimmingCharacters(in: .newlines)
    }

    func makeRepository(_ root: String, remote: String? = nil) throws {
        try makeDirectory(root)
        try git("init", "--quiet", "--initial-branch=main", in: root)
        guard let remote else { return }
        try git("init", "--quiet", "--bare", "--initial-branch=main", remote, in: root)
        try git("remote", "add", "origin", remote, in: root)
    }

    func subjects(_ place: String? = nil) throws -> [String] {
        let place = place ?? work
        guard try start("/usr/bin/git", ["-C", place, "rev-parse", "-q", "--verify", "main"], environment: environment)().status == 0 else { return [] }
        return try git("log", "--format=%s", "main", in: place).split(separator: "\n").map(String.init)
    }

    func files(_ revision: String = "HEAD") throws -> [String] {
        try git("show", "--name-status", "--format=", revision).split(separator: "\n").map { $0.replacingOccurrences(of: "\t", with: " ") }
    }

    func waitUntil(_ what: String, line: UInt = #line, _ condition: () throws -> Bool) rethrows {
        let deadline = monotonicNow() + 15
        while try !condition() {
            guard monotonicNow() < deadline else { return XCTFail("timed out: \(what)", line: line) }
            usleep(20_000)
        }
    }

    func write(_ text: String, to path: String) throws { try text.write(toFile: path, atomically: true, encoding: .utf8) }
}

private extension VaultRepository {
    func push(timeout: TimeInterval = pushTimeout) throws {
        if let push = try currentPush() { try self.push(push, timeout: timeout) }
    }
}

final class VaultRepositoryTests: GitTestCase {
    private var repository: VaultRepository { get throws { try XCTUnwrap(VaultRepository(work, environment: environment)) } }

    private func change(_ name: String = "a.yaml", _ action: VaultChange.Action = .set, key: String? = "ONE", settings: Bool = true) -> VaultChange {
        VaultChange(action, vault: work + "/" + name, key: key, touchesFile: true, touchesSettings: settings)
    }

    func testOnlyTheTopLevelCounts() throws {
        try makeDirectory(work)
        XCTAssertNil(VaultRepository(work, environment: environment), "no repository at all")
        try makeRepository(directory + "/project")
        let inner = directory + "/project/vaults"
        try makeDirectory(inner)
        XCTAssertNil(VaultRepository(inner, environment: environment), "part of an outer one")
        // Looks like a repository, but git passes over it and finds the outer one.
        try makeDirectory(inner + "/.git")
        XCTAssertNil(VaultRepository(inner, environment: environment))

        try makeRepository(work)
        XCTAssertNotNil(VaultRepository(work, environment: environment))
        XCTAssertEqual(symlink(work, directory + "/link"), 0)
        XCTAssertNotNil(VaultRepository(directory + "/link", environment: environment))
        XCTAssertNotNil(VaultRepository(work, environment: environment.merging(["GIT_DIR": "/x"]) { $1 }), "variables do not mislead it")
    }

    func testCommitsNothingButWhatWasWritten() throws {
        try makeRepository(work)
        for name in ["a.yaml", "old.yaml", ".keyotter.json"] { try write("1", to: work + "/" + name) }
        try git("add", ".")
        try git("-c", "user.name=x", "-c", "user.email=x@localhost", "commit", "--quiet", "-m", "first")
        // A hook must neither run nor add anything.
        try write("#!/bin/sh\ntouch \(directory)/ran\ngit add -A\n", to: work + "/.git/hooks/pre-commit")
        XCTAssertEqual(chmod(work + "/.git/hooks/pre-commit", 0o755), 0)
        try git("config", "commit.gpgSign", "true")
        try write("2", to: work + "/a.yaml")
        try write("2", to: work + "/old.yaml")
        try write("staged", to: work + "/staged.txt")
        try git("add", "staged.txt")
        try write("dirt", to: work + "/dirt.txt")
        XCTAssertTrue(try repository.commit(change()).isNew)
        XCTAssertEqual(try files(), ["M a.yaml"])
        XCTAssertEqual(try git("status", "--short"), " M old.yaml\nA  staged.txt\n?? dirt.txt")
        XCTAssertEqual(try git("log", "-1", "--format=%s|%an|%ae|%cn|%ce"), "keyotter: set a.yaml (ONE)|KeyOtter|keyotter@localhost|KeyOtter|keyotter@localhost")
        XCTAssertFalse(FileManager.default.fileExists(atPath: directory + "/ran"))
        XCTAssertFalse(try repository.commit(change()).isNew, "no empty commit")

        // Patterns are names, a file that is gone goes, and one that git never saw is no mistake.
        try write("1", to: work + "/[ab].yaml")
        XCTAssertTrue(try repository.commit(change("[ab].yaml", settings: false)).isNew)
        XCTAssertEqual(try files(), ["A [ab].yaml"])
        XCTAssertEqual(unlink(work + "/a.yaml"), 0)
        XCTAssertTrue(try repository.commit(change("a.yaml", .risk, key: nil)).isNew)
        XCTAssertEqual(try files(), ["D a.yaml"])
        XCTAssertEqual(try subjects().first, "keyotter: risk a.yaml")
        XCTAssertFalse(try repository.commit(change("never.yaml")).isNew)
        try write("*.env\n", to: work + "/.gitignore")
        try write("1", to: work + "/dev.env")
        XCTAssertFalse(try repository.commit(change("dev.env")).isNew, "ignored on purpose")
        XCTAssertFalse(try repository.commit(VaultChange(.set, vault: directory + "/x.yaml", key: nil, touchesFile: true, touchesSettings: false)).isNew)
        XCTAssertEqual(try git("ls-files", "staged.txt"), "staged.txt", "still staged")
    }

    /// `git mv` alone leaves the old settings file in the last commit. Committing only the new one would publish both.
    func testARenameOfTheSettingsThatIsNotCommittedIsNotSplit() throws {
        try makeRepository(work)
        for name in ["a.yaml", ".nanokey.json"] { try write("1", to: work + "/" + name) }
        try git("add", ".")
        try git("-c", "user.name=x", "-c", "user.email=x@localhost", "commit", "--quiet", "-m", "first")
        var config = KeyOtterConfig()
        try config.bind(VaultBinding("work", work))
        let message = "检测到旧版 .nanokey.json 改名尚未提交，请先执行 git commit 完成迁移"
        let assertRefused = { [self] (line: UInt) in
            try write("2", to: work + "/a.yaml")
            let before = try git("status", "--short")
            for settings in [true, false] { assertThrows(message, line: line) { _ = try self.repository.commit(self.change(settings: settings)) } }
            assertThrows(message, line: line) { try VaultRepository.requireMovable(self.work + "/a.yaml", config, environment: self.environment) }
            XCTAssertEqual(try git("status", "--short"), before, "not even staged", line: line)
            XCTAssertEqual(try subjects(), ["first"], line: line)
        }
        // Renamed without git first, so that the index has the old name as well.
        XCTAssertEqual(rename(work + "/.nanokey.json", work + "/.keyotter.json"), 0)
        try assertRefused(#line)
        try git("add", "-A", "--", ".nanokey.json", ".keyotter.json")
        XCTAssertEqual(try git("ls-files", ".nanokey.json"), "")
        try assertRefused(#line)

        try git("-c", "user.name=x", "-c", "user.email=x@localhost", "commit", "--quiet", "-m", "rename")
        XCTAssertNoThrow(try VaultRepository.requireMovable(work + "/a.yaml", config, environment: environment))
        XCTAssertTrue(try repository.commit(change()).isNew)
        XCTAssertEqual(try git("ls-tree", "--name-only", "HEAD"), ".keyotter.json\na.yaml")
    }

    /// Staged once but never committed, the old name is only in the index.
    func testARenameOfSettingsThatWereOnlyStagedIsNotSplit() throws {
        try makeRepository(work)
        try write("1", to: work + "/a.yaml")
        try git("add", "a.yaml")
        try git("-c", "user.name=x", "-c", "user.email=x@localhost", "commit", "--quiet", "-m", "first")
        try write("1", to: work + "/.nanokey.json")
        try git("add", ".nanokey.json")
        XCTAssertEqual(rename(work + "/.nanokey.json", work + "/.keyotter.json"), 0)
        XCTAssertEqual(try git("ls-tree", "--name-only", "HEAD"), "a.yaml")
        XCTAssertEqual(try git("ls-files"), ".nanokey.json\na.yaml")
        try write("2", to: work + "/a.yaml")
        var config = KeyOtterConfig()
        try config.bind(VaultBinding("work", work))
        let message = "检测到旧版 .nanokey.json 改名尚未提交，请先执行 git commit 完成迁移"
        let before = try git("status", "--short")
        assertThrows(message) { try VaultRepository.requireMovable(self.work + "/a.yaml", config, environment: self.environment) }
        for settings in [true, false] { assertThrows(message) { _ = try self.repository.commit(self.change(settings: settings)) } }
        XCTAssertEqual(try git("status", "--short"), before, "not even staged")
        XCTAssertEqual(try subjects(), ["first"])
    }

    func testTheUsersNameAndHostileFileNames() throws {
        try makeRepository(work)
        try git("config", "user.name", "Demo")
        try git("config", "user.email", "demo@localhost")
        let name = "a\n\u{202E}b.yaml"
        try write("1", to: work + "/" + name)
        XCTAssertTrue(try repository.commit(change(name, settings: false)).isNew)
        XCTAssertEqual(try git("log", "-1", "--format=%an %ae|%B"), "Demo demo@localhost|keyotter: set a\\u{a}\\u{202e}b.yaml (ONE)")
    }

    func testAnUnfinishedMergeIsLeftAlone() throws {
        try makeRepository(work)
        try write("1", to: work + "/a.yaml")
        try write("0000000000000000000000000000000000000000\n", to: work + "/.git/MERGE_HEAD")
        assertThrows("正在合并或变基") { _ = try repository.commit(change()) }
        XCTAssertEqual(try git("ls-files"), "", "not even staged")
        XCTAssertEqual(unlink(work + "/.git/MERGE_HEAD"), 0)
        try write("", to: work + "/.git/index.lock")
        assertThrows("另一个 Git 操作正在进行") { _ = try repository.commit(change()) }
    }

    func testWhereItPushes() throws {
        try makeRepository(work)
        try write("1", to: work + "/a.yaml")
        XCTAssertTrue(try repository.commit(change()).isNew)
        XCTAssertNil(try repository.unpushedCount(), "nowhere to push")
        XCTAssertNoThrow(try repository.push())

        try git("init", "--quiet", "--bare", bare)
        try git("remote", "add", "origin", bare)
        XCTAssertEqual(try repository.unpushedCount(), 1)
        try repository.push()
        XCTAssertEqual(try repository.unpushedCount(), 0)
        XCTAssertEqual(try subjects(bare), ["keyotter: set a.yaml (ONE)"])

        // An upstream comes before `origin`, also under another name.
        let other = directory + "/other.git"
        try git("init", "--quiet", "--bare", other)
        try git("remote", "add", "team", other)
        try git("push", "--quiet", "--set-upstream", "team", "main:vaults")
        try write("2", to: work + "/a.yaml")
        XCTAssertTrue(try repository.commit(change()).isNew)
        XCTAssertEqual(try repository.unpushedCount(), 1)
        try repository.push()
        XCTAssertEqual(try repository.unpushedCount(), 0)
        XCTAssertEqual(try git("rev-parse", "vaults", in: other), try git("rev-parse", "HEAD"))
        XCTAssertEqual(try subjects(bare).count, 1)

        try git("checkout", "--quiet", "--detach")
        XCTAssertNil(try repository.unpushedCount(), "no branch to push to")
        XCTAssertNoThrow(try repository.push())
    }

    func testAPushIsTiedToItsCommit() throws {
        try makeRepository(work, remote: bare)
        let pushes = try ["1", "2", "3"].map {
            try write($0, to: work + "/a.yaml")
            return try XCTUnwrap(repository.commit(change()).push)
        }
        XCTAssertEqual(pushes[2], VaultPush(commit: try git("rev-parse", "main"), branch: "refs/heads/main", remote: "origin", remoteBranch: "refs/heads/main"))
        try git("checkout", "--quiet", "-b", "draft")
        try repository.push(pushes[1])
        XCTAssertEqual(try git("rev-parse", "main", in: bare), pushes[1].commit, "not what came later")
        XCTAssertNoThrow(try repository.push(pushes[0]), "has gone along")

        // Undone, or meant for another place by now.
        try git("branch", "--force", "main", pushes[1].commit)
        try repository.push(pushes[2])
        try git("branch", "--force", "main", pushes[2].commit)
        try git("config", "branch.main.remote", ".")
        try repository.push(pushes[2])
        XCTAssertEqual(try git("for-each-ref", "--format=%(objectname) %(refname)", in: bare), pushes[1].commit + " refs/heads/main")
        try git("config", "--unset", "branch.main.remote")
        try repository.push(pushes[2])
        XCTAssertEqual(try git("rev-parse", "main", in: bare), pushes[2].commit)
    }

    func testABranchThatFollowsALocalOneIsNotPublished() throws {
        try makeRepository(work, remote: bare)
        try write("1", to: work + "/a.yaml")
        XCTAssertTrue(try repository.commit(change()).isNew)
        try repository.push()
        try git("checkout", "--quiet", "--track", "-b", "draft", "main")
        XCTAssertEqual(try git("config", "branch.draft.remote"), ".")
        try write("2", to: work + "/a.yaml")
        XCTAssertTrue(try repository.commit(change()).isNew)
        XCTAssertNil(try repository.unpushedCount())
        try repository.push()
        XCTAssertEqual(try git("for-each-ref", "--format=%(refname)", in: bare), "refs/heads/main")

        // Its upstream is known, although nothing is ever fetched from there.
        let other = directory + "/other.git"
        try git("init", "--quiet", "--bare", other)
        try git("config", "remote.team.url", other)
        try git("config", "branch.draft.remote", "team")
        try repository.push()
        XCTAssertEqual(try git("for-each-ref", "--format=%(refname)", in: bare), "refs/heads/main")
        XCTAssertEqual(try git("rev-parse", "main", in: other), try git("rev-parse", "draft"))

        // Not being able to tell is no reason to take `origin`, nor to report success.
        let opened = try repository
        try write("[", to: work + "/.git/config")
        assertThrows("推送失败：无法读取分支和上游") { try opened.push() }
    }

    func testReasonsNeverQuoteTheRemote() throws {
        try makeRepository(work, remote: bare)
        try write("1", to: work + "/a.yaml")
        XCTAssertTrue(try repository.commit(change()).isNew)
        try repository.push()
        let clone = directory + "/clone"
        try git("clone", "--quiet", bare, clone)
        try write("2", to: clone + "/b.yaml")
        try git("add", ".", in: clone)
        try git("-c", "user.name=x", "-c", "user.email=x@localhost", "commit", "--quiet", "-m", "elsewhere", in: clone)
        try git("push", "--quiet", in: clone)
        try write("3", to: work + "/a.yaml")
        XCTAssertTrue(try repository.commit(change()).isNew)
        XCTAssertThrowsError(try repository.push()) { XCTAssertEqual($0.localizedDescription, "推送失败：远端有新提交，请先拉取合并") }
        try git("fetch", "--quiet", "origin")
        try git("reset", "--quiet", "--hard", "origin/main")
        try write("4", to: work + "/a.yaml")
        XCTAssertTrue(try repository.commit(change()).isNew)
        let hook = bare + "/hooks/pre-receive"
        for (line, reason) in [("Commits must have verified signatures.", "远端要求提交签名，自动提交没有签名"), ("no canary today", "git 退出码 1")] {
            try write("#!/bin/sh\necho '\(line)' >&2\nexit 1\n", to: hook)
            XCTAssertEqual(chmod(hook, 0o755), 0)
            XCTAssertThrowsError(try repository.push()) { XCTAssertEqual($0.localizedDescription, "推送失败：" + reason) }
        }
        try git("remote", "set-url", "origin", directory + "/user:canary@gone.git")
        XCTAssertThrowsError(try repository.push()) { XCTAssertEqual($0.localizedDescription, "推送失败：找不到远端仓库") }
    }

    /// A push that hangs ends with everything it started, and one that leaves a helper behind does not wait for it.
    func testAPushCannotHang() throws {
        try makeRepository(work, remote: bare)
        try write("1", to: work + "/a.yaml")
        XCTAssertTrue(try repository.commit(change()).isNew)
        let hook = work + "/.git/hooks/pre-push"
        // The system scans a program before it runs for the first time, for seconds when the computer is busy. So this one
        // never changes and has run before; what it does is in a file that it reads.
        let script = directory + "/hook.sh"
        try write("", to: script)
        try write("#!/bin/sh\n. \(script)\n", to: hook)
        XCTAssertEqual(chmod(hook, 0o755), 0)
        XCTAssertEqual(try start(hook, [])().status, 0)
        try write("env > \(directory)/environment\necho $$ > \(directory)/pid\nexec sleep 60\n", to: script)
        var began = monotonicNow()
        assertThrows("推送失败：超过 3 秒未完成，已终止") { try repository.push(timeout: 3) }
        XCTAssertLessThan(monotonicNow() - began, 8)
        let pid = try XCTUnwrap(pid_t(String(contentsOfFile: directory + "/pid", encoding: .utf8).trimmingCharacters(in: .newlines)))
        waitUntil("the hook is gone") { kill(pid, 0) != 0 }
        let lines = Set(try String(contentsOfFile: directory + "/environment", encoding: .utf8).split(separator: "\n").map(String.init))
        for (name, value) in SystemProxy.environment() { XCTAssertTrue(lines.contains("\(name)=\(value)"), name) }
        XCTAssertTrue(lines.contains("GIT_TERMINAL_PROMPT=0"))

        // git and the hook go when asked. The child of the hook does not.
        XCTAssertEqual(unlink(directory + "/pid"), 0)
        try write("(trap '' TERM; exec sleep 60) &\necho $! > \(directory)/pid\nwait\n", to: script)
        assertThrows("推送失败：超过 3 秒未完成，已终止") { try repository.push(timeout: 3) }
        let stubborn = try XCTUnwrap(pid_t(String(contentsOfFile: directory + "/pid", encoding: .utf8).trimmingCharacters(in: .newlines)))
        defer { kill(stubborn, SIGKILL) }
        let killed = monotonicNow()
        waitUntil("the stubborn child is gone") { kill(stubborn, 0) != 0 }
        XCTAssertLessThan(monotonicNow() - killed, 5)

        try write("sleep 6 &\nexit 0\n", to: script)
        began = monotonicNow()
        XCTAssertNoThrow(try repository.push())
        XCTAssertLessThan(monotonicNow() - began, 5)
        XCTAssertEqual(try subjects(bare).count, 1)
    }
}

/// The app and the CLI as they are used, one commit for each write.
final class VaultGitSyncTests: GitTestCase {
    private var service: AgentService!
    private let canary = "canary-5f1d"

    override func tearDownWithError() throws {
        service?.stop()
        try super.tearDownWithError()
    }

    private func startService(pushTimeout: TimeInterval = 10) throws {
        service = AgentService(
            store: store, sealer: sealer, sops: SopsAdapter(helperPath: Self.cliPath, helperEnvironment: ["KEYOTTER_DATA_DIR": directory]),
            trust: { _ in true }, approvalTimeout: 20, now: monotonicNow, readChain: { ProcessInspector.chain(from: $0) },
            gitSync: VaultGitSync(environment: environment, pushTimeout: pushTimeout)
        )
        service.approvals.onPresent = { [approvals = service.approvals] in $0.map { approvals.decide($0.id, .once) } }
        try service.start()
    }

    private var sync: VaultSyncStatus { service.status.syncs.first { $0.vaultName == "work" }! }

    private func keyotter(_ arguments: String..., input: String = "", line: UInt = #line) throws {
        let output = try start(Self.cliPath, arguments, input: input, environment: environment)()
        XCTAssertEqual(output.status, 0, output.stderr, line: line)
        XCTAssertFalse(output.stderr.contains("Git 同步"), output.stderr, line: line)
    }

    /// What the menu does once the user has agreed.
    private func confirmPush() throws { try service.push(XCTUnwrap(service.pushToConfirm(vaultName: "work"))) }

    /// Every write, with and without the app. Each is one commit of exactly the files it touched, here and at the remote.
    private func writeEverything() throws {
        try write("dirt", to: work + "/notes.txt")
        var expected: [String] = []
        let check = { [self] (subject: String, touched: [String], line: UInt) in
            expected.insert("keyotter: " + subject, at: 0)
            XCTAssertEqual(try subjects(), expected, line: line)
            XCTAssertEqual(try files(), touched, subject, line: line)
            try waitUntil("push of \(subject)", line: line) { try subjects(bare) == expected }
        }
        try keyotter("set", "-v", "work", "-p", "web", "-e", "dev", "--name", "令牌", "--reason", canary, "ONE", input: canary)
        try check("set web/dev.yaml (ONE)", ["A .keyotter.json", "A web/dev.yaml"], #line)
        try keyotter("set", "-v", "work", "-p", "web", "-e", "dev", "--name", "地址", "--risk", "config", "URL", input: "https://a.example")
        try check("set web/dev.yaml (URL)", ["M .keyotter.json"], #line)
        try keyotter("meta", "-v", "work", "-p", "web", "-e", "dev", "ONE", "--desc", "说明")
        try check("meta web/dev.yaml (ONE)", ["M .keyotter.json"], #line)
        try keyotter("meta", "-v", "work", "-p", "web", "-e", "dev", "ONE", "--clear-desc")
        try check("meta web/dev.yaml (ONE)", ["M .keyotter.json"], #line)
        try keyotter("risk", "-v", "work", "-p", "web", "-e", "dev", "asset")
        try check("risk web/dev.yaml", ["M .keyotter.json"], #line)
        try keyotter("risk", "-v", "work", "-p", "web", "-e", "dev", "asset")
        XCTAssertEqual(try subjects(), expected, "nothing changed, nothing to commit")
        try keyotter("set", "--file", work + "/conf.yaml", "--name", "开关", "--risk", "config", "FLAG", input: "on")
        try check("set conf.yaml (FLAG)", ["M .keyotter.json"], #line)
        try keyotter("risk", "--file", work + "/conf.yaml", "FLAG", "standard")
        try check("risk conf.yaml (FLAG)", ["M .keyotter.json", "A conf.yaml"], #line)
        XCTAssertEqual(try git("status", "--short"), "?? notes.txt")
        for place in [work, bare] {
            XCTAssertFalse(try git("log", "--all", "--patch", "--format=%B", in: place).contains(canary))
        }
    }

    func testWritesWithoutTheApp() throws {
        try setUpBothKeys()
        try makeRepository(work, remote: bare)
        try writeEverything()
        XCTAssertFalse(FileManager.default.fileExists(atPath: personal + "/.git"))
    }

    func testWritesWithTheApp() throws {
        try setUpBothKeys()
        try makeRepository(work, remote: bare)
        try startService()
        try writeEverything()
        // These take the master key, so the app writes.
        let count = try subjects().count
        try keyotter("set", "-v", "work", "-p", "web", "-e", "dev", "ONE", input: canary + "-2")
        XCTAssertEqual(try files(), ["M web/dev.yaml"])
        try keyotter("risk", "-v", "work", "-p", "web", "-e", "dev", "standard")
        XCTAssertEqual(try files(), ["M .keyotter.json"])
        try keyotter("set", "--file", work + "/conf.yaml", "--name", "模式", "MODE", input: "x")
        XCTAssertEqual(try files(), ["M .keyotter.json", "M conf.yaml"])
        // The last variables become `config`, which takes the file away.
        for key in ["MODE", "FLAG"] { try keyotter("risk", "--file", work + "/conf.yaml", key, "config") }
        XCTAssertEqual(try files(), ["M .keyotter.json", "D conf.yaml"])
        XCTAssertEqual(try subjects().prefix(2), ["keyotter: risk conf.yaml (FLAG)", "keyotter: risk conf.yaml (MODE)"])
        XCTAssertEqual(try subjects().count, count + 5)
        waitUntil("the last push waits for a person") { sync.state == .held }
        try confirmPush()
        try waitUntil("the last push") { try subjects(bare) == subjects() && sync.state == .synced }
        XCTAssertFalse(try git("log", "--patch", "--format=%B", in: bare).contains(canary))
        XCTAssertTrue(try cli("status").stdout.contains("\n云同步 default：仅本地（未初始化 Git）\n云同步 work：已与远端同步\n"))
        XCTAssertEqual(try git("status", "--short"), "?? notes.txt")
    }

    func testDirectoriesThatAreNoTopLevelAreLeftAlone() throws {
        let outer = directory + "/project"
        try makeRepository(outer)
        try addKey("default", vaultDirectory: outer + "/vaults")
        try addKey("work", vaultDirectory: work)
        for isRunning in [false, true] {
            if isRunning { try startService() }
            for vault in [outer + "/vaults", work] {
                try keyotter("set", "--file", vault + "/a\(isRunning).yaml", "--name", "x", "ONE", input: canary)
                try keyotter("meta", "--file", vault + "/a\(isRunning).yaml", "ONE", "--desc", "y")
            }
        }
        XCTAssertEqual(try subjects(outer), [])
        XCTAssertEqual(try git("status", "--short", in: outer), "?? vaults/", "nothing staged")
        waitUntil("both") { service.status.syncs.map(\.state) == [.localNotGit, .localNotGit] }
    }

    /// Whatever may pass for being in step with a remote, but is not.
    func testEveryVaultHasAState() throws {
        try setUpBothKeys()
        try makeRepository(work)
        try startService()
        let expect = { [self] (state: VaultSyncStatus.State, note: String, line: UInt) in
            service.refreshSync()
            waitUntil(note, line: line) { sync.state == state && sync.note == note }
            XCTAssertEqual(service.status.syncs.map(\.vaultName), ["default", "work"], line: line)
            let output = try cli("status").stdout
            XCTAssertTrue(output.contains("\n云同步 work：\(note)\n"), output, line: line)
        }
        try expect(.localNoRemote, "仅本地（未绑定远端仓库）", #line)
        try keyotter("set", "-v", "work", "--file", "a.yaml", "--name", "x", "ONE", input: "v")
        try expect(.localNoRemote, "仅本地（未绑定远端仓库）", #line)
        // Known by name only.
        try git("config", "branch.main.remote", "team")
        try git("config", "branch.main.merge", "refs/heads/main")
        try expect(.localNoRemote, "仅本地（未绑定远端仓库）", #line)
        try git("init", "--quiet", "--bare", "--initial-branch=main", bare)
        try git("config", "remote.team.url", bare)
        try expect(.pending, "有 1 个提交待推送", #line)
        service.retrySync(vaultName: "work")
        try waitUntil("the push") { try subjects(bare).count == 1 }
        // Nothing is fetched for this remote, so only the address tells where the commits are.
        try git("config", "remote.team.fetch", "+refs/heads/*:refs/remotes/team/*")
        try git("fetch", "--quiet", "team")
        try expect(.synced, "已与远端同步", #line)
        try git("config", "branch.main.remote", ".")
        try expect(.localNoRemote, "仅本地（未绑定远端仓库）", #line)
        let config = try String(contentsOfFile: work + "/.git/config", encoding: .utf8)
        try write("[", to: work + "/.git/config")
        try expect(.failed, "无法读取 Git 仓库", #line)
        service.retrySync(vaultName: "work")
        try expect(.failed, "无法读取 Git 仓库", #line)
        try write(config, to: work + "/.git/config")
        try git("config", "branch.main.remote", "team")
        try expect(.synced, "已与远端同步", #line)
    }

    func testAnUnreachableRemoteLosesNothingAndCanBeRetried() throws {
        try setUpBothKeys()
        try makeRepository(work, remote: bare)
        XCTAssertEqual(rename(bare, bare + "-away"), 0)
        // Without the app nobody waits for the push.
        try keyotter("set", "-v", "work", "--file", "a.yaml", "--name", "x", "ONE", input: canary)
        try startService()
        waitUntil("noticed at launch") { sync.state == .pending && sync.unpushed == 1 }
        try keyotter("set", "-v", "work", "--file", "a.yaml", "ONE", input: canary + "-2")
        XCTAssertEqual(try subjects().count, 2)
        let failed = VaultSyncStatus(vaultName: "work", unpushed: 2, failure: "推送失败：找不到远端仓库")
        waitUntil("the failure") { sync == failed }
        let status = try cli("status")
        XCTAssertTrue(status.stdout.contains("\n云同步 work：推送失败：找不到远端仓库（2 个提交待推送）\n"), status.stdout)
        XCTAssertEqual(status.status, 0)

        XCTAssertEqual(rename(bare + "-away", bare), 0)
        try MainActor.assumeIsolated {
            let delegate = AppDelegate(service: service, pasteboard: NSPasteboard.withUniqueName())
            let menu = NSMenu()
            delegate.fill(menu, for: service.status, config: service.config, hotKey: .off, startsAtLogin: false, version: "")
            let syncs = try XCTUnwrap(menu.items.first { $0.title == "云同步：work 同步失败" }?.submenu)
            let retry = try XCTUnwrap(syncs.items.first { $0.title == "重试同步 work" })
            _ = (retry.target as? NSObject)?.perform(try XCTUnwrap(retry.action), with: retry)
        }
        waitUntil("the retry") { sync.state == .synced }
        XCTAssertEqual(try subjects(bare), try subjects())
    }

    /// The user goes on with another branch while an earlier push still runs, or before a failed one is tried again.
    func testSwitchingBranchesPublishesNoOther() throws {
        try setUpBothKeys()
        try makeRepository(work, remote: bare)
        let commitDraft = { [self] in
            try git("checkout", "--quiet", "-B", "draft")
            try git("-c", "user.name=x", "-c", "user.email=x@localhost", "commit", "--quiet", "--allow-empty", "-m", "draft")
        }
        let checkRemote = { [self] (count: Int, line: UInt) in
            try waitUntil("main at the remote", line: line) { try subjects(bare).count == count }
            XCTAssertEqual(try subjects(bare), try subjects(), line: line)
            XCTAssertEqual(try git("for-each-ref", "--format=%(refname)", in: bare), "refs/heads/main", line: line)
        }
        for (count, isRunning) in [(1, false), (2, true)] {
            if isRunning { try startService() }
            let fd = open(work + "/.git/objects", O_RDONLY | O_DIRECTORY | O_CLOEXEC)
            XCTAssertEqual(flock(fd, LOCK_EX), 0)
            try keyotter("set", "-v", "work", "--file", "a\(count).yaml", "--name", "x", "ONE", input: "v")
            try commitDraft()
            usleep(300_000)
            XCTAssertEqual(try subjects(bare).count, count - 1, "waits for its turn")
            close(fd)
            try checkRemote(count, #line)
            waitUntil("the end of the push") { service == nil || !sync.isPushing }
            try checkRemote(count, #line)
            try git("checkout", "--quiet", "main")
        }

        XCTAssertEqual(rename(bare, bare + "-away"), 0)
        try keyotter("set", "-v", "work", "--file", "a3.yaml", "--name", "x", "ONE", input: "v")
        waitUntil("the failure") { sync.failure != nil }
        try commitDraft()
        XCTAssertTrue(try cli("status").stdout.contains("推送失败：找不到远端仓库"), "still known on the other branch")
        XCTAssertEqual(rename(bare + "-away", bare), 0)
        service.retrySync(vaultName: "work")
        try checkRemote(3, #line)
        waitUntil("the end of the retry") { !sync.isPushing && sync.failure == nil }
        try checkRemote(3, #line)
    }

    func testARetryThatStillCannotCommitPublishesNoOtherBranch() throws {
        try setUpBothKeys()
        try makeRepository(work, remote: bare)
        try startService()
        try keyotter("set", "-v", "work", "--file", "a.yaml", "--name", "x", "ONE", input: "v")
        try waitUntil("the first push") { try subjects(bare).count == 1 }
        let lockFile = work + "/.git/index.lock"
        let failure = "提交失败：另一个 Git 操作正在进行"
        // Waits until the retry has got to its end: the turn is over, and nothing is being pushed.
        let retry = { [self] in
            service.retrySync(vaultName: "work")
            usleep(1_500_000)
            waitUntil("the end of the retry") { !sync.isPushing }
            XCTAssertEqual(sync.failure, failure)
            XCTAssertEqual(try git("for-each-ref", "--format=%(refname)", in: bare), "refs/heads/main")
        }
        let onDraft = { [self] in
            try git("checkout", "--quiet", "-B", "draft")
            try git("-c", "user.name=x", "-c", "user.email=x@localhost", "commit", "--quiet", "--allow-empty", "-m", "unrelated")
        }

        try write("", to: lockFile)
        try keyotter("set", "-v", "work", "--file", "a.yaml", "ONE", input: "w")
        XCTAssertEqual(unlink(lockFile), 0)
        try onDraft()
        try write("", to: lockFile)
        try retry()
        XCTAssertEqual(try subjects(bare).count, 1)

        // A push that failed earlier still goes where it was meant to.
        XCTAssertEqual(unlink(lockFile), 0)
        try git("checkout", "--quiet", "main")
        XCTAssertEqual(rename(bare, bare + "-away"), 0)
        try keyotter("set", "-v", "work", "--file", "b.yaml", "--name", "x", "ONE", input: "v")
        waitUntil("the failed push") { !sync.isPushing && sync.failure?.hasPrefix("推送失败") == true }
        try write("", to: lockFile)
        try keyotter("set", "-v", "work", "--file", "b.yaml", "ONE", input: "w")
        XCTAssertEqual(unlink(lockFile), 0)
        try onDraft()
        try write("", to: lockFile)
        XCTAssertEqual(rename(bare + "-away", bare), 0)
        try retry()
        XCTAssertEqual(try subjects(bare), try subjects())
        XCTAssertEqual(try subjects(bare).count, 3)
    }

    func testTheInternalPushTakesNothingElse() throws {
        try setUpBothKeys()
        try makeRepository(work, remote: bare)
        try git("-c", "user.name=x", "-c", "user.email=x@localhost", "commit", "--quiet", "--allow-empty", "-m", "first")
        let arguments = ["--internal-git-push", "work", try git("rev-parse", "main"), "refs/heads/main", "origin", "refs/heads/main"]
        for extra in ["extra", "--force"] {
            let output = try start(Self.cliPath, arguments + [extra], environment: environment)()
            XCTAssertEqual(output.status, 2, output.stderr)
            XCTAssertTrue(output.stderr.contains("有多余或无法识别的参数"), output.stderr)
        }
        XCTAssertEqual(try git("for-each-ref", in: bare), "")
        XCTAssertEqual(try start(Self.cliPath, arguments, environment: environment)().status, 0)
        XCTAssertEqual(try subjects(bare), ["first"])

        // The CLI passes on any name that a branch can have.
        try git("checkout", "--quiet", "-b", "topic/试验+$x.v2")
        try keyotter("set", "-v", "work", "--file", "a.yaml", "--name", "x", "ONE", input: "v")
        try waitUntil("the branch") { try git("for-each-ref", "--format=%(objectname)", "refs/heads/topic", in: bare) == git("rev-parse", "HEAD") }
    }

    func testAFailedCommitIsRememberedAndRetried() throws {
        try setUpBothKeys()
        try makeRepository(work, remote: bare)
        try write("", to: work + "/.git/index.lock")
        let offline = try start(Self.cliPath, ["set", "-v", "work", "--file", "z.yaml", "--name", "x", "ONE"], input: "v", environment: environment)()
        XCTAssertEqual(offline.status, 0)
        XCTAssertEqual(offline.stderr, "keyotter: 已写入，但 Git 同步没有完成：提交失败：另一个 Git 操作正在进行\n")
        try startService()
        try keyotter("set", "-v", "work", "--file", "a.yaml", "--name", "x", "ONE", input: canary)
        XCTAssertEqual(sync, VaultSyncStatus(vaultName: "work", failure: "提交失败：另一个 Git 操作正在进行"))
        XCTAssertTrue(try cli("status").stdout.contains("云同步 work：提交失败"), "looking again does not forget it")
        XCTAssertEqual(unlink(work + "/.git/index.lock"), 0)
        service.retrySync(vaultName: "work")
        try waitUntil("the retry") { try sync.state == .synced && !subjects(bare).isEmpty }
        XCTAssertEqual(try subjects(bare), ["keyotter: set a.yaml (ONE)"])
    }

    /// `add` succeeds and `commit` does not, so the deletion is staged when the retry comes.
    func testAStagedDeletionIsNotForgotten() throws {
        try setUpBothKeys()
        try makeRepository(work, remote: bare)
        try startService()
        try keyotter("set", "-v", "work", "--file", "a.yaml", "--name", "x", "ONE", input: "v")
        try waitUntil("the first push") { try subjects(bare).count == 1 }
        try write("", to: work + "/.git/refs/heads/main.lock")
        try keyotter("risk", "-v", "work", "--file", "a.yaml", "ONE", "config")
        XCTAssertEqual(sync, VaultSyncStatus(vaultName: "work", failure: "提交失败：另一个 Git 操作正在进行"))
        XCTAssertTrue(try git("status", "--short").contains("D  a.yaml"), "staged")
        XCTAssertEqual(unlink(work + "/.git/refs/heads/main.lock"), 0)
        service.retrySync(vaultName: "work")
        waitUntil("the retry commits it, but does not publish it") { sync.state == .held }
        XCTAssertEqual(try subjects(bare).count, 1)
        try confirmPush()
        try waitUntil("the push") { try sync.state == .synced && subjects(bare).count == 2 }
        XCTAssertEqual(try files(), ["M .keyotter.json", "D a.yaml"])
        XCTAssertEqual(try git("status", "--short"), "")
        XCTAssertEqual(try git("ls-tree", "-r", "--name-only", "main", in: bare), ".keyotter.json")

        // What another computer gets can be read.
        let clone = directory + "/clone"
        try git("clone", "--quiet", bare, clone)
        XCTAssertEqual(rename(work, work + "-old"), 0)
        XCTAssertEqual(rename(clone, work), 0)
        let keys = try cli("keys", "-v", "work", "--file", "a.yaml")
        XCTAssertEqual(keys.status, 0, keys.stderr)
        XCTAssertTrue(keys.stdout.contains("ONE"), keys.stdout)
    }

    /// Ignores `*.env`, but not `.keyotter.json`, which has `ONE` of `dev.env` and `b.yaml` as `config` and is pushed.
    private func setUpAnIgnoredVault() throws {
        try setUpBothKeys()
        try makeRepository(work, remote: bare)
        try write("*.env\n", to: work + "/.gitignore")
        try git("add", ".gitignore")
        try git("-c", "user.name=x", "-c", "user.email=x@localhost", "commit", "--quiet", "-m", "first")
        for file in ["dev.env", "b.yaml"] { try keyotter("set", "-v", "work", "--file", file, "--name", "x", "--risk", "config", "ONE", input: canary) }
        try waitUntil("the first push") { try subjects(bare).count == 3 }
    }

    /// Everything but `.git`, which holds what `git status` writes.
    private func contents() throws -> [String: Data] {
        let names = try FileManager.default.subpathsOfDirectory(atPath: work).filter { !$0.hasPrefix(".git/") && $0 != ".git" }
        return try Dictionary(uniqueKeysWithValues: names.map { ($0, try Data(contentsOf: URL(fileURLWithPath: work + "/" + $0))) })
    }

    /// Moving a variable changes two files. When git passes over one of them, nothing is moved at all.
    func testAMoveThatGitWouldTakeOnlyHalfOfIsRefused() throws {
        try setUpAnIgnoredVault()
        // Never was `config`, so nothing is moved by writing it.
        let other = try start(Self.cliPath, ["set", "-v", "work", "--file", "other.env", "--name", "x", "TWO"], input: "v", environment: environment)()
        XCTAssertEqual(other.status, 0, other.stderr)
        XCTAssertEqual(other.stderr, "")
        XCTAssertEqual(try files(), ["M .keyotter.json"], "goes without the ignored file")
        try waitUntil("its push") { try subjects(bare).count == 4 }

        let before = (files: try contents(), status: try git("status", "--short"), head: try git("rev-parse", "HEAD"))
        for isRunning in [false, true] {
            if isRunning {
                try startService()
                service.approvals.onPresent = { if $0 != nil { XCTFail("refused before anybody is asked") } }
            }
            for arguments in [
                ["risk", "-v", "work", "--file", "dev.env", "ONE", "standard"], ["risk", "-v", "work", "--file", "dev.env", "ONE", "default"],
                ["set", "-v", "work", "--file", "dev.env", "--risk", "asset", "ONE"],
                ["risk", "-v", "work", "--file", "other.env", "TWO", "config"], ["set", "-v", "work", "--file", "other.env", "--risk", "config", "TWO"]
            ] {
                let output = try start(Self.cliPath, arguments, input: "new", environment: environment)()
                XCTAssertEqual(output.status, 1, "\(arguments)")
                XCTAssertTrue(output.stderr.contains(".env 和 .keyotter.json 的 Git 忽略规则不一致"), output.stderr)
                XCTAssertTrue(output.stderr.contains("请先调整 .gitignore"), output.stderr)
                XCTAssertEqual(try contents(), before.files, "\(arguments)")
            }
        }
        // The app does not rely on the CLI for this.
        let client = AgentClient(socketPath: store.socketPath) { _ in true }
        for request in [
            AgentRequest.risk(file: work + "/other.env", change: RiskChange(key: "TWO", level: .config), hints: RequestHints()),
            .set(file: work + "/other.env", key: "TWO", value: "new", meta: MetaChange(), risk: .config, hints: RequestHints())
        ] {
            guard case .failure(let reason) = try client.send(request) else { XCTFail("not refused"); continue }
            XCTAssertTrue(reason.contains("Git 忽略规则不一致"), reason)
        }
        XCTAssertEqual(try contents(), before.files)
        XCTAssertEqual(try git("status", "--short"), before.status)
        XCTAssertEqual(try git("rev-parse", "HEAD"), before.head)
        XCTAssertNil(sync.failure, "nothing to make up for")

        // It also is one half when only the settings are ignored, and none when both are.
        try git("rm", "--quiet", "--cached", ".keyotter.json")
        try write(".keyotter.json\n", to: work + "/.gitignore")
        XCTAssertTrue(try cli("risk", "-v", "work", "--file", "b.yaml", "ONE", "standard").stderr.contains("只有 .keyotter.json 被排除"))
        try write(".keyotter.json\n*.yaml\n", to: work + "/.gitignore")
        XCTAssertEqual(try cli("risk", "-v", "work", "--file", "b.yaml", "ONE", "standard").status, 0)
    }

    func testAWriteDuringTheRenameStaysAndSaysWhatIsLeftToDo() throws {
        try setUpBothKeys()
        try makeRepository(work, remote: bare)
        try write(#"{"version": 1}"#, to: work + "/.nanokey.json")
        try git("add", ".nanokey.json")
        try git("-c", "user.name=x", "-c", "user.email=x@localhost", "commit", "--quiet", "-m", "first")
        try git("mv", ".nanokey.json", ".keyotter.json")
        let set = { [self] (extra: [String]) in
            try start(Self.cliPath, ["set", "-v", "work", "--file", "b.yaml", "--name", "x"] + extra, input: "v", environment: environment)()
        }
        for withApp in [false, true] {
            if withApp { try startService() }
            let output = try set([withApp ? "TWO" : "ONE", "--risk", "config"])
            XCTAssertEqual(output.status, 0, output.stderr)
            XCTAssertEqual(try subjects(), ["first"])
            if withApp {
                XCTAssertEqual(sync.failure?.contains("改名尚未提交"), true)
            } else {
                XCTAssertTrue(output.stderr.contains("已写入，但 Git 同步没有完成：检测到旧版 .nanokey.json 改名尚未提交"), output.stderr)
            }
        }
        // The user finishes the rename, and trying again brings the write along.
        try git("-c", "user.name=x", "-c", "user.email=x@localhost", "commit", "--quiet", "-m", "rename")
        service.retrySync(vaultName: "work")
        waitUntil("a file went, if only by its name") { sync.state == .held }
        try confirmPush()
        try waitUntil("both commits at the remote") { try subjects(bare) == ["keyotter: set b.yaml (TWO)", "rename", "first"] }
        XCTAssertEqual(try git("ls-tree", "-r", "--name-only", "main", in: bare), ".keyotter.json")
    }

    /// Asking for the value can take as long as the user likes.
    func testAMoveIsCheckedAgainOnceTheValueIsThere() throws {
        try setUpBothKeys()
        try makeRepository(work, remote: bare)
        try keyotter("set", "-v", "work", "--file", "dev.env", "--name", "x", "--risk", "config", "ONE", input: canary)
        try waitUntil("the first push") { try subjects(bare).count == 1 }

        let (process, stdin, stderr) = (Process(), Pipe(), Pipe())
        process.executableURL = URL(fileURLWithPath: Self.cliPath)
        process.arguments = ["set", "-v", "work", "--file", "dev.env", "--risk", "standard", "ONE"]
        process.environment = ProcessInfo.processInfo.environment.merging(["KEYOTTER_DATA_DIR": directory]) { $1 }.merging(environment) { $1 }
        (process.standardInput, process.standardOutput, process.standardError) = (stdin, FileHandle.nullDevice, stderr)
        try process.run()
        usleep(1_500_000)
        XCTAssertTrue(process.isRunning, "past the first check, waiting for the value")
        try write("*.env\n", to: work + "/.gitignore")
        let before = try contents()
        try stdin.fileHandleForWriting.write(contentsOf: Data("new".utf8))
        try stdin.fileHandleForWriting.close()
        let errors = String(decoding: stderr.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        process.waitUntilExit()
        XCTAssertEqual(process.terminationStatus, 1)
        XCTAssertTrue(errors.contains("Git 忽略规则不一致"), errors)
        XCTAssertEqual(try contents(), before)

        try keyotter("set", "-v", "work", "--file", "b.yaml", "--name", "x", "--risk", "config", "TWO", input: "v")
        try waitUntil("the other file") { try subjects(bare).count == 2 }
        XCTAssertTrue(try git("show", "main:.keyotter.json", in: bare).contains(canary), "the remote keeps the variable")
    }

    /// What a refused move or an ignored vault leaves behind holds up no other file, and what is pushed can be read.
    func testOtherFilesGoOnAfterARefusedMove() throws {
        try setUpAnIgnoredVault()
        try startService()
        let refused = try start(Self.cliPath, ["risk", "-v", "work", "--file", "dev.env", "ONE", "standard"], environment: environment)()
        XCTAssertEqual(refused.status, 1)
        // Its name is new in the settings, the file itself is ignored.
        try keyotter("set", "-v", "work", "--file", "other.env", "--name", "x", "TWO", input: "v")
        XCTAssertEqual(try files(), ["M .keyotter.json"])

        try keyotter("risk", "-v", "work", "--file", "b.yaml", "ONE", "standard")
        XCTAssertEqual(try files(), ["M .keyotter.json", "A b.yaml"])
        try keyotter("set", "-v", "work", "--file", "b.yaml", "ONE", input: "new")
        XCTAssertEqual(try files(), ["M b.yaml"])
        try waitUntil("both pushes") { try sync.state == .synced && subjects(bare).count == 6 }

        // After a restart and without the rule, `dev.env` still is `config` everywhere, until it is moved as a whole.
        service.stop()
        try startService()
        try write("", to: work + "/.gitignore")
        service.retrySync(vaultName: "work")
        try keyotter("meta", "-v", "work", "--file", "b.yaml", "ONE", "--desc", "y")
        try waitUntil("the push") { try subjects(bare).count == 7 }
        XCTAssertTrue(try git("show", "main:.keyotter.json", in: bare).contains(canary))
        try keyotter("risk", "-v", "work", "--file", "dev.env", "ONE", "standard")
        XCTAssertEqual(try files(), ["M .keyotter.json", "A dev.env"])
        try waitUntil("the last push") { try subjects(bare) == subjects() }

        let clone = directory + "/clone"
        try git("clone", "--quiet", bare, clone)
        XCTAssertEqual(rename(work, work + "-old"), 0)
        XCTAssertEqual(rename(clone, work), 0)
        for file in ["b.yaml", "dev.env"] {
            let keys = try cli("keys", "-v", "work", "--file", file)
            XCTAssertEqual(keys.status, 0, keys.stderr)
            XCTAssertTrue(keys.stdout.contains("ONE"), keys.stdout)
        }
    }

    /// Several at once, by the app and by processes of their own.
    func testWritesAtTheSameTime() throws {
        try setUpBothKeys()
        try makeRepository(work, remote: bare)
        try startService()
        let running = try (0..<8).map {
            try start(Self.cliPath, ["set", "--file", work + "/f\($0).yaml", "--name", "x", "--risk", $0 % 2 == 0 ? "config" : "standard", "ONE"], input: "v", environment: environment)
        }
        for finish in running { XCTAssertEqual(finish().status, 0) }
        XCTAssertEqual(try git("status", "--short"), "")
        try waitUntil("all of them") { try sync.state == .synced && subjects(bare) == subjects() }
        XCTAssertGreaterThan(try subjects(bare).count, 0)
    }
}
