import XCTest
@testable import NanoKeyApp
@testable import NanoKeyCore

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
        for name in ["a.yaml", "old.yaml", ".nanokey.json"] { try write("1", to: work + "/" + name) }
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
        XCTAssertEqual(try git("log", "-1", "--format=%s|%an|%ae|%cn|%ce"), "nanokey: set a.yaml (ONE)|NanoKey|nanokey@localhost|NanoKey|nanokey@localhost")
        XCTAssertFalse(FileManager.default.fileExists(atPath: directory + "/ran"))
        XCTAssertFalse(try repository.commit(change()).isNew, "no empty commit")

        // Patterns are names, a file that is gone goes, and one that git never saw is no mistake.
        try write("1", to: work + "/[ab].yaml")
        XCTAssertTrue(try repository.commit(change("[ab].yaml", settings: false)).isNew)
        XCTAssertEqual(try files(), ["A [ab].yaml"])
        XCTAssertEqual(unlink(work + "/a.yaml"), 0)
        XCTAssertTrue(try repository.commit(change("a.yaml", .risk, key: nil)).isNew)
        XCTAssertEqual(try files(), ["D a.yaml"])
        XCTAssertEqual(try subjects().first, "nanokey: risk a.yaml")
        XCTAssertFalse(try repository.commit(change("never.yaml")).isNew)
        try write("*.env\n", to: work + "/.gitignore")
        try write("1", to: work + "/dev.env")
        XCTAssertFalse(try repository.commit(change("dev.env")).isNew, "ignored on purpose")
        XCTAssertFalse(try repository.commit(VaultChange(.set, vault: directory + "/x.yaml", key: nil, touchesFile: true, touchesSettings: false)).isNew)
        XCTAssertEqual(try git("ls-files", "staged.txt"), "staged.txt", "still staged")
    }

    func testTheUsersNameAndHostileFileNames() throws {
        try makeRepository(work)
        try git("config", "user.name", "Demo")
        try git("config", "user.email", "demo@localhost")
        let name = "a\n\u{202E}b.yaml"
        try write("1", to: work + "/" + name)
        XCTAssertTrue(try repository.commit(change(name, settings: false)).isNew)
        XCTAssertEqual(try git("log", "-1", "--format=%an %ae|%B"), "Demo demo@localhost|nanokey: set a\\u{a}\\u{202e}b.yaml (ONE)")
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
        XCTAssertEqual(try repository.unpushedCount(), 0, "nowhere to push")
        XCTAssertNoThrow(try repository.push())

        try git("init", "--quiet", "--bare", bare)
        try git("remote", "add", "origin", bare)
        XCTAssertEqual(try repository.unpushedCount(), 1)
        try repository.push()
        XCTAssertEqual(try repository.unpushedCount(), 0)
        XCTAssertEqual(try subjects(bare), ["nanokey: set a.yaml (ONE)"])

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
        XCTAssertEqual(try repository.unpushedCount(), 0, "no branch to push to")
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
        XCTAssertEqual(try repository.unpushedCount(), 0)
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
        try write("#!/bin/sh\nenv > \(directory)/environment\necho $$ > \(directory)/pid\nexec sleep 60\n", to: hook)
        XCTAssertEqual(chmod(hook, 0o755), 0)
        // The system takes up to a second to start a program that was just written.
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
        try write("#!/bin/sh\n(trap '' TERM; exec sleep 60) &\necho $! > \(directory)/pid\nwait\n", to: hook)
        assertThrows("推送失败：超过 3 秒未完成，已终止") { try repository.push(timeout: 3) }
        let stubborn = try XCTUnwrap(pid_t(String(contentsOfFile: directory + "/pid", encoding: .utf8).trimmingCharacters(in: .newlines)))
        defer { kill(stubborn, SIGKILL) }
        let killed = monotonicNow()
        waitUntil("the stubborn child is gone") { kill(stubborn, 0) != 0 }
        XCTAssertLessThan(monotonicNow() - killed, 5)

        try write("#!/bin/sh\nsleep 6 &\nexit 0\n", to: hook)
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
            store: store, sealer: sealer, sops: SopsAdapter(helperPath: Self.cliPath, helperEnvironment: ["NANOKEY_DATA_DIR": directory]),
            trust: { _ in true }, approvalTimeout: 20, now: monotonicNow, readChain: { ProcessInspector.chain(from: $0) },
            gitSync: VaultGitSync(environment: environment, pushTimeout: pushTimeout)
        )
        service.approvals.onPresent = { [approvals = service.approvals] in $0.map { approvals.decide($0.id, .once) } }
        try service.start()
    }

    private func nanokey(_ arguments: String..., input: String = "", line: UInt = #line) throws {
        let output = try start(Self.cliPath, arguments, input: input, environment: environment)()
        XCTAssertEqual(output.status, 0, output.stderr, line: line)
        XCTAssertFalse(output.stderr.contains("Git 同步"), output.stderr, line: line)
    }

    /// Every write, with and without the app. Each is one commit of exactly the files it touched, here and at the remote.
    private func writeEverything() throws {
        try write("dirt", to: work + "/notes.txt")
        var expected: [String] = []
        let check = { [self] (subject: String, touched: [String], line: UInt) in
            expected.insert("nanokey: " + subject, at: 0)
            XCTAssertEqual(try subjects(), expected, line: line)
            XCTAssertEqual(try files(), touched, subject, line: line)
            try waitUntil("push of \(subject)", line: line) { try subjects(bare) == expected }
        }
        try nanokey("set", "-v", "work", "-p", "web", "-e", "dev", "--name", "令牌", "--reason", canary, "ONE", input: canary)
        try check("set web/dev.yaml (ONE)", ["A .nanokey.json", "A web/dev.yaml"], #line)
        try nanokey("set", "-v", "work", "-p", "web", "-e", "dev", "--name", "地址", "--risk", "config", "URL", input: "https://a.example")
        try check("set web/dev.yaml (URL)", ["M .nanokey.json"], #line)
        try nanokey("meta", "-v", "work", "-p", "web", "-e", "dev", "ONE", "--desc", "说明")
        try check("meta web/dev.yaml (ONE)", ["M .nanokey.json"], #line)
        try nanokey("meta", "-v", "work", "-p", "web", "-e", "dev", "ONE", "--clear-desc")
        try check("meta web/dev.yaml (ONE)", ["M .nanokey.json"], #line)
        try nanokey("risk", "-v", "work", "-p", "web", "-e", "dev", "asset")
        try check("risk web/dev.yaml", ["M .nanokey.json"], #line)
        try nanokey("risk", "-v", "work", "-p", "web", "-e", "dev", "asset")
        XCTAssertEqual(try subjects(), expected, "nothing changed, nothing to commit")
        try nanokey("set", "--file", work + "/conf.yaml", "--name", "开关", "--risk", "config", "FLAG", input: "on")
        try check("set conf.yaml (FLAG)", ["M .nanokey.json"], #line)
        try nanokey("risk", "--file", work + "/conf.yaml", "FLAG", "standard")
        try check("risk conf.yaml (FLAG)", ["M .nanokey.json", "A conf.yaml"], #line)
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
        try nanokey("set", "-v", "work", "-p", "web", "-e", "dev", "ONE", input: canary + "-2")
        XCTAssertEqual(try files(), ["M web/dev.yaml"])
        try nanokey("risk", "-v", "work", "-p", "web", "-e", "dev", "standard")
        XCTAssertEqual(try files(), ["M .nanokey.json"])
        try nanokey("set", "--file", work + "/conf.yaml", "--name", "模式", "MODE", input: "x")
        XCTAssertEqual(try files(), ["M .nanokey.json", "M conf.yaml"])
        // The last variables become `config`, which takes the file away.
        for key in ["MODE", "FLAG"] { try nanokey("risk", "--file", work + "/conf.yaml", key, "config") }
        XCTAssertEqual(try files(), ["M .nanokey.json", "D conf.yaml"])
        XCTAssertEqual(try subjects().prefix(2), ["nanokey: risk conf.yaml (FLAG)", "nanokey: risk conf.yaml (MODE)"])
        XCTAssertEqual(try subjects().count, count + 5)
        try waitUntil("the last push") { try subjects(bare) == subjects() && service.status.syncs.isEmpty }
        XCTAssertFalse(try git("log", "--patch", "--format=%B", in: bare).contains(canary))
        XCTAssertFalse(try cli("status").stdout.contains("Git 同步"))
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
                try nanokey("set", "--file", vault + "/a\(isRunning).yaml", "--name", "x", "ONE", input: canary)
                try nanokey("meta", "--file", vault + "/a\(isRunning).yaml", "ONE", "--desc", "y")
            }
        }
        XCTAssertEqual(try subjects(outer), [])
        XCTAssertEqual(try git("status", "--short", in: outer), "?? vaults/", "nothing staged")
        XCTAssertEqual(service.status.syncs, [])
    }

    func testAnUnreachableRemoteLosesNothingAndCanBeRetried() throws {
        try setUpBothKeys()
        try makeRepository(work, remote: bare)
        XCTAssertEqual(rename(bare, bare + "-away"), 0)
        // Without the app nobody waits for the push.
        try nanokey("set", "-v", "work", "--file", "a.yaml", "--name", "x", "ONE", input: canary)
        try startService()
        waitUntil("noticed at launch") { service.status.syncs.map(\.unpushed) == [1] }
        try nanokey("set", "-v", "work", "--file", "a.yaml", "ONE", input: canary + "-2")
        XCTAssertEqual(try subjects().count, 2)
        let failed = [VaultSyncStatus(vaultName: "work", unpushed: 2, failure: "推送失败：找不到远端仓库")]
        waitUntil("the failure") { service.status.syncs == failed }
        let status = try cli("status")
        XCTAssertTrue(status.stdout.contains("\nGit 同步 work：2 个提交未推送，推送失败：找不到远端仓库\n"), status.stdout)
        XCTAssertEqual(status.status, 0)

        XCTAssertEqual(rename(bare + "-away", bare), 0)
        try MainActor.assumeIsolated {
            let delegate = AppDelegate(service: service, pasteboard: NSPasteboard.withUniqueName())
            let menu = NSMenu()
            delegate.fill(menu, for: service.status, config: service.config, hotKey: .off, startsAtLogin: false, version: "")
            let vaults = try XCTUnwrap(menu.items.first { $0.title == "密钥与密钥库" }?.submenu)
            let retry = try XCTUnwrap(vaults.items.first { $0.title == "重试推送同步" })
            _ = (retry.target as? NSObject)?.perform(try XCTUnwrap(retry.action), with: retry)
        }
        waitUntil("the retry") { service.status.syncs.isEmpty }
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
            try nanokey("set", "-v", "work", "--file", "a\(count).yaml", "--name", "x", "ONE", input: "v")
            try commitDraft()
            usleep(300_000)
            XCTAssertEqual(try subjects(bare).count, count - 1, "waits for its turn")
            close(fd)
            try checkRemote(count, #line)
            waitUntil("the end of the push") { service?.status.syncs.contains(where: \.isPushing) != true }
            try checkRemote(count, #line)
            try git("checkout", "--quiet", "main")
        }

        XCTAssertEqual(rename(bare, bare + "-away"), 0)
        try nanokey("set", "-v", "work", "--file", "a3.yaml", "--name", "x", "ONE", input: "v")
        waitUntil("the failure") { service.status.syncs.first?.failure != nil }
        try commitDraft()
        XCTAssertTrue(try cli("status").stdout.contains("推送失败：找不到远端仓库"), "still known on the other branch")
        XCTAssertEqual(rename(bare + "-away", bare), 0)
        service.retrySync(vaultName: "work")
        try checkRemote(3, #line)
        waitUntil("the end of the retry") { service.status.syncs.first.map { !$0.isPushing && $0.failure == nil } ?? true }
        try checkRemote(3, #line)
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
    }

    func testAFailedCommitIsRememberedAndRetried() throws {
        try setUpBothKeys()
        try makeRepository(work, remote: bare)
        try write("", to: work + "/.git/index.lock")
        let offline = try start(Self.cliPath, ["set", "-v", "work", "--file", "z.yaml", "--name", "x", "ONE"], input: "v", environment: environment)()
        XCTAssertEqual(offline.status, 0)
        XCTAssertEqual(offline.stderr, "nanokey: 已写入，但 Git 同步没有完成：提交失败：另一个 Git 操作正在进行\n")
        try startService()
        try nanokey("set", "-v", "work", "--file", "a.yaml", "--name", "x", "ONE", input: canary)
        XCTAssertEqual(service.status.syncs, [VaultSyncStatus(vaultName: "work", unpushed: 0, failure: "提交失败：另一个 Git 操作正在进行")])
        XCTAssertTrue(try cli("status").stdout.contains("Git 同步 work：提交失败"), "looking again does not forget it")
        XCTAssertEqual(unlink(work + "/.git/index.lock"), 0)
        service.retrySync(vaultName: "work")
        try waitUntil("the retry") { try service.status.syncs.isEmpty && !subjects(bare).isEmpty }
        XCTAssertEqual(try subjects(bare), ["nanokey: set a.yaml (ONE)"])
    }

    /// `add` succeeds and `commit` does not, so the deletion is staged when the retry comes.
    func testAStagedDeletionIsNotForgotten() throws {
        try setUpBothKeys()
        try makeRepository(work, remote: bare)
        try startService()
        try nanokey("set", "-v", "work", "--file", "a.yaml", "--name", "x", "ONE", input: "v")
        try waitUntil("the first push") { try subjects(bare).count == 1 }
        try write("", to: work + "/.git/refs/heads/main.lock")
        try nanokey("risk", "-v", "work", "--file", "a.yaml", "ONE", "config")
        XCTAssertEqual(service.status.syncs, [VaultSyncStatus(vaultName: "work", unpushed: 0, failure: "提交失败：另一个 Git 操作正在进行")])
        XCTAssertTrue(try git("status", "--short").contains("D  a.yaml"), "staged")
        XCTAssertEqual(unlink(work + "/.git/refs/heads/main.lock"), 0)
        service.retrySync(vaultName: "work")
        try waitUntil("the retry") { try service.status.syncs.isEmpty && subjects(bare).count == 2 }
        XCTAssertEqual(try files(), ["M .nanokey.json", "D a.yaml"])
        XCTAssertEqual(try git("status", "--short"), "")
        XCTAssertEqual(try git("ls-tree", "-r", "--name-only", "main", in: bare), ".nanokey.json")

        // What another computer gets can be read.
        let clone = directory + "/clone"
        try git("clone", "--quiet", bare, clone)
        XCTAssertEqual(rename(work, work + "-old"), 0)
        XCTAssertEqual(rename(clone, work), 0)
        let keys = try cli("keys", "-v", "work", "--file", "a.yaml")
        XCTAssertEqual(keys.status, 0, keys.stderr)
        XCTAssertTrue(keys.stdout.contains("ONE"), keys.stdout)
    }

    /// Moving a variable changes two files. When one of them is ignored, neither is committed until that is sorted out.
    func testAMoveIntoOrOutOfAnIgnoredFileIsHeldBack() throws {
        let set = { [self] (file: String, key: String, risk: String) in
            try start(Self.cliPath, ["set", "-v", "work", "--file", file, "--name", "x", "--risk", risk, key], input: canary, environment: environment)()
        }
        let warning = "提交失败：dev.env 被 .gitignore 排除，相关改动都没有提交"
        try setUpBothKeys()
        try makeRepository(work, remote: bare)
        try write("*.env\n", to: work + "/.gitignore")
        try git("add", ".gitignore")
        try git("-c", "user.name=x", "-c", "user.email=x@localhost", "commit", "--quiet", "-m", "first")
        XCTAssertEqual(try set("dev.env", "ONE", "config").status, 0)
        try waitUntil("the first push") { try subjects(bare).count == 2 }

        // Without the app: `config` to encrypted, then a write to another file that would take the same settings along.
        let risk = try start(Self.cliPath, ["risk", "-v", "work", "--file", "dev.env", "ONE", "standard"], environment: environment)()
        XCTAssertEqual(risk.status, 0, "the write itself is done")
        XCTAssertTrue(risk.stderr.contains("nanokey: 已写入，但 Git 同步没有完成：\(warning)\n"), risk.stderr)
        XCTAssertTrue(try set("b.yaml", "TWO", "standard").stderr.contains(warning))
        XCTAssertEqual(try git("status", "--short"), " M .nanokey.json\n?? b.yaml", "neither committed nor staged")
        XCTAssertTrue(try git("show", "main:.nanokey.json", in: bare).contains(canary), "the remote keeps what it has")

        // With the app, back to `config`. Nothing is missing at the remote then, but this is still one half.
        try startService()
        try nanokey("risk", "-v", "work", "--file", "dev.env", "ONE", "config")
        XCTAssertFalse(FileManager.default.fileExists(atPath: work + "/dev.env"))
        XCTAssertEqual(service.status.syncs, [VaultSyncStatus(vaultName: "work", unpushed: 0, failure: warning)])
        try nanokey("risk", "-v", "work", "--file", "dev.env", "ONE", "standard")
        XCTAssertEqual(service.status.syncs.map(\.failure), [warning])
        XCTAssertTrue(try cli("status").stdout.contains("Git 同步 work：\(warning)"))
        XCTAssertEqual(try subjects().count, 2)
        XCTAssertEqual(try git("ls-files"), ".gitignore\n.nanokey.json", "never forced")

        // Once the rule is gone, both halves go out together.
        try write("", to: work + "/.gitignore")
        service.retrySync(vaultName: "work")
        try waitUntil("the retry") { try service.status.syncs.isEmpty && subjects(bare).count == 3 }
        XCTAssertEqual(try files(), ["M .nanokey.json", "A dev.env"])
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
        try waitUntil("all of them") { try service.status.syncs.isEmpty && subjects(bare) == subjects() }
        XCTAssertGreaterThan(try subjects(bare).count, 0)
    }
}
