import AppKit
import SwiftUI
import XCTest
@testable import KeyOtterApp
@testable import KeyOtterCore

final class AuditLogTests: TemporaryDirectoryTestCase {
    private var store: KeyStore { KeyStore(directory: directory + "/data") }
    private var log: AuditLog { store.auditLog }

    private func event(_ target: String? = nil) -> AuditEvent {
        var event = AuditEvent(source: .cli, action: .read, chain: [processNode(9, 8, "/x/keyotter", ["keyotter", "ARGUMENT"], cwd: "/w")])
        event.target = target
        return event
    }

    private func assertRefused(_ why: String, line: UInt = #line) {
        XCTAssertThrowsError(try log.append(event()), why, line: line)
        XCTAssertThrowsError(try log.entries(limit: 9), why, line: line)
    }

    func testFileIsPrivateAndNothingElseIsAccepted() throws {
        XCTAssertEqual(try log.entries(limit: 9).events, [])
        XCTAssertFalse(FileManager.default.fileExists(atPath: store.directory), "looking creates nothing")
        try log.append(event())
        for (name, mode) in [("", 0o700), ("/audit.log", 0o600), ("/.audit.lock", 0o600)] {
            XCTAssertEqual(try FileManager.default.attributesOfItem(atPath: store.directory + name)[.posixPermissions] as? Int, mode, name)
        }
        let elsewhere = directory + "/elsewhere"
        XCTAssertEqual(chmod(log.path, 0o644), 0)
        assertRefused("0644")
        XCTAssertEqual(chmod(log.path, 0o600), 0)
        XCTAssertEqual(link(log.path, elsewhere), 0)
        assertRefused("hard link")
        unlink(log.path)
        XCTAssertEqual(symlink(elsewhere, log.path), 0)
        assertRefused("symbolic link")
        unlink(log.path)
        XCTAssertEqual(mkfifo(log.path, 0o600), 0)
        assertRefused("FIFO")
        unlink(log.path)
        XCTAssertEqual(mkdir(log.path, 0o700), 0)
        assertRefused("directory")
        rmdir(log.path)
        try log.append(event())
        XCTAssertEqual(try String(contentsOfFile: elsewhere, encoding: .utf8).split(separator: "\n").count, 1, "never written through a link")

        var info = stat()
        XCTAssertEqual(stat(log.path, &info), 0)
        XCTAssertTrue(AuditLog.isPrivate(info))
        info.st_uid += 1
        XCTAssertFalse(AuditLog.isPrivate(info), "another owner")

        XCTAssertEqual(chmod(store.directory, 0o755), 0)
        assertRefused("open data directory")
    }

    func testRotation() throws {
        try log.append(event("first"))
        let filler = String(repeating: "x", count: 1000)
        var count = 1
        while !FileManager.default.fileExists(atPath: log.previousPath) {
            try log.append(event(filler))
            count += 1
        }
        let sizes = try [log.previousPath, log.path].map { try XCTUnwrap(FileManager.default.attributesOfItem(atPath: $0)[.size] as? Int) }
        XCTAssertTrue((AuditLog.maximumSize - 2000...AuditLog.maximumSize).contains(sizes[0]), "\(sizes)")
        XCTAssertLessThan(sizes[1], 2000)
        let (events, damaged) = try log.entries(limit: 5000)
        XCTAssertEqual([events.count, damaged], [count, 0])
        XCTAssertEqual(events.first?.target, "first")
        XCTAssertEqual(try log.entries(limit: 3).events, events.suffix(3), "across both files")
    }

    func testAWaitingWriterGivesUp() throws {
        try log.append(event())
        let fd = open(store.directory + "/.audit.lock", O_RDWR)
        defer { close(fd) }
        XCTAssertEqual(flock(fd, LOCK_EX), 0)
        let start = monotonicNow()
        XCTAssertThrowsError(try log.append(event()))
        XCTAssertTrue((1.5...6).contains(monotonicNow() - start))
    }

    /// Two descriptors for one file, the first of which holds the lock.
    private func contendedLock() throws -> (holder: Int32, waiter: Int32) {
        let path = directory + "/lock"
        let (holder, waiter) = (open(path, O_RDWR | O_CREAT, 0o600), open(path, O_RDWR))
        XCTAssertTrue(holder >= 0 && waiter >= 0)
        XCTAssertEqual(flock(holder, LOCK_EX), 0)
        return (holder, waiter)
    }

    func testStretchedSleepsDoNotStretchTheWait() throws {
        let (holder, waiter) = try contendedLock()
        defer { [holder, waiter].forEach { close($0) } }
        var requested: [useconds_t] = []
        let start = monotonicNow()
        XCTAssertThrowsError(try FileLock.acquire(waiter, "测试") {
            requested.append($0)
            usleep(120_000)
        }) { XCTAssertEqual(($0 as? KeyOtterError)?.message, "测试正在被其他程序修改，请稍后重试") }
        let elapsed = monotonicNow() - start
        XCTAssertTrue((1.9..<6.0).contains(elapsed), "\(elapsed)")
        XCTAssertLessThanOrEqual(requested.count, 20, "the clock ends the wait, not the number of attempts")
        XCTAssertTrue(requested.allSatisfy { (1...20_000).contains($0) }, "\(requested)")
    }

    func testLockReleasedDuringTheLastSleepIsStillTaken() throws {
        let (holder, waiter) = try contendedLock()
        defer { [holder, waiter].forEach { close($0) } }
        var sleeps = 0
        try FileLock.acquire(waiter, "测试", timeout: 0.2) { _ in
            sleeps += 1
            usleep(300_000)
            flock(holder, LOCK_UN)
        }
        XCTAssertEqual(sleeps, 1)
        XCTAssertEqual(flock(holder, LOCK_EX | LOCK_NB), -1, "the waiter holds it now")
    }

    func testDamagedLinesAreCountedAndSkipped() throws {
        try log.append(event())
        let file = try XCTUnwrap(FileHandle(forWritingAtPath: log.path))
        try file.seekToEnd()
        try file.write(contentsOf: Data("{\"half\n".utf8))
        try log.append(event())
        let (events, damaged) = try log.entries(limit: 9)
        XCTAssertEqual([events.count, damaged], [2, 1])
    }

    func testNothingReachesTheTerminalUnescaped() throws {
        let hostile = "a\u{202E}b\u{9B}31mc\u{1B}[0md\u{7F}e\u{200B}f\ng"
        var event = AuditEvent(source: .agent, action: .read, chain: [
            processNode(9, 8, "/x/nano\(hostile)", cwd: "/w/\(hostile)"), processNode(8, 7, "/x/run\(hostile)"), processNode(7, 1, "/x/\(hostile).app/Contents/MacOS/x")
        ])
        (event.vault, event.keys, event.target, event.error, event.duration) = (hostile, [hostile], hostile, hostile, hostile)
        try log.append(event)
        // As if someone else had written it.
        let raw = #"{"ts":"\#u{202E}","source":"cli","action":"read","result":"error","keys":["\#u{9B}"],"auth":"none","chain":["\#u{7F}"],"error":"\#u{200B}"}"# + "\n"
        let file = try XCTUnwrap(FileHandle(forWritingAtPath: log.path))
        try file.seekToEnd()
        try file.write(contentsOf: Data(raw.utf8))

        let first = try String(contentsOfFile: log.path, encoding: .utf8).split(separator: "\n")[0]
        for output in [String(first), try cli("log", environment: ["KEYOTTER_DATA_DIR": store.directory]).stdout,
                       try cli("log", "--json", environment: ["KEYOTTER_DATA_DIR": store.directory]).stdout] {
            for scalar in ["\u{202E}", "\u{9B}", "\u{1B}", "\u{7F}", "\u{200B}"] { XCTAssertFalse(output.unicodeScalars.contains(scalar.unicodeScalars.first!)) }
            XCTAssertTrue(output.contains("u{202e}") && output.contains("u{9b}"), output)
        }
        let events = try log.entries(limit: 9).events
        XCTAssertEqual(events.count, 2)
        XCTAssertEqual(events[0], events[0].cleaned(), "cleaning twice changes nothing")
    }

    /// However much a caller asks for, one line stays far below the size of the log.
    func testHugeRequestsAreShortened() throws {
        var event = event(String(repeating: "长", count: 5000))
        event.keys = (0..<5000).map { "KEY_\($0)_" + String(repeating: "长", count: 5000) }
        try log.append(event)
        let saved = try XCTUnwrap(log.entries(limit: 1).events.first)
        XCTAssertEqual(saved.keys.count, 201)
        XCTAssertEqual(saved.keys.last, "…+4800")
        XCTAssertLessThan(try Data(contentsOf: URL(fileURLWithPath: log.path)).count, AuditLog.maximumSize / 2)
        event.keys = Array(event.keys.prefix(201))
        let cleaned = event.cleaned()
        XCTAssertEqual(cleaned.keys.count, 201)
        XCTAssertEqual(Set(cleaned.keys.map(\.count)), [257], "the last one is no longer than the others")
        XCTAssertTrue(cleaned.keys[200].hasPrefix("KEY_200_"))
        XCTAssertEqual(saved.cleaned(), saved, "cleaning twice changes nothing")
    }

    func testLogCommand() throws {
        let environment = ["KEYOTTER_DATA_DIR": store.directory]
        XCTAssertEqual(try cli("log", environment: environment).stderr, "还没有调用日志\n")
        for index in 0..<60 { try log.append(event("t\(index).")) }
        let shown = try cli("log", environment: environment)
        XCTAssertEqual(shown.stderr, "")
        XCTAssertEqual(shown.stdout.split(separator: "\n").count, 50)
        XCTAssertTrue(shown.stdout.contains("t59.") && !shown.stdout.contains("t9."), shown.stdout)
        XCTAssertFalse(shown.stdout.contains("ARGUMENT"))
        XCTAssertNotNil(shown.stdout.range(of: #"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d  读取  放行"#, options: .regularExpression), shown.stdout)
        let json = try cli("log", "--limit", "2", "--json", environment: environment).stdout.split(separator: "\n")
        XCTAssertEqual(try json.map { try JSONDecoder().decode(AuditEvent.self, from: Data($0.utf8)).target }, ["t58.", "t59."])
        for limit in ["0", "1001", "-1", "x"] { XCTAssertEqual(try cli("log", "--limit", limit, environment: environment).status, 2, limit) }
        XCTAssertEqual(try cli("log", "extra", environment: environment).status, 2)
        XCTAssertEqual(try log.entries(limit: 1000).events.count, 60, "looking is not logged")
    }
}

/// Real `sops`, `age`, `keyotter` and socket, like `RiskEndToEndTests`.
final class ConfigTests: MultiKeyTestCase {
    private let presented = Recorder<ApprovalRequest>()
    private var service: AgentService!
    private var policyPath: String { personal + "/.keyotter.json" }
    private var project: String { directory + "/project" }
    private var prompts: Int { presented.values.count }
    private var unseals: Int { sealer.recipients.values.count }

    override func setUpWithError() throws {
        try super.setUpWithError()
        try makeDirectory(project)
    }

    override func tearDownWithError() throws {
        service?.stop()
        try super.tearDownWithError()
    }

    /// Without any master key.
    private func bindOnly() throws {
        try makeDirectory(personal)
        try store.bind("default", personal)
    }

    private func startService(deciding decision: ApprovalDecision = .deny, sopsPath: String? = nil, timeout: TimeInterval = 20) throws {
        let cli = try CodeIdentity(binary: Self.cliPath)
        service = AgentService(
            store: store, sealer: sealer,
            sops: SopsAdapter(helperPath: Self.cliPath, sopsPath: sopsPath, helperEnvironment: ["KEYOTTER_DATA_DIR": directory]),
            trust: { cli.matches($0) }, approvalTimeout: timeout, now: monotonicNow,
            readChain: { pid in
                let chain = ProcessInspector.chain(from: pid)
                guard let end = chain.firstIndex(where: { $0.identity.pid == getpid() }) else { return chain }
                return Array(chain[..<end])
                    + [ProcessNode(identity: chain[end].identity, ppid: 1, path: "/Applications/Host.app/Contents/MacOS/Host")]
            }
        )
        decide(decision)
        try service.start()
    }

    private func decide(_ decision: ApprovalDecision) {
        service.approvals.onPresent = { [presented, approvals = service.approvals] request in
            guard let request else { return }
            presented.append(request)
            approvals.decide(request.id, decision)
        }
    }

    private func keyotter(_ arguments: String..., input: String = "") throws -> Output {
        try start(Self.cliPath, arguments, input: input, directory: project)()
    }

    private func set(_ file: String, _ key: String, _ value: String, _ options: String...) throws -> Output {
        try start(Self.cliPath, ["set", "--name", "示例", "--file", file] + options + [key], input: value, directory: project)()
    }

    /// Prints the variables that were injected.
    private func read(_ files: String..., only: String? = nil) throws -> Output {
        try start(
            Self.cliPath, ["run"] + files.flatMap { ["--file", $0] } + (only.map { ["--only", $0] } ?? []) + ["--pristine", "--reason", "测试", "--", "/usr/bin/env"], directory: project
        )()
    }

    private func policy() throws -> RiskPolicy { try RiskPolicy.load(from: personal).policy }
    private func events() throws -> [AuditEvent] { try store.auditLog.entries(limit: 1000).events }
    /// The latest events in short, oldest first.
    private func log(_ count: Int) throws -> [String] {
        try events().suffix(count).map { "\($0.source.rawValue) \($0.action.rawValue) \($0.result.rawValue) \($0.auth.rawValue) \($0.keys.joined(separator: ","))" }
    }

    private func assertRefused(_ output: Output, _ part: String, status: Int32 = 1, line: UInt = #line) {
        XCTAssertEqual(output.status, status, line: line)
        XCTAssertEqual(output.stdout, "", line: line)
        XCTAssertTrue(output.stderr.contains(part), output.stderr, line: line)
    }

    /// Fails for one command, and otherwise is `sops`.
    private func brokenSops(failing command: String) throws -> String {
        let path = directory + "/sops-wrapper"
        try "#!/bin/sh\nfor a in \"$@\"; do [ \"$a\" = \(command) ] && exit 9; done\nexec '\(SopsAdapter.locate("sops"))' \"$@\"\n"
            .write(toFile: path, atomically: true, encoding: .utf8)
        XCTAssertEqual(chmod(path, 0o755), 0)
        return path
    }

    // MARK: Without keys, sops, approvals or the app

    func testConfigNeedsNothingButTheLog() throws {
        try bindOnly()
        for isRunning in [false, true] {
            if isRunning { try startService() }
            let source = isRunning ? "agent" : "cli"
            let file = isRunning ? "app/prod.yaml" : "web/dev.yaml"
            XCTAssertEqual(try set(file, "URL", "https://a", "--risk", "config").stderr, "")
            XCTAssertEqual(try set(file, "URL", "https://b").stderr, "", "stays config")
            XCTAssertEqual(try set(file, "URL", "https://c", "--risk", "config").stderr, "")
            // No PATH, so nothing could find `sops`.
            XCTAssertEqual(try read(file).stdout, "URL=https://c\n")
            XCTAssertEqual(try log(4), Array(repeating: "\(source) write allowed config_free URL", count: 3) + ["\(source) read allowed config_free URL"])
            XCTAssertFalse(FileManager.default.fileExists(atPath: personal + "/" + (file as NSString).deletingLastPathComponent))
            XCTAssertEqual(try keyotter("keys", "--file", file).stdout, "URL [config]\n")
            XCTAssertEqual(try keyotter("risk", "--file", file, "URL").stdout, "URL：config 配置（键设置）\n")
        }
        XCTAssertEqual([prompts, unseals], [0, 0])
        XCTAssertEqual(try keyotter("list").stdout, "app/prod.yaml [config]\nweb/dev.yaml [config]\n")
        XCTAssertEqual(try keyotter("list", "--all").stdout, "default:app/prod.yaml [config]\ndefault:web/dev.yaml [config]\n")
        let last = try XCTUnwrap(events().last)
        XCTAssertEqual([last.vault, last.target, last.cwd, last.risk?.rawValue, last.host], ["default:app/prod.yaml", "env", project, "config", "Host"])
        XCTAssertTrue(last.chain[0].hasPrefix("keyotter("), "\(last.chain)")
        service.lockForScreenSleep()
        XCTAssertEqual(try read("app/prod.yaml").stdout, "URL=https://c\n", "locked or not")
        XCTAssertEqual(try events().filter { $0.action == .lock }.count, 0, "nobody asked for that lock")
    }

    func testProjectVaultsWithoutAFileKeepTheirFormat() throws {
        let recipient = try addKey("default", vaultDirectory: personal)
        let project = ["-p", "myapp", "-e", "dev"]
        let keyotter = { [self] (arguments: [String], input: String) in try start(Self.cliPath, arguments, input: input, directory: self.project)() }
        for isRunning in [false, true] {
            if isRunning { try startService(deciding: .once) }
            for format in ["json", "yml", "env"] {
                let file = "myapp/dev." + format
                if isRunning {
                    // Its only variable becomes `config`, which takes the file away.
                    try createVault(personal + "/" + file, ["URL": "u"], for: recipient)
                    XCTAssertEqual(try keyotter(["risk"] + project + ["URL", "config"], "").stderr, "")
                    XCTAssertFalse(FileManager.default.fileExists(atPath: personal + "/" + file))
                } else {
                    XCTAssertEqual(try set(file, "URL", "u", "--risk", "config").stderr, "")
                }
                XCTAssertEqual(try keyotter(["keys"] + project, "").stdout, "URL [config]\n")
                XCTAssertEqual(try keyotter(["run"] + project + ["--pristine", "--reason", "测试", "--", "/usr/bin/env"], "").stdout, "URL=u\n")
                XCTAssertEqual(try keyotter(["set", "--name", "示例"] + project + ["--risk", "config", "OTHER"], "o").stderr, "")
                XCTAssertEqual(try policy().configs, [file: ["URL": "u", "OTHER": "o"]], "not split in two")
                // With the directory there, the volume itself knows that the two are one.
                if !isRunning { assertRefused(try keyotter(["set", "--name", "示例", "-p", "MyApp", "-e", "dev", "--risk", "config", "THIRD"], "t"), "大小写") }
                XCTAssertEqual(try keyotter(["set", "--name", "示例"] + project + ["SECRET"], "s").stderr, "")
                XCTAssertEqual(try VaultFile(path: personal + "/" + file).keys, ["SECRET"])
                XCTAssertEqual(try keyotter(["keys"] + project, "").stdout, "SECRET\nOTHER [config]\nURL [config]\n")
                try FileManager.default.removeItem(atPath: personal + "/myapp")
                try FileManager.default.removeItem(atPath: policyPath)
            }
        }
        try "{".write(toFile: policyPath, atomically: true, encoding: .utf8)
        assertRefused(try keyotter(["keys"] + project, ""), "危险等级设置损坏")
    }

    func testMistakes() throws {
        try bindOnly()
        XCTAssertEqual(try set("a.yaml", "URL", "u", "--risk", "config").stderr, "")
        let before = try Data(contentsOf: URL(fileURLWithPath: policyPath))
        assertRefused(try keyotter("risk", "--file", "a.yaml", "config"), "不能把整个文件设为 config", status: 2)
        assertRefused(try keyotter("risk", "--file", "a.yaml", "NOPE", "config"), "保险库里没有")
        assertRefused(try set("a.yaml", "URL", "u", "--risk", "config", "--key", "default"), "--key")
        assertRefused(try set("../x.yaml", "URL", "u", "--risk", "config"), "已绑定密钥库")
        assertRefused(try set("web/../../x.yaml", "URL", "u", "--risk", "config"), "不在密钥库「default」的目录内")
        assertRefused(try set("a.txt", "URL", "u", "--risk", "config"), "格式")
        assertRefused(try set("a.yaml", "sops", "u", "--risk", "config"), "保留名")
        assertRefused(try set("A.yaml", "URL", "u", "--risk", "config"), "大小写")
        assertRefused(try read("b.yaml"), "找不到保险库")
        assertRefused(try read("a.yaml", only: "NOPE"), "保险库里没有")
        XCTAssertEqual(symlink("/private/tmp", personal + "/out"), 0)
        assertRefused(try set("out/a.yaml", "URL", "u", "--risk", "config"), "不在密钥库「default」的目录内")
        XCTAssertEqual(symlink("nowhere.yaml", personal + "/dangling.yaml"), 0)
        XCTAssertEqual(try set("dangling.yaml", "URL", "u", "--risk", "config").status, 1)
        XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: policyPath)), before)
    }

    func testDamagedConfigsAreAnError() throws {
        try bindOnly()
        for text in [
            #"{"version": 1, "configs": {"a.yaml": {"K": 1}}}"#, #"{"version": 1, "configs": {"a.yaml": "x"}}"#, #"{"version": 1, "configs": {"../a.yaml": {"K": "v"}}}"#,
            #"{"version": 1, "configs": {"/a.yaml": {"K": "v"}}}"#, #"{"version": 1, "configs": {"a.txt": {"K": "v"}}}"#, #"{"version": 1, "files": {"a.yaml": "config"}}"#,
            #"{"version": 1, "keys": {"a.yaml": {"K": "config"}}}"#, #"{"version": 1, "config": {}}"#,
            #"{"version": 1, "keys": {"a.yaml": {"K": "asset"}}, "configs": {"a.yaml": {"K": "v"}}}"#
        ] {
            try text.write(toFile: policyPath, atomically: true, encoding: .utf8)
            assertRefused(try read("a.yaml"), "危险等级设置损坏")
            assertRefused(try set("a.yaml", "K", "v", "--risk", "config"), "危险等级设置损坏")
            XCTAssertEqual(try String(contentsOfFile: policyPath, encoding: .utf8), text)
        }
    }

    func testSettingsNeverGrowTooLargeToRead() throws {
        try bindOnly()
        let big = String(repeating: "x", count: 250_000)
        for index in 0..<4 { XCTAssertEqual(try set("a.yaml", "K\(index)", big, "--risk", "config").stderr, "") }
        let before = try Data(contentsOf: URL(fileURLWithPath: policyPath))
        assertRefused(try set("a.yaml", "K4", big, "--risk", "config"), "超过 1024 KiB")
        XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: policyPath)), before)
        try startService()
        assertRefused(try set("a.yaml", "K4", big, "--risk", "config"), "超过 1024 KiB")
        XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: policyPath)), before)
        XCTAssertEqual(try log(3), ["cli write allowed config_free K3", "cli write error none K4", "agent write error none K4"], "never called allowed")
        XCTAssertEqual(try set("a.yaml", "K3", big).stderr, "")
        XCTAssertEqual(try log(1), ["agent write allowed config_free K3"], "also when nothing changes")
        XCTAssertEqual(try keyotter("keys", "--file", "a.yaml").stdout, "K0 [config]\nK1 [config]\nK2 [config]\nK3 [config]\n")
    }

    // MARK: Log

    func testValuesInArgumentsNeverReachTheLog() throws {
        try addKey("default", vaultDirectory: personal)
        let secret = "SUPER_SECRET_VALUE_999"
        for isRunning in [false, true] {
            if isRunning { try startService(deciding: .once) }
            for options in ["--risk config CONF\(isRunning)", "PLAIN"] {
                let script = "printf '%s' \(secret) | '\(Self.cliPath)' set --name \(secret) --desc \(secret) --file a.yaml --reason \(secret) \(options); true"
                XCTAssertEqual(try start("/bin/zsh", ["-c", script], directory: project)().stderr, "")
            }
            XCTAssertEqual(try keyotter("run", "--file", "a.yaml", "--reason", secret, "--", "/bin/echo", secret).stdout, isRunning ? secret + "\n" : "")
        }
        let text = try String(contentsOfFile: store.auditLog.path, encoding: .utf8)
        XCTAssertFalse(text.contains(secret), text)
        XCTAssertEqual(try events().count, 6)
        XCTAssertTrue(text.contains("zsh("), text)
        XCTAssertFalse(try keyotter("log").stdout.contains(secret))
    }

    func testConcurrentProcessesLoseNothing() throws {
        try bindOnly()
        for worker in 0..<8 { try FileRisk(path: personal + "/a.yaml", tier: .general, config: store.loadConfig()).saveConfig("K\(worker)", "v") {} }
        // Close to the limit, so that the log is rotated in the middle.
        var filler = AuditEvent(source: .app, action: .lock, chain: [])
        filler.error = String(repeating: "x", count: 1000)
        var size = 0, fillers = 0
        while size < AuditLog.maximumSize - 40_000 {
            try store.auditLog.append(filler)
            fillers += 1
            size = try XCTUnwrap(FileManager.default.attributesOfItem(atPath: store.auditLog.path)[.size] as? Int)
        }
        let running = try (0..<8).map { worker in
            try start("/bin/sh", ["-c", "for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25; do '\(Self.cliPath)' run --file a.yaml --only K\(worker) --reason test -- /usr/bin/true || exit 1; done"], directory: project)
        }
        for output in running.map({ $0() }) { XCTAssertEqual([output.stderr, "\(output.status)"], ["", "0"]) }
        XCTAssertTrue(FileManager.default.fileExists(atPath: store.auditLog.previousPath))
        let (events, damaged) = try store.auditLog.entries(limit: 10_000)
        XCTAssertEqual([events.count, damaged], [fillers + 200, 0])
        XCTAssertEqual(Dictionary(grouping: events.flatMap(\.keys)) { $0 }.mapValues(\.count), Dictionary(uniqueKeysWithValues: (0..<8).map { ("K\($0)", 25) }))
    }

    func testWithoutALogConfigIsOffLimits() throws {
        try bindOnly()
        XCTAssertEqual(try set("a.yaml", "URL", "u", "--risk", "config").stderr, "")
        let before = try Data(contentsOf: URL(fileURLWithPath: policyPath))
        unlink(store.auditLog.path)
        XCTAssertEqual(symlink(directory + "/elsewhere", store.auditLog.path), 0)
        for isRunning in [false, true] {
            if isRunning { try startService() }
            for output in [try read("a.yaml"), try set("a.yaml", "URL", "new"), try set("b.yaml", "NEW", "n", "--risk", "config")] {
                assertRefused(output, "无法写入调用日志，已拒绝")
            }
        }
        XCTAssertThrowsError(try service.decryptKeyForQuickFill(vaultPath: personal + "/a.yaml", key: "URL"))
        XCTAssertEqual(service.recentKeys, [])
        XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: policyPath)), before)
        XCTAssertFalse(FileManager.default.fileExists(atPath: directory + "/elsewhere"))
    }

    /// Losing the log must not lock anyone out of what they approve themselves, unless plain values are along.
    func testWithoutALogApprovalsStillWork() throws {
        let recipient = try addKey("default", vaultDirectory: personal)
        try createVault(personal + "/a.yaml", for: recipient)
        try startService(deciding: .once)
        XCTAssertEqual(try set("a.yaml", "URL", "u", "--risk", "config").stderr, "")
        XCTAssertEqual(chmod(store.auditLog.path, 0o644), 0)
        XCTAssertEqual(try read("a.yaml", only: "ONE").stdout, "ONE=v\n")
        assertRefused(try read("a.yaml"), "无法写入调用日志")
        let created = try set("new.yaml", "ONE", "v")
        XCTAssertEqual(created.status, 0)
        XCTAssertTrue(created.stderr.contains("没有记入调用日志"), created.stderr)
    }

    /// Otherwise the user would confirm for nothing, and a refused request would leave a grant behind.
    func testWithoutALogAMixedRunNeitherAsksNorGrants() throws {
        let recipient = try addKey("default", vaultDirectory: personal)
        try createVault(personal + "/a.yaml", for: recipient)
        try createVault(personal + "/prod.yaml", for: recipient)
        try startService(deciding: .allow(.project, .halfHour))
        for file in ["a.yaml", "prod.yaml"] { XCTAssertEqual(try set(file, "URL", "u", "--risk", "config").stderr, "") }
        let log = store.auditLog.path
        let clean = { XCTAssertEqual(rename(log + ".kept", log), 0) }
        for (name, breakLog) in [
            ("0644", { XCTAssertEqual(chmod(log, 0o644), 0) }),
            ("link", { XCTAssertEqual(rename(log, log + ".kept"), 0); XCTAssertEqual(symlink(log + ".kept", log), 0) })
        ] {
            let before = try Data(contentsOf: URL(fileURLWithPath: log))
            for file in ["a.yaml", "prod.yaml"] {
                breakLog()
                assertRefused(try read(file), "无法写入调用日志")
                XCTAssertEqual([prompts, unseals, service.status.grants.count], [0, 0, 0], name)
                if name == "link" { clean() } else { XCTAssertEqual(chmod(log, 0o600), 0) }
            }
            XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: log)), before, "nothing made up")
        }
        // Broken only while the user is being asked.
        for (count, file) in ["a.yaml", "prod.yaml"].enumerated() {
            service.approvals.onPresent = { [presented, approvals = service.approvals] request in
                guard let request else { return }
                presented.append(request)
                XCTAssertEqual(chmod(log, 0o644), 0)
                approvals.decide(request.id, .allow(.project, .halfHour))
            }
            assertRefused(try read(file), "无法写入调用日志")
            XCTAssertEqual([prompts, unseals], [count + 1, count + 1])
            XCTAssertEqual(service.status.grants, [])
            XCTAssertEqual(service.status.keys.map(\.isUnlocked), [false])
            XCTAssertEqual(chmod(log, 0o600), 0)
        }
        decide(.allow(.project, .halfHour))
        for _ in 0..<2 { XCTAssertEqual(try read("a.yaml").stdout.split(separator: "\n").sorted(), ["ONE=v", "URL=u"]) }
        XCTAssertEqual(prompts, 3)
        XCTAssertEqual(try self.log(2), ["agent read granted touch_id ONE,URL", "agent read allowed grant ONE,URL"], "once each")
        XCTAssertEqual(chmod(log, 0o644), 0)
        assertRefused(try read("a.yaml"), "无法写入调用日志")
        XCTAssertEqual(chmod(log, 0o600), 0)
        XCTAssertEqual(service.status.grants.count, 1, "an earlier grant stays")
    }

    func testEveryOutcomeIsRecorded() throws {
        let recipient = try addKey("default", vaultDirectory: personal)
        try createVault(personal + "/a.yaml", for: recipient)
        try startService(deciding: .deny, timeout: 1)
        XCTAssertEqual(try read("a.yaml").status, 1)
        XCTAssertEqual(try log(1), ["agent read denied none ONE"])
        service.approvals.onPresent = { _ in }
        XCTAssertEqual(try read("a.yaml").status, 1)
        XCTAssertEqual(try log(1), ["agent read timeout none ONE"])
        service.approvals.onPresent = { [service = service!] in if $0 != nil { service.lockForScreenSleep() } }
        XCTAssertEqual(try read("a.yaml").status, 1)
        XCTAssertEqual(try log(1), ["agent read locked none ONE"])
        XCTAssertEqual(try read("gone.yaml").status, 1)
        XCTAssertEqual(try log(1), ["agent read error none "])
        XCTAssertTrue(try XCTUnwrap(events().last?.error).contains("找不到保险库"))

        decide(.allow(.host, .sevenDays))
        for _ in 0..<2 { XCTAssertEqual(try read("a.yaml").stdout, "ONE=v\n") }
        XCTAssertEqual(try log(2), ["agent read granted touch_id ONE", "agent read allowed grant ONE"])
        let granted = try XCTUnwrap(events().suffix(2).first)
        XCTAssertEqual([granted.scope?.rawValue, granted.duration, granted.risk?.rawValue], ["host", "7d", "standard"])
        decide(.allow(.host, .halfHour))
        XCTAssertEqual(try set("a.yaml", "TWO", "w").stderr, "")
        for _ in 0..<2 { service.lockForScreenSleep() }
        XCTAssertEqual(try log(2), ["agent write granted touch_id TWO", "app lock allowed none "], "once, not for every event")
        XCTAssertEqual(try events().last?.target, "screen_lock")
        XCTAssertEqual(try read("a.yaml", only: "ONE").stdout, "ONE=v\n")
        XCTAssertEqual(try keyotter("revoke", "--id", "nope").status, 1)
        XCTAssertEqual(try keyotter("revoke", "--id", service.status.grants[0].id).status, 0)
        XCTAssertEqual(try keyotter("revoke", "--all").status, 0)
        XCTAssertEqual(try keyotter("lock").status, 0)
        service.revoke(id: nil)
        service.lockNow()
        XCTAssertEqual(try log(6), [
            "agent revoke error none ", "agent revoke allowed none ONE", "agent revoke allowed none ", "agent lock allowed none ",
            "app revoke allowed none ", "app lock allowed none "
        ])
        let count = try events().count
        for command in ["status", "list", "recipient", "log", "help"] { XCTAssertEqual(try keyotter(command).status, 0) }
        for command in ["keys", "risk"] { XCTAssertEqual(try keyotter(command, "--file", "a.yaml").status, 0) }
        XCTAssertEqual(try events().count, count, "looking is not logged")
    }

    // MARK: Without the app

    func testWhatTheCommandLineDoesAloneIsRecorded() throws {
        try addKey("default", vaultDirectory: personal)
        XCTAssertEqual(try set("a.yaml", "ONE", "v").stderr, "")
        XCTAssertEqual(try keyotter("risk", "--file", "a.yaml", "ONE", "asset").stderr, "")
        XCTAssertEqual(try log(2), ["cli write allowed none ONE", "cli risk allowed none ONE"])
        XCTAssertEqual(try events().last?.risk, .asset)

        XCTAssertEqual(try set("web/dev.yaml", "URL", "u", "--risk", "config").stderr, "")
        let raised = try keyotter("risk", "--file", "web/dev.yaml", "URL", "standard")
        XCTAssertEqual(raised.stdout, "URL：standard 普通（键设置）\n")
        XCTAssertTrue(raised.stderr.contains("旧明文仍留在 Git 历史中"), raised.stderr)
        XCTAssertEqual(try log(1), ["cli risk allowed none URL"])
        XCTAssertEqual(try policy().configs, [:])
        XCTAssertEqual(try VaultFile(path: personal + "/web/dev.yaml").keys, ["URL"])

        // The same while replacing the value.
        XCTAssertEqual(try set("web/prod.yaml", "URL", "old", "--risk", "config").stderr, "")
        XCTAssertTrue(try set("web/prod.yaml", "URL", "new", "--risk", "asset").stderr.contains("Git 历史"))
        XCTAssertEqual(try keyotter("keys", "--file", "web/prod.yaml").stdout, "URL [asset]\n")

        // What takes the master key does not work.
        assertRefused(try keyotter("risk", "--file", "a.yaml", "ONE", "config"), "KeyOtter.app 没有运行")
        assertRefused(try set("a.yaml", "ONE", "x", "--risk", "config"), "KeyOtter.app 没有运行")
        XCTAssertEqual(try set("a.yaml", "URL", "u", "--risk", "config").stderr, "")
        assertRefused(try read("a.yaml"), "KeyOtter.app 没有运行")
        XCTAssertEqual(try read("a.yaml", only: "URL").stdout, "URL=u\n")
        assertRefused(try keyotter("risk", "--file", "a.yaml", "URL", "standard"), "KeyOtter.app 没有运行")
        XCTAssertEqual(try read("a.yaml", only: "URL").stdout, "URL=u\n", "still there")
        try startService(deciding: .once)
        XCTAssertEqual(try read("web/dev.yaml", "web/prod.yaml").stdout, "URL=new\n")
    }

    func testEncryptingIntoAVaultWithoutADirectory() throws {
        try addKey("default", vaultDirectory: personal)
        let bin = directory + "/bin"
        try makeDirectory(bin)
        XCTAssertEqual(symlink(try brokenSops(failing: "encrypt"), bin + "/sops"), 0)
        let missing = { [self] in !FileManager.default.fileExists(atPath: personal + "/ghost") }
        for file in ["ghost/dev.yaml", "ghost/deep/er/dev.yaml"] {
            for isExisting in [true, false] {
                XCTAssertEqual(try set(file, "URL", "old", "--risk", "config").stderr, "")
                XCTAssertTrue(missing())
                let before = try policy()
                let failed = try start(
                    Self.cliPath, ["set", "--name", "示例", "--file", file] + (isExisting ? ["--risk", "standard", "URL"] : ["ONE"]), input: "v",
                    environment: ["PATH": bin], directory: project
                )()
                assertRefused(failed, "sops")
                XCTAssertTrue(missing(), "nothing is left behind")
                XCTAssertEqual(try policy(), before)
                if isExisting {
                    XCTAssertTrue(try set(file, "URL", "new", "--risk", "standard").stderr.contains("Git 历史"))
                    XCTAssertEqual(try policy().configs, [:])
                    XCTAssertEqual(try set(file, "NEXT", "n", "--risk", "config").stderr, "")
                    XCTAssertEqual(try keyotter("keys", "--file", file).stdout, "URL\nNEXT [config]\n")
                } else {
                    XCTAssertEqual(try set(file, "ONE", "v").stderr, "")
                    XCTAssertEqual(try keyotter("keys", "--file", file).stdout, "ONE\nURL [config]\n")
                }
                var folder = (personal + "/" + file as NSString).deletingLastPathComponent
                while folder != personal {
                    XCTAssertEqual(try FileManager.default.attributesOfItem(atPath: folder)[.posixPermissions] as? Int, 0o700, folder)
                    folder = (folder as NSString).deletingLastPathComponent
                }
                try FileManager.default.removeItem(atPath: personal + "/ghost")
                try FileManager.default.removeItem(atPath: policyPath)
            }
        }
        assertRefused(try set("ghost/dev.yaml", "ONE", "v"), "目录不存在")
        XCTAssertTrue(missing())
    }

    func testFailedEncryptionLeavesNoDirectory() throws {
        struct Failure: Error {}
        try makeDirectory(personal)
        for file in ["ghost/dev.yaml", "ghost/deep/er/dev.yaml"] {
            XCTAssertThrowsError(try Vault.withDirectory(for: personal + "/" + file) {
                XCTAssertTrue(FileManager.default.fileExists(atPath: (self.personal + "/" + file as NSString).deletingLastPathComponent))
                throw Failure()
            })
            XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: personal), [])
        }
        try makeDirectory(personal + "/kept")
        XCTAssertThrowsError(try Vault.withDirectory(for: personal + "/kept/new/dev.yaml") { throw Failure() })
        XCTAssertEqual(try FileManager.default.subpathsOfDirectory(atPath: personal), ["kept"])
    }

    func testDirectoryOfARelativePath() throws {
        struct Failure: Error {}
        try makeDirectory(personal)
        let previous = FileManager.default.currentDirectoryPath
        XCTAssertTrue(FileManager.default.changeCurrentDirectoryPath(personal))
        defer { XCTAssertTrue(FileManager.default.changeCurrentDirectoryPath(previous)) }
        for (file, created) in [("rel.yaml", []), ("relsub/rel.yaml", ["relsub"])] {
            var calls = 0
            XCTAssertThrowsError(try Vault.withDirectory(for: file) {
                calls += 1
                XCTAssertEqual(try FileManager.default.subpathsOfDirectory(atPath: self.personal), created, file)
                throw Failure()
            }) { XCTAssertTrue($0 is Failure, "\($0)") }
            XCTAssertEqual(try FileManager.default.subpathsOfDirectory(atPath: personal), [], file)
            try Vault.withDirectory(for: file) {
                calls += 1
                XCTAssertTrue(FileManager.default.createFile(atPath: file, contents: nil))
            }
            XCTAssertEqual(calls, 2, file)
            XCTAssertTrue(FileManager.default.fileExists(atPath: personal + "/" + file), file)
            try FileManager.default.removeItem(atPath: personal + "/" + (created.first ?? file))
        }
    }

    // MARK: Mixed

    func testMixedRunAsksOnlyForWhatIsEncrypted() throws {
        try setUpBothKeys()
        for (file, value) in [("a.yaml", "a"), ("b.yaml", "b")] { try createVault(personal + "/" + file, ["ONE": value], for: defaultKey) }
        try createVault(work + "/w.yaml", ["W": "w"], for: workKey)
        try startService(deciding: .once)
        for (file, key, value) in [("a.yaml", "URL", "ua"), ("b.yaml", "URL", "ub"), ("c.yaml", "ONE", "plain")] {
            XCTAssertEqual(try set(personal + "/" + file, key, value, "--risk", "config").stderr, "")
        }
        XCTAssertEqual(try set(work + "/w.yaml", "WURL", "uw", "--risk", "config").stderr, "")
        XCTAssertEqual([prompts, unseals], [0, 0])
        let lines = { (output: Output) in output.stdout.split(separator: "\n").sorted().joined(separator: " ") }
        XCTAssertEqual(lines(try read("a.yaml", "b.yaml")), "ONE=b URL=ub")
        XCTAssertEqual(lines(try read("b.yaml", "a.yaml")), "ONE=a URL=ua")
        XCTAssertEqual(presented.values.last?.vaults.map(\.keys), [["ONE"], ["ONE"]])
        XCTAssertEqual(presented.values.last?.risk, .standard)
        XCTAssertEqual(lines(try read("a.yaml", "c.yaml")), "ONE=plain URL=ua", "the later file wins, encrypted or not")
        XCTAssertEqual(lines(try read("c.yaml", "a.yaml")), "ONE=a URL=ua")
        XCTAssertEqual(try log(1), ["agent read granted touch_id ONE,URL"])
        let (asked, unsealed) = (prompts, unseals)
        XCTAssertEqual(lines(try read("a.yaml", work + "/w.yaml", only: "URL,WURL")), "URL=ua WURL=uw", "across master keys")
        XCTAssertEqual([prompts, unseals], [asked, unsealed])
        XCTAssertEqual(lines(try read("a.yaml", work + "/w.yaml", only: "ONE,WURL")), "ONE=a WURL=uw", "one key is enough")
        XCTAssertEqual(presented.values.last?.vaults.map(\.path), [personal + "/a.yaml"])
        assertRefused(try read("a.yaml", work + "/w.yaml"), "一次 run 只能使用一把主密钥")
    }

    // MARK: Changing levels

    func testTurningASecretIntoConfig() throws {
        let recipient = try addKey("default", vaultDirectory: personal)
        try createVault(personal + "/web/prod.yaml", ["ONE": "1"], for: recipient)
        try startService(deciding: .allow(.host, .halfHour))
        decide(.once)
        XCTAssertEqual(try set("web/prod.yaml", "TWO", "2").stderr, "")
        XCTAssertEqual(try keyotter("risk", "--file", "web/prod.yaml", "ONE", "asset").stderr, "")
        let file = personal + "/web/prod.yaml"
        let (vault, settings) = (try Data(contentsOf: URL(fileURLWithPath: file)), try Data(contentsOf: URL(fileURLWithPath: policyPath)))
        for decision in [ApprovalDecision.deny, .allow(.session, .halfHour)] {
            decide(decision)
            XCTAssertEqual(try keyotter("risk", "--file", "web/prod.yaml", "ONE", "config").status, 1)
            XCTAssertEqual(try set("web/prod.yaml", "ONE", "new", "--risk", "config").status, 1)
        }
        XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: file)), vault)
        XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: policyPath)), settings)
        let request = try XCTUnwrap(presented.values.last)
        XCTAssertTrue(request.lowersRisk && request.storesPlainText)
        XCTAssertTrue(ApprovalSummary(request).authenticationReason.contains("明文配置"))
        XCTAssertTrue(try XCTUnwrap(ApprovalSummary(request).warning).contains("明文"))

        decide(.once)
        let unsealed = unseals
        XCTAssertEqual(try keyotter("risk", "--file", "web/prod.yaml", "ONE", "config").stdout, "ONE：config 配置（键设置）\n")
        XCTAssertEqual(unseals, unsealed + 1, "one Touch ID")
        XCTAssertEqual(try log(1), ["agent risk granted touch_id ONE"])
        XCTAssertEqual(try VaultFile(path: file).keys, ["TWO"])
        XCTAssertEqual(try policy().configs, ["web/prod.yaml": ["ONE": "1"]])
        XCTAssertEqual(try policy().keys, [:], "its old level is gone")
        XCTAssertEqual(try read("web/prod.yaml", only: "TWO").stdout, "TWO=2\n", "the rest still opens")

        // The last one takes the file with it.
        XCTAssertEqual(try set("web/prod.yaml", "TWO", "zwei", "--risk", "config").stderr, "")
        XCTAssertFalse(FileManager.default.fileExists(atPath: file))
        let asked = prompts
        XCTAssertEqual(try read("web/prod.yaml").stdout.split(separator: "\n").sorted(), ["ONE=1", "TWO=zwei"])
        XCTAssertEqual(service.status.grants, [])
        XCTAssertEqual(try set("web/prod.yaml", "THREE", "3").stderr, "", "a new vault again")
        XCTAssertEqual(prompts, asked)
    }

    /// A write grant would otherwise also cover a file created in its place, and keep the master key in memory.
    func testNoGrantOutlivesTheVaultItIsFor() throws {
        let recipient = try addKey("default", vaultDirectory: personal)
        try startService()
        for (file, risk) in [("prod/app.yaml", RiskLevel.asset), ("web/dev.yaml", .standard)] {
            for command in ["risk", "set"] {
                try createVault(personal + "/" + file, for: recipient)
                decide(.allow(.project, .halfHour))
                XCTAssertEqual(try set(file, "ONE", "w").stderr, "")
                XCTAssertEqual(try read(file).stdout, "ONE=w\n")
                XCTAssertEqual(Set(service.status.grants.map(\.risk)), [risk])
                XCTAssertEqual(service.status.grants.count, 2, "one to write, one to read")
                XCTAssertEqual(service.status.keys.map(\.isUnlocked), [true])
                decide(.once)
                let lowered = command == "risk" ? try keyotter("risk", "--file", file, "ONE", "config") : try set(file, "ONE", "x", "--risk", "config")
                XCTAssertEqual(lowered.stderr, "")
                XCTAssertFalse(FileManager.default.fileExists(atPath: personal + "/" + file))
                XCTAssertEqual(service.status.grants, [])
                XCTAssertEqual(service.status.keys.map(\.isUnlocked), [false])
                try FileManager.default.removeItem(atPath: policyPath)
            }
        }
    }

    func testFailedRemovalPutsTheSettingsBack() throws {
        let recipient = try addKey("default", vaultDirectory: personal)
        try createVault(personal + "/a.yaml", for: recipient)
        try startService(deciding: .once, sopsPath: brokenSops(failing: "unset"))
        let vault = try Data(contentsOf: URL(fileURLWithPath: personal + "/a.yaml"))
        assertRefused(try keyotter("risk", "--file", "a.yaml", "ONE", "config"), "sops")
        XCTAssertFalse(FileManager.default.fileExists(atPath: policyPath), "there was none before")
        // Written by hand, and put back to the byte.
        let settings = #"{ "configs": {"a.yaml": {"URL": "u"}}, "keys": {"a.yaml": {"ONE": "asset"}}, "version": 1 }"#
        try settings.write(toFile: policyPath, atomically: true, encoding: .utf8)
        assertRefused(try keyotter("risk", "--file", "a.yaml", "ONE", "config"), "sops")
        assertRefused(try set("a.yaml", "ONE", "new", "--risk", "config"), "sops")
        XCTAssertEqual(try String(contentsOfFile: policyPath, encoding: .utf8), settings)
        XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: personal + "/a.yaml")), vault)
        XCTAssertEqual(try log(1), ["agent write error touch_id ONE"])
        XCTAssertEqual(try read("a.yaml").stdout.split(separator: "\n").sorted(), ["ONE=v", "URL=u"])
    }

    func testTurningConfigIntoASecret() throws {
        let recipient = try addKey("default", vaultDirectory: personal)
        try createVault(personal + "/a.yaml", for: recipient)
        try startService(deciding: .deny)
        for key in ["A", "B"] { XCTAssertEqual(try set("a.yaml", key, "plain" + key, "--risk", "config").stderr, "") }
        XCTAssertEqual(try keyotter("risk", "--file", "a.yaml", "A", "asset").status, 1, "a write to an existing vault")
        XCTAssertEqual(try policy().configs["a.yaml"]?["A"], "plainA")
        decide(.once)
        let raised = try keyotter("risk", "--file", "a.yaml", "A", "asset")
        XCTAssertEqual(raised.stdout, "A：asset 资产类（键设置）\n")
        XCTAssertTrue(raised.stderr.contains("请轮换并清理历史"))
        XCTAssertEqual(try log(1), ["agent risk granted touch_id A"])
        XCTAssertTrue(try set("a.yaml", "B", "new", "--risk", "standard").stderr.contains("Git 历史"))
        XCTAssertEqual(try policy().configs, [:])
        XCTAssertEqual(try VaultFile(path: personal + "/a.yaml").keys, ["ONE", "A", "B"])
        XCTAssertEqual(try read("a.yaml").stdout.split(separator: "\n").sorted(), ["A=plainA", "B=new", "ONE=v"])
        XCTAssertFalse(try String(contentsOfFile: policyPath, encoding: .utf8).contains("plain"))
    }

    func testFailedEncryptionKeepsTheConfig() throws {
        let recipient = try addKey("default", vaultDirectory: personal)
        try createVault(personal + "/a.yaml", for: recipient)
        try startService(deciding: .once, sopsPath: brokenSops(failing: "set"))
        XCTAssertEqual(try set("a.yaml", "URL", "u", "--risk", "config").stderr, "")
        let before = try Data(contentsOf: URL(fileURLWithPath: policyPath))
        assertRefused(try keyotter("risk", "--file", "a.yaml", "URL", "standard"), "sops")
        assertRefused(try set("a.yaml", "URL", "new", "--risk", "asset"), "sops")
        XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: policyPath)), before)
        XCTAssertEqual(try VaultFile(path: personal + "/a.yaml").keys, ["ONE"])
    }

    func testOneNameInBothPlacesStopsEverything() throws {
        let recipient = try addKey("default", vaultDirectory: personal)
        try createVault(personal + "/a.yaml", for: recipient)
        try startService(deciding: .allow(.host, .sevenDays))
        XCTAssertEqual(try read("a.yaml").stdout, "ONE=v\n")
        let text = #"{"version": 1, "configs": {"a.yaml": {"ONE": "plain", "URL": "u"}}}"#
        try text.write(toFile: policyPath, atomically: true, encoding: .utf8)
        for output in [
            try read("a.yaml"), try read("a.yaml", only: "URL"), try keyotter("keys", "--file", "a.yaml"), try set("a.yaml", "ONE", "x"), try set("a.yaml", "URL", "x"),
            try set("a.yaml", "ONE", "x", "--risk", "config"), try keyotter("risk", "--file", "a.yaml"), try keyotter("risk", "--file", "a.yaml", "ONE", "asset")
        ] { assertRefused(output, "已停止操作，请删掉其中一个") }
        XCTAssertThrowsError(try service.quickFillIndex())
        XCTAssertThrowsError(try service.decryptKeyForQuickFill(vaultPath: personal + "/a.yaml", key: "ONE"))
        XCTAssertEqual(try String(contentsOfFile: policyPath, encoding: .utf8), text)
        XCTAssertEqual([prompts, unseals], [1, 1])
        service.stop()
        assertRefused(try read("a.yaml", only: "URL"), "已停止操作，请删掉其中一个")
    }

    func testAConflictSaysInWhichVaultDirectoryItIs() throws {
        try setUpBothKeys()
        for (directory, key) in [(personal, defaultKey), (work, workKey)] { try createVault(directory + "/svc/prod.yaml", for: key) }
        try startService()
        try #"{"version": 1, "configs": {"svc/prod.yaml": {"ONE": "plain"}}}"#.write(toFile: work + "/.keyotter.json", atomically: true, encoding: .utf8)
        XCTAssertThrowsError(try service.quickFillIndex()) {
            XCTAssertTrue($0.localizedDescription.hasSuffix("：" + self.work + "/svc/prod.yaml"), $0.localizedDescription)
        }
        assertRefused(try keyotter("keys", "-v", "work", "--file", "svc/prod.yaml"), work + "/svc/prod.yaml")
        XCTAssertEqual(try keyotter("keys", "-v", "default", "--file", "svc/prod.yaml").stdout, "ONE [asset]\n")
    }

    // MARK: Quick fill

    @MainActor
    private func fill(_ entry: VaultKeyEntry, copyOnly: Bool = false, onActivate: @escaping () -> Void = {}) -> (pasted: [String?], messages: [String]) {
        let pasteboard = NSPasteboard.withUniqueName()
        defer { pasteboard.releaseGlobally() }
        var (pasted, messages): ([String?], [String]) = ([], [])
        let environment = FillEnvironment(
            canPaste: { true }, target: { nil }, paste: { pasted.append(pasteboard.string(forType: .string)) }, present: { _ in },
            notify: { text, _ in messages.append(text) }
        )
        let controller = QuickFillController(service: service, clipboard: SecureClipboard(pasteboard: pasteboard), environment: environment)
        let done = expectation(description: "filled")
        controller.fill(entry, into: FillTarget(name: "Browser", isFrontmost: { true }, activate: onActivate), copyOnly: copyOnly) { done.fulfill() }
        wait(for: [done], timeout: 15)
        return (pasted, messages)
    }

    @MainActor
    func testQuickFillWithoutAMasterKey() throws {
        try bindOnly()
        try startService()
        XCTAssertEqual(try set("web/dev.yaml", "URL", "https://a", "--risk", "config").stderr, "")
        XCTAssertEqual(service.status.state, .uninitialized)
        let entry = try XCTUnwrap(service.quickFillIndex().entries.first)
        XCTAssertEqual(entry, VaultKeyEntry(vaultRelativePath: "web/dev.yaml", fullPath: personal + "/web/dev.yaml", keyName: "URL", tier: .dev, risk: .config, displayName: "示例"))

        var shown: QuickFillPanel?
        let controller = QuickFillController(
            service: service, clipboard: SecureClipboard(pasteboard: .withUniqueName()),
            environment: FillEnvironment(canPaste: { false }, target: { nil }, present: { shown = $0 })
        )
        controller.show()
        defer { controller.close() }
        let model = try XCTUnwrap(shown?.model)
        let deadline = monotonicNow() + 5
        while case .loading = model.content, monotonicNow() < deadline { RunLoop.main.run(until: Date(timeIntervalSinceNow: 0.02)) }
        XCTAssertEqual(model.entries, [entry])

        service.lockForScreenSleep()
        XCTAssertEqual(fill(entry).pasted, ["https://a"])
        XCTAssertEqual(try log(2), ["app quick_fill allowed config_free URL", "app quick_fill pasted config_free URL"])
        XCTAssertEqual(try events().last?.target, "Browser")
        XCTAssertEqual(service.recentKeys.map(\.vaultPath), [personal + "/web/dev.yaml"])
        XCTAssertEqual(try service.quickFillIndex().recent(service.recentKeys), [entry])
        XCTAssertEqual(fill(entry, copyOnly: true).messages.count, 1)
        XCTAssertEqual(try log(1), ["app quick_fill copied config_free URL"])
        XCTAssertEqual(fill(entry, onActivate: { [service] in service!.lockNow() }).pasted, [])
        XCTAssertEqual(try log(1), ["app quick_fill locked config_free URL"])
        XCTAssertEqual(unseals, 0)

        XCTAssertEqual(chmod(store.auditLog.path, 0o644), 0)
        let refused = fill(entry)
        XCTAssertEqual(refused.pasted, [])
        XCTAssertTrue(refused.messages.first?.contains("无法写入调用日志") == true, "\(refused.messages)")
    }

    @MainActor
    func testEncryptedQuickFillsAreRecordedOnce() throws {
        let recipient = try addKey("default", vaultDirectory: personal)
        try createVault(personal + "/a.yaml", for: recipient)
        try startService()
        let entry = try XCTUnwrap(service.quickFillIndex().entries.first)
        XCTAssertEqual(fill(entry).pasted, ["v"])
        XCTAssertEqual(try events().map { "\($0.result.rawValue) \($0.auth.rawValue)" }, ["pasted touch_id"])
        try FileManager.default.removeItem(atPath: entry.fullPath)
        XCTAssertEqual(fill(entry).pasted, [])
        XCTAssertEqual(try log(1), ["app quick_fill error none "])
    }

    // MARK: Window

    @MainActor
    func testLogWindow() throws {
        try bindOnly()
        try startService()
        XCTAssertEqual(try set("a.yaml", "URL", "u", "--risk", "config").stderr, "")
        let pasteboard = NSPasteboard.withUniqueName()
        defer { pasteboard.releaseGlobally() }
        let app = AppDelegate(service: service, pasteboard: pasteboard)
        var shown: [NSWindow] = []
        app.auditLogWindow.present = { shown.append($0) }
        XCTAssertFalse(app.isBusy)
        _ = app.perform(NSSelectorFromString("showAuditLog"))
        XCTAssertTrue(app.isBusy && app.auditLogWindow.isOpen)
        let window = try XCTUnwrap(shown.first)
        XCTAssertEqual(window.sharingType, .none)
        XCTAssertFalse(window.isVisible)
        let text = try XCTUnwrap((window.contentView as? NSScrollView)?.documentView as? NSTextView)
        XCTAssertFalse(text.isEditable)
        XCTAssertTrue(text.string.contains("写入 配置  放行（配置，免授权）  default:a.yaml [URL]"), text.string)
        XCTAssertEqual(try read("a.yaml").status, 0)
        app.auditLogWindow.show()
        XCTAssertTrue(shown.count == 2 && shown[1] === window, "read again, not opened again")
        XCTAssertTrue(text.string.hasPrefix(try XCTUnwrap(events().last).summary), "newest first")
        window.close()
        XCTAssertFalse(app.isBusy)
    }

    @MainActor
    func testConfigBadge() {
        let width = { (risk: RiskLevel, tier: EnvironmentTier) in NSHostingView(rootView: TierBadge(tier: tier, risk: risk)).fittingSize.width }
        XCTAssertGreaterThan(width(.config, .general), 0)
        XCTAssertEqual(width(.config, .prod), width(.config, .dev), "the level counts, not the name")
    }
}
