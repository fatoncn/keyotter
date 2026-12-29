import CryptoKit
import Darwin
import XCTest
@testable import KeyOtterCore

/// A real service over a real socket with the real CLI, "restarted" by replacing the service: its memory is gone and its
/// monotonic clock starts over, while the wall clock and the data directory go on. The host is a program of the test's own
/// with a signature of its own.
class PersistedGrantTestCase: TemporaryDirectoryTestCase {
    /// Can be told to wait for a cancellation, or to be refused, like a Touch ID prompt.
    final class Sealer: KeySealer, @unchecked Sendable {
        enum Mode { case open, refuse, wait }
        private let inner = InMemoryKeySealer()
        let reasons = Recorder<String>()
        let waiting = DispatchSemaphore(value: 0)
        nonisolated(unsafe) var mode = Mode.open
        nonisolated(unsafe) var beforeOpening: () -> Void = {}

        func seal(_ secret: SecretBuffer, recipient: String) throws -> SealedKey { try inner.seal(secret, recipient: recipient) }

        func unseal(_ sealed: SealedKey, reason: String, timeout: TimeInterval, cancellation: UnsealCancellation) throws -> SecretBuffer {
            reasons.append(reason)
            switch mode {
            case .open: break
            case .refuse: throw KeyOtterError("用户取消", outcome: .cancelled)
            case .wait:
                let cancelled = DispatchSemaphore(value: 0)
                cancellation.onCancel { cancelled.signal() }
                waiting.signal()
                throw KeyOtterError(cancelled.wait(timeout: .now() + 20) == .success ? "cancelled" : "never cancelled")
            }
            beforeOpening()
            return try inner.unseal(sealed, reason: reason, timeout: timeout, cancellation: cancellation)
        }
    }

    let sealer = Sealer()
    let presented = Recorder<ApprovalRequest>()
    var service: AgentService!
    private(set) var clock = TestClock()
    let wall = TestClock()
    nonisolated(unsafe) var host: ProcessNode!
    private var processes: [Process] = []
    var store: KeyStore { KeyStore(directory: directory) }
    var grantsPath: String { directory + "/grants.json" }
    var project: String { directory + "/projects/web" }
    var file: String { directory + "/vault/web/dev.yaml" }

    override func setUpWithError() throws {
        try super.setUpWithError()
        wall.advance(1_800_000_000)
        _ = try store.createVault(name: "work", directory: directory + "/vault", sealer: sealer, sops: SopsAdapter())
        for name in ["projects/web/sub", "projects/other", "vault/web"] {
            try FileManager.default.createDirectory(atPath: directory + "/" + name, withIntermediateDirectories: true)
        }
        try SopsAdapter().createVault(at: file, key: "ONE", value: "canary-1", recipient: store.key(named: "work").recipient)
        host = try launch(program("demohost"))
        try startService(deciding: .once)
        let output = try cli("set", "--name", "示例", "--file", file, "TWO", input: "canary-2", in: project)
        XCTAssertEqual(output.status, 0, output.stderr)
        decide(.allow(.project, .ninetyDays))
    }

    override func tearDownWithError() throws {
        service?.stop()
        processes.forEach { $0.terminate() }
        try super.tearDownWithError()
    }

    /// Builds a program that only waits. `build` makes it another one: ad-hoc signatures differ with every byte.
    func program(_ name: String, build: Int = 0) throws -> String {
        let folder = directory + "/build\(build)"
        try FileManager.default.createDirectory(atPath: folder, withIntermediateDirectories: true)
        let source = folder + "/\(name).c"
        try "#include <unistd.h>\nint build = \(build);\nint main(void) { for (;;) pause(); return build; }\n".write(toFile: source, atomically: true, encoding: .utf8)
        let output = try start("/usr/bin/cc", ["-o", folder + "/" + name, source])()
        XCTAssertEqual(output.status, 0, output.stderr)
        return folder + "/" + name
    }

    /// Starts it as if launchd had, which makes it a host.
    func launch(_ path: String, _ arguments: [String] = []) throws -> ProcessNode {
        let process = Process()
        (process.executableURL, process.arguments, process.standardInput) = (URL(fileURLWithPath: path), arguments, Pipe())
        try process.run()
        processes.append(process)
        // Until it has replaced the launching stub.
        usleep(50_000)
        let node = try XCTUnwrap(ProcessInspector.node(process.processIdentifier))
        return ProcessNode(identity: node.identity, ppid: 1, path: node.path)
    }

    func quit(_ node: ProcessNode) {
        guard let process = processes.first(where: { $0.processIdentifier == node.identity.pid }) else { return XCTFail("not started here") }
        process.terminate()
        process.waitUntilExit()
    }

    func startService(deciding decision: ApprovalDecision? = nil) throws {
        let cli = try CodeIdentity(binary: Self.cliPath)
        clock = TestClock()
        service = AgentService(
            store: store, sealer: sealer, sops: SopsAdapter(helperPath: Self.cliPath, helperEnvironment: ["KEYOTTER_DATA_DIR": directory]),
            trust: { cli.matches($0) }, approvalTimeout: 20, now: { [clock] in clock.now }, wallNow: { [wall] in wall.now },
            readChain: { [unowned self] pid in
                let chain = ProcessInspector.chain(from: pid)
                guard let end = chain.firstIndex(where: { $0.identity.pid == getpid() }) else { return chain }
                return chain[..<end] + [host]
            }
        )
        decide(decision ?? .allow(.project, .ninetyDays))
        try service.start()
    }

    func decide(_ decision: ApprovalDecision) {
        service.approvals.onPresent = { [presented, approvals = service.approvals] request in
            guard let request else { return }
            presented.append(request)
            approvals.decide(request.id, decision)
        }
    }

    func advance(_ seconds: TimeInterval) {
        clock.advance(seconds)
        wall.advance(seconds)
    }

    /// - Parameter change: made while the app is not running.
    func restart(after seconds: TimeInterval = 60, _ change: () throws -> Void = {}) throws {
        service.stop()
        wall.advance(seconds)
        try change()
        try startService()
    }

    @discardableResult
    func read(_ key: String = "ONE", in folder: String? = nil, line: UInt = #line) throws -> Output {
        try cli("run", "--file", file, "--only", key, "--", "/bin/sh", "-c", "printf %s \"$\(key)\"", in: folder ?? project)
    }

    /// Reads and compares how often the user had to do something since the last look.
    func assertRead(_ key: String = "ONE", in folder: String? = nil, windows: Int, unseals: Int, _ note: String = "", line: UInt = #line) throws {
        let before = (presented.values.count, sealer.reasons.values.count)
        let output = try read(key, in: folder)
        XCTAssertEqual(output.stdout, key == "ONE" ? "canary-1" : "canary-2", output.stderr + note, line: line)
        XCTAssertEqual([presented.values.count - before.0, sealer.reasons.values.count - before.1], [windows, unseals], "windows, unseals " + note, line: line)
    }

    func records() -> [[String: Any]] {
        guard let data = FileManager.default.contents(atPath: grantsPath) else { return [] }
        return ((try? JSONSerialization.jsonObject(with: data)) as? [String: Any])?["records"] as? [[String: Any]] ?? []
    }

    func savedKeys() -> [String] { records().compactMap { $0["key"] as? String }.sorted() }

    func edit(_ change: (inout [String: Any]) -> Void) throws {
        var records = records()
        for index in records.indices { change(&records[index]) }
        try write(JSONSerialization.data(withJSONObject: ["version": 1, "records": records]))
    }

    func write(_ data: Data, mode: mode_t = 0o600) throws {
        unlink(grantsPath)
        try data.write(to: URL(fileURLWithPath: grantsPath))
        XCTAssertEqual(chmod(grantsPath, mode), 0)
    }

    func events(_ action: AuditAction) throws -> [AuditEvent] { try store.auditLog.entries(limit: 1000).events.filter { $0.action == action } }
}

final class PersistedGrantTests: PersistedGrantTestCase {
    func testARestartTakesOneTouchIDAndNoWindow() throws {
        for (scope, limit, duration) in [(GrantScope.project, GrantLimit.ninetyDays, GrantDuration.ninetyDays), (.host, .always, .always)] {
            try service.updateConfig { $0.maxGrantDuration = limit }
            decide(.allow(scope, duration))
            try assertRead(windows: 1, unseals: 1)
            try assertRead("TWO", windows: 1, unseals: 1)
            let info = try FileManager.default.attributesOfItem(atPath: grantsPath)
            XCTAssertEqual(info[.posixPermissions] as? Int, 0o600)
            let saved = try String(contentsOfFile: grantsPath, encoding: .utf8)
            XCTAssertFalse(saved.contains("canary") || saved.contains(Data("canary-1".utf8).base64EncodedString()) || saved.contains("AGE-SECRET-KEY"))
            XCTAssertEqual(savedKeys(), ["ONE", "TWO"])
            let id = service.status.grants[0].id

            try restart(after: 86400)
            let dormant = try XCTUnwrap(service.status.grants.first)
            XCTAssertEqual([dormant.id, dormant.keys.joined()], [id, "ONETWO"])
            XCTAssertEqual(dormant.isDormant, true)
            XCTAssertEqual(service.status.headline, "受保护中 · 1 条授权待恢复")
            XCTAssertTrue(try cli("status").stdout.contains("待恢复"))
            try assertRead(windows: 0, unseals: 1)
            XCTAssertTrue(sealer.reasons.values.last?.hasPrefix("恢复「web / dev」已批准的普通读取授权（主密钥 work）") == true, sealer.reasons.values.last ?? "")
            XCTAssertEqual(service.status.state, .locked, "the master key does not stay")
            try assertRead(windows: 0, unseals: 0, "in memory again")
            try assertRead("TWO", windows: 0, unseals: 0, "all of the grant came back")
            let grant = try XCTUnwrap(service.status.grants.first)
            XCTAssertEqual(service.status.grants.count, 1)
            XCTAssertEqual([grant.id, "\(grant.isDormant == true)", "\(grant.isUnlimited == true)"], [id, "false", "\(duration == .always)"])
            XCTAssertEqual(grant.ownerPID, host.identity.pid)

            let reads = try events(.read)
            XCTAssertEqual(reads.suffix(3).map(\.auth), [.restored, .grant, .grant], "one line each")
            XCTAssertEqual(try cli("revoke", "--all").status, 0)
        }
    }

    func testOnlyWhatIsLeftOfTheTimeIsRestored() throws {
        try assertRead(windows: 1, unseals: 1)
        try restart(after: 89 * 86400)
        try assertRead(windows: 0, unseals: 1)
        XCTAssertEqual(service.status.grants[0].secondsLeft, 86400)
        advance(86399)
        try assertRead(windows: 0, unseals: 0)
        advance(1)
        try assertRead(windows: 1, unseals: 1, "a restart gives no new 90 days")

        try restart(after: 90 * 86400)
        XCTAssertEqual(service.status.grants, [])
        XCTAssertFalse(FileManager.default.fileExists(atPath: grantsPath), "expired")
        try assertRead(windows: 1, unseals: 1)
        // A clock from before the approval proves nothing.
        try restart(after: -3600)
        try assertRead(windows: 1, unseals: 1)
        // In memory only the monotonic clock counts, and turning back the wall clock does not bring anything back.
        advance(80 * 86400)
        wall.advance(-70 * 86400)
        clock.advance(10 * 86400)
        service.refresh()
        XCTAssertEqual(service.status.grants, [])
        XCTAssertEqual(savedKeys(), [])
    }

    func testAnotherInstanceOfTheSameHostGoesOn() throws {
        decide(.allow(.host, .ninetyDays))
        try assertRead(windows: 1, unseals: 1)
        let first = try XCTUnwrap(host)
        quit(first)
        service.refresh()
        XCTAssertEqual(service.status.grants.map(\.ownerPID), [0], "kept without a process")
        host = try launch(first.path)
        XCTAssertNotEqual(host.identity, first.identity)
        try assertRead(windows: 0, unseals: 0, "while the app runs")
        try restart()
        quit(host)
        host = try launch(first.path)
        try assertRead(windows: 0, unseals: 1, "after a restart")

        // The same name and identifier, but another build with an ad-hoc signature.
        let genuine = try XCTUnwrap(host)
        host = try launch(program("demohost", build: 1))
        decide(.deny)
        XCTAssertEqual(try read().status, 1, "in memory")
        try restart()
        decide(.deny)
        let unseals = sealer.reasons.values.count
        XCTAssertEqual(try read().status, 1, "saved")
        XCTAssertEqual(sealer.reasons.values.count, unseals, "not even asked for Touch ID")
        // Claiming the genuine one's path does not help: the kernel says otherwise.
        host = ProcessNode(identity: host.identity, ppid: 1, path: genuine.path)
        XCTAssertEqual(try read().status, 1)
        // Nor does its PID with another start time.
        host = ProcessNode(identity: .init(pid: genuine.identity.pid, startSec: 1, startUsec: 0), ppid: 1, path: genuine.path)
        XCTAssertEqual(try read().status, 1)
        host = genuine
        try assertRead(windows: 0, unseals: 1)
    }

    func testAProjectGrantEndsAtItsDirectory() throws {
        try assertRead(windows: 1, unseals: 1)
        for isRestarted in [false, true] {
            if isRestarted { try restart() }
            decide(.deny)
            let unseals = sealer.reasons.values.count
            XCTAssertEqual(try read(in: directory + "/projects/other").status, 1)
            XCTAssertEqual(try read(in: directory + "/projects").status, 1)
            XCTAssertEqual(sealer.reasons.values.count, unseals)
            try assertRead(in: project + "/sub", windows: 0, unseals: isRestarted ? 1 : 0)
        }
    }

    func testAShellIsNoHostToRemember() throws {
        host = try launch("/bin/sh", ["-c", "read x; read y"])
        XCTAssertTrue(["sh", "bash", "zsh", "dash"].contains(host.name))
        decide(.allow(.host, .ninetyDays))
        try assertRead(windows: 1, unseals: 1)
        try assertRead(windows: 0, unseals: 0, "this very shell may go on")
        XCTAssertEqual(savedKeys(), [])
        let first = try XCTUnwrap(host)
        host = try launch("/bin/sh", ["-c", "read x; read y"])
        try assertRead(windows: 1, unseals: 1, "but no other one")
        quit(first)
        service.refresh()
        XCTAssertEqual(service.status.grants.count, 1, "it ends with its process")
        try restart()
        try assertRead(windows: 1, unseals: 1)
        XCTAssertEqual(savedKeys(), ["ONE"], "a project of a shell is remembered")
        host = try launch("/bin/sh", ["-c", "read x; read y"])
        try assertRead(windows: 0, unseals: 0)
        try restart()
        try assertRead(windows: 0, unseals: 1)
        // Renaming a shell does not make it an application.
        for name in ["sh", "zsh", "python3.13", "Python", "node", "bun", "env", "com.apple.bash", "bash-55554944d1c1", "login"] { XCTAssertTrue(SessionAnchor.isGeneric(name), name) }
        for name in ["Orca", "com.stablyai.orca", "Terminal", "com.apple.Terminal", "iTerm2", "com.googlecode.iterm2", "demohost"] { XCTAssertFalse(SessionAnchor.isGeneric(name), name) }
    }

    func testOnlyProjectAndHostReadsOfStandardVariablesAreSaved() throws {
        for scope in [GrantScope.once, .session] {
            try service.updateConfig { $0.maxGrantDuration = .always }
            decide(.allow(scope, .always))
            // A session needs a process of its own below the host.
            let script = "'\(Self.cliPath)' run --file '\(file)' --only ONE -- /bin/sh -c 'printf %s \"$ONE\"'"
            let output = try start("/bin/sh", ["-c", "\(script); \(script); :"], directory: project)()
            XCTAssertEqual(output.stdout, "canary-1canary-1", output.stderr)
            XCTAssertFalse(FileManager.default.fileExists(atPath: grantsPath), scope.rawValue)
            XCTAssertEqual(service.status.grants.map(\.isUnlimited), scope == .session ? [true] : [])
            service.refresh()
            XCTAssertEqual(service.status.grants, [], "ends with its session, always or not")
        }
        decide(.allow(.project, .twoHours))
        XCTAssertEqual(try cli("set", "--name", "示例", "--file", file, "ONE", input: "canary-1", in: project).status, 0)
        XCTAssertEqual(try cli("risk", "--file", file, "TWO", "asset").status, 0)
        try assertRead("TWO", windows: 1, unseals: 1)
        XCTAssertEqual(service.status.grants.map { "\($0.operation) \($0.risk)" }.sorted(), ["read asset", "write standard"])
        XCTAssertFalse(FileManager.default.fileExists(atPath: grantsPath))
        // Nor do they pass to another instance of the host.
        let first = try XCTUnwrap(host)
        quit(first)
        host = try launch(first.path)
        service.refresh()
        XCTAssertEqual(service.status.grants, [])
        try assertRead("TWO", windows: 1, unseals: 1)
        // One asset variable makes the whole request one.
        XCTAssertEqual(try cli("run", "--file", file, "--", "/usr/bin/true", in: project).status, 0)
        XCTAssertFalse(FileManager.default.fileExists(atPath: grantsPath))
        // More than 2 hours for them is refused, whatever the limit and whoever decides.
        for duration in [GrantDuration.eightHours, .ninetyDays, .always] {
            service.lockForScreenSleep()
            decide(.allow(.project, duration))
            XCTAssertTrue(try read("TWO").stderr.contains("最长 2 小时"))
            XCTAssertTrue(try cli("set", "--name", "示例", "--file", file, "ONE", input: "x", in: project).stderr.contains("最长 2 小时"))
        }
        XCTAssertEqual(service.status.grants, [], "gone with the lock")
    }

    func testLocksKeepSavedGrantsAndRevocationsDoNot() throws {
        try assertRead(windows: 1, unseals: 1)
        decide(.allow(.project, .twoHours))
        // A new variable: the same value within the same second leaves the file, and so the grant, as it was.
        XCTAssertEqual(try cli("set", "--name", "示例", "--file", file, "THREE", input: "canary-3", in: project).status, 0)
        XCTAssertEqual(service.status.state, .unlocked)
        decide(.allow(.project, .ninetyDays))
        try assertRead(windows: 1, unseals: 1)
        for lock in [{ self.service.lockForScreenSleep() }, { XCTAssertEqual(try? self.cli("lock").status, 0) }] {
            lock()
            XCTAssertEqual(service.status.state, .locked)
            XCTAssertEqual(service.status.grants.map(\.operation), [.read])
            XCTAssertEqual(savedKeys(), ["ONE"])
            try assertRead(windows: 0, unseals: 0)
        }
        try restart()
        XCTAssertEqual(try cli("lock").status, 0)
        try assertRead(windows: 0, unseals: 1)
        try restart()

        // By its id, while it is only saved, while it is in memory, and while it is both.
        for used in [[], ["ONE"], ["ONE", "TWO"]] {
            XCTAssertEqual(try cli("revoke", "--all").status, 0)
            for key in ["ONE", "TWO"] { try assertRead(key, windows: 1, unseals: 1) }
            try restart()
            if let first = used.first { try assertRead(first, windows: 0, unseals: 1) }
            if used.count == 2 {
                // A new approval goes on under the same id.
                decide(.allow(.project, .halfHour))
                XCTAssertEqual(try cli("run", "--file", file, "--", "/usr/bin/true", in: project).status, 0)
            }
            XCTAssertEqual(service.status.grants.count, 1)
            XCTAssertEqual(try cli("revoke", "--id", service.status.grants[0].id).status, 0)
            XCTAssertEqual(service.status.grants, [])
            XCTAssertFalse(FileManager.default.fileExists(atPath: grantsPath))
            XCTAssertEqual(try events(.revoke).last?.keys, used.count == 2 ? ["ONE", "THREE", "TWO"] : ["ONE", "TWO"])
            decide(.allow(.project, .ninetyDays))
        }
        try assertRead(windows: 1, unseals: 1)
        try restart()
        service.lockNow()
        XCTAssertFalse(FileManager.default.fileExists(atPath: grantsPath), "the menu revokes everything")
        XCTAssertEqual(service.status.grants, [])
        for isRunning in [true, false] {
            try assertRead(windows: 1, unseals: 1)
            if !isRunning { service.stop() }
            XCTAssertEqual(try cli("revoke", "--all").stdout, "已撤销\n")
            XCTAssertFalse(FileManager.default.fileExists(atPath: grantsPath))
            if !isRunning { try startService() }
        }
        XCTAssertEqual(try events(.revoke).last?.source, .cli)
        try assertRead(windows: 1, unseals: 1)
        service.stop()
        XCTAssertEqual(try cli("revoke", "--id", "whatever").status, 1, "only the app knows ids")
        XCTAssertEqual(savedKeys(), ["ONE"])
    }

    func testChangesOfTheVaultEndSavedGrants() throws {
        let levels = directory + "/vault/.keyotter.json"
        let changes: [(String, () throws -> Void)] = [
            ("contents", { [self] in
                let data = try XCTUnwrap(FileManager.default.contents(atPath: file))
                try (data + Data("\n".utf8)).write(to: URL(fileURLWithPath: file))
            }),
            ("raised", { [self] in XCTAssertEqual(try cli("risk", "--file", file, "ONE", "asset").status, 0) }),
            ("raised as a file", { [self] in XCTAssertEqual(try cli("risk", "--file", file, "asset").status, 0) }),
            ("unbound", { [self] in
                XCTAssertEqual(try cli("config", "--unbind-vault", "work").status, 0)
                XCTAssertEqual(savedKeys(), [], "at once")
                XCTAssertEqual(try cli("config", "--bind-vault", "work", "--vault-dir", directory + "/vault").status, 0)
            })
        ]
        for (name, change) in changes {
            for isRunning in [true, false] {
                decide(.allow(.project, .ninetyDays))
                try assertRead(windows: 1, unseals: 1, name)
                XCTAssertEqual(savedKeys(), ["ONE"])
                if isRunning {
                    try change()
                    if name.hasPrefix("raised") { XCTAssertEqual(savedKeys(), [], "\(name) at once") }
                    unlink(levels)
                    try restart()
                } else {
                    try restart(change)
                    XCTAssertEqual(savedKeys(), [], name)
                    unlink(levels)
                }
                try assertRead(windows: 1, unseals: 1, "\(name) \(isRunning)")
                XCTAssertEqual(try cli("revoke", "--all").status, 0)
            }
        }
        // By the app itself.
        try assertRead(windows: 1, unseals: 1)
        decide(.once)
        XCTAssertEqual(try cli("set", "--name", "示例", "--file", file, "TWO", input: "canary-3", in: project).status, 0)
        XCTAssertEqual(savedKeys(), [])
        decide(.allow(.project, .ninetyDays))
        try assertRead(windows: 1, unseals: 1)
        decide(.once)
        XCTAssertEqual(try cli("rm", "--file", file, "TWO", in: project).status, 0)
        XCTAssertEqual(savedKeys(), [])
    }

    /// Lowering counts from the approval and is final: raising the limit again brings nothing back.
    func testLoweringTheLimitTightensWhatWasApproved() throws {
        let set = { [self] (limit: GrantLimit) in XCTAssertEqual(try cli("config", "--max-grant-ttl", limit.rawValue).stderr, "") }
        for place in ["memory", "saved", "offline"] {
            try set(.always)
            decide(.allow(.project, .always))
            try assertRead(windows: 1, unseals: 1)
            XCTAssertEqual(service.status.grants[0].isUnlimited, true)
            advance(30 * 86400)
            switch place {
            case "memory": try set(.ninetyDays)
            case "saved":
                try restart()
                try set(.ninetyDays)
            default: try restart { try set(.ninetyDays); try set(.always) }
            }
            XCTAssertNil(service.status.grants[0].isUnlimited, place)
            XCTAssertEqual(Double(service.status.grants[0].secondsLeft), 60 * 86400, accuracy: 61, place)
            try set(.always)
            XCTAssertEqual(Double(service.status.grants[0].secondsLeft), 60 * 86400, accuracy: 61, place)
            try restart()
            try assertRead(windows: 0, unseals: 1, "still signed: \(place)")
            advance(31 * 86400)
            try set(.oneYear)
            XCTAssertEqual(service.status.grants.count, 1)
            advance(29 * 86400)
            XCTAssertEqual(service.status.grants, [], place)
        }
        // What is over already goes at once.
        try set(.always)
        decide(.allow(.project, .always))
        try assertRead(windows: 1, unseals: 1)
        advance(100 * 86400)
        XCTAssertEqual(service.status.grants.count, 1)
        try service.updateConfig { $0.maxGrantDuration = .ninetyDays }
        XCTAssertEqual(service.status.grants, [])
        XCTAssertFalse(FileManager.default.fileExists(atPath: grantsPath))
    }

    func testTheAgentEnforcesTheLimitItself() throws {
        for duration in [GrantDuration.oneYear, .always] {
            decide(.allow(.project, duration))
            XCTAssertTrue(try read().stderr.contains("普通读取最长 90 天"))
        }
        // Lowered while the window was open.
        try service.updateConfig { $0.maxGrantDuration = .always }
        service.approvals.onPresent = { [service = service!] in
            guard let request = $0 else { return }
            try? service.updateConfig { $0.maxGrantDuration = .ninetyDays }
            service.approvals.decide(request.id, .allow(.project, .always))
        }
        XCTAssertTrue(try read().stderr.contains("当前偏好限制普通读取最长 90 天"))
        XCTAssertEqual(service.status.grants, [])
        XCTAssertFalse(FileManager.default.fileExists(atPath: grantsPath))
    }

    func testTheFileIsNeverReadAgainWhileTheAppRuns() throws {
        try assertRead(windows: 1, unseals: 1)
        try write(Data("rubbish".utf8))
        try assertRead(windows: 0, unseals: 0)
        try assertRead("TWO", windows: 1, unseals: 1)
        XCTAssertEqual(savedKeys(), ["ONE", "TWO"], "memory is the truth")
        try restart()
        unlink(grantsPath)
        try assertRead(windows: 0, unseals: 1, "nor for the first use after a start")
        try restart()
        XCTAssertEqual(service.status.grants, [])
    }
}

final class TamperedGrantTests: PersistedGrantTestCase {
    func testAnyChangeEndsInTheApprovalWindow() throws {
        let other = directory + "/projects/other"
        let host = try XCTUnwrap(HostSignature.requirement(of: launch(program("demohost", build: 2))))
        let changes: [(String, String, String, (inout [String: Any]) -> Void)] = [
            ("variable", "TWO", project, { $0["key"] = "TWO" }),
            ("directory", "ONE", other, { [self] in $0["directory"] = directory + "/projects" }),
            ("scope", "ONE", other, { $0["scope"] = "host"; $0["directory"] = nil }),
            ("time of approval", "ONE", project, { $0["issued"] = ($0["issued"] as? Int ?? 0) + 1 }),
            ("expiry", "ONE", project, { $0["signatures"] = ["always": ($0["signatures"] as? [String: String])?["30m"] ?? ""] }),
            ("grant", "ONE", project, { $0["grantID"] = "00000000" }),
            ("record", "ONE", project, { $0["recordID"] = "other" }),
            ("one bit of the signature", "ONE", project, {
                var code = Data(base64Encoded: ($0["signatures"] as? [String: String])?["30m"] ?? "") ?? Data()
                code[31] ^= 1
                $0["signatures"] = ["30m": code.base64EncodedString()]
            }),
            ("host", "ONE", project, { $0["host"] = host.base64EncodedString() })
        ]
        try service.updateConfig { $0.maxGrantDuration = .always }
        let genuine = try XCTUnwrap(self.host)
        for (index, (name, key, folder, change)) in changes.enumerated() {
            decide(.allow(.project, .halfHour))
            try assertRead(windows: 1, unseals: 1, name)
            try restart { try edit(change) }
            decide(.allow(.project, .halfHour))
            if name == "host" { self.host = try launch(directory + "/build2/demohost") }
            // One Touch ID to find out, the next after the window.
            try assertRead(key, in: folder, windows: 1, unseals: 2, name)
            let found = try events(.integrity)
            XCTAssertEqual(found.count, index + 1, name)
            XCTAssertEqual(found.last?.result, .error)
            XCTAssertEqual(found.last?.vault, "work:web/dev.yaml")
            XCTAssertEqual(records().count, 1, "only the new one: \(name)")
            try assertRead(key, in: folder, windows: 0, unseals: 0, name)
            try restart()
            try assertRead(key, in: folder, windows: 0, unseals: 1, name)
            self.host = genuine
            XCTAssertEqual(try cli("revoke", "--all").status, 0)
        }
    }

    /// Fields that decide whether a record is looked at in the first place: with a wrong one it is not even asked about.
    func testChangesThatMatchNothingAreJustUseless() throws {
        let elsewhere = Data(repeating: 7, count: 32).base64EncodedString()
        for (name, value) in [("seal", elsewhere), ("vaultDigest", elsewhere), ("keyName", "other"), ("recipient", "age1other"), ("vaultPath", "/v.yaml"), ("vaultName", "other"), ("vaultRoot", "/other")] {
            decide(.allow(.project, .halfHour))
            try assertRead(windows: 1, unseals: 1, name)
            try restart { try edit { $0[name] = value } }
            try assertRead(windows: 1, unseals: 1, name)
            XCTAssertEqual(try cli("revoke", "--all").status, 0)
        }
        XCTAssertEqual(try events(.integrity), [])
    }

    func testFilesThatKeyOtterDidNotWriteAreRemoved() throws {
        try assertRead(windows: 1, unseals: 1)
        let good = try XCTUnwrap(FileManager.default.contents(atPath: grantsPath))
        let elsewhere = directory + "/elsewhere.json"
        let twice = try JSONSerialization.data(withJSONObject: ["version": 1, "records": records() + records()])
        let changes: [(String, () throws -> Void)] = [
            ("mode", { [self] in chmod(grantsPath, 0o644) }),
            ("mode without write access", { [self] in chmod(grantsPath, 0o400) }),
            ("link", { [self] in
                XCTAssertEqual(rename(grantsPath, elsewhere), 0)
                XCTAssertEqual(symlink(elsewhere, grantsPath), 0)
            }),
            ("hard link", { [self] in XCTAssertEqual(link(grantsPath, elsewhere), 0) }),
            ("rubbish", { [self] in try write(Data("{".utf8)) }),
            ("version", { [self] in try write(Data(#"{"version":2,"records":[]}"#.utf8)) }),
            ("another user", { [self] in try edit { $0["uid"] = 0 } }),
            ("scope", { [self] in try edit { $0["scope"] = "session" } }),
            ("unknown duration", { [self] in try edit { $0["signatures"] = ["99y": Data(count: 32).base64EncodedString()] } }),
            ("no signature", { [self] in try edit { $0["signatures"] = [String: String]() } }),
            ("the same record twice", { [self] in try write(twice) })
        ]
        for (index, (name, change)) in changes.enumerated() {
            service.stop()
            unlink(elsewhere)
            try write(good)
            try change()
            try startService(deciding: .deny)
            XCTAssertEqual(service.status.grants, [], name)
            var info = stat()
            XCTAssertNotEqual(lstat(grantsPath, &info), 0, name)
            XCTAssertEqual(try events(.integrity).count, index + 1, name)
        }
        XCTAssertEqual(try read().status, 1)
        service.stop()
        try write(good)
        try startService(deciding: .deny)
        try assertRead(windows: 0, unseals: 1, "the original is fine")
    }

    func testARefusedOrAbandonedTouchIDChangesNothing() throws {
        try assertRead(windows: 1, unseals: 1)
        try restart()
        let windows = presented.values.count
        sealer.mode = .refuse
        let refused = try read()
        XCTAssertEqual([refused.status == 1, refused.stderr.contains("用户取消")], [true, true])
        XCTAssertEqual(presented.values.count, windows, "no window after a refusal")

        sealer.mode = .wait
        for leave in ["caller", "lock"] {
            let process = Process()
            process.executableURL = URL(fileURLWithPath: Self.cliPath)
            process.arguments = ["run", "--file", file, "--only", "ONE", "--", "/usr/bin/true"]
            process.currentDirectoryURL = URL(fileURLWithPath: project)
            process.environment = ["KEYOTTER_DATA_DIR": directory, "PATH": "/usr/bin:/bin"]
            process.standardError = FileHandle.nullDevice
            try process.run()
            XCTAssertEqual(sealer.waiting.wait(timeout: .now() + 10), .success)
            if leave == "caller" { process.terminate() } else { service.lockForScreenSleep() }
            process.waitUntilExit()
            let deadline = Date(timeIntervalSinceNow: 5)
            while !service.approvals.isEmpty, Date() < deadline { usleep(20_000) }
            XCTAssertTrue(service.approvals.isEmpty, leave)
            XCTAssertEqual(try events(.read).last?.result, leave == "caller" ? .cancelled : .locked)
        }
        XCTAssertEqual(presented.values.count, windows)
        XCTAssertEqual(savedKeys(), ["ONE"])
        XCTAssertEqual(try events(.integrity), [])
        sealer.mode = .open
        try assertRead(windows: 0, unseals: 1)
    }

    /// Whatever happens while Touch ID waits counts.
    func testChangesDuringTouchIDAreNoticed() throws {
        try assertRead(windows: 1, unseals: 1)
        try restart()
        sealer.beforeOpening = { [service = service!] in service.revoke(id: nil) }
        decide(.deny)
        XCTAssertTrue(try read().stderr.contains("用户拒绝"), "asked as if there had been nothing")
        sealer.beforeOpening = {}
        XCTAssertEqual(service.status.grants, [])

        decide(.allow(.project, .ninetyDays))
        try assertRead(windows: 1, unseals: 1)
        try restart()
        decide(.deny)
        sealer.beforeOpening = { [levels = directory + "/vault/.keyotter.json"] in
            try? #"{"version": 1, "files": {"web/dev.yaml": "asset"}}"#.write(toFile: levels, atomically: true, encoding: .utf8)
        }
        XCTAssertEqual(try read().status, 1)
        XCTAssertEqual(savedKeys(), [])
    }

    func testWithoutTheCallLogNothingIsRestored() throws {
        try assertRead(windows: 1, unseals: 1)
        try restart()
        XCTAssertEqual(chmod(directory + "/audit.log", 0o644), 0)
        let unseals = sealer.reasons.values.count
        let output = try read()
        XCTAssertEqual([output.status == 1, output.stdout.isEmpty, output.stderr.contains("无法写入调用日志，已拒绝恢复授权")], [true, true, true], output.stderr)
        XCTAssertEqual(sealer.reasons.values.count, unseals)
        XCTAssertEqual(chmod(directory + "/audit.log", 0o600), 0)
        try assertRead(windows: 0, unseals: 1)
    }
}

final class GrantSignatureTests: XCTestCase {
    private func record(_ change: (inout [String: Any]) -> Void = { _ in }) throws -> GrantRecord {
        var fields: [String: Any] = [
            "grantID": "g", "recordID": "r", "uid": 501, "seal": Data(repeating: 1, count: 32).base64EncodedString(), "keyName": "work", "recipient": "age1x",
            "vaultName": "work", "vaultRoot": "/v", "vaultPath": "/v/a.yaml", "vaultDigest": Data(repeating: 2, count: 32).base64EncodedString(), "key": "ONE",
            "scope": "project", "host": Data([3]).base64EncodedString(), "directory": "/p", "issued": 1_800_000_000, "signatures": [String: String]()
        ]
        change(&fields)
        return try JSONDecoder().decode(GrantRecord.self, from: JSONSerialization.data(withJSONObject: fields))
    }

    private func authenticator(_ secret: String = "AGE-SECRET-KEY-1TEST", seal: UInt8 = 0) throws -> GrantAuthenticator {
        try GrantAuthenticator(
            SecretBuffer(text: secret),
            SealedKey(recipient: "age1x", seKeyRepresentation: Data([seal]), ephemeralPublicKey: Data([1]), sealedMasterKey: Data([2]))
        )
    }

    func testEveryFieldIsSigned() throws {
        let signer = try authenticator()
        var original = try record()
        signer.sign(&original, lasting: .always)
        XCTAssertEqual(Set(original.signatures.keys), ["always", "365d", "90d"], "one for each limit that may come")
        XCTAssertTrue(signer.isAuthentic(original))
        XCTAssertFalse(try authenticator("AGE-SECRET-KEY-1OTHER").isAuthentic(original))
        XCTAssertFalse(try authenticator(seal: 9).isAuthentic(original), "another Mac")
        let changes: [String: Any?] = [
            "grantID": "h", "recordID": "s", "uid": 502, "seal": Data(repeating: 9, count: 32).base64EncodedString(), "keyName": "home", "recipient": "age1y",
            "vaultName": nil, "vaultRoot": "/w", "vaultPath": "/v/b.yaml", "vaultDigest": Data(repeating: 9, count: 32).base64EncodedString(), "key": "TWO",
            "scope": "host", "host": Data([4]).base64EncodedString(), "directory": nil, "issued": 1_800_000_001
        ]
        for (field, value) in changes {
            var changed = try record { $0[field] = value }
            changed.signatures = original.signatures
            XCTAssertFalse(signer.isAuthentic(changed), field)
        }
        XCTAssertEqual(changes.count, 15)
        var swapped = original
        swapped.signatures["always"] = original.signatures["90d"]
        XCTAssertFalse(signer.isAuthentic(swapped))
        XCTAssertFalse(signer.isAuthentic(try record()), "none at all")
        // Lengths keep neighbours apart.
        var (first, second) = (try record { $0["grantID"] = "ab"; $0["recordID"] = "c" }, try record { $0["grantID"] = "a"; $0["recordID"] = "bc" })
        signer.sign(&first, lasting: .halfHour)
        signer.sign(&second, lasting: .halfHour)
        XCTAssertNotEqual(first.signatures, second.signatures)
        XCTAssertEqual(Set(first.signatures.keys), ["30m"])
    }

    /// The master key itself must never sign, and neither the derivation nor the encoding may change by accident:
    /// that would end every saved grant.
    func testDerivationAndEncodingAreFixed() throws {
        var record = try record()
        try authenticator().sign(&record, lasting: .ninetyDays)
        var payload = Data()
        let add = { (bytes: Data) in payload += withUnsafeBytes(of: UInt32(bytes.count).bigEndian) { Data($0) } + bytes }
        let number = { (value: Int64) in withUnsafeBytes(of: value.bigEndian) { Data($0) } }
        add(number(1)); add(Data("g".utf8)); add(Data("r".utf8)); add(number(501)); add(Data(repeating: 1, count: 32)); add(Data("work".utf8)); add(Data("age1x".utf8))
        payload.append(1); add(Data("work".utf8)); payload.append(1); add(Data("/v".utf8)); add(Data("/v/a.yaml".utf8)); add(Data(repeating: 2, count: 32))
        for text in ["read", "standard", "ONE", "project"] { add(Data(text.utf8)) }
        add(Data([3])); payload.append(1); add(Data("/p".utf8)); add(number(1_800_000_000)); add(Data("90d".utf8)); payload.append(1); add(number(1_807_776_000))
        var salt = Data()
        for field in [Data("age1x".utf8), Data([0]), Data([1]), Data([2])] { salt += withUnsafeBytes(of: UInt32(field.count).bigEndian) { Data($0) } + field }
        let key = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: Data("AGE-SECRET-KEY-1TEST".utf8)), salt: Data(SHA256.hash(data: salt)),
            info: Data("KeyOtter local read grants HMAC v1".utf8), outputByteCount: 32
        )
        XCTAssertEqual(record.signatures["90d"], Data(HMAC<SHA256>.authenticationCode(for: payload, using: key)))
    }

    func testRequirementsNameTheProgramAndNotItsVersion() throws {
        let pid = try spawn("/bin/sleep", ["sleep", "20"])
        defer {
            kill(pid, SIGKILL)
            waitpid(pid, nil, 0)
        }
        usleep(50_000)
        let node = try XCTUnwrap(ProcessInspector.node(pid))
        let requirement = try XCTUnwrap(HostSignature.requirement(of: node))
        XCTAssertEqual(HostSignature.name(of: requirement), "com.apple.sleep")
        XCTAssertTrue(HostSignature.isSatisfied(requirement, by: node))
        XCTAssertFalse(HostSignature.isSatisfied(Data([1, 2, 3]), by: node))
        let other = try spawn("/bin/cat", ["cat", "/dev/zero"].dropLast() + ["/dev/ptmx"])
        defer {
            kill(other, SIGKILL)
            waitpid(other, nil, 0)
        }
        if let node = ProcessInspector.node(other) { XCTAssertFalse(HostSignature.isSatisfied(requirement, by: node)) }
        let reused = ProcessNode(identity: .init(pid: pid, startSec: node.identity.startSec + 1, startUsec: 0), ppid: 1, path: node.path)
        XCTAssertNil(HostSignature.requirement(of: reused))
        XCTAssertFalse(HostSignature.isSatisfied(requirement, by: reused))
        XCTAssertEqual(HostSignature.name(of: Data()), "未知程序")
    }
}
