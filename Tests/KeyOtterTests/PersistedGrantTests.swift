import AppKit
import CryptoKit
import Darwin
import XCTest
@testable import KeyOtterApp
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
        /// What it handed out last.
        nonisolated(unsafe) private(set) var opened: SecretBuffer?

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
            let secret = try inner.unseal(sealed, reason: reason, timeout: timeout, cancellation: cancellation)
            opened = secret
            return secret
        }
    }

    let sealer = Sealer()
    let presented = Recorder<ApprovalRequest>()
    var service: AgentService!
    private(set) var clock = TestClock()
    let wall = TestClock()
    nonisolated(unsafe) var host: ProcessNode!
    /// Run once each: the next time the service looks at the wall clock, and the next time somebody connects to it.
    nonisolated(unsafe) var onWallClock: (() -> Void)?
    nonisolated(unsafe) var onConnection: (() -> Void)?
    /// Replaces the processes above the CLI and what the service asks about launch agents.
    nonisolated(unsafe) var callerChain: ((ArraySlice<ProcessNode>) -> [ProcessNode])?
    var launchAgents: LaunchAgentInspector { LaunchAgentInspector(home: directory, cliPath: nil) { _ in throw KeyOtterError("not expected") } }
    /// What is installed, by bundle identifier.
    let applications = Recorder<(identifier: String, url: URL)>()
    /// The last one runs whenever an application is looked for.
    let onLookup = Recorder<@Sendable () -> Void>()
    private var processes: [Process] = []
    var store: KeyStore { KeyStore(directory: directory) }
    var grantsPath: String { directory + "/grants.json" }
    var project: String { directory + "/projects/web" }
    var file: String { directory + "/vault/web/dev.yaml" }

    override func setUpWithError() throws {
        try super.setUpWithError()
        // The CLI goes by the real one.
        wall.advance(Date().timeIntervalSince1970.rounded())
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
            trust: { [unowned self] in
                let action = onConnection
                onConnection = nil
                action?()
                return cli.matches($0)
            },
            approvalTimeout: 20, now: { [clock] in clock.now },
            wallNow: { [unowned self] in
                let action = onWallClock
                onWallClock = nil
                action?()
                return wall.now
            },
            readChain: { [unowned self] pid in
                let chain = ProcessInspector.chain(from: pid)
                guard let end = chain.firstIndex(where: { $0.identity.pid == getpid() }) else { return chain }
                return callerChain?(chain[..<end]) ?? chain[..<end] + [host]
            },
            applicationNames: ApplicationNames { [applications, onLookup] identifier in
                onLookup.values.last?()
                return applications.values.last { $0.identifier == identifier }?.url
            },
            launchAgents: launchAgents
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
        try cli("run", "--file", file, "--only", key, "--reason", "测试", "--", "/bin/sh", "-c", "printf %s \"$\(key)\"", in: folder ?? project)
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

    /// The code requirement of a program with this identifier, which need not exist.
    func requirement(for identifier: String) throws -> String {
        var (requirement, data): (SecRequirement?, CFData?)
        let text = "anchor apple and identifier \"\(identifier)\"" as CFString
        XCTAssertEqual(SecRequirementCreateWithString(text, [], &requirement), errSecSuccess)
        XCTAssertEqual(SecRequirementCopyData(try XCTUnwrap(requirement), [], &data), errSecSuccess)
        return try XCTUnwrap(data as Data?).base64EncodedString()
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
            XCTAssertEqual(sealer.reasons.values.last, "恢复「web / dev」已批准的普通读取授权（主密钥 work）")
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

    /// Looking for an application takes time, in which another grant may come into being.
    func testAGrantGivenDuringALookupIsNeverShownWithoutItsProgram() throws {
        try assertRead(windows: 1, unseals: 1)
        let saved = try requirement(for: "com.example.ide")
        try restart { try edit { $0["host"] = saved } }
        // Signed by Apple, so it has an identifier.
        host = try launch("/bin/sleep", ["60"])
        let (started, goOn, done) = (DispatchSemaphore(value: 0), DispatchSemaphore(value: 0), DispatchSemaphore(value: 0))
        let (result, waited) = (Recorder<AgentStatus>(), Recorder<DispatchTimeoutResult>())
        onLookup.append {
            started.signal()
            waited.append(goOn.wait(timeout: .now() + 20))
        }
        DispatchQueue.global().async { [service] in
            if let status = service?.status { result.append(status) }
            done.signal()
        }
        XCTAssertEqual(started.wait(timeout: .now() + 20), .success)
        onLookup.append {}
        // Also shows that nothing is locked meanwhile.
        try assertRead(windows: 1, unseals: 1)
        goOn.signal()
        XCTAssertEqual(done.wait(timeout: .now() + 20), .success)
        XCTAssertEqual(waited.values, [.success], "the read did not have to wait for the lookup")

        let during = try XCTUnwrap(result.values.first).grants
        XCTAssertEqual(during.map(\.programIdentifier), ["com.example.ide"], "as it was when it was asked for")
        XCTAssertEqual(during.filter { $0.isDormant != true && $0.programIdentifier == nil }, [])
        let active = service.status.grants.filter { $0.isDormant != true }
        XCTAssertEqual(active.map(\.programIdentifier), ["com.apple.sleep"])
    }

    /// Until it is used, nothing but the code requirement tells which program a saved grant belongs to.
    func testAWaitingGrantShowsTheNameOfItsApplication() throws {
        let labels: [(scope: GrantScope, label: (String) -> String)] = [(.host, { "整个 \($0)" }), (.project, { "项目 web（\($0)）" })]
        for (scope, label) in labels {
            let identifier = "com.example.ide-\(scope.rawValue)"
            let host = try requirement(for: identifier)
            decide(.allow(scope, .ninetyDays))
            try assertRead(windows: 1, unseals: 1)
            XCTAssertNil(service.status.grants.first?.programIdentifier, "known by its build only")
            try restart { try edit { $0["host"] = host } }
            var grant = try XCTUnwrap(service.status.grants.first)
            XCTAssertEqual([grant.label, grant.programIdentifier, grant.programNote], [label(identifier), identifier, nil])

            // Installed while KeyOtter runs.
            applications.append((identifier, URL(fileURLWithPath: "/nonexistent/IDE.app")))
            grant = try XCTUnwrap(service.status.grants.first)
            XCTAssertEqual([grant.label, grant.programNote], [label("IDE"), "程序标识 \(identifier)"])
            let status = try cli("status").stdout
            XCTAssertTrue(status.contains(label("IDE")) && status.contains("程序标识 \(identifier)"), status)
            XCTAssertEqual(try cli("revoke", "--all").status, 0)
        }
    }

    /// From `.keyotter.json` alone: neither the vault nor the master key is touched, and no damage there hides a grant.
    func testGrantsCarryTheSavedNamesOfTheirVariables() throws {
        decide(.once)
        for key in ["FOUR", "FIVE"] { XCTAssertEqual(try cli("set", "--name", "示例 \(key)", "--file", file, key, input: "x", in: project).status, 0) }
        decide(.allow(.project, .ninetyDays))
        XCTAssertEqual(try cli("run", "--file", file, "--reason", "测试", "--", "/usr/bin/true", in: project).status, 0)
        let (root, unseals) = (directory + "/vault", sealer.reasons.values.count)
        let (policy, names) = (root + "/.keyotter.json", ["TWO": "示例", "FOUR": "示例 FOUR", "FIVE": "示例 FIVE"])
        let saved = try XCTUnwrap(FileManager.default.contents(atPath: policy))
        for isDormant in [false, true] {
            if isDormant { try restart() }
            let grant = { [self] in try XCTUnwrap(service.status.grants.first) }
            XCTAssertEqual([try grant().isDormant == true, try grant().keys.count == 4], [isDormant, true])
            XCTAssertEqual(try grant().keyNames, names)
            XCTAssertEqual(chmod(file, 0), 0)
            XCTAssertEqual(try grant().keyNames, names, "a vault that cannot be read takes nothing away")
            XCTAssertEqual(chmod(file, 0o600), 0)
            let listed = try cli("status").stdout
            XCTAssertTrue(listed.contains("[示例 FIVE (FIVE), 示例 FOUR (FOUR), ONE, 示例 (TWO)]"), listed)

            let hostile = String(decoding: saved, as: UTF8.self).replacingOccurrences(of: "示例 FOUR", with: "a\\u202eb")
            for (text, mode) in [("{", 0o644), (hostile, 0o644), (String(decoding: saved, as: UTF8.self), 0o666)] as [(String, mode_t)] {
                try Data(text.utf8).write(to: URL(fileURLWithPath: policy))
                XCTAssertEqual(chmod(policy, mode), 0)
                XCTAssertEqual(try grant().keyNames, [:])
                XCTAssertEqual(try grant().keys.count, 4)
            }
            unlink(policy)
            XCTAssertEqual(try grant().keyNames, [:])
            try saved.write(to: URL(fileURLWithPath: policy))
            XCTAssertEqual(chmod(policy, 0o644), 0)
            XCTAssertEqual(try grant().keyNames, names, "read afresh every time")
        }
        XCTAssertEqual(sealer.reasons.values.count, unseals)
        try store.updateConfig { try $0.unbind("work") }
        XCTAssertEqual(service.status.grants.map(\.keyNames), [[:]], "not in a bound directory any more")
        // Only the names are forgiving: the next check of the grants still takes unreadable levels for the highest.
        try store.bind("work", root)
        try Data("{".utf8).write(to: URL(fileURLWithPath: policy))
        XCTAssertEqual(service.status.grants.count, 1)
        XCTAssertEqual(try cli("status").status, 0)
        XCTAssertEqual(service.status.grants, [])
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

    /// Having a saved grant of its own for a vault does not let a program use those of the others.
    func testASavedGrantOfAnotherHostIsNotUsed() throws {
        decide(.allow(.host, .ninetyDays))
        let first = try XCTUnwrap(host)
        try assertRead(windows: 1, unseals: 1)
        host = try launch(program("otherhost"))
        try assertRead("TWO", windows: 1, unseals: 1)
        try restart()
        decide(.once)
        try assertRead("ONE", windows: 1, unseals: 1, "given to the first one")
        host = first
        try assertRead("TWO", windows: 1, unseals: 1, "given to the second one")
        try assertRead("ONE", windows: 0, unseals: 1)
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
            let script = "'\(Self.cliPath)' run --file '\(file)' --only ONE --reason test -- /bin/sh -c 'printf %s \"$ONE\"'"
            let output = try start("/bin/sh", ["-c", "\(script); \(script); :"], directory: project)()
            XCTAssertEqual(output.stdout, "canary-1canary-1", output.stderr)
            XCTAssertFalse(FileManager.default.fileExists(atPath: grantsPath), scope.rawValue)
            XCTAssertEqual(service.status.grants.map(\.isUnlimited), scope == .session ? [true] : [])
            service.refresh()
            XCTAssertEqual(service.status.grants, [], "ends with its session, always or not")
        }
        decide(.allow(.project, .halfHour))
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
        XCTAssertEqual(try cli("run", "--file", file, "--reason", "测试", "--", "/usr/bin/true", in: project).status, 0)
        XCTAssertFalse(FileManager.default.fileExists(atPath: grantsPath))
        // More than 30 minutes for them is refused, whatever the limit and whoever decides.
        for duration in [GrantDuration.oneDay, .sevenDays, .ninetyDays, .oneYear, .always] {
            service.lockForScreenSleep()
            decide(.allow(.project, duration))
            XCTAssertTrue(try read("TWO").stderr.contains("最长 30 分钟"))
            XCTAssertTrue(try cli("set", "--name", "示例", "--file", file, "ONE", input: "x", in: project).stderr.contains("最长 30 分钟"))
        }
        XCTAssertEqual(service.status.grants, [], "gone with the lock")
    }

    func testLocksKeepSavedGrantsAndRevocationsDoNot() throws {
        try assertRead(windows: 1, unseals: 1)
        decide(.allow(.project, .halfHour))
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
                XCTAssertEqual(try cli("run", "--file", file, "--reason", "测试", "--", "/usr/bin/true", in: project).status, 0)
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
            _ = try? service.updateConfig { $0.maxGrantDuration = .ninetyDays }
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

/// The app and the CLI take turns with `grants.json`, and neither claims more than what happened.
final class GrantHandoverTests: PersistedGrantTestCase {
    /// Takes a lock file as another process would. Closing the descriptor lets go of it.
    private func hold(_ name: String) throws -> Int32 {
        let fd = open(directory + "/" + name, O_CREAT | O_RDWR | O_CLOEXEC, 0o600)
        XCTAssertEqual(flock(fd, LOCK_EX), 0)
        return fd
    }

    /// Keeps `grants.json` from being replaced or deleted, whoever tries.
    private func freeze(_ isFrozen: Bool) { XCTAssertEqual(chflags(grantsPath, isFrozen ? UInt32(UF_IMMUTABLE) : 0), 0) }

    private func startInBackground() -> XCTestExpectation {
        let started = expectation(description: "started")
        DispatchQueue.global().async { [self] in
            do { try startService() } catch { XCTFail("\(error)") }
            started.fulfill()
        }
        return started
    }

    private func approveAlways(_ keys: String = "ONE") throws {
        XCTAssertEqual(try cli("config", "--max-grant-ttl", "always").status, 0)
        decide(.allow(.project, .always))
        XCTAssertEqual(try cli("run", "--file", file, "--only", keys, "--reason", "测试", "--", "/usr/bin/true", in: project).status, 0)
    }

    override func tearDownWithError() throws {
        _ = chflags(grantsPath, 0)
        try super.tearDownWithError()
    }

    func testRevokingWhileTheAppReadsTheFile() throws {
        try assertRead(windows: 1, unseals: 1)
        service.stop()
        var finish: (() -> Output)?
        // The file has been read, and nobody is served yet.
        onWallClock = { [self] in
            finish = try? start(Self.cliPath, ["revoke", "--all"])
            usleep(500_000)
        }
        try startService()
        let output = try XCTUnwrap(finish)()
        XCTAssertEqual([output.status == 0, output.stdout == "已撤销\n"], [true, true], output.stderr)
        XCTAssertEqual(service.status.grants, [])
        XCTAssertFalse(FileManager.default.fileExists(atPath: grantsPath))
        XCTAssertEqual(try events(.revoke).last?.source, .agent)
        try assertRead(windows: 1, unseals: 1)
    }

    func testTheAppWaitsForAnOfflineChange() throws {
        try assertRead(windows: 1, unseals: 1)
        service.stop()
        let lock = try hold(".grants.lock")
        let started = startInBackground()
        usleep(300_000)
        XCTAssertFalse(FileManager.default.fileExists(atPath: store.socketPath), "until then the CLI takes the app for stopped")
        XCTAssertEqual(unlink(grantsPath), 0)
        close(lock)
        wait(for: [started], timeout: 10)
        XCTAssertEqual(service.status.grants, [])

        // Whoever is first: once the CLI has said so, nothing is left.
        for _ in 0..<5 {
            try assertRead(windows: 1, unseals: 1)
            service.stop()
            let lock = try hold(".grants.lock")
            let finish = try start(Self.cliPath, ["revoke", "--all"])
            let started = startInBackground()
            usleep(200_000)
            close(lock)
            let output = finish()
            XCTAssertEqual(output.status, 0, output.stderr)
            wait(for: [started], timeout: 10)
            XCTAssertEqual(service.status.grants, [])
            XCTAssertFalse(FileManager.default.fileExists(atPath: grantsPath))
        }
    }

    /// The CLI found no app, but before its turn came there was one.
    func testTheCLIAsksAnAppThatHasJustStarted() throws {
        try assertRead(windows: 1, unseals: 1)
        service.stop()
        let lock = try hold(".grants.lock")
        let finish = try start(Self.cliPath, ["revoke", "--all"])
        usleep(300_000)
        let asked = Recorder<String>()
        let server = try SocketServer(path: store.socketPath) { fd in
            guard case .revoke? = try? Frame.receive(AgentRequest.self, from: fd) else { return }
            asked.append("revoke")
            try? Frame.send(AgentResponse.done, to: fd)
        }
        defer { server.stop() }
        close(lock)
        XCTAssertEqual(finish().status, 0)
        XCTAssertEqual(asked.values, ["revoke"])
        XCTAssertEqual(savedKeys(), ["ONE"], "left to the app")
    }

    func testOfflineChangesTakeTurns() throws {
        for _ in 0..<3 {
            if service.status.grants.isEmpty { try approveAlways() }
            service.stop()
            let before = FileManager.default.contents(atPath: grantsPath)
            let lock = try hold(".grants.lock")
            let commands = [["config", "--max-grant-ttl", "90d"], ["revoke", "--all"]]
            let finish = try commands.map { try start(Self.cliPath, $0) }
            usleep(400_000)
            XCTAssertEqual(FileManager.default.contents(atPath: grantsPath), before, "neither goes ahead")
            close(lock)
            for output in finish.map({ $0() }) { XCTAssertEqual([output.status == 0, output.stderr.isEmpty], [true, true], output.stderr) }
            XCTAssertFalse(FileManager.default.fileExists(atPath: grantsPath), "tightening does not bring back what was revoked")
            try startService()
            XCTAssertEqual(service.status.grants, [])
        }
        // A lock file of somebody else's making is not trusted.
        service.stop()
        XCTAssertEqual(chmod(directory + "/.grants.lock", 0o644), 0)
        XCTAssertEqual(try cli("revoke", "--all").status, 1)
        XCTAssertEqual(chmod(directory + "/.grants.lock", 0o600), 0)
    }

    func testAStoppedAppWritesNothing() throws {
        try approveAlways()
        service.stop()
        XCTAssertEqual(try cli("revoke", "--all").status, 0)
        let stopped = try XCTUnwrap(service)
        XCTAssertFalse(try stopped.updateConfig { $0.maxGrantDuration = .ninetyDays }, "and does not claim to")
        stopped.refresh()
        XCTAssertFalse(FileManager.default.fileExists(atPath: grantsPath))
        XCTAssertEqual(stopped.revoke(id: nil), .notSaved)
    }

    func testWithoutCertaintyNothingIsChanged() throws {
        try approveAlways()
        service.stop()
        let before = FileManager.default.contents(atPath: grantsPath)
        let assertRefused = { [self] (note: String) in
            let revoked = try cli("revoke", "--all")
            XCTAssertEqual([revoked.status == 1, revoked.stdout.isEmpty, revoked.stderr.hasPrefix("keyotter: ")], [true, true, true], note + revoked.stderr)
            for change in [["--max-grant-ttl", "90d"], ["--max-grant-ttl", "always"]] {
                let changed = try start(Self.cliPath, ["config"] + change)()
                XCTAssertEqual([changed.status == 1, changed.stdout.isEmpty, changed.stderr.contains("设置已保存，但没有确认应用到已有授权")], [true, true, true], note + changed.stderr)
            }
            XCTAssertEqual(FileManager.default.contents(atPath: grantsPath), before, note)
        }
        let listener = try UnixSocket.listen(store.socketPath)
        XCTAssertEqual(chmod(store.socketPath, 0), 0)
        try assertRefused("no permission")
        close(listener)
        unlink(store.socketPath)
        XCTAssertTrue(FileManager.default.createFile(atPath: store.socketPath, contents: nil))
        try assertRefused("no socket")
        unlink(store.socketPath)
        for answer in ["", "rubbish"] {
            let server = try SocketServer(path: store.socketPath) { fd in
                _ = try? Frame.receive(from: fd)
                if !answer.isEmpty { try? Data(answer.utf8).withUnsafeBytes { try Frame.send($0, to: fd) } }
            }
            try assertRefused("answer \(answer)")
            server.stop()
        }
        // One that crashed leaves its socket behind.
        close(try UnixSocket.listen(store.socketPath))
        XCTAssertEqual(try cli("revoke", "--all").status, 0)
        XCTAssertFalse(FileManager.default.fileExists(atPath: grantsPath))
    }

    /// Day 0 `ONE` always, day 100 `ONE` and `TWO` always: both layers count from day 100 when the limit is lowered.
    func testTheLatestOfTwoEqualApprovalsCounts() throws {
        try approveAlways()
        advance(100 * 86400)
        try approveAlways("ONE,TWO")
        XCTAssertEqual(try cli("config", "--max-grant-ttl", "90d").status, 0)
        XCTAssertEqual(savedKeys(), ["ONE", "TWO"])
        XCTAssertEqual(service.status.grants.map(\.keys), [["ONE", "TWO"]])
        let grant = try XCTUnwrap(service.status.grants.first)
        XCTAssertEqual([grant.isDormant == true, grant.hasMixedExpiries, grant.secondsLeft == 90 * 86400], [false, false, true])
        XCTAssertEqual(service.revoke(id: grant.id), .done)
        XCTAssertEqual(service.status.grants, [])
        XCTAssertEqual(savedKeys(), [])
        XCTAssertEqual(try events(.revoke).last?.keys, ["ONE", "TWO"])
        XCTAssertEqual(service.revoke(id: grant.id), .notFound)
    }

    func testRevokingPutsRestoredAndSavedVariablesOnRecord() throws {
        decide(.once)
        XCTAssertEqual(try cli("set", "--name", "示例", "--file", file, "THREE", input: "canary-3", in: project).status, 0)
        try approveAlways("ONE,TWO")
        try restart()
        decide(.allow(.project, .always))
        XCTAssertEqual(try cli("run", "--file", file, "--only", "THREE", "--reason", "测试", "--", "/usr/bin/true", in: project).status, 0)
        let grants = service.status.grants
        XCTAssertEqual(grants.map(\.keys), [["THREE"], ["ONE", "TWO"]])
        XCTAssertEqual(Set(grants.map(\.id)).count, 1)
        XCTAssertEqual(try cli("revoke", "--id", grants[0].id).status, 0)
        XCTAssertEqual(service.status.grants, [])
        XCTAssertEqual(try events(.revoke).last?.keys, ["ONE", "THREE", "TWO"])
    }

    func testLoweringTheLimitOfflineDropsWhatIsOver() throws {
        wall.advance(-100 * 86400)
        try approveAlways()
        service.stop()
        XCTAssertEqual(savedKeys(), ["ONE"])
        let output = try cli("config", "--max-grant-ttl", "90d")
        XCTAssertEqual([output.status == 0, output.stderr.isEmpty, output.stdout.contains("同步收紧")], [true, true, true], output.stderr)
        XCTAssertFalse(FileManager.default.fileExists(atPath: grantsPath), "before the app starts again")

        // Only what is over, by the given clock.
        try startService()
        try approveAlways()
        wall.advance(50 * 86400)
        try approveAlways("TWO")
        service.stop()
        XCTAssertEqual(savedKeys(), ["ONE", "TWO"])
        try store.updateConfig { $0.maxGrantDuration = .ninetyDays }
        XCTAssertTrue(try store.applyConfigToSavedGrants(wall: wall.now + 40 * 86400 - 1))
        XCTAssertEqual(savedKeys(), ["ONE", "TWO"])
        XCTAssertTrue(try store.applyConfigToSavedGrants(wall: wall.now + 40 * 86400))
        XCTAssertEqual(savedKeys(), ["TWO"])
    }

    func testWhatRunsOutWhileWaitingForTheLockIsDropped() throws {
        let end = Date().timeIntervalSince1970.rounded() + 4
        let sleep: (TimeInterval) -> Void = { time in
            while true {
                let remaining = time - Date().timeIntervalSince1970
                guard remaining > 0 else { return }
                let delay = useconds_t(min(max(1, remaining * 1_000_000), 999_999))
                if usleep(delay) == 0 { continue }
                guard errno == EINTR else { return XCTFail("usleep failed: \(errno)") }
            }
        }
        wall.advance(end - 90 * 86400 - wall.now)
        try approveAlways()
        service.stop()
        let lock = try hold(".grants.lock")
        sleep(end - 0.85)
        let finish = try start(Self.cliPath, ["config", "--max-grant-ttl", "90d"])
        while try store.loadConfig().grantLimit != .ninetyDays, Date().timeIntervalSince1970 < end { usleep(10_000) }
        XCTAssertLessThan(Date().timeIntervalSince1970, end, "it began in time")
        XCTAssertEqual(savedKeys(), ["ONE"])
        sleep(end + 0.2)
        close(lock)
        let output = finish()
        XCTAssertEqual(output.status, 0, output.stderr)
        XCTAssertFalse(FileManager.default.fileExists(atPath: grantsPath))
    }

    func testAFileThatCannotBeChangedIsReported() throws {
        for isRunning in [true, false] {
            try approveAlways()
            if !isRunning { service.stop() }
            freeze(true)
            let output = try cli("config", "--max-grant-ttl", "90d", "--grant-ttl", "24h")
            XCTAssertEqual(output.status, 1)
            XCTAssertTrue(output.stderr.contains("设置已保存，但没有确认应用到已有授权"), output.stderr)
            XCTAssertFalse(output.stdout.contains("收紧"), output.stdout)
            XCTAssertTrue(output.stdout.contains("默认预选时长：24 小时"), "what did work is still said")
            XCTAssertEqual(try store.loadConfig().grantLimit, .ninetyDays)
            let revoked = try cli("revoke", "--all")
            XCTAssertEqual([revoked.status == 1, revoked.stdout.isEmpty], [true, true], revoked.stderr)
            XCTAssertEqual(try events(.revoke).last?.result, .error)
            XCTAssertEqual(savedKeys(), ["ONE"])
            if isRunning {
                XCTAssertEqual(service.status.grants, [], "gone from memory all the same")
                XCTAssertEqual(service.lockNow(), .notSaved)
                XCTAssertEqual(try events(.lock).last?.result, .error)
            }
            freeze(false)
            if isRunning {
                service.refresh()
                XCTAssertFalse(FileManager.default.fileExists(atPath: grantsPath), "tried again by itself")
            }
            let again = try cli("config", "--max-grant-ttl", "90d")
            XCTAssertEqual([again.status == 0, again.stdout.contains("同步收紧")], [true, true], again.stderr)
        }
    }

    /// The app could neither read the file nor delete it when it started. That it knows of no grant does not mean there is none.
    func testAFileThatCannotBeDeletedAtTheStartIsReported() throws {
        for recovery in ["by itself", "revoke", "stop"] {
            try approveAlways()
            service.stop()
            XCTAssertEqual(chmod(grantsPath, 0o400), 0)
            freeze(true)
            try startService()
            XCTAssertEqual(service.status.grants, [])
            let changed = try cli("config", "--max-grant-ttl", "90d")
            XCTAssertEqual([changed.status == 1, changed.stdout.contains("收紧")], [true, false], changed.stderr)
            let revoked = try cli("revoke", "--all")
            XCTAssertEqual([revoked.status == 1, revoked.stdout.isEmpty], [true, true], revoked.stderr)
            XCTAssertEqual(service.lockNow(), .notSaved)
            XCTAssertEqual(savedKeys(), ["ONE"])

            freeze(false)
            XCTAssertEqual(chmod(grantsPath, 0o600), 0)
            switch recovery {
            case "by itself": service.refresh()
            case "revoke": XCTAssertEqual(try cli("revoke", "--all").status, 0)
            default: service.stop()
            }
            XCTAssertFalse(FileManager.default.fileExists(atPath: grantsPath), recovery)
            try restart()
            XCTAssertEqual(service.status.grants, [], recovery)
        }
    }

    @MainActor func testTheMenuReportsAFileThatCannotBeChanged() throws {
        let app = AppDelegate(service: service, pasteboard: NSPasteboard(name: .init("keyotter-test-\(UUID().uuidString)")))
        let shown = Recorder<String>()
        app.showError = { shown.append($0 + "\n" + $1) }
        let click = { [self] (path: [String]) in
            var menu = NSMenu()
            app.fill(menu, for: service.status, config: service.config, hotKey: .off, startsAtLogin: false, version: "")
            for title in path.dropLast() { menu = try XCTUnwrap(menu.items.first { $0.title.hasPrefix(title) }?.submenu, title) }
            let item = try XCTUnwrap(menu.items.first { $0.title.hasPrefix(path[path.count - 1]) }, path[path.count - 1])
            XCTAssertTrue(NSApplication.shared.sendAction(try XCTUnwrap(item.action), to: item.target, from: item))
        }
        let label = { [self] in service.status.grants[0].rowSummary(in: service.config.allVaults) }
        for (isFrozen, count) in [(false, 0), (true, 3)] {
            for action in ["one", "all", "limit"] {
                try approveAlways()
                if isFrozen { freeze(true) }
                switch action {
                case "one": try click(["授权管理与收回", label(), "收回此条授权"])
                case "all": try click(["授权管理与收回", "收回全部免弹授权（含已保存）"])
                default: try click(["偏好设置", "最长授权上限", "90 天"])
                }
                if action != "limit" { XCTAssertEqual(service.status.grants, []) }
                if isFrozen {
                    XCTAssertTrue(shown.values.last?.contains("磁盘记录未能更新/删除") == true, action)
                    XCTAssertTrue(shown.values.last?.contains("keyotter revoke --all") == true, action)
                    freeze(false)
                }
                XCTAssertEqual(service.revoke(id: nil), .done)
            }
            XCTAssertEqual(shown.values.count, count)
        }
    }

    /// Between Touch ID and the moment the values are back in memory, sops runs and the call log may be busy.
    func testWhatIsRestoredGoesByTheLimitOfThatMoment() throws {
        for isLogBusy in [false, true] {
            // What happens while the log is busy happens after sops has finished.
            let during = { [self] (change: @escaping () -> Void) in
                sealer.beforeOpening = { [self] in
                    onConnection = { [self] in
                        guard isLogBusy, let lock = try? hold(".audit.lock") else { return change() }
                        DispatchQueue.global().asyncAfter(deadline: .now() + 0.8) {
                            change()
                            close(lock)
                        }
                    }
                }
            }
            for isOver in [false, true] {
                try approveAlways()
                try restart(after: (isOver ? 100 : 30) * 86400)
                during { [self] in _ = try? service.updateConfig { $0.maxGrantDuration = .ninetyDays } }
                let output = try read()
                sealer.beforeOpening = {}
                XCTAssertEqual(output.stdout, isOver ? "" : "canary-1", output.stderr)
                let grants = service.status.grants
                XCTAssertEqual(grants.map(\.secondsLeft), isOver ? [] : [60 * 86400])
                XCTAssertTrue(grants.allSatisfy { $0.isDormant != true && $0.isUnlimited != true })
                if isOver { XCTAssertTrue(output.stderr.contains("已到期"), output.stderr) }
                XCTAssertEqual(service.revoke(id: nil), .done)
            }

            decide(.allow(.project, .halfHour))
            try assertRead(windows: 1, unseals: 1)
            try restart(after: 1790)
            during { [self] in advance(10) }
            let output = try read()
            sealer.beforeOpening = {}
            XCTAssertEqual([output.status == 1, output.stdout.isEmpty, output.stderr.contains("已到期")], [true, true, true], output.stderr)
            XCTAssertEqual(service.status.grants, [])
            XCTAssertEqual(try events(.read).last?.result, .cancelled)
        }
    }

    func testACallerThatIsGoneIsNotTheSame() throws {
        let path = directory + "/peer.sock"
        let listener = try UnixSocket.listen(path)
        defer { close(listener) }
        let client = try spawn("/usr/bin/nc", ["nc", "-U", path])
        let connection = accept(listener, nil, nil)
        defer { close(connection) }
        let gone = try Peer(socket: connection)
        XCTAssertTrue(gone.isCurrent)
        kill(client, SIGKILL)
        waitpid(client, nil, 0)
        XCTAssertFalse(gone.isCurrent)
        let other = try UnixSocket.connect(path)
        defer { close(other) }
        let own = accept(listener, nil, nil)
        defer { close(own) }
        let chain = [try XCTUnwrap(ProcessInspector.node(getpid()))]
        XCTAssertTrue(AgentService.isSame(chain, chain, nil))
        XCTAssertTrue(AgentService.isSame(chain, chain, try Peer(socket: own)))
        XCTAssertFalse(AgentService.isSame(chain, chain, gone))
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
            process.arguments = ["run", "--file", file, "--only", "ONE", "--reason", "测试", "--", "/usr/bin/true"]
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
