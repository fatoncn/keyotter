import CryptoKit
import Darwin
import XCTest
@testable import KeyOtterCore

/// Real `sops`, real `age`, the real `keyotter` binary and a real socket; only the Secure Enclave
/// and the approval window are replaced.
final class EndToEndTests: TemporaryDirectoryTestCase {
    private let sealer = InMemoryKeySealer()
    private let presented = Recorder<ApprovalRequest>()
    private var service: AgentService!
    private var masterKey = ""

    private func startService(
        deciding decision: ApprovalDecision?, sopsPath: String? = nil, helperPath: String? = nil,
        approvalTimeout: TimeInterval = 20,
        now: @escaping () -> TimeInterval = monotonicNow, sealer: KeySealer? = nil
    ) throws {
        let cli = try CodeIdentity(binary: Self.cliPath)
        service = AgentService(
            store: KeyStore(directory: directory), sealer: sealer ?? self.sealer,
            sops: SopsAdapter(
                helperPath: helperPath ?? Self.cliPath, sopsPath: sopsPath,
                helperEnvironment: ["KEYOTTER_DATA_DIR": directory]
            ),
            trust: { cli.matches($0) }, approvalTimeout: approvalTimeout, now: now,
            readChain: Self.chainBelowTests
        )
        decide(decision)
        let secret = try SopsAdapter().generateMasterKey()
        masterKey = try secret.text
        try KeyStore(directory: directory).createUnboundKey(secret: secret, sealer: sealer ?? self.sealer)
        try service.start()
    }

    /// Answers every later request with `decision`, or not at all.
    private func decide(_ decision: ApprovalDecision?) {
        service.approvals.onPresent = { [presented, approvals = service.approvals] request in
            guard let request else { return }
            presented.append(request)
            if let decision { approvals.decide(request.id, decision.keepingDuration(of: request)) }
        }
    }

    /// Presents the test process as a terminal, so anchors do not depend on what launched the tests.
    private static let chainBelowTests: @Sendable (pid_t) -> [ProcessNode] = { pid in
        let chain = ProcessInspector.chain(from: pid)
        guard let end = chain.firstIndex(where: { $0.identity.pid == getpid() }) else { return chain }
        return chain[..<end] + [
            ProcessNode(identity: chain[end].identity, ppid: 1, path: "/Applications/Host.app/Contents/MacOS/Host")
        ]
    }

    override func tearDownWithError() throws {
        service?.stop()
        try super.tearDownWithError()
    }

    private func vault(_ name: String, _ values: KeyValuePairs<String, String>) throws -> String {
        let path = directory + "/" + name
        for (key, value) in values {
            let output = try cli("set", "--name", "示例", "--file", path, key, input: value + "\n")
            XCTAssertEqual(output.status, 0, output.stderr)
        }
        return path
    }

    func testRunInjectsApprovedValuesInEveryFormat() throws {
        try startService(deciding: .once)
        for name in ["a.yaml", "a.json", "a.env"] {
            let path = try vault(name, ["ONE": "first \"q\" $x", "TWO": "second"])
            let raw = try String(contentsOfFile: path, encoding: .utf8)
            XCTAssertFalse(raw.contains("second") || raw.contains("first"), name)
            XCTAssertEqual(try cli("keys", "--file", path).stdout, "ONE\nTWO\n")

            let all = try cli("run", "--file", path, "--reason", "测试", "--", "/bin/sh", "-c", #"printf '%s|%s|%s' "$ONE" "$TWO" "$MARK""#, environment: ["MARK": "m"])
            XCTAssertEqual(all.stdout, "first \"q\" $x|second|m", all.stderr)
            XCTAssertEqual(all.stderr, "")

            let one = try cli("run", "--file", path, "--only", "TWO", "--pristine", "--reason", "测试", "--", "/usr/bin/env", environment: ["MARK": "m"])
            XCTAssertEqual(one.stdout, "TWO=second\n", one.stderr)
            XCTAssertEqual(presented.values.last?.vaults, [.init(path: path, keys: ["TWO"])])
        }
        let last = try XCTUnwrap(presented.values.last)
        XCTAssertEqual(last.command, ["/usr/bin/env"])
        XCTAssertEqual(last.chain[0].name, "keyotter")
        XCTAssertEqual(service.status.state, .locked, "one-time approvals must not leave the key in memory")
    }

    func testRunFailures() throws {
        try startService(deciding: .deny)
        let path = try vault("a.env", ["ONE": "secretvalue"])
        let denied = try cli("run", "--file", path, "--reason", "测试", "--", "/usr/bin/env")
        XCTAssertEqual(denied.status, 1)
        XCTAssertFalse((denied.stdout + denied.stderr).contains("secretvalue"))
        XCTAssertEqual(sealer.unsealCount, 0)
        XCTAssertEqual(presented.values.count, 1)
        XCTAssertEqual(try cli("run", "--file", path, "--only", "NOPE", "--reason", "测试", "--", "true").status, 1)
        XCTAssertEqual(try cli("run", "--file", path, "--reason", "测试", "true").status, 2)
        XCTAssertEqual(presented.values.count, 1, "invalid requests must fail before asking")
    }

    func testUnansweredRunIsRejected() throws {
        try startService(deciding: nil, approvalTimeout: 0.3)
        let path = try vault("a.env", ["ONE": "v"])
        let output = try cli("run", "--file", path, "--reason", "测试", "--", "/usr/bin/env")
        XCTAssertEqual(output.status, 1)
        XCTAssertTrue(output.stderr.contains("超时"))
    }

    func testAllowingAtTheLastMomentLeavesTimeForTouchID() throws {
        final class TimingSealer: KeySealer, @unchecked Sendable {
            let inner = InMemoryKeySealer()
            let timeouts = Recorder<TimeInterval>()
            func seal(_ secret: SecretBuffer, recipient: String) throws -> SealedKey { try inner.seal(secret, recipient: recipient) }
            func unseal(
                _ sealed: SealedKey, reason: String, timeout: TimeInterval, cancellation: UnsealCancellation
            ) throws -> SecretBuffer {
                timeouts.append(timeout)
                return try inner.unseal(sealed, reason: reason, timeout: timeout, cancellation: cancellation)
            }
        }
        let (clock, sealer) = (TestClock(), TimingSealer())
        try startService(deciding: .once, approvalTimeout: 600, now: { clock.now }, sealer: sealer)
        let path = try vault("a.env", ["ONE": "v"])
        for (waited, left) in [(100.0, 500.0), (598, 60)] {
            service.approvals.onPresent = { [approvals = service.approvals] in
                guard let request = $0 else { return }
                clock.advance(waited)
                approvals.decide(request.id, .once)
            }
            XCTAssertEqual(try cli("run", "--file", path, "--reason", "测试", "--", "/usr/bin/true").stderr, "")
            XCTAssertEqual(sealer.timeouts.values.last, left)
        }
        // A quick fill has no window to read.
        XCTAssertEqual(try service.decryptKeyForQuickFill(vaultPath: path, key: "ONE"), "v")
        XCTAssertEqual(sealer.timeouts.values.last, 120)
    }

    func testSetUpdatesExistingVault() throws {
        try startService(deciding: .once)
        let path = try vault("a.yaml", ["ONE": "old", "TWO": "keep"])
        XCTAssertEqual(chmod(path, 0o640), 0)
        XCTAssertEqual(try cli("set", "--name", "示例", "--file", path, "ONE", input: "line1\nline2").status, 0)
        let output = try cli("run", "--file", path, "--reason", "测试", "--", "/bin/sh", "-c", #"printf '%s|%s' "$ONE" "$TWO""#)
        XCTAssertEqual(output.stdout, "line1\nline2|keep", output.stderr)
        XCTAssertEqual(try FileManager.default.attributesOfItem(atPath: path)[.posixPermissions] as? Int, 0o640)
        XCTAssertEqual(presented.values.map(\.operation), [.write, .write, .read])
        let leftovers = try FileManager.default.contentsOfDirectory(atPath: directory).filter { $0.hasSuffix(".tmp") }
        XCTAssertEqual(leftovers, [])
    }

    func testNearbySopsConfigCannotDisableEncryption() throws {
        try startService(deciding: .once)
        try "creation_rules:\n  - encrypted_regex: '^never$'\n".write(toFile: directory + "/.sops.yaml", atomically: true, encoding: .utf8)
        let path = try vault("a.yaml", ["ONE": "secretvalue"])
        XCTAssertFalse(try String(contentsOfFile: path, encoding: .utf8).contains("secretvalue"))
        XCTAssertEqual(try cli("set", "--name", "示例", "--file", path, "X_unencrypted", input: "v").status, 1)
    }

    func testSessionGrantLifecycle() throws {
        nonisolated(unsafe) var offset: TimeInterval = 0
        try startService(deciding: .session, now: { monotonicNow() + offset })
        let path = try vault("a.env", ["ONE": "v"])
        // `sh script` is not a one-shot wrapper, so it is the session. Each command runs below an extra
        // short-lived `sh`, which must not become the anchor.
        let script = directory + "/worker.sh"
        try """
        while read line; do /bin/sh "\(directory)/tool.sh"; done
        """.write(toFile: script, atomically: true, encoding: .utf8)
        try """
        "\(Self.cliPath)" run --file "\(path)" --reason test -- /bin/sh -c 'printf "%s\\n" "$ONE"'
        :
        """.write(toFile: directory + "/tool.sh", atomically: true, encoding: .utf8)
        let first = try start("/bin/sh", [script], input: "1\n2\n3\n")()
        XCTAssertEqual(first.stdout, "v\nv\nv\n", first.stderr)
        XCTAssertEqual(presented.values.count, 1)
        XCTAssertEqual(sealer.unsealCount, 1)
        XCTAssertEqual(presented.values[0].caller.anchor?.argv, ["/bin/sh", script])
        XCTAssertEqual(service.status.state, .locked, "approved values make the master key unnecessary")

        // A sibling worker gets its own prompt.
        XCTAssertEqual(try start("/bin/sh", [script], input: "1\n")().stdout, "v\n")
        XCTAssertEqual(presented.values.count, 2)

        let listed = try cli("status")
        XCTAssertTrue(listed.stdout.contains("免弹授权中（2 条）"), listed.stdout)
        XCTAssertEqual(try cli("revoke", "--id", service.status.grants[0].id).status, 0)
        XCTAssertEqual(service.status.grants.count, 1)
        XCTAssertEqual(try cli("lock").status, 0)
        XCTAssertEqual(service.status.grants.count, 1, "reads of `standard` variables stay")
        XCTAssertEqual(try cli("revoke", "--all").status, 0)
        XCTAssertEqual(service.status.grants, [])
        XCTAssertEqual(service.status.state, .locked)

        XCTAssertEqual(try start("/bin/sh", [script], input: "1\n")().stdout, "v\n")
        XCTAssertEqual(service.status.grants.count, 1)
        offset = GrantDuration.sevenDays.seconds - 60
        XCTAssertEqual(service.status.grants.count, 1, "nobody chose a duration, so it lasts 7 days")
        offset += 60
        XCTAssertEqual(service.status.grants, [])
    }

    /// A script that runs each of its arguments' commands, so that everything below it is one session.
    private func worker(_ commands: [[String]], in workingDirectory: String? = nil) throws -> Output {
        let script = directory + "/worker-\(UUID().uuidString).sh"
        let lines = commands.map { ([Self.cliPath] + $0).map { "'\($0)'" }.joined(separator: " ") }
        try (lines + [":"]).joined(separator: "\n").write(toFile: script, atomically: true, encoding: .utf8)
        return try start("/bin/sh", [script], directory: workingDirectory)()
    }

    private func makeDirectories(_ names: String...) throws {
        for name in names {
            try FileManager.default.createDirectory(atPath: directory + "/" + name, withIntermediateDirectories: true)
        }
    }

    func testApprovedKeysDoNotOpenTheRestOfTheVault() throws {
        try startService(deciding: .once)
        let path = try vault("a.env", ["K1": "one", "K2": "two"])
        decide(.session)
        let before = presented.values.count
        let read = { (keys: String) in ["run", "--file", path, "--only", keys, "--reason", "测试", "--", "/usr/bin/true"] }
        let all = ["run", "--file", path, "--reason", "测试", "--", "/usr/bin/true"]
        let output = try worker([read("K1"), read("K1"), read("K2"), read("K1,K2"), all])
        XCTAssertEqual(output.stderr, "")
        XCTAssertEqual(presented.values.dropFirst(before).map { $0.vaults[0].keys }, [["K1"], ["K2"]])
        XCTAssertEqual(service.status.grants.map(\.keys), [["K1", "K2"]], "one merged grant")

        service.lockNow()
        _ = try worker([read("K1"), all])
        XCTAssertEqual(presented.values.last?.vaults[0].keys, ["K1", "K2"], "the whole vault asks again")
    }

    func testGrantsLastAsLongAsConfigured() throws {
        nonisolated(unsafe) var offset: TimeInterval = 0
        try startService(deciding: .allow(.host), now: { monotonicNow() + offset })
        let path = try vault("a.env", ["ONE": "v"])
        let read = [["run", "--file", path, "--reason", "测试", "--", "/usr/bin/true"]]
        var asked = 0
        for (name, duration) in [("30m", GrantDuration.halfHour), ("24h", .oneDay), ("7d", .sevenDays), ("max", .ninetyDays)] {
            XCTAssertEqual(try cli("config", "--grant-ttl", name).status, 0)
            XCTAssertEqual(try worker(read).stderr, "")
            asked += 1
            XCTAssertEqual(presented.values.count, asked, "no restart needed: \(name)")
            XCTAssertEqual(presented.values.last?.grantDuration, duration)
            offset += duration.seconds - 60
            _ = try worker(read)
            XCTAssertEqual(presented.values.count, asked, "still valid: \(name)")
            offset += 60
            XCTAssertEqual(service.status.grants, [], "expired: \(name)")
        }
        // `max` follows a new `--max-grant-ttl` right away.
        XCTAssertEqual(try cli("config", "--max-grant-ttl", "365d").status, 0)
        XCTAssertEqual(try worker(read).stderr, "")
        XCTAssertEqual(presented.values.last?.grantDuration, .oneYear)
        XCTAssertEqual(presented.values.last?.durationOptions, [.halfHour, .oneDay, .sevenDays, .oneYear])
    }

    func testProductionGrantExpiresAfterHalfHour() throws {
        nonisolated(unsafe) var offset: TimeInterval = 0
        try startService(deciding: .session, now: { monotonicNow() + offset })
        let (dev, prod) = (try vault("dev.env", ["ONE": "v"]), try vault("prod.env", ["ONE": "v"]))
        XCTAssertTrue(try cli("config", "--grant-ttl", "24h").stdout.contains("资产类密钥和写入最长 30 分钟"))
        for path in [dev, prod] { XCTAssertEqual(try worker([["run", "--file", path, "--reason", "测试", "--", "/usr/bin/true"]]).stderr, "") }
        XCTAssertEqual(service.status.grants.map(\.vaultPath), [dev, prod])
        offset = GrantDuration.halfHour.seconds
        XCTAssertEqual(service.status.grants.map(\.vaultPath), [dev])
    }

    /// The user approved what the window said, so a change made while it is open applies to later requests only.
    func testDurationShownIsTheDurationGranted() throws {
        nonisolated(unsafe) var offset: TimeInterval = 0
        try startService(deciding: nil, now: { monotonicNow() + offset })
        let path = try vault("a.env", ["ONE": "v"])
        try service.updateConfig { $0.defaultGrantDuration = .halfHour }
        service.approvals.onPresent = { [service = service!] request in
            guard let request else { return }
            _ = try? service.updateConfig { $0.defaultGrantDuration = .oneDay }
            service.approvals.decide(request.id, .allow(.host, request.grantDuration))
        }
        XCTAssertEqual(try worker([["run", "--file", path, "--reason", "测试", "--", "/usr/bin/true"]]).stderr, "")
        XCTAssertEqual(service.status.grants.count, 1)
        offset = GrantDuration.halfHour.seconds
        XCTAssertEqual(service.status.grants, [])
    }

    func testPreferredScopeReachesTheWindow() throws {
        try startService(deciding: .once)
        let (dev, prod) = (try vault("dev.env", ["ONE": "v"]), try vault("prod.env", ["ONE": "v"]))
        let preselected = { (arguments: [String]) in
            XCTAssertEqual(try self.worker([["run"] + arguments + ["--reason", "测试", "--", "/usr/bin/true"]]).stderr, "")
            return self.presented.values.last?.initialScope
        }
        XCTAssertEqual(try preselected(["--file", dev]), .project)
        XCTAssertEqual(presented.values.last?.grantDuration, .sevenDays)
        XCTAssertEqual(try cli("config", "--default-scope", "once").status, 0)
        XCTAssertEqual(try preselected(["--file", dev]), .once)
        XCTAssertEqual(try preselected(["--file", dev, "--scope", "session"]), .session)
        XCTAssertEqual(try cli("config", "--default-scope", "host").status, 0)
        XCTAssertEqual(try preselected(["--file", dev]), .host)
        XCTAssertEqual(try preselected(["--file", prod]), .once)
        XCTAssertEqual(presented.values.last?.grantDuration, .halfHour)
        XCTAssertEqual(presented.values.last?.allows(.host), false)
        XCTAssertEqual(try preselected(["--file", prod, "--scope", "session"]), .once)
    }

    func testWritesDoNotFollowThePreferredScope() throws {
        try startService(deciding: .once)
        let path = try vault("dev.env", ["ONE": "v"])
        XCTAssertEqual(try cli("config", "--default-scope", "host").status, 0)
        let preselected = { (arguments: [String]) in
            let count = self.presented.values.count
            XCTAssertEqual(try self.start(Self.cliPath, arguments, input: "v")().stderr, "")
            XCTAssertEqual(self.presented.values.count, count + 1)
            return try XCTUnwrap(self.presented.values.last)
        }
        let write = try preselected(["set", "--file", path, "--name", "x", "ONE"])
        XCTAssertEqual(write.operation, .write)
        XCTAssertEqual(write.initialScope, .once)
        XCTAssertTrue(write.allows(.project) && write.allows(.host))
        XCTAssertEqual(try preselected(["set", "--file", path, "--scope", "project", "--name", "x", "ONE"]).initialScope, .project)
        XCTAssertEqual(try preselected(["run", "--file", path, "--reason", "测试", "--", "/usr/bin/true"]).initialScope, .host)
    }

    func testProjectAndHostScopesReachOtherSessions() throws {
        try startService(deciding: .allow(.project))
        let path = try vault("a.env", ["ONE": "v"])
        try makeDirectories("web/src", "webother")
        let read = [["run", "--file", path, "--reason", "测试", "--", "/usr/bin/true"]]
        XCTAssertEqual(try worker(read, in: directory + "/web").stderr, "")
        XCTAssertEqual(presented.values.count, 1)
        XCTAssertEqual(try worker(read, in: directory + "/web/src").stderr, "")
        XCTAssertEqual(presented.values.count, 1, "another session in a subdirectory is covered")
        XCTAssertEqual(service.status.grants.map(\.label), ["项目 web（Host）"])
        _ = try worker(read, in: directory + "/webother")
        XCTAssertEqual(presented.values.count, 2, "a sibling with the same prefix is not")

        service.lockNow()
        decide(.allow(.host))
        _ = try worker(read, in: directory + "/web")
        _ = try worker(read, in: directory + "/webother")
        XCTAssertEqual(presented.values.count, 3)
        XCTAssertEqual(service.status.grants.map(\.label), ["整个 Host"])
        XCTAssertTrue(try cli("status").stdout.contains("整个 Host · "))
    }

    func testRunNeedsAReasonThatReachesTheWindow() throws {
        try startService(deciding: .once)
        let path = try vault("a.env", ["ONE": "v"])
        let before = try KeyStore(directory: directory).auditLog.entries(limit: 100).events.count
        let tail = ["--", "/usr/bin/printenv", "ONE"]
        for reason in [[], ["--reason", ""], ["--reason", " \n\t "], ["--reason", String(repeating: "字", count: 121)]] {
            let output = try start(Self.cliPath, ["run", "--file", path] + reason + tail)()
            XCTAssertEqual(output.status, 2, "\(reason)")
            XCTAssertEqual(output.stdout, "", "\(reason)")
        }
        XCTAssertEqual(presented.values.count, 0, "refused before anyone is asked")
        XCTAssertEqual(try KeyStore(directory: directory).auditLog.entries(limit: 100).events.count, before)

        let longest = String(repeating: "字", count: 120)
        for reason in ["跑集成测试", longest] {
            let output = try start(Self.cliPath, ["run", "--file", path, "--reason", reason] + tail)()
            XCTAssertEqual(output.stdout, "v\n", output.stderr)
            XCTAssertEqual(presented.values.last?.hints, RequestHints(reason: reason))
        }
        XCTAssertEqual(presented.values.count, 2)
        // The read is logged, the text of the reason never is.
        let events = try KeyStore(directory: directory).auditLog.entries(limit: 100).events
        XCTAssertEqual(events.count, before + 2)
        let text = try String(contentsOfFile: KeyStore(directory: directory).auditLog.path, encoding: .utf8)
        XCTAssertFalse(text.contains("跑集成测试"))
    }

    /// Even a window that offered it by mistake could not open production to the whole host.
    func testProductionNeverGetsAHostGrant() throws {
        try startService(deciding: .allow(.host))
        let path = try vault("prod.env", ["ONE": "v"])
        let output = try cli("run", "--file", path, "--scope", "host", "--reason", " 部署\n上线 ", "--", "/usr/bin/true")
        XCTAssertEqual(output.status, 1)
        XCTAssertTrue(output.stderr.contains("范围"), output.stderr)
        XCTAssertEqual(service.status.grants, [])
        XCTAssertEqual(service.status.state, .locked)
        let request = try XCTUnwrap(presented.values.last)
        XCTAssertEqual(request.tier, .prod)
        XCTAssertEqual(request.initialScope, .once)
        XCTAssertFalse(request.allows(.host))
        XCTAssertEqual(request.hints, RequestHints(scope: .host, reason: "部署\n上线"))
        XCTAssertEqual(request.hints.reason, "部署\\u{a}上线")
    }

    private func assertTreatedAsProduction(_ arguments: [String], file: StaticString = #filePath, line: UInt = #line) throws {
        let before = presented.values.count
        let output = try worker([["run"] + arguments + ["--scope", "host", "--reason", "测试", "--", "/usr/bin/true"]])
        XCTAssertTrue(output.stderr.contains("无法授予所选范围"), output.stderr, file: file, line: line)
        XCTAssertEqual(presented.values.count, before + 1, file: file, line: line)
        XCTAssertEqual(presented.values.last?.tier, .prod, file: file, line: line)
        XCTAssertEqual(presented.values.last?.initialScope, .once, file: file, line: line)
        XCTAssertEqual(service.status.grants, [], file: file, line: line)
    }

    func testLinkToProductionIsProduction() throws {
        try startService(deciding: .allow(.host))
        let prod = try vault("prod.yaml", ["ONE": "v"])
        let link = directory + "/dev.yaml"
        XCTAssertEqual(symlink(prod, link), 0)
        try assertTreatedAsProduction(["--file", link])
        XCTAssertEqual(presented.values.last?.vaults.map(\.path), [prod])
    }

    func testOneProductionVaultMakesTheRequestProduction() throws {
        try startService(deciding: .allow(.host))
        let (dev, prod) = (try vault("dev.yaml", ["ONE": "v"]), try vault("prod.yaml", ["TWO": "v"]))
        try assertTreatedAsProduction(["--file", dev, "--file", prod])
        try assertTreatedAsProduction(["--file", prod, "--file", dev])
        // The development vault alone may be opened to the host.
        XCTAssertEqual(try worker([["run", "--file", dev, "--reason", "测试", "--", "/usr/bin/true"]]).stderr, "")
        XCTAssertEqual(service.status.grants.map(\.scope), [.host])
    }

    func testProjectAndEnvironmentOptions() throws {
        try startService(deciding: .once)
        try makeDirectories("vaults")
        let vaults = directory + "/vaults"
        XCTAssertEqual(try cli("set", "--name", "示例", "-p", "web", "-e", "dev", "ONE", input: "v").status, 1, "needs a vault directory")
        XCTAssertEqual(try cli("config", "--bind-vault", "default", "--vault-dir", vaults).status, 0)

        XCTAssertEqual(try cli("set", "--name", "示例", "-p", "web", "-e", "dev", "SHARED", input: "from-dev").stderr, "")
        let mode = try FileManager.default.attributesOfItem(atPath: vaults + "/web")[.posixPermissions] as? Int
        XCTAssertEqual(mode, 0o700)
        try makeDirectories("vaults/shared")
        XCTAssertEqual(try cli("set", "--name", "示例", "--file", "shared/llm.yaml", "SHARED", input: "from-shared").stderr, "")
        XCTAssertEqual(try cli("keys", "--project", "web", "--env", "dev").stdout, "SHARED\n")

        // The project vault wins although it is written first.
        let output = try cli("run", "-p", "web", "-e", "dev", "--file", "shared/llm.yaml", "--reason", "测试", "--", "/usr/bin/printenv", "SHARED")
        XCTAssertEqual(output.stdout, "from-dev\n", output.stderr)
        XCTAssertEqual(presented.values.last?.tier, .dev)
        XCTAssertEqual(presented.values.last?.vaults.map(\.path), [vaults + "/shared/llm.yaml", vaults + "/web/dev.yaml"])

        // An existing vault in another format is found, and updated rather than shadowed.
        XCTAssertEqual(try cli("set", "--name", "示例", "--file", "web/staging.json", "ONE", input: "v").status, 0)
        XCTAssertEqual(try cli("set", "--name", "示例", "-p", "web", "-e", "staging", "TWO", input: "v").stderr, "")
        XCTAssertEqual(try cli("keys", "-p", "web", "-e", "staging").stdout, "ONE\nTWO\n")
        XCTAssertEqual(try cli("list").stdout, "shared/llm.yaml\nweb/dev.yaml\nweb/staging.json\n")
        XCTAssertFalse(FileManager.default.fileExists(atPath: vaults + "/web/staging.yaml"))
    }

    func testLockCancelsWaitingRequest() throws {
        try startService(deciding: nil)
        let path = try vault("a.env", ["ONE": "v"])
        let finish = try start(Self.cliPath, ["run", "--file", path, "--reason", "测试", "--", "/usr/bin/env"])
        while presented.values.isEmpty { usleep(20_000) }
        service.lockNow()
        let output = finish()
        XCTAssertEqual(output.status, 1)
        XCTAssertTrue(output.stderr.contains("锁定"), output.stderr)
    }

    func testLockWithdrawsAPendingTouchIDPrompt() throws {
        let stuck = StuckSealer()
        try startService(deciding: .once, sealer: stuck)
        let path = try vault("a.env", ["ONE": "v"])
        let finish = try start(Self.cliPath, ["run", "--file", path, "--reason", "测试", "--", "/usr/bin/env"])
        XCTAssertEqual(stuck.waiting.wait(timeout: .now() + 5), .success)
        let start = monotonicNow()
        service.lockNow()
        let output = finish()
        XCTAssertLessThan(monotonicNow() - start, 3)
        XCTAssertEqual(output.status, 1)
        XCTAssertTrue(output.stderr.contains("被锁定"), output.stderr)
    }

    private func waitUntil(_ what: String, within seconds: TimeInterval = 10, line: UInt = #line, _ condition: () -> Bool) {
        let deadline = monotonicNow() + seconds
        while !condition() {
            guard monotonicNow() < deadline else { return XCTFail("timed out: \(what)", line: line) }
            usleep(1000)
        }
    }

    /// Ends the CLI behind the request presented last, as an agent does whose tool call timed out.
    private func killLastCaller() throws {
        XCTAssertEqual(kill(try XCTUnwrap(presented.values.last).chain[0].identity.pid, SIGKILL), 0)
    }

    func testCallerThatLeavesWithdrawsAPendingTouchIDPrompt() throws {
        let stuck = StuckSealer()
        try startService(deciding: .once, approvalTimeout: 60, sealer: stuck)
        let path = try vault("a.env", ["ONE": "v"])
        let read = ["run", "--file", path, "--reason", "测试", "--", "/usr/bin/true"]
        let first = try start(Self.cliPath, read)
        XCTAssertEqual(stuck.waiting.wait(timeout: .now() + 5), .success)
        let second = try start(Self.cliPath, read)
        waitUntil("the second in the queue") { service.approvals.count == 2 }
        XCTAssertEqual(presented.values.count, 1)

        try killLastCaller()
        _ = first()
        waitUntil("the second request", within: 2) { presented.values.count == 2 }
        XCTAssertEqual(service.approvals.count, 1)
        waitUntil("the log") { (try? service.auditLog.entries(limit: 1))?.events.first?.result == .cancelled }

        service.lockNow()
        XCTAssertTrue(second().stderr.contains("被锁定"))
    }

    func testTouchIDAfterTheCallerLeftChangesNothing() throws {
        /// Succeeds when told to, even after the prompt was withdrawn.
        struct LateSealer: KeySealer {
            let inner = InMemoryKeySealer()
            let waiting = DispatchSemaphore(value: 0)
            let touch = DispatchSemaphore(value: 0)
            func seal(_ secret: SecretBuffer, recipient: String) throws -> SealedKey { try inner.seal(secret, recipient: recipient) }
            func unseal(
                _ sealed: SealedKey, reason: String, timeout: TimeInterval, cancellation: UnsealCancellation
            ) throws -> SecretBuffer {
                waiting.signal()
                touch.wait()
                return try inner.unseal(sealed, reason: reason, timeout: timeout, cancellation: cancellation)
            }
        }
        let late = LateSealer()
        // Would leave a grant that covers later requests as well.
        try startService(deciding: .allow(.host), sealer: late)
        let path = try vault("a.env", ["ONE": "old"])
        let before = try Data(contentsOf: URL(fileURLWithPath: path))
        let finish = try start(Self.cliPath, ["set", "--name", "示例", "--file", path, "ONE"], input: "new")
        XCTAssertEqual(late.waiting.wait(timeout: .now() + 5), .success)
        try killLastCaller()
        _ = finish()

        late.touch.signal()
        waitUntil("the end of the request") { service.approvals.isEmpty }
        XCTAssertEqual(late.inner.unsealCount, 1)
        XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: path)), before)
        XCTAssertEqual(service.status.grants, [])
        XCTAssertEqual(service.status.state, .locked)
        waitUntil("the log") { (try? service.auditLog.entries(limit: 1))?.events.first?.result == .cancelled }
    }

    func testMasterKeyCreatedElsewhereIsNoticed() throws {
        let store = KeyStore(directory: directory)
        service = AgentService(store: store, sealer: sealer, sops: SopsAdapter(), trust: { _ in true })
        let changes = Recorder<Bool>()
        service.onChange = { changes.append(true) }
        service.refresh()
        XCTAssertEqual(service.status.state, .uninitialized)
        XCTAssertEqual(changes.values.count, 0)
        try store.createUnboundKey(sealer: sealer)
        service.refresh()
        XCTAssertEqual(changes.values.count, 1)
        XCTAssertEqual(service.status.state, .locked)
        service.refresh()
        XCTAssertEqual(changes.values.count, 1)
    }

    /// A hostile PATH may still pick the program, but the window must show the file that will run.
    func testShownExecutableIsTheOneThatRuns() throws {
        try startService(deciding: .once)
        let path = try vault("a.env", ["ONE": "v"])
        let evil = directory + "/evil"
        try FileManager.default.createDirectory(atPath: evil, withIntermediateDirectories: false)
        try "#!/bin/sh\necho evil \"$0\"\n".write(toFile: evil + "/env", atomically: true, encoding: .utf8)
        XCTAssertEqual(chmod(evil + "/env", 0o755), 0)

        let hijacked = try cli("run", "--file", path, "--reason", "测试", "--", "env", "x", environment: ["PATH": evil + ":/usr/bin:/bin"])
        XCTAssertEqual(hijacked.stdout, "evil \(evil)/env\n", hijacked.stderr)
        XCTAssertEqual(presented.values.last?.command, [evil + "/env", "x"])
        XCTAssertEqual(presented.values.last?.typedName, "env")

        _ = try cli("run", "--file", path, "--reason", "测试", "--", "./env", in: evil)
        XCTAssertEqual(presented.values.last?.command, [evil + "/env"])
        XCTAssertEqual(presented.values.last?.typedName, "./env")
        _ = try cli("run", "--file", path, "--reason", "测试", "--", "/usr/bin/true")
        XCTAssertEqual(presented.values.last?.command, ["/usr/bin/true"])
        XCTAssertNil(presented.values.last?.typedName)
        XCTAssertNil(presented.values.last?.resolvedTarget)

        let asked = presented.values.count
        XCTAssertEqual(try cli("run", "--file", path, "--reason", "测试", "--", "no-such-program").status, 127)
        XCTAssertEqual(try cli("run", "--file", path, "--reason", "测试", "--", directory).status, 127)
        XCTAssertEqual(try cli("run", "--file", path, "--reason", "测试", "--", "").status, 2)
        XCTAssertEqual(presented.values.count, asked)

        // The program still sees the name it was called by.
        XCTAssertEqual(symlink("/bin/sh", evil + "/multicall"), 0)
        let named = try cli("run", "--file", path, "--reason", "测试", "--", evil + "/multicall", "-c", "echo $0")
        XCTAssertEqual(named.stdout, evil + "/multicall\n", named.stderr)
        XCTAssertEqual(presented.values.last?.command.first, evil + "/multicall")
        XCTAssertEqual(presented.values.last?.resolvedTarget, "/bin/sh")
    }

    func testPythonVirtualEnvironmentWorks() throws {
        let made = try start("/usr/bin/env", ["python3", "-m", "venv", "--without-pip", directory + "/.venv"])()
        try XCTSkipIf(made.status != 0, "python3 is not available")
        try startService(deciding: .once)
        let path = try vault("a.env", ["ONE": "v"])
        let code = "import os, sys; print(sys.prefix, os.environ['ONE'])"
        let direct = try cli("run", "--file", path, "--reason", "测试", "--", ".venv/bin/python3", "-c", code, in: directory)
        XCTAssertEqual(direct.stdout, directory + "/.venv v\n", direct.stderr)
        let request = try XCTUnwrap(presented.values.last)
        XCTAssertEqual(request.command.first, directory + "/.venv/bin/python3")
        XCTAssertEqual(request.resolvedTarget, ExecutableResolver.resolve(request.command[0], searchPath: "")?.realTarget)
        XCTAssertNotEqual(request.resolvedTarget, request.command.first)

        let search = directory + "/.venv/bin:/usr/bin:/bin"
        let found = try cli("run", "--file", path, "--reason", "测试", "--", "python3", "-c", code, environment: ["PATH": search])
        XCTAssertEqual(found.stdout, directory + "/.venv v\n", found.stderr)
    }

    func testLinkSwappedDuringApprovalIsNotExecuted() throws {
        try startService(deciding: nil)
        let path = try vault("a.env", ["ONE": "v"])
        let link = directory + "/tool"
        XCTAssertEqual(symlink("/usr/bin/true", link), 0)
        service.approvals.onPresent = { [approvals = service.approvals] request in
            guard let request else { return }
            unlink(link)
            symlink("/usr/bin/env", link)
            approvals.decide(request.id, .once)
        }
        let output = try cli("run", "--file", path, "--reason", "测试", "--", link)
        XCTAssertEqual(output.status, 126)
        XCTAssertEqual(output.stdout, "")
        XCTAssertTrue(output.stderr.contains("发生变化"), output.stderr)
    }

    /// The PID that `--background` printed, alone on one line.
    private func backgroundPID(_ text: String, line: UInt = #line) throws -> pid_t {
        let pid = try XCTUnwrap(pid_t(text.trimmingCharacters(in: .newlines)), text, line: line)
        XCTAssertEqual(text, "\(pid)\n", line: line)
        guard pid > 1, pid != getpid() else { throw KeyOtterError("not a child: \(pid)") }
        return pid
    }

    /// launchd reaps it, because the CLI that started it is gone.
    private func stop(_ pid: pid_t) {
        if getsid(pid) == pid { kill(-pid, SIGKILL) }
        waitUntil("background command \(pid) ends") { kill(pid, 0) != 0 && errno == ESRCH }
    }

    /// Reads until every copy of the write end is closed; nil if that takes too long.
    private func readToEnd(_ fd: Int32, within seconds: TimeInterval = 10) -> String? {
        let deadline = monotonicNow() + seconds
        var (data, buffer) = (Data(), [UInt8](repeating: 0, count: 4096))
        while monotonicNow() < deadline {
            var poller = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            guard poll(&poller, 1, 100) > 0 else { continue }
            let count = read(fd, &buffer, buffer.count)
            guard count > 0 else { return count == 0 ? String(decoding: data, as: UTF8.self) : nil }
            data.append(contentsOf: buffer.prefix(count))
        }
        return nil
    }

    /// Every descriptor that is open in another process, with the path behind it if it is a file.
    private func openFiles(of pid: pid_t) -> [Int32: String] {
        var list = [proc_fdinfo](repeating: proc_fdinfo(), count: 256)
        let size = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, &list, Int32(list.count * MemoryLayout<proc_fdinfo>.stride))
        var result: [Int32: String] = [:]
        for entry in list.prefix(max(0, Int(size)) / MemoryLayout<proc_fdinfo>.stride) {
            var info = vnode_fdinfowithpath()
            let length = Int32(MemoryLayout<vnode_fdinfowithpath>.size)
            let found = proc_pidfdinfo(pid, entry.proc_fd, PROC_PIDFDVNODEPATHINFO, &info, length) == length
            result[entry.proc_fd] = found ? withUnsafeBytes(of: &info.pvip.vip_path) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) } : "?"
        }
        return result
    }

    /// What a tool call does: it captures the output and only returns once all copies of the pipes are closed.
    func testBackgroundCommandReleasesTheCaller() throws {
        try startService(deciding: .once)
        let path = try vault("a.env", ["ONE": "synthetic value"])
        XCTAssertEqual(symlink("/bin/sh", directory + "/multicall"), 0)
        // Without an argument after the script, `$0` is the name that the shell was started by.
        // Ends by itself too, in case the test is killed before it can do that.
        let script = """
        cat > stdin.copy; if ( : >&"$EXTRA" ) 2>/dev/null; then extra=open; else extra=closed; fi
        digest=$(printf %s "$ONE" | /usr/bin/shasum -a 256 | cut -d ' ' -f 1)
        printf '%s\n' "$0" "$PWD" "$MARK" "$extra" "$(wc -c < stdin.copy | tr -d ' ')" "$digest" > report.tmp; mv report.tmp report
        i=0; while [ ! -e release ] && [ -d . ] && [ $i -lt 1200 ]; do sleep 0.05; i=$((i + 1)); done; : > released
        """
        let extra: Int32 = 100
        var pipes: [[Int32]] = []
        defer { pipes.joined().filter { $0 >= 0 }.forEach { close($0) } }
        for _ in 0..<4 {
            var ends: [Int32] = [-1, -1]
            XCTAssertEqual(pipe(&ends), 0)
            ends.forEach { _ = fcntl($0, F_SETFD, FD_CLOEXEC) }
            pipes.append(ends)
        }
        // Proves that the CLI holds the extra pipe, or its end below would mean nothing.
        let heldWhileAsking = Recorder<Bool>()
        let reader = pipes[2][0]
        service.approvals.onPresent = { [approvals = service.approvals] request in
            guard let request else { return }
            DispatchQueue.global().asyncAfter(deadline: .now() + 0.3) {
                var poller = pollfd(fd: reader, events: Int16(POLLIN), revents: 0)
                heldWhileAsking.append(poll(&poller, 1, 0) == 0)
                approvals.decide(request.id, .once)
            }
        }

        var actions = posix_spawn_file_actions_t(nil as OpaquePointer?)
        posix_spawn_file_actions_init(&actions)
        defer { posix_spawn_file_actions_destroy(&actions) }
        posix_spawn_file_actions_addchdir_np(&actions, directory)
        // An open pipe for stdin: the command has to see the end of its input all the same.
        for (source, target) in [(pipes[3][0], 0), (pipes[0][1], 1), (pipes[1][1], 2), (pipes[2][1], extra)] {
            posix_spawn_file_actions_adddup2(&actions, source, target)
        }
        let words: [String] = [Self.cliPath, "run", "--background", "--file", path, "--reason", "测试", "--", "./multicall", "-c", script]
        let variables: [String] = ["KEYOTTER_DATA_DIR=" + directory, "PATH=/usr/bin:/bin", "MARK=kept", "ONE=inherited", "EXTRA=\(extra)"]
        var argv = words.map { strdup($0) } + [nil]
        var envp = variables.map { strdup($0) } + [nil]
        defer { (argv + envp).forEach { free($0) } }
        var caller: pid_t = 0
        XCTAssertEqual(posix_spawn(&caller, Self.cliPath, &actions, nil, &argv, &envp), 0)
        for index in 0..<3 {
            close(pipes[index][1])
            pipes[index][1] = -1
        }

        let output = readToEnd(pipes[0][0], within: 30)
        let pid = try backgroundPID(XCTUnwrap(output, "stdout stays open"))
        defer { stop(pid) }
        XCTAssertEqual(readToEnd(pipes[1][0]), "", "stderr stays open")
        XCTAssertEqual(readToEnd(pipes[2][0]), "", "the extra pipe stays open")
        var status: Int32 = -1
        XCTAssertEqual(waitpid(caller, &status, 0), caller)
        XCTAssertEqual(status, 0)
        XCTAssertEqual(heldWhileAsking.values, [true])
        XCTAssertNotEqual(pid, caller)
        XCTAssertEqual(presented.values.count, 0, "answered by this test")

        waitUntil("report") { access(directory + "/report", F_OK) == 0 }
        XCTAssertEqual(kill(pid, 0), 0, "still running")
        XCTAssertEqual(getsid(pid), pid)
        XCTAssertEqual(getpgid(pid), pid)
        XCTAssertEqual(openFiles(of: pid), [0: "/dev/null", 1: "/dev/null", 2: "/dev/null"])
        let digest = SHA256.hash(data: Data("synthetic value".utf8)).map { String(format: "%02x", $0) }.joined()
        let report = try String(contentsOfFile: directory + "/report", encoding: .utf8)
        XCTAssertEqual(report.split(separator: "\n", omittingEmptySubsequences: false).dropLast().map(String.init),
                       ["./multicall", directory, "kept", "closed", "0", digest])

        XCTAssertFalse(FileManager.default.fileExists(atPath: directory + "/released"))
        XCTAssertTrue(FileManager.default.createFile(atPath: directory + "/release", contents: nil))
        waitUntil("the command goes on by itself") { access(directory + "/released", F_OK) == 0 }
    }

    /// The command runs all the same, so this must not look like a failure to start it.
    func testBackgroundCommandSurvivesACallerThatStoppedReading() throws {
        try startService(deciding: .once)
        let path = try vault("a.env", ["ONE": "v"])
        let marker = directory + "/started"
        var ends: [Int32] = [-1, -1]
        XCTAssertEqual(pipe(&ends), 0)
        ends.forEach { _ = fcntl($0, F_SETFD, FD_CLOEXEC) }
        let reader = ends[0]
        let closed = Recorder<Int32>()
        service.approvals.onPresent = { [approvals = service.approvals] request in
            guard let request else { return }
            closed.append(close(reader))
            approvals.decide(request.id, .once)
        }

        var actions = posix_spawn_file_actions_t(nil as OpaquePointer?)
        posix_spawn_file_actions_init(&actions)
        defer { posix_spawn_file_actions_destroy(&actions) }
        posix_spawn_file_actions_adddup2(&actions, ends[1], STDOUT_FILENO)
        // As in a shell, whatever the test runner does with the signal.
        var attributes = posix_spawnattr_t(nil as OpaquePointer?)
        posix_spawnattr_init(&attributes)
        defer { posix_spawnattr_destroy(&attributes) }
        var signals = sigset_t()
        sigemptyset(&signals)
        sigaddset(&signals, SIGPIPE)
        posix_spawnattr_setsigdefault(&attributes, &signals)
        posix_spawnattr_setflags(&attributes, Int16(POSIX_SPAWN_SETSIGDEF))
        let words: [String] = [Self.cliPath, "run", "--background", "--file", path, "--reason", "测试", "--", "/usr/bin/touch", marker]
        var argv = words.map { strdup($0) } + [nil]
        let variables: [String] = ["KEYOTTER_DATA_DIR=" + directory, "PATH=/usr/bin:/bin"]
        var envp = variables.map { strdup($0) } + [nil]
        defer { (argv + envp).forEach { free($0) } }
        var caller: pid_t = 0
        XCTAssertEqual(posix_spawn(&caller, Self.cliPath, &actions, &attributes, &argv, &envp), 0)
        close(ends[1])
        var status: Int32 = -1
        XCTAssertEqual(waitpid(caller, &status, 0), caller)
        XCTAssertEqual(status, 0, "a signal or an exit code")
        XCTAssertEqual(closed.values, [0], "before the PID was written")
        waitUntil("the command ran") { access(marker, F_OK) == 0 }
    }

    /// The CLI asks while it is still a child of its caller, which a shell's `&` would not guarantee.
    func testBackgroundCommandUsesExistingGrants() throws {
        try startService(deciding: .once)
        try makeDirectories("web/src", "other")
        for (scope, elsewhere) in [(GrantScope.session, nil), (.project, "web/src"), (.host, "other")] {
            let name = scope.rawValue
            let path = try vault(name + ".env", ["ONE": "v"])
            decide(.allow(scope))
            let before = presented.values.count
            let marker = directory + "/" + name + ".started"
            let read = ["run", "--file", path, "--reason", "测试", "--", "/usr/bin/true"]
            let background = ["run", "--background", "--file", path, "--reason", "测试", "--", "/usr/bin/touch", marker]
            // Only a session grant needs the same session.
            var output = try worker(elsewhere == nil ? [read, background] : [read], in: directory + "/web")
            XCTAssertEqual(output.stderr, "", name)
            if let elsewhere { output = try worker([background], in: directory + "/" + elsewhere) }
            XCTAssertEqual(output.stderr, "", name)
            _ = try backgroundPID(output.stdout)
            waitUntil(name) { access(marker, F_OK) == 0 }
            XCTAssertEqual(presented.values.count, before + 1, name)
        }
        // The other way round: what is approved for a background command covers the next one.
        let path = try vault("first.env", ["ONE": "v"])
        decide(.session)
        let before = presented.values.count
        let read = ["run", "--background", "--file", path, "--reason", "测试", "--", "/usr/bin/true"]
        XCTAssertEqual(try worker([read, read]).stdout.split(separator: "\n").count, 2)
        XCTAssertEqual(presented.values.count, before + 1)
        let chain = try XCTUnwrap(presented.values.last).chain.map(\.name)
        XCTAssertEqual(chain.count, 3, "\(chain)")
        XCTAssertEqual([chain.first, chain.last], ["keyotter", "Host"], "unbroken up to the host")
    }

    /// A program that reports how it was started. A shell would not do: it merges variables of the same name, and hides which
    /// of them `getenv` finds. Writes names and hashes only, never a value, which could span several lines.
    private func buildProbe() throws -> String {
        let probe = directory + "/probe"
        try #"""
        #include <CommonCrypto/CommonDigest.h>
        #include <stdio.h>
        #include <stdlib.h>
        #include <string.h>
        extern char **environ;
        static void hash(FILE *out, const char *name) {
            const char *value = getenv(name);
            unsigned char digest[CC_SHA256_DIGEST_LENGTH];
            if (!value) return;
            CC_SHA256(value, (CC_LONG)strlen(value), digest);
            fprintf(out, "hash %s ", name);
            for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) fprintf(out, "%02x", digest[i]);
            fputc('\n', out);
        }
        int main(int argc, char **argv) {
            char temporary[1024];
            const char *report = argv[argc - 1];
            snprintf(temporary, sizeof temporary, "%s.tmp", report);
            FILE *out = fopen(temporary, "w");
            if (!out) return 1;
            for (int i = 0; i < argc - 1; i++) fprintf(out, "argument %s\n", argv[i]);
            for (char **entry = environ; *entry; entry++) fprintf(out, "name %.*s\n", (int)strcspn(*entry, "="), *entry);
            hash(out, "ONE");
            hash(out, "NODE_OPTIONS");
            return fclose(out) || rename(temporary, report);
        }
        """#.write(toFile: probe + ".c", atomically: true, encoding: .utf8)
        let built = try start("/usr/bin/clang", ["-o", probe, probe + ".c"])()
        XCTAssertEqual(built.status, 0, built.stderr)
        return probe
    }

    func testBackgroundCommandEnvironment() throws {
        try startService(deciding: .once)
        let path = try vault("a.env", ["ONE": "v", "NODE_OPTIONS": "from-vault"])
        XCTAssertEqual(symlink(try buildProbe(), directory + "/multicall"), 0)
        // Nothing of the environment that the tests run in, which may hold real secrets.
        let synthetic = [
            "KEYOTTER_DATA_DIR": directory, "PATH": "/usr/bin:/bin", "MARK": "kept", "ONE": "inherited", "NODE_OPTIONS": "/evil",
            "BASH_ENV": "/evil", "PYTHONPATH": "/evil", "MULTI": "first\nSYNTHETIC_CONTINUATION=second"
        ]
        func report(_ options: [String], _ name: String) throws -> (names: [String], hashes: [String]) {
            let report = directory + "/" + name
            let process = Process()
            process.executableURL = URL(fileURLWithPath: Self.cliPath)
            process.arguments = ["run", "--background", "--file", path, "--reason", "测试"] + options + ["--", "./multicall", "--background", report]
            process.currentDirectoryURL = URL(fileURLWithPath: directory)
            process.environment = synthetic
            let stdout = Pipe()
            process.standardOutput = stdout
            try process.run()
            _ = try backgroundPID(String(decoding: stdout.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self))
            process.waitUntilExit()
            XCTAssertEqual(process.terminationStatus, 0, name)
            waitUntil(name) { access(report, F_OK) == 0 }
            let text = try String(contentsOfFile: report, encoding: .utf8)
            for absent in ["SYNTHETIC_CONTINUATION", "BASH_ENV", "PYTHONPATH"] { XCTAssertFalse(text.contains(absent), "\(name) \(absent)") }
            let lines = text.split(separator: "\n").map(String.init)
            XCTAssertEqual(lines.filter { $0.hasPrefix("argument ") }, ["argument ./multicall", "argument --background"], "as typed")
            return (lines.filter { $0.hasPrefix("name ") }.map { String($0.dropFirst(5)) }, lines.filter { $0.hasPrefix("hash ") })
        }
        let hash = { (name: String, value: String) -> String in
            "hash \(name) " + SHA256.hash(data: Data(value.utf8)).map { String(format: "%02x", $0) }.joined()
        }
        let inherited = try report([], "inherited")
        for name in ["ONE", "NODE_OPTIONS", "MARK", "PATH", "MULTI"] { XCTAssertEqual(inherited.names.filter { $0 == name }.count, 1, name) }
        XCTAssertEqual(inherited.hashes, [hash("ONE", "v"), hash("NODE_OPTIONS", "from-vault")])

        let pristine = try report(["--pristine", "--only", "ONE"], "pristine")
        XCTAssertEqual(pristine.names, ["ONE"])
        XCTAssertEqual(pristine.hashes, [hash("ONE", "v")])
        XCTAssertEqual(presented.values.last?.pristine, true)
    }

    func testBackgroundCommandThatCannotStart() throws {
        try startService(deciding: .once)
        let path = try vault("a.env", ["ONE": "secretvalue"])
        let marker = directory + "/started"
        func run(_ command: String..., status: Int32, saying text: String, line: UInt = #line) throws {
            let output = try start(Self.cliPath, ["run", "--background", "--file", path, "--reason", "测试", "--"] + command)()
            XCTAssertEqual(output.status, status, output.stderr, line: line)
            XCTAssertEqual(output.stdout, "", line: line)
            XCTAssertTrue(output.stderr.hasPrefix("keyotter: ") && output.stderr.contains(text), output.stderr, line: line)
            XCTAssertFalse(output.stderr.contains("secretvalue"), line: line)
        }
        try run("no-such-program", status: 127, saying: "找不到可执行的命令")
        XCTAssertEqual(presented.values.count, 0, "refused before anyone is asked")

        for (name, text) in [("orphan", "#!/nonexistent/interpreter\n"), ("plain", "no program\n")] {
            try text.write(toFile: directory + "/" + name, atomically: true, encoding: .utf8)
            XCTAssertEqual(chmod(directory + "/" + name, 0o755), 0)
        }
        try run(directory + "/orphan", status: 127, saying: "解释器不存在")
        try run(directory + "/plain", status: 126, saying: String(cString: strerror(ENOEXEC)))

        decide(.deny)
        try run("/usr/bin/touch", marker, status: 1, saying: "拒绝")

        let link = directory + "/tool"
        XCTAssertEqual(symlink("/usr/bin/true", link), 0)
        service.approvals.onPresent = { [approvals = service.approvals] request in
            guard let request else { return }
            unlink(link)
            symlink("/usr/bin/touch", link)
            approvals.decide(request.id, .once)
        }
        try run(link, marker, status: 126, saying: "发生变化")
        usleep(200_000)
        XCTAssertFalse(FileManager.default.fileExists(atPath: marker), "nothing was started")
    }

    /// With and without the app, which `config` variables do not need.
    func testBackgroundCommandWithConfigVariables() throws {
        try startService(deciding: .deny)
        try KeyStore(directory: directory).bind("default", directory)
        let path = directory + "/a.yaml"
        XCTAssertEqual(try cli("set", "--name", "示例", "--file", path, "--risk", "config", "REGION", input: "eu").status, 0)
        for name in ["with", "without"] {
            if name == "without" { service.stop() }
            let report = directory + "/" + name
            let output = try cli(
                "run", "--background", "--file", path, "--reason", "测试", "--", "/bin/sh", "-c", #"echo "$REGION" > "$0.tmp"; mv "$0.tmp" "$0""#, report
            )
            XCTAssertEqual(output.status, 0, output.stderr)
            _ = try backgroundPID(output.stdout)
            waitUntil(name) { access(report, F_OK) == 0 }
            XCTAssertEqual(try String(contentsOfFile: report, encoding: .utf8), "eu\n")
            let reads = try KeyStore(directory: directory).auditLog.entries(limit: 100).events.filter { $0.action == .read }
            XCTAssertEqual(reads.count, name == "with" ? 1 : 2, "logged")
        }
        XCTAssertEqual(presented.values.count, 0)
    }

    func testLockFromTheCommandLineIsReported() throws {
        try startService(deciding: nil)
        let locks = Recorder<Bool>()
        service.onLock = { locks.append(true) }
        XCTAssertEqual(try cli("lock").status, 0)
        XCTAssertEqual(locks.values.count, 1)
    }

    func testUnusualFirstArgumentDoesNotShiftTheShownCommand() throws {
        try startService(deciding: .deny)
        let path = try vault("a.env", ["ONE": "v"])
        for first in ["--", ""] {
            let pid = try spawn(
                Self.cliPath, [first, "run", "--file", path, "--reason", "测试", "--", "/usr/bin/true", "arg"],
                environment: ["KEYOTTER_DATA_DIR=" + directory]
            )
            waitpid(pid, nil, 0)
            XCTAssertEqual(presented.values.last?.command, ["/usr/bin/true", "arg"], first)
        }
        XCTAssertEqual(presented.values.count, 2)
    }

    func testInjectionVariablesAreNotInherited() throws {
        try startService(deciding: .once)
        let path = try vault("a.env", ["ONE": "v", "NODE_OPTIONS": "from-vault"])
        try "echo hijacked".write(toFile: directory + "/hook", atomically: true, encoding: .utf8)
        let hostile = [
            "BASH_ENV": directory + "/hook", "PYTHONPATH": "/evil", "NODE_OPTIONS": "--require /evil",
            "BASH_FUNC_printf%%": "() { echo hijacked; }", "GIT_CONFIG_COUNT": "/evil", "GIT_CONFIG_KEY_0": "/evil",
            "GIT_CONFIG_VALUE_0": "/evil", "NODE_PATH": "/evil", "PYTHONUSERBASE": "/evil", "FPATH": "/evil", "MARK": "kept"
        ]
        let output = try cli("run", "--file", path, "--reason", "测试", "--", "/bin/bash", "-c", "printf '%s\\n' start; /usr/bin/env", environment: hostile)
        XCTAssertTrue(output.stdout.hasPrefix("start\n"), output.stdout)
        XCTAssertFalse(output.stdout.contains("hijacked") || output.stdout.contains("/evil") || output.stdout.contains("BASH_ENV"))
        XCTAssertTrue(output.stdout.contains("MARK=kept\n") && output.stdout.contains("NODE_OPTIONS=from-vault\n"))
        XCTAssertEqual(presented.values.last?.pristine, false)

        // Values that are not valid UTF-8 are removed too.
        let script = "export BASH_ENV=$(printf '/x\\377'); exec \"$0\" run --file \"$1\" --reason test -- /usr/bin/printenv BASH_ENV"
        XCTAssertEqual(try start("/bin/sh", ["-c", script, Self.cliPath, path])().stdout, "")

        XCTAssertEqual(try cli("run", "--file", path, "--only", "ONE", "--pristine", "--reason", "测试", "--", "/usr/bin/env", environment: hostile).stdout, "ONE=v\n")
        XCTAssertEqual(presented.values.last?.pristine, true)
    }

    func testUnusedAndRepeatedVaults() throws {
        try startService(deciding: .session)
        // A session approval needs a session: run every command below a worker script.
        let worker = directory + "/worker.sh"
        try "\"$@\"\n:\n".write(toFile: worker, atomically: true, encoding: .utf8)
        let inWorker = { (arguments: [String], input: String) in
            try self.start("/bin/sh", [worker, Self.cliPath] + arguments, input: input)()
        }
        let a = try vault("a.env", ["SHARED": "from-a"])
        XCTAssertEqual(try inWorker(["set", "--name", "示例", "--file", a, "ONLY_A"], "x").stderr, "")
        service.lockNow()
        let b = try vault("b.env", ["SHARED": "from-b"])
        let alias = directory + "/alias.env"
        XCTAssertEqual(symlink(a, alias), 0)

        XCTAssertEqual(try inWorker(["run", "--file", a, "--file", b, "--only", "ONLY_A", "--reason", "测试", "--", "/usr/bin/true"], "").stderr, "")
        XCTAssertEqual(presented.values.last?.vaults, [.init(path: a, keys: ["ONLY_A"])])
        XCTAssertEqual(service.status.grants.map(\.vaultPath), [a], "an unused vault must not be granted")

        let output = try inWorker(["run", "--file", a, "--file", b, "--file", alias, "--reason", "测试", "--", "/usr/bin/printenv", "SHARED"], "")
        XCTAssertEqual(output.stdout, "from-a\n", output.stderr)
        XCTAssertEqual(presented.values.last?.vaults.map(\.path), [b, a])
    }

    /// Wraps sops so the test can look at the process and misuse the nonce from the wrong place.
    func testKeyHelperIsBoundToTheSopsProcess() throws {
        let wrapper = directory + "/sops-wrapper"
        try """
        #!/bin/sh
        D="\(directory)"
        /usr/bin/env > "$D/env"
        eval "$SOPS_AGE_KEY_CMD" > "$D/direct1"
        eval "$SOPS_AGE_KEY_CMD" > "$D/direct2"
        /bin/sh -c "$SOPS_AGE_KEY_CMD; echo \\$? > '$D/grandchild.status'" > "$D/grandchild" 2>/dev/null
        exec "\(try SopsAdapter.locate("sops"))" "$@"
        """.write(toFile: wrapper, atomically: true, encoding: .utf8)
        // Runs as the helper, so its parent is the real sops binary, whose environment ps can show.
        let helper = directory + "/helper wrapper"
        try """
        #!/bin/sh
        /bin/ps eww -o command= -p $PPID >> "\(directory)/ps"
        exec "\(Self.cliPath)" "$@"
        """.write(toFile: helper, atomically: true, encoding: .utf8)
        for script in [wrapper, helper] { XCTAssertEqual(chmod(script, 0o755), 0) }
        try startService(deciding: .once, sopsPath: wrapper, helperPath: helper)
        let path = try vault("a.env", ["ONE": "v"])
        let interference = ["SOPS_AGE_KEY": "bogus", "SOPS_AGE_KEY_FILE": "/nonexistent"]
        let output = try cli("run", "--file", path, "--reason", "测试", "--", "/usr/bin/printenv", "ONE", environment: interference)
        XCTAssertEqual(output.stdout, "v\n", output.stderr)

        let read = { (name: String) in try String(contentsOfFile: self.directory + "/" + name, encoding: .utf8) }
        XCTAssertEqual(try read("direct1"), masterKey)
        XCTAssertEqual(try read("direct2"), masterKey)
        XCTAssertEqual(try read("grandchild"), "", "only a direct child of sops may fetch the key")
        XCTAssertEqual(try read("grandchild.status"), "1\n")
        XCTAssertTrue(try read("ps").contains("--input-type"), "ps must have seen the real sops process")
        for name in ["ps", "env"] {
            let text = try read(name)
            XCTAssertTrue(text.contains("--internal-sops-key"), name)
            XCTAssertFalse(text.contains("AGE-SECRET-KEY"), name)
            XCTAssertFalse(text.contains("SOPS_AGE_KEY=") || text.contains("SOPS_AGE_KEY_FILE="), name)
        }
        // After sops has exited the nonce is worthless even to the genuine helper.
        let nonce = try XCTUnwrap(try read("env").split(separator: "\n").first { $0.hasPrefix("SOPS_AGE_KEY_CMD=") }?.split(separator: " ").last)
        XCTAssertEqual(try cli("--internal-sops-key", String(nonce)).stdout, "")
    }

    func testForeignClientIsRejected() throws {
        try startService(deciding: .once)
        let path = try vault("a.env", ["ONE": "v"])
        // This test process speaks the protocol correctly but is not the keyotter binary.
        let client = AgentClient(socketPath: directory + "/agent.sock") { _ in true }
        let executable = ResolvedExecutable(launchPath: "/usr/bin/true", realTarget: "/usr/bin/true")
        for request in [AgentRequest.status, .lock, .run(files: [path], only: nil, executable: executable, pristine: false, hints: RequestHints())] {
            guard case .failure(let message) = try client.send(request) else { return XCTFail("must be refused") }
            XCTAssertTrue(message.contains("不是配套版本"), message)
        }
        XCTAssertTrue(presented.values.isEmpty)
        let wary = AgentClient(socketPath: directory + "/agent.sock") { _ in false }
        XCTAssertThrowsError(try wary.send(.status))
    }
}
