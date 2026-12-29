import XCTest
@testable import KeyOtterCore

final class SessionPolicyTests: XCTestCase {
    private func add(_ anchor: ProcessNode, to store: inout SessionPolicyStore, _ path: String, keys: Set<String> = ["K"]) {
        store.add(.session(anchor.identity), label: "", keyName: "default", vaultPath: path, operation: .read, keys: keys)
    }

    private func allows(
        _ store: SessionPolicyStore, _ chain: [ProcessNode], _ path: String, _ operation: VaultOperation = .read,
        keys: Set<String> = ["K"]
    ) -> Bool {
        store.allows(CallerContext(chain: chain, home: "/Users/demo"), keyName: "default", vaultPath: path, operation: operation, keys: keys)
    }

    /// launchd → Orca → worker → zsh -c → keyotter, nearest first.
    private func workerChain(_ worker: pid_t, start: UInt64? = nil) -> [ProcessNode] {
        [
            processNode(worker + 2, worker + 1, "/Applications/KeyOtter.app/Contents/Helpers/keyotter", ["keyotter", "run"]),
            processNode(worker + 1, worker, "/bin/zsh", ["/bin/zsh", "-lc", "keyotter run"]),
            processNode(worker, 50, "/usr/local/bin/agent", ["agent"], start: start),
            processNode(50, 1, "/Applications/Orca.app/Contents/MacOS/Orca"),
            processNode(1, 0, "/sbin/launchd")
        ]
    }

    func testGrantForOneWorkerNeverCoversAnother() throws {
        let (a, b) = (workerChain(100), workerChain(200))
        let anchor = try XCTUnwrap(SessionAnchor.select(from: a))
        XCTAssertEqual(anchor.identity.pid, 100)

        var store = SessionPolicyStore()
        add(anchor, to: &store, "/v.yaml")
        XCTAssertTrue(allows(store, a, "/v.yaml", .read))
        XCTAssertFalse(allows(store, b, "/v.yaml", .read))
        XCTAssertFalse(allows(store, a, "/other.yaml", .read))
        XCTAssertFalse(allows(store, a, "/v.yaml", .write))
    }

    func testReusedPIDDoesNotMatch() throws {
        var store = SessionPolicyStore()
        add(try XCTUnwrap(SessionAnchor.select(from: workerChain(100))), to: &store, "/v")
        XCTAssertFalse(allows(store, workerChain(100, start: 101), "/v", .read))
    }

    func testGrantsOfExitedProcessesAreWiped() {
        var store = SessionPolicyStore()
        let (gone, alive) = (processNode(100, 50, "/a").identity, processNode(200, 50, "/b").identity)
        var values: [SecretBuffer] = []
        for target in [GrantTarget.session(gone), .project(owner: gone, directory: "/p/web/app"), .host(gone), .session(alive)] {
            let value = SecretBuffer(text: "v")
            values.append(value)
            store.add(target, label: "", keyName: "default", vaultPath: "/v", operation: .read, keys: ["K"], values: ["K": value])
        }
        XCTAssertFalse(store.removeExited { _ in true })
        XCTAssertEqual(store.active.count, 4)
        XCTAssertTrue(store.removeExited { $0 == alive })
        XCTAssertEqual(store.active.map(\.target), [.session(alive)])
        XCTAssertEqual(values.map { try? $0.text }, [nil, nil, nil, "v"])
        // The same PID, but another process.
        XCTAssertTrue(store.removeExited { $0 == processNode(200, 50, "/c", start: 201).identity })
        XCTAssertTrue(store.active.isEmpty)
    }

    func testExpiryRevocationAndClearing() throws {
        nonisolated(unsafe) var now: TimeInterval = 1000
        var store = SessionPolicyStore(now: { now })
        let chain = workerChain(100)
        let anchor = try XCTUnwrap(SessionAnchor.select(from: chain))
        let allowed = { self.allows(store, chain, "/v", .read) }

        add(anchor, to: &store, "/v")
        now += SessionPolicyStore.lifetime - 1
        XCTAssertTrue(allowed())
        now += 1
        XCTAssertFalse(allowed())
        XCTAssertTrue(store.active.isEmpty)

        add(anchor, to: &store, "/v")
        XCTAssertFalse(store.revoke(id: "nope"))
        XCTAssertTrue(store.revoke(id: store.active[0].id))
        XCTAssertFalse(allowed())

        add(anchor, to: &store, "/v")
        store.removeAll()
        XCTAssertFalse(allowed())
    }

    /// Approving one key must neither lengthen nor shorten what was approved for another.
    func testEveryKeyKeepsItsOwnExpiry() {
        for (first, second) in [(GrantDuration.halfHour, GrantDuration.eightHours), (.eightHours, .halfHour)] {
            nonisolated(unsafe) var now: TimeInterval = 0
            var store = SessionPolicyStore(now: { now })
            let chain = workerChain(100)
            let target = GrantTarget.session(chain[2].identity)
            store.add(target, label: "", keyName: "default", vaultPath: "/v", operation: .read, keys: ["A"], lifetime: first.seconds)
            store.add(target, label: "", keyName: "default", vaultPath: "/v", operation: .read, keys: ["B"], lifetime: second.seconds)
            XCTAssertTrue(allows(store, chain, "/v", keys: ["A", "B"]))
            XCTAssertEqual(store.active.map(\.hasMixedExpiries), [true])
            XCTAssertEqual(store.active.map(\.expiresAt), [GrantDuration.eightHours.seconds])

            now = 31 * 60
            let (gone, left) = first == .halfHour ? ("A", "B") : ("B", "A")
            XCTAssertFalse(allows(store, chain, "/v", keys: [gone]))
            XCTAssertFalse(allows(store, chain, "/v", keys: ["A", "B"]))
            XCTAssertTrue(allows(store, chain, "/v", keys: [left]))
            XCTAssertEqual(store.active.map(\.allowedKeys), [[left]])
            XCTAssertEqual(store.active.map(\.hasMixedExpiries), [false])

            now = GrantDuration.eightHours.seconds
            XCTAssertTrue(store.active.isEmpty)
        }
    }

    func testApprovingAKeyAgainNeverShortensIt() {
        nonisolated(unsafe) var now: TimeInterval = 0
        var store = SessionPolicyStore(now: { now })
        let target = GrantTarget.session(workerChain(100)[2].identity)
        for (lifetime, expected) in [(7200.0, 7200.0), (1800, 7200), (7200, 7220), (604800, 604830), (1800, 604830)] {
            store.add(target, label: "", keyName: "default", vaultPath: "/v", operation: .read, keys: ["K"], lifetime: lifetime)
            XCTAssertEqual(store.active.map(\.expiresAt), [expected])
            now += 10
        }
    }

    func testKeysAreGrantedOneByOneAndMerged() {
        nonisolated(unsafe) var now: TimeInterval = 0
        var store = SessionPolicyStore(now: { now })
        let chain = workerChain(100)
        add(chain[2], to: &store, "/v", keys: ["K1"])
        XCTAssertTrue(allows(store, chain, "/v", keys: ["K1"]))
        XCTAssertFalse(allows(store, chain, "/v", keys: ["K2"]))
        XCTAssertFalse(allows(store, chain, "/v", keys: ["K1", "K2"]))
        now = 100
        add(chain[2], to: &store, "/v", keys: ["K2"])
        XCTAssertEqual(store.active.count, 1)
        XCTAssertEqual(store.active[0].allowedKeys, ["K1", "K2"])
        XCTAssertEqual(store.active[0].keyExpiries, ["K1": SessionPolicyStore.lifetime, "K2": 100 + SessionPolicyStore.lifetime])

        // Grants of different scopes add up.
        store.add(.host(chain[3].identity), label: "", keyName: "default", vaultPath: "/v", operation: .read, keys: ["K3"])
        XCTAssertTrue(allows(store, chain, "/v", keys: ["K1", "K2", "K3"]))
        XCTAssertFalse(allows(store, workerChain(200), "/v", keys: ["K1", "K3"]))

        // Keys of an expired grant are not revived by a new approval.
        now = 100 + SessionPolicyStore.lifetime
        add(chain[2], to: &store, "/v", keys: ["K4"])
        XCTAssertEqual(store.active.map(\.allowedKeys), [["K4"]])
    }

    private func chain(host: ProcessNode, cwd: String?, session: pid_t = 100) -> [ProcessNode] {
        [
            processNode(session + 1, session, "/Applications/KeyOtter.app/Contents/Helpers/keyotter", cwd: cwd),
            processNode(session, host.identity.pid, "/opt/bin/claude", ["claude"]), host
        ]
    }

    func testProjectScopeIsBoundToHostAndDirectory() throws {
        let orca = processNode(50, 1, "/Applications/Orca.app/Contents/MacOS/Orca")
        let other = processNode(60, 1, "/Applications/iTerm.app/Contents/MacOS/iTerm2")
        let project = "/Users/demo/web"
        let target = try XCTUnwrap(CallerContext(chain: chain(host: orca, cwd: project), home: "/Users/demo").target(for: .project))
        XCTAssertEqual(target, .project(owner: orca.identity, directory: project))
        var store = SessionPolicyStore()
        store.add(target, label: "", keyName: "default", vaultPath: "/v", operation: .read, keys: ["K"])
        XCTAssertTrue(allows(store, chain(host: orca, cwd: project, session: 200), "/v"))
        XCTAssertTrue(allows(store, chain(host: orca, cwd: project + "/src", session: 200), "/v"))
        for cwd in ["/Users/demo/web2", "/Users/demo", "/", nil] {
            XCTAssertFalse(allows(store, chain(host: orca, cwd: cwd), "/v"), cwd ?? "nil")
        }
        XCTAssertFalse(allows(store, chain(host: other, cwd: project), "/v"))

        // Without a host the session itself is the boundary.
        let detached = [
            processNode(101, 100, "/x/keyotter", cwd: project), processNode(100, 99, "/opt/bin/claude"),
            processNode(99, 98, "/bin/zsh", ["-zsh"])
        ]
        XCTAssertEqual(
            CallerContext(chain: detached, home: "/Users/demo").target(for: .project),
            .project(owner: detached[1].identity, directory: project)
        )
        XCTAssertNil(CallerContext(chain: detached, home: "/Users/demo").target(for: .host))
    }

    func testSharedDirectoriesAreNotProjects() {
        let project = { CallerContext.projectDirectory($0, home: "/Users/demo") }
        for shared in [
            nil, "", "/", "/Users", "/Users/demo", "/tmp", "/private/tmp", "/var", "/private/var", "/private/var/tmp",
            "/private/var/folders", "/opt/homebrew", "relative/a/b/c",
            "/private/var/folders/ab", "/private/var/folders/ab/cdef", "/private/var/folders/ab/cdef/T",
            "/private/var/folders/ab/cdef/C", "/var/folders/ab/cdef/T", "/Users/demo/Desktop", "/Users/demo/Library",
            "/Users/demo/Documents", "/Users/demo/Downloads", "/Users/demo/Downloads/unpacked/x", "/Users/demo/Public/x",
            "/Users/demo/Library/Caches", "/Users/demo/Library/Caches/x/y"
        ] { XCTAssertNil(project(shared), shared ?? "nil") }
        for specific in [
            "/Users/demo/web", "/private/tmp/web", "/private/tmp/ko-abc/web", "/Volumes/Work/web", "/Users/demo/Documents/web",
            "/Users/demo/Desktop/web", "/Users/demo/Downloads2", "/private/var/folders/ab/cdef/T/web"
        ] { XCTAssertEqual(project(specific), specific) }
        XCTAssertNil(CallerContext.projectDirectory("/Network/Users/all", home: "/Network/Users/all/demo"))
    }

    func testHostIsTheWholeApplication() {
        let client = processNode(12, 11, "/Applications/KeyOtter.app/Contents/Helpers/keyotter")
        let agent = processNode(11, 10, "/opt/bin/claude")
        let launchd = processNode(1, 0, "/sbin/launchd")
        let host = { (nodes: [ProcessNode]) in
            SessionAnchor.host(of: [client] + nodes).map { "\($0.identity.pid) \(SessionAnchor.hostName(of: $0))" }
        }
        // Each session has its own helper; the application around them is what they share.
        let helper = processNode(10, 9, "/Applications/Orca.app/Contents/MacOS/orca-provider-exec")
        let agents = processNode(9, 1, "/Users/demo/Library/orca/Orca Agents.app/Contents/MacOS/Orca Agents")
        XCTAssertEqual(host([agent, helper, agents, launchd]), "9 Orca")
        let code = "/Applications/Visual Studio Code.app/Contents/"
        XCTAssertEqual(host([
            agent, processNode(10, 9, code + "Frameworks/Code Helper.app/Contents/MacOS/Code Helper"),
            processNode(9, 1, code + "MacOS/Electron"), launchd
        ]), "9 Visual Studio Code")
        // A different application further out is not part of it.
        XCTAssertEqual(host([agent, processNode(10, 9, "/Applications/Cursor.app/Contents/MacOS/Cursor"), agents, launchd]), "10 Cursor")
        XCTAssertEqual(host([agent, processNode(10, 1, "/Applications/iTerm.app/Contents/MacOS/iTerm2"), launchd]), "10 iTerm2")
        XCTAssertEqual(host([agent, processNode(10, 1, "/x/iTermServer-3.5.1"), launchd]), "10 iTerm2")
        XCTAssertEqual(host([agent, processNode(10, 1, "/opt/bin/tmux"), launchd]), "10 tmux")
        XCTAssertNil(host([launchd]))
        XCTAssertNil(host([agent]))
    }

    func testAnchorSelectionNeverCrossesAHost() {
        let client = processNode(12, 11, "/Applications/KeyOtter.app/Contents/Helpers/keyotter")
        let select = { (chain: [ProcessNode]) in SessionAnchor.select(from: chain)?.identity.pid }

        // Interactive shell in a terminal.
        XCTAssertEqual(select([client, processNode(11, 10, "/bin/zsh", ["-zsh"]), processNode(10, 1, "/Applications/iTerm.app/Contents/MacOS/iTerm2")]), 11)
        // Only wrappers: bind directly beneath the host.
        XCTAssertEqual(select([client, processNode(11, 10, "/usr/bin/env"), processNode(10, 9, "/bin/sh", ["sh", "-c", "x"]), processNode(9, 5, "/opt/bin/tmux")]), 10)
        // Direct child of a host, or no readable parent: one-time only.
        XCTAssertNil(select([client, processNode(11, 1, "/opt/bin/tmux")]))
        XCTAssertNil(select([client]))
        // Unknown daemon started by launchd counts as a host.
        XCTAssertEqual(select([client, processNode(11, 10, "/bin/zsh", ["zsh", "-c", "x"]), processNode(10, 1, "/opt/bin/some-daemon")]), 11)
        // Binaries embedded in an app bundle count as hosts; framework interpreters do not.
        let embedded = processNode(10, 9, "/Applications/A.app/Contents/Resources/server")
        XCTAssertEqual(select([client, processNode(11, 10, "/bin/zsh", ["zsh", "-c", "x"]), embedded, processNode(9, 1, "/x")]), 11)
        let python = processNode(11, 10, "/opt/Python3.framework/Versions/3/Resources/Python.app/Contents/MacOS/Python")
        XCTAssertEqual(select([client, python, processNode(10, 1, "/opt/bin/tmux")]), 11)
    }

    func testGrantBelowATerminalDoesNotReachAHostLaunchedFromIt() {
        // The user approves in a terminal shell, then starts an orchestrator from that same shell.
        let shell = processNode(20, 10, "/bin/zsh", ["-zsh"])
        var store = SessionPolicyStore()
        add(shell, to: &store, "/v")
        let throughHost = [
            processNode(40, 39, "/Applications/KeyOtter.app/Contents/Helpers/keyotter"), processNode(39, 30, "/usr/local/bin/agent"),
            processNode(30, 20, "/Applications/Orca.app/Contents/MacOS/Orca"), shell
        ]
        XCTAssertFalse(allows(store, throughHost, "/v", .read))
        XCTAssertTrue(allows(store, [processNode(41, 20, "/Applications/KeyOtter.app/Contents/Helpers/keyotter"), shell], "/v", .read))
    }

    func testAnchorIsTheSessionLayerNotAShortLivedTool() {
        let client = processNode(12, 11, "/Applications/KeyOtter.app/Contents/Helpers/keyotter")
        let inline = ["zsh", "-c", "x"]
        let orca = processNode(5, 1, "/Applications/Orca.app/Contents/MacOS/Orca")
        let terminal = processNode(5, 1, "/Applications/iTerm.app/Contents/MacOS/iTerm2")
        let select = { (chain: [ProcessNode]) in SessionAnchor.select(from: chain)?.identity.pid }

        for tool in ["/opt/bin/npm", "/usr/bin/make", "/opt/bin/python3"] {
            // worker → zsh -c → tool → keyotter
            XCTAssertEqual(select([client, processNode(11, 10, tool), processNode(10, 9, "/bin/zsh", inline), processNode(9, 5, "/opt/bin/worker"), orca]), 9)
            // iTerm2 → login → -zsh → tool → keyotter
            let login = processNode(8, 5, "/usr/bin/login", ["login", "-fp", "user"])
            XCTAssertEqual(select([client, processNode(11, 9, tool), processNode(9, 8, "/bin/zsh", ["-zsh"]), login, terminal]), 9)
        }

        // An agent started in a terminal keeps the grant to itself, however it was installed.
        let agents: [(String, [String])] = [
            ("/opt/bin/codex", ["codex"]), ("/opt/share/claude/versions/2.1.0", ["/opt/bin/claude", "--resume"]),
            ("/opt/bin/node", ["node", "/opt/bin/gemini"]), ("/opt/bin/node", ["node", "/opt/lib/codex/bin/codex.js"])
        ]
        for (path, argv) in agents {
            let agent = processNode(9, 8, path, argv)
            let chain = [client, processNode(11, 10, "/usr/bin/make"), processNode(10, 9, "/bin/zsh", inline), agent, processNode(8, 5, "/bin/zsh", ["-zsh"]), terminal]
            XCTAssertEqual(select(chain), 9, path)
        }
        let interpreted: [(String, [String], Bool)] = [
            ("node", ["--max-old-space-size=4096", "/opt/lib/codex.js"], true), ("node", ["--no-warnings", "/opt/bin/gemini"], true),
            ("node", ["/opt/lib/codex.mjs"], true), ("node", ["-r", "/x/hook.js", "--import", "y", "/opt/lib/codex.cjs"], true),
            ("python3", ["-m", "aider"], true), ("python3", ["-u", "/opt/bin/aider"], true),
            ("python3.12", ["-X", "dev", "-W", "ignore", "-m", "aider", "--yes"], true), ("python3", ["--", "/opt/bin/aider"], true),
            ("node", ["-r", "/x/codex.js", "/x/server.js"], false), ("node", ["-e", "codex"], false),
            ("node", ["/x/server.js", "codex"], false), ("python3", ["-c", "aider"], false), ("python3", ["-m"], false)
        ]
        for (name, arguments, expected) in interpreted {
            XCTAssertEqual(SessionAnchor.isAgent(processNode(9, 8, "/opt/bin/" + name, [name] + arguments)), expected, "\(name) \(arguments)")
        }
        // The client is never the anchor, whatever it calls itself.
        let disguised = processNode(12, 8, "/Applications/KeyOtter.app/Contents/Helpers/keyotter", ["claude"])
        XCTAssertEqual(select([disguised, processNode(8, 5, "/bin/zsh", ["-zsh"]), terminal]), 8)
        XCTAssertNil(select([disguised, terminal]))
        // Mentioning an agent in some other argument proves nothing.
        XCTAssertFalse(SessionAnchor.isAgent(processNode(9, 8, "/bin/cat", ["cat", "claude"])))
    }

    func testInlineShellDetection() {
        let isWrapper = { (argv: [String]) in SessionAnchor.isWrapper(processNode(5, 4, "/bin/bash", argv)) }
        XCTAssertFalse(isWrapper(["bash", "--", "-c"]))
        XCTAssertFalse(isWrapper(["bash", "-", "-c"]))
        XCTAssertTrue(isWrapper(["bash", "--rcfile", "/tmp/rc", "-c", "x"]))
        XCTAssertTrue(isWrapper(["bash", "-rcfile", "/tmp/rc", "-c", "x"]))
        XCTAssertFalse(isWrapper(["bash", "-rcfile", "/tmp/rc"]))
        XCTAssertFalse(isWrapper(["bash", "--init-file", "/tmp/c"]))
        let fish = { (argv: [String]) in SessionAnchor.isWrapper(processNode(5, 4, "/opt/bin/fish", argv)) }
        XCTAssertTrue(fish(["fish", "-c", "x"]))
        XCTAssertTrue(fish(["fish", "--command=x"]))
        XCTAssertTrue(fish(["fish", "--command", "x"]))
        XCTAssertFalse(fish(["-fish"]))
        XCTAssertTrue(isWrapper(["bash", "-c", "x"]))
        XCTAssertTrue(isWrapper(["bash", "-o", "pipefail", "-ec", "x"]))
        XCTAssertTrue(isWrapper(["bash", "--norc", "-c", "x"]))
        XCTAssertFalse(isWrapper(["bash", "script.sh", "-c"]))
        XCTAssertFalse(isWrapper(["-bash"]))
    }
}
