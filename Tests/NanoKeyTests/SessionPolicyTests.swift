import XCTest
@testable import NanoKeyCore

final class SessionPolicyTests: XCTestCase {
    private func node(_ pid: pid_t, _ ppid: pid_t, _ path: String, _ argv: [String] = [], start: UInt64? = nil) -> ProcessNode {
        ProcessNode(
            identity: .init(pid: pid, startSec: start ?? UInt64(pid), startUsec: 0), ppid: ppid, path: path, argv: argv
        )
    }

    /// launchd → Orca → worker → zsh -c → nanokey, nearest first.
    private func workerChain(_ worker: pid_t, start: UInt64? = nil) -> [ProcessNode] {
        [
            node(worker + 2, worker + 1, "/Applications/NanoKey.app/Contents/Helpers/nanokey", ["nanokey", "run"]),
            node(worker + 1, worker, "/bin/zsh", ["/bin/zsh", "-lc", "nanokey run"]),
            node(worker, 50, "/usr/local/bin/agent", ["agent"], start: start),
            node(50, 1, "/Applications/Orca.app/Contents/MacOS/Orca"),
            node(1, 0, "/sbin/launchd")
        ]
    }

    func testGrantForOneWorkerNeverCoversAnother() throws {
        let (a, b) = (workerChain(100), workerChain(200))
        let anchor = try XCTUnwrap(SessionAnchor.select(from: a))
        XCTAssertEqual(anchor.identity.pid, 100)

        var store = SessionPolicyStore()
        store.add(anchor: anchor, vaultPath: "/v.yaml", operation: .read)
        XCTAssertTrue(store.allows(a, vaultPath: "/v.yaml", operation: .read))
        XCTAssertFalse(store.allows(b, vaultPath: "/v.yaml", operation: .read))
        XCTAssertFalse(store.allows(a, vaultPath: "/other.yaml", operation: .read))
        XCTAssertFalse(store.allows(a, vaultPath: "/v.yaml", operation: .write))
    }

    func testReusedPIDDoesNotMatch() throws {
        var store = SessionPolicyStore()
        store.add(anchor: try XCTUnwrap(SessionAnchor.select(from: workerChain(100))), vaultPath: "/v", operation: .read)
        XCTAssertFalse(store.allows(workerChain(100, start: 101), vaultPath: "/v", operation: .read))
    }

    func testExpiryRevocationAndClearing() throws {
        nonisolated(unsafe) var now: TimeInterval = 1000
        var store = SessionPolicyStore(now: { now })
        let chain = workerChain(100)
        let anchor = try XCTUnwrap(SessionAnchor.select(from: chain))
        let allowed = { store.allows(chain, vaultPath: "/v", operation: .read) }

        store.add(anchor: anchor, vaultPath: "/v", operation: .read)
        now += SessionPolicyStore.lifetime - 1
        XCTAssertTrue(allowed())
        now += 1
        XCTAssertFalse(allowed())
        XCTAssertTrue(store.active.isEmpty)

        store.add(anchor: anchor, vaultPath: "/v", operation: .read)
        XCTAssertFalse(store.revoke(id: "nope"))
        XCTAssertTrue(store.revoke(id: store.active[0].id))
        XCTAssertFalse(allowed())

        store.add(anchor: anchor, vaultPath: "/v", operation: .read)
        store.removeAll()
        XCTAssertFalse(allowed())
    }

    func testAnchorSelectionNeverCrossesAHost() {
        let client = node(12, 11, "/Applications/NanoKey.app/Contents/Helpers/nanokey")
        let select = { (chain: [ProcessNode]) in SessionAnchor.select(from: chain)?.identity.pid }

        // Interactive shell in a terminal.
        XCTAssertEqual(select([client, node(11, 10, "/bin/zsh", ["-zsh"]), node(10, 1, "/Applications/iTerm.app/Contents/MacOS/iTerm2")]), 11)
        // Only wrappers: bind directly beneath the host.
        XCTAssertEqual(select([client, node(11, 10, "/usr/bin/env"), node(10, 9, "/bin/sh", ["sh", "-c", "x"]), node(9, 5, "/opt/bin/tmux")]), 10)
        // Direct child of a host, or no readable parent: one-time only.
        XCTAssertNil(select([client, node(11, 1, "/opt/bin/tmux")]))
        XCTAssertNil(select([client]))
        // Unknown daemon started by launchd counts as a host.
        XCTAssertEqual(select([client, node(11, 10, "/bin/zsh", ["zsh", "-c", "x"]), node(10, 1, "/opt/bin/some-daemon")]), 11)
        // Binaries embedded in an app bundle count as hosts; framework interpreters do not.
        let embedded = node(10, 9, "/Applications/A.app/Contents/Resources/server")
        XCTAssertEqual(select([client, node(11, 10, "/bin/zsh", ["zsh", "-c", "x"]), embedded, node(9, 1, "/x")]), 11)
        let python = node(11, 10, "/opt/Python3.framework/Versions/3/Resources/Python.app/Contents/MacOS/Python")
        XCTAssertEqual(select([client, python, node(10, 1, "/opt/bin/tmux")]), 11)
    }

    func testGrantBelowATerminalDoesNotReachAHostLaunchedFromIt() {
        // The user approves in a terminal shell, then starts an orchestrator from that same shell.
        let shell = node(20, 10, "/bin/zsh", ["-zsh"])
        var store = SessionPolicyStore()
        store.add(anchor: shell, vaultPath: "/v", operation: .read)
        let throughHost = [
            node(40, 39, "/Applications/NanoKey.app/Contents/Helpers/nanokey"), node(39, 30, "/usr/local/bin/agent"),
            node(30, 20, "/Applications/Orca.app/Contents/MacOS/Orca"), shell
        ]
        XCTAssertFalse(store.allows(throughHost, vaultPath: "/v", operation: .read))
        XCTAssertTrue(store.allows([node(41, 20, "/Applications/NanoKey.app/Contents/Helpers/nanokey"), shell], vaultPath: "/v", operation: .read))
    }

    func testInlineShellDetection() {
        let isWrapper = { (argv: [String]) in SessionAnchor.isWrapper(self.node(5, 4, "/bin/bash", argv)) }
        XCTAssertTrue(isWrapper(["bash", "-c", "x"]))
        XCTAssertTrue(isWrapper(["bash", "-o", "pipefail", "-ec", "x"]))
        XCTAssertTrue(isWrapper(["bash", "--norc", "-c", "x"]))
        XCTAssertFalse(isWrapper(["bash", "script.sh", "-c"]))
        XCTAssertFalse(isWrapper(["-bash"]))
    }
}
