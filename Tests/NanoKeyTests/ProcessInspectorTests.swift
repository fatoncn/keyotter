import XCTest
@testable import NanoKeyCore

final class ProcessInspectorTests: TemporaryDirectoryTestCase {
    func testPeerFactsComeFromTheKernel() throws {
        let path = directory + "/t.sock"
        let listener = try UnixSocket.listen(path)
        defer { close(listener) }
        // `nc` keeps the connection open until its stdin closes.
        let client = Process()
        client.executableURL = URL(fileURLWithPath: "/usr/bin/nc")
        client.arguments = ["-U", path]
        client.currentDirectoryURL = URL(fileURLWithPath: directory)
        client.environment = ["NK_ENV_MARKER": "must-not-appear"]
        client.standardInput = Pipe()
        try client.run()
        let fd = accept(listener, nil, nil)
        defer { close(fd) }

        let peer = try Peer(socket: fd)
        XCTAssertEqual(peer.pid, client.processIdentifier)
        XCTAssertNotEqual(peer.pidVersion, 0)
        XCTAssertEqual(peer.euid, geteuid())
        XCTAssertTrue(peer.isCurrent)
        XCTAssertEqual(peer.signingIdentifier, "com.apple.nc")

        let chain = ProcessInspector.chain(from: peer.pid)
        XCTAssertEqual(chain[0].path, "/usr/bin/nc")
        XCTAssertEqual(chain[0].argv, ["/usr/bin/nc", "-U", path])
        XCTAssertEqual(chain[0].cwd, directory)
        XCTAssertEqual(chain[1].identity.pid, getpid())
        XCTAssertEqual(chain.last?.identity.pid, 1)
        XCTAssertEqual(chain.last?.path, "/sbin/launchd")

        XCTAssertTrue(try CodeIdentity(binary: "/usr/bin/nc").matches(peer))
        XCTAssertFalse(try CodeIdentity(binary: Self.cliPath).matches(peer))

        client.terminate()
        client.waitUntilExit()
        XCTAssertFalse(peer.isCurrent, "a token must not outlive its process")
    }

    func testArgumentParserStopsAtArgc() {
        var data = withUnsafeBytes(of: Int32(3)) { Data($0) }
        data.append(Data("/bin/x\0\0x\0\0two words\0SECRET=1\0".utf8))
        let parsed = data.withUnsafeBytes { ProcessInspector.parseArguments($0) }
        XCTAssertEqual(parsed, ["x", "", "two words"])
        XCTAssertEqual(Data([255, 255, 255, 255, 47, 0, 65, 0]).withUnsafeBytes { ProcessInspector.parseArguments($0) }, [])
        XCTAssertEqual(Data([9, 0, 0, 0]).withUnsafeBytes { ProcessInspector.parseArguments($0) }, [])
    }

    /// Covers every alignment of the executable path against real kernel output.
    func testEmptyFirstArgumentNeverExposesTheEnvironment() throws {
        for length in 1...9 {
            let path = directory + "/" + String(repeating: "s", count: length)
            XCTAssertEqual(symlink("/bin/sleep", path), 0)
            for first in ["", "--", "name"] {
                let pid = try spawn(path, [first, "5"], environment: ["LEAKED=topsecret"])
                defer {
                    kill(pid, SIGKILL)
                    waitpid(pid, nil, 0)
                }
                XCTAssertEqual(ProcessInspector.node(pid)?.argv, [first, "5"], "path length \(path.utf8.count)")
            }
        }
    }

    func testLabelHasNoDigitGrouping() {
        let node = ProcessNode(identity: .init(pid: 56181, startSec: 1, startUsec: 0), ppid: 2, path: "/bin/zsh")
        XCTAssertEqual(node.label, "zsh (56181)")
    }

    func testUnreachableSocketReportsTheRealError() throws {
        let path = directory + "/t.sock"
        close(try UnixSocket.listen(path))
        XCTAssertEqual(chmod(path, 0), 0)
        XCTAssertThrowsError(try UnixSocket.listen(path)) {
            XCTAssertTrue($0.localizedDescription.contains("Permission denied"), $0.localizedDescription)
        }
    }

    func testStaleSocketIsReplacedButLiveOneIsNot() throws {
        let path = directory + "/t.sock"
        let first = try UnixSocket.listen(path)
        XCTAssertThrowsError(try UnixSocket.listen(path))
        close(first)
        let second = try UnixSocket.listen(path)
        close(second)
        try Data().write(to: URL(fileURLWithPath: directory + "/file"))
        XCTAssertThrowsError(try UnixSocket.listen(directory + "/file"))
    }

    func testOversizedFrameIsRejected() throws {
        var fds: [Int32] = [0, 0]
        XCTAssertEqual(socketpair(AF_UNIX, SOCK_STREAM, 0, &fds), 0)
        defer { fds.forEach { close($0) } }
        XCTAssertEqual(write(fds[0], [0x7F, 0xFF, 0xFF, 0xFF], 4), 4)
        XCTAssertThrowsError(try Frame.receive(from: fds[1]))
    }

    func testDisplayTextExposesHiddenCharacters() {
        XCTAssertEqual(DisplayText.command(["a b", "x\ny", "\u{202E}z", ""]), "'a b' 'x ⏎ y' \\u{202e}z ''")
        XCTAssertEqual(DisplayText.command(["sh", "-c", "a\r\n\tb"]), "sh -c 'a ⏎  b'")
        XCTAssertEqual(DisplayText.plain("a\nb"), "a\\u{a}b", "names and paths stay strictly escaped")
    }

    func testLongCommandsKeepBothEnds() {
        XCTAssertEqual(DisplayText.shortened(String(repeating: "a", count: 800)).count, 800)
        let long = String(repeating: "a", count: 500) + String(repeating: "b", count: 1000) + String(repeating: "c", count: 200)
        let expected = String(repeating: "a", count: 500) + " …[已省略 1000 字符]… " + String(repeating: "c", count: 200)
        XCTAssertEqual(DisplayText.shortened(long), expected)
    }

    func testExecutableResolution() throws {
        let (first, second) = (directory + "/one", directory + "/two")
        for path in [first, second] {
            try FileManager.default.createDirectory(atPath: path, withIntermediateDirectories: false)
        }
        // Not executable, and a directory: both must be skipped in favour of the real tool.
        try "x".write(toFile: first + "/tool", atomically: true, encoding: .utf8)
        XCTAssertEqual(symlink("/bin/sleep", second + "/tool"), 0)
        let search = "\(directory):\(first):\(second)"
        let linked = ResolvedExecutable(launchPath: second + "/tool", realTarget: "/bin/sleep")
        XCTAssertEqual(ExecutableResolver.resolve("tool", searchPath: search), linked)
        XCTAssertEqual(symlink(second, directory + "/alias"), 0)
        XCTAssertEqual(ExecutableResolver.resolve(directory + "/alias/../two/tool", searchPath: ""), linked)
        XCTAssertEqual(ExecutableResolver.resolve(directory + "/alias/tool", searchPath: ""), linked, "canonical directory")
        let plain = ResolvedExecutable(launchPath: "/bin/sleep", realTarget: "/bin/sleep")
        XCTAssertEqual(ExecutableResolver.resolve("sleep", searchPath: "/bin"), plain)
        XCTAssertNil(ExecutableResolver.resolve("sleep", searchPath: ""), "an empty PATH searches nothing")

        XCTAssertTrue(linked.isCurrent)
        XCTAssertFalse(ResolvedExecutable(launchPath: directory + "/alias/tool", realTarget: "/bin/sleep").isCurrent)
        XCTAssertEqual(unlink(second + "/tool"), 0)
        XCTAssertFalse(linked.isCurrent)
        XCTAssertEqual(symlink("/bin/ls", second + "/tool"), 0)
        XCTAssertFalse(linked.isCurrent)

        for missing in ["one", "nothing", "", ".", "..", "/", "/bin/", "/bin/..", "/nonexistent/x", first, first + "/tool"] {
            XCTAssertNil(ExecutableResolver.resolve(missing, searchPath: search), missing)
        }
    }

    func testDangerousVariableNames() {
        for name in [
            "DYLD_INSERT_LIBRARIES", "LD_PRELOAD", "BASH_ENV", "ENV", "PYTHONPATH", "NODE_OPTIONS", "BASH_FUNC_ls%%",
            "GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_12", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM", "GIT_SSH",
            "PYTHONUSERBASE", "NODE_PATH", "PERL5DB", "FPATH"
        ] {
            XCTAssertTrue(SanitizedEnvironment.isDangerous(name), name)
        }
        for name in ["PATH", "HOME", "ENVIRONMENT", "NODE_ENV", "MY_LD_X", "LANG", "GIT_AUTHOR_NAME"] {
            XCTAssertFalse(SanitizedEnvironment.isDangerous(name), name)
        }
    }
}
