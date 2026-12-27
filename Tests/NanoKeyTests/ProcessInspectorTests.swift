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
        data.append(Data("/bin/x\0\0\0\0x\0\0two words\0SECRET=1\0".utf8))
        let parsed = data.withUnsafeBytes { ProcessInspector.parseArguments($0) }
        XCTAssertEqual(parsed, ["x", "", "two words"])
        XCTAssertEqual(Data([9, 0, 0, 0]).withUnsafeBytes { ProcessInspector.parseArguments($0) }, [])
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
        XCTAssertEqual(DisplayText.command(["a b", "x\ny", "\u{202E}z", ""]), "'a b' x\\u{a}y \\u{202e}z ''")
    }
}
