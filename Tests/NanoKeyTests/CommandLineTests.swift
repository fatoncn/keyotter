import XCTest
@testable import NanoKeyCore

final class CommandLineTests: TemporaryDirectoryTestCase {
    private let fakeKey = "AGE-SECRET-KEY-1NOTAREALKEY"

    func testInitRefusesToPrintRecoveryCodeWithoutATerminal() throws {
        let output = try cli("init", "--vault-dir", directory)
        XCTAssertEqual(output.status, 1)
        XCTAssertFalse((output.stdout + output.stderr).contains("AGE-SECRET-KEY"))
        XCTAssertFalse(FileManager.default.fileExists(atPath: directory + "/keystore.json"))
    }

    /// Creating a user-presence key does not prompt; only using it would.
    func testInitShowsRecoveryCodeOnATerminal() throws {
        let output = try start("/usr/bin/script", ["-q", "/dev/null", Self.cliPath, "init", "--vault-dir", directory])()
        XCTAssertEqual(output.stdout.components(separatedBy: "AGE-SECRET-KEY-1").count, 2)
        XCTAssertNotNil(try KeyStore(directory: directory).load())
    }

    func testImportReadsStandardInputOnly() throws {
        let rejected = try cli("import", "--vault-dir", directory, fakeKey)
        XCTAssertEqual(rejected.status, 2)
        XCTAssertFalse((rejected.stdout + rejected.stderr).contains(fakeKey))

        let key = try SopsAdapter().generateMasterKey()
        let imported = try cli("import", "--vault-dir", directory, input: key.text + "\n")
        XCTAssertEqual(imported.status, 0, imported.stderr)
        XCTAssertFalse((imported.stdout + imported.stderr).contains("AGE-SECRET-KEY"))
        XCTAssertEqual(try KeyStore(directory: directory).load()?.recipient, try SopsAdapter().recipient(for: key))
    }

    func testSetRejectsValueInArguments() throws {
        let output = try cli("set", "--file", directory + "/a.env", "KEY", "hunter2")
        XCTAssertEqual(output.status, 2)
        XCTAssertFalse((output.stdout + output.stderr).contains("hunter2"))
        XCTAssertFalse(FileManager.default.fileExists(atPath: directory + "/a.env"))
    }

    func testMissingAgentIsExplained() throws {
        let output = try cli("status")
        XCTAssertEqual(output.status, 1)
        XCTAssertTrue(output.stderr.contains("NanoKey.app 没有运行"))
    }
}
