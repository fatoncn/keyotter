import XCTest
@testable import NanoKeyCore

final class CommandLineTests: TemporaryDirectoryTestCase {
    private let fakeKey = "AGE-SECRET-KEY-1NOTAREALKEY"

    /// An agent learns how to call the tool from this text alone, so each rule has to be in it.
    func testHelpTeachesAgentsHowToCall() throws {
        let help = try cli("--help")
        XCTAssertEqual(help.status, 0)
        XCTAssertEqual(help.stderr, "")
        let rules = [
            "AI agent 调用规范", "不解密、不弹窗", "nanokey status", "nanokey keys --file", "--only API_TOKEN,DB_URL -- ",
            "同名键以后面的为准", "--pristine：不继承任何变量", "严禁用 env、printenv、echo \"$KEY\"", "最长 120 秒", "至少留 130 秒",
            "2 小时授权时不弹窗", "退出码 1 且 stderr 以「nanokey: 」开头", "立即停下", "严禁自动重试",
            "printf '%s' \"$VAL\" | nanokey set --file", "2 参数错误", "126 无法执行", "127 找不到命令", "透传目标命令自己的退出码",
        ]
        for rule in rules { XCTAssertTrue(help.stdout.contains(rule), rule) }
        for alias in ["-h", "help"] { XCTAssertEqual(try cli(alias).stdout, help.stdout, alias) }

        let mistake = try cli("run")
        XCTAssertEqual(mistake.status, 2)
        XCTAssertTrue(mistake.stderr.hasPrefix("nanokey: "))
        XCTAssertTrue(mistake.stderr.hasSuffix(help.stdout))
    }

    func testInitRefusesToPrintRecoveryCodeWithoutATerminal() throws {
        let output = try cli("init")
        XCTAssertEqual(output.status, 1)
        XCTAssertFalse((output.stdout + output.stderr).contains("AGE-SECRET-KEY"))
        XCTAssertFalse(FileManager.default.fileExists(atPath: directory + "/keystore.json"))
    }

    /// Creating a user-presence key does not prompt; only using it would.
    func testInitShowsRecoveryCodeOnATerminal() throws {
        let output = try start("/usr/bin/script", ["-q", "/dev/null", Self.cliPath, "init"])()
        XCTAssertEqual(output.stdout.components(separatedBy: "AGE-SECRET-KEY-1").count, 2)
        XCTAssertNotNil(try KeyStore(directory: directory).load())
    }

    func testImportReadsStandardInputOnly() throws {
        let rejected = try cli("import", fakeKey)
        XCTAssertEqual(rejected.status, 2)
        XCTAssertFalse((rejected.stdout + rejected.stderr).contains(fakeKey))

        let key = try SopsAdapter().generateMasterKey()
        let imported = try cli("import", input: key.text + "\n")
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

    func testKeystoreLocationCannotBeChosen() throws {
        for command in ["init", "import"] {
            XCTAssertEqual(try cli(command, "--vault-dir", directory).status, 2, command)
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: directory + "/keystore.json"))
    }

    /// The whole first run, with the vault directory different from both the data directory and the cwd.
    func testInitStatusSetAndDefaultVaultDirectory() throws {
        _ = try start("/usr/bin/script", ["-q", "/dev/null", Self.cliPath, "init"])()
        let service = AgentService(
            store: KeyStore(directory: directory), sealer: InMemoryKeySealer(), sops: SopsAdapter(), trust: { _ in true }
        )
        try service.start()
        defer { service.stop() }
        XCTAssertTrue(try cli("status").stdout.contains("已锁定"))
        XCTAssertFalse(try cli("status").stdout.contains("默认保险库目录"))

        let (vaults, other) = (directory + "/vaults", directory + "/other")
        for path in [vaults, other] { try FileManager.default.createDirectory(atPath: path, withIntermediateDirectories: false) }
        XCTAssertEqual(symlink(vaults, directory + "/alias"), 0)
        let configured = try cli("config", "--vault-dir", "../alias", in: other)
        XCTAssertEqual(configured.stdout, "默认保险库目录：\(vaults)\n", configured.stderr)
        XCTAssertTrue(try cli("status").stdout.contains("默认保险库目录：\(vaults)\n"))
        let mode = try FileManager.default.attributesOfItem(atPath: directory + "/config.json")[.posixPermissions] as? Int
        XCTAssertEqual(mode, 0o600)

        XCTAssertEqual(try cli("set", "--file", "work.yaml", "IN_DEFAULT", input: "v", in: other).status, 0)
        XCTAssertEqual(try cli("set", "--file", "./work.yaml", "IN_CWD", input: "v", in: other).status, 0)
        XCTAssertEqual(try cli("keys", "--file", "work.yaml", in: other).stdout, "IN_DEFAULT\n")
        XCTAssertEqual(try cli("keys", "--file", vaults + "/work.yaml").stdout, "IN_DEFAULT\n")
        XCTAssertEqual(try cli("keys", "--file", "./work.yaml", in: other).stdout, "IN_CWD\n")
        XCTAssertEqual(try cli("config", "--clear-vault-dir").status, 0)
        XCTAssertEqual(try cli("keys", "--file", "work.yaml", in: other).stdout, "IN_CWD\n")
    }

    func testConfigRejectsBadInput() throws {
        try "x".write(toFile: directory + "/file", atomically: true, encoding: .utf8)
        XCTAssertEqual(try cli("config", "--vault-dir", directory + "/missing").status, 1)
        XCTAssertEqual(try cli("config", "--vault-dir", directory + "/file").status, 1)
        XCTAssertEqual(try cli("config").status, 2)
        XCTAssertEqual(try cli("config", "--vault-dir", directory, "--clear-vault-dir").status, 2)
        let config = directory + "/config.json"
        XCTAssertFalse(FileManager.default.fileExists(atPath: config))
        XCTAssertEqual(symlink(directory + "/file", config), 0)
        XCTAssertThrowsError(try KeyStore(directory: directory).loadConfig())
    }

    func testMissingAgentIsExplained() throws {
        let output = try cli("status")
        XCTAssertEqual(output.status, 1)
        XCTAssertTrue(output.stderr.contains("NanoKey.app 没有运行"))
    }
}
