import XCTest
@testable import KeyOtterCore

final class DefaultVaultTests: MultiKeyTestCase {
    private var service: AgentService!

    override func tearDownWithError() throws {
        service?.stop()
        try super.tearDownWithError()
    }

    private func startService() throws {
        service = AgentService(
            store: store, sealer: sealer, sops: SopsAdapter(helperPath: Self.cliPath, helperEnvironment: ["KEYOTTER_DATA_DIR": directory]),
            trust: { _ in true }, approvalTimeout: 20, now: monotonicNow, readChain: { ProcessInspector.chain(from: $0) }
        )
        service.approvals.onPresent = { [approvals = service.approvals] in $0.map { approvals.decide($0.id, .once) } }
        try service.start()
    }

    func testTheEffectiveVault() throws {
        var config = KeyOtterConfig()
        XCTAssertNil(config.effectiveDefaultVault)
        try config.bind(VaultBinding("work", "/w"))
        try config.bind(VaultBinding(name: "team", path: "/t", key: "work"))
        try config.bind(VaultBinding("default", "/d"))
        XCTAssertEqual(config.effectiveDefaultVault?.name, "work", "the first, whatever the others are called")
        try config.chooseDefaultVault("team")
        XCTAssertEqual(config.effectiveDefaultVault?.name, "team")
        assertThrows("可选的密钥库：work、team、default") { try config.chooseDefaultVault("gone") }

        try config.unbind("default")
        XCTAssertEqual(config.defaultVault, "team", "only a vault that is gone is forgotten")
        try config.unbind("team")
        XCTAssertNil(config.defaultVault)
        XCTAssertEqual(config.effectiveDefaultVault?.name, "work")
        try config.bind(VaultBinding("default", "/d"))
        try config.chooseDefaultVault("default")
        XCTAssertEqual(config.effectiveDefaultVault?.name, "default")
        try config.unbind("default")
        XCTAssertNil(config.defaultVault)
        try config.unbind("work")
        XCTAssertNil(config.effectiveDefaultVault)
        config.defaultVault = "typed by hand"
        try config.bind(VaultBinding("work", "/w"))
        XCTAssertEqual(config.effectiveDefaultVault?.name, "work")
    }

    func testConfigFilesWithAndWithoutTheField() throws {
        let decode = { (json: String) in try JSONDecoder().decode(KeyOtterConfig.self, from: Data(json.utf8)) }
        let vaults = #""vaults":[{"name":"work","path":"/w","key":"work"},{"name":"default","path":"/d","key":"default"}]"#
        let old = try decode("{\(vaults)}")
        XCTAssertNil(old.defaultVault)
        XCTAssertEqual(old.effectiveDefaultVault?.name, "work")
        for value in ["7", "null", "\"\"", "\"gone\""] {
            XCTAssertEqual(try decode("{\(vaults),\"defaultVault\":\(value)}").effectiveDefaultVault?.name, "work", value)
        }
        XCTAssertEqual(try decode(#"{\#(vaults),"defaultVault":"default"}"#).effectiveDefaultVault?.name, "default")
        XCTAssertFalse(String(decoding: try JSONEncoder().encode(old), as: UTF8.self).contains("defaultVault"))
    }

    func testReadingAndRunningUseTheChosenVault() throws {
        try setUpBothKeys()
        for (vault, key) in [(personal, defaultKey), (work, workKey)] {
            let name = (vault as NSString).lastPathComponent
            try createVault(vault + "/web/dev.yaml", ["ONE": name], for: key)
            XCTAssertEqual(try cli("set", "--file", vault + "/web/conf.yaml", "--risk", "config", "--name", "地址", "URL", input: name).stderr, "")
        }
        try createVault(work + "/only.yaml", for: workKey)
        let outside = directory + "/elsewhere"
        try makeDirectory(outside)
        let conf = { (place: String) in
            try self.cli("run", "-p", "web", "-e", "conf", "--pristine", "--reason", "测试", "--", "/usr/bin/env", in: place).stdout
        }
        XCTAssertEqual(try cli("recipient", in: outside).stdout, defaultKey + "\n")
        XCTAssertEqual(try conf(outside), "URL=personal-secrets\n")

        let chosen = try cli("config", "--default-vault", "work")
        XCTAssertEqual(chosen.stdout, "默认密钥库：work（\(work)），读取和运行不写 -v 时使用\n", chosen.stderr)
        // First without the app, then with it.
        for isRunning in [false, true] {
            if isRunning {
                try startService()
                for (place, name) in [(outside, "work-secrets"), (personal + "/web", "personal-secrets")] {
                    XCTAssertEqual(try cli("run", "-p", "web", "-e", "dev", "--reason", "测试", "--", "/usr/bin/printenv", "ONE", in: place).stdout, name + "\n")
                }
                XCTAssertEqual(sealer.recipients.values, [workKey, defaultKey])
                let status = try cli("status").stdout
                XCTAssertTrue(status.contains("密钥库 default：\(personal) ") && status.contains("密钥库 work（默认）：\(work) "), status)
            }
            XCTAssertEqual(try conf(outside), "URL=work-secrets\n")
            XCTAssertEqual(try conf(personal), "URL=personal-secrets\n", "the working directory comes first")
            XCTAssertEqual(try cli("list", in: outside).stdout, "only.yaml\nweb/dev.yaml\nweb/conf.yaml [config]\n")
            XCTAssertEqual(try cli("list", in: personal).stdout, "web/dev.yaml\nweb/conf.yaml [config]\n")
            XCTAssertEqual(try cli("list", "-v", "default", in: outside).stdout, "web/dev.yaml\nweb/conf.yaml [config]\n")
            XCTAssertEqual(try cli("keys", "--file", "only.yaml", in: outside).stdout, "ONE\n")
            XCTAssertEqual(try cli("recipient", in: outside).stdout, workKey + "\n")
            XCTAssertEqual(try cli("recipient", in: personal).stdout, defaultKey + "\n")
        }

        // Writing still has to say where, whatever is preferred and wherever it runs.
        let files = [work, personal].flatMap { [$0 + "/web/dev.yaml", $0 + "/.keyotter.json"] }
        let contents = { try files.map { try Data(contentsOf: URL(fileURLWithPath: $0)) } }
        let before = try contents()
        for place in [outside, work, personal] {
            for (command, rest) in [("set", ["--name", "x", "ONE"]), ("risk", ["ONE", "asset"]), ("meta", ["ONE", "--name", "x"])] {
                let refused = try start(Self.cliPath, [command, "-p", "web", "-e", "dev"] + rest, input: "x", directory: place)()
                XCTAssertEqual(refused.status, 1)
                XCTAssertTrue(refused.stderr.contains("\(command) 必须用 -v <密钥库>"), refused.stderr)
            }
        }
        XCTAssertEqual(try contents(), before)
    }

    func testChoosingAndLosingTheVault() throws {
        try setUpBothKeys()
        let refused = try cli("config", "--default-vault", "gone", "--grant-ttl", "30m")
        XCTAssertEqual(refused.status, 1)
        XCTAssertEqual(refused.stderr, "keyotter: 没有名为「gone」的密钥库，可选的密钥库：default、work\n")
        XCTAssertNil(try store.loadConfig().grantDurationSeconds, "one bad setting stops all of them")
        XCTAssertEqual(try cli("config", "--default-vault").status, 2)

        XCTAssertEqual(try cli("config", "--default-vault", "work").status, 0)
        XCTAssertEqual(try cli("config", "--unbind-vault", "work").status, 0)
        XCTAssertNil(try store.loadConfig().defaultVault)
        XCTAssertEqual(try cli("recipient").stdout, defaultKey + "\n")

        let bound = try cli("config", "--bind-vault", "work", "--vault-dir", work, "--default-vault", "work")
        XCTAssertEqual(bound.status, 0, bound.stderr)
        XCTAssertEqual(try cli("config", "--default-vault", "default").status, 0)
        XCTAssertEqual(try cli("config", "--unbind-vault", "default").status, 0)
        XCTAssertNil(try store.loadConfig().defaultVault)
        XCTAssertEqual(try cli("recipient").stdout, workKey + "\n", "the one that is left")
    }
}
