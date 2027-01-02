import CryptoKit
import LocalAuthentication
import XCTest
@testable import KeyOtterCore

final class CommandLineTests: TemporaryDirectoryTestCase {
    private let fakeKey = "AGE-SECRET-KEY-1NOTAREALKEY"

    /// An agent learns how to call the tool from this text alone, so each rule has to be in it.
    func testHelpTeachesAgentsHowToCall() throws {
        let help = try cli("--help")
        XCTAssertEqual(help.status, 0)
        XCTAssertEqual(help.stderr, "")
        let rules = [
            "AI agent 调用规范", "不解密、不弹窗", "keyotter status", "keyotter keys --file", "keyotter list --all", "-v <密钥库>", "一次 run 不能混用两把",
            "多个密钥库或多把主密钥时，set 必须带 -v <密钥库> 或明确路径 --file", "不走默认回退", "存进默认密钥库也要写明", "--default-vault <密钥库>", "写入后自动提交，并在后台推送", "keyotter recipient", "--bind-vault <密钥库> --vault-dir <目录>", "-p <项目> -e <环境> 即密钥库目录里的 <项目>/<环境>.yaml", "没有时依次找 .yml、.json、.env",
            "[--name <名称>] [--desc <描述>]", "新键必填", "已有名称的键改值时可省略 --name",
            "--only API_TOKEN,DB_URL", "--only API_TOKEN,DB_URL --reason", "平时不写 --scope", "出厂为 project，普通变量的读取为 7 天", "会盖掉用户的偏好", "写入（set）通常只需单次，默认预选 once（仅本次），不跟随读取的默认范围偏好", "--reason '", "once ", "session ", "project ", "host ", "最长 120 字符", "[--scope <范围>] --reason <用途> -- <命令>", "run 必填 --reason", "写操作可以不写",
            "同名键以后面的为准", "--pristine：不继承任何变量", "严禁用 env、printenv、echo \"$KEY\"", "显示后最长 10 分钟", "不排队时调用超时至少留 12 分钟", "再加排队时间", "全程最长约 62 分钟", "放到后台执行",
            "普通变量的读取授权最长为用户设的上限（出厂 90 天）", "首次读取由用户用一次 Touch ID 恢复", "KeyOtter 启动时请用户用 Touch ID 恢复", "--restore-on-launch <on|off>", "--max-grant-ttl <90d|365d|always>", "要全部收回用 revoke --all", "不能选 host，最长 30 分钟", "--grant-ttl <30m|24h|7d|max>", "--default-scope <once|session|project|host>", "不要代为修改", "退出码 1 且 stderr 以「keyotter: 」开头", "立即停下", "严禁自动重试",
            "printf '%s' \"$VAL\" | keyotter set -p", "keyotter risk [-v <密钥库>]", "[--risk <config|standard|asset>]", "资产类标 [asset]", "配置标 [config]", "不要把凭据存成 config", "旧明文仍留在 Git 历史里", "keyotter log [--limit <条数>] [--json]", "不要为了少弹窗把资产类降为 standard", "2 参数错误", "126 无法执行", "127 找不到命令", "透传目标命令自己的退出码",
            "[--pristine] [--background]", "keyotter run --background … -- <命令>", "不要在末尾加 shell 的 &", "断掉宿主授权链", "在前台等到审批结束", "只输出子进程 PID", "不代表服务已就绪",
        ]
        for rule in rules { XCTAssertTrue(help.stdout.contains(rule), rule) }
        XCTAssertFalse(help.stdout.contains("--scope session"), "agents copy the example, which would override the user's preference")
        XCTAssertTrue((40...61).contains(help.stdout.split(separator: "\n", omittingEmptySubsequences: false).count - 1))
        for alias in ["-h", "help"] { XCTAssertEqual(try cli(alias).stdout, help.stdout, alias) }

        let mistake = try cli("run")
        XCTAssertEqual(mistake.status, 2)
        XCTAssertTrue(mistake.stderr.hasPrefix("keyotter: "))
        XCTAssertTrue(mistake.stderr.hasSuffix(help.stdout))
    }

    func testInitRefusesToPrintRecoveryCodeWithoutATerminal() throws {
        let output = try cli("init", "-v", "personal", "--vault-dir", directory + "/personal-secrets")
        XCTAssertEqual(output.status, 1)
        XCTAssertTrue(output.stderr.contains("新建密钥库…"), output.stderr)
        XCTAssertFalse((output.stdout + output.stderr).contains("AGE-SECRET-KEY"))
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: directory), [])
    }

    func testInitAndImportNeedANameAndADirectory() throws {
        let vault = directory + "/vault"
        for command in ["init", "import"] {
            for arguments in [
                [], ["-v", "work"], ["--key", "work"], ["--vault-dir", vault], ["-v", "", "--vault-dir", vault], ["-v", "work", "--vault-dir", ""],
                ["-v", "work", "--vault", "work", "--vault-dir", vault],
                // Before v1.1.0, another spelling of -v.
                ["--key", "work", "--vault-dir", vault], ["-v", "work", "--key", "work", "--vault-dir", vault]
            ] {
                let output = try start(Self.cliPath, [command] + arguments, input: fakeKey)()
                XCTAssertEqual(output.status, 2, "\(command) \(arguments)")
                XCTAssertTrue(output.stderr.contains("keyotter init | import -v <密钥库> --vault-dir <目录>"))
            }
            XCTAssertTrue(try cli(command).stderr.hasPrefix("keyotter: \(command) 需要同时给出密钥库名称和目录：keyotter \(command) -v <密钥库> --vault-dir <目录>\n"))
            // This gets as far as the terminal or the recovery code.
            for option in ["-v", "--vault"] {
                XCTAssertEqual(try cli(command, option, "work", "--vault-dir", vault, input: "x").status, 1, "\(command) \(option)")
            }
        }
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: directory), [])
    }

    /// `import` must not read the recovery code either, and nothing of the kind may become a name or a directory.
    func testAnOptionIsNotTheValueOfAnother() throws {
        let vault = directory + "/vault"
        for command in ["init", "import"] {
            for arguments in [
                ["-v", "--key", "--vault-dir", vault], ["--vault-dir", vault, "--vault", "--vault"], ["--vault-dir", vault, "--key", "-v"],
                ["-v", "-work", "--vault-dir", vault], ["-v", "work", "--vault-dir", "--vault-dir"], ["-v", "work", "--vault-dir", "--key"],
                ["--vault-dir", "-v", "work"], ["-v", "work", "--vault-dir", "--"], ["-v", "work", "--vault-dir", "--help"], ["-v", "work", "--vault-dir"]
            ] {
                let output = try start(Self.cliPath, [command] + arguments, input: fakeKey, directory: directory)()
                XCTAssertEqual(output.status, 2, "\(command) \(arguments)")
                XCTAssertFalse(output.stderr.contains("恢复码："), "\(command) \(arguments)")
            }
        }
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: directory), [])
        // Spelled as a path it is one, which gets as far as the recovery code.
        XCTAssertEqual(try cli("import", "-v", "work", "--vault-dir", "./-v", input: "x", in: directory).status, 1)
    }

    /// Creating a user-presence key needs a login password on the machine, which hosted CI runners may lack.
    private func skipUnlessKeysCanBeSealed() throws {
        try XCTSkipUnless(SecureEnclave.isAvailable, "Secure Enclave unavailable on this runner")
        try XCTSkipUnless(LAContext().canEvaluatePolicy(.deviceOwnerAuthentication, error: nil), "No password set on this runner")
    }

    private func countRecoveryCodes(_ text: String) throws -> Int {
        try NSRegularExpression(pattern: "AGE-SECRET-KEY-(PQ-)?1[0-9A-Z]+").numberOfMatches(in: text, range: NSRange(text.startIndex..., in: text))
    }

    /// Creating a user-presence key does not prompt; only using it would.
    func testInitShowsRecoveryCodeOnATerminal() throws {
        try skipUnlessKeysCanBeSealed()
        let personal = directory + "/personal-secrets"
        let output = try start("/usr/bin/script", ["-q", "/dev/null", Self.cliPath, "init", "-v", "personal", "--vault-dir", personal])()
        XCTAssertEqual(try countRecoveryCodes(output.stdout), 1)
        XCTAssertTrue(output.stdout.contains("密钥库 personal：\(personal) · 主密钥 personal"), output.stdout)
        let store = KeyStore(directory: directory)
        XCTAssertEqual(try store.loadKeys().map(\.name), ["personal"])
        XCTAssertEqual(try store.loadConfig().defaultVault, "personal")

        // A second one.
        let work = directory + "/work-secrets"
        let named = try start("/usr/bin/script", ["-q", "/dev/null", Self.cliPath, "init", "-v", "work", "--vault-dir", work])()
        XCTAssertEqual(try countRecoveryCodes(named.stdout), 1)
        XCTAssertTrue(named.stdout.contains("密钥库 work：\(work) · 主密钥 work"), named.stdout)
        XCTAssertEqual(try store.loadConfig().allVaults.map(\.name), ["personal", "work"])
        XCTAssertEqual(try store.loadConfig().defaultVault, "personal")
        XCTAssertNotEqual(try store.load("work")?.recipient, try store.load("personal")?.recipient)
    }

    func testImportReadsStandardInputOnly() throws {
        let rejected = try cli("import", fakeKey)
        XCTAssertEqual(rejected.status, 2)
        XCTAssertFalse((rejected.stdout + rejected.stderr).contains(fakeKey))

        try skipUnlessKeysCanBeSealed()
        let key = try SopsAdapter().generateMasterKey()
        let (personal, work) = (directory + "/personal-secrets", directory + "/work-secrets")
        for path in [personal, work] {
            try FileManager.default.createDirectory(atPath: path, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        }
        let recipient = try SopsAdapter().recipient(for: key)
        try SopsAdapter().createVault(at: personal + "/llm.yaml", key: "ONE", value: "v", recipient: recipient)
        let mismatch = try cli("import", "-v", "personal", "--vault-dir", personal, input: SopsAdapter().generateMasterKey().text)
        XCTAssertEqual(mismatch.status, 1)
        XCTAssertTrue(mismatch.stderr.contains("不匹配"), mismatch.stderr)
        let imported = try cli("import", "-v", "personal", "--vault-dir", personal, input: key.text + "\n")
        XCTAssertEqual(imported.status, 0, imported.stderr)
        XCTAssertFalse((imported.stdout + imported.stderr).contains("AGE-SECRET-KEY"))
        XCTAssertEqual(try KeyStore(directory: directory).load("personal")?.recipient, recipient)
        XCTAssertEqual(try KeyStore(directory: directory).loadConfig().defaultVault, "personal")

        let again = try cli("import", "-v", "work", "--vault-dir", work, input: key.text)
        XCTAssertEqual(again.status, 1)
        XCTAssertTrue(again.stderr.contains("已经以「personal」的名称保存"), again.stderr)
        let named = try cli("import", "-v", "work", "--vault-dir", work, input: SopsAdapter().generateMasterKey().text)
        XCTAssertEqual(named.status, 0, named.stderr)
        XCTAssertEqual(try KeyStore(directory: directory).loadConfig().vault(named: "work").path, work)
    }

    func testSetRejectsValueInArguments() throws {
        let output = try cli("set", "--name", "示例", "--file", directory + "/a.env", "KEY", "hunter2")
        XCTAssertEqual(output.status, 2)
        XCTAssertFalse((output.stdout + output.stderr).contains("hunter2"))
        XCTAssertFalse(FileManager.default.fileExists(atPath: directory + "/a.env"))
    }

    func testKeystoreLocationCannotBeChosen() throws {
        for command in ["init", "import"] {
            XCTAssertEqual(try cli(command, "--keystore", directory).status, 2, command)
            XCTAssertEqual(try cli(command, "-v", "../x", "--vault-dir", directory + "/x", input: fakeKey).status, 1, command)
        }
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: directory), [])
    }

    /// Everything after initialization, with the vault directory different from both the data directory and the cwd.
    func testInitStatusSetAndDefaultVaultDirectory() throws {
        // A software key, so that this also runs where there is no Secure Enclave.
        try KeyStore(directory: directory).createUnboundKey(sealer: InMemoryKeySealer())
        let service = AgentService(
            store: KeyStore(directory: directory), sealer: InMemoryKeySealer(), sops: SopsAdapter(), trust: { _ in true }
        )
        try service.start()
        defer { service.stop() }
        XCTAssertTrue(try cli("status").stdout.contains("受保护中 · 无活动免弹授权"))
        XCTAssertFalse(try cli("status").stdout.contains("密钥库 default"))

        let (vaults, other) = (directory + "/vaults", directory + "/other")
        for path in [vaults, other] { try FileManager.default.createDirectory(atPath: path, withIntermediateDirectories: false) }
        XCTAssertEqual(symlink(vaults, directory + "/alias"), 0)
        let configured = try cli("config", "--bind-vault", "default", "--vault-dir", "../alias", in: other)
        XCTAssertEqual(configured.stdout, "密钥库 default：\(vaults) · 主密钥 default\n", configured.stderr)
        XCTAssertTrue(try cli("status").stdout.contains("密钥库 default（默认）：\(vaults) · 主密钥 default\n"))
        let mode = try FileManager.default.attributesOfItem(atPath: directory + "/config.json")[.posixPermissions] as? Int
        XCTAssertEqual(mode, 0o600)

        XCTAssertEqual(try cli("set", "--name", "示例", "--file", "work.yaml", "IN_DEFAULT", input: "v", in: other).status, 0)
        XCTAssertEqual(try cli("set", "--name", "示例", "--file", "./work.yaml", "IN_CWD", input: "v", in: other).status, 0)
        XCTAssertEqual(try cli("keys", "--file", "work.yaml", in: other).stdout, "IN_DEFAULT\n")
        XCTAssertEqual(try cli("keys", "--file", vaults + "/work.yaml").stdout, "IN_DEFAULT\n")
        XCTAssertEqual(try cli("keys", "--file", "./work.yaml", in: other).stdout, "IN_CWD\n")
        XCTAssertEqual(try cli("config", "--unbind-vault", "default").status, 0)
        XCTAssertEqual(try cli("keys", "--file", "work.yaml", in: other).stdout, "IN_CWD\n")
    }

    /// With one key and one vault directory there is nothing to choose, so nothing has to be said.
    func testSetNeedsNoVaultNameWhenThereIsOnlyOne() throws {
        let vaults = directory + "/vaults"
        _ = try KeyStore(directory: directory).createVault(name: "work", directory: vaults, sealer: InMemoryKeySealer(), sops: SopsAdapter())
        XCTAssertEqual(try cli("set", "--name", "示例", "-p", "web", "-e", "dev", "ONE", input: "v").stderr, "")
        XCTAssertEqual(try cli("set", "--name", "示例", "--file", "llm.yaml", "ONE", input: "v").stderr, "")
        XCTAssertEqual(try cli("list").stdout, "llm.yaml\nweb/dev.yaml\n")
    }

    func testDefaultDirectoryResolution() throws {
        let vaults = directory + "/vaults"
        try FileManager.default.createDirectory(atPath: vaults + "/web", withIntermediateDirectories: true)
        try FileManager.default.createDirectory(atPath: directory + "/outside", withIntermediateDirectories: true)
        try "x".write(toFile: directory + "/outside/x.yaml", atomically: true, encoding: .utf8)
        XCTAssertEqual(symlink(directory + "/outside", vaults + "/link"), 0)
        let store = KeyStore(directory: directory)
        XCTAssertThrowsError(try store.vaultPath(project: "web", environment: "dev", in: store.selectedVault(nil)))
        try store.bind("default", vaults)

        for inside in ["work.yaml", "web/dev.yaml", "web/../work.yaml", "new/dev.yaml"] {
            XCTAssertEqual(try store.vaultPath(for: inside, in: store.selectedVault(nil)), vaults + "/" + inside)
        }
        for outside in ["web/../../outside/x.yaml", "link/x.yaml", "link/new.yaml", "..", "new/../../outside/x.yaml"] {
            XCTAssertThrowsError(try store.vaultPath(for: outside, in: store.selectedVault(nil)), outside)
        }
        XCTAssertThrowsError(try store.vaultPath(project: "link", environment: "x", in: store.selectedVault(nil)))
        XCTAssertEqual(try store.vaultPath(for: directory + "/a.yaml", in: store.selectedVault(nil)), directory + "/a.yaml")
        XCTAssertEqual(try store.vaultPath(for: "./web/dev.yaml", in: store.selectedVault(nil)), FileManager.default.currentDirectoryPath + "/web/dev.yaml")
        XCTAssertEqual(try store.vaultPath(for: "~/a.yaml", in: store.selectedVault(nil)), userHomeDirectory() + "/a.yaml")

        XCTAssertEqual(try store.vaultPath(project: "web", environment: "dev", in: store.selectedVault(nil)), vaults + "/web/dev.yaml")
        for name in ["", "..", "a/b", "a.b", "-e", "a b", "wеb"] {
            XCTAssertThrowsError(try store.vaultPath(project: name, environment: "dev", in: store.selectedVault(nil)), name)
            XCTAssertThrowsError(try store.vaultPath(project: "web", environment: name, in: store.selectedVault(nil)), name)
        }
        for (existing, others) in [("env", ["yaml", "yml", "json"]), ("json", ["yaml", "yml"]), ("yml", ["yaml"])] {
            try "x".write(toFile: vaults + "/web/dev." + existing, atomically: true, encoding: .utf8)
            XCTAssertEqual(try store.vaultPath(project: "web", environment: "dev", in: store.selectedVault(nil)), vaults + "/web/dev." + existing, "\(others)")
        }
    }

    func testListNeedsNoAgent() throws {
        let vaults = directory + "/vaults"
        for path in ["b/nested", ".git", "a"] {
            try FileManager.default.createDirectory(atPath: vaults + "/" + path, withIntermediateDirectories: true)
        }
        for path in ["z.yaml", "a/prod.yml", "b/nested/x.json", "b/dev.env", "a/notes.txt", ".git/c.yaml", ".hidden.yaml"] {
            try "x".write(toFile: vaults + "/" + path, atomically: true, encoding: .utf8)
        }
        XCTAssertEqual(symlink(vaults, vaults + "/loop"), 0)
        XCTAssertEqual(symlink(vaults + "/gone", vaults + "/dangling.yaml"), 0)
        XCTAssertEqual(symlink("/etc/hosts", vaults + "/outside.yaml"), 0)
        XCTAssertEqual(try cli("list", in: vaults).stdout, "z.yaml\n", "one level without a vault directory")
        try KeyStore(directory: directory).bind("default", vaults)
        XCTAssertEqual(try cli("list").stdout, "a/prod.yml\nb/dev.env\nb/nested/x.json\nz.yaml\n")
        let empty = try cli("list", "extra")
        XCTAssertEqual(empty.status, 2)
    }

    func testListIsBounded() throws {
        let store = KeyStore(directory: directory)
        let vaults = directory + "/vaults"
        let deep = (1...9).map { "d\($0)" }
        try FileManager.default.createDirectory(atPath: ([vaults] + deep).joined(separator: "/"), withIntermediateDirectories: true)
        let atLimit = deep.prefix(8).joined(separator: "/") + "/in.yaml"
        for path in [atLimit, deep.joined(separator: "/") + "/out.yaml"] {
            try "x".write(toFile: vaults + "/" + path, atomically: true, encoding: .utf8)
        }
        try store.bind("default", vaults)
        XCTAssertEqual(try store.listVaults(in: store.selectedVault(nil)), [atLimit])

        for index in 0..<510 { XCTAssertTrue(FileManager.default.createFile(atPath: vaults + "/v\(index).yaml", contents: nil)) }
        XCTAssertEqual(try store.listVaults(in: store.selectedVault(nil)).count, 500)
        let output = try cli("list")
        XCTAssertEqual(output.stdout.split(separator: "\n").count, 500)
        XCTAssertTrue(output.stderr.contains("最多列出 500 个"), output.stderr)
    }

    func testSetExplainsAMissingDirectory() throws {
        let output = try cli("set", "--name", "示例", "--file", directory + "/missing/x.yaml", "KEY", input: "v")
        XCTAssertEqual(output.status, 1)
        XCTAssertEqual(output.stderr, "keyotter: 目录不存在：\(directory)/missing，请先创建目录或改用 -p/-e\n")
    }

    func testVaultOptionsAreValidated() throws {
        try KeyStore(directory: directory).bind("default", directory)
        for arguments in [
            ["keys"], ["keys", "-p", "web"], ["keys", "-e", "dev"], ["keys", "--file", "a.yaml", "-p", "web", "-e", "dev"],
            ["set", "--file", "a.yaml", "-p", "web", "-e", "dev", "KEY"], ["keys", "-p", "a", "--project", "b", "-e", "dev"],
            ["run", "-p", "web", "--reason", "测试", "--", "true"], ["run", "--file", "a.yaml", "--scope", "forever", "--reason", "测试", "--", "true"],
            ["run", "--file", "a.yaml", "--reason", String(repeating: "字", count: 121), "--", "true"]
        ] {
            XCTAssertEqual(try start(Self.cliPath, arguments)().status, 2, "\(arguments)")
        }
        // Refused before anything is created.
        XCTAssertEqual(try cli("set", "--name", "示例", "-p", "web", "-e", "dev", "KEY", input: "v").status, 1)
        XCTAssertFalse(FileManager.default.fileExists(atPath: directory + "/web"))
    }

    func testRunNeedsAReason() throws {
        let missing = "keyotter: run 需要 --reason <用途> 说明读取密钥的用途\n"
        let tooLong = "keyotter: --reason 最长 120 字符\n"
        let cases: [([String], String)] = [
            ([], missing), (["--reason", ""], missing), (["--reason", "   "], missing), (["--reason", "\n\t "], missing),
            (["--reason", String(repeating: " ", count: 121)], missing),
            (["--reason", String(repeating: "字", count: 121)], tooLong)
        ]
        for (reason, message) in cases {
            // The vault does not exist, which must not hide what is missing.
            let output = try start(Self.cliPath, ["run", "--file", directory + "/a.yaml"] + reason + ["--", "/usr/bin/true"])()
            XCTAssertEqual(output.status, 2, "\(reason)")
            XCTAssertTrue(output.stderr.hasPrefix(message), "\(reason) \(output.stderr.prefix(100))")
        }
        // After `--`, it belongs to the command.
        let misplaced = try cli("run", "--file", "a.yaml", "--", "/usr/bin/true", "--reason", "测试")
        XCTAssertEqual(misplaced.status, 2)
        XCTAssertTrue(misplaced.stderr.hasPrefix(missing), misplaced.stderr)
    }

    func testBackgroundIsAnOptionOfRunOnly() throws {
        try KeyStore(directory: directory).bind("default", directory)
        let vault = directory + "/a.yaml"
        XCTAssertEqual(try cli("set", "--name", "示例", "--file", vault, "--risk", "config", "ONE", input: "v").status, 0)
        let marker = directory + "/started"
        let run: [String] = ["run", "--file", vault, "--reason", "测试"]
        let tail: [String] = ["--", "/usr/bin/touch", marker]
        // One long literal of `+` chains takes Swift 6.1 too long to type-check.
        func runWith(_ options: String...) -> [String] { run + options + tail }
        let withoutCommand: [String] = run + ["--background"]
        let asReason: [String] = ["run", "--file", vault, "--reason", "--background"] + tail
        let otherDirectory: String = directory + "/x"
        let mistakes: [[String]] = [
            runWith("--background", "--background"), runWith("--background=1"), withoutCommand,
            asReason, runWith("--only", "--background"),
            runWith("--scope", "--background"), runWith("-v", "--background"), runWith("--file", "--background"),
            ["set", "--file", vault, "--name", "示例", "--background", "TWO"], ["set", "--file", vault, "--name", "--background", "TWO"],
            ["sync", "--background"], ["list", "--background"], ["status", "--background"], ["keys", "--file", vault, "--background"],
            ["meta", "--file", vault, "ONE", "--background"], ["risk", "--file", vault, "--background"], ["rm", "--file", vault, "ONE", "--background"],
            ["config", "--background"], ["log", "--background"], ["lock", "--background"], ["revoke", "--all", "--background"],
            ["recipient", "--background"], ["init", "-v", "--background", "--vault-dir", otherDirectory], ["--background"]
        ]
        XCTAssertEqual(mistakes.count, 24)
        for arguments in mistakes {
            let output = try start(Self.cliPath, arguments, input: "v")()
            XCTAssertEqual(output.status, 2, "\(arguments) \(output.stderr.prefix(100))")
            XCTAssertEqual(output.stdout, "", "\(arguments)")
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: marker))
        XCTAssertEqual(try cli("keys", "--file", vault).stdout, "ONE [config]\n", "nothing was changed")

        // After `--`, it belongs to the command, which stays in the foreground.
        let passed = try start(Self.cliPath, run + ["--", "/bin/echo", "--background", "x"])()
        XCTAssertEqual(passed.stdout, "--background x\n", passed.stderr)
        XCTAssertEqual(passed.status, 0)
    }

    /// Only reading for a command needs one.
    func testOtherCommandsNeedNoReason() throws {
        try KeyStore(directory: directory).bind("default", directory)
        let vault = ["--file", directory + "/a.yaml"]
        func check(_ arguments: [String], status: Int32 = 0, saying text: String = "", line: UInt = #line) throws {
            let output = try start(Self.cliPath, arguments, input: "v")()
            XCTAssertTrue(text.isEmpty || output.stderr.contains(text), "\(arguments) \(output.stderr.prefix(200))", line: line)
            XCTAssertEqual(output.status, status, "\(arguments) \(output.stderr.prefix(200))", line: line)
            XCTAssertFalse(output.stderr.contains("需要 --reason"), "\(arguments)", line: line)
        }
        try check(["set"] + vault + ["--name", "示例", "--risk", "config", "ONE"])
        try check(["meta"] + vault + ["ONE", "--desc", "说明"])
        try check(["risk"] + vault + ["asset"])
        try check(["rm"] + vault + ["ONE"])
        // Not a repository, so there is nothing to push; but the arguments are fine.
        try check(["sync", "-v", "default"], status: 1, saying: "仅本地（未初始化 Git）")
    }

    func testConfigRejectsBadInput() throws {
        try "x".write(toFile: directory + "/file", atomically: true, encoding: .utf8)
        XCTAssertEqual(try cli("config", "--bind-vault", "work", "--vault-dir", directory + "/missing").status, 1)
        XCTAssertEqual(try cli("config", "--bind-vault", "work", "--vault-dir", directory + "/file").status, 1)
        XCTAssertEqual(try cli("config").status, 2)
        // Both set the vault called "default" before v1.1.0.
        for arguments in [["--vault-dir", directory], ["--vault-dir", directory, "--grant-ttl", "24h"], ["--clear-vault-dir"]] {
            XCTAssertEqual(try start(Self.cliPath, ["config"] + arguments)().status, 2, "\(arguments)")
        }
        let config = directory + "/config.json"
        XCTAssertFalse(FileManager.default.fileExists(atPath: config))
        XCTAssertEqual(symlink(directory + "/file", config), 0)
        XCTAssertThrowsError(try KeyStore(directory: directory).loadConfig())
    }

    private func writeConfig(_ json: String) throws {
        XCTAssertTrue(FileManager.default.createFile(
            atPath: directory + "/config.json", contents: Data(json.utf8), attributes: [.posixPermissions: 0o600]
        ))
    }

    func testConfigWithoutPreferencesKeepsWorking() throws {
        let store = KeyStore(directory: directory)
        try writeConfig(#"{"vaults":[{"name":"work","path":"/Users/demo/vaults","key":"work"}]}"#)
        let old = try store.loadConfig()
        XCTAssertEqual(old.allVaults, [VaultBinding("work", "/Users/demo/vaults")])
        XCTAssertNil(old.grantDurationSeconds)
        XCTAssertNil(old.defaultScope)
        XCTAssertEqual(old.grantDuration, .sevenDays)
        XCTAssertEqual(old.preselectedScope, .project)
        XCTAssertTrue(old.usesQuickFillHotKey)

        // Changing one preference keeps the directory, even one that is not mounted right now.
        XCTAssertEqual(try cli("config", "--grant-ttl", "24h").status, 0)
        XCTAssertEqual(try store.loadConfig().allVaults, old.allVaults)
        XCTAssertEqual(try store.loadConfig().defaultGrantDuration, .oneDay)
        XCTAssertEqual(try store.loadConfig().grantDuration, .oneDay)
    }

    func testUnknownPreferencesFallBackToDefaults() throws {
        for json in [
            #"{"vaults":[{"name":"work","path":"/v","key":"work"}],"grantDurationSeconds":7200}"#,
            #"{"vaults":[{"name":"work","path":"/v","key":"work"}],"grantDurationSeconds":28800}"#,
            #"{"vaults":[{"name":"work","path":"/v","key":"work"}],"grantDurationSeconds":7776000}"#,
            #"{"vaults":[{"name":"work","path":"/v","key":"work"}],"grantDurationSeconds":999999,"defaultScope":""}"#,
            #"{"vaults":[{"name":"work","path":"/v","key":"work"}],"grantDurationSeconds":-1,"defaultScope":"Host"}"#,
            #"{"vaults":[{"name":"work","path":"/v","key":"work"}],"grantDurationSeconds":"8h","defaultScope":"forever"}"#,
            #"{"vaults":[{"name":"work","path":"/v","key":"work"}],"grantDurationSeconds":null,"defaultScope":7,"quickFillHotKeyEnabled":"no","later":true}"#
        ] {
            try writeConfig(json)
            let config = try KeyStore(directory: directory).loadConfig()
            XCTAssertEqual(config.allVaults, [VaultBinding("work", "/v")], json)
            XCTAssertNil(config.grantDurationSeconds, json)
            XCTAssertEqual(config.defaultGrantDuration, .sevenDays, json)
            XCTAssertEqual(config.grantDuration, .sevenDays, json)
            XCTAssertEqual(config.preselectedScope, .project, json)
            XCTAssertTrue(config.usesQuickFillHotKey, json)
        }
    }

    func testPreferencesAreValidatedBeforeWriting() throws {
        let store = KeyStore(directory: directory)
        for bad in [3600, 7200, 28800, 7_776_000] {
            XCTAssertThrowsError(try store.updateConfig { $0.grantDurationSeconds = bad }) { error in
                XCTAssertEqual(error.localizedDescription, "默认预选时长只能是 30 分钟、24 小时、7 天、长期")
            }
        }
        for arguments in [
            ["--grant-ttl", "1h"], ["--grant-ttl", "2h"], ["--grant-ttl", "8h"], ["--grant-ttl", "90d"], ["--grant-ttl", "365d"], ["--grant-ttl", "always"],
            ["--grant-ttl", "7200"], ["--grant-ttl"], ["--default-scope", "forever"],
            ["--default-scope", "Host"], ["--default-scope", ""], ["--default-scope"], ["--grant-ttl", "24h", "--default-scope", "all"],
            ["--grant-ttl", "24h", "extra"],
            ["--max-grant-ttl", "7d"], ["--max-grant-ttl", "Always"], ["--max-grant-ttl", "forever"], ["--max-grant-ttl", ""], ["--max-grant-ttl"]
        ] {
            let output = try start(Self.cliPath, ["config"] + arguments)()
            XCTAssertEqual(output.status, 2, "\(arguments)")
        }
        XCTAssertTrue(try cli("config", "--grant-ttl", "1h").stderr.hasPrefix("keyotter: --grant-ttl 只能是 30m、24h、7d、max\n"))
        XCTAssertTrue(try cli("config", "--max-grant-ttl", "7d").stderr.hasPrefix("keyotter: --max-grant-ttl 只能是 90d、365d、always\n"))
        XCTAssertTrue(try cli("config", "--default-scope", "all").stderr.hasPrefix("keyotter: --default-scope 只能是 once、session、project、host\n"))
        // One bad setting stops all of them.
        XCTAssertEqual(try cli("config", "--grant-ttl", "24h", "--bind-vault", "work", "--vault-dir", directory + "/missing").status, 1)
        XCTAssertFalse(FileManager.default.fileExists(atPath: store.configPath))
    }

    /// The limit and the preselected duration are two settings: neither is lost, damaged or changed by the other.
    func testLimitAndPreselectedDurationAreIndependent() throws {
        let store = KeyStore(directory: directory)
        XCTAssertEqual([try store.loadConfig().grantLimit.duration, try store.loadConfig().grantDuration], [.ninetyDays, .sevenDays])
        for limit in GrantLimit.allCases {
            let output = try cli("config", "--max-grant-ttl", limit.rawValue)
            XCTAssertEqual(output.stdout, "最长授权上限：\(limit.title)，只用于普通变量的读取，已有授权按批准时间同步收紧\n", output.stderr)
            XCTAssertEqual(output.stderr, "")
            for choice in DefaultGrantDuration.allCases {
                let set = try cli("config", "--grant-ttl", choice.shortName)
                XCTAssertEqual(set.status, 0, set.stderr)
                let config = try store.loadConfig()
                XCTAssertEqual(config.grantLimit, limit)
                XCTAssertEqual(config.defaultGrantDuration, choice)
                XCTAssertEqual(config.grantDuration, choice.duration(for: limit))
                XCTAssertEqual(config.grantDurationSeconds, choice.finiteSeconds)
                XCTAssertEqual(config.grantDurationTitle, choice.title(for: limit))
                XCTAssertTrue(set.stdout.contains("默认预选时长：\(choice.title(for: limit))"), set.stdout)
            }
        }
        // `max` dynamically follows changes to `--max-grant-ttl` without setting `--grant-ttl` again.
        XCTAssertEqual(try cli("config", "--grant-ttl", "max").status, 0)
        for limit in [GrantLimit.oneYear, .always, .ninetyDays] {
            XCTAssertEqual(try cli("config", "--max-grant-ttl", limit.rawValue).status, 0)
            let config = try store.loadConfig()
            XCTAssertEqual(config.defaultGrantDuration, .longTerm)
            XCTAssertEqual(config.grantDuration, limit.duration)
            XCTAssertEqual(config.grantDurationTitle, "长期（\(limit.title)）")
        }
        let vaults = #""vaults":[{"name":"work","path":"/v","key":"work"}]"#
        for damaged in [#""7d""#, #""""#, "7", "null", "{}", "true"] {
            try writeConfig("{\(vaults),\"maxGrantDuration\":\(damaged),\"grantDurationSeconds\":86400}")
            let config = try store.loadConfig()
            XCTAssertEqual(config.grantLimit, .ninetyDays, damaged)
            XCTAssertEqual(config.defaultGrantDuration, .oneDay, damaged)
            XCTAssertEqual(config.grantDuration, .oneDay, damaged)
            XCTAssertEqual(config.allVaults.count, 1, damaged)
        }
        for (json, choice, duration) in [
            (#""grantDurationLongTerm":true"#, DefaultGrantDuration.longTerm, GrantDuration.ninetyDays),
            (#""grantDurationLongTerm":true,"maxGrantDuration":"365d""#, .longTerm, .oneYear),
            (#""grantDurationLongTerm":true,"maxGrantDuration":"always""#, .longTerm, .always),
            (#""grantDurationLongTerm":true,"grantDurationSeconds":1800"#, .sevenDays, .sevenDays),
            (#""grantDurationLongTerm":"yes""#, .sevenDays, .sevenDays),
            (#""grantDurationLongTerm":false,"grantDurationSeconds":86400"#, .oneDay, .oneDay),
            (#""grantDurationSeconds":7200"#, .sevenDays, .sevenDays),
            (#""grantDurationSeconds":28800"#, .sevenDays, .sevenDays)
        ] {
            try writeConfig("{\(vaults),\(json)}")
            let loaded = try store.loadConfig()
            XCTAssertEqual(loaded.defaultGrantDuration, choice, json)
            XCTAssertEqual(loaded.grantDuration, duration, json)
        }
    }

    func testRestoringOnLaunchCanBeTurnedOff() throws {
        let store = KeyStore(directory: directory)
        XCTAssertTrue(KeyOtterConfig().restoresGrantsOnLaunch)
        for (name, isOn, note) in [("off", false, "关闭"), ("on", true, "开启")] {
            let output = try cli("config", "--restore-on-launch", name)
            XCTAssertEqual(output.status, 0, output.stderr)
            XCTAssertTrue(output.stdout.hasPrefix("启动时自动恢复已保存授权：\(note)，"), output.stdout)
            XCTAssertEqual(try store.loadConfig().restoreGrantsOnLaunch, isOn)
            XCTAssertEqual(try store.loadConfig().restoresGrantsOnLaunch, isOn)
        }
        XCTAssertEqual(try cli("config", "--restore-on-launch", "off", "--grant-ttl", "24h").status, 0)
        for value in ["yes", "ON", "true", ""] {
            let output = try cli("config", "--restore-on-launch", value)
            XCTAssertEqual(output.status, 2, value)
            XCTAssertTrue(output.stderr.hasPrefix("keyotter: --restore-on-launch 只能是 on 或 off\n"), output.stderr)
        }
        XCTAssertEqual(try cli("config", "--restore-on-launch").status, 2)
        XCTAssertFalse(try store.loadConfig().restoresGrantsOnLaunch, "unchanged")
        for damaged in [#""off""#, "0.5", "null", "{}", "[]"] {
            try writeConfig("{\"restoreGrantsOnLaunch\":\(damaged),\"grantDurationSeconds\":86400}")
            XCTAssertTrue(try store.loadConfig().restoresGrantsOnLaunch, damaged)
            XCTAssertEqual(try store.loadConfig().defaultGrantDuration, .oneDay, damaged)
        }
    }

    func testEveryScopeCanBePreferred() throws {
        XCTAssertEqual(KeyOtterConfig.selectableScopes, [.once, .session, .project, .host])
        let store = KeyStore(directory: directory)
        for scope in KeyOtterConfig.selectableScopes {
            let output = try cli("config", "--default-scope", scope.rawValue)
            XCTAssertEqual(output.stdout, "默认预选范围：\(scope.title)。普通读取按此范围预选；写入未指定 --scope 时默认预选仅本次，资产类密钥始终预选仅本次且不可选整个应用\n", output.stderr)
            XCTAssertEqual(try store.loadConfig().defaultScope, scope)
            XCTAssertEqual(try store.loadConfig().preselectedScope, scope)
        }
    }

    func testDamagedConfigIsNotOverwritten() throws {
        try writeConfig("{broken")
        let output = try cli("config", "--grant-ttl", "30m")
        XCTAssertEqual(output.status, 1)
        XCTAssertTrue(output.stderr.contains(directory + "/config.json"), output.stderr)
        XCTAssertEqual(try String(contentsOfFile: directory + "/config.json", encoding: .utf8), "{broken")
    }

    /// Two writers, one preference each: whatever one has just saved must survive the other.
    func testConcurrentChangesDoNotUndoEachOther() throws {
        let store = KeyStore(directory: directory)
        let lost = Recorder<String>()
        DispatchQueue.concurrentPerform(iterations: 2) { writer in
            for round in 0..<40 {
                let duration = DefaultGrantDuration.allCases[round % 3].finiteSeconds
                let scope = KeyOtterConfig.selectableScopes[round % 4]
                do {
                    try store.updateConfig { if writer == 0 { $0.grantDurationSeconds = duration } else { $0.defaultScope = scope } }
                    let saved = try store.loadConfig()
                    if writer == 0 ? saved.grantDurationSeconds != duration : saved.defaultScope != scope { lost.append("\(writer)/\(round)") }
                } catch { lost.append("\(error)") }
            }
        }
        XCTAssertEqual(lost.values, [])
        let mode = try FileManager.default.attributesOfItem(atPath: directory + "/.config.lock")[.posixPermissions] as? Int
        XCTAssertEqual(mode, 0o600)
    }

    func testAnotherProcessHoldingTheConfigIsReported() throws {
        let lock = open(directory + "/.config.lock", O_CREAT | O_RDWR | O_CLOEXEC, 0o600)
        XCTAssertEqual(flock(lock, LOCK_EX), 0)
        let blocked = try cli("config", "--grant-ttl", "30m")
        XCTAssertEqual(blocked.status, 1)
        XCTAssertTrue(blocked.stderr.contains("正在被其他程序修改"), blocked.stderr)
        close(lock)
        XCTAssertEqual(try cli("config", "--grant-ttl", "30m").status, 0)

        XCTAssertEqual(unlink(directory + "/.config.lock"), 0)
        XCTAssertEqual(symlink(directory + "/elsewhere", directory + "/.config.lock"), 0)
        XCTAssertEqual(try cli("config", "--grant-ttl", "24h").status, 1, "a link is not followed")
        XCTAssertFalse(FileManager.default.fileExists(atPath: directory + "/elsewhere"))
    }

    func testPreferencesCombineAndShowInStatus() throws {
        let store = KeyStore(directory: directory)
        try store.createUnboundKey(sealer: InMemoryKeySealer())
        let service = AgentService(store: store, sealer: InMemoryKeySealer(), sops: SopsAdapter(), trust: { _ in true })
        try service.start()
        defer { service.stop() }
        let initial = try cli("status").stdout
        XCTAssertTrue(initial.contains("默认预选时长：7 天（默认）；资产类密钥和写入最长 30 分钟\n最长授权上限：90 天（默认）\n默认预选范围：当前项目（默认）\n启动自动恢复：开启（默认）\n"), initial)

        let vaults = directory + "/vaults"
        try FileManager.default.createDirectory(atPath: vaults, withIntermediateDirectories: false)
        let combined = try cli("config", "--default-scope", "once", "--bind-vault", "default", "--vault-dir", vaults, "--grant-ttl", "30m")
        XCTAssertEqual(combined.stdout, """
        密钥库 default：\(vaults) · 主密钥 default
        默认预选时长：30 分钟，对之后的批准生效，已有授权不变
        默认预选范围：仅本次。普通读取按此范围预选；写入未指定 --scope 时默认预选仅本次，资产类密钥始终预选仅本次且不可选整个应用

        """, combined.stderr)
        let mode = try FileManager.default.attributesOfItem(atPath: store.configPath)[.posixPermissions] as? Int
        XCTAssertEqual(mode, 0o600)
        let changed = try cli("status").stdout
        XCTAssertTrue(changed.contains("密钥库 default（默认）：\(vaults) · 主密钥 default\n云同步 default：仅本地（未初始化 Git）\n默认预选时长：30 分钟\n最长授权上限：90 天（默认）\n默认预选范围：仅本次\n"), changed)

        XCTAssertEqual(try cli("config", "--grant-ttl", "max", "--max-grant-ttl", "365d", "--restore-on-launch", "off").status, 0)
        let longTerm = try cli("status").stdout
        XCTAssertTrue(longTerm.contains("\n启动自动恢复：关闭\n"), longTerm)
        XCTAssertTrue(longTerm.contains("默认预选时长：长期（365 天）；资产类密钥和写入最长 30 分钟\n最长授权上限：365 天\n"), longTerm)

        XCTAssertEqual(try cli("config", "--unbind-vault", "default", "--default-scope", "session", "--grant-ttl", "30m").status, 0)
        XCTAssertEqual(service.config.allVaults, [])
        XCTAssertEqual(service.config.preselectedScope, .session)
        XCTAssertEqual(service.config.grantDuration, .halfHour, "the running agent sees changes and keeps the rest")
    }

    func testMissingAgentIsExplained() throws {
        let output = try cli("status")
        XCTAssertEqual(output.status, 1)
        XCTAssertTrue(output.stderr.contains("KeyOtter.app 没有运行"))
    }
}
