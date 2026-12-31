import CryptoKit
import SwiftUI
import XCTest
@testable import KeyOtterApp
@testable import KeyOtterCore

/// Names and descriptions in `.keyotter.json`.
final class KeyMetaTests: TemporaryDirectoryTestCase {
    private var policyPath: String { directory + "/.keyotter.json" }
    private func load() throws -> RiskPolicy { try RiskPolicy.load(from: directory).policy }
    private func write(_ text: String) throws { try text.write(toFile: policyPath, atomically: true, encoding: .utf8) }
    private func text() throws -> String { try String(contentsOfFile: policyPath, encoding: .utf8) }

    func testTextIsTrimmedAndLimited() throws {
        let meta = try KeyMeta(name: " \n接口令牌\t", description: "  ")
        XCTAssertEqual(meta.name, "接口令牌")
        XCTAssertNil(meta.description)
        XCTAssertTrue(try KeyMeta(name: "", description: "\n").isEmpty)
        XCTAssertEqual(try KeyMeta(name: String(repeating: "名", count: 60), description: String(repeating: "述", count: 200)).name?.count, 60)
        XCTAssertThrowsError(try KeyMeta(name: String(repeating: "名", count: 61)))
        XCTAssertThrowsError(try KeyMeta(description: String(repeating: "述", count: 201)))
        XCTAssertThrowsError(try KeyMeta(name: "e" + String(repeating: "\u{301}", count: 60)), "one character, but any number of accents")
        for hidden in ["\n", "\r", "\t", "\0", "\u{1B}", "\u{202E}", "\u{200B}", "\u{2028}", "\u{A0}"] {
            XCTAssertThrowsError(try KeyMeta(name: "a\(hidden)b"), hidden.debugDescription)
            XCTAssertThrowsError(try KeyMeta(description: "a\(hidden)b"), hidden.debugDescription)
        }
    }

    func testOnlyWhatIsThereIsSaved() throws {
        try RiskPolicy.update(in: directory) {
            $0.setMeta(KeyMeta(), for: "NONE", in: "a.yaml")
            $0.setMeta(try KeyMeta(name: "甲"), for: "ONE", in: "a.yaml")
            $0.setMeta(try KeyMeta(name: "乙", description: "说明"), for: "TWO", in: "a.yaml")
        }
        XCTAssertEqual(try text(), """
        {
          "meta" : {
            "a.yaml" : {
              "ONE" : {
                "name" : "甲"
              },
              "TWO" : {
                "description" : "说明",
                "name" : "乙"
              }
            }
          },
          "version" : 1
        }

        """)
        try RiskPolicy.update(in: directory) { for key in ["ONE", "TWO"] { $0.setMeta(KeyMeta(), for: key, in: "a.yaml") } }
        XCTAssertEqual(try text(), "{\n  \"version\" : 1\n}\n")

        // Empty ones that someone typed are no reason to rewrite the file.
        let typed = #"{"version": 1, "meta": {"a.yaml": {"ONE": {"name": " "}, "TWO": {}}, "b.yaml": {}}}"#
        try write(typed)
        XCTAssertEqual(try load().meta, [:])
        try RiskPolicy.update(in: directory) { $0.setMeta(KeyMeta(), for: "ONE", in: "a.yaml") }
        XCTAssertEqual(try text(), typed)
    }

    func testDamagedNamesAreAnError() throws {
        for meta in [
            #"[]"#, #"{"a.yaml": {"ONE": "x"}}"#, #"{"a.yaml": {"ONE": {"name": 1}}}"#, #"{"a.yaml": {"ONE": {"title": "x"}}}"#,
            #"{"a.yaml": {"ONE": {"name": "a\nb"}}}"#, #"{"a.yaml": {"ONE": {"name": "\u202e"}}}"#,
            #"{"a.yaml": {"ONE": {"name": "\#(String(repeating: "x", count: 61))"}}}"#, #"{"a.yaml": {"ONE": {"description": "\#(String(repeating: "x", count: 201))"}}}"#,
            #"{"/a.yaml": {"ONE": {"name": "x"}}}"#, #"{"../a.yaml": {"ONE": {"name": "x"}}}"#, #"{"b/../a.yaml": {"ONE": {"name": "x"}}}"#
        ] {
            try write(#"{"version": 1, "meta": \#(meta)}"#)
            XCTAssertThrowsError(try load(), meta) { XCTAssertTrue($0.localizedDescription.contains("设置损坏"), meta) }
        }
        try write(#"{"version": 1, "metadata": {}}"#)
        XCTAssertThrowsError(try load()) { XCTAssertTrue($0.localizedDescription.contains("无法识别的字段")) }
        // A link that leads out of the directory.
        XCTAssertEqual(symlink("/private/tmp", directory + "/out"), 0)
        try write(#"{"version": 1, "meta": {"out/a.yaml": {"ONE": {"name": "x"}}}}"#)
        XCTAssertNoThrow(try load(), "nothing there yet, as for every other setting")
        XCTAssertEqual(mkdir(directory + "/real", 0o700), 0)
        try "".write(toFile: directory + "/real/a.yaml", atomically: true, encoding: .utf8)
        XCTAssertEqual(symlink(directory + "/real", directory + "/link"), 0)
        try write(#"{"version": 1, "meta": {"link/a.yaml": {"ONE": {"name": "x"}}}}"#)
        XCTAssertThrowsError(try load())
    }

    func testNamesGoWithTheirVariables() throws {
        var policy = RiskPolicy()
        for key in ["ONE", "TWO", "URL"] { policy.setMeta(try KeyMeta(name: key), for: key, in: "a.yaml") }
        policy.setMeta(try KeyMeta(name: "other"), for: "ONE", in: "b.yaml")
        policy.setConfig("u", for: "URL", in: "a.yaml")
        for level in [RiskLevel.asset, .standard, nil] { policy.apply(RiskChange(key: "ONE", level: level), to: "a.yaml") }
        XCTAssertEqual(policy.meta["a.yaml"]?.count, 3)
        policy.pruneMeta(of: "a.yaml", keeping: ["ONE"])
        XCTAssertEqual(policy.meta["a.yaml"]?.keys.sorted(), ["ONE", "URL"], "config variables are in no vault")
        policy.setConfig(nil, for: "URL", in: "a.yaml")
        policy.pruneMeta(of: "a.yaml", keeping: [])
        XCTAssertEqual(policy.meta.keys.sorted(), ["b.yaml"])
    }

    func testEachFieldFallsBackByItself() throws {
        let (saved, comment) = (try KeyMeta(name: "甲"), try KeyMeta(name: "乙", description: "说明"))
        XCTAssertEqual(saved.filled(from: comment), try KeyMeta(name: "甲", description: "说明"))
        XCTAssertEqual(KeyMeta().filled(from: comment), comment)
        XCTAssertEqual(saved.filled(from: nil), saved)
        XCTAssertEqual(MetaChange(try KeyMeta(name: "丙")).applied(to: comment), try KeyMeta(name: "丙", description: "说明"))
        XCTAssertEqual(MetaChange(clearsDescription: true).applied(to: comment), try KeyMeta(name: "乙"))
    }
}

/// Real `sops`, `age`, `keyotter` and socket. The agent runs in this process and decides by itself.
final class KeyMetaEndToEndTests: MultiKeyTestCase {
    private let presented = Recorder<ApprovalRequest>()
    private var service: AgentService!
    private var policyPath: String { personal + "/.keyotter.json" }
    private var prompts: Int { presented.values.count }
    private let demo = "# 名称：旧名\n# 用途：旧用途\n# 轮换：每季度\nONE: v\n# 用途：只有用途\nTWO: w\n"

    private func startService(deciding decision: ApprovalDecision = .once, sopsPath: String? = nil) throws {
        if try store.load("default") == nil { try addKey("default", vaultDirectory: personal) }
        service = AgentService(
            store: store, sealer: sealer,
            sops: SopsAdapter(helperPath: Self.cliPath, sopsPath: sopsPath, helperEnvironment: ["KEYOTTER_DATA_DIR": directory]),
            trust: { _ in true }, approvalTimeout: 20, now: monotonicNow,
            // The CLI is started without a shell, so the test process also plays what runs in the terminal: a session needs one.
            readChain: { pid in
                var chain = Self.chainBelowTests(pid)
                guard let host = chain.last, host.identity.pid == getpid() else { return chain }
                chain.insert(ProcessNode(identity: host.identity, ppid: host.identity.pid, path: "/usr/local/bin/worker"), at: chain.count - 1)
                return chain
            }
        )
        decide(decision)
        try service.start()
    }

    private func decide(_ decision: ApprovalDecision) {
        service.approvals.onPresent = { [presented, approvals = service.approvals] request in
            guard let request else { return }
            presented.append(request)
            approvals.decide(request.id, decision)
        }
    }

    override func tearDownWithError() throws {
        service?.stop()
        try super.tearDownWithError()
    }

    /// Like a vault that was written by hand, whose comments sops left readable.
    private func createCommentedVault(_ file: String, _ plain: String) throws {
        let path = personal + "/" + file
        let encrypted = try Subprocess(
            SopsAdapter.locate("sops"),
            ["--config", "/dev/null", "encrypt", "--age", store.key(named: "default").recipient, "--encrypted-regex", ".", "--filename-override", file],
            environment: ["HOME": "/var/empty"], input: SecretBuffer(text: plain)
        ).run()
        try encrypted.write(to: URL(fileURLWithPath: path))
    }

    private func set(_ key: String, _ options: String..., file: String = "a.yaml", value: String = "v") throws -> Output {
        try start(Self.cliPath, ["set", "--file", file, key] + options, input: value)()
    }
    private func meta(_ arguments: String...) throws -> Output { try start(Self.cliPath, ["meta"] + arguments)() }
    private func saved(_ key: String, file: String = "a.yaml") throws -> KeyMeta? { try RiskPolicy.load(from: personal).policy.meta[file]?[key] }
    private func policyText() -> String? { try? String(contentsOfFile: policyPath, encoding: .utf8) }
    private func digest(_ file: String = "a.yaml") throws -> Data { try VaultFile(path: personal + "/" + file).digest }

    private func assertFails(_ output: Output, _ status: Int32, _ part: String, line: UInt = #line) {
        XCTAssertEqual(output.status, status, output.stderr, line: line)
        XCTAssertTrue(output.stderr.contains(part), output.stderr, line: line)
    }

    func testNewVariablesNeedAName() throws {
        try startService()
        assertFails(try set("ONE"), 1, "--name '<可读名称>'")
        assertFails(try set("URL", "--risk", "config"), 1, "--name '<可读名称>'")
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: personal), [], "neither a vault nor settings")
        for options in [
            ["--name", ""], ["--name", "  "], ["--name="], ["--name"], ["--name", "--desc", "x"], ["--name", "a", "--name=b"], ["--name", "a", "--desc", ""],
            ["--name", String(repeating: "x", count: 61)], ["--name", "a", "--desc", String(repeating: "x", count: 201)], ["--name", "a\nb"], ["--name", "a\u{202E}b"]
        ] {
            XCTAssertEqual(try start(Self.cliPath, ["set", "--file", "a.yaml", "ONE"] + options, input: "v")().status, 2, "\(options)")
        }
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: personal), [])

        XCTAssertEqual(try set("ONE", "--name", "甲", "--desc", "说明").stderr, "")
        XCTAssertEqual(try set("URL", "--risk", "config", "--name=地址", "--desc=a=b").stderr, "")
        XCTAssertEqual(try saved("ONE"), try KeyMeta(name: "甲", description: "说明"))
        XCTAssertEqual(try saved("URL"), try KeyMeta(name: "地址", description: "a=b"))
        XCTAssertEqual(prompts, 0)
        // One more in a vault that exists, which has to be approved.
        assertFails(try set("TWO"), 1, "--name")
        XCTAssertEqual(prompts, 0, "not worth a prompt")
        XCTAssertEqual(try set("TWO", "--name", "乙").stderr, "")
        XCTAssertEqual(presented.values.last?.vaults.first?.meta, ["TWO": try KeyMeta(name: "乙")])
        XCTAssertEqual(try saved("TWO"), try KeyMeta(name: "乙"))
        // Replacing a value needs no name, and changes none.
        for key in ["ONE", "URL"] { XCTAssertEqual(try set(key, value: "new").stderr, "") }
        XCTAssertEqual(try saved("ONE"), try KeyMeta(name: "甲", description: "说明"))
        XCTAssertEqual(try saved("URL"), try KeyMeta(name: "地址", description: "a=b"))
        XCTAssertEqual(try set("ONE", "--name", "丙").stderr, "")
        XCTAssertEqual(try saved("ONE"), try KeyMeta(name: "丙", description: "说明"))
        XCTAssertFalse(try String(contentsOfFile: store.auditLog.path, encoding: .utf8).contains("说明"))
    }

    /// The agent does not rely on the command-line tool for the rule.
    func testTheAgentInsistsOnANameToo() throws {
        try startService()
        try createCommentedVault("a.yaml", demo)
        let client = AgentClient(socketPath: store.socketPath) { _ in true }
        for (key, risk) in [("TWO", RiskLevel?.none), ("NEW", nil), ("URL", .config)] {
            let response = try client.send(.set(file: personal + "/a.yaml", key: key, value: "v", meta: nil, risk: risk, hints: RequestHints()))
            guard case .failure(let message) = response else { return XCTFail("\(response)") }
            XCTAssertTrue(message.contains("--name"), message)
        }
        XCTAssertEqual(prompts, 0)
    }

    func testCommentsStandInForMissingNames() throws {
        try startService()
        try createCommentedVault("a.yaml", demo)
        XCTAssertEqual(try cli("keys", "--file", "a.yaml").stdout, "ONE\nTWO\n")
        XCTAssertEqual(try cli("keys", "--file", "a.yaml", "--desc").stdout, "ONE\t旧名\t旧用途\nTWO\t\t只有用途\n")
        XCTAssertEqual(try meta("--file", "a.yaml", "ONE").stdout, "名称：旧名（文件注释）\n描述：旧用途（文件注释）\n")
        XCTAssertEqual(try meta("--file", "a.yaml", "TWO").stdout, "名称：未填写\n描述：只有用途（文件注释）\n")

        // A name in a comment counts.
        XCTAssertEqual(try set("ONE", value: "new").stderr, "")
        XCTAssertEqual(presented.values.last?.vaults.first?.meta, ["ONE": try KeyMeta(name: "旧名", description: "旧用途")])
        XCTAssertNil(policyText())
        assertFails(try set("TWO", value: "new"), 1, "--name")
        assertFails(try set("TWO", "--desc", "x", value: "new"), 1, "--name")
        XCTAssertEqual(try set("TWO", "--name", "新名", value: "new").stderr, "")
        XCTAssertEqual(presented.values.last?.vaults.first?.meta, ["TWO": try KeyMeta(name: "新名", description: "只有用途")])
        XCTAssertEqual(try saved("TWO"), try KeyMeta(name: "新名"), "the description is not copied")
        XCTAssertEqual(try meta("--file", "a.yaml", "TWO").stdout, "名称：新名（.keyotter.json）\n描述：只有用途（文件注释）\n")

        // Reading never depends on a name.
        try createCommentedVault("b.yaml", "BARE: v\n")
        XCTAssertEqual(try cli("run", "--file", "a.yaml", "--file", "b.yaml", "--reason", "测试", "--", "/usr/bin/true").status, 0)
        let shown = try XCTUnwrap(presented.values.last?.vaults)
        XCTAssertEqual(shown.map(\.meta), [
            ["ONE": try KeyMeta(name: "旧名", description: "旧用途"), "TWO": try KeyMeta(name: "新名", description: "只有用途")], [:]
        ])
        let index = try service.quickFillIndex()
        XCTAssertEqual(index.entries.map(\.displayName), ["旧名", "新名", nil])
        XCTAssertEqual(index.search("只有").map(\.keyName), ["TWO"])
    }

    func testNothingIsSavedUnlessTheValueIs() throws {
        try startService(deciding: .deny)
        try createCommentedVault("a.yaml", demo)
        let before = try digest()
        assertFails(try set("ONE", "--name", "新名"), 1, "拒绝")
        XCTAssertEqual(presented.values.last?.vaults.first?.meta["ONE"]?.name, "新名")
        XCTAssertNil(policyText())
        service.stop()

        let broken = directory + "/broken-sops"
        try "#!/bin/sh\nfor a in \"$@\"; do [ \"$a\" = set ] && exit 9; done\nexec '\(SopsAdapter.locate("sops"))' \"$@\"\n"
            .write(toFile: broken, atomically: true, encoding: .utf8)
        XCTAssertEqual(chmod(broken, 0o755), 0)
        try startService(sopsPath: broken)
        assertFails(try set("ONE", "--name", "新名"), 1, "sops")
        XCTAssertNil(policyText())
        XCTAssertEqual(try digest(), before)
    }

    /// The value must not change either when its name cannot be saved.
    func testTheValueIsTakenBackWhenItsNameCannotBeSaved() throws {
        try startService()
        try createCommentedVault("a.yaml", demo)
        let before = try digest()
        let levels = try Vault(path: personal + "/a.yaml", config: store.loadConfig()).levels
        var isUndone = false
        XCTAssertThrowsError(try levels.saveMeta(MetaChange(try KeyMeta(name: "x")), of: "GONE") {} undo: { isUndone = true })
        XCTAssertTrue(isUndone)
        XCTAssertThrowsError(try levels.saveMeta(MetaChange(try KeyMeta(name: "x")), of: "ONE") { throw KeyOtterError("x") } undo: { XCTFail("nothing to undo") })
        try "{".write(toFile: policyPath, atomically: true, encoding: .utf8)
        assertFails(try set("ONE", "--name", "新名"), 1, "设置损坏")
        XCTAssertEqual(try digest(), before)
    }

    func testMetaChangesNeitherVaultNorGrants() throws {
        try startService(deciding: .allow(.session, .sevenDays))
        try createCommentedVault("a.yaml", demo)
        XCTAssertEqual(try cli("run", "--file", "a.yaml", "--reason", "测试", "--", "/usr/bin/true").status, 0)
        let (before, unseals) = (try digest(), sealer.recipients.values.count)
        XCTAssertEqual(service.status.grants.count, 1)

        assertFails(try meta("--file", "a.yaml", "TWO", "--desc", "x"), 1, "--name")
        assertFails(try meta("--file", "a.yaml", "TWO", "--clear-desc"), 1, "--name")
        assertFails(try meta("--file", "a.yaml", "GONE", "--name", "x"), 1, "没有「GONE」")
        assertFails(try meta("--file", "a.yaml", "GONE"), 1, "没有「GONE」")
        assertFails(try meta("--file", "gone.yaml", "ONE", "--name", "x"), 1, "找不到保险库")
        for options in [["--name", ""], ["--name", " "], ["--clear-name"], ["--desc", "x", "--clear-desc"], ["--desc", ""], ["extra"]] {
            XCTAssertEqual(try start(Self.cliPath, ["meta", "--file", "a.yaml", "ONE"] + options)().status, 2, "\(options)")
        }
        XCTAssertNil(policyText())

        XCTAssertEqual(try meta("--file", "a.yaml", "TWO", "--name", "乙", "--desc", "新说明").stdout, "名称：乙（.keyotter.json）\n描述：新说明（.keyotter.json）\n")
        XCTAssertEqual(try meta("--file", "a.yaml", "TWO", "--name", "丙").stderr, "")
        XCTAssertEqual(try saved("TWO"), try KeyMeta(name: "丙", description: "新说明"))
        let cleared = try meta("--file", "a.yaml", "TWO", "--clear-desc")
        XCTAssertEqual(cleared.stdout, "名称：丙（.keyotter.json）\n描述：只有用途（文件注释）\n")
        XCTAssertTrue(cleared.stderr.contains("文件注释"), "says why there still is one")
        XCTAssertEqual(try saved("TWO"), try KeyMeta(name: "丙"))

        XCTAssertEqual(try digest(), before)
        XCTAssertEqual(service.status.grants.count, 1)
        XCTAssertEqual([prompts, sealer.recipients.values.count], [1, unseals])
        // Works without the app as well.
        service.stop()
        XCTAssertEqual(try meta("--file", "a.yaml", "ONE", "--name", "甲").status, 0)
    }

    func testMetaMustSayWhereToWrite() throws {
        try setUpBothKeys()
        try createVault(personal + "/a.yaml", for: defaultKey)
        try createVault(work + "/a.yaml", for: workKey)
        assertFails(try meta("--file", "a.yaml", "ONE", "--name", "x"), 1, "meta 必须用 -v")
        assertFails(try meta("--file", "a.yaml", "ONE", "--name", ""), 2, "--name 不能为空")
        XCTAssertEqual(try meta("--file", "a.yaml", "ONE").status, 0, "reading may fall back")
        XCTAssertEqual(try meta("-v", "work", "--file", "a.yaml", "ONE", "--name", "x").status, 0)
        XCTAssertNil(policyText())
        XCTAssertEqual(try meta("--file", personal + "/a.yaml", "ONE", "--name", "y").status, 0)
        XCTAssertEqual(try saved("ONE")?.name, "y")
        try createVault(directory + "/loose/a.yaml", for: defaultKey)
        assertFails(try meta("--file", directory + "/loose/a.yaml", "ONE", "--name", "x"), 1, "名称和描述只能用于已绑定")
    }

    /// Outside every vault directory there is no `.keyotter.json`, but the approval window still shows the name.
    func testVaultsElsewhereDoNotKeepTheName() throws {
        try startService()
        let path = directory + "/loose.yaml"
        assertFails(try set("ONE", file: path), 1, "--name")
        for prompt in [0, 1] {
            let output = try set("ONE", "--name", "甲", file: path)
            XCTAssertEqual(output.status, 0, output.stderr)
            XCTAssertTrue(output.stdout.contains("名称和描述没有保存"), output.stdout)
            XCTAssertEqual(prompts, prompt)
        }
        XCTAssertEqual(presented.values.last?.vaults.first?.meta["ONE"]?.name, "甲")
    }

    func testNamesSurviveEveryChangeOfLevel() throws {
        for file in ["a.yaml", "a.env"] {
            if service == nil { try startService() }
            try createCommentedVault(file, file == "a.yaml" ? demo : demo.replacingOccurrences(of: ": ", with: "="))
            let shown = { (key: String) in try self.meta("--file", file, key).stdout }
            for level in ["asset", "standard", "config", "standard", "config"] {
                XCTAssertEqual(try cli("risk", "--file", file, "ONE", level).status, 0, level)
                let expected = try level == "config" || (saved("ONE", file: file)) != nil ? ".keyotter.json" : "文件注释"
                XCTAssertEqual(try shown("ONE"), "名称：旧名（\(expected)）\n描述：旧用途（\(expected)）\n", level)
                // sops leaves the comments of a deleted variable above the next one.
                XCTAssertEqual(try shown("TWO"), "名称：未填写\n描述：只有用途（文件注释）\n", level)
            }
            let text = try String(contentsOfFile: personal + "/" + file, encoding: .utf8)
            XCTAssertFalse(text.contains("旧名"))
            XCTAssertTrue(text.contains("轮换：每季度"), "other comments are not ours to delete")
            // The last one takes the vault with it, but stays a variable.
            XCTAssertEqual(try cli("risk", "--file", file, "TWO", "config").status, 0)
            XCTAssertFalse(FileManager.default.fileExists(atPath: personal + "/" + file))
            XCTAssertEqual(try saved("TWO", file: file), try KeyMeta(description: "只有用途"))
        }
    }

    func testNamesOfDeletedVariablesAreForgotten() throws {
        try startService()
        try createCommentedVault("a.yaml", demo)
        for key in ["ONE", "TWO"] { XCTAssertEqual(try meta("--file", "a.yaml", key, "--name", key).status, 0) }
        try createCommentedVault("a.yaml", "TWO: w\n")
        XCTAssertEqual(try cli("risk", "--file", "a.yaml", "TWO", "asset").status, 0)
        XCTAssertNil(try saved("ONE"))
        XCTAssertEqual(try saved("TWO")?.name, "TWO")
    }

    /// Every way to change a level shows what the variable is called.
    func testLevelRequestsShowNames() throws {
        try startService(deciding: .deny)
        try createCommentedVault("prod.yaml", demo)
        _ = try cli("risk", "--file", "prod.yaml", "ONE", "standard")
        XCTAssertEqual(presented.values.last?.vaults.first?.meta["ONE"]?.name, "旧名")
        XCTAssertEqual(presented.values.last?.vaults.first?.assetKeys, ["ONE"])
        XCTAssertEqual(try set("URL", "--risk", "config", "--name", "地址", file: "prod.yaml").status, 0)
        _ = try cli("risk", "--file", "prod.yaml", "URL", "standard")
        XCTAssertEqual(presented.values.last?.vaults.first?.meta, ["URL": try KeyMeta(name: "地址")])
        XCTAssertEqual(presented.values.last?.vaults.first?.assetKeys, [])
        XCTAssertEqual(prompts, 2)
    }
}

/// Lays the approval window out without showing it.
@MainActor
final class KeyMetaWindowTests: XCTestCase {
    private func request(_ vaults: [VaultSummary]) -> ApprovalRequest {
        ApprovalRequest(
            operation: .read, vaults: vaults, tier: .staging, command: ["/usr/bin/true"],
            chain: [processNode(9, 8, "/x/keyotter"), processNode(8, 1, "/x/claude", ["claude"])], keyName: "default", home: "/Users/demo"
        )
    }

    private func vaults(_ count: Int, _ keys: Int, name: String? = "名称", description: String? = "一句话说明") throws -> [VaultSummary] {
        try (0..<count).map { vault in
            let names = (0..<keys).map { "VARIABLE_\(vault)_\($0)" }
            let meta = try KeyMeta(name: name, description: description)
            return VaultSummary(path: "/v/\(vault)/staging.yaml", keys: names, meta: Dictionary(uniqueKeysWithValues: names.map { ($0, meta) }))
        }
    }

    private func height(_ vaults: [VaultSummary], maximum: CGFloat = .infinity, showsDetails: Bool = false) -> CGFloat {
        let size = NSHostingView(rootView: ApprovalView(request: request(vaults), showsDetails: showsDetails, maximumHeight: maximum) { _ in }).fittingSize
        XCTAssertEqual(size.width, 520)
        return size.height
    }

    func testFewVariablesTakeOnlyTheRoomTheyNeed() throws {
        let heights = try (1...3).map { height(try vaults(1, $0)) }
        XCTAssertLessThan(heights[0], heights[1])
        XCTAssertLessThan(heights[1], heights[2])
        XCTAssertLessThan(heights[2], 608)
        XCTAssertLessThan(height(try vaults(1, 3, description: nil)), heights[2] - 30, "no empty second line")
        XCTAssertEqual(height(try vaults(1, 3, name: nil, description: nil)), heights[2], accuracy: 12)
    }

    func testManyVariablesScroll() throws {
        let full = height(try vaults(5, 7))
        XCTAssertLessThan(full, 780)
        for (count, keys) in [(5, 9), (1, 31), (1, 41), (3, 1000)] { XCTAssertEqual(height(try vaults(count, keys)), full, accuracy: 40, "\(count) \(keys)") }
        for maximum: CGFloat in [620, 700, 900] {
            for showsDetails in [false, true] {
                XCTAssertLessThanOrEqual(height(try vaults(5, 9), maximum: maximum, showsDetails: showsDetails), maximum)
            }
        }
    }

    /// The scroll views themselves, because a list that is squeezed to nothing has a fine window around it.
    func testEveryVariableIsInTheListAndTheListIsVisible() throws {
        func scrollViews(_ view: NSView) -> [NSScrollView] { (view as? NSScrollView).map { [$0] } ?? view.subviews.flatMap(scrollViews) }
        for (maximum, showsDetails) in [(CGFloat.infinity, false), (920, true), (680, true)] {
            let host = NSHostingView(rootView: ApprovalView(request: request(try vaults(5, 9)), showsDetails: showsDetails, maximumHeight: maximum) { _ in })
            let window = NSWindow(contentRect: NSRect(origin: .zero, size: host.fittingSize), styleMask: .titled, backing: .buffered, defer: true)
            window.contentView = host
            RunLoop.main.run(until: Date(timeIntervalSinceNow: 0.2))
            host.layoutSubtreeIfNeeded()
            let views = scrollViews(host)
            XCTAssertEqual(views.count, showsDetails ? 2 : 1)
            let list = try XCTUnwrap(views.first)
            XCTAssertGreaterThan(list.frame.height, 80)
            XCTAssertGreaterThan(try XCTUnwrap(list.documentView).frame.height, 45 * 30, "nothing is left out")
            XCTAssertEqual(views.map(\.scrollerStyle), views.map { _ in .overlay }, "the other style has a white track")
            XCTAssertFalse(window.isVisible)
        }
    }

    func testHostileTextStaysHarmless() throws {
        // Whatever gets here has been through `KeyMeta`, but the window does not rely on it.
        let comment = KeyMeta(comment: (String(repeating: "\u{202E}很长", count: 500), String(repeating: "x\u{2028}", count: 500)))
        XCTAssertEqual(comment.name?.unicodeScalars.count, 60)
        XCTAssertTrue(comment.name?.hasPrefix("\\u{202e}很长") == true)
        XCTAssertTrue(comment.name?.hasSuffix("…") == true)
        XCTAssertEqual(comment.description?.unicodeScalars.count, 200)
        XCTAssertNoThrow(try KeyMeta(name: comment.name, description: comment.description), "can be saved as it is")
        let long = VaultSummary(path: "/v/a.yaml", keys: [String(repeating: "LONG_", count: 60)], meta: [String(repeating: "LONG_", count: 60): comment])
        XCTAssertLessThan(height([long]), 780)
    }

    func testOverviewCountsEveryVariable() throws {
        var vaults = try vaults(2, 2)
        XCTAssertEqual(ApprovalSummary(request(vaults)).overview, "共 2 个保险库 · 4 个变量")
        XCTAssertNil(ApprovalSummary(request(vaults)).overlapNote)
        vaults.append(VaultSummary(path: "/v/c.yaml", keys: vaults[0].keys))
        XCTAssertEqual(ApprovalSummary(request(vaults)).overview, "共 3 个保险库 · 6 个变量")
        XCTAssertEqual(ApprovalSummary(request(vaults)).overlapNote, "同名变量以后面的文件为准")
        XCTAssertTrue(ApprovalSummary(request(vaults)).note(for: .session, lasting: .halfHour).contains("这 6 个变量"))
    }

    func testTheWindowStaysOnTheScreen() {
        let screen = NSRect(x: 0, y: 60, width: 1280, height: 700)
        let origin = { (y: CGFloat, height: CGFloat) in ApprovalWindow.origin(of: NSRect(x: 10, y: y, width: 520, height: height), on: screen) }
        XCTAssertEqual(origin(100, 500), NSPoint(x: 10, y: 100))
        XCTAssertEqual(origin(-80, 650), NSPoint(x: 10, y: 60), "grew downwards")
        XCTAssertEqual(origin(300, 600), NSPoint(x: 10, y: 160))
        XCTAssertEqual(origin(300, 900), NSPoint(x: 10, y: 60), "the buttons are at the bottom")
    }

    /// The whole content is in the window, down to the buttons, which come last.
    private func assertFits(_ panel: NSPanel, _ host: NSHostingController<ApprovalView>, maximum: CGFloat, line: UInt = #line) {
        let content = panel.contentRect(forFrameRect: panel.frame).size
        let needed = host.sizeThatFits(in: NSSize(width: 520, height: CGFloat.greatestFiniteMagnitude))
        XCTAssertEqual(content.width, 520, line: line)
        XCTAssertGreaterThan(content.height, 400, line: line)
        XCTAssertEqual(content.height, needed.height, accuracy: 1, line: line)
        XCTAssertEqual(host.view.frame.size, content, line: line)
        XCTAssertLessThanOrEqual(panel.frame.height, maximum, line: line)
    }

    /// Without `sizingOptions` SwiftUI never resizes the window, like macOS 15 before it is presented.
    func testWindowIsSizedWithoutWaitingForSwiftUI() throws {
        let style: NSWindow.StyleMask = [.titled, .closable, .utilityWindow]
        let titleBar = NSPanel.frameRect(forContentRect: .zero, styleMask: style).height
        for maximum: CGFloat in [620, 720, 900] {
            let host = NSHostingController(rootView: ApprovalView(request: request(try vaults(5, 9)), maximumHeight: maximum - titleBar) { _ in })
            host.sizingOptions = []
            let panel = NSPanel(contentViewController: host)
            panel.styleMask = style
            panel.setContentSize(NSSize(width: 1, height: 1))
            RunLoop.main.run(until: Date(timeIntervalSinceNow: 0.05))
            XCTAssertEqual(panel.contentLayoutRect, NSRect(x: 0, y: 0, width: 1, height: 1), "nothing else resizes it")
            ApprovalWindow.fit(panel, to: host)
            assertFits(panel, host, maximum: maximum)
            XCTAssertFalse(panel.isVisible)
        }
    }

    func testRealWindowFitsTheScreen() throws {
        let queue = ApprovalQueue()
        let window = ApprovalWindow(queue: queue) {}
        var shown: NSPanel?
        window.present = { shown = $0 }
        queue.onPresent?(request(try vaults(5, 9)))
        let deadline = Date(timeIntervalSinceNow: 5)
        while shown == nil, Date() < deadline { RunLoop.main.run(until: Date(timeIntervalSinceNow: 0.05)) }
        let panel = try XCTUnwrap(shown)
        XCTAssertFalse(panel.isVisible)
        let host = try XCTUnwrap(panel.contentViewController as? NSHostingController<ApprovalView>)
        assertFits(panel, host, maximum: NSScreen.main?.visibleFrame.height ?? 720)
        queue.onPresent?(nil)
        RunLoop.main.run(until: Date(timeIntervalSinceNow: 0.05))
    }

    func testQuickFillFindsAndShowsNames() {
        let entry = { (key: String, name: String?, description: String?) in
            VaultKeyEntry(vaultRelativePath: "web/dev.yaml", fullPath: "/v/web/dev.yaml", keyName: key, tier: .dev, displayName: name, description: description)
        }
        let entries = [entry("ALPHA", "接口令牌", "只读权限"), entry("BETA", nil, "令牌的备份"), entry("GAMMA", nil, nil)]
        let index = VaultIndex(entries: entries, vaultNames: ["default"])
        XCTAssertEqual(index.search("令牌").map(\.keyName), ["ALPHA", "BETA"], "names before descriptions")
        XCTAssertEqual(index.search("只读 alpha").map(\.keyName), ["ALPHA"])
        XCTAssertEqual(index.search("web").count, 3)
        XCTAssertEqual(index.search("只限"), [], "descriptions match as they are written")
        XCTAssertEqual(QuickFillView.subtitle(entries[0], showsVault: false), "web / dev · 只读权限")
        XCTAssertEqual(QuickFillView.subtitle(entries[2], showsVault: false), "web / dev")
    }
}
