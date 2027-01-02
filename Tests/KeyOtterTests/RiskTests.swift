import SwiftUI
import XCTest
@testable import KeyOtterApp
@testable import KeyOtterCore

final class RiskPolicyTests: TemporaryDirectoryTestCase {
    private var vaults: String { directory + "/vaults" }
    private var policyPath: String { vaults + "/.keyotter.json" }
    private var config = KeyOtterConfig()

    override func setUpWithError() throws {
        try super.setUpWithError()
        try FileManager.default.createDirectory(atPath: vaults, withIntermediateDirectories: false)
        try config.bind(VaultBinding("default", vaults))
    }

    private func risk(_ path: String, tier: EnvironmentTier? = nil) throws -> FileRisk {
        try FileRisk(path: path, tier: tier ?? EnvironmentTier(vaultPath: path), config: config)
    }

    private func write(_ text: String, mode: mode_t = 0o644) throws {
        try text.write(toFile: policyPath, atomically: true, encoding: .utf8)
        XCTAssertEqual(chmod(policyPath, mode), 0)
    }

    func testDefaultLevels() throws {
        for (path, level) in [
            ("prod/eu/db.yaml", RiskLevel.asset), ("app/prod.yaml", .asset), ("a/production/b/c/d.yaml", .asset), ("api-prod.env", .asset),
            ("shared/observability.yaml", .standard), ("app/dev.yaml", .standard), ("app/staging.yaml", .standard), ("app/product.yaml", .standard)
        ] {
            let risk = try risk(vaults + "/" + path)
            XCTAssertEqual(risk.level(of: "K"), level, path)
            XCTAssertEqual(risk.resolve("K").source, .standard)
        }
        // Outside, a directory further up says nothing about the file.
        XCTAssertEqual(try risk("/prod/web/x.yaml").level(of: "K"), .standard)
        XCTAssertEqual(try risk("/v/web/prod.yaml").level(of: "K"), .asset)
        XCTAssertThrowsError(try risk("/v/web/prod.yaml").requireConfigurable())
        // As for a link called `prod.yaml` that leads to `dev.yaml`.
        XCTAssertEqual(try risk(vaults + "/app/dev.yaml", tier: .prod).level(of: "K"), .asset)
        XCTAssertLessThan(RiskLevel.standard, .asset)
    }

    func testVariableBeatsFileBeatsDefault() throws {
        try write(#"{"version": 1, "files": {"app/prod.yaml": "standard", "shared/a.yaml": "asset"}, "keys": {"app/prod.yaml": {"A": "asset"}, "shared/a.yaml": {"B": "standard"}}}"#)
        let (prod, shared) = (try risk(vaults + "/app/prod.yaml"), try risk(vaults + "/shared/a.yaml"))
        XCTAssertEqual([prod.level(of: "A"), prod.level(of: "B")], [.asset, .standard])
        XCTAssertEqual([shared.level(of: "A"), shared.level(of: "B")], [.asset, .standard])
        XCTAssertEqual([prod.resolve("A").source, prod.resolve("B").source], [.key, .file])
        XCTAssertEqual(try risk(vaults + "/other/a.yaml").level(of: "A"), .standard)
    }

    func testDamagedSettingsAreNeverIgnored() throws {
        let valid = #"{"version": 1, "files": {"a.yaml": "asset"}}"#
        for text in [
            "", "{", "[]", "{}", #"{"version": 2}"#, #"{"version": 1, "files": {"a.yaml": "high"}}"#, #"{"version": 1, "file": {}}"#,
            #"{"version": 1, "keys": {"a.yaml": "asset"}}"#, #"{"version": 1, "files": {"/a.yaml": "asset"}}"#,
            #"{"version": 1, "files": {"x/../a.yaml": "asset"}}"#, "<<<<<<< HEAD\n" + valid
        ] {
            try write(text)
            XCTAssertThrowsError(try risk(vaults + "/a.yaml"), text) { XCTAssertTrue($0.localizedDescription.contains("危险等级设置损坏"), text) }
        }
        for mode: mode_t in [0o664, 0o646, 0o666] {
            try write(valid, mode: mode)
            XCTAssertThrowsError(try risk(vaults + "/a.yaml"), String(mode, radix: 8))
        }
        for mode: mode_t in [0o600, 0o644] {
            try write(valid, mode: mode)
            XCTAssertEqual(try risk(vaults + "/a.yaml").level(of: "K"), .asset)
        }
        XCTAssertEqual(rename(policyPath, directory + "/elsewhere"), 0)
        XCTAssertEqual(symlink(directory + "/elsewhere", policyPath), 0)
        XCTAssertThrowsError(try risk(vaults + "/a.yaml"), "a link is not followed")
        unlink(policyPath)
        XCTAssertEqual(mkdir(policyPath, 0o700), 0)
        XCTAssertThrowsError(try risk(vaults + "/a.yaml"))
    }

    func testSettingInAnotherSpellingIsAnError() throws {
        XCTAssertEqual(FileManager.default.createFile(atPath: vaults + "/billing.yaml", contents: Data()), true)
        try XCTSkipIf(access(vaults + "/Billing.yaml", F_OK) != 0, "case-sensitive volume")
        try write(#"{"version": 1, "files": {"Billing.yaml": "asset"}}"#)
        XCTAssertThrowsError(try risk(vaults + "/billing.yaml")) { XCTAssertTrue($0.localizedDescription.contains("Billing.yaml")) }
    }

    func testSavedNamesReadEachVaultOnce() throws {
        let other = directory + "/other"
        try FileManager.default.createDirectory(atPath: other, withIntermediateDirectories: false)
        try config.bind(VaultBinding("other", other))
        try write(#"{"version": 1, "meta": {"a.yaml": {"A": {"name": "甲"}, "B": {"description": "乙"}}, "x/a.yaml": {"A": {"name": "丙"}}}}"#)
        let loaded = Recorder<String>()
        var names = SavedKeyNames(config: config) {
            loaded.append($0)
            guard $0 != other else { throw KeyOtterError("damaged") }
            return try RiskPolicy.load(from: $0).policy
        }
        for _ in 0..<3 {
            XCTAssertEqual(names.names(of: ["A", "B", "C"], inVault: vaults + "/a.yaml"), ["A": "甲"])
            XCTAssertEqual(names.names(of: ["A"], inVault: vaults + "/x/a.yaml"), ["A": "丙"])
            XCTAssertEqual(names.names(of: ["A"], inVault: vaults + "/b.yaml"), [:])
            XCTAssertEqual(names.names(of: ["A"], inVault: other + "/a.yaml"), [:])
            XCTAssertEqual(names.names(of: ["A"], inVault: "/elsewhere/a.yaml"), [:])
        }
        XCTAssertEqual(loaded.values, [vaults, other], "a failure is remembered as well")
    }

    func testSavedNamesFallBackToTheCommentsOfTheVault() throws {
        let text = "# 名称：注释甲\nA: ENC[x]\n# Name: 注释乙\nB: ENC[y]\n# 用途：只有用途\nC: ENC[z]\nsops:\n    mac: m\n"
        let (inside, damaged, outside) = (vaults + "/a.yaml", vaults + "/b.yaml", directory + "/outside.yaml")
        for path in [inside, outside] { try text.write(toFile: path, atomically: true, encoding: .utf8) }
        try "# 名称：甲\nA: {\n".write(toFile: damaged, atomically: true, encoding: .utf8)
        try write(#"{"version": 1, "meta": {"a.yaml": {"A": {"name": "甲"}, "B": {"description": "乙的用途"}}, "b.yaml": {"B": {"name": "乙"}}}}"#)
        let read = Recorder<String>()
        let build = { [config] in
            SavedKeyNames(config: config, loadComments: {
                read.append($0)
                return (try? VaultFile(path: $0))?.comments
            })
        }
        var names = build()
        XCTAssertEqual(names.names(of: ["A"], inVault: inside), ["A": "甲"])
        XCTAssertEqual(read.values, [], "every name is saved, so the vault is not read")
        for _ in 0..<3 {
            XCTAssertEqual(names.names(of: ["A", "B", "C", "D"], inVault: inside), ["A": "甲", "B": "注释乙"])
            XCTAssertEqual(names.names(of: ["A", "B"], inVault: outside), ["A": "注释甲", "B": "注释乙"], "not in a bound directory")
            XCTAssertEqual(names.names(of: ["A", "B"], inVault: damaged), ["B": "乙"], "what is saved stays")
            XCTAssertEqual(names.names(of: ["A"], inVault: vaults + "/missing.yaml"), [:])
        }
        XCTAssertEqual(read.values, [inside, outside, damaged, vaults + "/missing.yaml"], "each one once, failures included")
        // The comments are still there when the settings cannot be read.
        try write("{")
        names = build()
        XCTAssertEqual(names.names(of: ["A", "B"], inVault: inside), ["A": "注释甲", "B": "注释乙"])
        XCTAssertThrowsError(try risk(inside), "only the names are forgiving")
    }

    func testFileIsTidyAndKeepsItsMode() throws {
        try RiskPolicy.update(in: vaults) {
            $0.apply(RiskChange(key: "B", level: .asset), to: "x/a.yaml")
            $0.apply(RiskChange(key: nil, level: .asset), to: "x/a.yaml")
        }
        let mode = { try FileManager.default.attributesOfItem(atPath: self.policyPath)[.posixPermissions] as? Int }
        XCTAssertEqual(try mode(), 0o644)
        XCTAssertEqual(try String(contentsOfFile: policyPath, encoding: .utf8), """
        {
          "files" : {
            "x/a.yaml" : "asset"
          },
          "keys" : {
            "x/a.yaml" : {
              "B" : "asset"
            }
          },
          "version" : 1
        }

        """)
        XCTAssertEqual(chmod(policyPath, 0o600), 0)
        try RiskPolicy.update(in: vaults) {
            $0.apply(RiskChange(key: "B", level: nil), to: "x/a.yaml")
            $0.apply(RiskChange(key: nil, level: nil), to: "x/a.yaml")
        }
        XCTAssertEqual(try mode(), 0o600)
        XCTAssertEqual(try String(contentsOfFile: policyPath, encoding: .utf8), "{\n  \"version\" : 1\n}\n")
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: vaults), [".keyotter.json"], "no lock or temporary files")
        unlink(policyPath)
        try RiskPolicy.update(in: vaults) { $0.apply(RiskChange(key: nil, level: nil), to: "x/a.yaml") }
        XCTAssertNotEqual(access(policyPath, F_OK), 0, "nothing to save")
    }

    func testEveryWayToLowerIsNoticed() throws {
        try write(#"{"version": 1, "files": {"app/dev.yaml": "asset"}, "keys": {"app/dev.yaml": {"A": "asset", "B": "standard"}, "app/x.yaml": {"A": "asset"}}}"#)
        let lowered = { (file: String, key: String?, level: RiskLevel?) in
            try self.risk(self.vaults + "/" + file).lowered(by: RiskChange(key: key, level: level), keys: ["A", "B", "C"])
        }
        XCTAssertEqual(try lowered("app/dev.yaml", "A", .standard), ["A"])
        XCTAssertNil(try lowered("app/dev.yaml", "A", nil), "the file is still asset")
        XCTAssertEqual(try lowered("app/dev.yaml", nil, .standard), ["C"])
        XCTAssertEqual(try lowered("app/dev.yaml", nil, nil), ["C"])
        XCTAssertEqual(try lowered("app/dev.yaml", "NEW", .standard), ["NEW"])
        XCTAssertNil(try lowered("app/dev.yaml", "B", nil), "raises it")
        XCTAssertEqual(try lowered("app/x.yaml", "A", nil), ["A"])
        XCTAssertNil(try lowered("app/x.yaml", nil, .asset))
        XCTAssertNil(try lowered("app/x.yaml", nil, .standard))
        XCTAssertEqual(try lowered("app/prod.yaml", nil, .standard), ["A", "B", "C"])
        XCTAssertEqual(try lowered("prod/eu/db.yaml", "A", .standard), ["A"])
    }
}

/// The approval request and window for both levels, laid out without showing anything.
@MainActor
final class RiskWindowTests: XCTestCase {
    private func request(
        _ operation: VaultOperation = .read, risk: RiskLevel, tier: EnvironmentTier = .dev, lowersRisk: Bool = false,
        duration: GrantDuration = .sevenDays, project: String = "webapp"
    ) -> ApprovalRequest {
        ApprovalRequest(
            operation: operation, vaults: [.init(path: "/Users/demo/vaults/webapp/dev.yaml", keys: ["STRIPE_API_KEY", "DB_URL"], vaultName: "default")],
            tier: tier, risk: risk, lowersRisk: lowersRisk, command: ["/usr/bin/true"],
            chain: [
                processNode(30, 20, "/Applications/KeyOtter.app/Contents/Helpers/keyotter", cwd: "/Users/demo/projects/\(project)"),
                processNode(20, 10, "/opt/bin/claude", ["claude"]), processNode(10, 1, "/Applications/Orca.app/Contents/MacOS/Orca")
            ],
            bindings: [VaultBinding("default", "/Users/demo/vaults")], keyName: "default", grantDuration: duration, home: "/Users/demo"
        )
    }

    private func allowed(_ request: ApprovalRequest) -> (scopes: [GrantScope], durations: [GrantDuration]) {
        (GrantScope.allCases.filter(request.allows), GrantDuration.allCases.filter(request.allows))
    }

    func testWhatEachLevelAllows() {
        let read = request(risk: .standard)
        XCTAssertEqual(allowed(read).scopes, GrantScope.allCases)
        XCTAssertEqual(read.durationOptions, [.halfHour, .oneDay, .sevenDays, .ninetyDays])
        XCTAssertEqual(allowed(read).durations, [.halfHour, .oneDay, .sevenDays, .ninetyDays])
        let view = ApprovalView(request: read) { _ in }
        XCTAssertEqual(view.unavailableReason(GrantDuration.oneYear), "当前偏好限制普通读取最长 90 天")
        XCTAssertEqual(view.unavailableReason(GrantDuration.always), "当前偏好限制普通读取最长 90 天")
        XCTAssertEqual(read.grantDuration, .sevenDays)
        XCTAssertEqual(read.initialScope, .project)
        XCTAssertNil(ApprovalSummary(read).warning)
        XCTAssertEqual(ApprovalSummary(read).confirmation(for: .session, lasting: .sevenDays), "Touch ID 放行 (7d)")

        for tier in [EnvironmentTier.dev, .prod] {
            let asset = request(risk: .asset, tier: tier)
            XCTAssertEqual(allowed(asset).scopes, [.once, .session, .project])
            XCTAssertEqual(asset.durationOptions, [.halfHour, .oneDay, .sevenDays, .ninetyDays])
            XCTAssertEqual(allowed(asset).durations, [.halfHour])
            XCTAssertEqual(asset.grantDuration, .halfHour)
            XCTAssertEqual(asset.initialScope, .once)
            XCTAssertEqual(ApprovalView(request: asset) { _ in }.unavailableReason(.oneDay), "资产类密钥免弹时长最长 30 分钟")
            XCTAssertEqual(ApprovalSummary(asset).warning, "这是资产类密钥，锁屏即清空授权，请核对命令后再放行。")
            XCTAssertTrue(ApprovalSummary(asset).note(for: .session, lasting: .halfHour).hasSuffix("免弹窗，锁屏即失效。"))
        }

        let write = request(.write, risk: .standard)
        XCTAssertEqual(write.durationOptions, [.halfHour, .oneDay, .sevenDays, .ninetyDays])
        XCTAssertEqual(allowed(write).durations, [.halfHour])
        XCTAssertEqual(write.grantDuration, .halfHour)
        XCTAssertEqual(ApprovalView(request: write) { _ in }.unavailableReason(.oneDay), "写入授权最长 30 分钟")
        XCTAssertTrue(ApprovalSummary(write).note(for: .session, lasting: .halfHour).hasSuffix("免弹窗，锁屏即失效。"))

        for operation in [VaultOperation.risk, .write] {
            let lowering = request(operation, risk: .asset, lowersRisk: true)
            XCTAssertEqual(allowed(lowering).scopes, [.once])
            XCTAssertEqual(allowed(lowering).durations, [])
            XCTAssertEqual(lowering.initialScope, .once)
            XCTAssertTrue(ApprovalSummary(lowering).title.contains("降低"))
            XCTAssertTrue(ApprovalSummary(lowering).authenticationReason.contains("降为普通"))
        }
    }

    func testLoweringNeverPromisesAGrant() {
        let notes = { (operation: VaultOperation) in
            let summary = ApprovalSummary(self.request(operation, risk: .asset, lowersRisk: true))
            return Set(GrantScope.allCases.flatMap { scope in GrantDuration.allCases.map { summary.note(for: scope, lasting: $0) } })
        }
        XCTAssertEqual(notes(.risk), ["仅确认这一次危险等级修改，不保留免弹授权，验证后立即清内存。"])
        XCTAssertEqual(notes(.write), ["仅放行这一次写入并降低等级，不保留免弹授权，执行后立即清内存。"])
        // No room is kept for choices that cannot be made, not even with a project name that takes two lines.
        let heights = ["web", "a-project-with-a-rather-long-name-that-needs-two-lines"].map { project in
            NSHostingView(rootView: ApprovalView(request: request(.risk, risk: .asset, lowersRisk: true, project: project), scope: .once) { _ in }).fittingSize.height
        }
        XCTAssertEqual(heights[0], heights[1])
    }

    /// One row of four, in the 480 points between the margins: no label may be cut, not even in bold.
    func testEveryDurationFitsItsButton() {
        let font = NSFont.systemFont(ofSize: NSFont.preferredFont(forTextStyle: .callout).pointSize, weight: .semibold)
        let cell = (ApprovalView.width - 40 - 4 - 3 * 2) / 4 - 8
        for duration in GrantDuration.allCases {
            XCTAssertLessThan((duration.title as NSString).size(withAttributes: [.font: font]).width, cell, duration.title)
        }
    }

    func testNoChoiceMovesTheButtons() {
        for request in [
            request(risk: .standard), request(risk: .asset, tier: .prod), request(.write, risk: .standard), request(.risk, risk: .asset, lowersRisk: true),
            request(risk: .standard, project: "a-project-with-a-rather-long-name-that-needs-two-lines")
        ] {
            let sizes = GrantScope.allCases.flatMap { scope in
                GrantDuration.allCases.map { NSHostingView(rootView: ApprovalView(request: request, scope: scope, duration: $0) { _ in }).fittingSize }
            }
            XCTAssertEqual(sizes[0].width, 520)
            XCTAssertEqual(Set(sizes.map(\.height)).count, 1, "\(sizes)")
        }
    }

    func testGrantTextsSayWhichLevelItIs() {
        let grant = { (risk: RiskLevel, operation: VaultOperation) in
            AgentStatus.Grant(
                id: "1", scope: .session, label: "Claude 会话", ownerPID: 7, keyName: "default", vaultName: "default", vaultPath: "/v/web/dev.yaml",
                operation: operation, keys: ["A"], secondsLeft: 3600, risk: risk
            )
        }
        XCTAssertTrue(grant(.asset, .read).summary(in: []).contains("[A] · 资产类 · 剩 1 小时"))
        XCTAssertEqual(grant(.asset, .read).lockNote, "资产类，锁屏即失效")
        XCTAssertEqual(grant(.standard, .read).lockNote, "普通，锁屏后仍有效")
        XCTAssertEqual(grant(.standard, .write).lockNote, "普通，锁屏即失效")
    }
}

/// Real `sops`, `age`, `keyotter` and socket. Every command runs below the test process, which plays the terminal.
final class RiskEndToEndTests: MultiKeyTestCase {
    private let presented = Recorder<ApprovalRequest>()
    private var service: AgentService!
    private nonisolated(unsafe) var offset: TimeInterval = 0
    private var project: String { directory + "/project" }
    private var policy: String { personal + "/.keyotter.json" }

    private func startService(deciding decision: ApprovalDecision, sopsPath: String? = nil) throws {
        try addKey("default", vaultDirectory: personal)
        try makeDirectory(project)
        let cli = try CodeIdentity(binary: Self.cliPath)
        service = AgentService(
            store: store, sealer: sealer,
            sops: SopsAdapter(helperPath: Self.cliPath, sopsPath: sopsPath, helperEnvironment: ["KEYOTTER_DATA_DIR": directory]),
            trust: { cli.matches($0) }, approvalTimeout: 20, now: { [unowned self] in monotonicNow() + offset },
            readChain: { pid in
                let chain = ProcessInspector.chain(from: pid)
                guard let end = chain.firstIndex(where: { $0.identity.pid == getpid() }) else { return chain }
                return Array(chain[..<end])
                    + [ProcessNode(identity: chain[end].identity, ppid: 1, path: "/Applications/Host.app/Contents/MacOS/Host")]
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

    private var prompts: Int { presented.values.count }
    private var unlocked: [String] { service.status.keys.filter(\.isUnlocked).map(\.name) }

    private func set(_ file: String, _ key: String = "ONE", _ value: String = "v", _ options: String...) throws -> Output {
        try start(Self.cliPath, ["set", "--name", "示例", "--file", file] + options + [key], input: value, directory: project)()
    }

    private func read(_ file: String, only keys: String = "ONE") throws -> Output {
        try cli("run", "--file", file, "--only", keys, "--reason", "测试", "--", "/bin/sh", "-c", #"echo "$ONE$TWO""#, in: project)
    }

    private func risk(_ arguments: String...) throws -> Output { try start(Self.cliPath, ["risk"] + arguments, directory: project)() }

    // MARK: Locking

    func testStandardReadsOutliveAScreenLockWithoutTheMasterKey() throws {
        try startService(deciding: .allow(.host, .sevenDays))
        for file in ["shared/observability.yaml", "app/prod.yaml"] { try createVault(personal + "/" + file, for: store.key(named: "default").recipient) }
        XCTAssertEqual(try read("shared/observability.yaml").stdout, "v\n")
        XCTAssertEqual(unlocked, [], "the approved values are enough")
        decide(.allow(.project, .halfHour))
        XCTAssertEqual(try read("app/prod.yaml").stdout, "v\n")
        XCTAssertEqual(try set("shared/observability.yaml", "TWO", "w").stderr, "")
        XCTAssertEqual(unlocked, ["default"])
        XCTAssertEqual(prompts, 3)
        // Writing changed the file, so its earlier read is asked for again.
        decide(.allow(.host, .sevenDays))
        XCTAssertEqual(try read("shared/observability.yaml").stdout, "v\n")
        XCTAssertEqual(prompts, 4)
        XCTAssertEqual(service.status.grants.map(\.risk), [.asset, .standard, .standard])

        let locks = Recorder<Bool>()
        service.onLock = { locks.append(true) }
        let generation = service.currentLockGeneration
        service.lockForScreenSleep()
        XCTAssertEqual(locks.values.count, 1, "the clipboard is cleared")
        XCTAssertEqual(service.currentLockGeneration, generation + 1)
        XCTAssertEqual(unlocked, [])
        XCTAssertEqual(service.status.state, .locked)
        XCTAssertEqual(service.status.grants.map { "\($0.vaultPath) \($0.operation) \($0.risk)" }, ["\(personal)/shared/observability.yaml read standard"])
        XCTAssertTrue(try cli("status").stdout.contains("普通，锁屏后仍有效"))

        let unseals = sealer.recipients.values.count
        XCTAssertEqual(try read("shared/observability.yaml").stdout, "v\n")
        XCTAssertEqual([prompts, sealer.recipients.values.count], [4, unseals], "neither a prompt nor the master key")
        decide(.deny)
        XCTAssertEqual(try read("app/prod.yaml").status, 1)
        XCTAssertEqual(try set("shared/observability.yaml", "TWO", "x").status, 1)
        XCTAssertEqual(try read("shared/observability.yaml", only: "ONE,TWO").status, 1, "only what was approved")
        XCTAssertEqual(prompts, 7)

        service.lockNow()
        XCTAssertEqual(service.status.grants.count, 0)
        XCTAssertEqual(try read("shared/observability.yaml").status, 1)
        XCTAssertEqual(prompts, 8)
    }

    /// Only posts notifications that stay inside this process.
    func testSystemEventsKeepStandardReadsAndTheMenuItemDoesNot() throws {
        try startService(deciding: .allow(.host, .sevenDays))
        try createVault(personal + "/a.yaml", for: store.key(named: "default").recipient)
        _ = try read("a.yaml")
        try MainActor.assumeIsolated {
            let pasteboard = NSPasteboard.withUniqueName()
            defer { pasteboard.releaseGlobally() }
            let delegate = AppDelegate(service: service, pasteboard: pasteboard)
            delegate.observeLockEvents()
            for name in [
                NSWorkspace.screensDidSleepNotification, NSWorkspace.willSleepNotification, NSWorkspace.sessionDidResignActiveNotification
            ] {
                let generation = service.currentLockGeneration
                NSWorkspace.shared.notificationCenter.post(name: name, object: nil)
                XCTAssertEqual(service.currentLockGeneration, generation + 1, name.rawValue)
                XCTAssertEqual(service.status.grants.count, 1, name.rawValue)
            }
            let menu = NSMenu()
            delegate.fill(menu, for: service.status, config: service.config, hotKey: .off, startsAtLogin: false, version: "")
            let grants = try XCTUnwrap(menu.items.first { $0.title.hasPrefix("授权管理与收回（") }?.submenu)
            let item = try XCTUnwrap(grants.items.first { $0.title.hasPrefix("收回全部") })
            _ = delegate.perform(try XCTUnwrap(item.action), with: item)
            XCTAssertEqual(service.status.grants.count, 0)
        }
    }

    func testGrantsAreRevokedFromTheirSubmenus() throws {
        try startService(deciding: .allow(.host, .sevenDays))
        let names = ["a", "b", "c", "d"]
        for name in names {
            try createVault(personal + "/\(name).yaml", for: store.key(named: "default").recipient)
            XCTAssertEqual(try read("\(name).yaml").stdout, "v\n")
        }
        try MainActor.assumeIsolated {
            _ = NSApplication.shared  // dispatches key equivalents
            let pasteboard = NSPasteboard.withUniqueName()
            defer { pasteboard.releaseGlobally() }
            let delegate = AppDelegate(service: service, pasteboard: pasteboard)
            let menu = NSMenu()
            let fill = { delegate.fill(menu, for: self.service.status, config: self.service.config, hotKey: .off, startsAtLogin: false, version: "") }
            let remaining = { self.service.status.grants.map { (($0.vaultPath as NSString).lastPathComponent as NSString).deletingPathExtension } }
            let revoke = { (name: String) in
                let list = try XCTUnwrap(menu.items.first { $0.title.hasPrefix("授权管理与收回（") }?.submenu)
                let row = try XCTUnwrap(list.items.first { $0.title.hasPrefix("\(name) · [ONE]") }, name)
                XCTAssertEqual(row.action, #selector(NSMenu.submenuAction), "the row itself revokes nothing")
                let item = try XCTUnwrap(row.submenu?.items.last)
                XCTAssertEqual(item.title, "收回此条授权")
                _ = delegate.perform(try XCTUnwrap(item.action), with: item)
            }
            fill()
            try revoke("c")
            XCTAssertEqual(remaining(), ["a", "b", "d"])
            fill()
            try revoke("a")
            XCTAssertEqual(remaining(), ["b", "d"])
            fill()
            // Built here and handed to the menu directly: nothing is typed.
            let commandL = try XCTUnwrap(NSEvent.keyEvent(
                with: .keyDown, location: .zero, modifierFlags: .command, timestamp: 0, windowNumber: 0, context: nil,
                characters: "l", charactersIgnoringModifiers: "l", isARepeat: false, keyCode: 37
            ))
            XCTAssertTrue(menu.performKeyEquivalent(with: commandL), "⌘L reaches the submenu")
            XCTAssertEqual(remaining(), [])
        }
    }

    func testCachedReadsDoNotRunSops() throws {
        let marker = directory + "/sops-ran"
        let wrapper = directory + "/sops-wrapper"
        try "#!/bin/sh\necho x >> \"\(marker)\"\nexec \"\(try SopsAdapter.locate("sops"))\" \"$@\"\n".write(toFile: wrapper, atomically: true, encoding: .utf8)
        XCTAssertEqual(chmod(wrapper, 0o755), 0)
        try startService(deciding: .allow(.host, .sevenDays), sopsPath: wrapper)
        try createVault(personal + "/a.yaml", for: store.key(named: "default").recipient)
        for _ in 0..<3 { XCTAssertEqual(try read("a.yaml").stdout, "v\n") }
        XCTAssertEqual(try String(contentsOfFile: marker, encoding: .utf8), "x\n")
    }

    func testScreenLockCancelsWaitingRequests() throws {
        try startService(deciding: .deny)
        try createVault(personal + "/a.yaml", for: store.key(named: "default").recipient)
        service.approvals.onPresent = { [service = service!] in if $0 != nil { service.lockForScreenSleep() } }
        let output = try read("a.yaml")
        XCTAssertEqual(output.status, 1)
        XCTAssertTrue(output.stderr.contains("锁定"), output.stderr)
    }

    func testSimultaneousRequestsNeedOneApproval() throws {
        try startService(deciding: .allow(.host, .sevenDays))
        try createVault(personal + "/a.yaml", for: store.key(named: "default").recipient)
        let arguments = ["run", "--file", personal + "/a.yaml", "--reason", "测试", "--", "/usr/bin/printenv", "ONE"]
        let running = try (0..<4).map { _ in try start(Self.cliPath, arguments, directory: project) }
        XCTAssertEqual(running.map { $0().stdout }, Array(repeating: "v\n", count: 4))
        XCTAssertEqual(prompts, 1)
    }

    // MARK: Cached values

    func testAnyChangeToTheVaultOrItsLevelAsksAgain() throws {
        try startService(deciding: .allow(.host, .sevenDays))
        let recipient = try store.key(named: "default").recipient
        try createVault(personal + "/dev.yaml", for: recipient)
        try createVault(personal + "/prod.yaml", ["ONE": "production"], for: recipient)
        XCTAssertEqual(try read("dev.yaml").stdout, "v\n")
        XCTAssertEqual(try read("dev.yaml").stdout, "v\n")
        XCTAssertEqual(prompts, 1)

        // Another file under the same name.
        unlink(personal + "/dev.yaml")
        try FileManager.default.copyItem(atPath: personal + "/prod.yaml", toPath: personal + "/dev.yaml")
        XCTAssertEqual(try read("dev.yaml").stdout, "production\n")
        XCTAssertEqual(prompts, 2)
        XCTAssertEqual(service.status.grants.count, 1, "the outdated one is gone")

        // A link called `prod.yaml` does not get in with a grant for `dev.yaml`, and does not harm that grant either.
        unlink(personal + "/prod.yaml")
        XCTAssertEqual(symlink(personal + "/dev.yaml", personal + "/prod.yaml"), 0)
        decide(.deny)
        XCTAssertEqual(try read("prod.yaml").status, 1)
        XCTAssertEqual(presented.values.last?.risk, .asset)
        XCTAssertEqual(try read("dev.yaml").stdout, "production\n")
        XCTAssertEqual(prompts, 3)

        XCTAssertEqual(try risk("--file", "dev.yaml", "ONE", "asset").stderr, "")
        XCTAssertEqual(try read("dev.yaml").status, 1)
        XCTAssertEqual(prompts, 4)
        XCTAssertEqual(service.status.grants.count, 0, "wiped, not only ignored")
    }

    /// `prod/eu/alias.yaml` is as much production as a link called `prod.yaml`, at any depth.
    func testLinksBelowAProductionDirectoryAreAsset() throws {
        try startService(deciding: .allow(.host, .sevenDays))
        let recipient = try store.key(named: "default").recipient
        try createVault(personal + "/dev.yaml", for: recipient)
        try createVault(personal + "/prod/eu/real.yaml", for: recipient)
        try makeDirectory(personal + "/shared")
        for (target, link) in [("../../dev.yaml", "prod/eu/alias.yaml"), ("dev.yaml", "prod-link.yaml"), ("../dev.yaml", "shared/alias.yaml")] {
            XCTAssertEqual(symlink(target, personal + "/" + link), 0)
        }
        XCTAssertEqual(symlink("prod", personal + "/live"), 0)
        XCTAssertEqual(try VaultFile(path: personal + "/live/eu/alias.yaml").requestedPath, personal + "/prod/eu/alias.yaml")
        XCTAssertEqual(try VaultFile(path: personal + "/live/eu/alias.yaml").path, personal + "/dev.yaml")

        XCTAssertEqual(try read("dev.yaml").stdout, "v\n")
        service.lockForScreenSleep()
        XCTAssertEqual(try read("shared/alias.yaml").stdout, "v\n")
        XCTAssertEqual(prompts, 1)
        decide(.deny)
        let links = ["prod/eu/alias.yaml", "live/eu/alias.yaml", "prod-link.yaml"]
        for (index, link) in links.enumerated() {
            XCTAssertEqual(try read(link).status, 1, link)
            XCTAssertEqual(prompts, index + 2, link)
            XCTAssertEqual(presented.values.last?.risk, .asset, link)
            XCTAssertEqual(try cli("keys", "--file", link).stdout, "ONE [asset]\n", link)
        }
        XCTAssertEqual(try read(personal + "/prod/eu/alias.yaml").status, 1, "an absolute path")
        XCTAssertEqual(try read("dev.yaml").stdout, "v\n", "the grant itself is still good")
        XCTAssertEqual(prompts, links.count + 2)
        let levels = try service.quickFillIndex().entries.map { "\($0.vaultRelativePath) \($0.risk)" }
        XCTAssertEqual(levels.sorted(), [
            "dev.yaml standard", "prod-link.yaml asset", "prod/eu/alias.yaml asset", "prod/eu/real.yaml asset", "shared/alias.yaml standard"
        ])
    }

    func testDamagedSettingsStopEverything() throws {
        try startService(deciding: .allow(.host, .sevenDays))
        try createVault(personal + "/a.yaml", for: store.key(named: "default").recipient)
        XCTAssertEqual(try read("a.yaml").stdout, "v\n")
        try "{".write(toFile: policy, atomically: true, encoding: .utf8)
        for output in [try read("a.yaml"), try set("a.yaml"), try cli("keys", "--file", "a.yaml"), try risk("--file", "a.yaml"), try risk("--file", "a.yaml", "asset")] {
            XCTAssertEqual(output.status, 1)
            XCTAssertTrue(output.stderr.contains("危险等级设置损坏"), output.stderr)
        }
        XCTAssertThrowsError(try service.quickFillIndex())
        XCTAssertEqual(try String(contentsOfFile: policy, encoding: .utf8), "{")
        XCTAssertEqual(prompts, 1)
    }

    /// Whatever the window sends, the agent decides what is possible.
    func testAgentRefusesDurationsThatAreTooLong() throws {
        try startService(deciding: .allow(.project, .oneDay))
        try createVault(personal + "/prod.yaml", for: store.key(named: "default").recipient)
        try createVault(personal + "/dev.yaml", for: store.key(named: "default").recipient)
        for output in [try read("prod.yaml"), try set("dev.yaml")] {
            XCTAssertEqual(output.status, 1)
            XCTAssertTrue(output.stderr.contains("最长 30 分钟"), output.stderr)
        }
        XCTAssertEqual(service.status.grants.count, 0)
        XCTAssertEqual(try read("dev.yaml").stdout, "v\n")
        XCTAssertEqual(service.status.grants.count, 1)
        decide(.allow(.project, .halfHour))
        XCTAssertEqual(try read("prod.yaml").stdout, "v\n")
        XCTAssertEqual(service.status.grants.count, 2)
    }

    func testAddingAVariableKeepsTheLongerTime() throws {
        try startService(deciding: .allow(.host, .sevenDays))
        try createVault(personal + "/a.yaml", for: store.key(named: "default").recipient)
        decide(.once)
        XCTAssertEqual(try set("a.yaml", "TWO", "w").stderr, "")
        decide(.allow(.host, .sevenDays))
        XCTAssertEqual(try read("a.yaml").stdout, "v\n")
        XCTAssertTrue((604_790...604_800).contains(service.status.grants[0].secondsLeft))
        decide(.allow(.host, .halfHour))
        XCTAssertEqual(try read("a.yaml", only: "ONE,TWO").stdout, "vw\n")
        XCTAssertEqual(prompts, 3)
        XCTAssertEqual(service.status.grants.map(\.keys), [["ONE", "TWO"]])

        offset = GrantDuration.oneDay.seconds
        service.lockForScreenSleep()
        XCTAssertEqual(service.status.grants.map(\.keys), [["ONE"]])
        XCTAssertTrue((518_390...518_400).contains(service.status.grants[0].secondsLeft), "measured on the injected clock")
        XCTAssertEqual(try read("a.yaml").stdout, "v\n")
        XCTAssertEqual(prompts, 3)
    }

    func testExpiryIsAnnouncedWhileLocked() throws {
        try startService(deciding: .allow(.host, .halfHour))
        try createVault(personal + "/a.yaml", for: store.key(named: "default").recipient)
        _ = try read("a.yaml")
        service.lockForScreenSleep()
        service.refresh()  // the first one also notices the master key
        let changes = Recorder<Bool>()
        service.onChange = { changes.append(true) }
        service.refresh()
        XCTAssertEqual(changes.values.count, 0)
        offset = GrantDuration.halfHour.seconds
        service.refresh()
        XCTAssertEqual(changes.values.count, 1)
        XCTAssertEqual(service.status.grants.count, 0)
        service.refresh()
        XCTAssertEqual(changes.values.count, 1)
    }

    func testGrantOfAnExitedSessionIsDropped() throws {
        try startService(deciding: .allow(.host, .sevenDays))
        for file in ["a.yaml", "b.yaml"] { try createVault(personal + "/" + file, for: store.key(named: "default").recipient) }
        XCTAssertEqual(try read("a.yaml").stdout, "v\n")
        // A shell that reads its commands from standard input is a session of its own.
        decide(.allow(.session, .sevenDays))
        let command = "'\(Self.cliPath)' run --file b.yaml --reason test -- /usr/bin/printenv ONE\n"
        XCTAssertEqual(try start("/bin/sh", [], input: command + command, directory: project)().stdout, "v\nv\n")
        XCTAssertEqual(prompts, 2)
        XCTAssertEqual(service.status.grants.map(\.scope), [.host, .session])
        XCTAssertNil(ProcessInspector.identity(of: service.status.grants[1].ownerPID))

        service.lockForScreenSleep()
        XCTAssertEqual(service.status.grants.count, 2)
        let changes = Recorder<Bool>()
        service.refresh { _ in true }
        service.onChange = { changes.append(true) }
        service.refresh()
        XCTAssertEqual(service.status.grants.map(\.scope), [.host], "this process is still there")
        XCTAssertEqual(changes.values.count, 1)
        service.refresh()
        XCTAssertEqual(changes.values.count, 1)
        XCTAssertEqual(try read("a.yaml").stdout, "v\n")
        XCTAssertEqual(prompts, 2)
    }

    // MARK: Changing levels

    func testShowingAndRaisingNeedsNoApproval() throws {
        try startService(deciding: .deny)
        try createVault(personal + "/shared/billing.yaml", ["STRIPE_API_KEY": "v"], for: store.key(named: "default").recipient)
        service.stop()  // not even the app
        XCTAssertEqual(try risk("--file", "shared/billing.yaml").stdout, """
        \(personal)/shared/billing.yaml：standard 普通（默认）
          STRIPE_API_KEY：standard 普通（默认）

        """)
        XCTAssertEqual(try cli("keys", "--file", "shared/billing.yaml").stdout, "STRIPE_API_KEY\n")
        XCTAssertEqual(try risk("-p", "shared", "-e", "billing", "STRIPE_API_KEY", "asset").stdout, "STRIPE_API_KEY：asset 资产类（键设置）\n")
        XCTAssertEqual(try risk("--file", "shared/billing.yaml", "STRIPE_API_KEY").stdout, "STRIPE_API_KEY：asset 资产类（键设置）\n")
        XCTAssertEqual(try cli("keys", "--file", "shared/billing.yaml").stdout, "STRIPE_API_KEY [asset]\n")
        XCTAssertEqual(try risk("--file", "shared/billing.yaml", "asset").stderr, "")
        XCTAssertEqual(try risk("--file", "shared/billing.yaml", "STRIPE_API_KEY", "default").stdout, "STRIPE_API_KEY：asset 资产类（文件设置）\n")
        XCTAssertEqual(try RiskPolicy.load(from: personal).policy.files, ["shared/billing.yaml": .asset])
        let refused = try risk("--file", "shared/billing.yaml", "default")
        XCTAssertEqual(refused.status, 1)
        XCTAssertTrue(refused.stderr.contains("KeyOtter.app 没有运行"), refused.stderr)
        XCTAssertEqual(try set("shared/new.yaml", "ONE", "v", "--risk", "asset").stderr, "")
        XCTAssertEqual(try cli("keys", "--file", "shared/new.yaml").stdout, "ONE [asset]\n")
        XCTAssertEqual(prompts, 0)
    }

    func testEveryLoweringNeedsAOneTimeApproval() throws {
        try startService(deciding: .deny)
        let recipient = try store.key(named: "default").recipient
        for file in ["app/prod.yaml", "app/dev.yaml"] { try createVault(personal + "/" + file, for: recipient) }
        XCTAssertEqual(try risk("--file", "app/dev.yaml", "ONE", "asset").stderr, "")
        let before = try Data(contentsOf: URL(fileURLWithPath: policy))
        let attempts: [() throws -> Output] = [
            { try self.risk("--file", "app/dev.yaml", "ONE", "standard") }, { try self.risk("--file", "app/dev.yaml", "ONE", "default") },
            { try self.risk("--file", "app/prod.yaml", "standard", "--reason", "测试") }, { try self.risk("--file", "app/prod.yaml", "ONE", "standard") },
            { try self.set("app/prod.yaml", "ONE", "new", "--risk", "standard") }, { try self.set("app/prod.yaml", "TWO", "new", "--risk", "standard") }
        ]
        for (index, attempt) in attempts.enumerated() {
            XCTAssertEqual(try attempt().status, 1, "\(index)")
            XCTAssertEqual(prompts, index + 1)
            XCTAssertEqual(presented.values.last?.lowersRisk, true)
            XCTAssertEqual(presented.values.last?.risk, .asset)
        }
        XCTAssertEqual(presented.values[2].hints.reason, "测试")
        XCTAssertEqual(presented.values[2].vaults.map(\.keys), [["ONE"]])
        // A wider scope is not on offer, even if the window sent it.
        decide(.allow(.session, .halfHour))
        XCTAssertEqual(try risk("--file", "app/prod.yaml", "standard").status, 1)
        XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: policy)), before)
        XCTAssertEqual(try VaultFile(path: personal + "/app/prod.yaml").keys, ["ONE"])

        decide(.once)
        let unseals = sealer.recipients.values.count
        XCTAssertEqual(try risk("--file", "app/prod.yaml", "standard").stderr, "")
        XCTAssertEqual(sealer.recipients.values.count, unseals + 1, "Touch ID")
        XCTAssertEqual(try cli("keys", "--file", "app/prod.yaml").stdout, "ONE\n")
        XCTAssertEqual(service.status.grants.count, 0)
        XCTAssertEqual(try set("app/dev.yaml", "ONE", "new", "--risk", "standard").stderr, "")
        XCTAssertEqual(try cli("keys", "--file", "app/dev.yaml").stdout, "ONE\n")
        XCTAssertEqual(try read("app/dev.yaml").stdout, "new\n")
        XCTAssertEqual(presented.values.last?.risk, .standard)
    }

    func testWriteGrantDoesNotCoverALowerLevel() throws {
        try startService(deciding: .allow(.project, .halfHour))
        try createVault(personal + "/prod.yaml", for: store.key(named: "default").recipient)
        for value in ["a", "b"] { XCTAssertEqual(try set("prod.yaml", "ONE", value).stderr, "") }
        XCTAssertEqual(prompts, 1)
        decide(.deny)
        XCTAssertEqual(try set("prod.yaml", "ONE", "c", "--risk", "standard").status, 1)
        XCTAssertEqual(prompts, 2)
    }

    func testStandardWriteGrantDoesNotCoverRaisingALevel() throws {
        try startService(deciding: .allow(.host, .halfHour))
        try createVault(personal + "/a.yaml", for: store.key(named: "default").recipient)
        for value in ["a", "b"] { XCTAssertEqual(try set("a.yaml", "ONE", value).stderr, "") }
        XCTAssertEqual(prompts, 1)
        let before = try String(contentsOfFile: policy, encoding: .utf8)
        // The window would not offer `.host` for this, so the grant must not stand in for it.
        XCTAssertEqual(try set("a.yaml", "ONE", "c", "--risk", "asset").status, 1)
        XCTAssertEqual(prompts, 2)
        XCTAssertEqual(presented.values.last?.risk, .asset)
        XCTAssertEqual(presented.values.last?.allows(.host), false)
        XCTAssertEqual(try String(contentsOfFile: policy, encoding: .utf8), before, "nothing was changed")
        XCTAssertEqual(try set("a.yaml", "ONE", "d", "--risk", "standard").stderr, "")
        XCTAssertEqual(prompts, 2, "the level it has anyway")
        decide(.allow(.project, .halfHour))
        for value in ["e", "f"] { XCTAssertEqual(try set("a.yaml", "ONE", value, "--risk", "asset").stderr, "") }
        XCTAssertEqual(prompts, 3)
        XCTAssertEqual(service.status.grants.map(\.risk), [.asset])
    }

    func testWritingWipesTheValuesReadBefore() throws {
        try startService(deciding: .allow(.host, .sevenDays))
        for file in ["a.yaml", "b.yaml"] {
            try createVault(personal + "/" + file, for: store.key(named: "default").recipient)
            XCTAssertEqual(try read(file).stdout, "v\n")
        }
        XCTAssertEqual(service.status.grants.count, 2)
        decide(.once)
        let changes = Recorder<Int>()
        service.onChange = { [service = service!] in changes.append(service.status.grants.count) }
        XCTAssertEqual(try set("a.yaml", "ONE", "new").stderr, "")
        XCTAssertEqual(service.status.grants.map(\.vaultPath), [personal + "/b.yaml"], "without another read")
        XCTAssertEqual(changes.values.last, 1)
        XCTAssertEqual(try read("b.yaml").stdout, "v\n")
        XCTAssertEqual(prompts, 3)

        // The same when a grant covers the write.
        decide(.allow(.host, .halfHour))
        XCTAssertEqual(try set("b.yaml", "TWO", "w").stderr, "")
        XCTAssertEqual(try read("b.yaml").stdout, "v\n")
        XCTAssertEqual(service.status.grants.map(\.operation), [.write, .read])
        XCTAssertEqual(try set("b.yaml", "TWO", "x").stderr, "")
        XCTAssertEqual(service.status.grants.map(\.operation), [.write])
        XCTAssertEqual(unlocked, ["default"])
        XCTAssertEqual(prompts, 5)
    }

    func testNewProductionVaultWithALowerLevel() throws {
        try startService(deciding: .deny)
        let refused = try set("prod.yaml", "ONE", "v", "--risk", "standard")
        XCTAssertEqual(refused.status, 1)
        XCTAssertTrue(refused.stderr.contains("已加密写入 ONE，但危险等级没有改动"), refused.stderr)
        XCTAssertEqual(try cli("keys", "--file", "prod.yaml").stdout, "ONE [asset]\n")
        decide(.once)
        XCTAssertEqual(try cli("set", "--name", "示例", "-p", "api", "-e", "prod", "--risk", "standard", "ONE", input: "v").stderr, "")
        XCTAssertEqual(try RiskPolicy.load(from: personal).policy.keys, ["api/prod.yaml": ["ONE": .standard]])
        XCTAssertEqual(prompts, 2)
        service.stop()
        XCTAssertEqual(try cli("set", "--name", "示例", "-p", "web", "-e", "prod", "--risk", "standard", "ONE", input: "v").status, 1)
        XCTAssertFalse(FileManager.default.fileExists(atPath: personal + "/web"), "nothing is created that could not be finished")
    }

    func testOneAssetVariableMakesTheRequestAsset() throws {
        try startService(deciding: .once)
        try createVault(personal + "/a.yaml", for: store.key(named: "default").recipient)
        XCTAssertEqual(try set("a.yaml", "TWO", "w", "--risk", "asset").stderr, "")
        XCTAssertEqual(presented.values.last?.risk, .asset)
        for (keys, level) in [("ONE", RiskLevel.standard), ("TWO", .asset), ("ONE,TWO", .asset)] {
            XCTAssertEqual(try read("a.yaml", only: keys).stderr, "")
            XCTAssertEqual(presented.values.last?.risk, level, keys)
            XCTAssertEqual(presented.values.last?.allows(.host), level == .standard, keys)
        }
        XCTAssertEqual(try service.quickFillIndex().entries.map(\.risk), [.standard, .asset])
    }

    func testMistakesAndUnboundFiles() throws {
        try startService(deciding: .once)
        try createVault(personal + "/a.yaml", for: store.key(named: "default").recipient)
        let outside = directory + "/outside.yaml"
        try createVault(outside, for: store.key(named: "default").recipient)
        for output in [
            try risk("--file", outside), try risk("--file", outside, "asset"), try set(outside, "ONE", "x", "--risk", "asset"),
            try set(directory + "/new.yaml", "ONE", "x", "--risk", "asset")
        ] {
            XCTAssertEqual(output.status, 1)
            XCTAssertTrue(output.stderr.contains("已绑定密钥库"), output.stderr)
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: directory + "/new.yaml"))
        XCTAssertEqual(try risk("--file", "a.yaml", "NOPE", "asset").status, 1)

        try addKey("work", vaultDirectory: work)
        let unclear = try risk("--file", "a.yaml", "asset")
        XCTAssertEqual(unclear.status, 1)
        XCTAssertTrue(unclear.stderr.contains("risk 必须用 -v <密钥库>"), unclear.stderr)
        XCTAssertEqual(try risk("--file", "a.yaml").status, 0, "looking needs no -v")
        for arguments in [["ONE", "high"], ["ONE", "asset", "more"], ["asset", "--unknown"], ["asset", "--scope", "host"]] {
            XCTAssertEqual(try start(Self.cliPath, ["risk", "--file", "a.yaml"] + arguments)().status, 2, "\(arguments)")
        }
        XCTAssertEqual(try cli("set", "--name", "示例", "--file", "a.yaml", "--risk", "default", "ONE", input: "x").status, 2)
        XCTAssertEqual(try risk("-v", "default", "--file", "a.yaml", "asset").stderr, "")
        XCTAssertEqual(prompts, 0)
    }
}
