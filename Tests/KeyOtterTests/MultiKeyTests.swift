import XCTest
@testable import KeyOtterApp
@testable import KeyOtterCore

/// Remembers which key was asked for, and with which words.
final class RecordingSealer: KeySealer {
    private let inner = InMemoryKeySealer()
    let recipients = Recorder<String>()
    /// The recipients of the keys that were sealed.
    let seals = Recorder<String>()
    let reasons = Recorder<String>()

    func seal(_ secret: SecretBuffer, recipient: String) throws -> SealedKey {
        seals.append(recipient)
        return try inner.seal(secret, recipient: recipient)
    }

    func unseal(
        _ sealed: SealedKey, reason: String, timeout: TimeInterval, cancellation: UnsealCancellation
    ) throws -> SecretBuffer {
        recipients.append(sealed.recipient)
        reasons.append(reason)
        return try inner.unseal(sealed)
    }
}

/// Two master keys, "default" and "work", with a vault directory each. Real `sops`, `age` and `keyotter`.
class MultiKeyTestCase: TemporaryDirectoryTestCase {
    let sealer = RecordingSealer()
    /// The data directory is `directory` itself.
    var store: KeyStore { KeyStore(directory: directory) }
    var personal: String { directory + "/personal-secrets" }
    var work: String { directory + "/work-secrets" }
    private(set) var defaultKey = ""
    private(set) var workKey = ""

    /// - Parameter vaultDirectory: nil for a key without one, as after unbinding it.
    @discardableResult
    func addKey(_ name: String, vaultDirectory: String? = nil) throws -> String {
        guard let vaultDirectory else { return try store.createUnboundKey(name, sealer: sealer).recipient }
        return try store.createVault(name: name, directory: vaultDirectory, sealer: sealer, sops: SopsAdapter()).key.recipient
    }

    func setUpBothKeys() throws {
        defaultKey = try addKey("default", vaultDirectory: personal)
        workKey = try addKey("work", vaultDirectory: work)
    }

    func makeDirectory(_ path: String) throws {
        try FileManager.default.createDirectory(atPath: path, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    }

    func createVault(_ path: String, _ values: [String: String] = ["ONE": "v"], for recipients: String...) throws {
        try makeDirectory((path as NSString).deletingLastPathComponent)
        let (key, value) = try XCTUnwrap(values.first)
        try SopsAdapter().createVault(at: path, key: key, value: value, recipient: recipients.joined(separator: ","))
    }

    func recipients(_ path: String) throws -> [String] { try VaultFile(path: path).recipients }

    func mode(_ path: String) throws -> Int? { try FileManager.default.attributesOfItem(atPath: path)[.posixPermissions] as? Int }

    func assertThrows(_ part: String, file: StaticString = #filePath, line: UInt = #line, _ body: () throws -> Void) {
        XCTAssertThrowsError(try body(), file: file, line: line) {
            XCTAssertTrue($0.localizedDescription.contains(part), $0.localizedDescription, file: file, line: line)
        }
    }
}

final class MultiKeyStoreTests: MultiKeyTestCase {
    // MARK: Files

    /// The two steps in the change log for a vault called "default" from before v1.1.0. The sealed key stays valid byte for byte.
    func testTheOldLayoutWorksOnceItsFilesAreMoved() throws {
        let secret = try SopsAdapter().generateMasterKey()
        let old = try sealer.seal(secret, recipient: SopsAdapter().recipient(for: secret))
        let keystore = try JSONEncoder().encode(old)
        try makeDirectory(personal)
        let write = { (name: String, data: Data) in
            XCTAssertTrue(FileManager.default.createFile(atPath: self.directory + "/" + name, contents: data, attributes: [.posixPermissions: 0o600]))
        }
        write("keystore.json", keystore)
        write("config.json", Data(#"{"defaultVaultDir":"\#(personal)","grantDurationSeconds":1800,"defaultScope":"once"}"#.utf8))
        write("recent.json", Data(#"[{"vaultPath":"web/dev.yaml","key":"ONE","usedAt":788000000}]"#.utf8))
        XCTAssertEqual(try store.loadKeys(), [], "nothing reads the old place")
        XCTAssertEqual(try store.loadConfig().allVaults, [])

        try makeDirectory(store.keysDirectory)
        XCTAssertEqual(rename(directory + "/keystore.json", directory + "/keys/default.json"), 0)
        write("config.json", Data(
            #"{"vaults":[{"name":"default","path":"\#(personal)","key":"default"}],"grantDurationSeconds":1800,"defaultScope":"once"}"#.utf8
        ))
        XCTAssertEqual(try store.loadKeys(), [MasterKey(name: "default", sealed: old)])
        XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: store.path(ofKey: "default"))), keystore)
        XCTAssertEqual(try sealer.unseal(XCTUnwrap(store.load("default"))).text, try secret.text)
        try addKey("work", vaultDirectory: work)
        XCTAssertEqual(try store.loadConfig().allVaults, [VaultBinding("default", personal), VaultBinding("work", work)])
        XCTAssertEqual(try store.loadConfig().grantDuration, .halfHour)
        XCTAssertEqual(try store.loadConfig().preselectedScope, .once)

        // What was recorded relative to the old directory is passed over, and leaves the list in time.
        try createVault(personal + "/web/dev.yaml", for: old.recipient)
        let index = try VaultIndex.build(from: store)
        XCTAssertEqual(store.loadRecentKeys().count, 1)
        XCTAssertEqual(index.recent(store.loadRecentKeys()), [])
        try store.recordRecentKey(vaultPath: personal + "/web/dev.yaml", key: "ONE")
        XCTAssertEqual(index.recent(store.loadRecentKeys()).map(\.fullPath), [personal + "/web/dev.yaml"])
    }

    func testNamedKeysAreSealedIntoFilesOfTheirOwn() throws {
        try setUpBothKeys()
        XCTAssertNotEqual(defaultKey, workKey)
        XCTAssertEqual(try store.loadKeys().map(\.name), ["default", "work"])
        XCTAssertEqual(try store.load("work")?.recipient, workKey)
        XCTAssertEqual(try mode(directory + "/keys"), 0o700)
        for name in ["default", "work"] { XCTAssertEqual(try mode(directory + "/keys/\(name).json"), 0o600) }
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: directory + "/keys").sorted(), ["default.json", "work.json"])
        XCTAssertFalse(FileManager.default.fileExists(atPath: directory + "/keystore.json"))
        XCTAssertEqual(try mode(work), 0o700, "created on the way")
        XCTAssertEqual(try store.loadConfig().vaults, [VaultBinding("default", personal), VaultBinding("work", work)])

        for name in ["default", "work"] {
            let before = try Data(contentsOf: URL(fileURLWithPath: store.path(ofKey: name)))
            assertThrows("不会覆盖") { try self.addKey(name) }
            XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: store.path(ofKey: name))), before)
        }
        for name in ["", "Work", "-a", "_a", "a.b", "../a", "a/b", "wоrk", "a b", "a\n", String(repeating: "a", count: 33)] {
            XCTAssertThrowsError(try addKey(name), name)
        }
        XCTAssertNoThrow(try addKey(String(repeating: "a", count: 32)))

        // Not one readable by others, and never mistaken for "no key".
        XCTAssertEqual(chmod(directory + "/keys/work.json", 0o644), 0)
        XCTAssertThrowsError(try store.loadKeys())
        XCTAssertEqual(try store.loadKeys(skippingUnreadable: true).count, 2)
        XCTAssertThrowsError(try addKey("other"), "cannot tell whether it is a duplicate")
    }

    func testTheSameKeyCannotHaveTwoNames() throws {
        let secret = try SopsAdapter().generateMasterKey()
        let attach = { (name: String) in
            _ = try self.store.attachVault(secret: secret, name: name, directory: self.work, sealer: self.sealer, sops: SopsAdapter())
        }
        try makeDirectory(work)
        try store.createUnboundKey(secret: secret, sealer: sealer)
        assertThrows("已经以「default」的名称保存") { try attach("work") }
        XCTAssertNil(try store.load("work"))
        XCTAssertEqual(try store.loadConfig().allVaults, [], "nothing is left behind")
        try FileManager.default.removeItem(atPath: store.path(ofKey: "default"))
        try attach("work")
        assertThrows("已经以「work」的名称保存") { try attach("default") }
    }

    func testCreatingAKeyWithABadDirectoryCreatesNothing() throws {
        try setUpBothKeys()
        try makeDirectory(directory + "/open")
        try "x".write(toFile: directory + "/open/file", atomically: true, encoding: .utf8)
        XCTAssertEqual(chmod(directory + "/open", 0o755), 0)
        for (path, part) in [
            (directory + "/open", "chmod 700"), (work, "互相包含"), (work + "/sub", "互相包含"), (personal + "/sub", "互相包含"),
            (directory, "互相包含"), (directory + "/a/b", "上级目录不存在"), ("/private/tmp", "不能用作"), (directory + "/open/file", "不是目录")
        ] {
            assertThrows(part) { try self.addKey("third", vaultDirectory: path) }
        }
        XCTAssertNil(try store.load("third"))
        XCTAssertFalse(FileManager.default.fileExists(atPath: work + "/sub"))
        XCTAssertEqual(try store.loadConfig().allVaults.count, 2)

        // A new folder from the folder dialog is open to others, but empty.
        try FileManager.default.removeItem(atPath: directory + "/open/file")
        try addKey("third", vaultDirectory: directory + "/open")
        XCTAssertEqual(try mode(directory + "/open"), 0o700)
    }

    // MARK: Bindings

    func testBindingRules() throws {
        try setUpBothKeys()
        try makeDirectory(directory + "/more/inner")
        let bind = { (name: String, path: String, key: String) in
            _ = try self.store.updateConfig { try $0.bind(self.store.binding(name: name, directory: path, key: key)) }
        }
        let more = directory + "/more"
        assertThrows("「default」已绑定到") { try bind("default", more, "work") }
        assertThrows("没有名为「gone」的主密钥") { try bind("more", more, "gone") }
        assertThrows("名称只能包含") { try bind("More", more, "work") }
        assertThrows("已绑定到") { try bind("work", more, "work") }
        try bind("work", work, "work")  // no change
        try bind("more", more + "/", "work")
        XCTAssertEqual(try store.loadConfig().vault(named: "more"), VaultBinding(name: "more", path: more, key: "work"))
        for path in [more, more + "/inner", directory, personal] { assertThrows("互相包含") { try bind("x", path, "work") } }
        // The volume may ignore case, and `realpath` does not say so.
        if FileManager.default.fileExists(atPath: directory + "/MORE") {
            assertThrows("互相包含") { try bind("x", self.directory + "/MORE/inner", "work") }
        }

        try store.updateConfig { try $0.unbind("more") }
        assertThrows("没有名为") { _ = try self.store.updateConfig { try $0.unbind("more") } }
        // "default" is a name like any other.
        try store.updateConfig { try $0.unbind("default") }
        XCTAssertEqual(try store.loadConfig().allVaults.map(\.name), ["work"])
        try bind("default", personal, "default")
        XCTAssertEqual(try store.loadConfig().allVaults, [VaultBinding("work", work), VaultBinding("default", personal)])
        for name in ["work", "default"] { try store.updateConfig { try $0.unbind(name) } }
        XCTAssertFalse(try String(contentsOfFile: store.configPath, encoding: .utf8).contains("vaults"))
    }

    func testSharedPlacesCannotBeBound() throws {
        let check = { (path: String) in try KeyStore.validate(vaultDirectory: path, home: "/Users/demo") }
        for path in [
            "/", "/Users", "/Users/demo", "/private", "/private/tmp", "/private/var", "/private/var/tmp", "/private/var/folders",
            "/Users/demo/Downloads", "/Users/demo/Downloads/x", "/Users/demo/Desktop"
        ] { XCTAssertThrowsError(try check(path), path) }
        for path in ["/Users/demo/work-secrets", "/Users/demo/Documents/secrets", "/Volumes/secrets", directory + "/x"] {
            XCTAssertNoThrow(try check(path), path)
        }
    }

    /// `config` and the folder dialog share this check.
    func testSharedPlacesCannotBeBoundFromTheCommandLine() throws {
        try addKey("work")
        let home = userHomeDirectory()
        let temporary = try XCTUnwrap(canonicalPath(NSTemporaryDirectory()))
        for path in ["/", home, "~", "/tmp", "/private/tmp", "/private/var/tmp", temporary, home + "/Downloads", home + "/Desktop"]
        where canonicalPath(KeyStore.expandingHome(path)) != nil {
            assertThrows("不能用作密钥库目录") { _ = try KeyStore.existingVaultDirectory(path) }
            let output = try cli("config", "--bind-vault", "work", "--vault-dir", path)
            XCTAssertEqual(output.status, 1, path)
            XCTAssertTrue(output.stderr.contains("不能用作密钥库目录"), output.stderr)
        }
        XCTAssertEqual(try store.loadConfig().allVaults, [])
        try makeDirectory(personal)
        XCTAssertEqual(try KeyStore.existingVaultDirectory(personal), personal)

        // One that an earlier version accepted stays, and other preferences can still be changed.
        try store.bind("work", home + "/Downloads")
        XCTAssertEqual(try cli("config", "--grant-ttl", "8h").status, 0)
        XCTAssertEqual(try store.loadConfig().allVaults, [VaultBinding("work", home + "/Downloads")])
    }

    func testQuotedTildeMeansTheHomeDirectory() throws {
        let home = userHomeDirectory()
        XCTAssertEqual(KeyStore.expandingHome("~"), home)
        XCTAssertEqual(KeyStore.expandingHome("~/work-secrets"), home + "/work-secrets")
        for path in ["~other/x", "./~", "/x/~", "", "a~"] { XCTAssertEqual(KeyStore.expandingHome(path), path) }
        XCTAssertEqual(try KeyStore.existingDirectory("~"), canonicalPath(home))
        XCTAssertEqual(try KeyStore.existingDirectory("~/Library"), canonicalPath(home + "/Library"))

        // Understood, and refused for what it is.
        try addKey("work")
        XCTAssertTrue(try cli("config", "--bind-vault", "work", "--vault-dir", "~").stderr.contains("不能用作密钥库目录"))
        assertThrows("不能用作密钥库目录") { try self.addKey("third", vaultDirectory: "~") }
        XCTAssertNil(try store.loadConfig().vaults)
    }

    func testDamagedBindingsAreAnError() throws {
        for vaults in [#"[{"name":"work"}]"#, "7"] {
            XCTAssertTrue(FileManager.default.createFile(
                atPath: store.configPath, contents: Data(#"{"vaults":\#(vaults)}"#.utf8), attributes: [.posixPermissions: 0o600]
            ))
            XCTAssertThrowsError(try store.loadConfig(), vaults)
        }
    }

    func testRecentKeysAndPreferencesShareALock() throws {
        try setUpBothKeys()
        let lost = Recorder<String>()
        DispatchQueue.concurrentPerform(iterations: 4) { writer in
            for round in 0..<10 {
                do {
                    if writer == 0 {
                        try store.updateConfig { $0.quickFillHotKeyEnabled = round % 2 == 0 }
                    } else {
                        try store.recordRecentKey(vaultPath: work + "/\(writer).yaml", key: "K")
                    }
                } catch { lost.append("\(error)") }
            }
        }
        XCTAssertEqual(lost.values, [])
        XCTAssertEqual(Set(store.loadRecentKeys().map(\.vaultPath)), Set((1...3).map { work + "/\($0).yaml" }))
    }

    // MARK: Choosing a key

    func testExistingVaultsAreOpenedByTheirOwnKeyOnly() throws {
        try setUpBothKeys()
        let stranger = try SopsAdapter().recipient(for: SopsAdapter().generateMasterKey())
        let choose = { (path: String) in
            let choice = try self.store.key(toOpen: VaultFile(path: path), config: self.store.loadConfig())
            return [choice.key.name, choice.vault?.name ?? "-"]
        }
        for format in ["yaml", "json", "env"] {
            try createVault(personal + "/web/dev." + format, for: defaultKey)
            try createVault(work + "/web/dev." + format, for: stranger, workKey)
            try createVault(directory + "/outside/work." + format, for: workKey)
            XCTAssertEqual(try choose(personal + "/web/dev." + format), ["default", "default"])
            XCTAssertEqual(try choose(work + "/web/dev." + format), ["work", "work"])
            XCTAssertEqual(try choose(directory + "/outside/work." + format), ["work", "-"])
        }

        try createVault(work + "/misplaced.yaml", for: defaultKey)
        assertThrows("文件位于密钥库「work」（主密钥 work），但收件人属于主密钥「default」") { _ = try choose(self.work + "/misplaced.yaml") }
        try createVault(work + "/unknown.yaml", for: stranger)
        assertThrows(String(stranger.prefix(80))) { _ = try choose(self.work + "/unknown.yaml") }
        try createVault(directory + "/outside/unknown.yaml", for: stranger)
        assertThrows(String(stranger.prefix(80))) { _ = try choose(self.directory + "/outside/unknown.yaml") }
        try createVault(directory + "/outside/both.yaml", for: defaultKey, workKey)
        assertThrows("多把主密钥（default、work）") { _ = try choose(self.directory + "/outside/both.yaml") }
        // Inside a vault directory there is no doubt.
        try createVault(work + "/both.yaml", for: defaultKey, workKey)
        XCTAssertEqual(try choose(work + "/both.yaml"), ["work", "work"])

        // A link counts as the file it leads to.
        XCTAssertEqual(symlink(personal + "/web/dev.yaml", work + "/link.yaml"), 0)
        XCTAssertEqual(try choose(work + "/link.yaml"), ["default", "default"])
        XCTAssertEqual(sealer.recipients.values, [], "no key is ever tried out")
    }

    func testNewVaultsGetTheKeyOfTheirDirectory() throws {
        try addKey("default")
        let choose = { (path: String, requested: String?) in try self.store.key(toCreate: path, requested: requested).name }
        XCTAssertEqual(try choose(directory + "/x.yaml", nil), "default", "the only key there is")
        try addKey("work", vaultDirectory: work)
        XCTAssertEqual(try choose(work + "/x.yaml", nil), "work")
        XCTAssertEqual(try choose(work + "/new/dev.yaml", "work"), "work")
        assertThrows("只能使用主密钥「work」") { _ = try choose(self.work + "/x.yaml", "default") }
        assertThrows("--key <名称>") { _ = try choose(self.directory + "/x.yaml", nil) }
        XCTAssertEqual(try choose(directory + "/x.yaml", "default"), "default")
        assertThrows("没有名为「gone」") { _ = try choose(self.directory + "/x.yaml", "gone") }
        XCTAssertEqual(symlink(work, directory + "/alias"), 0)
        XCTAssertEqual(try choose(directory + "/alias/x.yaml", nil), "work")
        if FileManager.default.fileExists(atPath: directory + "/WORK-secrets") {
            XCTAssertEqual(try choose(directory + "/WORK-secrets/x.yaml", nil), "work")
        }

        // One key alone is no choice, whatever it is called, unless there are several vault directories.
        try FileManager.default.removeItem(atPath: store.path(ofKey: "default"))
        XCTAssertEqual(try choose(directory + "/x.yaml", nil), "work")
        try store.updateConfig { try $0.bind(VaultBinding(name: "more", path: self.directory + "/more", key: "work")) }
        assertThrows("--key <名称>") { _ = try choose(self.directory + "/x.yaml", nil) }
    }

    func testIndexKeepsEqualPathsApart() throws {
        try setUpBothKeys()
        try createVault(personal + "/web/dev.yaml", for: defaultKey)
        try createVault(work + "/web/dev.yaml", for: workKey)
        let index = try VaultIndex.build(from: store)
        XCTAssertTrue(index.showsVaultNames)
        XCTAssertEqual(index.entries.map(\.vaultName), ["default", "work"])
        XCTAssertEqual(index.entries.map(\.vaultRelativePath), ["web/dev.yaml", "web/dev.yaml"])
        XCTAssertEqual(index.search("work one").map(\.fullPath), [work + "/web/dev.yaml"])
        XCTAssertEqual(index.search("default web").map(\.fullPath), [personal + "/web/dev.yaml"])

        for path in [personal, work] { try store.recordRecentKey(vaultPath: path + "/web/dev.yaml", key: "ONE") }
        XCTAssertEqual(store.loadRecentKeys().map(\.vaultPath), [work + "/web/dev.yaml", personal + "/web/dev.yaml"])
        XCTAssertEqual(index.recent(store.loadRecentKeys()).map(\.vaultName), ["work", "default"])

        // A directory on a disk that is not connected does not hide the other one.
        XCTAssertEqual(rename(personal, personal + "-away"), 0)
        XCTAssertEqual(try VaultIndex.build(from: store).entries.map(\.vaultName), ["work"])
        XCTAssertEqual(rename(work, work + "-away"), 0)
        XCTAssertThrowsError(try VaultIndex.build(from: store))
    }

    func testGrantsBelongToOneKey() {
        let chain = [
            processNode(3, 2, "/x/keyotter"), processNode(2, 5, "/x/claude", ["claude"]),
            processNode(5, 1, "/Applications/Orca.app/Contents/MacOS/Orca")
        ]
        let caller = CallerContext(chain: chain, home: "/Users/demo")
        var policy = SessionPolicyStore(now: { 0 })
        let target = GrantTarget.session(chain[1].identity)
        policy.add(target, label: "", keyName: "default", vaultPath: "/v", operation: .read, keys: ["A"])
        XCTAssertTrue(policy.allows(caller, keyName: "default", vaultPath: "/v", operation: .read, keys: ["A"]))
        XCTAssertFalse(policy.allows(caller, keyName: "work", vaultPath: "/v", operation: .read, keys: ["A"]))
        policy.add(target, label: "", keyName: "work", vaultPath: "/v", operation: .read, keys: ["B"])
        XCTAssertEqual(policy.active.map(\.keyName), ["default", "work"], "never merged")
        XCTAssertFalse(policy.allows(caller, keyName: "work", vaultPath: "/v", operation: .read, keys: ["A", "B"]))
    }
}

final class MultiKeyEndToEndTests: MultiKeyTestCase {
    private var service: AgentService!
    private let presented = Recorder<ApprovalRequest>()
    private nonisolated(unsafe) var offset: TimeInterval = 0

    private func startService(deciding decision: ApprovalDecision, withBothKeys: Bool = true) throws {
        if withBothKeys { try setUpBothKeys() }
        let cli = try CodeIdentity(binary: Self.cliPath)
        service = AgentService(
            store: store, sealer: sealer,
            sops: SopsAdapter(helperPath: Self.cliPath, helperEnvironment: ["KEYOTTER_DATA_DIR": directory]),
            trust: { cli.matches($0) }, approvalTimeout: 20, now: { [unowned self] in monotonicNow() + offset },
            // The test process plays the terminal, so that every command below it shares one host.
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
            approvals.decide(request.id, decision.keepingDuration(of: request))
        }
    }

    override func tearDownWithError() throws {
        service?.stop()
        try super.tearDownWithError()
    }

    private func read(_ arguments: String...) throws -> Output {
        try start(Self.cliPath, ["run"] + arguments + ["--", "/usr/bin/printenv", "ONE"])()
    }

    private var unlocked: [String] { service.status.keys.filter(\.isUnlocked).map(\.name) }

    func testEachDirectoryUsesItsOwnKey() throws {
        try startService(deciding: .once)
        XCTAssertEqual(try cli("set", "--name", "示例", "-v", "default", "-p", "web", "-e", "dev", "ONE", input: "mine").stderr, "")
        XCTAssertEqual(try cli("set", "--name", "示例", "-v", "work", "-p", "web", "-e", "dev", "ONE", input: "theirs").stderr, "")
        XCTAssertEqual(try cli("set", "--name", "示例", "--file", work + "/full.json", "ONE", input: "full").stderr, "")
        XCTAssertEqual(try cli("set", "--name", "示例", "-v", "work", "-p", "cwd", "-e", "dev", "ONE", input: "cwd").stderr, "")
        XCTAssertEqual(try cli("set", "--name", "示例", "--file", "./here.env", "ONE", input: "here", in: work + "/web").stderr, "")
        XCTAssertEqual(try recipients(personal + "/web/dev.yaml"), [defaultKey])
        for name in ["web/dev.yaml", "full.json", "cwd/dev.yaml", "web/here.env"] { XCTAssertEqual(try recipients(work + "/" + name), [workKey], name) }

        XCTAssertEqual(try read("-p", "web", "-e", "dev").stdout, "mine\n")
        XCTAssertEqual(try read("--vault", "work", "-p", "web", "-e", "dev").stdout, "theirs\n")
        XCTAssertEqual(try read("--file", work + "/full.json").stdout, "full\n")
        XCTAssertEqual(sealer.recipients.values, [defaultKey, workKey, workKey])
        XCTAssertTrue(sealer.reasons.values[1].hasSuffix("（密钥库 work · 主密钥 work）"), sealer.reasons.values[1])
        let request = try XCTUnwrap(presented.values.last)
        XCTAssertEqual([request.keyName, request.recipient, request.vaults[0].vaultName], ["work", workKey, "work"])
        XCTAssertFalse(ApprovalSummary(request).label(for: request.vaults[0]).isExternal)

        // Updating keeps the key as well.
        XCTAssertEqual(try cli("set", "--name", "示例", "-v", "work", "-p", "web", "-e", "dev", "ONE", input: "new").stderr, "")
        XCTAssertEqual(sealer.recipients.values.last, workKey)
        XCTAssertEqual(try recipients(work + "/web/dev.yaml"), [workKey])
        XCTAssertEqual(try read("-v", "work", "-p", "web", "-e", "dev").stdout, "new\n")
    }

    func testRefusalsComeBeforeAnyPrompt() throws {
        try startService(deciding: .once)
        try createVault(personal + "/a.yaml", for: defaultKey)
        try createVault(work + "/b.yaml", for: workKey)
        try createVault(work + "/misplaced.yaml", for: defaultKey)
        let refuse = { (output: Output, part: String, line: UInt) in
            XCTAssertEqual(output.status, 1, line: line)
            XCTAssertTrue(output.stderr.contains(part), output.stderr, line: line)
        }
        refuse(try read("--file", personal + "/a.yaml", "--file", work + "/b.yaml"), "一次 run 只能使用一把主密钥", #line)
        refuse(try read("--file", work + "/misplaced.yaml"), "收件人属于主密钥「default」", #line)
        refuse(try cli("set", "--name", "示例", "--file", work + "/misplaced.yaml", "ONE", input: "x"), "收件人属于主密钥「default」", #line)
        refuse(try cli("set", "--name", "示例", "--file", directory + "/new.yaml", "ONE", input: "x"), "--key <名称>", #line)
        refuse(try cli("set", "--name", "示例", "--file", work + "/new.yaml", "--key", "default", "ONE", input: "x"), "只能使用主密钥「work」", #line)
        refuse(try cli("set", "--name", "示例", "--file", work + "/b.yaml", "--key", "default", "ONE", input: "x"), "属于主密钥「work」", #line)
        refuse(try cli("set", "--name", "示例", "-v", "work", "--file", personal + "/a.yaml", "ONE", input: "x"), "不在 -v 指定的密钥库里", #line)
        refuse(try cli("keys", "-v", "gone", "--file", "a.yaml"), "没有名为「gone」的密钥库", #line)
        XCTAssertFalse(FileManager.default.fileExists(atPath: directory + "/new.yaml"))
        XCTAssertFalse(FileManager.default.fileExists(atPath: work + "/new.yaml"))
        XCTAssertThrowsError(try service.decryptKeyForQuickFill(vaultPath: work + "/misplaced.yaml", key: "ONE"))
        XCTAssertEqual(presented.values.count, 0)
        XCTAssertEqual(sealer.recipients.values, [])

        XCTAssertEqual(try cli("set", "--name", "示例", "--file", directory + "/new.yaml", "--key", "work", "ONE", input: "x").stderr, "")
        XCTAssertEqual(try recipients(directory + "/new.yaml"), [workKey])
    }

    /// With a choice to make, neither the working directory nor the default one makes it for a write.
    func testSetHasToSayWhereItWrites() throws {
        try startService(deciding: .once)
        try createVault(personal + "/web/dev.yaml", for: defaultKey)
        try createVault(work + "/web/dev.yaml", for: workKey)
        let snapshot = {
            try self.store.listVaults(in: self.store.selectedVault("default")).map { try Data(contentsOf: URL(fileURLWithPath: self.personal + "/" + $0)) }
                + self.store.listVaults(in: self.store.selectedVault("work")).map { try Data(contentsOf: URL(fileURLWithPath: self.work + "/" + $0)) }
        }
        let before = try snapshot()
        for place in [directory, personal, work, work + "/web"] {
            for target in [
                ["-p", "web", "-e", "dev"], ["-p", "api", "-e", "dev"], ["--file", "web/dev.yaml"], ["--file", "api/dev.yaml"],
                ["--file", "new.yaml"], ["--file", ".hidden.yaml"], ["-p", "web", "-e", "dev", "--key", "work"]
            ] {
                let output = try start(Self.cliPath, ["set", "--name", "示例"] + target + ["ONE"], input: "x", directory: place)()
                XCTAssertEqual(output.status, 1, "\(target) in \(place)")
                XCTAssertTrue(output.stderr.contains("set 必须用 -v <密钥库>") && output.stderr.hasSuffix("可选的密钥库：default、work\n"), output.stderr)
            }
        }
        // A mistake in the arguments comes first, above all a secret among them: adding -v would only repeat it.
        for (arguments, part) in [
            ([], "缺少键名"), (["ONE", "secretval"], "秘密不能通过命令行参数传入"), (["--scope", "bogus", "ONE"], "--scope 只能是"),
            (["--unknown", "ONE"], "缺少键名"), (["ONE", "--unknown"], "无法识别的参数"), (["--key"], "--key 缺少取值"),
            (["--file", "a.yaml", "ONE"], "二选一")
        ] {
            let output = try start(Self.cliPath, ["set", "--name", "示例", "-p", "web", "-e", "dev"] + arguments, input: "x")()
            XCTAssertEqual(output.status, 2, "\(arguments)")
            XCTAssertTrue(output.stderr.split(separator: "\n")[0].contains(part), output.stderr)
            XCTAssertFalse(output.stderr.contains("secretval"))
        }
        XCTAssertEqual(try snapshot(), before)
        for path in [personal, work] {
            XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: path), ["web"], "nothing is created, not even a directory")
        }
        XCTAssertEqual(presented.values.count, 0)

        // Said clearly, for new files and existing ones.
        try makeDirectory(work + "/full")
        for value in ["new", "changed"] {
            for (target, place) in [
                (["-v", "default", "-p", "api", "-e", "dev"], work), (["-v", "work", "-p", "api", "-e", "dev"], personal),
                (["-v", "work", "--file", "llm.yaml"], personal), (["--file", work + "/full/dev.yaml"], personal),
                (["--file", "./dot.yaml"], work), (["--file", "../up.yaml"], work + "/web")
            ] {
                let output = try start(Self.cliPath, ["set", "--name", "示例"] + target + ["ONE"], input: value, directory: place)()
                XCTAssertEqual(output.stderr, "", "\(target)")
            }
        }
        XCTAssertEqual(try recipients(personal + "/api/dev.yaml"), [defaultKey])
        for name in ["api/dev.yaml", "llm.yaml", "full/dev.yaml", "dot.yaml", "up.yaml"] {
            XCTAssertEqual(try recipients(work + "/" + name), [workKey], name)
        }
        XCTAssertEqual(presented.values.count, 6, "one approval for each update")

        // Reading still finds its way.
        XCTAssertEqual(try read("-p", "api", "-e", "dev").stdout, "changed\n")
        XCTAssertEqual(sealer.recipients.values.last, defaultKey)
        XCTAssertEqual(try cli("run", "-p", "api", "-e", "dev", "--", "/usr/bin/printenv", "ONE", in: work).stdout, "changed\n")
        XCTAssertEqual(sealer.recipients.values.last, workKey)
        XCTAssertEqual(try cli("keys", "-p", "api", "-e", "dev").stdout, "ONE\n")
        XCTAssertEqual(try cli("list").stdout, "api/dev.yaml\nweb/dev.yaml\n")
        XCTAssertTrue(try cli("list", in: work).stdout.contains("llm.yaml\n"))
    }

    /// Either one alone is a choice: a second key without a directory yet, or a second directory for the same key.
    func testSetHasToSayWhereItWritesWithOneDirectoryOrOneKey() throws {
        try addKey("default", vaultDirectory: personal)
        try addKey("work")
        let unbound = try cli("set", "--name", "示例", "-p", "web", "-e", "dev", "ONE", input: "x")
        XCTAssertEqual(unbound.status, 1)
        XCTAssertTrue(unbound.stderr.contains("可选的密钥库：default；主密钥 work 还没有绑定密钥库，可用 keyotter config --bind-vault work --vault-dir <目录> 绑定\n"), unbound.stderr)
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: personal), [])
        XCTAssertEqual(try cli("set", "--name", "示例", "-v", "default", "-p", "web", "-e", "dev", "ONE", input: "x").stderr, "")

        // Not even a directory to fall back to.
        try store.updateConfig { try $0.unbind("default") }
        for target in [["-p", "web", "-e", "dev"], ["--file", "new.yaml", "--key", "work"]] {
            let output = try start(Self.cliPath, ["set", "--name", "示例"] + target + ["ONE"], input: "x", directory: personal)()
            XCTAssertEqual(output.status, 1)
            XCTAssertTrue(output.stderr.hasSuffix(
                "可选的密钥库：无；主密钥 default 还没有绑定密钥库，可用 keyotter config --bind-vault default --vault-dir <目录> 绑定"
                    + "；主密钥 work 还没有绑定密钥库，可用 keyotter config --bind-vault work --vault-dir <目录> 绑定\n"
            ), output.stderr)
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: personal + "/new.yaml"))

        try FileManager.default.removeItem(atPath: store.path(ofKey: "work"))
        try makeDirectory(directory + "/more")
        try store.updateConfig {
            try $0.bind(VaultBinding("default", self.personal))
            try $0.bind(self.store.binding(name: "more", directory: self.directory + "/more", key: "default"))
        }
        let shared = try cli("set", "--name", "示例", "-p", "api", "-e", "dev", "ONE", input: "x")
        XCTAssertEqual(shared.status, 1)
        XCTAssertTrue(shared.stderr.hasSuffix("可选的密钥库：default、more\n"), shared.stderr)
        let outside = directory + "/outside.yaml"
        XCTAssertTrue(try cli("set", "--name", "示例", "--file", outside, "ONE", input: "x").stderr.contains("--key <名称>"))
        XCTAssertFalse(FileManager.default.fileExists(atPath: outside))
        XCTAssertEqual(try cli("set", "--name", "示例", "--file", outside, "--key", "default", "ONE", input: "x").stderr, "")
    }

    /// With `asset` variables, because grants for the others keep no master key.
    func testGrantsAndUnlockedKeysAreSeparate() throws {
        try startService(deciding: .allow(.project))
        try makeDirectory(directory + "/project")
        for (path, key) in [(personal, defaultKey), (work, workKey)] { try createVault(path + "/web/prod.yaml", for: key) }
        let (mine, theirs) = (["-v", "default", "-p", "web", "-e", "prod"], ["-v", "work", "-p", "web", "-e", "prod"])
        let run = { (arguments: [String]) in
            XCTAssertEqual(try self.start(Self.cliPath, ["run"] + arguments + ["--", "/usr/bin/true"], directory: self.directory + "/project")().stderr, "")
        }
        try run(mine)
        XCTAssertEqual(unlocked, ["default"])
        try run(theirs)
        XCTAssertEqual(presented.values.count, 2, "approving one side opens nothing on the other")
        XCTAssertEqual(unlocked, ["default", "work"])
        try run(mine)
        try run(theirs)
        XCTAssertEqual(presented.values.count, 2)
        XCTAssertEqual(service.status.grants.map(\.keyName), ["default", "work"])

        let status = try cli("status").stdout
        XCTAssertTrue(status.contains("主密钥 work：\(DisplayText.recipient(workKey)) · 已在内存解锁\n"), status)
        XCTAssertTrue(status.contains("密钥库 work：\(work) · 主密钥 work\n"), status)
        XCTAssertTrue(status.contains("work · web / prod [ONE] · 资产类") && status.contains("密钥库 work · 主密钥 work · PID"), status)

        // Without its grant, a key is wiped at once; the other one stays.
        service.revoke(id: service.status.grants[0].id)
        XCTAssertEqual(unlocked, ["work"])
        try run(theirs)
        XCTAssertEqual(presented.values.count, 2)
        try run(mine)
        XCTAssertEqual(presented.values.count, 3)
        XCTAssertEqual(unlocked, ["default", "work"])

        service.lockNow()
        XCTAssertEqual(unlocked, [])
        XCTAssertEqual(service.status.grants, [])
        XCTAssertEqual(service.status.state, .locked)
    }

    func testExpiryWipesOneKeyAtATime() throws {
        try startService(deciding: .allow(.project))
        try makeDirectory(directory + "/project")
        let read = { (path: String) in
            XCTAssertEqual(try self.cli("run", "--file", path, "--", "/usr/bin/true", in: self.directory + "/project").stderr, "")
        }
        for (path, key) in [(personal, defaultKey), (work, workKey)] { try createVault(path + "/prod.yaml", for: key) }
        try service.updateConfig { $0.grantDurationSeconds = GrantDuration.halfHour.rawValue }
        try read(personal + "/prod.yaml")
        try service.updateConfig { $0.grantDurationSeconds = GrantDuration.twoHours.rawValue }
        try read(work + "/prod.yaml")
        XCTAssertEqual(unlocked, ["default", "work"])
        offset = GrantDuration.halfHour.seconds
        service.refresh()
        XCTAssertEqual(unlocked, ["work"])
        offset = GrantDuration.twoHours.seconds
        service.refresh()
        XCTAssertEqual(unlocked, [])
    }

    func testProductionRulesApplyInEveryDirectory() throws {
        try startService(deciding: .allow(.host))
        try createVault(work + "/api/prod.yaml", for: workKey)
        try service.updateConfig { $0.grantDurationSeconds = GrantDuration.eightHours.rawValue }
        let refused = try read("-v", "work", "-p", "api", "-e", "prod", "--scope", "host")
        XCTAssertEqual(refused.status, 1)
        XCTAssertTrue(refused.stderr.contains("无法授予所选范围"), refused.stderr)
        XCTAssertEqual(unlocked, [])
        let request = try XCTUnwrap(presented.values.last)
        XCTAssertEqual(request.tier, .prod)
        XCTAssertEqual(request.initialScope, .once)
        XCTAssertFalse(request.allows(.host))
        XCTAssertEqual(request.grantDuration, .twoHours)

        decide(.allow(.project))
        try makeDirectory(directory + "/project")
        let output = try cli("run", "-v", "work", "-p", "api", "-e", "prod", "--", "/usr/bin/true", in: directory + "/project")
        XCTAssertEqual(output.stderr, "")
        XCTAssertEqual(unlocked, ["work"])
        offset = GrantDuration.twoHours.seconds
        service.refresh()
        XCTAssertEqual(unlocked, [])
    }

    func testKeyAddedWhileTheAgentRunsWorksAtOnce() throws {
        try addKey("default", vaultDirectory: personal)
        try startService(deciding: .once, withBothKeys: false)
        XCTAssertEqual(service.status.keys.map(\.name), ["default"])
        let recipient = try addKey("work", vaultDirectory: work)
        XCTAssertEqual(try cli("set", "--name", "示例", "-v", "work", "-p", "web", "-e", "dev", "ONE", input: "v").stderr, "")
        XCTAssertEqual(try read("-v", "work", "-p", "web", "-e", "dev").stdout, "v\n")
        XCTAssertEqual(sealer.recipients.values, [recipient])
        XCTAssertEqual(service.status.keys.map(\.name), ["default", "work"])
    }

    func testPostQuantumKeyWorksEverywhere() throws {
        let sops = SopsAdapter()
        try startService(deciding: .once, withBothKeys: false)
        for (name, path) in [("default", personal), ("work", work)] {
            try makeDirectory(path)
            try store.attachVault(secret: sops.generatePostQuantumKey(), name: name, directory: path, sealer: sealer, sops: sops)
        }
        let recipient = try store.key(named: "work").recipient
        XCTAssertTrue(recipient.hasPrefix("age1pq1"))
        XCTAssertGreaterThan(recipient.count, 1900)
        for name in ["a.yaml", "a.json", "a.env"] {
            for value in ["first", "second"] {
                XCTAssertEqual(try cli("set", "--name", "示例", "-v", "work", "--file", name, "ONE", input: value).stderr, "", name)
                XCTAssertEqual(try recipients(work + "/" + name), [recipient], name)
                XCTAssertEqual(try read("-v", "work", "--file", name).stdout, value + "\n", name)
            }
        }
        XCTAssertEqual(Set(sealer.recipients.values), [recipient])

        let status = try cli("status").stdout
        XCTAssertTrue(status.contains("主密钥 work：\(recipient.prefix(20))…\(recipient.suffix(12)) · "), status)
        XCTAssertFalse(status.contains(recipient))
        XCTAssertEqual(try cli("recipient", "--key", "work").stdout, recipient + "\n")
    }

    func testVaultReformattedByAnotherToolStillOpens() throws {
        try startService(deciding: .once)
        let path = work + "/a.yaml"
        try createVault(path, for: workKey)
        let written = try String(contentsOfFile: path, encoding: .utf8)
        let changed = written.replacingOccurrences(of: "- enc: |", with: "-\n          enc: |")
        XCTAssertNotEqual(changed, written)
        try changed.write(toFile: path, atomically: true, encoding: .utf8)
        XCTAssertEqual(try recipients(path), [workKey])
        XCTAssertEqual(try read("--file", path).stdout, "v\n")
    }

    /// sops does not protect the recipient's text, so it can promise a key that does not fit.
    func testForgedRecipientIsExplained() throws {
        try startService(deciding: .once)
        for name in ["a.yaml", "a.json", "a.env"] {
            let path = work + "/" + name
            try createVault(path, ["ONE": "secretvalue"], for: defaultKey)
            let forged = try String(contentsOfFile: path, encoding: .utf8).replacingOccurrences(of: defaultKey, with: workKey)
            try forged.write(toFile: path, atomically: true, encoding: .utf8)
            for output in [try read("--file", path), try cli("set", "--name", "示例", "--file", path, "TWO", input: "othervalue")] {
                XCTAssertEqual(output.status, 1)
                XCTAssertTrue(output.stderr.contains("主密钥与保险库的收件人不匹配"), output.stderr)
                for leaked in ["secretvalue", "othervalue", "AGE-SECRET-KEY", "Group 0"] { XCTAssertFalse(output.stderr.contains(leaked), leaked) }
            }
            XCTAssertEqual(try String(contentsOfFile: path, encoding: .utf8), forged)
        }
        XCTAssertEqual(Set(sealer.recipients.values), [workKey], "the key that would fit is not tried")
    }

    func testQuickFillReachesEveryDirectory() throws {
        try startService(deciding: .once)
        for (path, key, value) in [(personal, defaultKey, "mine"), (work, workKey, "theirs")] {
            try createVault(path + "/web/dev.yaml", ["ONE": value], for: key)
        }
        let entries = try service.quickFillIndex().entries
        XCTAssertEqual(try entries.map { try service.decryptKeyForQuickFill(vaultPath: $0.fullPath, key: $0.keyName) }, ["mine", "theirs"])
        XCTAssertEqual(sealer.recipients.values, [defaultKey, workKey])
        XCTAssertEqual(sealer.reasons.values, ["填入密钥 ONE（default · web / dev · 主密钥 default）", "填入密钥 ONE（work · web / dev · 主密钥 work）"])
        XCTAssertEqual(try service.quickFillIndex().recent(service.recentKeys).map(\.vaultName), ["work", "default"])
        XCTAssertEqual(unlocked, [])
    }

    // MARK: Command line

    /// Without a vault, the only key there is can be shown and used, and no name makes one of several the likely one.
    func testTheOnlyKeyNeedsNoName() throws {
        let missing = try cli("recipient")
        XCTAssertEqual(missing.status, 1)
        XCTAssertTrue(missing.stderr.hasPrefix("keyotter: 还没有主密钥，请先执行"), missing.stderr)
        let recipient = try addKey("work")
        XCTAssertEqual(try cli("recipient").stdout, recipient + "\n")
        XCTAssertEqual(try cli("set", "--name", "示例", "--file", directory + "/a.yaml", "ONE", input: "x").stderr, "")
        XCTAssertEqual(try recipients(directory + "/a.yaml"), [recipient])

        try addKey("default")
        let several = try cli("recipient")
        XCTAssertEqual(several.status, 1)
        XCTAssertEqual(several.stderr, "keyotter: 本机有多把主密钥（default、work），请用 -v <密钥库> 或 --key <主密钥> 指定\n")
        XCTAssertEqual(try cli("recipient", "--key", "work").stdout, recipient + "\n")
        XCTAssertEqual(try cli("set", "--name", "示例", "--file", directory + "/b.yaml", "ONE", input: "x").status, 1)
        XCTAssertFalse(FileManager.default.fileExists(atPath: directory + "/b.yaml"))
    }

    func testListRecipientAndConfig() throws {
        try setUpBothKeys()
        try createVault(personal + "/web/dev.yaml", for: defaultKey)
        try createVault(work + "/web/dev.yaml", for: workKey)
        try createVault(work + "/api/prod.yaml", for: workKey)
        XCTAssertEqual(try cli("list").stdout, "web/dev.yaml\n")
        XCTAssertEqual(try cli("list", "-v", "work").stdout, "api/prod.yaml\nweb/dev.yaml\n")
        XCTAssertEqual(try cli("list", in: work + "/api").stdout, "api/prod.yaml\nweb/dev.yaml\n")
        XCTAssertEqual(try cli("list", "-v", "default", in: work).stdout, "web/dev.yaml\n")
        XCTAssertEqual(try cli("list", "--all").stdout, "default:web/dev.yaml\nwork:api/prod.yaml\nwork:web/dev.yaml\n")
        XCTAssertEqual(try cli("keys", "-p", "api", "-e", "prod", in: work).stdout, "ONE [asset]\n")

        XCTAssertEqual(try cli("recipient").stdout, defaultKey + "\n")
        for arguments in [["--key", "work"], ["-v", "work"], ["--vault", "work"]] {
            XCTAssertEqual(try start(Self.cliPath, ["recipient"] + arguments)().stdout, workKey + "\n")
        }
        XCTAssertEqual(try cli("recipient", in: work + "/web").stdout, workKey + "\n")
        XCTAssertEqual(try cli("recipient", "--key", "gone").status, 1)

        try makeDirectory(directory + "/shared")
        let bound = try cli("config", "--bind-vault", "shared", "--vault-dir", directory + "/shared", "--key", "work", "--grant-ttl", "30m")
        XCTAssertTrue(bound.stdout.hasPrefix("密钥库 shared：\(directory)/shared · 主密钥 work\n"), bound.stdout + bound.stderr)
        XCTAssertEqual(try store.loadConfig().vault(named: "default").path, personal, "--vault-dir belongs to the binding")
        XCTAssertEqual(try cli("config", "--bind-vault", "x", "--vault-dir", directory + "/shared").status, 1, "no key of that name")
        XCTAssertEqual(try cli("config", "--unbind-vault", "shared").status, 0)
        XCTAssertEqual(try store.loadConfig().allVaults.map(\.name), ["default", "work"])

        for arguments in [
            ["recipient", "--key", "work", "-v", "work"], ["list", "--all", "-v", "work"], ["config", "--bind-vault", "x"], ["config", "--key", "work"],
            ["config", "--bind-vault", "x", "--unbind-vault", "work", "--vault-dir", directory], ["config", "--vault-dir", work], ["config", "--unbind-vault", "work", "--vault-dir", work],
            ["config", "--clear-vault-dir"], ["config", "--clear-vault-dir", "--grant-ttl", "30m"], ["run", "-v", "work", "--", "true"]
        ] { XCTAssertEqual(try start(Self.cliPath, arguments)().status, 2, "\(arguments)") }

        XCTAssertTrue(try cli("config", "--vault-dir", work).stderr.hasPrefix("keyotter: --vault-dir 需要与 --bind-vault <名称> 一起使用\n"))
        XCTAssertEqual(try store.loadConfig().allVaults, [VaultBinding("default", personal), VaultBinding("work", work)])

        XCTAssertEqual(rename(personal, personal + "-away"), 0)
        let partial = try cli("list", "--all")
        XCTAssertEqual(partial.stdout, "work:api/prod.yaml\nwork:web/dev.yaml\n")
        XCTAssertEqual(partial.status, 1, "incomplete")
    }
}
