import AppKit
import SwiftUI
import XCTest
@testable import KeyOtterApp
@testable import KeyOtterCore

/// Creating and attaching vault directories, with a software key and real `sops` and `age`.
final class VaultSetupTests: MultiKeyTestCase {
    private func create(_ name: String, _ path: String) throws -> String {
        try store.createVault(name: name, directory: path, sealer: sealer, sops: SopsAdapter()).key.recipient
    }

    private func attach(_ name: String, _ path: String, _ secret: SecretBuffer) throws {
        try store.attachVault(secret: secret, name: name, directory: path, sealer: sealer, sops: SopsAdapter())
    }

    private func write(_ text: String, to path: String) throws {
        try makeDirectory((path as NSString).deletingLastPathComponent)
        try text.write(toFile: path, atomically: true, encoding: .utf8)
    }

    /// Neither a key nor a binding nor a directory was left behind.
    private func assertNothingWasAdded(_ keys: [String] = [], line: UInt = #line) throws {
        XCTAssertEqual(try store.loadKeys().map(\.name), keys, line: line)
        XCTAssertEqual(try store.loadConfig().allVaults.map(\.name), keys, line: line)
        XCTAssertEqual(sealer.seals.values.count, keys.count, "nothing was sealed either", line: line)
    }

    /// Both ways of adding `path` are refused, and leave nothing behind.
    private func assertBothRefuse(_ path: String, _ part: String, _ secret: SecretBuffer, line: UInt = #line) throws {
        assertThrows(part, line: line) { _ = try self.create("new", path) }
        assertThrows(part, line: line) { try self.attach("new", path, secret) }
        try assertNothingWasAdded(line: line)
    }

    private func edit(_ path: String, _ change: (String) -> String) throws {
        let text = try String(contentsOfFile: path, encoding: .utf8)
        XCTAssertNotEqual(change(text), text)
        try change(text).write(toFile: path, atomically: true, encoding: .utf8)
    }

    func testTheFirstVaultBecomesTheDefault() throws {
        let recipient = try create("personal", personal)
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: directory + "/keys"), ["personal.json"])
        XCTAssertEqual(try mode(personal), 0o700)
        let saved = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: URL(fileURLWithPath: store.configPath))) as? [String: Any])
        XCTAssertEqual(saved["defaultVault"] as? String, "personal", "written down, not only implied")
        XCTAssertEqual(try store.loadConfig().vaults, [VaultBinding(name: "personal", path: personal, key: "personal")])
        XCTAssertEqual(try cli("recipient").stdout, recipient + "\n")
        XCTAssertEqual(try cli("set", "--name", "示例", "-p", "web", "-e", "dev", "ONE", input: "v").stderr, "")
        XCTAssertEqual(try recipients(personal + "/web/dev.yaml"), [recipient])

        // Further ones leave the preference alone, also one called default.
        try makeDirectory(work)
        try attach("work", work, SopsAdapter().generateMasterKey())
        _ = try create("default", directory + "/third")
        XCTAssertEqual(try store.loadConfig().defaultVault, "personal")
        XCTAssertEqual(try store.loadConfig().allVaults, [
            VaultBinding("personal", personal), VaultBinding("work", work), VaultBinding("default", directory + "/third")
        ])
        XCTAssertNotNil(try store.load("default"))
    }

    func testAnAttachedVaultCanBeTheFirst() throws {
        let secret = try SopsAdapter().generateMasterKey()
        let recipient = try SopsAdapter().recipient(for: secret)
        let other = try SopsAdapter().recipient(for: SopsAdapter().generateMasterKey())
        for format in ["yaml", "json", "env"] { try createVault(work + "/web/dev." + format, for: other, recipient) }
        try write("services:\n  web:\n    image: x\n", to: work + "/compose.yaml")
        try write(#"{"a": {"b": [1]}}"#, to: work + "/package.json")
        try write("", to: work + "/empty.json")
        try write("A=1\n", to: work + "/plain.env")
        try attach("work", work, secret)
        XCTAssertEqual(try store.loadConfig().defaultVault, "work")
        XCTAssertEqual(try store.load("work")?.recipient, recipient)
        XCTAssertEqual(try store.key(toOpen: VaultFile(path: work + "/web/dev.env"), config: store.loadConfig()).key.name, "work")
    }

    /// As on a machine that was set up before there was a preferred vault.
    func testExistingMachinesKeepTheirPreference() throws {
        try setUpBothKeys()
        let before = try store.updateConfig { $0.defaultVault = nil }
        let keystore = try Data(contentsOf: URL(fileURLWithPath: store.path(ofKey: "default")))
        _ = try create("third", directory + "/third")
        XCTAssertNil(try store.loadConfig().defaultVault)
        XCTAssertEqual(try store.loadConfig().effectiveDefaultVault?.name, "default")
        XCTAssertEqual(Array(try store.loadConfig().allVaults.prefix(2)), before.allVaults)
        XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: store.path(ofKey: "default"))), keystore)
    }

    /// Its name is still there, but no vault is, so the next one is the first again.
    func testAPreferenceForAVaultThatIsGoneDoesNotStandInTheWay() throws {
        try store.updateConfig { $0.defaultVault = "gone" }
        _ = try create("personal", personal)
        XCTAssertEqual(try store.loadConfig().defaultVault, "personal")
    }

    func testNewVaultsNeedADirectoryWithoutEncryptedFiles() throws {
        let stranger = try SopsAdapter().recipient(for: SopsAdapter().generateMasterKey())
        for format in ["yaml", "json", "env"] {
            let path = directory + "/used-" + format
            try createVault(path + "/a/dev." + format, for: stranger)
            assertThrows("该目录已有加密密钥文件，请改用「接入已有密钥库…」导入对应的恢复码") { _ = try self.create("personal", path) }
            // Before the advice on permissions, which would not help.
            XCTAssertEqual(chmod(path, 0o755), 0)
            assertThrows("该目录已有加密密钥文件") { _ = try self.create("personal", path) }
        }
        for (index, text) in ["A: ENC[AES256_GCM,data:x", "a:\n  b: 1\nsops:\n  version: 3\n"].enumerated() {
            try write(text, to: directory + "/damaged\(index)/x.yaml")
            assertThrows("该目录已有加密密钥文件") { _ = try self.create("personal", self.directory + "/damaged\(index)") }
        }
        try assertNothingWasAdded()

        try write("# 说明\n", to: personal + "/README.md")
        try write(#"{"version": 1}"#, to: personal + "/.keyotter.json")
        try write("services: {}\n", to: personal + "/compose.yaml")
        XCTAssertNoThrow(try create("personal", personal))
    }

    /// Bound, such a directory would make every list and search fail.
    func testUnusableSettingsAreRefusedBeforeAnythingIsSealed() throws {
        let secret = try SopsAdapter().generateMasterKey()
        for (index, (name, text, part)) in [
            (".nanokey.json", #"{"version": 1}"#, "检测到旧版策略文件 .nanokey.json"), (".keyotter.json", "{", "危险等级设置损坏")
        ].enumerated() {
            let path = directory + "/settings\(index)"
            try write(text, to: path + "/" + name)
            XCTAssertEqual(chmod(path, 0o755), 0)
            try assertBothRefuse(path, part, secret)
            XCTAssertEqual(try mode(path), 0o755, "left as it was")
            XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: path), [name])
        }
    }

    func testAttachingChecksTheRecipientsOfEveryFile() throws {
        let secret = try SopsAdapter().generateMasterKey()
        let recipient = try SopsAdapter().recipient(for: secret)
        let stranger = try SopsAdapter().recipient(for: SopsAdapter().generateMasterKey())
        try createVault(work + "/a.yaml", for: recipient)
        try createVault(work + "/web/prod.env", for: stranger)
        assertThrows("恢复码对应的公钥与该目录内现有加密文件不匹配，请核对恢复码或目录：web/prod.env") { try self.attach("work", self.work, secret) }
        try assertNothingWasAdded()
        try FileManager.default.removeItem(atPath: work + "/web")

        for (name, text) in [
            ("b.json", "{"), ("b.yaml", "A: ENC[AES256_GCM,data:x"), ("b.env", "sops_version=3\nbroken"), ("b.yaml", "a:\n  b: 1\nsops:\n  version: 3\n")
        ] {
            try write(text, to: work + "/" + name)
            assertThrows("无法识别目录里的保险库文件 \(name)") { try self.attach("work", self.work, secret) }
            try FileManager.default.removeItem(atPath: work + "/" + name)
        }
        try assertNothingWasAdded()
        assertThrows("目录不存在") { try self.attach("work", self.directory + "/gone", secret) }
        XCTAssertFalse(FileManager.default.fileExists(atPath: directory + "/gone"), "only a new vault makes its directory")
        try attach("work", work, secret)
    }

    func testWhatCannotBeExaminedIsNotSkipped() throws {
        let secret = try SopsAdapter().generateMasterKey()
        let recipient = try SopsAdapter().recipient(for: secret)
        let binding = VaultBinding(name: "new", path: work, key: "new")
        try createVault(work + "/web/lock/x.env", for: recipient)
        let lock = work + "/web/lock"
        defer { chmod(lock, 0o700) }
        // Not to be listed; to be listed, but not entered; and a file alone.
        for mode: mode_t in [0, 0o400] {
            XCTAssertEqual(chmod(lock, mode), 0)
            try assertBothRefuse(work, "web/lock", secret)
            XCTAssertEqual(try store.listVaults(in: binding), [], "the everyday list goes on")
        }
        XCTAssertEqual(chmod(lock, 0o700), 0)
        XCTAssertEqual(chmod(lock + "/x.env", 0), 0)
        try assertBothRefuse(work, "web/lock/x.env", secret)
        XCTAssertEqual(chmod(lock + "/x.env", 0o600), 0)

        // Out of bounds, hidden or leading nowhere: not looked at.
        let deep = work + "/" + (1...9).map { "d\($0)" }.joined(separator: "/")
        for path in [deep, work + "/.hidden"] {
            try makeDirectory(path)
            XCTAssertEqual(chmod(path, 0), 0)
        }
        defer { for path in [deep, work + "/.hidden"] { chmod(path, 0o700) } }
        XCTAssertEqual(symlink(work + "/gone", work + "/dangling.yaml"), 0)
        XCTAssertNoThrow(try attach("new", work, secret))
    }

    /// The recipients alone would match. sops itself refuses such files, but not before the first use.
    func testAttachingNeedsCompleteMetadata() throws {
        let secret = try SopsAdapter().generateMasterKey()
        let recipient = try SopsAdapter().recipient(for: secret)
        for format in ["yaml", "json", "env"] {
            for field in ["mac", "version"] {
                let path = directory + "/\(format)-\(field)"
                let file = path + "/a." + format
                try createVault(file, for: recipient)
                let whole = try String(contentsOfFile: file, encoding: .utf8)
                let line = format == "env" ? "(?m)^sops_\(field)=.*\n" : format == "json" ? #",\s*"\#(field)": "[^"]*""# : "(?m)^ +\(field): .*\n"
                try edit(file) { $0.replacingOccurrences(of: line, with: "", options: .regularExpression) }
                XCTAssertEqual(try recipients(file), [recipient], "still readable: \(file)")
                assertThrows("缺少 \(field)") { try self.attach("new", path, secret) }
                assertThrows("该目录已有加密密钥文件") { _ = try self.create("new", path) }
                // Empty is no better than missing.
                try whole.write(toFile: file, atomically: true, encoding: .utf8)
                let value = format == "env" ? "(?m)^(sops_\(field)=).*" : format == "json" ? #"("\#(field)": )"[^"]*""# : "(?m)^( +\(field): ).*"
                try edit(file) { $0.replacingOccurrences(of: value, with: format == "env" ? "$1" : "$1\"\"", options: .regularExpression) }
                assertThrows("缺少 \(field)") { try self.attach("new", path, secret) }
            }
        }
        try assertNothingWasAdded()
        try createVault(work + "/a.yaml", for: recipient)
        try edit(work + "/a.yaml") { $0.replacingOccurrences(of: "recipient:", with: "other:") }
        assertThrows("没有 age 收件人") { try self.attach("new", self.work, secret) }
        try assertNothingWasAdded()
    }

    func testMentioningSopsIsNotEncryption() throws {
        let files = [
            "package.json": #"{"scripts":{"sops":"sops --version"}}"#, "list.json": #"[{"sops": 1}]"#,
            "a.yaml": "# use \"sops\": see docs\nA: 1\n", "b.yaml": "# sops: x\nA: 1  # \"sops\": ENC[AES256_GCM,data\nB: it's # ENC[AES256_GCM,\n",
            "c.yaml": "tools:\n  sops: 3.9\n  \"sops\": 3.9\n", "d.env": "# sops_mac=x\n#ENC[AES256_GCM,x\nSOPS_VERSION=3\nA=sops_mac=\n"
        ]
        for path in [personal, work] { for (name, text) in files { try write(text, to: path + "/" + name) } }
        XCTAssertNoThrow(try create("personal", personal))
        XCTAssertNoThrow(try attach("work", work, SopsAdapter().generateMasterKey()))

        // What is encrypted, or was, is still found.
        for (name, text) in [
            ("a.json", #"{"sops": {}}"#), ("a.json", #"{"a": {"b": "ENC[AES256_GCM,data:x]"}}"#), ("a.json", #"{"A": "ENC[AES256_GCM,da"#),
            ("a.json", #"{"A": "x", "sops": {"mac"#), ("a.yaml", "\"sops\":\n  mac: x\n"), ("a.yaml", "sops: # x\n"),
            ("a.yaml", "\"a # b\": ENC[AES256_GCM,data:x\n"), ("a.env", "sops_mac=x\n"), ("a.env", "A=ENC[AES256_GCM,data:x\n")
        ] {
            let path = directory + "/used"
            try write(text, to: path + "/" + name)
            assertThrows("该目录已有加密密钥文件") { _ = try self.create("new", path) }
            assertThrows("无法识别目录里的保险库文件 " + name) { try self.attach("new", path, SopsAdapter().generateMasterKey()) }
            try FileManager.default.removeItem(atPath: path)
        }
        try assertNothingWasAdded(["personal", "work"])
    }

    /// As when it is opened later on: a link counts as the file it leads to.
    func testLinksHaveTheFormatOfTheirTarget() throws {
        let secret = try SopsAdapter().generateMasterKey()
        let recipient = try SopsAdapter().recipient(for: secret)
        let stranger = try SopsAdapter().recipient(for: SopsAdapter().generateMasterKey())
        try createVault(work + "/.data/real.json", for: stranger)
        XCTAssertEqual(symlink(".data/real.json", work + "/same.yaml"), 0)
        assertThrows("不匹配，请核对恢复码或目录：same.yaml") { try self.attach("work", self.work, secret) }
        assertThrows("该目录已有加密密钥文件") { _ = try self.create("work", self.work) }
        try assertNothingWasAdded()

        try FileManager.default.removeItem(atPath: work + "/.data/real.json")
        try createVault(work + "/.data/real.json", for: recipient)
        try createVault(directory + "/outside.json", for: stranger)
        XCTAssertEqual(symlink(directory + "/outside.json", work + "/outside.yaml"), 0)
        try attach("work", work, secret)
        XCTAssertEqual(try store.key(toOpen: VaultFile(path: work + "/same.yaml"), config: store.loadConfig()).key.name, "work")
    }

    /// Nothing but `config` variables, as on a machine that never had a key.
    func testAVaultWithoutItsKeyCanBeAttached() throws {
        for path in [personal, work] { try makeDirectory(path) }
        try write(#"{"version": 1, "configs": {}}"#, to: personal + "/.keyotter.json")
        try store.bind("default", personal)
        let secret = try SopsAdapter().generateMasterKey()
        assertThrows("「default」已绑定到 \(personal)") { try self.attach("default", self.work, secret) }
        XCTAssertEqual(try store.loadConfig().allVaults, [VaultBinding("default", personal)])
        XCTAssertNil(try store.load("default"))
        try attach("default", personal, secret)
        XCTAssertEqual(try store.loadConfig().allVaults, [VaultBinding("default", personal)])
        XCTAssertNotNil(try store.load("default"))
    }

    func testAKeyWithoutADirectoryIsPointedToTheCommandLine() throws {
        let secret = try SopsAdapter().generateMasterKey()
        try store.createUnboundKey(secret: secret, sealer: sealer)
        try makeDirectory(work)
        for name in ["work", "default"] {
            assertThrows("keyotter config --bind-vault default --vault-dir <目录>") { try self.attach(name, self.work, secret) }
        }
        XCTAssertEqual(try store.loadConfig().allVaults, [])
    }

    func testSuggestedNames() {
        for (path, name) in [
            ("/x/work-secrets", "work-secrets"), ("/x/My  Vault (1)", "my-vault-1"), ("/x/.config/", "config"), ("/x/团队 work", "work"), ("/x/密钥库", ""),
            ("/", ""), ("/x/__a_b__", "a_b"), ("/x/" + String(repeating: "a", count: 31) + " bc", String(repeating: "a", count: 31))
        ] {
            XCTAssertEqual(KeyStore.suggestedName(forDirectory: path), name, path)
            XCTAssertEqual(KeyStore.isValidKeyName(name), !name.isEmpty, path)
        }
    }
}

/// The window behind both menu items, never shown.
@MainActor
final class SetupWindowTests: MultiKeyTestCase {
    private var window: SetupWindow!
    private var shown: NSWindow!
    private var service: AgentService!

    private func show(_ mode: SetupModel.Mode) throws -> SetupModel {
        if window == nil {
            service = AgentService(store: store, sealer: sealer, sops: SopsAdapter(), trust: { _ in false })
            window = SetupWindow(service: service, clipboard: SecureClipboard(pasteboard: .withUniqueName())) {}
            window.present = { [unowned self] in shown = $0 }
        }
        window.show(mode)
        assertFits()
        XCTAssertFalse(shown.isVisible)
        XCTAssertEqual(shown.sharingType, .none)
        return try XCTUnwrap(window.model)
    }

    /// The window is as high as the content that it shows now.
    private func assertFits(line: UInt = #line) {
        guard let host = shown.contentViewController as? NSHostingController<SetupView> else { return XCTFail("no content", line: line) }
        let content = shown.contentRect(forFrameRect: shown.frame).size
        let needed = NSHostingView(rootView: host.rootView).fittingSize
        XCTAssertEqual(content.width, 480, line: line)
        XCTAssertGreaterThan(content.height, 100, line: line)
        XCTAssertEqual(content.height, needed.height, accuracy: 1, line: line)
        XCTAssertEqual(host.view.frame.size, content, line: line)
    }

    private func settle() { RunLoop.main.run(until: Date(timeIntervalSinceNow: 0.05)) }

    func testCreatingAVault() throws {
        let model = try show(.create)
        XCTAssertEqual(shown.title, "新建密钥库")
        XCTAssertFalse(model.canSubmit)
        model.choose(directory: work)
        XCTAssertEqual(model.name, "work-secrets")
        XCTAssertTrue(model.canSubmit)
        model.choose(directory: personal)
        XCTAssertEqual(model.name, "personal-secrets", "follows until the user types")
        model.edit(name: "Mine")
        XCTAssertFalse(model.canSubmit)
        model.edit(name: "")
        XCTAssertFalse(model.canSubmit)
        model.edit(name: "mine")
        model.choose(directory: work)
        XCTAssertEqual(model.name, "mine")

        // An error makes the window grow downwards.
        let stranger = try SopsAdapter().recipient(for: SopsAdapter().generateMasterKey())
        try createVault(work + "/a.yaml", for: stranger)
        let before = shown.frame
        model.submit()
        settle()
        XCTAssertTrue(try XCTUnwrap(model.error).contains("接入已有密钥库…"))
        XCTAssertGreaterThan(shown.frame.height, before.height)
        XCTAssertEqual(shown.frame.maxY, before.maxY, accuracy: 1)
        assertFits()

        model.choose(directory: personal)
        model.submit()
        settle()
        XCTAssertNil(model.error)
        let code = try XCTUnwrap(model.recoveryCode)
        assertFits()
        XCTAssertEqual(try SopsAdapter().recipient(for: SopsAdapter.masterKey(in: Data(code.utf8))), try store.load("mine")?.recipient)
        XCTAssertEqual(try store.loadConfig().defaultVault, "mine")

        // A folder dialog that answers only now changes nothing.
        model.choose(directory: work)
        model.edit(name: "other")
        XCTAssertEqual([model.name, model.directory], ["mine", personal])

        // The menu brings the code back instead of replacing it.
        let current = shown
        window.show(.attach)
        XCTAssertTrue(shown === current)
        XCTAssertEqual(window.model?.recoveryCode, code)
        shown.close()
        XCTAssertNil(model.recoveryCode)
        XCTAssertFalse(window.isOpen)
    }

    func testTheFolderDialogClosesWithTheForm() throws {
        let model = try show(.create)
        var dismissed = 0
        let open = { model.dismissPanel = { dismissed += 1 } }
        model.choose(directory: personal)
        open()
        model.submit()
        XCTAssertNotNil(model.recoveryCode)
        XCTAssertEqual(dismissed, 1)
        shown.close()
        XCTAssertEqual(dismissed, 1, "only once")
        let other = try show(.attach)
        other.dismissPanel = { dismissed += 1 }
        shown.close()
        XCTAssertEqual(dismissed, 2)
        model.choose(directory: work)
        XCTAssertEqual(model.name, "personal-secrets")
    }

    func testLongErrorsScroll() throws {
        let model = try show(.attach)
        let secret = try SopsAdapter().generateMasterKey()
        // A folder name of 255 bytes on each of several levels makes for a very long message.
        let path = work + "/" + Array(repeating: String(repeating: "x", count: 180), count: 4).joined(separator: "/")
        try write("{", to: path + "/a.json")
        model.choose(directory: work)
        model.recoveryInput = try secret.text
        let before = shown.frame
        model.submit()
        settle()
        XCTAssertGreaterThan(try XCTUnwrap(model.error).count, 700)
        assertFits()
        XCTAssertEqual(shown.frame.height, before.height + 14 + 120, accuracy: 1, "the limit and the space above it")
        XCTAssertEqual(shown.frame.maxY, before.maxY, accuracy: 1)

        // On a screen that is lower than that, the title bar matters most.
        let host = try XCTUnwrap(shown.contentViewController as? NSHostingController<SetupView>)
        let screen = NSRect(x: 0, y: 40, width: 800, height: 300)
        SetupWindow.fit(shown, to: host, on: screen)
        XCTAssertEqual(shown.frame.height, 300)
        XCTAssertEqual(shown.frame.maxY, screen.maxY)
        shown.close()
    }

    private func write(_ text: String, to path: String) throws {
        try makeDirectory((path as NSString).deletingLastPathComponent)
        try text.write(toFile: path, atomically: true, encoding: .utf8)
    }

    /// The window has its new height as soon as the model has changed, before SwiftUI has laid out anything again.
    func testFitsWhatTheModelHoldsAndNotWhatWasLaidOut() throws {
        let model = try show(.attach)
        let secret = try SopsAdapter().generateMasterKey()
        try makeDirectory(work)
        model.choose(directory: work)
        model.recoveryInput = "AGE-SECRET-KEY-1WRONG"
        let height = shown.frame.height
        model.submit()
        XCTAssertGreaterThan(shown.frame.height, height)
        assertFits()
        XCTAssertEqual(model.recoveryInput, "AGE-SECRET-KEY-1WRONG", "measuring leaves the input alone")
        model.recoveryInput = try secret.text
        model.submit()
        XCTAssertTrue(model.isAttached)
        XCTAssertLessThan(shown.frame.height, height)
        assertFits()
        shown.close()

        let creating = try show(.create)
        creating.choose(directory: personal)
        creating.submit()
        let code = try XCTUnwrap(creating.recoveryCode)
        assertFits()
        settle()
        assertFits()
        XCTAssertEqual(creating.recoveryCode, code, "measuring does not count as closing")
        shown.close()
    }

    func testAttachingAVault() throws {
        for secret in [try SopsAdapter().generateMasterKey(), try SopsAdapter().generatePostQuantumKey()] {
            let model = try show(.attach)
            XCTAssertEqual(shown.title, "接入已有密钥库")
            let name = "v\(try store.loadKeys().count)"
            let path = directory + "/" + name
            try createVault(path + "/a.yaml", for: SopsAdapter().recipient(for: secret))
            model.choose(directory: path)
            XCTAssertEqual(model.name, name)
            XCTAssertFalse(model.canSubmit, "without a recovery code")
            model.recoveryInput = "AGE-SECRET-KEY-1WRONG"
            let height = shown.frame.height
            model.submit()
            settle()
            XCTAssertNotNil(model.error)
            XCTAssertGreaterThan(shown.frame.height, height)
            assertFits()
            model.recoveryInput = try secret.text
            model.submit()
            settle()
            XCTAssertNil(model.error)
            XCTAssertTrue(model.isAttached)
            XCTAssertEqual(model.recoveryInput, "")
            model.choose(directory: work)
            XCTAssertEqual(model.name, name, "what is there, not what was chosen since")
            XCTAssertLessThan(shown.frame.height, height, "the last page is short")
            assertFits()
            shown.close()
        }
        XCTAssertEqual(try store.loadConfig().allVaults.map(\.name), ["v0", "v1"])
    }
}
