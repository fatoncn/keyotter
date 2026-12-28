import AppKit
import SwiftUI
import XCTest
@testable import NanoKeyApp
@testable import NanoKeyCore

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
    }

    func testTheFirstVaultBecomesTheDefault() throws {
        let recipient = try create("personal", personal)
        XCTAssertFalse(FileManager.default.fileExists(atPath: store.keystorePath))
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
        XCTAssertEqual(try store.loadConfig().defaultVaultDir, directory + "/third")
        XCTAssertNotNil(try store.load())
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
        let before = try store.loadConfig()
        XCTAssertNil(before.defaultVault)
        let keystore = try Data(contentsOf: URL(fileURLWithPath: store.keystorePath))
        _ = try create("third", directory + "/third")
        XCTAssertNil(try store.loadConfig().defaultVault)
        XCTAssertEqual(try store.loadConfig().effectiveDefaultVault?.name, "default")
        XCTAssertEqual(Array(try store.loadConfig().allVaults.prefix(2)), before.allVaults)
        XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: store.keystorePath)), keystore)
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
        XCTAssertEqual(sealer.recipients.values, [])
        try assertNothingWasAdded()

        try write("# 说明\n", to: personal + "/README.md")
        try write("{}", to: personal + "/.nanokey.json")
        try write("services: {}\n", to: personal + "/compose.yaml")
        XCTAssertNoThrow(try create("personal", personal))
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

    /// Nothing but `config` variables, as on a machine that never had a key.
    func testAVaultWithoutItsKeyCanBeAttached() throws {
        for path in [personal, work] { try makeDirectory(path) }
        try write(#"{"configs":{}}"#, to: personal + "/.nanokey.json")
        try store.updateConfig { $0.defaultVaultDir = self.personal }
        let secret = try SopsAdapter().generateMasterKey()
        assertThrows("「default」已绑定到") { try self.attach("default", self.work, secret) }
        XCTAssertEqual(try store.loadConfig().defaultVaultDir, personal)
        try attach("default", personal, secret)
        XCTAssertNotNil(try store.load())
    }

    func testAKeyWithoutADirectoryIsPointedToTheCommandLine() throws {
        let secret = try SopsAdapter().generateMasterKey()
        try store.create(secret: secret, sealer: sealer, sops: SopsAdapter())
        try makeDirectory(work)
        for name in ["work", "default"] {
            assertThrows("nanokey config --vault-dir <目录>") { try self.attach(name, self.work, secret) }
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

        // The menu brings the code back instead of replacing it.
        let current = shown
        window.show(.attach)
        XCTAssertTrue(shown === current)
        XCTAssertEqual(window.model?.recoveryCode, code)
        shown.close()
        XCTAssertNil(model.recoveryCode)
        XCTAssertFalse(window.isOpen)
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
            XCTAssertLessThan(shown.frame.height, height, "the last page is short")
            assertFits()
            shown.close()
        }
        XCTAssertEqual(try store.loadConfig().allVaults.map(\.name), ["v0", "v1"])
    }
}
