import XCTest
@testable import KeyOtterCore

/// Builds vaults with a public key alone, which proves that the index needs no other.
final class VaultIndexTests: TemporaryDirectoryTestCase {
    private var store: KeyStore { KeyStore(directory: directory + "/data") }
    private var vaults: String { directory + "/vaults" }

    override func setUpWithError() throws {
        try super.setUpWithError()
        try FileManager.default.createDirectory(atPath: vaults, withIntermediateDirectories: true)
        try store.bind("default", vaults)
    }

    private func createVault(_ path: String, key: String = "API_TOKEN", recipient: String) throws {
        let full = vaults + "/" + path
        try FileManager.default.createDirectory(
            atPath: (full as NSString).deletingLastPathComponent, withIntermediateDirectories: true
        )
        try SopsAdapter().createVault(at: full, key: key, value: "plain-value", recipient: recipient)
    }

    func testIndexCoversEveryFormatAndSkipsTheRest() throws {
        let recipient = try SopsAdapter().recipient(for: SopsAdapter().generateMasterKey())
        try createVault("web/prod.yaml", recipient: recipient)
        try createVault("web/staging.json", key: "DB_URL", recipient: recipient)
        try createVault("worker/dev.env", recipient: recipient)
        try createVault(".hidden/dev.yaml", recipient: recipient)
        try createVault(".sops.yaml", recipient: recipient)
        try createVault("locked.yaml", recipient: recipient)
        XCTAssertEqual(chmod(vaults + "/locked.yaml", 0), 0)
        for (name, text) in [
            ("plain.yaml", "API_TOKEN: x\n"), ("plain.json", "{}"), ("plain.env", "A=b\n"), ("broken.json", "{"), ("empty.yml", "")
        ] {
            try text.write(toFile: vaults + "/" + name, atomically: true, encoding: .utf8)
        }
        XCTAssertEqual(symlink(vaults + "/web", vaults + "/linked"), 0)
        XCTAssertEqual(symlink("/etc/hosts", vaults + "/outside.env"), 0)

        let index = try VaultIndex.build(from: store)
        XCTAssertEqual(index.vaultNames, ["default"])
        XCTAssertFalse(index.showsVaultNames)
        XCTAssertEqual(index.entries, [
            .init(vaultRelativePath: "web/prod.yaml", fullPath: vaults + "/web/prod.yaml", keyName: "API_TOKEN", tier: .prod, risk: .asset),
            .init(vaultRelativePath: "web/staging.json", fullPath: vaults + "/web/staging.json", keyName: "DB_URL", tier: .staging),
            .init(vaultRelativePath: "worker/dev.env", fullPath: vaults + "/worker/dev.env", keyName: "API_TOKEN", tier: .dev)
        ])
    }

    func testIndexWithoutADirectory() throws {
        try store.updateConfig { try $0.unbind("default") }
        let index = try VaultIndex.build(from: store)
        XCTAssertEqual(index.vaultNames, [])
        XCTAssertEqual(index.entries, [], "never those of the working directory")
        try store.bind("default", directory + "/gone")
        XCTAssertThrowsError(try VaultIndex.build(from: store))
    }

    // MARK: Search

    private func entry(_ path: String, _ key: String) -> VaultKeyEntry {
        VaultKeyEntry(vaultRelativePath: path, fullPath: "/v/" + path, keyName: key, tier: .general)
    }

    func testSearchRanksNamesBeforeVaults() {
        let index = VaultIndex(entries: [
            entry("a/dev.yaml", "D_A_T_A_B"), entry("data/dev.yaml", "PORT"), entry("a/dev.yaml", "OLD_DATA"),
            entry("b/dev.yaml", "Data_URL"), entry("a/dev.yaml", "OTHER"), entry("c/dev.yaml", "DATA")
        ], vaultNames: ["default"])
        XCTAssertEqual(index.search("dAtA").map(\.keyName), ["Data_URL", "DATA", "OLD_DATA", "PORT", "D_A_T_A_B"])
        XCTAssertEqual(index.search("data", limit: 2).count, 2)
        XCTAssertEqual(index.search("  b/ url ").map(\.keyName), ["Data_URL"], "every word has to match")
        XCTAssertEqual(index.search("data nothing"), [])
        XCTAssertEqual(index.search(" "), [])
    }

    // MARK: Recent keys

    func testRecentKeysAreUniqueNewestFirstAndAtMostFive() throws {
        XCTAssertEqual(store.loadRecentKeys(), [])
        let start = Date(timeIntervalSince1970: 1_000_000)
        for number in 0..<7 {
            try store.recordRecentKey(vaultPath: vaults + "/web/dev.yaml", key: "K\(number)", now: start + Double(number))
        }
        XCTAssertEqual(store.loadRecentKeys().map(\.key), ["K6", "K5", "K4", "K3", "K2"])
        try store.recordRecentKey(vaultPath: vaults + "/web/dev.yaml", key: "K4", now: start + 60)
        try store.recordRecentKey(vaultPath: vaults + "/web/prod.yaml", key: "K4", now: start + 61)
        try store.recordRecentKey(vaultPath: "/elsewhere/dev.yaml", key: "K4", now: start + 62)
        let records = store.loadRecentKeys()
        XCTAssertEqual(records.map(\.vaultPath), ["/elsewhere/dev.yaml"] + ["prod", "dev", "dev", "dev"].map { vaults + "/web/\($0).yaml" })
        XCTAssertEqual(records.map(\.key), ["K4", "K4", "K4", "K6", "K5"])
        XCTAssertEqual(records[2].usedAt, start + 60)
        XCTAssertEqual(try FileManager.default.attributesOfItem(atPath: store.recentKeysPath)[.posixPermissions] as? Int, 0o600)
    }

    func testRecentKeysIgnoreFilesThatCannotBeTrusted() throws {
        try store.recordRecentKey(vaultPath: vaults + "/a.yaml", key: "K")
        XCTAssertEqual(chmod(store.recentKeysPath, 0o644), 0)
        XCTAssertEqual(store.loadRecentKeys(), [], "others can read it")
        for damaged in ["", "{", "{}", #"[{"vaultPath":1}]"#] {
            XCTAssertTrue(FileManager.default.createFile(
                atPath: store.recentKeysPath, contents: Data(damaged.utf8), attributes: [.posixPermissions: 0o600]
            ))
            XCTAssertEqual(store.loadRecentKeys(), [], damaged)
        }
        try store.recordRecentKey(vaultPath: vaults + "/a.yaml", key: "K")
        XCTAssertEqual(store.loadRecentKeys().map(\.key), ["K"], "the next use repairs it")

        // A link is neither read nor written through.
        let other = directory + "/other.json"
        try FileManager.default.moveItem(atPath: store.recentKeysPath, toPath: other)
        XCTAssertEqual(symlink(other, store.recentKeysPath), 0)
        XCTAssertEqual(store.loadRecentKeys(), [])
        let before = try Data(contentsOf: URL(fileURLWithPath: other))
        try store.recordRecentKey(vaultPath: vaults + "/a.yaml", key: "NEW")
        XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: other)), before)
        XCTAssertEqual(store.loadRecentKeys().map(\.key), ["NEW"])
    }

    func testRecentEntryKeepsItsNameNextToALink() throws {
        let recipient = try SopsAdapter().recipient(for: SopsAdapter().generateMasterKey())
        try createVault("webapp/prod.yaml", recipient: recipient)
        try createVault("z/a/prod.yaml", recipient: recipient)
        for path in ["/alias", "/a"] { try FileManager.default.createDirectory(atPath: vaults + path, withIntermediateDirectories: true) }
        XCTAssertEqual(symlink(vaults + "/webapp/prod.yaml", vaults + "/alias/link.yaml"), 0)
        // The path that it leads to ends in its own.
        XCTAssertEqual(symlink(vaults + "/z/a/prod.yaml", vaults + "/a/prod.yaml"), 0)
        for path in ["/z/a/prod.yaml", "/webapp/prod.yaml"] { try store.recordRecentKey(vaultPath: vaults + path, key: "API_TOKEN") }
        for name in ["default", "work"] {
            try store.updateConfig {
                try $0.unbind($0.allVaults[0].name)
                try $0.bind(VaultBinding(name, self.vaults))
            }
            let index = try VaultIndex.build(from: store)
            XCTAssertEqual(index.entries.map(\.vaultRelativePath), ["a/prod.yaml", "alias/link.yaml", "webapp/prod.yaml", "z/a/prod.yaml"])
            XCTAssertEqual(index.entries.map(\.isLink), [true, true, false, false])
            XCTAssertEqual(index.recent(store.loadRecentKeys()).map(\.vaultRelativePath), ["webapp/prod.yaml", "z/a/prod.yaml"], name)
        }
    }

    func testRecentEntriesHaveToExistStill() {
        let entries = [entry("a/dev.yaml", "ONE"), entry("a/dev.yaml", "TWO"), entry("b/dev.yaml", "ONE")]
        // Before v1.1.0, some were relative to a directory that nothing names any more.
        let records = [
            ("a/dev.yaml", "ONE"), ("/v/b/dev.yaml", "ONE"), ("/v/a/dev.yaml", "GONE"), ("/v/a/dev.yaml", "TWO"), ("/v/a/dev.yaml", "TWO")
        ].map {
            RecentKeyRecord(vaultPath: $0.0, key: $0.1, usedAt: Date())
        }
        XCTAssertEqual(VaultIndex(entries: entries, vaultNames: ["default"]).recent(records), [entries[2], entries[1]])
    }
}
