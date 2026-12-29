import XCTest
@testable import KeyOtterCore

/// The settings file that NanoKey, the name before v1.0.0, left in a vault directory.
final class MigrationTests: TemporaryDirectoryTestCase {
    /// Taking the old file for a missing one would lower every `asset` variable to `standard`.
    func testLegacySettingsFileIsAnErrorUntilItIsRenamed() throws {
        let vaults = directory + "/vaults"
        try FileManager.default.createDirectory(atPath: vaults, withIntermediateDirectories: false)
        try Data("ONE=ENC[x]\n".utf8).write(to: URL(fileURLWithPath: vaults + "/a.env"))
        let settings = #"{"version": 1, "files": {"a.env": "asset"}}"#
        try Data(settings.utf8).write(to: URL(fileURLWithPath: vaults + "/.nanokey.json"))
        let store = KeyStore(directory: directory + "/data")
        try store.bind("default", vaults)
        let hint = "检测到旧版策略文件 .nanokey.json，请先在密钥库中执行 git mv .nanokey.json .keyotter.json 并提交"

        XCTAssertThrowsError(try RiskPolicy.load(from: vaults)) { XCTAssertTrue($0.localizedDescription.hasPrefix(hint), $0.localizedDescription) }
        XCTAssertThrowsError(try RiskPolicy.update(in: vaults) { $0.files["b.env"] = .asset }) {
            XCTAssertTrue($0.localizedDescription.hasPrefix(hint), $0.localizedDescription)
        }
        XCTAssertFalse(RiskPolicy.exists(vaults + "/.keyotter.json"), "a new file would hide the old one")
        let output = try cli("keys", "-p", "web", "-e", "dev", environment: ["KEYOTTER_DATA_DIR": store.directory])
        XCTAssertEqual(output.status, 1)
        XCTAssertTrue(output.stderr.hasPrefix("keyotter: " + hint), output.stderr)

        for text in [#"{"version": 1}"#, settings, "damaged"] {
            try Data(text.utf8).write(to: URL(fileURLWithPath: vaults + "/.keyotter.json"))
            XCTAssertThrowsError(try RiskPolicy.load(from: vaults), "the current file does not hide the old one") {
                XCTAssertTrue($0.localizedDescription.hasPrefix(".nanokey.json 和 .keyotter.json 同时存在"), $0.localizedDescription)
            }
        }
        XCTAssertEqual(rename(vaults + "/.nanokey.json", vaults + "/.keyotter.json"), 0)
        XCTAssertEqual(try RiskPolicy.load(from: vaults).policy.files, ["a.env": .asset])

        XCTAssertEqual(unlink(vaults + "/.keyotter.json"), 0)
        XCTAssertNil(try RiskPolicy.load(from: vaults).file, "none by either name means no settings")
        XCTAssertEqual(symlink("/nowhere", vaults + "/.nanokey.json"), 0)
        XCTAssertThrowsError(try RiskPolicy.load(from: vaults), "a dangling link is there as well")
    }

    func testNotBeingAbleToLookIsNotAbsence() throws {
        let closed = directory + "/closed"
        try FileManager.default.createDirectory(atPath: closed, withIntermediateDirectories: false)
        XCTAssertFalse(try RiskPolicy.isPresent(closed + "/.nanokey.json"))
        XCTAssertEqual(chmod(closed, 0), 0)
        defer { chmod(closed, 0o700) }
        XCTAssertThrowsError(try RiskPolicy.isPresent(closed + "/.nanokey.json"))
        XCTAssertThrowsError(try RiskPolicy.load(from: closed))
    }

    func testListFailsWhenSettingsCannotBeUsed() throws {
        let data = directory + "/data"
        for name in ["good", "old"] {
            try FileManager.default.createDirectory(atPath: directory + "/" + name, withIntermediateDirectories: false)
            try Data("A=1\n".utf8).write(to: URL(fileURLWithPath: directory + "/" + name + "/a.env"))
        }
        try KeyStore(directory: data).updateConfig {
            for name in ["old", "good"] { try $0.bind(VaultBinding(name, self.directory + "/" + name)) }
        }
        let list = { try self.cli("list", $0, $1, environment: ["KEYOTTER_DATA_DIR": data]) }
        for (file, reason) in [(".nanokey.json", "检测到旧版策略文件"), (".keyotter.json", "危险等级设置损坏")] {
            let path = directory + "/old/" + file
            try Data("{".utf8).write(to: URL(fileURLWithPath: path))
            let single = try list("-v", "old")
            XCTAssertEqual(single.status, 1)
            XCTAssertEqual(single.stdout, "")
            XCTAssertTrue(single.stderr.contains(reason), single.stderr)
            let all = try cli("list", "--all", environment: ["KEYOTTER_DATA_DIR": data])
            XCTAssertEqual(all.status, 1)
            XCTAssertEqual(all.stdout, "good:a.env\n", "the others are still listed")
            XCTAssertTrue(all.stderr.contains("没有列出密钥库 old：" + reason), all.stderr)
            XCTAssertEqual(unlink(path), 0)
        }
        XCTAssertEqual(try list("-v", "old").status, 0)
    }
}
