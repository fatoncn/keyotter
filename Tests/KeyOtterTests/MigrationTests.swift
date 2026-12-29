import XCTest
@testable import KeyOtterCore

/// Taking over the data directory and the settings file that NanoKey, the name before v1.0.0, left behind.
final class MigrationTests: TemporaryDirectoryTestCase {
    private var legacy: String { directory + "/NanoKey" }
    private var current: String { directory + "/KeyOtter" }
    private let sealer = InMemoryKeySealer()

    /// Every file with its content and its inode, by relative path.
    private func snapshot(_ root: String) throws -> [String: [String]] {
        var result: [String: [String]] = [:]
        for path in try FileManager.default.subpathsOfDirectory(atPath: root) {
            var info = stat()
            XCTAssertEqual(lstat(root + "/" + path, &info), 0)
            let content = info.st_mode & S_IFMT == S_IFREG ? try Data(contentsOf: URL(fileURLWithPath: root + "/" + path)).base64EncodedString() : ""
            result[path] = ["\(info.st_ino)", "\(info.st_mode)", content]
        }
        return result
    }

    /// Two master keys, their vault directories, recent variables, a call log and the lock files.
    private func fillLegacy() throws {
        let store = KeyStore(directory: legacy)
        try store.prepareDirectory()
        for name in ["default", "work"] {
            let sealed = try sealer.seal(SecretBuffer(text: "secret of \(name)"), recipient: "age1\(name)")
            try FileManager.default.createDirectory(
                atPath: store.keysDirectory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700]
            )
            try AtomicFile.write(JSONEncoder().encode(sealed), to: store.path(ofKey: name), mode: 0o600, replacing: false)
        }
        try store.updateConfig {
            $0.defaultVaultDir = "/vaults/own"
            try $0.bind(VaultBinding(name: "work", path: "/vaults/work", key: "work"))
        }
        try store.recordRecentKey(vaultPath: "/vaults/work/a.yaml", key: "TOKEN")
        for name in ["audit.log", ".audit.lock"] { try AtomicFile.write(Data("{}\n".utf8), to: legacy + "/" + name, mode: 0o600, replacing: false) }
    }

    /// What is left when the app was killed: a socket that nobody answers on.
    private func leaveDeadSocket() throws { close(try UnixSocket.listen(legacy + "/agent.sock")) }

    func testDirectoryMovesAsAWholeAndStaysReadable() throws {
        try fillLegacy()
        let before = try snapshot(legacy)
        XCTAssertEqual(Set(before.keys), [
            "keystore.json", "keys", "keys/work.json", "config.json", ".config.lock", "recent.json", "audit.log", ".audit.lock"
        ])
        var info = stat()
        XCTAssertEqual(lstat(legacy, &info), 0)
        let inode = info.st_ino
        try leaveDeadSocket()

        let store = try KeyStore.migrated(in: directory)
        XCTAssertEqual(store.directory, current)
        XCTAssertFalse(RiskPolicy.exists(legacy))
        XCTAssertEqual(try snapshot(current), before, "same files, same bytes, and no socket")
        XCTAssertEqual(lstat(current, &info), 0)
        XCTAssertEqual(info.st_ino, inode)

        XCTAssertEqual(try store.loadKeys().map(\.name), ["default", "work"])
        for name in ["default", "work"] { XCTAssertEqual(try sealer.unseal(store.key(named: name).sealed).text, "secret of \(name)") }
        XCTAssertEqual(try store.loadConfig().allVaults.map(\.path), ["/vaults/own", "/vaults/work"])
        XCTAssertEqual(store.loadRecentKeys().map(\.key), ["TOKEN"])

        XCTAssertEqual(try KeyStore.migrated(in: directory).directory, current)
        XCTAssertEqual(try snapshot(current), before, "nothing left to do")
    }

    func testRunningNanoKeyKeepsItsDirectory() throws {
        try fillLegacy()
        let server = try SocketServer(path: legacy + "/agent.sock") { _ in }
        let before = try snapshot(legacy)
        XCTAssertThrowsError(try KeyStore.migrated(in: directory)) {
            XCTAssertEqual($0.localizedDescription, "检测到旧版 NanoKey 仍在运行，请先退出 NanoKey 后再启动 KeyOtter")
        }
        XCTAssertEqual(try snapshot(legacy), before)
        XCTAssertFalse(RiskPolicy.exists(current), "no empty store in its place")
        server.stop()
        XCTAssertNoThrow(try KeyStore.migrated(in: directory))
        XCTAssertTrue(RiskPolicy.exists(current + "/keystore.json"))
    }

    func testExistingDirectoryIsNeitherReplacedNorMerged() throws {
        try fillLegacy()
        try KeyStore(directory: current).updateConfig { $0.grantDurationSeconds = 1800 }
        let before = try [legacy, current].map(snapshot)
        XCTAssertEqual(try KeyStore.migrated(in: directory).directory, current)
        XCTAssertEqual(try [legacy, current].map(snapshot), before)
    }

    func testNothingIsCreatedForANewUser() throws {
        XCTAssertEqual(try KeyStore.migrated(in: directory).directory, current)
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: directory), [])
    }

    private func assertStays(_ what: String, line: UInt = #line) {
        XCTAssertThrowsError(try KeyStore.migrated(in: directory), what, line: line)
        XCTAssertTrue(RiskPolicy.exists(legacy), what, line: line)
        XCTAssertFalse(RiskPolicy.exists(current), what, line: line)
    }

    func testSuspiciousLegacyDirectoryIsLeftAlone() throws {
        try KeyStore(directory: directory + "/elsewhere").prepareDirectory()
        XCTAssertEqual(symlink(directory + "/elsewhere", legacy), 0)
        assertStays("a link")
        XCTAssertEqual(unlink(legacy), 0)
        try fillLegacy()
        XCTAssertEqual(chmod(legacy, 0o750), 0)
        assertStays("open to others")
        XCTAssertEqual(chmod(legacy, 0o700), 0)
        try Data().write(to: URL(fileURLWithPath: legacy + "/agent.sock"))
        assertStays("not a socket")
        XCTAssertEqual(unlink(legacy + "/agent.sock"), 0)
        XCTAssertNoThrow(try KeyStore.migrated(in: directory))
    }

    func testAppAndCommandLineMayStartTogether() throws {
        for _ in 0..<20 {
            try fillLegacy()
            try leaveDeadSocket()
            let errors = Recorder<String>()
            let directory = directory
            DispatchQueue.concurrentPerform(iterations: 8) { _ in
                do { _ = try KeyStore.migrated(in: directory) } catch { errors.append(error.localizedDescription) }
            }
            XCTAssertEqual(errors.values, [])
            XCTAssertTrue(RiskPolicy.exists(current + "/keystore.json"))
            XCTAssertFalse(RiskPolicy.exists(legacy))
            try FileManager.default.removeItem(atPath: current)
        }
    }

    /// The new name is one byte longer, so the socket may fit under the old one only.
    func testDirectoryStaysWhenTheNewSocketPathWouldBeTooLong() throws {
        for (length, fits) in [(103, false), (102, true)] {
            var parent = directory + "/"
            parent += String(repeating: "p", count: length - "/NanoKey/agent.sock".utf8.count - parent.utf8.count)
            let (legacy, current) = (parent + "/NanoKey", parent + "/KeyOtter")
            try KeyStore(directory: legacy).prepareDirectory()
            XCTAssertEqual((legacy + "/agent.sock").utf8.count, length)
            close(try UnixSocket.listen(legacy + "/agent.sock"))
            if fits {
                XCTAssertNoThrow(try KeyStore.migrated(in: parent))
                XCTAssertNoThrow(close(try UnixSocket.listen(current + "/agent.sock")))
            } else {
                XCTAssertThrowsError(try KeyStore.migrated(in: parent)) { XCTAssertEqual($0.localizedDescription, "socket 路径过长") }
                XCTAssertTrue(RiskPolicy.exists(legacy + "/agent.sock"), "not even the dead socket is gone")
                XCTAssertFalse(RiskPolicy.exists(current))
            }
        }
    }

    // MARK: The settings file of a vault directory

    /// Taking the old file for a missing one would lower every `asset` variable to `standard`.
    func testLegacySettingsFileIsAnErrorUntilItIsRenamed() throws {
        let vaults = directory + "/vaults"
        try FileManager.default.createDirectory(atPath: vaults, withIntermediateDirectories: false)
        try Data("ONE=ENC[x]\n".utf8).write(to: URL(fileURLWithPath: vaults + "/a.env"))
        let settings = #"{"version": 1, "files": {"a.env": "asset"}}"#
        try Data(settings.utf8).write(to: URL(fileURLWithPath: vaults + "/.nanokey.json"))
        let store = KeyStore(directory: directory + "/data")
        try store.updateConfig { $0.defaultVaultDir = vaults }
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
            for name in ["old", "good"] { try $0.bind(VaultBinding(name: name, path: self.directory + "/" + name, key: name)) }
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
