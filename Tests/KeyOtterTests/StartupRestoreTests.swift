import AppKit
import XCTest
@testable import KeyOtterApp
@testable import KeyOtterCore

/// Bringing saved grants back without a request: right after the start, or from the menu.
final class StartupRestoreTests: PersistedGrantTestCase {
    private var other: String { directory + "/home/dev.yaml" }

    /// How many variables came back, and how often Touch ID was asked for.
    private func restore() throws -> [Int] {
        let before = sealer.reasons.values.count
        let count = try service.restoreDormantGrants()
        return [count, sealer.reasons.values.count - before]
    }

    /// A second vault directory with a master key of its own, and an approved read of `KEY` in it.
    private func approveOther() throws {
        let key = try store.createVault(name: "home", directory: directory + "/home", sealer: sealer, sops: SopsAdapter()).key
        try SopsAdapter().createVault(at: other, key: "KEY", value: "canary-3", recipient: key.recipient)
        try assertOther(windows: 1, unseals: 1)
    }

    private func assertOther(windows: Int, unseals: Int, line: UInt = #line) throws {
        let before = (presented.values.count, sealer.reasons.values.count)
        let output = try cli("run", "--file", other, "--only", "KEY", "--reason", "测试", "--", "/bin/sh", "-c", "printf %s \"$KEY\"", in: project)
        XCTAssertEqual(output.stdout, "canary-3", output.stderr, line: line)
        XCTAssertEqual([presented.values.count - before.0, sealer.reasons.values.count - before.1], [windows, unseals], "windows, unseals", line: line)
    }

    private func dormantKeys() -> [String] { service.status.grants.filter { $0.isDormant == true }.flatMap(\.keys).sorted() }

    private func assertNoKeyIsLeft(line: UInt = #line) {
        XCTAssertEqual(service.status.state, .locked, line: line)
        XCTAssertTrue(service.status.keys.allSatisfy { !$0.isUnlocked }, line: line)
    }

    private func wait(_ what: String, until isDone: () -> Bool) {
        let deadline = Date(timeIntervalSinceNow: 10)
        while !isDone(), Date() < deadline { usleep(10_000) }
        XCTAssertTrue(isDone(), what)
    }

    @MainActor func testOneTouchIDBringsEverythingOfAKeyBack() throws {
        XCTAssertEqual(try restore(), [0, 0], "nothing is saved")
        for scope in [GrantScope.project, .host] {
            decide(.allow(scope, .ninetyDays))
            try assertRead(windows: 1, unseals: 1)
            try assertRead("TWO", windows: 1, unseals: 1)
            XCTAssertEqual(try restore(), [0, 0], "all of it is in memory")

            try restart(after: 86400)
            let dormant = try XCTUnwrap(service.status.grants.first)
            XCTAssertEqual(AppDelegate.iconState(for: service.status), .locked)
            let changes = Recorder<Bool>()
            service.onChange = { changes.append(true) }
            XCTAssertEqual(try restore(), [2, 1])
            XCTAssertEqual(sealer.reasons.values.last, "恢复「web / dev」已保存的普通读取授权（主密钥 work）")
            XCTAssertFalse(changes.values.isEmpty)
            let grant = try XCTUnwrap(service.status.grants.first)
            XCTAssertEqual(service.status.grants.count, 1)
            XCTAssertEqual([grant.id, grant.label, grant.keys.joined()], [dormant.id, dormant.label, "ONETWO"])
            XCTAssertEqual([grant.secondsLeft, Int(grant.ownerPID)], [89 * 86400, 0])
            XCTAssertNil(grant.isDormant)
            XCTAssertEqual([dormant.ownerNote, grant.ownerNote], ["重启前批准，可从菜单或首次读取时用 Touch ID 恢复", "按应用签名匹配"])
            XCTAssertEqual(AppDelegate.iconState(for: service.status), .active)
            assertNoKeyIsLeft()
            let event = try XCTUnwrap(events(.read).last)
            XCTAssertEqual([event.source == .app, event.auth == .restored, event.result == .allowed], [true, true, true])
            XCTAssertEqual([event.vault, event.keys.joined()], ["work:web/dev.yaml", "ONETWO"])

            XCTAssertEqual(try restore(), [0, 0])
            try assertRead(windows: 0, unseals: 0)
            try assertRead("TWO", windows: 0, unseals: 0)
            service.lockForScreenSleep()
            try assertRead(windows: 0, unseals: 0, "like any other grant")
            XCTAssertEqual(try cli("revoke", "--id", dormant.id).status, 0)
            XCTAssertEqual(savedKeys(), [])
        }
    }

    /// Restarts with every saved grant given to the program with this identifier instead, signed as if it had been approved.
    private func restart(asGivenTo identifier: String) throws {
        let (host, key, file) = (try XCTUnwrap(Data(base64Encoded: requirement(for: identifier))), try store.key(named: "work"), GrantFile(store: store))
        try restart {
            let secret = try sealer.unseal(key.sealed)
            defer { secret.wipe() }
            let authenticator = try GrantAuthenticator(secret, key.sealed)
            let records = try file.load().map { old in
                var record = GrantRecord(
                    grantID: old.grantID, recordID: old.recordID, uid: old.uid, seal: old.seal, keyName: old.keyName, recipient: old.recipient,
                    vaultName: old.vaultName, vaultRoot: old.vaultRoot, vaultPath: old.vaultPath, vaultDigest: old.vaultDigest, key: old.key,
                    scope: old.scope, host: host, directory: old.directory, issued: old.issued
                )
                authenticator.sign(&record, lasting: old.duration)
                return record
            }
            try file.save(records)
        }
    }

    func testWhatCameBackKeepsTheNameOfItsApplication() throws {
        applications.append(("com.example.ide", URL(fileURLWithPath: "/nonexistent/IDE.app")))
        for (scope, label) in [(GrantScope.host, "整个 IDE"), (.project, "项目 web（IDE）")] {
            decide(.allow(scope, .ninetyDays))
            try assertRead(windows: 1, unseals: 1)
            try restart(asGivenTo: "com.example.ide")
            let dormant = try XCTUnwrap(service.status.grants.first)
            XCTAssertEqual(dormant.isDormant, true)
            XCTAssertEqual([dormant.label, dormant.programNote], [label, "程序标识 com.example.ide"])
            XCTAssertEqual(dormant.ownerNote, "重启前批准，可从菜单或首次读取时用 Touch ID 恢复")

            XCTAssertEqual(try restore(), [1, 1])
            XCTAssertEqual(service.status.grants.count, 1)
            let grant = try XCTUnwrap(service.status.grants.first)
            XCTAssertNil(grant.isDormant)
            XCTAssertEqual([grant.id, grant.label, grant.programNote], [dormant.id, label, "程序标识 com.example.ide"])
            XCTAssertEqual(grant.ownerNote, "按应用签名匹配")
            XCTAssertEqual(try cli("revoke", "--all").status, 0)
        }
    }

    func testNothingIsLockedWhileTheApplicationIsLookedFor() throws {
        decide(.allow(.host, .ninetyDays))
        try assertRead(windows: 1, unseals: 1)
        try restart(asGivenTo: "com.example.ide")
        applications.append(("com.example.ide", URL(fileURLWithPath: "/nonexistent/IDE.app")))
        let waited = Recorder<DispatchTimeoutResult>()
        onLookup.append { [weak service] in
            let done = DispatchSemaphore(value: 0)
            DispatchQueue.global().async {
                _ = service?.currentLockGeneration
                done.signal()
            }
            waited.append(done.wait(timeout: .now() + 10))
        }
        XCTAssertEqual(try restore(), [1, 1])
        XCTAssertEqual(waited.values, [.success], "looked for once, without the lock")
        XCTAssertEqual(service.status.grants.map(\.label), ["整个 IDE"])
    }

    /// There is no caller while grants are restored, so each one has to be checked afterwards.
    func testOnlyTheSameProgramAndProjectMayUseWhatCameBack() throws {
        try assertRead(windows: 1, unseals: 1)
        try restart()
        XCTAssertEqual(try restore(), [1, 1])
        let genuine = try XCTUnwrap(host)
        decide(.deny)
        XCTAssertEqual(try read(in: directory + "/projects/other").status, 1)
        host = try launch(program("demohost", build: 1))
        XCTAssertEqual(try read().status, 1, "another build")
        host = try launch(genuine.path)
        try assertRead(windows: 0, unseals: 0, "another instance")
    }

    func testOnlyWhatIsNotInMemoryComesBack() throws {
        try assertRead(windows: 1, unseals: 1)
        try restart()
        XCTAssertEqual(try restore(), [1, 1])
        try assertRead("TWO", windows: 1, unseals: 1)
        XCTAssertEqual(try restore(), [0, 0])
        // Approved again under another scope before the saved one came back.
        try restart()
        decide(.allow(.host, .ninetyDays))
        XCTAssertEqual(try read("TWO", in: directory + "/projects/other").stdout, "canary-2")
        XCTAssertEqual(dormantKeys(), ["ONE", "TWO"])
        XCTAssertEqual(try restore(), [2, 1])
        XCTAssertEqual(dormantKeys(), [])
        // A clock from before the approval proves nothing.
        try restart(after: -3600)
        XCTAssertEqual(try restore(), [0, 0])
    }

    func testEachMasterKeyIsAskedForOnce() throws {
        try assertRead(windows: 1, unseals: 1)
        try approveOther()
        try restart()
        XCTAssertEqual(try restore(), [2, 2])
        XCTAssertEqual(sealer.reasons.values.suffix(2), [
            "恢复「work · web / dev」已保存的普通读取授权（主密钥 work）", "恢复「home · dev」已保存的普通读取授权（主密钥 home）"
        ], "in the order of the vault directories")
        XCTAssertEqual(dormantKeys(), [])
        assertNoKeyIsLeft()
        try assertRead(windows: 0, unseals: 0)
        try assertOther(windows: 0, unseals: 0)
    }

    func testARefusalStopsAndLeavesTheRestForTheFirstRead() throws {
        try assertRead(windows: 1, unseals: 1)
        try approveOther()
        for refused in 1...2 {
            try restart()
            let before = sealer.reasons.values.count
            if refused == 1 { sealer.mode = .refuse } else { sealer.beforeOpening = { [sealer] in sealer.mode = .refuse } }
            XCTAssertThrowsError(try service.restoreDormantGrants()) { XCTAssertEqual(($0 as? KeyOtterError)?.outcome, .cancelled) }
            XCTAssertEqual(sealer.reasons.values.count - before, refused, "no further key is asked for")
            XCTAssertEqual(try events(.read).last?.result, .cancelled)
            (sealer.mode, sealer.beforeOpening) = (.open, {})
            XCTAssertEqual(savedKeys(), ["KEY", "ONE"])
            XCTAssertEqual(dormantKeys(), refused == 1 ? ["KEY", "ONE"] : ["KEY"])
            XCTAssertTrue(service.approvals.isEmpty)
            assertNoKeyIsLeft()
            try assertRead(windows: 0, unseals: refused == 1 ? 1 : 0)
            try assertOther(windows: 0, unseals: 1)
        }
    }

    func testALockWithdrawsTouchID() throws {
        try assertRead(windows: 1, unseals: 1)
        try restart()
        sealer.mode = .wait
        let done = expectation(description: "withdrawn")
        DispatchQueue.global().async { [service = service!] in
            do { XCTFail("restored \(try service.restoreDormantGrants())") } catch { XCTAssertEqual((error as? KeyOtterError)?.outcome, .locked) }
            done.fulfill()
        }
        XCTAssertEqual(sealer.waiting.wait(timeout: .now() + 10), .success)
        XCTAssertFalse(service.approvals.isEmpty, "the app counts as busy")
        service.lockForScreenSleep()
        wait(for: [done], timeout: 10)
        sealer.mode = .open
        XCTAssertEqual(dormantKeys(), ["ONE"])
        try assertRead(windows: 0, unseals: 1)

        // Touch ID may succeed just before.
        try restart()
        sealer.beforeOpening = { [service = service!] in service.lockForScreenSleep() }
        XCTAssertThrowsError(try service.restoreDormantGrants()) { XCTAssertEqual(($0 as? KeyOtterError)?.outcome, .locked) }
        XCTAssertEqual(dormantKeys(), ["ONE"])
        assertNoKeyIsLeft()
    }

    /// Between Touch ID and sops, the vaults are read and the preferences applied.
    func testALockWhileTheVaultsAreReadWipesTheKeyAtOnce() throws {
        try service.updateConfig { $0.maxGrantDuration = .always }
        decide(.allow(.project, .always))
        try assertRead(windows: 1, unseals: 1)
        try restart()
        let isReadable = Recorder<Bool>()
        // The closure holds the sealer that holds it.
        defer { sealer.beforeOpening = {} }
        sealer.beforeOpening = { [service = service!, sealer, store] in
            // Applied by the first look at the vaults, which reports the change from there.
            _ = try? store.updateConfig { $0.maxGrantDuration = .ninetyDays }
            service.onChange = {
                service.onChange = nil
                isReadable.append((try? sealer.opened?.text) != nil)
                service.lockForScreenSleep()
                isReadable.append((try? sealer.opened?.text) != nil)
            }
        }
        XCTAssertThrowsError(try service.restoreDormantGrants()) { XCTAssertEqual(($0 as? KeyOtterError)?.outcome, .locked) }
        XCTAssertEqual(isReadable.values, [true, false], "before and right after the lock")
        XCTAssertEqual(dormantKeys(), ["ONE"])
        assertNoKeyIsLeft()
    }

    func testForgedRecordsGoAndTheOthersComeBack() throws {
        try assertRead(windows: 1, unseals: 1)
        try assertRead("TWO", windows: 1, unseals: 1)
        try restart { try edit { if $0["key"] as? String == "TWO" { $0["directory"] = directory + "/projects" } } }
        XCTAssertEqual(try restore(), [1, 1])
        XCTAssertEqual(savedKeys(), ["ONE"])
        XCTAssertEqual(service.status.grants.flatMap(\.keys), ["ONE"])
        let event = try XCTUnwrap(events(.integrity).last)
        XCTAssertEqual([event.source == .app, event.result == .error], [true, true])
        XCTAssertEqual([event.vault, event.keys.joined()], ["work:web/dev.yaml", "TWO"])
        XCTAssertEqual(event.error, "grants.json 里的授权与批准时不一致，已作废 1 条，需要重新批准")
        try assertRead(windows: 0, unseals: 0)

        try restart { try edit { $0["issued"] = ($0["issued"] as? Int ?? 0) + 1 } }
        XCTAssertEqual(try restore(), [0, 1], "nothing but forged ones")
        XCTAssertEqual(service.status.grants, [])
        XCTAssertEqual(try events(.integrity).count, 2)
    }

    func testAChangedVaultIsNotDecrypted() throws {
        let settings = directory + "/vault/.keyotter.json"
        let raise = { try #"{"version": 1, "files": {"web/dev.yaml": "asset"}}"#.write(toFile: settings, atomically: true, encoding: .utf8) }
        let touch = { [file] in try (String(contentsOfFile: file, encoding: .utf8) + "\n").write(toFile: file, atomically: true, encoding: .utf8) }
        let original = try XCTUnwrap(FileManager.default.contents(atPath: file))
        for (name, change) in [("level", raise), ("contents", touch)] {
            for isDuringTouchID in [false, true] {
                try assertRead(windows: 1, unseals: 1, name)
                try restart()
                let reads = try events(.read).count
                if isDuringTouchID { sealer.beforeOpening = { try? change() } } else { try change() }
                XCTAssertEqual(try restore(), [0, isDuringTouchID ? 1 : 0], name)
                sealer.beforeOpening = {}
                XCTAssertEqual(savedKeys(), [], name)
                XCTAssertEqual(service.status.grants, [], name)
                XCTAssertEqual(try events(.read).count, reads, name)
                try? FileManager.default.removeItem(atPath: settings)
                try original.write(to: URL(fileURLWithPath: file))
            }
        }
    }

    func testAVaultThatIsNotThereKeepsItsGrants() throws {
        try assertRead(windows: 1, unseals: 1)
        try restart()
        XCTAssertEqual(rename(file, file + ".away"), 0)
        XCTAssertEqual(try restore(), [0, 0])
        XCTAssertEqual(savedKeys(), ["ONE"])
        XCTAssertEqual(rename(file + ".away", file), 0)
        XCTAssertEqual(try restore(), [1, 1])
        try assertRead(windows: 0, unseals: 0)
    }

    func testRevokingDuringTouchIDCounts() throws {
        try assertRead(windows: 1, unseals: 1)
        try restart()
        sealer.beforeOpening = { [service = service!] in service.revoke(id: nil) }
        XCTAssertEqual(try restore(), [0, 1])
        XCTAssertEqual(service.status.grants, [])
        XCTAssertEqual(savedKeys(), [])
    }

    func testWithoutTheCallLogNobodyIsAsked() throws {
        try assertRead(windows: 1, unseals: 1)
        try restart()
        XCTAssertEqual(chmod(directory + "/audit.log", 0o644), 0)
        let before = sealer.reasons.values.count
        XCTAssertThrowsError(try service.restoreDormantGrants()) {
            XCTAssertTrue($0.localizedDescription.contains("无法写入调用日志，已拒绝恢复授权"))
            XCTAssertTrue(AppDelegate.isWorthTelling($0))
        }
        XCTAssertEqual(sealer.reasons.values.count, before)
        XCTAssertEqual(chmod(directory + "/audit.log", 0o600), 0)

        // Broken while Touch ID waits: decrypted, but not put in memory.
        sealer.beforeOpening = { [log = directory + "/audit.log"] in chmod(log, 0o644) }
        XCTAssertThrowsError(try service.restoreDormantGrants())
        XCTAssertEqual(dormantKeys(), ["ONE"])
        sealer.beforeOpening = {}
        XCTAssertEqual(chmod(directory + "/audit.log", 0o600), 0)
        XCTAssertEqual(try restore(), [1, 1])
    }

    /// A vault that is decrypted but cannot be used, and restarts with a saved grant for it. No approved read can leave such a
    /// record, so this one is signed here.
    private func restartWithUnusableVault() throws {
        let key = try store.key(named: "work")
        let sops = try start("/usr/bin/env", ["sops", "encrypt", "--age", key.recipient, "--input-type", "json", "--output-type", "json", "--filename-override", "a.json"], input: #"{"BAD": "a\u0000b"}"#)()
        XCTAssertEqual(sops.status, 0, sops.stderr)
        let path = directory + "/vault/web/a.json"
        try sops.stdout.write(toFile: path, atomically: true, encoding: .utf8)
        try restart {
            let file = GrantFile(store: store)
            let saved = try file.load()
            let good = try XCTUnwrap(saved.first { $0.key == "ONE" })
            var bad = try GrantRecord(
                grantID: "bad", recordID: "bad", uid: good.uid, seal: good.seal, keyName: good.keyName, recipient: good.recipient, vaultName: good.vaultName,
                vaultRoot: good.vaultRoot, vaultPath: path, vaultDigest: VaultFile(path: path).digest, key: "BAD", scope: good.scope, host: good.host,
                directory: good.directory, issued: good.issued
            )
            let secret = try sealer.unseal(key.sealed)
            defer { secret.wipe() }
            try GrantAuthenticator(secret, key.sealed).sign(&bad, lasting: .ninetyDays)
            try file.save([bad] + saved)
        }
    }

    func testAVaultThatCannotBeUsedDoesNotHoldUpTheOthers() throws {
        try assertRead(windows: 1, unseals: 1)
        try restartWithUnusableVault()
        let reads = try events(.read).count
        XCTAssertThrowsError(try service.restoreDormantGrants()) { XCTAssertTrue($0.localizedDescription.contains("NUL")) }
        XCTAssertEqual(dormantKeys(), ["BAD"])
        let events = try events(.read).dropFirst(reads)
        XCTAssertEqual(events.map(\.vault), ["work:web/a.json", "work:web/dev.yaml"], "one line each")
        XCTAssertEqual(events.map(\.keys), [["BAD"], ["ONE"]])
        XCTAssertEqual(events.map(\.result), [.error, .allowed])
        XCTAssertTrue(events.allSatisfy { $0.auth == .restored && $0.source == .app })
        try assertRead(windows: 0, unseals: 0)
    }

    func testAReadIsNotHeldUpByAnUnusableVaultOfTheSameKey() throws {
        try assertRead(windows: 1, unseals: 1)
        try restartWithUnusableVault()
        try assertRead(windows: 0, unseals: 1)
        XCTAssertEqual(dormantKeys(), ["BAD"])
        assertNoKeyIsLeft()
        let before = sealer.reasons.values.count
        XCTAssertEqual(try service.restoreDormantGrants(automatic: true), 0)
        XCTAssertEqual(sealer.reasons.values.count, before, "not again by itself")
        XCTAssertThrowsError(try service.restoreDormantGrants(), "but when the user asks")
        XCTAssertEqual(sealer.reasons.values.count, before + 1)
        service.lockForScreenSleep()
        XCTAssertThrowsError(try service.restoreDormantGrants(automatic: true), "a lock starts over")
        XCTAssertEqual(sealer.reasons.values.count, before + 2)
    }

    /// The read comes first, and the app's own attempt is queued behind it.
    func testAReadBringsBackTheOtherVaultsOfItsKey() throws {
        let second = directory + "/vault/web/staging.yaml"
        try SopsAdapter().createVault(at: second, key: "KEY", value: "canary-4", recipient: store.key(named: "work").recipient)
        let readSecond = { [self] in try cli("run", "--file", second, "--only", "KEY", "--reason", "测试", "--", "/bin/sh", "-c", "printf %s \"$KEY\"", in: project) }
        try assertRead(windows: 1, unseals: 1)
        XCTAssertEqual(try readSecond().stdout, "canary-4")
        try restart()
        let (asked, answer) = (DispatchSemaphore(value: 0), DispatchSemaphore(value: 0))
        sealer.beforeOpening = {
            asked.signal()
            _ = answer.wait(timeout: .now() + 20)
        }
        let before = (presented.values.count, sealer.reasons.values.count)
        let finish = try start(
            Self.cliPath, ["run", "--file", file, "--only", "ONE", "--reason", "测试", "--", "/bin/sh", "-c", "printf %s \"$ONE\""], directory: project
        )
        XCTAssertEqual(asked.wait(timeout: .now() + 10), .success)
        let done = expectation(description: "nothing left to restore")
        DispatchQueue.global().async { [service = service!] in
            XCTAssertEqual(try? service.restoreDormantGrants(automatic: true), 0)
            done.fulfill()
        }
        wait("the app waits") { service.approvals.count == 2 }
        answer.signal()
        let output = finish()
        wait(for: [done], timeout: 10)
        XCTAssertEqual(output.stdout, "canary-1", output.stderr)
        XCTAssertEqual(sealer.reasons.values.last, "恢复「web / dev」及同主密钥其他已保存的普通读取授权（主密钥 work）")
        XCTAssertEqual(dormantKeys(), [])
        assertNoKeyIsLeft()
        XCTAssertEqual(try readSecond().stdout, "canary-4")
        XCTAssertEqual([presented.values.count - before.0, sealer.reasons.values.count - before.1], [0, 1], "windows, unseals")
    }

    /// The lock takes the records away between decrypting and putting the values in memory.
    func testALockAfterDecryptingIsReportedAsOne() throws {
        try service.updateConfig { $0.maxGrantDuration = .always }
        decide(.allow(.project, .always))
        try assertRead(windows: 1, unseals: 1)
        try restart()
        let held = open(directory + "/.grants.lock", O_CREAT | O_RDWR | O_CLOEXEC, 0o600)
        let locked = expectation(description: "locked")
        // While sops asks for the key. The lower limit makes the app save the grants after decrypting, which has to wait.
        onConnection = { [self] in
            XCTAssertEqual(flock(held, LOCK_EX), 0)
            _ = try? store.updateConfig { $0.maxGrantDuration = .ninetyDays }
            DispatchQueue.global().async { [self] in
                wait("the limit is applied") { service.status.grants.first?.isUnlimited != true }
                let generation = service.currentLockGeneration
                DispatchQueue.global().async { [service = service!] in
                    service.lockNow()
                    locked.fulfill()
                }
                wait("locked") { service.currentLockGeneration > generation }
                close(held)
            }
        }
        XCTAssertThrowsError(try service.restoreDormantGrants()) { XCTAssertEqual(($0 as? KeyOtterError)?.outcome, .locked) }
        wait(for: [locked], timeout: 10)
        XCTAssertEqual(service.status.grants, [])
        XCTAssertEqual(try events(.read).last?.result, .locked)
    }

    func testARequestDuringTouchIDDoesNotAskAgain() throws {
        try assertRead(windows: 1, unseals: 1)
        try restart()
        let (asked, answer) = (DispatchSemaphore(value: 0), DispatchSemaphore(value: 0))
        sealer.beforeOpening = {
            asked.signal()
            _ = answer.wait(timeout: .now() + 20)
        }
        let before = (presented.values.count, sealer.reasons.values.count)
        let done = expectation(description: "restored")
        DispatchQueue.global().async { [service = service!] in
            XCTAssertEqual(try? service.restoreDormantGrants(), 1)
            done.fulfill()
        }
        XCTAssertEqual(asked.wait(timeout: .now() + 10), .success)
        let finish = try start(
            Self.cliPath, ["run", "--file", file, "--only", "ONE", "--reason", "测试", "--", "/bin/sh", "-c", "printf %s \"$ONE\""], directory: project
        )
        wait("the request waits") { service.approvals.count == 2 }
        answer.signal()
        let output = finish()
        wait(for: [done], timeout: 10)
        XCTAssertEqual(output.stdout, "canary-1", output.stderr)
        XCTAssertEqual([presented.values.count - before.0, sealer.reasons.values.count - before.1], [0, 1], "windows, unseals")
        XCTAssertEqual(try events(.read).suffix(2).map(\.auth), [.restored, .grant])
    }

    // MARK: The app

    @MainActor private func app(_ shown: Recorder<String>) -> AppDelegate {
        let app = AppDelegate(service: service, pasteboard: NSPasteboard(name: .init("keyotter-test-\(UUID().uuidString)")))
        app.showError = { shown.append($0 + "\n" + $1) }
        return app
    }

    @MainActor private func finish(_ app: AppDelegate) {
        let deadline = Date(timeIntervalSinceNow: 10)
        while app.isRestoringGrants, Date() < deadline { RunLoop.main.run(until: Date(timeIntervalSinceNow: 0.02)) }
        XCTAssertFalse(app.isRestoringGrants)
    }

    @MainActor private func clickRestore(_ app: AppDelegate) throws {
        let menu = NSMenu()
        app.fill(menu, for: service.status, config: service.config, hotKey: .off, startsAtLogin: false, version: "")
        let more = try XCTUnwrap(menu.items.first { $0.title.hasPrefix("授权管理与收回") || $0.title.hasPrefix("更多授权与收回") }?.submenu)
        let item = try XCTUnwrap(more.items.first { $0.title == "立即恢复已保存授权" })
        XCTAssertTrue(NSApplication.shared.sendAction(try XCTUnwrap(item.action), to: item.target, from: item))
    }

    @MainActor func testTheAppRestoresOnLaunchUnlessTurnedOff() throws {
        let shown = Recorder<String>()
        try assertRead(windows: 1, unseals: 1)
        try restart()
        try service.updateConfig { $0.restoreGrantsOnLaunch = false }
        let before = sealer.reasons.values.count
        let app = app(shown)
        app.restoreGrantsOnLaunch()
        XCTAssertFalse(app.isRestoringGrants)
        XCTAssertEqual(dormantKeys(), ["ONE"])

        try service.updateConfig { $0.restoreGrantsOnLaunch = nil }
        // Whatever goes wrong, nobody is bothered with it.
        for breaks in ["refused", "log"] {
            if breaks == "refused" { sealer.mode = .refuse } else { XCTAssertEqual(chmod(directory + "/audit.log", 0o644), 0) }
            app.restoreGrantsOnLaunch()
            finish(app)
            XCTAssertEqual(dormantKeys(), ["ONE"], breaks)
            sealer.mode = .open
            XCTAssertEqual(chmod(directory + "/audit.log", 0o600), 0)
        }
        XCTAssertEqual(sealer.reasons.values.count - before, 1)
        app.restoreGrantsOnLaunch()
        finish(app)
        XCTAssertEqual(dormantKeys(), [])
        XCTAssertEqual(shown.values, [])
    }

    @MainActor func testTheMenuRestoresOnceAndReportsOnlyRealFailures() throws {
        let shown = Recorder<String>()
        try assertRead(windows: 1, unseals: 1)
        try restart()
        let app = app(shown)
        sealer.mode = .refuse
        try clickRestore(app)
        finish(app)
        XCTAssertEqual(shown.values, [], "the user knows")
        XCTAssertEqual(chmod(directory + "/audit.log", 0o644), 0)
        try clickRestore(app)
        finish(app)
        XCTAssertEqual(shown.values.count, 1)
        XCTAssertTrue(shown.values.first?.hasPrefix("无法恢复已保存授权\n无法写入调用日志") == true, shown.values.first ?? "")
        XCTAssertEqual(chmod(directory + "/audit.log", 0o600), 0)

        sealer.mode = .open
        let answer = DispatchSemaphore(value: 0)
        sealer.beforeOpening = { _ = answer.wait(timeout: .now() + 20) }
        let before = sealer.reasons.values.count
        app.restoreGrantsOnLaunch()
        try clickRestore(app)
        try clickRestore(app)
        answer.signal()
        finish(app)
        XCTAssertEqual(sealer.reasons.values.count - before, 1, "one at a time")
        XCTAssertEqual(dormantKeys(), [])
        XCTAssertEqual(shown.values.count, 1)
    }

    /// The first master key's vault is broken, and the user refuses the second one.
    @MainActor func testARefusalDoesNotHideAnEarlierFailure() throws {
        let shown = Recorder<String>()
        try assertRead(windows: 1, unseals: 1)
        try approveOther()
        for isManual in [false, true] {
            try restartWithUnusableVault()
            let app = app(shown)
            let (reads, before) = (try events(.read).count, sealer.reasons.values.count)
            sealer.beforeOpening = { [sealer] in sealer.mode = .refuse }
            if isManual { try clickRestore(app) } else { app.restoreGrantsOnLaunch() }
            finish(app)
            (sealer.mode, sealer.beforeOpening) = (.open, {})
            XCTAssertEqual(sealer.reasons.values.count - before, 2)
            XCTAssertEqual(dormantKeys(), ["BAD", "KEY"])
            let events = try events(.read).dropFirst(reads)
            XCTAssertEqual(events.map(\.result), [.error, .allowed, .cancelled])
            XCTAssertEqual(events.map(\.vault), ["work:web/a.json", "work:web/dev.yaml", nil])
            XCTAssertEqual(shown.values, isManual ? ["无法恢复已保存授权\n密钥值包含 NUL，无法注入"] : [])
            XCTAssertEqual(unlink(directory + "/vault/web/a.json"), 0)
            try restart { try write(JSONSerialization.data(withJSONObject: ["version": 1, "records": records().filter { $0["key"] as? String != "BAD" }])) }
        }
    }

    func testWhatIsWorthTelling() {
        for outcome in [AuditResult.cancelled, .denied, .timeout, .locked] { XCTAssertFalse(AppDelegate.isWorthTelling(KeyOtterError("", outcome: outcome))) }
        XCTAssertFalse(AppDelegate.isWorthTelling(NSError(domain: NSOSStatusErrorDomain, code: Int(errSecUserCanceled))))
        XCTAssertTrue(AppDelegate.isWorthTelling(KeyOtterError("")))
        XCTAssertTrue(AppDelegate.isWorthTelling(CocoaError(.fileNoSuchFile)))
    }
}
