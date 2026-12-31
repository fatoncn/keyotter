import AppKit
import Carbon.HIToolbox
import LocalAuthentication
import SwiftUI
import XCTest
@testable import KeyOtterApp
@testable import KeyOtterCore

/// Real `sops` and `age`; Touch ID, the clipboard and other apps are replaced. No window is shown and no key is sent.
final class QuickFillTests: TemporaryDirectoryTestCase {
    private let sealer = InMemoryKeySealer()
    private var service: AgentService!
    private var recipient = ""
    private var store: KeyStore { KeyStore(directory: directory) }
    private var vaults: String { directory + "/vaults" }

    private func startService(sealer: KeySealer? = nil) throws {
        let cli = try CodeIdentity(binary: Self.cliPath)
        service = AgentService(
            store: store, sealer: sealer ?? self.sealer,
            sops: SopsAdapter(helperPath: Self.cliPath, helperEnvironment: ["KEYOTTER_DATA_DIR": directory]),
            trust: { cli.matches($0) }, approvalTimeout: 20, now: monotonicNow, readChain: Self.chainBelowTests
        )
        let secret = try SopsAdapter().generateMasterKey()
        recipient = try SopsAdapter().recipient(for: secret)
        try FileManager.default.createDirectory(atPath: vaults, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        try service.attachVault(with: secret, name: "default", directory: vaults)
        try service.start()
    }

    override func tearDownWithError() throws {
        service?.stop()
        try super.tearDownWithError()
    }

    /// Goes around `SopsAdapter`, which only writes strings.
    @discardableResult
    private func vault(_ name: String, _ json: String) throws -> VaultKeyEntry {
        let path = vaults + "/" + name
        let encrypted = try Subprocess(
            SopsAdapter.locate("sops"),
            ["--config", "/dev/null", "encrypt", "--age", recipient, "--input-type", "json",
             "--output-type", VaultFormat(path: path).rawValue, "--filename-override", name],
            environment: ["HOME": "/var/empty"], input: SecretBuffer(text: json)
        ).run()
        try encrypted.write(to: URL(fileURLWithPath: path))
        return try XCTUnwrap(service.quickFillIndex().entries.first { $0.vaultRelativePath == name })
    }

    // MARK: Decryption

    func testEveryKindOfValueInEveryFormat() throws {
        try startService()
        let text = #"p@ss$w0rd!"'\\`%#&*()[]{} "#
        let quoted = String(decoding: try JSONEncoder().encode(text), as: UTF8.self)
        for name in ["a.yaml", "a.json"] {
            let path = try vault(name, """
            {"TEXT": \(quoted), "LINES": "one\\ntwo\\n", "INT": 42, "YES": true, "NO": false, "NONE": null, "k\\"q": "quote", "k[0]": "bracket"}
            """).fullPath
            let read = { (key: String) in try self.service.decryptKeyForQuickFill(vaultPath: path, key: key) }
            XCTAssertEqual(try read("TEXT"), text, name)
            XCTAssertEqual(try read("LINES"), "one\ntwo\n", name)
            XCTAssertEqual(try read("INT"), "42", name)
            XCTAssertEqual(try read("YES"), "true", name)
            XCTAssertEqual(try read("NO"), "false", name)
            XCTAssertEqual(try read("k\"q"), "quote", name)
            XCTAssertEqual(try read("k[0]"), "bracket", name)
            XCTAssertThrowsError(try read("NONE")) { XCTAssertTrue($0.localizedDescription.contains("值为空"), "\($0)") }
        }
        let path = try vault("a.env", #"{"TEXT": \#(quoted), "LINES": "one\ntwo", "INT": "42"}"#).fullPath
        XCTAssertEqual(try service.decryptKeyForQuickFill(vaultPath: path, key: "TEXT"), text)
        XCTAssertEqual(try service.decryptKeyForQuickFill(vaultPath: path, key: "LINES"), "one\ntwo")
        XCTAssertEqual(try service.decryptKeyForQuickFill(vaultPath: path, key: "INT"), "42")
    }

    func testEveryFillAuthenticatesAndLeavesNothingUnlocked() throws {
        try startService()
        let path = try vault("a.yaml", #"{"ONE": "secretvalue", "TWO": "othervalue"}"#).fullPath
        for count in 1...2 {
            XCTAssertEqual(try service.decryptKeyForQuickFill(vaultPath: path, key: "ONE"), "secretvalue")
            XCTAssertEqual(sealer.unsealCount, count)
            XCTAssertEqual(service.status.state, .locked)
            XCTAssertEqual(service.status.grants, [])
        }
        XCTAssertEqual(try service.decryptKeyForQuickFill(vaultPath: path, key: "TWO"), "othervalue")
        XCTAssertEqual(service.recentKeys.map(\.key), ["TWO", "ONE"])
        XCTAssertEqual(service.recentKeys.map(\.vaultPath), [vaults + "/a.yaml", vaults + "/a.yaml"])
        let recorded = try String(contentsOfFile: store.recentKeysPath, encoding: .utf8)
        XCTAssertFalse(recorded.contains("secretvalue") || recorded.contains("othervalue"))

        XCTAssertThrowsError(try service.decryptKeyForQuickFill(vaultPath: path, key: "GONE"))
        XCTAssertThrowsError(try service.decryptKeyForQuickFill(vaultPath: vaults + "/none.yaml", key: "ONE"))
        XCTAssertEqual(sealer.unsealCount, 3, "impossible requests fail before Touch ID")
        XCTAssertEqual(service.recentKeys.count, 2)
    }

    /// An active CLI grant keeps the master key in memory; quick fill must not profit from it.
    func testGrantsOfTheCommandLineDoNotApply() throws {
        try startService()
        let path = try vault("a.yaml", #"{"ONE": "v"}"#).fullPath
        service.approvals.onPresent = { [approvals = service.approvals] in
            if let request = $0 { approvals.decide(request.id, .allow(.session)) }
        }
        let script = directory + "/worker.sh"
        try "'\(Self.cliPath)' run --file '\(path)' --reason test -- /usr/bin/true\n:\n".write(toFile: script, atomically: true, encoding: .utf8)
        // Holds the session open while the grant is inspected.
        let holder = try start("/bin/sh", ["-c", "/bin/sh '\(script)'; :"])()
        XCTAssertEqual(holder.stderr, "")
        let (unseals, grants) = (sealer.unsealCount, service.status.grants.map(\.id))
        XCTAssertEqual(unseals, 1)
        XCTAssertEqual(try service.decryptKeyForQuickFill(vaultPath: path, key: "ONE"), "v")
        XCTAssertEqual(sealer.unsealCount, 2)
        XCTAssertEqual(service.status.grants.map(\.id), grants)
    }

    /// Two prompts can be open at once, and a lock has to withdraw both.
    func testLockingCancelsEveryPrompt() throws {
        let stuck = StuckSealer()
        try startService(sealer: stuck)
        let path = try vault("a.yaml", #"{"ONE": "v"}"#).fullPath
        let messages = Recorder<String>()
        let finished = DispatchGroup()
        for _ in 0..<2 {
            finished.enter()
            Thread.detachNewThread { [service] in
                do { _ = try service!.decryptKeyForQuickFill(vaultPath: path, key: "ONE") } catch { messages.append(error.localizedDescription) }
                finished.leave()
            }
        }
        for _ in 0..<2 { XCTAssertEqual(stuck.waiting.wait(timeout: .now() + 5), .success) }
        service.lockNow()
        XCTAssertEqual(finished.wait(timeout: .now() + 5), .success)
        XCTAssertEqual(messages.values, Array(repeating: "请求已取消：KeyOtter 被锁定", count: 2))
        XCTAssertEqual(service.recentKeys, [])
    }

    func testPromptNamesTheVault() throws {
        struct ReasonSealer: KeySealer {
            let inner = InMemoryKeySealer()
            let reasons = Recorder<String>()
            func seal(_ secret: SecretBuffer, recipient: String) throws -> SealedKey { try inner.seal(secret, recipient: recipient) }
            func unseal(
                _ sealed: SealedKey, reason: String, timeout: TimeInterval, cancellation: UnsealCancellation
            ) throws -> SecretBuffer {
                reasons.append(reason)
                return try inner.unseal(sealed)
            }
        }
        let sealer = ReasonSealer()
        try startService(sealer: sealer)
        try FileManager.default.createDirectory(atPath: vaults + "/web", withIntermediateDirectories: true)
        for name in ["web/dev.yaml", "web/prod.yaml"] {
            _ = try service.decryptKeyForQuickFill(vaultPath: vault(name, #"{"ONE": "v"}"#).fullPath, key: "ONE")
        }
        XCTAssertEqual(sealer.reasons.values, ["填入密钥 ONE（web / dev · 主密钥 default）", "填入密钥 ONE（web / prod · 主密钥 default）"])
    }

    func testCancellationIsRecognizedInsideOtherErrors() {
        let cancelled = LAError(.userCancel) as NSError
        XCTAssertTrue(isAuthenticationCancelled(cancelled))
        XCTAssertTrue(isAuthenticationCancelled(NSError(domain: "x", code: 1, userInfo: [NSUnderlyingErrorKey: cancelled])))
        let security = NSError(domain: NSOSStatusErrorDomain, code: Int(errSecUserCanceled))
        XCTAssertTrue(isAuthenticationCancelled(security))
        let several = NSError(domain: "x", code: 1, userInfo: [NSMultipleUnderlyingErrorsKey: [KeyOtterError("y"), security] as [Error]])
        XCTAssertTrue(isAuthenticationCancelled(several))
        XCTAssertTrue(isAuthenticationCancelled(NSError(domain: "z", code: 1, userInfo: [NSUnderlyingErrorKey: several])))
        XCTAssertFalse(isAuthenticationCancelled(NSError(domain: NSOSStatusErrorDomain, code: Int(errSecAuthFailed))))
        XCTAssertFalse(isAuthenticationCancelled(NSError(domain: "x", code: Int(errSecUserCanceled))))
        XCTAssertFalse(isAuthenticationCancelled(LAError(.authenticationFailed)))
        XCTAssertFalse(isAuthenticationCancelled(KeyOtterError("x")))
    }

    // MARK: Delivery

    /// What a fill did to the outside world.
    @MainActor
    private final class World {
        let pasteboard = NSPasteboard.withUniqueName()
        var canPaste = true
        var comesToFront = true
        var onActivate: () -> Void = {}
        var activations = 0
        var pasted: [String?] = []
        var messages: [String] = []

        var target: FillTarget {
            FillTarget(isFrontmost: { self.comesToFront }, activate: {
                self.activations += 1
                self.onActivate()
            })
        }

        var environment: FillEnvironment {
            FillEnvironment(
                canPaste: { self.canPaste }, target: { nil },
                paste: { self.pasted.append(self.pasteboard.string(forType: .string)) },
                notify: { text, _ in self.messages.append(text) }
            )
        }
    }

    @MainActor
    private func fill(_ entry: VaultKeyEntry, in world: World, hasTarget: Bool = true, copyOnly: Bool = false) {
        let clipboard = SecureClipboard(pasteboard: world.pasteboard)
        clipboard.clearOnLock(of: service)
        let controller = QuickFillController(service: service, clipboard: clipboard, environment: world.environment)
        let done = expectation(description: "filled")
        controller.fill(entry, into: hasTarget ? world.target : nil, copyOnly: copyOnly) { done.fulfill() }
        wait(for: [done], timeout: 15)
    }

    @MainActor
    func testPastesOnlyIntoTheAppInFront() throws {
        try startService()
        let entry = try vault("a.yaml", #"{"ONE": "v"}"#)
        let copied = ["✓ 已复制 ONE（30 秒后自动清空，按 ⌘V 粘贴）"]

        let world = World()
        defer { world.pasteboard.releaseGlobally() }
        fill(entry, in: world)
        XCTAssertEqual(world.pasted, ["v"])
        XCTAssertEqual(world.messages, [])

        world.pasted = []
        fill(entry, in: world, copyOnly: true)
        XCTAssertEqual(world.messages, copied)
        world.messages = []
        fill(entry, in: world, hasTarget: false)
        XCTAssertEqual(world.messages, copied)
        world.messages = []
        world.canPaste = false
        fill(entry, in: world)
        XCTAssertEqual(world.messages, copied)
        world.messages = []
        (world.canPaste, world.comesToFront) = (true, false)
        fill(entry, in: world)
        XCTAssertEqual(world.messages, copied, "another app is in front, so nothing may be typed")
        XCTAssertEqual(world.pasted, [])
        XCTAssertEqual(world.pasteboard.string(forType: .string), "v")
    }

    @MainActor
    func testNothingIsPastedOnceTheClipboardChanged() throws {
        try startService()
        let entry = try vault("a.yaml", #"{"ONE": "v"}"#)
        let world = World()
        defer { world.pasteboard.releaseGlobally() }
        world.onActivate = { [service] in service!.lockNow() }
        fill(entry, in: world)
        XCTAssertNil(world.pasteboard.string(forType: .string))
        world.onActivate = {
            world.pasteboard.clearContents()
            world.pasteboard.setString("user text", forType: .string)
        }
        fill(entry, in: world)
        XCTAssertEqual(world.pasteboard.string(forType: .string), "user text")
        XCTAssertEqual(world.pasted, [])
        XCTAssertEqual(world.messages, [])
    }

    /// The main thread is busy until the value is decrypted, then locks before it can be delivered.
    @MainActor
    func testLockBetweenDecryptionAndDeliveryWins() throws {
        try startService()
        let entry = try vault("a.yaml", #"{"ONE": "v"}"#)
        let world = World()
        defer { world.pasteboard.releaseGlobally() }
        let clipboard = SecureClipboard(pasteboard: world.pasteboard)
        clipboard.clearOnLock(of: service)
        let controller = QuickFillController(service: service, clipboard: clipboard, environment: world.environment)
        let done = expectation(description: "finished")
        controller.fill(entry, into: world.target, copyOnly: false) { done.fulfill() }
        let deadline = monotonicNow() + 10
        while service.recentKeys.isEmpty, monotonicNow() < deadline { usleep(10_000) }
        XCTAssertEqual(service.recentKeys.count, 1)
        service.lockNow()
        wait(for: [done], timeout: 5)
        XCTAssertNil(world.pasteboard.string(forType: .string))
        XCTAssertEqual(world.activations, 0)
        XCTAssertEqual(world.pasted, [])
    }

    /// `keyotter lock` runs on a connection thread, and its `onLock` reaches the main queue only later. Here it
    /// never does, so only the generation can stop the paste.
    @MainActor
    func testLockOnAnotherThreadStopsThePasteAtOnce() throws {
        try startService()
        let entry = try vault("a.yaml", #"{"ONE": "v"}"#)
        let world = World()
        defer { world.pasteboard.releaseGlobally() }
        let controller = QuickFillController(
            service: service, clipboard: SecureClipboard(pasteboard: world.pasteboard), environment: world.environment
        )
        world.onActivate = { [service] in
            let locked = DispatchSemaphore(value: 0)
            Thread.detachNewThread {
                service!.lockNow()
                locked.signal()
            }
            locked.wait()
        }
        let done = expectation(description: "finished")
        controller.fill(entry, into: world.target, copyOnly: false) { done.fulfill() }
        wait(for: [done], timeout: 15)
        XCTAssertEqual(world.activations, 1)
        XCTAssertEqual(world.pasted, [])
        XCTAssertEqual(world.messages, [])
    }

    @MainActor
    func testToastWrapsLongMessages() {
        let size = { (text: String) in NSHostingController(rootView: ToastView(text: text)).sizeThatFits(in: ToastView.maximumSize) }
        let (short, long) = (size("✓ 已复制 ONE"), size(String(repeating: "很长的提示 ", count: 40)))
        XCTAssertLessThan(short.width, 200)
        XCTAssertLessThanOrEqual(long.width, 450)
        XCTAssertGreaterThan(long.height, short.height + 20)
        XCTAssertLessThan(long.height, 100)
    }

    @MainActor
    func testFailuresAreShownButCancellingIsSilent() throws {
        struct CancellingSealer: KeySealer {
            let inner = InMemoryKeySealer()
            func seal(_ secret: SecretBuffer, recipient: String) throws -> SealedKey { try inner.seal(secret, recipient: recipient) }
            func unseal(
                _ sealed: SealedKey, reason: String, timeout: TimeInterval, cancellation: UnsealCancellation
            ) throws -> SecretBuffer { throw LAError(.userCancel) }
        }
        try startService(sealer: CancellingSealer())
        let entry = try vault("a.yaml", #"{"ONE": "v"}"#)
        let world = World()
        defer { world.pasteboard.releaseGlobally() }
        fill(entry, in: world)
        XCTAssertEqual(world.messages, [])
        try FileManager.default.removeItem(atPath: entry.fullPath)
        fill(entry, in: world)
        XCTAssertEqual(world.messages.count, 1)
        XCTAssertNil(world.pasteboard.string(forType: .string))
        XCTAssertEqual(world.pasted, [])
    }

    // MARK: Panel

    @MainActor
    func testListShowsRecentThenPreviewThenMatches() {
        let entries = (1...7).map {
            VaultKeyEntry(vaultRelativePath: "web/dev.yaml", fullPath: "/v/web/dev.yaml", keyName: "KEY_\($0)", tier: .dev)
        }
        let index = VaultIndex(entries: entries, vaultNames: ["default"])
        let model = QuickFillModel(pastes: true)
        XCTAssertNil(model.selectedEntry)
        model.moveSelection(by: 1)
        XCTAssertNil(model.selectedEntry)

        model.content = .index(index, recent: [])
        XCTAssertEqual(model.title, "密钥库预览（输入关键词搜索）")
        XCTAssertEqual(model.entries, Array(entries.prefix(5)))

        model.content = .index(index, recent: [.init(vaultPath: "/v/web/dev.yaml", key: "KEY_6", usedAt: Date())])
        XCTAssertEqual(model.title, "最近使用")
        XCTAssertEqual(model.entries, [entries[5]])

        model.query = "key"
        XCTAssertEqual(model.entries, entries)
        model.moveSelection(by: -1)
        XCTAssertEqual(model.selection, 0)
        for _ in 0..<9 { model.moveSelection(by: 1) }
        XCTAssertEqual(model.selectedEntry, entries[6])
        model.query = "key_2"
        XCTAssertEqual(model.selectedEntry, entries[1], "typing starts at the best match again")
        model.query = "zzz"
        XCTAssertEqual(model.hint, "没有匹配的密钥")
        XCTAssertNil(model.selectedEntry)

        for content in [
            QuickFillModel.Content.index(VaultIndex(entries: [], vaultNames: []), recent: []),
            .index(VaultIndex(entries: [], vaultNames: ["default"]), recent: []), .failure("x")
        ] {
            model.content = content
            XCTAssertNotNil(model.hint)
            XCTAssertNil(model.selectedEntry)
        }
        model.content = .index(VaultIndex(entries: [], vaultNames: []), recent: [])
        XCTAssertEqual(model.hint, "还没有密钥库。\n请在 KeyOtter 菜单栏里选择「新建密钥库…」或「接入已有密钥库…」。", "names the menu items as they are")
        XCTAssertEqual(QuickFillView.vaultName(entries[0], showsVault: false), "web / dev")
        XCTAssertFalse(model.showsVaultNames)
        let other = VaultKeyEntry(vaultRelativePath: "web/dev.yaml", fullPath: "/w/web/dev.yaml", keyName: "KEY_1", tier: .dev, vaultName: "work")
        model.query = ""
        model.content = .index(VaultIndex(entries: [other], vaultNames: ["work"]), recent: [])
        XCTAssertFalse(model.showsVaultNames, "one alone needs no name, whatever it is")
        XCTAssertEqual(model.entries, [other])
        model.content = .index(VaultIndex(entries: [entries[0], other], vaultNames: ["default", "work"]), recent: [])
        XCTAssertTrue(model.showsVaultNames)
        XCTAssertEqual(QuickFillView.vaultName(entries[0], showsVault: true), "default · web / dev")
        XCTAssertEqual(QuickFillView.vaultName(other, showsVault: true), "work · web / dev")
    }

    @MainActor
    func testPanelTakesKeysWithoutActivatingTheApp() throws {
        var commands: [QuickFillCommand] = []
        let model = QuickFillModel(pastes: false)
        let panel = QuickFillPanel(model: model) { commands.append($0) }
        XCTAssertTrue(panel.canBecomeKey)
        XCTAssertTrue(panel.styleMask.contains(.nonactivatingPanel))
        XCTAssertEqual(panel.level, .floating)
        XCTAssertEqual(panel.sharingType, .none)
        XCTAssertEqual(panel.frame.size, QuickFillView.size)
        panel.contentView?.layoutSubtreeIfNeeded()
        let field = try XCTUnwrap(panel.initialFirstResponder as? NSTextField, "typing goes to the search field")
        XCTAssertEqual(field.placeholderString, "搜索密钥或项目…")
        XCTAssertNotNil(field.currentEditor(), "and has the keyboard already")

        let press = { (key: Int, modifiers: NSEvent.ModifierFlags) in
            panel.sendEvent(try XCTUnwrap(NSEvent.keyEvent(
                with: .keyDown, location: .zero, modifierFlags: modifiers, timestamp: 0, windowNumber: panel.windowNumber, context: nil,
                characters: "", charactersIgnoringModifiers: "", isARepeat: false, keyCode: UInt16(key)
            )))
        }
        // Arrow keys carry flags of their own.
        try press(kVK_DownArrow, [.numericPad, .function])
        try press(kVK_UpArrow, [.numericPad, .function])
        try press(kVK_Return, [])
        try press(kVK_ANSI_KeypadEnter, .numericPad)
        try press(kVK_Return, .option)
        try press(kVK_Escape, [])
        XCTAssertEqual(commands, [
            .move(1), .move(-1), .fill(copyOnly: false), .fill(copyOnly: false), .fill(copyOnly: true), .close
        ])
        XCTAssertNil(QuickFillCommand(keyCode: kVK_Return, modifiers: .command))
        XCTAssertNil(QuickFillCommand(keyCode: kVK_ANSI_K, modifiers: []))
        XCTAssertFalse(panel.isVisible)
    }

    /// Composes for real, but keeps the keys from reaching the user's input method.
    private final class ComposingEditor: NSTextView {
        var received: [Int] = []
        override func keyDown(with event: NSEvent) { received.append(Int(event.keyCode)) }
    }

    @MainActor
    func testKeysBelongToTheInputMethodWhileItComposes() throws {
        var commands: [QuickFillCommand] = []
        let panel = QuickFillPanel(model: QuickFillModel(pastes: true)) { commands.append($0) }
        let editor = ComposingEditor(frame: NSRect(x: 0, y: 0, width: 100, height: 20))
        panel.contentView?.addSubview(editor)
        XCTAssertTrue(panel.makeFirstResponder(editor))
        let keys: [(Int, NSEvent.ModifierFlags)] = [
            (kVK_UpArrow, []), (kVK_DownArrow, []), (kVK_Return, []), (kVK_Return, .option), (kVK_Escape, [])
        ]
        let pressAll = {
            for (key, modifiers) in keys {
                panel.sendEvent(try XCTUnwrap(NSEvent.keyEvent(
                    with: .keyDown, location: .zero, modifierFlags: modifiers, timestamp: 0, windowNumber: panel.windowNumber,
                    context: nil, characters: "", charactersIgnoringModifiers: "", isARepeat: false, keyCode: UInt16(key)
                )))
            }
        }
        editor.setMarkedText("mi'yao", selectedRange: NSRange(location: 6, length: 0), replacementRange: NSRange(location: NSNotFound, length: 0))
        XCTAssertTrue(editor.hasMarkedText())
        try pressAll()
        XCTAssertEqual(commands, [])
        XCTAssertEqual(editor.received, keys.map(\.0))

        editor.unmarkText()
        try pressAll()
        XCTAssertEqual(commands, [.move(-1), .move(1), .fill(copyOnly: false), .fill(copyOnly: true), .close])
        XCTAssertEqual(editor.received.count, keys.count)
    }

    /// The index arrives while the user may be typing already.
    @MainActor
    func testUpdatesDoNotInterruptComposition() throws {
        let model = QuickFillModel(pastes: true)
        let panel = QuickFillPanel(model: model) { _ in }
        panel.contentView?.layoutSubtreeIfNeeded()
        let field = try XCTUnwrap(panel.initialFirstResponder as? NSTextField)
        let editor = try XCTUnwrap(field.currentEditor() as? NSTextView)
        let update = { (query: String) in
            model.query = query
            RunLoop.main.run(until: Date(timeIntervalSinceNow: 0.1))
            panel.contentView?.layoutSubtreeIfNeeded()
        }
        update("web")
        XCTAssertEqual(editor.string, "web")
        editor.setMarkedText("mi'yao", selectedRange: NSRange(location: 6, length: 0), replacementRange: NSRange(location: 0, length: 3))
        update("other")
        XCTAssertTrue(editor.hasMarkedText())
        XCTAssertEqual(editor.string, "mi'yao")
        editor.unmarkText()
        update("done")
        XCTAssertEqual(editor.string, "done")
    }
}
