import AppKit
import XCTest
@testable import KeyOtterApp
@testable import KeyOtterCore

private let page = "https://github.com/fatoncn/keyotter/releases/tag/"

private func payload(
    _ tag: String = "v0.5.0",
    url: String? = nil,
    draft: Bool = false,
    prerelease: Bool = false,
    includeAssets: Bool = true
) -> Data {
    let version = tag.hasPrefix("v") ? String(tag.dropFirst()) : tag
    let assetsJSON: String
    if includeAssets {
        let zipName = "KeyOtter-v\(version)-macos-universal.zip"
        let sigName = zipName + ".sig"
        let base = "https://github.com/fatoncn/keyotter/releases/download/\(tag)/"
        assetsJSON = #","assets":[{"name":"\#(zipName)","browser_download_url":"\#(base)\#(zipName)"},{"name":"\#(sigName)","browser_download_url":"\#(base)\#(sigName)"}]"#
    } else {
        assetsJSON = ""
    }
    return Data(#"{"tag_name":"\#(tag)","html_url":"\#(url ?? page + tag)","draft":\#(draft),"prerelease":\#(prerelease)\#(assetsJSON)}"#.utf8)
}

private func answer(_ status: Int, _ body: Data = payload()) -> UpdateChecker.Transport {
    { request in (body, HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil, headerFields: nil)!) }
}

/// Never reaches the preferences system.
private final class MemoryDefaults: UserDefaults {
    var stored: [String: Any] = [:]
    override func object(forKey key: String) -> Any? { stored[key] }
    override func set(_ value: Any?, forKey key: String) { stored[key] = value }
    override func set(_ value: Double, forKey key: String) { stored[key] = value }
}

final class UpdateCheckerTests: XCTestCase {
    private let current = SemVer("0.4.2")!
    private let day: TimeInterval = 24 * 3600
    private let start = Date(timeIntervalSince1970: 1_800_000_000)

    func testVersionsAreThreePlainNumbers() throws {
        XCTAssertEqual(SemVer("v0.4.2"), current)
        XCTAssertEqual(current.description, "0.4.2")
        XCTAssertEqual(SemVer("0.0.0")?.description, "0.0.0")
        let ascending = try ["0.0.9", "0.4.2", "0.4.3", "0.4.10", "0.10.0", "1.0.0", "10.0.0"].map { try XCTUnwrap(SemVer($0)) }
        for (lower, higher) in zip(ascending, ascending.dropFirst()) {
            XCTAssertLessThan(lower, higher)
            XCTAssertFalse(higher < lower)
        }
        XCTAssertFalse(current < current)
        for text in [
            "", "v", "0.5", "0.5.0.1", "vv0.5.0", "V0.5.0", "0.5.", ".5.0", "0..5", "-1.5.0", "+0.5.0", "0.5.0-beta.1", "0.5.0-rc1", "0.5.0+7",
            "01.5.0", "0.05.0", "0.5.00", " 0.5.0", "0.5.0\n", "0.５.0", "0.5.99999999999999999999"
        ] {
            XCTAssertNil(SemVer(text), text)
        }
    }

    func testCurrentVersion() {
        let version = { UpdateChecker.currentVersion($0)?.description }
        XCTAssertEqual(version(["CFBundleShortVersionString": "0.4.2"]), "0.4.2")
        XCTAssertEqual(version(["CFBundleIdentifier": "com.fatoncn.keyotter", "CFBundleShortVersionString": "0.8.0"]), "0.8.0")
        XCTAssertEqual(version(["CFBundleShortVersionString": "0.4.2", "KeyOtterDisplayVersion": "0.4.2-beta.1"]), "0.4.2")
        for info in [
            nil, [:], ["CFBundleShortVersionString": "dev"], ["CFBundleShortVersionString": 4],
            ["CFBundleIdentifier": "com.apple.dt.xctest.tool", "CFBundleShortVersionString": "16.0.0"],
            ["CFBundleIdentifier": "com.example.other", "CFBundleShortVersionString": "0.8.0"],
            ["CFBundleIdentifier": 123, "CFBundleShortVersionString": "0.8.0"]
        ] as [[String: Any]?] {
            XCTAssertNil(version(info))
        }
    }

    func testOnlyNewerOfficialReleasesCount() throws {
        let found = { (data: Data) in UpdateChecker.update(in: data, from: self.current) }
        for tag in ["v0.4.3", "0.5.0", "v1.0.0"] {
            let update = try XCTUnwrap(found(payload(tag)))
            XCTAssertEqual(update.version, SemVer(tag))
            XCTAssertEqual(update.url.absoluteString, page + tag)
        }
        for tag in ["v0.4.2", "v0.4.1", "v0.5.0-beta.1", "v0.5.0+7", "v0.05.0", "latest"] { XCTAssertNil(found(payload(tag)), tag) }
        XCTAssertNil(found(payload(draft: true)))
        XCTAssertNil(found(payload(prerelease: true)))
        for body in ["", "[]", "not json", #"{"message":"Not Found"}"#, #"{"tag_name":"v0.5.0","html_url":"\#(page)v0.5.0"}"#] {
            XCTAssertNil(found(Data(body.utf8)), body)
        }
    }

    func testOnlyThePageOfTheTagIsOpened() {
        for url in [
            "http://github.com/fatoncn/keyotter/releases/tag/v0.5.0",
            "https://example.com/fatoncn/keyotter/releases/tag/v0.5.0",
            "https://github.com.example.com/fatoncn/keyotter/releases/tag/v0.5.0",
            "https://github.com@example.com/fatoncn/keyotter/releases/tag/v0.5.0",
            "https://user@github.com/fatoncn/keyotter/releases/tag/v0.5.0",
            "https://github.com:8443/fatoncn/keyotter/releases/tag/v0.5.0",
            "https://github.com/fatoncn/keyotter-fork/releases/tag/v0.5.0",
            "https://github.com/someone/keyotter/releases/tag/v0.5.0",
            "https://github.com/fatoncn/keyotter/issues/1", "https://github.com/fatoncn/keyotter/releases", page,
            page + "v0.6.0", page + "v0.5.0/", page + "v0.5.0/extra", page + "../v0.5.0", page + "v0.5.0?x=1", page + "v0.5.0#x",
            "file:///Applications", ""
        ] {
            XCTAssertNil(UpdateChecker.update(in: payload(url: url), from: current), url)
        }
    }

    func testRemindsAtMostEveryThirtyDays() {
        let defaults = MemoryDefaults()
        let isDue = { UpdateChecker.isDue(at: self.start + $0 * self.day, defaults: defaults) }
        XCTAssertTrue(isDue(0))
        XCTAssertTrue(defaults.stored.isEmpty, "asking alone records nothing")
        UpdateChecker.recordPrompt(at: start, defaults: defaults)
        XCTAssertEqual(defaults.stored as? [String: Double], ["KeyOtterLastUpdatePromptAt": 1_800_000_000])
        XCTAssertFalse(isDue(0))
        XCTAssertFalse(isDue(29.99))
        XCTAssertTrue(isDue(30))
        for broken in ["text", 0, -5, Double.nan, Double.infinity] as [Any] {
            defaults.stored[UpdateChecker.lastPromptKey] = broken
            XCTAssertTrue(isDue(0), "\(broken)")
        }
    }

    func testSettingTheClockBackStartsTheThirtyDaysAgain() {
        for lead: Double in [1.0 / 24, 5 * 365] {
            let defaults = MemoryDefaults()
            UpdateChecker.recordPrompt(at: start + lead * day, defaults: defaults)
            XCTAssertFalse(UpdateChecker.isDue(at: start, defaults: defaults))
            XCTAssertEqual(defaults.stored[UpdateChecker.lastPromptKey] as? Double, start.timeIntervalSince1970)
            XCTAssertFalse(UpdateChecker.isDue(at: start + 29.99 * day, defaults: defaults))
            XCTAssertTrue(UpdateChecker.isDue(at: start + 30 * day, defaults: defaults))
        }
    }

    func testRequestCarriesNoCredentials() {
        let request = UpdateChecker.request(from: current)
        XCTAssertEqual(request.url?.absoluteString, "https://api.github.com/repos/fatoncn/keyotter/releases/latest")
        XCTAssertEqual(request.httpMethod, "GET")
        XCTAssertNil(request.httpBody)
        XCTAssertEqual(request.timeoutInterval, 10)
        XCTAssertEqual(request.cachePolicy, .reloadIgnoringLocalCacheData)
        XCTAssertEqual(request.allHTTPHeaderFields, ["Accept": "application/vnd.github+json", "User-Agent": "KeyOtter/0.4.2"])
    }
}

/// The panel is built but never put on the screen.
@MainActor
final class UpdateReminderTests: XCTestCase {
    private let defaults = MemoryDefaults()
    private var now = Date(timeIntervalSince1970: 1_800_000_000)
    private var presented: [NSPanel] = []
    private var opened: [URL] = []
    private var isBusy = false

    private func environment(
        _ transport: @escaping UpdateChecker.Transport,
        installUpdate: (@Sendable (AvailableUpdate) async throws -> Void)? = nil
    ) -> UpdateEnvironment {
        UpdateEnvironment(
            defaults: defaults,
            now: { self.now },
            sleep: { _ in throw CancellationError() },
            transport: transport,
            present: {
                self.presented.append($0)
            },
            open: { self.opened.append($0) },
            installUpdate: installUpdate,
            terminate: {}
        )
    }

    private func reminder(
        _ version: String? = "0.4.2",
        _ transport: @escaping UpdateChecker.Transport = answer(200)
    ) -> UpdateReminder {
        UpdateReminder(
            current: version.flatMap(SemVer.init),
            environment: environment(transport)
        ) { self.isBusy }
    }

    private func reminderWithInstaller(
        _ version: String? = "0.4.2",
        _ transport: @escaping UpdateChecker.Transport = answer(200),
        installUpdate: @escaping @Sendable (AvailableUpdate) async throws -> Void
    ) -> UpdateReminder {
        UpdateReminder(
            current: version.flatMap(SemVer.init),
            environment: environment(transport, installUpdate: installUpdate)
        ) { self.isBusy }
    }

    func testShowsOncePerThirtyDays() async throws {
        let requests = Recorder<URLRequest>()
        let reminder = reminder("0.4.2") { request in
            requests.append(request)
            return try await answer(200)(request)
        }
        await reminder.check()
        XCTAssertEqual(presented.count, 1)
        XCTAssertEqual(defaults.stored[UpdateChecker.lastPromptKey] as? Double, now.timeIntervalSince1970)
        now += UpdateChecker.promptInterval
        await reminder.check()
        XCTAssertEqual(presented.count, 1, "the first one still waits for an answer")
        XCTAssertEqual(requests.values.count, 1)

        try XCTUnwrap(reminder.panel).laterButton.performClick(nil)
        XCTAssertNil(reminder.panel)
        XCTAssertEqual(opened, [])
        await reminder.check()
        XCTAssertEqual(presented.count, 2)
        try XCTUnwrap(reminder.panel).downloadButton.performClick(nil)
        XCTAssertNil(reminder.panel)
        XCTAssertEqual(opened.map(\.absoluteString), [page + "v0.5.0"])

        now += UpdateChecker.promptInterval - 1
        await reminder.check()
        XCTAssertEqual(presented.count, 2)
        XCTAssertEqual(requests.values.count, 2, "no request before the 30 days are over")
    }

    func testFailuresAreSilentAndCostNothing() async {
        for status in [301, 304, 403, 404, 429, 500] { await reminder("0.4.2", answer(status)).check() }
        for code in [URLError.notConnectedToInternet, .timedOut, .cannotFindHost] {
            await reminder("0.4.2") { _ in throw URLError(code) }.check()
        }
        await reminder("0.4.2") { (payload(), URLResponse(url: $0.url!, mimeType: nil, expectedContentLength: 0, textEncodingName: nil)) }.check()
        await reminder("0.4.2", answer(200, Data("<html>".utf8))).check()
        await reminder("0.5.0").check()
        await reminder(nil).check()
        XCTAssertTrue(presented.isEmpty)
        XCTAssertTrue(defaults.stored.isEmpty)
        await reminder().check()
        XCTAssertEqual(presented.count, 1, "the next check still may remind")
    }

    func testGivesWayToAnythingThatStartedDuringTheRequest() async {
        let reminder = reminder("0.4.2") { request in
            await MainActor.run { self.isBusy = true }
            return try await answer(200)(request)
        }
        await reminder.check()
        XCTAssertTrue(presented.isEmpty)
        XCTAssertTrue(defaults.stored.isEmpty)
    }

    func testChecksAfterTenSecondsAndThenDaily() async {
        var delays: [Duration] = []
        let requests = Recorder<URLRequest>()
        let finished = expectation(description: "third delay")
        var environment = environment { request in
            requests.append(request)
            throw URLError(.timedOut)
        }
        environment.sleep = {
            delays.append($0)
            if delays.count == 3 {
                finished.fulfill()
                throw CancellationError()
            }
        }
        let reminder = UpdateReminder(current: SemVer("0.4.2"), environment: environment) { false }
        reminder.start()
        reminder.start()
        await fulfillment(of: [finished], timeout: 5)
        XCTAssertEqual(delays, [.seconds(10), .seconds(86_400), .seconds(86_400)])
        XCTAssertEqual(requests.values.count, 2)
        reminder.stop()
    }

    func testPanelStaysOutOfTheWay() async throws {
        let reminder = reminder()
        await reminder.check()
        let panel = try XCTUnwrap(reminder.panel)
        XCTAssertFalse(panel.isVisible)
        XCTAssertFalse(panel.canBecomeKey)
        XCTAssertFalse(panel.canBecomeMain)
        XCTAssertTrue(panel.styleMask.isSuperset(of: [.closable, .nonactivatingPanel]))
        XCTAssertLessThan(panel.level.rawValue, NSWindow.Level.modalPanel.rawValue, "approval requests stay above it")
        XCTAssertEqual(panel.updateButton.title, "立即更新并重启")
        XCTAssertEqual(panel.downloadButton.title, "前往下载页")
        XCTAssertEqual(panel.laterButton.title, "稍后")
        XCTAssertTrue(panel.updateButton.isEnabled)
        XCTAssertTrue(panel.updateButton.acceptsFirstMouse(for: nil))
        XCTAssertTrue(panel.downloadButton.acceptsFirstMouse(for: nil))
        XCTAssertTrue(panel.laterButton.acceptsFirstMouse(for: nil))
        let allLabels = panel.contentView?.subviews.compactMap { $0 as? NSTextField }.map(\.stringValue).joined(separator: "\n") ?? ""
        XCTAssertTrue(allLabels.contains("更新会重启 KeyOtter。已保存的普通读取授权可在首次读取时用 Touch ID 恢复，其他授权需重新批准。"))
        XCTAssertTrue(allLabels.contains("可能需重新允许辅助功能"))
        XCTAssertTrue(allLabels.contains("主密钥与密钥库配置不受影响"))
        XCTAssertTrue(allLabels.contains("辅助功能"))
        let size = try XCTUnwrap(panel.contentView).fittingSize
        XCTAssertLessThanOrEqual(size.width, 420)
        XCTAssertLessThan(size.height, 220)
        panel.close()
        XCTAssertNil(reminder.panel, "the close button is the same as 稍后")
        await reminder.check()
        XCTAssertEqual(presented.count, 1)
    }

    func testManualCheckBypassesCooldownAndReportsStates() async throws {
        UpdateChecker.recordPrompt(at: now, defaults: defaults)
        XCTAssertFalse(UpdateChecker.isDue(at: now, defaults: defaults))

        let reminderUpToDate = reminder("0.5.0", answer(200))
        await reminderUpToDate.performManualCheck()
        let upToDateText = try XCTUnwrap(reminderUpToDate.panel?.contentView?.subviews.compactMap { $0 as? NSTextField }.map(\.stringValue).joined(separator: "\n"))
        XCTAssertTrue(upToDateText.contains("已是最新版本"))

        let reminderAvailable = reminder("0.4.2", answer(200))
        await reminderAvailable.performManualCheck()
        let availablePanel = try XCTUnwrap(reminderAvailable.panel)
        XCTAssertEqual(availablePanel.updateButton.title, "立即更新并重启")

        let reminderFailed = reminder("0.4.2", answer(500))
        await reminderFailed.performManualCheck()
        let failedText = try XCTUnwrap(reminderFailed.panel?.contentView?.subviews.compactMap { $0 as? NSTextField }.map(\.stringValue).joined(separator: "\n"))
        XCTAssertTrue(failedText.contains("检查更新失败"))

        let reminderDev = reminder(nil, answer(200))
        await reminderDev.performManualCheck()
        let devText = try XCTUnwrap(reminderDev.panel?.contentView?.subviews.compactMap { $0 as? NSTextField }.map(\.stringValue).joined(separator: "\n"))
        XCTAssertTrue(devText.contains("开发版"))
    }

    func testInstallBlockedWhenBusyAndShowsErrorOnFailure() async throws {
        let installs = Recorder<AvailableUpdate>()
        let shouldFail = Recorder<Bool>()
        let reminder = reminderWithInstaller("0.4.2", answer(200)) { update in
            installs.append(update)
            if !shouldFail.values.isEmpty {
                throw SelfUpdateError.stagingPermissionDenied("Permission denied")
            }
        }
        await reminder.check()
        let panel = try XCTUnwrap(reminder.panel)

        // When busy, clicking update must NOT start install or close the panel.
        isBusy = true
        panel.updateButton.performClick(nil)
        XCTAssertEqual(installs.values.count, 0)
        XCTAssertFalse(panel.statusLabel.isHidden)
        XCTAssertTrue(panel.statusLabel.stringValue.contains("请先完成后再更新"))

        // When not busy and install fails, error is displayed and buttons re-enable.
        isBusy = false
        shouldFail.append(true)
        panel.updateButton.performClick(nil)
        try await Task.sleep(for: .milliseconds(50))
        XCTAssertEqual(installs.values.count, 1)
        XCTAssertTrue(panel.updateButton.isEnabled)
        XCTAssertTrue(panel.statusLabel.stringValue.contains("App 管理"))
    }

    /// An installer that waits until the test lets it fail or succeed, and a clock that the test moves on.
    private func waitingInstall(
        sleep: @escaping (Duration) async throws -> Void = { _ in try await Task.sleep(for: .milliseconds(5)) }
    ) -> (reminder: UpdateReminder, results: AsyncStream<SelfUpdateError?>.Continuation, installs: Recorder<AvailableUpdate>) {
        let (stream, results) = AsyncStream<SelfUpdateError?>.makeStream()
        let installs = Recorder<AvailableUpdate>()
        var environment = environment(answer(200)) { update in
            installs.append(update)
            for await result in stream {
                if let result { throw result }
                return
            }
        }
        environment.sleep = sleep
        return (UpdateReminder(current: SemVer("0.4.2"), environment: environment) { self.isBusy }, results, installs)
    }

    private func eventually(_ message: String, line: UInt = #line, _ condition: () -> Bool) async throws {
        for _ in 0..<600 where !condition() { try await Task.sleep(for: .milliseconds(5)) }
        XCTAssertTrue(condition(), message, line: line)
    }

    func testFailureComesBackAfterThePanelWasClosed() async throws {
        let (reminder, results, installs) = waitingInstall()
        await reminder.check()
        let first = try XCTUnwrap(reminder.panel)
        first.updateButton.performClick(nil)
        try await eventually("started") { installs.values.count == 1 }
        first.close()
        XCTAssertNil(reminder.panel)
        XCTAssertTrue(reminder.isInstalling)

        results.yield(.downloadFailed("HTTP 503"))
        try await eventually("shown again") { reminder.panel != nil }
        let second = try XCTUnwrap(reminder.panel)
        XCTAssertEqual(presented.count, 2)
        XCTAssertTrue(presented.last === second)
        XCTAssertFalse(reminder.isInstalling)
        XCTAssertFalse(second.statusLabel.isHidden)
        XCTAssertTrue(second.statusLabel.stringValue.contains("HTTP 503"))
        XCTAssertTrue(second.laterButton.isEnabled)

        second.updateButton.performClick(nil)
        try await eventually("retried") { installs.values.count == 2 }
        XCTAssertFalse(second.updateButton.isEnabled)
        reminder.stop()
    }

    func testFailureWaitsForWhateverClosedThePanel() async throws {
        let (reminder, results, installs) = waitingInstall()
        await reminder.check()
        try XCTUnwrap(reminder.panel).updateButton.performClick(nil)
        try await eventually("started") { installs.values.count == 1 }
        isBusy = true
        reminder.dismiss()
        results.yield(.busy)
        try await Task.sleep(for: .milliseconds(100))
        XCTAssertNil(reminder.panel, "not over an approval request")
        XCTAssertEqual(presented.count, 1)

        isBusy = false
        try await eventually("shown afterwards") { reminder.panel != nil }
        XCTAssertTrue(try XCTUnwrap(reminder.panel).statusLabel.stringValue.contains("请先完成后再更新"))
        XCTAssertTrue(try XCTUnwrap(reminder.panel).updateButton.isEnabled)
        XCTAssertFalse(reminder.isInstalling)
    }

    func testManualCheckBringsBackARunningInstallOrItsFailure() async throws {
        let (reminder, results, installs) = waitingInstall()
        await reminder.check()
        try XCTUnwrap(reminder.panel).updateButton.performClick(nil)
        try await eventually("started") { installs.values.count == 1 }
        reminder.dismiss()
        reminder.checkManually()
        let running = try XCTUnwrap(reminder.panel)
        XCTAssertEqual(running.updateButton.title, "正在更新…")
        XCTAssertFalse(running.updateButton.isEnabled)
        XCTAssertFalse(running.statusLabel.isHidden)

        isBusy = true
        reminder.dismiss()
        results.yield(.invalidSignature)
        try await Task.sleep(for: .milliseconds(100))
        XCTAssertNil(reminder.panel)
        reminder.checkManually()
        let failed = try XCTUnwrap(reminder.panel)
        XCTAssertTrue(failed.statusLabel.stringValue.contains("签名校验失败"))
        XCTAssertTrue(failed.updateButton.isEnabled)
        isBusy = false
        try await Task.sleep(for: .milliseconds(50))
        XCTAssertTrue(reminder.panel === failed, "reported once")
        XCTAssertEqual(presented.count, 3)
        XCTAssertEqual(installs.values.count, 1)
    }

    func testPanelRecoversWhenKeyOtterDoesNotQuitAfterTheHandover() async throws {
        let (clock, tick) = AsyncStream<Void>.makeStream()
        var delays: [Duration] = []
        let (reminder, results, installs) = waitingInstall { delay in
            delays.append(delay)
            for await _ in clock { return }
        }
        await reminder.check()
        let panel = try XCTUnwrap(reminder.panel)
        panel.updateButton.performClick(nil)
        results.yield(nil)
        try await eventually("handed over") { delays == [.seconds(30)] }
        XCTAssertFalse(panel.updateButton.isEnabled, "still quitting")
        XCTAssertTrue(reminder.isInstalling)

        tick.yield()
        try await eventually("recovered") { panel.updateButton.isEnabled }
        XCTAssertTrue(panel.laterButton.isEnabled)
        XCTAssertEqual(panel.updateButton.title, "立即更新并重启")
        XCTAssertTrue(panel.statusLabel.stringValue.contains("没能退出"))
        XCTAssertFalse(reminder.isInstalling)
        panel.updateButton.performClick(nil)
        try await eventually("retried") { installs.values.count == 2 }
        reminder.stop()
    }

    func testQuittingDuringAnInstallShowsNothing() async throws {
        let (reminder, results, installs) = waitingInstall()
        await reminder.check()
        try XCTUnwrap(reminder.panel).updateButton.performClick(nil)
        try await eventually("started") { installs.values.count == 1 }
        reminder.stop()
        results.yield(.invalidSignature)
        try await Task.sleep(for: .milliseconds(50))
        XCTAssertNil(reminder.panel)
        XCTAssertEqual(presented.count, 1)
        XCTAssertFalse(reminder.isInstalling)
    }

    func testLogKeepsPathsOut() {
        XCTAssertEqual(UpdateReminder.logReason(SelfUpdateError.unsafeBundleEntry("/a b/c")), "安装包内包含不安全的符号链接或特殊文件：<path>")
        XCTAssertEqual(UpdateReminder.logReason(KeyOtterError("设置临时目录权限失败：No such file or directory")), "设置临时目录权限失败：No such file or directory")
    }

    // MARK: Next to the rest of the app

    private func perform(_ request: ApprovalRequest, in service: AgentService) async -> Result<String, Error> {
        await withCheckedContinuation { continuation in
            Thread.detachNewThread {
                continuation.resume(returning: Result {
                    try service.approvals.perform(
                        request, timeout: 5, isAbandoned: { false }, shortcut: { nil }, authorize: { _, _, _ in "ok" }
                    )
                })
            }
        }
    }

    private func approvalRequest() -> ApprovalRequest {
        ApprovalRequest(
            operation: .read, vaults: [.init(path: "/v", keys: ["A"])], tier: .general, command: ["/x"], chain: [processNode(9, 8, "/x")], keyName: "default"
        )
    }

    /// The app with a reminder on the screen and every other window kept off it.
    private func makeApp(_ service: AgentService) -> AppDelegate {
        let pasteboard = NSPasteboard.withUniqueName()
        addTeardownBlock { pasteboard.releaseGlobally() }
        let delegate = AppDelegate(service: service, pasteboard: pasteboard)
        delegate.updateReminder = UpdateReminder(current: SemVer("0.4.2"), environment: environment(answer(200))) { [unowned delegate] in
            delegate.isBusy
        }
        delegate.approvalWindow.present = { _ in }
        delegate.setupWindow.present = { _ in }
        delegate.auditLogWindow.present = { _ in }
        delegate.quickFill.environment = FillEnvironment(canPaste: { false }, target: { nil }, present: { _ in })
        return delegate
    }

    private func makeService() -> AgentService {
        AgentService(store: KeyStore(directory: "/nonexistent"), sealer: InMemoryKeySealer(), sops: SopsAdapter(), trust: { _ in false })
    }

    func testApprovalRequestsDismissItAndWork() async throws {
        let service = makeService()
        let app = makeApp(service)
        await app.updateReminder.check()
        XCTAssertNotNil(app.updateReminder.panel)

        let request = approvalRequest()
        app.approvalWindow.present = { _ in
            XCTAssertNil(app.updateReminder.panel, "gone before KeyOtter is activated")
            service.approvals.decide(request.id, .once)
        }
        let approved = await perform(request, in: service)
        XCTAssertEqual(try approved.get(), "ok")
        XCTAssertNil(app.updateReminder.panel)
        XCTAssertEqual(presented.count, 1)
    }

    func testLockingWorksWhileItWaitsAndDuringTheNextRequest() async throws {
        let service = makeService()
        let app = makeApp(service)
        await app.updateReminder.check()
        let locks = Recorder<Bool>()
        service.onLock = { locks.append(true) }
        let generation = service.currentLockGeneration
        service.lockNow()
        XCTAssertEqual(service.currentLockGeneration, generation + 1)
        XCTAssertNotNil(app.updateReminder.panel, "locking alone leaves it open")

        app.approvalWindow.present = { _ in
            XCTAssertNil(app.updateReminder.panel)
            service.lockNow()
        }
        let locked = await perform(approvalRequest(), in: service)
        XCTAssertThrowsError(try locked.get()) { XCTAssertTrue($0.localizedDescription.contains("锁定")) }
        XCTAssertEqual(locks.values, [true, true])
    }

    func testQuickFillDismissesIt() async {
        let app = makeApp(makeService())
        var shown = 0
        app.quickFill.environment.present = { _ in
            XCTAssertNil(app.updateReminder.panel, "gone before quick fill appears")
            shown += 1
        }
        // The hot key and the menu item.
        for open in [{ app.quickFill.toggle() }, { _ = app.perform(NSSelectorFromString("showQuickFill")) }] {
            await app.updateReminder.check()
            XCTAssertNotNil(app.updateReminder.panel)
            open()
            XCTAssertNil(app.updateReminder.panel)
            XCTAssertTrue(app.quickFill.isActive)
            app.quickFill.toggle()
            XCTAssertFalse(app.quickFill.isActive)
            now += UpdateChecker.promptInterval
        }
        XCTAssertEqual(shown, 2)
    }

    func testSetupDismissesIt() async throws {
        let app = makeApp(makeService())
        await app.updateReminder.check()
        XCTAssertNotNil(app.updateReminder.panel)
        var setup: NSWindow?
        app.setupWindow.present = {
            XCTAssertNil(app.updateReminder.panel, "gone before KeyOtter is activated")
            setup = $0
        }
        app.setupWindow.show(.create)
        XCTAssertNil(app.updateReminder.panel)
        XCTAssertTrue(app.setupWindow.isOpen)
        try XCTUnwrap(setup).close()
    }

    func testTheCallLogDismissesIt() async throws {
        let app = makeApp(makeService())
        await app.updateReminder.check()
        var window: NSWindow?
        app.auditLogWindow.present = {
            XCTAssertNil(app.updateReminder.panel, "gone before KeyOtter is activated")
            window = $0
        }
        app.auditLogWindow.show()
        XCTAssertNil(app.updateReminder.panel)
        XCTAssertTrue(app.isBusy)
        try XCTUnwrap(window).close()
        XCTAssertFalse(app.isBusy)
    }

    func testGivesWayWhileAnythingIsOpen() async throws {
        let service = makeService()
        let app = makeApp(service)
        let assertGivesWay = { (what: String) in
            XCTAssertTrue(app.isBusy, what)
            await app.updateReminder.check()
            XCTAssertTrue(self.presented.isEmpty, what)
            XCTAssertTrue(self.defaults.stored.isEmpty, what)
        }
        XCTAssertFalse(app.isBusy)

        let request = approvalRequest()
        let checked = expectation(description: "checked during an approval")
        app.approvalWindow.present = { _ in
            Task {
                await assertGivesWay("approval")
                service.approvals.decide(request.id, .deny)
                checked.fulfill()
            }
        }
        _ = await perform(request, in: service)
        await fulfillment(of: [checked], timeout: 5)
        XCTAssertFalse(app.isBusy)

        app.quickFill.show()
        await assertGivesWay("quick fill")
        app.quickFill.close()
        XCTAssertFalse(app.isBusy)

        var setup: NSWindow?
        app.setupWindow.present = { setup = $0 }
        app.setupWindow.show(.attach)
        await assertGivesWay("setup")
        try XCTUnwrap(setup).close()
        XCTAssertFalse(app.isBusy)

        await app.updateReminder.check()
        XCTAssertEqual(presented.count, 1)
    }
}
