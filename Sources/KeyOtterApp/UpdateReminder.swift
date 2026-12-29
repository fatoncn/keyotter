import AppKit
import KeyOtterCore
import os

/// Everything the reminder does to the outside, replaceable so that tests need no network, window or preferences.
@MainActor
struct UpdateEnvironment {
    var defaults = UserDefaults.standard
    var now: () -> Date = { Date() }
    var sleep: (Duration) async throws -> Void = { try await Task.sleep(for: $0) }
    var transport: UpdateChecker.Transport = UpdateChecker.gitHub
    /// Neither activates KeyOtter nor takes the keyboard from the app in front.
    var present: (NSPanel) -> Void = { $0.orderFrontRegardless() }
    var open: (URL) -> Void = { NSWorkspace.shared.open($0) }
    /// Runs the 9-step self-update flow. Replaced in tests so no real bundle replacement or termination occurs.
    var installUpdate: (@Sendable (AvailableUpdate) async throws -> Void)? = nil
    /// How long KeyOtter may keep running after the handover before the update counts as failed. Well above the
    /// 15 seconds that the replacement script waits, so that it has given up and cleaned up before anyone retries.
    var handoverTimeout = Duration.seconds(30)
    var terminate: @Sendable () -> Void = {
        DispatchQueue.main.async { MainActor.assumeIsolated { NSApp.terminate(nil) } }
    }
}

/// Points out a new release (at most once every 30 days automatically, or on demand from the menu)
/// and drives in-app Ed25519-verified self-update without stealing focus.
@MainActor
final class UpdateReminder: NSObject, NSWindowDelegate {
    private static let logger = Logger(subsystem: "com.fatoncn.keyotter", category: "update")
    private static let installingStatus = "正在下载并校验安装包签名…"

    private let current: SemVer?
    private let environment: UpdateEnvironment
    private let isBusy: () -> Bool
    private var checks: Task<Void, Never>?
    private var manualCheckTask: Task<Void, Never>?
    private var installTask: Task<Void, Never>?
    /// Until the outcome is on the screen, not just until it is known.
    private(set) var isInstalling = false
    private var installingUpdate: AvailableUpdate?
    /// A failure that waits for an approval request or another window to go away.
    private var pendingFailure: String?
    private(set) var panel: UpdatePanel?

    /// - Parameter isBusy: whether the user is in the middle of something that a reminder would get in the way of.
    init(current: SemVer?, environment: UpdateEnvironment? = nil, isBusy: @escaping () -> Bool) {
        self.current = current
        self.environment = environment ?? UpdateEnvironment()
        self.isBusy = isBusy
    }

    /// First 10 seconds after launch, then every 24 hours.
    func start() {
        guard current != nil, checks == nil else { return }
        checks = Task { [weak self, sleep = environment.sleep] in
            var delay = Duration.seconds(10)
            while (try? await sleep(delay)) != nil, let self {
                await self.check()
                delay = .seconds(24 * 3600)
            }
        }
    }

    func stop() {
        checks?.cancel()
        checks = nil
        manualCheckTask?.cancel()
        manualCheckTask = nil
        installTask?.cancel()
        endInstall()
        dismiss()
    }

    /// Before anything else of KeyOtter appears. A window left behind could keep KeyOtter the active app afterwards,
    /// which would take the keyboard from the app the user came from, and it could cover quick fill on a small screen.
    func dismiss() { panel?.close() }

    /// Automatic periodic check: respects the 30-day cooldown and stays completely silent on failure.
    func check() async {
        guard let current, isDue, !isInstalling,
              let update = await UpdateChecker.fetchUpdate(
                from: current,
                transport: environment.transport
              ),
              // The request took a while. Without a reminder on the screen, nothing is recorded and the next check tries again.
              !Task.isCancelled, isDue, !isBusy(), !isInstalling else { return }
        UpdateChecker.recordPrompt(at: environment.now(), defaults: environment.defaults)
        presentAvailableUpdate(update, current: current)
    }

    /// Manual check triggered from the menu bar: bypasses the 30-day cooldown and shows clear non-activating feedback.
    func checkManually() {
        guard manualCheckTask == nil, !isInstalling else {
            if panel == nil, let update = installingUpdate {
                if let failure = pendingFailure {
                    installTask?.cancel()
                    showFailure(failure, of: update)
                } else {
                    presentInstallPanel(update)?.setInstalling(true, status: Self.installingStatus)
                }
                return
            }
            if let panel { environment.present(panel) }
            return
        }
        manualCheckTask = Task { [weak self] in
            await self?.performManualCheck()
            self?.manualCheckTask = nil
        }
    }

    func performManualCheck() async {
        guard let current else {
            presentStatusPanel(
                headline: "当前为开发版",
                body: "未从正式打包的 KeyOtter.app 运行，无法自动检查更新。可前往发布页下载最新安装包。",
                downloadURL: UpdateChecker.releasesHomeURL
            )
            return
        }
        presentStatusPanel(
            headline: "正在检查更新…",
            body: "当前版本 v\(current)，正在连接 GitHub 获取最新发布信息。",
            downloadURL: nil
        )
        let result = await UpdateChecker.checkForUpdate(
            from: current,
            transport: environment.transport
        )
        guard !Task.isCancelled else { return }
        switch result {
        case .available(let update):
            presentAvailableUpdate(update, current: current)
        case .upToDate:
            presentStatusPanel(
                headline: "已是最新版本",
                body: "当前版本 KeyOtter v\(current) 已是最新正式版。",
                downloadURL: nil
            )
        case .failed(let reason):
            presentStatusPanel(
                headline: "检查更新失败",
                body: "\(reason)\n可稍后重试，或前往发布页手动下载。",
                downloadURL: UpdateChecker.releasesHomeURL
            )
        }
    }

    private func presentAvailableUpdate(_ update: AvailableUpdate, current: SemVer) {
        panel?.close()
        let panel = UpdatePanel(
            update: update,
            current: current,
            install: { [weak self] in self?.beginInstall(update) },
            download: { [weak self, open = environment.open] in
                open(update.url)
                self?.panel?.close()
            }
        )
        panel.delegate = self
        self.panel = panel
        environment.present(panel)
    }

    private func presentStatusPanel(headline: String, body: String, downloadURL: URL?) {
        panel?.close()
        let panel = UpdatePanel(
            statusHeadline: headline,
            statusBody: body,
            download: downloadURL.map { url in
                { [weak self, open = environment.open] in
                    open(url)
                    self?.panel?.close()
                }
            }
        )
        panel.delegate = self
        self.panel = panel
        environment.present(panel)
    }

    func beginInstall(_ update: AvailableUpdate) {
        guard !isInstalling else { return }
        if isBusy() {
            panel?.showStatus(SelfUpdateError.busy.localizedDescription, isError: true)
            return
        }
        isInstalling = true
        installingUpdate = update
        panel?.setInstalling(true, status: Self.installingStatus)

        let installer = environment.installUpdate ?? defaultInstaller()
        let (sleep, timeout) = (environment.sleep, environment.handoverTimeout)
        let version = update.version.description
        let started = ContinuousClock.now
        Self.logger.info("operation=install status=started version=\(version, privacy: .public)")
        installTask = Task { [weak self] in
            let failure: String
            do {
                try await installer(update)
                Self.logger.info("operation=install status=handed_over version=\(version, privacy: .public) duration=\(started.duration(to: .now).description, privacy: .public)")
                // Normally KeyOtter quits during this.
                guard (try? await sleep(timeout)) != nil, !Task.isCancelled else { return }
                Self.logger.error("operation=install status=failed version=\(version, privacy: .public) reason=still_running")
                failure = "KeyOtter 没能退出，更新未完成，当前版本继续运行。可以重试，或退出 KeyOtter 后前往下载页安装 .pkg。"
            } catch {
                guard !Task.isCancelled else { return }
                let level: OSLogType = error as? SelfUpdateError == .busy ? .default : .error
                Self.logger.log(level: level, "operation=install status=failed version=\(version, privacy: .public) duration=\(started.duration(to: .now).description, privacy: .public) reason=\(Self.logReason(error), privacy: .public)")
                failure = error.localizedDescription
            }
            await self?.report(failure, of: update)
        }
    }

    /// The error up to its first path or address, which may name the user or a directory.
    static func logReason(_ error: Error) -> String {
        let text = error.localizedDescription
        guard let slash = text.firstIndex(of: "/") else { return text }
        return text[..<slash] + "<path>"
    }

    /// Puts the reason on the screen even if the panel was closed meanwhile, but never over an approval request or quick fill.
    private func report(_ failure: String, of update: AvailableUpdate) async {
        pendingFailure = failure
        while panel == nil, isBusy() {
            guard (try? await environment.sleep(.seconds(1))) != nil, !Task.isCancelled else { return }
        }
        showFailure(failure, of: update)
    }

    private func showFailure(_ failure: String, of update: AvailableUpdate) {
        endInstall()
        (panel ?? presentInstallPanel(update))?.setInstalling(false, status: failure, isError: true)
    }

    private func endInstall() {
        installTask = nil
        isInstalling = false
        installingUpdate = nil
        pendingFailure = nil
    }

    private func presentInstallPanel(_ update: AvailableUpdate) -> UpdatePanel? {
        guard let current else { return nil }
        presentAvailableUpdate(update, current: current)
        return panel
    }

    private func defaultInstaller() -> @Sendable (AvailableUpdate) async throws -> Void {
        let current = self.current
        let terminate = environment.terminate
        let busyCheck: @Sendable () -> Bool = { [weak self] in
            guard let self else { return true }
            if Thread.isMainThread {
                return MainActor.assumeIsolated { self.isBusy() }
            }
            return DispatchQueue.main.sync {
                MainActor.assumeIsolated { self.isBusy() }
            }
        }
        return { update in
            let dependencies = SelfUpdateDependencies(
                targetAppURL: Bundle.main.bundleURL,
                currentVersion: current,
                isBusy: busyCheck,
                terminate: terminate
            )
            try await Task.detached(priority: .userInitiated) {
                try await SelfUpdater.performUpdate(update, dependencies: dependencies)
            }.value
        }
    }

    private var isDue: Bool { panel == nil && UpdateChecker.isDue(at: environment.now(), defaults: environment.defaults) }

    func windowWillClose(_ notification: Notification) { panel = nil }
}

/// Not modal: approval requests, quick fill and locking have to keep working while it waits for an answer.
/// It never becomes key, so it cannot swallow keystrokes.
final class UpdatePanel: NSPanel {
    private let installAction: (() -> Void)?
    private let downloadAction: (() -> Void)?
    private(set) lazy var updateButton = CornerButton(title: "立即更新并重启", target: self, action: #selector(runInstall))
    private(set) lazy var downloadButton = CornerButton(title: "前往下载页", target: self, action: #selector(openDownload))
    private(set) lazy var laterButton = CornerButton(title: "稍后", target: self, action: #selector(close))
    private(set) var statusLabel = NSTextField(wrappingLabelWithString: "")
    private var rootStack: NSStackView?

    override var canBecomeKey: Bool { false }

    init(update: AvailableUpdate, current: SemVer, install: @escaping () -> Void, download: @escaping () -> Void) {
        self.installAction = install
        self.downloadAction = download
        super.init(contentRect: .zero, styleMask: [.titled, .closable, .nonactivatingPanel], backing: .buffered, defer: true)
        configureChrome()

        let headline = NSTextField(labelWithString: "发现 KeyOtter 新版本 v\(update.version)")
        headline.font = .boldSystemFont(ofSize: NSFont.systemFontSize)
        let text = NSTextField(wrappingLabelWithString: "当前版本 v\(current)。更新会重启 KeyOtter。已保存的普通读取授权可在首次读取时用 Touch ID 恢复，其他授权需重新批准。主密钥与密钥库配置不受影响，快速填密的自动粘贴可能需重新允许辅助功能。")
        text.font = .systemFont(ofSize: NSFont.smallSystemFontSize)
        text.textColor = .secondaryLabelColor

        statusLabel.font = .systemFont(ofSize: NSFont.smallSystemFontSize)
        statusLabel.textColor = .secondaryLabelColor
        statusLabel.isHidden = true

        updateButton.keyEquivalent = "\r"
        updateButton.isEnabled = update.supportsSelfUpdate

        let buttons = NSStackView()
        buttons.spacing = 8
        buttons.setViews([laterButton, downloadButton, updateButton], in: .trailing)

        assemble(headline: headline, body: text, buttons: buttons)
    }

    init(statusHeadline: String, statusBody: String, download: (() -> Void)?) {
        self.installAction = nil
        self.downloadAction = download
        super.init(contentRect: .zero, styleMask: [.titled, .closable, .nonactivatingPanel], backing: .buffered, defer: true)
        configureChrome()

        let headline = NSTextField(labelWithString: statusHeadline)
        headline.font = .boldSystemFont(ofSize: NSFont.systemFontSize)
        let text = NSTextField(wrappingLabelWithString: statusBody)
        text.font = .systemFont(ofSize: NSFont.smallSystemFontSize)
        text.textColor = .secondaryLabelColor

        statusLabel.isHidden = true
        laterButton.title = "关闭"
        let buttons = NSStackView()
        buttons.spacing = 8
        if download != nil {
            buttons.setViews([laterButton, downloadButton], in: .trailing)
        } else {
            buttons.setViews([laterButton], in: .trailing)
        }

        assemble(headline: headline, body: text, buttons: buttons)
    }

    private func configureChrome() {
        title = "KeyOtter"
        isReleasedWhenClosed = false
        level = .floating
        hidesOnDeactivate = false
        collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
    }

    private func assemble(headline: NSTextField, body: NSTextField, buttons: NSStackView) {
        let stack = NSStackView(views: [headline, body, statusLabel, buttons])
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 10
        stack.edgeInsets = NSEdgeInsets(top: 14, left: 18, bottom: 16, right: 18)
        NSLayoutConstraint.activate([
            body.widthAnchor.constraint(equalToConstant: 364),
            statusLabel.widthAnchor.constraint(equalToConstant: 364),
            stack.widthAnchor.constraint(equalToConstant: 400),
            buttons.trailingAnchor.constraint(equalTo: body.trailingAnchor)
        ])
        rootStack = stack
        contentView = stack
        resizeAndAnchorTopRight()
    }

    func setInstalling(_ installing: Bool, status: String?, isError: Bool = false) {
        updateButton.isEnabled = !installing
        laterButton.isEnabled = !installing
        updateButton.title = installing ? "正在更新…" : "立即更新并重启"
        if let status {
            showStatus(status, isError: isError)
        } else {
            statusLabel.stringValue = ""
            statusLabel.isHidden = true
            resizeAndAnchorTopRight()
        }
    }

    func showStatus(_ message: String, isError: Bool) {
        statusLabel.stringValue = message
        statusLabel.textColor = isError ? .systemRed : .secondaryLabelColor
        statusLabel.isHidden = false
        resizeAndAnchorTopRight()
    }

    private func resizeAndAnchorTopRight() {
        guard let rootStack else { return }
        rootStack.layoutSubtreeIfNeeded()
        setContentSize(rootStack.fittingSize)
        if let screen = (NSScreen.main ?? NSScreen.screens.first)?.visibleFrame {
            setFrameTopLeftPoint(NSPoint(x: screen.maxX - frame.width - 16, y: screen.maxY - 16))
        }
    }

    @objc private func runInstall() { installAction?() }
    @objc private func openDownload() { downloadAction?() }
}

/// Reacts to the first click although its window is never key.
final class CornerButton: NSButton {
    override func acceptsFirstMouse(for event: NSEvent?) -> Bool { true }
}
