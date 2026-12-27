import AppKit
import NanoKeyCore

/// Everything the reminder does to the outside, replaceable so that tests need no network, window or preferences.
@MainActor
struct UpdateEnvironment {
    var defaults = UserDefaults.standard
    var now: () -> Date = { Date() }
    var sleep: (Duration) async throws -> Void = { try await Task.sleep(for: $0) }
    var transport: UpdateChecker.Transport = UpdateChecker.gitHub
    /// Neither activates NanoKey nor takes the keyboard from the app in front.
    var present: (NSPanel) -> Void = { $0.orderFrontRegardless() }
    var open: (URL) -> Void = { NSWorkspace.shared.open($0) }
}

/// Points out a new release, at most once every 30 days.
@MainActor
final class UpdateReminder: NSObject, NSWindowDelegate {
    private let current: SemVer?
    private let environment: UpdateEnvironment
    private let isBusy: () -> Bool
    private var checks: Task<Void, Never>?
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
        dismiss()
    }

    /// Before anything else of NanoKey appears. A window left behind could keep NanoKey the active app afterwards,
    /// which would take the keyboard from the app the user came from, and it could cover quick fill on a small screen.
    func dismiss() { panel?.close() }

    func check() async {
        guard let current, isDue, let update = await UpdateChecker.fetchUpdate(from: current, transport: environment.transport),
              // The request took a while. Without a reminder on the screen, nothing is recorded and the next check tries again.
              !Task.isCancelled, isDue, !isBusy() else { return }
        UpdateChecker.recordPrompt(at: environment.now(), defaults: environment.defaults)
        let panel = UpdatePanel(update: update, current: current) { [weak self, open = environment.open] in
            open(update.url)
            self?.panel?.close()
        }
        panel.delegate = self
        self.panel = panel
        environment.present(panel)
    }

    private var isDue: Bool { panel == nil && UpdateChecker.isDue(at: environment.now(), defaults: environment.defaults) }

    func windowWillClose(_ notification: Notification) { panel = nil }
}

/// Not modal: approval requests, quick fill and locking have to keep working while it waits for an answer.
/// It never becomes key, so it cannot swallow keystrokes.
final class UpdatePanel: NSPanel {
    private let download: () -> Void
    private(set) lazy var downloadButton = CornerButton(title: "前往下载", target: self, action: #selector(openDownload))
    private(set) lazy var laterButton = CornerButton(title: "稍后", target: self, action: #selector(close))

    override var canBecomeKey: Bool { false }

    init(update: AvailableUpdate, current: SemVer, download: @escaping () -> Void) {
        self.download = download
        super.init(contentRect: .zero, styleMask: [.titled, .closable, .nonactivatingPanel], backing: .buffered, defer: true)
        title = "NanoKey"
        isReleasedWhenClosed = false
        level = .floating
        hidesOnDeactivate = false
        collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]

        let headline = NSTextField(labelWithString: "发现 NanoKey 新版本 v\(update.version)")
        headline.font = .boldSystemFont(ofSize: NSFont.systemFontSize)
        let text = NSTextField(wrappingLabelWithString: "当前版本 v\(current)，可前往 GitHub Release 下载最新安装包。\n每 30 天最多提醒一次。")
        text.font = .systemFont(ofSize: NSFont.smallSystemFontSize)
        text.textColor = .secondaryLabelColor
        let buttons = NSStackView()
        buttons.setViews([laterButton, downloadButton], in: .trailing)
        let stack = NSStackView(views: [headline, text, buttons])
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 10
        stack.edgeInsets = NSEdgeInsets(top: 14, left: 18, bottom: 16, right: 18)
        NSLayoutConstraint.activate([
            text.widthAnchor.constraint(equalToConstant: 320), stack.widthAnchor.constraint(equalToConstant: 356),
            buttons.trailingAnchor.constraint(equalTo: text.trailingAnchor)
        ])
        contentView = stack
        setContentSize(stack.fittingSize)
        if let screen = (NSScreen.main ?? NSScreen.screens.first)?.visibleFrame {
            setFrameTopLeftPoint(NSPoint(x: screen.maxX - frame.width - 16, y: screen.maxY - 16))
        }
    }

    @objc private func openDownload() { download() }
}

/// Reacts to the first click although its window is never key.
final class CornerButton: NSButton {
    override func acceptsFirstMouse(for event: NSEvent?) -> Bool { true }
}
