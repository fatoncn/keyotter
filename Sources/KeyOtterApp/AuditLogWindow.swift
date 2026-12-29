import AppKit
import KeyOtterCore

/// The latest calls, newest first. Read-only; opening it again reads the log again.
@MainActor
final class AuditLogWindow: NSObject, NSWindowDelegate {
    private let log: AuditLog
    private let willShow: () -> Void
    private var window: NSWindow?
    var isOpen: Bool { window != nil }
    /// Replaceable so that tests show nothing.
    var present: @MainActor (NSWindow) -> Void = {
        NSApp.activate(ignoringOtherApps: true)
        $0.makeKeyAndOrderFront(nil)
    }

    init(log: AuditLog, willShow: @escaping () -> Void) {
        self.log = log
        self.willShow = willShow
    }

    func windowWillClose(_ notification: Notification) { window = nil }

    func show() {
        willShow()
        let window = window ?? makeWindow()
        self.window = window
        ((window.contentView as? NSScrollView)?.documentView as? NSTextView)?.string = text()
        present(window)
    }

    private func text() -> String {
        do {
            let (events, damaged) = try log.entries(limit: 1000)
            let note = damaged > 0 ? ["有 \(damaged) 行无法识别，已跳过"] : []
            return events.isEmpty && note.isEmpty ? "还没有调用日志" : (note + events.reversed().map(\.summary)).joined(separator: "\n")
        } catch { return DisplayText.plain(error.localizedDescription) }
    }

    private func makeWindow() -> NSWindow {
        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 900, height: 480), styleMask: [.titled, .closable, .resizable], backing: .buffered, defer: true
        )
        let scrollView = NSTextView.scrollableTextView()
        if let view = scrollView.documentView as? NSTextView {
            view.isEditable = false
            view.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
            view.textContainerInset = NSSize(width: 8, height: 8)
        }
        window.contentView = scrollView
        window.title = "KeyOtter 调用日志"
        window.isReleasedWhenClosed = false
        window.delegate = self
        // Keeps the names out of screenshots and screen recordings.
        window.sharingType = .none
        window.center()
        return window
    }
}
