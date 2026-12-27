import Carbon.HIToolbox
import XCTest
@testable import NanoKeyApp

/// Registers a combination nobody uses for a moment; no key is ever pressed.
@MainActor
final class HotKeyManagerTests: XCTestCase {
    private func manager() -> HotKeyManager {
        HotKeyManager(keyCode: kVK_F18, modifiers: controlKey | optionKey | shiftKey | cmdKey)
    }

    func testConflictIsReportedAndEndsWithTheOtherRegistration() throws {
        let (first, second) = (manager(), manager())
        defer { [first, second].forEach { $0.setEnabled(false) } }
        XCTAssertEqual(first.state, .off)
        first.setEnabled(true)
        if case .failed(let status) = first.state { throw XCTSkip("no window server: \(status)") }
        XCTAssertEqual(first.state, .active)
        first.setEnabled(true)
        XCTAssertEqual(first.state, .active, "enabling twice must not collide with itself")

        second.setEnabled(true)
        XCTAssertEqual(second.state, .conflict)
        first.setEnabled(false)
        XCTAssertEqual(first.state, .off)
        second.setEnabled(true)
        XCTAssertEqual(second.state, .active, "the first registration left nothing behind")
        second.setEnabled(false)
        first.setEnabled(true)
        XCTAssertEqual(first.state, .active)
    }

    func testManagerIsReleasedOnceDisabled() throws {
        weak var released: HotKeyManager?
        autoreleasepool {
            let manager = manager()
            released = manager
            manager.setEnabled(true)
            manager.setEnabled(false)
            manager.setEnabled(false)
        }
        XCTAssertNil(released)
    }
}
