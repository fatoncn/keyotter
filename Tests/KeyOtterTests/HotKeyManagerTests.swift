import Carbon.HIToolbox
import XCTest
@testable import KeyOtterApp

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

    /// Hands events to the handler directly; none is posted.
    func testOnlyItsOwnEventCounts() throws {
        let manager = manager()
        var presses = 0
        manager.onPress = { presses += 1 }
        for (signature, id, expected) in [
            (0x4B4F_5452, 1, noErr), (0x4B4F_5452, 2, OSStatus(eventNotHandledErr)), (0x4F54_4852, 1, OSStatus(eventNotHandledErr))
        ] as [(OSType, UInt32, OSStatus)] {
            var event: EventRef?
            XCTAssertEqual(CreateEvent(nil, OSType(kEventClassKeyboard), UInt32(kEventHotKeyPressed), 0, 0, &event), noErr)
            let created = try XCTUnwrap(event)
            defer { ReleaseEvent(created) }
            XCTAssertEqual(manager.handle(created), OSStatus(eventNotHandledErr), "no ID at all")
            var hotKey = EventHotKeyID(signature: signature, id: id)
            XCTAssertEqual(SetEventParameter(
                created, EventParamName(kEventParamDirectObject), EventParamType(typeEventHotKeyID),
                MemoryLayout<EventHotKeyID>.size, &hotKey
            ), noErr)
            XCTAssertEqual(manager.handle(created), expected)
        }
        XCTAssertEqual(presses, 1)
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
