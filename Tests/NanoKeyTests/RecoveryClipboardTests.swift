import AppKit
import XCTest
@testable import NanoKeyApp
@testable import NanoKeyCore

/// Uses a private pasteboard; the user's clipboard is never touched.
@MainActor
final class RecoveryClipboardTests: XCTestCase {
    func testCodeIsMarkedAndClearedOnlyWhileOwned() {
        let pasteboard = NSPasteboard.withUniqueName()
        defer { pasteboard.releaseGlobally() }
        let clipboard = RecoveryClipboard(pasteboard: pasteboard)

        clipboard.copy("code")
        XCTAssertEqual(pasteboard.string(forType: .string), "code")
        let types = (pasteboard.types ?? []).map(\.rawValue)
        XCTAssertTrue(types.contains("org.nspasteboard.TransientType") && types.contains("org.nspasteboard.ConcealedType"))
        clipboard.clearIfOwned()
        XCTAssertNil(pasteboard.string(forType: .string))

        clipboard.copy("code")
        pasteboard.clearContents()
        pasteboard.setString("user text", forType: .string)
        clipboard.clearIfOwned()
        XCTAssertEqual(pasteboard.string(forType: .string), "user text")

        clipboard.copy("code", lifetime: 0.05)
        RunLoop.main.run(until: Date(timeIntervalSinceNow: 0.3))
        XCTAssertNil(pasteboard.string(forType: .string))
    }

    func testLockingTheServiceClearsTheCode() {
        let pasteboard = NSPasteboard.withUniqueName()
        defer { pasteboard.releaseGlobally() }
        let clipboard = RecoveryClipboard(pasteboard: pasteboard)
        let service = AgentService(
            store: KeyStore(directory: "/nonexistent"), sealer: InMemoryKeySealer(), sops: SopsAdapter(), trust: { _ in false }
        )
        clipboard.clearOnLock(of: service)

        clipboard.copy("code")
        service.lockNow()
        XCTAssertNil(pasteboard.string(forType: .string), "a lock on the main thread clears at once")

        // `nanokey lock` arrives on a connection thread.
        clipboard.copy("code")
        let locked = expectation(description: "locked")
        Thread.detachNewThread {
            service.lockNow()
            DispatchQueue.main.async { locked.fulfill() }
        }
        wait(for: [locked], timeout: 5)
        XCTAssertNil(pasteboard.string(forType: .string))
    }
}
