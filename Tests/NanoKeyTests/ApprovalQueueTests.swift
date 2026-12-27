import XCTest
@testable import NanoKeyCore

final class ApprovalQueueTests: XCTestCase {
    private func request(_ path: String = "/v") -> ApprovalRequest {
        ApprovalRequest(
            operation: .read, vaults: [.init(path: path, keys: ["A"])], command: ["/x"],
            typedName: nil, resolvedTarget: nil, pristine: false, cwd: nil,
            chain: ProcessInspector.chain(from: getpid()), anchor: nil
        )
    }

    private func perform(_ queue: ApprovalQueue, _ request: ApprovalRequest, timeout: TimeInterval = 5) throws -> String {
        try queue.perform(request, timeout: timeout, isAbandoned: { false }, shortcut: { nil }, authorize: { _, _ in "ok" })
    }

    func testUnansweredRequestIsRejectedAtTheDeadline() {
        let queue = ApprovalQueue()
        let events = Recorder<Bool>()
        queue.onPresent = { events.append($0 != nil) }
        let start = monotonicNow()
        XCTAssertThrowsError(try perform(queue, request(), timeout: 0.3)) {
            XCTAssertTrue($0.localizedDescription.contains("超时"))
        }
        XCTAssertGreaterThanOrEqual(monotonicNow() - start, 0.3)
        XCTAssertLessThan(monotonicNow() - start, 2)
        XCTAssertEqual(events.values, [true, false])
    }

    func testRequestsArePresentedOneAtATimeInOrder() {
        let queue = ApprovalQueue()
        let events = Recorder<String>()
        let allQueued = DispatchSemaphore(value: 0)
        queue.onPresent = { shown in
            events.append(shown?.vaults[0].path ?? "-")
            guard let shown else { return }
            DispatchQueue.global().async {
                allQueued.wait()
                allQueued.signal()
                queue.decide(shown.id, .once)
            }
        }
        let group = DispatchGroup()
        for index in 0..<3 {
            group.enter()
            Thread.detachNewThread { [self] in
                XCTAssertEqual(try? perform(queue, request("\(index)")), "ok")
                group.leave()
            }
            // Nothing is decided yet, so the count can only grow.
            while queue.count <= index { usleep(1000) }
        }
        allQueued.signal()
        XCTAssertEqual(group.wait(timeout: .now() + 5), .success)
        XCTAssertEqual(events.values, ["0", "-", "1", "-", "2", "-"])
    }

    func testDenyCancelAndAbandon() {
        let queue = ApprovalQueue()
        queue.onPresent = { if let id = $0?.id { queue.decide(id, .deny) } }
        XCTAssertThrowsError(try perform(queue, request())) { XCTAssertTrue($0.localizedDescription.contains("拒绝")) }
        queue.onPresent = { if $0 != nil { queue.cancelAll() } }
        XCTAssertThrowsError(try perform(queue, request())) { XCTAssertTrue($0.localizedDescription.contains("锁定")) }
        queue.onPresent = nil
        XCTAssertThrowsError(try queue.perform(
            request(), timeout: 5, isAbandoned: { true }, shortcut: { nil }, authorize: { _, _ in }
        ))
    }
}
