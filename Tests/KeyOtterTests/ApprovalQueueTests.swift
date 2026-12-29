import XCTest
@testable import KeyOtterCore

final class ApprovalQueueTests: XCTestCase {
    private func request(_ path: String = "/v") -> ApprovalRequest {
        ApprovalRequest(
            operation: .read, vaults: [.init(path: path, keys: ["A"])], tier: .general, command: ["/x"],
            chain: ProcessInspector.chain(from: getpid()), keyName: "default"
        )
    }

    private func perform(_ queue: ApprovalQueue, _ request: ApprovalRequest, timeout: TimeInterval = 5) throws -> String {
        try queue.perform(request, timeout: timeout, isAbandoned: { false }, shortcut: { nil }, authorize: { _, _, _ in "ok" })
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

    /// Waits until the queue has looked at the time again, which it does every 0.2 seconds.
    private func letTheQueueLook() { usleep(500_000) }

    private func waitUntil(_ what: String, line: UInt = #line, _ condition: () -> Bool) {
        let deadline = monotonicNow() + 5
        while !condition() {
            guard monotonicNow() < deadline else { return XCTFail("timed out: \(what)", line: line) }
            usleep(1000)
        }
    }

    /// Queues a request on a thread of its own.
    /// - Returns: what came of it: the time that was left, or the error.
    private func enqueue(
        _ request: ApprovalRequest, in queue: ApprovalQueue, timeout: TimeInterval, isAbandoned: @escaping @Sendable () -> Bool = { false }
    ) -> Recorder<Result<TimeInterval, Error>> {
        let (result, count) = (Recorder<Result<TimeInterval, Error>>(), queue.count)
        Thread.detachNewThread {
            result.append(Result {
                try queue.perform(request, timeout: timeout, isAbandoned: isAbandoned, shortcut: { nil }, authorize: { $2 })
            })
        }
        waitUntil("queued") { queue.count > count }
        return result
    }

    private func outcome(_ result: Recorder<Result<TimeInterval, Error>>) -> AuditResult? {
        guard case .failure(let error)? = result.values.first else { return nil }
        return (error as? KeyOtterError)?.outcome
    }

    func testTheTimeToReadStartsWhenTheRequestIsPresented() throws {
        let clock = TestClock()
        let queue = ApprovalQueue(now: { clock.now })
        let presented = Recorder<UUID>()
        queue.onPresent = { if let id = $0?.id { presented.append(id) } }
        let requests = (0..<3).map { request("\($0)") }
        let results = requests.map { enqueue($0, in: queue, timeout: 100) }
        waitUntil("the first") { presented.values.count == 1 }

        clock.advance(80)
        letTheQueueLook()
        queue.decide(requests[0].id, .once)
        waitUntil("the second") { presented.values.count == 2 }
        XCTAssertEqual(try results[0].values.first?.get(), 20)

        // 150 seconds after both were queued, and 70 after this one was shown.
        clock.advance(70)
        letTheQueueLook()
        queue.decide(requests[1].id, .once)
        waitUntil("the third") { presented.values.count == 3 }
        XCTAssertEqual(try results[1].values.first?.get(), 30)

        clock.advance(99)
        letTheQueueLook()
        XCTAssertEqual(results[2].values.count, 0)
        clock.advance(1)
        waitUntil("the timeout") { !results[2].values.isEmpty }
        XCTAssertEqual(outcome(results[2]), .timeout)
        XCTAssertEqual(presented.values, requests.map(\.id))
    }

    func testWaitingForATurnHasALimit() {
        XCTAssertEqual(ApprovalQueue.longestWait(for: 600), 3600)
        XCTAssertEqual(ApprovalQueue.longestWait(for: 0.3), 1.8, accuracy: 0.001)
        let clock = TestClock()
        let queue = ApprovalQueue(now: { clock.now })
        let presented = Recorder<UUID>()
        queue.onPresent = { if let id = $0?.id { presented.append(id) } }
        let head = request()
        let first = enqueue(head, in: queue, timeout: 10_000)
        let second = enqueue(request(), in: queue, timeout: 600)
        clock.advance(3599)
        letTheQueueLook()
        XCTAssertEqual(second.values.count, 0)
        clock.advance(1)
        waitUntil("the limit") { !second.values.isEmpty }
        XCTAssertEqual(outcome(second), .timeout)
        XCTAssertEqual(presented.values, [head.id])
        queue.cancelAll()
        waitUntil("the end") { !first.values.isEmpty }
    }

    func testARequestThatWaitsForItsTurnCanEnd() {
        let queue = ApprovalQueue()
        let presented = Recorder<UUID>()
        queue.onPresent = { if let id = $0?.id { presented.append(id) } }
        let head = request()
        let first = enqueue(head, in: queue, timeout: 600)
        let hasLeft = Recorder<Bool>()
        let second = enqueue(request(), in: queue, timeout: 600) { !hasLeft.values.isEmpty }
        let third = enqueue(request(), in: queue, timeout: 600)

        var start = monotonicNow()
        hasLeft.append(true)
        waitUntil("the caller left") { !second.values.isEmpty }
        XCTAssertLessThan(monotonicNow() - start, 2)
        XCTAssertEqual(outcome(second), .cancelled)
        XCTAssertEqual(queue.count, 2)

        start = monotonicNow()
        queue.cancelAll()
        waitUntil("the lock") { !first.values.isEmpty && !third.values.isEmpty }
        XCTAssertLessThan(monotonicNow() - start, 2)
        XCTAssertEqual([outcome(first), outcome(third)], [.locked, .locked])
        XCTAssertEqual(presented.values, [head.id])
        XCTAssertTrue(queue.isEmpty)
    }

    func testDenyCancelAndAbandon() {
        let queue = ApprovalQueue()
        queue.onPresent = { if let id = $0?.id { queue.decide(id, .deny) } }
        XCTAssertThrowsError(try perform(queue, request())) { XCTAssertTrue($0.localizedDescription.contains("拒绝")) }
        queue.onPresent = { if $0 != nil { queue.cancelAll() } }
        XCTAssertThrowsError(try perform(queue, request())) { XCTAssertTrue($0.localizedDescription.contains("锁定")) }
        queue.onPresent = nil
        XCTAssertThrowsError(try queue.perform(
            request(), timeout: 5, isAbandoned: { true }, shortcut: { nil }, authorize: { _, _, _ in }
        ))
    }

    func testATaskTakesItsTurnAndPresentsNothing() throws {
        let queue = ApprovalQueue()
        let events = Recorder<String>()
        let (started, finish) = (DispatchSemaphore(value: 0), DispatchSemaphore(value: 0))
        queue.onPresent = { events.append($0 == nil ? "dismissed" : "presented") }
        let group = DispatchGroup()
        DispatchQueue.global().async(group: group) {
            try? queue.performTask(timeout: 5) {
                started.signal()
                finish.wait()
                events.append("task")
            }
        }
        started.wait()
        XCTAssertFalse(queue.isEmpty)
        let request = request()
        DispatchQueue.global().async(group: group) {
            _ = try? queue.perform(request, timeout: 5, isAbandoned: { false }, shortcut: { events.append("shortcut"); return "" }, authorize: { _, _, _ in "" })
        }
        while queue.count < 2 { usleep(10_000) }
        XCTAssertThrowsError(try queue.performTask(timeout: 0.2) { XCTFail("not its turn") }) { XCTAssertEqual(($0 as? KeyOtterError)?.outcome, .timeout) }
        finish.signal()
        group.wait()
        XCTAssertEqual(events.values, ["task", "shortcut"])
        XCTAssertTrue(queue.isEmpty)
        XCTAssertThrowsError(try queue.performTask(timeout: 5) { throw KeyOtterError("x") })
        XCTAssertTrue(queue.isEmpty, "also after an error")
    }

    func testALockCancelsAWaitingTask() {
        let queue = ApprovalQueue()
        let (started, finish) = (DispatchSemaphore(value: 0), DispatchSemaphore(value: 0))
        let group = DispatchGroup()
        DispatchQueue.global().async(group: group) {
            try? queue.performTask(timeout: 5) {
                started.signal()
                finish.wait()
            }
        }
        started.wait()
        DispatchQueue.global().async(group: group) {
            do { try queue.performTask(timeout: 5) { XCTFail("cancelled") } } catch { XCTAssertEqual((error as? KeyOtterError)?.outcome, .locked) }
        }
        while queue.count < 2 { usleep(10_000) }
        queue.cancelAll()
        while queue.count > 1 { usleep(10_000) }
        finish.signal()
        group.wait()
    }
}
