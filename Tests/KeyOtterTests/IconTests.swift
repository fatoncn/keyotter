import AppKit
import XCTest
@testable import KeyOtterApp
@testable import KeyOtterCore

@MainActor
final class IconTests: XCTestCase {
    /// The alpha channel of one bitmap, rows from the top as in the artwork.
    private struct Alpha {
        let scale: Int
        let rows: [[UInt8]]

        /// The pixel that holds a point of the 18 × 18 canvas.
        func at(_ x: Double, _ y: Double) -> UInt8 { rows[Int(y * Double(scale))][Int(x * Double(scale))] }
        var left: [UInt8] { rows.map { $0[0] } }
        var right: [UInt8] { rows.map { $0[$0.count - 1] } }
    }

    private func alphas(of state: OtterIconRenderer.State) throws -> [Alpha] {
        let image = OtterIconRenderer.image(for: state)
        return try image.representations.map {
            let bitmap = try XCTUnwrap($0 as? NSBitmapImageRep)
            let data = try XCTUnwrap(bitmap.bitmapData)
            XCTAssertEqual(bitmap.samplesPerPixel, 4)
            XCTAssertFalse(bitmap.bitmapFormat.contains(.alphaFirst))
            return Alpha(scale: bitmap.pixelsWide / 18, rows: (0..<bitmap.pixelsHigh).map { y in
                (0..<bitmap.pixelsWide).map { data[y * bitmap.bytesPerRow + $0 * 4 + 3] }
            })
        }
    }

    func testBothStatesAreTemplatesForBothPixelDensities() throws {
        for state in OtterIconRenderer.State.allCases {
            let image = OtterIconRenderer.image(for: state, accessibilityDescription: "说明")
            XCTAssertTrue(image.isTemplate)
            XCTAssertEqual(image.size, NSSize(width: 18, height: 18))
            XCTAssertEqual(image.accessibilityDescription, "说明")
            XCTAssertEqual(image.representations.map(\.pixelsWide), [18, 36])
            XCTAssertEqual(image.representations.map(\.pixelsHigh), [18, 36])
            for representation in image.representations { XCTAssertEqual(representation.size, NSSize(width: 18, height: 18)) }
        }
    }

    func testShapesAreSolidAndHolesAreOpen() throws {
        let expected: [(OtterIconRenderer.State, solid: [(Double, Double)], open: [(Double, Double)])] = [
            // Neck, forehead, snout; eye.
            (.locked, [(6.5, 13.5), (7.5, 6.5), (13.5, 9.5)], [(9.98, 7.6)]),
            // Neck, forehead, snout, shaft of the key; eye, ring of the key.
            (.active, [(5.5, 13.5), (6.5, 6.5), (11.5, 8.5), (15.5, 10.5)], [(8.6, 7.45), (11.4, 10.75)])
        ]
        for (state, solid, open) in expected {
            for alpha in try alphas(of: state) {
                for (x, y) in solid { XCTAssertEqual(alpha.at(x, y), 255, "\(state)@\(alpha.scale)x solid at \(x), \(y)") }
                for (x, y) in open { XCTAssertEqual(alpha.at(x, y), 0, "\(state)@\(alpha.scale)x open at \(x), \(y)") }
            }
        }
    }

    func testNothingIsCutOffAtTheEdges() throws {
        for state in OtterIconRenderer.State.allCases {
            for alpha in try alphas(of: state) {
                let edges = [alpha.rows[0], alpha.rows[alpha.rows.count - 1], alpha.left]
                XCTAssertTrue(edges.joined().allSatisfy { $0 == 0 }, "\(state)@\(alpha.scale)x")
                if state == .active, alpha.scale == 1 {
                    // The key ends at 17.5, in the middle of the last column.
                    XCTAssertTrue(alpha.right.contains { $0 > 0 })
                    XCTAssertTrue(alpha.right.allSatisfy { $0 < 160 }, "\(alpha.right)")
                } else {
                    XCTAssertTrue(alpha.right.allSatisfy { $0 == 0 }, "\(state)@\(alpha.scale)x")
                }
            }
        }
        let active = try XCTUnwrap(alphas(of: .active).last)
        XCTAssertEqual(active.at(17.25, 10.75), 255, "the key reaches 17.5")
    }

    func testKeyInTheMouthMeansThatSomethingIsGranted() {
        let grant = AgentStatus.Grant(
            id: "1", scope: .session, label: "", ownerPID: 1, keyName: "default", vaultName: nil, vaultPath: "/v/a.yaml",
            operation: .read, keys: ["A"], secondsLeft: 60
        )
        let state = { AppDelegate.iconState(for: AgentStatus(state: $0, keys: [], grants: $1)) }
        XCTAssertEqual(state(.uninitialized, []), .locked)
        XCTAssertEqual(state(.locked, []), .locked)
        XCTAssertEqual(state(.unlocked, []), .locked)
        XCTAssertEqual(state(.unlocked, [grant]), .active)
        XCTAssertEqual(state(.locked, [grant]), .active, "standard reads outlive a screen lock")
    }
}
