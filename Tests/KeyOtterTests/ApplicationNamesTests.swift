import XCTest
@testable import KeyOtterCore

final class ApplicationNamesTests: TemporaryDirectoryTestCase {
    func testTheDisplayNameComesFirst() {
        let name = { (display: Any?, bundle: Any?, file: String) in
            ApplicationNames.name(info: ["CFBundleDisplayName": display, "CFBundleName": bundle].compactMapValues { $0 }, fileName: file)
        }
        XCTAssertEqual(name("Example IDE", "IDE", "ide.app"), "Example IDE")
        XCTAssertEqual(name(nil, "IDE", "ide.app"), "IDE")
        XCTAssertEqual(name(" ", "IDE", "ide.app"), "IDE")
        XCTAssertEqual(name("", "", "Example.app"), "Example")
        XCTAssertEqual(name(7, nil, "Example 2.0.APP"), "Example 2.0")
        XCTAssertNil(name(nil, nil, ".app"))
        for blank in ["\n", "\t", "\u{3000}", "\u{0001}", " \n\u{200B}"] {
            XCTAssertEqual(name(blank, "IDE", "ide.app"), "IDE")
            XCTAssertEqual(name(blank, blank, "Example.app"), "Example")
            XCTAssertNil(name(blank, blank, blank + ".app"))
        }
        XCTAssertEqual(name("IDE\nBeta", "IDE", "ide.app"), "IDE\\u{a}Beta")
        XCTAssertEqual(name("a\u{202E}b", nil, "x.app"), "a\\u{202e}b", "safe to display")
    }

    func testReadsTheBundleAndRemembersOnlyWhatItFound() throws {
        let app = URL(fileURLWithPath: directory + "/ide.app")
        let lookups = Recorder<String>()
        let isInstalled = Recorder<Bool>()
        let names = ApplicationNames {
            lookups.append($0)
            return $0 == "com.example.ide" && !isInstalled.values.isEmpty ? app : nil
        }
        XCTAssertNil(names.name(of: "com.example.ide"))
        try FileManager.default.createDirectory(at: app.appendingPathComponent("Contents"), withIntermediateDirectories: true)
        let info = ["CFBundleIdentifier": "com.example.ide", "CFBundleName": "IDE", "CFBundlePackageType": "APPL"]
        try PropertyListSerialization.data(fromPropertyList: info, format: .xml, options: 0).write(to: app.appendingPathComponent("Contents/Info.plist"))
        isInstalled.append(true)
        for _ in 0..<3 { XCTAssertEqual(names.name(of: "com.example.ide"), "IDE") }
        XCTAssertNil(names.name(of: "com.example.other"))
        XCTAssertEqual(lookups.values, ["com.example.ide", "com.example.ide", "com.example.other"])
    }
}
