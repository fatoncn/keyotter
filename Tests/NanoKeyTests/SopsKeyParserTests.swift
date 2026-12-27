import XCTest
@testable import NanoKeyCore

final class SopsKeyParserTests: XCTestCase {
    private func keys(_ text: String, _ format: VaultFormat) throws -> [String] {
        try SopsKeyParser.keys(in: Data(text.utf8), format: format)
    }

    func testListsKeysWithoutMetadata() throws {
        XCTAssertEqual(try keys(#"{"B":"ENC[x]","A":"ENC[y]","sops":{"mac":"m"}}"#, .json), ["A", "B"])
        XCTAssertEqual(try keys("#ENC[c]\nA=ENC[x]\nB=ENC[y]\nsops_mac=m\nsops_age__list_0__map_enc=e\n", .dotenv), ["A", "B"])
        let yaml = """
        # comment
        A: ENC[AES256_GCM,data:x]
        "N": ENC[AES256_GCM,data:y]
        PLAIN: text
        EMPTY: ""
        sops:
            age:
                - enc: |
                    ----
                  recipient: r
            mac: m
        """
        XCTAssertEqual(try keys(yaml, .yaml), ["A", "N", "PLAIN", "EMPTY"])
        XCTAssertEqual(try SopsKeyParser.entries(in: Data(yaml.utf8), format: .yaml).map(\.isEncrypted), [true, true, false, false])
    }

    func testToleratesHarmlessVariations() throws {
        XCTAssertEqual(try keys("\u{FEFF}A: ENC[x]\nsops:\n    mac: m\n...\n", .yaml), ["A"])
        XCTAssertEqual(try keys("\u{FEFF}A=ENC[x]\n \t \n\nsops_mac=m\n", .dotenv), ["A"])
        let quoted = "A: \"ENC[x]\"\nB: 'ENC[y]'\nC: \"plain\"\nsops:\n    mac: m\n"
        XCTAssertEqual(try SopsKeyParser.entries(in: Data(quoted.utf8), format: .yaml).map(\.isEncrypted), [true, true, false])
    }

    func testRejectsWhatItCannotList() {
        let bad: [(String, VaultFormat)] = [
            (#"{"A":"plain"}"#, .json), (#"{"A":{"B":"x"},"sops":{}}"#, .json), ("[1]", .json), ("nope", .json),
            ("A=1\n", .dotenv), ("garbage\nsops_mac=m\n", .dotenv), ("A=1\nA=2\nsops_mac=m\n", .dotenv),
            ("A: x\n", .yaml), ("A:\n    B: x\nsops:\n    mac: m\n", .yaml), ("A: {B: x}\nsops:\n    mac: m\n", .yaml),
            ("A:\n- x\nsops:\n    mac: m\n", .yaml), ("{A: x}\nsops:\n    mac: m\n", .yaml),
            ("? A\n: x\nsops:\n    mac: m\n", .yaml)
        ]
        for (text, format) in bad { XCTAssertThrowsError(try keys(text, format), text) }
    }

    func testFormatFromPath() throws {
        XCTAssertEqual(try VaultFormat(path: "/a/x.yml"), .yaml)
        XCTAssertEqual(try VaultFormat(path: "/a/.env"), .dotenv)
        XCTAssertEqual(try VaultFormat(path: "/a/prod.env"), .dotenv)
        XCTAssertThrowsError(try VaultFormat(path: "/a/.env.local"))
    }
}
