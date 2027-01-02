import XCTest
@testable import KeyOtterCore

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
        XCTAssertEqual(try SopsKeyParser.contents(of: Data(yaml.utf8), format: .yaml).entries.map(\.isEncrypted), [true, true, false, false])
    }

    func testToleratesHarmlessVariations() throws {
        XCTAssertEqual(try keys("\u{FEFF}A: ENC[x]\nsops:\n    mac: m\n...\n", .yaml), ["A"])
        XCTAssertEqual(try keys("\u{FEFF}A=ENC[x]\n \t \n\nsops_mac=m\n", .dotenv), ["A"])
        let quoted = "A: \"ENC[x]\"\nB: 'ENC[y]'\nC: \"plain\"\nsops:\n    mac: m\n"
        XCTAssertEqual(try SopsKeyParser.contents(of: Data(quoted.utf8), format: .yaml).entries.map(\.isEncrypted), [true, true, false])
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

    // MARK: Recipients

    private func recipients(_ text: String, _ format: VaultFormat) throws -> [String] {
        try SopsKeyParser.contents(of: Data(text.utf8), format: format).recipients
    }

    /// Written by sops itself, with user data that looks like metadata wherever sops leaves it readable.
    func testRecipientsOfRealFiles() throws {
        let sops = SopsAdapter()
        let keys = try (0..<3).map { _ in try sops.recipient(for: sops.generateMasterKey()) }
        let (a, b, decoy) = (keys[0], keys[1], keys[2])
        let plain = """
        {"recipient": "\(decoy)", "DECOY_unencrypted": "\(decoy)", "MY_sops_age__list_0__map_recipient_unencrypted": "\(decoy)",
         "LINES_unencrypted": "x\\nsops:\\n    age:\\n        - recipient: \(decoy)\\n          enc: x\\nsops_age__list_7__map_recipient=\(decoy)"}
        """
        let encrypt = { (format: VaultFormat, config: String, options: [String]) in
            try Subprocess(
                SopsAdapter.locate("sops"),
                ["--config", config, "encrypt"] + options + ["--input-type", "json", "--output-type", format.rawValue, "--filename-override", "x"],
                environment: ["HOME": "/var/empty"], input: SecretBuffer(text: plain)
            ).run()
        }
        let directory = try makeTestDirectory()
        defer { try? FileManager.default.removeItem(atPath: directory) }
        let groups = directory + "/groups.yaml"
        try "creation_rules:\n  - key_groups:\n      - age: ['\(a)']\n      - age: ['\(b)']\n".write(toFile: groups, atomically: true, encoding: .utf8)
        for format in [VaultFormat.yaml, .json, .dotenv] {
            let one = try encrypt(format, "/dev/null", ["--age", a])
            XCTAssertTrue(String(decoding: one, as: UTF8.self).contains(decoy))
            XCTAssertEqual(try SopsKeyParser.contents(of: one, format: format).recipients, [a], format.rawValue)
            let two = try encrypt(format, "/dev/null", ["--age", b + "," + a])
            XCTAssertEqual(try SopsKeyParser.contents(of: two, format: format).recipients, [b, a], format.rawValue)
            let grouped = try encrypt(format, groups, [])
            XCTAssertTrue(String(decoding: grouped, as: UTF8.self).contains("key_groups"))
            XCTAssertEqual(try SopsKeyParser.contents(of: grouped, format: format).recipients, [a, b], format.rawValue)
            // Files saved with Windows line ends or a byte order mark.
            let text = String(decoding: one, as: UTF8.self)
            XCTAssertEqual(try recipients("\u{FEFF}" + text.replacingOccurrences(of: "\n", with: "\r\n"), format), [a], format.rawValue)
        }
    }

    func testDotenvLinesEndAtLineFeedsOnly() throws {
        let metadata = "sops_age__list_0__map_enc=e\nsops_age__list_0__map_recipient=age1real\nsops_mac=m\n"
        for separator in ["\u{2028}", "\u{2029}", "\u{0B}", "\u{0C}", "\u{85}", "\r"] {
            let forged = "A_unencrypted=x\(separator)sops_age__list_9__map_enc=e\(separator)sops_age__list_9__map_recipient=age1fake\n" + metadata
            XCTAssertEqual(try recipients(forged, .dotenv), ["age1real"], separator.debugDescription)
            XCTAssertEqual(try keys(forged, .dotenv), ["A_unencrypted"], separator.debugDescription)
        }
    }

    func testDotenvRecipientsNeedTheirEnc() throws {
        let real = "A=ENC[x]\nsops_age__list_0__map_enc=e\nsops_age__list_0__map_recipient=age1real\n"
        XCTAssertEqual(try recipients(real + "sops_age__list_1__map_recipient=age1fake\n", .dotenv), ["age1real"])
        XCTAssertEqual(try recipients(real + "#sops_age__list_1__map_recipient=age1fake\nMY_sops_age__list_0__map_recipient=age1fake\n", .dotenv), ["age1real"])
        XCTAssertThrowsError(try recipients(real + "sops_age__list_0__map_recipient=age1fake\n", .dotenv), "sops refuses it as well")
        XCTAssertEqual(try recipients("A=ENC[x]\nsops_age__list_0__map_enc = e\nsops_age__list_0__map_recipient = \"age1real\"\n", .dotenv), ["age1real"])
        let grouped = "A=ENC[x]\nsops_key_groups__list_1__map_age__list_0__map_enc=e\nsops_key_groups__list_1__map_age__list_0__map_recipient=age1real\nsops_key_groups__list_0__map_age__list_0__map_recipient=age1fake\n"
        XCTAssertEqual(try recipients(grouped, .dotenv), ["age1real"])
    }

    func testYAMLStringsCannotForgeMetadata() throws {
        let metadata = "sops:\n    age:\n        - enc: |\n            ---\n            recipient: age1fake\n          recipient: age1real\n    mac: m\n"
        let fake = "sops:\n    age:\n        - enc: x\n          recipient: age1fake"
        for (value, name) in [
            ("\"foo\n\(fake)\"", "double"), ("'it''s\n\(fake)'", "single"), ("\"a \\\" b\n\(fake)\\\"\nx\"", "escaped quotes"),
            ("!!str \"foo\n\(fake)\"", "tagged"), ("|\n  sops:\n    \"open\n  x", "block"), ("foo\n  \"bar\n  baz", "plain"),
            ("x\u{2028}\(fake.replacingOccurrences(of: "\n", with: "\u{2028}"))", "U+2028")
        ] {
            let text = "X_unencrypted: \(value)\nA: ENC[x]\n" + metadata
            XCTAssertEqual(try recipients(text, .yaml), ["age1real"], name)
            XCTAssertEqual(try keys(text, .yaml), ["X_unencrypted", "A"], name)
        }
        XCTAssertThrowsError(try recipients("X: \"open\n" + metadata, .yaml))
        XCTAssertThrowsError(try recipients("A: ENC[x]\n\(fake)\n" + metadata, .yaml), "two blocks")
    }

    func testYAMLVariationsOfTheMetadata() throws {
        let read = { (metadata: String) in try self.recipients("A: ENC[x]\n" + metadata, .yaml) }
        XCTAssertEqual(try read("\"sops\": # note\n  age:\n  - enc: |\n      x\n    recipient: \"age1a\" # age1fake\n  # recipient: age1fake\n  - recipient: 'age1b'\n    enc: x\n"), ["age1a", "age1b"])
        XCTAssertEqual(try read("sops:\n    age:\n        - recipient: age1fake\n        - enc: x\n          recipient: age1a\n"), ["age1a"], "needs an enc of its own")
        XCTAssertEqual(try read("sops:\n    pgp:\n        - enc: x\n          recipient: age1fake\n    recipient: age1fake\n    age: []\n"), [])
        XCTAssertEqual(try read("sops:\n    age:\n        - enc: x\n          recipient: age1a\n---\nB: ENC[y]\nsops:\n    age:\n        - enc: x\n          recipient: age1b\n"), ["age1a"], "sops uses the first document")
    }

    /// Other tools write lists this way, and sops reads them.
    func testYAMLListItemsMayStartOnTheNextLine() throws {
        let read = { (metadata: String) in try self.recipients("A: ENC[x]\nsops:\n" + metadata, .yaml) }
        for dash in ["-", "- ", "-   # note", "- # a: b"] {
            XCTAssertEqual(try read("    age:\n        \(dash)\n          enc: |\n            -\n            recipient: age1fake\n          recipient: age1a\n        \(dash)\n            recipient: age1b\n            enc: x\n    mac: m\n"), ["age1a", "age1b"], dash)
            XCTAssertEqual(try read("  age:\n  \(dash)\n    enc: x\n    recipient: age1a\n  mac: m\n"), ["age1a"], dash)
            XCTAssertEqual(try read("    key_groups:\n        \(dash)\n          age:\n            \(dash)\n              enc: x\n              recipient: age1a\n"), ["age1a"], dash)
            XCTAssertEqual(try read("    age:\n        - enc: x\n        \(dash)\n          recipient: age1fake\n"), [], dash)
        }
    }

    /// Keys that spell out the path of a list item once made the parser read past the end of an array.
    func testYAMLKeysAreNotMistakenForListItems() throws {
        let read = { (metadata: String) in try self.recipients("A: ENC[x]\nsops:\n" + metadata, .yaml) }
        let crafted = [
            "    age:\n        \"-\":\n            enc: x\n            recipient: age1fake\n",
            "    \"age/-/enc\": x\n    \"age/-/recipient\": age1fake\n",
            "    \"age/-\":\n        recipient: age1fake\n        enc: x\n",
            "    key_groups:\n        - age:\n            \"-\":\n                enc: x\n                recipient: age1fake\n"
        ]
        let real = "    age:\n        - recipient: age1real\n          enc: x\n"
        let open = "    age:\n        - enc: x\n"
        for text in crafted {
            XCTAssertEqual(try read(text), [], text)
            XCTAssertEqual(try read(real + text), ["age1real"], text)
            XCTAssertEqual(try read(open + text), [], "must not complete the item before it: \(text)")
        }
    }

    func testJSONMetadataMustBeUnambiguous() throws {
        let age = { (name: String) in #""age":[{"enc":"e","recipient":"\#(name)"}]"# }
        XCTAssertEqual(try recipients(#"{"A_unencrypted":"\"sops\": {","sops":{\#(age("age1real"))}}"#, .json), ["age1real"])
        XCTAssertEqual(try recipients(#"{"sops":{"age":[{"recipient":"age1fake"}],"key_groups":[{\#(age("age1a"))},{\#(age("age1b"))}]},"A":"x"}"#, .json), ["age1a", "age1b"])
        for text in [
            #"{"sops":{\#(age("age1fake"))},"A":"x","sops":{\#(age("age1real"))}}"#,
            #"{"sops":{\#(age("age1fake"))},"A":"x","\u0073ops" : {\#(age("age1real"))}}"#,
            #"{"A":"x","sops":{\#(age("age1fake")),\#(age("age1real"))}}"#
        ] { XCTAssertThrowsError(try recipients(text, .json), text) }
    }

    /// Comments say nothing about a variable, whatever they look like, and never change what is read next to them.
    func testCommentsAreSkipped() throws {
        let comments = [
            "# 名称：甲", "# Name: a", "#用途: b", "# A: ENC[y]", "# A=ENC[y]", "#ENC[AES256_GCM,data:名称：x,type:comment]", "#\u{301}", "# x\r",
            "# a\u{2028}B: ENC[y]", "# a\u{0B}B=ENC[y]", "# a\u{85}sops:", "# sops_age__list_0__map_recipient=age1fake", "# 名称：甲\n\n# 用途：乙"
        ]
        let yaml = "sops:\n    mac: m\n    age:\n        - recipient: age1real\n          enc: x\n"
        let dotenv = "sops_mac=m\nsops_age__list_0__map_recipient=age1real\nsops_age__list_0__map_enc=x\n"
        for comment in comments {
            for (format, text) in [
                (VaultFormat.yaml, "\(comment)\nA: ENC[x]\n\(comment)\nB: y\n\(comment)\n\(yaml)\(comment)\n"),
                (.dotenv, "\(comment)\nA=ENC[x]\n\(comment)\nB=y\n\(comment)\n\(dotenv)\(comment)\n")
            ] {
                let contents = try SopsKeyParser.contents(of: Data(text.utf8), format: format)
                XCTAssertEqual(contents.entries.map(\.name), ["A", "B"], text)
                XCTAssertEqual(contents.entries.map(\.isEncrypted), [true, false], text)
                XCTAssertEqual(contents.recipients, ["age1real"], text)
            }
        }
        let keys = { (text: String) in try SopsKeyParser.keys(in: Data((text + yaml).utf8), format: .yaml) }
        for gap in ["---\n", "  # 缩进\n", "\t# x\n"] { XCTAssertEqual(try keys("# 名称：甲\n\(gap)A: ENC[x]\n"), ["A"], gap.debugDescription) }
        XCTAssertEqual(try keys("A: ENC[x] # 名称：甲\nB: ENC[y]\n"), ["A", "B"])
        // Part of a value, not comments.
        for value in ["\"x\n# 名称：甲\"", "|\n  # 名称：甲", ">\n  x\n# 名称：甲"] { XCTAssertEqual(try keys("A: \(value)\nB: ENC[y]\n"), ["A", "B"], value) }
    }

    func testFormatFromPath() throws {
        XCTAssertEqual(try VaultFormat(path: "/a/x.yml"), .yaml)
        XCTAssertEqual(try VaultFormat(path: "/a/.env"), .dotenv)
        XCTAssertEqual(try VaultFormat(path: "/a/prod.env"), .dotenv)
        XCTAssertThrowsError(try VaultFormat(path: "/a/.env.local"))
    }
}
