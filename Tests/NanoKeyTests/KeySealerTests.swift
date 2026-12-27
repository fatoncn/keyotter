import XCTest
@testable import NanoKeyCore

final class KeySealerTests: TemporaryDirectoryTestCase {
    func testSecureEnclaveRoundTripThroughKeystoreFile() throws {
        let sops = SopsAdapter()
        let secret = try sops.generateMasterKey()
        let store = KeyStore(directory: directory)
        try store.create(secret: secret, sealer: SecureEnclaveKeySealer(requireUserPresence: false), sops: sops)

        let raw = try String(contentsOfFile: store.keystorePath, encoding: .utf8)
        XCTAssertFalse(raw.contains("AGE-SECRET-KEY"))
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(raw.utf8)) as? [String: Any])
        XCTAssertEqual(Set(object.keys), ["recipient", "seKeyRepresentation", "ephemeralPublicKey", "sealedMasterKey"])
        let mode = try FileManager.default.attributesOfItem(atPath: store.keystorePath)[.posixPermissions] as? Int
        XCTAssertEqual(mode, 0o600)

        // A new sealer and a fresh read: only the persisted representation connects the two halves.
        let sealed = try XCTUnwrap(KeyStore(directory: directory).load())
        XCTAssertTrue(sealed.recipient.hasPrefix("age1"))
        let opened = try SecureEnclaveKeySealer(requireUserPresence: false).unseal(sealed, reason: "", timeout: 5)
        XCTAssertEqual(try opened.text, try secret.text)

        XCTAssertThrowsError(try store.create(
            secret: secret, sealer: SecureEnclaveKeySealer(requireUserPresence: false), sops: sops
        ), "an existing keystore must never be replaced")
    }

    func testTamperedKeystoreDoesNotOpen() throws {
        let sealer = InMemoryKeySealer()
        let sealed = try sealer.seal(SecretBuffer(text: "master"), recipient: "age1real")
        XCTAssertEqual(try sealer.unseal(sealed, reason: "", timeout: 1).text, "master")

        var swapped = sealed
        swapped.recipient = "age1other"
        XCTAssertThrowsError(try sealer.unseal(swapped, reason: "", timeout: 1))
        var flipped = sealed
        flipped.sealedMasterKey[flipped.sealedMasterKey.count - 1] ^= 1
        XCTAssertThrowsError(try sealer.unseal(flipped, reason: "", timeout: 1))
        XCTAssertThrowsError(try InMemoryKeySealer().unseal(sealed, reason: "", timeout: 1))
    }

    func testDataDirectoryOpenToOthersIsRejected() throws {
        XCTAssertEqual(chmod(directory, 0o755), 0)
        XCTAssertThrowsError(try KeyStore(directory: directory).prepareDirectory())
    }

    func testWipedBufferCannotBeRead() throws {
        let buffer = SecretBuffer(text: "secret")
        let copy = try buffer.copy()
        buffer.wipe()
        XCTAssertThrowsError(try buffer.text)
        XCTAssertEqual(try copy.text, "secret")
    }

    func testMasterKeyParsing() throws {
        XCTAssertEqual(try SopsAdapter.masterKey(in: Data("# note\nAGE-SECRET-KEY-1ABC\n".utf8)).text, "AGE-SECRET-KEY-1ABC")
        for bad in ["", "hello", "AGE-SECRET-KEY-1A\nAGE-SECRET-KEY-1B", "AGE-SECRET-KEY-1A B"] {
            XCTAssertThrowsError(try SopsAdapter.masterKey(in: Data(bad.utf8)), bad)
        }
    }
}
