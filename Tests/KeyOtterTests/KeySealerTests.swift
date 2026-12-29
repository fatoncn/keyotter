import CryptoKit
import XCTest
@testable import KeyOtterCore

final class KeySealerTests: TemporaryDirectoryTestCase {
    func testSecureEnclaveRoundTripThroughKeystoreFile() throws {
        // Virtual machines such as hosted CI runners have none.
        try XCTSkipUnless(SecureEnclave.isAvailable, "Secure Enclave unavailable on this runner")
        let store = KeyStore(directory: directory)
        let create = { try store.createVault(
            name: "work", directory: self.directory + "/vaults", sealer: SecureEnclaveKeySealer(requireUserPresence: false), sops: SopsAdapter()
        ) }
        let secret = try create().secret
        let path = store.path(ofKey: "work")

        let raw = try String(contentsOfFile: path, encoding: .utf8)
        XCTAssertFalse(raw.contains("AGE-SECRET-KEY"))
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(raw.utf8)) as? [String: Any])
        XCTAssertEqual(Set(object.keys), ["recipient", "seKeyRepresentation", "ephemeralPublicKey", "sealedMasterKey"])
        let mode = try FileManager.default.attributesOfItem(atPath: path)[.posixPermissions] as? Int
        XCTAssertEqual(mode, 0o600)

        // A new sealer and a fresh read: only the persisted representation connects the two halves.
        let sealed = try XCTUnwrap(KeyStore(directory: directory).load("work"))
        XCTAssertTrue(sealed.recipient.hasPrefix("age1"))
        let opened = try SecureEnclaveKeySealer(requireUserPresence: false).unseal(sealed)
        XCTAssertEqual(try opened.text, try secret.text)

        try store.updateConfig { try $0.unbind("work") }
        XCTAssertThrowsError(try create(), "an existing keystore must never be replaced")
        XCTAssertEqual(try String(contentsOfFile: path, encoding: .utf8), raw)
    }

    /// Every master key in use was sealed with these 21 bytes, which carry the product's name before v1.0.0.
    func testKeyDerivationInfoIsFrozen() {
        XCTAssertEqual(Envelope.keyDerivationInfo.count, 21)
        XCTAssertEqual(
            Envelope.keyDerivationInfo.map { String(format: "%02x", $0) }.joined(), "4e616e6f4b6579206d6173746572206b6579207631"
        )
    }

    /// A round trip would not notice a change of the format that affects sealing and opening alike, so this one was
    /// sealed elsewhere, with a throwaway key.
    func testMasterKeySealedByAnEarlierVersionStillOpens() throws {
        let json = #"""
        {
          "ephemeralPublicKey" : "BEEh09wFiY5QqaAIDocZgZJcaVoW0vs6Grbnh+QmQx/PeGvHtkm5xB6zs+aL0EpvBcM2qAVeZiuuaPkybICBZHY=",
          "recipient" : "age1example",
          "seKeyRepresentation" : "AAEC",
          "sealedMasterKey" : "JrunQqWGKQmubIZkGCiUOFbzl4ArEgogJeWCRPCz91PH5Jn71bm8LEqH"
        }
        """#
        let sealed = try JSONDecoder().decode(SealedKey.self, from: Data(json.utf8))
        XCTAssertEqual(sealed.recipient, "age1example")
        XCTAssertEqual(sealed.seKeyRepresentation, Data([0, 1, 2]))
        let key = try P256.KeyAgreement.PrivateKey(rawRepresentation: XCTUnwrap(Data(base64Encoded: "N3CUOYI02xVWRcwCYQrFIk2uhtRMfXcT2+bsSLs9oP4=")))
        XCTAssertEqual(try Envelope.open(sealed) { try key.sharedSecretFromKeyAgreement(with: $0) }.text, "not a real key")

        let encoded = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(sealed)) as? [String: String])
        let original = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: String])
        XCTAssertEqual(encoded, original, "same fields, same encoding")
        XCTAssertEqual(Set(encoded.keys), ["recipient", "seKeyRepresentation", "ephemeralPublicKey", "sealedMasterKey"])
    }

    func testTamperedKeystoreDoesNotOpen() throws {
        let sealer = InMemoryKeySealer()
        let sealed = try sealer.seal(SecretBuffer(text: "master"), recipient: "age1real")
        XCTAssertEqual(try sealer.unseal(sealed).text, "master")

        var swapped = sealed
        swapped.recipient = "age1other"
        XCTAssertThrowsError(try sealer.unseal(swapped))
        var flipped = sealed
        flipped.sealedMasterKey[flipped.sealedMasterKey.count - 1] ^= 1
        XCTAssertThrowsError(try sealer.unseal(flipped))
        XCTAssertThrowsError(try InMemoryKeySealer().unseal(sealed))
    }

    func testDataDirectoryOpenToOthersIsRejected() throws {
        XCTAssertEqual(chmod(directory, 0o755), 0)
        XCTAssertThrowsError(try KeyStore(directory: directory).prepareDirectory())
    }

    func testKeystoreFileIsReadDefensively() throws {
        let store = KeyStore(directory: directory)
        let load = { try store.load("work") }
        XCTAssertNil(try load())
        XCTAssertNil(try KeyStore(directory: directory + "/missing").load("work"))
        try store.createUnboundKey("work", sealer: InMemoryKeySealer())
        XCTAssertNotNil(try load())

        let path = store.path(ofKey: "work")
        XCTAssertEqual(chmod(path, 0o644), 0)
        XCTAssertThrowsError(try load(), "readable by others")
        XCTAssertEqual(chmod(path, 0o600), 0)
        for parent in [directory, store.keysDirectory] {
            XCTAssertEqual(chmod(parent, 0o755), 0)
            XCTAssertThrowsError(try load(), "directory open to others: \(parent)")
            XCTAssertEqual(chmod(parent, 0o700), 0)
        }

        XCTAssertEqual(rename(path, directory + "/real"), 0)
        XCTAssertEqual(symlink(directory + "/real", path), 0)
        XCTAssertThrowsError(try load(), "symlink")
        XCTAssertEqual(unlink(path), 0)
        XCTAssertEqual(mkfifo(path, 0o600), 0)
        XCTAssertThrowsError(try load(), "must neither block on nor accept a FIFO")
        XCTAssertEqual(unlink(path), 0)
        XCTAssertTrue(FileManager.default.createFile(
            atPath: path, contents: Data(count: 65 << 10), attributes: [.posixPermissions: 0o600]
        ))
        XCTAssertThrowsError(try load()) { XCTAssertTrue($0.localizedDescription.contains("超过")) }
    }

    func testCancellationReachesAHandlerRegisteredLate() {
        let calls = Recorder<Int>()
        let early = UnsealCancellation()
        early.onCancel { calls.append(1) }
        early.cancel()
        let late = UnsealCancellation()
        late.cancel()
        late.onCancel { calls.append(2) }
        XCTAssertEqual(calls.values, [1, 2])
    }

    /// The input is larger than a pipe buffer, so the writer is blocked when the timeout hits.
    func testSubprocessTimeoutReleasesABlockedWriter() throws {
        let input = SecretBuffer(text: String(repeating: "x", count: 300_000))
        let start = monotonicNow()
        XCTAssertThrowsError(try Subprocess("/bin/sleep", ["5"], environment: [:], input: input).run(timeout: 0.3))
        input.wipe()
        XCTAssertLessThan(monotonicNow() - start, 3)
        XCTAssertThrowsError(try input.text)
    }

    func testDerivingTheRecipientLeavesTheKeyUsable() throws {
        let key = try SopsAdapter().generateMasterKey()
        XCTAssertEqual(try SopsAdapter().recipient(for: key), try SopsAdapter().recipient(for: key))
        XCTAssertNoThrow(try SopsAdapter.masterKey(in: Data(key.text.utf8)))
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
        XCTAssertEqual(try SopsAdapter.masterKey(in: Data("# note\nAGE-SECRET-KEY-PQ-1ABC\n".utf8)).text, "AGE-SECRET-KEY-PQ-1ABC")
        for bad in ["", "hello", "AGE-SECRET-KEY-", "AGE-SECRET-KEY-PQ-", "AGE-SECRET-KEY-PQ1A", "AGE-SECRET-KEY-2A", "AGE-SECRET-KEY-1A\nAGE-SECRET-KEY-PQ-1B", "AGE-SECRET-KEY-1A\nAGE-SECRET-KEY-1B", "AGE-SECRET-KEY-1A B"] {
            XCTAssertThrowsError(try SopsAdapter.masterKey(in: Data(bad.utf8)), bad)
        }
    }
}
