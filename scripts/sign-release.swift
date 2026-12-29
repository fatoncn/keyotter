#!/usr/bin/env swift
// Offline Ed25519 signing and verification for KeyOtter release archives.
// Pure Foundation + CryptoKit. Never invokes /usr/bin/security and reads the private key from stdin only.
import CryptoKit
import Darwin
import Foundation

private func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data("sign-release: \(message)\n".utf8))
    exit(1)
}

private func usage() -> Never {
    FileHandle.standardError.write(Data("""
    Usage:
      swift scripts/sign-release.swift sign <zip-path> <expected-public-key-base64>   (reads Base64 private key from stdin)
      swift scripts/sign-release.swift verify <zip-path> <sig-path> <public-key-base64>
    """.utf8))
    exit(2)
}

private func decodePublicKey(_ base64: String) -> Curve25519.Signing.PublicKey {
    let trimmed = base64.trimmingCharacters(in: .whitespacesAndNewlines)
    guard let raw = Data(base64Encoded: trimmed), raw.count == 32 else {
        fail("invalid public key: expected 32-byte Base64 Ed25519 public key")
    }
    guard raw.contains(where: { $0 != 0 }) else {
        fail("invalid public key: all-zero key is not allowed")
    }
    do {
        return try Curve25519.Signing.PublicKey(rawRepresentation: raw)
    } catch {
        fail("invalid public key: \(error.localizedDescription)")
    }
}

private func wipe(_ data: inout Data) {
    data.withUnsafeMutableBytes { bytes in
        if let base = bytes.baseAddress {
            _ = memset_s(base, bytes.count, 0, bytes.count)
        }
    }
    data.removeAll()
}

private func signCommand(zipPath: String, expectedPublicKeyBase64: String) {
    let expectedPublicKey = decodePublicKey(expectedPublicKeyBase64)

    var stdinData = FileHandle.standardInput.readDataToEndOfFile()
    defer { wipe(&stdinData) }
    let trimmedKey = String(decoding: stdinData, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmedKey.isEmpty, var rawPrivateKey = Data(base64Encoded: trimmedKey), rawPrivateKey.count == 32 else {
        fail("no usable private key on stdin (expected 32-byte Base64 Ed25519 private key)")
    }
    defer { wipe(&rawPrivateKey) }

    let privateKey: Curve25519.Signing.PrivateKey
    do {
        privateKey = try Curve25519.Signing.PrivateKey(rawRepresentation: rawPrivateKey)
    } catch {
        fail("failed to load private key: \(error.localizedDescription)")
    }

    guard privateKey.publicKey.rawRepresentation == expectedPublicKey.rawRepresentation else {
        fail("private key does not match the expected public key")
    }

    let zipURL = URL(fileURLWithPath: zipPath)
    let zipData: Data
    do {
        zipData = try Data(contentsOf: zipURL)
    } catch {
        fail("failed to read archive \(zipPath): \(error.localizedDescription)")
    }

    let signature: Data
    do {
        signature = try privateKey.signature(for: zipData)
    } catch {
        fail("failed to sign archive: \(error.localizedDescription)")
    }

    guard signature.count == 64, privateKey.publicKey.isValidSignature(signature, for: zipData) else {
        fail("self-verification failed after signing")
    }

    let sigURL = URL(fileURLWithPath: zipPath + ".sig")
    let sigContent = Data((signature.base64EncodedString() + "\n").utf8)
    do {
        try sigContent.write(to: sigURL, options: .atomic)
    } catch {
        fail("failed to write \(sigURL.path): \(error.localizedDescription)")
    }

    print("Signed \(zipURL.lastPathComponent) -> \(sigURL.lastPathComponent)")
}

private func verifyCommand(zipPath: String, sigPath: String, publicKeyBase64: String) {
    let publicKey = decodePublicKey(publicKeyBase64)

    let zipData: Data
    do {
        zipData = try Data(contentsOf: URL(fileURLWithPath: zipPath))
    } catch {
        fail("failed to read archive \(zipPath): \(error.localizedDescription)")
    }

    let sigText: String
    do {
        sigText = try String(contentsOf: URL(fileURLWithPath: sigPath), encoding: .utf8)
            .trimmingCharacters(in: .whitespacesAndNewlines)
    } catch {
        fail("failed to read signature \(sigPath): \(error.localizedDescription)")
    }

    guard let signature = Data(base64Encoded: sigText), signature.count == 64 else {
        fail("invalid signature format: expected 64-byte Base64 Ed25519 signature")
    }

    guard publicKey.isValidSignature(signature, for: zipData) else {
        fail("signature verification failed for \(zipPath)")
    }

    print("Verified \(URL(fileURLWithPath: zipPath).lastPathComponent)")
}

let args = Array(CommandLine.arguments.dropFirst())
guard let mode = args.first else { usage() }
switch mode {
case "sign":
    guard args.count == 3 else { usage() }
    signCommand(zipPath: args[1], expectedPublicKeyBase64: args[2])
case "verify":
    guard args.count == 4 else { usage() }
    verifyCommand(zipPath: args[1], sigPath: args[2], publicKeyBase64: args[3])
default:
    usage()
}
