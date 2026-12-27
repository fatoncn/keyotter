import CryptoKit
import Darwin
import XCTest
@testable import NanoKeyCore

/// Same envelope as production, with a software key that lives only in this process.
final class InMemoryKeySealer: KeySealer, @unchecked Sendable {
    private let key = P256.KeyAgreement.PrivateKey()
    private let lock = NSLock()
    private var count = 0
    var unsealCount: Int { lock.withLock { count } }

    func seal(_ secret: SecretBuffer, recipient: String) throws -> SealedKey {
        try Envelope.seal(secret, recipient: recipient, to: key.publicKey, keyRepresentation: Data())
    }

    func unseal(_ sealed: SealedKey, reason: String, timeout: TimeInterval) throws -> SecretBuffer {
        lock.withLock { count += 1 }
        return try Envelope.open(sealed) { try key.sharedSecretFromKeyAgreement(with: $0) }
    }
}

extension SecretBuffer {
    convenience init(text: String) {
        var data = Data(text.utf8)
        self.init(consuming: &data)
    }
    var text: String { get throws { try withBytes { String(decoding: $0, as: UTF8.self) } } }
}

final class Recorder<Value>: @unchecked Sendable {
    private let lock = NSLock()
    private var stored: [Value] = []
    func append(_ value: Value) { lock.withLock { stored.append(value) } }
    var values: [Value] { lock.withLock { stored } }
}

struct Output {
    let status: Int32
    let stdout: String
    let stderr: String
}

class TemporaryDirectoryTestCase: XCTestCase {
    /// Short, because socket paths are limited to 103 bytes.
    private(set) var directory = ""

    override func setUpWithError() throws {
        var template = Array("/private/tmp/nk-XXXXXX".utf8CString)
        directory = String(cString: try XCTUnwrap(mkdtemp(&template)))
    }

    override func tearDownWithError() throws { try FileManager.default.removeItem(atPath: directory) }

    static var cliPath: String {
        Bundle(for: TemporaryDirectoryTestCase.self).bundleURL.deletingLastPathComponent().appendingPathComponent("nanokey").path
    }

    func start(
        _ path: String, _ arguments: [String], input: String = "", environment extra: [String: String] = [:]
    ) throws -> () -> Output {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: path)
        process.arguments = arguments
        process.environment = ProcessInfo.processInfo.environment
            .merging(["NANOKEY_DATA_DIR": directory]) { $1 }.merging(extra) { $1 }
        let (stdin, stdout, stderr) = (Pipe(), Pipe(), Pipe())
        process.standardInput = stdin
        process.standardOutput = stdout
        process.standardError = stderr
        try process.run()
        _ = fcntl(stdin.fileHandleForWriting.fileDescriptor, F_SETNOSIGPIPE, 1)
        try? stdin.fileHandleForWriting.write(contentsOf: Data(input.utf8))
        try stdin.fileHandleForWriting.close()
        return {
            let out = stdout.fileHandleForReading.readDataToEndOfFile()
            let err = stderr.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            return Output(
                status: process.terminationStatus, stdout: String(decoding: out, as: UTF8.self),
                stderr: String(decoding: err, as: UTF8.self)
            )
        }
    }

    func cli(_ arguments: String..., input: String = "", environment: [String: String] = [:]) throws -> Output {
        try start(Self.cliPath, arguments, input: input, environment: environment)()
    }
}
