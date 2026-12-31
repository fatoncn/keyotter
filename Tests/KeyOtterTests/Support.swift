import CryptoKit
import Darwin
import XCTest
@testable import KeyOtterCore

/// Same envelope as production, with a software key that lives only in this process.
final class InMemoryKeySealer: KeySealer, @unchecked Sendable {
    private let key = P256.KeyAgreement.PrivateKey()
    private let lock = NSLock()
    private var count = 0
    var unsealCount: Int { lock.withLock { count } }

    func seal(_ secret: SecretBuffer, recipient: String) throws -> SealedKey {
        try Envelope.seal(secret, recipient: recipient, to: key.publicKey, keyRepresentation: Data())
    }

    func unseal(
        _ sealed: SealedKey, reason: String, timeout: TimeInterval, cancellation: UnsealCancellation
    ) throws -> SecretBuffer {
        lock.withLock { count += 1 }
        return try Envelope.open(sealed) { try key.sharedSecretFromKeyAgreement(with: $0) }
    }
}

extension KeySealer {
    func unseal(_ sealed: SealedKey) throws -> SecretBuffer {
        try unseal(sealed, reason: "", timeout: 5, cancellation: UnsealCancellation())
    }
}

/// Behaves like an unanswered Touch ID prompt: only cancellation ends it.
struct StuckSealer: KeySealer {
    let inner = InMemoryKeySealer()
    let waiting = DispatchSemaphore(value: 0)

    func seal(_ secret: SecretBuffer, recipient: String) throws -> SealedKey { try inner.seal(secret, recipient: recipient) }

    func unseal(
        _ sealed: SealedKey, reason: String, timeout: TimeInterval, cancellation: UnsealCancellation
    ) throws -> SecretBuffer {
        let cancelled = DispatchSemaphore(value: 0)
        cancellation.onCancel { cancelled.signal() }
        waiting.signal()
        throw KeyOtterError(cancelled.wait(timeout: .now() + timeout) == .success ? "cancelled" : "never cancelled")
    }
}

extension ApprovalDecision {
    static let once = allow(.once, .standard)
    static let session = allow(.session, .standard)
    static func allow(_ scope: GrantScope) -> ApprovalDecision { allow(scope, .standard) }

    /// What a user decides who changes the scope and leaves the preselected duration as it is.
    func keepingDuration(of request: ApprovalRequest) -> ApprovalDecision {
        guard case .allow(let scope, _) = self else { return self }
        return .allow(scope, request.grantDuration)
    }
}

extension VaultBinding {
    /// Bound to the master key of the same name.
    init(_ name: String, _ path: String) { self.init(name: name, path: path, key: name) }
}

extension KeyStore {
    /// Binds a directory without a look at it, e.g. one whose master key is not on this Mac.
    func bind(_ name: String, _ path: String) throws { try updateConfig { try $0.bind(VaultBinding(name, path)) } }

    /// A master key without a vault directory, which is what unbinding leaves behind.
    @discardableResult
    func createUnboundKey(_ name: String = "default", secret: SecretBuffer? = nil, sealer: KeySealer) throws -> SealedKey {
        let path = directory + "/unbound"
        try FileManager.default.createDirectory(atPath: path, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        defer { rmdir(path) }
        let sops = SopsAdapter()
        let sealed = try attachVault(secret: secret ?? sops.generateMasterKey(), name: name, directory: path, sealer: sealer, sops: sops)
        try updateConfig { try $0.unbind(name) }
        return sealed
    }
}

extension VaultKeyEntry {
    /// In a vault directory whose name does not matter.
    init(
        vaultRelativePath: String, fullPath: String, keyName: String, tier: EnvironmentTier, risk: RiskLevel = .standard,
        displayName: String? = nil, description: String? = nil
    ) {
        self.init(
            vaultRelativePath: vaultRelativePath, fullPath: fullPath, keyName: keyName, tier: tier, risk: risk, vaultName: "default",
            displayName: displayName, description: description
        )
    }
}

extension SessionPolicyStore {
    /// Coverage of `standard` keys in a vault whose contents do not matter.
    func allows(
        _ caller: CallerContext, keyName: String, vaultPath: String, operation: VaultOperation, keys: Set<String>
    ) -> Bool {
        let levels = Dictionary(uniqueKeysWithValues: keys.map { ($0, RiskLevel.standard) })
        return coverage(of: levels, for: caller, keyName: keyName, vaultPath: vaultPath, operation: operation) != nil
    }
}

/// A process whose start time follows its PID, so equal PIDs mean the same instance.
func processNode(
    _ pid: pid_t, _ ppid: pid_t, _ path: String, _ argv: [String] = [], cwd: String? = nil, start: UInt64? = nil
) -> ProcessNode {
    ProcessNode(
        identity: .init(pid: pid, startSec: start ?? UInt64(pid), startUsec: 0), ppid: ppid, path: path, cwd: cwd, argv: argv
    )
}

/// Starts a program with full control over argv, including argv[0].
func spawn(_ path: String, _ arguments: [String], environment: [String] = []) throws -> pid_t {
    var argv = arguments.map { strdup($0) } + [nil]
    var envp = environment.map { strdup($0) } + [nil]
    defer { (argv + envp).forEach { free($0) } }
    var pid: pid_t = 0
    let status = posix_spawn(&pid, path, nil, nil, &argv, &envp)
    guard status == 0 else { throw KeyOtterError("posix_spawn: \(status)") }
    return pid
}

extension SecretBuffer {
    var text: String { get throws { try withBytes { String(decoding: $0, as: UTF8.self) } } }
}

extension SopsAdapter {
    /// `age-keygen` creates these by default since 1.4, and on request before.
    func generatePostQuantumKey() throws -> SecretBuffer {
        try Self.masterKey(in: Subprocess(Self.locate("age-keygen"), ["-pq"], environment: [:]).run())
    }
}

final class Recorder<Value>: @unchecked Sendable {
    private let lock = NSLock()
    private var stored: [Value] = []
    func append(_ value: Value) { lock.withLock { stored.append(value) } }
    var values: [Value] { lock.withLock { stored } }
}

/// Time that passes only when a test says so.
final class TestClock: @unchecked Sendable {
    private let lock = NSLock()
    private var time: TimeInterval = 0
    var now: TimeInterval { lock.withLock { time } }
    func advance(_ seconds: TimeInterval) { lock.withLock { time += seconds } }
}

struct Output {
    let status: Int32
    let stdout: String
    let stderr: String
}

/// A new directory with a short path, which is copied while the buffer that `mkdtemp` wrote it to is still alive.
func makeTestDirectory() throws -> String {
    var template = Array("/private/tmp/ko-XXXXXX".utf8CString)
    return try template.withUnsafeMutableBufferPointer { buffer in
        guard let start = buffer.baseAddress, mkdtemp(start) != nil else {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        return String(cString: start)
    }
}

class TemporaryDirectoryTestCase: XCTestCase {
    /// Short, because socket paths are limited to 103 bytes.
    private(set) var directory = ""

    override func setUpWithError() throws {
        directory = try makeTestDirectory()
    }

    override func tearDownWithError() throws { try FileManager.default.removeItem(atPath: directory) }

    /// Presents the test process as a terminal, so anchors do not depend on what launched the tests.
    static let chainBelowTests: @Sendable (pid_t) -> [ProcessNode] = { pid in
        let chain = ProcessInspector.chain(from: pid)
        guard let end = chain.firstIndex(where: { $0.identity.pid == getpid() }) else { return chain }
        return chain[..<end] + [
            ProcessNode(identity: chain[end].identity, ppid: 1, path: "/Applications/Host.app/Contents/MacOS/Host")
        ]
    }

    /// The command-line tool as a file to copy or inspect. Never run it from here: use `cliPath`.
    static var cliBinary: String {
        Bundle(for: TemporaryDirectoryTestCase.self).bundleURL.deletingLastPathComponent().appendingPathComponent("keyotter").path
    }

    /// The command-line tool to run. A release build ignores `KEYOTTER_DATA_DIR` and would change the user's own settings and
    /// keys, so there it cannot be started, however a test goes about it.
    static var cliPath: String {
        #if DEBUG
        return cliBinary
        #else
        return "/dev/null/keyotter-release-cli-blocked-in-tests"
        #endif
    }

    private func skipUnlessDataDirectoryIsHonored() throws {
        #if !DEBUG
        throw XCTSkip("Release 版 keyotter 忽略 KEYOTTER_DATA_DIR，CLI 子进程测试仅在 Debug 配置下运行")
        #endif
    }

    func start(
        _ path: String, _ arguments: [String], input: String = "", environment extra: [String: String] = [:],
        directory workingDirectory: String? = nil
    ) throws -> () -> Output {
        try skipUnlessDataDirectoryIsHonored()
        let process = Process()
        process.executableURL = URL(fileURLWithPath: path)
        process.arguments = arguments
        if let workingDirectory { process.currentDirectoryURL = URL(fileURLWithPath: workingDirectory) }
        process.environment = ProcessInfo.processInfo.environment
            .merging(["KEYOTTER_DATA_DIR": directory]) { $1 }.merging(extra) { $1 }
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

    func cli(
        _ arguments: String..., input: String = "", environment: [String: String] = [:], in workingDirectory: String? = nil
    ) throws -> Output {
        try start(Self.cliPath, arguments, input: input, environment: environment, directory: workingDirectory)()
    }
}
