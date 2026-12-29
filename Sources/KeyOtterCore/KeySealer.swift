import CryptoKit
import CryptoTokenKit
import Foundation
import LocalAuthentication
import Security

/// The on-disk form of a master key (`keys/<name>.json`). Nothing in it is usable without the
/// Secure Enclave of the machine that created it.
public struct SealedKey: Codable, Equatable, Sendable {
    public var recipient: String
    public var seKeyRepresentation: Data
    public var ephemeralPublicKey: Data
    public var sealedMasterKey: Data
}

/// Lets another thread withdraw a pending authentication prompt.
public final class UnsealCancellation: @unchecked Sendable {
    private let lock = NSLock()
    private var isCancelled = false
    private var handler: (@Sendable () -> Void)?

    public init() {}

    /// Runs `handler` on cancellation, or right away if that has already happened.
    public func onCancel(_ handler: @escaping @Sendable () -> Void) {
        let runNow = lock.withLock {
            self.handler = handler
            return isCancelled
        }
        if runNow { handler() }
    }

    public func cancel() {
        let handler = lock.withLock {
            isCancelled = true
            return self.handler
        }
        handler?()
    }
}

/// Whether the user, or a withdrawn prompt, ended an authentication. The Secure Enclave wraps the reason in
/// errors of its own, so the underlying ones count too.
public func isAuthenticationCancelled(_ error: Error) -> Bool {
    let error = error as NSError
    switch error.domain {
    case LAError.errorDomain:
        let codes: [LAError.Code] = [.userCancel, .appCancel, .systemCancel]
        if codes.contains(where: { $0.rawValue == error.code }) { return true }
    case TKError.errorDomain where error.code == TKError.Code.canceledByUser.rawValue: return true
    case NSOSStatusErrorDomain where error.code == Int(errSecUserCanceled): return true
    default: break
    }
    // `underlyingErrors` covers both NSUnderlyingErrorKey and NSMultipleUnderlyingErrorsKey.
    return error.underlyingErrors.contains(where: isAuthenticationCancelled)
}

public protocol KeySealer: Sendable {
    func seal(_ secret: SecretBuffer, recipient: String) throws -> SealedKey
    /// Blocks until the user authenticates or fails, `timeout` elapses, or `cancellation` fires.
    func unseal(
        _ sealed: SealedKey, reason: String, timeout: TimeInterval, cancellation: UnsealCancellation
    ) throws -> SecretBuffer
}

/// ECDH(P-256) + HKDF-SHA256 + AES-GCM, shared by the hardware sealer and the test double.
/// The recipient is authenticated, so a keystore whose public key was swapped will not open.
enum Envelope {
    /// Frozen forever, including the product's name before v1.0.0. These 21 bytes are an input of the key derivation, not
    /// a label: with any others, no master key that was ever sealed on any Mac opens again. Never rename them.
    static let keyDerivationInfo = Data("NanoKey master key v1".utf8)

    static func seal(
        _ secret: SecretBuffer, recipient: String, to publicKey: P256.KeyAgreement.PublicKey, keyRepresentation: Data
    ) throws -> SealedKey {
        let ephemeral = P256.KeyAgreement.PrivateKey()
        let ephemeralPublic = ephemeral.publicKey.x963Representation
        let key = derive(try ephemeral.sharedSecretFromKeyAgreement(with: publicKey), salt: ephemeralPublic)
        let box = try secret.withBytes { try AES.GCM.seal($0, using: key, authenticating: Data(recipient.utf8)) }
        guard let combined = box.combined else { throw KeyOtterError("封存主密钥失败") }
        return SealedKey(
            recipient: recipient, seKeyRepresentation: keyRepresentation,
            ephemeralPublicKey: ephemeralPublic, sealedMasterKey: combined
        )
    }

    static func open(
        _ sealed: SealedKey, agreement: (P256.KeyAgreement.PublicKey) throws -> SharedSecret
    ) throws -> SecretBuffer {
        let ephemeral = try P256.KeyAgreement.PublicKey(x963Representation: sealed.ephemeralPublicKey)
        let key = derive(try agreement(ephemeral), salt: sealed.ephemeralPublicKey)
        let box = try AES.GCM.SealedBox(combined: sealed.sealedMasterKey)
        var plain = try AES.GCM.open(box, using: key, authenticating: Data(sealed.recipient.utf8))
        return SecretBuffer(consuming: &plain)
    }

    private static func derive(_ shared: SharedSecret, salt: Data) -> SymmetricKey {
        shared.hkdfDerivedSymmetricKey(
            using: SHA256.self, salt: salt, sharedInfo: keyDerivationInfo, outputByteCount: 32
        )
    }
}

public struct SecureEnclaveKeySealer: KeySealer {
    private let requireUserPresence: Bool

    /// Production always uses `true`; `false` exists so tests can exercise the real hardware unattended.
    public init(requireUserPresence: Bool) { self.requireUserPresence = requireUserPresence }

    public func seal(_ secret: SecretBuffer, recipient: String) throws -> SealedKey {
        guard SecureEnclave.isAvailable else { throw KeyOtterError("本机没有可用的安全隔区") }
        var flags: SecAccessControlCreateFlags = [.privateKeyUsage]
        if requireUserPresence { flags.insert(.userPresence) }
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, flags, &error
        ) else { throw error?.takeRetainedValue() ?? KeyOtterError("创建访问控制失败") as Error }
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access)
        return try Envelope.seal(
            secret, recipient: recipient, to: key.publicKey, keyRepresentation: key.dataRepresentation
        )
    }

    public func unseal(
        _ sealed: SealedKey, reason: String, timeout: TimeInterval, cancellation: UnsealCancellation
    ) throws -> SecretBuffer {
        // A fresh context per call: one Touch ID never covers a second approval.
        let context = LAContext()
        context.localizedReason = reason
        cancellation.onCancel { context.invalidate() }
        let expiry = DispatchWorkItem { context.invalidate() }
        DispatchQueue.global().asyncAfter(deadline: .now() + max(0, timeout), execute: expiry)
        defer {
            expiry.cancel()
            context.invalidate()
        }
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(
            dataRepresentation: sealed.seKeyRepresentation, authenticationContext: context
        )
        return try Envelope.open(sealed) { try key.sharedSecretFromKeyAgreement(with: $0) }
    }
}
