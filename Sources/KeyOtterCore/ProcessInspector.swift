import CBSM
import Darwin
import Foundation
import Security

/// A PID alone can be reused; together with the kernel start time it names one process instance.
public struct ProcessIdentity: Hashable, Sendable {
    public let pid: pid_t
    public let startSec: UInt64
    public let startUsec: UInt64
    public init(pid: pid_t, startSec: UInt64, startUsec: UInt64) {
        self.pid = pid
        self.startSec = startSec
        self.startUsec = startUsec
    }
}

public struct ProcessNode: Equatable, Sendable {
    public let identity: ProcessIdentity
    public let ppid: pid_t
    public let path: String
    public let cwd: String?
    public let argv: [String]
    public var name: String { (path as NSString).lastPathComponent }
    /// For display. Built as a plain string, so the PID never gets a locale's digit grouping.
    public var label: String { "\(DisplayText.plain(name)) (\(identity.pid))" }

    public init(identity: ProcessIdentity, ppid: pid_t, path: String, cwd: String? = nil, argv: [String] = []) {
        self.identity = identity
        self.ppid = ppid
        self.path = path
        self.cwd = cwd
        self.argv = argv
    }
}

/// The process on the other end of a socket, as reported by the kernel.
public struct Peer: @unchecked Sendable {
    public let token: audit_token_t
    public var pid: pid_t { audit_token_to_pid(token) }
    public var pidVersion: Int32 { audit_token_to_pidversion(token) }
    public var euid: uid_t { audit_token_to_euid(token) }

    public init(socket fd: Int32) throws {
        var token = audit_token_t()
        var length = socklen_t(MemoryLayout<audit_token_t>.size)
        guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &length) == 0,
              length == socklen_t(MemoryLayout<audit_token_t>.size)
        else { throw KeyOtterError.posix("读取对端进程凭据") }
        self.token = token
    }

    /// True while this exact process instance is still running. Checking it after reading facts
    /// by PID proves those facts were not taken from a process that reused the PID.
    public var isCurrent: Bool {
        var token = token
        var buffer = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
        return proc_pidpath_audittoken(&token, &buffer, UInt32(buffer.count)) > 0
    }

    public var signingIdentifier: String? {
        guard let code = CodeIdentity.code(for: token) else { return nil }
        var staticCode: SecStaticCode?
        var info: CFDictionary?
        guard SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode,
              SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &info)
                == errSecSuccess
        else { return nil }
        return (info as? [CFString: Any])?[kSecCodeInfoIdentifier] as? String
    }
}

/// Pins a running process to one exact build of a binary. Works for ad-hoc signatures, where the
/// identifier proves nothing but the code directory hash is enforced by the kernel.
public struct CodeIdentity: @unchecked Sendable {
    private let requirement: SecRequirement

    public init(binary path: String) throws {
        var code: SecStaticCode?
        var info: CFDictionary?
        guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &code) == errSecSuccess, let code,
              SecCodeCopySigningInformation(code, [], &info) == errSecSuccess,
              let hash = (info as? [CFString: Any])?[kSecCodeInfoUnique] as? Data
        else { throw KeyOtterError("读取代码签名失败：\(path)") }
        let text = "cdhash H\"" + hash.map { String(format: "%02x", $0) }.joined() + "\""
        var requirement: SecRequirement?
        guard SecRequirementCreateWithString(text as CFString, [], &requirement) == errSecSuccess, let requirement
        else { throw KeyOtterError("生成签名要求失败") }
        self.requirement = requirement
    }

    public func matches(_ peer: Peer) -> Bool {
        guard let code = Self.code(for: peer.token) else { return false }
        return SecCodeCheckValidity(code, [], requirement) == errSecSuccess
    }

    static func code(for token: audit_token_t) -> SecCode? {
        let data = withUnsafeBytes(of: token) { Data($0) }
        var code: SecCode?
        let status = SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributeAudit: data] as CFDictionary, [], &code)
        return status == errSecSuccess ? code : nil
    }
}

/// Recognizes a later instance of the program that a grant was given to, by a requirement on its code signature.
/// Always asks about the running process, never about the file at its path.
enum HostSignature {
    /// A compiled requirement that this very process satisfies and that only the same program can: Apple's own or one signed
    /// with a Developer ID by identifier and team, whatever its version, and an ad-hoc signed one by its exact build.
    /// Nil for any other signature, and for a process that is not the one in `node` any more.
    static func requirement(of node: ProcessNode) -> Data? {
        var staticCode: SecStaticCode?
        var info: CFDictionary?
        guard let code = code(of: node), SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode,
              SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
              let info = info as? [CFString: Any]
        else { return nil }
        var candidates: [String] = []
        // Both end up in the text of a requirement, so nothing in them may have a meaning there.
        if let identifier = info[kSecCodeInfoIdentifier] as? String, isPlain(identifier) {
            candidates.append("anchor apple and identifier \"\(identifier)\"")
            if let team = info[kSecCodeInfoTeamIdentifier] as? String, isPlain(team) {
                candidates.append("""
                anchor apple generic and identifier "\(identifier)" and certificate 1[field.1.2.840.113635.100.6.2.6] exists \
                and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = "\(team)"
                """)
            }
        }
        if let flags = info[kSecCodeInfoFlags] as? UInt32, SecCodeSignatureFlags(rawValue: flags).contains(.adhoc),
           let hash = info[kSecCodeInfoUnique] as? Data {
            candidates.append("cdhash H\"\(hash.map { String(format: "%02x", $0) }.joined())\"")
        }
        return candidates.lazy.compactMap { text -> Data? in
            var requirement: SecRequirement?
            var data: CFData?
            guard SecRequirementCreateWithString(text as CFString, [], &requirement) == errSecSuccess, let requirement,
                  SecRequirementCopyData(requirement, [], &data) == errSecSuccess, let data = data as Data?,
                  isSatisfied(data, by: node)
            else { return nil }
            return data
        }.first
    }

    static func isSatisfied(_ requirement: Data, by node: ProcessNode) -> Bool {
        guard let requirement = compiled(requirement), let code = code(of: node) else { return false }
        // Looked at again afterwards: the PID could have changed hands, or the process its program, in between.
        return SecCodeCheckValidity(code, [], requirement) == errSecSuccess && isCurrent(node)
    }

    /// For showing a grant whose program is not at hand: the signing identifier, or the start of the build's hash.
    static func name(of requirement: Data) -> String {
        identifier(of: requirement) ?? text(of: requirement)?.firstMatch(of: #/cdhash H"([0-9a-f]{8})/#).map { "构建 \($0.1)" } ?? "未知程序"
    }

    /// The signing identifier, which for an application is its bundle identifier. Nil for one known by its build only.
    static func identifier(of requirement: Data) -> String? {
        guard let text = text(of: requirement) else { return nil }
        let match = text.firstMatch(of: #/identifier "([^"]+)"/#) ?? text.firstMatch(of: #/identifier ([^ ]+)/#)
        return match.map { DisplayText.plain(String($0.1)) }
    }

    private static func text(of requirement: Data) -> String? {
        var text: CFString?
        guard let compiled = compiled(requirement), SecRequirementCopyString(compiled, [], &text) == errSecSuccess else { return nil }
        return text as String?
    }

    static func compiled(_ data: Data) -> SecRequirement? {
        var requirement: SecRequirement?
        return SecRequirementCreateWithData(data as CFData, [], &requirement) == errSecSuccess ? requirement : nil
    }

    private static func code(of node: ProcessNode) -> SecCode? {
        var code: SecCode?
        guard isCurrent(node),
              SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributePid: node.identity.pid] as CFDictionary, [], &code) == errSecSuccess
        else { return nil }
        return code
    }

    private static func isCurrent(_ node: ProcessNode) -> Bool {
        let current = ProcessInspector.node(node.identity.pid)
        return current?.identity == node.identity && current?.path == node.path && !node.path.isEmpty
    }

    private static func isPlain(_ text: String) -> Bool {
        !text.isEmpty && text.utf8.count <= 255 && text.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || ".-_".contains($0)) }
    }
}

public enum ProcessInspector {
    static let maximumDepth = 64

    /// The process and its ancestors, nearest first, ending at PID 1 or where the chain becomes unreadable.
    public static func chain(from pid: pid_t) -> [ProcessNode] {
        var result: [ProcessNode] = []
        var seen = Set<pid_t>()
        var next = pid
        while next > 0, result.count < maximumDepth, seen.insert(next).inserted, let node = node(next) {
            // A parent younger than its child means the PID was reused while we were walking.
            if let child = result.last?.identity,
               (node.identity.startSec, node.identity.startUsec) > (child.startSec, child.startUsec) { break }
            result.append(node)
            if next == 1 { break }
            next = node.ppid
        }
        return result
    }

    public static func node(_ pid: pid_t) -> ProcessNode? {
        guard let (identity, ppid) = identity(of: pid) else { return nil }
        var buffer = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
        let path = proc_pidpath(pid, &buffer, UInt32(buffer.count)) > 0 ? String(cString: buffer) : ""
        return ProcessNode(identity: identity, ppid: ppid, path: path, cwd: cwd(of: pid), argv: argv(of: pid))
    }

    static func identity(of pid: pid_t) -> (ProcessIdentity, ppid: pid_t)? {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        if proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size {
            let identity = ProcessIdentity(pid: pid, startSec: info.pbi_start_tvsec, startUsec: info.pbi_start_tvusec)
            return (identity, pid_t(info.pbi_ppid))
        }
        // Other users' processes (launchd, login, sudo) refuse the call above; sysctl still reports them.
        var process = kinfo_proc()
        var length = MemoryLayout<kinfo_proc>.size
        var name = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
        guard sysctl(&name, 4, &process, &length, nil, 0) == 0, length == MemoryLayout<kinfo_proc>.size else {
            return nil
        }
        let start = process.kp_proc.p_un.__p_starttime
        let identity = ProcessIdentity(pid: pid, startSec: UInt64(max(0, start.tv_sec)), startUsec: UInt64(max(0, start.tv_usec)))
        return (identity, process.kp_eproc.e_ppid)
    }

    private static func cwd(of pid: pid_t) -> String? {
        var info = proc_vnodepathinfo()
        let size = Int32(MemoryLayout<proc_vnodepathinfo>.size)
        guard proc_pidinfo(pid, PROC_PIDVNODEPATHINFO, 0, &info, size) == size else { return nil }
        let path = withUnsafeBytes(of: info.pvi_cdir.vip_path) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
        return path.isEmpty ? nil : path
    }

    private static func argv(of pid: pid_t) -> [String] {
        var name = [CTL_KERN, KERN_PROCARGS2, pid]
        var length = 0
        guard sysctl(&name, 3, nil, &length, nil, 0) == 0, length > 0 else { return [] }
        var data = Data(count: length)
        // The kernel appends the environment after argv. It is never parsed, and is wiped right away.
        defer { data.wipe() }
        guard data.withUnsafeMutableBytes({ sysctl(&name, 3, $0.baseAddress, &length, nil, 0) }) == 0 else { return [] }
        return data.withUnsafeBytes { parseArguments(UnsafeRawBufferPointer(rebasing: $0.prefix(length))) }
    }

    /// Layout: argc, executable path, NUL padding up to pointer alignment, then argc NUL-terminated strings.
    /// The padding is bounded: skipping every NUL would step over an empty argv[0] and read into the environment.
    static func parseArguments(_ bytes: UnsafeRawBufferPointer) -> [String] {
        let header = MemoryLayout<Int32>.size
        guard bytes.count > header else { return [] }
        let argc = Int(bytes.loadUnaligned(as: Int32.self))
        guard argc >= 0 else { return [] }
        var index = header
        while index < bytes.count, bytes[index] != 0 { index += 1 }
        let stride = MemoryLayout<Int>.size
        let pathLength = index - header + 1
        let aligned = header + ((pathLength + stride - 1) & ~(stride - 1))
        index += 1
        while index < min(aligned, bytes.count), bytes[index] == 0 { index += 1 }
        var result: [String] = []
        while result.count < argc, index < bytes.count {
            let end = bytes[index...].firstIndex(of: 0) ?? bytes.count
            result.append(String(decoding: bytes[index..<end], as: UTF8.self))
            index = end + 1
        }
        return result
    }
}
