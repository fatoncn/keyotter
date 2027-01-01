import Darwin
import Foundation

public enum AgentRequest: Codable, Sendable {
    case status
    /// `executable` is what the client will execute once it gets the values.
    case run(files: [String], only: [String]?, executable: ResolvedExecutable, pristine: Bool, hints: RequestHints)
    case set(file: String, key: String, value: String, meta: MetaChange?, risk: RiskLevel?, hints: RequestHints)
    /// Only needed when the master key is: to lower a level, or to move a `config` variable into an existing vault.
    case risk(file: String, change: RiskChange, hints: RequestHints)
    /// Deletes one variable, or with nil the whole file and all of its settings.
    case remove(file: String, key: String?, hints: RequestHints)
    /// The CLI wrote these files itself, which leaves committing and pushing them.
    case sync(VaultChange)
    /// Commits what is left over and pushes, however long that takes. Deletions take `allowsDeletions` and an approval.
    case push(vault: String, allowsDeletions: Bool, hints: RequestHints)
    /// A write that must not push. Around the request rather than a field in it: an app that does not know a field ignores it and
    /// would push all the same, but it cannot decode this and refuses.
    indirect case noPush(AgentRequest)
    case revoke(id: String?)
    case lock
    /// Answered with a raw frame holding the key, or by closing the connection.
    case sopsKey(nonce: String)

    /// Whether it writes to a vault directory, which is what `noPush` is for.
    var isWrite: Bool {
        switch self {
        case .set, .risk, .remove, .sync: true
        default: false
        }
    }
}

/// What the caller would like the approval window to say. The user decides; nothing here is trusted.
public struct RequestHints: Codable, Equatable, Sendable {
    public static let maximumReasonLength = 120
    /// The scope to preselect.
    public let scope: GrantScope?
    /// One line, safe to display.
    public let reason: String?

    public init(scope: GrantScope? = nil, reason: String? = nil) {
        self.scope = scope
        let text = (reason ?? "").trimmingCharacters(in: .whitespacesAndNewlines).prefix(Self.maximumReasonLength)
        self.reason = text.isEmpty ? nil : DisplayText.plain(String(text))
    }

    /// Decoding goes through the same clean-up.
    public init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            scope: try values.decodeIfPresent(GrantScope.self, forKey: .scope),
            reason: try values.decodeIfPresent(String.self, forKey: .reason)
        )
    }
}

public enum AgentResponse: Codable, Sendable {
    case done
    /// Done as well, with one line that the caller should see.
    case notice(String)
    /// How many commits went to the remote.
    case pushed(Int)
    case failure(String)
    case status(AgentStatus)
    case environment([String: String])
}

public struct AgentStatus: Codable, Equatable, Sendable {
    public enum State: String, Codable, Sendable { case uninitialized, locked, unlocked }
    public struct Grant: Codable, Equatable, Sendable, Identifiable {
        public let id: String
        public let scope: GrantScope
        /// Who is covered, ready to display.
        public let label: String
        /// 0 when no such process runs right now.
        public let ownerPID: Int32
        public let keyName: String
        /// nil for a vault outside every bound directory.
        public let vaultName: String?
        public let vaultPath: String
        public let operation: VaultOperation
        public let keys: [String]
        /// Until the last key expires. Means nothing for `isUnlimited`.
        public let secondsLeft: Int
        /// Some keys expire earlier than that.
        public var hasMixedExpiries = false
        public var risk = RiskLevel.standard
        /// At least one key never expires. Optional, like the next one, so that a message without it can still be read.
        public var isUnlimited: Bool?
        /// Approved before the app was restarted; the next read brings it back after Touch ID.
        public var isDormant: Bool?
        /// The signing identifier of the program that a saved grant is bound to. `label` may show the application's name instead.
        public var programIdentifier: String?
        /// For one launch agent, bound to its files. Optional like the others.
        public var isLaunchAgent: Bool?
        /// What people call the variables in `keys`, for those with a name. Safe to display, but unsigned text from the repository:
        /// always shown next to the variable.
        public let keyNames: [String: String]

        init(
            id: String, scope: GrantScope, label: String, ownerPID: Int32, keyName: String, vaultName: String?, vaultPath: String,
            operation: VaultOperation, keys: [String], secondsLeft: Int, hasMixedExpiries: Bool = false, risk: RiskLevel = .standard,
            isUnlimited: Bool? = nil, isDormant: Bool? = nil, programIdentifier: String? = nil, isLaunchAgent: Bool? = nil,
            keyNames: [String: String] = [:]
        ) {
            (self.id, self.scope, self.label, self.ownerPID) = (id, scope, label, ownerPID)
            (self.keyName, self.vaultName, self.vaultPath) = (keyName, vaultName, vaultPath)
            (self.operation, self.keys, self.secondsLeft) = (operation, keys, secondsLeft)
            (self.hasMixedExpiries, self.risk, self.isUnlimited, self.isDormant) = (hasMixedExpiries, risk, isUnlimited, isDormant)
            (self.programIdentifier, self.isLaunchAgent) = (programIdentifier, isLaunchAgent)
            self.keyNames = keyNames.mapValues { DisplayText.plain($0.trimmingCharacters(in: .whitespacesAndNewlines)) }.filter { !$0.value.isEmpty }
        }

        /// Goes through the same clean-up. An older app does not send the names.
        public init(from decoder: Decoder) throws {
            let values = try decoder.container(keyedBy: CodingKeys.self)
            self.init(
                id: try values.decode(String.self, forKey: .id), scope: try values.decode(GrantScope.self, forKey: .scope),
                label: try values.decode(String.self, forKey: .label), ownerPID: try values.decode(Int32.self, forKey: .ownerPID),
                keyName: try values.decode(String.self, forKey: .keyName), vaultName: try values.decodeIfPresent(String.self, forKey: .vaultName),
                vaultPath: try values.decode(String.self, forKey: .vaultPath), operation: try values.decode(VaultOperation.self, forKey: .operation),
                keys: try values.decode([String].self, forKey: .keys), secondsLeft: try values.decode(Int.self, forKey: .secondsLeft),
                hasMixedExpiries: try values.decode(Bool.self, forKey: .hasMixedExpiries), risk: try values.decode(RiskLevel.self, forKey: .risk),
                isUnlimited: try values.decodeIfPresent(Bool.self, forKey: .isUnlimited), isDormant: try values.decodeIfPresent(Bool.self, forKey: .isDormant),
                programIdentifier: try values.decodeIfPresent(String.self, forKey: .programIdentifier),
                isLaunchAgent: try values.decodeIfPresent(Bool.self, forKey: .isLaunchAgent),
                keyNames: try values.decodeIfPresent([String: String].self, forKey: .keyNames) ?? [:]
            )
        }
    }
    public struct Key: Codable, Equatable, Sendable {
        public let name: String
        public let recipient: String
        /// Held in memory for the active grants.
        public let isUnlocked: Bool
    }
    public let state: State
    /// Every master key, by name.
    public let keys: [Key]
    public let grants: [Grant]
    /// Every vault directory, in the order of `KeyOtterConfig.allVaults`.
    public var syncs: [VaultSyncStatus] = []
    /// Only in the answer to a request: whether every grant was just compared with the preferences and `grants.json` holds
    /// the result. Anything but true means that it may still hold more than that.
    public var areGrantsSaved: Bool?
}

/// Length-prefixed frames (4-byte big-endian length, then the body).
enum Frame {
    static let maximumSize = 1 << 20

    static func send(_ body: UnsafeRawBufferPointer, to fd: Int32) throws {
        guard body.count <= maximumSize else { throw KeyOtterError("消息超过 1 MiB 上限") }
        try withUnsafeBytes(of: UInt32(body.count).bigEndian) { try write($0, to: fd) }
        try write(body, to: fd)
    }

    static func send<T: Encodable>(_ value: T, to fd: Int32) throws {
        var data = try JSONEncoder().encode(value)
        defer { data.wipe() }
        try data.withUnsafeBytes { try send($0, to: fd) }
    }

    static func receive(from fd: Int32) throws -> Data {
        let header = try read(4, from: fd)
        let length = header.reduce(0) { $0 << 8 | Int($1) }
        guard length <= maximumSize else { throw KeyOtterError("消息超过 1 MiB 上限") }
        return try read(length, from: fd)
    }

    static func receive<T: Decodable>(_ type: T.Type, from fd: Int32) throws -> T {
        var data = try receive(from: fd)
        defer { data.wipe() }
        return try JSONDecoder().decode(type, from: data)
    }

    private static func write(_ bytes: UnsafeRawBufferPointer, to fd: Int32) throws {
        var offset = 0
        while offset < bytes.count {
            let count = Darwin.write(fd, bytes.baseAddress! + offset, bytes.count - offset)
            if count < 0, errno == EINTR { continue }
            guard count > 0 else { throw KeyOtterError("连接中断") }
            offset += count
        }
    }

    private static func read(_ count: Int, from fd: Int32) throws -> Data {
        var data = Data(count: count)
        var offset = 0
        while offset < count {
            let received = data.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress! + offset, count - offset) }
            if received < 0, errno == EINTR { continue }
            guard received > 0 else {
                data.wipe()
                throw KeyOtterError("连接中断")
            }
            offset += received
        }
        return data
    }
}

enum UnixSocket {
    static func make() throws -> Int32 {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw KeyOtterError.posix("创建 socket") }
        configure(fd)
        return fd
    }

    static func configure(_ fd: Int32) {
        var on: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
        _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
    }

    static func setTimeout(_ seconds: Int, on fd: Int32) {
        var value = timeval(tv_sec: seconds, tv_usec: 0)
        for option in [SO_RCVTIMEO, SO_SNDTIMEO] {
            setsockopt(fd, SOL_SOCKET, option, &value, socklen_t(MemoryLayout<timeval>.size))
        }
    }

    static func connect(_ path: String) throws -> Int32 {
        let (fd, error) = try attempt(path)
        guard let fd else { throw KeyOtterError("连接 KeyOtter 失败：\(String(cString: strerror(error)))") }
        return fd
    }

    /// Whether something listens there. Throws unless the answer is certain. Never waits, so it may be asked with a lock held.
    static func isListening(_ path: String) throws -> Bool {
        let (fd, error) = try attempt(path, waits: false)
        if let fd {
            close(fd)
            return true
        }
        guard error == ENOENT || error == ECONNREFUSED else {
            throw KeyOtterError("无法确认 KeyOtter.app 是否在运行（\(String(cString: strerror(error)))），没有改动已保存的授权")
        }
        return false
    }

    private static func attempt(_ path: String, waits: Bool = true) throws -> (fd: Int32?, error: Int32) {
        let fd = try make()
        if !waits { _ = fcntl(fd, F_SETFL, O_NONBLOCK) }
        let error = try withAddress(path) { Darwin.connect(fd, $0, $1) == 0 ? 0 : errno }
        if error == 0 { return (fd, 0) }
        close(fd)
        return (nil, error)
    }

    static func listen(_ path: String) throws -> Int32 {
        try removeStale(path)
        let fd = try make()
        // The 0700 directory already keeps other users out between bind and chmod.
        guard try withAddress(path, { Darwin.bind(fd, $0, $1) }) == 0, chmod(path, 0o600) == 0, Darwin.listen(fd, 32) == 0
        else {
            defer { close(fd) }
            throw KeyOtterError.posix("监听 socket")
        }
        return fd
    }

    /// Only removes a socket that nobody answers on.
    private static func removeStale(_ path: String) throws {
        var info = stat()
        guard lstat(path, &info) == 0 else {
            guard errno == ENOENT else { throw KeyOtterError.posix("检查遗留 socket") }
            return
        }
        guard info.st_mode & S_IFMT == S_IFSOCK else { throw KeyOtterError("socket 路径被其他文件占用：\(path)") }
        let (fd, error) = try attempt(path)
        if let fd {
            close(fd)
            throw KeyOtterError("KeyOtter 已在运行")
        }
        // ENOENT: another process that is starting as well has just removed it.
        guard error == ECONNREFUSED || error == ENOENT else {
            throw KeyOtterError("检查遗留 socket 失败：\(String(cString: strerror(error)))")
        }
        guard unlink(path) == 0 || errno == ENOENT else { throw KeyOtterError.posix("清理遗留 socket") }
    }

    private static func withAddress(
        _ path: String, _ body: (UnsafePointer<sockaddr>, socklen_t) -> Int32
    ) throws -> Int32 {
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8)
        guard bytes.count < MemoryLayout.size(ofValue: address.sun_path) else { throw KeyOtterError("socket 路径过长") }
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: bytes) }
        let size = socklen_t(MemoryLayout<sockaddr_un>.size)
        return withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { body($0, size) }
        }
    }
}

/// Accepts connections and runs each on its own thread, so that one waiting for approval does not hold up the others.
final class SocketServer: @unchecked Sendable {
    private static let maximumConnections = 64
    private let fd: Int32
    private let path: String
    private let lock = NSLock()
    private var connections = 0
    private var stopped = false

    /// Listens, but leaves everyone who connects waiting until `start`.
    init(path: String) throws {
        self.path = path
        fd = try UnixSocket.listen(path)
    }

    convenience init(path: String, handler: @escaping @Sendable (Int32) -> Void) throws {
        try self.init(path: path)
        start(handler)
    }

    func start(_ handler: @escaping @Sendable (Int32) -> Void) {
        Thread.detachNewThread { [self] in accept(handler) }
    }

    func stop() {
        lock.lock()
        defer { lock.unlock() }
        guard !stopped else { return }
        stopped = true
        unlink(path)
    }

    private func accept(_ handler: @escaping @Sendable (Int32) -> Void) {
        defer { close(fd) }
        while !lock.withLock({ stopped }) {
            var poller = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            guard poll(&poller, 1, 200) > 0 else { continue }
            let client = Darwin.accept(fd, nil, nil)
            guard client >= 0 else { continue }
            guard lock.withLock({ connections < Self.maximumConnections }) else {
                close(client)
                continue
            }
            lock.withLock { connections += 1 }
            UnixSocket.configure(client)
            UnixSocket.setTimeout(5, on: client)
            Thread.detachNewThread { [self] in
                handler(client)
                close(client)
                lock.withLock { connections -= 1 }
            }
        }
    }
}

public struct AgentClient {
    public static let notRunning = KeyOtterError("KeyOtter.app 没有运行，请先启动它（open -a KeyOtter）再重试")
    private let socketPath: String
    private let trust: (Peer) -> Bool

    /// - Parameter trust: checks the process that owns the socket before anything is sent to it.
    public init(socketPath: String, trust: @escaping (Peer) -> Bool) {
        self.socketPath = socketPath
        self.trust = trust
    }

    public func send(_ request: AgentRequest) throws -> AgentResponse {
        try exchange(request) { try Frame.receive(AgentResponse.self, from: $0) }
    }

    public func fetchSopsKey(nonce: String) throws -> SecretBuffer {
        var data = try exchange(.sopsKey(nonce: nonce)) { try Frame.receive(from: $0) }
        return SecretBuffer(consuming: &data)
    }

    private func exchange<T>(_ request: AgentRequest, _ receive: (Int32) throws -> T) throws -> T {
        guard let fd = try? UnixSocket.connect(socketPath) else {
            throw Self.notRunning
        }
        defer { close(fd) }
        // An hour in the approval queue, a minute for Touch ID and another to finish, so that the agent's own error arrives first.
        UnixSocket.setTimeout(3720, on: fd)
        let server = try Peer(socket: fd)
        guard server.euid == geteuid(), trust(server) else { throw KeyOtterError("socket 另一端不是配套的 KeyOtter.app，已中止") }
        try Frame.send(request, to: fd)
        return try receive(fd)
    }
}
