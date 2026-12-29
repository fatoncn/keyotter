import Darwin
import Foundation
import os

public enum AuditSource: String, Codable, Sendable {
    /// The app on behalf of a caller the kernel reported, the CLI about itself, or the person at the app.
    case agent, cli, app
}

public enum AuditAction: String, Codable, Sendable {
    case read, write, risk, remove = "rm", sync, quickFill = "quick_fill", lock, revoke
    /// Saved grants that were not what the user had approved.
    case integrity = "grant_integrity"

    var title: String {
        switch self {
        case .read: "读取"
        case .write: "写入"
        case .risk: "改等级"
        case .remove: "删除"
        case .sync: "同步推送"
        case .quickFill: "快速填密"
        case .lock: "锁定"
        case .revoke: "撤销授权"
        case .integrity: "授权校验"
        }
    }
}

public enum AuditResult: String, Codable, Sendable {
    /// `allowed` went ahead without asking; `granted` was confirmed with Touch ID for this very request.
    case allowed, granted, denied, timeout, cancelled, locked, error
    /// How a quick fill ended.
    case pasted, copied, aborted

    var title: String {
        switch self {
        case .allowed: "放行"
        case .granted: "确认后放行"
        case .denied: "被拒绝"
        case .timeout: "超时"
        case .cancelled: "已取消"
        case .locked: "因锁定中止"
        case .error: "出错"
        case .pasted: "已填入"
        case .copied: "已复制"
        case .aborted: "未填入"
        }
    }
}

public enum AuditAuth: String, Codable, Sendable {
    case configFree = "config_free", grant, restored = "grant_restored", touchID = "touch_id", none
}

/// One line of the call log. Names only: there is deliberately no field for a value, an argument or a reason.
public struct AuditEvent: Codable, Equatable, Sendable {
    public var ts = ""
    public var source: AuditSource
    public var action: AuditAction
    public var result = AuditResult.allowed
    public var vault: String?
    public var keys: [String] = []
    /// The highest level involved, or the new one when it is changed.
    public var risk: RiskLevel?
    public var scope: GrantScope?
    public var duration: String?
    public var auth = AuditAuth.none
    public var host: String?
    public var anchor: String?
    public var cwd: String?
    /// `name(pid)`, nearest first. Arguments may hold a secret, e.g. in `zsh -c "printf … | keyotter set"`.
    public var chain: [String]
    /// The file name of the command that was run, the app that was filled in, or `screen_lock` for an automatic lock.
    public var target: String?
    public var error: String?

    public init(source: AuditSource, action: AuditAction, chain: [ProcessNode]) {
        self.source = source
        self.action = action
        self.chain = chain.map { "\($0.name)(\($0.identity.pid))" }
        let caller = CallerContext(chain: chain)
        (host, anchor, cwd) = (caller.host.map(SessionAnchor.hostName), caller.anchor.map(SessionAnchor.displayName), caller.cwd)
    }

    /// Safe to show, and short enough that one line never fills the log. `JSONEncoder` alone would let through
    /// characters that a terminal obeys.
    func cleaned() -> AuditEvent {
        let shorten = { (text: String, limit: Int) in
            let text = DisplayText.plain(String(text.prefix(limit + 1)))
            return text.count > limit ? text.prefix(limit) + "…" : text
        }
        let clean = { shorten($0, 1024) }
        let list = { (texts: [String]) in
            // One entry more is the marker of a list that was cut before.
            let shown = texts.prefix(texts.count > 201 ? 200 : 201).map { shorten($0, 256) }
            return shown.count < texts.count ? shown + ["…+\(texts.count - shown.count)"] : shown
        }
        var event = self
        for field in [\AuditEvent.vault, \.duration, \.host, \.anchor, \.cwd, \.target, \.error] { event[keyPath: field] = self[keyPath: field].map(clean) }
        (event.ts, event.keys, event.chain) = (clean(ts), list(keys), list(chain))
        return event
    }

    /// One line for people.
    public var summary: String {
        let event = cleaned()
        let time = (try? Date(event.ts, strategy: .iso8601)).map {
            $0.formatted(.verbatim("\(year: .defaultDigits)-\(month: .twoDigits)-\(day: .twoDigits) \(hour: .twoDigits(clock: .twentyFourHour, hourCycle: .zeroBased)):\(minute: .twoDigits):\(second: .twoDigits)", timeZone: .current, calendar: .init(identifier: .gregorian)))
        } ?? event.ts
        var how = event.result.title
        if event.auth == .configFree { how += "（配置，免授权）" } else if event.auth == .grant { how += "（已有授权）" } else if event.auth == .restored { how += "（恢复已有授权）" }
        var parts = [time, event.action.title + (event.risk.map { " " + $0.title } ?? ""), how]
        if let vault = event.vault { parts.append(vault + (event.keys.isEmpty ? "" : " [\(event.keys.joined(separator: ", "))]")) }
        if let scope = event.scope { parts.append(scope.title + (event.duration.map { " " + $0 } ?? "")) }
        if let target = event.target { parts.append("→ " + target) }
        let caller = [event.anchor, event.host, event.cwd].compactMap { $0 }.joined(separator: " · ")
        parts.append(event.source == .app ? "KeyOtter.app" : caller.isEmpty ? event.chain.joined(separator: " < ") : caller)
        if let error = event.error { parts.append(error) }
        return parts.joined(separator: "  ")
    }
}

/// `audit.log` in the data directory, one JSON object per line, and `audit.log.1` with what came before.
public struct AuditLog: Sendable {
    public static let maximumSize = 1 << 20
    let store: KeyStore
    public var path: String { store.directory + "/audit.log" }
    var previousPath: String { path + ".1" }

    /// - Parameter proceed: runs once it is this one's turn. When it throws, nothing is written.
    public func append(_ event: AuditEvent, now: Date = Date(), proceed: () throws -> Void = {}) throws {
        try store.prepareDirectory()
        var event = event.cleaned()
        event.ts = now.formatted(.iso8601)
        let line = try Self.encode(event) + Data("\n".utf8)
        try withLock {
            try proceed()
            var file = try Self.open(path, O_WRONLY | O_APPEND | O_CREAT)
            var size = try file.seekToEnd()
            if size > 0, Int(size) + line.count > Self.maximumSize {
                guard rename(path, previousPath) == 0 else { throw KeyOtterError.posix("轮转调用日志") }
                file = try Self.open(path, O_WRONLY | O_APPEND | O_CREAT)
                size = 0
            }
            do { try file.write(contentsOf: line) } catch {
                // Half a line, e.g. on a full disk, would spoil the next one too.
                ftruncate(file.fileDescriptor, off_t(size))
                throw KeyOtterError("写入调用日志失败")
            }
        }
    }

    /// Throws when `append` would refuse the files as they are now. Writes nothing.
    func verify() throws {
        try store.prepareDirectory()
        try withLock { if RiskPolicy.exists(path) { _ = try Self.open(path, O_WRONLY | O_APPEND) } }
    }

    /// The latest events, oldest first, and how many lines could not be understood.
    public func entries(limit: Int) throws -> (events: [AuditEvent], damaged: Int) {
        guard try store.exists(store.directory) else { return ([], 0) }
        let lines = try withLock {
            try [previousPath, path].filter(RiskPolicy.exists).flatMap { path in
                let file = try Self.open(path, O_RDONLY)
                // Only a file that KeyOtter did not write can be larger. Its end is what matters.
                let size = try file.seekToEnd()
                try file.seek(toOffset: size - min(size, UInt64(2 * Self.maximumSize)))
                return try (file.readToEnd() ?? Data()).split(separator: 0x0A)
            }
        }.suffix(limit)
        let events = lines.compactMap { try? JSONDecoder().decode(AuditEvent.self, from: $0).cleaned() }
        return (events, lines.count - events.count)
    }

    public static func encode(_ event: AuditEvent) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return try encoder.encode(event.cleaned())
    }

    /// Not the lock of the preferences, which may be held while something is logged. A lock on the log itself would
    /// be lost when it is rotated.
    private func withLock<T>(_ body: () throws -> T) throws -> T {
        let file = try Self.open(store.directory + "/.audit.lock", O_RDWR | O_CREAT)
        try FileLock.acquire(file.fileDescriptor, "调用日志")
        defer { try? file.close() }
        return try body()
    }

    private static func open(_ path: String, _ flags: Int32) throws -> FileHandle {
        let fd = Darwin.open(path, flags | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw KeyOtterError.posix("打开调用日志 \(path) ") }
        let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        var info = stat()
        guard fstat(fd, &info) == 0, isPrivate(info) else {
            throw KeyOtterError("调用日志必须是归当前用户所有、权限 0600、没有硬链接的普通文件：\(path)")
        }
        return file
    }

    static func isPrivate(_ info: stat) -> Bool {
        info.st_mode & S_IFMT == S_IFREG && info.st_mode & 0o7777 == 0o600 && info.st_uid == geteuid() && info.st_nlink == 1
    }
}

/// Collects what there is to say about one request while it is handled. May move between threads, but is never used
/// by two at once.
public final class AuditRecord: @unchecked Sendable {
    public var event: AuditEvent
    private let log: AuditLog
    private var isBroken = false

    public init(_ source: AuditSource, _ action: AuditAction, chain: [ProcessNode], log: AuditLog) {
        event = AuditEvent(source: source, action: action, chain: chain)
        self.log = log
    }

    /// Call before `config` values are handed out or changed: the log is all that watches over them, so without it
    /// nothing happens. Also before anything is deleted, before a saved grant is used
    /// again, and before a push that somebody asked for.
    /// - Parameter proceed: whether to go on after waiting for the log. When it throws, that is not on record as allowed.
    public func require(_ proceed: () throws -> Void = {}) throws {
        try demand {
            try log.append(event) { do { try proceed() } catch { throw Stopped(reason: error) } }
        }
    }

    /// Nothing is wrong with the log itself.
    private struct Stopped: Error { let reason: Error }

    /// Spares the user an approval that `require` would turn down afterwards. Logs nothing.
    func verify() throws { try demand(log.verify) }

    private func demand(_ access: () throws -> Void) throws {
        do { try access() } catch let stopped as Stopped { throw stopped.reason } catch {
            isBroken = true
            let refused = switch event.action {
            case _ where event.auth == .restored: "恢复授权"
            case .remove: "删除"
            case .sync: "同步"
            default: "免授权的配置操作"
            }
            throw KeyOtterError("无法写入调用日志，已拒绝\(refused)：\(error.localizedDescription)")
        }
    }

    public func requireConfigAccess() throws { try requireConfigAccess {} }

    func requireConfigAccess(_ proceed: () throws -> Void) throws {
        event.auth = .configFree
        try require(proceed)
    }

    /// For what was approved, or happens in the open: a log that cannot be written is no reason to refuse it.
    public func save() {
        guard !isBroken else { return }
        do { try log.append(event) } catch {
            isBroken = true
            if event.source == .cli {
                fputs("keyotter: 没有记入调用日志：\(DisplayText.plain(error.localizedDescription))\n", stderr)
            } else {
                Logger(subsystem: "com.fatoncn.keyotter", category: "audit").error("append failed: \(error.localizedDescription, privacy: .public)")
            }
        }
    }

    public func fail(_ error: Error) {
        event.result = (error as? KeyOtterError)?.outcome ?? (isAuthenticationCancelled(error) ? .cancelled : .error)
        event.error = String(error.localizedDescription.prefix(200))
        save()
    }
}
