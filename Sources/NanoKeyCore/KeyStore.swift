import Darwin
import Foundation

/// The NanoKey data directory: `keystore.json`, `config.json`, `recent.json` and the agent socket.
public struct KeyStore: Sendable {
    public let directory: String
    public var keystorePath: String { directory + "/keystore.json" }
    public var configPath: String { directory + "/config.json" }
    public var recentKeysPath: String { directory + "/recent.json" }
    public var socketPath: String { directory + "/agent.sock" }

    public init(directory: String) { self.directory = directory }

    /// Uses the password database rather than `$HOME`, so a caller's environment cannot redirect it.
    public static var standard: KeyStore {
        #if DEBUG
        if let override = getenv("NANOKEY_DATA_DIR") { return KeyStore(directory: String(cString: override)) }
        #endif
        return KeyStore(directory: userHomeDirectory() + "/Library/Application Support/NanoKey")
    }

    public func prepareDirectory() throws {
        if try directoryExists() { return }
        try FileManager.default.createDirectory(
            atPath: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700]
        )
        guard try directoryExists() else { throw NanoKeyError("创建数据目录失败：\(directory)") }
    }

    /// False when missing; throws when it exists but others could have tampered with it.
    private func directoryExists() throws -> Bool {
        var info = stat()
        if lstat(directory, &info) != 0 {
            guard errno == ENOENT else { throw NanoKeyError.posix("读取数据目录") }
            return false
        }
        guard info.st_mode & S_IFMT == S_IFDIR, info.st_uid == geteuid(), info.st_mode & 0o077 == 0 else {
            throw NanoKeyError("数据目录必须是归当前用户所有、权限 0700 的真实目录：\(directory)")
        }
        return true
    }

    private func read<T: Decodable>(_ type: T.Type, from path: String) throws -> T? {
        guard try directoryExists(), let file = try RegularFile(path: path, maximumSize: 64 << 10, ownerOnly: true) else { return nil }
        do {
            return try JSONDecoder().decode(type, from: file.data)
        } catch {
            throw NanoKeyError("文件内容损坏：\(path)")
        }
    }

    public func load() throws -> SealedKey? { try read(SealedKey.self, from: keystorePath) }

    public func loadConfig() throws -> NanoKeyConfig { try read(NanoKeyConfig.self, from: configPath) ?? NanoKeyConfig() }

    /// Changes some preferences and keeps the others. Writes nothing when `change` throws or a value is not allowed.
    /// The app and the CLI take turns, so that neither undoes what the other just saved.
    @discardableResult
    public func updateConfig(_ change: (inout NanoKeyConfig) throws -> Void) throws -> NanoKeyConfig {
        try prepareDirectory()
        let lock = try lockConfig()
        defer {
            _ = flock(lock, LOCK_UN)
            close(lock)
        }
        var config = try loadConfig()
        try change(&config)
        try config.validate()
        try AtomicFile.write(JSONEncoder().encode(config), to: configPath, mode: 0o600, replacing: true)
        return config
    }

    /// Waits briefly rather than forever: the app calls this on its main thread, which also has to react
    /// when the screen is locked. The file stays, because removing it would let two holders in.
    private func lockConfig() throws -> Int32 {
        let fd = open(directory + "/.config.lock", O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw NanoKeyError.posix("打开设置锁文件") }
        for _ in 0..<100 {
            if flock(fd, LOCK_EX | LOCK_NB) == 0 { return fd }
            guard errno == EWOULDBLOCK || errno == EINTR else {
                defer { close(fd) }
                throw NanoKeyError.posix("锁定设置")
            }
            usleep(20_000)
        }
        close(fd)
        throw NanoKeyError("设置正在被其他程序修改，请稍后重试")
    }

    /// The canonical form of a directory, which has to exist.
    public static func existingDirectory(_ requested: String) throws -> String {
        var info = stat()
        guard let resolved = realpath(requested, nil) else { throw NanoKeyError("目录不存在：\(requested)") }
        defer { free(resolved) }
        guard stat(resolved, &info) == 0, info.st_mode & S_IFMT == S_IFDIR else { throw NanoKeyError("不是目录：\(requested)") }
        return String(cString: resolved)
    }

    /// Resolves `--file`. With a default vault directory, everything except `/…`, `./…`, `../…` and `~/…`
    /// belongs to it and must stay inside; otherwise the path is relative to the current directory as usual.
    public func vaultPath(for argument: String) throws -> String {
        if argument.hasPrefix("~/") { return userHomeDirectory() + argument.dropFirst() }
        if !["/", "./", "../"].contains(where: argument.hasPrefix), let directory = try loadConfig().defaultVaultDir {
            return try Self.path(argument, inside: directory)
        }
        return URL(fileURLWithPath: argument).path
    }

    static let vaultExtensions = ["yaml", "yml", "json", "env"]

    /// Resolves `-p <project> -e <environment>` to the vault that exists, or to the `.yaml` one to create.
    public func vaultPath(project: String, environment: String) throws -> String {
        for name in [project, environment] where !Self.isValidName(name) {
            throw NanoKeyError("项目名和环境名只能包含字母、数字、_ 和 -，且不能以 - 开头：\(DisplayText.plain(name))")
        }
        guard let directory = try loadConfig().defaultVaultDir else {
            throw NanoKeyError("使用 -p/-e 前，请先设置默认保险库目录：nanokey config --vault-dir <目录>")
        }
        let candidates = try Self.vaultExtensions.map { try Self.path("\(project)/\(environment).\($0)", inside: directory) }
        return candidates.first { access($0, F_OK) == 0 } ?? candidates[0]
    }

    /// ASCII only, so that a look-alike letter cannot pass for another project.
    private static func isValidName(_ name: String) -> Bool {
        !name.isEmpty && !name.hasPrefix("-")
            && name.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "_" || $0 == "-") }
    }

    /// Joins the two, following links and `..` as far as the path exists, and refuses to leave `directory`.
    private static func path(_ relative: String, inside directory: String) throws -> String {
        guard let root = canonicalPath(directory) else { throw NanoKeyError("默认保险库目录不存在：\(directory)") }
        let path = root + "/" + relative
        var existing = path
        var missing: [String] = []
        while canonicalPath(existing) == nil {
            missing.insert((existing as NSString).lastPathComponent, at: 0)
            existing = (existing as NSString).deletingLastPathComponent
        }
        // `..` below a directory that does not exist has no meaning worth guessing.
        guard let resolved = canonicalPath(existing), DisplayText.isPath(resolved, inside: root), !missing.contains("..") else {
            throw NanoKeyError("保险库不在默认目录内：\(DisplayText.plain(relative))。要使用其他位置，请写成 ./、../、~/ 或 / 开头的路径")
        }
        return path
    }

    /// Bounds for `listVaults`, in case the vault directory is set to something huge.
    static let maximumListDepth = 8
    public static let maximumListCount = 500

    /// Relative paths of the vault files in the default directory and below it, or directly in the
    /// current directory when no default is set. Skips hidden items and does not follow directory links.
    public func listVaults() throws -> [String] {
        let configured = try loadConfig().defaultVaultDir
        guard let root = canonicalPath(configured ?? ".") else {
            throw NanoKeyError("默认保险库目录不存在：\(configured ?? "")")
        }
        var result: [String] = []
        func visit(_ prefix: String, depth: Int) throws {
            let names = try FileManager.default.contentsOfDirectory(atPath: root + "/" + prefix).sorted()
            for name in names where !name.hasPrefix(".") {
                guard result.count < Self.maximumListCount else { return }
                let relative = prefix + name
                var info = stat()
                guard lstat(root + "/" + relative, &info) == 0 else { continue }
                if info.st_mode & S_IFMT == S_IFDIR {
                    // One unreadable directory must not hide the others.
                    if configured != nil, depth < Self.maximumListDepth { try? visit(relative + "/", depth: depth + 1) }
                    continue
                }
                // A link that leads outside would be refused by `vaultPath(for:)`.
                guard (try? VaultFormat(path: name)) != nil, let target = canonicalPath(root + "/" + relative),
                      DisplayText.isPath(target, inside: root), stat(target, &info) == 0, info.st_mode & S_IFMT == S_IFREG
                else { continue }
                result.append(relative)
            }
        }
        try visit("", depth: 0)
        return result.sorted()
    }

    /// The variables filled in last, newest first. Only a convenience, so an unreadable file counts as empty.
    public func loadRecentKeys() -> [RecentKeyRecord] {
        let records = (try? read([RecentKeyRecord].self, from: recentKeysPath)) ?? []
        return Array(records.prefix(RecentKeyRecord.maximumCount))
    }

    /// Puts a variable at the top of the list. `vaultPath` must be canonical.
    public func recordRecentKey(vaultPath: String, key: String, now: Date = Date()) throws {
        var path = vaultPath
        if let root = try loadConfig().defaultVaultDir.flatMap(canonicalPath), root != "/", DisplayText.isPath(path, inside: root) {
            path = String(path.dropFirst(root.count + 1))
        }
        let others = loadRecentKeys().filter { $0.vaultPath != path || $0.key != key }
        let records = [RecentKeyRecord(vaultPath: path, key: key, usedAt: now)] + others
        try prepareDirectory()
        try AtomicFile.write(
            JSONEncoder().encode(Array(records.prefix(RecentKeyRecord.maximumCount))), to: recentKeysPath, mode: 0o600, replacing: true
        )
    }

    /// Seals a master key. Never overwrites: losing the old keystore would strand every existing vault.
    @discardableResult
    public func create(secret: SecretBuffer, sealer: KeySealer, sops: SopsAdapter) throws -> SealedKey {
        try prepareDirectory()
        guard try load() == nil else { throw NanoKeyError("已经初始化过，不会覆盖现有主密钥：\(keystorePath)") }
        let sealed = try sealer.seal(secret, recipient: sops.recipient(for: secret))
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        try AtomicFile.write(encoder.encode(sealed), to: keystorePath, mode: 0o600, replacing: false)
        return sealed
    }
}
