import Darwin
import Foundation

/// A sealed master key and the name the user knows it by.
public struct MasterKey: Equatable, Sendable {
    public let name: String
    public let sealed: SealedKey
    public var recipient: String { sealed.recipient }
}

/// The KeyOtter data directory: `keystore.json`, `keys/`, `config.json`, `recent.json`, the call log and the agent socket.
public struct KeyStore: Sendable {
    /// The master key in `keystore.json`, and the vault directory in `defaultVaultDir`.
    public static let defaultName = "default"
    public let directory: String
    /// Every other master key, as `<name>.json`.
    public var keysDirectory: String { directory + "/keys" }
    public var keystorePath: String { directory + "/keystore.json" }
    public var configPath: String { directory + "/config.json" }
    public var recentKeysPath: String { directory + "/recent.json" }
    public var socketPath: String { directory + "/agent.sock" }
    public var auditLog: AuditLog { AuditLog(store: self) }

    public init(directory: String) { self.directory = directory }

    /// Uses the password database rather than `$HOME`, so a caller's environment cannot redirect it.
    /// Takes over the data of NanoKey first, and is an error while that has to wait.
    public static var standard: KeyStore {
        get throws {
            #if DEBUG
            if let override = getenv("KEYOTTER_DATA_DIR") { return KeyStore(directory: String(cString: override)) }
            #endif
            return try migrated(in: userHomeDirectory() + "/Library/Application Support")
        }
    }

    /// The store in `parent`. Before v1.0.0 the app was called NanoKey, and so was its data directory. That one is renamed
    /// as a whole: no file in it is opened or written, so the sealed master keys stay valid byte for byte.
    static func migrated(in parent: String) throws -> KeyStore {
        let (current, legacy) = (parent + "/KeyOtter", parent + "/NanoKey")
        let store = KeyStore(directory: current)
        if try RiskPolicy.isPresent(current) { return store }
        do {
            guard try store.exists(legacy) else { return store }
            // The new name is longer. Found out after the move, the app could not start under either name.
            try UnixSocket.requireFitting(store.socketPath)
            try UnixSocket.removeStale(
                legacy + "/agent.sock", whenRunning: "检测到旧版 NanoKey 仍在运行，请先退出 NanoKey 后再启动 KeyOtter"
            )
            guard renameatx_np(AT_FDCWD, legacy, AT_FDCWD, current, UInt32(RENAME_EXCL)) == 0 else {
                throw KeyOtterError.posix("迁移旧版数据目录")
            }
        } catch {
            // The app and the CLI may both have started. Whoever comes second finds the work done.
            guard try RiskPolicy.isPresent(current) else { throw error }
        }
        return store
    }

    public func prepareDirectory() throws { try prepare(directory) }

    private func prepare(_ directory: String) throws {
        if try exists(directory) { return }
        try FileManager.default.createDirectory(
            atPath: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700]
        )
        guard try exists(directory) else { throw KeyOtterError("创建数据目录失败：\(directory)") }
    }

    /// False when missing; throws when it exists but others could have tampered with it.
    func exists(_ directory: String) throws -> Bool {
        var info = stat()
        if lstat(directory, &info) != 0 {
            guard errno == ENOENT else { throw KeyOtterError.posix("读取数据目录") }
            return false
        }
        guard info.st_mode & S_IFMT == S_IFDIR, info.st_uid == geteuid(), info.st_mode & 0o077 == 0 else {
            throw KeyOtterError("数据目录必须是归当前用户所有、权限 0700 的真实目录：\(directory)")
        }
        return true
    }

    private func read<T: Decodable>(_ type: T.Type, from path: String) throws -> T? {
        guard try exists(directory), let file = try RegularFile(path: path, maximumSize: 64 << 10, ownerOnly: true) else { return nil }
        do {
            return try JSONDecoder().decode(type, from: file.data)
        } catch {
            throw KeyOtterError("文件内容损坏：\(path)")
        }
    }

    // MARK: Master keys

    /// Names of keys and vault directories: `^[a-z0-9][a-z0-9_-]{0,31}$`.
    public static func isValidKeyName(_ name: String) -> Bool {
        (1...maximumNameLength).contains(name.utf8.count) && name.utf8.first.map(isAlphanumeric) == true
            && name.utf8.allSatisfy { isAlphanumeric($0) || $0 == UInt8(ascii: "_") || $0 == UInt8(ascii: "-") }
    }

    private static let maximumNameLength = 32

    private static func isAlphanumeric(_ byte: UInt8) -> Bool { (48...57).contains(byte) || (97...122).contains(byte) }

    /// The name that a directory suggests for its vault, or an empty string when nothing in it can be used.
    public static func suggestedName(forDirectory path: String) -> String {
        var bytes: [UInt8] = []
        for character in (path as NSString).lastPathComponent.lowercased() {
            if let byte = character.asciiValue, isAlphanumeric(byte) || byte == UInt8(ascii: "_") || byte == UInt8(ascii: "-") {
                bytes.append(byte)
            } else if bytes.last != UInt8(ascii: "-") {
                bytes.append(UInt8(ascii: "-"))
            }
        }
        let name = bytes.drop { !isAlphanumeric($0) }.prefix(maximumNameLength)
        return String(decoding: name.reversed().drop { !isAlphanumeric($0) }.reversed(), as: UTF8.self)
    }

    static func validate(name: String) throws {
        guard isValidKeyName(name) else {
            throw KeyOtterError("名称只能包含小写字母、数字、_ 和 -，以字母或数字开头，最长 32 个字符：\(DisplayText.plain(String(name.prefix(64))))")
        }
    }

    func path(ofKey name: String) -> String {
        name == Self.defaultName ? keystorePath : keysDirectory + "/" + name + ".json"
    }

    public func load(_ name: String = KeyStore.defaultName) throws -> SealedKey? {
        try Self.validate(name: name)
        guard try exists(directory) else { return nil }
        if name != Self.defaultName, try !exists(keysDirectory) { return nil }
        return try read(SealedKey.self, from: path(ofKey: name))
    }

    public func key(named name: String) throws -> MasterKey {
        if let sealed = try load(name) { return MasterKey(name: name, sealed: sealed) }
        throw KeyOtterError(name == Self.defaultName
            ? "没有名为「default」的主密钥，\(Self.setupHint)"
            : "没有名为「\(name)」的主密钥，请先执行 keyotter init -v \(name) --vault-dir <目录> 或 keyotter import -v \(name) --vault-dir <目录>")
    }

    private static let setupHint = "请先执行 keyotter init -v <密钥库> --vault-dir <目录>，或在 KeyOtter 菜单栏里选择「新建密钥库…」或「接入已有密钥库…」"

    /// How to give a directory to a master key that has none.
    public static func bindingCommand(forKey name: String) -> String {
        "keyotter config \(name == defaultName ? "" : "--bind-vault \(name) ")--vault-dir <目录>"
    }

    /// Every master key, the default one first. An unreadable one is an error, unless it is only about showing them.
    public func loadKeys(skippingUnreadable: Bool = false) throws -> [MasterKey] {
        var names = [Self.defaultName]
        do {
            if try exists(directory), try exists(keysDirectory) {
                names += try FileManager.default.contentsOfDirectory(atPath: keysDirectory).sorted().compactMap {
                    let name = String($0.dropLast(5))
                    return $0.hasSuffix(".json") && name != Self.defaultName && (try? Self.validate(name: name)) != nil ? name : nil
                }
            }
        } catch where skippingUnreadable {}
        return try names.compactMap { name in
            do {
                return try load(name).map { MasterKey(name: name, sealed: $0) }
            } catch where skippingUnreadable { return nil }
        }
    }

    // MARK: Choosing a key

    /// The one key that may open an existing vault: the key its directory is bound to, or, outside every bound
    /// directory, the only key among its recipients. Decided before anything is unsealed; keys are never tried out.
    public func key(toOpen vault: VaultFile, config: KeyOtterConfig) throws -> (key: MasterKey, vault: VaultBinding?) {
        guard let first = vault.recipients.first else {
            throw KeyOtterError("保险库里没有 age 收件人，无法确定该用哪把主密钥：\(DisplayText.plain(vault.path))")
        }
        let shown = DisplayText.plain(String(first.prefix(80)))
        if let binding = config.vault(containing: vault.path) {
            let key = try key(named: binding.key)
            if vault.recipients.contains(key.recipient) { return (key, binding) }
            let other = try loadKeys(skippingUnreadable: true).first { vault.recipients.contains($0.recipient) }
            throw KeyOtterError(other.map {
                "文件位于密钥库「\(binding.name)」（主密钥 \(binding.key)），但收件人属于主密钥「\($0.name)」，已拒绝跨密钥库混用：\(DisplayText.plain(vault.path))"
            } ?? "文件位于密钥库「\(binding.name)」，但不是加密给它的主密钥「\(binding.key)」的，收件人是 \(shown)：\(DisplayText.plain(vault.path))")
        }
        let keys = try loadKeys(skippingUnreadable: true)
        guard !keys.isEmpty else { throw KeyOtterError("还没有主密钥，\(Self.setupHint)") }
        let matching = keys.filter { vault.recipients.contains($0.recipient) }
        guard let key = matching.first else {
            throw KeyOtterError("本机没有能打开这个保险库的主密钥，它的收件人是 \(shown)：\(DisplayText.plain(vault.path))")
        }
        guard matching.count == 1 else {
            throw KeyOtterError("这个保险库同时加密给了本机的多把主密钥（\(matching.map(\.name).joined(separator: "、"))），请把它放进对应的密钥库目录再使用：\(DisplayText.plain(vault.path))")
        }
        return (key, nil)
    }

    /// The key to encrypt a new vault to. A bound directory allows no other key than its own, and elsewhere the
    /// choice has to be explicit as soon as there is one.
    public func key(toCreate path: String, requested: String?) throws -> MasterKey {
        // The directory of a new project does not exist yet.
        let parent = Self.canonicalAncestor(of: (path as NSString).deletingLastPathComponent)
        if let binding = try loadConfig().vault(containing: parent) {
            guard requested == nil || requested == binding.key else {
                throw KeyOtterError("密钥库「\(binding.name)」只能使用主密钥「\(binding.key)」，不能用 --key \(DisplayText.plain(requested ?? ""))")
            }
            return try key(named: binding.key)
        }
        if let requested { return try key(named: requested) }
        let keys = try loadKeys()
        guard !keys.isEmpty else { throw KeyOtterError("还没有主密钥，\(Self.setupHint)") }
        guard keys.map(\.name) == [Self.defaultName], try loadConfig().allVaults.count <= 1 else {
            throw KeyOtterError("本机主密钥有 \(keys.map(\.name).joined(separator: "、"))，而目标不在任何已绑定的密钥库里：请用 --key <名称> 指定主密钥，或用 -v <密钥库> 写入对应的密钥库")
        }
        return keys[0]
    }

    /// The canonical form of an absolute path, or of the closest directory above it that exists.
    static func canonicalAncestor(of path: String) -> String {
        if let resolved = canonicalPath(path) { return resolved }
        let parent = (path as NSString).deletingLastPathComponent
        return parent.isEmpty || parent == path ? "/" : canonicalAncestor(of: parent)
    }

    // MARK: Preferences

    public func loadConfig() throws -> KeyOtterConfig { try read(KeyOtterConfig.self, from: configPath) ?? KeyOtterConfig() }

    /// Changes some preferences and keeps the others. Writes nothing when `change` throws or a value is not allowed.
    /// The app and the CLI take turns, so that neither undoes what the other just saved.
    @discardableResult
    public func updateConfig(_ change: (inout KeyOtterConfig) throws -> Void) throws -> KeyOtterConfig {
        try withConfigLock {
            var config = try loadConfig()
            try change(&config)
            try save(config)
            return config
        }
    }

    /// Call with the lock held.
    private func save(_ config: KeyOtterConfig) throws {
        try config.validate()
        try AtomicFile.write(JSONEncoder().encode(config), to: configPath, mode: 0o600, replacing: true)
    }

    /// Not reentrant.
    private func withConfigLock<T>(_ body: () throws -> T) throws -> T {
        try prepareDirectory()
        // The file stays, because removing it would let two holders in.
        let fd = open(directory + "/.config.lock", O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw KeyOtterError.posix("打开设置锁文件") }
        defer { close(fd) }
        try FileLock.acquire(fd, "设置")
        return try body()
    }

    /// Replaces the `~` that the shell leaves alone inside quotes.
    static func expandingHome(_ path: String) -> String {
        path == "~" || path.hasPrefix("~/") ? userHomeDirectory() + path.dropFirst() : path
    }

    /// The canonical form of a directory, which has to exist.
    static func existingDirectory(_ requested: String) throws -> String {
        var info = stat()
        guard let resolved = realpath(expandingHome(requested), nil) else { throw KeyOtterError("目录不存在：\(requested)") }
        defer { free(resolved) }
        guard stat(resolved, &info) == 0, info.st_mode & S_IFMT == S_IFDIR else { throw KeyOtterError("不是目录：\(requested)") }
        return String(cString: resolved)
    }

    /// Checks a directory that is about to be bound to a key. Shared places collect files from everywhere, and a
    /// binding there would claim all of them. `path` must be canonical, but need not exist.
    static func validate(vaultDirectory path: String, home: String = userHomeDirectory()) throws {
        var buffer = [CChar](repeating: 0, count: Int(PATH_MAX))
        confstr(_CS_DARWIN_USER_TEMP_DIR, &buffer, buffer.count)
        let contained = [home, "/private/tmp", "/private/var/tmp", canonicalPath(String(cString: buffer)) ?? "/"]
        let holdsShared = contained.contains { VaultBinding.relativePath(of: $0, below: path) != nil }
        let isShared = ["/Downloads", "/Desktop"].contains { VaultBinding.relativePath(of: path, below: home + $0) != nil }
        guard !holdsShared, !isShared else {
            throw KeyOtterError("不能用作密钥库目录：\(DisplayText.plain(path))。请选择专用目录，不要用根目录、家目录、临时目录、下载或桌面")
        }
        var info = stat()
        guard stat(path, &info) != 0 || info.st_uid == geteuid() else {
            throw KeyOtterError("密钥库目录必须归当前用户所有：\(DisplayText.plain(path))")
        }
    }

    /// The canonical form of an existing directory that may hold vaults. Not part of loading the preferences:
    /// a directory chosen in an earlier version keeps working.
    public static func existingVaultDirectory(_ requested: String) throws -> String {
        let path = try existingDirectory(requested)
        try validate(vaultDirectory: path)
        return path
    }

    /// Checks everything about a new binding except how it fits in with the others.
    public func binding(name: String, directory: String, key: String) throws -> VaultBinding {
        let path = try Self.existingVaultDirectory(directory)
        _ = try self.key(named: key)
        return VaultBinding(name: name, path: path, key: key)
    }

    // MARK: Paths

    /// The vault directory that `-p/-e`, `list` and relative `--file` paths refer to: the named one, else the one
    /// around the current directory, else the one the user prefers.
    public func selectedVault(_ name: String?) throws -> VaultBinding? {
        let config = try loadConfig()
        if let name { return try config.vault(named: name) }
        return canonicalPath(".").flatMap(config.vault(containing:)) ?? config.effectiveDefaultVault
    }

    /// Refuses a write that does not say where it goes, as soon as there is more than one vault directory or master
    /// key: a guess could put a secret into the wrong repository. An unreadable key is an error, not one key less.
    public func requireOnlyOneDestination(for command: String) throws {
        let (vaults, keys) = (try loadConfig().allVaults, try loadKeys().map(\.name))
        guard vaults.count > 1 || keys.count > 1 else { return }
        let names = vaults.isEmpty ? "无" : vaults.map(\.name).joined(separator: "、")
        // Otherwise the vaults on offer would look like the only choice.
        let note = keys.filter { key in !vaults.contains { $0.key == key } }.map {
            "；主密钥 \($0) 还没有绑定密钥库，可用 \(Self.bindingCommand(forKey: $0)) 绑定"
        }.joined()
        throw KeyOtterError("本机有多个密钥库或多把主密钥，\(command) 必须用 -v <密钥库> 指明写到哪里，或用 /、~/、./、../ 开头的 --file 路径。可选的密钥库：\(names)\(note)")
    }

    /// Whether `--file` names a place in the file system, rather than one inside a vault directory.
    public static func isFileSystemPath(_ argument: String) -> Bool {
        ["/", "~/", "./", "../"].contains(where: argument.hasPrefix)
    }

    /// Resolves `--file`. With a vault directory, everything except `/…`, `./…`, `../…` and `~/…`
    /// belongs to it and must stay inside; otherwise the path is relative to the current directory as usual.
    public func vaultPath(for argument: String, in vault: VaultBinding?) throws -> String {
        if argument.hasPrefix("~/") { return userHomeDirectory() + argument.dropFirst() }
        if !Self.isFileSystemPath(argument), let vault { return try Self.path(argument, inside: vault) }
        return URL(fileURLWithPath: argument).path
    }

    static let vaultExtensions = ["yaml", "yml", "json", "env"]

    /// Resolves `-p <project> -e <environment>` to the vault that exists, with or without a file, or to the `.yaml` one to create.
    public func vaultPath(project: String, environment: String, in vault: VaultBinding?) throws -> String {
        for name in [project, environment] where !Self.isValidName(name) {
            throw KeyOtterError("项目名和环境名只能包含字母、数字、_ 和 -，且不能以 - 开头：\(DisplayText.plain(name))")
        }
        guard let vault else {
            throw KeyOtterError("使用 -p/-e 前，请先新建密钥库：keyotter init -v <密钥库> --vault-dir <目录>；default 主密钥已在本机时，用 keyotter config --vault-dir <目录> 绑定目录")
        }
        let candidates = try Self.vaultExtensions.map { try Self.path("\(project)/\(environment).\($0)", inside: vault) }
        if let existing = candidates.first(where: { access($0, F_OK) == 0 }) { return existing }
        // One that holds nothing but `config` variables has no file.
        let root = try Self.root(of: vault)
        let known = try RiskPolicy.load(from: root).policy.configs.filter { !$0.value.isEmpty }.keys.map { $0.lowercased() }
        return candidates.first { candidate in
            guard let path = try? Vault.canonicalPath(ofMissing: candidate) else { return false }
            // In another case it is refused later on, instead of becoming a second vault.
            return VaultBinding.relativePath(of: path, below: root).map { known.contains($0.lowercased()) } ?? false
        } ?? candidates[0]
    }

    /// ASCII only, so that a look-alike letter cannot pass for another project.
    private static func isValidName(_ name: String) -> Bool {
        !name.isEmpty && !name.hasPrefix("-")
            && name.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "_" || $0 == "-") }
    }

    private static func root(of vault: VaultBinding) throws -> String {
        if let root = canonicalPath(vault.path) { return root }
        throw KeyOtterError("密钥库「\(vault.name)」的目录不存在：\(vault.path)")
    }

    /// Joins the two, following links and `..` as far as the path exists, and refuses to leave the directory.
    private static func path(_ relative: String, inside vault: VaultBinding) throws -> String {
        let root = try root(of: vault)
        let path = root + "/" + relative
        var existing = path
        var missing: [String] = []
        while canonicalPath(existing) == nil {
            missing.insert((existing as NSString).lastPathComponent, at: 0)
            existing = (existing as NSString).deletingLastPathComponent
        }
        // `..` below a directory that does not exist has no meaning worth guessing.
        guard let resolved = canonicalPath(existing), DisplayText.isPath(resolved, inside: root), !missing.contains("..") else {
            throw KeyOtterError("保险库不在密钥库「\(vault.name)」的目录内：\(DisplayText.plain(relative))。要使用其他位置，请写成 ./、../、~/ 或 / 开头的路径")
        }
        return path
    }

    /// Bounds for `listVaults`, in case the vault directory is set to something huge.
    static let maximumListDepth = 8
    public static let maximumListCount = 500

    /// Relative paths of the vault files in a vault directory and below it, or directly in the current
    /// directory when there is none. Skips hidden items and does not follow directory links.
    public func listVaults(in vault: VaultBinding?) throws -> [String] {
        let root = try vault.map(Self.root) ?? canonicalPath(".") ?? "."
        return try Self.vaultFiles(in: root, isRecursive: vault != nil, isStrict: false).map(\.relative).sorted()
    }

    /// - Parameter isStrict: whether anything that cannot be examined is an error, rather than left out.
    /// - Returns: each file as it was found, and the canonical path that it leads to, which is inside `root`.
    private static func vaultFiles(in root: String, isRecursive: Bool, isStrict: Bool) throws -> [(relative: String, target: String)] {
        var result: [(relative: String, target: String)] = []
        func unreadable(_ relative: String, _ code: Int32) -> KeyOtterError {
            KeyOtterError("无法检查目录里的 \(DisplayText.plain(relative))：\(String(cString: strerror(code)))。请先修复权限或移走它，再试一次")
        }
        func visit(_ prefix: String, depth: Int) throws {
            let names: [String]
            do {
                names = try FileManager.default.contentsOfDirectory(atPath: root + "/" + prefix).sorted()
            } catch {
                guard isStrict else { throw error }
                throw KeyOtterError("无法读取目录 \(prefix.isEmpty ? DisplayText.plain(root) : DisplayText.plain(prefix))：\(error.localizedDescription)。请先修复权限或移走它，再试一次")
            }
            for name in names where !name.hasPrefix(".") {
                guard result.count < maximumListCount else { return }
                let relative = prefix + name
                var info = stat()
                guard lstat(root + "/" + relative, &info) == 0 else {
                    if isStrict { throw unreadable(relative, errno) }
                    continue
                }
                if info.st_mode & S_IFMT == S_IFDIR {
                    guard isRecursive, depth < maximumListDepth else { continue }
                    do { try visit(relative + "/", depth: depth + 1) } catch where !isStrict {}  // must not hide the others
                    continue
                }
                guard (try? VaultFormat(path: name)) != nil else { continue }
                guard let target = canonicalPath(root + "/" + relative) else {
                    // A link that leads nowhere holds nothing.
                    if isStrict, errno != ENOENT { throw unreadable(relative, errno) }
                    continue
                }
                // A link that leads outside would be refused by `vaultPath(for:)`.
                guard DisplayText.isPath(target, inside: root) else { continue }
                guard stat(target, &info) == 0 else {
                    if isStrict { throw unreadable(relative, errno) }
                    continue
                }
                if info.st_mode & S_IFMT == S_IFREG { result.append((relative, target)) }
            }
        }
        try visit("", depth: 0)
        return result
    }

    /// Vaults that hold nothing but `config` variables, so there is no file to find.
    public func listConfigVaults(in vault: VaultBinding?) throws -> [String] {
        guard let root = try vault.map(Self.root) else { return [] }
        return try RiskPolicy.load(from: root).policy.configVaults(missingIn: root)
    }

    /// The variables filled in last, newest first. Only a convenience, so an unreadable file counts as empty.
    public func loadRecentKeys() -> [RecentKeyRecord] {
        let records = (try? read([RecentKeyRecord].self, from: recentKeysPath)) ?? []
        return Array(records.prefix(RecentKeyRecord.maximumCount))
    }

    /// Puts a variable at the top of the list. `vaultPath` must be canonical.
    public func recordRecentKey(vaultPath: String, key: String, now: Date = Date()) throws {
        try withConfigLock {
            var path = vaultPath
            if let root = try loadConfig().defaultVaultDir.flatMap(canonicalPath), root != "/", DisplayText.isPath(path, inside: root) {
                path = String(path.dropFirst(root.count + 1))
            }
            let others = loadRecentKeys().filter { $0.vaultPath != path || $0.key != key }
            let records = [RecentKeyRecord(vaultPath: path, key: key, usedAt: now)] + others
            try AtomicFile.write(
                JSONEncoder().encode(Array(records.prefix(RecentKeyRecord.maximumCount))), to: recentKeysPath, mode: 0o600, replacing: true
            )
        }
    }

    // MARK: New vault directories

    private enum VaultSetup { case new, existing }

    /// Creates a vault directory with a new master key of the same name. The secret is the recovery code, to be shown once.
    public func createVault(
        name: String, directory: String, sealer: KeySealer, sops: SopsAdapter
    ) throws -> (key: SealedKey, secret: SecretBuffer) {
        try add(name, secret: nil, directory: directory, .new, sealer: sealer, sops: sops)
    }

    /// Binds a directory that exists, e.g. a cloned repository, to the master key that its files are encrypted to.
    @discardableResult
    public func attachVault(
        secret: SecretBuffer, name: String, directory: String, sealer: KeySealer, sops: SopsAdapter
    ) throws -> SealedKey {
        try add(name, secret: secret, directory: directory, .existing, sealer: sealer, sops: sops).key
    }

    /// Reads whatever could be a vault, one after the other, within the bounds of `listVaults`. Anything there that cannot
    /// be examined is an error: it could be the very file that speaks against the directory.
    /// - Parameter body: gets the path to show, and the format that the file is opened with: that of the file a link leads
    ///   to, or nil when KeyOtter would refuse to open it.
    private func forEachCandidate(in directory: String, _ body: (_ path: String, _ data: Data, _ format: VaultFormat?) throws -> Void) throws {
        var seen = Set<String>()
        for (relative, target) in try Self.vaultFiles(in: directory, isRecursive: true, isStrict: true) where seen.insert(target).inserted {
            let file: RegularFile?
            do {
                file = try RegularFile(path: target, maximumSize: VaultFile.maximumSize)
            } catch {
                throw KeyOtterError("无法检查目录里的 \(DisplayText.plain(relative))：\(error.localizedDescription)。请先修复或移走它，再试一次")
            }
            guard let file else { throw KeyOtterError("检查期间目录有变化，请重试：\(DisplayText.plain(relative))") }
            try body(relative, file.data, try? VaultFormat(path: target))
        }
    }

    /// A new key could open none of the files that are there already.
    private func requireNoVaults(in directory: String) throws {
        try forEachCandidate(in: directory) { _, data, format in
            guard !SopsKeyParser.hasTraces(in: data, format: format) else {
                throw KeyOtterError("该目录已有加密密钥文件，请改用「接入已有密钥库…」导入对应的恢复码")
            }
        }
    }

    /// Compares public keys only; nothing is decrypted.
    private func requireVaults(in directory: String, encryptedTo recipient: String) throws {
        try forEachCandidate(in: directory) { path, data, format in
            let recipients: [String]?
            do {
                recipients = try SopsKeyParser.recipients(in: data, format: format)
            } catch {
                throw KeyOtterError("无法识别目录里的保险库文件 \(DisplayText.plain(path))：\(error.localizedDescription)。请先修复或移走它，再接入")
            }
            guard recipients?.contains(recipient) != false else {
                throw KeyOtterError("恢复码对应的公钥与该目录内现有加密文件不匹配，请核对恢复码或目录：\(DisplayText.plain(path))")
            }
        }
    }

    // MARK: New master keys

    /// Seals a master key and, with `vaultDirectory`, binds that directory to it, under the same name. Either all of
    /// it happens or nothing does. Never overwrites: losing the old key would strand every vault encrypted to it.
    @discardableResult
    public func create(
        secret: SecretBuffer, sealer: KeySealer, sops: SopsAdapter, name: String = KeyStore.defaultName, vaultDirectory: String? = nil
    ) throws -> SealedKey {
        try add(name, secret: secret, directory: vaultDirectory, nil, sealer: sealer, sops: sops).key
    }

    /// - Parameters:
    ///   - setup: nil for the key alone, without a look at what the directory holds.
    ///   - secret: nil to generate one, once nothing speaks against the name and the directory.
    private func add(
        _ name: String, secret given: SecretBuffer?, directory vaultDirectory: String?, _ setup: VaultSetup?, sealer: KeySealer, sops: SopsAdapter
    ) throws -> (key: SealedKey, secret: SecretBuffer) {
        try Self.validate(name: name)
        return try withConfigLock {
            var config = try loadConfig()
            let bindingHint = { [config] (key: String) in
                config.allVaults.contains { $0.key == key } ? "" : "。要给它绑定目录，请执行 \(Self.bindingCommand(forKey: key))"
            }
            guard try load(name) == nil else {
                throw KeyOtterError("主密钥「\(name)」已存在，不会覆盖现有主密钥：\(path(ofKey: name))\(bindingHint(name))")
            }
            let recipientOfNewKey = { (secret: SecretBuffer) in
                let recipient = try sops.recipient(for: secret)
                if let same = try loadKeys().first(where: { $0.recipient == recipient }) {
                    throw KeyOtterError("这把主密钥已经以「\(same.name)」的名称保存在本机，不能重复导入\(bindingHint(same.name))")
                }
                return recipient
            }
            let known = try given.map { ($0, try recipientOfNewKey($0)) }
            let isFirstVault = config.allVaults.isEmpty && config.defaultVault == nil
            // First of all, because the advice on permissions would only lead on into the wrong form.
            if let setup, let path = vaultDirectory.flatMap({ try? Self.existingVaultDirectory($0) }) {
                // Hidden, so the look at the vaults passes over it. Bound, a directory with unusable settings would get in everyone's way.
                _ = try RiskPolicy.load(from: path)
                if setup == .new { try requireNoVaults(in: path) }
            }
            let directory = try vaultDirectory.map(Self.newVaultDirectory)
            if let directory {
                guard setup != .existing || !directory.isMissing else {
                    throw KeyOtterError("目录不存在：\(DisplayText.plain(directory.path))。请先把密钥库克隆或复制到本机")
                }
                if name == Self.defaultName {
                    if setup != nil, let bound = config.defaultVaultDir, (canonicalPath(bound) ?? bound) != directory.path {
                        throw KeyOtterError("密钥库「default」已绑定到 \(DisplayText.plain(bound))，请选择这个目录或换一个名称")
                    }
                    config.defaultVaultDir = directory.path
                } else {
                    try config.bind(VaultBinding(name: name, path: directory.path, key: name))
                }
                if setup != nil, isFirstVault { try config.chooseDefaultVault(name) }
                try config.validate()
            }

            let (secret, recipient) = try known ?? {
                let secret = try sops.generateMasterKey()
                return (secret, try recipientOfNewKey(secret))
            }()
            if setup == .existing, let directory { try requireVaults(in: directory.path, encryptedTo: recipient) }

            let sealed = try sealer.seal(secret, recipient: recipient)
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
            if name != Self.defaultName { try prepare(keysDirectory) }
            var undo: [() -> Void] = []
            do {
                if let directory {
                    if directory.isMissing {
                        guard mkdir(directory.path, 0o700) == 0 else { throw KeyOtterError.posix("创建密钥库目录") }
                        undo.append { rmdir(directory.path) }
                    }
                    guard chmod(directory.path, 0o700) == 0 else { throw KeyOtterError.posix("设置密钥库目录权限") }
                }
                try AtomicFile.write(encoder.encode(sealed), to: path(ofKey: name), mode: 0o600, replacing: false)
                // Nobody has seen this key yet, so nothing can depend on it.
                undo.append { unlink(path(ofKey: name)) }
                if directory != nil { try save(config) }
            } catch {
                undo.reversed().forEach { $0() }
                throw error
            }
            return (sealed, secret)
        }
    }

    /// Where a new key's vaults will go: a directory of the user's that only they can enter, or one still to be
    /// created in an existing directory. Changes nothing yet.
    private static func newVaultDirectory(_ requested: String) throws -> (path: String, isMissing: Bool) {
        let expanded = expandingHome(requested)
        if canonicalPath(expanded) != nil {
            let path = try existingVaultDirectory(expanded)
            var info = stat()
            guard stat(path, &info) == 0 else { throw KeyOtterError.posix("读取密钥库目录") }
            // An empty one was probably made for this, e.g. in the folder dialog; `create` closes it to others.
            guard try info.st_mode & 0o077 == 0 || FileManager.default.contentsOfDirectory(atPath: path).isEmpty else {
                throw KeyOtterError("密钥库目录的权限必须是 0700，请先执行：chmod 700 \(DisplayText.argument(path))")
            }
            return (path, false)
        }
        let (parent, name) = ((expanded as NSString).deletingLastPathComponent, (expanded as NSString).lastPathComponent)
        guard !name.isEmpty, name != ".", name != "..", let root = canonicalPath(parent.isEmpty ? "." : parent) else {
            throw KeyOtterError("上级目录不存在：\(DisplayText.plain(requested))")
        }
        let path = (root == "/" ? "" : root) + "/" + name
        try validate(vaultDirectory: path)
        return (path, true)
    }
}
