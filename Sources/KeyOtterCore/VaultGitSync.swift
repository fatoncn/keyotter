import Darwin
import Foundation

/// The files that one finished write touched. Names only, never a value.
public struct VaultChange: Codable, Equatable, Sendable {
    public enum Action: String, Codable, Sendable { case set, meta, risk, rm }
    public let action: Action
    /// Canonical, also when the file is gone or was never there.
    public let vault: String
    public let key: String?
    let touchesFile: Bool
    /// `.keyotter.json`, which holds levels, names and `config` values.
    let touchesSettings: Bool

    public init(_ action: Action, vault: String, key: String?, touchesFile: Bool, touchesSettings: Bool) {
        self.action = action
        self.vault = vault
        self.key = key
        self.touchesFile = touchesFile
        self.touchesSettings = touchesSettings
    }
}

/// A commit and where it goes. Fixed when the commit is made: another branch may be checked out by the time it is pushed.
public struct VaultPush: Equatable, Sendable {
    public let commit: String
    /// Full names, here and at the remote.
    public let branch: String
    public let remote: String
    public let remoteBranch: String

    public init(commit: String, branch: String, remote: String, remoteBranch: String) {
        (self.commit, self.branch, self.remote, self.remoteBranch) = (commit, branch, remote, remoteBranch)
    }

    func hasSameTarget(as other: VaultPush) -> Bool {
        (branch, remote, remoteBranch) == (other.branch, other.remote, other.remoteBranch)
    }
}

/// What a push would delete at the remote, and what is gone from the directory without a commit. Names only.
public struct VaultDeletions: Equatable, Sendable {
    /// Tracked files that are gone, staged or not, while the last commit still has them.
    public var uncommitted: [String] = []
    /// Files that the commits delete.
    public var files: [String] = []
    /// Variables that the commits delete, as `<file> (<name>)`, encrypted or `config`. One that only moved between the two is not gone.
    public var keys: [String] = []

    /// Whether a person has to look first. A single variable goes along: deleting it has been confirmed, or it was no secret.
    public var needsConfirmation: Bool { !uncommitted.isEmpty || !files.isEmpty || keys.count >= 2 }

    /// In a few words. Nil when nobody has to look.
    public var summary: String? {
        guard needsConfirmation else { return nil }
        let committed = files.isEmpty && keys.isEmpty ? nil : "删 \(files.count) 个文件 / \(keys.count) 个键"
        return [committed, uncommitted.isEmpty ? nil : "工作区有 \(uncommitted.count) 个文件被删但未提交"].compactMap { $0 }.joined(separator: "，")
    }

    static func list(_ names: [String], atMost limit: Int = 20) -> String {
        let shown = names.prefix(limit).map { DisplayText.shortened(DisplayText.plain($0), to: 200) }.joined(separator: "、")
        return names.count > limit ? "\(shown) 等 \(names.count) 个" : shown
    }
}

/// A push that deletes something and that nobody has confirmed.
struct UnconfirmedDeletions: LocalizedError {
    let deletions: VaultDeletions
    var errorDescription: String? { "推送失败：待推送的改动含删除（\(deletions.summary ?? "")），需要重新核对并确认" }
}

/// What there is to push for one vault directory, to be shown before it happens.
public struct PendingPush: Sendable {
    public let vaultName: String
    /// Nil when there is nothing.
    public let push: VaultPush?
    public let count: Int
    public let deletions: VaultDeletions

    /// Line by line, for whoever confirms it.
    public var facts: [String] {
        guard let push else { return [] }
        // An address may stand in place of the name, with a password in it.
        let remote = push.remote.contains(where: "/:".contains) ? "远端" : DisplayText.plain(push.remote)
        let branch = push.remoteBranch.hasPrefix("refs/heads/") ? String(push.remoteBranch.dropFirst("refs/heads/".count)) : push.remoteBranch
        return ["密钥库 \(vaultName) → \(remote) 的 \(DisplayText.plain(branch)) 分支", "待推送 \(count) 个提交"]
            + (deletions.files.isEmpty ? [] : ["删除 \(deletions.files.count) 个文件：\(VaultDeletions.list(deletions.files))"])
            + (deletions.keys.isEmpty ? [] : ["净删 \(deletions.keys.count) 个键：\(VaultDeletions.list(deletions.keys))"])
            + (deletions.uncommitted.isEmpty ? [] : ["工作区另有 \(deletions.uncommitted.count) 个文件被删但未提交，不在这次推送里：\(VaultDeletions.list(deletions.uncommitted))"])
    }

    /// For `keyotter sync`: refuses whatever the caller has not asked for.
    public func requireAllowed(deletions isAllowed: Bool) throws {
        guard deletions.uncommitted.isEmpty else {
            throw KeyOtterError("工作区有 \(deletions.uncommitted.count) 个已跟踪的文件被删但未提交，没有推送：\(VaultDeletions.list(deletions.uncommitted))。请先在密钥库目录里提交，或用 git restore 恢复")
        }
        guard deletions.needsConfirmation, !isAllowed else { return }
        throw KeyOtterError("待推送的改动含删除，没有推送。\(facts.joined(separator: "；"))。核对后执行 keyotter sync -v \(vaultName) --allow-delete（需要 Touch ID），或在菜单栏「云同步」点「立即推送 \(vaultName)…」")
    }
}

/// How a vault directory compares with its remote, as far as known without asking it: new commits there go unnoticed.
public struct VaultSyncStatus: Codable, Equatable, Sendable {
    public enum Place: String, Codable, Sendable {
        /// Nobody has looked yet.
        case unknown
        /// No top level of a repository.
        case notGit
        /// A repository, but with nowhere to push the current branch to.
        case noRemote
        case remote
    }

    public enum State: Sendable { case checking, localNotGit, localNoRemote, pushing, failed, held, pending, synced }

    public let vaultName: String
    public let place: Place
    public let unpushed: Int
    public let isPushing: Bool
    public let failure: String?
    /// Sums up what the commits that wait would delete. Nil when they may go without being looked at.
    public let deletions: String?

    public init(
        vaultName: String, place: Place = .remote, unpushed: Int = 0, isPushing: Bool = false, failure: String? = nil, deletions: String? = nil
    ) {
        self.vaultName = vaultName
        self.place = place
        self.unpushed = unpushed
        self.isPushing = isPushing
        self.failure = failure
        self.deletions = deletions
    }

    /// A failure stays one until it is made up for, also while that is being tried.
    public var state: State {
        if failure != nil { return .failed }
        if isPushing { return .pushing }
        switch place {
        case .unknown: return .checking
        case .notGit: return .localNotGit
        case .noRemote: return .localNoRemote
        case .remote: return unpushed == 0 ? .synced : deletions == nil ? .pending : .held
        }
    }

    public var note: String {
        switch state {
        case .checking: "检查中…"
        case .localNotGit: "仅本地（未初始化 Git）"
        case .localNoRemote: "仅本地（未绑定远端仓库）"
        case .pushing: "正在推送…"
        case .failed: (failure ?? "") + (unpushed > 0 ? "（\(unpushed) 个提交待推送）" : "") + (isPushing ? "，正在推送…" : "")
        case .held: "待确认推送：\(deletions ?? "")，已暂停自动推送（\(unpushed) 个提交待推送）"
        case .pending: "有 \(unpushed) 个提交待推送"
        case .synced: "已与远端同步"
        }
    }

    /// All of them in a few words. What needs the user comes first.
    public static func headline(_ all: [VaultSyncStatus]) -> String {
        let with = { (state: State) in all.filter { $0.state == state } }
        let (failed, held, pending, synced) = (with(.failed), with(.held), with(.pending), with(.synced))
        if let first = failed.first { return failed.count == 1 ? "\(first.vaultName) 同步失败" : "\(failed.count) 个库同步失败" }
        if !with(.pushing).isEmpty { return "正在推送…" }
        if let first = held.first {
            return held.count == 1 ? "\(first.vaultName) 待确认推送（含删除，待推 \(first.unpushed)）" : "\(held.count) 个库待确认推送（含删除）"
        }
        if let first = pending.first { return pending.count == 1 ? "\(first.vaultName) 待推送（\(first.unpushed)）" : "\(pending.count) 个库待推送" }
        if all.isEmpty || !with(.checking).isEmpty { return "检查中…" }
        if synced.isEmpty { return "未绑定远端仓库" }
        return synced.count == all.count ? "已全部同步" : "\(synced.count)/\(all.count) 已同步（\(all.count - synced.count) 个仅本地）"
    }
}

/// Runs the system's `git` without a shell, a terminal or anything from the environment it does not need.
struct GitCommand {
    struct Result {
        let status: Int32
        let output: String
        let errors: String
    }

    static let path = "/usr/bin/git"
    static let maximumOutput = 1 << 20
    let environment: [String: String]

    /// - Parameters:
    ///   - source: what `HOME`, the account name and the SSH agent are taken from.
    ///   - proxy: for commands that use the network.
    init(_ source: [String: String], proxy: [String: String] = [:]) {
        var environment = source.filter { ["HOME", "USER", "LOGNAME", "SSH_AUTH_SOCK"].contains($0.key) }.merging(proxy) { $1 }
        environment["HOME"] = environment["HOME"] ?? userHomeDirectory()
        environment["PATH"] = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"
        // Nobody is there to answer a question.
        environment["GIT_TERMINAL_PROMPT"] = "0"
        environment["GCM_INTERACTIVE"] = "never"
        environment["LC_ALL"] = "C"
        self.environment = environment
    }

    /// Waits for git itself, not for the end of its output: a helper that stays behind, such as a shared SSH
    /// connection, may keep that open for hours. After `timeout`, git and everything it started are terminated.
    func run(_ arguments: [String], in directory: String, timeout: TimeInterval) throws -> Result {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: Self.path)
        process.arguments = ["-C", directory] + arguments
        process.environment = environment
        process.currentDirectoryURL = URL(fileURLWithPath: "/")
        let pipes = [Pipe(), Pipe()]
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = pipes[0]
        process.standardError = pipes[1]
        let exited = DispatchSemaphore(value: 0)
        process.terminationHandler = { _ in exited.signal() }
        try process.run()
        // `Process` puts every child into a group of its own. Looked up now, because the number is of no use once git is gone.
        let pid = process.processIdentifier
        let target = getpgid(pid) == pid ? -pid : pid

        let descriptors = pipes.map(\.fileHandleForReading.fileDescriptor)
        // They close these when they go.
        defer { withExtendedLifetime(pipes) {} }
        for fd in descriptors { _ = fcntl(fd, F_SETFL, O_NONBLOCK) }
        var (collected, isOpen) = ([Data(), Data()], [true, true])
        func drain() {
            var buffer = [UInt8](repeating: 0, count: 16384)
            for index in descriptors.indices where isOpen[index] {
                while true {
                    let count = read(descriptors[index], &buffer, buffer.count)
                    if count < 0, errno == EINTR { continue }
                    if count == 0 { isOpen[index] = false }
                    guard count > 0 else { break }
                    if collected[index].count < Self.maximumOutput { collected[index].append(contentsOf: buffer[..<count]) }
                }
            }
        }
        let deadline = monotonicNow() + timeout
        var hasExited = false
        while !hasExited, monotonicNow() < deadline {
            var polled = descriptors.indices.filter { isOpen[$0] }.map { pollfd(fd: descriptors[$0], events: Int16(POLLIN), revents: 0) }
            if !polled.isEmpty { _ = poll(&polled, nfds_t(polled.count), 20) }
            hasExited = exited.wait(timeout: .now() + (polled.isEmpty ? 0.02 : 0)) == .success
            drain()
        }
        guard hasExited else {
            // Asked first, git removes its lock files. What it started may ignore that and outlive it.
            kill(target, SIGTERM)
            let grace = monotonicNow() + 1
            while kill(target, 0) == 0, monotonicNow() < grace { usleep(20_000) }
            kill(target, SIGKILL)
            throw KeyOtterError("超过 \(Int(timeout.rounded(.up))) 秒未完成，已终止")
        }
        return Result(
            status: process.terminationReason == .exit ? process.terminationStatus : -1,
            output: String(decoding: collected[0], as: UTF8.self), errors: String(decoding: collected[1], as: UTF8.self)
        )
    }
}

/// The Git repository whose top level is a vault directory.
public struct VaultRepository: Sendable {
    public static let pushTimeout: TimeInterval = 20
    static let localTimeout: TimeInterval = 10

    private let root: String
    /// Of this working tree, and the one shared by all working trees of the repository.
    private let gitDirectory: String
    private let commonDirectory: String
    private let environment: [String: String]

    /// Nil unless `directory` is itself the top level of a repository: a vault directory somewhere below one belongs
    /// to a project that must never get a commit from here.
    public init?(_ directory: String, environment: [String: String] = ProcessInfo.processInfo.environment) {
        // Without `.git` it is no top level. Saves starting git, which on a Mac without developer tools asks to install them.
        guard Self.mayExist(in: directory), let root = canonicalPath(directory) else { return nil }
        let command = GitCommand(environment)
        guard let result = try? command.run(
            ["rev-parse", "--show-toplevel", "--git-dir", "--git-common-dir"], in: root, timeout: Self.localTimeout
        ), result.status == 0 else { return nil }
        let lines = result.output.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
        // "" means the same directory, however either of them is spelled.
        guard lines.count == 4, let top = canonicalPath(lines[0]), VaultBinding.relativePath(of: top, below: root) == "" else { return nil }
        let absolute = { (path: String) in canonicalPath(path.hasPrefix("/") ? path : root + "/" + path) }
        guard let gitDirectory = absolute(lines[1]), let commonDirectory = absolute(lines[2]) else { return nil }
        (self.root, self.gitDirectory, self.commonDirectory, self.environment) = (root, gitDirectory, commonDirectory, environment)
    }

    public static func mayExist(in directory: String) -> Bool { RiskPolicy.exists(directory + "/.git") }

    private func git(_ arguments: [String], proxy: [String: String] = [:], timeout: TimeInterval = localTimeout) throws -> GitCommand.Result {
        try GitCommand(environment, proxy: proxy).run(["--literal-pathspecs"] + arguments, in: root, timeout: timeout)
    }

    /// Takes turns with every other KeyOtter process. Locks a directory of the repository, so that no lock file is left in it.
    private func locked<T>(_ directory: String, timeout: TimeInterval, _ body: () throws -> T) throws -> T {
        let fd = open(directory, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        guard fd >= 0 else { throw KeyOtterError.posix("打开 Git 目录") }
        defer { close(fd) }
        try FileLock.acquire(fd, "Git 仓库", timeout: timeout)
        return try body()
    }

    // MARK: Commit

    /// Commits what one write touched and nothing else: neither other changes in the directory nor what the user has staged.
    /// - Returns: whether there was anything to commit, and what to push then, if there is a place for it.
    public func commit(_ change: VaultChange) throws -> (isNew: Bool, push: VaultPush?) {
        guard let relative = VaultBinding.relativePath(of: change.vault, below: root), !relative.isEmpty else { return (false, nil) }
        let touched = (change.touchesFile ? [relative] : []) + (change.touchesSettings ? [RiskPolicy.fileName] : [])
        return try locked(commonDirectory, timeout: Self.localTimeout) {
            try requireRenamedSettings()
            let paths = try committable(touched)
            guard !paths.isEmpty else { return (false, nil) }
            let unfinished = ["MERGE_HEAD", "CHERRY_PICK_HEAD", "REVERT_HEAD", "rebase-merge", "rebase-apply"]
            guard !unfinished.contains(where: { RiskPolicy.exists(gitDirectory + "/" + $0) }) else {
                throw KeyOtterError("提交失败：仓库正在合并或变基")
            }
            // An earlier attempt may have staged the deletion of a file already. `add` does not know such a path any more, `commit` does.
            let present = try paths.filter { try RiskPolicy.exists(root + "/" + $0) || isListed($0, ["ls-files"]) }
            if !present.isEmpty { try require(git(["add", "--"] + present)) }
            let difference = try git(["diff", "--cached", "--quiet", "--"] + paths)
            if difference.status == 0 { return (false, nil) }
            guard difference.status == 1 else { throw Self.commitFailure(difference) }
            // Before the commit: should the user switch branches right now, the other one is not taken for it.
            let branch = try currentBranch()
            // Hooks could add more to the commit, and both they and a signature could wait for someone to answer.
            try require(git(
                ["-c", "core.hooksPath=/dev/null"] + identity() + ["commit", "--quiet", "--no-gpg-sign", "-m", Self.message(for: change, relative), "--only", "--"] + paths
            ))
            return (true, try branch.flatMap(latest))
        }
    }

    /// Leaves out what `.gitignore` excludes and files that git has never seen and that are gone again.
    private func committable(_ touched: [String]) throws -> [String] {
        try touched.filter { path in
            if RiskPolicy.exists(root + "/" + path) { return try !isExcluded(path) }
            // Its deletion may be staged already.
            return try isListed(path, ["ls-files"]) || isCommitted(path)
        }
    }

    /// Whether git would pass over the file at `path`, be it there or not.
    private func isExcluded(_ path: String) throws -> Bool {
        if try isListed(path, ["ls-files"]) { return false }
        // Does not know literal paths, but takes one that starts with "./" as it is.
        let ignored = try GitCommand(environment).run(["check-ignore", "--quiet", "--", "./" + path], in: root, timeout: Self.localTimeout)
        guard ignored.status == 0 || ignored.status == 1 else { throw Self.commitFailure(ignored) }
        return ignored.status == 0
    }

    private func isCommitted(_ path: String) throws -> Bool {
        try git(["rev-parse", "--quiet", "--verify", "HEAD"]).status == 0 && isListed(path, ["ls-tree", "--name-only", "HEAD"])
    }

    /// The settings file had another name before v1.0.0. While git still has that one, in the index or in the last commit, a
    /// commit of single files would publish the new one next to it. Renaming it is the user's own commit to make.
    private func requireRenamedSettings() throws {
        let legacy = RiskPolicy.legacyFileName
        guard try isListed(legacy, ["ls-files"]) || isCommitted(legacy) else { return }
        throw KeyOtterError("检测到旧版 \(legacy) 改名尚未提交，请先执行 git commit 完成迁移（没有用 git mv 改名时，先执行 git add -A -- \(legacy) \(RiskPolicy.fileName)）")
    }

    /// Moving a variable between `.keyotter.json` and its vault changes both files. If git passed over one of them, everyone
    /// who pulls would lose the variable or get it twice. Call this before anything is written.
    public static func requireMovable(
        _ vault: String, _ config: KeyOtterConfig, environment: [String: String] = ProcessInfo.processInfo.environment
    ) throws {
        guard let directory = config.vault(containing: vault)?.path, let repository = VaultRepository(directory, environment: environment),
              let relative = VaultBinding.relativePath(of: vault, below: repository.root), !relative.isEmpty else { return }
        try repository.requireRenamedSettings()
        let excluded: [String]
        do { excluded = try [relative, RiskPolicy.fileName].filter(repository.isExcluded) } catch {
            throw KeyOtterError("无法检查 Git 忽略规则，没有改动任何文件，请稍后重试")
        }
        guard excluded.count == 1 else { return }
        let clean = { DisplayText.shortened(DisplayText.plain($0), to: 200) }
        throw KeyOtterError(
            "\(clean(relative)) 和 \(RiskPolicy.fileName) 的 Git 忽略规则不一致：只有 \(clean(excluded[0])) 被排除，切换等级会导致远端丢键。没有改动任何文件，请先调整 .gitignore"
        )
    }

    /// While git still has a vault that is gone from the directory, it can come back at any time. Forgetting its settings
    /// would make its `asset` variables `standard` by then, here or for whoever pulls.
    public static func requireNotMissing(
        _ vault: String, _ config: KeyOtterConfig, environment: [String: String] = ProcessInfo.processInfo.environment
    ) throws {
        guard let directory = config.vault(containing: vault)?.path, mayExist(in: directory), try !RiskPolicy.isPresent(vault) else { return }
        let isTracked: Bool
        do {
            guard let repository = VaultRepository(directory, environment: environment),
                  let relative = VaultBinding.relativePath(of: vault, below: repository.root) else { throw KeyOtterError("无法读取 Git 仓库") }
            isTracked = try repository.isListed(relative, ["ls-files"]) || repository.isCommitted(relative)
        } catch { throw KeyOtterError("无法确认 Git 里是否还有这个加密文件，没有删除，请稍后重试") }
        guard isTracked else { return }
        throw KeyOtterError(
            "加密文件不在工作区，但 Git 仍跟踪它，没有删除：\(DisplayText.plain(vault))。请先用 git restore 恢复它（已暂存的删除要加 --staged --worktree），或提交它的删除，再执行 keyotter rm"
        )
    }

    private func isListed(_ path: String, _ command: [String]) throws -> Bool {
        let result = try git(command + ["-z", "--", path])
        guard result.status == 0 else { throw Self.commitFailure(result) }
        return result.output.split(separator: "\0").contains { $0 == path }
    }

    private func identity() throws -> [String] {
        let isKnown = try ["user.name", "user.email"].allSatisfy {
            let value = try git(["config", "--get", $0])
            return value.status == 0 && !value.output.allSatisfy(\.isWhitespace)
        }
        return isKnown ? [] : ["-c", "user.name=KeyOtter", "-c", "user.email=keyotter@localhost"]
    }

    static func message(for change: VaultChange, _ relative: String) -> String {
        let clean = { DisplayText.shortened(DisplayText.plain($0), to: 200) }
        return "keyotter: \(change.action.rawValue) \(clean(relative))" + (change.key.map { " (\(clean($0)))" } ?? "")
    }

    private func require(_ result: GitCommand.Result) throws {
        guard result.status == 0 else { throw Self.commitFailure(result) }
    }

    /// What git wrote is never passed on: it can quote the address of the remote, and that can hold a password.
    private static func commitFailure(_ result: GitCommand.Result) -> KeyOtterError {
        let isBusy = result.errors.contains("index.lock") || result.errors.contains("cannot lock ref")
        return KeyOtterError("提交失败：" + (isBusy ? "另一个 Git 操作正在进行" : "git 退出码 \(result.status)"))
    }

    // MARK: Push

    private struct Remote {
        let name: String
        let branch: String
        /// The local copy of the remote branch, which may not exist yet.
        let tracking: String
    }

    private func currentBranch() throws -> String? {
        try answer(["symbolic-ref", "--quiet", "HEAD"]).first.flatMap { $0.hasPrefix("refs/heads/") ? $0 : nil }
    }

    /// The upstream of `reference`, or else the branch of the same name in `origin`. Nil without either, and when the
    /// upstream is another branch of this same repository: that one is not published from here.
    private func remote(of reference: String) throws -> Remote? {
        let name = String(reference.dropFirst("refs/heads/".count))
        let upstream = try answer(["config", "--get-all", "branch.\(name).remote"]).last
        if upstream == "." { return nil }
        if let upstream, let branch = try answer(["config", "--get-all", "branch.\(name).merge"]).first {
            // An address may stand in place of a name.
            guard try upstream.contains(where: "/:".contains) || !answer(["config", "--get-all", "remote.\(upstream).url"]).isEmpty else { return nil }
            return Remote(name: upstream, branch: branch, tracking: try answer(["for-each-ref", "--format=%(upstream)", reference]).first ?? "")
        }
        guard try !answer(["config", "--get", "remote.origin.url"]).isEmpty else { return nil }
        return Remote(name: "origin", branch: reference, tracking: "refs/remotes/origin/" + name)
    }

    /// The lines that git answers with, none when it says that there is nothing. Not being able to tell is an error.
    private func answer(_ arguments: [String]) throws -> [String] {
        let result = try git(arguments)
        guard result.status == 0 || result.status == 1 else { throw KeyOtterError("推送失败：无法读取分支和上游，git 退出码 \(result.status)") }
        return result.status == 0 ? result.output.split(separator: "\n").map(String.init) : []
    }

    /// Commits that the remote does not have, as far as known without asking it. Nil when there is no place to push them to.
    public func unpushedCount() throws -> Int? {
        guard let branch = try currentBranch(), let remote = try remote(of: branch) else { return nil }
        guard try git(["rev-parse", "--quiet", "--verify", "HEAD"]).status == 0 else { return 0 }
        let isKnown = try !remote.tracking.isEmpty && git(["rev-parse", "--quiet", "--verify", remote.tracking]).status == 0
        let result = try git(["rev-list", "--count", "HEAD"] + (isKnown ? ["^" + remote.tracking] : ["--not", "--remotes=" + remote.name]))
        guard result.status == 0, let count = Int(result.output.trimmingCharacters(in: .newlines)) else {
            throw KeyOtterError("无法读取提交记录：git 退出码 \(result.status)")
        }
        return count
    }

    /// The latest commit of the branch that is checked out now. Nil when there is no place for it.
    public func currentPush() throws -> VaultPush? {
        try locked(commonDirectory, timeout: Self.localTimeout) { try currentBranch().flatMap(latest) }
    }

    private func latest(of branch: String) throws -> VaultPush? {
        guard let remote = try remote(of: branch), let commit = try answer(["rev-parse", "--quiet", "--verify", branch]).first else { return nil }
        return VaultPush(commit: commit, branch: branch, remote: remote.name, remoteBranch: remote.branch)
    }

    public enum Standing: Sendable {
        case pending
        /// The remote has it, e.g. because a later push has taken it along.
        case published
        /// The user has since undone the commit, removed the remote or chosen another upstream.
        case obsolete
    }

    func standing(of push: VaultPush) throws -> Standing {
        guard let remote = try remote(of: push.branch), (remote.name, remote.branch) == (push.remote, push.remoteBranch) else { return .obsolete }
        let isPart = { (reference: String) in try git(["merge-base", "--is-ancestor", push.commit, reference]).status == 0 }
        if try !remote.tracking.isEmpty && isPart(remote.tracking) { return .published }
        return try isPart(push.branch) ? .pending : .obsolete
    }

    /// Pushes that commit and what comes before it, whatever is checked out. Does nothing when it is not pending any more.
    /// - Parameter confirmed: the deletions that a person has agreed to. With any others, nothing is pushed.
    /// - Returns: how it stood before. Only what was pending has been pushed.
    @discardableResult
    public func push(_ push: VaultPush, confirmed: VaultDeletions? = nil, timeout: TimeInterval = pushTimeout) throws -> Standing {
        // One that is still running may take all of its time first.
        try locked(commonDirectory + "/objects", timeout: timeout + 5) {
            let standing = try standing(of: push)
            guard standing == .pending else { return standing }
            let found = try deletions(of: push)
            guard !found.needsConfirmation || found == confirmed else { throw UnconfirmedDeletions(deletions: found) }
            let result: GitCommand.Result
            do {
                result = try git(["push", "--quiet", "--", push.remote, push.commit + ":" + push.remoteBranch], proxy: SystemProxy.environment(), timeout: timeout)
            } catch let error as KeyOtterError { throw KeyOtterError("推送失败：\(error.message)") }
            guard result.status != 0 else { return standing }
            throw KeyOtterError("推送失败：" + Self.reason(result))
        }
    }

    // MARK: Deletions

    /// What pushing would delete, compared with the remote as far as it is known here.
    /// - Parameter push: nil to look at the directory only.
    public func deletions(of push: VaultPush?) throws -> VaultDeletions {
        let gone = ["diff", "--name-only", "-z", "--no-renames", "--diff-filter=D"]
        var result = VaultDeletions()
        result.uncommitted = Set(try names(gone + ["--"]) + names(gone + ["--cached", "--"])).sorted()
        guard let push, let remote = try remote(of: push.branch) else { return result }
        guard let baseline = try baseline(remote) else {
            // Nothing to compare with, so any deletion on the way here counts. `-m` looks into merges as well.
            result.files = Set(try names(["log", "-m", "--format=", "--name-only", "-z", "--no-renames", "--diff-filter=D", push.commit, "--"])).sorted()
            return result
        }
        result.files = try names(gone + [baseline, push.commit, "--"]).sorted()
        let changed = try names(["diff", "--name-only", "-z", "--no-renames", "--diff-filter=MTD", baseline, push.commit, "--"])
        result.keys = try deletedKeys(in: changed, from: baseline, to: push.commit)
        return result
    }

    /// The commit that the remote branch was last seen at.
    private func baseline(_ remote: Remote) throws -> String? {
        let usual = remote.branch.hasPrefix("refs/heads/") ? "refs/remotes/\(remote.name)/" + remote.branch.dropFirst("refs/heads/".count) : ""
        for reference in [remote.tracking, usual] where !reference.isEmpty {
            if let commit = try answer(["rev-parse", "--quiet", "--verify", reference + "^{commit}"]).first { return commit }
        }
        return nil
    }

    /// Reads names only, without decrypting anything.
    private func deletedKeys(in changed: [String], from old: String, to new: String) throws -> [String] {
        let isPolicyChanged = changed.contains(RiskPolicy.fileName)
        let oldConfigs = isPolicyChanged ? try configKeys(at: old) : [:]
        let newConfigs = try configKeys(at: new)
        var gone: [String] = []
        for file in Set(changed).union(oldConfigs.keys).sorted() where file != RiskPolicy.fileName {
            guard let format = try? VaultFormat(path: file) else { continue }
            let encrypted = { (commit: String) in try contents(of: file, at: commit).flatMap { try? SopsKeyParser.keys(in: $0, format: format) } ?? [] }
            var before = oldConfigs[file] ?? []
            if changed.contains(file) { try before.formUnion(encrypted(old)) }
            // One that cannot be read any more has lost all of them.
            let missing = before.subtracting(newConfigs[file] ?? [])
            guard !missing.isEmpty else { continue }
            gone += try missing.subtracting(encrypted(new)).sorted().map { "\(file) (\($0))" }
        }
        return gone
    }

    private func configKeys(at commit: String) throws -> [String: Set<String>] {
        guard let data = try contents(of: RiskPolicy.fileName, at: commit),
              let configs = (try? JSONSerialization.jsonObject(with: data) as? [String: Any])?["configs"] as? [String: [String: Any]] else { return [:] }
        return configs.mapValues { Set($0.keys) }
    }

    /// Nil when that commit has no such file. The caller must not repeat what is in it.
    private func contents(of file: String, at commit: String) throws -> Data? {
        guard try !names(["ls-tree", "--name-only", "-z", commit, "--", file]).isEmpty else { return nil }
        let result = try git(["cat-file", "blob", commit + ":" + file])
        guard result.status == 0 else { throw KeyOtterError("推送失败：无法核对待推送的删除改动，git 退出码 \(result.status)") }
        return Data(result.output.utf8)
    }

    /// The file names that git lists. A list that may not be complete is an error, never an empty one.
    private func names(_ arguments: [String]) throws -> [String] {
        let result = try git(arguments)
        guard result.status == 0, result.output.utf8.count < GitCommand.maximumOutput else {
            throw KeyOtterError("推送失败：无法核对待推送的删除改动，git 退出码 \(result.status)")
        }
        return result.output.split(separator: "\0").map(String.init)
    }

    private static func reason(_ result: GitCommand.Result) -> String {
        let has = { (parts: [String]) in parts.contains { result.errors.localizedCaseInsensitiveContains($0) } }
        if has(["fetch first", "non-fast-forward"]) { return "远端有新提交，请先拉取合并" }
        if has(["could not resolve host", "connection refused", "timed out", "network is unreachable", "failed to connect", "couldn't connect"]) {
            return "无法连接远端"
        }
        if has(["permission denied", "authentication failed", "could not read username", "could not read password", "host key verification failed"]) {
            return "没有远端的访问权限"
        }
        if has(["must have verified signatures", "commit must be signed"]) { return "远端要求提交签名，自动提交没有签名" }
        if has(["does not appear to be a git repository", "repository not found", "does not exist"]) { return "找不到远端仓库" }
        return "git 退出码 \(result.status)"
    }
}

/// Commits what the app or the CLI wrote and pushes it in the background. A write that is done stays done, whatever
/// happens here: how it went is only remembered, for the menu and `keyotter status`.
public final class VaultGitSync: @unchecked Sendable {
    private struct State: Equatable {
        var place = VaultSyncStatus.Place.unknown
        /// Writes that could not be committed, and why.
        var uncommitted: [VaultChange] = []
        var commitFailure: String?
        var unpushed = 0
        var isPushing = false
        /// Of the branch that is checked out, as in `VaultSyncStatus`.
        var deletions: String?
        /// The latest of each branch.
        var waiting: [VaultPush] = []
        /// They keep their branch, so that trying again does not publish another one.
        var failed: [FailedPush] = []

        /// Not being able to look must not pass for being in step.
        var readFailure: String?

        /// A commit that is missing matters more, and pushing does not bring it back.
        var failure: String? { commitFailure ?? failed.last?.reason ?? readFailure }
    }

    private struct FailedPush: Equatable {
        let push: VaultPush
        let reason: String
    }

    /// Called off the main thread whenever `statuses` may have changed.
    var onChange: (@Sendable () -> Void)?
    private let environment: [String: String]
    private let pushTimeout: TimeInterval
    private let lock = NSLock()
    /// By canonical vault directory.
    private var states: [String: State] = [:]
    /// Held from a commit until its push is in line, so that an older one never replaces a newer one there.
    private let turn = NSLock()
    /// Held from looking at a repository until that is taken down, so that an older look never replaces a newer one.
    private let looking = NSLock()

    public init(environment: [String: String] = ProcessInfo.processInfo.environment, pushTimeout: TimeInterval = VaultRepository.pushTimeout) {
        self.environment = environment
        self.pushTimeout = pushTimeout
    }

    func statuses(_ config: KeyOtterConfig) -> [VaultSyncStatus] {
        let states = lock.withLock { self.states }
        return config.allVaults.map { vault in
            let state = states[Self.root(of: vault)] ?? State()
            return VaultSyncStatus(
                vaultName: vault.name, place: state.place, unpushed: state.unpushed, isPushing: state.isPushing, failure: state.failure, deletions: state.deletions
            )
        }
    }

    /// Runs git, so not to be called with `lock` held. What it returns only takes down the result.
    private static func look(at repository: VaultRepository?, _ root: String) -> (inout State) -> Void {
        guard let repository else {
            // One that is there but cannot be read is no reason to call the directory a plain one.
            guard VaultRepository.mayExist(in: root) else { return { $0 = State(place: .notGit) } }
            return { $0.readFailure = "无法读取 Git 仓库" }
        }
        do {
            let count = try repository.unpushedCount()
            let deletions = try (count ?? 0) > 0 ? repository.currentPush().flatMap { try repository.deletions(of: $0).summary } : nil
            return { ($0.place, $0.unpushed, $0.deletions, $0.readFailure) = (count == nil ? .noRemote : .remote, count ?? 0, deletions, nil) }
        } catch {
            let reason = error.localizedDescription
            return { $0.readFailure = reason }
        }
    }

    private static func root(of vault: VaultBinding) -> String { canonicalPath(vault.path) ?? vault.path }

    private func update(_ root: String, _ change: (inout State) -> Void) {
        let isChanged = lock.withLock {
            let before = states[root] ?? State()
            var state = before
            change(&state)
            states[root] = state
            return state != before
        }
        if isChanged { onChange?() }
    }

    func requireMovable(_ vault: String, _ config: KeyOtterConfig) throws {
        try VaultRepository.requireMovable(vault, config, environment: environment)
    }

    func requireNotMissing(_ vault: String, _ config: KeyOtterConfig) throws {
        try VaultRepository.requireNotMissing(vault, config, environment: environment)
    }

    /// Commits a finished write before returning, and leaves pushing it to the background.
    /// - Parameter pushes: false to only commit. A later push takes the commit along.
    /// - Returns: what to tell the caller when the push has to wait for a person.
    @discardableResult
    func record(_ change: VaultChange, _ config: KeyOtterConfig, pushes: Bool = true) -> String? {
        guard let vault = config.vault(containing: change.vault) else { return nil }
        let root = Self.root(of: vault)
        guard let repository = VaultRepository(root, environment: environment) else { return nil }
        return turn.withLock {
            guard let push = commit([change], in: repository, root), pushes else { return nil }
            let state = lock.withLock { states[root] ?? State() }
            // One that still runs may settle it, so then the push gets in line and is looked at when its turn comes.
            if let deletions = state.deletions, !state.isPushing { return Self.notice(deletions, vault.name) }
            self.push([push], repository, root)
            return nil
        }
    }

    public static func notice(_ deletions: String, _ vaultName: String) -> String {
        "已在本地提交，自动推送已暂停（\(deletions)）。核对后执行 keyotter sync -v \(vaultName)，或在菜单栏「云同步」点「立即推送 \(vaultName)…」"
    }

    /// Commits earlier writes that failed, and tells what is left to push of the branch that is checked out.
    public func pending(_ vault: VaultBinding) throws -> PendingPush {
        let (repository, root) = try repository(of: vault)
        try turn.withLock {
            _ = commit([], in: repository, root)
            if let failure = lock.withLock({ states[root]?.commitFailure }) { throw KeyOtterError(failure) }
        }
        let latest = try repository.currentPush()
        let standing = try latest.map(repository.standing)
        // Having nowhere to go must not pass for having nothing to push.
        guard let count = try repository.unpushedCount(), standing != .obsolete else { throw Self.obsolete }
        let push = standing == .pending ? latest : nil
        return PendingPush(vaultName: vault.name, push: push, count: push == nil ? 0 : count, deletions: try repository.deletions(of: push))
    }

    private static let obsolete = KeyOtterError("推送失败：远端缺失、没有上游，或分支已有变动，没有推送。请核对后重新执行 keyotter sync")

    /// Pushes before returning.
    /// - Parameter isConfirmed: whether a person has agreed to exactly the deletions in `pending`.
    /// - Returns: how many commits went. None when the remote has them already; when they have nowhere to go, this throws.
    public func push(_ pending: PendingPush, of vault: VaultBinding, isConfirmed: Bool) throws -> Int {
        guard let push = pending.push else { return 0 }
        let (repository, root) = try repository(of: vault)
        let result = Result { try repository.push(push, confirmed: isConfirmed ? pending.deletions : nil, timeout: pushTimeout) }
        settle(push, result, repository, root)
        switch try result.get() {
        case .pending: return pending.count
        case .published: return 0
        case .obsolete: throw Self.obsolete
        }
    }

    private func repository(of vault: VaultBinding) throws -> (VaultRepository, String) {
        let root = Self.root(of: vault)
        guard let repository = VaultRepository(root, environment: environment) else {
            throw KeyOtterError(VaultRepository.mayExist(in: root) ? "无法读取 Git 仓库" : "仅本地（未初始化 Git）")
        }
        return (repository, root)
    }

    /// Takes down how a push went.
    private func settle(_ push: VaultPush, _ result: Result<VaultRepository.Standing, Error>, _ repository: VaultRepository, _ root: String) {
        var failure: String?
        if case .failure(let error) = result { failure = error.localizedDescription }
        // Waiting for a person is no failure. But the state only tells of the branch that is checked out.
        if case .failure(is UnconfirmedDeletions) = result, (try? repository.currentPush())?.branch == push.branch { failure = nil }
        looking.withLock {
            let look = Self.look(at: repository, root)
            update(root) {
                look(&$0)
                $0.failed.removeAll { $0.push.hasSameTarget(as: push) }
                if let failure { $0.failed.append(FailedPush(push: push, reason: failure)) }
            }
        }
    }

    /// Commits earlier writes that failed as well.
    /// - Returns: what to push when there is a new commit.
    private func commit(_ changes: [VaultChange], in repository: VaultRepository, _ root: String) -> VaultPush? {
        let earlier = lock.withLock {
            defer { states[root]?.uncommitted = [] }
            return states[root]?.uncommitted ?? []
        }
        var (failed, failure, push) = ([VaultChange](), String?.none, VaultPush?.none)
        for change in earlier + changes {
            do {
                push = try repository.commit(change).push ?? push
            } catch {
                if !failed.contains(change) { failed.append(change) }
                failure = error.localizedDescription
            }
        }
        looking.withLock {
            let look = Self.look(at: repository, root)
            update(root) {
                $0.uncommitted += failed
                $0.commitFailure = failure
                look(&$0)
            }
        }
        return push
    }

    private func push(_ pushes: [VaultPush], _ repository: VaultRepository, _ root: String) {
        guard !pushes.isEmpty else { return }
        var isRunning = false
        update(root) { state in
            for push in pushes { state.waiting = state.waiting.filter { !$0.hasSameTarget(as: push) } + [push] }
            (isRunning, state.isPushing) = (state.isPushing, true)
        }
        guard !isRunning else { return }
        DispatchQueue.global(qos: .utility).async { [self] in
            while let push = nextPush(root) {
                settle(push, Result { try repository.push(push, timeout: pushTimeout) }, repository, root)
            }
        }
    }

    private func nextPush(_ root: String) -> VaultPush? {
        var next: VaultPush?
        update(root) {
            next = $0.waiting.isEmpty ? nil : $0.waiting.removeFirst()
            $0.isPushing = next != nil
        }
        return next
    }

    /// Commits again what failed before, and pushes again what failed to be pushed. Only when neither is left, this is about
    /// commits that nobody has tried to push yet, and the branch that is checked out goes. Returns at once.
    func retry(_ vaultName: String, _ config: KeyOtterConfig) {
        guard let vault = config.allVaults.first(where: { $0.name == vaultName }) else { return }
        let root = Self.root(of: vault)
        DispatchQueue.global(qos: .userInitiated).async { [self] in
            guard let repository = VaultRepository(root, environment: environment) else {
                return looking.withLock { update(root, Self.look(at: nil, root)) }
            }
            turn.withLock {
                let committed = commit([], in: repository, root)
                var (pushes, isComplete) = lock.withLock { (states[root]?.failed.map(\.push) ?? [], states[root]?.uncommitted.isEmpty != false) }
                do {
                    // With a commit still missing, the branch may be one that has nothing to do with it.
                    if isComplete, let current = try committed ?? repository.currentPush(),
                       committed != nil || pushes.isEmpty || pushes.contains(where: current.hasSameTarget) { pushes.append(current) }
                } catch { update(root) { $0.commitFailure = $0.commitFailure ?? error.localizedDescription } }
                push(pushes, repository, root)
            }
        }
    }

    /// Looks at the repositories again: the user may have pushed by hand, or the CLI may have written without the app.
    func refresh(_ config: KeyOtterConfig) {
        for vault in config.allVaults {
            let root = Self.root(of: vault)
            looking.withLock {
                let before = lock.withLock { states[root] ?? State() }
                let repository = VaultRepository(root, environment: environment)
                let look = Self.look(at: repository, root)
                let settled = before.failed.filter { (try? repository?.standing(of: $0.push)).map { $0 != .pending } == true }
                update(root) {
                    look(&$0)
                    // When a commit or a push came in between, what failed is for that one to tell.
                    guard ($0.failed, $0.uncommitted, $0.commitFailure, $0.waiting, $0.isPushing)
                        == (before.failed, before.uncommitted, before.commitFailure, before.waiting, before.isPushing) else { return }
                    $0.failed.removeAll(where: settled.contains)
                    if $0.uncommitted.isEmpty { $0.commitFailure = nil }
                }
            }
        }
    }
}
