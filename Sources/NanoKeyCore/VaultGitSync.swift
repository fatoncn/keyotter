import Darwin
import Foundation

/// The files that one finished write touched. Names only, never a value.
public struct VaultChange: Codable, Equatable, Sendable {
    public enum Action: String, Codable, Sendable { case set, meta, risk }
    public let action: Action
    /// Canonical, also when the file is gone or was never there.
    public let vault: String
    public let key: String?
    let touchesFile: Bool
    /// `.nanokey.json`, which holds levels, names and `config` values.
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

    /// Whether this names one certain commit and two branches in full, and nothing that git would have to look up or could
    /// take for an option.
    public var isExact: Bool {
        let isCommit = [40, 64].contains(commit.utf8.count) && commit.utf8.allSatisfy { UInt8(ascii: "0")...UInt8(ascii: "9") ~= $0 || UInt8(ascii: "a")...UInt8(ascii: "f") ~= $0 }
        return isCommit && !remote.isEmpty && !remote.hasPrefix("-") && [branch, remoteBranch].allSatisfy(Self.isBranch)
    }

    /// By the rules of git itself, which also leave room for names in any language.
    private static func isBranch(_ name: String) -> Bool {
        guard name.hasPrefix("refs/heads/"), !name.hasPrefix("refs/heads/-"), !name.contains("\0") else { return false }
        return (try? GitCommand([:]).run(["check-ref-format", name], in: "/", timeout: VaultRepository.localTimeout).status) == 0
    }

    func hasSameTarget(as other: VaultPush) -> Bool {
        (branch, remote, remoteBranch) == (other.branch, other.remote, other.remoteBranch)
    }
}

/// How the repository of a vault directory compares with its remote, when there is something to say about it.
public struct VaultSyncStatus: Codable, Equatable, Sendable {
    public let vaultName: String
    public let unpushed: Int
    public let isPushing: Bool
    public let failure: String?

    public init(vaultName: String, unpushed: Int, isPushing: Bool = false, failure: String? = nil) {
        self.vaultName = vaultName
        self.unpushed = unpushed
        self.isPushing = isPushing
        self.failure = failure
    }

    public var note: String {
        let count = unpushed > 0 ? "\(unpushed) 个提交未推送" : nil
        let state = isPushing ? "正在推送" : failure
        return [count, state].compactMap { $0 }.joined(separator: "，")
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
    private static let maximumOutput = 1 << 20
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
    func run(_ arguments: [String], in directory: String, input: String? = nil, timeout: TimeInterval) throws -> Result {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: Self.path)
        process.arguments = ["-C", directory] + arguments
        process.environment = environment
        process.currentDirectoryURL = URL(fileURLWithPath: "/")
        let (stdin, pipes) = (Pipe(), [Pipe(), Pipe()])
        process.standardInput = input == nil ? FileHandle.nullDevice : stdin
        process.standardOutput = pipes[0]
        process.standardError = pipes[1]
        let exited = DispatchSemaphore(value: 0)
        process.terminationHandler = { _ in exited.signal() }
        try process.run()
        // `Process` puts every child into a group of its own. Looked up now, because the number is of no use once git is gone.
        let pid = process.processIdentifier
        let target = getpgid(pid) == pid ? -pid : pid
        if let input {
            // A few paths at most, which always fit into the pipe.
            _ = fcntl(stdin.fileHandleForWriting.fileDescriptor, F_SETNOSIGPIPE, 1)
            try? stdin.fileHandleForWriting.write(contentsOf: Data(input.utf8))
            try? stdin.fileHandleForWriting.close()
        }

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
            throw NanoKeyError("超过 \(Int(timeout.rounded(.up))) 秒未完成，已终止")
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

    /// Takes turns with every other NanoKey process. Locks a directory of the repository, so that no lock file is left in it.
    private func locked<T>(_ directory: String, timeout: TimeInterval, _ body: () throws -> T) throws -> T {
        let fd = open(directory, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        guard fd >= 0 else { throw NanoKeyError.posix("打开 Git 目录") }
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
            let (paths, excluded) = try sorted(touched)
            guard !paths.isEmpty else { return (false, nil) }
            let unfinished = ["MERGE_HEAD", "CHERRY_PICK_HEAD", "REVERT_HEAD", "rebase-merge", "rebase-apply"]
            guard !unfinished.contains(where: { RiskPolicy.exists(gitDirectory + "/" + $0) }) else {
                throw NanoKeyError("提交失败：仓库正在合并或变基")
            }
            // A name without its variable is of no use to anyone else.
            if let missing = excluded.first, try hasChanges(paths) {
                let name = DisplayText.shortened(DisplayText.plain(missing), to: 200)
                throw NanoKeyError("提交失败：\(name) 被 .gitignore 排除，相关改动都没有提交")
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

    /// What can be committed and what `.gitignore` excludes. Leaves out files that git has never seen and that are gone again.
    private func sorted(_ touched: [String]) throws -> (paths: [String], excluded: [String]) {
        var (paths, excluded) = ([String](), [String]())
        for path in touched {
            let exists = RiskPolicy.exists(root + "/" + path)
            // Its deletion may be staged already.
            let isKnown = try !exists && (isListed(path, ["ls-files"]) || isCommitted(path))
            if try !isKnown && isExcluded(path) { excluded.append(path) } else if exists || isKnown { paths.append(path) }
        }
        return (paths, excluded)
    }

    /// Whether git would pass over the file at `path`, be it there or not.
    private func isExcluded(_ path: String) throws -> Bool {
        if try isListed(path, ["ls-files"]) { return false }
        // Does not know literal paths, but takes one that starts with "./" as it is.
        let ignored = try GitCommand(environment).run(
            ["check-ignore", "--quiet", "--stdin", "-z"], in: root, input: "./" + path + "\0", timeout: Self.localTimeout
        )
        guard ignored.status == 0 || ignored.status == 1 else { throw Self.commitFailure(ignored) }
        return ignored.status == 0
    }

    private func isCommitted(_ path: String) throws -> Bool {
        try git(["rev-parse", "--quiet", "--verify", "HEAD"]).status == 0 && isListed(path, ["ls-tree", "--name-only", "HEAD"])
    }

    /// Moving a variable between `.nanokey.json` and its vault changes both files. If git passed over one of them, everyone
    /// who pulls would lose the variable or get it twice. Call this before anything is written.
    public static func requireMovable(
        _ vault: String, _ config: NanoKeyConfig, environment: [String: String] = ProcessInfo.processInfo.environment
    ) throws {
        guard let directory = config.vault(containing: vault)?.path, let repository = VaultRepository(directory, environment: environment),
              let relative = VaultBinding.relativePath(of: vault, below: repository.root), !relative.isEmpty else { return }
        let excluded: [String]
        do { excluded = try [relative, RiskPolicy.fileName].filter(repository.isExcluded) } catch {
            throw NanoKeyError("无法检查 Git 忽略规则，没有改动任何文件，请稍后重试")
        }
        guard excluded.count == 1 else { return }
        let clean = { DisplayText.shortened(DisplayText.plain($0), to: 200) }
        throw NanoKeyError(
            "\(clean(relative)) 和 \(RiskPolicy.fileName) 的 Git 忽略规则不一致：只有 \(clean(excluded[0])) 被排除，切换等级会导致远端丢键。没有改动任何文件，请先调整 .gitignore"
        )
    }

    private func hasChanges(_ paths: [String]) throws -> Bool {
        let result = try git(["status", "--porcelain", "--untracked-files=all", "--"] + paths)
        guard result.status == 0 else { throw Self.commitFailure(result) }
        return !result.output.isEmpty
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
        return isKnown ? [] : ["-c", "user.name=NanoKey", "-c", "user.email=nanokey@localhost"]
    }

    static func message(for change: VaultChange, _ relative: String) -> String {
        let clean = { DisplayText.shortened(DisplayText.plain($0), to: 200) }
        return "nanokey: \(change.action.rawValue) \(clean(relative))" + (change.key.map { " (\(clean($0)))" } ?? "")
    }

    private func require(_ result: GitCommand.Result) throws {
        guard result.status == 0 else { throw Self.commitFailure(result) }
    }

    /// What git wrote is never passed on: it can quote the address of the remote, and that can hold a password.
    private static func commitFailure(_ result: GitCommand.Result) -> NanoKeyError {
        let isBusy = result.errors.contains("index.lock") || result.errors.contains("cannot lock ref")
        return NanoKeyError("提交失败：" + (isBusy ? "另一个 Git 操作正在进行" : "git 退出码 \(result.status)"))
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
            return Remote(name: upstream, branch: branch, tracking: try answer(["for-each-ref", "--format=%(upstream)", reference]).first ?? "")
        }
        guard try !answer(["config", "--get", "remote.origin.url"]).isEmpty else { return nil }
        return Remote(name: "origin", branch: reference, tracking: "refs/remotes/origin/" + name)
    }

    /// The lines that git answers with, none when it says that there is nothing. Not being able to tell is an error.
    private func answer(_ arguments: [String]) throws -> [String] {
        let result = try git(arguments)
        guard result.status == 0 || result.status == 1 else { throw NanoKeyError("推送失败：无法读取分支和上游，git 退出码 \(result.status)") }
        return result.status == 0 ? result.output.split(separator: "\n").map(String.init) : []
    }

    /// Commits that the remote does not have, as far as known without asking it.
    public func unpushedCount() throws -> Int {
        guard let branch = try currentBranch(), let remote = try remote(of: branch), try git(["rev-parse", "--quiet", "--verify", "HEAD"]).status == 0
        else { return 0 }
        let isKnown = try !remote.tracking.isEmpty && git(["rev-parse", "--quiet", "--verify", remote.tracking]).status == 0
        let result = try git(["rev-list", "--count", "HEAD"] + (isKnown ? ["^" + remote.tracking] : ["--not", "--remotes=" + remote.name]))
        guard result.status == 0, let count = Int(result.output.trimmingCharacters(in: .newlines)) else {
            throw NanoKeyError("无法读取提交记录：git 退出码 \(result.status)")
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

    /// Not when a later push has taken it along, nor when the user has since undone the commit or chosen another upstream.
    func isPending(_ push: VaultPush) throws -> Bool {
        guard let remote = try remote(of: push.branch), (remote.name, remote.branch) == (push.remote, push.remoteBranch) else { return false }
        let isPart = { (reference: String) in try git(["merge-base", "--is-ancestor", push.commit, reference]).status == 0 }
        return try isPart(push.branch) && (remote.tracking.isEmpty || !isPart(remote.tracking))
    }

    /// Pushes that commit and what comes before it, whatever is checked out. Does nothing when it is not pending any more.
    public func push(_ push: VaultPush, timeout: TimeInterval = pushTimeout) throws {
        // One that is still running may take all of its time first.
        try locked(commonDirectory + "/objects", timeout: timeout + 5) {
            guard try isPending(push) else { return }
            let result: GitCommand.Result
            do {
                result = try git(["push", "--quiet", "--", push.remote, push.commit + ":" + push.remoteBranch], proxy: SystemProxy.environment(), timeout: timeout)
            } catch let error as NanoKeyError { throw NanoKeyError("推送失败：\(error.message)") }
            guard result.status != 0 else { return }
            throw NanoKeyError("推送失败：" + Self.reason(result))
        }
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
/// happens here: problems are only remembered, for the menu and `nanokey status`.
public final class VaultGitSync: @unchecked Sendable {
    private struct State: Equatable {
        /// Writes that could not be committed, and why.
        var uncommitted: [VaultChange] = []
        var commitFailure: String?
        var unpushed = 0
        var isPushing = false
        /// The latest of each branch.
        var waiting: [VaultPush] = []
        /// They keep their branch, so that trying again does not publish another one.
        var failed: [FailedPush] = []

        /// A commit that is missing matters more, and pushing does not bring it back.
        var failure: String? { commitFailure ?? failed.last?.reason }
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
    private var turns: [String: NSLock] = [:]

    init(environment: [String: String] = ProcessInfo.processInfo.environment, pushTimeout: TimeInterval = VaultRepository.pushTimeout) {
        self.environment = environment
        self.pushTimeout = pushTimeout
    }

    func statuses(_ config: NanoKeyConfig) -> [VaultSyncStatus] {
        let states = lock.withLock { self.states }
        return config.allVaults.compactMap { vault in
            guard let state = states[Self.root(of: vault)], state.failure != nil || state.unpushed > 0 else { return nil }
            return VaultSyncStatus(vaultName: vault.name, unpushed: state.unpushed, isPushing: state.isPushing, failure: state.failure)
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

    private func inTurn(_ root: String, _ body: () -> Void) {
        let turn = lock.withLock {
            let turn = turns[root] ?? NSLock()
            turns[root] = turn
            return turn
        }
        turn.withLock(body)
    }

    func requireMovable(_ vault: String, _ config: NanoKeyConfig) throws {
        try VaultRepository.requireMovable(vault, config, environment: environment)
    }

    /// Commits a finished write before returning, and leaves pushing it to the background.
    func record(_ change: VaultChange, _ config: NanoKeyConfig) {
        guard let vault = config.vault(containing: change.vault) else { return }
        let root = Self.root(of: vault)
        guard let repository = VaultRepository(root, environment: environment) else { return }
        inTurn(root) { push([commit([change], in: repository, root)].compactMap { $0 }, repository, root) }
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
        let unpushed = try? repository.unpushedCount()
        update(root) {
            $0.uncommitted += failed
            $0.commitFailure = failure
            $0.unpushed = unpushed ?? $0.unpushed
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
                var failure: String?
                do { try repository.push(push, timeout: pushTimeout) } catch { failure = error.localizedDescription }
                let unpushed = try? repository.unpushedCount()
                update(root) {
                    $0.unpushed = unpushed ?? $0.unpushed
                    $0.failed.removeAll { $0.push.hasSameTarget(as: push) }
                    if let failure { $0.failed.append(FailedPush(push: push, reason: failure)) }
                }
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
    func retry(_ vaultName: String, _ config: NanoKeyConfig) {
        guard let vault = config.allVaults.first(where: { $0.name == vaultName }) else { return }
        let root = Self.root(of: vault)
        DispatchQueue.global(qos: .userInitiated).async { [self] in
            guard let repository = VaultRepository(root, environment: environment) else {
                update(root) { $0 = State() }
                return
            }
            inTurn(root) {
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
    func refresh(_ config: NanoKeyConfig) {
        for vault in config.allVaults {
            let root = Self.root(of: vault)
            guard let repository = VaultRepository(root, environment: environment) else {
                if lock.withLock({ states[root] != nil }) { update(root) { $0 = State() } }
                continue
            }
            guard let unpushed = try? repository.unpushedCount() else { continue }
            let failed = lock.withLock { states[root]?.failed ?? [] }
            let settled = failed.filter { (try? repository.isPending($0.push)) == false }
            update(root) {
                $0.unpushed = unpushed
                $0.failed.removeAll(where: settled.contains)
                if $0.uncommitted.isEmpty { $0.commitFailure = nil }
            }
        }
    }
}
