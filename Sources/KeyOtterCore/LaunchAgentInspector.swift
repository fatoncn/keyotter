import CryptoKit
import Darwin
import Foundation
import Security

/// A file that decides what a launch agent runs, with the contents it had.
public struct LaunchAgentTargetFile: Codable, Hashable, Sendable {
    /// As the property list or a `#!` line names it.
    public let declaredPath: String
    /// The regular file behind it. A link that leads elsewhere is a change, even to a file with the same contents.
    public let resolvedPath: String
    public let sha256: Data
}

/// Everything about a launch agent that a grant depends on. One changed byte makes it another one.
public struct LaunchAgentBinding: Codable, Hashable, Sendable {
    public let domain: String
    public let label: String
    public let plistPath: String
    public let plistDigest: Data
    public let targets: [LaunchAgentTargetFile]

    /// Who a grant covers, for the menu and `keyotter status`.
    var title: String { "任务 \(DisplayText.plain(label))" }

    static var domain: String { "gui/\(geteuid())" }

    /// Only the form. Whether the files are like that is for `LaunchAgentInspector` to find out.
    var isValid: Bool {
        let folder = (plistPath as NSString).deletingLastPathComponent
        return domain == Self.domain && LaunchAgentInspector.isLabel(label) && folder.hasPrefix("/") && folder.hasSuffix("/Library/LaunchAgents")
            && plistPath.hasSuffix(".plist") && plistDigest.count == 32 && !targets.isEmpty
            && targets.allSatisfy { $0.declaredPath.hasPrefix("/") && $0.resolvedPath.hasPrefix("/") && $0.sha256.count == 32 }
    }

    func isSameJob(as other: LaunchAgentJob) -> Bool { (domain, label) == (other.domain, other.label) }
}

public struct LaunchAgentJob: Equatable, Sendable {
    let domain: String
    let label: String
}

/// What launchd has to do with a caller.
public enum LaunchOrigin: Equatable, Sendable {
    /// An application, a terminal or the like: the usual scopes apply.
    case ordinary
    /// A launch agent whose property list and program files are known. `root` is the process that launchd started.
    case task(root: ProcessNode, LaunchAgentBinding)
    /// Started by launchd or left behind by a shell, and nothing proves what it runs. Only ever approved once.
    /// `job` is the launch agent whose files are not, or no longer, in order.
    case refused(String, job: LaunchAgentJob?)
}

/// Finds out which launch agent a process belongs to, and which files decide what that runs. `launchctl` only tells where to look:
/// what counts are the kernel's process chain and the files themselves. Slow, so never call it with a lock held.
public struct LaunchAgentInspector: Sendable {
    /// Runs `launchctl` with these arguments and returns what it printed.
    typealias Launchctl = @Sendable ([String]) throws -> Data

    private struct Loaded {
        let label: String
        let plistPath: String
        let program: String?
        let arguments: [String]?
        let workingDirectory: String?
    }
    private enum LoadedLookup {
        case notLaunchAgent
        case loaded(Loaded)
        case failed(String, job: LaunchAgentJob?)
    }
    private struct Parsed {
        var fields: [String: [String]] = [:]
        var arguments: [[String]] = []
        var hasInvalidArguments = false
        var hasDangerousEnvironment = false
        var isMalformed = false
    }
    private struct Definition {
        let digest: Data
        let command: [String]
        let directory: String?
    }

    private let userDirectory: String
    private let systemDirectory: String
    private let systemOwner: uid_t
    private let cliPath: String?
    private let launchctl: Launchctl

    public init() { self.init(home: userHomeDirectory(), cliPath: try? InstallLayout.cliPath()) }

    init(
        home: String, systemDirectory: String = "/Library/LaunchAgents", systemOwner: uid_t = 0, cliPath: String?,
        launchctl: @escaping Launchctl = { try Subprocess("/bin/launchctl", $0, environment: [:]).run(timeout: 3) }
    ) {
        userDirectory = home + "/Library/LaunchAgents"
        self.systemDirectory = systemDirectory
        self.systemOwner = systemOwner
        self.cliPath = cliPath.flatMap(canonicalPath)
        self.launchctl = launchctl
    }

    // MARK: Whose process it is

    /// - Parameter isUnchanged: whether another look at the caller shows the same processes. Asked after everything else.
    func origin(of chain: [ProcessNode], isUnchanged: () -> Bool) -> LaunchOrigin {
        guard chain.count >= 2, chain.last?.identity.pid == 1, !chain.contains(where: SessionAnchor.isInteractiveHost) else { return .ordinary }
        let root = chain[chain.count - 2]
        let isApplication = chain.count > 2 && Self.isApplication(root.path)
        let loaded: Loaded
        switch loadedJob(of: root.identity.pid) {
        case .notLaunchAgent:
            return isApplication ? .ordinary : .refused("调用方是脱离了终端或应用的后台进程，也不是登录启动任务，无法核实它在运行什么", job: nil)
        case .failed(let message, let job):
            return .refused(message, job: job)
        case .loaded(let found):
            loaded = found
        }
        let job = LaunchAgentJob(domain: LaunchAgentBinding.domain, label: loaded.label)
        let (binding, command, directory): (LaunchAgentBinding, [String], String?)
        do { (binding, command, directory) = try inspect(loaded.plistPath, label: loaded.label) } catch {
            return .refused(error.localizedDescription, job: job)
        }
        // The file may have been edited, or put back, since launchd read it.
        guard loaded.arguments ?? loaded.program.map({ [$0] }) == command,
              loaded.program ?? command[0] == command[0],
              loaded.workingDirectory == directory
        else {
            return .refused("系统已加载的启动任务与磁盘上的 plist 不一致，请重新加载这个任务", job: job)
        }
        guard isUnchanged() else { return .refused("核实启动任务期间调用方进程发生了变化", job: nil) }
        return .task(root: root, binding)
    }

    /// The program of an application bundle itself, as opposed to a tool or an interpreter that comes with one.
    private static func isApplication(_ path: String) -> Bool {
        guard let program = path.range(of: ".app/Contents/MacOS/"), !path[..<program.lowerBound].contains(".framework/") else { return false }
        let name = name(ofProgram: path)
        return !launchers.contains(name) && !otherInterpreters.contains(name) && Interpreter(name) == nil
    }

    static func isLabel(_ text: String) -> Bool {
        !text.isEmpty && text.utf8.count <= 255 && !text.unicodeScalars.contains { $0.properties.generalCategory == .control }
    }

    /// Distinguishes "not a launch agent" from "recognized or matched in launchd, but malformed or not in order".
    private func loadedJob(of pid: pid_t) -> LoadedLookup {
        let listOutput: Data
        do { listOutput = try launchctl(["list"]) } catch {
            return .failed("无法向系统核实启动任务：\(error.localizedDescription)", job: nil)
        }
        let rows = Self.lines(listOutput).map { $0.split(separator: "\t", maxSplits: 2, omittingEmptySubsequences: false) }
        let labels = rows.filter { $0.count == 3 && $0[0] == String(pid) }.map { String($0[2]) }
        guard let label = labels.first else { return .notLaunchAgent }
        guard labels.count == 1, Self.isLabel(label) else { return .failed("任务名称无法识别", job: nil) }
        let job = LaunchAgentJob(domain: LaunchAgentBinding.domain, label: label)
        let service = "\(LaunchAgentBinding.domain)/\(label)"
        var output: Data
        do { output = try launchctl(["print", service]) } catch {
            return .failed("无法向系统核实启动任务：\(error.localizedDescription)", job: job)
        }
        // Only variable names are inspected; values are never kept or logged.
        defer { output.wipe() }
        let lines = Self.lines(output)
        guard lines.first == service + " = {" else { return .failed("任务信息的格式无法识别", job: job) }
        let parsed = Self.parse(lines.dropFirst())
        let types = parsed.fields["type", default: []]
        if types != ["LaunchAgent"] {
            return (types.contains("LaunchAgent") || types.count != 1) ? .failed("任务状态与调用方不符", job: job) : .notLaunchAgent
        }
        if lines.contains(where: { $0.hasPrefix("\tsubmitted by") }) { return .failed("任务状态与调用方不符", job: job) }
        if parsed.hasDangerousEnvironment {
            return .failed("系统已加载的启动任务包含会改变实际执行内容的环境变量", job: job)
        }
        // Something that a job controls, such as a variable with a line break in it, could imitate a field. Then there are two.
        guard !parsed.isMalformed,
              !parsed.hasInvalidArguments,
              parsed.fields["state"] == ["running"],
              parsed.fields["pid"] == [String(pid)],
              let path = parsed.fields["path"], path.count == 1,
              parsed.fields["program", default: []].count <= 1,
              parsed.fields["working directory", default: []].count <= 1,
              parsed.arguments.count <= 1
        else { return .failed("任务状态与调用方不符", job: job) }
        return .loaded(Loaded(
            label: label, plistPath: path[0], program: parsed.fields["program"]?.first,
            arguments: parsed.arguments.first, workingDirectory: parsed.fields["working directory"]?.first
        ))
    }

    private static func lines(_ data: Data) -> [String] {
        data.split(separator: UInt8(ascii: "\n"), omittingEmptySubsequences: false).map { String(decoding: $0, as: UTF8.self) }
    }

    private static let topLevelFields: Set = ["type", "state", "pid", "path", "program", "working directory"]

    /// The few fields of interest, with every value they appear with. One inside a block counts as an empty value, which nothing accepts.
    private static func parse(_ lines: ArraySlice<String>) -> Parsed {
        var parsed = Parsed()
        var block: String?
        var seenBlocks = Set<String>()
        for line in lines {
            if line == "\t}" {
                if block == nil { parsed.isMalformed = true } else { block = nil }
                continue
            }
            if let current = block {
                if current == "arguments" {
                    if line.hasPrefix("\t\t") {
                        parsed.arguments[parsed.arguments.count - 1].append(String(line.dropFirst(2)))
                    } else {
                        parsed.hasInvalidArguments = true
                    }
                } else if line.hasPrefix("\t\t"), let separator = line.range(of: " => ") {
                    let name = String(line[..<separator.lowerBound].dropFirst(2))
                    if SanitizedEnvironment.isDangerous(name) { parsed.hasDangerousEnvironment = true }
                }
                if line.hasPrefix("\t"), !line.hasPrefix("\t\t") {
                    if line.hasSuffix(" = {") {
                        parsed.isMalformed = true
                    } else if let separator = line.range(of: " = ") {
                        let name = String(line[..<separator.lowerBound].dropFirst())
                        if topLevelFields.contains(name) { parsed.fields[name, default: []].append("") }
                    }
                }
                continue
            }
            if line.hasPrefix("\t\t"), let separator = line.range(of: " => ") {
                let name = String(line[..<separator.lowerBound].dropFirst(2))
                if SanitizedEnvironment.isDangerous(name) { parsed.hasDangerousEnvironment = true }
            } else if line.hasPrefix("\t"), !line.hasPrefix("\t\t"), let separator = line.range(of: " = ") {
                let (name, value) = (String(line[..<separator.lowerBound].dropFirst()), String(line[separator.upperBound...]))
                if value == "{" {
                    if !seenBlocks.insert(name).inserted { parsed.isMalformed = true }
                    block = name
                    if name == "arguments" { parsed.arguments.append([]) }
                } else if topLevelFields.contains(name) {
                    parsed.fields[name, default: []].append(value)
                }
            }
        }
        if block != nil { parsed.isMalformed = true }
        return parsed
    }

    // MARK: What it runs

    /// Whether every file is still as it was. Only for a binding that was approved here: it names the files to read.
    func isCurrent(_ binding: LaunchAgentBinding) -> Bool { (try? inspect(binding.plistPath, label: binding.label).binding) == binding }

    /// Reads the property list and every file that decides what it runs.
    func inspect(_ plistPath: String, label: String) throws -> (binding: LaunchAgentBinding, command: [String], directory: String?) {
        let definition = try definition(plistPath, label: label)
        let targets = try targets(of: definition.command, in: definition.directory)
        let binding = LaunchAgentBinding(
            domain: LaunchAgentBinding.domain, label: label, plistPath: plistPath, plistDigest: definition.digest, targets: targets
        )
        return (binding, definition.command, definition.directory)
    }

    private func definition(_ path: String, label: String) throws -> Definition {
        let (folder, name) = ((path as NSString).deletingLastPathComponent, (path as NSString).lastPathComponent)
        guard folder == userDirectory || folder == systemDirectory, path == folder + "/" + name, name.hasSuffix(".plist") else {
            throw KeyOtterError("启动任务的 plist 不在 ~/Library/LaunchAgents 或 /Library/LaunchAgents 里")
        }
        let owner = folder == userDirectory ? geteuid() : systemOwner
        let directory = open(folder, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard directory >= 0 else { throw KeyOtterError.posix("打开启动任务目录") }
        defer { close(directory) }
        var info = stat()
        guard fstat(directory, &info) == 0, Self.isTrusted(info, [owner]) else { throw KeyOtterError("启动任务目录的属主或权限不安全") }
        let file = try OpenFile(openat(directory, name, OpenFile.flags), "启动任务的 plist", maximumSize: 1 << 20, owners: [owner])
        guard file.info.st_nlink == 1 else { throw KeyOtterError("启动任务的 plist 不能有硬链接") }
        let (digest, data) = try file.read(keeping: .max)

        guard let root = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any], root["Label"] as? String == label else {
            throw KeyOtterError("启动任务的 plist 无法解析，或 Label 与系统中的任务不同")
        }
        let isGlobbing = root["EnableGlobbing"].map { $0 as? Bool != false } ?? false
        let variables = root["EnvironmentVariables"].map { ($0 as? [String: Any])?.keys.contains(where: SanitizedEnvironment.isDangerous) ?? true } ?? false
        guard !isGlobbing, !variables, root["BundleProgram"] == nil, root["RootDirectory"] == nil else {
            throw KeyOtterError("启动任务的 plist 使用了会改变实际执行内容的设置")
        }
        let (program, arguments, working) = (root["Program"], root["ProgramArguments"], root["WorkingDirectory"])
        let command = arguments == nil ? (program as? String).map { [$0] } : arguments as? [String]
        guard let command, let first = command.first, first.hasPrefix("/"), program == nil || program as? String == first,
              working == nil || (working as? String)?.hasPrefix("/") == true
        else { throw KeyOtterError("启动任务的程序或工作目录不是明确的绝对路径") }
        return Definition(digest: digest, command: command, directory: working as? String)
    }

    private enum Interpreter {
        case shell, node, python, ruby

        /// Options without a value that do not change where the code comes from.
        var switches: Set<String> {
            switch self {
            case .shell: ["-e", "-u", "-eu", "-ue"]
            case .python: ["-u", "-B", "-E", "-I", "-s"]
            case .node, .ruby: []
            }
        }

        init?(_ name: String) {
            switch name {
            case "sh", "bash", "rbash", "zsh", "dash": self = .shell
            case "node", "nodejs": self = .node
            case "python": self = .python
            case "ruby": self = .ruby
            default: return nil
            }
        }
    }

    /// Programs that run whatever other program their arguments, or their own settings, name.
    private static let launchers: Set = [
        "open", "osascript", "launchctl", "sudo", "su", "doas", "env", "genv", "nohup", "nice", "time", "gtime", "timeout", "gtimeout", "login", "xargs", "find",
        "script", "expect", "caffeinate", "arch", "taskpolicy", "sandbox-exec", "ssh", "screen", "tmux", "make", "npm", "npx", "pnpm", "yarn", "uv", "uvx", "pipx",
        "docker", "swift", "xcrun", "shortcuts", "automator", "busybox", "volta-shim", "asdf", "mise", "pyenv", "rbenv", "keyotter"
    ]
    /// Good for a script that names one of them in its first line, but nothing is known about their options.
    private static let otherInterpreters: Set = [
        "csh", "tcsh", "ksh", "fish", "perl", "php", "lua", "luajit", "java", "jshell", "bun", "deno", "awk", "gawk", "nawk", "mawk",
        "tclsh", "wish", "pwsh", "rscript", "julia", "nu", "electron", "tsx", "ts-node", "pypy"
    ]

    /// Without a version or build suffix: "python" for `python3.13`, `python3.13t`, `pythonw3.13`, `python3-intel64`, `python3-arm64`.
    private static func name(ofProgram path: String) -> String {
        let raw = (path as NSString).lastPathComponent.lowercased()
        if raw.wholeMatch(of: #/pythonw?(?:\d+(?:\.\d+)*)?t?(?:-(?:intel64|arm64|32|64))?/#) != nil { return "python" }
        let end = raw.lastIndex { !($0.isNumber || ".-@".contains($0)) }
        return end.map { String(raw[...$0]) } ?? raw
    }

    /// What the program is called, as named and behind its links.
    private static func names(_ file: LaunchAgentTargetFile) -> Set<String> { Set([file.declaredPath, file.resolvedPath].map(name(ofProgram:))) }

    /// The files that decide what this command runs. Throws unless that can be told from the command and the files alone.
    private func targets(of command: [String], in directory: String?, depth: Int = 0) throws -> [LaunchAgentTargetFile] {
        guard depth <= 4 else { throw KeyOtterError("启动任务的命令嵌套过深") }
        guard let program = command.first, program.hasPrefix("/") else { throw KeyOtterError("启动任务执行的程序不是绝对路径") }
        var arguments = command.dropFirst()
        let (file, head) = try lock(program, isProgram: true)
        // Not one of the files itself: updating KeyOtter would end the grant.
        if file.resolvedPath == cliPath {
            let split = CommandSplit(Array(arguments))
            guard split.options.first == "run", let command = split.command else { throw KeyOtterError("启动任务没有用 keyotter run 执行命令") }
            return try targets(of: command, in: directory, depth: depth + 1)
        }
        if file.resolvedPath == "/usr/bin/env" {
            guard Self.isApple(file.resolvedPath) else { throw KeyOtterError("无法核实 /usr/bin/env 的签名") }
            while let argument = arguments.first, !argument.hasPrefix("/"), let end = argument.firstIndex(of: "=") {
                let name = String(argument[..<end])
                guard name.wholeMatch(of: #/[A-Za-z_][A-Za-z0-9_]*/#) != nil, !SanitizedEnvironment.isDangerous(name) else {
                    throw KeyOtterError("启动任务通过 env 设置了会改变执行内容的变量")
                }
                arguments.removeFirst()
            }
            guard let next = arguments.first, next.hasPrefix("/"), !next.contains("=") else { throw KeyOtterError("启动任务的 env 之后不是绝对路径的程序") }
            return try targets(of: Array(arguments), in: directory, depth: depth + 1)
        }
        let names = Self.names(file)
        guard names.isDisjoint(with: Self.launchers), names.isDisjoint(with: Self.otherInterpreters) else {
            throw KeyOtterError("启动任务通过「\(DisplayText.plain((program as NSString).lastPathComponent))」转交执行，无法确定实际运行的文件")
        }
        let interpreters = Set(names.compactMap(Interpreter.init))
        guard let interpreter = interpreters.first else {
            if head.starts(with: Data("#!".utf8)) { return [file] + (try interpreterOfScript(head)) }
            guard Self.isMachO(head) else { throw KeyOtterError("启动任务的程序既不是本机程序，也没有写明解释器") }
            let baseNames = [file.declaredPath, file.resolvedPath].map { ($0 as NSString).lastPathComponent }
            guard !baseNames.contains(where: SessionAnchor.isGeneric) else {
                throw KeyOtterError("启动任务通过「\(DisplayText.plain((program as NSString).lastPathComponent))」转交执行，无法确定实际运行的文件")
            }
            return [file]
        }
        guard interpreters.count == 1, Self.isMachO(head) else { throw KeyOtterError("无法确定启动任务使用的解释器") }
        while let argument = arguments.first, interpreter.switches.contains(argument) { arguments.removeFirst() }
        if arguments.first == "--" { arguments.removeFirst() }
        guard let script = arguments.first, !script.isEmpty, !script.hasPrefix("-"), !script.hasPrefix("+") else {
            throw KeyOtterError("启动任务的解释器执行的是内联代码、模块或带有未支持的选项，请改为直接执行脚本文件")
        }
        return Self.lockedInterpreter(file) + [try lock(script.hasPrefix("/") ? script : inside(directory, script), isProgram: false).file]
    }

    /// What the `#!` line of a script adds to it.
    private func interpreterOfScript(_ head: Data) throws -> [LaunchAgentTargetFile] {
        let unsupported = KeyOtterError("启动脚本首行的解释器写法不支持长期授权，请写解释器的绝对路径")
        guard let end = head.firstIndex(of: UInt8(ascii: "\n")), let line = String(data: head[..<end].dropFirst(2), encoding: .utf8),
              !line.unicodeScalars.contains(where: { $0.properties.generalCategory == .control && $0 != "\t" })
        else { throw unsupported }
        var words = line.split { $0 == " " || $0 == "\t" }.map(String.init)
        guard let first = words.first, first.hasPrefix("/"), words.count <= 2 else { throw unsupported }
        let (firstFile, firstHead) = try lock(first, isProgram: true)
        let (file, interpHead): (LaunchAgentTargetFile, Data)
        if firstFile.resolvedPath == "/usr/bin/env" {
            guard Self.isApple(firstFile.resolvedPath) else { throw unsupported }
            words.removeFirst()
            guard let path = words.first, path.hasPrefix("/") else { throw unsupported }
            (file, interpHead) = try lock(path, isProgram: true)
        } else {
            (file, interpHead) = (firstFile, firstHead)
        }
        let names = Self.names(file)
        guard Self.isMachO(interpHead), names.isDisjoint(with: Self.launchers) else { throw unsupported }
        if words.count == 2 {
            let interpreters = Set(names.compactMap(Interpreter.init))
            guard names.isDisjoint(with: Self.otherInterpreters),
                  interpreters.count == 1,
                  Interpreter(Self.name(ofProgram: file.resolvedPath)) == interpreters.first,
                  interpreters.first!.switches.contains(words[1])
            else { throw unsupported }
        }
        return Self.lockedInterpreter(file)
    }

    /// Nothing for one that comes with macOS: its contents change with every update, and nobody else can change them.
    private static func lockedInterpreter(_ file: LaunchAgentTargetFile) -> [LaunchAgentTargetFile] { isApple(file.resolvedPath) ? [] : [file] }

    /// A path below the working directory that the property list names, never below that of the caller.
    private func inside(_ directory: String?, _ path: String) throws -> String {
        guard let directory else { throw KeyOtterError("启动任务的脚本是相对路径，plist 里也没有写明工作目录") }
        guard Self.isTrustedDirectory(try Self.resolve(directory)) else { throw KeyOtterError("启动任务工作目录的属主或权限不安全") }
        return (directory.hasSuffix("/") ? directory : directory + "/") + path
    }

    // MARK: Files

    /// Strict owner-only write check for property lists and LaunchAgents directories.
    private static func isTrusted(_ info: stat, _ owners: Set<uid_t>) -> Bool { owners.contains(info.st_uid) && info.st_mode & 0o022 == 0 }

    /// Target files and their ancestor directories: never world-writable, and group-writable only for `wheel` (0) or `admin` (80).
    static func isTrustedTarget(_ info: stat, owners: Set<uid_t> = [0, geteuid()]) -> Bool {
        owners.contains(info.st_uid) && (info.st_mode & 0o002) == 0 && ((info.st_mode & 0o020) == 0 || info.st_gid == 0 || info.st_gid == 80)
    }

    private static func isTrustedDirectory(_ path: String) -> Bool {
        var info = stat()
        return lstat(path, &info) == 0 && info.st_mode & S_IFMT == S_IFDIR && isTrustedTarget(info)
    }

    /// Follows links one at a time, checking every ancestor directory along the way and of the final canonical path.
    private static func resolve(_ path: String) throws -> String {
        var (pending, current, hops) = (Array(path.split(separator: "/").reversed()).map(String.init), "", 0)
        while let part = pending.popLast() {
            if part == "." { continue }
            if part == ".." {
                current = current.isEmpty ? "" : String(current[..<(current.lastIndex(of: "/") ?? current.startIndex)])
                continue
            }
            let next = current + "/" + part
            var info = stat()
            guard lstat(next, &info) == 0 else { throw KeyOtterError("启动任务的文件不存在或无法读取：\(DisplayText.path(path))") }
            let kind = info.st_mode & S_IFMT
            if kind == S_IFDIR {
                guard isTrustedTarget(info) else { throw KeyOtterError("启动任务所在目录的属主或权限不安全：\(DisplayText.path(path))") }
                current = next
                continue
            }
            guard kind == S_IFLNK else {
                current = next
                continue
            }
            hops += 1
            guard hops <= 8, isTrustedDirectory(current.isEmpty ? "/" : current) else {
                throw KeyOtterError("启动任务的符号链接过多，或所在目录的属主或权限不安全：\(DisplayText.path(path))")
            }
            var buffer = [CChar](repeating: 0, count: Int(MAXPATHLEN) + 1)
            guard readlink(next, &buffer, buffer.count - 1) > 0 else { throw KeyOtterError.posix("读取符号链接") }
            let target = String(cString: buffer)
            if target.hasPrefix("/") { current = "" }
            pending += target.split(separator: "/").reversed().map(String.init)
        }
        // On a case-insensitive volume, the spelling of the file itself.
        guard let resolved = canonicalPath(current.isEmpty ? "/" : current) else { throw KeyOtterError("启动任务的文件不存在或无法读取：\(DisplayText.path(path))") }
        var ancestor = (resolved as NSString).deletingLastPathComponent
        while ancestor != "/" && !ancestor.isEmpty {
            guard isTrustedDirectory(ancestor) else { throw KeyOtterError("启动任务所在目录的属主或权限不安全：\(DisplayText.path(path))") }
            let parent = (ancestor as NSString).deletingLastPathComponent
            if parent == ancestor { break }
            ancestor = parent
        }
        return resolved
    }

    /// - Returns: also the start of the file, enough for its first line.
    private func lock(_ path: String, isProgram: Bool) throws -> (file: LaunchAgentTargetFile, head: Data) {
        let resolved = try Self.resolve(path)
        let name = "启动任务的文件 \(DisplayText.path(path))"
        guard Self.isTrustedDirectory((resolved as NSString).deletingLastPathComponent) else { throw KeyOtterError("\(name) 所在目录的属主或权限不安全") }
        let file = try OpenFile(open(resolved, OpenFile.flags), name, maximumSize: 256 << 20, owners: [0, geteuid()], allowsAdminGroupWrite: true)
        guard !isProgram || file.info.st_mode & 0o111 != 0 else { throw KeyOtterError("\(name) 不可执行") }
        let (digest, head) = try file.read(keeping: 512)
        guard try Self.resolve(path) == resolved else { throw KeyOtterError("\(name) 在核实期间发生变化") }
        var after = stat()
        guard lstat(resolved, &after) == 0, (after.st_dev, after.st_ino) == (file.info.st_dev, file.info.st_ino) else {
            throw KeyOtterError("\(name) 在核实期间发生变化")
        }
        return (LaunchAgentTargetFile(declaredPath: path, resolvedPath: resolved, sha256: digest), head)
    }

    private static func isMachO(_ head: Data) -> Bool {
        [[0xCF, 0xFA, 0xED, 0xFE], [0xCE, 0xFA, 0xED, 0xFE], [0xCA, 0xFE, 0xBA, 0xBE], [0xCA, 0xFE, 0xBA, 0xBF]].contains(Array(head.prefix(4)))
    }

    /// Whether macOS brings this file along, by its place and its signature.
    private static func isApple(_ path: String) -> Bool {
        var (code, requirement, info): (SecStaticCode?, SecRequirement?, stat) = (nil, nil, stat())
        guard ["/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/libexec/", "/System/"].contains(where: path.hasPrefix), lstat(path, &info) == 0, info.st_uid == 0,
              SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &code) == errSecSuccess, let code,
              SecRequirementCreateWithString("anchor apple" as CFString, [], &requirement) == errSecSuccess
        else { return false }
        return SecStaticCodeCheckValidity(code, [], requirement) == errSecSuccess
    }

    /// A regular file that only its trusted owner can change. What is hashed is what this descriptor reads.
    private struct OpenFile {
        static let flags = O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC
        let info: stat
        private let name: String
        private let handle: FileHandle

        /// - Parameter fd: as `open` returned it.
        init(_ fd: Int32, _ name: String, maximumSize: Int64, owners: Set<uid_t>, allowsAdminGroupWrite: Bool = false) throws {
            guard fd >= 0 else { throw KeyOtterError.posix("打开\(name)") }
            (handle, self.name) = (FileHandle(fileDescriptor: fd, closeOnDealloc: true), name)
            var info = stat()
            guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_size <= maximumSize,
                  allowsAdminGroupWrite ? isTrustedTarget(info, owners: owners) : isTrusted(info, owners)
            else {
                throw KeyOtterError("\(name) 不是普通文件、过大，或属主或权限不安全")
            }
            self.info = info
        }

        /// - Parameter limit: how much of the start to return.
        func read(keeping limit: Int) throws -> (digest: Data, start: Data) {
            var (hash, start, count) = (SHA256(), Data(), Int64(0))
            // More than there was is a change too, and must not go on forever.
            while count <= info.st_size, let chunk = try handle.read(upToCount: 1 << 20), !chunk.isEmpty {
                hash.update(data: chunk)
                if start.count < limit { start.append(chunk.prefix(limit - start.count)) }
                count += Int64(chunk.count)
            }
            var after = stat()
            guard fstat(handle.fileDescriptor, &after) == 0, count == info.st_size, after.st_size == info.st_size,
                  (after.st_mtimespec.tv_sec, after.st_mtimespec.tv_nsec) == (info.st_mtimespec.tv_sec, info.st_mtimespec.tv_nsec),
                  (after.st_ctimespec.tv_sec, after.st_ctimespec.tv_nsec) == (info.st_ctimespec.tv_sec, info.st_ctimespec.tv_nsec)
            else { throw KeyOtterError("\(name) 在读取期间发生变化") }
            return (Data(hash.finalize()), start)
        }
    }
}
