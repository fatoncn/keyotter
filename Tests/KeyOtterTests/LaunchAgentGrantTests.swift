import CryptoKit
import Darwin
import SwiftUI
import XCTest
@testable import KeyOtterApp
@testable import KeyOtterCore

/// Plays launchd for one job at a time. Never looks at the real one.
private final class FakeLaunchd: @unchecked Sendable {
    let calls = Recorder<[String]>()
    nonisolated(unsafe) var pid: pid_t = 0
    nonisolated(unsafe) var label = ""
    nonisolated(unsafe) var plistPath = ""
    nonisolated(unsafe) var command: [String] = []
    nonisolated(unsafe) var workingDirectory: String?
    /// Nil for a process that launchd knows nothing about.
    nonisolated(unsafe) var type: String? = "LaunchAgent"
    /// Changes the answer to `print`.
    nonisolated(unsafe) var edit: (String) -> String = { $0 }
    nonisolated(unsafe) var error: KeyOtterError?
    nonisolated(unsafe) var printError: KeyOtterError?

    func answer(_ arguments: [String]) throws -> Data {
        calls.append(arguments)
        if let error { throw error }
        if arguments == ["list"] { return Data("PID\tStatus\tLabel\n-\t0\tother\n\(pid)1\t0\tnext\n\(type == nil ? "-" : "\(pid)")\t0\t\(label)\n".utf8) }
        if let printError { throw printError }
        let service = "gui/\(geteuid())/\(label)"
        guard arguments == ["print", service] else { throw KeyOtterError("unexpected: \(arguments)") }
        let list = command.map { "\t\t\($0)\n" }.joined()
        let wdLine = workingDirectory.map { "\tworking directory = \($0)\n" } ?? ""
        return Data(edit("""
        \(service) = {
        \tactive count = 1
        \tpath = \(plistPath)
        \ttype = \(type ?? "")
        \tstate = running
        \(wdLine)
        \tprogram = \(command.first ?? "")
        \targuments = {
        \(list)\t}

        \tenvironment = {
        \t\tSOME => value
        \t}

        \tdomain = gui/\(geteuid()) [100001]
        \tpid = \(pid)
        \tproperties = runatload
        }

        """).utf8)
    }
}

final class LaunchAgentGrantTests: PersistedGrantTestCase {
    private let launchd = FakeLaunchd()
    private var trustedRoot = ""
    private var home: String { trustedRoot + "/home" }
    private var folder: String { home + "/Library/LaunchAgents" }
    private var systemFolder: String { trustedRoot + "/system/Library/LaunchAgents" }
    private var jobs: String { trustedRoot + "/jobs" }
    private var testCLIPath: String { trustedRoot + "/bin/keyotter" }
    private let top = processNode(1, 0, "/sbin/launchd", start: 0)

    override var launchAgents: LaunchAgentInspector {
        LaunchAgentInspector(home: home, systemDirectory: systemFolder, systemOwner: geteuid(), cliPath: testCLIPath) { [launchd] in try launchd.answer($0) }
    }

    private static func makeTrustedTestDirectory() throws -> String {
        var buffer = [CChar](repeating: 0, count: Int(PATH_MAX))
        let length = confstr(_CS_DARWIN_USER_TEMP_DIR, &buffer, buffer.count)
        guard length > 0, length < buffer.count else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        guard let base = canonicalPath(String(cString: buffer)) else { throw KeyOtterError("无法解析用户临时目录") }
        var template = Array((base + "/ko-la-XXXXXX").utf8CString)
        return try template.withUnsafeMutableBufferPointer { ptr in
            guard let start = ptr.baseAddress, mkdtemp(start) != nil else {
                throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
            }
            return String(cString: start)
        }
    }

    override func setUpWithError() throws {
        trustedRoot = try Self.makeTrustedTestDirectory()
        for path in [folder, systemFolder, jobs, trustedRoot + "/bin"] {
            try FileManager.default.createDirectory(atPath: path, withIntermediateDirectories: true)
        }
        if FileManager.default.fileExists(atPath: Self.cliPath) {
            try FileManager.default.copyItem(atPath: Self.cliPath, toPath: testCLIPath)
        }
        try super.setUpWithError()
        decide(.allow(.host, .ninetyDays))
    }

    override func tearDownWithError() throws {
        defer { if !trustedRoot.isEmpty { try? FileManager.default.removeItem(atPath: trustedRoot) } }
        try super.tearDownWithError()
    }

    override func program(_ name: String, build: Int = 0) throws -> String {
        let folder = trustedRoot + "/build\(build)"
        try FileManager.default.createDirectory(atPath: folder, withIntermediateDirectories: true)
        let source = folder + "/\(name).c"
        try "#include <unistd.h>\nint build = \(build);\nint main(void) { for (;;) pause(); return build; }\n".write(toFile: source, atomically: true, encoding: .utf8)
        let output = try start("/usr/bin/cc", ["-o", folder + "/" + name, source])()
        XCTAssertEqual(output.status, 0, output.stderr)
        return folder + "/" + name
    }

    // MARK: Helpers

    @discardableResult
    private func script(_ name: String, _ text: String = "#!/bin/sh\nexit 0\n", mode: mode_t = 0o755) throws -> String {
        let path = jobs + "/" + name
        try text.write(toFile: path, atomically: true, encoding: .utf8)
        XCTAssertEqual(chmod(path, mode), 0)
        return path
    }

    @discardableResult
    private func plist(_ label: String, _ command: [String], in folder: String? = nil, _ extra: [String: Any] = [:]) throws -> String {
        let path = (folder ?? self.folder) + "/\(label).plist"
        let contents = ["Label": label, "ProgramArguments": command].merging(extra) { $1 }.filter { !($0.value is NSNull) }
        try PropertyListSerialization.data(fromPropertyList: contents, format: .xml, options: 0).write(to: URL(fileURLWithPath: path))
        XCTAssertEqual(chmod(path, 0o644), 0)
        return path
    }

    /// From now on, requests come from this launch agent.
    /// - Parameter root: the process that launchd started, or nil for the CLI itself.
    private func run(_ label: String, _ command: [String], root: ProcessNode?, in folder: String? = nil, _ extra: [String: Any] = [:]) throws {
        (launchd.plistPath, launchd.label, launchd.command, launchd.workingDirectory) = (try plist(label, command, in: folder, extra), label, command, extra["WorkingDirectory"] as? String)
        come(from: root)
    }

    private func come(from root: ProcessNode?) {
        callerChain = { [launchd, top] below in
            var chain = Array(below)
            if let root { chain.append(root) } else if let cli = chain.first {
                chain = [ProcessNode(identity: cli.identity, ppid: 1, path: cli.path, cwd: cli.cwd, argv: cli.argv)]
            }
            launchd.pid = chain.last?.identity.pid ?? 0
            return chain + [top]
        }
    }

    private func bash() throws -> ProcessNode { try launch("/bin/bash", ["-c", "read line; :"]) }

    private func append(_ text: String, to path: String) throws {
        let file = try FileHandle(forWritingTo: URL(fileURLWithPath: path))
        try file.seekToEnd()
        try file.write(contentsOf: Data(text.utf8))
        try file.close()
    }

    private func binding(_ label: String, _ command: [String], _ extra: [String: Any] = [:]) throws -> LaunchAgentBinding {
        try launchAgents.inspect(plist(label, command, extra), label: label).binding
    }

    private func origin(_ chain: [ProcessNode], isUnchanged: Bool = true) -> LaunchOrigin { launchAgents.origin(of: chain) { isUnchanged } }

    private func restore() throws -> [Int] {
        let before = sealer.reasons.values.count
        return [try service.restoreDormantGrants(), sealer.reasons.values.count - before]
    }

    /// The five kinds of command that may keep a grant, and the files each depends on.
    private func commands() throws -> [(name: String, command: [String], targets: [String])] {
        let (tool, node) = (try program("tool"), try program("node"))
        let (job, app) = (try script("job.sh"), try script("app.mjs", "1\n", mode: 0o644))
        return [
            ("binary", [tool, "--flag"], [tool]),
            ("shebang", [job], [job]),
            ("interpreter", ["/bin/bash", "-e", job, "x"], [job]),
            ("env", ["/usr/bin/env", "MODE=a b", "N=1", node, app], [node, app]),
            ("keyotter", [testCLIPath, "run", "--file", file, "--reason", "测试", "--", node, app], [node, app])
        ]
    }

    // MARK: What may keep a grant

    func testEveryKindOfCommandComesBackAfterARestart() throws {
        for (name, command, targets) in try commands() {
            decide(.allow(.host, .ninetyDays))
            try run("com.example.\(name)", command, root: name == "keyotter" ? nil : bash(), in: name == "binary" ? systemFolder : nil)
            try assertRead(windows: 1, unseals: 1, name)
            try assertRead(windows: 0, unseals: 0, name)
            let request = try XCTUnwrap(presented.values.last)
            XCTAssertEqual(request.caller.task?.targets.map(\.declaredPath), targets, name)
            XCTAssertEqual(GrantScope.allCases.filter(request.allows), [.once, .host], name)
            XCTAssertEqual(request.initialScope, .once, name)
            XCTAssertNotNil(records().first?["launchAgent"], name)
            let grant = try XCTUnwrap(service.status.grants.first)
            XCTAssertEqual([grant.label, grant.programNote], ["任务 com.example.\(name)", nil])
            XCTAssertEqual(grant.isLaunchAgent, true)

            try restart()
            XCTAssertEqual(service.status.grants.map(\.label), ["任务 com.example.\(name)"])
            XCTAssertEqual(try restore(), [1, 1], name)
            XCTAssertEqual(service.status.grants.map(\.ownerNote), ["按 plist 与脚本哈希匹配"])
            XCTAssertNil(service.status.grants.first?.programNote)
            try assertRead(windows: 0, unseals: 0, name)

            try restart()
            try assertRead(windows: 0, unseals: 1, "the first read restores it: " + name)
            try assertRead(windows: 0, unseals: 0, name)
            XCTAssertEqual(service.revoke(id: nil), .done)
            XCTAssertEqual(savedKeys(), [])
        }
        XCTAssertEqual(try events(.integrity).count, 0)
    }

    func testAnotherRunOfTheSameJobGoesOn() throws {
        let command = ["/bin/bash", try script("job.sh")]
        let first = try bash()
        try run("com.example.job", command, root: first)
        try assertRead(windows: 1, unseals: 1)
        quit(first)
        service.refresh()
        come(from: try bash())
        try assertRead(windows: 0, unseals: 0)
        come(from: try launch(program("demohost")))
        decide(.once)
        try assertRead(windows: 1, unseals: 1, "the same job, but another program was started")
    }

    /// An update gives the CLI another signature. The CLI that asks has been checked by then.
    func testAnUpdateOfTheCLIDoesNotEndTheGrant() throws {
        let command = try XCTUnwrap(commands().last).command
        try run("com.example.direct", command, root: nil)
        try assertRead(windows: 1, unseals: 1)
        let key = try store.key(named: "work")
        let other = try XCTUnwrap(Data(base64Encoded: requirement(for: "com.example.old")))
        try restart {
            let secret = try sealer.unseal(key.sealed)
            defer { secret.wipe() }
            let records = try GrantFile(store: store).load().map { old in
                var record = GrantRecord(
                    grantID: old.grantID, recordID: old.recordID, uid: old.uid, seal: old.seal, keyName: old.keyName, recipient: old.recipient,
                    vaultName: old.vaultName, vaultRoot: old.vaultRoot, vaultPath: old.vaultPath, vaultDigest: old.vaultDigest, key: old.key,
                    scope: old.scope, host: other, directory: nil, issued: old.issued, launchAgent: old.launchAgent
                )
                try GrantAuthenticator(secret, key.sealed).sign(&record, lasting: old.duration)
                return record
            }
            try GrantFile(store: store).save(records)
        }
        try assertRead(windows: 0, unseals: 1)
    }

    // MARK: Changes

    func testAnyChangeOfItsFilesEndsTheGrant() throws {
        let (job, copy, link) = (try script("job.sh"), try script("copy.sh"), jobs + "/link.sh")
        let path = folder + "/com.example.job.plist"
        let changes: [(String, () throws -> Void)] = [
            ("plist", { try self.append(" ", to: path) }),
            ("script", { try self.append("#", to: job) }),
            ("link", { unlink(link); XCTAssertEqual(symlink(copy, link), 0) }),
            ("writable script", { XCTAssertEqual(chmod(job, 0o666), 0) }),
            ("writable plist", { XCTAssertEqual(chmod(path, 0o666), 0) }),
            ("no script", { XCTAssertEqual(unlink(job), 0) }),
            ("writable folder", { XCTAssertEqual(chmod(self.jobs, 0o777), 0) })
        ]
        for (name, change) in changes {
            for step in ["memory", "first read", "start"] {
                let note = "\(name), \(step)"
                try script("job.sh")
                unlink(link)
                XCTAssertEqual([symlink(job, link), chmod(jobs, 0o755)], [0, 0])
                try run("com.example.job", ["/bin/bash", link], root: bash())
                decide(.allow(.host, .ninetyDays))
                try assertRead(windows: 1, unseals: 1, note)
                try assertRead(windows: 0, unseals: 0, note)
                let count = try events(.integrity).count
                switch step {
                case "memory": try change()
                case "first read": try restart(change)
                default:
                    try restart(change)
                    XCTAssertEqual(try restore(), [0, 1], note)
                    XCTAssertEqual(savedKeys(), [], note)
                }
                decide(.once)
                try assertRead(windows: 1, unseals: 1, note)
                XCTAssertEqual(service.status.grants.count, 0, note)
                XCTAssertEqual(savedKeys(), [], note)
                XCTAssertEqual(try events(.integrity).count, count + 1, note)
            }
        }
        XCTAssertEqual(chmod(jobs, 0o755), 0)
    }

    func testAChangeWhileTheWindowIsOpenGrantsNothing() throws {
        let job = try script("job.sh")
        try run("com.example.job", ["/bin/bash", job], root: bash())
        sealer.beforeOpening = { try? self.append("#", to: job) }
        let output = try read()
        XCTAssertEqual(output.status, 1)
        XCTAssertTrue(output.stderr.contains("在确认期间发生变化"), output.stderr)
        XCTAssertEqual([service.status.grants.count, savedKeys().count], [0, 0])
    }

    func testAChangeAfterAdmitDoesNotAddTaskGrantToMemory() throws {
        let job = try script("job.sh")
        try run("com.example.afteradmit", ["/bin/bash", job], root: bash())
        let printCount = Recorder<Int>()
        launchd.edit = { [self] text in
            let count = printCount.values.count + 1
            printCount.append(count)
            // 1st: request build, 2nd: admit, 3rd: persistentRequirement after body decryption.
            if count == 3 { try? self.append("#", to: job) }
            return text
        }
        decide(.allow(.host, .ninetyDays))
        let output = try read()
        XCTAssertEqual(output.status, 0, output.stderr)
        XCTAssertEqual(output.stdout, "canary-1")
        XCTAssertGreaterThanOrEqual(printCount.values.count, 3)
        XCTAssertEqual([service.status.grants.count, savedKeys().count], [0, 0], "stale launch agent binding must not enter memory policy")
    }

    func testProcessChainMismatchDuringVerificationRefusesGrantAndReuse() throws {
        let job = try script("job.sh")
        let shell = try bash()
        try run("com.example.recheck", ["/bin/bash", job], root: shell)

        // 1. Changing root.argv between readChain and launchOrigin's isUnchanged recheck refuses non-once grant.
        let calls = Recorder<Int>()
        callerChain = { [launchd, top] below in
            let count = calls.values.count + 1
            calls.append(count)
            let argv = count.isMultiple(of: 2) ? ["/bin/bash", "/other.sh"] : ["/bin/bash", job]
            let root = ProcessNode(identity: shell.identity, ppid: 1, path: shell.path, cwd: shell.cwd, argv: argv)
            launchd.pid = root.identity.pid
            return Array(below) + [root, top]
        }
        decide(.allow(.host, .ninetyDays))
        XCTAssertEqual(try read().status, 1)
        let request = try XCTUnwrap(presented.values.last)
        XCTAssertEqual(GrantScope.allCases.filter(request.allows), [.once])
        XCTAssertEqual([service.status.grants.count, savedKeys().count], [0, 0])

        // 2. Grant normally, then mutate root.argv and root.path on the 2nd readChain during reuse: must refuse reuse.
        come(from: shell)
        decide(.allow(.host, .ninetyDays))
        try assertRead(windows: 1, unseals: 1)
        try assertRead(windows: 0, unseals: 0)

        for mode in ["argv", "path"] {
            let reuseCalls = Recorder<Int>()
            callerChain = { [launchd, top] below in
                let count = reuseCalls.values.count + 1
                reuseCalls.append(count)
                let changed = count.isMultiple(of: 2)
                let root = ProcessNode(
                    identity: shell.identity, ppid: 1,
                    path: (changed && mode == "path") ? "/bin/sh" : shell.path,
                    cwd: shell.cwd,
                    argv: (changed && mode == "argv") ? ["/bin/bash", "/other.sh"] : shell.argv
                )
                launchd.pid = root.identity.pid
                return Array(below) + [root, top]
            }
            let beforeWindows = presented.values.count
            decide(.deny)
            XCTAssertEqual(try read().status, 1, "reuse must be refused when \(mode) changes during recheck")
            XCTAssertEqual(presented.values.count, beforeWindows + 1, "must fall through to approval when \(mode) mismatches")
        }

        come(from: shell)
        try assertRead(windows: 0, unseals: 0, "valid grant still works once process chain is stable")
    }

    // MARK: Apart from everything else

    func testJobsAndApplicationsNeverShareGrants() throws {
        let shell = try bash()
        // The same process and program as the jobs, but nothing that launchd knows.
        let ordinary = { [unowned self] in callerChain = { $0 + [shell] } }
        ordinary()
        decide(.allow(.host, .ninetyDays))
        try assertRead(windows: 1, unseals: 1)
        try assertRead(windows: 0, unseals: 0)
        decide(.allow(.project, .ninetyDays))
        try assertRead("TWO", windows: 1, unseals: 1)

        decide(.allow(.host, .ninetyDays))
        let jobs = [["/bin/bash", try script("a.sh")], ["/bin/bash", try script("b.sh")]]
        try run("com.example.a", jobs[0], root: shell)
        try assertRead(windows: 1, unseals: 1, "not covered by the application")
        try assertRead("TWO", windows: 1, unseals: 1, "nor by its project")
        try run("com.example.b", jobs[1], root: shell)
        try assertRead(windows: 1, unseals: 1, "nor by the other job")
        try run("com.example.a", jobs[0], root: shell)
        try assertRead(windows: 0, unseals: 0)

        XCTAssertEqual(service.revoke(id: nil), .done)
        try assertRead(windows: 1, unseals: 1)
        ordinary()
        decide(.once)
        try assertRead(windows: 1, unseals: 1, "nor does a job cover the application")
        for scope in [GrantScope.session, .project] {
            try run("com.example.a", jobs[0], root: shell)
            decide(.allow(scope, .ninetyDays))
            XCTAssertEqual(try read("TWO").status, 1, "the agent refuses what the window does not offer")
        }
    }

    func testAssetsAndWritesAreOnlyApprovedOnce() throws {
        let shell = try bash()
        try run("com.example.job", ["/bin/bash", try script("job.sh")], root: shell)
        launchd.pid = shell.identity.pid
        let origin = origin([processNode(999_999, shell.identity.pid, "/x/keyotter", start: .max), shell, top])
        guard case .task = origin else { return XCTFail("\(origin)") }
        for (operation, risk, allowed) in [
            (VaultOperation.read, RiskLevel.standard, [GrantScope.once, .host]), (.read, .asset, [.once]), (.write, .standard, [.once]), (.remove, .standard, [.once]), (.push, .standard, [.once])
        ] {
            let request = ApprovalRequest(
                operation: operation, vaults: [], tier: .dev, risk: risk, command: ["/bin/ls"], chain: [processNode(9, 8, "/x/keyotter"), shell, top], origin: origin,
                hints: RequestHints(scope: .host), keyName: "work"
            )
            XCTAssertEqual(GrantScope.allCases.filter(request.allows), allowed, "\(operation) \(risk)")
            XCTAssertEqual(request.initialScope, allowed.last)
        }
        let output = try cli("set", "--file", file, "TWO", input: "canary-2", in: project)
        XCTAssertEqual(output.status, 1, "the agent does not go by the window")
        decide(.once)
        XCTAssertEqual(try cli("set", "--file", file, "TWO", input: "canary-2", in: project).status, 0)
        XCTAssertEqual(service.status.grants.count, 0)
    }

    // MARK: Only once

    func testWhatCannotBeToldIsOnlyApprovedOnce() throws {
        let (job, shell, node) = (try script("job.sh"), try bash(), try program("node"))
        XCTAssertEqual(symlink("/bin/bash", jobs + "/hidden"), 0)
        try script("wrapped.sh", "#!/usr/bin/env bash\n")
        try script("two.sh", "#!/bin/sh -e -u\n")
        try script("trace.sh", "#!/bin/sh -c\n")
        try script("text", "hello\n")
        try script("open.sh", "#!/usr/bin/open\n")
        let refused: [[String]] = [
            ["/bin/bash", "-c", job], ["/bin/zsh", "-lc", job], ["/bin/sh", "-s"], ["/bin/sh", "-"], ["/bin/sh"], ["/bin/bash", "-o", "errexit", job],
            ["/bin/bash", "--rcfile", job, job], [jobs + "/hidden", "-c", job],
            [node, "-e", "1"], [node, "--eval", "1"], [node, "-p", "1"], [node, "-r", job, job], [node, "--import", job, job], [node, "--loader", job, job],
            ["/usr/bin/python3", "-m", "http.server"], ["/usr/bin/python3", "-c", "1"], ["/usr/bin/python3", "-W", "error", job], ["/usr/bin/ruby", "-e", "1"], ["/usr/bin/ruby", "-r", job, job],
            ["/usr/bin/open", "-a", "Demo"], ["/usr/bin/osascript", job], ["/bin/launchctl", "start", "x"], ["/usr/bin/nohup", job], ["/usr/bin/perl", job],
            ["/usr/bin/env", "bash", job], ["/usr/bin/env", "-S", "/bin/bash " + job], ["/usr/bin/env", "BASH_ENV=/x", "/bin/bash", job], ["/usr/bin/env", "A=1"],
            ["/usr/bin/env", "/usr/bin/env", "/usr/bin/env", "/usr/bin/env", "/usr/bin/env", job],
            [jobs + "/wrapped.sh"], [jobs + "/two.sh"], [jobs + "/trace.sh"], [jobs + "/text"], [jobs + "/open.sh"], ["job.sh"], ["/bin/bash", "job.sh"], ["/bin/bash", jobs],
            [testCLIPath, "run", "--file", "x", "--", "node", job], [testCLIPath, "run", "--file", "x"], [testCLIPath, "status", "--", job], [testCLIPath, "run", "--", "/bin/sh", "-c", "1"]
        ]
        for command in refused { XCTAssertThrowsError(try binding("com.example.no", command), command.joined(separator: " ")) }
        for (name, value) in [
            ("EnableGlobbing", true as Any), ("BundleProgram", "Contents/x"), ("RootDirectory", "/x"), ("Label", "com.example.other"), ("Program", "/bin/sh"), ("WorkingDirectory", "jobs"),
            ("EnvironmentVariables", ["BASH_ENV": job])
        ] {
            XCTAssertThrowsError(try binding("com.example.no", ["/bin/bash", job], [name: value]), name)
        }
        // What the user sees of it: the window offers nothing else, and the agent accepts nothing else.
        for (command, type) in [(["/bin/bash", "-c", job], "LaunchAgent"), (["/bin/bash", job], "Submitted"), (["/bin/bash", job], nil)] {
            try run("com.example.no", command, root: shell)
            launchd.type = type
            for scope in [GrantScope.session, .project, .host] {
                decide(.allow(scope, .halfHour))
                XCTAssertEqual(try read().status, 1, "\(command) \(scope)")
            }
            let request = try XCTUnwrap(presented.values.last)
            XCTAssertEqual(GrantScope.allCases.filter(request.allows), [.once])
            for scope in GrantScope.allCases.dropFirst() {
                XCTAssertTrue(ApprovalView(request: request, decide: { _ in }).unavailableReason(scope).hasPrefix("只能单次放行："))
            }
            decide(.once)
            try assertRead(windows: 1, unseals: 1)
        }
        XCTAssertEqual([service.status.grants.count, savedKeys().count], [0, 0])
    }

    func testMoreCommandsThatAreFine() throws {
        let (job, node) = (try script("job.sh"), try program("node"))
        XCTAssertEqual(symlink(job, jobs + "/link.sh"), 0)
        try script("env.sh", "#!/usr/bin/env \(node)\n")
        try script("strict.sh", "#! /bin/sh -eu\n")
        let working = ["WorkingDirectory": jobs]
        for (command, extra, targets) in [
            (["/bin/bash", "job.sh"], working, [job]), (["/bin/bash", "-e", "-u", "--", job], [:], [job]), (["/usr/bin/python3", "-u", "-B", job], [:], [job]),
            ([jobs + "/link.sh"], [:], [jobs + "/link.sh"]), ([jobs + "/env.sh"], [:], [jobs + "/env.sh", node]), ([jobs + "/strict.sh"], [:], [jobs + "/strict.sh"])
        ] as [([String], [String: Any], [String])] {
            XCTAssertEqual(try binding("com.example.yes", command, extra).targets.map(\.declaredPath), targets)
        }
        XCTAssertEqual(try binding("com.example.yes", [jobs + "/link.sh"]).targets.map(\.resolvedPath), [job])
        XCTAssertEqual(try binding("com.example.yes", [], ["Program": job, "ProgramArguments": NSNull()]).targets.map(\.declaredPath), [job])
        for index in 0..<9 { XCTAssertEqual(symlink(index == 0 ? job : jobs + "/l\(index - 1)", jobs + "/l\(index)"), 0) }
        XCTAssertNoThrow(try binding("com.example.yes", [jobs + "/l7"]))
        XCTAssertThrowsError(try binding("com.example.yes", [jobs + "/l8"]), "nine links")
    }

    func testShebangConsistencyLaunchersAndInterpreterVariants() throws {
        let job = try script("job.sh")

        // 1. Symlink to /usr/bin/env inside an untrusted directory in shebang must be refused.
        let untrustedDir = trustedRoot + "/untrusted_env"
        try FileManager.default.createDirectory(atPath: untrustedDir, withIntermediateDirectories: true)
        let envLink = untrustedDir + "/env"
        XCTAssertEqual(symlink("/usr/bin/env", envLink), 0)
        XCTAssertEqual(chmod(untrustedDir, 0o777), 0)
        defer { _ = chmod(untrustedDir, 0o755) }
        let badEnvScript = try script("bad_env.sh", "#!\(envLink) /bin/bash\nexit 0\n")
        XCTAssertThrowsError(try binding("com.example.badenv", [badEnvScript]), "untrusted env symlink in shebang must be refused")

        // 2. Shebang symlink confusion: `sh -> /usr/bin/ruby` with `-e` (and `sh -> /usr/bin/perl` with `-e`) must be refused.
        let rubyAsSh = jobs + "/sh"
        XCTAssertEqual(symlink("/usr/bin/ruby", rubyAsSh), 0)
        let confusedRuby = try script("confused_ruby.sh", "#!\(rubyAsSh) -e\nexit 0\n")
        XCTAssertThrowsError(try binding("com.example.confused.ruby", [confusedRuby]), "sh->ruby with -e must be refused")

        let perlAsSh = jobs + "/bash"
        XCTAssertEqual(symlink("/usr/bin/perl", perlAsSh), 0)
        let confusedPerl = try script("confused_perl.sh", "#!\(perlAsSh) -e\nexit 0\n")
        XCTAssertThrowsError(try binding("com.example.confused.perl", [confusedPerl]), "bash->perl with -e must be refused")

        // 3. Native macOS delegators and newly added launchers / otherInterpreters must be refused.
        for path in ["/usr/bin/xcrun", "/usr/bin/shortcuts", "/usr/bin/automator"] where FileManager.default.fileExists(atPath: path) {
            XCTAssertThrowsError(try binding("com.example.launcher", [path, "bash", job]), "\(path) must be refused")
        }
        let stub = try program("stub")
        for blockedName in ["xcrun", "shortcuts", "automator", "genv", "gtime", "busybox", "pwsh", "gawk", "tsx", "ts-node", "pypy3"] {
            let link = jobs + "/" + blockedName
            XCTAssertEqual(symlink(stub, link), 0)
            XCTAssertThrowsError(try binding("com.example.blocked.\(blockedName)", [link, job]), "\(blockedName) must be refused")
        }

        // R2-M5: `sh` symlink pointing to a non-interpreter custom Mach-O binary with `-e` in shebang must be refused.
        let customDir = jobs + "/custom_interp"
        try FileManager.default.createDirectory(atPath: customDir, withIntermediateDirectories: true)
        let stubAsSh = customDir + "/sh"
        XCTAssertEqual(symlink(stub, stubAsSh), 0)
        let confusedCustom = try script("confused_custom.sh", "#!\(stubAsSh) -e\nexit 0\n")
        XCTAssertThrowsError(try binding("com.example.confused.custom", [confusedCustom]), "sh->custom Mach-O with -e must be refused")

        // Regular native Mach-O binaries whose names happen to share a prefix with interpreters/launchers must be accepted.
        for regularName in ["node_exporter", "env-sync"] {
            let bin = jobs + "/" + regularName
            try FileManager.default.copyItem(atPath: stub, toPath: bin)
            XCTAssertEqual(chmod(bin, 0o755), 0)
            let accepted = try binding("com.example.native.\(regularName)", [bin, "--serve"])
            XCTAssertEqual(accepted.targets.map(\.declaredPath), [bin], "\(regularName) must lock as a single native binary")
        }

        // 4. Interpreter variants: accept script (locking both interpreter and script), refuse inline flag.
        let variants: [(name: String, inlineFlag: String)] = [
            ("python3.13t", "-c"), ("python3-intel64", "-c"), ("python3-arm64", "-c"), ("pythonw", "-c"), ("pythonw3.13", "-c"),
            ("nodejs", "-e"), ("rbash", "-c")
        ]
        for (variant, inlineFlag) in variants {
            let bin = jobs + "/" + variant
            try FileManager.default.copyItem(atPath: stub, toPath: bin)
            XCTAssertEqual(chmod(bin, 0o755), 0)
            let accepted = try binding("com.example.var.\(variant)", [bin, job])
            XCTAssertEqual(accepted.targets.map(\.declaredPath), [bin, job], "\(variant) must lock both interpreter and script")
            XCTAssertThrowsError(try binding("com.example.var.\(variant).inline", [bin, inlineFlag, "1"]), "\(variant) \(inlineFlag) 1 must be refused")
        }
    }

    func testThePropertyListItselfMustBeSafe() throws {
        let command = ["/bin/bash", try script("job.sh")]
        let path = try plist("com.example.job", command)
        XCTAssertNoThrow(try launchAgents.inspect(path, label: "com.example.job"))
        let (moved, link, hard) = (jobs + "/com.example.job.plist", folder + "/link.plist", folder + "/hard.plist")
        try FileManager.default.copyItem(atPath: path, toPath: moved)
        XCTAssertEqual(symlink(path, link), 0)
        for path in [moved, link, folder + "/../LaunchAgents/com.example.job.plist", folder + "/none.plist"] {
            XCTAssertThrowsError(try launchAgents.inspect(path, label: "com.example.job"), path)
        }
        XCTAssertEqual(Darwin.link(path, hard), 0)
        XCTAssertThrowsError(try launchAgents.inspect(path, label: "com.example.job"), "two names")
        unlink(hard)
        XCTAssertEqual(chmod(folder, 0o775), 0)
        XCTAssertThrowsError(try launchAgents.inspect(path, label: "com.example.job"), "a folder that others may change")
        XCTAssertEqual(chmod(folder, 0o755), 0)
        let foreign = LaunchAgentInspector(home: directory, systemDirectory: folder, systemOwner: 0, cliPath: nil) { _ in Data() }
        XCTAssertThrowsError(try foreign.inspect(path, label: "com.example.job"), "root must own the system's")
        XCTAssertEqual(rename(folder, home + "/moved"), 0)
        XCTAssertEqual(symlink(home + "/moved", folder), 0)
        XCTAssertThrowsError(try launchAgents.inspect(path, label: "com.example.job"), "a folder that is a link")
    }

    func testAncestorAndGroupWritePermissions() throws {
        let safeScript = try script("safe.sh")

        // 1. /tmp/<0755 sub>/job.sh must be refused because /private/tmp is world-writable (01777).
        let tmpSub = directory + "/sub0755"
        try FileManager.default.createDirectory(atPath: tmpSub, withIntermediateDirectories: true)
        XCTAssertEqual(chmod(tmpSub, 0o755), 0)
        let tmpJob = tmpSub + "/job.sh"
        try "#!/bin/sh\nexit 0\n".write(toFile: tmpJob, atomically: true, encoding: .utf8)
        XCTAssertEqual(chmod(tmpJob, 0o755), 0)
        XCTAssertThrowsError(try binding("com.example.tmp", [tmpJob]), "/tmp ancestor must be refused")
        XCTAssertThrowsError(try binding("com.example.tmp.wd", ["/bin/bash", "job.sh"], ["WorkingDirectory": tmpSub]), "/tmp WorkingDirectory must be refused")

        // 2. <0777 ancestor>/<0755 parent>/job.sh must be refused.
        let openAncestor = trustedRoot + "/open0777"
        let cleanParent = openAncestor + "/parent0755"
        try FileManager.default.createDirectory(atPath: cleanParent, withIntermediateDirectories: true)
        let nestedJob = cleanParent + "/job.sh"
        try "#!/bin/sh\nexit 0\n".write(toFile: nestedJob, atomically: true, encoding: .utf8)
        XCTAssertEqual([chmod(openAncestor, 0o777), chmod(cleanParent, 0o755), chmod(nestedJob, 0o755)], [0, 0, 0])
        defer { _ = chmod(openAncestor, 0o755) }
        XCTAssertThrowsError(try binding("com.example.open", [nestedJob]), "0777 ancestor must be refused")
        XCTAssertThrowsError(try binding("com.example.open.wd", ["/bin/bash", "job.sh"], ["WorkingDirectory": cleanParent]), "0777 ancestor WorkingDirectory must be refused")

        // 3. 0775 with staff (gid 20) must be refused for both target parent and symlink parent.
        let staffDir = trustedRoot + "/staff0775"
        let staffLinkDir = trustedRoot + "/stafflink0775"
        try FileManager.default.createDirectory(atPath: staffDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(atPath: staffLinkDir, withIntermediateDirectories: true)
        let staffJob = staffDir + "/job.sh"
        try "#!/bin/sh\nexit 0\n".write(toFile: staffJob, atomically: true, encoding: .utf8)
        let staffLink = staffLinkDir + "/link.sh"
        XCTAssertEqual(symlink(safeScript, staffLink), 0)
        XCTAssertEqual(chown(staffDir, uid_t(bitPattern: -1), 20), 0)
        XCTAssertEqual(chown(staffLinkDir, uid_t(bitPattern: -1), 20), 0)
        XCTAssertEqual([chmod(staffDir, 0o775), chmod(staffLinkDir, 0o775), chmod(staffJob, 0o755)], [0, 0, 0])
        XCTAssertThrowsError(try binding("com.example.staff.target", [staffJob]), "0775 staff target parent must be refused")
        XCTAssertThrowsError(try binding("com.example.staff.link", [staffLink]), "0775 staff symlink parent must be refused")
        XCTAssertEqual([chmod(staffDir, 0o755), chmod(staffLinkDir, 0o755)], [0, 0])

        // 4. 0775 with admin (gid 80) is accepted for targets/ancestors, but never for LaunchAgents dir or plist.
        let adminDir = trustedRoot + "/admin0775"
        try FileManager.default.createDirectory(atPath: adminDir, withIntermediateDirectories: true)
        let adminJob = adminDir + "/job.sh"
        try "#!/bin/sh\nexit 0\n".write(toFile: adminJob, atomically: true, encoding: .utf8)
        if chown(adminDir, uid_t(bitPattern: -1), 80) == 0, chown(adminJob, uid_t(bitPattern: -1), 80) == 0 {
            XCTAssertEqual([chmod(adminDir, 0o775), chmod(adminJob, 0o775)], [0, 0])
            XCTAssertNoThrow(try binding("com.example.admin", [adminJob]), "0775 admin target must be accepted")
            // LaunchAgents directory and plist remain strictly 0o022 == 0 even when owned by admin group.
            if chown(folder, uid_t(bitPattern: -1), 80) == 0 {
                let plistPath = try plist("com.example.admin.strict", [adminJob])
                XCTAssertEqual(chmod(folder, 0o775), 0)
                XCTAssertThrowsError(try launchAgents.inspect(plistPath, label: "com.example.admin.strict"), "LaunchAgents dir stays strict 0o022 == 0")
                XCTAssertEqual(chmod(folder, 0o755), 0)
                if chown(plistPath, uid_t(bitPattern: -1), 80) == 0 {
                    XCTAssertEqual(chmod(plistPath, 0o664), 0)
                    XCTAssertThrowsError(try launchAgents.inspect(plistPath, label: "com.example.admin.strict"), "plist file stays strict 0o022 == 0")
                    XCTAssertEqual(chmod(plistPath, 0o644), 0)
                }
            }
        }
        // Unit-level verification of wheel (0), admin (80), staff (20), and world-writable modes.
        var info = stat()
        info.st_uid = geteuid()
        for (gid, mode, expected) in [
            (gid_t(0), mode_t(0o775), true), (gid_t(80), mode_t(0o775), true), (gid_t(80), mode_t(0o664), true),
            (gid_t(20), mode_t(0o775), false), (gid_t(20), mode_t(0o664), false),
            (gid_t(0), mode_t(0o777), false), (gid_t(80), mode_t(0o777), false), (gid_t(0), mode_t(0o666), false)
        ] {
            info.st_gid = gid
            info.st_mode = S_IFDIR | mode
            XCTAssertEqual(LaunchAgentInspector.isTrustedTarget(info), expected, "gid=\(gid) mode=\(String(mode, radix: 8))")
        }
    }

    // MARK: Whose process it is

    func testOnlyLaunchdsOwnAnswerCounts() throws {
        let shell = processNode(500, 1, "/bin/bash", ["/bin/bash"])
        let chain = [processNode(502, 500, "/x/keyotter"), shell, top]
        let command = ["/bin/bash", try script("job.sh")]
        try run("com.example.job", command, root: shell)
        launchd.pid = 500
        guard case .task(let root, let binding) = origin(chain) else { return XCTFail("\(origin(chain))") }
        XCTAssertEqual(root, shell)
        XCTAssertEqual(binding.label, "com.example.job")
        XCTAssertEqual(launchd.calls.values, [["list"], ["print", "gui/\(geteuid())/com.example.job"]])
        guard case .refused = origin(chain, isUnchanged: false) else { return XCTFail("changed") }

        let edits: [(String, (String) -> String)] = [
            ("not running", { $0.replacingOccurrences(of: "state = running", with: "state = waiting") }),
            ("another process", { $0.replacingOccurrences(of: "\tpid = 500", with: "\tpid = 501") }),
            ("another kind", { $0.replacingOccurrences(of: "type = LaunchAgent", with: "type = LaunchDaemon") }),
            ("submitted", { $0.replacingOccurrences(of: "\tactive count", with: "\tsubmitted by launchctl.1\n\tactive count") }),
            ("another job", { $0.replacingOccurrences(of: "/com.example.job = {", with: "/com.example.jab = {") }),
            ("loaded before an edit", { $0.replacingOccurrences(of: "job.sh", with: "jab.sh") }),
            ("one more argument", { $0.replacingOccurrences(of: "job.sh\n", with: "job.sh\n\t\t-x\n") }),
            // A variable with line breaks in it.
            ("a forged path", { $0.replacingOccurrences(of: "=> value", with: "=> v\n\t}\n\tpath = /x.plist") }),
            ("a forged path instead", { $0.replacingOccurrences(of: "\tpath = ", with: "\tpaths = ").replacingOccurrences(of: "=> value", with: "=> v\n\tpath = \(self.launchd.plistPath)") }),
            ("nothing", { _ in "" })
        ]
        for (name, edit) in edits {
            launchd.edit = edit
            guard case .refused = origin(chain) else { return XCTFail(name) }
        }
        launchd.edit = { $0 }
        launchd.error = KeyOtterError("timeout")
        guard case .refused(_, job: nil) = origin(chain) else { return XCTFail("no answer") }
        launchd.error = nil
    }

    func testLaunchctlHardeningAndAppFailureNeverFallsBackToOrdinary() throws {
        let expectedJob = LaunchAgentJob(domain: LaunchAgentBinding.domain, label: "com.example.appjob")
        let job = try script("job.sh")
        let appNode = processNode(600, 1, "/Applications/Demo.app/Contents/MacOS/Demo", ["/Applications/Demo.app/Contents/MacOS/Demo"])
        let appChain = [processNode(602, 600, "/x/keyotter"), appNode, top]
        try run("com.example.appjob", ["/bin/bash", job], root: appNode, ["WorkingDirectory": jobs])
        launchd.pid = 600

        // Baseline: valid .app LaunchAgent resolves to .task (not .ordinary).
        guard case .task = origin(appChain) else { return XCTFail("expected task for valid app LaunchAgent") }

        // 1. .app LaunchAgent with malformed/mismatched launchctl print MUST return .refused (with job), NEVER .ordinary.
        let appEdits: [(String, (String) -> String)] = [
            ("state waiting", { $0.replacingOccurrences(of: "state = running", with: "state = waiting") }),
            ("missing path", { $0.replacingOccurrences(of: "\tpath = \(self.launchd.plistPath)\n", with: "") }),
            ("bad header", { $0.replacingOccurrences(of: "/com.example.appjob = {", with: "/com.example.other = {") }),
            ("pid mismatch", { $0.replacingOccurrences(of: "\tpid = 600", with: "\tpid = 601") }),
            ("forged second type", { $0.replacingOccurrences(of: "=> value", with: "=> v\n\t}\n\ttype = Application") }),
            ("embedded newline in arguments", { $0.replacingOccurrences(of: "\(job)\n", with: "\(job)\nevil\n") }),
            ("PoC-A nested block open before dangerous env", { $0.replacingOccurrences(of: "=> value", with: "=> v\n\tfoo = {\n\t\tBASH_ENV => /evil.sh") }),
            ("PoC-B premature close before dangerous env", { $0.replacingOccurrences(of: "=> value", with: "=> v\n\t}\n\t\tBASH_ENV => /evil.sh") }),
            ("PoC-C submitted by injected in env", { $0.replacingOccurrences(of: "=> value", with: "=> v\n\tsubmitted by fake") }),
            ("PoC-D premature close inside arguments", { $0.replacingOccurrences(of: "\(job)\n", with: "\(job)\n\t}\n\tevil_line\n") }),
            ("R2-M4 unclosed trailing arguments block", { _ in
                """
                gui/\(geteuid())/com.example.appjob = {
                \tpath = \(self.launchd.plistPath)
                \ttype = LaunchAgent
                \tstate = running
                \tworking directory = \(self.jobs)
                \tpid = 600
                \tprogram = /bin/bash
                \targuments = {
                \t\t/bin/bash
                \t\t\(job)
                """
            })
        ]
        for (name, edit) in appEdits {
            launchd.edit = edit
            guard case .refused(_, let refusedJob) = origin(appChain) else { return XCTFail("app LaunchAgent must not fall back to ordinary: \(name)") }
            XCTAssertEqual(refusedJob, expectedJob, name)
        }
        launchd.edit = { $0 }

        // launchctl print error after PID matched in list -> .refused with job, NEVER .ordinary.
        launchd.printError = KeyOtterError("print failed")
        guard case .refused(_, let errJob) = origin(appChain) else { return XCTFail("print error must not fall back to ordinary") }
        XCTAssertEqual(errJob, expectedJob)
        launchd.printError = nil

        // Ordinary Application type (non-LaunchAgent) still returns .ordinary for .app.
        launchd.type = "Application"
        XCTAssertEqual(origin(appChain), .ordinary)
        launchd.type = "LaunchAgent"

        // 2. Dangerous env var name in environment / inherited environment / default environment -> .refused with job.
        for blockName in ["environment", "inherited environment", "default environment"] {
            launchd.edit = {
                $0.replacingOccurrences(
                    of: "\tenvironment = {\n\t\tSOME => value\n\t}",
                    with: "\t\(blockName) = {\n\t\tBASH_ENV => /evil.sh\n\t}"
                )
            }
            guard case .refused(let reason, let envJob) = origin(appChain) else { return XCTFail("dangerous env in \(blockName) must be refused") }
            XCTAssertEqual(envJob, expectedJob, blockName)
            XCTAssertFalse(reason.contains("/evil.sh"), "env value must never appear in error")
        }
        launchd.edit = { $0 }

        // 3. WorkingDirectory mismatch -> .refused with job.
        launchd.workingDirectory = nil
        guard case .refused(_, let wdMissingJob) = origin(appChain) else { return XCTFail("missing working directory must be refused") }
        XCTAssertEqual(wdMissingJob, expectedJob)
        launchd.workingDirectory = trustedRoot
        guard case .refused(_, let wdWrongJob) = origin(appChain) else { return XCTFail("mismatched working directory must be refused") }
        XCTAssertEqual(wdWrongJob, expectedJob)
        launchd.workingDirectory = jobs

        // 4 & 5. End-to-end: WorkingDirectory mismatch and disk ProgramArguments mismatch both drop old grants immediately and log .integrity.
        let shell = try bash()
        for kind in ["arguments", "workingDirectory"] {
            try run("com.example.mismatch", ["/bin/bash", job], root: shell, ["WorkingDirectory": jobs])
            decide(.allow(.host, .ninetyDays))
            try assertRead(windows: 1, unseals: 1, kind)
            try assertRead(windows: 0, unseals: 0, kind)
            let beforeIntegrity = try events(.integrity).count
            if kind == "arguments" {
                // Edit plist ProgramArguments on disk without reloading launchd.
                try plist("com.example.mismatch", ["/bin/bash", job, "--extra"], ["WorkingDirectory": jobs])
            } else {
                // Simulate launchd still having a different WorkingDirectory than disk plist.
                launchd.workingDirectory = trustedRoot
            }
            decide(.once)
            try assertRead(windows: 1, unseals: 1, kind)
            XCTAssertEqual(service.status.grants.count, 0, "old memory grant must be dropped on \(kind) mismatch")
            XCTAssertEqual(savedKeys(), [], "old saved grant must be dropped on \(kind) mismatch")
            XCTAssertEqual(try events(.integrity).count, beforeIntegrity + 1, "integrity event expected for \(kind) mismatch")
        }
    }

    func testTerminalsAndApplicationsAreLeftAlone() {
        let below = [processNode(502, 500, "/x/keyotter"), processNode(500, 400, "/bin/zsh")]
        for path in [
            "/Applications/iTerm.app/Contents/MacOS/iTerm2", "/usr/local/bin/tmux", "/Applications/Orca Agents.app/Contents/MacOS/Orca Agents", "/usr/libexec/sshd-session", "/opt/wezterm-mux-server",
            "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper.app/Contents/MacOS/Code Helper"
        ] { XCTAssertEqual(origin(below + [processNode(400, 1, path), top]), .ordinary, path) }
        XCTAssertEqual(launchd.calls.values.count, 0, "launchd was not even asked")

        launchd.type = nil
        XCTAssertEqual(origin(below + [processNode(400, 1, "/Applications/Demo.app/Contents/MacOS/Demo"), top]), .ordinary)
        XCTAssertEqual(origin(below), .ordinary, "a chain that does not reach launchd is judged as before")
        for path in [
            "/bin/bash", "/opt/tool", "/Applications/Demo.app/Contents/Resources/node", "/Applications/Demo.app/Contents/MacOS/python3.13",
            "/Library/Frameworks/Python.framework/Versions/3.13/Resources/Python.app/Contents/MacOS/Python"
        ] {
            guard case .refused(_, job: nil) = origin(below + [processNode(400, 1, path), top]) else { return XCTFail(path) }
        }
        guard case .refused = origin([processNode(502, 1, "/Applications/KeyOtter.app/Contents/MacOS/x"), top]) else { return XCTFail("the CLI alone") }
    }

    /// They live inside Xcode.app or a framework, but nobody works in them.
    private static let developer = "/Applications/Xcode.app/Contents/Developer/"
    private static let xcodePython = developer + "Library/Frameworks/Python3.framework/Versions/3.9/Resources/Python.app/Contents/MacOS/Python"
    private static let commandLineTools = [
        xcodePython, developer + "usr/bin/xctest", developer + "Toolchains/XcodeDefault.xctoolchain/usr/bin/swift",
        "/Library/Frameworks/Python.framework/Versions/3.13/Resources/Python.app/Contents/MacOS/Python"
    ]

    func testJobsRunByXcodesToolsMayKeepAGrant() throws {
        let job = try script("job.py", "1\n", mode: 0o644)
        let command = ["/usr/bin/python3", job]
        for path in Self.commandLineTools {
            let root = processNode(500, 1, path)
            try run("com.example.python", command, root: root)
            launchd.pid = 500
            let found = origin([processNode(502, 500, "/x/keyotter"), root, top])
            guard case .task(root: root, let binding) = found else { return XCTFail("\(path): \(found)") }
            XCTAssertEqual(binding.targets.map(\.declaredPath), [job], path)
        }

        // The whole way, with the real one. Where it lives depends on the developer tools that are selected.
        try run("com.example.python", command, root: python())
        try assertRead(windows: 1, unseals: 1)
        let request = try XCTUnwrap(presented.values.last)
        XCTAssertEqual(GrantScope.allCases.filter(request.allows), [.once, .host])
        XCTAssertEqual(ApprovalSummary(request).title(of: .host), "此启动任务")
        XCTAssertEqual(service.status.grants.map(\.label), ["任务 com.example.python"])
        try assertRead(windows: 0, unseals: 0)
    }

    /// `/usr/bin/python3` replaces itself several times before it is the interpreter.
    private func python() throws -> ProcessNode {
        let pid = try launch("/usr/bin/python3", ["-I", "-c", "input()"]).identity.pid
        for _ in 0..<200 {
            if let node = ProcessInspector.node(pid), node.path.hasSuffix(".app/Contents/MacOS/Python") {
                return ProcessNode(identity: node.identity, ppid: 1, path: node.path)
            }
            usleep(50_000)
        }
        throw KeyOtterError("python3 did not start")
    }

    func testDetachedXcodeToolsAreOnlyApprovedOnce() throws {
        launchd.type = nil
        for path in Self.commandLineTools {
            let root = processNode(500, 1, path)
            XCTAssertFalse(SessionAnchor.isInteractiveHost(root), path)
            XCTAssertEqual(SessionAnchor.hostName(of: root), (path as NSString).lastPathComponent)
            guard case .refused(_, job: nil) = origin([processNode(502, 500, "/x/keyotter"), root, top]) else { return XCTFail(path) }
        }

        let live = try bash()
        come(from: ProcessNode(identity: live.identity, ppid: 1, path: Self.xcodePython))
        decide(.once)
        try assertRead(windows: 1, unseals: 1)
        XCTAssertEqual(GrantScope.allCases.filter(try XCTUnwrap(presented.values.last).allows), [.once])
        for scope in [GrantScope.session, .project, .host] {
            decide(.allow(scope, .ninetyDays))
            XCTAssertEqual(try read().status, 1, "\(scope)")
        }
        XCTAssertEqual([service.status.grants.count, savedKeys().count], [0, 0])
    }

    func testApplicationsThatPeopleWorkInRemainHosts() {
        let hosts: [(path: String, name: String)] = [
            ("/Applications/Xcode.app/Contents/MacOS/Xcode", "Xcode"),
            ("/Applications/Orca.app/Contents/MacOS/Orca", "Orca"),
            ("/Applications/Orca.app/Contents/Frameworks/Orca Helper.app/Contents/MacOS/Orca Helper", "Orca"),
            ("/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal", "Terminal"),
            ("/Applications/iTerm2.app/Contents/MacOS/iTerm2", "iTerm2"),
            ("/Applications/Cursor.app/Contents/MacOS/Cursor", "Cursor")
        ]
        for (path, name) in hosts {
            let host = processNode(400, 1, path)
            XCTAssertTrue(SessionAnchor.isInteractiveHost(host), path)
            XCTAssertEqual(SessionAnchor.hostName(of: host), name, path)
            // Also when one of Xcode's own tools runs in between.
            for tool in ["/bin/zsh", Self.xcodePython] {
                XCTAssertEqual(origin([processNode(502, 500, "/x/keyotter"), processNode(500, 400, tool), host, top]), .ordinary, path)
            }
        }
        XCTAssertEqual(launchd.calls.values.count, 0, "launchd was not even asked")
    }

    // MARK: The file

    private func record(_ change: (inout [String: Any]) -> Void = { _ in }) throws -> GrantRecord {
        let digest = Data(repeating: 1, count: 32).base64EncodedString()
        var fields: [String: Any] = [
            "grantID": "g", "recordID": "r", "uid": geteuid(), "seal": digest, "keyName": "work", "recipient": "age1x", "vaultPath": "/v/a.yaml", "vaultDigest": digest, "key": "ONE",
            "scope": "host", "host": try requirement(for: "com.apple.bash"), "issued": 1_800_000_000, "signatures": [:] as [String: String],
            "launchAgent": [
                "domain": "gui/\(geteuid())", "label": "l", "plistPath": "/h/Library/LaunchAgents/l.plist", "plistDigest": digest,
                "targets": [["declaredPath": "/a", "resolvedPath": "/b", "sha256": digest]]
            ] as [String: Any]
        ]
        change(&fields)
        return try JSONDecoder().decode(GrantRecord.self, from: JSONSerialization.data(withJSONObject: fields))
    }

    func testEveryFieldOfAJobIsSigned() throws {
        let key = try store.key(named: "work")
        let secret = try sealer.unseal(key.sealed)
        defer { secret.wipe() }
        let signer = try GrantAuthenticator(secret, key.sealed)
        var original = try record()
        signer.sign(&original, lasting: .ninetyDays)
        XCTAssertTrue(signer.isAuthentic(original))
        let other = Data(repeating: 9, count: 32).base64EncodedString()
        let target: [String: Any] = ["declaredPath": "/a", "resolvedPath": "/b", "sha256": Data(repeating: 1, count: 32).base64EncodedString()]
        let changes: [(String, Any)] = [
            ("domain", "gui/0"), ("label", "m"), ("plistPath", "/h/Library/LaunchAgents/m.plist"), ("plistDigest", other), ("targets", [target, target]),
            ("targets", [target.merging(["declaredPath": "/c"]) { $1 }]), ("targets", [target.merging(["resolvedPath": "/c"]) { $1 }]), ("targets", [target.merging(["sha256": other]) { $1 }])
        ]
        for (field, value) in changes {
            var changed = try record { $0["launchAgent"] = ($0["launchAgent"] as? [String: Any])?.merging([field: value]) { $1 } }
            changed.signatures = original.signatures
            XCTAssertFalse(signer.isAuthentic(changed), field)
        }
        var plain = try record { $0["launchAgent"] = nil }
        let v1Prefix = Data([0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 1])
        let v2Prefix = Data([0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 2])
        XCTAssertEqual(Data(plain.payload(lasting: .ninetyDays).prefix(12)), v1Prefix, "ordinary records must stay version 1")
        XCTAssertEqual(Data(original.payload(lasting: .ninetyDays).prefix(12)), v2Prefix, "launch agent records must use version 2 domain prefix")
        plain.signatures = original.signatures
        XCTAssertFalse(signer.isAuthentic(plain), "a job's grant does not become one for all of bash")
        signer.sign(&plain, lasting: .ninetyDays)
        plain.launchAgent = original.launchAgent
        XCTAssertFalse(signer.isAuthentic(plain), "nor the other way round")
    }

    func testOldRecordsLiveOnNextToThoseOfJobs() throws {
        // Given as version 1.3.0 gave them.
        decide(.allow(.project, .always))
        try service.updateConfig { $0.maxGrantDuration = .always }
        try assertRead(windows: 1, unseals: 1)
        decide(.allow(.host, .always))
        try assertRead("TWO", windows: 1, unseals: 1)
        let old = records()
        let fields: Set = ["grantID", "recordID", "uid", "seal", "keyName", "recipient", "vaultName", "vaultRoot", "vaultPath", "vaultDigest", "key", "scope", "host", "issued", "signatures"]
        XCTAssertEqual(old.map { Set($0.keys).subtracting(["directory"]) }, [fields, fields], "nothing that version 1.3.0 does not know")

        let shell = try bash()
        try run("com.example.job", ["/bin/bash", try script("job.sh")], root: shell)
        try assertRead(windows: 1, unseals: 1)
        let now = records()
        XCTAssertEqual(now.count, 3)
        XCTAssertEqual(now.prefix(2).map { $0 as NSDictionary }, old.map { $0 as NSDictionary })
        let contents = try JSONSerialization.jsonObject(with: Data(contentsOf: URL(fileURLWithPath: grantsPath))) as? [String: Any]
        XCTAssertEqual(contents?["version"] as? Int, 1)

        try restart()
        XCTAssertEqual(try restore(), [3, 1])
        try assertRead(windows: 0, unseals: 0)
        try service.updateConfig { $0.maxGrantDuration = .ninetyDays }
        XCTAssertEqual(records().map { ($0["signatures"] as? [String: String])?.keys.sorted() }, [["90d"], ["90d"], ["90d"]])
        try restart()
        let task = try XCTUnwrap(service.status.grants.first { $0.isLaunchAgent == true })
        XCTAssertEqual(service.revoke(id: task.id), .done)
        XCTAssertEqual(records().map { $0["recordID"] as? String }, old.map { $0["recordID"] as? String })
        callerChain = nil
        try assertRead(windows: 0, unseals: 1)
        try assertRead("TWO", windows: 0, unseals: 0)
        XCTAssertEqual(try events(.integrity).count, 0)
    }

    func testAJobsGrantCannotBeTurnedIntoOneForTheInterpreter() throws {
        let shell = try bash()
        for isStart in [true, false] {
            try run("com.example.job", ["/bin/bash", try script("job.sh")], root: shell)
            decide(.allow(.host, .ninetyDays))
            try assertRead(windows: 1, unseals: 1)
            try restart { try edit { $0["launchAgent"] = nil } }
            XCTAssertEqual(savedKeys(), ["ONE"], "looks like any other record so far")
            callerChain = { $0 + [shell] }
            decide(.once)
            let count = try events(.integrity).count
            if isStart { XCTAssertEqual(try restore(), [0, 1]) }
            try assertRead(windows: 1, unseals: isStart ? 1 : 2)
            XCTAssertEqual([savedKeys().count, service.status.grants.count], [0, 0])
            XCTAssertEqual(try events(.integrity).count, count + 1)
        }
    }

    /// The paths in a record mean nothing before its signature has been checked.
    func testNoFileIsReadForAForgedRecord() throws {
        try run("com.example.job", ["/bin/bash", try script("job.sh")], root: bash())
        try assertRead(windows: 1, unseals: 1)
        let pipe = jobs + "/pipe"
        XCTAssertEqual(mkfifo(pipe, 0o600), 0)
        try restart { try edit { $0["launchAgent"] = ($0["launchAgent"] as? [String: Any])?.merging(["plistPath": "/x/Library/LaunchAgents/x.plist"]) { $1 } } }
        XCTAssertEqual(try restore(), [0, 1])
        let event = try XCTUnwrap(events(.integrity).last)
        XCTAssertTrue(event.error?.contains("与批准时不一致") == true, "as forged, not as changed: \(event.error ?? "")")
    }

    // MARK: What the user reads

    @MainActor func testTexts() throws {
        let shell = try bash()
        try run("com.example.backup", ["/bin/bash", try script("job.sh")], root: shell)
        try assertRead(windows: 1, unseals: 1)
        let request = try XCTUnwrap(presented.values.last)
        let summary = ApprovalSummary(request)
        XCTAssertEqual(summary.title, "启动任务 com.example.backup 请求使用密钥")
        XCTAssertTrue(summary.source.hasPrefix("LaunchAgent · ") && summary.source.hasSuffix("/com.example.backup.plist"), summary.source)
        XCTAssertEqual(summary.title(of: .host), "此启动任务")
        XCTAssertEqual(
            summary.note(for: .host, lasting: .sevenDays), "⚠️ 7 天内此启动任务（com.example.backup，plist 与目标脚本未改动时）读这 1 个变量免弹窗，锁屏与休眠继续有效。"
        )
        let view = ApprovalView(request: request, showsDetails: true) { _ in }
        XCTAssertEqual(view.unavailableReason(GrantScope.project), "启动任务只能选「仅本次」或「此启动任务」")
        XCTAssertGreaterThan(NSHostingView(rootView: view).fittingSize.height, 300)

        let long = AgentStatus.Grant(
            id: "1", scope: .host, label: "任务 " + String(repeating: "com.example.", count: 9) + "job", ownerPID: 0, keyName: "work", vaultName: "work", vaultPath: file,
            operation: .read, keys: ["ONE"], secondsLeft: 86400, isLaunchAgent: true
        )
        let text = GrantGroup(grants: [long]).title
        XCTAssertLessThanOrEqual(text.count, 72)
        XCTAssertTrue(text.hasPrefix("任务 com."), text)
        let data = try JSONSerialization.data(withJSONObject: ((try JSONSerialization.jsonObject(with: JSONEncoder().encode(long))) as? [String: Any] ?? [:]).filter { $0.key != "isLaunchAgent" })
        XCTAssertNil(try JSONDecoder().decode(AgentStatus.Grant.self, from: data).isLaunchAgent, "an older app does not send it")
    }
}
