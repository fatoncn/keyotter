import Darwin
import Foundation
import NanoKeyCore

let usage = """
nanokey：用 Touch ID 放行 SOPS/age 密钥的命令行客户端

  nanokey status
  nanokey init [--vault-dir <目录>]
  nanokey import [--vault-dir <目录>]
  nanokey keys --file <保险库>
  nanokey set --file <保险库> <键名>
  nanokey run --file <保险库> [--file <保险库>...] [--only K1,K2] [--pristine] -- <命令> [参数...]
  nanokey revoke (--all | --id <授权编号>)
  nanokey lock

set 和 import 只从隐藏输入或标准输入读取秘密，不接受命令行参数。
"""

struct UsageError: Error { let message: String }

/// Options are consumed as they are read; whatever is left over is a mistake.
struct Options {
    private var arguments: [String]
    init(_ arguments: [String]) { self.arguments = arguments }

    mutating func values(_ name: String) throws -> [String] {
        var result: [String] = []
        while let index = arguments.firstIndex(of: name) {
            guard index + 1 < arguments.count else { throw UsageError(message: "\(name) 缺少取值") }
            result.append(arguments[index + 1])
            arguments.removeSubrange(index...(index + 1))
        }
        return result
    }

    mutating func value(_ name: String) throws -> String? {
        let all = try values(name)
        guard all.count <= 1 else { throw UsageError(message: "\(name) 只能出现一次") }
        return all.first
    }

    mutating func required(_ name: String) throws -> String {
        guard let value = try value(name) else { throw UsageError(message: "缺少 \(name)") }
        return value
    }

    mutating func flag(_ name: String) -> Bool {
        guard let index = arguments.firstIndex(of: name) else { return false }
        arguments.remove(at: index)
        return true
    }

    mutating func positional(_ label: String) throws -> String {
        guard let first = arguments.first, !first.hasPrefix("-") else { throw UsageError(message: "缺少\(label)") }
        return arguments.removeFirst()
    }

    /// Does not echo the leftovers: one of them could be a secret typed by mistake.
    func finish() throws {
        guard arguments.isEmpty else { throw UsageError(message: "有多余或无法识别的参数（秘密不能通过命令行参数传入）") }
    }
}

func absolute(_ path: String) -> String { URL(fileURLWithPath: path).path }

func store(_ directory: String?) -> KeyStore { directory.map { KeyStore(directory: absolute($0)) } ?? .standard }

func client() throws -> AgentClient {
    let store = KeyStore.standard
    #if DEBUG
    if getenv("NANOKEY_DATA_DIR") != nil { return AgentClient(socketPath: store.socketPath) { _ in true } }
    #endif
    let agent = try CodeIdentity(binary: InstallLayout.agentPath())
    return AgentClient(socketPath: store.socketPath, trust: agent.matches)
}

func ask(_ request: AgentRequest) throws -> AgentResponse {
    let response = try client().send(request)
    if case .failure(let message) = response { throw NanoKeyError(message) }
    return response
}

/// Reads one secret from a no-echo prompt, or from stdin when it is not a terminal.
func readSecret(prompt: String) throws -> Data {
    guard isatty(STDIN_FILENO) != 0 else {
        var data = Data()
        while let chunk = try FileHandle.standardInput.read(upToCount: 65536), !chunk.isEmpty {
            data.append(chunk)
            guard data.count <= 1 << 20 else { throw NanoKeyError("输入过大") }
        }
        if data.last == 0x0A { data.removeLast() }
        if data.last == 0x0D { data.removeLast() }
        return data
    }
    var buffer = [CChar](repeating: 0, count: 4096)
    defer { memset_s(&buffer, buffer.count, 0, buffer.count) }
    guard readpassphrase(prompt, &buffer, buffer.count, RPP_REQUIRE_TTY) != nil else { throw NanoKeyError("读取输入失败") }
    let length = strlen(buffer)
    // The terminal driver silently cuts lines at 1024 bytes.
    guard length < 1023 else { throw NanoKeyError("终端单行输入最长 1022 字节，请改用管道从标准输入传入") }
    return buffer.withUnsafeBytes { Data($0.prefix(length)) }
}

func initialize(_ options: inout Options) throws {
    let store = store(try options.value("--vault-dir"))
    try options.finish()
    guard isatty(STDOUT_FILENO) != 0 else {
        throw NanoKeyError("当前不是交互终端，不会输出恢复码。请从 NanoKey 菜单栏图标里选择「初始化」")
    }
    let sops = SopsAdapter()
    let secret = try sops.generateMasterKey()
    let sealed = try store.create(secret: secret, sealer: SecureEnclaveKeySealer(requireUserPresence: true), sops: sops)
    print("主密钥已由安全隔区封存。公钥：\(sealed.recipient)\n")
    print("恢复码只显示这一次，请离线抄存；换机或重置后只能靠它解密：\n")
    fflush(stdout)
    try secret.withBytes { try FileHandle.standardOutput.write(contentsOf: Data($0)) }
    print("\n")
}

func importKey(_ options: inout Options) throws {
    let store = store(try options.value("--vault-dir"))
    try options.finish()
    let secret = try SopsAdapter.masterKey(in: readSecret(prompt: "恢复码（不回显）："))
    let sealed = try store.create(
        secret: secret, sealer: SecureEnclaveKeySealer(requireUserPresence: true), sops: SopsAdapter()
    )
    print("主密钥已导入并由安全隔区封存。公钥：\(sealed.recipient)")
}

func setValue(_ options: inout Options) throws {
    let file = absolute(try options.required("--file"))
    let key = try options.positional("键名")
    try options.finish()
    guard let value = String(data: try readSecret(prompt: "\(key) 的值（不回显）："), encoding: .utf8) else {
        throw NanoKeyError("密钥值必须是 UTF-8 文本")
    }
    try SopsAdapter.validate(key: key, value: value)
    if access(file, F_OK) == 0 {
        _ = try ask(.set(file: file, key: key, value: value))
    } else {
        guard let sealed = try KeyStore.standard.load() else { throw NanoKeyError("还没有主密钥，请先初始化") }
        try SopsAdapter().createVault(at: file, key: key, value: value, recipient: sealed.recipient)
    }
    print("已加密写入 \(key)")
}

func run(_ options: inout Options, command: [String]?) throws {
    let files = try options.values("--file").map(absolute)
    let only = try options.value("--only")?.split(separator: ",").map(String.init)
    let pristine = options.flag("--pristine")
    try options.finish()
    guard !files.isEmpty else { throw UsageError(message: "缺少 --file") }
    if let only, only.isEmpty { throw UsageError(message: "--only 缺少键名") }
    guard let command, let program = command.first else { throw UsageError(message: "缺少「-- <命令>」") }

    guard case .environment(let values) = try ask(.run(files: files, only: only)) else { throw NanoKeyError("响应异常") }
    // Looked up with the caller's PATH, so neither --pristine nor a vault entry changes which program runs.
    let searchPath = ProcessInfo.processInfo.environment["PATH"] ?? "/usr/bin:/bin"
    if pristine {
        for name in ProcessInfo.processInfo.environment.keys { unsetenv(name) }
    }
    for (name, value) in values { setenv(name, value, 1) }
    var arguments: [UnsafeMutablePointer<CChar>?] = command.map { strdup($0) }
    arguments.append(nil)
    execvP(program, searchPath, &arguments)
    let error = errno
    fputs("nanokey: 无法执行 \(DisplayText.plain(program))：\(String(cString: strerror(error)))\n", stderr)
    exit(error == ENOENT ? 127 : 126)
}

func showStatus() throws {
    guard case .status(let status) = try ask(.status) else { throw NanoKeyError("响应异常") }
    switch status.state {
    case .uninitialized: print("状态：未初始化")
    case .locked: print("状态：已锁定")
    case .unlocked: print("状态：已解锁")
    }
    if let recipient = status.recipient { print("公钥：\(recipient)") }
    print("活动会话授权：\(status.grants.count)")
    for grant in status.grants {
        let operation = grant.operation == .read ? "读取" : "写入"
        let anchor = "\(DisplayText.plain(grant.anchorName))(\(grant.anchorPID))"
        print("  \(grant.id)  \(anchor)  \(operation)  \(DisplayText.plain(grant.vaultPath))  剩 \(grant.secondsLeft / 60) 分钟")
    }
}

func main(_ arguments: [String]) throws {
    let split = CommandSplit(arguments)
    var options = Options(Array(split.options.dropFirst()))
    let command = split.options.first
    guard command == "run" || split.command == nil else { throw UsageError(message: "只有 run 支持「--」") }
    switch command {
    case "status":
        try options.finish()
        try showStatus()
    case "init": try initialize(&options)
    case "import": try importKey(&options)
    case "keys":
        let vault = try VaultFile(path: absolute(try options.required("--file")))
        try options.finish()
        vault.keys.forEach { print(DisplayText.plain($0)) }
    case "set": try setValue(&options)
    case "run": try run(&options, command: split.command)
    case "revoke":
        let id = try options.value("--id")
        guard options.flag("--all") != (id != nil) else { throw UsageError(message: "revoke 需要 --all 或 --id 之一") }
        try options.finish()
        _ = try ask(.revoke(id: id))
        print("已撤销")
    case "lock":
        try options.finish()
        _ = try ask(.lock)
        print("已锁定")
    case "--internal-sops-key":
        let key = try client().fetchSopsKey(nonce: options.positional("编号"))
        try key.withBytes { try FileHandle.standardOutput.write(contentsOf: Data($0)) }
    case "help", "--help", "-h": print(usage)
    default: throw UsageError(message: "未知命令")
    }
}

do {
    try main(Array(CommandLine.arguments.dropFirst()))
} catch let error as UsageError {
    fputs("nanokey: \(error.message)\n\n\(usage)\n", stderr)
    exit(2)
} catch {
    fputs("nanokey: \(error.localizedDescription)\n", stderr)
    exit(1)
}
