import Darwin
import Foundation
import KeyOtterCore

let usage = """
keyotter：用 Touch ID 放行 SOPS/age 密钥的命令行客户端

  keyotter status
  keyotter init | import -v <密钥库> --vault-dir <目录>              新建密钥库并生成专属主密钥，或用恢复码接入已有密钥库
  keyotter recipient [--key <主密钥> | -v <密钥库>]                 输出公钥 age1…
  keyotter config [--default-vault <密钥库>] [--grant-ttl <30m|24h|7d|max>] [--max-grant-ttl <90d|365d|always>] [--default-scope <once|session|project|host>] [--restore-on-launch <on|off>]
  keyotter config --bind-vault <密钥库> --vault-dir <目录> [--key <主密钥>] | --unbind-vault <密钥库>
  keyotter list [-v <密钥库> | --all]
  keyotter keys [-v <密钥库>] (--file <保险库> | -p <项目> -e <环境>) [--desc]
  keyotter set  [-v <密钥库>] (--file <保险库> | -p <项目> -e <环境>) [--key <主密钥>] [--risk <config|standard|asset>]
                --name <名称> [--desc <描述>] [--scope <范围>] [--reason <用途>] <键名>
  keyotter meta [-v <密钥库>] (--file <保险库> | -p <项目> -e <环境>) <键名> [--name <名称>] [--desc <描述> | --clear-desc]
  keyotter risk [-v <密钥库>] (--file <保险库> | -p <项目> -e <环境>) [<键名>] [<config|standard|asset|default>] [--reason <用途>]
  keyotter rm   [-v <密钥库>] (--file <保险库> | -p <项目> -e <环境>) (<键名> | --all) [--reason <用途>]   删除一个键，或整个文件及其设置
  keyotter sync [-v <密钥库> | --all] [--allow-delete] [--reason <用途>]   立即推送；含删除的改动须加 --allow-delete，由用户用 Touch ID 确认
  keyotter run  [-v <密钥库>] [--file <保险库>]... [-p <项目> -e <环境>] [--only K1,K2] [--pristine] [--background]
                [--scope <范围>] --reason <用途> -- <命令> [参数...]
  keyotter revoke (--all | --id <授权编号>)
  keyotter lock                          清除内存中的主密钥，收回资产类和写入授权；普通变量的读取授权保留，要全部收回用 revoke --all
  keyotter log [--limit <条数>] [--json]  查看本机调用日志，默认最近 50 条

-p <项目> -e <dev|staging|prod> 即密钥库目录里的 <项目>/<环境>.yaml。
--file 在密钥库目录里查找，如 shared/llm.yaml；以 / ./ ../ ~/ 开头或没有密钥库时，按普通路径处理。
密钥库是绑定了一把主密钥的目录，如个人的 personal 和工作的 work。不写 -v 时，当前目录在哪个密钥库里就用哪个，
否则用默认密钥库（keyotter status 标「（默认）」，用 config --default-vault 切换）。每个密钥库只用自己的主密钥，一次 run 不能混用两把。
多个密钥库或多把主密钥时，set 必须带 -v <密钥库> 或明确路径 --file（以 / ./ ../ ~/ 开头），不走默认回退；用 risk、meta 修改和 rm 时相同。密钥库本身是 Git 仓库时，写入后自动提交，并在后台推送。
批量写入时，给 set、meta、risk、rm 加 --no-push 或设 KEYOTTER_NO_PUSH=1，只提交不推送，最后执行一次 keyotter sync。待推送的改动删了文件或两个以上的键，或有文件被删但未提交时，自动推送会暂停。
名称（新键必填，最长 60 字符）和描述（选填，最长 200 字符）显示在弹窗里，明文随 Git 同步，不要写入秘密。写人能看懂的名称；
已有名称的键改值时可省略 --name，旧键缺名称时用 keyotter meta 补上，不弹窗。
危险等级分普通 standard 和资产类 asset，存在密钥库的 .keyotter.json 里；没有设置时，路径含 prod 或 production 的是资产类。risk 不写 <键名>、直接写 standard|asset|default，即设置整个文件的等级。
配置 config 用于非密钥的值：明文存在 .keyotter.json 里并随 Git 同步，读写都不弹窗，只记调用日志。只能逐个键设置，仓库必须私有；
凭据一律用 standard 或 asset。已加密的键改为 config 要用户确认；改回加密后，旧明文仍留在 Git 历史里。

AI agent 调用规范（你组装请求，人只把关）：
1. 先自查。以下三条不解密、不弹窗：
     keyotter status                      守护端是否就绪、主密钥、密钥库目录、现有授权；报错说没有运行时，请用户启动 KeyOtter.app
     keyotter list --all                  所有密钥库里有哪些保险库，格式为 <密钥库>:<路径>
     keyotter keys -p myapp -e dev        可用的变量名（或 keyotter keys --file <保险库>），资产类标 [asset]，配置标 [config]；加 --desc 附上名称和描述
2. 只取必需的变量，并用一句话说明用途，让人一眼看清要批准什么。run 必填 --reason，缺少或留空时报参数错误，不弹窗：
     keyotter run -p myapp -e dev --only API_TOKEN,DB_URL --reason '运行集成测试' -- pnpm test
   多个 --file 按顺序叠加，同名键以后面的为准，-p/-e 排在最后。环境不可信时加 --pristine：不继承任何变量，包括 PATH。
3. 平时不写 --scope：弹窗按用户的默认偏好预选（出厂为 project，普通变量的读取为 7 天），由人决定；写了会盖掉用户的偏好。写入（set）通常只需单次，默认预选 once（仅本次），不跟随读取的默认范围偏好。
   只在明确只需单次（--scope once）或确需更窄范围时才写。各范围只免弹已批准的变量，读写分开授权：
     once     只放行这一次命令
     session  只限本会话
     project  同一应用里，在同一项目目录下的会话；当前目录不能当作项目时，自动收窄为 session
     host     整个应用的所有会话；不要主动要求，除非用户明说。调用方是登录启动任务（LaunchAgent）时指「此启动任务」，plist 或目标脚本一改动就失效
   默认预选的时长和范围是用户的偏好，见 keyotter status，不要代为修改。普通变量的读取授权最长为用户设的上限（出厂 90 天），锁屏后仍有效；project 和 host 的授权在重启后也有效，KeyOtter 启动时请用户用 Touch ID 恢复；没有恢复的，首次读取由用户用一次 Touch ID 恢复，不弹窗。
   资产类总是预选 once，不能选 host，最长 30 分钟，锁屏即失效；写入同样最长 30 分钟、锁屏即失效。
   不要为了少弹窗把资产类降为 standard，也不要把凭据存成 config；确需降级时先问用户，降级每次都要用户在弹窗里确认。
   --reason 最长 120 字符，不要写入秘密；写操作可以不写。
4. 不让秘密进入上下文。「--」后直接写业务命令，变量只注入该进程；严禁用 env、printenv、echo "$KEY" 等输出密钥。起常驻服务或代理用 keyotter run --background … -- <命令>，不要在末尾加 shell 的 &：父 shell 先退出会断掉宿主授权链。它在前台等到审批结束，启动后只输出子进程 PID 就退出；命令的输出全部丢弃。
5. 等人把关。没有可用授权时，run、更新已有保险库的 set 和降低危险等级会弹窗，rm 删除加密的键每次都弹窗，等用户用 Touch ID 确认，弹窗显示后最长 10 分钟，
   前面有别的请求时要先排队。不排队时调用超时至少留 12 分钟，另加命令耗时；可能排队的再加排队时间（审批全程最长约 62 分钟），或放到后台执行并等它结束。
6. 被拒就停。退出码 1 且 stderr 以「keyotter: 」开头，表示被拒绝、超时或出错：立即停下，把原因告诉用户并等待答复，
   严禁自动重试、反复弹窗。
7. 写入秘密走管道，不放进命令行参数：printf '%s' "$VAL" | keyotter set -p myapp -e dev --name '测试接口令牌' --desc '只读' <键名>
   多个密钥库或多把主密钥时必须加 -v <密钥库>，存进默认密钥库也要写明；不确定写到哪个库就先问用户。

退出码：0 成功；1 被拒绝或运行错误；2 参数错误；126 无法执行，或等待确认期间命令的符号链接被改动；
        127 找不到命令。run 开始执行后，透传目标命令自己的退出码；--background 启动成功即为 0，不代表服务已就绪。
"""

struct UsageError: Error { let message: String }

/// The command could not be started. Uses the shell's conventions: 127 not found, 126 not executable.
struct LaunchError: Error {
    let message: String
    let status: Int32
}

/// Options are consumed as they are read; whatever is left over is a mistake.
struct Options {
    private var arguments: [String]
    init(_ arguments: [String]) { self.arguments = arguments }

    /// None of them is ever meant as a value. In the place of one, the value was forgotten, e.g. by a script with an empty
    /// variable, and taking `--no-push` for it would push. Read values before flags, or this goes unnoticed.
    private static let flags: Set = ["--no-push", "--all", "--allow-delete", "--pristine", "--background", "--clear-desc", "--json", "--help"]

    mutating func values(_ names: String...) throws -> [String] {
        var result: [String] = []
        while let index = arguments.firstIndex(where: names.contains) {
            guard index + 1 < arguments.count, !Self.flags.contains(arguments[index + 1]) else { throw UsageError(message: "\(arguments[index]) 缺少取值") }
            result.append(arguments[index + 1])
            arguments.removeSubrange(index...(index + 1))
        }
        return result
    }

    mutating func value(_ name: String, short: String? = nil) throws -> String? {
        let all = try values(name, short ?? name)
        guard all.count <= 1 else { throw UsageError(message: "\(name) 只能出现一次") }
        return all.first
    }

    /// The vault directory to look in: `-v`, else the one around the working directory, else the one the user prefers.
    mutating func directory() throws -> (vault: VaultBinding?, isExplicit: Bool) {
        let name = try value("--vault", short: "-v")
        return (try KeyStore.standard.selectedVault(name), name != nil)
    }

    /// `-p <project> -e <environment>`, if given.
    mutating func project() throws -> (name: String, environment: String)? {
        switch (try value("--project", short: "-p"), try value("--env", short: "-e")) {
        case (nil, nil): return nil
        case (let project?, let environment?): return (project, environment)
        default: throw UsageError(message: "-p <项目> 和 -e <环境> 需要同时给出")
        }
    }

    /// Exactly one vault: `--file`, or project and environment. Only reads the arguments; `resolve` looks it up.
    mutating func vault() throws -> VaultArgument {
        let vault = try VaultArgument(vaultName: value("--vault", short: "-v"), file: value("--file"), project: project())
        guard (vault.file == nil) != (vault.project == nil) else { throw UsageError(message: "请用 --file 或 -p/-e 指定一个保险库，二选一") }
        return vault
    }

    /// Resolves `--file`. A full path needs no `-v`, but must not contradict it.
    static func path(for file: String, in directory: (vault: VaultBinding?, isExplicit: Bool)) throws -> String {
        let path = try KeyStore.standard.vaultPath(for: file, in: directory.vault)
        guard !directory.isExplicit || directory.vault?.contains(path) == true else {
            throw KeyOtterError("--file 不在 -v 指定的密钥库里：\(DisplayText.plain(path))。使用完整路径时不需要 -v")
        }
        return path
    }

    mutating func hints() throws -> RequestHints {
        RequestHints(scope: try scope(), reason: try reason())
    }

    mutating func scope() throws -> GrantScope? {
        try value("--scope").map { name in
            guard let scope = GrantScope(rawValue: name) else {
                throw UsageError(message: "--scope 只能是 once、session、project 或 host")
            }
            return scope
        }
    }

    mutating func reason() throws -> String? {
        try value("--reason").map(Self.checkedReason)
    }

    private static func checkedReason(_ reason: String) throws -> String {
        guard reason.count <= RequestHints.maximumReasonLength else {
            throw UsageError(message: "--reason 最长 \(RequestHints.maximumReasonLength) 字符")
        }
        return reason
    }

    /// For `run`: whoever approves has to see what the secrets are for.
    mutating func requiredReason() throws -> String {
        guard let reason = try value("--reason"), !reason.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw UsageError(message: "run 需要 --reason <用途> 说明读取密钥的用途")
        }
        return try Self.checkedReason(reason)
    }

    /// Whether a write may push: not with `--no-push`, nor with `KEYOTTER_NO_PUSH`, which covers a whole script.
    mutating func pushes() throws -> Bool {
        let skips = flag("--no-push")
        switch (ProcessInfo.processInfo.environment["KEYOTTER_NO_PUSH"] ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "1", "true", "yes": return false
        case "", "0", "false", "no": return !skips
        // Taken for either of the two, a typo would go unnoticed.
        default: throw UsageError(message: "环境变量 KEYOTTER_NO_PUSH 只能是 1、true、yes、0、false 或 no")
        }
    }

    /// `--name` and `--desc`, also as `--name=<text>`. An empty one is a mistake, not a way to delete it.
    mutating func meta() throws -> KeyMeta {
        let (name, description) = (try text("--name"), try text("--desc"))
        do { return try KeyMeta(name: name, description: description) } catch { throw UsageError(message: error.localizedDescription) }
    }

    private mutating func text(_ option: String) throws -> String? {
        var found: [String] = []
        while let index = arguments.firstIndex(where: { $0 == option || $0.hasPrefix(option + "=") }) {
            let argument = arguments.remove(at: index)
            if argument != option {
                found.append(String(argument.dropFirst(option.count + 1)))
            } else if index < arguments.count, !arguments[index].hasPrefix("--") {
                found.append(arguments.remove(at: index))
            } else { throw UsageError(message: "\(option) 缺少取值") }
        }
        guard found.count <= 1 else { throw UsageError(message: "\(option) 只能出现一次") }
        guard found.first?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty != true else { throw UsageError(message: "\(option) 不能为空") }
        return found.first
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

    /// Everything left over, when only names can be.
    mutating func positionals(atMost limit: Int) throws -> [String] {
        guard arguments.count <= limit, !arguments.contains(where: { $0.hasPrefix("-") }) else { return [] }
        defer { arguments = [] }
        return arguments
    }

    /// Does not echo the leftovers: one of them could be a secret typed by mistake.
    func finish() throws {
        guard arguments.isEmpty else { throw UsageError(message: "有多余或无法识别的参数（秘密不能通过命令行参数传入）") }
    }
}

/// A vault as named on the command line, with either `file` or `project`. Resolve it after `Options.finish()`, so that a mistake in the arguments,
/// such as a secret typed among them, is reported as one, whatever the state of the vault directories.
struct VaultArgument {
    let vaultName: String?
    let file: String?
    let project: (name: String, environment: String)?

    /// Reading may fall back to the vault directory around the working directory or the default one; writing may
    /// not, as soon as there is more than one place to write to.
    func resolve(forWriting command: String? = nil) throws -> (path: String, isProject: Bool) {
        let store = KeyStore.standard
        if let command, vaultName == nil, file.map(KeyStore.isFileSystemPath) != true { try store.requireOnlyOneDestination(for: command) }
        let vault = try store.selectedVault(vaultName)
        if let project { return (try store.vaultPath(project: project.name, environment: project.environment, in: vault), true) }
        return (try Options.path(for: file ?? "", in: (vault, vaultName != nil)), false)
    }
}

func client() throws -> AgentClient {
    let store = KeyStore.standard
    #if DEBUG
    if getenv("KEYOTTER_DATA_DIR") != nil { return AgentClient(socketPath: store.socketPath) { _ in true } }
    #endif
    let agent = try CodeIdentity(binary: InstallLayout.agentPath())
    return AgentClient(socketPath: store.socketPath, trust: agent.matches)
}

func ask(_ request: AgentRequest) throws -> AgentResponse {
    let response = try client().send(request)
    if case .failure(let message) = response { throw KeyOtterError(message) }
    if case .notice(let text) = response { fputs("keyotter: \(text)\n", stderr) }
    return response
}

/// Asks for something that writes to a vault directory.
func write(_ request: AgentRequest, pushes: Bool) throws { _ = try ask(pushes ? request : .noPush(request)) }

/// Reads one secret from a no-echo prompt, or from stdin when it is not a terminal.
func readSecret(prompt: String) throws -> Data {
    guard isatty(STDIN_FILENO) != 0 else {
        var data = Data()
        while let chunk = try FileHandle.standardInput.read(upToCount: 65536), !chunk.isEmpty {
            data.append(chunk)
            guard data.count <= 1 << 20 else { throw KeyOtterError("输入过大") }
        }
        if data.last == 0x0A { data.removeLast() }
        if data.last == 0x0D { data.removeLast() }
        return data
    }
    var buffer = [CChar](repeating: 0, count: 4096)
    defer { memset_s(&buffer, buffer.count, 0, buffer.count) }
    guard readpassphrase(prompt, &buffer, buffer.count, RPP_REQUIRE_TTY) != nil else { throw KeyOtterError("读取输入失败") }
    let length = strlen(buffer)
    // The terminal driver silently cuts lines at 1024 bytes.
    guard length < 1023 else { throw KeyOtterError("终端单行输入最长 1022 字节，请改用管道从标准输入传入") }
    return buffer.withUnsafeBytes { Data($0.prefix(length)) }
}

/// The options of `init` and `import`.
func newVault(_ options: inout Options, _ command: String) throws -> (name: String, directory: String) {
    let (name, directory) = (try options.value("--vault", short: "-v"), try options.value("--vault-dir"))
    // An option in the place of a value means that the value was forgotten.
    guard name?.hasPrefix("-") != true else { throw UsageError(message: "-v 缺少取值") }
    guard directory?.hasPrefix("-") != true else { throw UsageError(message: "--vault-dir 缺少取值；目录名以 - 开头时，请写成 ./-…") }
    try options.finish()
    guard let name, !name.isEmpty, let directory, !directory.isEmpty else {
        throw UsageError(message: "\(command) 需要同时给出密钥库名称和目录：keyotter \(command) -v <密钥库> --vault-dir <目录>")
    }
    return (name, directory)
}

func describeBinding(of name: String) throws {
    guard let vault = try KeyStore.standard.loadConfig().allVaults.first(where: { $0.name == name }) else { return }
    print("密钥库 \(vault.name)：\(DisplayText.plain(vault.path)) · 主密钥 \(vault.key)")
}

func initialize(_ options: inout Options) throws {
    let (name, directory) = try newVault(&options, "init")
    guard isatty(STDOUT_FILENO) != 0 else {
        throw KeyOtterError("当前不是交互终端，不会输出恢复码。请从 KeyOtter 菜单栏图标里选择「新建密钥库…」")
    }
    let (sealed, secret) = try KeyStore.standard.createVault(
        name: name, directory: directory, sealer: SecureEnclaveKeySealer(requireUserPresence: true), sops: SopsAdapter()
    )
    // The recovery code comes first: nothing that could fail may stand in its way.
    print("主密钥 \(name) 已由安全隔区封存。公钥：\(sealed.recipient)\n")
    print("恢复码只显示这一次，只对应密钥库 \(name)，请离线抄存；换机或重置后只能靠它解密：\n")
    fflush(stdout)
    try secret.withBytes { try FileHandle.standardOutput.write(contentsOf: Data($0)) }
    print("\n")
    try describeBinding(of: name)
}

func importKey(_ options: inout Options) throws {
    let (name, directory) = try newVault(&options, "import")
    var input = try readSecret(prompt: "恢复码（不回显）：")
    defer { input.wipe() }
    let secret = try SopsAdapter.masterKey(in: input)
    let sealed = try KeyStore.standard.attachVault(
        secret: secret, name: name, directory: directory, sealer: SecureEnclaveKeySealer(requireUserPresence: true), sops: SopsAdapter()
    )
    print("主密钥 \(name) 已导入并由安全隔区封存。公钥：\(sealed.recipient)")
    try describeBinding(of: name)
}

/// Public, so neither the agent nor an approval is involved.
func showRecipient(_ options: inout Options) throws {
    let (key, vault) = (try options.value("--key"), try options.value("--vault", short: "-v"))
    try options.finish()
    guard key == nil || vault == nil else { throw UsageError(message: "--key 和 -v 不能同时使用") }
    let store = KeyStore.standard
    if let name = try key ?? store.selectedVault(vault)?.key { return print(try store.key(named: name).recipient) }
    let keys = try store.loadKeys()
    guard !keys.isEmpty else { throw KeyStore.noKeys }
    guard keys.count == 1 else {
        throw KeyOtterError("本机有多把主密钥（\(keys.map(\.name).joined(separator: "、"))），请用 -v <密钥库> 或 --key <主密钥> 指定")
    }
    print(keys[0].recipient)
}

func setValue(_ options: inout Options) throws {
    let argument = try options.vault()
    let hints = try options.hints()
    let requested = try options.value("--key")
    let risk = try options.value("--risk").map { name in
        guard let level = RiskLevel(rawValue: name) else { throw UsageError(message: "--risk 只能是 config、standard 或 asset") }
        return level
    }
    let meta = MetaChange(try options.meta())
    let pushes = try options.pushes()
    let key = try options.positional("键名")
    try options.finish()
    let (file, isProject) = try argument.resolve(forWriting: "set")
    let directory = (file as NSString).deletingLastPathComponent
    let store = KeyStore.standard
    let vault = try Vault(path: file, config: store.loadConfig(), isNew: true)
    try vault.requireName(of: key, with: meta)
    if let risk, risk == .config ? vault.file?.keys.contains(key) == true : vault.configs[key] != nil {
        try VaultRepository.requireMovable(vault.path, store.loadConfig())
    }
    // What is `config` stays so unless `--risk` says otherwise.
    if risk == .config || (risk == nil && vault.configs[key] != nil) {
        guard requested == nil else { throw KeyOtterError("配置不加密，不能用 --key") }
        try vault.levels.requireConfigurable()
        return try setConfig(key, meta, in: vault, file: file, risk: risk, hints: hints, pushes: pushes)
    }
    // One that holds nothing but `config` variables needs no directory until now.
    if !isProject, vault.configs.isEmpty, access(directory, F_OK) != 0 {
        throw KeyOtterError("目录不存在：\(DisplayText.plain(directory))，请先创建目录或改用 -p/-e")
    }
    // Decided before asking for the value: a refusal must not cost the user a secret typed for nothing.
    let exists = vault.file != nil
    let masterKey = exists
        ? try requested.map { _ in try store.key(toOpen: VaultFile(path: file), config: store.loadConfig()).key }
        : try store.key(toCreate: file, requested: requested)
    if let requested, let masterKey, masterKey.name != requested {
        throw KeyOtterError("这个保险库属于主密钥「\(masterKey.name)」，不能用 --key \(DisplayText.plain(requested))")
    }
    let change = RiskChange(key: key, level: risk)
    if risk != nil {
        try vault.levels.requireConfigurable()
        // Lowering needs the user's approval, which only the app can ask for.
        if !exists, vault.levels.lowered(by: change, keys: []) != nil { _ = try ask(.status) }
    }
    let value = try readValue(of: key)
    if exists {
        try write(.set(file: file, key: key, value: value, meta: meta, risk: risk, hints: hints), pushes: pushes)
    } else if let masterKey {
        var riskFailure: Error?
        let wasConfig = vault.configs[key] != nil
        // Again: the rules may have changed while the value was typed.
        if wasConfig { try VaultRepository.requireMovable(vault.path, store.loadConfig()) }
        try recorded(.write, [key], in: vault, risk ?? vault.levels.level(of: key)) { _ in
            if wasConfig {
                try vault.encryptIntoNewFile(value, change, meta: meta, recipient: masterKey.recipient, sops: SopsAdapter())
            } else {
                try vault.create(key, value, meta: meta, recipient: masterKey.recipient, sops: SopsAdapter())
            }
        }
        // Only now does the file have a canonical path to save the level under.
        if risk != nil, !wasConfig {
            do { try setRisk(of: file, change, reason: hints.reason, pushes: pushes, syncs: false) } catch { riskFailure = error }
        }
        let touchesSettings = wasConfig || risk != nil || !meta.isEmpty
        syncGit(VaultChange(.set, vault: vault.path, key: key, touchesFile: true, touchesSettings: touchesSettings), pushes: pushes)
        if let riskFailure {
            throw KeyOtterError("已加密写入 \(key)，但危险等级没有改动：\(riskFailure.localizedDescription)")
        }
    }
    if vault.configs[key] != nil { warnAboutHistory(key) }
    print("已加密写入 \(key)" + (vault.levels.isConfigurable || meta.isEmpty ? "" : "。这个文件不在已绑定的密钥库里，名称和描述没有保存"))
}

func readValue(of key: String) throws -> String {
    var input = try readSecret(prompt: "\(key) 的值（不回显）：")
    defer { input.wipe() }
    guard let value = String(data: input, encoding: .utf8) else { throw KeyOtterError("密钥值必须是 UTF-8 文本") }
    try SopsAdapter.validate(key: key, value: value)
    return value
}

/// Stores a value in plain text, through the app if it runs. Only replacing an encrypted value depends on it.
func setConfig(_ key: String, _ meta: MetaChange, in vault: Vault, file: String, risk: RiskLevel?, hints: RequestHints, pushes: Bool) throws {
    let isEncrypted = vault.file?.keys.contains(key) == true
    if isEncrypted { _ = try ask(.status) }
    let value = try readValue(of: key)
    do {
        try write(.set(file: file, key: key, value: value, meta: meta, risk: risk, hints: hints), pushes: pushes)
    } catch let error as KeyOtterError where error == AgentClient.notRunning && !isEncrypted {
        try recorded(.write, [key], in: vault, .config, isConfigAccess: true) {
            try vault.levels.saveConfig(key, value, meta: meta, log: $0.requireConfigAccess)
        }
        syncGit(VaultChange(.set, vault: vault.path, key: key, touchesFile: false, touchesSettings: true), pushes: pushes)
    }
    print("已明文写入配置 \(key)")
}

func warnAboutHistory(_ key: String) {
    fputs("keyotter: \(key) 已改为加密存储，但旧明文仍留在 Git 历史中，如系误存真密钥请轮换并清理历史\n", stderr)
}

/// Commits and pushes what this process wrote, through the app if it runs, because that remembers what went wrong.
/// The write itself is done and stays done. An app that runs but refuses is not passed over: it may be a version that does
/// not know `noPush`.
func syncGit(_ change: VaultChange, pushes: Bool) {
    guard let vault = (try? KeyStore.standard.loadConfig())?.vault(containing: change.vault), VaultRepository.mayExist(in: vault.path) else { return }
    do {
        do { return try write(.sync(change), pushes: pushes) } catch let error as KeyOtterError where error == AgentClient.notRunning {}
        guard let repository = VaultRepository(vault.path), let push = try repository.commit(change).push, pushes else { return }
        if let deletions = try repository.deletions(of: push).summary {
            fputs("keyotter: \(VaultGitSync.notice(deletions, vault.name))\n", stderr)
        } else { try pushInBackground(push, vault) }
    } catch { fputs("keyotter: 已写入，但 Git 同步没有完成：\(error.localizedDescription)\n", stderr) }
}

/// Starts this program again without a terminal, so that neither the caller waits nor closing the window ends the push.
func pushInBackground(_ push: VaultPush, _ vault: VaultBinding) throws {
    var (attributes, actions) = (posix_spawnattr_t(nil as OpaquePointer?), posix_spawn_file_actions_t(nil as OpaquePointer?))
    posix_spawnattr_init(&attributes)
    posix_spawn_file_actions_init(&actions)
    defer {
        posix_spawnattr_destroy(&attributes)
        posix_spawn_file_actions_destroy(&actions)
    }
    posix_spawnattr_setflags(&attributes, Int16(POSIX_SPAWN_SETSID | POSIX_SPAWN_CLOEXEC_DEFAULT))
    for fd in [STDIN_FILENO, STDOUT_FILENO, STDERR_FILENO] { posix_spawn_file_actions_addopen(&actions, fd, "/dev/null", O_RDWR, 0) }
    let words: [String] = ["keyotter", "--internal-git-push", vault.name, push.commit, push.branch, push.remote, push.remoteBranch]
    var arguments: [UnsafeMutablePointer<CChar>?] = words.map { strdup($0) }
    arguments.append(nil)
    defer { arguments.forEach { free($0) } }
    var pid: pid_t = 0
    let status = posix_spawn(&pid, try InstallLayout.ownPath(), &actions, &attributes, &arguments, environ)
    guard status == 0 else { throw KeyOtterError("无法在后台推送：\(String(cString: strerror(status)))") }
}

/// Logs what this process does without the app. With `isConfigAccess`, `body` has to log it before it takes effect.
func recorded(
    _ action: AuditAction, _ keys: [String] = [], in vault: Vault? = nil, _ risk: RiskLevel? = nil, isConfigAccess: Bool = false,
    _ body: (AuditRecord) throws -> Void
) throws {
    let record = AuditRecord(.cli, action, chain: ProcessInspector.chain(from: getpid()), log: KeyStore.standard.auditLog)
    (record.event.keys, record.event.risk) = (keys, risk)
    do {
        if let vault { record.event.vault = try KeyStore.standard.loadConfig().label(ofVault: vault.path) }
        try body(record)
    } catch {
        record.fail(error)
        throw error
    }
    if !isConfigAccess { record.save() }
}

/// Saves a level here, or through the app when that takes the master key.
func setRisk(of file: String, _ change: RiskChange, reason: String?, pushes: Bool, syncs: Bool = true) throws {
    let store = KeyStore.standard
    let vault = try Vault(path: file, config: store.loadConfig())
    let value = change.key.flatMap { vault.configs[$0] }
    if change.level == .config, value != nil { return }
    if change.level == .config || value != nil { try VaultRepository.requireMovable(vault.path, store.loadConfig()) }
    let isLocal = value == nil ? vault.levels.lowered(by: change, keys: vault.file?.keys ?? []) == nil : vault.file == nil
    if !isLocal {
        try write(.risk(file: file, change: change, hints: RequestHints(reason: reason)), pushes: pushes)
    } else {
        try recorded(.risk, [change.key].compactMap { $0 }, in: vault, vault.levels.level(after: change)) { _ in
            guard let value else {
                try vault.levels.apply(change)
                // Without the app, the next start finds the new level by itself.
                do { try applyToGrants { true } } catch { fputs("keyotter: 等级已保存，但没有确认应用到已有授权：\(error.localizedDescription)\n", stderr) }
                return
            }
            let recipient = try store.key(toCreate: vault.path, requested: nil).recipient
            try vault.encryptIntoNewFile(value, change, recipient: recipient, sops: SopsAdapter())
        }
        if syncs { syncGit(VaultChange(.risk, vault: vault.path, key: change.key, touchesFile: value != nil, touchesSettings: true), pushes: pushes) }
    }
    if let key = change.key, value != nil { warnAboutHistory(key) }
}

func showOrSetRisk(_ options: inout Options) throws {
    let argument = try options.vault()
    let (reason, pushes) = (try options.reason(), try options.pushes())
    var names = try options.positionals(atMost: 2)
    try options.finish()
    let levelNames = RiskLevel.allCases.map(\.rawValue) + ["default"]
    guard names.count < 2 || levelNames.contains(names[1]) else { throw UsageError(message: "危险等级只能是 config、standard、asset 或 default") }
    let level = names.last.flatMap { levelNames.contains($0) ? names.removeLast() : nil }
    let key = names.first
    // Secrets added to the file later would silently end up in plain text.
    if key == nil, level == RiskLevel.config.rawValue { throw UsageError(message: "不能把整个文件设为 config，请写明键名") }

    let file = try argument.resolve(forWriting: level == nil ? nil : "risk").path
    let vault = try Vault(path: file, config: KeyStore.standard.loadConfig())
    var levels = vault.levels
    try levels.requireConfigurable()
    // A setting may be left from a variable that is gone, and must be removable.
    if let key, !vault.keys.contains(key), level != "default" || levels.resolve(key).source != .key {
        throw KeyOtterError("保险库里没有「\(DisplayText.plain(key))」")
    }
    if let level {
        try setRisk(of: file, RiskChange(key: key, level: RiskLevel(rawValue: level)), reason: reason, pushes: pushes)
        levels = try Vault(path: file, config: KeyStore.standard.loadConfig(), isNew: true).levels
    }
    let describe = { (name: String, key: String?) in
        let (level, source) = levels.resolve(key)
        print("\(DisplayText.plain(name))：\(level.rawValue) \(level.title)（\(source.title)）")
    }
    if let key { return describe(key, key) }
    describe(vault.path, nil)
    vault.keys.forEach { describe("  " + $0, $0) }
}

/// Neither changes a vault nor needs a key, so neither the agent nor an approval is involved.
func showOrSetMeta(_ options: inout Options) throws {
    let argument = try options.vault()
    let given = try options.meta()
    let clearsDescription = options.flag("--clear-desc")
    let change = MetaChange(given, clearsDescription: clearsDescription)
    let pushes = try options.pushes()
    let key = try options.positional("键名")
    try options.finish()
    guard !clearsDescription || change.given.description == nil else { throw UsageError(message: "--desc 和 --clear-desc 不能同时使用") }

    let file = try argument.resolve(forWriting: change.isEmpty ? nil : "meta").path
    let load = { try Vault(path: file, config: KeyStore.standard.loadConfig()) }
    var vault = try load()
    guard vault.keys.contains(key) else { throw KeyOtterError("保险库里没有「\(DisplayText.plain(key))」") }
    if !change.isEmpty {
        try vault.requireName(of: key, with: change)
        try vault.levels.saveMeta(change, of: key)
        syncGit(VaultChange(.meta, vault: vault.path, key: key, touchesFile: false, touchesSettings: true), pushes: pushes)
        vault = try load()
    }
    let (meta, saved) = (vault.meta(of: key), vault.levels.savedMeta(of: key))
    let describe = { (title: String, text: String?, saved: String?) in
        print("\(title)：" + (text.map { "\(DisplayText.plain($0))（\(saved == nil ? "文件注释" : ".keyotter.json")）" } ?? "未填写"))
    }
    describe("名称", meta.name, saved.name)
    describe("描述", meta.description, saved.description)
    if clearsDescription, meta.description != nil { fputs("keyotter: 已清除 .keyotter.json 里的描述，现在显示的来自文件注释，可直接编辑该文件修改\n", stderr) }
}

/// Deletes a variable, or with `--all` the whole vault. Only `config` variables can go without the app.
func removeValue(_ options: inout Options) throws {
    let argument = try options.vault()
    let (reason, removesAll, pushes) = (try options.reason(), options.flag("--all"), try options.pushes())
    let key = try options.positionals(atMost: 1).first
    try options.finish()
    guard removesAll == (key == nil) else { throw UsageError(message: "rm 需要 <键名> 或 --all 之一") }
    let file = try argument.resolve(forWriting: "rm").path
    let config = try KeyStore.standard.loadConfig()
    let vault = try Vault(path: file, config: config, isNew: true)
    let keys = try vault.keysToRemove(key)
    let checkGit = { try VaultRepository.requireNotMissing(vault.path, config) }
    try checkGit()
    do {
        try write(.remove(file: file, key: key, hints: RequestHints(reason: reason)), pushes: pushes)
    } catch let error as KeyOtterError where error == AgentClient.notRunning && !vault.takesApproval(toRemove: key) {
        try recorded(.remove, keys, in: vault, keys.isEmpty ? nil : .config, isConfigAccess: true) {
            try vault.levels.removeConfig(key, check: checkGit, log: $0.requireConfigAccess)
        }
        syncGit(VaultChange(.rm, vault: vault.path, key: key, touchesFile: false, touchesSettings: true), pushes: pushes)
    }
    print(key.map { "已删除 \(DisplayText.plain($0))" } ?? "已删除整个保险库 \(DisplayText.plain(vault.path))")
}

/// Pushes now and waits for it, whatever `KEYOTTER_NO_PUSH` says.
func syncVaults(_ options: inout Options) throws {
    let (name, reason) = (try options.value("--vault", short: "-v"), try options.reason())
    let (syncsAll, allowsDeletions) = (options.flag("--all"), options.flag("--allow-delete"))
    try options.finish()
    guard name == nil || !syncsAll else { throw UsageError(message: "-v 和 --all 不能同时使用") }
    let config = try KeyStore.standard.loadConfig()
    guard !syncsAll else {
        var failures = 0
        for vault in config.allVaults {
            do { try sync(vault, allowsDeletions: allowsDeletions, reason: reason, skipsLocal: true) } catch {
                fputs("keyotter: \(vault.name)：\(error.localizedDescription)\n", stderr)
                failures += 1
            }
        }
        guard failures == 0 else { throw KeyOtterError("有 \(failures) 个密钥库没有同步") }
        return
    }
    // Never the default one: what is published should not depend on a preference.
    let here = FileManager.default.currentDirectoryPath
    guard let vault = try name.map(config.vault(named:)) ?? config.vault(containing: here) ?? (config.allVaults.count == 1 ? config.allVaults[0] : nil) else {
        throw UsageError(message: "请用 -v <密钥库> 指定要同步的密钥库，或用 --all 同步全部")
    }
    try sync(vault, allowsDeletions: allowsDeletions, reason: reason, skipsLocal: false)
}

/// - Parameter skipsLocal: whether a vault directory that goes nowhere is passed over, rather than an error.
func sync(_ vault: VaultBinding, allowsDeletions: Bool, reason: String?, skipsLocal: Bool) throws {
    var local: String?
    if !VaultRepository.mayExist(in: vault.path) { local = "仅本地（未初始化 Git）" } else if let repository = VaultRepository(vault.path) {
        if try repository.unpushedCount() == nil { local = "仅本地（未绑定远端仓库）" }
    }
    if let local {
        guard skipsLocal else { throw KeyOtterError("\(vault.name) \(local)，无法推送") }
        return print("\(vault.name)：\(local)，已跳过")
    }
    var count = 0
    do {
        let answer = try ask(.push(vault: vault.name, allowsDeletions: allowsDeletions, hints: RequestHints(reason: reason)))
        guard case .pushed(let pushed) = answer else { throw KeyOtterError("响应异常") }
        count = pushed
    } catch let error as KeyOtterError where error == AgentClient.notRunning {
        try recorded(.sync, isConfigAccess: true) { record in
            record.event.vault = vault.name
            // Before anything happens: `pending` commits what failed to be committed earlier.
            try record.require()
            let git = VaultGitSync()
            let pending = try git.pending(vault)
            try pending.requireAllowed(deletions: allowsDeletions)
            // Only the app can ask for the confirmation.
            guard !pending.deletions.needsConfirmation else { throw error }
            count = try git.push(pending, of: vault, isConfirmed: false)
        }
    }
    print("\(vault.name)：" + (count == 0 ? "已与远端同步" : "已推送 \(count) 个提交"))
}

func run(_ options: inout Options, command: [String]?) throws {
    // First, so that it is reported whatever else is wrong with the vaults.
    let purpose = try options.requiredReason()
    let directory = try options.directory()
    let files = try options.values("--file").map { try Options.path(for: $0, in: directory) }
        + [options.project()].compactMap { $0 }
        .map { try KeyStore.standard.vaultPath(project: $0.name, environment: $0.environment, in: directory.vault) }
    let hints = RequestHints(scope: try options.scope(), reason: purpose)
    let only = try options.value("--only")?.split(separator: ",").map(String.init)
    let pristine = options.flag("--pristine")
    let background = options.flag("--background")
    try options.finish()
    guard !files.isEmpty else { throw UsageError(message: "缺少 --file 或 -p/-e") }
    if let only, only.isEmpty { throw UsageError(message: "--only 缺少键名") }
    guard let command, let program = command.first else { throw UsageError(message: "缺少「-- <命令>」") }

    // Resolved before asking: the program shown in the approval window is the program that runs.
    guard !program.isEmpty else { throw UsageError(message: "命令名不能为空") }
    let searchPath = ProcessInfo.processInfo.environment["PATH"] ?? "/usr/bin:/bin"
    guard let executable = ExecutableResolver.resolve(program, searchPath: searchPath) else {
        throw LaunchError(message: "找不到可执行的命令：\(DisplayText.plain(program))", status: 127)
    }

    let request = AgentRequest.run(files: files, only: only, executable: executable, pristine: pristine, hints: hints)
    let values: [String: String]
    do {
        guard case .environment(let answer) = try ask(request) else { throw KeyOtterError("响应异常") }
        values = answer
    } catch let error as KeyOtterError where error == AgentClient.notRunning {
        values = try readConfigs(files, only: only, executable: executable)
    }
    SanitizedEnvironment.apply(pristine: pristine)
    if background { return try launchInBackground(executable, command, values) }
    for (name, value) in values { setenv(name, value, 1) }
    // argv[0] stays as typed: virtual environments and multi-call programs depend on it.
    var arguments: [UnsafeMutablePointer<CChar>?] = command.map { strdup($0) }
    arguments.append(nil)
    try requireCurrent(executable)
    execv(executable.launchPath, &arguments)
    let reason = String(cString: strerror(errno))
    throw LaunchError(message: "无法执行 \(DisplayText.plain(executable.launchPath))：\(reason)", status: 126)
}

/// Waiting for approval can take minutes, long enough for someone to point the link elsewhere.
func requireCurrent(_ executable: ResolvedExecutable) throws {
    guard executable.isCurrent else {
        throw LaunchError(message: "\(DisplayText.plain(executable.launchPath)) 在等待确认期间发生变化，已拒绝执行", status: 126)
    }
}

/// Starts the approved command in a session of its own, prints its PID and does not wait for it. It gets nothing from
/// this process but the environment and the working directory: with a copy of a pipe, it would keep the caller, who
/// reads until the end, waiting for as long as it runs. Expects a sanitized environment, which `values` never enter.
func launchInBackground(_ executable: ResolvedExecutable, _ command: [String], _ values: [String: String]) throws {
    func check(_ status: Int32) throws {
        guard status != 0 else { return }
        throw LaunchError(message: "无法准备后台执行：\(String(cString: strerror(status)))", status: 126)
    }
    var attributes = posix_spawnattr_t(nil as OpaquePointer?)
    try check(posix_spawnattr_init(&attributes))
    defer { posix_spawnattr_destroy(&attributes) }
    try check(posix_spawnattr_setflags(&attributes, Int16(POSIX_SPAWN_SETSID | POSIX_SPAWN_CLOEXEC_DEFAULT)))
    var actions = posix_spawn_file_actions_t(nil as OpaquePointer?)
    try check(posix_spawn_file_actions_init(&actions))
    defer { posix_spawn_file_actions_destroy(&actions) }
    for (fd, mode) in [(STDIN_FILENO, O_RDONLY), (STDOUT_FILENO, O_WRONLY), (STDERR_FILENO, O_WRONLY)] {
        try check(posix_spawn_file_actions_addopen(&actions, fd, "/dev/null", mode, 0))
    }

    var arguments: [UnsafeMutablePointer<CChar>?] = command.map { strdup($0) }
    arguments.append(nil)
    defer { arguments.forEach { free($0) } }
    // The approved values replace inherited ones of the same name.
    for name in values.keys { unsetenv(name) }
    var environment: [UnsafeMutablePointer<CChar>?] = []
    while let entry = environ[environment.count] { environment.append(entry) }
    var secrets: [UnsafeMutableBufferPointer<CChar>] = []
    func wipe() {
        for secret in secrets {
            if let base = secret.baseAddress { memset_s(base, secret.count, 0, secret.count) }
            secret.deallocate()
        }
        secrets = []
    }
    defer { wipe() }
    // Put together in place, because a Swift string of the two could not be wiped.
    for (name, value) in values {
        let entry = UnsafeMutableBufferPointer<CChar>.allocate(capacity: name.utf8.count + value.utf8.count + 2)
        secrets.append(entry)
        strlcpy(entry.baseAddress!, name, entry.count)
        strlcat(entry.baseAddress!, "=", entry.count)
        strlcat(entry.baseAddress!, value, entry.count)
        environment.append(entry.baseAddress)
    }
    environment.append(nil)

    var pid: pid_t = 0
    try requireCurrent(executable)
    let status = posix_spawn(&pid, executable.launchPath, &actions, &attributes, &arguments, &environment)
    wipe()
    guard status == 0 else {
        let reason = status == ENOENT ? "文件或脚本指定的解释器不存在" : String(cString: strerror(status))
        throw LaunchError(message: "无法执行 \(DisplayText.plain(executable.launchPath))：\(reason)", status: status == ENOENT ? 127 : 126)
    }
    // A caller that no longer reads must not turn a command that runs into a failure. Set only now, because the command
    // would inherit it.
    signal(SIGPIPE, SIG_IGN)
    print(pid)
    fflush(stdout)
}

/// The variables of a `run` while the app is not running, which takes that all of them are `config`.
func readConfigs(_ files: [String], only: [String]?, executable: ResolvedExecutable) throws -> [String: String] {
    let store = KeyStore.standard
    let record = AuditRecord(.cli, .read, chain: ProcessInspector.chain(from: getpid()), log: store.auditLog)
    record.event.target = (executable.launchPath as NSString).lastPathComponent
    record.event.vault = files.joined(separator: ", ")
    do {
        let config = try store.loadConfig()
        let selection = try VaultSelection(files: files, only: only, config: config)
        selection.describe(in: &record.event, config: config)
        guard selection.isConfigOnly else { throw AgentClient.notRunning }
        try record.requireConfigAccess()
        return selection.values()
    } catch {
        record.fail(error)
        throw error
    }
}

func showLog(_ options: inout Options) throws {
    let limit = try options.value("--limit").map { text in
        guard let limit = Int(text), (1...1000).contains(limit) else { throw UsageError(message: "--limit 只能是 1 到 1000") }
        return limit
    }
    let isJSON = options.flag("--json")
    try options.finish()
    let (events, damaged) = try KeyStore.standard.auditLog.entries(limit: limit ?? 50)
    for event in events { print(isJSON ? String(decoding: try AuditLog.encode(event), as: UTF8.self) : event.summary) }
    if damaged > 0 { fputs("有 \(damaged) 行无法识别，已跳过\n", stderr) }
    if events.isEmpty { fputs("还没有调用日志\n", stderr) }
}

/// Says so when some grants are shorter than the preference.
func limitNote(_ config: KeyOtterConfig) -> String {
    config.grantDuration <= .strictLimit ? "" : "；资产类密钥和写入最长 \(GrantDuration.strictLimit.title)"
}

/// Leaves it to the app, or does it here when the app is not running.
/// - Parameter offline: returns false, without having done anything, when the app has been started in the meantime.
/// - Returns: the app's answer, or nil when it was done here.
func askOrDo(_ request: AgentRequest, offline: () throws -> Bool) throws -> AgentResponse? {
    for _ in 0..<3 {
        do { return try ask(request) } catch let error as KeyOtterError where error == AgentClient.notRunning {
            if try offline() { return nil }
        }
    }
    throw KeyOtterError("KeyOtter.app 正在启动或退出，请稍后重试")
}

/// Lets the running app apply what this process has just changed to its grants, or does it for the next start. The change
/// itself is done, and the app also looks for it by itself before every use. Throws unless memory and `grants.json` both follow it.
func applyToGrants(offline: () throws -> Bool) throws {
    guard let answer = try askOrDo(.status, offline: offline) else { return }
    guard case .status(let status) = answer, status.areGrantsSaved == true else {
        throw KeyOtterError("磁盘上的授权记录未能更新，请检查数据目录权限并重试，或执行 keyotter revoke --all")
    }
}

func configure(_ options: inout Options) throws {
    let directory = try options.value("--vault-dir")
    let duration = try options.value("--grant-ttl").map { name in
        guard let duration = DefaultGrantDuration(shortName: name) else {
            throw UsageError(message: "--grant-ttl 只能是 \(DefaultGrantDuration.allCases.map(\.shortName).joined(separator: "、"))")
        }
        return duration
    }
    let limit = try options.value("--max-grant-ttl").map { name in
        guard let limit = GrantLimit(rawValue: name) else {
            throw UsageError(message: "--max-grant-ttl 只能是 \(GrantLimit.allCases.map(\.rawValue).joined(separator: "、"))")
        }
        return limit
    }
    let scope = try options.value("--default-scope").map { name in
        guard let scope = GrantScope(rawValue: name) else {
            throw UsageError(message: "--default-scope 只能是 \(KeyOtterConfig.selectableScopes.map(\.rawValue).joined(separator: "、"))")
        }
        return scope
    }
    let restores = try options.value("--restore-on-launch").map { name in
        guard let isOn = ["on": true, "off": false][name] else { throw UsageError(message: "--restore-on-launch 只能是 on 或 off") }
        return isOn
    }
    let preferred = try options.value("--default-vault")
    let (bound, key, unbound) = (
        try options.value("--bind-vault"), try options.value("--key"), try options.value("--unbind-vault")
    )
    try options.finish()
    guard bound == nil || (directory != nil && unbound == nil) else {
        throw UsageError(message: "--bind-vault 需要 --vault-dir <目录>，且不能与 --unbind-vault 同时使用")
    }
    guard key == nil || bound != nil else { throw UsageError(message: "--key 只能与 --bind-vault 一起使用") }
    guard directory == nil || bound != nil else { throw UsageError(message: "--vault-dir 需要与 --bind-vault <名称> 一起使用") }
    guard bound != nil || duration != nil || limit != nil || scope != nil || unbound != nil || preferred != nil || restores != nil else {
        throw UsageError(message: "config 至少需要一个设置项")
    }
    let saved = try KeyStore.standard.updateConfig {
        if let bound, let directory {
            try $0.bind(KeyStore.standard.binding(name: bound, directory: directory, key: key ?? bound))
        }
        if let unbound { try $0.unbind(unbound) }
        if let preferred { try $0.chooseDefaultVault(preferred) }
        if let duration { $0.defaultGrantDuration = duration }
        if let limit { $0.maxGrantDuration = limit }
        if let scope { $0.defaultScope = scope }
        if let restores { $0.restoreGrantsOnLaunch = restores }
    }
    var failure: Error?
    if limit != nil || unbound != nil {
        do { try applyToGrants { try KeyStore.standard.applyConfigToSavedGrants() } } catch { failure = error }
    }
    if let bound { try describeBinding(of: bound) }
    if let unbound { print("已解除密钥库 \(unbound) 的绑定，目录里的文件和主密钥都保留") }
    if preferred != nil, let vault = saved.effectiveDefaultVault {
        print("默认密钥库：\(vault.name)（\(DisplayText.plain(vault.path))），读取和运行不写 -v 时使用")
    }
    if duration != nil { print("默认预选时长：\(saved.grantDurationTitle)，对之后的批准生效，已有授权不变\(limitNote(saved))") }
    if limit != nil, failure == nil { print("最长授权上限：\(saved.grantLimit.title)，只用于普通变量的读取，已有授权按批准时间同步收紧") }
    if scope != nil {
        print("默认预选范围：\(saved.preselectedScope.title)。普通读取按此范围预选；写入未指定 --scope 时默认预选仅本次，资产类密钥始终预选仅本次且不可选整个应用")
    }
    if let restores {
        print("启动时自动恢复已保存授权：" + (restores ? "开启，KeyOtter 下次启动时请你用 Touch ID 恢复" : "关闭，首次读取时再用 Touch ID 恢复，也可以在菜单里手动恢复"))
    }
    if let failure { throw KeyOtterError("设置已保存，但没有确认应用到已有授权：\(failure.localizedDescription)") }
}

func showStatus() throws {
    guard case .status(let status) = try ask(.status) else { throw KeyOtterError("响应异常") }
    let config = try KeyStore.standard.loadConfig()
    print("状态：\(status.headline)")
    for key in status.keys { print("主密钥 \(key.name)：\(DisplayText.recipient(key.recipient)) · \(key.isUnlocked ? "已在内存解锁" : "未解锁")") }
    let preferred = config.effectiveDefaultVault?.name
    for vault in config.allVaults {
        print("密钥库 \(vault.name)\(vault.name == preferred ? "（默认）" : "")：\(DisplayText.plain(vault.path)) · 主密钥 \(vault.key)")
    }
    for sync in status.syncs { print("云同步 \(sync.vaultName)：\(sync.note)") }
    print("默认预选时长：\(config.grantDurationTitle)\(config.defaultGrantDuration == .standard ? "（默认）" : "")\(limitNote(config))")
    print("最长授权上限：\(config.grantLimit.title)\(config.grantLimit == .standard ? "（默认）" : "")")
    print("默认预选范围：\(config.preselectedScope.title)\(config.preselectedScope == KeyOtterConfig.standardScope ? "（默认）" : "")")
    print("启动自动恢复：\(config.restoresGrantsOnLaunch ? "开启（默认）" : "关闭")")
    for grant in status.grants {
        let source = "密钥库 \(grant.vaultName ?? "未绑定") · 主密钥 \(grant.keyName)"
        print("  \(grant.id)  \(grant.summary(in: config.allVaults)) · \(grant.lockNote) · \(source) · \(grant.ownerNote)\(grant.programNote.map { " · " + $0 } ?? "")")
    }
}

func listVaults(_ options: inout Options) throws {
    let (name, listsAll) = (try options.value("--vault", short: "-v"), options.flag("--all"))
    try options.finish()
    guard name == nil || !listsAll else { throw UsageError(message: "-v 和 --all 不能同时使用") }
    let store = KeyStore.standard
    let directories: [VaultBinding?] = try listsAll ? store.loadConfig().allVaults : [store.selectedVault(name)]
    var (isEmpty, failures) = (true, 0)
    for directory in directories {
        let (vaults, configVaults): ([String], [String])
        do {
            (vaults, configVaults) = (try store.listVaults(in: directory), try store.listConfigVaults(in: directory))
        } catch where listsAll {
            // One directory that is gone or damaged must not hide the others, but the list is not complete either.
            fputs("keyotter: 没有列出密钥库 \(directory?.name ?? "")：\(error.localizedDescription)\n", stderr)
            failures += 1
            continue
        }
        let prefix = listsAll ? (directory?.name ?? "") + ":" : ""
        vaults.forEach { print(prefix + DisplayText.plain($0)) }
        if vaults.count == KeyStore.maximumListCount { fputs("最多列出 \(vaults.count) 个，结果可能不完整\n", stderr) }
        configVaults.forEach { print(prefix + DisplayText.plain($0) + " [config]") }
        if !vaults.isEmpty || !configVaults.isEmpty { isEmpty = false }
    }
    guard failures == 0 else { throw KeyOtterError("有 \(failures) 个密钥库没有列出，结果不完整") }
    if isEmpty { fputs("没有找到保险库文件\n", stderr) }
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
    case "recipient": try showRecipient(&options)
    case "config": try configure(&options)
    case "list": try listVaults(&options)
    case "keys":
        let argument = try options.vault()
        let showsMeta = options.flag("--desc")
        try options.finish()
        let vault = try Vault(path: argument.resolve().path, config: KeyStore.standard.loadConfig())
        for key in vault.keys {
            let level = vault.levels.level(of: key)
            let meta = showsMeta ? vault.meta(of: key) : nil
            let columns = meta.map { [$0.name, $0.description].map { "\t" + DisplayText.plain($0 ?? "") }.joined() } ?? ""
            print(DisplayText.plain(key) + (level == .standard ? "" : " [\(level.rawValue)]") + columns)
        }
    case "set": try setValue(&options)
    case "meta": try showOrSetMeta(&options)
    case "risk": try showOrSetRisk(&options)
    case "rm": try removeValue(&options)
    case "sync": try syncVaults(&options)
    case "run": try run(&options, command: split.command)
    case "revoke":
        let id = try options.value("--id")
        guard options.flag("--all") != (id != nil) else { throw UsageError(message: "revoke 需要 --all 或 --id 之一") }
        try options.finish()
        _ = try askOrDo(.revoke(id: id)) {
            guard id == nil else { throw AgentClient.notRunning }
            // Without the app nothing is in memory, only in the file.
            let result = Result { try KeyStore.standard.deleteSavedGrants() }
            if case .success(false) = result { return false }
            try recorded(.revoke) { _ in _ = try result.get() }
            return true
        }
        print("已撤销")
    case "lock":
        try options.finish()
        _ = try ask(.lock)
        print("已清除内存中的全部主密钥，并收回资产类和写入授权。普通变量的读取授权保留，要全部收回请执行 keyotter revoke --all")
    case "log": try showLog(&options)
    case "--internal-sops-key":
        let key = try client().fetchSopsKey(nonce: options.positional("编号"))
        try key.withBytes { try FileHandle.standardOutput.write(contentsOf: Data($0)) }
    case "--internal-git-push":
        let name = try options.positional("密钥库")
        let push = VaultPush(
            commit: try options.positional("提交"), branch: try options.positional("分支"),
            remote: try options.positional("远端"), remoteBranch: try options.positional("远端分支")
        )
        try options.finish()
        try VaultRepository(KeyStore.standard.loadConfig().vault(named: name).path)?.push(push)
    case "help", "--help", "-h": print(usage)
    default: throw UsageError(message: "未知命令")
    }
}

do {
    try main(Array(CommandLine.arguments.dropFirst()))
} catch let error as UsageError {
    fputs("keyotter: \(error.message)\n\n\(usage)\n", stderr)
    exit(2)
} catch let error as LaunchError {
    fputs("keyotter: \(error.message)\n", stderr)
    exit(error.status)
} catch {
    fputs("keyotter: \(error.localizedDescription)\n", stderr)
    exit(1)
}
