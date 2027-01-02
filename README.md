<div align="center">
  <img src="docs/images/keyotter-logo.png" width="96" alt="KeyOtter">

  # KeyOtter

  **轻量的原生 macOS 密钥管家：AI agent 和脚本要用密钥时，先弹窗让你看清，再用 Touch ID 放行**

  文件加密交给标准的 <a href="https://github.com/getsops/sops">sops</a> / <a href="https://github.com/FiloSottile/age">age</a>，KeyOtter 只负责保管主密钥、核实是谁在用。

  <p>
    <a href="https://github.com/fatoncn/keyotter/releases/latest"><img src="https://img.shields.io/github/v/release/fatoncn/keyotter?label=Release&color=4F5BD5" alt="GitHub Release"></a>
    <img src="https://img.shields.io/badge/macOS-14%2B%20(Universal)-111827" alt="macOS 14+ Universal">
    <img src="https://img.shields.io/badge/Swift-5.10%2B-F05138" alt="Swift 5.10+">
    <img src="https://img.shields.io/badge/SOPS%20%2B%20age-%E6%A0%87%E5%87%86%E6%A0%BC%E5%BC%8F-10B981" alt="SOPS + age 标准格式">
    <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-3B82F6" alt="MIT License"></a>
  </p>

  <p>
    <strong>简体中文</strong> | <a href="./README_EN.md">English</a> | <a href="./CHANGELOG.md">更新日志 (CHANGELOG)</a>
  </p>

  <p>
    <img src="docs/images/approval-dev.png" width="370" alt="开发环境的审批弹窗：密钥、执行、来源三行" valign="top">
    &nbsp;&nbsp;
    <img src="docs/images/approval-prod.png" width="370" alt="生产环境的审批弹窗：红色「资产类」标记，预选仅本次，不能放行给整个应用" valign="top">
  </p>
</div>

---

## 为什么做 KeyOtter

1. **不再把明文密钥放在 agent 手边。** 项目里的 `.env` 谁都能读，AI agent 随手 `cat` 一下，密钥就进了模型上下文。KeyOtter 只把变量注入你批准的那条命令，自己不会把密钥值打印到终端。
2. **登录钥匙串挡不住同一用户的进程。** 用 `/usr/bin/security` 存进去的条目默认信任这个工具本身，任何以你的身份运行的程序都能调用它静默读取。KeyOtter 的主密钥由安全隔区封存，每次解封都要通过 Touch ID 或登录密码。
3. **没有后端，也不锁定你。** 保险库就是标准的 SOPS 文件，放进私有 Git 仓库即可同步。有恢复码就能脱离 KeyOtter，在任何平台用原生 `sops` 解密。

**工作方式**：进程执行 `keyotter run` → 弹窗说清用哪些密钥（名称、用途和变量名）、执行什么命令、从哪里来 → 你选择放行范围并验证 Touch ID → `sops` 解密，变量注入弹窗里展示的那个程序。点「查看完整路径与进程链」可以核对[全部细节](docs/images/approval-details.png)；要执行的程序不在常规位置时，会给出警示并自动展开。

## 安装与快速开始

需要 **macOS 14（Sonoma）或更高版本**，以及**带安全隔区的 Mac**：所有 Apple 芯片机型，或带 T2 芯片的 Intel 机型。没有 Touch ID 时，用登录密码放行。

### 方式一：下载 `.pkg` 安装包（推荐，免拖拽）

1. 先安装加密依赖：

   ```sh
   brew install sops age
   ```

2. 从 [GitHub Releases](https://github.com/fatoncn/keyotter/releases/latest) 下载 `KeyOtter-v*-macos-universal.pkg`。
3. **首次打开未公证安装包**：安装包没有经过 Apple 公证，macOS 会先拦下它。
   - **macOS 15（Sequoia）及更高版本**：先双击打开一次 `.pkg`（看到提示后点「完成」/ 关闭），再到「系统设置 → 隐私与安全性」底部找到该安装包，点「仍要打开」并输入登录密码放行。
   - **macOS 14（Sonoma）**：也可按上述步骤到「系统设置 → 隐私与安全性」点「仍要打开」，或右键（Control-点按）选择「打开」。
   - 终端替代方式（核对来源无误后）：`xattr -d com.apple.quarantine KeyOtter-v*-macos-universal.pkg && open KeyOtter-v*-macos-universal.pkg`。
4. 按安装向导完成安装（写入 `/Applications` 需输入一次管理员密码）。安装器会自动：
   - 将 `KeyOtter.app` 安装到 `/Applications/KeyOtter.app` 并把属主设为当前桌面用户（后续应用内一键自更新无需再弹管理员授权）；
   - 以当前用户身份创建 `~/.local/bin/keyotter -> /Applications/KeyOtter.app/Contents/Helpers/keyotter` 软链接（若 `~/.local/bin/keyotter` 已指向其他程序或为普通文件，会原样保留不覆盖）；
   - 在后台静默启动 KeyOtter（不抢键盘焦点）。

   找不到 `keyotter` 命令时，确认 `~/.local/bin` 在 `PATH` 里。**切勿单独复制 `keyotter` 二进制**：App 与命令行会互相核对签名，必须通过软链接调用包内 `Helpers/keyotter`。

如需手动校验归档再安装，Releases 也提供 `KeyOtter-v*-macos-universal.zip`、`.zip.sha256` 与 `.zip.sig`（Ed25519 签名）：

```sh
shasum -a 256 -c KeyOtter-v*-macos-universal.zip.sha256
```

### 方式二：从源码构建

需要 Swift 5.10+（Xcode 或 Command Line Tools）：

```sh
brew install sops age
git clone https://github.com/fatoncn/keyotter.git
cd keyotter
swift test
./scripts/build-app.sh
ditto dist/KeyOtter.app /Applications/KeyOtter.app
mkdir -p ~/.local/bin
ln -sf /Applications/KeyOtter.app/Contents/Helpers/keyotter ~/.local/bin/keyotter
open /Applications/KeyOtter.app
```

### 应用内一键自更新

- **自动提醒与手动检查**：有新的正式版时，KeyOtter 会在屏幕右上角以不抢焦点的面板提醒（每 30 天最多一次）；也可以随时在菜单栏点「检查更新…」立即检查（绕过 30 天冷却）。
- **Ed25519 验签一键替换**：点击「立即更新并重启」后，KeyOtter 会先下载 `.zip` 与 `.zip.sig`，在**解压前**用内置公钥校验 `.zip` 原始字节的 Ed25519 签名，再核验目录结构、零软链、全架构 hardened runtime 代码签名与版本号，最后先在同目录暂存并通过复核才退出替换并后台重启。若目标目录无写权限或被「系统设置 → 隐私与安全性 → App 管理」拦截，KeyOtter 会保留当前运行进程与内存授权，并提示前往下载页安装 `.pkg` 或放行后重试。
- **更新重启的影响**：重启会清空内存。普通变量在「当前项目」和「整个应用」范围的读取授权会保留，重启后用 Touch ID 恢复（默认在启动时，每把主密钥一次；取消或超时后，等到首次读取时再恢复），不再弹窗；其余免弹授权需要重新批准。**主密钥与密钥库配置不受影响**（从 v1.0.0 升级时，先看下面的说明）；由于安装包无开发者签名，快速填密的自动粘贴可能需要到「系统设置 → 隐私与安全性 → 辅助功能」重新允许一次。正在进行审批、快速填密或新建、接入密钥库时不会中断当前窗口。

> **v0.8.0 到 v1.2.0 无法在应用内更新**：点「立即更新并重启」会报「设置临时目录权限失败」。请到[发布页](https://github.com/fatoncn/keyotter/releases/latest)下载 `.pkg` 手动安装一次 v1.2.1 或更高版本，之后的应用内更新恢复正常。从 v1.0.0 或更早版本升级，先看下面两段。

> **从 v1.0.0 升级到 v1.1.0 或更高版本前**，先检查 `~/Library/Application Support/KeyOtter`：如果有 `keystore.json`，或者 `config.json` 里有 `defaultVaultDir`，请先退出 KeyOtter，按[更新日志 1.1.0](./CHANGELOG.md#110---2026-12-29) 移动它们，否则新版会找不到对应的主密钥或密钥库。应用内更新不会提醒这一步。两项都没有，或者已经处理过的，可以直接更新。
>
> 从 v0.10.0 或更早版本升级，要先手动安装 v1.0.0 并启动一次，由它接管旧的数据目录，同时给密钥库里的设置文件改名，步骤见[更新日志 1.0.0](./CHANGELOG.md#100---2026-12-29)。然后再按上一段升级。

### 首次使用

一个密钥库就是一个目录加一把专属主密钥，新建和接入时两者同名。

1. 点菜单栏的海獭图标，选「新建密钥库…」，选择或新建一个专用目录，例如 `~/vaults`，再确认名称。名称会按目录名预填，可以改成 `personal`、`work` 等。
2. 点「创建并生成主密钥」，把**只显示一次的恢复码离线抄存**。它是换机或重置后唯一的解密手段。
3. 存一个密钥，用起来：

   ```sh
   keyotter set -p webapp -e dev --name '测试环境接口令牌' --desc '仅只读权限' API_TOKEN
   keyotter run -p webapp -e dev --reason '跑集成测试' -- pnpm test:integration
   ```

已有密钥库和恢复码时，改选「接入已有密钥库…」，见[多台设备与其他平台](#7-多台设备与其他平台)。

在终端里也可以完成：`keyotter init -v personal --vault-dir ~/vaults` 新建，`keyotter import -v personal --vault-dir ~/vaults` 接入，名称和目录都必填。`init` 只在交互终端里显示恢复码，不要让 AI agent 代为执行。第一个密钥库自动成为默认密钥库。

### 快速填密

要把密钥填进网页或其他应用的输入框，不用打开终端：

1. 光标停在输入框里，按 `⌥⌘K`，或点菜单栏的「快速填密…」。
2. 搜索框为空时列出最近使用的 5 条；输入名称、变量名、描述或项目名可跨保险库搜索，例如 `webapp token`。
3. 用 `↑` `↓` 选择，按 `↵` 填入，按 `⌥↵` 仅复制，按 `Esc` 关闭。每次都要验证 Touch ID，标为「配置」的变量除外。

自动填入需要在「系统设置 → 隐私与安全性 → 辅助功能」里允许 KeyOtter；安装包没有开发者签名，升级后需要重新允许一次。没有授权也能用：密钥会复制到剪贴板，由你按 `⌘V` 粘贴，30 秒后自动清空。面板搜索所有密钥库，有多个时会标出每一条属于哪个。

复制的内容带有防历史标记，遵守 [nspasteboard.org](http://nspasteboard.org) 约定的剪贴板管理器不会记录，也不会同步到其他设备。

### 偏好设置

都在菜单栏里：密钥库在「密钥库」，其余在「偏好设置」。修改后对新的请求立即生效；除了调低「最长授权上限」，已有授权不受影响。时长和范围只是预选，每次都可以在弹窗里改；资产类密钥和写入最长 30 分钟，不受这里的设置影响。

| 设置 | 可选值 | 命令行 |
| --- | --- | --- |
| 默认密钥库 | 任意一个已绑定的密钥库 | `keyotter config --default-vault <密钥库>` |
| 默认预选时长 | 30 分钟、24 小时、7 天（默认）、长期（跟随「最长授权上限」） | `keyotter config --grant-ttl <30m\|24h\|7d\|max>` |
| 最长授权上限 | 90 天（默认）、365 天、始终允许 | `keyotter config --max-grant-ttl <90d\|365d\|always>` |
| 默认预选范围 | 仅本次、当前会话、当前项目（默认）、整个应用 | `keyotter config --default-scope <once\|session\|project\|host>` |
| 启用全局快捷键（⌥⌘K） | 开（默认）、关 | — |
| 启动时自动恢复已保存授权 | 开（默认）、关 | `keyotter config --restore-on-launch <on\|off>` |
| 登录时自动启动 | 开、关 | — |

「最长授权上限」只管普通变量的读取：弹窗时长单行 4 格，第 4 格和「长期」偏好都会随它显示为 90 天、365 天或始终允许。调低上限会立即收紧已有授权，从当初批准的时间算起，已经超期的直接收回；之后再调高也不会恢复。

默认预选范围用不上时，自动改选更窄的一档：例如在主目录、「下载」或临时目录里执行命令时，「当前项目」改为「当前会话」。资产类密钥始终预选「仅本次」，也不能选「整个应用」。

**写入弹窗默认预选「仅本次」**，不跟随这里的默认范围，因为写入通常只需单次。需要连续写入时，可以在弹窗里改选更大的范围，或由调用方传 `--scope`。

「其他 → 查看调用日志…」打开调用日志。

「密钥库」里还可以新建或接入其他密钥库、在访达中打开各个密钥库，以及复制公钥，用于在其他设备上加密文件。公钥不是秘密，复制它不需要 Touch ID。没有目录的主密钥（例如解除绑定之后）显示为「未绑定主密钥 <名称>」，可以用 `keyotter config --bind-vault <名称> --vault-dir <目录>` 给它绑定目录。

有免弹授权时，菜单栏的海獭会叼着钥匙，没有时闭着嘴。全部授权都在菜单的「授权管理与收回（N 条）」里，每行写明文件、密钥、授权给谁和剩余时间，已生效的在前，待恢复的在后。鼠标移到一条授权上，会展开它的完整路径、有效期、策略和全部已授权密钥，显示为「可读名（变量名）」。可读名取自 `.keyotter.json`，没有时取自保险库里的明文注释，不用解密；两处都没有就只显示变量名。点其中的「收回此条授权」才会撤销，点授权那一行不会。列表末尾是「收回全部免弹授权（含已保存）」。

## 最佳实践

### 1. 私有 Git 仓库，按项目和环境分层

把 `~/vaults` 做成一个**私有** Git 仓库，公共密钥放 `shared/`，其余每个项目一个目录、每个环境一个文件：

```text
vaults/
├── .gitignore
├── shared/
│   └── llm.yaml          # 多个项目共用
├── webapp/
│   ├── dev.yaml          # 对应 -p webapp -e dev
│   ├── staging.yaml
│   └── prod.yaml
└── worker/
    └── dev.yaml
```

`.gitignore` 挡住容易误提交的明文：

```gitignore
.env*
*.agekey
keys.txt
*.dec.*
*.tmp
.DS_Store
```

公共变量和项目变量可以叠加，同名键以 `-p/-e` 指定的项目保险库为准：

```sh
keyotter run --file shared/llm.yaml -p webapp -e dev --reason '本地开发' -- pnpm dev
```

**写入后自动同步**：密钥库目录本身就是 Git 仓库的顶层时，`set`、`risk`、`meta`、`rm` 成功后会自动提交，并在后台推送到当前分支的上游，没有上游时推送到 `origin` 的同名分支。

- 只提交这次写入的保险库文件和 `.keyotter.json`，两者都按文件整体提交，其中你自己还没提交的改动也会一起带上。**其他路径**上已暂存、已修改或未跟踪的文件不受影响。
- 推送时，当前分支上已有的未推送提交也会一并推到远端。推送的是写入时所在的分支，之后切换分支不会推走别的分支。提交失败后点「重试同步 <库名>」时，会补交到当时所在的分支并推送它；仍然补交不了时，不会推送当前分支。
- 当前分支跟踪的是另一个本地分支时，以及不在任何分支上时，只提交不推送。
- 不会强行添加被 `.gitignore` 排除的文件。被排除的那个会跳过，这次写入的其余改动照常提交。
- 在「配置」和加密等级之间切换会同时改动这两个文件。只有其中一个被 `.gitignore` 排除时，`risk` 和 `set --risk` 会直接拒绝切换，不改动任何文件，避免远端丢失这个变量。请先调整 `.gitignore`。
- 提交说明形如 `keyotter: set webapp/dev.yaml (API_TOKEN)`，不含任何值，也不含 `--reason`。
- 自动提交不运行提交钩子，也不签名。远端要求签名提交时，推送会失败，需要你自己处理。
- 离线或推送失败时，本地的写入和提交都保留，一次推送最长 20 秒后放弃。下一次写入也会把同一分支之前的提交一起推送。
- 菜单的「云同步：…」直接显示汇总状态，例如「已全部同步」或「work 同步失败」。展开可看每个密钥库的状态，失败时点「重试同步 <库名>」，有提交没推送时点「立即推送 <库名>」。`keyotter status` 也逐个列出。
- **批量写入**时加 `--no-push`，或设置 `KEYOTTER_NO_PUSH=1`（也可写 `true`、`yes`），只提交不推送，最后执行一次 `keyotter sync`。没有带它的下一次写入，也会把之前的提交一起推送。
- **待推送的改动含删除时，自动推送会暂停**，避免误删传到远端和其他设备。以下任一情况都会触发，写入和提交不受影响：
  - 密钥库目录里有 Git 已跟踪的文件被删，但还没提交。
  - 待推送的提交删了文件，改名也算。
  - 待推送的提交合计少了两个或更多的键。只删一个键而文件还在时，照常自动推送。

  这时状态显示「待确认推送」。核对后执行 `keyotter sync --allow-delete` 并用 Touch ID 确认，或点菜单里的「立即推送 <库名>…」确认。有未提交的删除时，`keyotter sync` 会拒绝推送，请先提交，或用 `git restore` 恢复。你自己执行的 `git push` 不受此限制。
- 「已与远端同步」表示本机当前分支的提交都已推送，不检查远端有没有新提交。
- 已知限制：App 没有运行时，如果提交本身失败，命令行工具只在 stderr 提示一次，之后启动或重启 App 不会自动补交，「云同步」里也看不到它，请自己在密钥库目录里 `git add` 并提交。
- 远端有新提交时不会自动合并，请自己 `git pull`。
- 不想自动推送，就不要给仓库配置远端；密钥库只是外层仓库的一个子目录时，不做任何 Git 操作。

仓库必须私有：SOPS 只加密值，**文件名和变量名都是明文**，标为「配置」的变量连值也是明文。环境名请如实写，默认的危险等级靠它识别。

### 2. 个人和工作分开：两把主密钥，两个仓库

工作密钥放进工作的私有仓库，用另一把主密钥加密。两边的恢复码互相独立，交出或泄露一边不影响另一边。

```sh
# 新建名为 work 的密钥库：目录是 ~/work-secrets，主密钥同名
keyotter init -v work --vault-dir ~/work-secrets
# 或者用恢复码接入已有的密钥库
keyotter import -v work --vault-dir ~/work-secrets
```

菜单「密钥库」里的「新建密钥库…」和「接入已有密钥库…」作用相同。恢复码同样只显示一次，请与个人的分开保存。原来的密钥库不受影响。

```sh
keyotter set -v work -p api -e dev --name '接口令牌' API_TOKEN
keyotter run -v work -p api -e dev --reason '本地开发' -- pnpm dev
keyotter list --all                 # personal:webapp/dev.yaml、work:api/dev.yaml …
keyotter recipient --key work       # 公钥，发给同事用来加密文件
```

- **写入必须说明写到哪里**：有多个密钥库或多把主密钥时，`set` 必须带 `-v <密钥库>`，存进默认密钥库也要写明；或者用 `/`、`~/`、`./`、`../` 开头的 `--file` 路径。漏写会报错并列出可选的密钥库，不会写入任何文件。
- 读取和运行可以省略 `-v`：在 `~/work-secrets` 里使用 `work`，在其他目录使用你选定的默认密钥库，没有选定时用最先绑定的那个。默认密钥库可以是任意一个：在菜单「密钥库 → 默认密钥库」里勾选，或执行 `keyotter config --default-vault work`。
- 每个密钥库只用自己的主密钥：在 `~/work-secrets` 里新建的文件一定加密给 `work`，混进来的个人文件会被拒绝。
- 一次 `run` 只能用一把主密钥。批准一边的授权，不会放行另一边。
- 主密钥已在本机、只差目录时，用 `keyotter config --bind-vault work --vault-dir ~/work-secrets` 绑定。两个密钥库的目录不能互相包含，也不能是家目录、下载或桌面。

### 3. 给 AI agent 的接入规则

把下面这段贴进项目的 `AGENTS.md` 或 `CLAUDE.md`，按实际情况改掉 `webapp`：

```markdown
## 密钥

本项目的密钥由 KeyOtter 管理，保险库是 `-p webapp -e <dev|staging|prod>`。完整规范见 `keyotter --help`。

- 先自查：`keyotter status`、`keyotter list`、`keyotter keys -p webapp -e dev` 不解密、不弹窗。
- 只取需要的变量，并用 `--reason` 说明用途（`run` 必填）：
  `keyotter run -p webapp -e dev --only API_TOKEN,DB_URL --reason '跑集成测试' -- pnpm test`
- 平时不写 `--scope`：读取由用户的默认偏好决定，写入（`set`）默认预选 `once`；明确只需一次时用 `--scope once`，确需更窄范围时才写其他值。资产类变量（`keyotter keys` 标了 `[asset]`）总是预选 `once`。
- 不要为了少弹窗降低等级；确需降级时先问用户。`--risk config` 是明文存储，只用于接口地址、区域、开关这类非秘密，拿不准就不要用。
- 不输出密钥：不用 `env`、`printenv`、`echo` 查看，不写入文件、日志或回复。
- 弹窗显示后最长等 10 分钟，前面还有别的请求时要先排队。不用排队时，命令超时至少留 12 分钟，另加命令自身的耗时；可能排队的（例如同时发起多条命令），还要加上排队时间，审批全程最长约 62 分钟。估不准或工具的超时上限不够时，放到后台执行并等它结束。
- 起常驻服务或代理用 `keyotter run --background … -- <命令>`，不要在末尾加 shell 的 `&`：父 shell 先退出会断掉宿主授权链。它仍在前台等待审批，启动后只输出子进程 PID 就退出。
- 退出码 1 且 stderr 以 `keyotter: ` 开头，表示被拒绝、超时或出错：立即停下，告诉用户原因，不要重试。
- 写入密钥走管道，不放进参数：`printf '%s' "$VALUE" | keyotter set -p webapp -e dev --name '测试环境接口令牌' --desc '仅只读权限' API_TOKEN`；新密钥必须带 `--name`，写人能看懂的名称；有多个密钥库或多把主密钥时必须加 `-v <密钥库>`，不确定写到哪个库就先问用户
```

### 4. 用危险等级区分配置、普通和资产类

泄露后会直接损失钱或数据的，例如支付密钥、生产数据库，标为**资产类**；日志、监控、开发环境这类标为**普通**；接口地址、区域、功能开关这类本来就不是秘密的，可以标为**配置**。

| | 配置 `config` | 普通 `standard` | 资产类 `asset` |
| --- | --- | --- | --- |
| 默认 | 从不，只能逐个变量指定 | 其余文件 | 密钥库里任一级目录或文件名含 `prod`、`production` |
| 存储 | **明文**，在 `.keyotter.json` 里 | SOPS 加密 | SOPS 加密 |
| 读取 | 不弹窗，只记日志 | 弹窗授权，最长为你设置的上限（默认 90 天） | 弹窗授权，最长 30 分钟 |
| 锁屏、休眠、切换用户 | 不受影响 | 继续有效 | 立即收回 |
| 重启 KeyOtter 或 Mac | 不受影响 | 「当前项目」「整个应用」「此启动任务」的读取用一次 Touch ID 恢复，其余收回 | 收回 |
| 放行给整个应用或启动任务 | 不需要授权 | 可以 | 不可以 |
| 弹窗预选 | 不弹窗 | 读取用你设置的范围和时长，写入仅本次 | 仅本次 |

> [!WARNING]
> **「配置」不加密。** 它的值以明文写在 `.keyotter.json` 里，随 Git 同步，所以密钥库仓库必须保持**私有（Private）**。真正的凭证（密码、令牌、私钥、带密码的连接串）请用普通或资产类。
> 误存了真密钥时，调回普通或资产类**不会抹掉 Git 历史里的旧明文**：请立即轮换这个密钥，并清理历史。

加密变量的写入授权不分等级，都是最长 30 分钟、锁屏即收回。一次请求里只要有一个资产类变量，整个请求都按资产类处理，所以请用 `--only` 只取需要的变量。

```sh
keyotter risk -p webapp -e dev                          # 查看每个变量的等级和来源，不弹窗
keyotter risk --file shared/billing.yaml asset          # 整个文件
keyotter risk -p webapp -e dev STRIPE_API_KEY asset     # 单个变量，优先于文件的设置
keyotter risk -p webapp -e dev STRIPE_API_KEY default   # 取消单独设置
keyotter set -p webapp -e dev --risk asset --name '支付密钥' STRIPE_API_KEY
printf '%s' 'https://api.example.com' | keyotter set -p webapp -e dev --risk config --name '接口地址' API_BASE_URL
```

- 从资产类降为普通，或把已加密的变量降为配置时，要在弹窗里用 Touch ID 确认，且只能单次放行。普通调为资产类不用确认；配置调回普通或资产类要写入保险库，需要一次写入授权。
- 配置和加密变量可以混在同一个保险库里，`run` 会合并注入，只为加密的部分弹窗。同一个变量名不能两边都有，否则 KeyOtter 会停止操作。
- 设置存在密钥库目录的 `.keyotter.json` 里，请和保险库一起提交到 Git。它含路径、变量名、等级、名称和描述，以及配置变量的明文值。文件损坏时 KeyOtter 会停止操作，不会当成普通处理。
- 给保险库文件改名或移动后，要重新设置等级、名称和描述。
- 删除变量或文件请用 `keyotter rm`，它会连同等级、名称和描述一起清理。手动删文件时，这些设置会留在 `.keyotter.json` 里：先提交文件的删除，再用 `keyotter rm --all` 清理；其中有「资产类」标记时要用 Touch ID 确认。
- 不在任何密钥库里的文件不能设置等级，只按最后一级目录名和文件名判断。

### 5. 给每个密钥起一个看得懂的名称

弹窗和快速填密先显示名称和描述，再显示变量名，这样不用猜 `API_TOKEN` 是哪一个。

```sh
keyotter set -p webapp -e dev --name '测试环境接口令牌' --desc '仅只读权限' API_TOKEN
keyotter meta -p webapp -e dev API_TOKEN                        # 查看名称、描述和来源
keyotter meta -p webapp -e dev API_TOKEN --name '新名称'         # 修改；描述用 --desc 或 --clear-desc
keyotter keys -p webapp -e dev --desc                           # 变量名、名称、描述，以制表符分隔
```

- **名称必填**：用 `set` 新建变量，或修改还没有名称的旧变量时，必须带 `--name`，否则报错。已有名称的变量改值时可以省略，名称不变。描述选填。读取和运行不受影响，没有名称的旧变量在弹窗里标「未填名称」。
- 名称最长 60 字符，描述最长 200 字符，都是一行**明文**，随 Git 同步，不要写入秘密。
- 它们存在 `.keyotter.json` 的 `meta` 里。用 `keyotter meta` 修改不弹窗，不改动保险库文件，已有授权继续有效：

  ```json
  { "version": 1, "meta": { "webapp/dev.yaml": { "API_TOKEN": { "name": "测试环境接口令牌", "description": "仅只读权限" } } } }
  ```

- 没有填写的那一项，改用 YAML 或 `.env` 文件里变量正上方的明文注释，中间不能有空行：

  ```yaml
  # 名称：测试环境接口令牌
  # 用途：仅只读权限
  API_TOKEN: ENC[…]
  ```

  名称可写作「名称」「名字」「Name」，描述可写作「用途」「描述」「说明」「Purpose」「Description」，中英文冒号都可以。SOPS 默认会加密注释，加密后就读不到了；想保留明文注释，文件要用 `--encrypted-regex` 之类的规则加密。KeyOtter 新建的文件请用 `--name` 和 `--desc`。
- 不在任何密钥库里的文件没有地方保存名称：`set` 仍要求 `--name` 并显示在弹窗里，但不会保存。
- 多台设备同步时，请先全部升级到 v1.1.0 或更高版本（每台都要先看[升级前的检查](#应用内一键自更新)），并确认密钥库里的设置文件已改名为 `.keyotter.json`：v0.10.0 及更早的版本不认识这个文件名，会把资产类变量当成普通处理。

### 6. 四档授权范围怎么选

| 范围 | 适合 | 有效期 | 风险边界 |
| --- | --- | --- | --- |
| 仅本次 `once` | 部署、迁移、偶尔用一次；所有资产类密钥 | 这一条命令 | 最小，用完即清除主密钥 |
| 当前会话 `session` | 一个 agent 会话里反复跑测试、调接口 | 弹窗里选 | 该会话里的任意命令都能读已批准的变量 |
| 当前项目 `project` | 同一项目开了多个 agent 或标签页 | 弹窗里选 | 同一应用里，工作目录在该项目内的任何进程 |
| 整个应用 `host` | 完全信任该应用里的所有会话，极少需要 | 弹窗里选 | 该终端、编辑器或编排器里的所有会话 |
| 此启动任务（第四档，仅登录启动的任务） | 定时或常驻的 LaunchAgent 任务 | 弹窗里选 | 该任务启动的所有进程，直到 plist 或目标脚本有任何改动 |

- 后三档只覆盖这次批准的变量；同一保险库的其他变量、写入操作都要另行批准。
- 有效期在弹窗里选（单行 4 档）：30 分钟、24 小时、7 天，以及当前「最长授权上限」（默认 90 天，可设为 365 天或始终允许）。每个变量按自己获批时的时长计时，再次批准同一个变量时取较长的，不会缩短。「始终允许」只是不限时长，下面其他会让授权失效的情况照样适用。
- **重启后**：「当前项目」和「整个应用」的普通读取授权在 KeyOtter 升级、重启或 Mac 重启后仍然有效。KeyOtter 启动后，系统会请你用 Touch ID 恢复它们，每把主密钥一次，恢复完立即擦除主密钥；没有待恢复的授权时不会打扰。取消、超时或不在场都没关系：授权仍然保留，首次读取时再用一次 Touch ID 恢复，同一把主密钥名下的其他授权也会一并恢复，也可以点菜单「授权管理与收回 → 立即恢复已保存授权」。不想在启动时恢复，就在「偏好设置」里取消勾选「启动时自动恢复已保存授权」。两种方式都不出现审批弹窗，剩余时间接着算。授权认的是应用的代码签名，终端或编排器自己重启、升级后也能继续用；自行签名（ad-hoc）的程序换了构建就要重新批准。`zsh`、`python`、`node` 这类能执行任意脚本的程序由系统直接拉起时，不能获得「当前项目」和「整个应用」授权，见下面的启动任务。
- **启动任务**：`~/Library/LaunchAgents` 或 `/Library/LaunchAgents` 里的 plist 启动的任务读取普通变量时，第四档显示为「此启动任务」，另外两档不可选。授权锁定 plist 和目标程序、脚本的内容，每次读取都重新核对；改动任何一个字节，就要重新批准。重启后的恢复方式与上一条相同。要满足这些条件，否则只能「仅本次」：
  - plist 直接执行程序或带 `#!` 的脚本，或者用 `sh`、`bash`、`zsh`、`dash`、`node`、`python`、`ruby` 执行一个脚本文件，前面可以加 `/usr/bin/env 变量=值`，也可以直接写 `keyotter run … -- <命令>`。程序和解释器都写绝对路径，脚本写绝对路径，或写相对 plist 里 `WorkingDirectory` 的路径。
  - 不用内联代码或模块（`bash -c`、`node -e`、`python -m`），不用 `open` 等转交执行，脚本首行不用 `#!/usr/bin/env bash` 这种按 `PATH` 查找的写法。
  - plist 及 LaunchAgents 目录只归你或 root 所有，同组和其他用户均不可写；目标程序、脚本及路径上的各级目录只归你或 root 所有，其他用户与非管理员组不可写（允许 `/Applications`、`/opt/homebrew/bin` 等管理员组 `0775` 目录，不允许 `/tmp` 或 `staff` 等非管理员组可写目录）。
  - 改过 plist 后，要先用 `launchctl` 重新加载任务。
- 脱离了终端或应用的后台进程，例如 `nohup … &` 留下的，只能「仅本次」。
- **资产类密钥**总是预选「仅本次」，且不能放行给整个应用或启动任务。「当前会话」和「当前项目」仍可手动选择，建议保持「仅本次」。
- 锁屏、休眠或切换用户时，立即清除内存中的主密钥，并收回资产类和写入授权；普通变量的读取授权继续有效。
- 保险库文件有任何改动，包括 `git pull` 和 `keyotter set`，它的读取授权都会失效，下次使用时重新弹窗。
- 要立即收回**全部**授权，打开菜单按 `⌘L`（即「授权管理与收回 → 收回全部免弹授权（含已保存）」），或执行 `keyotter revoke --all`，App 没有运行时也可以执行。磁盘上的记录没能更新时会明确报错，请检查数据目录权限后重试。`keyotter lock` 与锁屏相同，会保留普通变量的读取授权。
- 没有 Touch ID 或指纹识别失败时，系统会改用登录密码。

### 7. 多台设备与其他平台

**第二台 Mac**：安装 KeyOtter，克隆私有仓库并收紧目录权限，再选「接入已有密钥库…」，选择这个目录并填写恢复码。每个密钥库各接入一次。两台机器用同一把主密钥，各自由本机的安全隔区封存。

```sh
git clone <私有仓库> ~/vaults
chmod 700 ~/vaults       # 目录对其他用户开放时，KeyOtter 会拒绝接入
```

接入前会核对目录里已有加密文件的 SOPS 元数据结构与公钥收件人：恢复码与其中任何一个文件不符、元数据不完整，或有内容读不了时，不会导入。这一步不解密，密文本身是否完整要到使用时才能验证。反过来，「新建密钥库…」会拒绝已有加密文件的目录，因为新主密钥打不开它们。核对范围是目录下 8 层以内的前 500 个 `.yaml`、`.yml`、`.json`、`.env` 文件，不含隐藏文件。

**Linux 服务器和 GitHub Actions**：不需要 KeyOtter，配置 `SOPS_AGE_KEY` 后用原生 `sops` 解密同一批文件：

```yaml
# 前置步骤：检出保险库仓库，并安装 sops
- name: Deploy
  env:
    SOPS_AGE_KEY: ${{ secrets.SOPS_AGE_KEY }}
  run: sops exec-env webapp/staging.yaml './scripts/deploy.sh'
```

恢复码能解开用这把主密钥加密的全部保险库，不建议直接放进 CI。更稳妥的做法是用 `age-keygen` 给 CI 单独生成一把密钥，只加到它需要的文件上：

```sh
# 在自己的 Mac 上执行一次（zsh），按提示粘贴恢复码
read -rs 'SOPS_AGE_KEY?恢复码：' && export SOPS_AGE_KEY
sops rotate -i --add-age 'age1…CI 的公钥' webapp/staging.yaml
unset SOPS_AGE_KEY
```

之后用 `keyotter set` 更新这个文件，CI 的密钥依然有效。

## 常用命令速查

| 命令 | 作用 | 弹窗 |
| --- | --- | :---: |
| `keyotter status` | 运行状态、主密钥、密钥库、各库的云同步状态、现有授权及其全部变量和可读名 | 否 |
| `keyotter list`，或 `-v <密钥库>`、`--all` | 列出一个或所有密钥库里的保险库 | 否 |
| `keyotter recipient`，或 `--key <主密钥>`、`-v <密钥库>` | 输出公钥。不带参数时用当前目录所在的密钥库，否则用默认密钥库；没有绑定密钥库而有多把主密钥时必须指定。脚本需要固定的公钥时请写明 | 否 |
| `keyotter keys -p webapp -e dev` | 列出变量名，不解密；资产类标 `[asset]`，配置标 `[config]`；加 `--desc` 附上名称和描述 | 否 |
| `keyotter meta -p webapp -e dev API_TOKEN`，后面可加 `--name <名称>`、`--desc <描述>` 或 `--clear-desc` | 查看或修改名称和描述。修改时，多个密钥库或多把主密钥要加 `-v <密钥库>` | 否 |
| `keyotter risk -p webapp -e dev`，后面可加 `[变量名] [config\|standard\|asset\|default]` | 查看或修改危险等级。修改时，多个密钥库或多把主密钥要加 `-v <密钥库>` | 降低等级，或把配置改为加密时 |
| `keyotter set -p webapp -e dev --name <名称> [--desc <描述>] API_TOKEN` | 写入一个值，隐藏输入或从管道读入；文件不存在则新建。已有名称时可省略 `--name`。多个密钥库或多把主密钥时必须加 `-v <密钥库>` | 更新已有文件时，配置除外 |
| `keyotter rm -p webapp -e dev API_TOKEN`，或用 `--all` 代替变量名 | 删除一个变量，或整个保险库文件及其全部设置。加密变量需要 App 正在运行。多个密钥库或多把主密钥时要加 `-v <密钥库>` | 每次都弹，配置除外 |
| `keyotter sync`，或 `-v <密钥库>`、`--all`，可加 `--allow-delete` | 立即推送并等待结果。不带参数时用当前目录所在的密钥库，或唯一的那个 | 推送含删除的改动时 |
| `keyotter run -p webapp -e dev --reason <用途> -- <命令>` | 注入变量并执行命令，`--reason` 必填 | 没有可用授权时，配置除外 |
| `keyotter log`，可加 `--limit <条数>`、`--json` | 查看本机的调用日志，默认最近 50 条，最多 1000 条 | 否 |
| `keyotter revoke --all`，或 `--id <编号>` | 收回授权 | 否 |
| `keyotter lock` | 清除内存中的主密钥，收回资产类和写入授权；普通变量的读取授权保留 | 否 |
| `keyotter config --default-vault <密钥库>` | 选择不写 `-v` 时读取和运行使用的密钥库 | 否 |
| `keyotter init -v work --vault-dir <目录>`，或 `import` | 新建密钥库并生成主密钥，或用恢复码接入已有密钥库 | 否 |
| `keyotter config --bind-vault <名称> --vault-dir <目录> [--key <主密钥>]` | 把目录绑定到已有的主密钥，`--key` 缺省与密钥库同名；用 `--unbind-vault <名称>` 解除 | 否 |
| `keyotter config --grant-ttl 30m --default-scope once` | 设置默认预选的时长和范围，可与上一条合用 | 否 |
| `keyotter config --max-grant-ttl 365d` | 设置普通变量读取的最长授权上限，调低时同步收紧已有授权 | 否 |

`run` 的常用选项：

| 选项 | 说明 |
| --- | --- |
| `-v <密钥库>` | 在这个密钥库里找，`list`、`keys`、`set`、`meta`、`risk` 也支持。不写时用当前目录所在的密钥库，否则用默认的；多个密钥库或多把主密钥时，写入和修改不能省略 |
| `-p <项目> -e <环境>` | 密钥库目录里的 `<项目>/<环境>.yaml`，没有时依次找 `.yml`、`.json`、`.env`。与 `--file` 同用时排在最后，同名变量以它为准 |
| `--file <保险库>` | 可重复。在密钥库目录里找，且不能跳出该目录；以 `/`、`./`、`../`、`~/` 开头，或没有密钥库时，按普通路径处理 |
| `--only K1,K2` | 只取这几个变量 |
| `--scope <范围>` | 预选 `once`、`session`、`project` 或 `host`，不写时使用你设置的默认预选范围，最终由你决定。`set` 也支持，不写时预选 `once` |
| `--reason <用途>` | **必填**。说明读取密钥的用途，显示在弹窗里，最长 120 字符，不要写入秘密。`set`、`rm`、`risk`、`sync` 也支持，可以不写 |
| `--pristine` | 不继承任何环境变量，连 `PATH` 也没有 |
| `--background` | 用于常驻服务和代理。先在前台完成审批，再让命令脱离到独立会话运行，输出一行子进程 PID 后立即退出。命令的标准输入、输出和错误都接到 `/dev/null`，不会保留。若调用方提前关闭标准输出，虽无法收到 PID，命令已启动故仍返回 `0` |

- **退出码**：`0` 成功；`1` 被拒绝或运行错误；`2` 参数错误；`126` 无法执行，或等待确认期间命令的符号链接被改动；`127` 找不到命令。`run` 开始执行后，透传目标命令自己的退出码；加 `--background` 时，启动成功即为 `0`，不代表服务已就绪，脚本的解释器不存在时为 `127`。
- **环境变量**：默认继承当前环境，但去掉 `BASH_ENV`、`PYTHONPATH`、`NODE_OPTIONS`、`GIT_SSH`、`DYLD_*` 等常见的代码注入变量。需要它们时，把它们存进保险库。
- **Python 虚拟环境**：`-- .venv/bin/python app.py` 可以直接用。命令是符号链接时，弹窗的详情里会写明它指向的文件；等待确认期间链接若被改指别处，`keyotter` 会拒绝执行。
- **较长的值**：终端隐藏输入单行最长 1022 字节，更长的请用管道传入。
- **文件格式**：支持 `.yaml`、`.yml`、`.json`、`.env` 的顶层键值。

## 架构、版本发版与目录结构

纯 SwiftPM 项目，使用 `AppKit/SwiftUI`、`CryptoKit`、`Security` 和 `Darwin`，没有第三方 Swift 依赖。`KeyOtter.app` 是常驻菜单栏的守护端，`keyotter` 是它的命令行客户端，两者通过只有当前用户能访问的本地套接字通信。

```text
keyotter/
├── VERSION                        # 唯一的版本号来源
├── CHANGELOG.md                   # 更新日志，发版时自动取用
├── Package.swift
├── Sources/
│   ├── CBSM/                      # 审计令牌相关的系统接口
│   ├── KeyOtterCore/              # 主密钥封存、授权、进程核验、sops 对接
│   ├── KeyOtterApp/               # 菜单栏、审批弹窗、快速填密、新建与接入密钥库窗口、调用日志、新版本提醒
│   └── keyotter/                  # 命令行客户端
├── Tests/KeyOtterTests/           # 单元测试与真实 sops/age 端到端测试
├── scripts/
│   ├── build-app.sh               # 构建并签名，--universal 产出 .zip/.sha256/.pkg
│   ├── sign-release.swift         # 离线 Ed25519 签名与验签（仅从 stdin 读私钥）
│   └── generate-icon.swift        # 绘制应用图标和 README 徽标
├── docs/images/
└── .github/workflows/release.yml  # 推送版本标签后验签并自动发布 .zip/.sha256/.sig/.pkg
```

**发版步骤**：

1. 更新 `VERSION` 和 `CHANGELOG.md`，合入 `main`。
2. 在 Actions 页面对 `main` 手动运行一次 Release 工作流。它完成测试、打包和校验，但不发布。
3. 通过后推送同名标签，工作流会再跑一遍并发布 GitHub Release：

   ```sh
   git tag v1.5.1
   git push origin v1.5.1
   ```

标签必须与 `VERSION` 一致。带后缀的版本（如 `1.2.0-beta.1`）会标为预发布。本地用 `./scripts/build-app.sh --universal` 可以打出同样的双架构包，需要完整的 Xcode。

## 安全边界

KeyOtter 防的是：密钥明文落盘、进入命令行参数或模型上下文，以及某个进程在你不知情时取用密钥。它防不住：

- **已放行的命令本身。** 放行后，命令可以读取并输出它拿到的变量，同一用户的其他进程也可能看到它的环境变量。放行前请看清命令；选择「仅本次」以外的范围，意味着范围内的进程可以用任意命令读取已批准的变量。
- **较大的范围。** 「当前项目」依据的是调用方的工作目录，而同一应用里的任何进程都可以切换到该目录；「整个应用」则不区分会话。只在信任其中所有会话时使用。
- **启动任务脚本再加载的内容。** 「此启动任务」锁定的是 plist 和入口程序、脚本。脚本里 `source`、`import` 的其他文件、依赖包和 shell 自己的启动文件（如 `~/.zshenv`）不在其中；核对的也是磁盘上的文件，不能证明已经在运行的进程当初读到的是同一份。
- **命令再去调用的程序。** 弹窗核实的是直接执行的那个程序。脚本内部调用的其他命令仍按继承来的 `PATH` 查找，去掉注入变量的名单也无法穷尽所有工具。对来源不可信的调用方，请要求 `--pristine`。
- **能改写你的程序的恶意软件。** 同一用户权限下，被替换的 `sops`、`age-keygen` 或 `KeyOtter.app` 会拿到密钥；被替换的 `keys/` 或 `config.json` 会让新建的保险库加密给别人。
- **直接改动等级设置。** `.keyotter.json` 是明文，同一用户的程序或一次 `git pull` 都能把资产类改成普通，不会弹窗；只有通过 `keyotter` 降级才需要确认。合并别人的改动前请看清这个文件。
- **改动名称和描述。** `.keyotter.json` 的 `meta` 和保险库里的注释都是没有签名的仓库内容，SOPS 也不校验注释。同一用户的程序或一次 `git pull` 都能把它们改成误导人的文字，所以弹窗始终同时显示变量名和文件；放行前请一并核对。
- **读取配置变量。** 标为配置的变量是明文，同一用户的任何程序都能直接读写 `.keyotter.json`，既不弹窗，也不会留下日志。
- **改动调用日志。** 日志用来事后回看，不是防篡改的证据：同一用户的程序可以修改或删除它，绕过 KeyOtter 直接用 `sops` 解密也不会被记录。
- **剪贴板。** 快速填密会短暂经过剪贴板：自动填入 2 秒，仅复制 30 秒。这段时间里，同一用户的其他程序可以读到它；不遵守防历史标记的剪贴板管理器也可能记录下来。
- **内存中的普通变量。** 普通变量的读取授权在有效期内，把已批准的值保存在 `KeyOtter.app` 的进程内存里，不写入文件，锁屏期间也保留，授权到期、收回或所属会话退出后清零。锁屏时照常清除主密钥和资产类授权。系统仍可能把内存换出到加密的交换文件或休眠镜像。
- **放回旧的授权文件。** `grants.json` 里的每条授权都用主密钥派生的子密钥签名，改动任何内容都会在恢复时被发现、作废，并要求重新弹窗批准。但能以你的身份写文件的程序，可以把你**批准过、之后又收回或收紧**的旧文件原样放回去，签名仍然有效。即使这样，恢复时也要你用 Touch ID 确认，保险库内容和危险等级仍要与当初一致，每次使用时调用方和范围也要一致，有效期仍按当初的批准时间和当前上限计算。启动后和你点「立即恢复已保存授权」后出现「恢复…已保存的普通读取授权」是正常的；其他时候看到意外的恢复提示，或提示里有你已经收回的保险库，请取消。
- **内存残留。** 主密钥和变量值的缓冲会主动清零，但解密过程和系统框架内部的副本无法保证。

## 隐私承诺、本地数据与彻底卸载

KeyOtter 没有遥测、统计或崩溃上报。网络访问仅用于版本更新，以及把密钥库推送到你自己配置的 Git 远端：

- **定期与手动检查更新**：App 启动约 10 秒后和此后每 24 小时，匿名通过无 Cookie / 无缓存的 HTTPS 读取一次 GitHub 上本仓库的最新 Release，只附带 KeyOtter 的版本号（距上次自动提醒不满 30 天时不请求；离线、限流或请求失败时静默无提示）。点击菜单「检查更新…」时会立即检查。
- **用户主动触发下载**：仅在你点击「立即更新并重启」后，才通过 HTTPS 从官方 GitHub 域名白名单（`github.com`、`api.github.com`、`objects.githubusercontent.com`、`release-assets.githubusercontent.com`）下载 `.zip` 与 `.zip.sig`，并在解压前以内置公钥校验 Ed25519 签名。
- **推送密钥库**：密钥库目录本身是 Git 仓库且配置了远端时，写入后或执行 `keyotter sync` 时调用 `/usr/bin/git` 推送，App 没有运行时由命令行工具推送。身份验证完全由你的 Git 和 SSH 配置完成，其中的凭据助手可能读取登录钥匙串；KeyOtter 自身绝不调用 `/usr/bin/security` 或读写登录钥匙串。除此之外，命令行工具 `keyotter` 不联网。
- **系统代理**：以上访问都遵循「系统设置」里的代理；Git 经 SSH 推送时除外，由你的 SSH 配置决定。

本地数据都在 `~/Library/Application Support/KeyOtter/`：

- `keys/<名称>.json`：由本机安全隔区封存的主密钥，每把一个文件，拷到别的机器上无法解开。
- `config.json`：`vaults` 里的密钥库名称、目录及其绑定的主密钥，以及偏好设置，不含密钥。
- `.config.lock`：防止 App 与命令行同时写入的空文件。
- `grants.json`：普通变量在「当前项目」「整个应用」和「此启动任务」范围的读取授权，含保险库路径和摘要、变量名、应用的签名要求、项目目录、启动任务的 Label、plist 和目标文件的路径与摘要、批准时间和防篡改签名，不含变量值、主密钥或派生密钥。权限 `0600`，App 只在启动时读取一次。要收回授权，请用 `keyotter revoke --all`；手动删除这个文件只在 App 停止时可靠，因为 App 运行时以内存为准，下次授权变更会重新写回。
- `recent.json`：最近填入的 5 个变量的保险库路径、变量名和时间，不含密钥值。
- `audit.log`、`audit.log.1`：调用日志，含时间、动作、结果、保险库、变量名、调用进程、工作目录和执行的程序名；不含密钥值、命令参数和 `--reason` 的内容。日志写不进去时，`keyotter sync` 和菜单里的手动推送会被拒绝，写入后的自动推送不受影响；含删除的推送在确认后会再记一行。权限 `0600`，满 1 MB 时轮换，只保留上一份。可以随时删除。
- `.audit.lock`：防止同时写入日志的空文件。
- `.grants.lock`：防止 App 与命令行同时改动 `grants.json` 的空文件。
- `agent.sock`：App 与命令行通信的套接字。

此外，App 的系统偏好（`UserDefaults`，域 `com.fatoncn.keyotter`）里有一项 `KeyOtterLastUpdatePromptAt`，是上次提醒新版本的时间戳。

**卸载前，先确认每把主密钥的恢复码都已离线备份。** 删除 `keys/` 后，没有恢复码就再也解不开任何保险库。如果开启过「登录时自动启动」，先在菜单的「偏好设置」里关闭它。然后退出 KeyOtter，再执行：

```sh
rm -rf /Applications/KeyOtter.app
rm -f ~/.local/bin/keyotter
rm -rf ~/Library/Application\ Support/KeyOtter
defaults delete com.fatoncn.keyotter 2>/dev/null || true
```

保险库文件不受影响，仍可用恢复码和 `sops` 解密。

## 开源协议

[MIT](./LICENSE)
