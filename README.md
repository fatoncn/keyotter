# NanoKey

轻量的原生 macOS 密钥管家：文件加密交给标准的 [sops](https://github.com/getsops/sops) / [age](https://github.com/FiloSottile/age)，NanoKey 只负责保管主密钥、弹窗核实是谁在用、用 Touch ID 放行。

适合让后台 AI agent 或脚本使用密钥：命令拿得到环境变量，NanoKey 自己不会把密钥值打印到终端。

## 工作方式

1. 主密钥（`AGE-SECRET-KEY-1…`）由本机安全隔区封存，解封要通过 Touch ID 或登录密码。不使用登录钥匙串。
2. 进程执行 `nanokey run` 时，菜单栏里的 `NanoKey.app` 弹窗，用三行说清要用哪些密钥、执行什么命令、从哪里来。完整路径、参数和调用进程链在「查看完整路径与进程链」里；要执行的程序不在常规位置时，会给出警示并自动展开。
3. 你选择放行范围，验证一次 Touch ID：

   | 范围 | 之后谁可以免弹窗 |
   | --- | --- |
   | 仅本次 | 没有，用完即清除主密钥 |
   | 当前会话 | 同一个 AI agent、worker 或标签页里的 shell |
   | 当前项目 | 同一个应用里，工作目录在该项目内的所有会话 |
   | 整个应用 | 该终端、编辑器或编排器里的所有会话 |

   后三种有效 2 小时，只覆盖这次批准的那几个变量；同一保险库的其他变量、写入操作都要另行批准。锁屏、休眠或手动收回后立即失效。
4. `sops` 解密后，`nanokey` 把结果放进环境变量，直接执行弹窗里展示的那个程序。

名字里带 `prod` 或 `production` 的保险库按生产环境处理：弹窗标红，总是预选「仅本次」，且不能放行给整个应用。`staging`、`dev` 等也有各自的标记。

## 构建

需要 macOS 14+、带安全隔区的 Mac、Swift 5.10+。

```sh
brew install sops age
swift test
./scripts/build-app.sh          # 产出 dist/NanoKey.app
```

命令行工具在 `NanoKey.app/Contents/Helpers/nanokey`，可以软链接到 `PATH`，不要单独复制：App 与命令行会互相核对签名。重新构建后请同时更新两者并重启 App。

## 首次使用

1. 启动 `NanoKey.app`，菜单栏会出现钥匙图标。
2. 点图标，选「初始化新密钥…」，把只显示一次的恢复码离线抄存。已有恢复码就选「导入恢复码…」。
3. 需要的话，设置默认保险库目录：`nanokey config --vault-dir ~/vaults`。

推荐从菜单栏初始化。`nanokey init` 和 `nanokey import` 也能用；其中 `init` 只在交互终端里显示恢复码，不要让 AI agent 代为执行。

## 使用

```sh
nanokey set -p myapp -e dev API_TOKEN              # 隐藏输入，或从管道读入；文件不存在则新建
nanokey list                                       # 列出所有保险库
nanokey keys -p myapp -e dev                       # 只列键名，不解密、不弹窗
nanokey run -p myapp -e dev -- npm run deploy
nanokey run --file shared/llm.yaml -p myapp -e dev --only K1,K2 --scope session --reason '跑集成测试' -- ./job
nanokey status
nanokey revoke --all
nanokey lock
nanokey config --clear-vault-dir
```

- **`-p` 和 `-e`**：`-p myapp -e dev` 就是默认保险库目录里的 `myapp/dev.yaml`，没有时依次找 `.yml`、`.json`、`.env`。和 `--file` 同时用于 `run` 时，它排在最后，同名变量以它为准。
- **`--file` 怎么找文件**：在默认保险库目录里找，如 `work.yaml`、`shared/llm.yaml`，且不能跳出该目录。以 `/`、`./`、`../`、`~/` 开头，或没有设置默认目录时，按普通路径处理。
- **`--scope` 和 `--reason`**：调用方用来预选范围、说明用途，最终由你在弹窗里决定。不写 `--scope` 时预选「当前会话」。
- **环境变量**：默认继承当前环境，但去掉 `BASH_ENV`、`PYTHONPATH`、`NODE_OPTIONS`、`GIT_SSH`、`DYLD_*` 等常见的代码注入变量。需要它们时，把它们存进保险库。`--pristine` 则完全不继承，连 `PATH` 也没有。
- **Python 虚拟环境**：`-- .venv/bin/python app.py` 可以直接用。命令是符号链接时，弹窗的详情里会写明它指向的文件；等待确认期间链接若被改指别处，`nanokey` 会拒绝执行。
- **较长的值**：终端隐藏输入单行最长 1022 字节，更长的请用管道传入。

保险库是普通的 SOPS 文件，支持 `.yaml` / `.yml` / `.json` / `.env` 的顶层键值。有恢复码就能脱离 NanoKey，直接用 `sops` 解密。

## 安全边界

NanoKey 防的是：密钥明文落盘、进入命令行参数或模型上下文，以及某个进程在你不知情时取用密钥。它防不住：

- **已放行的命令本身。** 放行后，命令可以读取并输出它拿到的变量，同一用户的其他进程也可能看到它的环境变量。放行前请看清命令；选择「仅本次」以外的范围，意味着范围内的进程可以用任意命令读取已批准的变量。
- **较大的范围。** 「当前项目」依据的是调用方的工作目录，而同一应用里的任何进程都可以切换到该目录；「整个应用」则不区分会话。只在信任其中所有会话时使用。
- **命令再去调用的程序。** 弹窗核实的是直接执行的那个程序。脚本内部调用的其他命令仍按继承来的 `PATH` 查找，去掉注入变量的名单也无法穷尽所有工具。对来源不可信的调用方，请要求 `--pristine`。
- **能改写你的程序的恶意软件。** 同一用户权限下，被替换的 `sops`、`age-keygen` 或 `NanoKey.app` 会拿到密钥；被替换的 `keystore.json` 会让新建的保险库加密给别人。
- **内存残留。** 主密钥缓冲会主动清零，但系统框架内部的副本无法保证。
