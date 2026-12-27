# NanoKey

轻量的原生 macOS 密钥管家：文件加密交给标准的 [sops](https://github.com/getsops/sops) / [age](https://github.com/FiloSottile/age)，NanoKey 只负责保管主密钥、弹窗核实是谁在用、用 Touch ID 放行。

适合让后台 AI agent 或脚本使用密钥：命令拿得到环境变量，密钥值不会打印到终端。

## 工作方式

1. 主密钥（`AGE-SECRET-KEY-1…`）由本机安全隔区封存，每次取用都要通过 Touch ID 或登录密码。不使用登录钥匙串。
2. 进程执行 `nanokey run` 时，菜单栏里的 `NanoKey.app` 从内核读取调用方的进程链、命令和工作目录，弹窗展示。
3. 选择「仅允许本次」或「本会话允许 · 2 小时」。会话授权绑定到具体的 worker 或 shell 进程，不会扩散到同一个终端、编辑器或编排器里的其他会话；锁屏、休眠或手动锁定后立即失效。
4. `sops` 在内存中解密，`nanokey` 把结果放进环境变量后直接 `exec` 目标命令。

## 构建

需要 macOS 14+、带安全隔区的 Mac、Swift 5.10+。

```sh
brew install sops age
swift test
./scripts/build-app.sh          # 产出 dist/NanoKey.app
```

命令行工具在 `NanoKey.app/Contents/Helpers/nanokey`，可以软链接到 `PATH`，不要单独复制：App 与命令行会互相核对签名。重新构建后请同时更新两者并重启 App。

## 使用

```sh
nanokey init                                       # 只在交互终端显示一次恢复码，也可从菜单栏初始化
nanokey set --file secrets.yaml API_TOKEN          # 隐藏输入，或从管道读入；文件不存在则新建
nanokey keys --file secrets.yaml                   # 只列键名，不解密、不弹窗
nanokey run --file secrets.yaml -- npm run deploy
nanokey run --file a.env --file b.json --only K1,K2 --pristine -- ./job
nanokey status
nanokey revoke --all
nanokey lock
```

保险库是普通的 SOPS 文件，支持 `.yaml` / `.yml` / `.json` / `.env` 的顶层键值。有恢复码就能脱离 NanoKey，直接用 `sops` 解密。

## 安全边界

NanoKey 防的是：密钥明文落盘、进入命令行参数或模型上下文，以及某个进程在你不知情时取用密钥。它防不住：

- **已放行的命令本身。** 放行后，命令可以读取并输出它拿到的变量，同一用户的其他进程也可能看到它的环境变量。放行前请看清命令；「本会话允许」意味着该会话可以用任意命令读取整个保险库。
- **能改写你的程序的恶意软件。** 同一用户权限下，被替换的 `sops`、`age-keygen` 或 `NanoKey.app` 会拿到密钥；被替换的 `keystore.json` 会让新建的保险库加密给别人。
- **内存残留。** 主密钥缓冲会主动清零，但系统框架内部的副本无法保证。
