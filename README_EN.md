<div align="center">
  <img src="docs/images/keyotter-logo.png" width="96" alt="KeyOtter">

  # NanoKey

  **A small native macOS key keeper: when an AI agent or script needs a secret, you see what it wants and approve with Touch ID**

  Files are encrypted by standard <a href="https://github.com/getsops/sops">sops</a> / <a href="https://github.com/FiloSottile/age">age</a>. NanoKey only guards the master key and verifies who is asking.

  <p>
    <a href="https://github.com/fatoncn/nanokey/releases/latest"><img src="https://img.shields.io/github/v/release/fatoncn/nanokey?label=Release&color=4F5BD5" alt="GitHub Release"></a>
    <img src="https://img.shields.io/badge/macOS-14%2B%20(Universal)-111827" alt="macOS 14+ Universal">
    <img src="https://img.shields.io/badge/Swift-5.10%2B-F05138" alt="Swift 5.10+">
    <img src="https://img.shields.io/badge/SOPS%20%2B%20age-standard%20format-10B981" alt="Standard SOPS + age format">
    <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-3B82F6" alt="MIT License"></a>
  </p>

  <p>
    <a href="./README.md">简体中文</a> | <strong>English</strong> | <a href="./CHANGELOG.md">Changelog (Chinese)</a>
  </p>

  <p>
    <img src="docs/images/approval-dev.png" width="370" alt="Approval window for a development vault: secrets, command, source" valign="top">
    &nbsp;&nbsp;
    <img src="docs/images/approval-prod.png" width="370" alt="Approval window for a production vault: red badge, one-time approval preselected (screenshot of an earlier version)" valign="top">
  </p>
</div>

---

The app and the command line are currently in Chinese only.

## Why NanoKey

1. **No plaintext secrets within an agent's reach.** Anything can read a project's `.env`, and one `cat` puts it into a model's context. NanoKey injects variables only into the command you approved and never prints a secret value itself.
2. **The login keychain does not stop your own processes.** Items stored with `/usr/bin/security` trust that tool by default, so any program running as you can call it and read them silently. NanoKey seals its master key with the Secure Enclave, and every unseal needs Touch ID or your login password.
3. **No backend and no lock-in.** Vaults are ordinary SOPS files that sync through a private Git repository. With the recovery code, plain `sops` decrypts them on any platform.

## Installation & Quick Start

Requires **macOS 14 (Sonoma) or later** on a **Mac with a Secure Enclave**: any Apple silicon Mac, or an Intel Mac with a T2 chip. Without Touch ID, you approve with your login password.

### Option 1: Download the `.pkg` installer (recommended, no dragging)

1. Install the encryption dependencies:

   ```sh
   brew install sops age
   ```

2. Download `NanoKey-v*-macos-universal.pkg` from [GitHub Releases](https://github.com/fatoncn/nanokey/releases/latest).
3. **First launch of an unnotarized package**: releases are not notarized by Apple, so macOS blocks the installer at first.
   - **macOS 15 (Sequoia) and later**: double-click the `.pkg` once (dismiss the warning), then open **System Settings → Privacy & Security**, scroll to the bottom, click **Open Anyway**, and authenticate with your login password.
   - **macOS 14 (Sonoma)**: either use **System Settings → Privacy & Security → Open Anyway**, or Control-click the `.pkg` and choose **Open**.
   - Terminal alternative after confirming the source: `xattr -d com.apple.quarantine NanoKey-v*-macos-universal.pkg && open NanoKey-v*-macos-universal.pkg`.
4. Follow the installer wizard (installing to `/Applications` prompts once for administrator approval). The installer automatically:
   - Installs `NanoKey.app` into `/Applications/NanoKey.app` and sets ownership to the active desktop user so future in-app updates do not require administrator prompts;
   - Creates `~/.local/bin/nanokey -> /Applications/NanoKey.app/Contents/Helpers/nanokey` as the desktop user (leaving any existing regular file or symlink pointing elsewhere untouched);
   - Launches NanoKey in the background without stealing focus.

   Make sure `~/.local/bin` is in your `PATH`. **Never copy the `nanokey` binary**: the app and CLI verify each other's signatures, so always invoke `Helpers/nanokey` through a symlink.

GitHub Releases also publishes `NanoKey-v*-macos-universal.zip`, `.zip.sha256`, and `.zip.sig` (Ed25519 signature) if you prefer manual verification:

```sh
shasum -a 256 -c NanoKey-v*-macos-universal.zip.sha256
```

### Option 2: Build from source

Requires Swift 5.10+:

```sh
brew install sops age
git clone https://github.com/fatoncn/nanokey.git
cd nanokey
swift test
./scripts/build-app.sh
ditto dist/NanoKey.app /Applications/NanoKey.app
mkdir -p ~/.local/bin
ln -sf /Applications/NanoKey.app/Contents/Helpers/nanokey ~/.local/bin/nanokey
open /Applications/NanoKey.app
```

### In-app Ed25519-verified self-update

- **Automatic reminder & manual check**: when a newer stable release is available, NanoKey displays a non-activating panel in the top right corner (at most once every 30 days). You can also click 「检查更新…」 (Check for Updates…) in the menu bar at any time to bypass the 30-day cooldown.
- **Verified replacement**: clicking 「立即更新并重启」 (Update & Restart) downloads the `.zip` and `.zip.sig`, verifies the raw `.zip` bytes with the built-in Ed25519 public key **before** extraction, checks bundle layout, zero symlinks, hardened-runtime code signatures across architectures, and version metadata, and stages `.NanoKey.app.new.<pid>` in the target directory before exiting and relaunching. If writing to `/Applications` is denied (missing write permission or macOS **App Management** TCC), NanoKey keeps the running daemon and in-memory grants intact and prompts you to install via `.pkg` or allow NanoKey under **System Settings → Privacy & Security → App Management**.
- **Restart impact**: restarting clears active in-memory grants (including 7-day grants), while **master keys and vault configurations are unaffected**. Because releases are ad-hoc signed without a Developer ID, quick-fill auto-paste may require re-enabling NanoKey under **System Settings → Privacy & Security → Accessibility**. Updates never interrupt an active approval, quick-fill, or setup window.

### First use

A vault directory is a folder with a master key of its own, and both share one name.

1. Click the key icon in the menu bar and choose 「新建密钥库…」 (new vault directory). Choose or create a folder for it, such as `~/vaults`, and check the name, which is suggested from the folder and can be anything like `personal` or `work`.
2. Click 「创建并生成主密钥」 (create). **Write down the recovery code offline: it is shown once**, and it is the only way to decrypt after changing or resetting your Mac.
3. Store a secret and use it:

   ```sh
   nanokey set -p webapp -e dev --name 'Test API token' --desc 'read-only' API_TOKEN
   nanokey run -p webapp -e dev --reason 'integration tests' -- pnpm test:integration
   ```

If you already have a vault directory and its recovery code, choose 「接入已有密钥库…」 (attach an existing one) instead; see [More devices and other platforms](#7-more-devices-and-other-platforms).

The terminal works as well: `nanokey init -v personal --vault-dir ~/vaults` creates one and `nanokey import -v personal --vault-dir ~/vaults` attaches one. Both need the name and the directory. `init` shows the recovery code in an interactive terminal only; do not let an AI agent run it. The first vault directory becomes the preferred one.

### Quick fill

To put a secret into a web page or any other app without opening a terminal:

1. With the cursor in the input field, press `⌥⌘K` or choose 「快速填密…」 (quick fill) in the menu bar.
2. An empty search field lists the 5 most recently used secrets. Type a name, variable, description or project, such as `webapp token`, to search all vaults.
3. Select with `↑` `↓`, press `↵` to fill, `⌥↵` to copy only, or `Esc` to close. Every fill needs Touch ID, except for `config` variables.

Filling in automatically requires allowing NanoKey under **System Settings → Privacy & Security → Accessibility**, and again after each upgrade, because releases carry no developer signature. Without it, the secret is copied for you to paste with `⌘V`, and cleared after 30 seconds. The panel searches every vault directory and, when there are several, shows which one each entry is from.

Copied secrets are marked so that clipboard managers following [nspasteboard.org](http://nspasteboard.org) do not record them, and they are not synced to other devices.

### Preferences

All of them are in the menu bar menu: the vault directories under 「密钥库」 (vaults), the rest under 「偏好设置」 (preferences). Changes apply to new requests at once and leave existing grants alone. Duration and scope are only preselected, and you can change both in every approval window. Grants for `asset` variables and for writes last 2 hours at most, whatever is selected here.

| Setting | Choices | Command line |
| --- | --- | --- |
| 默认密钥库 (preferred vault directory) | Any bound vault directory | `nanokey config --default-vault <name>` |
| The directory named `default` | Set, clear; command line only | `nanokey config --vault-dir <dir>`, `--clear-vault-dir` |
| 默认预选时长 (preselected duration) | 30 minutes, 2 hours, 8 hours, 24 hours, 7 days (default) | `nanokey config --grant-ttl <30m\|2h\|8h\|24h\|7d>` |
| 默认预选范围 (preselected scope) | Once, session, project (default), whole application | `nanokey config --default-scope <once\|session\|project\|host>` |
| 启用全局快捷键 (global shortcut, ⌥⌘K) | On (default), off | — |
| 登录时自动启动 (start at login) | On, off | — |

When a request does not allow the preselected scope, the window starts at a narrower one. In your home directory, Downloads or a temporary directory, for example, project becomes session. `asset` variables always start at `once` and can never be opened to the whole application.

「密钥库」 can also create or attach further vault directories, show each of them in Finder, and copy public keys, which are not secrets and need no Touch ID. A master key from an earlier version that has no directory yet appears as 「未绑定主密钥 <name>」. Give it one with `nanokey config --vault-dir <dir>` if it is named `default`, or else with `nanokey config --bind-vault <name> --vault-dir <dir>`.

While grants are active, the menu lists the first 2. Click one to revoke it, or hover over it for the full variable names and path. 「收回全部免弹授权（清内存）」 (revoke everything) is under 「授权管理与收回」 (manage and revoke grants). With more than 2 grants, that submenu reads 「更多授权与收回（另 N 条）」 (N more) and also lists the remaining ones.

## Best Practices

### 1. One private Git repository, layered by project and environment

```text
vaults/
├── .gitignore            # .env*  *.agekey  keys.txt  *.dec.*  *.tmp
├── shared/llm.yaml       # used by several projects
└── webapp/
    ├── dev.yaml          # nanokey run -p webapp -e dev
    ├── staging.yaml
    └── prod.yaml
```

Layer shared and project secrets; for duplicate names the `-p/-e` vault wins:

```sh
nanokey run --file shared/llm.yaml -p webapp -e dev -- pnpm dev
```

**Writes are synced on their own.** When the vault directory is itself the top level of a Git repository, every successful `set`, `risk` or `meta` is committed and pushed in the background, to the upstream of the current branch or else to the same branch of `origin`.

- Only the vault file and `.nanokey.json` that were written are committed. Each is committed as a whole, including changes of your own in it that were not committed yet. Staged, modified and untracked files at **other paths** stay as they are.
- A push also takes along earlier commits of the current branch that were not pushed yet. It is tied to the branch that was checked out when you wrote: switching branches afterwards never publishes another one. After a failed commit, 「重试同步 <name>」 (retry) commits to the branch that is checked out then and pushes it; if the commit fails again, that branch is not pushed.
- When the current branch tracks another local branch, or no branch is checked out, writes are committed but not pushed.
- Files excluded by `.gitignore` are never forced in. They are left out, and the rest of the write is committed as usual.
- Switching a variable between `config` and an encrypted level changes both of these files. When `.gitignore` excludes only one of them, `risk` and `set --risk` refuse to switch and change nothing, because the remote would lose the variable. Adjust `.gitignore` first.
- Commit messages look like `nanokey: set webapp/dev.yaml (API_TOKEN)` and never hold a value or the text of `--reason`.
- These commits run no commit hooks and are not signed, so a remote that requires signatures rejects them and leaves the rest to you.
- Offline, or when a push fails or takes more than 20 seconds, the write and its commit stay. The next write pushes earlier commits of the same branch as well.
- 「云同步：…」 (cloud sync) in the menu sums up how things stand, such as 「已全部同步」 (everything is synced) or 「work 同步失败」 (work failed). Open it for the state of each vault directory, with 「重试同步 <name>」 after a failure and 「立即推送 <name>」 (push now) for commits that wait. `nanokey status` lists them as well.
- 「已与远端同步」 (synced) means that every commit of the current local branch was pushed. It does not look for new commits at the remote.
- Known limitation: when the commit itself fails while the app is not running, the CLI says so once on stderr. Starting or restarting the app does not make up for it, and 「云同步」 does not show it: run `git add` and `git commit` in the vault directory yourself.
- New commits at the remote are never merged for you: run `git pull` yourself.
- Without a remote nothing is pushed. A vault directory somewhere below the top level of another repository is left alone.

Keep the repository private: SOPS encrypts values only, so **file names and variable names stay readable**, and so do the values of `config` variables.

### 2. Keep personal and work secrets apart: two keys, two repositories

Put work secrets into a private repository at work, encrypted to a master key of its own. Each key has its own recovery code, so handing over or losing one does not affect the other.

```sh
# Create a vault directory named "work" in ~/work-secrets, with a master key of the same name
nanokey init -v work --vault-dir ~/work-secrets
# Or attach an existing one with its recovery code
nanokey import -v work --vault-dir ~/work-secrets

nanokey set -v work -p api -e dev --name 'API token' API_TOKEN
nanokey run -v work -p api -e dev -- pnpm dev
nanokey list --all                 # personal:webapp/dev.yaml, work:api/dev.yaml …
nanokey recipient --key work       # the public key
```

- 「新建密钥库…」 and 「接入已有密钥库…」 under 「密钥库」 in the menu do the same. Your existing vault directories stay as they are.
- **Writes must say where they go.** With more than one vault directory or master key, `set` needs `-v <directory>`, even for the preferred one, or a `--file` path starting with `/`, `~/`, `./` or `../`. Otherwise it fails, lists the directories to choose from and writes nothing.
- Reading and running can leave out `-v`: inside `~/work-secrets` they use `work`, elsewhere the preferred directory. That can be any of them: choose it under 「密钥库 → 默认密钥库」 in the menu or with `nanokey config --default-vault work`.
- Each directory uses only its own key: new files in `~/work-secrets` are always encrypted to `work`, and files that belong to another key are refused.
- One `run` uses one master key, and a grant for one side never opens the other.
- When the master key is already on this Mac and only lacks its directory, bind it with `nanokey config --bind-vault work --vault-dir ~/work-secrets`. Vault directories cannot contain each other, and cannot be your home, Downloads or Desktop folder.

### 3. Rules for AI agents

Paste this into your project's `AGENTS.md` or `CLAUDE.md` and replace `webapp`:

```markdown
## Secrets

NanoKey manages this project's secrets in the vaults `-p webapp -e <dev|staging|prod>`. Full rules: `nanokey --help`.

- Look first: `nanokey status`, `nanokey list` and `nanokey keys -p webapp -e dev` neither decrypt nor prompt.
- Request only the variables you need, and say why:
  `nanokey run -p webapp -e dev --only API_TOKEN,DB_URL --reason 'integration tests' -- pnpm test`
- Normally leave out `--scope`, so that the user's preference applies. Pass `--scope once` for a single use, and another scope only when it has to be narrower. `asset` variables, which `nanokey keys` marks `[asset]`, always start at `once`.
- Never lower a level just to avoid prompts. If it is really needed, ask the user first. `--risk config` stores plain text: use it only for non-secrets such as endpoints, regions and switches, and not when in doubt.
- Never reveal secrets: no `env`, `printenv` or `echo`, and nothing written to files, logs or replies.
- The user has up to 120 seconds to answer. Allow at least 130 seconds plus the command's own run time.
- Exit code 1 with stderr starting with `nanokey: ` means denied, timed out or failed: stop, tell the user why, do not retry.
- Write secrets through a pipe, never as arguments: `printf '%s' "$VALUE" | nanokey set -p webapp -e dev --name 'Test API token' --desc 'read-only' API_TOKEN`. A new secret needs a `--name` that a person understands. With more than one vault directory or master key, add `-v <directory>`; if unsure which one, ask the user first.
```

### 4. Marking what must not leak

Mark secrets that cost money or data when they leak, such as payment keys and production databases, as **`asset`**. Logging, monitoring and development secrets are **`standard`**. Endpoints, regions, feature switches and other values that are not secret can be **`config`**.

| | `config` | `standard` | `asset` |
| --- | --- | --- | --- |
| By default | Never, only variable by variable | Every other file | Any directory or file name inside the vault directory contains `prod` or `production` |
| Stored | In **plain text**, in `.nanokey.json` | Encrypted by SOPS | Encrypted by SOPS |
| Reading | No prompt, only logged | Approved, for 7 days at most | Approved, for 2 hours at most |
| Screen lock, sleep, switching users | Not affected | Grants stay valid | Grants are revoked at once |
| Can be opened to `host` | Needs no grant | Yes | No |
| Preselected | No prompt | Your preferences | `once` |

> [!WARNING]
> **`config` is not encrypted.** Its values are written to `.nanokey.json` in plain text and synced through Git, so the vault repository must stay **private**. Real credentials (passwords, tokens, private keys, connection strings with a password) must be `standard` or `asset`.
> If a real secret ends up in `config`, raising its level **does not erase the old plain text from Git history**: rotate the secret at once and clean up the history.

For encrypted variables, write grants last 2 hours at most and end when the screen locks, whatever the level. One `asset` variable makes the whole request `asset`, so pick variables with `--only`.

```sh
nanokey risk -p webapp -e dev                          # every variable's level and where it comes from
nanokey risk --file shared/billing.yaml asset          # the whole file
nanokey risk -p webapp -e dev STRIPE_API_KEY asset     # one variable, which beats the file's setting
nanokey risk -p webapp -e dev STRIPE_API_KEY default   # remove that setting
nanokey set -p webapp -e dev --risk asset --name 'Payment key' STRIPE_API_KEY
printf '%s' 'https://api.example.com' | nanokey set -p webapp -e dev --risk config --name 'API address' API_BASE_URL
```

- Going from `asset` to `standard`, or from encrypted to `config`, needs a one-time approval with Touch ID. Going from `standard` to `asset` does not. Going from `config` to an encrypted level writes to the vault and needs a write approval.
- `config` and encrypted variables can share a vault. `run` injects both and asks only for the encrypted ones. If a name exists in both places, NanoKey stops.
- Settings live in `.nanokey.json` in the vault directory. Commit it with the vaults: it holds paths, variable names, levels, names, descriptions and the plain values of `config` variables. If it is damaged, NanoKey stops instead of falling back to `standard`.
- Set the level, name and description again after renaming or moving a vault file.
- Files outside every bound vault directory cannot have settings. Their level follows from the last directory name and the file name.

### 5. Giving every secret a readable name

The approval window and quick fill show a name and a description before the variable, so that nobody has to guess which `API_TOKEN` it is.

```sh
nanokey set -p webapp -e dev --name 'Test API token' --desc 'read-only' API_TOKEN
nanokey meta -p webapp -e dev API_TOKEN                        # show both and where they come from
nanokey meta -p webapp -e dev API_TOKEN --name 'New name'      # change; --desc or --clear-desc for the description
nanokey keys -p webapp -e dev --desc                           # variable, name and description, separated by tabs
```

- **A name is required** when `set` creates a variable or changes an older one without a name; without `--name` it fails. A variable that has a name keeps it when its value changes. The description is optional. Reading never depends on a name: older variables without one are marked 「未填名称」 (no name).
- Names have up to 60 characters and descriptions up to 200, on one line. Both are **plain text** synced through Git, so never put a secret into them.
- They are stored under `meta` in `.nanokey.json`. `nanokey meta` never prompts, leaves the vault file alone and keeps existing grants:

  ```json
  { "version": 1, "meta": { "webapp/dev.yaml": { "API_TOKEN": { "name": "Test API token", "description": "read-only" } } } }
  ```

- Whichever of the two is missing is taken from the plain comments right above the variable in a YAML or `.env` file, with no blank line in between:

  ```yaml
  # Name: Test API token
  # Purpose: read-only
  API_TOKEN: ENC[…]
  ```

  The labels are `Name`, `名称` or `名字`, and `Purpose`, `Description`, `用途`, `描述` or `说明`. By default SOPS encrypts comments, and those cannot be read; rules such as `--encrypted-regex` keep them plain. For files that NanoKey creates, use `--name` and `--desc`.
- A file outside every bound vault directory has no place for a name: `set` still asks for `--name` and shows it in the approval window, but does not save it.
- Upgrade every device to v0.7.0 first: earlier versions stop reading and writing a vault directory whose settings contain `meta`.

### 6. Choosing a scope

| Scope | Good for | Lasts | Who can use the approved variables |
| --- | --- | --- | --- |
| `once` | Deployments, migrations, every `asset` variable | This command | Only this command |
| `session` | One agent session running tests repeatedly | Chosen in the window | Any command in that session |
| `project` | Several agents or tabs on one project | Chosen in the window | Any process of the same application working inside the project |
| `host` | Rarely needed; you trust every session in the application | Chosen in the window | Every session in that terminal, editor or orchestrator |

- Grants cover only the approved variables. Other variables and writes need their own approval.
- Choose 30 minutes, 2 hours, 8 hours, 24 hours or 7 days in the window. Approving a variable again never shortens an existing grant.
- **`asset`** variables always start at `once` and can never be opened to `host`. You can still select `session` or `project` by hand; staying with `once` is recommended.
- Locking the screen, sleeping or switching users wipes every master key from memory and revokes `asset` and write grants. Approved `standard` reads stay valid.
- Any change to a vault file, including `git pull` and `nanokey set`, ends its read grants, and the next use asks again.
- To revoke **everything** at once, open the menu and press `⌘L` (「授权管理与收回 → 收回全部免弹授权（清内存）」), or run `nanokey lock`.
- Without Touch ID, or when it fails, macOS asks for your login password instead.

### 7. More devices and other platforms

**A second Mac**: install NanoKey, clone the private repository and close it to other users. Then choose 「接入已有密钥库…」, select the folder and enter its recovery code, once for each vault directory.

```sh
git clone <private repository> ~/vaults
chmod 700 ~/vaults       # NanoKey refuses a directory that is open to others
```

Before importing anything, NanoKey checks the structure of the SOPS metadata and the public-key recipients of the encrypted files in the directory. It refuses a recovery code that does not match every one of them, incomplete metadata, and anything it cannot read. Nothing is decrypted at this point, so whether the ciphertext itself is intact shows only when it is used. In turn, 「新建密钥库…」 refuses a directory that already holds encrypted files, because a new key could not open them. The check covers the first 500 `.yaml`, `.yml`, `.json` and `.env` files down to 8 levels, without hidden ones.

**Linux servers and GitHub Actions**: NanoKey is not needed. Set `SOPS_AGE_KEY` and use plain `sops` on the same files:

```sh
sops exec-env webapp/staging.yaml './scripts/deploy.sh'
```

A recovery code opens every vault encrypted to its key, so avoid putting it into CI. Generate a separate key with `age-keygen` and add it only to the files CI needs:

```sh
# Run once on your own Mac (zsh) and paste the recovery code when asked
read -rs 'SOPS_AGE_KEY?Recovery code: ' && export SOPS_AGE_KEY
sops rotate -i --add-age 'age1…CI public key' webapp/staging.yaml
unset SOPS_AGE_KEY
```

## Command Reference

```sh
nanokey status                                  # state, master keys, vault directories and their sync state, active grants
nanokey list                                    # or -v <directory>, or --all
nanokey recipient                               # public key; or --key <key>, or -v <directory>
nanokey keys -p webapp -e dev                   # variable names, without decrypting; marks [asset] and [config]; --desc adds names
nanokey meta -p webapp -e dev API_TOKEN         # show name and description; add --name, --desc or --clear-desc to change them
nanokey risk -p webapp -e dev                   # show levels; add [variable] and config, standard, asset or default to change them
nanokey set -p webapp -e dev --name 'Test API token' API_TOKEN   # hidden prompt, or read from a pipe
nanokey run -p webapp -e dev -- <command>       # inject and run
nanokey revoke --all                            # or --id <grant>
nanokey log                                     # calls logged on this Mac; or --limit <n>, --json
nanokey lock                                    # revoke everything and wipe the key
nanokey config --vault-dir ~/vaults             # the directory named default; or --clear-vault-dir
nanokey config --default-vault work             # the one to read from and run with when there is no -v
nanokey config --grant-ttl 30m --default-scope once
nanokey init -v work --vault-dir ~/work-secrets               # or import
nanokey config --bind-vault work --vault-dir ~/work-secrets    # or --unbind-vault work
```

- **`-v <directory>`** selects a bound vault directory by name for `list`, `keys`, `set`, `meta`, `risk` and `run`. Without it, the one around the working directory is used, or else the preferred one. With more than one vault directory or master key, `set` and changes with `meta` or `risk` do not fall back and need `-v` or an explicit `--file` path.
- **`run` options**: `--file <vault>` (repeatable), `--only K1,K2`, `--scope <scope>`, `--reason <text>` (up to 120 characters), `--pristine` (inherit nothing, not even `PATH`).
- **Exit codes**: `0` success; `1` denied or failed; `2` bad arguments; `126` cannot execute, or the command's symlink changed while waiting; `127` command not found. Once the command starts, its own exit code is passed through.
- **Environment**: inherited, minus common code-injection variables such as `BASH_ENV`, `PYTHONPATH`, `NODE_OPTIONS`, `GIT_SSH` and `DYLD_*`.
- **Python virtual environments**: `-- .venv/bin/python app.py` works as is.

## Releasing

1. Update `VERSION` and `CHANGELOG.md`, and merge to `main`.
2. Run the Release workflow by hand on `main`. It tests, builds the universal `.zip`, `.sha256`, and `.pkg`, checks signatures and `.pkg` payload cleanliness, and tests `scripts/sign-release.swift` without publishing.
3. When it passes, push the matching tag, e.g. `git tag v0.8.0 && git push origin v0.8.0`. The workflow signs the `.zip` using `RELEASE_SIGNING_PRIVATE_KEY` (read via stdin only) and publishes `.zip`, `.zip.sha256`, `.zip.sig`, and `.pkg`.

`./scripts/build-app.sh --universal` builds the same universal `.zip`, `.sha256`, and `.pkg` locally and needs the full Xcode.

## Security Boundaries

NanoKey keeps plaintext secrets off the disk and out of command-line arguments and model contexts, and stops processes from using secrets without your knowledge. It does not protect against:

- **The approved command itself.** It can read and print what it receives, and other processes of the same user may see its environment. Any scope wider than `once` lets processes in that scope read the approved variables with any command.
- **Wide scopes.** `project` relies on the caller's working directory, which any process in the same application can change to; `host` does not tell sessions apart.
- **Programs the command calls.** Only the directly executed program is verified. Whatever it calls is still found through the inherited `PATH`, and no list of injection variables is complete. Require `--pristine` for callers you do not trust.
- **Malware that can modify your programs.** Running as you, it could replace `sops`, `age-keygen` or `NanoKey.app` and obtain secrets, or replace `keystore.json`, `keys/` or `config.json` so that new vaults are encrypted to someone else.
- **Direct changes to levels.** `.nanokey.json` is plain text. Any program of the same user, or a `git pull`, can turn `asset` into `standard` without a prompt; only lowering through `nanokey` asks. Look at this file before merging someone else's changes.
- **Changed names and descriptions.** `meta` in `.nanokey.json` and the comments in a vault are unsigned repository content, and SOPS does not authenticate comments. Any program of the same user, or a `git pull`, can make them misleading. The approval window therefore always shows the variable and the file as well; check those too.
- **Reading `config` variables.** They are plain text. Any program of the same user can read and change `.nanokey.json` directly, without a prompt and without a trace in the log.
- **Changes to the call log.** It helps you look back and is not tamper-proof: programs of the same user can change or delete it, and decrypting with `sops` directly is not logged.
- **The clipboard.** A quick fill passes through it briefly: 2 seconds when filled in automatically, 30 seconds when copied. Until then, other programs of the same user can read it, and clipboard managers that ignore the markers may record it.
- **`standard` values in memory.** While a grant for reading `standard` variables is valid, up to 7 days, the approved values stay in the memory of `NanoKey.app`, also while the screen is locked. They are never written to a file and are wiped when the grant ends or its session exits. Master keys and `asset` grants are still cleared on every lock. macOS may move memory to its encrypted swap file or a hibernation image.
- **Memory remnants.** Buffers for master keys and values are wiped, but copies made while decrypting or inside system frameworks cannot be guaranteed.

## Privacy & Uninstalling

No telemetry, analytics or crash reporting. Network access is limited to software updates and to pushing vault directories to the Git remotes you configured:

- **Periodic and manual update checks**: about 10 seconds after launch and every 24 hours from then on, the app anonymously queries the latest release of this repository from GitHub over ephemeral HTTPS (no cookies, no cache, no credentials), sending only its own version number. Automatic checks make no request within 30 days of the last reminder and stay silent on failure; choosing 「检查更新…」 checks immediately.
- **User-initiated downloads**: only when you click 「立即更新并重启」 does the app download `.zip` and `.zip.sig` over HTTPS from the official GitHub host allowlist (`github.com`, `api.github.com`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com`) and verify the Ed25519 signature before extraction.
- **Pushing vault directories**: when a vault directory is itself a Git repository with a remote, a write runs `/usr/bin/git` to push it, from the CLI if the app is not running. Your own Git and SSH configuration takes care of signing in, and a credential helper in it may read the login keychain; NanoKey itself never invokes `/usr/bin/security` or touches it. Apart from that, the `nanokey` CLI never goes online.
- **System proxy**: all of this uses the proxy from System Settings, except for Git over SSH, which follows your SSH configuration.

Local data lives in `~/Library/Application Support/NanoKey/`, including `recent.json` with the vaults, names and times of the last 5 quick fills, but never their values.

`audit.log` in the same folder lists every read, write, level change, quick fill, lock and revocation with its time, result, vault, variable names, calling processes, working directory and the name of the program that ran. It never contains secret values, command arguments or the text of `--reason`. Only your user can read it (`0600`). It is rotated at 1 MB, keeping one older file, `audit.log.1`, and you can delete both at any time. View it with `nanokey log` or 「查看调用日志…」 (call log) in the menu.

The time of the last update reminder is kept as `NanoKeyLastUpdatePromptAt` in the app's `UserDefaults` (domain `com.fatoncn.nanokey`).

**Confirm that the recovery code of every master key is backed up offline before uninstalling.** Without them, deleting `keystore.json` and `keys/` makes every vault unreadable for good. If you turned on 「登录时自动启动」 (start at login), turn it off under 「偏好设置」 in the menu first. Quit NanoKey, then run:

```sh
rm -rf /Applications/NanoKey.app
rm -f ~/.local/bin/nanokey
rm -rf ~/Library/Application\ Support/NanoKey
defaults delete com.fatoncn.nanokey 2>/dev/null || true
```

## License

[MIT](./LICENSE)
