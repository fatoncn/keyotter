<div align="center">
  <img src="docs/images/keyotter-logo.png" width="96" alt="KeyOtter">

  # KeyOtter

  **A small native macOS key keeper: when an AI agent or script needs a secret, you see what it wants and approve with Touch ID**

  Files are encrypted by standard <a href="https://github.com/getsops/sops">sops</a> / <a href="https://github.com/FiloSottile/age">age</a>. KeyOtter only guards the master key and verifies who is asking.

  <p>
    <a href="https://github.com/fatoncn/keyotter/releases/latest"><img src="https://img.shields.io/github/v/release/fatoncn/keyotter?label=Release&color=4F5BD5" alt="GitHub Release"></a>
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
    <img src="docs/images/approval-prod.png" width="370" alt="Approval window for a production vault: red asset badge, one-time approval preselected, whole application not available" valign="top">
  </p>
</div>

---

The app and the command line are currently in Chinese only.

## Why KeyOtter

1. **No plaintext secrets within an agent's reach.** Anything can read a project's `.env`, and one `cat` puts it into a model's context. KeyOtter injects variables only into the command you approved and never prints a secret value itself.
2. **The login keychain does not stop your own processes.** Items stored with `/usr/bin/security` trust that tool by default, so any program running as you can call it and read them silently. KeyOtter seals its master key with the Secure Enclave, and every unseal needs Touch ID or your login password.
3. **No backend and no lock-in.** Vaults are ordinary SOPS files that sync through a private Git repository. With the recovery code, plain `sops` decrypts them on any platform.

## Installation & Quick Start

Requires **macOS 14 (Sonoma) or later** on a **Mac with a Secure Enclave**: any Apple silicon Mac, or an Intel Mac with a T2 chip. Without Touch ID, you approve with your login password.

### Option 1: Download the `.pkg` installer (recommended, no dragging)

1. Install the encryption dependencies:

   ```sh
   brew install sops age
   ```

2. Download `KeyOtter-v*-macos-universal.pkg` from [GitHub Releases](https://github.com/fatoncn/keyotter/releases/latest).
3. **First launch of an unnotarized package**: releases are not notarized by Apple, so macOS blocks the installer at first.
   - **macOS 15 (Sequoia) and later**: double-click the `.pkg` once (dismiss the warning), then open **System Settings → Privacy & Security**, scroll to the bottom, click **Open Anyway**, and authenticate with your login password.
   - **macOS 14 (Sonoma)**: either use **System Settings → Privacy & Security → Open Anyway**, or Control-click the `.pkg` and choose **Open**.
   - Terminal alternative after confirming the source: `xattr -d com.apple.quarantine KeyOtter-v*-macos-universal.pkg && open KeyOtter-v*-macos-universal.pkg`.
4. Follow the installer wizard (installing to `/Applications` prompts once for administrator approval). The installer automatically:
   - Installs `KeyOtter.app` into `/Applications/KeyOtter.app` and sets ownership to the active desktop user so future in-app updates do not require administrator prompts;
   - Creates `~/.local/bin/keyotter -> /Applications/KeyOtter.app/Contents/Helpers/keyotter` as the desktop user (leaving any existing regular file or symlink pointing elsewhere untouched);
   - Launches KeyOtter in the background without stealing focus.

   Make sure `~/.local/bin` is in your `PATH`. **Never copy the `keyotter` binary**: the app and CLI verify each other's signatures, so always invoke `Helpers/keyotter` through a symlink.

GitHub Releases also publishes `KeyOtter-v*-macos-universal.zip`, `.zip.sha256`, and `.zip.sig` (Ed25519 signature) if you prefer manual verification:

```sh
shasum -a 256 -c KeyOtter-v*-macos-universal.zip.sha256
```

### Option 2: Build from source

Requires Swift 5.10+:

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

### In-app Ed25519-verified self-update

- **Automatic reminder & manual check**: when a newer stable release is available, KeyOtter displays a non-activating panel in the top right corner (at most once every 30 days). You can also click 「检查更新…」 (Check for Updates…) in the menu bar at any time to bypass the 30-day cooldown.
- **Verified replacement**: clicking 「立即更新并重启」 (Update & Restart) downloads the `.zip` and `.zip.sig`, verifies the raw `.zip` bytes with the built-in Ed25519 public key **before** extraction, checks bundle layout, zero symlinks, hardened-runtime code signatures across architectures, and version metadata, and stages `.KeyOtter.app.new.<pid>` in the target directory before exiting and relaunching. If writing to `/Applications` is denied (missing write permission or macOS **App Management** TCC), KeyOtter keeps the running daemon and in-memory grants intact and prompts you to install via `.pkg` or allow KeyOtter under **System Settings → Privacy & Security → App Management**.
- **Restart impact**: restarting clears memory. `project` and `host` grants for reading `standard` variables are kept and come back with Touch ID instead of an approval window: by default when KeyOtter starts, once per master key, or at the first read if you cancel or do not answer. All other grants need a new approval. Meanwhile, **master keys and vault configurations are unaffected** (coming from v1.0.0, read the note below first). Because releases are ad-hoc signed without a Developer ID, quick-fill auto-paste may require re-enabling KeyOtter under **System Settings → Privacy & Security → Accessibility**. Updates never interrupt an active approval, quick-fill, or setup window.

> **v0.8.0 to v1.2.0 cannot update in the app**: 「立即更新并重启」 fails with 「设置临时目录权限失败」. Download the `.pkg` from the [releases page](https://github.com/fatoncn/keyotter/releases/latest) and install v1.2.1 or later by hand once. In-app updates work again after that. Coming from v1.0.0 or earlier, read the two notes below first.

> **Before upgrading from v1.0.0 to v1.1.0 or later**, look into `~/Library/Application Support/KeyOtter`. If it has a `keystore.json`, or a `defaultVaultDir` in `config.json`, quit KeyOtter and move them as described in the [changelog for 1.1.0](./CHANGELOG.md#110---2026-12-29) first. Otherwise the new version cannot find that master key or vault directory. The in-app update does not remind you. With neither of them, or once they are moved, update right away.
>
> From v0.10.0 or earlier, first install v1.0.0 by hand and start it once, so that it takes over the old data directory, and rename the settings file in every vault directory. See the [changelog for 1.0.0](./CHANGELOG.md#100---2026-12-29). Then continue as above.

### First use

A vault directory is a folder with a master key of its own. Both get the same name when you create or attach one.

1. Click the otter icon in the menu bar and choose 「新建密钥库…」 (new vault directory). Choose or create a folder for it, such as `~/vaults`, and check the name, which is suggested from the folder and can be anything like `personal` or `work`.
2. Click 「创建并生成主密钥」 (create). **Write down the recovery code offline: it is shown once**, and it is the only way to decrypt after changing or resetting your Mac.
3. Store a secret and use it:

   ```sh
   keyotter set -p webapp -e dev --name 'Test API token' --desc 'read-only' API_TOKEN
   keyotter run -p webapp -e dev --reason 'integration tests' -- pnpm test:integration
   ```

If you already have a vault directory and its recovery code, choose 「接入已有密钥库…」 (attach an existing one) instead; see [More devices and other platforms](#7-more-devices-and-other-platforms).

The terminal works as well: `keyotter init -v personal --vault-dir ~/vaults` creates one and `keyotter import -v personal --vault-dir ~/vaults` attaches one. Both need the name and the directory. `init` shows the recovery code in an interactive terminal only; do not let an AI agent run it. The first vault directory becomes the preferred one.

### Quick fill

To put a secret into a web page or any other app without opening a terminal:

1. With the cursor in the input field, press `⌥⌘K` or choose 「快速填密…」 (quick fill) in the menu bar.
2. An empty search field lists the 5 most recently used secrets. Type a name, variable, description or project, such as `webapp token`, to search all vaults.
3. Select with `↑` `↓`, press `↵` to fill, `⌥↵` to copy only, or `Esc` to close. Every fill needs Touch ID, except for `config` variables.

Filling in automatically requires allowing KeyOtter under **System Settings → Privacy & Security → Accessibility**, and again after each upgrade, because releases carry no developer signature. Without it, the secret is copied for you to paste with `⌘V`, and cleared after 30 seconds. The panel searches every vault directory and, when there are several, shows which one each entry is from.

Copied secrets are marked so that clipboard managers following [nspasteboard.org](http://nspasteboard.org) do not record them, and they are not synced to other devices.

### Preferences

All of them are in the menu bar menu: the vault directories under 「密钥库」 (vaults), the rest under 「偏好设置」 (preferences). Changes apply to new requests at once and leave existing grants alone, except for a lower maximum duration. Duration and scope are only preselected, and you can change both in every approval window. Grants for `asset` variables and for writes last 30 minutes at most, whatever is selected here.

| Setting | Choices | Command line |
| --- | --- | --- |
| 默认密钥库 (preferred vault directory) | Any bound vault directory | `keyotter config --default-vault <name>` |
| 默认预选时长 (preselected duration) | 30 minutes, 24 hours, 7 days (default), long-term (follows maximum duration) | `keyotter config --grant-ttl <30m\|24h\|7d\|max>` |
| 最长授权上限 (maximum duration) | 90 days (default), 365 days, always | `keyotter config --max-grant-ttl <90d\|365d\|always>` |
| 默认预选范围 (preselected scope) | Once, session, project (default), whole application | `keyotter config --default-scope <once\|session\|project\|host>` |
| 启用全局快捷键 (global shortcut, ⌥⌘K) | On (default), off | — |
| 启动时自动恢复已保存授权 (restore saved grants at launch) | On (default), off | `keyotter config --restore-on-launch <on\|off>` |
| 登录时自动启动 (start at login) | On, off | — |

The maximum duration is only about reading `standard` variables. The fourth duration slot in the approval window and the long-term (`max`) preference follow it (90 days, 365 days, or always). Lowering it tightens existing grants at once, counted from when they were approved, and revokes those that are already over. Raising it again does not bring them back.

When a request does not allow the preselected scope, the window starts at a narrower one. In your home directory, Downloads or a temporary directory, for example, project becomes session. `asset` variables always start at `once` and can never be opened to the whole application.

**Writes start at `once`** whatever scope is preferred here, because one approval is usually enough for them. For several writes in a row, choose a wider scope in the window, or let the caller pass `--scope`.

「密钥库」 can also create or attach further vault directories, show each of them in Finder, and copy public keys, which are not secrets and need no Touch ID. A master key without a directory, for example after unbinding it, appears as 「未绑定主密钥 <name>」. Give it one with `keyotter config --bind-vault <name> --vault-dir <dir>`.

While grants are active, the otter in the menu bar holds a key; otherwise its mouth is closed. All grants are in the menu under 「授权管理与收回（N 条）」 (manage and revoke N grants). Each row shows the file, the variables, who is covered and the time left, with active grants before those that wait to be restored. Hover over a grant for its full path, time left, policy and every approved variable, shown as `name（VARIABLE）`. The names come from `.keyotter.json`, or else from the plain comments in the vault, without decrypting anything; a variable with neither is shown by itself. Only 「收回此条授权」 (revoke this grant) in there revokes it; clicking the row does not. 「收回全部免弹授权（含已保存）」 (revoke everything, saved grants included) is at the end of the list.

## Best Practices

### 1. One private Git repository, layered by project and environment

```text
vaults/
├── .gitignore            # .env*  *.agekey  keys.txt  *.dec.*  *.tmp
├── shared/llm.yaml       # used by several projects
└── webapp/
    ├── dev.yaml          # -p webapp -e dev
    ├── staging.yaml
    └── prod.yaml
```

Layer shared and project secrets; for duplicate names the `-p/-e` vault wins:

```sh
keyotter run --file shared/llm.yaml -p webapp -e dev --reason 'local development' -- pnpm dev
```

**Writes are synced on their own.** When the vault directory is itself the top level of a Git repository, every successful `set`, `risk`, `meta` or `rm` is committed and pushed in the background, to the upstream of the current branch or else to the same branch of `origin`.

- Only the vault file and `.keyotter.json` that were written are committed. Each is committed as a whole, including changes of your own in it that were not committed yet. Staged, modified and untracked files at **other paths** stay as they are.
- A push also takes along earlier commits of the current branch that were not pushed yet. It is tied to the branch that was checked out when you wrote: switching branches afterwards never publishes another one. After a failed commit, 「重试同步 <name>」 (retry) commits to the branch that is checked out then and pushes it; if the commit fails again, that branch is not pushed.
- When the current branch tracks another local branch, or no branch is checked out, writes are committed but not pushed.
- Files excluded by `.gitignore` are never forced in. They are left out, and the rest of the write is committed as usual.
- Switching a variable between `config` and an encrypted level changes both of these files. When `.gitignore` excludes only one of them, `risk` and `set --risk` refuse to switch and change nothing, because the remote would lose the variable. Adjust `.gitignore` first.
- Commit messages look like `keyotter: set webapp/dev.yaml (API_TOKEN)` and never hold a value or the text of `--reason`.
- These commits run no commit hooks and are not signed, so a remote that requires signatures rejects them and leaves the rest to you.
- Offline, or when a push fails or takes more than 20 seconds, the write and its commit stay. The next write pushes earlier commits of the same branch as well.
- 「云同步：…」 (cloud sync) in the menu sums up how things stand, such as 「已全部同步」 (everything is synced) or 「work 同步失败」 (work failed). Open it for the state of each vault directory, with 「重试同步 <name>」 after a failure and 「立即推送 <name>」 (push now) for commits that wait. `keyotter status` lists them as well.
- **For many writes in a row**, add `--no-push` or set `KEYOTTER_NO_PUSH=1` (`true` and `yes` work too) to commit without pushing, then run `keyotter sync` once. The next write without it pushes the earlier commits as well.
- **Automatic pushes pause when something would be deleted**, so that a mistake does not reach the remote and your other devices. Writes and commits go on as usual. Any of these is enough:
  - A tracked file is gone from the vault directory, and that is not committed yet.
  - The commits to push delete a file. Renaming one counts.
  - The commits to push remove two or more variables in total. A single one is pushed as usual while its file remains.

  The state is then 「待确认推送」 (waiting for confirmation). Once you have checked it, run `keyotter sync --allow-delete` and confirm with Touch ID, or choose 「立即推送 <name>…」 in the menu. With deletions that are not committed, `keyotter sync` refuses: commit them, or bring the files back with `git restore`. A `git push` of your own is not affected.
- 「已与远端同步」 (synced) means that every commit of the current local branch was pushed. It does not look for new commits at the remote.
- Known limitation: when the commit itself fails while the app is not running, the CLI says so once on stderr. Starting or restarting the app does not make up for it, and 「云同步」 does not show it: run `git add` and `git commit` in the vault directory yourself.
- New commits at the remote are never merged for you: run `git pull` yourself.
- Without a remote nothing is pushed. A vault directory somewhere below the top level of another repository is left alone.

Keep the repository private: SOPS encrypts values only, so **file names and variable names stay readable**, and so do the values of `config` variables.

### 2. Keep personal and work secrets apart: two keys, two repositories

Put work secrets into a private repository at work, encrypted to a master key of its own. Each key has its own recovery code, so handing over or losing one does not affect the other.

```sh
# Create a vault directory named "work" in ~/work-secrets, with a master key of the same name
keyotter init -v work --vault-dir ~/work-secrets
# Or attach an existing one with its recovery code
keyotter import -v work --vault-dir ~/work-secrets

keyotter set -v work -p api -e dev --name 'API token' API_TOKEN
keyotter run -v work -p api -e dev --reason 'local development' -- pnpm dev
keyotter list --all                 # personal:webapp/dev.yaml, work:api/dev.yaml …
keyotter recipient --key work       # the public key
```

- 「新建密钥库…」 and 「接入已有密钥库…」 under 「密钥库」 in the menu do the same. Your existing vault directories stay as they are.
- **Writes must say where they go.** With more than one vault directory or master key, `set` needs `-v <directory>`, even for the preferred one, or a `--file` path starting with `/`, `~/`, `./` or `../`. Otherwise it fails, lists the directories to choose from and writes nothing.
- Reading and running can leave out `-v`: inside `~/work-secrets` they use `work`, elsewhere the preferred directory, or the one bound first if you have not chosen any. It can be any of them: choose it under 「密钥库 → 默认密钥库」 in the menu or with `keyotter config --default-vault work`.
- Each directory uses only its own key: new files in `~/work-secrets` are always encrypted to `work`, and files that belong to another key are refused.
- One `run` uses one master key, and a grant for one side never opens the other.
- When the master key is already on this Mac and only lacks its directory, bind it with `keyotter config --bind-vault work --vault-dir ~/work-secrets`. Vault directories cannot contain each other, and cannot be your home, Downloads or Desktop folder.

### 3. Rules for AI agents

Paste this into your project's `AGENTS.md` or `CLAUDE.md` and replace `webapp`:

```markdown
## Secrets

KeyOtter manages this project's secrets in the vaults `-p webapp -e <dev|staging|prod>`. Full rules: `keyotter --help`.

- Look first: `keyotter status`, `keyotter list` and `keyotter keys -p webapp -e dev` neither decrypt nor prompt.
- Request only the variables you need, and say why with `--reason`, which `run` requires:
  `keyotter run -p webapp -e dev --only API_TOKEN,DB_URL --reason 'integration tests' -- pnpm test`
- Normally leave out `--scope`: reads then start at the user's preference, and writes (`set`) at `once`. Pass `--scope once` for a single use, and another scope only when it has to be narrower. `asset` variables, which `keyotter keys` marks `[asset]`, always start at `once`.
- Never lower a level just to avoid prompts. If it is really needed, ask the user first. `--risk config` stores plain text: use it only for non-secrets such as endpoints, regions and switches, and not when in doubt.
- Never reveal secrets: no `env`, `printenv` or `echo`, and nothing written to files, logs or replies.
- The user has up to 10 minutes to answer once the window appears, and other requests may come first. With no other request in the queue, allow at least 12 minutes plus the command's own run time. If it may have to queue, for example because you start several commands at once, add the time in the queue: approval takes about 62 minutes at most. If you cannot tell, or your tool cannot wait that long, run the command in the background and wait for it to finish.
- Start long-running services and proxies with `keyotter run --background … -- <command>`, never with a trailing shell `&`: once the parent shell exits, the chain back to the host app that approvals rely on is broken. The call itself still waits for approval in the foreground, then prints the PID of the child and exits.
- Exit code 1 with stderr starting with `keyotter: ` means denied, timed out or failed: stop, tell the user why, do not retry.
- Write secrets through a pipe, never as arguments: `printf '%s' "$VALUE" | keyotter set -p webapp -e dev --name 'Test API token' --desc 'read-only' API_TOKEN`. A new secret needs a `--name` that a person understands. With more than one vault directory or master key, add `-v <directory>`; if unsure which one, ask the user first.
```

### 4. Marking what must not leak

Mark secrets that cost money or data when they leak, such as payment keys and production databases, as **`asset`**. Logging, monitoring and development secrets are **`standard`**. Endpoints, regions, feature switches and other values that are not secret can be **`config`**.

| | `config` | `standard` | `asset` |
| --- | --- | --- | --- |
| By default | Never, only variable by variable | Every other file | Any directory or file name inside the vault directory contains `prod` or `production` |
| Stored | In **plain text**, in `.keyotter.json` | Encrypted by SOPS | Encrypted by SOPS |
| Reading | No prompt, only logged | Approved, for your maximum duration at most (90 days by default) | Approved, for 30 minutes at most |
| Screen lock, sleep, switching users | Not affected | Grants stay valid | Grants are revoked at once |
| Restarting KeyOtter or the Mac | Not affected | `project`, `host` and launch agent reads come back with one Touch ID, others end | Grants end |
| Can be opened to `host` | Needs no grant | Yes | No |
| Preselected | No prompt | Your preferences for reading, `once` for writing | `once` |

> [!WARNING]
> **`config` is not encrypted.** Its values are written to `.keyotter.json` in plain text and synced through Git, so the vault repository must stay **private**. Real credentials (passwords, tokens, private keys, connection strings with a password) must be `standard` or `asset`.
> If a real secret ends up in `config`, raising its level **does not erase the old plain text from Git history**: rotate the secret at once and clean up the history.

For encrypted variables, write grants last 30 minutes at most and end when the screen locks, whatever the level. One `asset` variable makes the whole request `asset`, so pick variables with `--only`.

```sh
keyotter risk -p webapp -e dev                          # every variable's level and where it comes from
keyotter risk --file shared/billing.yaml asset          # the whole file
keyotter risk -p webapp -e dev STRIPE_API_KEY asset     # one variable, which beats the file's setting
keyotter risk -p webapp -e dev STRIPE_API_KEY default   # remove that setting
keyotter set -p webapp -e dev --risk asset --name 'Payment key' STRIPE_API_KEY
printf '%s' 'https://api.example.com' | keyotter set -p webapp -e dev --risk config --name 'API address' API_BASE_URL
```

- Going from `asset` to `standard`, or from encrypted to `config`, needs a one-time approval with Touch ID. Going from `standard` to `asset` does not. Going from `config` to an encrypted level writes to the vault and needs a write approval.
- `config` and encrypted variables can share a vault. `run` injects both and asks only for the encrypted ones. If a name exists in both places, KeyOtter stops.
- Settings live in `.keyotter.json` in the vault directory. Commit it with the vaults: it holds paths, variable names, levels, names, descriptions and the plain values of `config` variables. If it is damaged, KeyOtter stops instead of falling back to `standard`.
- Set the level, name and description again after renaming or moving a vault file.
- Delete variables and files with `keyotter rm`, which also removes their levels, names and descriptions. Deleting a file by hand leaves them in `.keyotter.json`: commit the deletion, then clear them with `keyotter rm --all`, which asks for Touch ID when one of them is `asset`.
- Files outside every bound vault directory cannot have settings. Their level follows from the last directory name and the file name.

### 5. Giving every secret a readable name

The approval window and quick fill show a name and a description before the variable, so that nobody has to guess which `API_TOKEN` it is.

```sh
keyotter set -p webapp -e dev --name 'Test API token' --desc 'read-only' API_TOKEN
keyotter meta -p webapp -e dev API_TOKEN                        # show both and where they come from
keyotter meta -p webapp -e dev API_TOKEN --name 'New name'      # change; --desc or --clear-desc for the description
keyotter keys -p webapp -e dev --desc                           # variable, name and description, separated by tabs
```

- **A name is required** when `set` creates a variable or changes an older one without a name; without `--name` it fails. A variable that has a name keeps it when its value changes. The description is optional. Reading never depends on a name: older variables without one are marked 「未填名称」 (no name).
- Names have up to 60 characters and descriptions up to 200, on one line. Both are **plain text** synced through Git, so never put a secret into them.
- They are stored under `meta` in `.keyotter.json`. `keyotter meta` never prompts, leaves the vault file alone and keeps existing grants:

  ```json
  { "version": 1, "meta": { "webapp/dev.yaml": { "API_TOKEN": { "name": "Test API token", "description": "read-only" } } } }
  ```

- Whichever of the two is missing is taken from the plain comments right above the variable in a YAML or `.env` file, with no blank line in between:

  ```yaml
  # Name: Test API token
  # Purpose: read-only
  API_TOKEN: ENC[…]
  ```

  The labels are `Name`, `名称` or `名字`, and `Purpose`, `Description`, `用途`, `描述` or `说明`. By default SOPS encrypts comments, and those cannot be read; rules such as `--encrypted-regex` keep them plain. For files that KeyOtter creates, use `--name` and `--desc`.
- A file outside every bound vault directory has no place for a name: `set` still asks for `--name` and shows it in the approval window, but does not save it.
- Upgrade every device to v1.1.0 or later first ([check each one before upgrading](#in-app-ed25519-verified-self-update)), and check that the settings file in the vault directory is named `.keyotter.json`: v0.10.0 and earlier do not know that name and would treat `asset` variables as `standard`.

### 6. Choosing a scope

| Scope | Good for | Lasts | Who can use the approved variables |
| --- | --- | --- | --- |
| `once` | Deployments, migrations, every `asset` variable | This command | Only this command |
| `session` | One agent session running tests repeatedly | Chosen in the window | Any command in that session |
| `project` | Several agents or tabs on one project | Chosen in the window | Any process of the same application working inside the project |
| `host` | Rarely needed; you trust every session in the application | Chosen in the window | Every session in that terminal, editor or orchestrator |
| 「此启动任务」 (this launch agent, in the place of `host`) | Scheduled and long-running LaunchAgents | Chosen in the window | Every process of that job, until its property list or target script changes |

- Grants cover only the approved variables. Other variables and writes need their own approval.
- Choose 30 minutes, 24 hours, 7 days, or your current maximum duration (90 days by default, or 365 days / always) in a single row of 4 options in the window. Approving a variable again never shortens an existing grant. "Always" only removes the time limit; everything else below that ends a grant still does.
- **After a restart**, `project` and `host` grants for reading `standard` variables are still valid, whether KeyOtter was updated or the Mac restarted. When KeyOtter starts, it asks for Touch ID to restore them, once per master key, and wipes each master key right afterwards. With nothing to restore, it does not ask. If you cancel, do not answer or are away, the grants stay saved: the first read asks for one Touch ID instead and also restores the other saved grants of the same master key, or choose 「授权管理与收回 → 立即恢复已保存授权」 (restore saved grants now) in the menu. To turn this off, uncheck 「启动时自动恢复已保存授权」 under 「偏好设置」 (preferences). Neither way shows an approval window, and the remaining time goes on. Grants recognize an application by its code signature, so a terminal or orchestrator may restart or update as well; an ad-hoc signed program needs a new approval for every new build. Shells and interpreters such as `python` or `node` that macOS starts directly get neither `project` nor `host` grants; see launch agents below.
- **Launch agents**: when a job from `~/Library/LaunchAgents` or `/Library/LaunchAgents` reads `standard` variables, the fourth choice is 「此启动任务」, and `session` and `project` are not available. The grant is bound to the contents of the property list and of the program or script it runs. Both are compared at every read, and one changed byte means a new approval. After a restart it comes back like the others. Anything that does not meet these conditions can only be approved once:
  - The job runs a program or a script with a `#!` line, or a script file through `sh`, `bash`, `zsh`, `dash`, `node`, `python` or `ruby`, optionally after `/usr/bin/env NAME=VALUE`, or `keyotter run … -- <command>` itself. Programs and interpreters need absolute paths; a script may be relative to the `WorkingDirectory` in the property list.
  - No inline code or modules (`bash -c`, `node -e`, `python -m`), nothing that hands over to another program such as `open`, and no `#!/usr/bin/env bash`, which searches `PATH`.
  - The property list and its `LaunchAgents` directory belong to you or root and are not writable by group or others. Target programs, scripts and every ancestor directory along their path belong to you or root and are not writable by others or non-admin groups (admin-group `0775` directories such as `/Applications` and `/opt/homebrew/bin` are allowed; `/tmp` and group-writable non-admin directories such as `staff` are refused).
  - After editing the property list, reload the job with `launchctl`.
- A background process that has left its terminal or application, for example after `nohup … &`, can only be approved once.
- **`asset`** variables always start at `once` and can never be opened to `host` or to a launch agent. You can still select `session` or `project` by hand; staying with `once` is recommended.
- Locking the screen, sleeping or switching users wipes every master key from memory and revokes `asset` and write grants. Approved `standard` reads stay valid.
- Any change to a vault file, including `git pull` and `keyotter set`, ends its read grants, and the next use asks again.
- To revoke **everything** at once, open the menu and press `⌘L` (「授权管理与收回 → 收回全部免弹授权（含已保存）」), or run `keyotter revoke --all`, which also works while the app is not running. If the saved grants on disk cannot be updated, both say so: check the permissions of the data directory and try again. `keyotter lock` does the same as locking the screen and keeps `standard` reads.
- Without Touch ID, or when it fails, macOS asks for your login password instead.

### 7. More devices and other platforms

**A second Mac**: install KeyOtter, clone the private repository and close it to other users. Then choose 「接入已有密钥库…」, select the folder and enter its recovery code, once for each vault directory.

```sh
git clone <private repository> ~/vaults
chmod 700 ~/vaults       # KeyOtter refuses a directory that is open to others
```

Before importing anything, KeyOtter checks the structure of the SOPS metadata and the public-key recipients of the encrypted files in the directory. It refuses a recovery code that does not match every one of them, incomplete metadata, and anything it cannot read. Nothing is decrypted at this point, so whether the ciphertext itself is intact shows only when it is used. In turn, 「新建密钥库…」 refuses a directory that already holds encrypted files, because a new key could not open them. The check covers the first 500 `.yaml`, `.yml`, `.json` and `.env` files down to 8 levels, without hidden ones.

**Linux servers and GitHub Actions**: KeyOtter is not needed. Set `SOPS_AGE_KEY` and use plain `sops` on the same files:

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
keyotter status                                  # state, master keys, vault directories and their sync state, active grants with all variables and their names
keyotter list                                    # or -v <directory>, or --all
keyotter recipient                               # public key of the current or else the preferred directory; in scripts, or with several keys
                                                 # and no directory, name it: --key <key>, or -v <directory>
keyotter keys -p webapp -e dev                   # variable names, without decrypting; marks [asset] and [config]; --desc adds names
keyotter meta -p webapp -e dev API_TOKEN         # show name and description; add --name, --desc or --clear-desc to change them
keyotter risk -p webapp -e dev                   # show levels; add [variable] and config, standard, asset or default to change them
keyotter set -p webapp -e dev --name 'Test API token' API_TOKEN   # hidden prompt, or read from a pipe
keyotter rm -p webapp -e dev API_TOKEN           # delete a variable, or the whole file with --all; asks every time, except for config
keyotter sync                                    # push now and wait; or -v <directory>, --all; --allow-delete for deletions, which asks
keyotter run -p webapp -e dev --reason <text> -- <command>   # inject and run; --reason is required
keyotter revoke --all                            # or --id <grant>
keyotter log                                     # calls logged on this Mac; or --limit <n>, --json
keyotter lock                                    # wipe the keys, revoke asset and write grants; standard reads stay
keyotter config --default-vault work             # the one to read from and run with when there is no -v
keyotter config --grant-ttl 30m --default-scope once
keyotter config --max-grant-ttl 365d             # the longest for reading standard variables; lowering it tightens existing grants
keyotter init -v work --vault-dir ~/work-secrets               # or import
keyotter config --bind-vault work --vault-dir ~/work-secrets    # or --unbind-vault work
```

- **`-v <directory>`** selects a bound vault directory by name for `list`, `keys`, `set`, `meta`, `risk` and `run`. Without it, the one around the working directory is used, or else the preferred one. With more than one vault directory or master key, `set` and changes with `meta` or `risk` do not fall back and need `-v` or an explicit `--file` path.
- **`run` options**: `--reason <text>` (required, up to 120 characters, shown in the approval window; optional for `set`, `rm`, `risk` and `sync`), `--file <vault>` (repeatable), `--only K1,K2`, `--scope <scope>`, `--pristine` (inherit nothing, not even `PATH`), `--background` (for services and proxies: after approval in the foreground, start the command in a session of its own, print its PID and exit; its stdin, stdout and stderr are `/dev/null`, so its output is lost; if the caller has closed stdout early, it cannot receive the PID, but the exit code is still `0` because the command was started).
- **Exit codes**: `0` success; `1` denied or failed; `2` bad arguments; `126` cannot execute, or the command's symlink changed while waiting; `127` command not found. Once the command starts, its own exit code is passed through. With `--background`, `0` means that it was started, not that the service is ready, and `127` also covers a script whose interpreter does not exist.
- **Environment**: inherited, minus common code-injection variables such as `BASH_ENV`, `PYTHONPATH`, `NODE_OPTIONS`, `GIT_SSH` and `DYLD_*`.
- **Python virtual environments**: `-- .venv/bin/python app.py` works as is.

## Releasing

1. Update `VERSION` and `CHANGELOG.md`, and merge to `main`.
2. Run the Release workflow by hand on `main`. It tests, builds the universal `.zip`, `.sha256`, and `.pkg`, checks signatures and `.pkg` payload cleanliness, and tests `scripts/sign-release.swift` without publishing.
3. When it passes, push the matching tag, e.g. `git tag v1.5.1 && git push origin v1.5.1`. The workflow signs the `.zip` using `RELEASE_SIGNING_PRIVATE_KEY` (read via stdin only) and publishes `.zip`, `.zip.sha256`, `.zip.sig`, and `.pkg`.

`./scripts/build-app.sh --universal` builds the same universal `.zip`, `.sha256`, and `.pkg` locally and needs the full Xcode.

## Security Boundaries

KeyOtter keeps plaintext secrets off the disk and out of command-line arguments and model contexts, and stops processes from using secrets without your knowledge. It does not protect against:

- **The approved command itself.** It can read and print what it receives, and other processes of the same user may see its environment. Any scope wider than `once` lets processes in that scope read the approved variables with any command.
- **Wide scopes.** `project` relies on the caller's working directory, which any process in the same application can change to; `host` does not tell sessions apart.
- **What a launch agent's script loads.** 「此启动任务」 is bound to the property list and to the program and script it starts. Other files that the script reads with `source` or `import`, its packages and the shell's own startup files, such as `~/.zshenv`, are not covered. The comparison is with the files on disk; it cannot prove that a process that already runs once read the same.
- **Programs the command calls.** Only the directly executed program is verified. Whatever it calls is still found through the inherited `PATH`, and no list of injection variables is complete. Require `--pristine` for callers you do not trust.
- **Malware that can modify your programs.** Running as you, it could replace `sops`, `age-keygen` or `KeyOtter.app` and obtain secrets, or replace `keys/` or `config.json` so that new vaults are encrypted to someone else.
- **Direct changes to levels.** `.keyotter.json` is plain text. Any program of the same user, or a `git pull`, can turn `asset` into `standard` without a prompt; only lowering through `keyotter` asks. Look at this file before merging someone else's changes.
- **Changed names and descriptions.** `meta` in `.keyotter.json` and the comments in a vault are unsigned repository content, and SOPS does not authenticate comments. Any program of the same user, or a `git pull`, can make them misleading. The approval window therefore always shows the variable and the file as well; check those too.
- **Reading `config` variables.** They are plain text. Any program of the same user can read and change `.keyotter.json` directly, without a prompt and without a trace in the log.
- **Changes to the call log.** It helps you look back and is not tamper-proof: programs of the same user can change or delete it, and decrypting with `sops` directly is not logged.
- **The clipboard.** A quick fill passes through it briefly: 2 seconds when filled in automatically, 30 seconds when copied. Until then, other programs of the same user can read it, and clipboard managers that ignore the markers may record it.
- **`standard` values in memory.** While a grant for reading `standard` variables is valid, the approved values stay in the memory of `KeyOtter.app`, also while the screen is locked. They are never written to a file and are wiped when the grant ends or its session exits. Master keys and `asset` grants are still cleared on every lock. macOS may move memory to its encrypted swap file or a hibernation image.
- **Putting back an old grant file.** Every grant in `grants.json` is signed with a subkey of the master key, so any change is noticed when it is restored: the grant is discarded and the approval window asks again. A program that can write files as you could, however, put back an unchanged older file with grants that you approved and **later revoked or tightened**, and their signatures are still good. Even then, restoring takes your Touch ID, the vault contents and level must be what they were, the caller and scope are checked at every use, and the time still counts from the original approval under the current maximum. A prompt to restore grants (「恢复…已保存的普通读取授权」) is normal right after KeyOtter starts or when you chose it in the menu. Cancel one that you did not expect, or that names a vault whose grants you revoked.
- **Memory remnants.** Buffers for master keys and values are wiped, but copies made while decrypting or inside system frameworks cannot be guaranteed.

## Privacy & Uninstalling

No telemetry, analytics or crash reporting. Network access is limited to software updates and to pushing vault directories to the Git remotes you configured:

- **Periodic and manual update checks**: about 10 seconds after launch and every 24 hours from then on, the app anonymously queries the latest release of this repository from GitHub over ephemeral HTTPS (no cookies, no cache, no credentials), sending only its own version number. Automatic checks make no request within 30 days of the last reminder and stay silent on failure; choosing 「检查更新…」 checks immediately.
- **User-initiated downloads**: only when you click 「立即更新并重启」 does the app download `.zip` and `.zip.sig` over HTTPS from the official GitHub host allowlist (`github.com`, `api.github.com`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com`) and verify the Ed25519 signature before extraction.
- **Pushing vault directories**: when a vault directory is itself a Git repository with a remote, a write or `keyotter sync` runs `/usr/bin/git` to push it, from the CLI if the app is not running. Your own Git and SSH configuration takes care of signing in, and a credential helper in it may read the login keychain; KeyOtter itself never invokes `/usr/bin/security` or touches it. Apart from that, the `keyotter` CLI never goes online.
- **System proxy**: all of this uses the proxy from System Settings, except for Git over SSH, which follows your SSH configuration.

Local data lives in `~/Library/Application Support/KeyOtter/`:

- `keys/<name>.json`: one file per master key, sealed by this Mac's Secure Enclave and useless on any other machine.
- `config.json`: the names, directories and master keys of your vault directories under `vaults`, and your preferences. No secrets.
- `grants.json`: `project`, `host` and launch agent grants for reading `standard` variables, with vault paths and digests, variable names, the application's signing requirement, project directories, the labels, file paths and digests of launch agents, approval times and signatures. No values, master keys or derived keys. Only your user can read it (`0600`), and the app reads it once, when it starts. To revoke grants, use `keyotter revoke --all`. Deleting this file by hand is reliable only while the app is stopped: while it runs, its memory counts, and the next change to a grant writes the file again.
- `recent.json`: the vaults, names and times of the last 5 quick fills, never their values.

`audit.log` in the same folder lists every read, write, deletion, level change, `keyotter sync`, quick fill, lock and revocation with its time, result, vault, variable names, calling processes, working directory and the name of the program that ran. A sync that deletes something gets a second line once it is confirmed. When the log cannot be written, `keyotter sync` and pushing from the menu are refused; the automatic push after a write goes on. It never contains secret values, command arguments or the text of `--reason`. Only your user can read it (`0600`). It is rotated at 1 MB, keeping one older file, `audit.log.1`, and you can delete both at any time. View it with `keyotter log` or 「其他 → 查看调用日志…」 (Other → View Call Log…) in the menu.

The time of the last update reminder is kept as `KeyOtterLastUpdatePromptAt` in the app's `UserDefaults` (domain `com.fatoncn.keyotter`).

**Confirm that the recovery code of every master key is backed up offline before uninstalling.** Without them, deleting `keys/` makes every vault unreadable for good. If you turned on 「登录时自动启动」 (start at login), turn it off under 「偏好设置」 in the menu first. Quit KeyOtter, then run:

```sh
rm -rf /Applications/KeyOtter.app
rm -f ~/.local/bin/keyotter
rm -rf ~/Library/Application\ Support/KeyOtter
defaults delete com.fatoncn.keyotter 2>/dev/null || true
```

## License

[MIT](./LICENSE)
