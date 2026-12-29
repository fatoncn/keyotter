# AGENTS.md

Repository engineering constraints for **KeyOtter**.

## Architecture & Tech Stack

- Pure native **SwiftPM** project (`Swift + AppKit/SwiftUI + CryptoKit + Security + Darwin`), macOS 14+.
- **Zero third-party Swift packages.** File encryption is delegated to the external `sops` / `age` tools; do not reimplement their formats.
- `KeyOtter.app` is an `LSUIElement` menu-bar agent; `keyotter` is its command-line client.

## Security Hard Rules

- Never invoke `/usr/bin/security` and never read or write the login keychain. Update checks and in-app downloads use anonymous HTTPS through an ephemeral `URLSession` only, without credentials or helper tools. The only other network access is `git push` for a vault directory, where the user's own Git configuration decides about credentials.
- Never put a private key or a business secret into a regular file, `argv`, an environment variable of a helper process, stdout, stderr or a log. The only exception is a variable the user has marked `config`: it is declared not to be a secret and is stored in plain text in `.keyotter.json`. Decrypted values may land in three places only: the environment of the command the user approved; for a quick fill confirmed with Touch ID, the clipboard through `SecureClipboard`; and, for an approved read of `standard` variables, `SecretBuffer`s in the agent's memory that are wiped when the grant ends. Only non-secret authorization metadata for explicitly approved `project` or `host` reads of `standard` variables may persist as local grant state in an owner-only regular file (0600). Never persist decrypted values, plaintext master keys or derived authentication keys in grant state.
- Every identity decision uses kernel-provided facts (`LOCAL_PEERTOKEN`, `libproc`, `sysctl`), never values claimed by the client.
- The master key follows from the vault directory and the file's recipients. The HKDF info string in `KeySealer.swift`, `NanoKey master key v1`, is part of the sealed format and frozen forever, whatever the product is called: changing it makes every existing master key impossible to open. So are the field names of `SealedKey` in `keys/<name>.json`. Never try keys out, and never fall back to the default key. With more than one vault directory or master key, `set` must name its destination (`-v` or an explicit path).
- A session grant must never extend to a multi-session host (terminal emulator, multiplexer, IDE, agent orchestrator). Only the `project` and `host` scopes may cross sessions, only when the user confirms them in the approval window (enforced by the agent), and `host` never for `asset` variables.
- A request is `asset` as soon as one of its variables is. Grants for `asset` variables and for writes are memory-only, last 30 minutes at most and end when the screen locks. Only `standard` reads may outlive a lock and use the user's maximum duration (90 days by default, 365 days or always), independent of the preselected duration (7 days by default). Always removes only the time limit. Session grants remain in memory and end with the session at the latest. The agent enforces these limits, not just the window.
- `config` variables need no approval and no master key, but every such read and write must be in the audit log before it takes effect; if the log cannot be written, refuse. Never make `config` a default or a whole-file level. Moving an encrypted variable to `config` always needs a one-time approval with Touch ID. A name found both encrypted and in `config` is an error.
- `audit.log` never records a secret or `config` value, `argv`, the arguments of `run` or the text of `--reason`; processes appear by name and PID only.
- Git runs only through `GitCommand` (fixed path, no shell, minimal environment) and only when the vault directory is itself the top level of a repository. Commit exactly the files that the write touched, never `git add -A`, and leave out what `.gitignore` excludes. Refuse to move a variable between `.keyotter.json` and its vault, before anything is written, when git would take along only one of the two. Push a fixed commit to the branch it was made on, never whatever `HEAD` is by then. Commit messages hold file and variable names only. Never show or log what git printed, because it can quote a remote address with a password. A Git failure never undoes or fails a finished write.
- Every screen lock wipes every master key. A cached value is served only while the vault's SHA-256 is unchanged and the variable's current level is not above the approved one. Authenticate every persisted grant with HMAC-SHA256 using a domain-separated HKDF-SHA256 subkey of the selected master key. Before restoring any value, revalidate the vault and key binding, digest, current level, expiry and revocation state, unseal the master key with user presence and verify the MAC. Restoring for a request also revalidates the kernel-derived caller identity and scope first. Restoring at launch or from the menu has no caller and hands no value to anyone; the caller identity and scope are checked, as always, before a value is served. Discard and audit invalid grants and require fresh approval. Wipe temporary key material after use.
- `set` must refuse a variable without a name (`--name`, `.keyotter.json` or a comment); the agent enforces this too. Reading never depends on one. Names and descriptions are unsigned text from the repository: always show them through `DisplayText.plain`, next to the variable name, and save them only after the value is stored.
- Damaged `.keyotter.json` settings are an error, never the default level. So is a leftover `.nanokey.json`, the name before v1.0.0, even next to a `.keyotter.json`. While git still tracks it, nothing is committed automatically. Taking a variable from `asset` to `standard` always needs a one-time approval with Touch ID.

## Public Repository Zero-Privacy Hard Rule

- Write as if the repository were public: no real user names, e-mail addresses, private IPs or domains, machine-specific absolute paths, or internal project names in code, tests, comments, docs or commit messages.

## Verification

- Every code change must pass `swift build` and `swift test`; changes to packaging must also pass `./scripts/build-app.sh`.
- `swift test` must never trigger a real Touch ID prompt or a blocking GUI window, send keystrokes or touch the general clipboard, and must only touch temporary directories.
