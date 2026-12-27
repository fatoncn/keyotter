# AGENTS.md

Repository engineering constraints for **NanoKey**.

## Architecture & Tech Stack

- Pure native **SwiftPM** project (`Swift + AppKit/SwiftUI + CryptoKit + Security + Darwin`), macOS 14+.
- **Zero third-party Swift packages.** File encryption is delegated to the external `sops` / `age` tools; do not reimplement their formats.
- `NanoKey.app` is an `LSUIElement` menu-bar agent; `nanokey` is its command-line client.

## Security Hard Rules

- Never invoke `/usr/bin/security` and never read or write the login keychain.
- Never put a private key or a business secret into a regular file, `argv`, an environment variable of a helper process, stdout, stderr or a log. Decrypted values may land in three places only: the environment of the command the user approved; for a quick fill confirmed with Touch ID, the clipboard through `SecureClipboard`; and, for an approved read of `standard` variables, `SecretBuffer`s in the agent's memory that are wiped when the grant ends.
- Every identity decision uses kernel-provided facts (`LOCAL_PEERTOKEN`, `libproc`, `sysctl`), never values claimed by the client.
- The master key follows from the vault directory and the file's recipients. Never try keys out, and never fall back to the default key. With more than one vault directory or master key, `set` must name its destination (`-v` or an explicit path).
- A session grant must never extend to a multi-session host (terminal emulator, multiplexer, IDE, agent orchestrator). Only the `project` and `host` scopes may cross sessions, only when the user confirms them in the approval window (enforced by the agent), and `host` never for `asset` variables.
- A request is `asset` as soon as one of its variables is. Grants for `asset` variables and for writes last 2 hours at most and end when the screen locks; only `standard` reads may last up to 7 days and outlive a lock. The agent enforces this, not just the window.
- Every screen lock wipes every master key. A cached value is served only while the vault's SHA-256 is unchanged and the variable's current level is not above the approved one.
- Damaged `.nanokey.json` settings are an error, never the default level. Taking a variable from `asset` to `standard` always needs a one-time approval with Touch ID.

## Public Repository Zero-Privacy Hard Rule

- Write as if the repository were public: no real user names, e-mail addresses, private IPs or domains, machine-specific absolute paths, or internal project names in code, tests, comments, docs or commit messages.

## Verification

- Every code change must pass `swift build` and `swift test`; changes to packaging must also pass `./scripts/build-app.sh`.
- `swift test` must never trigger a real Touch ID prompt or a blocking GUI window, send keystrokes or touch the general clipboard, and must only touch temporary directories.
