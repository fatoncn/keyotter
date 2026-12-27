# AGENTS.md

Repository engineering constraints for **NanoKey**.

## Architecture & Tech Stack

- Pure native **SwiftPM** project (`Swift + AppKit/SwiftUI + CryptoKit + Security + Darwin`), macOS 14+.
- **Zero third-party Swift packages.** File encryption is delegated to the external `sops` / `age` tools; do not reimplement their formats.
- `NanoKey.app` is an `LSUIElement` menu-bar agent; `nanokey` is its command-line client.

## Security Hard Rules

- Never invoke `/usr/bin/security` and never read or write the login keychain.
- Never put a private key or a business secret into a regular file, `argv`, an environment variable of a helper process, stdout, stderr or a log. Decrypted values may land in two places only: the environment of the command the user approved, and, for a quick fill confirmed with Touch ID, the clipboard through `SecureClipboard`.
- Every identity decision uses kernel-provided facts (`LOCAL_PEERTOKEN`, `libproc`, `sysctl`), never values claimed by the client.
- The master key follows from the vault directory and the file's recipients. Never try keys out, and never fall back to the default key. With more than one vault directory or master key, `set` must name its destination (`-v` or an explicit path).
- A session grant must never extend to a multi-session host (terminal emulator, multiplexer, IDE, agent orchestrator). Only the `project` and `host` scopes may cross sessions, only when the user confirms them in the approval window (enforced by the agent), and `host` never for a production vault.

## Public Repository Zero-Privacy Hard Rule

- Write as if the repository were public: no real user names, e-mail addresses, private IPs or domains, machine-specific absolute paths, or internal project names in code, tests, comments, docs or commit messages.

## Verification

- Every code change must pass `swift build` and `swift test`; changes to packaging must also pass `./scripts/build-app.sh`.
- `swift test` must never trigger a real Touch ID prompt or a blocking GUI window, send keystrokes or touch the general clipboard, and must only touch temporary directories.
