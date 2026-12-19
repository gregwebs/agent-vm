# ADR-0082: A macOS notification helper for refused egress

## Status

Accepted.

## Context

Non-interactive launches (piped `run`, `-T`, `attach`, catalog tools) and interactive launches where the operator steps away from the terminal rely on the [ADR-0064](0064-read-only-refusal-feed.md) stderr hint and `agent-vm access`. Because the CLI process exits when a session ends, posting persistent desktop banners and handling clicks afterward requires a long-lived macOS helper application while keeping protocol, security, and coalescing logic testable in Rust on Linux CI.

## Decision

### 1. Thin Swift bridge and authoritative Rust logic

`macos/notifier/Notifier.swift` compiles with `swiftc -swift-version 5 -O -target arm64-apple-macosx12.0` (`UNNotificationContent.interruptionLevel`) as a minimal AppKit/`UserNotifications` bridge speaking NDJSON v1. Rust owns all non-UI behavior:
- `notify/coalesce.rs`: pure clock-injected banner state machine.
- `notify/helper.rs`: NDJSON v1 codec, sibling discovery, and helper driver.
- `notify/terminal.rs`: `_notify-click` script generation, shell quoting, and `open` invocation.
- `notify.rs`: eligibility (`should_notify`) and `NotifierHandle`.

Rust tolerates unknown incoming events so older launchers survive newer helpers. Swift locates `../../bin/agent-vm` from `Bundle.main.bundleURL` and spawns it via `Foundation.Process` with literal argv (never `execve`).

### 2. Sibling-only discovery and versioned publication

`notify::resolve_notifier` accepts only `<resolved exe>/../../lib/AgentVMNotifier.app/Contents/MacOS/AgentVMNotifier` when the binary's parent is named `bin`. `--single-binary` ([ADR-0041](0041-single-binary-embedded-runtime.md)), bare `cargo run`, Linux, SSH, and root silently fall back to [ADR-0064](0064-read-only-refusal-feed.md) hints.

`script/build/macos.sh` builds under a `mkdir` publication lock (recording holder PID), validates `.AgentVMNotifier.stage.$$` (`plutil -lint`, arm64-only, strict codesign, `--version`), atomically swaps the `AgentVMNotifier.app` symlink to `.AgentVMNotifier.gen-<n>.app`, moves older generations to `.AgentVMNotifier.retired.$$` before `lsregister -f` (because LaunchServices prefers older registered copies), and removes retired bundles afterward. Every build stamps `CFBundleIdentifier = dev.agent-vm.notifier` and `LSUIElement` so System Settings keeps one toggle and clicks route through the stable `_notify-click` payload (`--session`, `--project`, `--state-dir`, `--terminal`).

### 3. Coalescing, prompt coordination, and notifications-off hint

- Banners are silent (no sound, `.alert` authorization only), grouped per project (`agent-vm.<hash>`), and replaced per session (`agent-vm.<hash>.<sid>`) at most once every 3 s (except session end).
- Ignored destinations ([ADR-0088](0088-ignored-destinations.md)) are never posted or counted, and a live `access ignore` cancels a staged post before its first NDJSON byte reaches helper stdin.
- Launches without an [ADR-0069](0069-in-terminal-access-prompt.md) prompt post immediately. Prompted launches post 5 s after `Shown` (or after 5 s stuck in `Cutting`). Submitted answers (`s`, `p`, `d`, `n`, empty, Esc, Ctrl-C) dismiss matching-count attempts regardless of poll order. Out-of-order signals buffer per entry.
- `notDetermined` authorization holds posts without timing out, failing, or exiting idle. `denied` stops posting and emits a second once-per-session [ADR-0064](0064-read-only-refusal-feed.md) stderr hint safely between prompt frames. Silent or dead helpers fail open so they cannot suppress hints.

### 4. Teardown order and click boundary

`LiveSession::finish` closes policy mutations (`allowances.end_mutations()`), stops and drains the feed, persists `refusals.json`, and runs `close_socket().await` before calling `finish_notifier`. The final banner posts only if persistence succeeded and stays clickable without removal. Clicking opens a host terminal running `agent-vm access --session <ID>` and approves nothing automatically.

## Alternatives

- **Post directly from the launcher**: rejected because banners would vanish or lose click handling when the CLI exits.
- **Use a `launchd` agent, `osascript`, or `terminal-notifier`**: rejected to avoid persistent daemon management and shell-outs on the click path.
- **Hold the banner while typing before Enter**: rejected to preserve the fixed 5 s prompt grace.

## Consequences

- Headless CI tests the Rust coalescer, virtual-clock driver, pipe codec, click script, and Swift bundle build contract (`script/test/notifier-contract.sh`), while Aqua delivery and click UX require manual desktop verification on macOS.
- A concurrent build observing a `mkdir` lock before its PID file exists can clear the lock, causing the displaced build to fail loudly rather than publish unserialized.
