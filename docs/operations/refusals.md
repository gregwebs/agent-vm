# Refusals

When the sandbox blocks a guest network or credential request, `agent-vm` records the refusal in the project's refusal log and lets you inspect or allow it.

## Listing refusals (`agent-vm access`)

```bash
agent-vm access                       # refusals from the last 24 hours
agent-vm access --all                 # full retained log
agent-vm access --session 3f9a12c4    # filter to one session
```

Each row shows:

- **`ID`:** Stable 8-hex identifier for that destination within its session.
- **`KIND`:** `network denial` (can be allowed), `policy lock` (platform policy, cannot be allowed), `credential refusal` (placeholder sent to uncovered host or unreadable secret, cannot be allowed), or `GitHub repository refusal`.
- **`DESTINATION`:** The IP/port or guest-supplied DNS/SNI/`Host` name.
- **`COUNT` / `FIRST-SEEN` / `LAST-SEEN`:** Repeated refusals of the same destination coalesce into one row.
- **`SESSION`:** `running`, `running (no control socket)`, `ended`, `ended (unclean)`, or `not responding`.
- **`ACTION`:** The exact `agent-vm access allow` command to grant the destination, an existing project allowance note, or the reason it cannot be allowed (for example plain HTTP hostname requests or credential refusals).

On the first non-ignored refusal in a session, `agent-vm` prints a single hint on stderr pointing to `agent-vm access`.

## Ignoring noisy hostnames (`ignore_egress`)

Some tools contact optional telemetry or catalog hosts they do not need. Add `ignore_egress` to the tool's `[[tools]]` block to keep those hosts denied while suppressing terminal hints, prompts, and notifications:

```toml
[[tools]]
name = "agy"
command = "agy"
ignore_egress = ["aicode.googleapis.com", "play.googleapis.com"]
```

- Matches exact hostnames on DNS queries and TLS connections (never plain HTTP `Host` headers, IP addresses, policy locks, or credential refusals).
- Grants nothing: ignored destinations remain refused and still appear in `agent-vm access` marked `ignored (tool <name>)`.
- Inherited through `tools` closures. A tool cannot list the same hostname in both `network_requests` and `ignore_egress`.
- If another rule grants a port for an ignored hostname, allowed traffic succeeds and `agent-vm doctor` / `agent-vm access ignores` marks that port as `moot`.

### Live and project ignores (`ignore` and `unignore`)

You can also suppress announcements for a refused destination without editing `config.toml`:

```bash
agent-vm access ignore <ID> --session <SID>           # suppress for this session (memory only)
agent-vm access ignore <ID> --session <SID> --project # also record for future launches in ~/.config/agent-vm/ignores.json
agent-vm access unignore <DEST>                       # remove session ignore and project record
agent-vm access unignore <DEST> --project             # remove project record only
agent-vm access unignore <DEST> --session-only        # remove session ignore only
```

- Ignoring never changes effective egress or `allowances.json`.
- Project ignore records live in `$HOME/.config/agent-vm/ignores.json` (keyed by canonical project path). A damaged file is named once, left untouched, and leaves announcements active.
- Run `agent-vm access ignores [--session ID]` to inspect adopted tool, project, and session ignores alongside any TLS ports already covered by grants.
- The session and project halves are independent: each is reported, and exit 1 means at least one failed.
- A running session keeps an adopted project ignore until relaunch.
- `--project` contacts no session.

## In-terminal access prompt

For interactive direct commands (`agent-vm run` / `agent-vm --` attached to a terminal), `agent-vm` prompts directly in the terminal on network denials:

- Keystrokes go to the prompt while guest output pauses in a buffer (the VM keeps running).
- Type your choice (`s` for session, `p` for project, `d` to deny) and press Enter.
- Disable with `AGENT_VM_NO_ACCESS_PROMPT=1`.

## macOS notifications

macOS bundles built with `./script/build/macos.sh` include `lib/AgentVMNotifier.app` to post Notification Center banners when a session refuses egress. Clicking a banner opens `agent-vm access` in your terminal (set `AGENT_VM_NOTIFY_TERMINAL` to `terminal`, `ghostty`, `wezterm`, or `alacritty`).

- Disable with `AGENT_VM_NO_NOTIFICATIONS=1`.
- Not posted over SSH, under `sudo`/root, on Linux, or in `--single-binary` builds.
