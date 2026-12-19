# Egress

Guest outbound network access is denied by default. You can grant access with CLI flags, `[network]` in config files, a declared tool's `network_requests`, `[egress_sets]`, or live allowances via `agent-vm access`.

## Allowance grammar

| Form | Example | Scope |
|---|---|---|
| IP or CIDR | `192.0.2.7`, `10.0.0.0/8`, `2001:db8::/32` | Any transport and port |
| Transport + IP/CIDR | `tcp://10.0.0.0/8`, `udp://2001:db8::/32` | Selected transport, any port |
| IP/CIDR + port | `tcp://192.0.2.7:443`, `[2001:db8::7]:22`, `udp://[10.0.0.0/8]:53` | Selected port (1-65535) |
| Hostname | `api.example.com`, `tcp://api.example.com:8443` | Exact TLS hostname on intercepted ports |
| Egress set | `set:corp`, `set:home:corp` | Expands an `[egress_sets]` entry |

### Hostname allowances and TLS interception

- A hostname allowance matches one exact ASCII DNS name over TLS, verified by TLS SNI and the runtime's DNS cache. Plain HTTP and UDP are not supported by hostname allowances.
- Port 443 is intercepted whenever a launch uses credentials, hostname allowances, or published ports. Adding `tcp://HOST:PORT` adds `PORT` to the launch's intercepted set for all bare hostname allowances.
- Guests that pin certificates or ignore the microsandbox CA fail on intercepted ports.
- Hostname allowances cannot be enforced through a host HTTP proxy (`HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY`); launches that combine both are refused.

## Persisted grants and egress sets

Put persistent grants in `[network]` in your user config, project config, or an `allow = true` source:

```toml
[egress_sets]
corp = ["10.20.0.0/16", "registry.corp.example", "tcp://10.20.0.5:8443"]

[network]
allow_lan = true
allow_egress = ["api.example.com", "set:corp"]
```

- CLI boolean flags (`--allow-internet-egress`, `--allow-lan`, `--allow-host`) override persisted booleans.
- CLI `--allow-egress` entries union with persisted `allow_egress`.
- Declaring an `[egress_sets]` table grants nothing until referenced with `set:NAME` (or `set:ALIAS:NAME` from project config or CLI).

## Tool and image network requests

- **Tool `network_requests`:** Every hostname in a declared tool's `network_requests` (and its `tools` closure) becomes a `tcp://HOST:PORT` allowance when that tool launches. See [default-tool-network-requests.md](../default-tool-network-requests.md) for the starter templates' hosts.
- **Image `org.agent-vm.network-requests.*` labels:** Read from the boot image's OCI labels and printed once per image reference (and again only when labels change). Image labels are informational only and never grant egress.

## Inspecting effective egress

Run `agent-vm access egress` to see what a running session in this project can reach right now:

```bash
agent-vm access egress
agent-vm access egress --session 3f9a12c4   # required when multiple sessions run
```

```text
Session 3f9a12c4 (policy rev 2)
DESTINATION          PORTS    VIA            SOURCE                   STATUS
api.anthropic.com    443      set:anthropic  persisted grant          applied
203.0.113.10/32      tcp:443  -              session allowance        applied (rev 2)
internet (public)    all      -              --allow-internet-egress  applied
DNS: any name, via --allow-internet-egress
Narrowed by: credential rules; GitHub repos gregwebs/agent-vm
```

- `STATUS` is `applied`, `applied (rev N)` (from a live policy update), or `queued` (accepted while booting).
- `Narrowed by:` notes credential and GitHub repository restrictions, which only narrow allowed destinations.
- Effective egress is queried live from the running launcher; when no session is running, run `agent-vm access allowances` to view saved project allowances.

## Live and project allowances (`allow` and `revoke`)

Use `agent-vm access allow` to grant a destination seen in `agent-vm access`:

```bash
agent-vm access allow <ID> --session <SID>           # this session only (memory only)
agent-vm access allow <ID> --session <SID> --project # this session and future launches here
```

- Project allowances are stored in `$HOME/.config/agent-vm/allowances.json`, bound to the canonical project path. Moving or copying a directory does not carry its allowances.
- Live changes apply only to the targeted session; running sibling sessions pick up new project allowances on relaunch.
- A live grant cannot add a new TLS-intercepted port to a running VM; with `--project`, it is saved for the next launch instead.

Revoke allowances with `agent-vm access revoke`:

```bash
agent-vm access revoke <DEST>                    # revoke session + project allowance
agent-vm access revoke <DEST> --project          # remove project record + project live grant
agent-vm access revoke <DEST> --session-only     # remove session memory grant only
```

Revocation blocks new connections if no other rule (such as `--allow-egress` or `[network]`) still permits the destination. Already-open TCP connections remain open until closed or the session stops.

## Inbound ports (`--publish` and `--auto-publish`)

- `-p HOST_PORT:GUEST_PORT` (or `BIND:HOST_PORT:GUEST_PORT`, default bind `127.0.0.1`) forwards a guest TCP port to the host. The guest service must listen on `0.0.0.0` or `MSB_NET_IPV4`.
- `--auto-publish` polls every ~2 seconds and mirrors all guest TCP listeners (including guest loopback services) onto host `127.0.0.1`. Only use `--auto-publish` when you intend to expose all listening services inside the guest to your host loopback interface.
