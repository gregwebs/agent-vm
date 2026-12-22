# microsandbox fork inventory

Every feature `gregwebs/microsandbox` carries on top of upstream
`superradcompany/microsandbox`, sorted by
[ADR-0093](../adr/0093-prefer-upstream-mechanisms-over-fork-patches.md).
Update this table on each re-apply.

- **Fork baseline:** v0.7.13 + 63 commits (`vendor/microsandbox` at `8dce176c`).
- **Next target:** v0.8.7.

## Buckets

- **drop**: upstream has it, or `agent-vm` no longer uses it. Leave it out of the re-apply.
- **adapt**: upstream solves the need differently. Switch `agent-vm` over, then drop.
- **upstream**: generally useful. Carry it until an upstream PR merges.
- **carry**: specific to `agent-vm`, or upstream declined it. Re-apply each release.

## Features

| Feature | Fork commits | Bucket | Upstream state (v0.8.7) | agent-vm dependency |
|---|---|---|---|---|
| Location-scoped placeholder refusal | `58d335e6` | **adapt** | Declined (#2218). Sandbox-wide passthrough by host shipped (#2395). | Set passthrough to the egress allowlist, at launch and on live approval. |
| File-backed rotating secrets | `4a7377d9` | **upstream** | Push-only rotation through `modify` plus the host secret store (v0.8.5). No file source. | `host_credential.rs`, ADR-0010. Offer as `SecretSource::File`. |
| Origin-scoped header credentials | `b502a9fa` | **upstream** | Placeholder substitution limited to named header fields (#1639). No header injection without a placeholder. | `credential_resolver.rs`, `launch_credentials/injection.rs`. Guest never holds a placeholder. Propose as a separate secret mode. |
| Named credential in secret denials | `024be205` | **upstream** | Custom deny responses exist. The refused credential is not named. | `secret_deny_message` in `launch_credentials/injection.rs`. |
| Fail-closed TLS request interception (host hook) | `13f8c17a` | **carry** | Has `intercepted_ports` and strict hostname TLS. No request hook. | `intercept_hook.rs`, `harness/egress_mutations.rs`. |
| Outbound extension seams + host `CONNECT` proxy | `714d3b75` | **carry** | CONNECT proxy auth merged (#1868, #1914). Extension seams absent. | Underpins interception and the host proxy. |
| Ambient host HTTP proxy discovery | `e9e3da16`, `3de654a5` | **upstream** | Open PR #1952. | `host_cli.rs`, `doctor.rs`. |
| Live network policy replace | `ddf0500c` | **upstream** | No live network modification. | `session_control/mutations.rs` (`update_network_policy`), ADR-0057. |
| Egress refusal sandbox log (`network.log`) | `7ce3af98` | **upstream** | Absent. | Followed live as `LogSource::Network`, ADR-0060. |
| Auto-publish guest LISTEN sockets | `012c607c`, `921cff92`, `1a91e511`, `5c3985ea` | **carry** | Absent. #2103 (in-band relay) touches the same relay code, so expect conflicts. | `network.rs`, `run.rs`. Relay broadcast and loopback forwarder are internal to it. |
| Fork protocol messages (generation 10) | `46df17f3` | **carry** | Upstream protocol generation moves on. Re-number on each re-apply. | Carries auto-publish and live-policy messages. |
| `StdinFilter` hook on interactive attach | `27fcebc5` | **drop** | Absent. | **No caller in `agent-vm`.** |
| Preserve guest termination signal | `9652958a` | **upstream** | Absent (`TerminationSignals` in `cli/image.rs` is unrelated). | `direct_pty.rs`, `session_runner/stream.rs`, ADR-0053. |
| One shared terminal input budget | `98fe7872` | **upstream** | agentd has its own `bulk_input_budget`. The SDK side is absent. | Direct commands, ADR-0052. |
| Reset `SIGPIPE` in PTY exec children | `d6ef20bf` | **upstream** | Go FFI fix only (#2249). | Guest tools under PTY. |
| Default guests to memory overcommit | `fbe0b120` + tests | **upstream** | Absent. | oxlint and other large-mapping tools. |
| Refuse writable binds of sandbox dirs; state-root guard | `154cfd0e`, `61c6ce66` | **upstream** | Absent. | Mount safety. |
| Idle activity excludes fs maintenance | `c3afab50` | **upstream** | Absent. | Idle detection. |
| Wake log followers on append | `4e5c5fe0` | **upstream** | Rotated-log reads fixed (#2220). Wake-on-append absent. | Live `network.log` follow. |
| Exclude residency scans from CPU pairing | `25c29e17` | **upstream** | Absent. | Metrics. |
| agentd provenance, Windows gate, lint/CI | `5b8c7da4`, `1f252161`, `d1192fb8`, etc. | **drop** where merged | Stale-agentd refusal (#2053) and all-targets lint (#1982) merged. | CI only. Keep what is fork-specific (KVM hosted runners). |
| libkrunfw kernel patches | `442b2e06` | **carry** | Upstream now uses published libkrun 0.1.48 (#2422). Re-check whether patches are still needed. | Guest kernel. Diff against libkrun 0.1.48 in the v0.8.7 re-apply; drop what it includes. |

## Per-release checklist

1. Re-apply **carry**, **upstream** and **adapt** (until switched) rows onto the release tag.
2. For each **upstream** row, check whether its PR merged. If so, move it to **drop**.
3. Diff the release's changelog for new overlap with any row.
4. Bump `verify_official_identity` and the CI provenance checks.
