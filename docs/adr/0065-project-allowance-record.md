# ADR-0065: Project allowance record

## Status

Accepted.

## Context

Amends [ADR-0038](0038-config-dir-exposure-guard.md). Users need persistent project-scoped egress allowances that carry across sessions without widening unrelated projects, following a copied or cloned checkout, or letting a corrupted allowance file block every launch.

## Decision

### 1. Store format and project identity

Project allowances live in `$HOME/.config/agent-vm/allowances.json` as `{"v":1,"records":[{"project","path","destination","recorded_ms"}]}` with unknown fields rejected.

- `project` is the 64-hex lowercase SHA-256 of canonical `ProjectDir` bytes, and `path` must hash to `project` (used for orphan reporting). Non-UTF-8 project paths match no records without error.
- `destination` stores canonical `Allowance` config-grammar text so persisted records and `--allow-egress` share one meaning.

### 2. Trust verification and one-link guard

Readers verify `$HOME/.config/agent-vm` and `allowances.json` through `config_authority::authority_refusal` (owned by euid, not group- or other-writable, not a symlink, `nlink == 1`, max 1 MiB, retrying up to three times on `nlink == 0` rename). [ADR-0038](0038-config-dir-exposure-guard.md)'s exposure guard also refuses any launch when `allowances.json` inside a measured home has `nlink != 1` or fails `lstat` (other than `NotFound`).

### 3. Degrade on damage without healing

Readers take no lock and never create, repair, or rewrite `allowances.json`. Every unusable state other than absent (untrusted, newer `v`, oversized, damaged, unsettled) emits one notice and leaves only configured authority active. `doctor` prints the store summary and exits non-zero after printing all sections when the store is unusable.

### 4. Launch composition and coverage levels

At `SessionEgress::boot` (after socket publication and before egress notices), `EgressAuthority` loads the project's records (`effective = configured union recorded`). All derived views (policy rules, intercepted ports, TLS decision, request coverage, notices) use `effective`, except a recorded hostname under a host HTTP proxy is skipped with one notice rather than failing the launch.

`agent-vm access` keeps `Recorded` (syntactic, conservative `ProjectAllowances::covers` matching, returning false for cross-type CIDR/name matches, NAT64 projections, or mismatched name sources) distinct from `Applied` (confirmed by runtime policy revision per [ADR-0066](0066-live-egress-allowances-and-writer.md)).

## Alternatives

- **Host-wide or content-keyed allowances.** Rejected because grants would leak across projects or travel with `git clone`.
- **Auto-heal damaged files or fail launch on damage.** Rejected because healing authorizes unmeasured state, while failing launch locks out recovery.
- **Lock readers or store structured JSON destinations.** Rejected because locks write on read paths and separate grammars drift.

## Consequences

- Recorded hostnames enable host-wide TLS interception and UDP dropping on their ports at the next launch ([ADR-0037](0037-hostname-egress-allowances.md)).
- Trust follows [ADR-0040](0040-persisted-user-network-authority.md)'s boundary (immediate directory and file checked, with parent symlinks and ACLs out of scope).
