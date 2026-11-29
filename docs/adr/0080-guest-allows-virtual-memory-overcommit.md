# ADR-0080: The guest allows virtual-memory overcommit

## Status

Accepted and implemented in **0.8.7**
([#763](https://github.com/gregwebs/agent-vm/issues/763)), through the fork
[gregwebs/microsandbox#133](https://github.com/gregwebs/microsandbox/pull/133).
Relates to [ADR-0070](0070-dynamic-resource-commitment.md), whose policy this
leaves unchanged.

## Context

`oxlint` 1.72.0 on Node v22 aborts in any real TypeScript project inside a guest:

```text
thread 'tokio-rt-worker' panicked at crates/oxc_allocator/src/pool/fixed_size.rs:112:67:
called `Result::unwrap()` on an `Err` value: ()
Aborted                                   # exit 134 (SIGABRT)
```

oxc's fixed-size allocator maps 6442455040 bytes of private anonymous address
space per worker thread — 4 GiB plus 2 GiB of alignment slack plus one page —
touches only part of it, and unwraps the result.

The guest kernel ran with `vm.overcommit_memory = 0`. In that mode Linux refuses a
single mapping larger than present RAM plus swap with `ENOMEM`, whether or not a
page is ever touched. The guest has no swap, and its `MemTotal` is the memory
currently plugged, so a 6 GiB mapping was refused at every point in a session: at
the 512 MiB boot commitment, at a settled session's ≈ 2.3 GiB, and under
`--memory 8`, because the heuristic compares against present memory, not the
ceiling.

The ADR-0070 monitor cannot repair this: a refused mapping never becomes resident,
so the monitor sees no demand and never raises the target. `--memory` alone does
not help either.

A/B, macOS Darwin arm64, 2026-11-28, one stale 0.8.1 launcher, guest kernel
6.12.113 and the default image. The treatment runtime was a **prototype** build,
not the final source; `oxlint` ran on
`tiny-desk-splitter/concert-tracker/frontend`.

| runtime | guest `vm.overcommit_memory` | `MemTotal` | `oxlint` |
|---|---|---|---|
| vendored `msb` at `25c29e17` | `0` | 491196 kB ≈ 480 MiB | panic, exit 134 |
| prototype adding `sysctl.vm.overcommit_memory=1` | `1` | 491196 kB ≈ 480 MiB | `Found 0 warnings and 0 errors.`, exit 0 |

## Decision

A normal fresh boot defaults to `vm.overcommit_memory = 1`. The vendored runtime's
`agent_kernel_cmdline` (`vendor/microsandbox/crates/runtime/lib/runner/vm.rs`)
appends `sysctl.vm.overcommit_memory=1` to the guest kernel command line for every
huge-page policy and every agent transport profile. Linux applies `sysctl.*` boot
parameters just before it starts init, so the policy holds before agentd or any
workload runs.

There is no launch option: the command line stays internal, and no workload needs
mode 0. ADR-0070 is unchanged — growth still follows touched memory through
`MemAvailable`, and the boot floor, the ceiling and the monitor are untouched. Only
the two forks carry the change; there is no upstream Microsandbox pull request.

## Considered options

- **Plug above the largest expected mapping at boot.** Rejected: it spends
  plugging and host commitment on every session, including ones that never lint,
  and only moves the cliff to the next larger mapping.
- **Document the limit and lint on the host.** Rejected: it keeps a panic that
  reads as a broken tool, and blocks a guest push.
- **Strict accounting (`vm.overcommit_memory = 2`).** It refuses more, not less.
- **A per-launch option to select the mode.** The command line stays internal, no
  workload needs mode 0, and a flag would be public surface nothing exercises.
- **Detect `ENOMEM` or an OOM kill and pause the guest while memory grows.** A
  refused mapping produces no signal the monitor can observe, and the guest's OOM
  killer offers no pause point to act on.

## Consequences

- **An oversized mapping that used to fail immediately can now succeed.** If the
  program then touches more than the guest can get — more than the `--memory`
  ceiling, or more than growth can supply in time — it may trigger the guest OOM
  killer. That killer may choose another process, such as the agent's `node`; a
  process killed by `SIGKILL` typically surfaces as exit 137 and its lost state is
  not recovered. Raising `--memory` may help, and is not a promise.
- A program that probed free memory by attempting one huge allocation no longer
  gets a refusal as its signal.
- **A boot default, not a lock.** Guest root (`--root`) or a custom init can change
  the mode after boot.
- **Only fresh boots take it.** Sandboxes already running when the runtime is
  upgraded, and full memory snapshots taken before the change, keep the policy they
  booted with.
- **The host debug override still wins.** `MSB_KRUN_KERNEL_CMDLINE` is appended
  after the runtime's words and can override them, so proof runs leave it unset.
- **Replacement kernels keep their own default.** A kernel supplied through
  `MSB_LIBKRUNFW_PATH` that does not honour `sysctl.*` boot parameters is not
  changed by this.
- **Guest `MemTotal` is observed, never derived from the request.** `msb_krun_arch`
  places a 16 MiB low RAM region plus the requested region after the kernel image,
  so an x86_64 guest was observed at 529100 KiB for a 512 MiB request, above it; on
  arm64 the layout is contiguous and observed 491288 KiB. No fixed figure is
  promised.
- **No agent-vm `e2e.sh` row was added.** The live evidence is the fork's SDK
  integration test on its KVM lane; a boot default is not a row in the
  superproject's manual VM suite.
