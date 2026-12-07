# Resource commitment

How the memory and CPU commitment follows the guest.

`--memory` and `--cpus` set the **resource ceiling**: the maximum vCPU and
memory capacity the VM may ever use. Every launch boots at the **boot
commitment** instead — `1` vCPU and `512 MiB`. `agent-vm setup` verifies the
runtime with the same `512 MiB` / `1` vCPU shape.

Memory is then a live **memory commitment**. An in-process monitor polls every
200 ms and moves the target in 128 MiB steps between the 512 MiB floor and the
`--memory` ceiling, keeping `max(2 GiB, 25% of the guest's used memory)` free. That
cushion is a reserve, not a margin on use: a compiler or linker faulting pages can
consume several hundred MiB inside one poll, so a level that tracked use would be
spent before the next target landed. A session therefore commits at least 2176 MiB
(2.125 GiB, ≈ 2.1 GiB) once it uses anything at all — ≈ 72–73% below the ceiling, and
not the 512 MiB floor: 2176 MiB for use up to 128 MiB, 2304 MiB (2.25 GiB) at the
≈ 141 MiB of residual use a settled guest has. `2048 MiB` alone is only the formula's
zero-use floor, which no live session reaches. `--memory` clamps the reserve just like
any other target
(so at `--memory 1` or `--memory 2` the commitment sits at the ceiling from the
first usable tick):

- **Growth is immediate**, on the first tick that needs it — including while an
  earlier shrink is still settling.
- **Reclamation waits.** Shrinking needs 50 consecutive lower-demand ticks (a
  nominal 10 s) *and* a memory limit that has already converged to the current
  target, so a busy settle period cannot be mistaken for idleness.
- **A tick without usable availability holds the commitment.** That covers early
  boot, an image without `virtio-balloon`, and the brief window after a shrink
  where the runtime can report more available bytes than the new limit. Missing
  availability is never substituted with another field.
- Both the poll period and the dwell are nominal: the interval *requests*
  samples and guarantees neither the rate nor their freshness. The reserve gives an
  allocation burst room to land but cannot guarantee it: a burst that consumes more
  than the reserve inside one reaction chain (roughly `2 GiB` per `0.8 s`) can
  still outrun the monitor, and the guest's own OOM killer is what decides then.

**Address space is not memory.** The guest kernel allows virtual-memory
overcommit (`vm.overcommit_memory=1`), so a program may map more address space
than the guest currently has: `oxlint`, for example, maps about 6 GiB per worker
thread. Only the pages it touches use memory, and those drive the commitment
above. A program that touches more than the guest can get may therefore meet the
guest's OOM killer (`Killed`, typically exit 137) instead of an allocation
error; raising `--memory` may help. See
[ADR-0080](../adr/0080-guest-allows-virtual-memory-overcommit.md).

Transitions are silent by default: they emit `debug` events under the
`agent_vm::resources` target, which the launcher's default `warn` filter hides, and
they never print a notice or fail the session. They are also the only way to see
what the controller did, so `RUST_LOG=agent_vm::resources=debug` shows them on the
same stderr stream as the rest of the launcher's tracing — including any failure
events, which name their stage and cause. A transient metrics or modify failure is
retired on a later tick by the controller itself and does not end the session;
repeated identical failures are retried on a bounded backoff rather than every
tick.

vCPUs scale too, within `1..=--cpus`. The same monitor grows the commitment by one
vCPU on the **10th consecutive distinct observation** at `C x 95%` and shrinks it by
one on the 5th at `(C-1) x 85%`. These are dwell in distinct observations, not
deadlines: a duplicate row neither counts nor resets, so the nominal 2 s / 1 s
lengthen with a slower publication period, while a gap, an absent or published-zero
rate, or an unusable lifecycle resets the run. A zero or unusable rate resets it on
any row (duplicate included) and at any cache age, so a run never survives behind a
fresh lifecycle reply. A published `0.0` is ambiguous — a
computed zero delta or the encoding of an absent rate — so it makes no demand
decision: a guest publishing exactly zero is **not** reclaimed by demand policy,
while a small positive rate can be. Lifecycle eligibility is a 1 s cache with a
50 ms query bound, refreshed only when CPU work needs it and never on the memory
dispatch path; it detects a pause **that a probe observes**, so a pause and resume
wholly inside one 1 s TTL is undetectable, and it is not a pause fence: a row
captured before a pause, or a request delivered after it, can race, and the next
receipt resolves that race (a usable receipt confirms, an error enters Recovering
with the evidence reset and no rollback claim). The epoch high-water never
decreases; only 100
consecutive regressed polls (20 s nominal) re-anchor it, and that re-admits at most
one previously consumed row per correction streak; it assumes one
monitor owns the slot, host-UTC samples and corrections coalescing inside that
window — uptime and vCPU time are not row identities. After an ambiguous outcome
the controller re-confirms the last accepted CPU from a usable receipt even during
a run of zero rates, and a retained sandbox record can start at a reseeded vCPU
count: `1 vCPU` at boot is a fresh-launch guarantee.

The 512 MiB boot applies to a **fresh launch**. A sandbox record retained from an
earlier session can request a different memory at its next start: a recovery
reseed (below) persists a next-start memory that survives the launcher.

The boot notice prints each axis as `<boot>..=<max>`, or as the single maximum
when the two are equal:

```
==> Boot image: the default boot image (512..=8192 MiB, 1..=2 vCPU)
==> Boot image: example/app:dev (from command line; 512..=4096 MiB, 1 vCPU)
```

`--memory 0`, `--cpus 0` and a `--memory` whose MiB value overflows `u32` are
refused before anything runs: no image build, no runtime unpack, no project
state. Guest `/dev/shm` is a default-sized tmpfs, so it holds half the **boot**
memory.
[ADR-0070](../adr/0070-dynamic-resource-commitment.md) has the mechanism.
