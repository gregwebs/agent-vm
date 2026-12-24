# ADR-0070: Dynamic resource commitment within `--memory` and `--cpus` ceilings

## Status

Accepted. Amended by [ADR-0094](0094-raise-boot-memory-floor-and-reserve-boot-zone.md): the boot memory formula and the guest low-memory reserve change.

## Context

`--memory` (`AGENT_VM_MEMORY_GIB`, default `8`) and `--cpus` (`AGENT_VM_CPUS`, default `2`) previously set fixed boot allocations. Coding agents are bursty: an idle prompt uses under 512 MiB and 1 vCPU, whereas builds and test suites need multiple vCPUs and several GiB. Fixed sizing forces a trade-off between starving bursts and pinning high host commitments across idle sessions.

`microsandbox` and `msb_krun` support live resize inside boot-time ceilings:
- **Memory (`virtio-mem`)**: boots at `boot_mib` and plugs/unplugs 2 MiB blocks within `[boot_mib, max_memory_mib]` in ~5-50 ms.
- **CPU (`virtio_msb_cpu`)**: enforces `1..=max_cpus` host-side immediately and onlines/offlines guest vCPUs asynchronously in ~5-30 ms.
- **Metrics (`microsandbox-metrics`)**: publishes `cpu_percent`, `memory_bytes`, `memory_available_bytes`, and `memory_limit_bytes` to shared memory at a requested 200 ms interval. Because the sampler sleeps for the interval before snapshotting, the interval is a request rather than a guaranteed rate.

## Decision

### Ceilings and boot commitment

- Every launch route (`tool`, `shell`, and `run` / `--`) boots at `boot_cpus = min(1, max_cpus)` and `boot_memory_mib = min(max_memory_mib, max(2048, max_memory_mib / 4))` and sets `metrics_sample_interval` to 200 ms.
- `agent-vm setup` keeps its fixed 1 vCPU / 512 MiB verification probe.
- `--memory 0`, `--cpus 0`, and `u32` MiB overflows fail during argument parsing (memory first) before runtime setup, exiting 125 on direct routes and 1 otherwise.

### Monitor and teardown lifecycle

- When `max_cpus > boot_cpus` or `max_memory_mib > boot_memory_mib`, the launcher spawns one in-process monitor task right after `Sandbox::create`.
- `LaunchTeardown` owns the sole handle to the task. Every teardown operation aborts and joins it first (bounded by a 2 s allowance added to each operation's deadline) so no resize runs against a stopping VM.
- Every 200 ms tick calls `all_sandbox_metrics_local` (which runs the SDK's catalog `SELECT`s) and calls `sandbox.modify()...apply()` only when the target changes.
- Memory is evaluated first and takes dispatch priority. Simultaneously admitted memory and CPU proposals combine into one live `apply()`.
- Repeated failing requests damp after the first immediate retry: later repeats wait `min(50, 5 * (attempts - 1))` ticks. Changed requests reset the count.

### Memory scaling policy

Linux does not pause page faults waiting for `virtio-mem`, so the guest retains a 2048 MiB reserve to absorb bursts across the reaction chain (~0.8 s for poll, sample, apply, and plug).

1. When `memory_available_bytes <= memory_limit_bytes`, compute `used_mib = ceil((memory_limit_bytes - memory_available_bytes) / MiB)`.
2. Compute `headroom_mib = max(2048, used_mib / 4)` and `desired_mib = clamp(round_up_128_mib(used_mib + headroom_mib), boot_memory_mib, max_memory_mib)`.
3. **Scale-up**: immediate (1 tick) whenever `desired_mib > current_target_mib`, superseding any shrink.
4. **Scale-down**: requires `desired_mib < current_target_mib` for 50 consecutive ticks (nominal 10 s) and exact convergence (`memory_limit_bytes == current_target_mib`).
5. Missing or invalid `memory_available_bytes`, `memory_available_bytes > memory_limit_bytes`, equal demand, or metrics errors hold the target and reset the shrink counter.

### CPU scaling policy

CPU rate math converts raw `f32` bits into a conservative tenths interval `[floor(10r), ceil(10r)]` so `94.999%` cannot round into saturation and `85.001%` cannot round into low load.

1. **Scale-up (`C -> C + 1`, up to `max_cpus`)**: lower endpoint `>= C * 950` (95%) for 10 consecutive distinct observations (nominal 2 s), then resets.
2. **Scale-down (`C -> C - 1`, down to `1`)**: upper endpoint `<= (C - 1) * 850` (85%) for 5 consecutive distinct observations (nominal 1 s), then resets.
3. **Distinct observations and eligibility**: duplicate runtime timestamps are ignored. Gaps, non-running lifecycle (`pause_state()` lazily probed with a 50 ms timeout and 1 s TTL), timestamp regressions, and `0.0` readings (ambiguous between zero delta and an absent rate) reset both runs. A streak of 100 consecutive regressed polls re-anchors the high-water timestamp.
4. **Corrective recovery**: CPU maintains an independent outstanding-demand record so rate-independent corrective recovery does not clear unmet demand or its deadline until enforcement moves or genuine new demand evidence arrives.

### Authority, recovery, and formal verification

- Only a valid `resize_status.enforced` receipt updates accepted authority. Any error or unusable receipt switches that axis to `Recovering`, rebasing decisions on the observed live limit.
- A changed-target request while recovering first persists a distinct `NextStart` configuration seed (`memory_recovery_seed` or `cpu_recovery_seed`) before live `apply()`. This defeats SDK saved-config equality without bouncing live allocation. At most one prepare plus one live `apply()` run per tick.
- `crates/agent-vm/src/resources.rs` proves the pure sizing, memory hysteresis, recovery-baseline, recovery-seed, CPU-rate, and CPU-policy functions in `verus!` ([ADR-0018](0018-machine-checked-boundary-contracts.md)).

## Alternatives

- **Shelling out to `msb metrics` and `msb modify` at 5 Hz**: rejected due to subprocess and SQLite overhead.
- **256 MiB boot floor or `max(256 MiB, used / 4)` cushion**: rejected because startup and linker bursts (0.63-4 GiB/s) OOM-kill before `virtio-mem` finishes plugging.
- **Jumping to ceiling or busy-only cushion**: rejected because alternating idle/busy sessions would churn the full ceiling or OOM on the first burst.
- **Polling faster than 200 ms**: rejected because the host residency walk already costs ~11.5 ms per tick at 1 GiB.
- **Fractional vCPU floor**: rejected because the runtime requires integer `u8 >= 1` and idle vCPUs sleep at ~0% host CPU.
- **Observation-only recovery or live seed bounce**: rejected because SDK equality suppresses plain retries after failed shrinks, and live shrinks risk OOM.
- **Treating `modify` errors as no-ops**: rejected because live mutation precedes fallible persistence.

## Consequences

- Default launches set an 8 GiB / 2 vCPU ceiling and boot at 2048 MiB / 1 vCPU. Once memory use begins, the target commits at least 2176 MiB (clamped by `--memory`). `virtio-mem` allocates host pages on touch, though freed guest pages keep partial host RSS.
- Boot notices print `<boot>..=<max>` when adjustable or a single number when fixed. Live transitions log only at `tracing::debug!` (`agent_vm::resources`).
- `virtio-mem` and `msb-cpu` (for `--cpus >= 2`) each consume one virtio-IRQ device slot.

### Accepted limits

- All dwell periods are nominal observation counts, not wall-clock or OOM-safety guarantees.
- Guests publishing exact `0.0` CPU cannot scale down under demand policy.
- A failed shrink whose `memory_limit_bytes` never converges holds at 50 ticks. An `Accepted` growth whose configured limit lags waits until demand or baseline moves.
- An interrupted `NextStart` recovery seed persists in a retained sandbox record and can alter the starting floor of that record on restart. The 2048 MiB / 1 vCPU boot floor applies to fresh launches.
- Guest `/dev/shm` sizes to half of boot memory (~1 GiB) and does not grow with `virtio-mem`. `/tmp` sits on the overlay root and does not share this limit.
- `memory_host_resident_bytes` measures boot RAM only and undercounts plugged memory, so the monitor and notices never use it.
- Live multi-step CPU climbs (`1 -> 2 -> 3 -> 4`) and native CPU shrink have not been observed on a real VM (only `1 -> 2` CPU steps and live memory growth were observed natively). Multi-step and shrink CPU behavior rests on deterministic injected-observation tests.
