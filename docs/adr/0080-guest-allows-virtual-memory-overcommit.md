# ADR-0080: The guest allows virtual-memory overcommit

## Status

Accepted.

## Context

Tools such as `oxlint` (`oxc_allocator`) reserve ~6 GiB of private anonymous virtual address space per worker thread while touching only a small fraction of those pages. With Linux's default `vm.overcommit_memory = 0` and no guest swap, the kernel rejects any single mapping larger than present guest RAM (`MemTotal`, ~480 MiB at boot when this ADR was written; ~2 GiB with the current 2048 MiB boot floor) with `ENOMEM`. Because failed mappings never touch pages, [ADR-0070](0070-dynamic-resource-commitment.md)'s memory monitor sees no demand and never grows memory.

## Decision

Fresh guest boots default to `vm.overcommit_memory = 1` and `vm.lowmem_reserve_ratio = 16` for every zone. The vendored runtime's `agent_kernel_cmdline` (`vendor/microsandbox/crates/runtime/lib/runner/vm.rs`) appends `sysctl.vm.overcommit_memory=1` and `sysctl.vm.lowmem_reserve_ratio="16 16 16 16"` to the guest kernel command line across all huge-page policies and transport profiles, so Linux applies them before `init` or any workload starts.

No CLI option exposes mode `0`, and [ADR-0070](0070-dynamic-resource-commitment.md)'s dynamic memory monitor remains unchanged.

## Alternatives

- **Pre-plug above the largest expected mapping at boot**: rejected because it wastes host memory commitment on every session and breaks on the next larger mapping.
- **Strict accounting (`vm.overcommit_memory = 2`)**: rejected because it refuses even more virtual allocations.
- **Expose a per-launch kernel-mode flag**: rejected because no workload requires mode `0`.
- **Pause the guest on `ENOMEM` to plug memory**: rejected because refused virtual allocations emit no signal the host monitor can intercept.

## Consequences

- Large sparse virtual address reservations succeed without failing boot-time RAM heuristics.
- If a workload actually touches more pages than `--memory` allows or faster than `virtio-mem` can plug, the guest OOM killer terminates a process (`SIGKILL`, typically exit 137).
- Programs that probe available RAM by attempting a huge allocation receive success instead of `ENOMEM`.
- Only fresh boots receive the setting; `MSB_KRUN_KERNEL_CMDLINE`, custom kernels (`MSB_LIBKRUNFW_PATH`), or guest root can override it.
