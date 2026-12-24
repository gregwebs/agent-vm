# ADR-0094: Raise the boot memory floor and reserve the boot zone

## Status

Accepted. Amends [ADR-0070](0070-dynamic-resource-commitment.md).

## Context

A guest whose boot zone fills while the Movable zone still has free pages can
invoke the OOM killer during a host-mount `readdir` even with file cache
available. Reproduced on aarch64 with a 2 GiB cache, 2.2 GiB anonymous memory,
and `find` on a host mount:

- 512 MiB boot with the default `lowmem_reserve_ratio` of 256 OOM-killed
  `find` in `fuse_readdir_uncached` with 412 MiB of anonymous memory in the
  boot DMA zone.
- Sizing alone at 2048 MiB boot still OOM-killed the same way with 1.88 GiB of
  anonymous memory in DMA.
- A reserve ratio of 16 alone passed, and both changes together passed.
- On x86_64 the boot RAM is in DMA32, not DMA. The scalar
  `sysctl.vm.lowmem_reserve_ratio=16` sets only the first zone entry
  (`16 256 32 0`), leaving DMA32 at 256. The quoted array
  `sysctl.vm.lowmem_reserve_ratio="16 16 16 16"` sets every zone.

## Decision

- Every launch route sets `boot_memory_mib = min(max_memory_mib, max(2048 MiB, max_memory_mib / 4))`
  and `boot_cpus = min(1, max_cpus)`.
- The guest kernel command line sets
  `sysctl.vm.lowmem_reserve_ratio="16 16 16 16"` next to
  `sysctl.vm.overcommit_memory=1` in `agent_kernel_cmdline`.
- The sizing decision and its bound are proved in `resources.rs`. Tests and
  docs that assumed a 512 MiB boot commitment follow the new formula.

## Consequences

- An 8 GiB ceiling boots at 2048 MiB. A ceiling above 8 GiB boots at a quarter
  of the ceiling. Ceilings at or below 2 GiB are fixed-size because the boot
  commitment equals the ceiling.
- The default `/dev/shm` is 1 GiB instead of 256 MiB because it is half the
  boot commitment.
- The boot zone holds a larger reserve, so user processes can reach OOM
  slightly earlier when the ceiling is full.
- The fork carries the lowmem reserve as an upstream feature until merged;
  see [microsandbox fork inventory](../operations/microsandbox-fork.md).
