# Resource commitment

`--memory` (default `8` GiB) and `--cpus` (default `2`) set the **maximum ceiling** a VM can reach. Every fresh session boots at a smaller **boot commitment** (`512 MiB` RAM and `1` vCPU) and scales dynamically inside the ceiling.

```text
==> Boot image: the default boot image (512..=8192 MiB, 1..=2 vCPU)
```

## Memory scaling

An in-process monitor adjusts guest memory in 128 MiB steps between 512 MiB and `--memory`, keeping a headroom reserve of `max(2 GiB, 25% of used memory)` free so bursts (such as linkers or compilers) have room to allocate:

- **Growth** happens immediately when available memory drops below the reserve.
- **Shrinking** waits for ~10 seconds of sustained lower demand after prior changes settle.
- **Overcommit:** The guest kernel enables `vm.overcommit_memory=1`, so tools that reserve large virtual address space without touching it (such as `oxlint`) do not fail allocation. Touching more physical memory than `--memory` still triggers the guest OOM killer (exit `137`); raise `--memory` if needed.
- **Shared memory:** Guest `/dev/shm` is a default tmpfs sized at half of the boot commitment (256 MiB for a 512 MiB boot).

## CPU scaling

vCPUs scale between `1` and `--cpus`:

- Adds 1 vCPU after sustained saturation (>= 95% of active vCPUs across 10 observations, ~2 seconds).
- Removes 1 vCPU after sustained lower load (<= 85% of `C - 1` vCPUs across 5 observations, ~1 second).

## Observing resource changes

Scaling runs silently by default. Pass `RUST_LOG=agent_vm::resources=debug` to log memory and vCPU transitions on stderr.
