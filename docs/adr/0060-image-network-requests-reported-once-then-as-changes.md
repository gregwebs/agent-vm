# ADR-0060: Image network requests reported once per reference, then as changes

## Status

Accepted.

## Context

OCI boot images carry `org.agent-vm.network-requests.image.<component>` and `…agent.<agent>` labels describing destinations the image expects. These labels never grant egress authority. Because an image's labels rarely change between launches, printing every unmet label on every boot would repeat unchanged noise.

## Decision

### 1. Report unmet requests across all groups

Before boot, the launcher checks all `image.*` and `agent.*` label groups against the launch's grants using a lookup-free coverage check, without filtering by the launched tool. Coverage hides covered requests on a first report and covered additions on a change report, never removals or ignored-label lines.

### 2. Bounded label intake

At most 64 valid `image.*` and `agent.*` keys in byte order are evaluated per image. Excess keys and unrecognized keys under the prefix are counted (never named), reported once, and re-reported only when counts change or partial coverage applies. Local rootfs/disk images carry no labels.

### 3. Per-group display baseline

The launcher maintains `<state_root>/image-network-requests.json` (`0600`, strict version-1 JSON, atomic replace, no lock) keyed by canonical selected reference (or `"the default boot image"` for the default tier). Each group records its full request set (covered entries included) as of the last launch that printed a line for *that group*:

- A group with no recorded set prints its unmet requests.
- A group with a recorded set prints unmet additions (`+`) and all removals (`-`).
- A group's recorded set updates if and only if that group printed a line. Covered changes remain pending until a launch fails to cover them.
- A vanished recorded group prints its removals and keeps `[]`, so reappearance reports as `+`.

### 4. Non-authoritative store bounds and `doctor`

The store holds at most 256 references (LRU eviction), 8 MiB encoded size, and 128 groups per entry (dropping empty vanished groups first). Damaged regular files report in full and rewrite. Non-regular paths (symlinks, directories, FIFOs, sockets, devices) are never replaced and cause full reports on every launch.

`agent-vm doctor` reads cached `msb` metadata (`manifests/<sha256(ref)>.json`) directly with bounded, no-follow I/O (creating no directories or locks) to display the current unmet picture.

## Alternatives

- **Report every launch or key on booted digest.** Rejected because it repeats unchanged notices across launches or moving tags.
- **Filter `agent.<tool>` by the launched tool.** Rejected because renamed or wrapper tools miss their group.
- **Advance the baseline on quiet launches or across all groups.** Rejected because it silently swallows additions the user never saw.
- **Track per-request visibility instead of per-group.** Rejected because it loses removals of hosts that were covered on first sight.

## Consequences

- Steady-state image requests appear once per reference, and moving tags surface only net deltas.
- Accepted limits: requests covered when a group first printed (or added alongside another visible change) are recorded silently, so later removing their grant does not re-announce them at launch (`doctor` shows them). A non-regular store path disables suppression, and any writer to the user's state root can suppress notices without changing exit status.
