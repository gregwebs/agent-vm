# Approved images and the pin store

Inspecting project image approvals and migrating from a v1 host-wide pin store.

## Inspecting approved images

`agent-vm image pins` lists this project's approved images across all platforms (offline, read-only):

```console
$ agent-vm image pins
REFERENCE	PLATFORM	DIGEST	REVISION	ROLES	UNRESOLVED
registry.example/team/app:dev	linux/arm64	sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa	7	boot	output
```

- Output is tab-separated, sorted by canonical reference then platform.
- `DIGEST` is the approved child digest; `REVISION` is an opaque global approval token.
- `ROLES` and `UNRESOLVED` show `boot`, `output`, `boot+output`, or `none`. An approval is retired only once both roles are known absent.
- This command prints full registry references to stdout (diagnostic logs keep them redacted). Exits `0` when empty or valid, `1` if the pin store is damaged or unreadable, and `2` on extra arguments.

`agent-vm doctor` summarizes host-platform approvals in one line without printing private references:

```text
active images: boot=recorded, output=not recorded, unclaimed=2 [<pin-store path>]
```


## Upgrading from host-wide approvals

`agent-vm` stores image approvals per project (version 2). If an older host-wide version-1 `$HOME/.config/agent-vm/image-pins.json` exists, OCI image commands refuse until you move it aside.

Close every running `agent-vm` session, move `$HOME/.config/agent-vm/image-pins.json` into a backup directory such as `~/.config/agent-vm/v1-archive/`, and copy `default-image.json` there if present (leaving the live `default-image.json` in place so the host default is preserved across the upgrade), then relaunch. Each project pins images afresh on its next launch, so mutable tags may resolve to newer content.

If `image-pins.json` has a non-null `pending_default` (from an interrupted `image set-default`), finish it once with `agent-vm 0.7.38` first, or move both `image-pins.json` and `default-image.json` into `v1-archive/` to accept resetting the host default as well.

To inspect previously approved digests from a backup copy:

```sh
jq -r '.pins[] | "\(.reference)  \(.manifest_digest)"' ~/.config/agent-vm/v1-archive/image-pins.json
```

If you need to return to a v1 release, close every `agent-vm` session, back up any existing v2 `image-pins.json` (and `default-image.json`), and move the archived pair back into `~/.config/agent-vm/`.

Find one project's records with `printf %s "$(pwd -P)" | shasum -a 256` run in
that project.

## Images cached before microsandbox v0.8

The SDK records how each cached image arrived and boots only anonymously pulled
or locally built and imported ones without going back to the registry. Older
entries record nothing, so the first launch after upgrading needs:

| Image | What happens |
|---|---|
| Registry image | Fetched again by its approved digest. Needs registry access once. |
| `--dockerfile` or project Dockerfile | Exported from Docker and published again. |
| `image build --tag`, `image import` | The launch fails. Run the same command again. |

`agent-vm` never marks an old entry as local on its own: nothing proves it was
not pulled with credentials. Images pulled with credentials need their registry
at every launch.

## Cache entries overwritten by an archive

An imported archive can name itself `repo@digest` and overwrite that cache
entry. The next launch restores the approved content, and the record of how it
arrived, from two directories of the image cache:

```text
agent-vm-content-metadata/     content receipts
agent-vm-content-provenance/   how each receipt's content arrived
```

So anonymous and local images still boot offline, and images pulled with
credentials still need their registry. With no record, as after an earlier
release, the image is handled as in the table above. Earlier releases ignore the
second directory, so a downgrade reads the receipts as before.
