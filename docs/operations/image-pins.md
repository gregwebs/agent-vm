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

`agent-vm` stores image approvals per project (version 2). If an older host-wide version-1 `$HOME/.config/agent-vm/image-pins.json` exists, OCI image commands refuse until you archive it.

Close every running `agent-vm` session, then run (requires `jq`, `cmp`, `pgrep`, `mktemp`):

<!-- pin-store-upgrade -->
```sh
bash -euo pipefail <<'EOF'
trap 'echo "upgrade stopped: the command on line $LINENO failed" >&2' ERR
fail() { echo "upgrade stopped: $*" >&2; exit 1; }
# An ordinary file, never a symlink: every file this block archives, replaces or
# deletes is one, so a pre-placed link cannot redirect a write or a removal.
regular() { [ -f "$1" ] && [ ! -L "$1" ]; }
# Any directory entry, a dangling symlink included: `-e` is false for one, and
# a link whose target appears later must not be read as a missing file.
present() { [ -e "$1" ] || [ -L "$1" ]; }
# Identical bytes, or both absent. A cmp error (status 2) stops the block.
matches() {
  if ! present "$1" && ! present "$2"; then return 0; fi
  if ! present "$1" || ! present "$2"; then return 1; fi
  status=0; cmp -s "$1" "$2" || status=$?
  [ "$status" -le 1 ] || fail "could not compare $1 with $2"
  return "$status"
}
for tool in jq cmp pgrep mktemp; do command -v "$tool" >/dev/null || fail "$tool is required"; done
# Any process whose command starts with an agent-vm binary, whatever it is named:
# `agent-vm`, `agent-vm-dev`, `agent-vm-0.7.38`, or a copy on some other path.
pattern='^([^ ]*/)?agent-vm[^/ ]*( |$)'
running=0; pgrep -f "$pattern" >/dev/null || running=$?
case "$running" in
  0) fail "close every agent-vm session and command first" ;;
  1) ;; # no agent-vm process
  *) fail "pgrep failed (status $running)" ;;
esac
cd "$HOME/.config/agent-vm" || fail "$HOME/.config/agent-vm does not exist"
umask 077
present image-pins.json || fail "there is no image-pins.json to upgrade"
regular image-pins.json || fail "image-pins.json is not an ordinary file; move it aside"
# The version is the only thing this block needs to know about the store's
# contents: everything else is copied byte for byte, so shape is never a reason
# to refuse an approval — shell cannot reproduce the old reader's grammar, bounds
# or recovery rules, and a wrong guess either discards a file it would have
# accepted or archives one it would not.
version="$(jq -r 'if .version == 1 then "v1" else "other" end' image-pins.json)"
[ "$version" = v1 ] || fail "image-pins.json is not a version 1 store"
# An interrupted `image set-default` leaves `pending_default`, and finishing it
# means deciding the retained default from JSON. The previous release owns that
# decision; this block must not guess it.
pending="$(jq -r 'if .pending_default == null then "none" else "journal" end' image-pins.json)"
if [ "$pending" != none ]; then
  echo "upgrade stopped: image-pins.json records an interrupted image set-default (pending_default); nothing was changed." >&2
  echo "Finish the journal with agent-vm 0.7.38, which needs network access, then run this block again." >&2
  echo "Repeat the intent with the digest the journal already holds; a tag may have moved since:" >&2
  echo "  digest=\"\$(jq -r '.pending_default.proposed | fromjson | .image' image-pins.json)\"" >&2
  echo "  agent-vm image set-default --image \"\$digest\"   # agent-vm 0.7.38" >&2
  echo "or archive the pair by hand and accept the reset (see below)." >&2
  exit 1
fi
if present default-image.json; then
  regular default-image.json || fail "default-image.json is not an ordinary file; move it aside"
fi
if present v1-archive; then
  # A rerun. The archive must hold this exact pair.
  [ -d v1-archive ] && [ ! -L v1-archive ] || fail "v1-archive is not a plain directory; move it aside"
  regular v1-archive/image-pins.json || fail "v1-archive/image-pins.json is not an ordinary file; move the archive aside"
  matches v1-archive/image-pins.json image-pins.json || fail "v1-archive/ holds a different store; move it aside"
  if present v1-archive/default-image.json; then
    regular v1-archive/default-image.json || fail "v1-archive/default-image.json is not an ordinary file; move the archive aside"
  fi
  matches v1-archive/default-image.json default-image.json || fail "default-image.json differs from v1-archive/; restore it or move the archive aside"
else
  partial="$(mktemp -d v1-archive.XXXXXX)"
  cp -p image-pins.json "$partial/"
  if present default-image.json; then cp -p default-image.json "$partial/"; fi
  mv "$partial" v1-archive
fi
matches v1-archive/image-pins.json image-pins.json || fail "the archive does not match image-pins.json"
rm image-pins.json
echo "archived the host-wide approvals in $PWD/v1-archive"
EOF
```
<!-- /pin-store-upgrade -->

This script copies `image-pins.json` (and `default-image.json` if present) into `~/.config/agent-vm/v1-archive/` and removes the v1 file so each project pins images afresh on its next launch. If an interrupted `image set-default` (`pending_default`) stops the script, finish it once with `agent-vm 0.7.38` using the digest printed by the error, or move both `image-pins.json` and `default-image.json` into `v1-archive/` by hand to reset.

To inspect previously approved digests from the archive:

```sh
jq -r '.pins[] | "\(.reference)  \(.manifest_digest)"' ~/.config/agent-vm/v1-archive/image-pins.json
```

To roll back to a v1 `agent-vm` release, close every `agent-vm` process and run:

<!-- pin-store-rollback -->
```sh
bash -euo pipefail <<'EOF'
trap 'echo "rollback stopped: the command on line $LINENO failed" >&2' ERR
fail() { echo "rollback stopped: $*" >&2; exit 1; }
# An ordinary file, never a symlink: every file this block archives, restores or
# deletes is one, so a pre-placed link cannot redirect a write or a removal.
regular() { [ -f "$1" ] && [ ! -L "$1" ]; }
# Any directory entry, a dangling symlink included: `-e` is false for one, and
# a link whose target appears later must not be read as a missing file.
present() { [ -e "$1" ] || [ -L "$1" ]; }
# Identical bytes, or both absent. A cmp error (status 2) stops the block.
matches() {
  if ! present "$1" && ! present "$2"; then return 0; fi
  if ! present "$1" || ! present "$2"; then return 1; fi
  status=0; cmp -s "$1" "$2" || status=$?
  [ "$status" -le 1 ] || fail "could not compare $1 with $2"
  return "$status"
}
for tool in jq cmp pgrep mktemp; do command -v "$tool" >/dev/null || fail "$tool is required"; done
# Any process whose command starts with an agent-vm binary, whatever it is named:
# `agent-vm`, `agent-vm-dev`, `agent-vm-0.7.38`, or a copy on some other path.
pattern='^([^ ]*/)?agent-vm[^/ ]*( |$)'
running=0; pgrep -f "$pattern" >/dev/null || running=$?
case "$running" in
  0) fail "close every agent-vm session and command first" ;;
  1) ;; # no agent-vm process
  *) fail "pgrep failed (status $running)" ;;
esac
cd "$HOME/.config/agent-vm" || fail "$HOME/.config/agent-vm does not exist"
umask 077
[ -d v1-archive ] && [ ! -L v1-archive ] || fail "v1-archive is not a plain directory; move it aside"
regular v1-archive/image-pins.json || fail "v1-archive/image-pins.json is missing or not an ordinary file"
# Only the format version, and whether an archived journal names a previous
# default, are read: the archived pair is restored byte for byte, so this block
# never decides what an approval or a default means.
version="$(jq -r 'if .version == 1 then "v1" else "other" end' v1-archive/image-pins.json)"
[ "$version" = v1 ] || fail "v1-archive/image-pins.json is not a version 1 store; restore it from backup"
# A version 1 store can carry an interrupted `image set-default` journal: the
# default it was replacing, and the one it was writing. Restored without the
# default, the pair is one the old reader refuses ("requires recovery"), so a
# journal that names a previous default is only restorable with it. This asks
# whether one exists; it decodes neither side.
if ! present v1-archive/default-image.json; then
  journal="$(jq -r 'if .pending_default == null then "none"
    elif .pending_default.previous == null then "none"
    else "journal" end' v1-archive/image-pins.json)"
  [ "$journal" = none ] ||
    fail "v1-archive/image-pins.json records an interrupted image set-default" \
      "and no default was archived with it; the old reader refuses that pair —" \
      "move the default-image.json that belongs with it into v1-archive/," \
      "or run the previous release once"
fi
if present v1-archive/default-image.json; then
  regular v1-archive/default-image.json || fail "v1-archive/default-image.json is not an ordinary file; restore it from backup"
fi
if present image-pins.json; then
  regular image-pins.json || fail "image-pins.json is not an ordinary file; move it aside"
fi
if present default-image.json; then
  regular default-image.json || fail "default-image.json is not an ordinary file; move it aside"
fi
if matches v1-archive/image-pins.json image-pins.json; then
  matches v1-archive/default-image.json default-image.json ||
    fail "image-pins.json is restored but default-image.json differs from v1-archive/; restore it by hand"
  echo "already rolled back"; exit 0
fi
if present v2-archive; then
  # A rerun. The live store must still be the archived one, unless there was no
  # store to archive; the default may already be the restored v1 one.
  [ -d v2-archive ] && [ ! -L v2-archive ] || fail "v2-archive is not a plain directory; move it aside"
  if present v2-archive/image-pins.json; then
    regular v2-archive/image-pins.json || fail "v2-archive/image-pins.json is not an ordinary file; move the archive aside"
  fi
  matches v2-archive/image-pins.json image-pins.json || fail "v2-archive/ holds a different store; move it aside"
  if present v2-archive/default-image.json; then
    regular v2-archive/default-image.json || fail "v2-archive/default-image.json is not an ordinary file; move the archive aside"
  fi
  matches v2-archive/default-image.json default-image.json ||
    matches v1-archive/default-image.json default-image.json ||
    fail "default-image.json matches neither archive; restore it or move v2-archive/ aside"
else
  partial="$(mktemp -d v2-archive.XXXXXX)"
  if present image-pins.json; then cp -p image-pins.json "$partial/"; fi
  if present default-image.json; then cp -p default-image.json "$partial/"; fi
  mv "$partial" v2-archive
fi
# Restore the archived pair, default first, so the store is never live while the
# default it names is not. Each file is written to a fresh file beside it and
# renamed into place, so no pre-existing name — and no symlink at one — is ever
# written through.
if present v1-archive/default-image.json; then
  staging="$(mktemp default-image.json.new.XXXXXX)"
  cp -p v1-archive/default-image.json "$staging"
  mv "$staging" default-image.json
else
  rm -f default-image.json
fi
staging="$(mktemp image-pins.json.new.XXXXXX)"
cp -p v1-archive/image-pins.json "$staging"
mv "$staging" image-pins.json
echo "restored the host-wide approvals; current ones are in $PWD/v2-archive"
EOF
```
<!-- /pin-store-rollback -->

Find one project's records with `printf %s "$(pwd -P)" | shasum -a 256` run in
that project.
