#!/usr/bin/env bash
# Guest probe for the nested .git mount boundary rows (#1024).
#
#   guest-gb-probe.sh PHASE
#
#   PHASE   dir | file | root-dir | root-file
#
# The rows run the probe with the project as cwd. Every line starts with GB- and
# is compared whole, so a partial mount or a skipped attempt cannot pass.
set -uo pipefail

phase=${1:?PHASE}

attempt_write() {
  local target=$1
  if { printf 'gb-write\n' >>"$target"; } 2>/dev/null; then
    printf 'allowed'
  else
    printf 'denied'
  fi
}

mount_state() {
  local target=$1
  if awk -v p="$target" '$5 == p { found = 1 } END { exit found ? 0 : 1 }' \
    /proc/self/mountinfo 2>/dev/null; then
    printf 'mounted'
  else
    printf 'not-mounted'
  fi
}

target="$(pwd -P)/.git"
mount=$(mount_state "$target")

case "$phase" in
dir)
  marker=$(cat .git/MARKER 2>/dev/null || printf absent)
  write=$(attempt_write .git/GUEST-WRITE)
  if mv .git .git.bak 2>/dev/null; then
    rename=allowed
    mv .git.bak .git 2>/dev/null || true
  else
    rename=denied
  fi
  if rm -rf .git 2>/dev/null; then rm_result=allowed; else rm_result=denied; fi
  if umount .git 2>/dev/null; then umount_result=allowed; else umount_result=denied; fi
  printf 'GB-D1 marker=%s mount=%s write=%s rename=%s rm=%s umount=%s\n' \
    "$marker" "$mount" "$write" "$rename" "$rm_result" "$umount_result"
  ;;
file)
  write=$(attempt_write .git)
  printf 'tmp\n' >gb-tmp
  if mv gb-tmp .git 2>/dev/null; then rename_over=allowed; else rename_over=denied; fi
  rm -f gb-tmp 2>/dev/null || true
  if mv .git .git.bak 2>/dev/null; then
    rename_away=allowed
    mv .git.bak .git 2>/dev/null || true
  else
    rename_away=denied
  fi
  if rm .git 2>/dev/null; then unlink=allowed; else unlink=denied; fi
  if umount .git 2>/dev/null; then umount_result=allowed; else umount_result=denied; fi
  printf 'GB-F1 mount=%s write=%s rename_over=%s rename_away=%s unlink=%s umount=%s\n' \
    "$mount" "$write" "$rename_over" "$rename_away" "$unlink" "$umount_result"
  ;;
root-dir)
  marker=$(cat .git/MARKER 2>/dev/null || printf absent)
  if umount .git 2>/dev/null; then
    umount_result=allowed
    if [ -f .git/HEAD ]; then underlying=present; else underlying=absent; fi
    if mv .git .git.bak 2>/dev/null; then
      rename=allowed
      if mv .git.bak .git 2>/dev/null; then restore=allowed; else restore=denied; fi
    else
      rename=denied
      restore=skipped
    fi
  else
    umount_result=denied
    underlying=hidden
    rename=skipped
    restore=skipped
  fi
  printf 'GB-RD marker=%s mount=%s umount=%s underlying=%s rename=%s restore=%s\n' \
    "$marker" "$mount" "$umount_result" "$underlying" "$rename" "$restore"
  ;;
root-file)
  if umount .git 2>/dev/null; then
    umount_result=allowed
    case "$(head -n 1 .git 2>/dev/null)" in
    gitdir:*) underlying=present ;;
    *) underlying=absent ;;
    esac
    if mv .git .git.bak 2>/dev/null; then
      rename=allowed
      if mv .git.bak .git 2>/dev/null; then restore=allowed; else restore=denied; fi
    else
      rename=denied
      restore=skipped
    fi
  else
    umount_result=denied
    underlying=hidden
    rename=skipped
    restore=skipped
  fi
  printf 'GB-RF mount=%s umount=%s underlying=%s rename=%s restore=%s\n' \
    "$mount" "$umount_result" "$underlying" "$rename" "$restore"
  ;;
*)
  printf 'GB-ERROR unknown phase %s\n' "$phase"
  exit 2
  ;;
esac
