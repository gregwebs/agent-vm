#!/usr/bin/env bash
# Check both lockfiles against the RustSec advisory database with cargo-audit.
# Fails on a vulnerability; unmaintained, unsound and yanked crates only warn.
# Reports only: it changes no dependency.
#
# Arguments go to every `cargo audit` run (e.g. --db DIR). CARGO_AUDIT names the
# cargo-audit binary; see CONTRIBUTING.md for installing it.
#
# Ignores are per lockfile, so one accepted in the workspace still fails if it
# appears in msb's lockfile. Each needs an advisory ID, a reason and a removal
# condition. cargo-audit does not report an ignore that no longer matches.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CARGO_AUDIT="${CARGO_AUDIT:-cargo-audit}"

# "Not built": the crate is in the lockfile, but `cargo tree --target all
# -i <crate>` shows no package we build depending on it. Remove such an ignore
# when the lockfile is fixed, and recheck it if a feature change adds the crate.
workspace_ignores=(
    # libsqlite3-sys 0.30.1: needs an attacker-written database and -wal file.
    # agent-vm opens only msb.db in its own host state directory.
    # Remove when Cargo.lock has libsqlite3-sys >= 0.39.0.
    RUSTSEC-2026-0459
    # url 2.5.8: stack overflow in Url::origin(), which we do not call.
    # Remove when Cargo.lock has url >= 2.5.9.
    RUSTSEC-2026-0592
    # webpki-roots 1.0.7: linked by ureq and sqlx, but every ureq client uses
    # the platform verifier and sqlx only opens SQLite.
    # Remove when Cargo.lock has webpki-roots >= 1.0.10.
    RUSTSEC-2026-0381
    # webpki-root-certs 1.0.7: not built for Linux or macOS (Android/wasm only).
    # Remove when Cargo.lock has webpki-root-certs >= 1.0.10.
    RUSTSEC-2026-0383
    # quinn-proto 0.11.17: not built. Remove when Cargo.lock has >= 0.11.19.
    RUSTSEC-2026-0338
    RUSTSEC-2026-0340
    RUSTSEC-2026-0343
    RUSTSEC-2026-0523
    RUSTSEC-2026-0524
    # quinn-udp 0.5.14: not built. Remove when Cargo.lock has >= 0.5.16.
    RUSTSEC-2026-0538
    # rkyv 0.7.46: not built. Remove when Cargo.lock has no rkyv < 0.8.17.
    RUSTSEC-2026-0235
    # zbus 4.4.0: not built. Remove when every zbus in Cargo.lock is a 5.x
    # >= 5.19.1, or >= 6.9.0.
    RUSTSEC-2026-0724
)

microsandbox_ignores=(
    # zbus 4.4.0: not built into msb or agentd. Remove when every zbus in
    # vendor/microsandbox/Cargo.lock is a 5.x >= 5.19.1, or >= 6.9.0.
    RUSTSEC-2026-0724
)

# A clean result means nothing if the tool cannot fail, so first require it to
# reject a known-vulnerable lockfile (smallvec 1.6.0, RUSTSEC-2021-0003).
canary() {
    local dir status=0 output
    dir="$(mktemp -d)"
    printf 'version = 3\n\n[[package]]\nname = "smallvec"\nversion = "1.6.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n' \
        >"$dir/Cargo.lock"
    output="$("$CARGO_AUDIT" audit "$@" --file "$dir/Cargo.lock" 2>&1)" || status=$?
    rm -f "$dir/Cargo.lock"
    rmdir "$dir"
    if [[ "$status" -ne 1 || "$output" != *RUSTSEC-2021-0003* ]]; then
        printf '%s\n' "$output" >&2
        echo "error: cargo-audit did not reject the known-vulnerable lockfile (exit $status)" >&2
        exit 1
    fi
    echo "canary: cargo-audit rejects a known-vulnerable lockfile"
}

# audit_lockfile LOCKFILE "ID ID ..." [cargo-audit args...]
audit_lockfile() {
    local lockfile="$1" ids="$2" id
    local -a flags=()
    shift 2
    for id in $ids; do
        flags+=(--ignore "$id")
    done
    printf '\n== %s (ignoring, see script/audit-rust-deps.sh: %s)\n' "$lockfile" "$ids"
    # The `+` form: bash 3.2 (macOS) calls an empty array unbound under set -u.
    "$CARGO_AUDIT" audit "$@" --file "$lockfile" ${flags[@]+"${flags[@]}"}
}

cd "$REPO_ROOT"
canary "$@"

# Audit both even when the first fails, so one run reports everything.
failed=0
audit_lockfile Cargo.lock "${workspace_ignores[*]-}" "$@" || failed=1
audit_lockfile vendor/microsandbox/Cargo.lock "${microsandbox_ignores[*]-}" "$@" || failed=1
exit "$failed"
