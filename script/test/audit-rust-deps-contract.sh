#!/usr/bin/env bash
# Offline contract for script/audit-rust-deps.sh, with a fake cargo-audit: both
# lockfiles are audited, and either one failing, or a tool that cannot fail,
# fails the check.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# FAKE_FAIL names the lockfile to fail; FAKE_CANARY is the canary's exit status.
cat >"$tmp/cargo-audit" <<'EOF'
#!/usr/bin/env bash
echo "$*" >>"$FAKE_LOG"
file=
previous=
for arg in "$@"; do
    [[ "$previous" == --file ]] && file="$arg"
    previous="$arg"
done
case "$file" in
    /*)
        echo "ID: RUSTSEC-2021-0003"
        exit "$FAKE_CANARY"
        ;;
esac
[[ "$file" != "$FAKE_FAIL" ]]
EOF
chmod +x "$tmp/cargo-audit"

# expect STATUS FAKE_FAIL FAKE_CANARY DESCRIPTION
expect() {
    local want="$1" got=0
    : >"$tmp/log"
    CARGO_AUDIT="$tmp/cargo-audit" FAKE_LOG="$tmp/log" FAKE_FAIL="$2" FAKE_CANARY="$3" \
        bash "$REPO_ROOT/script/audit-rust-deps.sh" --db "$tmp/db" >"$tmp/out" 2>&1 || got=$?
    if [[ "$got" -ne "$want" ]]; then
        cat "$tmp/out" >&2
        echo "FAIL: $4: exit $got, want $want" >&2
        exit 1
    fi
    echo "  ok  $4"
}

audited() {
    grep -q -- "audit --db $tmp/db --file $1 " "$tmp/log" || {
        echo "FAIL: $1 was not audited" >&2
        exit 1
    }
}

expect 0 none 1 "clean lockfiles pass"
audited Cargo.lock
audited vendor/microsandbox/Cargo.lock
if grep -- '--file vendor/microsandbox/Cargo.lock ' "$tmp/log" | grep -q RUSTSEC-2026-0592; then
    echo "FAIL: a workspace-only ignore reached the microsandbox lockfile" >&2
    exit 1
fi
expect 1 Cargo.lock 1 "a workspace finding fails"
audited vendor/microsandbox/Cargo.lock
expect 1 vendor/microsandbox/Cargo.lock 1 "a microsandbox finding fails"
expect 1 none 0 "a tool that accepts the canary fails"
expect 1 none 2 "a tool that errors on the canary fails"
echo "audit-rust-deps contract: PASS"
