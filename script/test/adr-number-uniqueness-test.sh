#!/usr/bin/env bash
# Negative controls for adr-number-uniqueness.sh (#780). The guard exists
# because a duplicate reached `main` with every check green, so it is only worth
# having if a duplicate actually turns it red — and if the clean case stays
# green, or it will be turned off the first time it fires.
set -euo pipefail

ROOT="$(cd "${BASH_SOURCE[0]%/*}/../.." && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/av-adrnum.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

guard="$ROOT/script/test/adr-number-uniqueness.sh"

# The real checkout must pass: this is the guard's actual subject.
bash "$guard"

fixture() {
    rm -rf "$WORK/checkout"
    mkdir -p "$WORK/checkout/docs/adr"
    printf '# ADR-0001: One\n' > "$WORK/checkout/docs/adr/0001-one.md"
    printf '# ADR-0002: Two\n' > "$WORK/checkout/docs/adr/0002-two.md"
}

pass() {
    bash "$guard" "$WORK/checkout" > "$WORK/result" 2>&1 || {
        cat "$WORK/result" >&2
        echo "FAIL: guard rejected $1" >&2
        exit 1
    }
}

reject() {
    if bash "$guard" "$WORK/checkout" > "$WORK/result" 2>&1; then
        echo "FAIL: guard accepted $1" >&2
        exit 1
    fi
    grep -Fq "$2" "$WORK/result" || {
        cat "$WORK/result" >&2
        echo "FAIL: guard rejected $1 without naming $2" >&2
        exit 1
    }
}

fixture
pass "unique numbers"

# The shape #770 and #773 produced: two files, one number.
fixture
printf '# ADR-0002: Also two\n' > "$WORK/checkout/docs/adr/0002-also-two.md"
reject "a duplicate number" "two ADRs are numbered 0002"

# A renumbered file whose title was left behind. The number is free, so only the
# header check can see this one.
fixture
printf '# ADR-0001: Two\n' > "$WORK/checkout/docs/adr/0002-two.md"
reject "a stale title" "is 0002 but its title says 0001"

# The early ADRs open with a bare subject or `# 0025. Subject`, so a title with
# no number is legacy, not a defect. A guard that rejected it would fail on the
# corpus it was written for.
fixture
printf '# Two\n' > "$WORK/checkout/docs/adr/0002-two.md"
printf '# 0001. One\n' > "$WORK/checkout/docs/adr/0001-one.md"
pass "titles without a number, and the '# NNNN. Subject' shape"

# An empty ADR directory is a broken checkout, not a pass.
rm -rf "$WORK/checkout/docs/adr"
mkdir -p "$WORK/checkout/docs/adr"
if bash "$guard" "$WORK/checkout" > "$WORK/result" 2>&1; then
    echo "FAIL: guard accepted an ADR directory with no ADRs" >&2
    exit 1
fi

echo "adr-number-uniqueness controls passed"
