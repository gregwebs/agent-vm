#!/usr/bin/env bash
# An ADR number is the identifier every other document cites, so two files may
# not claim one (that happened: #770 and #773 both took 0080, and a bare
# "ADR-0080" stopped resolving — #780). Each PR was authored against a base
# where the number was free, so nothing an author could have checked would have
# caught it; a whole-tree check is what does.
#
# The header is checked against the filename for the same reason: renumbering a
# file and forgetting its title leaves a document that contradicts itself, and
# a citation of the filename's number would then reach the wrong ADR.
set -euo pipefail

ROOT="$(cd "${1:-${BASH_SOURCE[0]%/*}/../..}" && pwd)"
[[ $# -le 1 ]] || {
    echo 'usage: adr-number-uniqueness.sh [checkout]' >&2
    exit 2
}

ADR_DIR="$ROOT/docs/adr"
fail() {
    echo "adr numbering: $*" >&2
    exit 1
}

[[ -d "$ADR_DIR" ]] || fail "no ADR directory at $ADR_DIR"

shopt -s nullglob
adrs=("$ADR_DIR"/[0-9][0-9][0-9][0-9]-*.md)
shopt -u nullglob
[[ ${#adrs[@]} -gt 0 ]] || fail "no ADRs found in $ADR_DIR"

status=0

# Duplicate numbers. `basename` keeps the path out of the comparison so the
# message can print both claimants.
numbers=()
declare -A claimants=()
for adr in "${adrs[@]}"; do
    name="${adr##*/}"
    number="${name:0:4}"
    numbers+=("$number")
    claimants["$number"]+="${claimants[$number]:+ }$name"
done
while read -r number; do
    [[ -n "$number" ]] || continue
    echo "adr numbering: two ADRs are numbered $number: ${claimants[$number]}" >&2
    status=1
done < <(printf '%s\n' "${numbers[@]}" | sort | uniq -d)

# Filename number against the number in the title, when the title carries one.
# The early ADRs (0011, 0012, 0013, 0025) open with the bare subject or a
# `# 0025. Subject` heading, so a title without a number is not a defect; a
# title that *names* a different number is, because a reader who follows the
# title looks up the wrong document.
for adr in "${adrs[@]}"; do
    name="${adr##*/}"
    number="${name:0:4}"
    title="$(head -n 1 "$adr")"
    named=""
    case "$title" in
    "# ADR-"*) named="${title#\# ADR-}" ;;
    "# "[0-9][0-9][0-9][0-9][.:]*) named="${title#\# }" ;;
    esac
    named="${named:0:4}"
    if [[ -n "$named" && "$named" != "$number" ]]; then
        echo "adr numbering: $name is $number but its title says $named" >&2
        status=1
    fi
done

exit "$status"
