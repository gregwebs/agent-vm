#!/usr/bin/env bash
# Stands in for `gh api` in script/test/retry-abandoned-legs-contract.sh. Each
# call is logged as one line, `METHOD PATH` and then every -f/-F field shell-
# quoted in argument order, so the contract asserts the query a request sends
# and not only its path. GETs are served from $FAKE_GH_ROUTES; a POST exits
# $FAKE_GH_POST_STATUS, and a successful one starts the next generation of
# routes, which is how a rerun advances the run between invocations.
set -euo pipefail

if [[ "${1:-}" != api ]]; then
    echo "fake-gh: only \`gh api\` is faked: $*" >&2
    exit 1
fi
shift
method=GET path="" fields=()
while (($#)); do
    case "$1" in
    --method)
        method="$2"
        shift 2
        ;;
    -f | -F)
        fields+=("$2")
        shift 2
        ;;
    -*)
        echo "fake-gh: unexpected flag: $1" >&2
        exit 1
        ;;
    *)
        [[ -z "$path" ]] || {
            echo "fake-gh: a second path: $1" >&2
            exit 1
        }
        path="$1"
        shift
        ;;
    esac
done
# A query in the path would escape the field log above.
[[ "$path" != *'?'* ]] || {
    echo "fake-gh: query in the path: $path" >&2
    exit 1
}
{
    printf '%s %s' "$method" "$path"
    if ((${#fields[@]})); then
        printf ' %q' "${fields[@]}"
    fi
    printf '\n'
} >>"$FAKE_GH_LOG"

generation="$(cat "$FAKE_GH_STATE/generation" 2>/dev/null || echo 1)"
if [[ "$method" == POST ]]; then
    status="${FAKE_GH_POST_STATUS:-0}"
    if [[ "$status" == 0 ]]; then
        echo $((generation + 1)) >"$FAKE_GH_STATE/generation"
    fi
    exit "$status"
fi
# The nth GET of a path within a generation may have its own response
# (`PATH@n.json`): that is how a re-read differs from the first read.
calls="$FAKE_GH_STATE/calls-g$generation-${path//\//__}"
n=$(($(cat "$calls" 2>/dev/null || echo 0) + 1))
echo "$n" >"$calls"
for route in "g$generation/$path@$n" "g$generation/$path" "$path@$n" "$path"; do
    if [[ -f "$FAKE_GH_ROUTES/$route.json" ]]; then
        cat "$FAKE_GH_ROUTES/$route.json"
        exit 0
    fi
done
echo "fake-gh: no route for GET $path (generation $generation, call $n)" >&2
exit 1
