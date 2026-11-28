#!/usr/bin/env bash
# S15's deliberately malformed selector. The production harness never emits
# this shape; the contract uses it to prove the shell checks jq's extraction.
set -euo pipefail
if [[ "${1:-}" == ci-retry && "${2:-}" == select ]]; then
    printf '%s\n' "${STUB_SELECT:?STUB_SELECT is required}"
    exit 0
fi
echo "stub-harness: unexpected command: $*" >&2
exit 1
