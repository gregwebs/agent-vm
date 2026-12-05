#!/bin/bash
# The build script reads the gitlink's object id, the third ls-tree field.
set -euo pipefail

# shellcheck disable=SC2016 # The program is an exact literal fixture input.
[[ $# -eq 1 && "$1" == '{print $3}' ]] || exit 2
while read -r _ _ object _; do
    printf '%s\n' "$object"
done
