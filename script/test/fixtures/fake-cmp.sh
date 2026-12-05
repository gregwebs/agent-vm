#!/bin/bash
# Fixture artifacts are text; this supports macos.sh's sole silent comparison.
set -euo pipefail

[[ $# -eq 3 && "$1" == -s ]] || exit 2
[[ "$(<"$2")" == "$(<"$3")" ]]
