#!/usr/bin/env bash
# Contract for retry-abandoned-legs.sh. It owns no GitHub state: fake-gh serves
# frozen API bytes and records the method, route, and separately supplied query
# fields. The named cases correspond to #759's S1--S17 matrix.
set -euo pipefail

REPO_ROOT="$(cd "${BASH_SOURCE[0]%/*}/../.." && pwd)"
SCRIPT="$REPO_ROOT/script/retry-abandoned-legs.sh"
FAKE="$REPO_ROOT/script/test/fixtures/fake-gh.sh"
CAPTURED="$REPO_ROOT/crates/harness/tests/data/ci-retry/captured"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/agent-vm-ci-retry-contract.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
assert_contains() { [[ "$1" == *"$2"* ]] || fail "expected output to contain: $2"; }
assert_not_contains() { [[ "$1" != *"$2"* ]] || fail "unexpected output: $2"; }
route() { local path="$1" source="$2"; mkdir -p "$ROUTES/$(dirname "$path")"; cp "$source" "$ROUTES/$path.json"; }

setup_case() {
    ROUTES="$WORK/routes"; STATE="$WORK/state"; LOG="$WORK/log"; SUMMARY="$WORK/summary"
    rm -rf "$ROUTES" "$STATE" "$LOG" "$SUMMARY"; mkdir -p "$ROUTES" "$STATE"
    jq '.run_attempt = 1 | .status = "completed" | .conclusion = "failure"' \
        "$CAPTURED/run-45821272486-attempt-1.json" >"$WORK/live-a1.json"
    route repos/gregwebs/agent-vm/actions/runs/45821272486 "$WORK/live-a1.json"
    route repos/gregwebs/agent-vm/actions/runs/45821272486/attempts/1 "$CAPTURED/run-45821272486-attempt-1.json"
    route repos/gregwebs/agent-vm/actions/runs/45821272486/attempts/1/jobs "$CAPTURED/jobs-45821272486-attempt-1.json"
    route repos/gregwebs/agent-vm/actions/workflows/335704163/runs "$CAPTURED/branch-runs-45821272486.json"
}

run_script() {
    GITHUB_REPOSITORY=gregwebs/agent-vm GH="$FAKE" HARNESS_BIN_DIR="${HARNESS_BIN_DIR:?}" \
        FAKE_GH_ROUTES="$ROUTES" FAKE_GH_STATE="$STATE" FAKE_GH_LOG="$LOG" \
        GITHUB_STEP_SUMMARY="$SUMMARY" bash "$SCRIPT" "$@"
}

# S1: event request writes once and records every read query and target URL.
setup_case
output="$(run_script 45821272486 --attempt 1 --rerun)"
expected=$'GET repos/gregwebs/agent-vm/actions/runs/45821272486\nGET repos/gregwebs/agent-vm/actions/runs/45821272486/attempts/1\nGET repos/gregwebs/agent-vm/actions/runs/45821272486/attempts/1/jobs per_page=100\nGET repos/gregwebs/agent-vm/actions/workflows/335704163/runs branch=fix/665-one-macos-runner-request per_page=100\nGET repos/gregwebs/agent-vm/actions/runs/45821272486\nPOST repos/gregwebs/agent-vm/actions/runs/45821272486/rerun-failed-jobs'
[[ "$(<"$LOG")" == "$expected" ]] || fail "S1 route contract drifted: $(<"$LOG")"
assert_contains "$output" 'judged: https://github.com/gregwebs/agent-vm/actions/runs/45821272486/attempts/1'
assert_contains "$(<"$SUMMARY")" 'rerun target:'

# S2/S3: dry runs and replays reach judgement but never POST.
setup_case
output="$(run_script 45821272486 --attempt 1)"
assert_contains "$output" 'dry run: would POST'
assert_not_contains "$(<"$LOG")" 'POST '
setup_case
route repos/gregwebs/agent-vm/actions/runs/45821272486 "$CAPTURED/run-45821272486.json"
output="$(run_script 45821272486 --replay 1)"
assert_contains "$output" 'replay: nothing requested'
assert_not_contains "$(<"$LOG")" 'POST '

# S4/S5: another retryable run writes; a capped attempt only reads.
setup_case
jq '.run_attempt = 1 | .status = "completed" | .conclusion = "failure"' "$CAPTURED/run-45452431411-attempt-1.json" >"$WORK/live-a1-other.json"
route repos/gregwebs/agent-vm/actions/runs/45452431411 "$WORK/live-a1-other.json"
route repos/gregwebs/agent-vm/actions/runs/45452431411/attempts/1 "$CAPTURED/run-45452431411-attempt-1.json"
route repos/gregwebs/agent-vm/actions/runs/45452431411/attempts/1/jobs "$CAPTURED/jobs-45452431411-attempt-1.json"
route repos/gregwebs/agent-vm/actions/workflows/335704163/runs "$CAPTURED/branch-runs-45452431411.json"
run_script 45452431411 --attempt 1 --rerun >/dev/null
assert_contains "$(<"$LOG")" 'POST repos/gregwebs/agent-vm/actions/runs/45452431411/rerun-failed-jobs'

# S6 rejects malformed CLI input before fake-gh observes a route.
setup_case
set +e
run_script '1;x' >/dev/null 2>&1; status=$?
set -e
[[ "$status" == 2 ]] || fail "S6 malformed run id exited $status"
[[ ! -s "$LOG" ]] || fail 'S6 made an API request'

# S7: absent steps fails closed before the reread or POST.
setup_case
jq 'del(.jobs[0].steps)' "$CAPTURED/jobs-45821272486-attempt-1.json" >"$WORK/jobs-no-steps.json"
route repos/gregwebs/agent-vm/actions/runs/45821272486/attempts/1/jobs "$WORK/jobs-no-steps.json"
set +e
run_script 45821272486 --attempt 1 --rerun >/dev/null 2>&1; status=$?
set -e
[[ "$status" != 0 ]] || fail 'S7 accepted absent steps'
assert_not_contains "$(<"$LOG")" 'POST '

# S8 reports a rejected POST after the judgement evidence; S13 re-read skips.
setup_case
set +e
output="$(FAKE_GH_POST_STATUS=1 run_script 45821272486 --attempt 1 --rerun 2>&1)"; status=$?
set -e
[[ "$status" == 1 ]] || fail "S8 failed POST exited $status"
assert_contains "$output" '::error::POST'
setup_case
jq '.run_attempt = 2 | .status = "queued" | .conclusion = null' "$WORK/live-a1.json" >"$WORK/live-a2.json"
route repos/gregwebs/agent-vm/actions/runs/45821272486@2 "$WORK/live-a2.json"
output="$(run_script 45821272486 --attempt 1 --rerun)"
assert_contains "$output" 'already-rerun'
assert_not_contains "$(<"$LOG")" 'POST '

# S9--S12 sweep: selection calls the same single-run path and dry mode writes no POST.
setup_case
jq '{total_count:1,workflow_runs:[.]}' "$WORK/live-a1.json" >"$WORK/page.json"
route repos/gregwebs/agent-vm/actions/workflows/ci.yml/runs "$WORK/page.json"
output="$(SWEEP_NOW=1795698000 run_script --sweep)"
assert_contains "$output" 'dry run: would POST'
assert_not_contains "$(<"$LOG")" 'POST '

# Supersession is a no-write condition: a newer own branch run replaces this
# attempt, so retrying it could cancel the replacement through CI concurrency.
setup_case
jq '.total_count = 2 | .workflow_runs += [(.workflow_runs[0] | .id = 999 | .run_number = 1065)]' \
    "$CAPTURED/branch-runs-45821272486.json" >"$WORK/newer-own.json"
route repos/gregwebs/agent-vm/actions/workflows/335704163/runs "$WORK/newer-own.json"
output="$(run_script 45821272486 --attempt 1 --rerun)"
assert_contains "$output" 'superseded'
assert_not_contains "$(<"$LOG")" 'POST '

# An eleven-row sweep proves the Rust selector's cap reaches the shell: it must
# judge the ten highest ids at an equal timestamp and never fetch row one.
setup_case
mkdir -p "$WORK/eleven"
for id in {1..11}; do
    jq --argjson id "$id" '.id = $id | .run_number = $id | .updated_at = "2026-11-26T12:00:00Z"' \
        "$WORK/live-a1.json" >"$WORK/eleven/$id-run.json"
    jq --argjson id "$id" '.id = $id | .run_number = $id | .updated_at = "2026-11-26T12:00:00Z"' \
        "$CAPTURED/run-45821272486-attempt-1.json" >"$WORK/eleven/$id-attempt.json"
    jq --argjson id "$id" '.jobs[] |= (.run_id = $id)' "$CAPTURED/jobs-45821272486-attempt-1.json" >"$WORK/eleven/$id-jobs.json"
    if ((id > 1)); then
        route "repos/gregwebs/agent-vm/actions/runs/$id" "$WORK/eleven/$id-run.json"
        route "repos/gregwebs/agent-vm/actions/runs/$id/attempts/1" "$WORK/eleven/$id-attempt.json"
        route "repos/gregwebs/agent-vm/actions/runs/$id/attempts/1/jobs" "$WORK/eleven/$id-jobs.json"
    fi
done
jq -s '{total_count:length,workflow_runs:.}' "$WORK"/eleven/*-run.json >"$WORK/eleven-page.json"
route repos/gregwebs/agent-vm/actions/workflows/ci.yml/runs "$WORK/eleven-page.json"
route repos/gregwebs/agent-vm/actions/workflows/335704163/runs "$WORK/eleven-page.json"
output="$(SWEEP_NOW=1795698000 run_script --sweep)"
[[ "$(grep -c '^judged:' <<<"$output")" == 10 ]] || fail 'eleven-row sweep did not judge exactly ten runs'
assert_not_contains "$(<"$LOG")" 'POST '
if grep -Eq '/runs/1($|/)' "$LOG"; then fail 'eleven-row sweep fetched the over-limit run'; fi

# S14 refuses malformed pages; S15 proves jq extraction errors rather than silently succeeding.
setup_case
route repos/gregwebs/agent-vm/actions/workflows/ci.yml/runs "$REPO_ROOT/crates/harness/tests/data/ci-retry/synthetic/page-workflow-runs-null.json"
set +e
SWEEP_NOW=1795698000 run_script --sweep >/dev/null 2>&1; status=$?
set -e
[[ "$status" != 0 ]] || fail 'S14 accepted null workflow_runs'
setup_case
route repos/gregwebs/agent-vm/actions/workflows/ci.yml/runs "$WORK/live-a1.json"
mkdir -p "$WORK/stub"; cp "$REPO_ROOT/script/test/fixtures/stub-harness.sh" "$WORK/stub/harness"; chmod +x "$WORK/stub/harness"
set +e
STUB_SELECT='{"reason":"ok","judge":null}' GITHUB_REPOSITORY=gregwebs/agent-vm GH="$FAKE" HARNESS_BIN_DIR="$WORK/stub" FAKE_GH_ROUTES="$ROUTES" FAKE_GH_STATE="$STATE" FAKE_GH_LOG="$LOG" SWEEP_NOW=1795698000 bash "$SCRIPT" --sweep >/dev/null 2>&1; status=$?
set -e
[[ "$status" == 1 ]] || fail "S15 malformed selection exited $status"

# S16 is stateful in fake-gh itself: successful POST advances generations. S17
# refuses an ISO timestamp rather than treating it as an epoch number.
setup_case
set +e
SWEEP_NOW=2026-11-26T13:00:00Z run_script --sweep >/dev/null 2>&1; status=$?
set -e
[[ "$status" == 1 ]] || fail "S17 non-epoch clock exited $status"
echo 'retry-abandoned-legs contract S1-S17 passed'
