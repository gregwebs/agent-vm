#!/usr/bin/env bash
# Rerun a CI leg the platform cancelled before its first step (#759). This file
# only sequences calls: it fetches what `harness ci-retry` judges, prints the
# verdict and performs the one request the verdict names. Every branch worth
# testing is the harness's (ADR-0072).
set -euo pipefail

REPO_ROOT="$(cd "${BASH_SOURCE[0]%/*}/.." && pwd)"
# CI leaves this unset and gets `gh` with GH_TOKEN. A local dry run points it at
# the GitHub App dispatcher, and the contract at a fake.
gh_cmd="${GH:-gh}"
harness="${HARNESS_BIN_DIR:-$REPO_ROOT/target/debug}/harness"
server="${GITHUB_SERVER_URL:-https://github.com}"

usage() {
    cat <<'USAGE'
Usage: script/retry-abandoned-legs.sh RUN_ID [--attempt N | --replay N] [--rerun]
       script/retry-abandoned-legs.sh --sweep [--rerun]

Judge a completed CI run attempt, or sweep recent failed CI runs and judge each,
and with --rerun ask GitHub to rerun the failed jobs of an attempt whose only
failures are legs the platform abandoned and the aggregate that named them.
Without --rerun nothing is written.

  --attempt N  the attempt a workflow_run event reported; judged stale if the
               run has moved on (default: the run's latest attempt)
  --replay N   judge past attempt N as if it had just completed; never reruns
  --sweep      list one page of failed CI runs; judge those `harness ci-retry
               select` keeps
  --rerun      perform the request a verdict names

Needs GITHUB_REPOSITORY (owner/name) and a gh that can read Actions.
SWEEP_NOW (epoch seconds) replaces the sweep's clock.
USAGE
}

fail() {
    echo "retry-abandoned-legs: FAIL: $*" >&2
    exit 1
}

refuse() {
    echo "usage: $*" >&2
    usage >&2
    exit 2
}

is_number() {
    [[ "$1" =~ ^[1-9][0-9]*$ ]]
}

# Onto the log and the run's summary page, so a red retry run says what it
# judged without anyone opening the step.
note() {
    echo "$1"
    if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
        printf '%s\n\n' "$1" >>"$GITHUB_STEP_SUMMARY"
    fi
}

run_id="" attempt="" replay=false rerun=false sweep=false
while (($#)); do
    case "$1" in
    --attempt | --replay)
        is_number "${2:-}" || refuse "$1 needs an attempt number, got: ${2:-<none>}"
        [[ -z "$attempt" ]] || refuse "--attempt and --replay are exclusive"
        if [[ "$1" == --replay ]]; then
            replay=true
        fi
        attempt="$2"
        shift 2
        ;;
    --sweep)
        sweep=true
        shift
        ;;
    --rerun)
        rerun=true
        shift
        ;;
    -h | --help)
        usage
        exit 0
        ;;
    *)
        [[ -z "$run_id" ]] || refuse "unexpected argument: $1"
        run_id="$1"
        shift
        ;;
    esac
done
if [[ "$sweep" == true ]]; then
    [[ -z "$run_id" && -z "$attempt" ]] || refuse "--sweep takes no run id or attempt"
else
    is_number "$run_id" || refuse "RUN_ID is not a run id: ${run_id:-<missing>}"
fi
[[ "$replay" == false || "$rerun" == false ]] || refuse "--replay never reruns"
: "${GITHUB_REPOSITORY:?GITHUB_REPOSITORY must name owner/repo}"
[[ -x "$harness" ]] ||
    fail "harness not found at $harness; run: cargo build --locked -p agent-vm-harness --bins"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
api="repos/$GITHUB_REPOSITORY/actions"

if [[ "$sweep" == true ]]; then
    # One page, newest created first. `status=failure` only narrows the page;
    # the harness re-checks every field it selects on.
    "$gh_cmd" api --method GET "$api/workflows/ci.yml/runs" \
        -f status=failure -F per_page=50 >"$work/failed-runs.json"
    # After the read, so a run that completed during it is not later than the
    # window's end; the harness allows clock skew between runner and API.
    now="${SWEEP_NOW:-$(date -u +%s)}"
    is_number "$now" || fail "SWEEP_NOW is not epoch seconds: $now"
    "$harness" ci-retry select --repository "$GITHUB_REPOSITORY" \
        --runs "$work/failed-runs.json" --now "$now" >"$work/selection.json"
    reason="$(jq -er .reason "$work/selection.json")"
    note "$reason"
    # Into a file and checked, never a process substitution: there a `judge`
    # that is not a list ends the loop early with no error, and the sweep
    # exits 0 having judged nothing.
    jq -r '.judge[] | "\(.run_id) \(.attempt)"' "$work/selection.json" >"$work/judge.txt" ||
        fail "selection names no list of runs to judge: $(cat "$work/selection.json")"
    # Each run is judged by this script's single-run path, in its own process,
    # so one run's failure is reported without stopping the others.
    status=0
    while read -r -u 3 selected_id selected_attempt; do
        if ! { is_number "$selected_id" && is_number "$selected_attempt"; }; then
            fail "selection names no run and attempt: $selected_id $selected_attempt"
        fi
        judge_args=("$selected_id" --attempt "$selected_attempt")
        if [[ "$rerun" == true ]]; then
            judge_args+=(--rerun)
        fi
        bash "${BASH_SOURCE[0]}" "${judge_args[@]}" </dev/null || status=1
    done 3<"$work/judge.txt"
    exit "$status"
fi

"$gh_cmd" api --method GET "$api/runs/$run_id" >"$work/run.json"
attempt="${attempt:-$(jq -r .run_attempt "$work/run.json")}"
is_number "$attempt" || fail "run $run_id reports no attempt number"
"$gh_cmd" api --method GET "$api/runs/$run_id/attempts/$attempt" >"$work/attempt-run.json"
"$gh_cmd" api --method GET "$api/runs/$run_id/attempts/$attempt/jobs" \
    -F per_page=100 >"$work/jobs.json"
# Read here only to build the next request; the harness binds every document
# to the run and attempt asked about.
workflow_id="$(jq -er '.workflow_id | numbers' "$work/run.json")" ||
    fail "run $run_id reports no workflow id"
head_branch="$(jq -er '.head_branch | strings' "$work/run.json")" ||
    fail "run $run_id reports no head branch"
"$gh_cmd" api --method GET "$api/workflows/$workflow_id/runs" \
    -f branch="$head_branch" -F per_page=100 >"$work/branch-runs.json"

judge=("$harness" ci-retry judge --repository "$GITHUB_REPOSITORY"
    --run-id "$run_id" --attempt "$attempt" --run "$work/run.json"
    --attempt-run "$work/attempt-run.json" --jobs "$work/jobs.json"
    --branch-runs "$work/branch-runs.json")
if [[ "$replay" == true ]]; then
    judge+=(--replay)
fi
"${judge[@]}" >"$work/verdict.json"

judged="$server/$GITHUB_REPOSITORY/actions/runs/$run_id/attempts/$attempt"
note "judged: $judged"
reason="$(jq -er .reason "$work/verdict.json")"
note "$reason"
action="$(jq -er .action "$work/verdict.json")"
case "$action" in
skip)
    exit 0
    ;;
rerun-failed-jobs) ;;
*)
    fail "unknown verdict action: $action"
    ;;
esac
# The jobs GitHub is asked to rerun: the abandoned legs and the aggregate.
targets="$(jq -er --arg job "$server/$GITHUB_REPOSITORY/actions/runs/$run_id/job" \
    '.targets[] | "rerun target: \(.name | tojson) \($job)/\(.id)"' "$work/verdict.json")" ||
    fail "verdict names no rerun targets"
note "$targets"
if [[ "$replay" == true ]]; then
    echo "replay: nothing requested"
    exit 0
fi

# The write boundary. The run is read again just before the request, and the
# harness requires it still to be this attempt, completed and failed. Only the
# time between this read and the POST stays open.
"$gh_cmd" api --method GET "$api/runs/$run_id" >"$work/run-now.json"
"$harness" ci-retry confirm --repository "$GITHUB_REPOSITORY" --run-id "$run_id" \
    --attempt "$attempt" --run "$work/run-now.json" >"$work/confirm.json"
reason="$(jq -er .reason "$work/confirm.json")"
note "$reason"
action="$(jq -er .action "$work/confirm.json")"
case "$action" in
skip)
    exit 0
    ;;
post) ;;
*)
    fail "unknown confirm action: $action"
    ;;
esac
request="$api/runs/$run_id/rerun-failed-jobs"
if [[ "$rerun" == false ]]; then
    echo "dry run: would POST $request"
    exit 0
fi
if ! "$gh_cmd" api --method POST "$request" >/dev/null; then
    echo "::error::POST $request failed for $judged; the jobs it judged are listed above"
    exit 1
fi
note "requested: POST $request"
