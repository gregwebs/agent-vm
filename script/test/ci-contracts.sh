#!/usr/bin/env bash
# CI pre-build gate: runtime source provenance, harness contracts, and the shell
# guard rail for the scripts this workflow executes. This is the scriptified body
# of ci.yml's "Check runtime source provenance and harness contracts" step; the
# workflow now only invokes it. Runnable from any cwd -- every path is resolved
# against REPO_ROOT, derived from this script's own location.
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

REPO_ROOT="$(cd "${BASH_SOURCE[0]%/*}/../.." && pwd)"

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

# This script's own absolute path, plus its repo-relative form. The relative form
# is a member of both guard lists below, and the self-check asserts it stays
# there: a guard that silently stops covering a file is the bug issue #127 was.
self_path="$(cd "${BASH_SOURCE[0]%/*}" && pwd)/$(basename "${BASH_SOURCE[0]}")"
[[ "$self_path" == "$REPO_ROOT/"* ]] ||
    fail "this script ($self_path) is not under the repository root ($REPO_ROOT)"
self_relative="${self_path#"$REPO_ROOT"/}"

usage() {
    cat <<'EOF'
Usage: script/test/ci-contracts.sh [--guard-only] [--shard I/N]

Run the CI pre-build gate: runtime source provenance, harness contracts, and the
shell guard rail.

  --guard-only  Run only the shell and host-Python guard rails (bash -n,
                shellcheck, no-host-python.sh). Test seam for exercising the
                guards in a worktree without the vendor/microsandbox submodule,
                which the contract checks need. Not the gate: this skips the
                runtime provenance checks, every contract, and the
                mutation-anchor check, so it can be green while the `contracts`
                CI job is red.
  --shard I/N   Run contract shard I of N. The current contract plan has three
                shards; a malformed, out-of-range, or different shard count
                fails rather than silently running nothing.
EOF
}

# One entry per independently runnable contract script, as
# "<shard>:<repo-relative script path>". The measured slow paths are isolated:
# persisted-network is 169s, egress-default-deny plus build-provenance is 163s,
# and the remaining controls are 157s. Keep this as the sole dispatch list so a
# contract cannot be added to a shard without being visible to this self-check.
contract_shard_count=3
contract_scripts=(
    '3:script/test/runtime-provenance.sh'
    '3:script/check-runtime-provenance.sh'
    '3:script/test/msb-krun-compat-contract.sh'
    '3:script/test/build-workflow.sh'
    '3:script/test/rust-toolchain-consistency.sh'
    '3:script/test/retry-abandoned-legs-contract.sh'
    '3:script/test/audit-rust-deps-contract.sh'
    '3:script/test/standard-release-pin.sh'
    '3:script/test/standard-release-pin-test.sh'
    '3:script/test/no-image-source-dependency.sh'
    '3:script/test/no-image-source-dependency-test.sh'
    '3:script/test/adr-number-uniqueness.sh'
    '3:script/test/adr-number-uniqueness-test.sh'
    '3:script/test/chrome-example-contract.sh'
    '3:script/test/chrome-example-contract-test.sh'
    '3:script/test/e2e-image-cleanup-contract.sh'
    '3:script/test/reclaim-docker-cache-contract.sh'
    '3:script/test/e2e-image-pins-contract.sh'
    '3:script/test/e2e-release-contract.sh'
    '2:script/test/egress-default-deny-contract.sh'
    '3:script/test/config-dir-guard-contract.sh'
    '3:script/test/config-mounts-contract.sh'
    '2:script/test/build-provenance-contract.sh'
    '1:script/test/persisted-network-contract.sh'
    '3:script/test/cpu-commitment-native-contract.sh'
    '3:script/test/access-prompt-tmux-oracle.sh'
    '3:script/test/launch-argv-order.sh'
)

validate_contract_scripts() {
    local entry shard script prior index
    local -a counts
    counts=(0 0 0)

    # A deletion must fail the guard-only seam rather than making a shard green
    # by running no contracts. The 27 entries reflect the retired
    # pin-store-upgrade-contract.sh after three controls were added to #549's
    # original 24-script measurement.
    [[ ${#contract_scripts[@]} -eq 27 ]] ||
        fail "contract script list has ${#contract_scripts[@]} entries, expected 27"

    for ((index = 0; index < ${#contract_scripts[@]}; index++)); do
        entry="${contract_scripts[index]}"
        shard="${entry%%:*}"
        script="${entry#*:}"
        [[ "$shard" =~ ^[1-9][0-9]*$ && "$script" == script/*.sh ]] ||
            fail "malformed contract script entry: $entry"
        ((shard <= contract_shard_count)) ||
            fail "contract script entry has out-of-range shard: $entry"
        for prior in "${contract_scripts[@]:0:index}"; do
            [[ "${prior#*:}" != "$script" ]] ||
                fail "contract script is assigned more than once: $script"
        done
        counts[shard - 1]=$((counts[shard - 1] + 1))
    done

    for ((index = 0; index < contract_shard_count; index++)); do
        ((counts[index] > 0)) || fail "contract shard $((index + 1)) has no scripts"
    done
}

guard_only=false
shard_spec=""
while (($#)); do
    case "$1" in
        --guard-only)
            [[ "$guard_only" == false ]] || { usage >&2; exit 2; }
            guard_only=true
            shift
            ;;
        --shard)
            (($# >= 2)) || { usage >&2; exit 2; }
            [[ -z "$shard_spec" ]] || { usage >&2; exit 2; }
            shard_spec="$2"
            shift 2
            ;;
        *)
            usage >&2
            exit 2
            ;;
    esac
done

shard_index=""
if [[ -n "$shard_spec" ]]; then
    if ! [[ "$shard_spec" =~ ^([1-9][0-9]*)/([1-9][0-9]*)$ ]]; then
        fail "malformed shard '$shard_spec'; expected I/N"
    fi
    shard_index="${BASH_REMATCH[1]}"
    shard_count="${BASH_REMATCH[2]}"
    if ((shard_count != contract_shard_count || shard_index > shard_count)); then
        fail "shard '$shard_spec' is outside the $contract_shard_count-shard contract plan"
    fi
fi

validate_contract_scripts

run_guard_rails=false
if [[ "$guard_only" == true || -z "$shard_index" || "$shard_index" == 1 ]]; then
    run_guard_rails=true
fi

if [[ "$guard_only" == false ]]; then
    # --- Harness tooling (ADR-0072) -----------------------------------------
    # The shell suites call the `harness` binary by path, so it is built once
    # here and never through `cargo run`. HARNESS_BIN_DIR is what every caller
    # reads; cargo itself is asked where the binaries went, because
    # CARGO_TARGET_DIR and a configured build.target both move them.
    cargo build --locked --manifest-path "$REPO_ROOT/Cargo.toml" -p agent-vm-harness --bins
    # The harness checks are not per-shard work: `lint` runs the workspace clippy
    # and the `test` shards run the harness unit tests, so a matrix would pay for
    # three identical runs. An unsharded local gate keeps them, so it still
    # stands alone as the whole story.
    if [[ -z "$shard_index" ]]; then
        cargo clippy --locked --manifest-path "$REPO_ROOT/Cargo.toml" \
            -p agent-vm-harness --all-targets -- -D warnings
        cargo test --locked --manifest-path "$REPO_ROOT/Cargo.toml" -p agent-vm-harness
    fi
    harness_target="$(cargo metadata --locked --no-deps --format-version 1 |
        jq -r .target_directory)" || fail 'cannot read the cargo target directory'
    export HARNESS_BIN_DIR="${HARNESS_BIN_DIR:-$harness_target/debug}"
    harness="${HARNESS_BIN_DIR:-$REPO_ROOT/target/debug}/harness"
    [[ -x "$harness" ]] ||
        fail "harness not found at $harness; run: cargo build --locked -p agent-vm-harness --bins"

    scripts_run=0
    for entry in "${contract_scripts[@]}"; do
        shard="${entry%%:*}"
        script="${entry#*:}"
        if [[ -z "$shard_index" || "$shard" == "$shard_index" ]]; then
            echo "ci-contracts: shard ${shard}/${contract_shard_count}: bash $script"
            bash "$REPO_ROOT/$script"
            scripts_run=$((scripts_run + 1))
        fi
    done
    ((scripts_run > 0)) || fail "contract shard $shard_spec ran no scripts"

    # The compatibility evidence compiles the same dependency tree `lint` already
    # builds, so CI's `lint` job owns it and a matrix does not pay for three
    # identical runs. An unsharded local gate keeps it, so the script still
    # stands alone as the whole story of this leg.
    if [[ -z "$shard_index" ]]; then
        cargo test --locked --manifest-path "$REPO_ROOT/Cargo.toml" -p msb-krun-compat-evidence
        cargo clippy --locked --manifest-path "$REPO_ROOT/Cargo.toml" \
            -p msb-krun-compat-evidence --all-targets -- -D warnings
    fi

    # #826/#902: an anchor proves the find text is present, not that the
    # replacement still compiles -- a row whose injection named a renamed API
    # read as healthy for three commits. This build-checks a *sample* of the rows
    # in every contracts run (a seeded ranking, so a different commit checks a
    # different subset; it is not a bounded rotation and no row is guaranteed a
    # turn), and `.github/workflows/mutation-ledger.yml` checks every row on a
    # schedule plus `workflow_dispatch`. A commit's changed paths add every row
    # anchored in them on top of that sample, so a stale row fails the commit that
    # made it stale. Each row is compiled, compiled rust-only (a proof row, whose
    # verifier-side errors need the Verus gate) or shell-parsed (`bash -n`); the
    # total names each. A successful build does not prove a row's filter still
    # matches or its mutant still fails: the manual matrix answers that.
    # Measured on a loaded 8-core host for six rows: 275 s warm, 825 s with an
    # empty mutation target dir (the warm-ups are that run's cost, and the job's
    # cargo cache is what keeps them from recurring). Four rows keeps this off the
    # contracts leg's critical path; raise it with EGRESS_MUTATIONS_COMPILE_SAMPLE.
    # The sample alone takes shard 2, which carries the fewest scripts; when there
    # are changed paths the combined selection is sharded across every job.
    compile_sample="${EGRESS_MUTATIONS_COMPILE_SAMPLE:-4}"
    compile_seed="$(git -C "$REPO_ROOT" rev-parse --verify HEAD)" ||
        fail 'cannot read HEAD; the mutation compile sample needs a seed'
    # A shallow CI checkout has no base commit, so ask the event payload for it
    # and fetch that one commit. EGRESS_MUTATIONS_CHANGED_SINCE overrides it for
    # local probes; without either, compare the branch and working tree with
    # origin/main when that ref exists.
    changed_base="${EGRESS_MUTATIONS_CHANGED_SINCE:-}"
    if [[ -z "$changed_base" && -n "${GITHUB_EVENT_PATH:-}" && -r "${GITHUB_EVENT_PATH:-}" ]]; then
        case "${GITHUB_EVENT_NAME:-}" in
            pull_request | pull_request_target)
                changed_base="$(jq -r '.pull_request.base.sha // empty' "$GITHUB_EVENT_PATH")"
                ;;
            push)
                changed_base="$(jq -r '.before // empty' "$GITHUB_EVENT_PATH")"
                ;;
        esac
    fi
    changed_list="$(git -C "$REPO_ROOT" diff --name-only HEAD)" ||
        fail 'cannot diff the working tree for the mutation compile sweep'
    if [[ -n "$changed_base" && ! "$changed_base" =~ ^0+$ ]]; then
        if ! git -C "$REPO_ROOT" cat-file -e "${changed_base}^{commit}" 2>/dev/null; then
            git -C "$REPO_ROOT" fetch --no-tags --depth=1 origin "$changed_base" >/dev/null 2>&1 ||
                fail "cannot fetch changed base $changed_base for the mutation compile sweep"
        fi
        base_list="$(git -C "$REPO_ROOT" diff --name-only "$changed_base" HEAD)" ||
            fail "cannot diff $changed_base against HEAD for the mutation compile sweep"
        changed_list="$base_list"$'\n'"$changed_list"
    elif [[ -z "${GITHUB_EVENT_PATH:-}" ]] &&
        git -C "$REPO_ROOT" rev-parse --verify -q origin/main >/dev/null 2>&1; then
        local_base="$(git -C "$REPO_ROOT" merge-base origin/main HEAD || true)"
        if [[ -n "$local_base" ]]; then
            local_list="$(git -C "$REPO_ROOT" diff --name-only "$local_base" HEAD)" ||
                fail "cannot diff $local_base against HEAD for the mutation compile sweep"
            changed_list="$local_list"$'\n'"$changed_list"
        fi
    fi
    changed_paths=()
    while IFS= read -r path; do
        if [[ -n "$path" ]]; then
            changed_paths+=("$path")
        fi
    done <<< "$changed_list"
    # `+` keeps an empty array safe under `set -u` on bash 3.2, which is what
    # `/bin/bash` is on a macOS host.
    compile_evidence=()
    if [[ -n "${EGRESS_MUTATIONS_EVIDENCE:-}" ]]; then
        compile_evidence=(--evidence "$EGRESS_MUTATIONS_EVIDENCE")
    fi
    compile_changed=()
    compile_shard=()
    if ((${#changed_paths[@]} > 0)); then
        for path in "${changed_paths[@]}"; do
            compile_changed+=(--changed-path "$path")
        done
        if [[ -n "$shard_index" ]]; then
            compile_shard=(--shard "$((shard_index - 1))/$contract_shard_count")
        fi
        compile_sample_args=()
        if [[ -z "$shard_index" || "$shard_index" == 2 ]]; then
            compile_sample_args=(--sample "$compile_sample" --sample-seed "$compile_seed")
        fi
        "$harness" egress-mutations --check-compiles \
            ${compile_sample_args[@]+"${compile_sample_args[@]}"} \
            ${compile_shard[@]+"${compile_shard[@]}"} \
            "${compile_changed[@]}" \
            ${compile_evidence[@]+"${compile_evidence[@]}"}
    elif [[ -z "$shard_index" || "$shard_index" == 2 ]]; then
        "$harness" egress-mutations --check-compiles \
            --sample "$compile_sample" \
            --sample-seed "$compile_seed" \
            ${compile_evidence[@]+"${compile_evidence[@]}"}
    fi

    # These harness controls are not scripts, so they share the third shard with
    # the related small controls. Both still run in a full, unsharded local gate.
    if [[ -z "$shard_index" || "$shard_index" == 3 ]]; then
        "$harness" detached-run "$harness" direct-terminal --self-test
        "$harness" egress-mutations --check-anchors
    fi
fi

# --- Shell guard rail --------------------------------------------------------
if [[ "$run_guard_rails" == true ]]; then
# Guard rail for the shell this workflow runs: every script the commands above
# execute, the scripts those invoke in turn, scripts other jobs in this workflow
# run, and the fixtures they use belong in both lists. Scripts only other
# workflows run are guarded there. The example image scripts (Chrome wrapper,
# Go/Rust installers) moved to agent-vm-images, whose
# script/test/example-layers.sh guards them.
syntax_check=(
    script/test/ci-test-shard.sh
    script/test/no-host-python.sh
    script/test/no-host-python-test.sh
    script/test/launch-argv-order.sh
    script/test/access-prompt-tmux-oracle.sh
    vendor/microsandbox/vendor/libkrunfw/build_in_docker.sh
    script/check-runtime-provenance.sh
    script/test/runtime-provenance.sh
    script/test/msb-krun-compat.sh
    script/test/msb-krun-compat-contract.sh
    script/build/macos.sh
    script/test/build-workflow.sh
    script/test/notifier-contract.sh
    script/test/keychain-contract.sh
    script/test/single-binary-contract.sh
    script/test/cpu-commitment-native.sh
    script/test/cpu-commitment-native-contract.sh
    script/check-rust-toolchain.sh
    script/test/rust-toolchain-consistency.sh
    script/test/fixtures/fake-awk.sh
    script/test/fixtures/fake-cmp.sh
    script/test/fixtures/fake-plutil.sh
    script/test/standard-release-pin.sh
    script/test/standard-release-pin-test.sh
    script/test/no-image-source-dependency.sh
    script/test/no-image-source-dependency-test.sh
    script/test/adr-number-uniqueness.sh
    script/test/adr-number-uniqueness-test.sh
    script/test/chrome-example-contract.sh
    script/test/chrome-example-contract-test.sh
    script/test/e2e-release-contract.sh
    script/test/e2e-image-pins-contract.sh
    script/test/lib/e2e-image-pins.sh
    script/test/e2e-image-cleanup-contract.sh
    script/test/reclaim-docker-cache.sh
    script/test/reclaim-docker-cache-contract.sh
    script/test/persisted-network-live.sh
    script/test/persisted-network-contract.sh
    script/test/build-provenance-contract.sh
    script/test/lib/persisted-network.sh
    script/test/fixtures/persisted-network/guest-pn4-write.sh
    script/test/fixtures/persisted-network/guest-pn-probe.sh
    script/test/config-dir-guard-live.sh
    script/test/config-dir-guard-contract.sh
    script/test/config-mounts-live.sh
    script/test/config-mounts-contract.sh
    script/test/fixtures/config-mounts/guest-cm-probe.sh
    script/test/fixtures/config-mounts/guest-gm-probe.sh
    script/test/fixtures/config-mounts/guest-gb-probe.sh
    script/test/fixtures/config-dir-guard/guest-n1a.sh
    script/test/fixtures/config-dir-guard/guest-n1b.sh
    script/test/fixtures/config-dir-guard/guest-n3.sh
    script/test/fixtures/config-dir-guard/guest-n4.sh
    script/test/fixtures/config-dir-guard/guest-n5.sh
    script/test/fixtures/config-dir-guard/guest-n7.sh
    script/test/lib/config-dir-guard.sh
    script/test/egress-default-deny.sh
    script/test/egress-default-deny-contract.sh
    script/test/fixtures/egress-probe.sh
    script/test/fixtures/direct-terminal/guest-probe.sh
    script/test/e2e-released-image.sh
    script/test/e2e.sh
    script/test/lib/released-image-checks.sh
    script/test/lib/e2e-image-cleanup.sh
    script/test/non-utf8-home-rows.sh
    script/test/ci-legs.sh
    script/retry-abandoned-legs.sh
    script/test/retry-abandoned-legs-contract.sh
    script/audit-rust-deps.sh
    script/test/audit-rust-deps-contract.sh
    script/test/fixtures/fake-gh.sh
    script/test/fixtures/stub-harness.sh
    "$self_relative"
)

# The lint list below runs every guarded script plus the nested vendored script
# that `build_in_docker.sh` invokes; it is deliberately a superset-by-one of
# syntax_check rather than a divergence from the criterion above.
shellcheck_files=(
    script/test/ci-test-shard.sh
    script/test/no-host-python.sh
    script/test/no-host-python-test.sh
    script/test/launch-argv-order.sh
    script/test/access-prompt-tmux-oracle.sh
    vendor/microsandbox/vendor/libkrunfw/build_in_docker.sh
    vendor/microsandbox/vendor/libkrunfw/scripts/test-build-in-docker.sh
    script/check-runtime-provenance.sh
    script/test/runtime-provenance.sh
    script/test/msb-krun-compat.sh
    script/test/msb-krun-compat-contract.sh
    script/build/macos.sh
    script/test/build-workflow.sh
    script/test/notifier-contract.sh
    script/test/keychain-contract.sh
    script/test/single-binary-contract.sh
    script/test/cpu-commitment-native.sh
    script/test/cpu-commitment-native-contract.sh
    script/check-rust-toolchain.sh
    script/test/rust-toolchain-consistency.sh
    script/test/fixtures/fake-awk.sh
    script/test/fixtures/fake-cmp.sh
    script/test/fixtures/fake-plutil.sh
    script/test/standard-release-pin.sh
    script/test/standard-release-pin-test.sh
    script/test/no-image-source-dependency.sh
    script/test/no-image-source-dependency-test.sh
    script/test/adr-number-uniqueness.sh
    script/test/adr-number-uniqueness-test.sh
    script/test/chrome-example-contract.sh
    script/test/chrome-example-contract-test.sh
    script/test/e2e-release-contract.sh
    script/test/e2e-image-pins-contract.sh
    script/test/lib/e2e-image-pins.sh
    script/test/e2e-image-cleanup-contract.sh
    script/test/reclaim-docker-cache.sh
    script/test/reclaim-docker-cache-contract.sh
    script/test/persisted-network-live.sh
    script/test/persisted-network-contract.sh
    script/test/build-provenance-contract.sh
    script/test/lib/persisted-network.sh
    script/test/fixtures/persisted-network/guest-pn4-write.sh
    script/test/fixtures/persisted-network/guest-pn-probe.sh
    script/test/config-dir-guard-live.sh
    script/test/config-dir-guard-contract.sh
    script/test/config-mounts-live.sh
    script/test/config-mounts-contract.sh
    script/test/fixtures/config-mounts/guest-cm-probe.sh
    script/test/fixtures/config-mounts/guest-gm-probe.sh
    script/test/fixtures/config-mounts/guest-gb-probe.sh
    script/test/fixtures/config-dir-guard/guest-n1a.sh
    script/test/fixtures/config-dir-guard/guest-n1b.sh
    script/test/fixtures/config-dir-guard/guest-n3.sh
    script/test/fixtures/config-dir-guard/guest-n4.sh
    script/test/fixtures/config-dir-guard/guest-n5.sh
    script/test/fixtures/config-dir-guard/guest-n7.sh
    script/test/lib/config-dir-guard.sh
    script/test/egress-default-deny.sh
    script/test/egress-default-deny-contract.sh
    script/test/fixtures/egress-probe.sh
    script/test/fixtures/direct-terminal/guest-probe.sh
    script/test/e2e-released-image.sh
    script/test/e2e.sh
    script/test/lib/released-image-checks.sh
    script/test/lib/e2e-image-cleanup.sh
    script/test/non-utf8-home-rows.sh
    script/test/ci-legs.sh
    script/retry-abandoned-legs.sh
    script/test/retry-abandoned-legs-contract.sh
    script/audit-rust-deps.sh
    script/test/audit-rust-deps-contract.sh
    script/test/fixtures/fake-gh.sh
    script/test/fixtures/stub-harness.sh
    "$self_relative"
)

# The guard guards itself (issue #127): both lists claim to describe the shell
# this workflow runs, so dropping this script from one fails loudly here.
assert_listed() {
    local list_name="$1" needle="$2" entry
    shift 2
    for entry in "$@"; do
        [[ "$entry" == "$needle" ]] && return 0
    done
    fail "script ($needle) is missing from the $list_name guard list"
}
assert_listed 'bash -n' "$self_relative" "${syntax_check[@]}"
assert_listed 'shellcheck' "$self_relative" "${shellcheck_files[@]}"

assert_listed 'bash -n' 'script/test/single-binary-contract.sh' "${syntax_check[@]}"
assert_listed 'shellcheck' 'script/test/single-binary-contract.sh' "${shellcheck_files[@]}"
# ci.yml's test matrix runs the shard runner, so the shell guard covers it: it
# decides which test targets each leg executes, so a typo here would run a
# shard's worth of tests nowhere.
# ci.yml's `macos` and `build-script` jobs run this one, and it is the only way a
# developer reproduces those legs: it owns their pinned environment and their
# receipt.
assert_listed 'bash -n' 'script/test/ci-legs.sh' "${syntax_check[@]}"
assert_listed 'shellcheck' 'script/test/ci-legs.sh' "${shellcheck_files[@]}"
assert_listed 'bash -n' 'script/test/ci-test-shard.sh' "${syntax_check[@]}"
assert_listed 'shellcheck' 'script/test/ci-test-shard.sh' "${shellcheck_files[@]}"
# ADR-0072's guard and its controls decide whether host Python comes back, so
# neither may drop out of the shell guard that keeps them parseable and linted.
assert_listed 'bash -n' 'script/test/no-host-python.sh' "${syntax_check[@]}"
assert_listed 'shellcheck' 'script/test/no-host-python.sh' "${shellcheck_files[@]}"
assert_listed 'bash -n' 'script/test/no-host-python-test.sh' "${syntax_check[@]}"
assert_listed 'shellcheck' 'script/test/no-host-python-test.sh' "${shellcheck_files[@]}"
# ci.yml's macOS keychain contract job runs this one, and it is the only caller of
# the opt-in `--ignored` test that spends the real `/usr/bin/security`.
assert_listed 'bash -n' 'script/test/keychain-contract.sh' "${syntax_check[@]}"
assert_listed 'shellcheck' 'script/test/keychain-contract.sh' "${shellcheck_files[@]}"
# The notifier contract compiles, signs and executes the real helper on macOS,
# so it is a gate nothing else reaches: keep it parseable and linted.
assert_listed 'bash -n' 'script/test/notifier-contract.sh' "${syntax_check[@]}"
assert_listed 'shellcheck' 'script/test/notifier-contract.sh' "${shellcheck_files[@]}"
assert_listed 'bash -n' 'script/test/persisted-network-live.sh' "${syntax_check[@]}"
assert_listed 'shellcheck' 'script/test/persisted-network-live.sh' "${shellcheck_files[@]}"
assert_listed 'bash -n' 'script/test/persisted-network-contract.sh' "${syntax_check[@]}"
assert_listed 'shellcheck' 'script/test/persisted-network-contract.sh' "${shellcheck_files[@]}"
assert_listed 'bash -n' 'script/test/e2e-image-pins-contract.sh' "${syntax_check[@]}"
assert_listed 'shellcheck' 'script/test/e2e-image-pins-contract.sh' "${shellcheck_files[@]}"
# ci.yml's test job runs this one on shard 0 to prove, uncaptured, that the two
# non-UTF-8 HOME rows execute (#626).
assert_listed 'bash -n' 'script/test/non-utf8-home-rows.sh' "${syntax_check[@]}"
assert_listed 'shellcheck' 'script/test/non-utf8-home-rows.sh' "${shellcheck_files[@]}"
assert_listed 'bash -n' 'script/test/lib/e2e-image-pins.sh' "${syntax_check[@]}"
assert_listed 'shellcheck' 'script/test/lib/e2e-image-pins.sh' "${shellcheck_files[@]}"
assert_listed 'bash -n' 'script/test/build-provenance-contract.sh' "${syntax_check[@]}"
assert_listed 'shellcheck' 'script/test/build-provenance-contract.sh' "${shellcheck_files[@]}"
assert_listed 'bash -n' 'script/test/lib/persisted-network.sh' "${syntax_check[@]}"
assert_listed 'shellcheck' 'script/test/lib/persisted-network.sh' "${shellcheck_files[@]}"
assert_listed 'bash -n' 'script/test/fixtures/persisted-network/guest-pn4-write.sh' "${syntax_check[@]}"
assert_listed 'shellcheck' 'script/test/fixtures/persisted-network/guest-pn4-write.sh' "${shellcheck_files[@]}"
assert_listed 'bash -n' 'script/test/fixtures/direct-terminal/guest-probe.sh' "${syntax_check[@]}"
assert_listed 'shellcheck' 'script/test/fixtures/direct-terminal/guest-probe.sh' "${shellcheck_files[@]}"
assert_listed 'bash -n' 'script/test/fixtures/persisted-network/guest-pn-probe.sh' "${syntax_check[@]}"
assert_listed 'shellcheck' 'script/test/fixtures/persisted-network/guest-pn-probe.sh' "${shellcheck_files[@]}"

# These explicit checks are independent of the join's dispatch list: deleting
# a membership must fail even when only the guard seam is selected.
assert_listed 'bash -n' 'script/test/egress-default-deny.sh' "${syntax_check[@]}"
assert_listed 'bash -n' 'script/test/egress-default-deny-contract.sh' "${syntax_check[@]}"
assert_listed 'bash -n' 'script/test/fixtures/egress-probe.sh' "${syntax_check[@]}"
assert_listed 'shellcheck' 'script/test/egress-default-deny.sh' "${shellcheck_files[@]}"
assert_listed 'shellcheck' 'script/test/egress-default-deny-contract.sh' "${shellcheck_files[@]}"
assert_listed 'shellcheck' 'script/test/fixtures/egress-probe.sh' "${shellcheck_files[@]}"
assert_listed 'bash -n' 'script/test/config-dir-guard-live.sh' "${syntax_check[@]}"
assert_listed 'bash -n' 'script/test/config-dir-guard-contract.sh' "${syntax_check[@]}"
assert_listed 'bash -n' 'script/test/lib/config-dir-guard.sh' "${syntax_check[@]}"
assert_listed 'bash -n' 'script/test/fixtures/config-dir-guard/guest-n1a.sh' "${syntax_check[@]}"
assert_listed 'bash -n' 'script/test/fixtures/config-dir-guard/guest-n1b.sh' "${syntax_check[@]}"
assert_listed 'bash -n' 'script/test/fixtures/config-dir-guard/guest-n3.sh' "${syntax_check[@]}"
assert_listed 'bash -n' 'script/test/fixtures/config-dir-guard/guest-n4.sh' "${syntax_check[@]}"
assert_listed 'bash -n' 'script/test/fixtures/config-dir-guard/guest-n5.sh' "${syntax_check[@]}"
assert_listed 'bash -n' 'script/test/fixtures/config-dir-guard/guest-n7.sh' "${syntax_check[@]}"
assert_listed 'shellcheck' 'script/test/config-dir-guard-live.sh' "${shellcheck_files[@]}"
assert_listed 'shellcheck' 'script/test/config-dir-guard-contract.sh' "${shellcheck_files[@]}"
assert_listed 'shellcheck' 'script/test/lib/config-dir-guard.sh' "${shellcheck_files[@]}"
assert_listed 'shellcheck' 'script/test/fixtures/config-dir-guard/guest-n1a.sh' "${shellcheck_files[@]}"
assert_listed 'shellcheck' 'script/test/fixtures/config-dir-guard/guest-n1b.sh' "${shellcheck_files[@]}"
assert_listed 'shellcheck' 'script/test/fixtures/config-dir-guard/guest-n3.sh' "${shellcheck_files[@]}"
assert_listed 'shellcheck' 'script/test/fixtures/config-dir-guard/guest-n4.sh' "${shellcheck_files[@]}"
assert_listed 'shellcheck' 'script/test/fixtures/config-dir-guard/guest-n5.sh' "${shellcheck_files[@]}"
assert_listed 'shellcheck' 'script/test/fixtures/config-dir-guard/guest-n7.sh' "${shellcheck_files[@]}"
assert_listed 'bash -n' 'script/test/config-mounts-live.sh' "${syntax_check[@]}"
assert_listed 'bash -n' 'script/test/config-mounts-contract.sh' "${syntax_check[@]}"
assert_listed 'bash -n' 'script/test/fixtures/config-mounts/guest-cm-probe.sh' "${syntax_check[@]}"
assert_listed 'shellcheck' 'script/test/config-mounts-live.sh' "${shellcheck_files[@]}"
assert_listed 'shellcheck' 'script/test/config-mounts-contract.sh' "${shellcheck_files[@]}"
assert_listed 'shellcheck' 'script/test/fixtures/config-mounts/guest-cm-probe.sh' "${shellcheck_files[@]}"
assert_listed 'bash -n' 'script/test/fixtures/config-mounts/guest-gb-probe.sh' "${syntax_check[@]}"
assert_listed 'shellcheck' 'script/test/fixtures/config-mounts/guest-gb-probe.sh' "${shellcheck_files[@]}"
# #455's sweep lib is sourced by e2e.sh, so both guards need it as an input:
# the linter resolves a sourced file only when it is one of the inputs. Nothing
# scans script/test/, so the new contract needs its own pair as well.
assert_listed 'bash -n' 'script/test/lib/e2e-image-cleanup.sh' "${syntax_check[@]}"
assert_listed 'shellcheck' 'script/test/lib/e2e-image-cleanup.sh' "${shellcheck_files[@]}"
assert_listed 'bash -n' 'script/test/e2e-image-cleanup-contract.sh' "${syntax_check[@]}"
assert_listed 'shellcheck' 'script/test/e2e-image-cleanup-contract.sh' "${shellcheck_files[@]}"
# #473's operator reclaim tool is executed by its own contract, so both the tool
# and the contract are guard inputs.
assert_listed 'bash -n' 'script/test/reclaim-docker-cache.sh' "${syntax_check[@]}"
assert_listed 'shellcheck' 'script/test/reclaim-docker-cache.sh' "${shellcheck_files[@]}"
assert_listed 'bash -n' 'script/test/reclaim-docker-cache-contract.sh' "${syntax_check[@]}"
assert_listed 'shellcheck' 'script/test/reclaim-docker-cache-contract.sh' "${shellcheck_files[@]}"
# ci-retry.yml cannot execute before merge, so its caller, fake, malformed
# selector fixture and contract must stay in both pre-merge guard lists.
assert_listed 'bash -n' 'script/retry-abandoned-legs.sh' "${syntax_check[@]}"
assert_listed 'shellcheck' 'script/retry-abandoned-legs.sh' "${shellcheck_files[@]}"
assert_listed 'bash -n' 'script/test/retry-abandoned-legs-contract.sh' "${syntax_check[@]}"
assert_listed 'shellcheck' 'script/test/retry-abandoned-legs-contract.sh' "${shellcheck_files[@]}"
assert_listed 'bash -n' 'script/test/fixtures/fake-gh.sh' "${syntax_check[@]}"
assert_listed 'shellcheck' 'script/test/fixtures/fake-gh.sh' "${shellcheck_files[@]}"
assert_listed 'bash -n' 'script/test/fixtures/stub-harness.sh' "${syntax_check[@]}"
assert_listed 'shellcheck' 'script/test/fixtures/stub-harness.sh' "${shellcheck_files[@]}"

is_vendored() {
    [[ "$1" == vendor/microsandbox/* ]]
}

# Vendored entries exist only once the recursive submodule is initialized, which
# CI's checkout does. A bare worktree legitimately lacks them, so they are skipped
# with a notice instead of dying on a baffling ENOENT; this cannot weaken CI,
# because the provenance check above already fails loudly when the submodule is
# missing. A missing *non*-vendored entry is a hard failure: that means the guard
# list has drifted from the scripts the workflow actually runs.
for script_file in "${syntax_check[@]}"; do
    file="$REPO_ROOT/$script_file"
    if [[ ! -f "$file" ]]; then
        if is_vendored "$script_file"; then
            echo "notice: skipping bash -n for $script_file (submodule not initialized; run: git submodule update --init --recursive)" >&2
            continue
        fi
        fail "bash -n target missing: $script_file (guard list drifted?)"
    fi
    # Per-file on purpose: `bash -n a b c` parses only `a` -- the rest become
    # positional parameters -- so a single multi-file invocation would guard
    # exactly one entry (issue #127). Do not collapse this into one call.
    bash -n "$file" || fail "bash -n failed for $script_file"
done

if ! command -v shellcheck >/dev/null 2>&1; then
    fail "shellcheck is required but not on PATH (macOS: brew install shellcheck; Debian/Ubuntu: sudo apt-get install -y shellcheck)"
fi

present=()
for script_file in "${shellcheck_files[@]}"; do
    file="$REPO_ROOT/$script_file"
    if [[ ! -f "$file" ]]; then
        if is_vendored "$script_file"; then
            echo "notice: skipping shellcheck for $script_file (submodule not initialized; run: git submodule update --init --recursive)" >&2
            continue
        fi
        fail "shellcheck target missing: $script_file (guard list drifted?)"
    fi
    present+=("$file")
done
shellcheck "${present[@]}" || fail "shellcheck reported findings"

# --- Host Python guard (ADR-0072) --------------------------------------------
# Boot-free, submodule-free and cheap, so it runs in both modes: a new `python3`
# call fails the gate the moment it is written, not when it runs. Its own controls
# run with it, because a guard nobody exercises is a guard that will be switched
# off. Last, so the shell guard's own self-checks (which a scratch-root copy of
# this script relies on) always answer first.
bash "$REPO_ROOT/script/test/no-host-python.sh"
bash "$REPO_ROOT/script/test/no-host-python-test.sh"
fi

if [[ "$guard_only" == true ]]; then
    echo "shell and host-Python guard rails passed"
elif [[ -n "$shard_index" ]]; then
    echo "ci contract shard $shard_spec passed"
else
    echo "ci provenance/contract checks and guard rails passed"
fi
