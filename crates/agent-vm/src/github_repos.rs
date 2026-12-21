//! Host-managed GitHub repository allow-list authority and pure-Rust git
//! metadata discovery (#801).
//!
//! Repository-controlled files (`.git/config`, `.gitmodules`, linked-worktree
//! metadata) are untrusted input and guest-writable across sessions. This module
//! separates **discovery** ([`parse`]) from **authority** ([`store`]):
//!
//! * Discovery parses git metadata directly in Rust using descriptor-anchored
//!   `O_NOFOLLOW` opens and bounded reads — never spawning `git`, never
//!   following symlinks, and never expanding `[include]`/`[includeIf]`.
//! * Authority lives solely in `~/.config/agent-vm/projects/<id>/github-repos.json`
//!   (verified with ADR-0040 / ADR-0073 checks and protected from live binds).
//! * Detected repositories need an approved or declined decision. A launch
//!   narrows token scope to the approved repositories plus `--repo` flags; an
//!   undecided repository fails closed non-interactively or opens the
//!   interactive per-repository selector on a foreground terminal before any
//!   VM/session/MSB/credential side effects occur.

use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Result, anyhow};
use vstd::prelude::*;

use crate::config_pins::prompt::{ApprovalTerminal, StdTerminal};
use crate::one_line;
use crate::project::ProjectDir;

pub(crate) mod parse;
pub(crate) mod prompt;
pub(crate) mod store;

#[cfg(test)]
mod tests;

/// Host-managed approved GitHub repository manifest per project.
pub(crate) const GITHUB_REPOS_FILE: &str = "github-repos.json";

verus! {
pub(crate) const MAX_OWNER_BYTES: usize = 39;
pub(crate) const MAX_REPO_NAME_BYTES: usize = 100;
/// `owner/repo` = 39 + 1 + 100.
pub(crate) const MAX_REPO_SLUG_BYTES: usize = 140;
pub(crate) const MAX_GIT_METADATA_FILE_BYTES: u64 = 1024 * 1024;
pub(crate) const MAX_GIT_CONFIG_LINES: usize = 16_384;
pub(crate) const MAX_DETECTED_REPOS: usize = 256;
pub(crate) const MAX_APPROVED_REPOS_PER_PROJECT: usize = 256;
pub(crate) const MAX_GITHUB_REPOS_STORE_BYTES: u64 = 256 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Structural)]
pub(crate) enum RepoGateDecision {
    SkipDetection,
    NoneDetected,
    CapExceeded,
    RefuseStoreProblem,
    AllowDecided,
    RequireDecision,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RepoGateFacts {
    pub(crate) no_git: bool,
    pub(crate) cap_exceeded: bool,
    pub(crate) detected_count: usize,
    pub(crate) undecided_count: usize,
    pub(crate) store_usable: bool,
}

#[allow(clippy::manual_range_contains)]
pub(crate) open spec fn is_owner_byte_spec(b: u8) -> bool {
    (0x41u8 <= b && b <= 0x5au8)
        || (0x61u8 <= b && b <= 0x7au8)
        || (0x30u8 <= b && b <= 0x39u8)
        || b == 0x2du8
        || b == 0x5fu8
}

pub(crate) open spec fn is_repo_byte_spec(b: u8) -> bool {
    is_owner_byte_spec(b) || b == 0x2eu8
}

pub(crate) open spec fn is_dot_or_dotdot_spec(seg: Seq<u8>) -> bool {
    (seg.len() == 1 && seg[0] == 0x2eu8)
        || (seg.len() == 2 && seg[0] == 0x2eu8 && seg[1] == 0x2eu8)
}

pub(crate) open spec fn slug_valid_at_spec(b: Seq<u8>, slash: int) -> bool {
    0 < slash && slash < b.len()
        && slash <= MAX_OWNER_BYTES
        && (b.len() - slash - 1) > 0
        && (b.len() - slash - 1) <= MAX_REPO_NAME_BYTES
        && b[slash] == 0x2fu8
        && (forall|i: int| 0 <= i < slash ==> is_owner_byte_spec(b[i]))
        && (forall|i: int| slash + 1 <= i < b.len() ==> is_repo_byte_spec(b[i]))
        && !is_dot_or_dotdot_spec(b.subrange(0, slash))
        && !is_dot_or_dotdot_spec(b.subrange(slash + 1, b.len() as int))
}

pub(crate) open spec fn repo_slug_bytes_valid_spec(b: Seq<u8>) -> bool {
    1 <= b.len() && b.len() <= MAX_REPO_SLUG_BYTES
        && exists|slash: int| slug_valid_at_spec(b, slash)
}

#[allow(clippy::manual_range_contains)]
pub(crate) open spec fn ascii_fold_spec(b: u8) -> u8 {
    if 0x41u8 <= b && b <= 0x5au8 {
        (b + 32) as u8
    } else {
        b
    }
}

#[allow(clippy::manual_range_contains)]
pub(crate) fn is_owner_byte(b: u8) -> (ok: bool)
    ensures
        ok == is_owner_byte_spec(b),
{
    (0x41u8 <= b && b <= 0x5au8)
        || (0x61u8 <= b && b <= 0x7au8)
        || (0x30u8 <= b && b <= 0x39u8)
        || b == 0x2du8
        || b == 0x5fu8
}

#[allow(clippy::manual_range_contains)]
pub(crate) fn is_repo_byte(b: u8) -> (ok: bool)
    ensures
        ok == is_repo_byte_spec(b),
{
    is_owner_byte(b) || b == 0x2eu8
}

proof fn lemma_only_slash_candidate(bytes: Seq<u8>, slash: int)
    requires
        0 < slash < bytes.len(),
        bytes[slash] == 0x2fu8,
        forall|k: int| 0 <= k < slash ==> bytes[k] != 0x2fu8,
        !slug_valid_at_spec(bytes, slash),
    ensures
        forall|s: int| !slug_valid_at_spec(bytes, s),
{
    assert forall|s: int| !slug_valid_at_spec(bytes, s) by {
        if 0 < s && s < bytes.len() {
            if s < slash {
                assert(bytes[s] != 0x2fu8);
            } else if s > slash {
                assert(!is_owner_byte_spec(bytes[slash]));
            }
        }
    };
}

#[allow(clippy::len_zero)]
pub(crate) fn repo_slug_bytes_valid(bytes: &[u8]) -> (ok: bool)
    ensures
        ok == repo_slug_bytes_valid_spec(bytes@),
{
    if bytes.len() == 0 || bytes.len() > MAX_REPO_SLUG_BYTES {
        return false;
    }
    let mut i: usize = 0;
    while i < bytes.len() && bytes[i] != 0x2fu8
        invariant
            i <= bytes.len(),
            forall|k: int| 0 <= k < i ==> bytes@[k] != 0x2fu8 && is_owner_byte_spec(bytes@[k]),
        decreases bytes.len() - i,
    {
        if !is_owner_byte(bytes[i]) {
            assert forall|s: int| !slug_valid_at_spec(bytes@, s) by {
                if 0 < s && s < bytes@.len() {
                    if s <= i {
                        assert(bytes@[s] != 0x2fu8);
                    } else {
                        assert(!is_owner_byte_spec(bytes@[i as int]));
                    }
                }
            };
            return false;
        }
        i += 1;
    }
    if i == 0 || i > MAX_OWNER_BYTES || i >= bytes.len() {
        assert forall|s: int| !slug_valid_at_spec(bytes@, s) by {
            if 0 < s && s < bytes@.len() {
                if i == bytes.len() {
                    assert(bytes@[s] != 0x2fu8);
                } else if i == 0 {
                    assert(bytes@[0] == 0x2fu8);
                    assert(!is_owner_byte_spec(0x2fu8));
                } else if s < i {
                    assert(bytes@[s] != 0x2fu8);
                } else if s == i {
                    assert(s > MAX_OWNER_BYTES);
                } else {
                    assert(bytes@[i as int] == 0x2fu8);
                    assert(!is_owner_byte_spec(0x2fu8));
                }
            }
        };
        return false;
    }
    let slash = i;
    let repo_len = bytes.len() - slash - 1;
    if repo_len == 0 || repo_len > MAX_REPO_NAME_BYTES {
        proof {
            assert((bytes@.len() - slash - 1) == repo_len as int);
            assert(!slug_valid_at_spec(bytes@, slash as int));
            lemma_only_slash_candidate(bytes@, slash as int);
        }
        return false;
    }
    let mut j: usize = slash + 1;
    while j < bytes.len()
        invariant
            0 < slash <= MAX_OWNER_BYTES,
            slash < j <= bytes.len(),
            0 < repo_len <= MAX_REPO_NAME_BYTES,
            repo_len == bytes.len() - slash - 1,
            bytes.len() <= MAX_REPO_SLUG_BYTES,
            bytes@[slash as int] == 0x2fu8,
            forall|k: int| 0 <= k < slash ==> bytes@[k] != 0x2fu8 && is_owner_byte_spec(bytes@[k]),
            forall|k: int| slash + 1 <= k < j ==> is_repo_byte_spec(bytes@[k]),
        decreases bytes.len() - j,
    {
        if !is_repo_byte(bytes[j]) {
            proof {
                assert(!is_repo_byte_spec(bytes@[j as int]));
                assert(!slug_valid_at_spec(bytes@, slash as int));
                lemma_only_slash_candidate(bytes@, slash as int);
            }
            return false;
        }
        j += 1;
    }
    if repo_len == 1 && bytes[slash + 1] == 0x2eu8 {
        proof {
            let tail = bytes@.subrange(slash + 1, bytes@.len() as int);
            assert(tail.len() == 1 && tail[0] == 0x2eu8);
            assert(is_dot_or_dotdot_spec(tail));
            assert(!slug_valid_at_spec(bytes@, slash as int));
            lemma_only_slash_candidate(bytes@, slash as int);
        }
        return false;
    }
    if repo_len == 2 && bytes[slash + 1] == 0x2eu8 && bytes[slash + 2] == 0x2eu8 {
        proof {
            let tail = bytes@.subrange(slash + 1, bytes@.len() as int);
            assert(tail.len() == 2 && tail[0] == 0x2eu8 && tail[1] == 0x2eu8);
            assert(is_dot_or_dotdot_spec(tail));
            assert(!slug_valid_at_spec(bytes@, slash as int));
            lemma_only_slash_candidate(bytes@, slash as int);
        }
        return false;
    }
    proof {
        let head = bytes@.subrange(0, slash as int);
        assert(head[0] == bytes@[0]);
        assert(is_owner_byte_spec(bytes@[0]));
        assert(head[0] != 0x2eu8);
        assert(!is_dot_or_dotdot_spec(head));
        let tail = bytes@.subrange(slash + 1, bytes@.len() as int);
        assert(tail.len() == repo_len as int);
        if tail.len() == 1 {
            assert(tail[0] == bytes@[slash + 1]);
        } else if tail.len() == 2 {
            assert(tail[0] == bytes@[slash + 1]);
            assert(tail[1] == bytes@[slash + 2]);
        }
        assert(!is_dot_or_dotdot_spec(tail));
        assert(slug_valid_at_spec(bytes@, slash as int));
    }
    true
}

#[allow(clippy::manual_range_contains)]
fn ascii_fold(b: u8) -> (r: u8)
    ensures
        r == ascii_fold_spec(b),
{
    if 0x41u8 <= b && b <= 0x5au8 {
        b + 32
    } else {
        b
    }
}

pub(crate) fn ascii_slugs_equal(a: &[u8], b: &[u8]) -> (eq: bool)
    ensures
        eq == (a@.len() == b@.len()
            && forall|i: int| 0 <= i < a@.len() ==> ascii_fold_spec(a@[i]) == ascii_fold_spec(b@[i])),
{
    if a.len() != b.len() {
        return false;
    }
    let mut i: usize = 0;
    while i < a.len()
        invariant
            i <= a.len(),
            a.len() == b.len(),
            forall|k: int| 0 <= k < i ==> ascii_fold_spec(a@[k]) == ascii_fold_spec(b@[k]),
        decreases a.len() - i,
    {
        if ascii_fold(a[i]) != ascii_fold(b[i]) {
            return false;
        }
        i += 1;
    }
    true
}

pub(crate) fn repo_gate_decision(facts: RepoGateFacts) -> (d: RepoGateDecision)
    ensures
        (d == RepoGateDecision::SkipDetection) == facts.no_git,
        (d == RepoGateDecision::CapExceeded) == (!facts.no_git && facts.cap_exceeded),
        (d == RepoGateDecision::NoneDetected)
            == (!facts.no_git && !facts.cap_exceeded && facts.detected_count == 0),
        (d == RepoGateDecision::RefuseStoreProblem)
            == (!facts.no_git
                && !facts.cap_exceeded
                && facts.detected_count > 0
                && !facts.store_usable),
        (d == RepoGateDecision::AllowDecided)
            == (!facts.no_git
                && !facts.cap_exceeded
                && facts.detected_count > 0
                && facts.store_usable
                && facts.undecided_count == 0),
        (d == RepoGateDecision::RequireDecision)
            == (!facts.no_git
                && !facts.cap_exceeded
                && facts.detected_count > 0
                && facts.store_usable
                && facts.undecided_count > 0),
{
    if facts.no_git {
        RepoGateDecision::SkipDetection
    } else if facts.cap_exceeded {
        RepoGateDecision::CapExceeded
    } else if facts.detected_count == 0 {
        RepoGateDecision::NoneDetected
    } else if !facts.store_usable {
        RepoGateDecision::RefuseStoreProblem
    } else if facts.undecided_count == 0 {
        RepoGateDecision::AllowDecided
    } else {
        RepoGateDecision::RequireDecision
    }
}

pub(crate) fn all_detected_decided(flags: &[bool]) -> (ok: bool)
    ensures
        ok == (forall|i: int| 0 <= i < flags@.len() ==> flags@[i]),
{
    let mut i: usize = 0;
    while i < flags.len()
        invariant
            i <= flags.len(),
            forall|k: int| 0 <= k < i ==> flags@[k],
        decreases flags.len() - i,
    {
        if !flags[i] {
            return false;
        }
        i += 1;
    }
    true
}

pub(crate) fn repo_store_within_limits(count: usize, bytes: u64) -> (ok: bool)
    ensures
        ok == (count <= MAX_APPROVED_REPOS_PER_PROJECT && bytes <= MAX_GITHUB_REPOS_STORE_BYTES),
{
    count <= MAX_APPROVED_REPOS_PER_PROJECT && bytes <= MAX_GITHUB_REPOS_STORE_BYTES
}

pub(crate) fn git_config_lines_within_limit(lines: usize) -> (ok: bool)
    ensures
        ok == (lines <= MAX_GIT_CONFIG_LINES),
{
    lines <= MAX_GIT_CONFIG_LINES
}
} // verus!

/// Why a candidate `OWNER/REPO` string was rejected by [`RepoSlug::parse`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RepoSlugError;

impl fmt::Display for RepoSlugError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(
            "expected OWNER/REPO (ASCII letters/digits/_/- for OWNER up to 39 chars, \
             letters/digits/./_/- for REPO up to 100 chars, neither `.` nor `..`)",
        )
    }
}

impl std::error::Error for RepoSlugError {}

/// Validated `OWNER/REPO` GitHub repository slug.
///
/// Equality, ordering, and hashing are ASCII case-insensitive so `Owner/Repo`
/// and `owner/repo` never create duplicate entries, while [`Self::as_str`]
/// preserves the parsed casing for display.
#[derive(Clone, Debug)]
pub(crate) struct RepoSlug(String);

impl RepoSlug {
    pub(crate) fn parse(raw: &str) -> Result<Self, RepoSlugError> {
        if repo_slug_bytes_valid(raw.as_bytes()) {
            Ok(Self(raw.to_owned()))
        } else {
            Err(RepoSlugError)
        }
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl PartialEq for RepoSlug {
    fn eq(&self, other: &Self) -> bool {
        ascii_slugs_equal(self.0.as_bytes(), other.0.as_bytes())
    }
}

impl Eq for RepoSlug {}

impl PartialOrd for RepoSlug {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for RepoSlug {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0
            .bytes()
            .map(|b| b.to_ascii_lowercase())
            .cmp(other.0.bytes().map(|b| b.to_ascii_lowercase()))
    }
}

impl Hash for RepoSlug {
    fn hash<H: Hasher>(&self, state: &mut H) {
        for byte in self.0.bytes() {
            byte.to_ascii_lowercase().hash(state);
        }
    }
}

impl fmt::Display for RepoSlug {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// Clap `value_parser` for `--repo OWNER/REPO` and `--expect OWNER/REPO`.
pub(crate) fn parse_cli_repo(raw: &str) -> Result<RepoSlug, String> {
    RepoSlug::parse(raw).map_err(|_| {
        format!(
            "{:?} is not a valid GitHub repository slug: expected OWNER/REPO \
             (ASCII letters/digits/_/- for OWNER, letters/digits/./_/- for REPO, neither `.` nor `..`)",
            crate::one_line::text(raw).to_string()
        )
    })
}

/// Current wall-clock timestamp in Unix milliseconds for approval audit records.
pub(crate) fn current_unix_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Inputs required to resolve a launch's GitHub repository allow-list.
pub(crate) struct LaunchRepoInputs<'a> {
    pub(crate) no_git: bool,
    pub(crate) cli_repos: &'a [RepoSlug],
    pub(crate) project: &'a ProjectDir,
    pub(crate) home: Option<&'a Path>,
    pub(crate) repo_scan_roots: &'a [crate::mount::RepoScanRoot],
}

/// Resolved launch repository allow-list along with any scan warnings or `--no-git` notice.
#[derive(Debug, Default)]
pub(crate) struct ResolvedGithubRepos {
    pub(crate) allowed_repos: Vec<String>,
    /// Always prefixed with `"warning: ..."`, never `"==> "`.
    pub(crate) warnings: Vec<String>,
    pub(crate) no_git_override_notice: Option<String>,
}

/// Resolve this launch's effective `allowed_repos` before any VM/session/MSB/
/// credential side effect occurs.
pub(crate) fn resolve_for_launch(inputs: LaunchRepoInputs<'_>) -> Result<ResolvedGithubRepos> {
    let mut terminal = StdTerminal::detect();
    let mut stderr = std::io::stderr();
    resolve_for_launch_with(
        inputs,
        terminal
            .as_mut()
            .map(|term| term as &mut dyn ApprovalTerminal),
        &mut stderr,
        current_unix_ms(),
    )
}

/// Testable entry point for [`resolve_for_launch`] with injected terminal, writer, and clock.
pub(crate) fn resolve_for_launch_with(
    inputs: LaunchRepoInputs<'_>,
    terminal: Option<&mut dyn ApprovalTerminal>,
    render: &mut dyn Write,
    now_ms: i64,
) -> Result<ResolvedGithubRepos> {
    let cli_strings = deduplicate_cli_repos(inputs.cli_repos);
    if inputs.no_git {
        let decision = repo_gate_decision(RepoGateFacts {
            no_git: true,
            cap_exceeded: false,
            detected_count: 0,
            undecided_count: 0,
            store_usable: true,
        });
        debug_assert_eq!(decision, RepoGateDecision::SkipDetection);
        let no_git_override_notice = if cli_strings.is_empty() {
            None
        } else {
            Some(format!(
                "==> --no-git skips cwd remote auto-detection, but --repo overrides are kept ({} entr{})",
                cli_strings.len(),
                if cli_strings.len() == 1 { "y" } else { "ies" },
            ))
        };
        return Ok(ResolvedGithubRepos {
            allowed_repos: cli_strings,
            warnings: Vec::new(),
            no_git_override_notice,
        });
    }

    let scan = parse::scan_roots(inputs.project.path(), inputs.repo_scan_roots);
    if scan.cap_exceeded {
        let decision = repo_gate_decision(RepoGateFacts {
            no_git: false,
            cap_exceeded: true,
            detected_count: scan.detected.len(),
            undecided_count: 0,
            store_usable: true,
        });
        debug_assert_eq!(decision, RepoGateDecision::CapExceeded);
        anyhow::bail!(
            "detected more than {MAX_DETECTED_REPOS} distinct GitHub repositories in {} and \
             mounted scan roots; refusing to proceed (pass --no-git to skip git metadata scanning)",
            one_line::quoted_path(inputs.project.path()),
        );
    }

    if scan.detected.is_empty() {
        let decision = repo_gate_decision(RepoGateFacts {
            no_git: false,
            cap_exceeded: false,
            detected_count: 0,
            undecided_count: 0,
            store_usable: true,
        });
        debug_assert_eq!(decision, RepoGateDecision::NoneDetected);
        return Ok(ResolvedGithubRepos {
            allowed_repos: cli_strings,
            warnings: scan.warnings,
            no_git_override_notice: None,
        });
    }

    let Some(home) = inputs.home else {
        let names = scan
            .detected
            .iter()
            .map(|repo| repo.slug.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        anyhow::bail!(
            "detected GitHub repositor{} ({names}) in {}, but $HOME is unset so host-managed \
             approvals cannot be verified; set $HOME, pass --no-git, or pass --no-git --repo OWNER/REPO",
            if scan.detected.len() == 1 { "y" } else { "ies" },
            one_line::quoted_path(inputs.project.path()),
        );
    };

    let store = store::GithubRepoStore::new(home, inputs.project);
    let (approved, declined) = match store.read() {
        Ok(store::ReadOutcome::Absent) => (Vec::new(), Vec::new()),
        Ok(store::ReadOutcome::Present(loaded)) => {
            let approved = loaded.approved_slugs();
            let declined = loaded.declined().map(|entry| entry.slug.clone()).collect();
            (approved, declined)
        }
        Ok(store::ReadOutcome::Newer { version }) => {
            let decision = repo_gate_decision(RepoGateFacts {
                no_git: false,
                cap_exceeded: false,
                detected_count: scan.detected.len(),
                undecided_count: scan.detected.len(),
                store_usable: false,
            });
            debug_assert_eq!(decision, RepoGateDecision::RefuseStoreProblem);
            anyhow::bail!(
                "{}: GitHub repo approval store was written by a newer agent-vm \
                 (version {version}); pass --no-git to launch without automatic GitHub repo detection",
                one_line::quoted_path(&store.manifest_path()),
            );
        }
        Err(problem) => {
            let decision = repo_gate_decision(RepoGateFacts {
                no_git: false,
                cap_exceeded: false,
                detected_count: scan.detected.len(),
                undecided_count: scan.detected.len(),
                store_usable: false,
            });
            debug_assert_eq!(decision, RepoGateDecision::RefuseStoreProblem);
            anyhow::bail!(
                "{}: {}; pass --no-git to launch without automatic GitHub repo detection",
                one_line::quoted_path(&store.manifest_path()),
                problem.line(),
            );
        }
    };

    let decided_flags: Vec<bool> = scan
        .detected
        .iter()
        .map(|repo| {
            approved.iter().any(|entry| entry == &repo.slug)
                || declined.iter().any(|entry| entry == &repo.slug)
        })
        .collect();
    let all_decided = all_detected_decided(&decided_flags);
    let undecided: Vec<parse::DetectedRepo> = scan
        .detected
        .iter()
        .zip(decided_flags.iter())
        .filter(|(_, decided)| !**decided)
        .map(|(repo, _)| repo.clone())
        .collect();
    debug_assert_eq!(all_decided, undecided.is_empty());
    let approved_detected: Vec<parse::DetectedRepo> = scan
        .detected
        .iter()
        .filter(|repo| approved.iter().any(|entry| entry == &repo.slug))
        .cloned()
        .collect();

    match repo_gate_decision(RepoGateFacts {
        no_git: false,
        cap_exceeded: false,
        detected_count: scan.detected.len(),
        undecided_count: undecided.len(),
        store_usable: true,
    }) {
        RepoGateDecision::AllowDecided => {
            let allowed_repos = merge_allowed_repos(&approved_detected, &cli_strings);
            Ok(ResolvedGithubRepos {
                allowed_repos,
                warnings: scan.warnings,
                no_git_override_notice: None,
            })
        }
        RepoGateDecision::RequireDecision => {
            let Some(term) = terminal else {
                return Err(non_interactive_refusal(
                    inputs.project.path(),
                    &approved,
                    &declined,
                    &undecided,
                ));
            };
            match prompt::run(inputs.project.path(), &approved, &undecided, term, render)? {
                prompt::Outcome::Decided {
                    approved: selected_approved,
                    declined: selected_declined,
                } => {
                    let outcome = store
                        .decide(&selected_approved, &selected_declined, now_ms)
                        .map_err(|error| {
                            anyhow!(
                                "{}: {}",
                                one_line::quoted_path(&store.manifest_path()),
                                error.line()
                            )
                        })?;
                    for slug in &selected_approved {
                        writeln!(render, "==> approved GitHub repository {}", slug.as_str())?;
                    }
                    for slug in &selected_declined {
                        writeln!(render, "==> declined GitHub repository {}", slug.as_str())?;
                    }
                    // Use the decision set committed under the store lock so a
                    // concurrent decline, approval, or revoke while the prompt
                    // was open is reflected before this launch proceeds.
                    let newly_undecided: Vec<&parse::DetectedRepo> = scan
                        .detected
                        .iter()
                        .filter(|repo| {
                            !outcome
                                .decisions
                                .iter()
                                .any(|entry| entry.slug == repo.slug)
                        })
                        .collect();
                    if !newly_undecided.is_empty() {
                        let names = newly_undecided
                            .iter()
                            .map(|repo| repo.slug.as_str())
                            .collect::<Vec<_>>()
                            .join(", ");
                        anyhow::bail!(
                            "GitHub repository decisions changed while prompting for {}; {} {} \
                             now undecided and no VM was started. Rerun the launch to review {}",
                            one_line::quoted_path(inputs.project.path()),
                            names,
                            if newly_undecided.len() == 1 {
                                "is"
                            } else {
                                "are"
                            },
                            if newly_undecided.len() == 1 {
                                "it"
                            } else {
                                "them"
                            },
                        );
                    }
                    let allowed_detected: Vec<parse::DetectedRepo> = scan
                        .detected
                        .iter()
                        .filter(|repo| {
                            outcome.decisions.iter().any(|entry| {
                                entry.slug == repo.slug
                                    && entry.decision == store::RepoDecision::Approved
                            })
                        })
                        .cloned()
                        .collect();
                    let allowed_repos = merge_allowed_repos(&allowed_detected, &cli_strings);
                    Ok(ResolvedGithubRepos {
                        allowed_repos,
                        warnings: scan.warnings,
                        no_git_override_notice: None,
                    })
                }
                outcome => Err(selector_refusal(
                    outcome,
                    &undecided,
                    inputs.project.path(),
                    true,
                )),
            }
        }
        _ => unreachable!("repo_gate_decision matched exhaustive facts"),
    }
}

fn selector_refusal(
    outcome: prompt::Outcome,
    pending: &[parse::DetectedRepo],
    project_path: &Path,
    launch: bool,
) -> anyhow::Error {
    let approve_cmd = expect_command(pending);
    let decline_cmd = decline_expect_command(pending);
    let path = one_line::quoted_path(project_path);
    let no_vm = if launch { " and no VM was started" } else { "" };
    let approve_guidance = if launch {
        format!("Approve with `{approve_cmd}`, decline with `{decline_cmd}`, or pass --no-git")
    } else {
        format!("Run `{approve_cmd}` or `{decline_cmd}`")
    };
    let message = match outcome {
        prompt::Outcome::TooLarge { count, cap } => {
            let commands = if launch {
                format!("Review them and run `{approve_cmd}` or `{decline_cmd}`, or pass --no-git")
            } else {
                format!("Run `{approve_cmd}` or `{decline_cmd}`")
            };
            format!(
                "detected {count} undecided GitHub repositories for {path}, exceeding the \
                 interactive prompt cap of {cap}; nothing was approved or declined. {commands}"
            )
        }
        prompt::Outcome::TerminalTooNarrow { needed, columns } => {
            let width = match columns {
                Some(columns) => format!("terminal width {columns} is too narrow"),
                None => "terminal width is unknown".to_owned(),
            };
            format!(
                "{width} for the GitHub repository selector for {path} (needs at least \
                 {needed} columns); nothing was approved or declined{no_vm}. {approve_guidance}"
            )
        }
        prompt::Outcome::TerminalTooShort { needed_rows, rows } => format!(
            "terminal height {rows} is too short for the GitHub repository selector for \
             {path} (needs at least {needed_rows} rows); nothing was approved or \
             declined{no_vm}. {approve_guidance}"
        ),
        prompt::Outcome::TerminalResized { was, now } => format!(
            "terminal width changed from {was} to {now} during the GitHub repository selector \
             for {path}; nothing was approved or declined{no_vm}. {approve_guidance}"
        ),
        prompt::Outcome::Aborted => {
            let guidance = if launch {
                format!(
                    "Approve with `{approve_cmd}`, decline with `{decline_cmd}`, or pass --no-git"
                )
            } else {
                format!(
                    "Approve non-interactively with `{approve_cmd}` or decline with `{decline_cmd}`"
                )
            };
            format!(
                "GitHub repository approval was aborted for {path}; nothing was approved or \
                 declined{no_vm}. {guidance}"
            )
        }
        prompt::Outcome::Decided { .. } => unreachable!("Decided is handled before refusal"),
    };
    anyhow::Error::msg(message)
}

fn non_interactive_refusal(
    project_path: &Path,
    approved: &[RepoSlug],
    declined: &[RepoSlug],
    undecided: &[parse::DetectedRepo],
) -> anyhow::Error {
    let mut msg = format!(
        "undecided GitHub repositories detected for {} (non-interactive launch refused before VM creation):\n",
        one_line::quoted_path(project_path),
    );
    if !approved.is_empty() {
        let list = approved
            .iter()
            .map(RepoSlug::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        msg.push_str(&format!(
            "  already approved ({}): {list}\n",
            approved.len()
        ));
    }
    if !declined.is_empty() {
        let list = declined
            .iter()
            .map(RepoSlug::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        msg.push_str(&format!(
            "  already declined ({}): {list}\n",
            declined.len()
        ));
    }
    msg.push_str(&format!("  new (undecided, {}):\n", undecided.len()));
    for repo in undecided {
        msg.push_str(&format!(
            "    + {} ({})\n",
            repo.slug.as_str(),
            one_line::text(&repo.provenance),
        ));
    }
    let approve_cmd = expect_command(undecided);
    let decline_cmd = decline_expect_command(undecided);
    msg.push_str(&format!(
        "Run `{approve_cmd}` to approve, `{decline_cmd}` to decline, or pass `--no-git` \
         (optionally with `--repo OWNER/REPO`)."
    ));
    anyhow!(msg)
}

/// Build a copy-pasteable `agent-vm config repos approve --expect ...` command for `pending`.
pub(crate) fn expect_command(pending: &[parse::DetectedRepo]) -> String {
    expect_command_for("approve", pending)
}

/// Build a copy-pasteable `agent-vm config repos decline --expect ...` command for `pending`.
pub(crate) fn decline_expect_command(pending: &[parse::DetectedRepo]) -> String {
    expect_command_for("decline", pending)
}

fn expect_command_for(verb: &str, pending: &[parse::DetectedRepo]) -> String {
    let mut cmd = format!("agent-vm config repos {verb}");
    for repo in pending {
        cmd.push_str(" --expect ");
        cmd.push_str(repo.slug.as_str());
    }
    cmd
}

fn deduplicate_cli_repos(cli_repos: &[RepoSlug]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for slug in cli_repos {
        push_slug_unique(&mut out, slug.as_str().to_owned());
    }
    out
}

fn merge_allowed_repos(detected: &[parse::DetectedRepo], cli_strings: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for repo in detected {
        push_slug_unique(&mut out, repo.slug.as_str().to_owned());
    }
    for slug in cli_strings {
        push_slug_unique(&mut out, slug.clone());
    }
    out
}

fn push_slug_unique(out: &mut Vec<String>, slug: String) {
    if !out
        .iter()
        .any(|existing| existing.eq_ignore_ascii_case(&slug))
    {
        out.push(slug);
    }
}

/// Read-only snapshot of a project's store state and detected repository candidates.
pub(crate) struct ProjectInspection {
    pub(crate) manifest_path: PathBuf,
    pub(crate) store: std::result::Result<store::ReadOutcome, store::Problem>,
    pub(crate) scan: parse::ScanResult,
}

/// Inspect a project's approval store and local git metadata without mutating host state.
pub(crate) fn inspect_project(home: &Path, project: &ProjectDir) -> ProjectInspection {
    let repo_store = store::GithubRepoStore::new(home, project);
    let manifest_path = repo_store.manifest_path();
    let store = repo_store.read();
    let scan = parse::scan_dir(project.path(), None);
    ProjectInspection {
        manifest_path,
        store,
        scan,
    }
}

/// Filter `scan.detected` to candidate repositories without a decision in `store`.
pub(crate) fn pending_from_inspection(
    store: &store::ReadOutcome,
    scan: &parse::ScanResult,
) -> Vec<parse::DetectedRepo> {
    let decided: &[store::DecidedRepo] = match store {
        store::ReadOutcome::Present(loaded) => &loaded.repos,
        store::ReadOutcome::Absent | store::ReadOutcome::Newer { .. } => &[],
    };
    scan.detected
        .iter()
        .filter(|repo| !decided.iter().any(|entry| entry.slug == repo.slug))
        .cloned()
        .collect()
}

/// The detected candidate's provenance, when the scan found `slug`.
pub(crate) fn detected_provenance<'a>(
    scan: &'a parse::ScanResult,
    slug: &RepoSlug,
) -> Option<&'a str> {
    scan.detected
        .iter()
        .find(|repo| &repo.slug == slug)
        .map(|repo| repo.provenance.as_str())
}

/// Persist explicit `--expect` repository decisions in the project's store.
pub(crate) fn decide_explicit(
    home: &Path,
    project: &ProjectDir,
    approved: &[RepoSlug],
    declined: &[RepoSlug],
    now_ms: i64,
) -> Result<store::DecisionOutcome> {
    let store = store::GithubRepoStore::new(home, project);
    store.decide(approved, declined, now_ms).map_err(|error| {
        anyhow!(
            "{}: {}",
            one_line::quoted_path(&store.manifest_path()),
            error.line()
        )
    })
}

/// Result of `agent-vm config repos approve` without `--expect`.
pub(crate) enum InteractiveApproveOutcome {
    NothingPending,
    Decided {
        approved: Vec<RepoSlug>,
        declined: Vec<RepoSlug>,
    },
}

/// Prompt on an eligible terminal to approve newly detected project repositories.
pub(crate) fn approve_interactive(
    home: &Path,
    project: &ProjectDir,
    terminal: Option<&mut dyn ApprovalTerminal>,
    render: &mut dyn Write,
    now_ms: i64,
) -> Result<(InteractiveApproveOutcome, Vec<String>)> {
    let store = store::GithubRepoStore::new(home, project);
    let (approved, declined) = match store.read() {
        Ok(store::ReadOutcome::Absent) => (Vec::new(), Vec::new()),
        Ok(store::ReadOutcome::Present(loaded)) => {
            let approved = loaded.approved_slugs();
            let declined = loaded.declined().map(|entry| entry.slug.clone()).collect();
            (approved, declined)
        }
        Ok(store::ReadOutcome::Newer { version }) => {
            anyhow::bail!(
                "{}: GitHub repo approval store was written by a newer agent-vm (version {version})",
                one_line::quoted_path(&store.manifest_path()),
            );
        }
        Err(problem) => {
            anyhow::bail!(
                "{}: {}",
                one_line::quoted_path(&store.manifest_path()),
                problem.line(),
            );
        }
    };

    let scan = parse::scan_dir(project.path(), None);
    if scan.cap_exceeded {
        anyhow::bail!(
            "detected more than {MAX_DETECTED_REPOS} distinct GitHub repositories in {}; \
             approve subsets explicitly with `agent-vm config repos approve --expect OWNER/REPO`",
            one_line::quoted_path(project.path()),
        );
    }

    let pending: Vec<parse::DetectedRepo> = scan
        .detected
        .iter()
        .filter(|repo| {
            !approved.iter().any(|entry| entry == &repo.slug)
                && !declined.iter().any(|entry| entry == &repo.slug)
        })
        .cloned()
        .collect();
    if pending.is_empty() {
        return Ok((InteractiveApproveOutcome::NothingPending, scan.warnings));
    }

    let Some(term) = terminal else {
        return Err(non_interactive_refusal(
            project.path(),
            &approved,
            &declined,
            &pending,
        ));
    };

    match prompt::run(project.path(), &approved, &pending, term, render)? {
        prompt::Outcome::Decided {
            approved: selected_approved,
            declined: selected_declined,
        } => {
            store
                .decide(&selected_approved, &selected_declined, now_ms)
                .map_err(|error| {
                    anyhow!(
                        "{}: {}",
                        one_line::quoted_path(&store.manifest_path()),
                        error.line()
                    )
                })?;
            Ok((
                InteractiveApproveOutcome::Decided {
                    approved: selected_approved,
                    declined: selected_declined,
                },
                scan.warnings,
            ))
        }
        outcome => Err(selector_refusal(outcome, &pending, project.path(), false)),
    }
}

/// Revoke specific approved repositories or clear the project's approval store (`--all`).
pub(crate) fn revoke_project(
    home: &Path,
    project: &ProjectDir,
    target: store::RevokeTarget<'_>,
) -> Result<store::RevokeOutcome> {
    let store = store::GithubRepoStore::new(home, project);
    store.revoke(target).map_err(|error| {
        anyhow!(
            "{}: {}",
            one_line::quoted_path(&store.manifest_path()),
            error.line()
        )
    })
}

/// Render the `agent-vm doctor` section for this project's GitHub repository approvals.
pub(crate) fn doctor_section(project: Option<&ProjectDir>) -> (String, Option<anyhow::Error>) {
    let home = crate::config::host_home_dir();
    doctor_section_from(home, project)
}

fn doctor_section_from(
    home: Result<Option<PathBuf>>,
    project: Option<&ProjectDir>,
) -> (String, Option<anyhow::Error>) {
    let mut section = String::from("==> project github repos\n");
    let home = match home {
        Ok(Some(home)) => home,
        Ok(None) => {
            section.push_str("file: not checked ($HOME is not set)");
            return (section, None);
        }
        Err(error) => {
            section.push_str(&format!(
                "file: not read ({})",
                one_line::text(&format!("{error:#}"))
            ));
            return (
                section,
                Some(anyhow!(
                    "project github repos store not read; see project github repos section"
                )),
            );
        }
    };
    let Some(project) = project else {
        section.push_str("file: not checked (current project directory could not be resolved)");
        return (section, None);
    };

    let inspection = inspect_project(&home, project);
    let path = one_line::path(&inspection.manifest_path);
    match inspection.store {
        Ok(store::ReadOutcome::Absent) => {
            section.push_str(&format!("file: {path} (absent; nothing approved)"));
            append_detected_undecided(&mut section, &[], &inspection.scan);
            (section, None)
        }
        Ok(store::ReadOutcome::Present(loaded)) => {
            let approved: Vec<&str> = loaded
                .repos
                .iter()
                .filter(|entry| entry.decision == store::RepoDecision::Approved)
                .map(|entry| entry.slug.as_str())
                .collect();
            let declined: Vec<&store::DecidedRepo> = loaded.declined().collect();
            section.push_str(&format!(
                "file: {path} (approved: {}, declined: {}, mode {:04o})",
                approved.len(),
                declined.len(),
                loaded.mode
            ));
            if !approved.is_empty() {
                section.push_str(&format!("\napproved: {}", approved.join(", ")));
            }
            if !declined.is_empty() {
                let list = declined
                    .iter()
                    .map(|entry| {
                        let provenance = detected_provenance(&inspection.scan, &entry.slug);
                        match provenance {
                            Some(provenance) => format!(
                                "{} (declined_ms={}, {})",
                                entry.slug.as_str(),
                                entry.decided_ms,
                                one_line::text(provenance)
                            ),
                            None => format!(
                                "{} (declined_ms={})",
                                entry.slug.as_str(),
                                entry.decided_ms
                            ),
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                section.push_str(&format!("\ndeclined: {list}"));
            }
            append_detected_undecided(&mut section, &loaded.repos, &inspection.scan);
            (section, None)
        }
        Ok(store::ReadOutcome::Newer { version }) => {
            section.push_str(&format!(
                "file: {path} (written by a newer agent-vm, version {version}; not applied)"
            ));
            (
                section,
                Some(anyhow!(
                    "project github repos store was written by a newer version; see project github repos section"
                )),
            )
        }
        Err(problem) => {
            section.push_str(&format!("file: {path} (not used: {})", problem.line()));
            (
                section,
                Some(anyhow!(
                    "project github repos store is not in use; see project github repos section"
                )),
            )
        }
    }
}

fn append_detected_undecided(
    section: &mut String,
    decided: &[store::DecidedRepo],
    scan: &parse::ScanResult,
) {
    if scan.cap_exceeded {
        section.push_str(&format!(
            "\ndetected: exceeds {MAX_DETECTED_REPOS} repository cap"
        ));
        return;
    }
    let undecided: Vec<&str> = scan
        .detected
        .iter()
        .filter(|repo| !decided.iter().any(|entry| entry.slug == repo.slug))
        .map(|repo| repo.slug.as_str())
        .collect();
    if !undecided.is_empty() {
        section.push_str(&format!("\ndetected (undecided): {}", undecided.join(", ")));
    }
}
