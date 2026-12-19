//! `agent-vm access ignores`: the destinations a project's running launchers
//! adopted, and which of their grants make those ignores moot (#904 PR 1).
//!
//! Read-only. It asks a launcher what it fixed before its first refusal, and asks
//! the same launcher for its applied authority so a reader can see which ignore a
//! grant has already overtaken. It never opens `allowances.json`, never writes
//! `ignores.json`, and changes nothing a launch decides.
//!
//! Two observations, never one number: adoption is what a launch declared, and
//! coverage is what its runtime applied. A name can be adopted by one session and
//! moot in another, and a listing that merged them would be wrong in both.

use anyhow::{Context as _, Result};
use std::collections::{BTreeMap, BTreeSet};

use super::{SessionState, escape, parse_session_flag, socket_of, write_columns};
use crate::effective_egress::{EffectiveEgress, RowDestination, RowPorts, RowStatus};
use crate::ignores::{
    AdoptedIgnore, IgnoredName, ProjectIgnoreView, ProjectIgnoreViewState, WireSource,
};
use crate::refusal::SessionId;
use crate::refusal::log::SessionsDir;
use crate::session_control::access::{Candidate, SessionRoster};
use crate::session_control::{Discovery, IgnoresAnswer, ProbeIssue};

/// The one qualification every unqualified report carries.
///
/// Discovery has no registry to consult: a launch that wrote no socket and no
/// heartbeat is invisible, and even a healthy log can evict a running session. A
/// report that said "these are all" would be wrong in that case.
pub(super) const SCOPE: &str = "Scope: sessions observed through project sockets and the retained refusal log. Sessions \
     without either may be missing.";

pub(super) const NO_SESSION: &str = "No running session observed in this project.";

pub(super) const INCOMPLETE: &str = "Session discovery incomplete; other sessions may be running.";

const HEADERS: [&str; 5] = ["SESSION", "SOURCE", "ADOPTION", "COVERAGE", "DESTINATION"];

/// The launcher's own guest marker (`run.rs` `GUEST_ALWAYS_ENV`).
pub(super) fn print_host_only(err: &mut impl std::io::Write) -> Result<i32> {
    super::print_host_only_verb("ignores", err)
}

/// What one selected session's coverage authority says.
///
/// Three states, not two: a launch whose runtime has not attached yet has no
/// applied grants at all, which is not the same fact as "this build could not ask"
/// and must not be reported as an unknown.
pub(super) enum Coverage {
    /// The names a session's applied authority grants TLS ports for.
    Known(BTreeMap<IgnoredName, BTreeSet<u16>>),
    /// No policy revision is attached yet: nothing is applied.
    Starting,
    /// The authority could not be read, or it contradicted itself.
    Unknown,
}

pub(super) fn run_ignores(
    dir: Option<&SessionsDir>,
    roster: &SessionRoster,
    discovery: &Discovery,
    args: &super::IgnoresArgs,
    project_ignores: &ProjectIgnoreView,
    out: &mut impl std::io::Write,
    err: &mut impl std::io::Write,
) -> Result<i32> {
    // The selector is parsed before anything is printed or asked: a malformed one
    // is an argument error, not a report with a warning above it.
    let wanted = match parse_session_flag(args.session.as_deref(), err)? {
        Ok(wanted) => wanted,
        Err(code) => return Ok(code),
    };
    // One line for an enumeration cause `run_in` had no warning for, printed once
    // whatever else went wrong. It is not a substitute for the incomplete line and
    // never replaces a healthy answer.
    if let Some(notice) = &discovery.directory_notice {
        writeln!(err, "warning: {notice}").context("writing the directory notice")?;
    }
    let candidates = roster.candidates(discovery);
    match &wanted {
        Some(wanted) => select_one(
            dir,
            discovery,
            &candidates,
            wanted,
            project_ignores,
            out,
            err,
        ),
        None => report_all(dir, discovery, &candidates, project_ignores, out, err),
    }
}

/// The unqualified report: every session this project can observe, then the one
/// qualification its completeness deserves.
fn report_all(
    dir: Option<&SessionsDir>,
    discovery: &Discovery,
    candidates: &[Candidate],
    project_ignores: &ProjectIgnoreView,
    out: &mut impl std::io::Write,
    err: &mut impl std::io::Write,
) -> Result<i32> {
    writeln!(out, "{SCOPE}").context("writing the scope line")?;
    let mut selected: Vec<&Candidate> = candidates
        .iter()
        .filter(|candidate| candidate.is_active())
        .collect();
    // Stable and by spelling, never by `Ord` on the ID: a reader compares this
    // listing to another one taken a moment later.
    selected.sort_by(|a, b| a.id.as_str().cmp(b.id.as_str()));
    if selected.is_empty() {
        if discovery.uncertain() {
            // Never the empty line: something could not be observed, so "no
            // session" is not this build's answer.
            writeln!(err, "{INCOMPLETE}").context("writing the incomplete line")?;
            return Ok(1);
        }
        writeln!(out, "{NO_SESSION}").context("writing the no-session line")?;
        return Ok(0);
    }
    let mut code = 0;
    for candidate in &selected {
        code = code.max(resolve_one(
            dir,
            discovery,
            candidate,
            project_ignores,
            out,
            err,
        )?);
    }
    if discovery.uncertain() {
        writeln!(err, "{INCOMPLETE}").context("writing the incomplete line")?;
        code = 1;
    }
    Ok(code)
}

/// One explicitly named session: its own answer, and nothing else's failure in
/// the way.
///
/// A verified live answer stands even while an unrelated directory, log or peer
/// failure is being reported, so this path never consults
/// [`Discovery::uncertain`] for its status — only for the question of whether a
/// missing or logged-only SID can be called absent.
fn select_one(
    dir: Option<&SessionsDir>,
    discovery: &Discovery,
    candidates: &[Candidate],
    wanted: &SessionId,
    project_ignores: &ProjectIgnoreView,
    out: &mut impl std::io::Write,
    err: &mut impl std::io::Write,
) -> Result<i32> {
    // A failed probe is this SID's exact issue, and it precedes any logged or
    // missing-SID fallback: the socket said something, so "not observed" would be
    // false.
    if let Some((_, issue)) = discovery.unresolved.iter().find(|(id, _)| id == wanted) {
        return unknown_for(err, wanted, *issue);
    }
    let Some(candidate) = candidates.iter().find(|candidate| candidate.id == *wanted) else {
        if discovery.uncertain() {
            return cannot_establish(err, wanted);
        }
        writeln!(
            err,
            "session {} not observed in this project's running sessions or retained refusal log",
            escape(wanted.as_str())
        )
        .context("writing the not-observed line")?;
        return Ok(1);
    };
    if candidate.state != SessionState::Running {
        // Observed, but not with a live answer. During uncertainty a session the
        // log alone remembers cannot be called ended either.
        if discovery.uncertain() && !candidate.is_active() {
            return cannot_establish(err, wanted);
        }
        let reason = match candidate.state {
            SessionState::RunningNoSocket => "control socket missing",
            SessionState::Ended | SessionState::EndedUnclean => "the session has ended",
            SessionState::NotResponding => ProbeIssue::Unavailable.reason(),
            SessionState::Running => unreachable!("this arm excludes a running session"),
        };
        writeln!(
            err,
            "Session {}: ignored destinations unknown: {reason}",
            escape(wanted.as_str())
        )
        .context("writing the unknown line")?;
        return Ok(1);
    }
    resolve_one(dir, discovery, candidate, project_ignores, out, err)
}

fn cannot_establish(err: &mut impl std::io::Write, wanted: &SessionId) -> Result<i32> {
    writeln!(
        err,
        "cannot establish live status for session ID {}",
        escape(wanted.as_str())
    )
    .context("writing the uncertain-session line")?;
    Ok(1)
}

fn unknown_for(
    err: &mut impl std::io::Write,
    wanted: &SessionId,
    issue: ProbeIssue,
) -> Result<i32> {
    writeln!(
        err,
        "Session {}: ignored destinations unknown: {}",
        escape(wanted.as_str()),
        issue.reason()
    )
    .context("writing the unknown line")?;
    Ok(1)
}

/// Ask one session what it adopted, then — only when it adopted something — what
/// its authority applies, and print both.
fn resolve_one(
    dir: Option<&SessionsDir>,
    discovery: &Discovery,
    candidate: &Candidate,
    project_ignores: &ProjectIgnoreView,
    out: &mut impl std::io::Write,
    err: &mut impl std::io::Write,
) -> Result<i32> {
    if candidate.state != SessionState::Running {
        // The unresolved peers are this session's only evidence, and they are not
        // a live answer: no older-version request is made for it.
        if let Some((_, issue)) = discovery
            .unresolved
            .iter()
            .find(|(id, _)| *id == candidate.id)
        {
            return unknown_for(err, &candidate.id, *issue);
        }
        let reason = match candidate.state {
            SessionState::RunningNoSocket => "control socket missing",
            SessionState::Ended | SessionState::EndedUnclean => "the session has ended",
            SessionState::NotResponding => ProbeIssue::Unavailable.reason(),
            SessionState::Running => unreachable!("this arm excludes a running session"),
        };
        writeln!(
            err,
            "Session {}: ignored destinations unknown: {reason}",
            escape(candidate.id.as_str())
        )
        .context("writing the unknown line")?;
        return Ok(1);
    }
    let Some(path) = socket_of(dir, &candidate.id) else {
        writeln!(
            err,
            "Session {}: ignored destinations unknown: control socket missing",
            escape(candidate.id.as_str())
        )
        .context("writing the unknown line")?;
        return Ok(1);
    };
    let entries = match crate::session_control::ignores(&path, &candidate.id) {
        Ok(IgnoresAnswer::Adopted(entries)) => entries,
        Ok(IgnoresAnswer::Older) => {
            return unknown(
                err,
                &candidate.id,
                "its launcher predates `access ignores`; relaunch it with this agent-vm",
            );
        }
        Ok(IgnoresAnswer::Newer) => {
            return unknown(
                err,
                &candidate.id,
                "its launcher is newer than this agent-vm; update this agent-vm to read it",
            );
        }
        Ok(IgnoresAnswer::Unsupported) => {
            return unknown(
                err,
                &candidate.id,
                "it refused `v: 5` without a consistent list of the versions it speaks",
            );
        }
        Err(error) => {
            return unknown(err, &candidate.id, &escape(&format!("{error:#}")));
        }
    };
    let has_pending_project = project_ignores.state() == ProjectIgnoreViewState::Current
        && project_ignores.records().next().is_some();
    if entries.is_empty() && !has_pending_project {
        // A confirmed empty set. Coverage is not asked: there is nothing to mark
        // moot, so a v3 failure could not change the answer.
        writeln!(
            out,
            "Session {}: no ignored destinations.",
            escape(candidate.id.as_str())
        )
        .context("writing the empty-session line")?;
        return Ok(0);
    }
    let (coverage, unknown) = match crate::session_control::ignore_coverage(&path) {
        Ok(egress) => coverage_and_reason(&egress),
        Err(error) => (Coverage::Unknown, Some(escape(&format!("{error:#}")))),
    };
    render_session(&candidate.id, &entries, &coverage, project_ignores, out)?;
    if let Some(reason) = unknown {
        // The rows stand: losing coverage loses the moot labels, never the
        // adoption the launcher just confirmed. The reason is named, because
        // "its grants are unknown" alone leaves the reader nothing to act on.
        writeln!(
            err,
            "Session {}: ignored destinations listed, but its grants are unknown: {reason}. The \
             next listing may mark them moot",
            escape(candidate.id.as_str())
        )
        .context("writing the coverage warning")?;
        return Ok(1);
    }
    Ok(0)
}

fn unknown(err: &mut impl std::io::Write, id: &SessionId, reason: &str) -> Result<i32> {
    writeln!(
        err,
        "Session {}: ignored destinations unknown: {reason}",
        escape(id.as_str())
    )
    .context("writing the unknown line")?;
    Ok(1)
}

/// The names one session's **applied** authority grants, and on which TLS ports.
///
/// Only `Applied` and `AppliedAt` rows count: a queued grant has not reached the
/// runtime, so it makes nothing moot. Addresses and groups are skipped — an ignore
/// names a hostname — and a hostname row that disagrees with its own port shape,
/// names a non-canonical destination or carries a port it cannot have is a
/// contradiction, not a grant: the caller reports coverage as unknown rather than
/// emptying the map.
///
/// Revisions are checked as a whole, not per row. A policy revision is a monotone
/// counter: the runtime attaches at 1 and a live swap confirms itself at 2 or
/// later (`allowances/apply.rs`), so a session can only ever hold a row applied
/// at a revision it has actually reached. `policy_revision: 0`, or an
/// `applied-at` above the session's own revision, is not a grant this build can
/// reason about — reporting it as `moot` would be exactly the confident lie this
/// command exists to avoid.
pub(super) fn applied_ports(
    view: &EffectiveEgress,
) -> Result<BTreeMap<IgnoredName, BTreeSet<u16>>> {
    let Some(policy_revision) = view.policy_revision else {
        anyhow::bail!("a session named applied rows without a policy revision");
    };
    if policy_revision < 1 {
        anyhow::bail!("a session named an impossible policy revision");
    }
    let mut grants: BTreeMap<IgnoredName, BTreeSet<u16>> = BTreeMap::new();
    for row in &view.rows {
        match row.status {
            RowStatus::Applied => {}
            RowStatus::AppliedAt { revision } => {
                if revision < 2 || revision > policy_revision {
                    // A live swap confirms itself at 2 or later, and never at a
                    // revision the session has not reached.
                    anyhow::bail!("an applied row named a revision this session never reached");
                }
            }
            RowStatus::Queued => continue,
        }
        let RowDestination::Hostname { name: spelled } = &row.destination else {
            continue;
        };
        let RowPorts::Tls { ports } = &row.ports else {
            anyhow::bail!("a hostname row carried a port shape an ignore cannot use");
        };
        if ports.is_empty() {
            anyhow::bail!("a hostname grant named no port");
        }
        let name = IgnoredName::parse(spelled)
            .map_err(|_| anyhow::anyhow!("a hostname grant named a name an ignore cannot use"))?;
        if name.as_str() != spelled {
            // The row's spelling is the only textual evidence there is, and a
            // non-canonical one names no single destination.
            anyhow::bail!("a hostname grant was not canonical");
        }
        for port in ports {
            if *port == 0 {
                anyhow::bail!("a hostname grant named port 0");
            }
            grants.entry(name.clone()).or_default().insert(*port);
        }
    }
    Ok(grants)
}

/// One authority answer as [`Coverage`], and, when it is unknown, **why**.
///
/// The reason is this build's own fixed sentence (or the authority read's error),
/// never a peer's bytes: `applied_ports` only ever fails with a constant. The
/// caller prints it, because "its grants are unknown" alone discards the one
/// thing a reader can act on.
pub(super) fn coverage_and_reason(view: &EffectiveEgress) -> (Coverage, Option<String>) {
    if view.policy_revision.is_none() {
        let applied = view
            .rows
            .iter()
            .any(|row| !matches!(row.status, RowStatus::Queued));
        return if applied {
            (
                Coverage::Unknown,
                Some("it named applied grants without a policy revision".to_owned()),
            )
        } else {
            (Coverage::Starting, None)
        };
    }
    match applied_ports(view) {
        Ok(grants) => (Coverage::Known(grants), None),
        Err(error) => (Coverage::Unknown, Some(format!("{error}"))),
    }
}

/// One authority answer as [`Coverage`], for a test that does not read the
/// reason. Production always takes both through [`coverage_and_reason`], so this
/// exists only under `cfg(test)`; keeping it unconditional made the non-test bin
/// build report dead code, which CI catches and a warm local run had missed.
#[cfg(test)]
pub(super) fn coverage_of(view: &EffectiveEgress) -> Coverage {
    coverage_and_reason(view).0
}

/// The whole printed answer for one session, so the renderer is testable without
/// a socket.
fn project_adoption_cell(name: &IgnoredName, record_id: &str, view: &ProjectIgnoreView) -> String {
    match view.state() {
        ProjectIgnoreViewState::NotConfigured | ProjectIgnoreViewState::NoHome => {
            "adopted (store not applicable)".to_owned()
        }
        ProjectIgnoreViewState::Current => match view.get(name) {
            Some(record) if record.record_id().as_str() == record_id => "adopted".to_owned(),
            _ => "adopted (forgotten in store; still in force)".to_owned(),
        },
        ProjectIgnoreViewState::Absent => "adopted (forgotten in store; still in force)".to_owned(),
        ProjectIgnoreViewState::Unavailable => "adopted (store unknown)".to_owned(),
    }
}

fn render_session(
    id: &SessionId,
    entries: &[AdoptedIgnore],
    coverage: &Coverage,
    view: &ProjectIgnoreView,
    out: &mut impl std::io::Write,
) -> Result<()> {
    let mut rows: Vec<Vec<String>> = Vec::new();
    for entry in entries {
        let moot = coverage_cell(entry.name(), coverage);
        for source in entry.sources() {
            let adoption = match source {
                WireSource::Project { record_id } => {
                    project_adoption_cell(entry.name(), record_id, view)
                }
                other => other.adoption().to_owned(),
            };
            rows.push(vec![
                escape(id.as_str()),
                source.cell(),
                adoption,
                moot.clone(),
                // The last column, unpadded: a whole canonical name stays
                // readable and copyable.
                escape(entry.name().as_str()),
            ]);
        }
    }
    // Store rows the launch did not adopt are listed under the project source
    // with a not-adopted status: a tool's adoption of the same name never proves
    // the newly recorded project source is in force.
    if view.state() == ProjectIgnoreViewState::Current {
        for record in view.records() {
            let adopted = entries.iter().any(|entry| {
                entry.name() == record.destination()
                    && entry.sources().iter().any(|source| {
                        matches!(source, WireSource::Project { record_id }
                            if record_id == record.record_id().as_str())
                    })
            });
            if adopted {
                continue;
            }
            rows.push(vec![
                escape(id.as_str()),
                WireSource::Project {
                    record_id: record.record_id().as_str().to_owned(),
                }
                .cell(),
                "not adopted (next launch)".to_owned(),
                coverage_cell(record.destination(), coverage),
                escape(record.destination().as_str()),
            ]);
        }
    }
    write_columns(out, &HEADERS, &rows)
}

/// The COVERAGE cell: a grant's own ports, or the exact reason nothing is marked.
pub(super) fn coverage_cell(name: &IgnoredName, coverage: &Coverage) -> String {
    match coverage {
        Coverage::Known(grants) => match grants.get(name) {
            Some(ports) => moot_cell(ports),
            None => "no applied name grant".to_owned(),
        },
        Coverage::Starting => "starting; no applied grant".to_owned(),
        Coverage::Unknown => "unknown".to_owned(),
    }
}

/// `moot: TLS port 443`, `moot: TLS ports 443/8443`, or a whole-port prefix.
///
/// The COVERAGE cell is a padded column, so a destination with thousands of ports
/// would otherwise set the table's width (or be cut mid-number by the renderer).
/// The summary keeps whole ports and points at the command that shows them all.
fn moot_cell(ports: &BTreeSet<u16>) -> String {
    let prefix = if ports.len() == 1 {
        "moot: TLS port "
    } else {
        "moot: TLS ports "
    };
    let total = ports.len();
    let mut list = String::new();
    for (index, port) in ports.iter().enumerate() {
        let piece = if index == 0 {
            port.to_string()
        } else {
            format!("/{port}")
        };
        let remaining = total - index - 1;
        let suffix = if remaining == 0 {
            String::new()
        } else {
            format!("+{remaining} more; see access egress")
        };
        if prefix.chars().count()
            + list.chars().count()
            + piece.chars().count()
            + suffix.chars().count()
            > super::MAX_CELL_CHARS
        {
            break;
        }
        list.push_str(&piece);
    }
    if list.is_empty() {
        // Not even one port fits, which the padded budget makes unreachable in
        // practice; the cell still names the whole set rather than half a port.
        return format!("{prefix}+{total} more; see access egress");
    }
    let shown = list.matches('/').count() + 1;
    if shown == total {
        format!("{prefix}{list}")
    } else {
        format!("{prefix}{list}+{} more; see access egress", total - shown)
    }
}
