//! `agent-vm access` — what the sandbox refused, live and after the session.
//!
//! A thin client of the launcher's control socket plus a reader of the project's
//! refusal log: the launcher owns the feed (agent-vm#301), and this command asks
//! it. The command is deliberately offline — no msb, no image, no user config —
//! because the moment a user needs it is the moment something else is broken
//! (AC13).
//!
//! A row's ACTION is the command that would change that row's own session's
//! decision, or the allowance that already names its destination, or why no
//! command can. It never names a different session: a refusal ID is unique only
//! within its session (ADR-0064), so every command carries `--session` and an ID
//! that is ambiguous across sessions is refused rather than guessed.

use anyhow::{Context as _, Result};
use clap::Args as ClapArgs;

use crate::refusal::log::{HEARTBEAT_STALE_MS, SessionsDir};
use crate::refusal::{RefusalEntry, RefusalId, SessionId, SessionSnapshot};
use crate::session::ProjectSession;

/// The default window: an entry last seen within this long is shown.
const WINDOW_MS: i64 = 24 * 60 * 60 * 1000;

#[derive(ClapArgs)]
// A report flag beside a verb would be accepted, validated and then dropped: the
// verbs have their own `--session`, and `--all` means nothing to them (C1). clap
// refuses the mix instead, with `unexpected argument`.
#[command(args_conflicts_with_subcommands = true)]
pub(crate) struct Args {
    #[command(subcommand)]
    pub(crate) command: Option<AccessSubcommand>,
    /// Show one session: a live or logged 8-hex session ID
    #[arg(long, value_name = "ID")]
    pub(crate) session: Option<String>,
    /// Show every retained entry, not only the last 24 hours
    #[arg(long)]
    pub(crate) all: bool,
}

/// `agent-vm access allow|allowances|revoke`.
///
/// There is deliberately no `--all-sessions` flag anywhere: every live change is
/// target-only (D2/D4), and clap refuses one with `unexpected argument`.
#[derive(clap::Subcommand)]
pub(crate) enum AccessSubcommand {
    /// Allow one refused destination in one session (and, with --project, in
    /// this project from now on)
    Allow(AllowArgs),
    /// List recorded project allowances and live session allowances (`access
    /// egress` shows everything a session may reach)
    Allowances(AllowancesArgs),
    /// Show what one running session's guest may reach now: its effective egress
    Egress(EgressArgs),
    /// Show the destinations running sessions ignore, and which grants make them
    /// moot
    Ignores(IgnoresArgs),
    /// Ignore one refused destination for this session only
    Ignore(IgnoreArgs),
    /// Remove one session ignore (declared ignores are config-owned)
    Unignore(UnignoreArgs),
    /// Revoke an allowance from this session and/or this project
    Revoke(RevokeArgs),
}

#[derive(ClapArgs)]
pub(crate) struct AllowArgs {
    /// The refusal ID shown in the ID column
    pub(crate) id: String,
    /// Also record it for this project, so the next launch starts with it
    #[arg(long)]
    pub(crate) project: bool,
    /// Which session: the only way to choose when the ID alone is ambiguous
    #[arg(long, value_name = "ID")]
    pub(crate) session: Option<String>,
}

#[derive(ClapArgs)]
pub(crate) struct AllowancesArgs {
    /// Show only this session's allowances
    #[arg(long, value_name = "ID")]
    pub(crate) session: Option<String>,
}

#[derive(ClapArgs)]
pub(crate) struct EgressArgs {
    /// Which running session, when more than one is running
    #[arg(long, value_name = "ID")]
    pub(crate) session: Option<String>,
}

#[derive(ClapArgs)]
pub(crate) struct IgnoresArgs {
    /// Which running session; without it, every session this project can observe
    #[arg(long, value_name = "ID")]
    pub(crate) session: Option<String>,
}

#[derive(ClapArgs)]
pub(crate) struct IgnoreArgs {
    /// The refusal ID shown in the ID column
    pub(crate) id: String,
    /// Which session: the only way to choose when the ID alone is ambiguous
    #[arg(long, value_name = "ID")]
    pub(crate) session: Option<String>,
}

#[derive(ClapArgs)]
pub(crate) struct UnignoreArgs {
    /// The destination hostname to unignore for this session
    pub(crate) destination: String,
    /// Which session, when more than one is active
    #[arg(long, value_name = "ID")]
    pub(crate) session: Option<String>,
}

#[derive(ClapArgs)]
pub(crate) struct RevokeArgs {
    /// The allowance to revoke, spelled as agent-vm records it
    pub(crate) destination: String,
    /// Remove only the project record
    #[arg(long, conflicts_with = "session_only")]
    pub(crate) project: bool,
    /// Remove only this session's in-memory allowance
    #[arg(long)]
    pub(crate) session_only: bool,
    /// Which session, when more than one is active
    #[arg(long, value_name = "ID")]
    pub(crate) session: Option<String>,
}

/// Run the command, returning the process status.
///
/// This is the only place a runtime is built: `run_in` is async so a test can
/// drive the whole command — selection, rendering and exit status — in-process,
/// against a real server and a real log, without a second `run_with_timeout`
/// copy (#514).
pub(crate) fn run(args: Args, project: Result<crate::project::ProjectDir>) -> Result<i32> {
    // Before anything reads this project: only the launcher can answer, and a
    // guest's copy of this binary would otherwise read the guest's own state.
    if egress::in_guest(|name| std::env::var(name).ok()) {
        match &args.command {
            Some(AccessSubcommand::Egress(_)) => {
                return egress::print_host_only(&mut std::io::stderr());
            }
            Some(AccessSubcommand::Ignores(_)) => {
                return ignores::print_host_only(&mut std::io::stderr());
            }
            Some(AccessSubcommand::Ignore(_)) => {
                return print_host_only_verb("ignore", &mut std::io::stderr());
            }
            Some(AccessSubcommand::Unignore(_)) => {
                return print_host_only_verb("unignore", &mut std::io::stderr());
            }
            _ => {}
        }
    }
    // `main`'s one capture (ADR-0073 D5), so this command's notion of the
    // project cannot differ from the catalog's.
    let project = project?;
    let session = ProjectSession::for_project(&project)?;
    // `SessionsDir::open` never creates: asking what a project refused must not
    // bring the store that would answer it into existence. A directory that
    // exists but is not host-only is a real error, because its answer would be a
    // store another user can write.
    let dir = SessionsDir::open(&session.sessions_dir())
        .with_context(|| format!("reading {}", crate::one_line::path(&session.sessions_dir())))?;
    // The project's recorded allowances, read once and before the runtime is
    // built: this command is offline, and a broken store must not stop a user
    // reading what the sandbox refused (ADR-0065).
    //
    // `access ignores` reads adoption, never a grant tier, so it opens no store
    // at all: a damaged allowance file cannot change or silence its answer, and
    // listing ignores must not depend on one being readable.
    let allowances = match args.command {
        Some(
            AccessSubcommand::Ignores(_)
            | AccessSubcommand::Ignore(_)
            | AccessSubcommand::Unignore(_),
        ) => crate::allowances::ProjectView::empty(),
        _ => crate::allowances::host_view(&crate::image_pin::ProjectId::of(&project)),
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("starting the access runtime")?;
    let mut out = std::io::stdout();
    let mut err = std::io::stderr();
    runtime.block_on(run_in(
        dir.as_ref(),
        &project,
        &args,
        &allowances,
        crate::refusal::feed::now_ms(),
        &mut out,
        &mut err,
    ))
}

/// A subcommand's `--session`, parsed.
///
/// `Ok(Ok(None))` is "no `--session`". A value that is not an ID writes the
/// usage line and answers `Ok(Err(1))`, which the caller returns as its status:
/// the verbs that take a `--session` say the same thing about a bad one, in the
/// same words.
fn parse_session_flag(
    text: Option<&str>,
    err: &mut impl std::io::Write,
) -> Result<std::result::Result<Option<SessionId>, i32>> {
    let Some(text) = text else {
        return Ok(Ok(None));
    };
    match SessionId::parse(text) {
        Some(id) => Ok(Ok(Some(id))),
        None => {
            writeln!(err, "`--session` takes an 8-hex session ID")
                .context("writing the argument error")?;
            Ok(Err(1))
        }
    }
}

/// The one line for a `--session` (or a table lookup) that names no session in
/// this project, and the status that goes with it.
fn unknown_session(err: &mut impl std::io::Write, id: &SessionId) -> Result<i32> {
    writeln!(
        err,
        "no session {} in this project's running sessions or refusal log",
        escape(id.as_str())
    )
    .context("writing the unknown-session message")?;
    Ok(1)
}

/// The command's whole decision, with its clock and its sinks injected.
pub(crate) async fn run_in(
    dir: Option<&SessionsDir>,
    project: &crate::project::ProjectDir,
    args: &Args,
    allowances: &crate::allowances::ProjectView,
    now_ms: i64,
    out: &mut impl std::io::Write,
    err: &mut impl std::io::Write,
) -> Result<i32> {
    // The report's own `--session` is an argument error, not a usage line: this
    // command has no subcommand to point at, so it fails like any other bad
    // argument (`run_allow`, `run_allowances` and `egress` use the shared helper
    // that writes a line instead).
    let wanted = match args.session.as_deref() {
        Some(text) => Some(
            SessionId::parse(text)
                .ok_or_else(|| anyhow::anyhow!("`--session` takes an 8-hex session ID"))?,
        ),
        None => None,
    };
    let discovery = match dir {
        // Only this verb needs the stricter evidence, and only it may pay for it:
        // every other command keeps its own wire calls and acceptance rules.
        Some(dir) => match args.command {
            Some(AccessSubcommand::Ignores(_)) => {
                crate::session_control::discover_ignores(dir, now_ms).await
            }
            _ => crate::session_control::discover(dir, now_ms).await,
        },
        None => crate::session_control::Discovery::absent(),
    };
    for warning in &discovery.warnings {
        writeln!(err, "warning: {warning}").context("writing a warning")?;
    }
    // One warning for a store that is not in force, with the discovery
    // warnings: a row that says "not confirmed" must not be the only trace of a
    // store this build could not read.
    //
    // Not for `access egress`: recorded-but-unapplied allowances are not
    // effective egress, so the warning's subject is outside that command, and
    // beside a live session its wording contradicts the table (which shows the
    // boot-adopted rows `applied`). `access allowances` is where it belongs, and
    // the no-session pointer sends the reader there.
    if !matches!(
        args.command,
        Some(
            AccessSubcommand::Egress(_)
                | AccessSubcommand::Ignores(_)
                | AccessSubcommand::Ignore(_)
                | AccessSubcommand::Unignore(_)
        )
    ) && let Some(notice) = allowances.notice()
    {
        writeln!(err, "warning: {notice}").context("writing the store warning")?;
    }

    // Live wins over logged for the same session: the live snapshot is the one
    // that has kept moving.
    let unresponsive: Vec<&str> = discovery
        .unresponsive
        .iter()
        .map(SessionId::as_str)
        .collect();
    let mut sessions: Vec<Row> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for snapshot in discovery.live.iter().chain(discovery.logged.iter()) {
        let id = snapshot.info.id.as_str().to_owned();
        if seen.contains(&id) {
            continue;
        }
        seen.push(id.clone());
        let state = session_state(
            snapshot,
            discovery
                .live
                .iter()
                .any(|live| live.info.id == snapshot.info.id),
            unresponsive.contains(&id.as_str()),
            now_ms,
        );
        sessions.push(Row {
            snapshot: snapshot.clone(),
            state,
        });
    }
    match &args.command {
        Some(AccessSubcommand::Allow(allow)) => {
            return run_allow(dir, project, allowances, &sessions, allow, out, err).await;
        }
        Some(AccessSubcommand::Allowances(list)) => {
            return run_allowances(allowances, &discovery, &sessions, list, out, err);
        }
        Some(AccessSubcommand::Egress(egress)) => {
            return egress::run_egress(dir, &sessions, &discovery, egress, out, err).await;
        }
        Some(AccessSubcommand::Ignores(ignores)) => {
            return ignores::run_ignores(dir, &sessions, &discovery, ignores, out, err).await;
        }
        Some(AccessSubcommand::Ignore(ignore)) => {
            return run_ignore(dir, &sessions, ignore, out, err).await;
        }
        Some(AccessSubcommand::Unignore(unignore)) => {
            return run_unignore(dir, &sessions, unignore, out, err).await;
        }
        Some(AccessSubcommand::Revoke(revoke)) => {
            return run_revoke(dir, project, allowances, &sessions, revoke, out, err).await;
        }
        None => {}
    }
    if let Some(wanted) = &wanted {
        if !sessions.iter().any(|row| row.snapshot.info.id == *wanted) {
            return unknown_session(err, wanted);
        }
        // A named session is shown whole: `--session` is a question about one
        // session, not a window over it.
        sessions.retain(|row| row.snapshot.info.id == *wanted);
    }
    // The window selects *entries*, never sessions. A session with only counters
    // to report — `suppressed`, `lost`, or a gap — has no row at all, and dropping
    // it here would drop its footer with it; and a session whose every entry is
    // old still owns those entries, so it has to be counted as "K older".

    let window = now_ms - WINDOW_MS;
    let mut entries: Vec<(Row, RefusalEntry)> = Vec::new();
    let mut older = 0usize;
    for row in &sessions {
        for entry in &row.snapshot.entries {
            if args.all || wanted.is_some() || entry.last_ms >= window {
                entries.push((row.clone(), entry.clone()));
            } else {
                older += 1;
            }
        }
    }
    entries.sort_by(|(a_row, a), (b_row, b)| {
        a_row
            .snapshot
            .info
            .started_ms
            .cmp(&b_row.snapshot.info.started_ms)
            .then_with(|| b.last_ms.cmp(&a.last_ms))
            .then_with(|| a.id.cmp(&b.id))
    });

    if entries.is_empty() {
        writeln!(out, "No refusals in the last 24 hours.").context("writing the empty report")?;
        // `older` is not zero here: a session whose every entry is outside the
        // window is exactly the case with no rows and a count to report.
        print_footers(out, &sessions, &discovery, args, older)?;
        return Ok(0);
    }
    let live: std::collections::BTreeMap<String, crate::allowances::SessionAllowancesSnapshot> =
        discovery
            .live_allowances
            .iter()
            .map(|(id, snapshot)| (id.as_str().to_owned(), snapshot.clone()))
            .collect();
    print_table(out, &entries, allowances, &live)?;
    print_footers(out, &sessions, &discovery, args, older)?;
    Ok(0)
}

/// One session `access egress` and `access ignores` can name: every listed row,
/// plus each unresponsive socket the log has no record of yet.
struct Candidate {
    id: SessionId,
    state: SessionState,
}

impl Candidate {
    fn is_active(&self) -> bool {
        self.state.is_active()
    }
}

/// `sessions` as `access` lists them, widened by `discovery.unresponsive` IDs
/// that have no row (labelled `not responding`).
///
/// Local to the commands that take one session: no other command's output
/// changes. Including the unresolved IDs is what keeps a session with a socket
/// and no retained log row visible instead of silently absent.
fn candidates(sessions: &[Row], discovery: &crate::session_control::Discovery) -> Vec<Candidate> {
    let mut candidates: Vec<Candidate> = sessions
        .iter()
        .map(|row| Candidate {
            id: row.snapshot.info.id.clone(),
            state: row.state,
        })
        .collect();
    for id in &discovery.unresponsive {
        if !candidates.iter().any(|candidate| &candidate.id == id) {
            candidates.push(Candidate {
                id: id.clone(),
                state: SessionState::NotResponding,
            });
        }
    }
    candidates
}

/// One session's row group: the snapshot and the state its entries carry.
#[derive(Clone)]
struct Row {
    snapshot: SessionSnapshot,
    state: SessionState,
}

/// §5's session column, as a type.
///
/// The state owns its own rules — what `allow` may offer it ([`AllowOffer`]),
/// whether it may still be running — so a call site asks instead of re-deriving
/// them. Every match that *decides* from a state names all its variants: a state
/// added here is a compile error there, not a string that silently falls through
/// to the wrong answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SessionState {
    Running,
    NotResponding,
    RunningNoSocket,
    Ended,
    EndedUnclean,
}

impl SessionState {
    fn label(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::NotResponding => "not responding",
            Self::RunningNoSocket => "running (no control socket)",
            Self::Ended => "ended",
            Self::EndedUnclean => "ended (unclean)",
        }
    }

    /// Whether the session may still be running: the states `revoke` and
    /// `egress` treat as targets. Not the same question as whether it can be
    /// asked — [`SessionState::allow_offer`] answers that one.
    fn is_active(self) -> bool {
        matches!(
            self,
            Self::Running | Self::NotResponding | Self::RunningNoSocket
        )
    }

    /// What `access allow` can offer a row in this state: which scopes a grant
    /// can take.
    ///
    /// This is the one copy of the rule. The ACTION cell renders its command from
    /// it and `run_allow` grants only a scope it contains, so the command the
    /// table prints is the command that runs. Exhaustive on purpose: a new state
    /// has to say what a grant on it would mean.
    fn allow_offer(self) -> AllowOffer {
        match self {
            Self::Running => AllowOffer::SessionOrProject,
            Self::Ended | Self::EndedUnclean => AllowOffer::ProjectOnly,
            Self::NotResponding | Self::RunningNoSocket => AllowOffer::None,
        }
    }
}

/// The scopes `access allow` can offer one row, as [`SessionState::allow_offer`]
/// answers it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AllowOffer {
    /// A live session that answers: a session grant, or a project record applied
    /// now and kept for the next launch.
    SessionOrProject,
    /// A finished session: only `--project`, which writes the record the next
    /// launch reads and can never reach a live socket.
    ProjectOnly,
    /// A live session that cannot confirm a live change: nothing.
    None,
}

/// §5's session column, one rule.
fn session_state(
    snapshot: &SessionSnapshot,
    answered: bool,
    unresponsive: bool,
    now_ms: i64,
) -> SessionState {
    if answered {
        return SessionState::Running;
    }
    if unresponsive {
        return SessionState::NotResponding;
    }
    if snapshot.ended_ms.is_some() {
        return SessionState::Ended;
    }
    let fresh = snapshot
        .heartbeat_ms
        .is_some_and(|beat| now_ms.saturating_sub(beat) <= HEARTBEAT_STALE_MS);
    if !snapshot.info.socket && fresh {
        // Bound no socket, and the feed is still beating: the session is alive.
        return SessionState::RunningNoSocket;
    }
    SessionState::EndedUnclean
}

/// The most characters one padded cell may contribute to its column.
///
/// Every padded column carries text a forged log chooses: the ID, the
/// destination, the name source, and the sites `reason()` names all arrive from
/// `.sessions`. Padding to the longest cell would otherwise let that text set the
/// layout, and past 65 536 characters `{:<width$}` panics with "Formatting
/// argument out of range" — losing the operator the whole table, good rows
/// included (#744). A legitimate value is far shorter than this: a DNS name is
/// at most 253 bytes, and the escaping that widens it is what a terminal shows
/// anyway.
///
/// The **last** column is exempt. It is unpadded, so it widens nothing, and it is
/// where a whole command has to stay readable and copyable.
const MAX_CELL_CHARS: usize = 120;

/// Appended to a cell cut at [`MAX_CELL_CHARS`], in the shape a cut guest name
/// already uses.
const CELL_TRUNCATED: &str = " [truncated]";

/// `text` in at most [`MAX_CELL_CHARS`] characters, marked when it was cut.
///
/// Counted in `char`s, the unit the padding counts, so the result cannot be wider
/// than the bound by being multi-byte; a cut can land inside an escape spelling
/// (`\x1b` shown as `\x1`), which is still text and never a control byte.
fn bounded_cell(text: &str) -> String {
    if text.chars().count() <= MAX_CELL_CHARS {
        return text.to_owned();
    }
    let keep = MAX_CELL_CHARS - CELL_TRUNCATED.chars().count();
    let mut kept: String = text.chars().take(keep).collect();
    kept.push_str(CELL_TRUNCATED);
    kept
}

/// Rows padded to the widest cell, two spaces apart, the last column unpadded.
///
/// Cells arrive escaped: padding counts `char`s of the escaped text, so a cell
/// never widens a column the terminal cannot show.
///
/// Each padded cell is cut at [`MAX_CELL_CHARS`] first, so the widths — and the
/// layout — are bounded by the renderer and not by the text.
fn write_columns(
    out: &mut impl std::io::Write,
    headers: &[&str],
    rows: &[Vec<String>],
) -> Result<()> {
    let bounded: Vec<Vec<String>> = rows
        .iter()
        .map(|row| {
            let last = row.len().saturating_sub(1);
            row.iter()
                .enumerate()
                .map(|(index, cell)| {
                    if index == last {
                        cell.clone()
                    } else {
                        bounded_cell(cell)
                    }
                })
                .collect()
        })
        .collect();
    let rows = bounded.as_slice();
    let mut widths: Vec<usize> = headers.iter().map(|header| header.len()).collect();
    for row in rows {
        for (index, cell) in row.iter().enumerate() {
            widths[index] = widths[index].max(cell.chars().count());
        }
    }
    let render = |cells: &[String]| -> String {
        let mut line = String::new();
        for (index, cell) in cells.iter().enumerate() {
            if index + 1 == cells.len() {
                line.push_str(cell);
            } else {
                line.push_str(&format!("{:<width$}  ", cell, width = widths[index]));
            }
        }
        line.trim_end().to_owned()
    };
    let header_cells: Vec<String> = headers.iter().map(|header| (*header).to_owned()).collect();
    writeln!(out, "{}", render(&header_cells)).context("writing the table header")?;
    for row in rows {
        writeln!(out, "{}", render(row)).context("writing a table row")?;
    }
    Ok(())
}

/// The table, with every cell escaped where it is built.
///
/// Each *field* is escaped at the point it enters a cell rather than the finished
/// cell being escaped: the columns are joined by the `·` separator and padded to a
/// width, and escaping the whole cell would turn that separator into a byte
/// escape and break the alignment. Only the host user writes these values under
/// the guard, but the documented upgrade path admits launchers that leave
/// `.sessions` writable to their guests, so a forged record must not be able to
/// put terminal escapes on the user's terminal (AC5). A credential refusal's
/// credential is escaped inside `RefusalEntry::reason` for the same reason.
fn print_table(
    out: &mut impl std::io::Write,
    entries: &[(Row, RefusalEntry)],
    allowances: &crate::allowances::ProjectView,
    live: &std::collections::BTreeMap<String, crate::allowances::SessionAllowancesSnapshot>,
) -> Result<()> {
    // An ID recorded twice in one session cannot be named by any command:
    // `run_allow` refuses it as a damaged log. The renderer holds the session's
    // whole entry list here, so it can ask the question `run_allow` will ask
    // before it prints a command (#743).
    let mut seen: std::collections::HashSet<(&str, &str)> = std::collections::HashSet::new();
    let mut doubled: std::collections::HashSet<(&str, &str)> = std::collections::HashSet::new();
    for (row, entry) in entries {
        let key = (row.snapshot.info.id.as_str(), entry.id.as_str());
        if !seen.insert(key) {
            doubled.insert(key);
        }
    }
    let rows: Vec<[String; 8]> = entries
        .iter()
        .map(|(row, entry)| {
            [
                escape(&entry.id),
                entry.key.kind.label().to_owned(),
                entry.destination_cell(),
                entry.count.to_string(),
                seen_at(entry.first_ms),
                seen_at(entry.last_ms),
                row.state.label().to_owned(),
                // The action is unchanged by an ignore: the destination is still
                // refused, so the allow command still applies. The mark only says
                // why nothing announced this row.
                format!(
                    "{}{}",
                    crate::ignores::action_prefix(entry),
                    action(
                        entry,
                        &row.snapshot.info.id,
                        row.state,
                        allowances,
                        live.get(row.snapshot.info.id.as_str()),
                        doubled.contains(&(row.snapshot.info.id.as_str(), entry.id.as_str())),
                    )
                ),
            ]
        })
        .collect();
    let headers = [
        "ID",
        "KIND",
        "DESTINATION",
        "COUNT",
        "FIRST-SEEN",
        "LAST-SEEN",
        "SESSION",
        "ACTION",
    ];
    let rows: Vec<Vec<String>> = rows.into_iter().map(|row| row.to_vec()).collect();
    write_columns(out, &headers, &rows)
}

/// Untrusted text, rendered so no terminal control byte can reach the screen.
fn escape(text: &str) -> String {
    crate::config::escape_str(text)
}

/// UTC, minute precision: a refusal's sightings and a record's timestamp do not
/// need seconds.
fn seen_at(ms: i64) -> String {
    crate::allowances::recorded_at(ms)
}

/// One live entry's STATUS cell, in the same words as the shared
/// [`crate::allowances::demoted_sentence`].
fn live_status(item: &crate::allowances::WireAllowance) -> String {
    match (item.revision, &item.not_recorded_error) {
        (Some(revision), Some(error)) => format!(
            "applied to this session only (rev {revision}), not recorded for the project: {}",
            escape(error)
        ),
        (Some(revision), None) => format!("applied (rev {revision})"),
        (None, _) => "accepted; applied when the session finishes starting".to_owned(),
    }
}

/// §5's ACTION column: the command that would change this row's own session's
/// decision, or the allowance that already names its destination, or why nothing
/// can be done.
///
/// "Recorded" is a fact about a file; "applied" is a fact about a runtime. The
/// live allowance snapshot is the only evidence for the second, so a row with no
/// snapshot never claims it (ADR-0065 P5).
fn action(
    entry: &RefusalEntry,
    session: &SessionId,
    state: SessionState,
    allowances: &crate::allowances::ProjectView,
    live: Option<&crate::allowances::SessionAllowancesSnapshot>,
    doubled: bool,
) -> String {
    use crate::allowances::Coverage;
    match allowances.covers_in_session(entry, live) {
        Some(Coverage::Applied {
            scope,
            destination,
            recorded_ms,
            revision,
            not_recorded_error: None,
        }) => format!(
            "applied {scope} allowance {} ({}); allowed in this session (rev {revision})",
            escape(&destination.to_string()),
            seen_at(recorded_ms),
        ),
        // A `--project` grant the runtime applied but the store could not record:
        // it is in force, and the row must never say it was recorded (Ruling 2).
        Some(Coverage::Applied {
            destination,
            recorded_ms,
            revision,
            not_recorded_error: Some(error),
            ..
        }) => crate::allowances::demoted_sentence(
            &destination.to_string(),
            recorded_ms,
            revision,
            &error,
        ),
        Some(Coverage::Recorded(record)) => {
            let sentence = format!(
                "recorded project allowance {} ({}); not confirmed for this session",
                escape(&record.destination().to_string()),
                seen_at(record.recorded_ms())
            );
            // The record is in place, so a session that can confirm a live change
            // is one command from having it: a session grant applied now, with the
            // record left for the next launch. A session that cannot confirm one
            // keeps the sentence and names no command — a `--project` grant here
            // would rewrite the record that already names the destination.
            if doubled {
                return format!("{sentence}; {DOUBLED_NO_COMMAND}");
            }
            match (state.allow_offer(), RefusalId::parse(&entry.id)) {
                (AllowOffer::SessionOrProject, Some(id)) => format!(
                    "{sentence}; run `agent-vm access allow {id} --session {}`",
                    session.as_str()
                ),
                _ => sentence,
            }
        }
        None => uncovered_action(entry, session, state, doubled),
    }
}

/// Why a row whose ID a single session records twice names no command.
///
/// A session assigns each ID once, so a second entry is damage; `run_allow`
/// refuses it ("appears in more than one entry of …; the refusal log is
/// damaged"), and a printed command would only exit 1 (#743).
const DOUBLED_NO_COMMAND: &str = "the ID is recorded twice in this session, so no command can name it; the refusal log is \
     damaged";

/// Why no allowance covers this row, and which command would create one.
///
/// The command names a session because a refusal ID is unique only within one
/// (ADR-0064): the same 8 hex can appear in a live session and in the log, and an
/// unqualified ID would name both. Which scopes the row may be offered is
/// [`SessionState::allow_offer`]'s answer, and whether a refusal can become an
/// allowance at all is `grantable_destination`'s: both are the rules `run_allow`
/// applies, asked rather than copied, so this cell cannot print a command the
/// command would refuse.
///
/// An ID that is not the 8-lowercase-hex spelling the feed assigns is never
/// interpolated into a command ([`RefusalId`]). The documented upgrade path admits
/// launchers that leave `.sessions` writable to their guests, so a forged record
/// must not be able to write a command word (AC5).
///
/// A `doubled` row is the one case the entry list alone can answer: a session that
/// recorded its ID twice names no command, because `run_allow` refuses it.
fn uncovered_action(
    entry: &RefusalEntry,
    session: &SessionId,
    state: SessionState,
    doubled: bool,
) -> String {
    match crate::allowances::grantable_destination(entry) {
        Ok(_) => {}
        // A platform rule or another kind of refusal: the refusal's own sentence
        // names the boundary that holds it.
        Err(crate::allowances::CannotAllow::NotNetworkDenial(reason)) => return reason,
        // A network denial no allowance can name — plain HTTP to a hostname, a
        // site this release will not turn into a rule — says so instead of
        // printing a command `access allow` would reject.
        Err(reason) => return reason.line(),
    }
    // A grantable destination whose row cannot be named is the damage case: the
    // command below would exit 1, so the cell says why instead.
    if doubled {
        return DOUBLED_NO_COMMAND.to_owned();
    }
    let Some(id) = RefusalId::parse(&entry.id) else {
        return "cannot build allow command: malformed refusal ID".to_owned();
    };
    let sid = session.as_str();
    match state.allow_offer() {
        AllowOffer::SessionOrProject => format!(
            "run `agent-vm access allow {id} --session {sid}` (session) or `agent-vm access \
             allow {id} --session {sid} --project`"
        ),
        AllowOffer::ProjectOnly => {
            format!("session ended; run `agent-vm access allow {id} --session {sid} --project`")
        }
        AllowOffer::None => {
            "session cannot confirm live change; relaunch with --allow-egress".to_owned()
        }
    }
}

/// The footers: everything the table cannot show as a row (AC6).
fn print_footers(
    out: &mut impl std::io::Write,
    sessions: &[Row],
    discovery: &crate::session_control::Discovery,
    args: &Args,
    older: usize,
) -> Result<()> {
    for row in sessions {
        let snapshot = &row.snapshot;
        let id = crate::config::escape_str(snapshot.info.id.as_str());
        if snapshot.suppressed > 0 {
            writeln!(
                out,
                "session {id}: {} refusal(s) were not recorded by the runtime (suppressed)",
                snapshot.suppressed
            )
            .context("writing the suppressed footer")?;
        }
        if snapshot.lost > 0 {
            // One `lost` per refusal that could not be kept, which is one per
            // destination past the per-session limit; the footer says which.
            writeln!(
                out,
                "session {id}: {} refusal(s) to destinations beyond the per-session limit were \
                 dropped (lost)",
                snapshot.lost
            )
            .context("writing the lost footer")?;
        }
        if snapshot.gap {
            writeln!(
                out,
                "session {id}: some refusals were missed (count unknown)"
            )
            .context("writing the gap footer")?;
        }
    }
    if discovery.evicted_sessions > 0 {
        writeln!(
            out,
            "{} session(s) were evicted from the refusal log to keep it bounded",
            discovery.evicted_sessions
        )
        .context("writing the eviction footer")?;
    }
    // The same 8-hex ID in two sessions is flagged, never renamed: an ID is
    // assigned once and stays stable for the reader who copied it.
    let mut shared: Vec<String> = Vec::new();
    for (index, a) in sessions.iter().enumerate() {
        for b in &sessions[index + 1..] {
            for id in a.snapshot.ids() {
                if b.snapshot.ids().any(|other| other == id) && !shared.iter().any(|s| s == id) {
                    shared.push(id.to_owned());
                }
            }
        }
    }
    if !shared.is_empty() {
        shared.sort();
        writeln!(
            out,
            "the same refusal ID appears in more than one session: {}",
            shared.join(", ")
        )
        .context("writing the shared-ID footer")?;
    }
    if older > 0 && !args.all {
        writeln!(
            out,
            "Showing the last 24 hours; --all shows the whole log ({older} older)"
        )
        .context("writing the window footer")?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// `access allow`, `access allowances`, `access revoke` (PR 2)
// ---------------------------------------------------------------------------

/// `SID (state)`, the one way a session is named inside a sentence.
fn named_session(row: &Row) -> String {
    format!(
        "{} ({})",
        escape(row.snapshot.info.id.as_str()),
        row.state.label()
    )
}

/// Every session in the project that carries refusal `id`, as [`named_session`]
/// cells: an ID is unique within a session, so this is the list `allow` has to
/// choose from.
fn sessions_carrying(sessions: &[Row], id: &str) -> Vec<String> {
    sessions
        .iter()
        .filter(|row| row.snapshot.entries.iter().any(|entry| entry.id == id))
        .map(named_session)
        .collect()
}

/// One sibling line: every other session in the project, with its state, and the
/// fact that a live change is target-only (D2, AC8).
fn sibling_line(
    before: bool,
    sessions: &[Row],
    target: Option<&SessionId>,
    action: &str,
) -> Option<String> {
    let siblings: Vec<String> = sessions
        .iter()
        .filter(|row| target.is_none_or(|target| row.snapshot.info.id != *target))
        .map(named_session)
        .collect();
    if siblings.is_empty() {
        return None;
    }
    let listed = siblings.join(", ");
    Some(if before {
        format!("sibling sessions (not targeted; unchanged until relaunch): {listed}")
    } else {
        format!("sibling sessions still unchanged until relaunch ({action}): {listed}")
    })
}

fn print_siblings_before(
    out: &mut impl std::io::Write,
    sessions: &[Row],
    target: Option<&SessionId>,
) -> Result<()> {
    if let Some(line) = sibling_line(true, sessions, target, "") {
        writeln!(out, "{line}").context("writing the sibling line")?;
    }
    Ok(())
}

fn print_siblings_after(
    out: &mut impl std::io::Write,
    sessions: &[Row],
    target: Option<&SessionId>,
    action: &str,
) -> Result<()> {
    if let Some(line) = sibling_line(false, sessions, target, action) {
        writeln!(out, "{line}").context("writing the sibling line")?;
    }
    Ok(())
}

/// The socket path for one session, when the sessions directory exists.
fn socket_of(dir: Option<&SessionsDir>, id: &SessionId) -> Option<std::path::PathBuf> {
    dir.map(|dir| dir.socket_path(id))
}

fn describe_session(id: &SessionId, state: SessionState) -> String {
    format!("session {} ({})", escape(id.as_str()), state.label())
}

/// `(policy revision N)`, or nothing at all when no policy change was made.
///
/// A revoke of an entry that was never in force calls no runtime, so it has no
/// revision to report; claiming one is the overstatement A-m01 names.
fn revision_clause(revision: Option<u64>) -> String {
    revision
        .map(|revision| format!(" (policy revision {revision})"))
        .unwrap_or_default()
}

pub(super) fn print_host_only_verb(verb: &str, err: &mut impl std::io::Write) -> Result<i32> {
    writeln!(
        err,
        "agent-vm access {verb} runs on the host: run it there, in this project's directory"
    )
    .context("writing the host-only message")?;
    Ok(1)
}

fn report_declared_fallback(out: &mut impl std::io::Write, name: &str, tool: &str) -> Result<i32> {
    writeln!(
        out,
        "{} is already ignored by tool {} (declared in its tool config; `agent-vm doctor` names the source file); nothing changed",
        escape(name),
        escape(tool)
    )
    .context("writing the declared fallback")?;
    Ok(0)
}

fn report_older_launcher(err: &mut impl std::io::Write, sid: &str) -> Result<i32> {
    writeln!(
        err,
        "session {sid} is running an older agent-vm that cannot change session ignores; relaunch it with this agent-vm; nothing changed"
    )
    .context("writing the older reply")?;
    Ok(1)
}

fn report_incompatible_launcher(err: &mut impl std::io::Write, sid: &str) -> Result<i32> {
    writeln!(
        err,
        "session {sid} is running a newer or incompatible agent-vm; update this agent-vm to change its ignores; nothing changed"
    )
    .context("writing the incompatible reply")?;
    Ok(1)
}

fn report_unreachable_session(
    err: &mut impl std::io::Write,
    sid: &str,
    state: SessionState,
) -> Result<i32> {
    writeln!(
        err,
        "could not reach session {sid} ({}): connecting failed; nothing changed",
        state.label()
    )
    .context("writing the unreachable reply")?;
    Ok(1)
}

fn report_unknown_session(
    err: &mut impl std::io::Write,
    sid: &str,
    record_id: &str,
) -> Result<i32> {
    writeln!(
        err,
        "could not confirm session {sid}'s ignores: the request outcome is unknown (record {}); the change may have been applied; re-run the command (a fresh record is safe)",
        escape(record_id)
    )
    .context("writing the unknown reply")?;
    Ok(1)
}

#[allow(clippy::too_many_arguments)]
fn report_ignore_answer(
    out: &mut impl std::io::Write,
    err: &mut impl std::io::Write,
    id: &SessionId,
    state: SessionState,
    name: &str,
    refusal_id: &crate::refusal::RefusalId,
    record_id: &str,
    raw_declared_tool: Option<&str>,
    answer: crate::session_control::SessionIgnoreAnswer,
) -> Result<i32> {
    use crate::ignores::SessionIgnoreResult;
    use crate::session_control::SessionIgnoreAnswer as Answer;
    let sid = escape(id.as_str());
    let name_text = escape(name);
    match answer {
        Answer::Older
        | Answer::Newer
        | Answer::Unsupported
        | Answer::Reached(SessionIgnoreResult::Ending { .. })
        | Answer::Unreachable
        | Answer::Unknown
            if raw_declared_tool.is_some() =>
        {
            report_declared_fallback(out, name, raw_declared_tool.unwrap_or_default())
        }
        Answer::Reached(SessionIgnoreResult::Applied { record_id, .. }) => {
            writeln!(
                out,
                "ignored {name_text} for session {sid} (record {}); announcements stop now; egress is unchanged",
                escape(&record_id)
            )
            .context("writing the ignore reply")?;
            Ok(0)
        }
        Answer::Reached(SessionIgnoreResult::AlreadyApplied { record_id, .. }) => {
            writeln!(
                out,
                "ignored {name_text} for session {sid} was already applied by this request ({}); nothing changed",
                escape(&record_id)
            )
            .context("writing the ignore reply")?;
            Ok(0)
        }
        Answer::Reached(SessionIgnoreResult::AlreadyPresent { record_id, .. }) => {
            writeln!(
                out,
                "{name_text} is already ignored for session {sid} (record {}); nothing changed",
                escape(&record_id)
            )
            .context("writing the ignore reply")?;
            Ok(0)
        }
        Answer::Reached(SessionIgnoreResult::Declared { tool, source, .. }) => {
            writeln!(
                out,
                "{name_text} is already ignored by tool {} in {source}; nothing changed",
                escape(&tool)
            )
            .context("writing the declared ignore reply")?;
            Ok(0)
        }
        Answer::Reached(SessionIgnoreResult::NotIgnorable { reason, .. }) => {
            writeln!(
                err,
                "cannot ignore {refusal_id}: {}; nothing changed",
                escape(&reason)
            )
            .context("writing the not-ignorable reply")?;
            Ok(1)
        }
        Answer::Reached(SessionIgnoreResult::Full { max, .. }) => {
            writeln!(
                err,
                "session {sid} already holds {max} session ignores; unignore one first"
            )
            .context("writing the full reply")?;
            Ok(1)
        }
        Answer::Reached(SessionIgnoreResult::Superseded { record_id, .. }) => {
            writeln!(
                err,
                "{name_text}: record {} is no longer current in session {sid}; nothing changed",
                escape(&record_id)
            )
            .context("writing the superseded reply")?;
            Ok(1)
        }
        Answer::Reached(SessionIgnoreResult::Ending { .. }) => {
            writeln!(
                err,
                "session {sid} is ending and cannot change its ignores; nothing changed"
            )
            .context("writing the ending reply")?;
            Ok(1)
        }
        Answer::Older => report_older_launcher(err, &sid),
        Answer::Newer | Answer::Unsupported => report_incompatible_launcher(err, &sid),
        Answer::Unreachable => report_unreachable_session(err, &sid, state),
        Answer::Unknown => report_unknown_session(err, &sid, record_id),
    }
}

fn select_refusal<'a>(
    sessions: &'a [Row],
    wanted: Option<&SessionId>,
    refusal_id: &RefusalId,
    err: &mut impl std::io::Write,
) -> Result<std::result::Result<(&'a Row, &'a RefusalEntry), i32>> {
    let candidates: Vec<&Row> = match wanted {
        Some(wanted) => {
            let named: Vec<&Row> = sessions
                .iter()
                .filter(|row| row.snapshot.info.id == *wanted)
                .collect();
            if named.is_empty() {
                return Ok(Err(unknown_session(err, wanted)?));
            }
            named
        }
        None => sessions.iter().collect(),
    };
    let mut found: Vec<(&Row, &RefusalEntry)> = Vec::new();
    for row in &candidates {
        for entry in &row.snapshot.entries {
            if entry.id == refusal_id.as_str() {
                found.push((row, entry));
            }
        }
    }
    match found.len() {
        0 => {
            let owners = sessions_carrying(sessions, refusal_id.as_str());
            match wanted {
                Some(wanted) if !owners.is_empty() => writeln!(
                    err,
                    "refusal {} is not in session {}; it is in {}",
                    refusal_id,
                    escape(wanted.as_str()),
                    owners.join(", ")
                ),
                _ => writeln!(
                    err,
                    "no refusal {} in this project's running sessions or refusal log",
                    refusal_id
                ),
            }
            .context("writing the unknown-refusal message")?;
            Ok(Err(1))
        }
        1 => Ok(Ok(found[0])),
        _ => {
            let mut owners: Vec<&Row> = Vec::new();
            for (row, _) in &found {
                if !owners
                    .iter()
                    .any(|owner| owner.snapshot.info.id == row.snapshot.info.id)
                {
                    owners.push(row);
                }
            }
            let named: Vec<String> = owners.iter().map(|row| named_session(row)).collect();
            if owners.len() > 1 {
                writeln!(
                    err,
                    "refusal {} is in more than one session: {}; name one with --session <ID>",
                    refusal_id,
                    named.join(", ")
                )
            } else {
                writeln!(
                    err,
                    "refusal {} appears in more than one entry of {}; the refusal log is damaged",
                    refusal_id,
                    named.join(", ")
                )
            }
            .context("writing the ambiguous-refusal message")?;
            Ok(Err(1))
        }
    }
}

async fn run_ignore(
    dir: Option<&SessionsDir>,
    sessions: &[Row],
    args: &IgnoreArgs,
    out: &mut impl std::io::Write,
    err: &mut impl std::io::Write,
) -> Result<i32> {
    let wanted = match parse_session_flag(args.session.as_deref(), err)? {
        Ok(wanted) => wanted,
        Err(code) => return Ok(code),
    };
    let Some(refusal_id) = RefusalId::parse(&args.id) else {
        writeln!(err, "`<ID>` takes an 8-hex refusal ID").context("writing the argument error")?;
        return Ok(1);
    };
    let (row, entry) = match select_refusal(sessions, wanted.as_ref(), &refusal_id, err)? {
        Ok(found) => found,
        Err(code) => return Ok(code),
    };
    let name = match crate::ignores::ignorable_name_precheck(entry) {
        Ok(name) => name,
        Err(reason) => {
            writeln!(
                err,
                "cannot ignore {}: {}; nothing changed",
                refusal_id,
                escape(reason.reason())
            )
            .context("writing the structural refusal")?;
            return Ok(1);
        }
    };
    let raw_declared_tool = entry.ignored.as_ref().map(|mark| mark.tool.clone());
    let id = row.snapshot.info.id.clone();
    print_siblings_before(out, sessions, Some(&id))?;
    let record_id = crate::ignores::RecordId::generate();
    let record_text = record_id.as_str().to_owned();
    let code = match row.state {
        SessionState::Running => match socket_of(dir, &id) {
            Some(path) => match crate::session_control::ignore_destination(
                &path,
                &refusal_id,
                &name,
                &record_id,
            )
            .await
            {
                Ok(answer) => report_ignore_answer(
                    out,
                    err,
                    &id,
                    row.state,
                    name.as_str(),
                    &refusal_id,
                    &record_text,
                    raw_declared_tool.as_deref(),
                    answer,
                )?,
                Err(error) => {
                    writeln!(
                        err,
                        "could not confirm session {}'s ignores: {}; the change may have been applied; re-run the command (a fresh record is safe) (record {})",
                        escape(id.as_str()),
                        escape(&format!("{error:#}")),
                        escape(&record_text)
                    )
                    .context("writing the unknown reply")?;
                    1
                }
            },
            None => {
                if let Some(tool) = raw_declared_tool.as_deref() {
                    report_declared_fallback(out, name.as_str(), tool)?
                } else {
                    writeln!(
                        err,
                        "{} cannot confirm a live change; nothing changed",
                        describe_session(&id, row.state)
                    )
                    .context("writing the no-socket message")?;
                    1
                }
            }
        },
        SessionState::NotResponding | SessionState::RunningNoSocket => {
            if let Some(tool) = raw_declared_tool.as_deref() {
                report_declared_fallback(out, name.as_str(), tool)?
            } else {
                writeln!(
                    err,
                    "{} cannot confirm a live change; nothing changed",
                    describe_session(&id, row.state)
                )
                .context("writing the unconfirmed message")?;
                1
            }
        }
        SessionState::Ended | SessionState::EndedUnclean => {
            if let Some(tool) = raw_declared_tool.as_deref() {
                report_declared_fallback(out, name.as_str(), tool)?
            } else {
                writeln!(
                    err,
                    "{} has ended, so {name} cannot be ignored; nothing changed",
                    describe_session(&id, row.state),
                    name = escape(name.as_str())
                )
                .context("writing the ended-session message")?;
                1
            }
        }
    };
    print_siblings_after(out, sessions, Some(&id), "session ignore is target-only")?;
    Ok(code)
}

fn report_unignore_answer(
    out: &mut impl std::io::Write,
    err: &mut impl std::io::Write,
    id: &SessionId,
    state: SessionState,
    name: &str,
    record_id: &str,
    answer: crate::session_control::SessionUnignoreAnswer,
) -> Result<i32> {
    use crate::ignores::SessionUnignoreResult;
    use crate::session_control::SessionUnignoreAnswer as Answer;
    let sid = escape(id.as_str());
    let name_text = escape(name);
    match answer {
        Answer::Reached(SessionUnignoreResult::Removed { record_id, .. }) => {
            writeln!(
                out,
                "unignored {name_text} for session {sid} (record {}); the next refusal of that name is announced normally",
                escape(&record_id)
            )
            .context("writing the unignore reply")?;
            Ok(0)
        }
        Answer::Reached(SessionUnignoreResult::AlreadyRemoved { record_id, .. }) => {
            writeln!(
                out,
                "unignored {name_text} for session {sid} was already applied by this request ({}); nothing changed",
                escape(&record_id)
            )
            .context("writing the unignore reply")?;
            Ok(0)
        }
        Answer::Reached(SessionUnignoreResult::NotIgnored { .. }) => {
            writeln!(
                out,
                "{name_text} is not ignored in session {sid}; nothing changed"
            )
            .context("writing the not-ignored reply")?;
            Ok(0)
        }
        Answer::Reached(SessionUnignoreResult::Declared { tool, source, .. }) => {
            writeln!(
                err,
                "{name_text} is declared by tool {} in {source}; remove it from that tool's ignore_egress there; nothing changed",
                escape(&tool)
            )
            .context("writing the declared unignore reply")?;
            Ok(1)
        }
        Answer::Reached(SessionUnignoreResult::Superseded { record_id, .. }) => {
            writeln!(
                err,
                "{name_text}: record {} is no longer current in session {sid}; nothing changed",
                escape(&record_id)
            )
            .context("writing the superseded reply")?;
            Ok(1)
        }
        Answer::Reached(SessionUnignoreResult::Ending { .. }) => {
            writeln!(
                err,
                "session {sid} is ending and cannot change its ignores; nothing changed"
            )
            .context("writing the ending reply")?;
            Ok(1)
        }
        Answer::Older => report_older_launcher(err, &sid),
        Answer::Newer | Answer::Unsupported => report_incompatible_launcher(err, &sid),
        Answer::Unreachable => report_unreachable_session(err, &sid, state),
        Answer::Unknown => report_unknown_session(err, &sid, record_id),
    }
}

async fn run_unignore(
    dir: Option<&SessionsDir>,
    sessions: &[Row],
    args: &UnignoreArgs,
    out: &mut impl std::io::Write,
    err: &mut impl std::io::Write,
) -> Result<i32> {
    let Ok(wanted) = parse_session_flag(args.session.as_deref(), err)? else {
        return Ok(1);
    };
    let name = match crate::ignores::IgnoredName::parse(&args.destination) {
        Ok(name) => name,
        Err(reason) => {
            writeln!(
                err,
                "`<DESTINATION>` takes a hostname (no scheme or port): {reason}"
            )
            .context("writing the destination error")?;
            return Ok(1);
        }
    };
    let active: Vec<&Row> = sessions
        .iter()
        .filter(|row| row.state.is_active())
        .collect();
    let target: Option<&Row> = match &wanted {
        Some(wanted) => match sessions.iter().find(|row| row.snapshot.info.id == *wanted) {
            Some(row) => Some(row),
            None => {
                writeln!(
                    err,
                    "no session {} in this project's running sessions or refusal log",
                    escape(wanted.as_str())
                )
                .context("writing the unknown-session message")?;
                return Ok(1);
            }
        },
        None if active.len() > 1 => {
            let named: Vec<String> = active.iter().map(|row| named_session(row)).collect();
            writeln!(
                err,
                "more than one session is active: {}; name one with --session <ID>",
                named.join(", ")
            )
            .context("writing the ambiguous-target message")?;
            return Ok(1);
        }
        None => active.first().copied(),
    };
    let Some(target) = target else {
        writeln!(
            out,
            "no session is active, so {} was not unignored from any session; this project has no ignore store; nothing changed",
            escape(name.as_str())
        )
        .context("writing the offline unignore")?;
        print_siblings_after(out, sessions, None, "no running session was changed")?;
        return Ok(0);
    };
    let id = target.snapshot.info.id.clone();
    print_siblings_before(out, sessions, Some(&id))?;
    let record_id = crate::ignores::RecordId::generate();
    let record_text = record_id.as_str().to_owned();
    let code = match target.state {
        SessionState::Running => match socket_of(dir, &id) {
            Some(path) => {
                match crate::session_control::unignore_destination(&path, &name, &record_id).await {
                    Ok(answer) => report_unignore_answer(
                        out,
                        err,
                        &id,
                        target.state,
                        name.as_str(),
                        &record_text,
                        answer,
                    )?,
                    Err(error) => {
                        writeln!(
                        err,
                        "could not confirm session {}'s ignores: {}; the change may have been applied; re-run the command (a fresh record is safe) (record {})",
                        escape(id.as_str()),
                        escape(&format!("{error:#}")),
                        escape(&record_text)
                    )
                    .context("writing the unknown reply")?;
                        1
                    }
                }
            }
            None => {
                writeln!(
                    err,
                    "{} cannot confirm a live change; nothing changed",
                    describe_session(&id, target.state)
                )
                .context("writing the no-socket message")?;
                1
            }
        },
        SessionState::NotResponding
        | SessionState::RunningNoSocket
        | SessionState::Ended
        | SessionState::EndedUnclean => {
            writeln!(
                err,
                "{} cannot confirm a live change; nothing changed",
                describe_session(&id, target.state)
            )
            .context("writing the unconfirmed message")?;
            1
        }
    };
    print_siblings_after(out, sessions, Some(&id), "session ignore is target-only")?;
    Ok(code)
}

/// `agent-vm access allow <ID> [--project] [--session <SID>]`.
async fn run_allow(
    dir: Option<&SessionsDir>,
    project: &crate::project::ProjectDir,
    allowances: &crate::allowances::ProjectView,
    sessions: &[Row],
    args: &AllowArgs,
    out: &mut impl std::io::Write,
    err: &mut impl std::io::Write,
) -> Result<i32> {
    let wanted = match parse_session_flag(args.session.as_deref(), err)? {
        Ok(wanted) => wanted,
        Err(code) => return Ok(code),
    };
    // The ID is a value this command acts on, so it is parsed once, here: the
    // same spelling that let `access` print it as a command word. A log may hold
    // anything, and a value that is not a refusal ID names no entry.
    let Some(refusal_id) = RefusalId::parse(&args.id) else {
        writeln!(err, "`<ID>` takes an 8-hex refusal ID").context("writing the argument error")?;
        return Ok(1);
    };
    // `--session` selects the session *before* the ID is looked up. A refusal ID
    // is unique only within its session (ADR-0064), so a live session and an
    // ended one can share one; looking the ID up first let `--session` name a
    // session the mutation then ignored, and let an unqualified ID silently
    // mutate whichever session happened to be listed first.
    let (row, entry) = match select_refusal(sessions, wanted.as_ref(), &refusal_id, err)? {
        Ok(found) => found,
        Err(code) => return Ok(code),
    };
    let destination = match crate::allowances::grantable_destination(entry) {
        Ok(destination) => destination,
        Err(reason) => {
            writeln!(
                err,
                "cannot allow {}: {}",
                refusal_id,
                // `reason()` already escaped every untrusted part it names, and
                // `line()` only guarantees one line (#598). Escaping the composed
                // line again doubles each backslash, so the same refusal would
                // read differently here than in the table's ACTION cell.
                reason.line()
            )
            .context("writing the refusal reason")?;
            return Ok(1);
        }
    };
    let scope = if args.project {
        crate::allowances::AllowanceScope::Project
    } else {
        crate::allowances::AllowanceScope::Session
    };
    let id = row.snapshot.info.id.clone();
    print_siblings_before(out, sessions, Some(&id))?;
    let now_ms = crate::refusal::feed::now_ms();
    let spelled = destination.to_string();

    // Which scopes this row's state offers is `SessionState::allow_offer`'s
    // answer, and this match is the whole of what `allow` accepts: the grant
    // arms are exactly the scopes the offer contains, and a scope outside it
    // says why in the row's own state's words.
    let code = match (row.state.allow_offer(), scope) {
        // A live session that answers: the runtime applies it now, and a
        // `--project` grant writes the record as well.
        (
            AllowOffer::SessionOrProject,
            crate::allowances::AllowanceScope::Session | crate::allowances::AllowanceScope::Project,
        ) => match socket_of(dir, &id) {
            Some(path) => match crate::session_control::grant(&path, Some(&spelled), scope).await {
                Ok(result) => report_grant(out, err, &id, scope, result)?,
                Err(error) => {
                    writeln!(
                        err,
                        "could not reach {}: {}; nothing was recorded",
                        describe_session(&id, row.state),
                        escape(&format!("{error:#}"))
                    )
                    .context("writing the socket failure")?;
                    1
                }
            },
            None => {
                writeln!(
                    err,
                    "{} has no control socket; nothing was recorded",
                    describe_session(&id, row.state)
                )
                .context("writing the no-socket message")?;
                1
            }
        },
        // A finished session: only the record, which the next launch reads. It
        // takes no socket call, so an ended row's command cannot mutate a live
        // session.
        (AllowOffer::ProjectOnly, crate::allowances::AllowanceScope::Project) => {
            let record = crate::allowances::ProjectRecord::new(allowances.store_handle(), project);
            match record.record(&destination, now_ms).await {
                Ok(record) => {
                    writeln!(
                        out,
                        "recorded project allowance {} ({}); the next launch of this project applies it",
                        escape(&record.destination().to_string()),
                        seen_at(record.recorded_ms())
                    )
                    .context("writing the recorded allowance")?;
                    0
                }
                Err(error) => {
                    writeln!(
                        err,
                        "could not record the project allowance: {}",
                        escape(&error.to_string())
                    )
                    .context("writing the store failure")?;
                    1
                }
            }
        }
        // The scopes no offer contains.
        (AllowOffer::ProjectOnly, crate::allowances::AllowanceScope::Session) => {
            writeln!(
                err,
                "{} has ended, so a session-only allowance cannot be recorded; \
                 relaunch it and allow the destination again",
                describe_session(&id, row.state)
            )
            .context("writing the ended-session refusal")?;
            1
        }
        (
            AllowOffer::None,
            crate::allowances::AllowanceScope::Session | crate::allowances::AllowanceScope::Project,
        ) => {
            // `not responding`, `running (no control socket)`: a live session
            // that cannot confirm must not be reported as if it had.
            writeln!(
                err,
                "{} cannot confirm a live change; nothing was recorded. Relaunch the session \
                 and allow the destination again",
                describe_session(&id, row.state)
            )
            .context("writing the unresponsive-session message")?;
            1
        }
        (_, crate::allowances::AllowanceScope::All) => {
            writeln!(err, "`all` is not a grant scope; use session or project")
                .context("writing the invalid-scope message")?;
            1
        }
    };
    print_siblings_after(
        out,
        sessions,
        Some(&id),
        if scope == crate::allowances::AllowanceScope::Session {
            "running siblings keep refusing until relaunched"
        } else {
            "running siblings keep refusing until relaunched; the record reaches them then"
        },
    )?;
    Ok(code)
}

/// One `GrantResult`, in the user's words, with its exit status.
///
/// The words and the stream are [`GrantResult::report`]'s: the in-terminal prompt
/// draws the same sentence, so neither surface can drift from the other (#501
/// slice 3 §7.4). This adapter only chooses the writer.
fn report_grant(
    out: &mut impl std::io::Write,
    err: &mut impl std::io::Write,
    id: &SessionId,
    scope: crate::allowances::AllowanceScope,
    result: crate::allowances::GrantResult,
) -> Result<i32> {
    let report = result.report(&describe_session(id, SessionState::Running), scope);
    match report.stream {
        crate::allowances::ReportStream::Out => {
            writeln!(out, "{}", report.text).context("writing the grant reply")?
        }
        crate::allowances::ReportStream::Err => {
            writeln!(err, "{}", report.text).context("writing the grant refusal")?
        }
    }
    Ok(report.code)
}

/// `agent-vm access allowances [--session <SID>]`: the store's records and every
/// live session's allowances, with each project record's per-session status.
fn run_allowances(
    allowances: &crate::allowances::ProjectView,
    discovery: &crate::session_control::Discovery,
    sessions: &[Row],
    args: &AllowancesArgs,
    out: &mut impl std::io::Write,
    err: &mut impl std::io::Write,
) -> Result<i32> {
    let live = &discovery.live_allowances;
    // A session with an ID this command cannot parse is a real error.
    let wanted = match parse_session_flag(args.session.as_deref(), err)? {
        Ok(wanted) => wanted,
        Err(code) => return Ok(code),
    };
    let wanted = wanted.as_ref().map(SessionId::as_str);
    // One stderr line per session that cannot answer, so a missing row is
    // explained rather than silently absent (AC9).
    for id in &discovery.unresponsive {
        writeln!(
            err,
            "warning: session {} is not responding; its live allowances are not shown",
            escape(id.as_str())
        )
        .context("writing the unresponsive warning")?;
    }
    for row in sessions {
        if row.state == SessionState::RunningNoSocket {
            writeln!(
                err,
                "warning: session {} has no control socket; its live allowances are not shown",
                escape(row.snapshot.info.id.as_str())
            )
            .context("writing the no-socket warning")?;
        }
    }

    let mut rows: Vec<[String; 5]> = Vec::new();
    let records: Vec<&crate::allowances::ProjectAllowance> =
        allowances.allowances().entries().iter().collect();
    let active: Vec<(String, &crate::allowances::SessionAllowancesSnapshot)> = live
        .iter()
        .filter(|(id, _)| wanted.is_none_or(|wanted| wanted == id.as_str()))
        .map(|(id, snapshot)| (id.as_str().to_owned(), snapshot))
        .collect();
    // AC9: a session that cannot answer is named in the STATUS cell too, so a row
    // that reads "not in force" says whether that is a session that has not
    // adopted it or one this command could not ask. The naming is **per session**
    // and obeys `--session`: a silence belongs to the session that could not
    // answer, and lending it to another session's row made that row claim a
    // session it never asked (D1).
    let mut silent: Vec<(String, &'static str)> = discovery
        .unresponsive
        .iter()
        .map(|id| (id.as_str().to_owned(), "not responding"))
        .collect();
    for row in sessions {
        if row.state == SessionState::RunningNoSocket {
            silent.push((
                row.snapshot.info.id.as_str().to_owned(),
                "has no control socket",
            ));
        }
    }
    silent.retain(|(id, _)| wanted.is_none_or(|wanted| wanted == id));
    for record in &records {
        let destination = record.destination().to_string();
        // "Not in force" is a fact about a session that answered. With no session
        // to ask, the row for each of them says so instead of guessing.
        if active.is_empty() && silent.is_empty() {
            rows.push([
                "project".to_owned(),
                escape(&destination),
                seen_at(record.recorded_ms()),
                "-".to_owned(),
                "not in force until relaunch".to_owned(),
            ]);
            continue;
        }
        for (id, snapshot) in &active {
            let applied = snapshot
                .project
                .iter()
                .find(|item| &item.destination == record.destination());
            let status = match applied {
                Some(item) => live_status(item),
                None => "not in force until relaunch".to_owned(),
            };
            rows.push([
                "project".to_owned(),
                escape(&destination),
                seen_at(record.recorded_ms()),
                escape(id),
                status,
            ]);
        }
    }
    // A live project entry the store read did not list (a record written by a
    // launcher after this command read the file) is still a live allowance, so
    // it is one row rather than a silently missing one.
    for (id, snapshot) in &active {
        for item in &snapshot.project {
            if records
                .iter()
                .any(|record| record.destination() == &item.destination)
            {
                continue;
            }
            let status = live_status(item);
            rows.push([
                "project".to_owned(),
                escape(&item.destination.to_string()),
                seen_at(item.granted_ms),
                escape(id),
                status,
            ]);
        }
    }

    // Session-only rows (including a demoted `--project` grant, which lives in
    // the session table and says why it is not recorded).
    for (id, snapshot) in &active {
        for item in &snapshot.session {
            let status = live_status(item);
            rows.push([
                "session".to_owned(),
                escape(&item.destination.to_string()),
                seen_at(item.granted_ms),
                escape(id),
                status,
            ]);
        }
    }

    // One row per (record, session that could not be asked): AC9 asks for the
    // session to be named *in STATUS*, and this is the only attribution that is
    // both true and per session — the row's own cell names the row's own session.
    for (id, state) in &silent {
        for record in &records {
            rows.push([
                "project".to_owned(),
                escape(&record.destination().to_string()),
                seen_at(record.recorded_ms()),
                escape(id),
                format!("not shown: session {id} {state}"),
            ]);
        }
    }

    if rows.is_empty() {
        writeln!(out, "No allowances.").context("writing the empty listing")?;
        return Ok(0);
    }
    let headers = ["SCOPE", "DESTINATION", "RECORDED", "SESSION", "STATUS"];
    let rows: Vec<Vec<String>> = rows.into_iter().map(|row| row.to_vec()).collect();
    write_columns(out, &headers, &rows)?;
    Ok(0)
}

/// `agent-vm access revoke <DEST> [--project | --session-only] [--session <SID>]`.
async fn run_revoke(
    dir: Option<&SessionsDir>,
    project: &crate::project::ProjectDir,
    allowances: &crate::allowances::ProjectView,
    sessions: &[Row],
    args: &RevokeArgs,
    out: &mut impl std::io::Write,
    err: &mut impl std::io::Write,
) -> Result<i32> {
    use crate::allowances::AllowanceScope;
    // `--session` is parsed here, before anything reads or writes the store. A
    // value that is not an ID is an argument error, so it must cost nothing; a
    // well-formed ID that names no session still costs the project record (R10,
    // V7, below), which is a lookup miss and not this.
    let Ok(wanted) = parse_session_flag(args.session.as_deref(), err)? else {
        return Ok(1);
    };
    let Ok(destination) = crate::egress_policy::Allowance::parse(&args.destination) else {
        writeln!(
            err,
            "`{}` is not an allowance spelling",
            escape(&args.destination)
        )
        .context("writing the destination error")?;
        return Ok(1);
    };
    let scope = if args.project {
        AllowanceScope::Project
    } else if args.session_only {
        AllowanceScope::Session
    } else {
        AllowanceScope::All
    };

    // The record is deleted **before** a target can be chosen, so an ambiguous
    // target or a session that cannot confirm cannot keep a durable grant the
    // user asked to remove (R10, V7). This is about a grant already recorded: a
    // concurrent grant can still write the record after this delete, because
    // `LiveAllowances::op_lock` does not cover this store write.
    let mut removed = false;
    if matches!(scope, AllowanceScope::Project | AllowanceScope::All) {
        let record = crate::allowances::ProjectRecord::new(allowances.store_handle(), project);
        match record.forget(&destination).await {
            Ok(was_removed) => removed = was_removed,
            Err(error) => {
                writeln!(
                    err,
                    "could not delete the project record: {}",
                    escape(&error.to_string())
                )
                .context("writing the store failure")?;
                return Ok(1);
            }
        }
    }

    // The target: the named session, or the one active session, or none.
    let active: Vec<&Row> = sessions
        .iter()
        .filter(|row| row.state.is_active())
        .collect();
    // R11: the sibling line names every other session *before* the change, and it
    // does not depend on which session is the target — so it is printed before
    // target selection, which is what the offline path (no active session, only
    // ended siblings) was missing.
    let select_record_note = |removed: bool| -> &'static str {
        match scope {
            AllowanceScope::Session => "",
            _ if removed => " (the project record was deleted)",
            _ => " (no project record named it)",
        }
    };
    let target: Option<Row> = match &wanted {
        Some(text) => match sessions.iter().find(|row| row.snapshot.info.id == *text) {
            Some(row) => Some(row.clone()),
            None => {
                print_siblings_before(out, sessions, None)?;
                writeln!(
                    err,
                    "no session {} in this project's running sessions or refusal log{}",
                    escape(text.as_str()),
                    select_record_note(removed)
                )
                .context("writing the unknown-session message")?;
                return Ok(1);
            }
        },
        None if active.len() > 1 => {
            let named: Vec<String> = active.iter().map(|row| named_session(row)).collect();
            print_siblings_before(out, sessions, None)?;
            writeln!(
                err,
                "more than one session is active: {}; name one with --session <ID> or stop the others{}",
                named.join(", "),
                select_record_note(removed)
            )
            .context("writing the ambiguous-target message")?;
            return Ok(1);
        }
        None => active.first().map(|row| (*row).clone()),
    };

    let target_id = target.as_ref().map(|row| row.snapshot.info.id.clone());
    print_siblings_before(out, sessions, target_id.as_ref())?;

    let Some(target) = target else {
        let spelled = escape(&destination.to_string());
        // The offline answer depends on the scope, because the scopes touch
        // different things: `--project`/default delete the record, and
        // `--session-only` never does. Reporting "no record for … the next launch
        // starts without it" for a `--session-only` revoke claimed a deletion that
        // did not happen while the record was still on disk and `access` still
        // rendered it (D2).
        //
        // Exit `0` in both cases: for `--project`/default the record is gone, and
        // for `--session-only` the postcondition the user asked for (no session
        // holds the allowance) holds trivially with no session running — the same
        // answer a live session gets for a destination it does not hold. A
        // non-zero status would tell a script the revoke failed when nothing
        // failed, and the sentence below says exactly what did and did not change.
        match scope {
            AllowanceScope::Session => writeln!(
                out,
                "no session is active, so {spelled} was not revoked from any session; \
                 the project record for this project is unchanged"
            )
            .context("writing the offline session-only revoke")?,
            AllowanceScope::Project | AllowanceScope::All => writeln!(
                out,
                "{} {} for this project; no session is active, so the next launch starts without it",
                if removed { "deleted" } else { "no record for" },
                spelled
            )
            .context("writing the offline revoke")?,
        }
        print_siblings_after(out, sessions, None, "no running session was changed")?;
        return Ok(0);
    };
    let id = target.snapshot.info.id.clone();
    let code;
    match target.state {
        SessionState::Running => match socket_of(dir, &id) {
            Some(path) => {
                match crate::session_control::revoke(&path, &destination.to_string(), scope).await {
                    Ok(result) => code = report_revoke(out, err, &id, removed, result)?,
                    Err(error) => {
                        let record = if removed {
                            "the project record was deleted, "
                        } else {
                            ""
                        };
                        writeln!(
                        err,
                        "could not reach {}: {}; {record}the session's in-memory allowances are unchanged. Stopping the session is the guaranteed hard cut",
                        describe_session(&id, target.state),
                        escape(&format!("{error:#}")),
                    )
                    .context("writing the socket failure")?;
                        code = 1;
                    }
                }
            }
            None => {
                let record = if removed {
                    "the project record was deleted, "
                } else {
                    ""
                };
                writeln!(
                    err,
                    "{} has no control socket; {record}the session's in-memory allowances are unchanged. Stopping the session is the guaranteed hard cut",
                    describe_session(&id, target.state)
                )
                .context("writing the no-socket message")?;
                code = 1;
            }
        },
        SessionState::NotResponding
        | SessionState::RunningNoSocket
        | SessionState::Ended
        | SessionState::EndedUnclean => {
            let record = if removed {
                "the project record was deleted, "
            } else {
                ""
            };
            writeln!(
                err,
                "{} cannot confirm a live revoke; {record}the session's in-memory allowances are unchanged. Stopping the session is the guaranteed hard cut",
                describe_session(&id, target.state)
            )
            .context("writing the unconfirmed message")?;
            code = 1;
        }
    }
    print_siblings_after(
        out,
        sessions,
        Some(&id),
        "running siblings keep allowing it until relaunched",
    )?;
    Ok(code)
}

/// One `RevokeResult`, in the user's words, with its exit status.
fn report_revoke(
    out: &mut impl std::io::Write,
    err: &mut impl std::io::Write,
    id: &SessionId,
    removed: bool,
    result: crate::allowances::RevokeResult,
) -> Result<i32> {
    use crate::allowances::RevokeResult;
    match result {
        RevokeResult::Revoked {
            destination,
            revision,
            still_effective,
            ..
        } => {
            let destination = escape(&destination);
            writeln!(
                out,
                "revoked {destination} for {}{}{}",
                describe_session(id, SessionState::Running),
                revision_clause(revision),
                if removed {
                    "; the project record was deleted"
                } else {
                    ""
                }
            )
            .context("writing the revoke reply")?;
            if still_effective {
                writeln!(
                    out,
                    "{destination} is still in force from this launch's own --allow-egress or the other scope"
                )
                .context("writing the still-effective note")?;
            }
            Ok(0)
        }
        RevokeResult::NotInSession {
            destination,
            scope,
            revision,
            still_effective,
        } => {
            let destination = escape(&destination);
            // Not "not in force": the tables hold no allowance for it, but this
            // launch's own authority may well still allow it, and no runtime call
            // happened, so nothing is "confirmed" (B01).
            writeln!(
                out,
                "{destination} is not a{} allowance of {}{}{}",
                match scope {
                    crate::allowances::AllowanceScope::Session => " session",
                    crate::allowances::AllowanceScope::Project => " project",
                    crate::allowances::AllowanceScope::All => " session or project",
                },
                describe_session(id, SessionState::Running),
                revision_clause(revision),
                if removed {
                    "; the project record was deleted"
                } else {
                    ""
                }
            )
            .context("writing the not-in-session reply")?;
            if still_effective {
                writeln!(
                    out,
                    "{destination} is still allowed by this launch's own --allow-egress or [network] authority, or by the other scope"
                )
                .context("writing the still-effective note")?;
            }
            Ok(0)
        }
        RevokeResult::Unconfirmed {
            destination,
            reason,
            ..
        } => {
            let destination = escape(&destination);
            writeln!(
                err,
                "{} could not confirm revoking {destination}: {}{}. Stopping the session is the guaranteed hard cut",
                describe_session(id, SessionState::Running),
                escape(&reason.line()),
                if removed {
                    " (the project record was deleted)"
                } else {
                    ""
                }
            )
            .context("writing the unconfirmed revoke")?;
            Ok(1)
        }
    }
}

mod egress;
mod ignores;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod verifier_probes;
