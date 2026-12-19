//! `agent-vm access` — what the sandbox refused, live and after the session.
//!
//! A thin synchronous client of the launcher's control socket plus a reader of
//! the project's refusal log: the launcher owns the feed (agent-vm#301), and this
//! command asks it. The command is deliberately offline — no msb, no image, no
//! user config, and no Tokio runtime (#879) — because the moment a user needs it
//! is the moment something else is broken (AC13).
//!
//! A row's ACTION is the command that would change that row's own session's
//! decision, or the allowance that already names its destination, or why no
//! command can. It never names a different session: a refusal ID is unique only
//! within its session (ADR-0064), so every command carries `--session` and an ID
//! that is ambiguous across sessions is refused rather than guessed.

use anyhow::{Context as _, Result};
use clap::Args as ClapArgs;
use std::path::Path;

use crate::allowances::RevokeRecordScope;
use crate::refusal::log::SessionsDir;
use crate::refusal::{RefusalEntry, RefusalId, SessionId};
use crate::session::ProjectSession;
use crate::session_control::access::{
    AllowOffer, AllowOutcome, AllowReport, AllowRequest, CannotConfirmKind, DurableDelete,
    DurableRevokeRequest, GrantLiveOutcome, OfferRefusal, RecordedNote, RefusalAction,
    RevokeOutcome, RevokeProtocol, RevokeRefusal, RevokeRequest, RevokeRoute,
    SessionOnlyRevokeRequest, SessionRef, SessionRoster, SessionRow as Row, SessionState,
    SiblingAction, SiblingContext,
};
use crate::session_control::{DirectoryObservation, LogObservation};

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
    /// Ignore one refused destination for this session and optionally this project
    Ignore(IgnoreArgs),
    /// Remove one session or project ignore (declared ignores are config-owned)
    Unignore(UnignoreArgs),
    /// Revoke an allowance from this session and/or this project (default: both)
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
    /// Also record the ignore for this project, so every next launch ignores it
    #[arg(long)]
    pub(crate) project: bool,
    /// Which session: the only way to choose when the ID alone is ambiguous
    #[arg(long, value_name = "ID")]
    pub(crate) session: Option<String>,
}

#[derive(ClapArgs)]
pub(crate) struct UnignoreArgs {
    /// The destination hostname to unignore
    pub(crate) destination: String,
    /// Remove the project record (and the session mark unless --session-only)
    #[arg(long, conflicts_with = "session_only")]
    pub(crate) project: bool,
    /// Remove only this session's in-memory mark; leave the project store alone
    #[arg(long, conflicts_with = "project")]
    pub(crate) session_only: bool,
    /// Which session, when more than one is active
    #[arg(long, value_name = "ID")]
    pub(crate) session: Option<String>,
}

#[derive(ClapArgs)]
pub(crate) struct RevokeArgs {
    /// The allowance to revoke, spelled as agent-vm records it
    pub(crate) destination: String,
    /// Remove the project record and project-scope live allowance; session-scope stays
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
/// `run_in` is synchronous, so this config-free route constructs no Tokio
/// runtime (#879); tests drive the same function in-process, against a real
/// server and a real log, without a second copy (#514).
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
    let project = project?;
    let route = command_route(&args);
    let dir = open_sessions_for_route(&project, &route)?;
    let allowances = match args.command {
        Some(
            AccessSubcommand::Ignores(_)
            | AccessSubcommand::Ignore(_)
            | AccessSubcommand::Unignore(_),
        ) => crate::allowances::ProjectView::empty(),
        _ => crate::allowances::host_view(&crate::image_pin::ProjectId::of(&project)),
    };
    let needs_project_ignores = match &args.command {
        Some(AccessSubcommand::Ignores(_)) => true,
        Some(AccessSubcommand::Ignore(ignore)) => ignore.project,
        Some(AccessSubcommand::Unignore(unignore)) => !unignore.session_only,
        _ => false,
    };
    let project_ignores = if needs_project_ignores {
        crate::ignores::project_ignores_for_launch(&project)
    } else {
        crate::ignores::ProjectIgnoreView::empty()
    };
    let now_ms = crate::refusal::feed::now_ms();
    let ctx = CommandContext::with_directory(&project, dir.as_ref(), &allowances, now_ms, route)?
        .with_project_ignores(project_ignores);
    let mut out = std::io::stdout();
    let mut err = std::io::stderr();
    run_in(ctx, &args, &mut out, &mut err)
}

fn opens_eagerly(route: &CommandRoute) -> bool {
    !matches!(route, CommandRoute::Revoke(RevokeRoute::Durable(_)))
}

/// The one production eager-open decision: every route opens the legacy
/// sessions directory once except durable revoke, which prepares its own
/// project-bound observation.
fn open_sessions_for_route(
    project: &crate::project::ProjectDir,
    route: &CommandRoute,
) -> Result<Option<SessionsDir>> {
    if !opens_eagerly(route) {
        return Ok(None);
    }
    let session = ProjectSession::for_project(project)?;
    SessionsDir::open(&session.sessions_dir())
        .with_context(|| format!("reading {}", crate::one_line::path(&session.sessions_dir())))
}

#[cfg(test)]
fn open_sessions_for_route_at_state_root(
    project: &crate::project::ProjectDir,
    route: &CommandRoute,
    state_root: &std::path::Path,
) -> Result<Option<SessionsDir>> {
    if !opens_eagerly(route) {
        return Ok(None);
    }
    let session = ProjectSession::at_state_root(project, state_root);
    SessionsDir::open(&session.sessions_dir())
        .with_context(|| format!("reading {}", crate::one_line::path(&session.sessions_dir())))
}

pub(crate) enum CommandRoute {
    Revoke(RevokeRoute),
    Ignores,
    Egress,
    Other,
}

pub(crate) fn command_route(args: &Args) -> CommandRoute {
    match &args.command {
        Some(AccessSubcommand::Revoke(revoke)) => {
            let scope = if revoke.project {
                crate::allowances::AllowanceScope::Project
            } else if revoke.session_only {
                crate::allowances::AllowanceScope::Session
            } else {
                crate::allowances::AllowanceScope::All
            };
            CommandRoute::Revoke(crate::session_control::access::route_revoke_scope(scope))
        }
        Some(AccessSubcommand::Ignores(_)) => CommandRoute::Ignores,
        Some(AccessSubcommand::Egress(_)) => CommandRoute::Egress,
        Some(
            AccessSubcommand::Allow(_)
            | AccessSubcommand::Allowances(_)
            | AccessSubcommand::Ignore(_)
            | AccessSubcommand::Unignore(_),
        )
        | None => CommandRoute::Other,
    }
}

pub(crate) struct CommandContext<'a> {
    pub(crate) project: &'a crate::project::ProjectDir,
    pub(crate) dir: Option<&'a SessionsDir>,
    pub(crate) allowances: &'a crate::allowances::ProjectView,
    pub(crate) now_ms: i64,
    pub(crate) route: CommandRoute,
    pub(crate) project_ignores: crate::ignores::ProjectIgnoreView,
    #[cfg(test)]
    pub(crate) state_root: Option<&'a std::path::Path>,
}

impl<'a> CommandContext<'a> {
    pub(crate) fn with_directory(
        project: &'a crate::project::ProjectDir,
        dir: Option<&'a SessionsDir>,
        allowances: &'a crate::allowances::ProjectView,
        now_ms: i64,
        route: CommandRoute,
    ) -> Result<Self> {
        if matches!(route, CommandRoute::Revoke(RevokeRoute::Durable(_))) && dir.is_some() {
            anyhow::bail!("durable revoke prepares its own sessions directory");
        }
        Ok(Self {
            project,
            dir,
            allowances,
            now_ms,
            route,
            project_ignores: crate::ignores::ProjectIgnoreView::empty(),
            #[cfg(test)]
            state_root: None,
        })
    }

    pub(crate) fn with_project_ignores(
        mut self,
        project_ignores: crate::ignores::ProjectIgnoreView,
    ) -> Self {
        self.project_ignores = project_ignores;
        self
    }

    #[cfg(test)]
    pub(crate) fn with_state_root(mut self, state_root: &'a std::path::Path) -> Self {
        self.state_root = Some(state_root);
        self
    }
}

fn prepare_durable_for_context<'a>(
    ctx: &CommandContext<'a>,
) -> Result<crate::session_control::access::PreparedDurable<'a>> {
    #[cfg(test)]
    if let Some(state_root) = ctx.state_root {
        return crate::session_control::prepare_durable_revoke_at_state_root(
            ctx.project,
            state_root,
            ctx.now_ms,
        );
    }
    crate::session_control::prepare_durable_revoke(ctx.project, ctx.now_ms)
}

/// A subcommand's `--session`, parsed.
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

fn emit_warnings(warnings: &[String], err: &mut impl std::io::Write) -> Result<()> {
    for warning in warnings {
        writeln!(err, "warning: {warning}").context("writing a warning")?;
    }
    Ok(())
}

fn emit_store_notice(
    allowances: &crate::allowances::ProjectView,
    err: &mut impl std::io::Write,
) -> Result<()> {
    if let Some(notice) = allowances.notice() {
        writeln!(err, "warning: {notice}").context("writing the store warning")?;
    }
    Ok(())
}

fn emit_project_ignores_notice(
    project_ignores: &crate::ignores::ProjectIgnoreView,
    err: &mut impl std::io::Write,
) -> Result<()> {
    if let Some(notice) = project_ignores.notice() {
        writeln!(err, "warning: {notice}").context("writing the project ignore store warning")?;
    }
    Ok(())
}

fn project_ignore_store_failure(
    project_ignores: &crate::ignores::ProjectIgnoreView,
    error: &impl std::fmt::Display,
) -> String {
    let detail = crate::config::escape_str(&error.to_string());
    match project_ignores.handle().file_path() {
        Some(path) => {
            let path = crate::one_line::path(&path).to_string();
            // A read warning that already named this store must not be repeated
            // by the write failure: a damaged store is named once.
            let named = detail.contains(&path)
                || project_ignores
                    .notice()
                    .is_some_and(|notice| notice.contains(&path));
            if named {
                format!("project ignore store {detail}")
            } else {
                format!("project ignore store {path}: {detail}")
            }
        }
        None => format!("project ignore store: {detail}"),
    }
}

/// The command's whole decision, with its clock and its sinks injected.
pub(crate) fn run_in(
    ctx: CommandContext<'_>,
    args: &Args,
    out: &mut impl std::io::Write,
    err: &mut impl std::io::Write,
) -> Result<i32> {
    let now_ms = ctx.now_ms;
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
    match ctx.route {
        CommandRoute::Revoke(RevokeRoute::Durable(scope)) => {
            let prepared = prepare_durable_for_context(&ctx)?;
            emit_warnings(prepared.warnings(), err)?;
            emit_store_notice(ctx.allowances, err)?;
            return run_revoke_durable(&ctx, args_revoke(args), scope, prepared, out, err);
        }
        CommandRoute::Revoke(RevokeRoute::SessionOnly) => {
            let discovery = match ctx.dir {
                Some(dir) => crate::session_control::discover(dir, now_ms),
                None => crate::session_control::Discovery::absent(),
            };
            emit_warnings(&discovery.warnings, err)?;
            emit_store_notice(ctx.allowances, err)?;
            let roster = SessionRoster::of(&discovery, now_ms);
            return run_revoke_session_only_entry(&ctx, args, &roster, out, err);
        }
        CommandRoute::Ignores => {
            let discovery = match ctx.dir {
                Some(dir) => crate::session_control::discover_ignores(dir, now_ms),
                None => crate::session_control::Discovery::absent(),
            };
            emit_warnings(&discovery.warnings, err)?;
            let roster = SessionRoster::of(&discovery, now_ms);
            let Some(AccessSubcommand::Ignores(ignores)) = &args.command else {
                anyhow::bail!("ignores route without an ignores command");
            };
            emit_project_ignores_notice(&ctx.project_ignores, err)?;
            return ignores::run_ignores(
                ctx.dir,
                &roster,
                &discovery,
                ignores,
                &ctx.project_ignores,
                out,
                err,
            );
        }
        CommandRoute::Egress => {
            let discovery = match ctx.dir {
                Some(dir) => crate::session_control::discover(dir, now_ms),
                None => crate::session_control::Discovery::absent(),
            };
            emit_warnings(&discovery.warnings, err)?;
            let roster = SessionRoster::of(&discovery, now_ms);
            let Some(AccessSubcommand::Egress(egress)) = &args.command else {
                anyhow::bail!("egress route without an egress command");
            };
            return egress::run_egress(ctx.dir, &roster, &discovery, egress, out, err);
        }
        CommandRoute::Other => {}
    }
    let discovery = match ctx.dir {
        Some(dir) => crate::session_control::discover(dir, now_ms),
        None => crate::session_control::Discovery::absent(),
    };
    emit_warnings(&discovery.warnings, err)?;
    // Not for session-only ignores: a store that is not in force cannot affect
    // their answer, and the warning's subject is outside that command.
    if !matches!(
        args.command,
        Some(AccessSubcommand::Ignore(_) | AccessSubcommand::Unignore(_))
    ) {
        emit_store_notice(ctx.allowances, err)?;
    }
    let roster = SessionRoster::of(&discovery, now_ms);
    let mut sessions: Vec<Row> = roster.rows().to_vec();
    match &args.command {
        Some(AccessSubcommand::Allow(allow)) => {
            return run_allow(&ctx, &roster, allow, out, err);
        }
        Some(AccessSubcommand::Allowances(list)) => {
            return run_allowances(ctx.allowances, &discovery, &roster, list, out, err);
        }
        Some(AccessSubcommand::Ignore(ignore)) => {
            return run_ignore(&ctx, &sessions, ignore, out, err);
        }
        Some(AccessSubcommand::Unignore(unignore)) => {
            return run_unignore(&ctx, &sessions, unignore, out, err);
        }
        Some(AccessSubcommand::Egress(_))
        | Some(AccessSubcommand::Ignores(_))
        | Some(AccessSubcommand::Revoke(_)) => unreachable!("routed elsewhere"),
        None => {}
    }
    if let Some(wanted) = &wanted {
        if !sessions.iter().any(|row| row.snapshot.info.id == *wanted) {
            return unknown_session(err, wanted);
        }
        sessions.retain(|row| row.snapshot.info.id == *wanted);
    }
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
        print_footers(out, &sessions, &discovery, args, older)?;
        return Ok(0);
    }
    let live: std::collections::BTreeMap<String, crate::allowances::SessionAllowancesSnapshot> =
        discovery
            .live_allowances
            .iter()
            .map(|(id, snapshot)| (id.as_str().to_owned(), snapshot.clone()))
            .collect();
    print_table(out, &entries, ctx.allowances, &live, &roster)?;
    print_footers(out, &sessions, &discovery, args, older)?;
    Ok(0)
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
    roster: &SessionRoster,
) -> Result<()> {
    let rows: Vec<[String; 8]> = entries
        .iter()
        .map(|(row, entry)| {
            let doubled = roster.doubled(&row.snapshot.info.id, &entry.id);
            [
                escape(&entry.id),
                entry.key.kind.label().to_owned(),
                entry.destination_cell(),
                entry.count.to_string(),
                seen_at(entry.first_ms),
                seen_at(entry.last_ms),
                row.state.label().to_owned(),
                format!(
                    "{}{}",
                    crate::ignores::action_prefix(entry),
                    action(
                        entry,
                        &row.snapshot.info.id,
                        row.state,
                        allowances,
                        live.get(row.snapshot.info.id.as_str()),
                        doubled,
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
    use crate::allowances::CannotAllow;
    match crate::session_control::access::refusal_action(
        allowances,
        entry,
        session,
        state.allow_offer(),
        doubled,
        live,
    ) {
        RefusalAction::Applied {
            scope,
            destination,
            recorded_ms,
            revision,
            not_recorded_error: None,
        } => format!(
            "applied {scope} allowance {} ({}); allowed in this session (rev {revision})",
            escape(&destination.to_string()),
            seen_at(recorded_ms),
        ),
        RefusalAction::Applied {
            destination,
            recorded_ms,
            revision,
            not_recorded_error: Some(error),
            ..
        } => crate::allowances::demoted_sentence(
            &destination.to_string(),
            recorded_ms,
            revision,
            &error,
        ),
        RefusalAction::Recorded {
            destination,
            recorded_ms,
            note,
        } => {
            let sentence = format!(
                "recorded project allowance {} ({}); not confirmed for this session",
                escape(&destination.to_string()),
                seen_at(recorded_ms)
            );
            match note {
                RecordedNote::Doubled => format!("{sentence}; {DOUBLED_NO_COMMAND}"),
                RecordedNote::Allow(id) => format!(
                    "{sentence}; run `agent-vm access allow {id} --session {}`",
                    session.as_str()
                ),
                RecordedNote::None => sentence,
            }
        }
        RefusalAction::NotAllowable(CannotAllow::NotNetworkDenial(reason)) => reason,
        RefusalAction::NotAllowable(reason) => reason.line(),
        RefusalAction::Doubled => DOUBLED_NO_COMMAND.to_owned(),
        RefusalAction::MalformedId => "cannot build allow command: malformed refusal ID".to_owned(),
        RefusalAction::Offer { refusal_id, offer } => {
            let sid = session.as_str();
            match offer {
                AllowOffer::SessionOrProject => format!(
                    "run `agent-vm access allow {refusal_id} --session {sid}` (session) or `agent-vm access \
                     allow {refusal_id} --session {sid} --project`"
                ),
                AllowOffer::ProjectOnly => {
                    format!(
                        "session ended; run `agent-vm access allow {refusal_id} --session {sid} --project`"
                    )
                }
                AllowOffer::None => {
                    "session cannot confirm live change; relaunch with --allow-egress".to_owned()
                }
            }
        }
    }
}

/// Why a row whose ID a single session records twice names no command.
const DOUBLED_NO_COMMAND: &str = "the ID is recorded twice in this session, so no command can name it; the refusal log is \
     damaged";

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
    let shared = crate::session_control::access::shared_refusal_ids(sessions);
    if !shared.is_empty() {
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
fn named_session(session: &SessionRef) -> String {
    format!(
        "{} ({})",
        escape(session.id.as_str()),
        session.state.label()
    )
}

fn sessions_carrying(sessions: &[Row], id: &str) -> Vec<String> {
    sessions
        .iter()
        .filter(|row| row.carries_refusal(id))
        .map(|row| named_session(&row.as_ref()))
        .collect()
}

fn sibling_line(
    before: bool,
    sessions: &[Row],
    target: Option<&SessionId>,
    action: &str,
) -> Option<String> {
    let siblings: Vec<String> = sessions
        .iter()
        .filter(|row| target.is_none_or(|target| row.snapshot.info.id != *target))
        .map(|row| named_session(&row.as_ref()))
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

fn siblings_before_line(siblings: &SiblingContext) -> Option<String> {
    if siblings.others.is_empty() {
        return None;
    }
    let listed = siblings
        .others
        .iter()
        .map(named_session)
        .collect::<Vec<_>>()
        .join(", ");
    if siblings.after == Some(SiblingAction::RevokeNotTargeted) {
        Some(format!("sibling sessions (not targeted): {listed}"))
    } else {
        Some(format!(
            "sibling sessions (not targeted; unchanged until relaunch): {listed}"
        ))
    }
}

fn siblings_after_line(siblings: &SiblingContext) -> Option<String> {
    let action = siblings.after?;
    if siblings.others.is_empty() {
        return None;
    }
    let listed = siblings
        .others
        .iter()
        .map(named_session)
        .collect::<Vec<_>>()
        .join(", ");
    let line = match action {
        SiblingAction::AllowSession => format!(
            "sibling sessions still unchanged until relaunch (running siblings keep refusing until relaunched): {listed}"
        ),
        SiblingAction::AllowProject => format!(
            "sibling sessions still unchanged until relaunch (running siblings keep refusing until relaunched; the record reaches them then): {listed}"
        ),
        SiblingAction::RevokeLive => format!(
            "sibling sessions still unchanged until relaunch (running siblings keep allowing it until relaunched): {listed}"
        ),
        SiblingAction::RevokeOffline => format!(
            "sibling sessions still unchanged until relaunch (no running session was changed): {listed}"
        ),
        SiblingAction::RevokeNotTargeted => {
            format!("sibling sessions (not targeted): {listed}")
        }
    };
    Some(line)
}

fn write_siblings_before(out: &mut impl std::io::Write, siblings: &SiblingContext) -> Result<()> {
    if let Some(line) = siblings_before_line(siblings) {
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
        Answer::Reached(SessionIgnoreResult::Project { record_id, .. }) => {
            writeln!(
                out,
                "{name_text} is already ignored for session {sid} by the project store (record {}); nothing changed",
                escape(&record_id)
            )
            .context("writing the project ignore reply")?;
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
            let named: Vec<String> = owners
                .iter()
                .map(|row| named_session(&row.as_ref()))
                .collect();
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

fn run_ignore(
    ctx: &CommandContext<'_>,
    sessions: &[Row],
    args: &IgnoreArgs,
    out: &mut impl std::io::Write,
    err: &mut impl std::io::Write,
) -> Result<i32> {
    let dir = ctx.dir;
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
    // The row's historical mark also carries the synthesized labels `session`
    // and `project`; only a real declaring tool can explain a declared ignore
    // when the launcher cannot answer.
    let raw_declared_tool = entry.ignored.as_ref().and_then(|mark| {
        (!matches!(mark.tool.as_str(), "session" | "project")).then(|| mark.tool.clone())
    });
    let id = row.snapshot.info.id.clone();
    print_siblings_before(out, sessions, Some(&id))?;
    if args.project {
        return run_ignore_project(
            ctx,
            sessions,
            row,
            entry,
            &name,
            &raw_declared_tool,
            &id,
            out,
            err,
        );
    }
    let record_id = crate::ignores::RecordId::generate();
    let record_text = record_id.as_str().to_owned();
    let live = apply_live_ignore(
        dir,
        row,
        &id,
        &refusal_id,
        &name,
        &record_id,
        &record_text,
        raw_declared_tool.as_deref(),
        IgnoreScope::SessionOnly,
        out,
        err,
    )?;
    print_siblings_after(out, sessions, Some(&id), "session ignore is target-only")?;
    Ok(live.code())
}

fn project_id_text(context: &CommandContext<'_>) -> String {
    crate::image_pin::ProjectId::of(context.project)
        .as_str()
        .to_owned()
}

fn report_project_ignore_recorded(
    out: &mut impl std::io::Write,
    name: &str,
    path: &Path,
    outcome: crate::ignores::ProjectIgnoreRecordOutcome,
) -> Result<()> {
    let record = outcome.record();
    let verb = if outcome.was_recorded() {
        "recorded"
    } else {
        "already recorded"
    };
    writeln!(
        out,
        "project ignore {name} {verb} for {} (record {}); the next launch in this project ignores it; egress is unchanged",
        escape(path.to_string_lossy().as_ref()),
        escape(record.record_id().as_str())
    )
    .context("writing the recorded project ignore")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IgnoreScope {
    SessionOnly,
    Project,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LiveIgnore {
    /// The session accepted (or already owned) the ignore, so `--project` may write.
    Accepted,
    /// The live mutation did not accept; `code` is the rendered refusal code.
    NotAccepted { code: i32 },
}

impl LiveIgnore {
    fn accepted(self) -> bool {
        matches!(self, Self::Accepted)
    }

    fn code(self) -> i32 {
        match self {
            Self::Accepted => 0,
            Self::NotAccepted { code } => code,
        }
    }
}

/// The one live session-ignore mutation: targeting, socket dispatch, answer
/// classification and rendering. `--project` adds its store write only after
/// `accepted` is true.
#[allow(clippy::too_many_arguments)]
fn apply_live_ignore(
    dir: Option<&SessionsDir>,
    row: &Row,
    id: &SessionId,
    refusal_id: &RefusalId,
    name: &crate::ignores::IgnoredName,
    record_id: &crate::ignores::RecordId,
    record_text: &str,
    raw_declared_tool: Option<&str>,
    scope: IgnoreScope,
    out: &mut impl std::io::Write,
    err: &mut impl std::io::Write,
) -> Result<LiveIgnore> {
    use crate::ignores::SessionIgnoreResult;
    use crate::session_control::SessionIgnoreAnswer as Answer;
    let project = scope == IgnoreScope::Project;
    let live;
    match row.state {
        SessionState::Running => match socket_of(dir, id) {
            Some(path) => {
                match crate::session_control::ignore_destination(&path, refusal_id, name, record_id)
                {
                    Ok(answer) => {
                        if project {
                            match answer {
                                Answer::Reached(
                                    SessionIgnoreResult::Applied { record_id, .. }
                                    | SessionIgnoreResult::AlreadyApplied { record_id, .. }
                                    | SessionIgnoreResult::AlreadyPresent { record_id, .. },
                                ) => {
                                    writeln!(
                                        out,
                                        "ignored {} for session {} (record {}); announcements stop now",
                                        escape(name.as_str()),
                                        escape(id.as_str()),
                                        escape(&record_id)
                                    )
                                    .context("writing the project ignore session reply")?;
                                    live = LiveIgnore::Accepted;
                                }
                                Answer::Reached(SessionIgnoreResult::Project {
                                    record_id, ..
                                }) => {
                                    writeln!(
                                        out,
                                        "{} is already ignored for session {} by the project store (record {})",
                                        escape(name.as_str()),
                                        escape(id.as_str()),
                                        escape(&record_id)
                                    )
                                    .context("writing the project-owned session reply")?;
                                    live = LiveIgnore::Accepted;
                                }
                                other => {
                                    live = LiveIgnore::NotAccepted {
                                        code: report_ignore_answer(
                                            out,
                                            err,
                                            id,
                                            row.state,
                                            name.as_str(),
                                            refusal_id,
                                            record_text,
                                            raw_declared_tool,
                                            other,
                                        )?,
                                    };
                                }
                            }
                        } else {
                            live = LiveIgnore::NotAccepted {
                                code: report_ignore_answer(
                                    out,
                                    err,
                                    id,
                                    row.state,
                                    name.as_str(),
                                    refusal_id,
                                    record_text,
                                    raw_declared_tool,
                                    answer,
                                )?,
                            };
                        }
                    }
                    Err(error) => {
                        if project {
                            writeln!(
                                err,
                                "could not confirm session {}'s ignores: {}; the change may have been applied; re-run the command (a fresh record is safe) (record {}); the project ignore was not recorded",
                                escape(id.as_str()),
                                escape(&format!("{error:#}")),
                                escape(record_text)
                            )
                            .context("writing the unknown project reply")?;
                        } else {
                            writeln!(
                                err,
                                "could not confirm session {}'s ignores: {}; the change may have been applied; re-run the command (a fresh record is safe) (record {})",
                                escape(id.as_str()),
                                escape(&format!("{error:#}")),
                                escape(record_text)
                            )
                            .context("writing the unknown reply")?;
                        }
                        live = LiveIgnore::NotAccepted { code: 1 };
                    }
                }
            }
            None => {
                if let Some(tool) = raw_declared_tool {
                    live = LiveIgnore::NotAccepted {
                        code: report_declared_fallback(out, name.as_str(), tool)?,
                    };
                } else {
                    writeln!(
                        err,
                        "{} cannot confirm a live change;{} nothing changed",
                        describe_session(id, row.state),
                        if project {
                            " the project ignore was not recorded;"
                        } else {
                            ""
                        }
                    )
                    .context("writing the no-socket message")?;
                    live = LiveIgnore::NotAccepted { code: 1 };
                }
            }
        },
        SessionState::NotResponding | SessionState::RunningNoSocket => {
            if let Some(tool) = raw_declared_tool {
                live = LiveIgnore::NotAccepted {
                    code: report_declared_fallback(out, name.as_str(), tool)?,
                };
            } else {
                writeln!(
                    err,
                    "{} cannot confirm a live change;{} nothing changed",
                    describe_session(id, row.state),
                    if project {
                        " the project ignore was not recorded;"
                    } else {
                        ""
                    }
                )
                .context("writing the unconfirmed message")?;
                live = LiveIgnore::NotAccepted { code: 1 };
            }
        }
        SessionState::Ended | SessionState::EndedUnclean => {
            if let Some(tool) = raw_declared_tool {
                live = LiveIgnore::NotAccepted {
                    code: report_declared_fallback(out, name.as_str(), tool)?,
                };
            } else {
                writeln!(
                    err,
                    "{} has ended, so {} cannot be ignored;{} nothing changed",
                    describe_session(id, row.state),
                    escape(name.as_str()),
                    if project {
                        " the project ignore was not recorded;"
                    } else {
                        ""
                    }
                )
                .context("writing the ended-session message")?;
                live = LiveIgnore::NotAccepted { code: 1 };
            }
        }
    }
    Ok(live)
}

#[allow(clippy::too_many_arguments)]
fn run_ignore_project(
    ctx: &CommandContext<'_>,
    sessions: &[Row],
    row: &Row,
    entry: &RefusalEntry,
    name: &crate::ignores::IgnoredName,
    raw_declared_tool: &Option<String>,
    id: &SessionId,
    out: &mut impl std::io::Write,
    err: &mut impl std::io::Write,
) -> Result<i32> {
    let refusal_id = RefusalId::parse(&entry.id).expect("selected row carries a valid refusal id");
    let session_record = crate::ignores::RecordId::generate();
    let session_record_text = session_record.as_str().to_owned();
    let project_record = crate::ignores::RecordId::generate();
    let project_id = project_id_text(ctx);
    let live = apply_live_ignore(
        ctx.dir,
        row,
        id,
        &refusal_id,
        name,
        &session_record,
        &session_record_text,
        raw_declared_tool.as_deref(),
        IgnoreScope::Project,
        out,
        err,
    )?;
    if !live.accepted() {
        print_siblings_after(out, sessions, Some(id), "session ignore is target-only")?;
        return Ok(live.code());
    }
    emit_project_ignores_notice(&ctx.project_ignores, err)?;
    match ctx.project_ignores.handle().record_path(
        &project_id,
        ctx.project.path(),
        name,
        &project_record,
        ctx.now_ms,
    ) {
        Ok(outcome) => {
            report_project_ignore_recorded(
                out,
                &escape(name.as_str()),
                ctx.project.path(),
                outcome,
            )?;
            print_siblings_after(
                out,
                sessions,
                Some(id),
                "session ignore is target-only; project ignore applies at the next launch",
            )?;
            Ok(0)
        }
        Err(error) => {
            let detail = project_ignore_store_failure(&ctx.project_ignores, &error);
            writeln!(
                err,
                "could not record the project ignore in {}; the session ignore stands and the project store was not written",
                detail
            )
            .context("writing the project ignore store failure")?;
            print_siblings_after(out, sessions, Some(id), "session ignore is target-only")?;
            Ok(1)
        }
    }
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
        Answer::Reached(SessionUnignoreResult::Project { record_id, .. }) => {
            writeln!(
                err,
                "{name_text} is owned by the project ignore store (record {}); remove it with --project or relaunch; nothing changed",
                escape(&record_id)
            )
            .context("writing the project unignore reply")?;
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

fn unignore_project_store(
    ctx: &CommandContext<'_>,
    name: &crate::ignores::IgnoredName,
    explicit_project: bool,
    out: &mut impl std::io::Write,
    err: &mut impl std::io::Write,
) -> Result<i32> {
    if ctx.project_ignores.state() == crate::ignores::ProjectIgnoreViewState::NotConfigured
        && !explicit_project
    {
        return Ok(0);
    }
    let project_id = project_id_text(ctx);
    emit_project_ignores_notice(&ctx.project_ignores, err)?;
    match ctx.project_ignores.handle().forget(&project_id, name) {
        Ok(crate::ignores::store::ForgetOutcome::Removed(record)) => {
            writeln!(
                out,
                "removed project ignore {} (record {}); a running session keeps any project ignore it already adopted until relaunch",
                escape(name.as_str()),
                escape(record.record_id().as_str())
            )
            .context("writing the removed project ignore")?;
            Ok(0)
        }
        Ok(crate::ignores::store::ForgetOutcome::Unchanged) => {
            writeln!(
                out,
                "no project ignore for {} is recorded; nothing changed",
                escape(name.as_str())
            )
            .context("writing the absent project ignore")?;
            Ok(0)
        }
        Err(error) => {
            let detail = project_ignore_store_failure(&ctx.project_ignores, &error);
            writeln!(err, "could not delete the project ignore in {detail}")
                .context("writing the project ignore store failure")?;
            Ok(1)
        }
    }
}

fn run_unignore(
    ctx: &CommandContext<'_>,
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
    let touch_project = !args.session_only;
    let touch_session = !args.project;
    let mut code = 0;
    let mut target_id: Option<SessionId> = None;
    if touch_session {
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
                let named: Vec<String> = active
                    .iter()
                    .map(|row| named_session(&row.as_ref()))
                    .collect();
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
        match target {
            None => {
                if touch_project {
                    writeln!(
                        out,
                        "no session is active, so {} was not unignored from any session; nothing changed in any session",
                        escape(name.as_str())
                    )
                    .context("writing the offline unignore")?;
                } else {
                    writeln!(
                        out,
                        "no session is active, so {} was not unignored from any session; the project ignore store is unchanged",
                        escape(name.as_str())
                    )
                    .context("writing the offline session-only unignore")?;
                    return Ok(0);
                }
            }
            Some(target) => {
                let id = target.snapshot.info.id.clone();
                target_id = Some(id.clone());
                print_siblings_before(out, sessions, Some(&id))?;
                let record_id = crate::ignores::RecordId::generate();
                let record_text = record_id.as_str().to_owned();
                match target.state {
                    SessionState::Running => match socket_of(ctx.dir, &id) {
                        Some(path) => {
                            match crate::session_control::unignore_destination(
                                &path, &name, &record_id,
                            ) {
                                Ok(answer) => match answer {
                                    crate::session_control::SessionUnignoreAnswer::Reached(
                                        crate::ignores::SessionUnignoreResult::Project {
                                            record_id,
                                            ..
                                        },
                                    ) => {
                                        if touch_project {
                                            writeln!(
                                                out,
                                                "{} is ignored for session {} by the project store (record {}); the running session keeps it until relaunch",
                                                escape(name.as_str()),
                                                escape(id.as_str()),
                                                escape(&record_id)
                                            )
                                            .context("writing the project-owned unignore reply")?;
                                        } else {
                                            writeln!(
                                                err,
                                                "{} is owned by the project ignore store (record {}); remove it with --project or relaunch; nothing changed",
                                                escape(name.as_str()),
                                                escape(&record_id)
                                            )
                                            .context("writing the project-owned unignore refusal")?;
                                            code = 1;
                                        }
                                    }
                                    other => {
                                        let session_code = report_unignore_answer(
                                            out,
                                            err,
                                            &id,
                                            target.state,
                                            name.as_str(),
                                            &record_text,
                                            other,
                                        )?;
                                        if session_code != 0 {
                                            code = session_code;
                                            if !touch_project {
                                                print_siblings_after(
                                                    out,
                                                    sessions,
                                                    Some(&id),
                                                    "session ignore is target-only",
                                                )?;
                                                return Ok(code);
                                            }
                                            // A declared or refused session answer still
                                            // leaves the project store alone: the
                                            // declared config owns the name and a
                                            // superseded/ending session answered
                                            // definitively.
                                            print_siblings_after(
                                                out,
                                                sessions,
                                                Some(&id),
                                                "session ignore is target-only",
                                            )?;
                                            return Ok(code);
                                        }
                                    }
                                },
                                Err(error) => {
                                    writeln!(
                                        err,
                                        "could not confirm session {}'s ignores: {}; the change may have been applied; re-run the command (a fresh record is safe) (record {})",
                                        escape(id.as_str()),
                                        escape(&format!("{error:#}")),
                                        escape(&record_text)
                                    )
                                    .context("writing the unknown reply")?;
                                    if !touch_project {
                                        print_siblings_after(
                                            out,
                                            sessions,
                                            Some(&id),
                                            "session ignore is target-only",
                                        )?;
                                        return Ok(1);
                                    }
                                    code = 1;
                                    // The project store is an independent
                                    // record; leave it untouched when the
                                    // live outcome is unknown.
                                    print_siblings_after(
                                        out,
                                        sessions,
                                        Some(&id),
                                        "session ignore is target-only",
                                    )?;
                                    return Ok(code);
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
                            code = 1;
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
                        code = 1;
                    }
                }
            }
        }
    }
    if touch_project {
        let project_code = unignore_project_store(ctx, &name, args.project, out, err)?;
        code = code.max(project_code);
    }
    if let Some(id) = &target_id {
        print_siblings_after(out, sessions, Some(id), "session ignore is target-only")?;
    }
    Ok(code)
}

/// `agent-vm access allow <ID> [--project] [--session <SID>]`.
fn run_allow(
    ctx: &CommandContext<'_>,
    roster: &SessionRoster,
    args: &AllowArgs,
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

    let scope = if args.project {
        crate::allowances::AllowanceScope::Project
    } else {
        crate::allowances::AllowanceScope::Session
    };
    let now = || crate::refusal::feed::now_ms();
    let request = AllowRequest {
        dir: ctx.dir,
        project: ctx.project,
        allowances: ctx.allowances,
        roster,
        id: refusal_id,
        wanted: wanted.as_ref(),
        scope,
        now: &now,
    };
    let report: AllowReport = {
        let mut before = |siblings: &SiblingContext| write_siblings_before(out, siblings);
        crate::session_control::access::allow(request, &mut before)?
    };
    let code = render_allow_outcome(report.outcome, out, err)?;
    if let Some(siblings) = &report.siblings
        && let Some(line) = siblings_after_line(siblings)
    {
        writeln!(out, "{line}").context("writing the sibling line")?;
    }
    Ok(code)
}

fn render_allow_outcome(
    outcome: AllowOutcome,
    out: &mut impl std::io::Write,
    err: &mut impl std::io::Write,
) -> Result<i32> {
    match outcome {
        AllowOutcome::UnknownSession { given } => unknown_session(err, &given),
        AllowOutcome::Missing { id, named, owners } => {
            let owners: Vec<String> = owners.iter().map(named_session).collect();
            match named {
                Some(wanted) if !owners.is_empty() => writeln!(
                    err,
                    "refusal {} is not in session {}; it is in {}",
                    id,
                    escape(wanted.as_str()),
                    owners.join(", ")
                ),
                _ => writeln!(
                    err,
                    "no refusal {} in this project's running sessions or refusal log",
                    id
                ),
            }
            .context("writing the unknown-refusal message")?;
            Ok(1)
        }
        AllowOutcome::Ambiguous { id, owners } => {
            let named: Vec<String> = owners.iter().map(named_session).collect();
            writeln!(
                err,
                "refusal {} is in more than one session: {}; name one with --session <ID>",
                id,
                named.join(", ")
            )
            .context("writing the ambiguous-refusal message")?;
            Ok(1)
        }
        AllowOutcome::Doubled { id, session } => {
            writeln!(
                err,
                "refusal {} appears in more than one entry of {}; the refusal log is damaged",
                id,
                named_session(&session)
            )
            .context("writing the ambiguous-refusal message")?;
            Ok(1)
        }
        AllowOutcome::Unallowable { id, reason } => {
            writeln!(err, "cannot allow {}: {}", id, reason.line())
                .context("writing the refusal reason")?;
            Ok(1)
        }
        AllowOutcome::OfferRefused { session, refusal } => {
            let describe = describe_session(&session.id, session.state);
            match refusal {
                OfferRefusal::SessionEnded => writeln!(
                    err,
                    "{describe} has ended, so a session-only allowance cannot be recorded; \
                     relaunch it and allow the destination again"
                ),
                OfferRefusal::CannotConfirm => writeln!(
                    err,
                    "{describe} cannot confirm a live change; nothing was recorded. Relaunch the \
                     session and allow the destination again"
                ),
                OfferRefusal::InvalidScope => {
                    writeln!(err, "`all` is not a grant scope; use session or project")
                }
            }
            .context("writing the refused grant")?;
            Ok(1)
        }
        AllowOutcome::GrantLive {
            session,
            scope,
            result,
        } => match result {
            GrantLiveOutcome::Answer(result) => report_grant(out, err, &session.id, scope, result),
            GrantLiveOutcome::Refused(error) => {
                writeln!(
                    err,
                    "could not reach {}: {}; nothing was recorded",
                    describe_session(&session.id, session.state),
                    escape(&error)
                )
                .context("writing the socket failure")?;
                Ok(1)
            }
            GrantLiveOutcome::NoSocket => {
                writeln!(
                    err,
                    "{} has no control socket; nothing was recorded",
                    describe_session(&session.id, session.state)
                )
                .context("writing the no-socket message")?;
                Ok(1)
            }
        },
        AllowOutcome::GrantRecorded { result, .. } => match result {
            Ok(record) => {
                writeln!(
                    out,
                    "recorded project allowance {} ({}); the next launch of this project applies it",
                    escape(&record.destination().to_string()),
                    seen_at(record.recorded_ms())
                )
                .context("writing the recorded allowance")?;
                Ok(0)
            }
            Err(error) => {
                writeln!(
                    err,
                    "could not record the project allowance: {}",
                    escape(&error)
                )
                .context("writing the store failure")?;
                Ok(1)
            }
        },
    }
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
    roster: &SessionRoster,
    args: &AllowancesArgs,
    out: &mut impl std::io::Write,
    err: &mut impl std::io::Write,
) -> Result<i32> {
    let wanted = match parse_session_flag(args.session.as_deref(), err)? {
        Ok(wanted) => wanted,
        Err(code) => return Ok(code),
    };
    for (id, reason) in roster.silent_sessions(discovery) {
        let clause = match reason {
            crate::allowances::SilentReason::NotResponding => "is not responding",
            crate::allowances::SilentReason::HasNoControlSocket => "has no control socket",
        };
        writeln!(
            err,
            "warning: session {} {clause}; its live allowances are not shown",
            escape(id.as_str())
        )
        .context("writing the silent warning")?;
    }
    let answers: Vec<crate::allowances::SessionAnswer<'_>> = discovery
        .live_allowances
        .iter()
        .map(|(id, snapshot)| crate::allowances::SessionAnswer { id, snapshot })
        .collect();
    let silent_pairs = roster.silent_sessions(discovery);
    let silent: Vec<crate::allowances::SilentSession<'_>> = silent_pairs
        .iter()
        .map(|(id, reason)| crate::allowances::SilentSession {
            id,
            reason: *reason,
        })
        .collect();
    let rows = allowances.allowance_rows(&answers, &silent, wanted.as_ref());
    let rows: Vec<[String; 5]> = rows
        .into_iter()
        .map(|row: crate::allowances::AllowanceRow<'_>| {
            let session = row
                .session
                .map(|id| escape(id.as_str()))
                .unwrap_or_else(|| "-".to_owned());
            let status = match row.status {
                crate::allowances::AllowanceStatus::Live(item) => live_status(item),
                crate::allowances::AllowanceStatus::NotInForce => {
                    "not in force until relaunch".to_owned()
                }
                crate::allowances::AllowanceStatus::NotShown(reason) => format!(
                    "not shown: session {} {}",
                    row.session.map(|id| id.as_str()).unwrap_or(""),
                    reason.phrase()
                ),
            };
            [
                row.scope.to_string(),
                escape(&row.destination.to_string()),
                seen_at(row.recorded_ms),
                session,
                status,
            ]
        })
        .collect();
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
fn parse_revoke_args(
    args: &RevokeArgs,
    err: &mut impl std::io::Write,
) -> Result<std::result::Result<(Option<SessionId>, crate::egress_policy::Allowance), i32>> {
    let Ok(wanted) = parse_session_flag(args.session.as_deref(), err)? else {
        return Ok(Err(1));
    };
    let Ok(destination) = crate::egress_policy::Allowance::parse(&args.destination) else {
        writeln!(
            err,
            "`{}` is not an allowance spelling",
            escape(&args.destination)
        )
        .context("writing the destination error")?;
        return Ok(Err(1));
    };
    Ok(Ok((wanted, destination)))
}

fn run_revoke_durable(
    ctx: &CommandContext<'_>,
    args: &RevokeArgs,
    scope: RevokeRecordScope,
    prepared: crate::session_control::access::PreparedDurable<'_>,
    out: &mut impl std::io::Write,
    err: &mut impl std::io::Write,
) -> Result<i32> {
    let Ok((wanted, destination)) = parse_revoke_args(args, err)? else {
        return Ok(1);
    };
    let request = RevokeRequest::Durable(DurableRevokeRequest {
        allowances: ctx.allowances,
        destination: destination.clone(),
        scope,
        wanted: wanted.as_ref(),
        prepared,
    });
    let report = {
        let mut before = |_: &SiblingContext| Ok(());
        crate::session_control::access::revoke(request, &mut before)?
    };
    render_revoke_report(report, &destination, out, err)
}

fn args_revoke(args: &Args) -> &RevokeArgs {
    match &args.command {
        Some(AccessSubcommand::Revoke(revoke)) => revoke,
        _ => unreachable!("caller checked the route"),
    }
}

fn run_revoke_session_only(
    ctx: &CommandContext<'_>,
    args: &RevokeArgs,
    roster: &SessionRoster,
    out: &mut impl std::io::Write,
    err: &mut impl std::io::Write,
) -> Result<i32> {
    let Ok((wanted, destination)) = parse_revoke_args(args, err)? else {
        return Ok(1);
    };
    let request = RevokeRequest::SessionOnly(SessionOnlyRevokeRequest {
        dir: ctx.dir,
        roster,
        destination: destination.clone(),
        wanted: wanted.as_ref(),
    });
    let report = {
        let mut before = |siblings: &SiblingContext| write_siblings_before(out, siblings);
        crate::session_control::access::revoke(request, &mut before)?
    };
    render_revoke_report(report, &destination, out, err)
}

// Wrapper names kept for the single dispatch call in `run_in`.
fn run_revoke_session_only_entry(
    ctx: &CommandContext<'_>,
    args: &Args,
    roster: &SessionRoster,
    out: &mut impl std::io::Write,
    err: &mut impl std::io::Write,
) -> Result<i32> {
    run_revoke_session_only(ctx, args_revoke(args), roster, out, err)
}

fn render_revoke_report(
    report: crate::session_control::access::RevokeReport,
    destination: &crate::egress_policy::Allowance,
    out: &mut impl std::io::Write,
    err: &mut impl std::io::Write,
) -> Result<i32> {
    if let Some(siblings) = &report.siblings
        && !siblings.before_rendered
    {
        write_siblings_before(out, siblings)?;
    }
    let code = render_revoke_outcome(report.outcome, destination, out, err)?;
    if let Some(siblings) = &report.siblings
        && let Some(line) = siblings_after_line(siblings)
    {
        writeln!(out, "{line}").context("writing the sibling line")?;
    }
    Ok(code)
}

fn render_revoke_outcome(
    outcome: RevokeOutcome,
    destination: &crate::egress_policy::Allowance,
    out: &mut impl std::io::Write,
    err: &mut impl std::io::Write,
) -> Result<i32> {
    let spelled = escape(&destination.to_string());
    match outcome {
        RevokeOutcome::UnknownSession { given, durable } => {
            let note = match durable {
                DurableDelete::Removed => " (the project record was deleted)",
                DurableDelete::Absent => " (no project record named it)",
                DurableDelete::NotRequested | DurableDelete::Unknown => "",
            };
            writeln!(
                err,
                "no session {} in this project's running sessions or refusal log{note}",
                escape(given.as_str())
            )
            .context("writing the unknown-session message")?;
            Ok(1)
        }
        RevokeOutcome::Ambiguous { active } => {
            let named: Vec<String> = active.iter().map(named_session).collect();
            writeln!(
                err,
                "more than one session is active: {}; name one with --session <ID> or stop the others",
                named.join(", ")
            )
            .context("writing the ambiguous-target message")?;
            Ok(1)
        }
        RevokeOutcome::Offline {
            scope,
            destination,
            durable,
        } => {
            let spelled = escape(&destination.to_string());
            match scope {
                crate::allowances::AllowanceScope::Session => writeln!(
                    out,
                    "no session is active, so {spelled} was not revoked from any session; \
                     the project record for this project is unchanged"
                )
                .context("writing the offline session-only revoke")?,
                crate::allowances::AllowanceScope::Project
                | crate::allowances::AllowanceScope::All => writeln!(
                    out,
                    "{} {} for this project; no session is active, so the next launch starts without it",
                    if durable == DurableDelete::Removed {
                        "deleted"
                    } else {
                        "no record for"
                    },
                    spelled
                )
                .context("writing the offline revoke")?,
            }
            Ok(0)
        }
        RevokeOutcome::IdentityInvalid { given, issue } => {
            writeln!(
                err,
                "could not revoke {spelled}: session {}'s control socket {}; nothing was changed",
                escape(given.as_str()),
                issue.reason()
            )
            .context("writing the identity-invalid message")?;
            Ok(1)
        }
        RevokeOutcome::SelectionUncertain {
            given: _,
            issues,
            observation,
            log,
            live,
        } => {
            let mut parts: Vec<String> = Vec::new();
            for (id, issue) in &issues {
                parts.push(format!("{} ({})", escape(id.as_str()), issue.reason()));
            }
            for writer in &live {
                let id = escape(writer.session.id.as_str());
                parts.push(match writer.source {
                    crate::session_control::access::LiveWriterSource::ValidatedLive => {
                        format!("session {id} (running)")
                    }
                    crate::session_control::access::LiveWriterSource::Socketless => {
                        format!("session {id} (running (no control socket))")
                    }
                    crate::session_control::access::LiveWriterSource::FreshNonEndedLog => {
                        format!(
                            "session {id} (recent non-ended log writer; no validated control socket)"
                        )
                    }
                });
            }
            let unhealthy_observation = observation != DirectoryObservation::Enumerated
                || !matches!(
                    log,
                    LogObservation::Readable
                        | LogObservation::InitiallyAbsent
                        | LogObservation::NoDirectory
                );
            if (issues.is_empty() && live.is_empty()) || unhealthy_observation {
                parts.push(directory_observation_phrase(observation).to_owned());
                parts.push(log_observation_phrase(log).to_owned());
            }
            let details = if parts.is_empty() {
                "no live writer was observed".to_owned()
            } else {
                parts.join(", ")
            };
            writeln!(
                err,
                "could not revoke {spelled}: session selection is uncertain because {details}; name one validated session with --session <ID> or stop the session; nothing was changed"
            )
            .context("writing the selection-uncertain message")?;
            Ok(1)
        }
        RevokeOutcome::StoreRefused { message } => {
            writeln!(
                err,
                "could not delete the project record: {}",
                escape(&message)
            )
            .context("writing the store failure")?;
            Ok(1)
        }
        RevokeOutcome::StoreIndeterminate { message } => {
            writeln!(
                err,
                "could not confirm deleting the project record for {spelled}: {}; no live session was contacted, so the project record may or may not have been deleted",
                escape(&message)
            )
            .context("writing the store-indeterminate message")?;
            Ok(1)
        }
        RevokeOutcome::CannotConfirm {
            session,
            kind,
            durable,
        } => {
            let record = if durable == DurableDelete::Removed {
                "the project record was deleted, "
            } else {
                ""
            };
            match kind {
                CannotConfirmKind::NoSocket => {
                    writeln!(
                        err,
                        "{} has no control socket; {record}the session's in-memory allowances are unchanged. Stopping the session is the guaranteed hard cut",
                        describe_session(&session.id, session.state)
                    )
                    .context("writing the no-socket message")?;
                }
                CannotConfirmKind::State(state) => {
                    writeln!(
                        err,
                        "{} cannot confirm a live revoke; {record}the session's in-memory allowances are unchanged. Stopping the session is the guaranteed hard cut",
                        describe_session(&session.id, state)
                    )
                    .context("writing the unconfirmed message")?;
                }
            }
            Ok(1)
        }
        RevokeOutcome::Live {
            session,
            durable,
            result,
        } => {
            let removed = durable == DurableDelete::Removed;
            let durable_receipt = durable != DurableDelete::NotRequested;
            report_revoke(out, err, &session.id, removed, durable_receipt, result)
        }
        RevokeOutcome::LiveUnavailable {
            session,
            durable: _,
            error,
            no_peer: _,
            record_requested: _,
        } => {
            writeln!(
                err,
                "could not reach {}: {}; this command sent no revoke and made no direct delete",
                describe_session(&session.id, session.state),
                escape(&error)
            )
            .context("writing the socket failure")?;
            Ok(1)
        }
        RevokeOutcome::LiveIndeterminate {
            session,
            durable,
            error,
            protocol: _,
        } => {
            match durable {
                DurableDelete::Unknown => writeln!(
                    err,
                    "could not confirm the outcome of revoking {spelled} for {}: {}. The operation may still be queued or may have completed; `agent-vm access allowances` shows only a snapshot, not proof the operation finished. Stopping the session is the guaranteed hard cut",
                    describe_session(&session.id, session.state),
                    escape(&error)
                ),
                DurableDelete::NotRequested | DurableDelete::Removed | DurableDelete::Absent => {
                    writeln!(
                        err,
                        "{} did not confirm revoking {spelled}: {}; the live revoke outcome is unknown; `agent-vm access allowances` shows only a snapshot. Stopping the session is the guaranteed hard cut",
                        describe_session(&session.id, session.state),
                        escape(&error)
                    )
                }
            }
            .context("writing the indeterminate revoke")?;
            Ok(1)
        }
        RevokeOutcome::LiveRefused {
            session,
            durable: _,
            refusal,
            protocol,
        } => {
            let describe = describe_session(&session.id, session.state);
            match refusal {
                RevokeRefusal::NewerLauncher => writeln!(
                    err,
                    "could not revoke {spelled}: {describe} has a newer launcher than this agent-vm; update this agent-vm before revoking"
                ),
                RevokeRefusal::LegacyLauncherV1Only => writeln!(
                    err,
                    "could not revoke {spelled} for {describe}: its launcher speaks only protocol v1 and predates serialized project-record revoke (v5); this command sent no v2 revoke and made no direct delete. Update the launcher or stop the session. A --session-only retry is not offered because v2 revoke is unsupported by that peer."
                ),
                RevokeRefusal::LegacyLauncherV2Capable => writeln!(
                    err,
                    "could not revoke {spelled} for {describe}: its launcher predates serialized project-record revoke (v5); this command sent no v2 revoke and made no direct delete. Update the launcher, stop the session, or rerun with the same session explicitly selected by --session {} and --session-only in place of the durable scope to revoke only the live allowance.",
                    escape(session.id.as_str())
                ),
                RevokeRefusal::UnsupportedVersion => writeln!(
                    err,
                    "could not revoke {spelled}: {describe} predates the v2 revoke operation"
                ),
                RevokeRefusal::BadRequest => match protocol {
                    RevokeProtocol::V5 => writeln!(
                        err,
                        "could not revoke {spelled}: {describe} refused revoke-record as an invalid request; nothing was changed"
                    ),
                    RevokeProtocol::V2 => writeln!(
                        err,
                        "could not revoke {spelled}: {describe} refused the revoke request as invalid; the live allowances are unchanged"
                    ),
                },
                RevokeRefusal::WrongSession => writeln!(
                    err,
                    "could not revoke {spelled}: {describe} answered for a different session; nothing was changed"
                ),
                RevokeRefusal::StoreMismatch => writeln!(
                    err,
                    "could not revoke {spelled}: {describe} uses a different project allowance store; nothing was changed. Run this command with the same HOME and store directory spelling as the launcher, or stop the session"
                ),
            }
            .context("writing the revoke refusal")?;
            Ok(1)
        }
    }
}

fn directory_observation_phrase(observation: DirectoryObservation) -> &'static str {
    match observation {
        DirectoryObservation::InitiallyAbsent => "sessions directory absent when opened",
        DirectoryObservation::Enumerated => "sessions directory enumerated",
        DirectoryObservation::ReadFailed => "sessions directory could not be read",
        DirectoryObservation::Partial => "sessions directory only partially enumerated",
    }
}

fn log_observation_phrase(log: LogObservation) -> &'static str {
    match log {
        LogObservation::NoDirectory => "no refusal log directory",
        LogObservation::InitiallyAbsent => "refusal log initially absent",
        LogObservation::Readable => "refusal log readable",
        LogObservation::Vanished => "refusal log vanished during discovery",
        LogObservation::Newer => "refusal log written by a newer agent-vm",
        LogObservation::Damaged => "refusal log damaged",
        LogObservation::Unreadable => "refusal log unreadable",
    }
}

/// One `RevokeResult`, in the user's words, with its exit status.
fn report_revoke(
    out: &mut impl std::io::Write,
    err: &mut impl std::io::Write,
    id: &SessionId,
    removed: bool,
    durable_receipt: bool,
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
            let boot_pending = matches!(reason, crate::allowances::UnconfirmedReason::BootPending);
            let line = if durable_receipt && boot_pending {
                "the session is still applying its queued allowances, so the live revoke was not applied — retry in a moment"
                    .to_owned()
            } else {
                escape(&reason.line())
            };
            let receipt = if removed {
                " (the project record was deleted)"
            } else if durable_receipt && boot_pending {
                " (no project record named it)"
            } else {
                ""
            };
            writeln!(
                err,
                "{} could not confirm revoking {destination}: {line}{receipt}. Stopping the session is the guaranteed hard cut",
                describe_session(id, SessionState::Running),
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
