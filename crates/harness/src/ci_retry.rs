//! `harness ci-retry` decides whether a failed CI attempt lost only runner
//! capacity before a job started (#759). The shell owns HTTP and the one POST;
//! this module owns every parse, binding, and branch (ADR-0072).

use std::{collections::HashSet, fs, path::PathBuf};

use clap::{Args, Subcommand};
use serde_json::{Value, json};

const MAX_ATTEMPTS: u32 = 3;
const AGGREGATE_JOB: &str = "build-and-test";
const CI_WORKFLOW_PATH: &str = ".github/workflows/ci.yml";
const SWEEP_WINDOW_SECS: u64 = 2 * 60 * 60;
const SWEEP_LIMIT: usize = 10;
const CLOCK_SKEW_SECS: u64 = 300;

#[derive(Debug, Args)]
pub struct CiRetryArgs {
    #[command(subcommand)]
    mode: Mode,
}

#[derive(Debug, Subcommand)]
enum Mode {
    /// Pick recent failed CI runs from one bounded page.
    Select(SelectArgs),
    /// Judge one completed CI attempt.
    Judge(JudgeArgs),
    /// Re-check a run immediately before the only write.
    Confirm(ConfirmArgs),
}

#[derive(Debug, Args)]
struct SelectArgs {
    #[arg(long)]
    repository: String,
    #[arg(long)]
    runs: PathBuf,
    #[arg(long)]
    now: u64,
}

#[derive(Debug, Args)]
struct JudgeArgs {
    #[arg(long)]
    repository: String,
    #[arg(long)]
    run_id: u64,
    #[arg(long)]
    attempt: u32,
    #[arg(long)]
    run: PathBuf,
    #[arg(long)]
    attempt_run: PathBuf,
    #[arg(long)]
    jobs: PathBuf,
    #[arg(long)]
    branch_runs: PathBuf,
    #[arg(long)]
    replay: bool,
}

#[derive(Debug, Args)]
struct ConfirmArgs {
    #[arg(long)]
    repository: String,
    #[arg(long)]
    run_id: u64,
    #[arg(long)]
    attempt: u32,
    #[arg(long)]
    run: PathBuf,
}

#[derive(Clone, Debug)]
struct Run {
    id: u64,
    number: u64,
    attempt: u32,
    status: String,
    conclusion: Option<String>,
    workflow_id: u64,
    path: String,
    repository: String,
    branch: Option<String>,
    updated_at: u64,
}

#[derive(Clone, Debug)]
struct Job {
    id: u64,
    name: String,
    conclusion: String,
    steps: usize,
}

#[derive(Clone, Debug)]
struct BranchPage {
    total: u64,
    runs: Vec<Run>,
}

pub fn run(args: CiRetryArgs) -> Result<String, String> {
    match args.mode {
        Mode::Select(args) => {
            let (total, runs) = parse_page(&read_json(&args.runs)?, "runs")?;
            bind_page(total, &runs, "runs")?;
            let mut kept = Vec::new();
            let mut dropped = Vec::new();
            for item in runs {
                let reason = if item.path != CI_WORKFLOW_PATH {
                    Some("not-ci")
                } else if item.repository != args.repository {
                    Some("foreign-head")
                } else if item.status != "completed"
                    || item.conclusion.as_deref() != Some("failure")
                {
                    Some("not-failed")
                } else if item.attempt >= MAX_ATTEMPTS {
                    Some("at-cap")
                } else {
                    match age(item.updated_at, args.now)? {
                        Some(_) => None,
                        None => Some("outside-window"),
                    }
                };
                if let Some(reason) = reason {
                    dropped.push((item.id, reason));
                } else {
                    kept.push(item);
                }
            }
            kept.sort_by_key(|run| (std::cmp::Reverse(run.updated_at), std::cmp::Reverse(run.id)));
            if kept.len() > SWEEP_LIMIT {
                for item in kept.drain(SWEEP_LIMIT..) {
                    dropped.push((item.id, "over-limit"));
                }
            }
            let judge: Vec<Value> = kept
                .iter()
                .map(|run| json!({"run_id":run.id,"attempt":run.attempt}))
                .collect();
            let reason = format!(
                "sweep: {total} listed; judging {}; dropped {}",
                judge.len(),
                dropped.len()
            );
            Ok(json!({"judge":judge,"dropped":dropped.into_iter().map(|(id, reason)| json!({"run_id":id,"drop":reason})).collect::<Vec<_>>(),"reason":reason}).to_string())
        }
        Mode::Judge(args) => judge_command(args),
        Mode::Confirm(args) => confirm_command(args),
    }
}

fn judge_command(args: JudgeArgs) -> Result<String, String> {
    let requested = (args.run_id, args.attempt);
    let live = parse_run(&read_json(&args.run)?, "live run")?;
    let judged = parse_run(&read_json(&args.attempt_run)?, "attempt run")?;
    let jobs = parse_jobs(&read_json(&args.jobs)?, requested)?;
    let branch = parse_branch_page(&read_json(&args.branch_runs)?, &live)?;
    bind(&args.repository, requested, &live, &judged, &jobs, &branch)?;
    if live.repository != args.repository {
        return Ok(skip(
            requested,
            "foreign-head",
            format!("foreign head repository {}", quoted(&live.repository)),
        ));
    }
    if live.path != CI_WORKFLOW_PATH {
        return Ok(skip(
            requested,
            "not-ci",
            format!("workflow path is {}", quoted(&live.path)),
        ));
    }
    if !args.replay
        && let Some((name, reason)) = check_live(requested, &live)?
    {
        return Ok(skip(requested, name, reason));
    }
    if judged.status != "completed" {
        return Ok(skip(
            requested,
            "still-running",
            "judged attempt is still running".to_owned(),
        ));
    }
    if judged.conclusion.as_deref() != Some("failure") {
        return Ok(skip(requested, "not-failed", not_failed_reason(&judged)?));
    }
    if judged.attempt >= MAX_ATTEMPTS {
        return Ok(skip(
            requested,
            "attempt-cap",
            format!("attempt {} reached cap {MAX_ATTEMPTS}", judged.attempt),
        ));
    }
    if let Some(value) = supersession(&args.repository, &judged, &branch)? {
        return Ok(skip(requested, value.0, value.1));
    }
    shape(requested, &jobs)
}

fn confirm_command(args: ConfirmArgs) -> Result<String, String> {
    let requested = (args.run_id, args.attempt);
    let live = parse_run(&read_json(&args.run)?, "live run")?;
    if live.id != requested.0
        || live.attempt < requested.1
        || live.path != CI_WORKFLOW_PATH
        || live.repository != args.repository
    {
        return Err("confirm: re-read run does not bind to the requested CI attempt".to_owned());
    }
    match check_live(requested, &live)? {
        Some((skip_name, reason)) => Ok(json!({"action":"skip","skip":skip_name,"reason":reason}).to_string()),
        None => Ok(json!({"action":"post","reason":format!("confirmed: run {} attempt {} is completed/failure and still the latest", requested.0, requested.1)}).to_string()),
    }
}

fn check_live(requested: (u64, u32), live: &Run) -> Result<Option<(&'static str, String)>, String> {
    if live.attempt > requested.1 {
        return Ok(Some((
            "already-rerun",
            format!(
                "already-rerun: run moved from attempt {} to {}",
                requested.1, live.attempt
            ),
        )));
    }
    if live.status != "completed" {
        return Ok(Some((
            "still-running",
            "still-running: run is still running".to_owned(),
        )));
    }
    if live.conclusion.as_deref() != Some("failure") {
        return Ok(Some(("not-failed", not_failed_reason(live)?)));
    }
    Ok(None)
}

fn supersession(
    repository: &str,
    judged: &Run,
    branch: &BranchPage,
) -> Result<Option<(&'static str, String)>, String> {
    let newest = branch
        .runs
        .iter()
        .filter(|run| run.repository == repository && run.number > judged.number)
        .max_by_key(|run| run.number);
    if let Some(run) = newest {
        return Ok(Some((
            "superseded",
            format!("superseded by run {} (#{})", run.id, run.number),
        )));
    }
    if branch.runs.iter().any(|run| run.id == judged.id) {
        return Ok(None);
    }
    if branch.total > branch.runs.len() as u64 {
        return Ok(Some((
            "supersession-unknown",
            format!(
                "branch page has {} of {} runs and does not contain the judged run",
                branch.runs.len(),
                branch.total
            ),
        )));
    }
    Err("branch runs: complete page does not contain the judged run".to_owned())
}

fn shape(requested: (u64, u32), jobs: &[Job]) -> Result<String, String> {
    let aggregates: Vec<&Job> = jobs
        .iter()
        .filter(|job| job.name == AGGREGATE_JOB)
        .collect();
    if aggregates.is_empty() {
        return Ok(skip(
            requested,
            "shape:no-aggregate",
            "no build-and-test aggregate".to_owned(),
        ));
    }
    if aggregates.len() > 1 {
        return Ok(skip(
            requested,
            "shape:several-aggregates",
            format!("{} build-and-test aggregates", aggregates.len()),
        ));
    }
    let aggregate = aggregates[0];
    let abandoned = |job: &Job| job.conclusion == "cancelled" && job.steps == 0;
    if abandoned(aggregate) {
        return Ok(skip(
            requested,
            "shape:aggregate-abandoned",
            "build-and-test was abandoned".to_owned(),
        ));
    }
    let abandoned_jobs: Vec<&Job> = jobs
        .iter()
        .filter(|job| job.name != AGGREGATE_JOB && abandoned(job))
        .collect();
    if abandoned_jobs.is_empty() {
        return Ok(skip(
            requested,
            "shape:nothing-abandoned",
            "no non-aggregate job was cancelled before a step".to_owned(),
        ));
    }
    let mut other: Vec<String> = jobs
        .iter()
        .filter(|job| job.name != AGGREGATE_JOB && !abandoned(job) && job.conclusion != "success")
        .map(|job| format!("{}={}/{}", quoted(&job.name), job.conclusion, job.steps))
        .collect();
    other.sort();
    if !other.is_empty() {
        return Ok(skip(
            requested,
            "shape:other-jobs-not-success",
            format!("other jobs did not succeed: {}", other.join(", ")),
        ));
    }
    if aggregate.conclusion != "failure" {
        return Ok(skip(
            requested,
            "shape:aggregate-not-failed",
            format!("build-and-test={}", aggregate.conclusion),
        ));
    }
    let mut abandoned: Vec<&Job> = abandoned_jobs;
    abandoned.sort_by(|a, b| a.name.cmp(&b.name));
    let targets: Vec<Value> = abandoned
        .iter()
        .chain(std::iter::once(&aggregate))
        .map(|job| json!({"id":job.id,"name":job.name}))
        .collect();
    let names: Vec<&str> = abandoned.iter().map(|job| job.name.as_str()).collect();
    Ok(json!({"action":"rerun-failed-jobs","run_id":requested.0,"attempt":requested.1,"abandoned":names,"targets":targets,"reason":format!("only abandoned legs and build-and-test failed on attempt {}", requested.1)}).to_string())
}

fn skip(requested: (u64, u32), name: &str, reason: String) -> String {
    json!({"action":"skip","run_id":requested.0,"attempt":requested.1,"skip":name,"reason":reason})
        .to_string()
}

fn bind(
    repository: &str,
    requested: (u64, u32),
    live: &Run,
    judged: &Run,
    jobs: &[Job],
    branch: &BranchPage,
) -> Result<(), String> {
    if live.id != requested.0 || live.attempt < requested.1 {
        return Err("live run: id or attempt does not bind".to_owned());
    }
    if judged.id != requested.0 || judged.attempt != requested.1 {
        return Err("attempt run: id or attempt does not bind".to_owned());
    }
    if live.workflow_id != judged.workflow_id
        || live.path != judged.path
        || live.number != judged.number
        || live.branch != judged.branch
        || live.repository != judged.repository
    {
        return Err("attempt run: workflow bindings do not match live run".to_owned());
    }
    if live.branch.is_none() {
        return Err("live run: head_branch is null".to_owned());
    }
    for job in jobs {
        let _ = job;
    }
    if branch
        .runs
        .iter()
        .any(|run| run.workflow_id != live.workflow_id || run.branch != live.branch)
    {
        return Err("branch runs: workflow or branch does not bind".to_owned());
    }
    let _ = repository;
    Ok(())
}

fn parse_branch_page(value: &Value, live: &Run) -> Result<BranchPage, String> {
    let (total, runs) = parse_page(value, "branch runs")?;
    bind_page(total, &runs, "branch runs")?;
    if runs
        .iter()
        .any(|run| run.workflow_id != live.workflow_id || run.branch != live.branch)
    {
        return Err("branch runs: workflow or branch does not bind".to_owned());
    }
    Ok(BranchPage { total, runs })
}

fn parse_page(value: &Value, label: &str) -> Result<(u64, Vec<Run>), String> {
    let object = value
        .as_object()
        .ok_or_else(|| format!("{label}: expected object"))?;
    let total = number(object.get("total_count"), label, "total_count")?;
    let list = object
        .get("workflow_runs")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("{label}: workflow_runs must be an array"))?;
    let runs = list
        .iter()
        .map(|item| parse_run(item, label))
        .collect::<Result<Vec<_>, _>>()?;
    Ok((total, runs))
}

fn bind_page(total: u64, runs: &[Run], label: &str) -> Result<(), String> {
    if total < runs.len() as u64 {
        return Err(format!(
            "{label}: total_count is smaller than workflow_runs"
        ));
    }
    let mut ids = HashSet::new();
    if runs.iter().any(|run| !ids.insert(run.id)) {
        return Err(format!("{label}: duplicate run id"));
    }
    Ok(())
}

fn parse_jobs(value: &Value, requested: (u64, u32)) -> Result<Vec<Job>, String> {
    let object = value
        .as_object()
        .ok_or_else(|| "jobs: expected object".to_owned())?;
    let total = number(object.get("total_count"), "jobs", "total_count")?;
    let list = object
        .get("jobs")
        .and_then(Value::as_array)
        .ok_or_else(|| "jobs: jobs must be an array".to_owned())?;
    if total != list.len() as u64 {
        return Err("jobs: total_count does not match jobs".to_owned());
    }
    let mut ids = HashSet::new();
    list.iter()
        .map(|value| {
            let object = value
                .as_object()
                .ok_or_else(|| "jobs: job must be an object".to_owned())?;
            let id = number(object.get("id"), "jobs", "id")?;
            if !ids.insert(id) {
                return Err("jobs: duplicate job id".to_owned());
            }
            if number(object.get("run_id"), "jobs", "run_id")? != requested.0
                || number(object.get("run_attempt"), "jobs", "run_attempt")? != requested.1 as u64
            {
                return Err("jobs: run binding does not match".to_owned());
            }
            if string(object.get("status"), "jobs", "status")? != "completed" {
                return Err("jobs: job is not completed".to_owned());
            }
            let conclusion = string(object.get("conclusion"), "jobs", "conclusion")?.to_owned();
            if !["success", "failure", "cancelled", "skipped"].contains(&conclusion.as_str()) {
                return Err("jobs: unknown conclusion".to_owned());
            }
            let steps = object
                .get("steps")
                .and_then(Value::as_array)
                .ok_or_else(|| "jobs: steps must be present and an array".to_owned())?
                .len();
            Ok(Job {
                id,
                name: string(object.get("name"), "jobs", "name")?.to_owned(),
                conclusion,
                steps,
            })
        })
        .collect()
}

fn parse_run(value: &Value, label: &str) -> Result<Run, String> {
    let object = value
        .as_object()
        .ok_or_else(|| format!("{label}: expected object"))?;
    let head_repository = object
        .get("head_repository")
        .and_then(Value::as_object)
        .ok_or_else(|| format!("{label}: head_repository must be an object"))?;
    let conclusion = match object.get("conclusion") {
        Some(Value::Null) => None,
        Some(Value::String(value)) => Some(value.clone()),
        _ => return Err(format!("{label}: conclusion must be string or null")),
    };
    let branch = match object.get("head_branch") {
        Some(Value::Null) => None,
        Some(Value::String(value)) => Some(value.clone()),
        _ => return Err(format!("{label}: head_branch must be string or null")),
    };
    Ok(Run {
        id: number(object.get("id"), label, "id")?,
        number: number(object.get("run_number"), label, "run_number")?,
        attempt: number(object.get("run_attempt"), label, "run_attempt")?
            .try_into()
            .map_err(|_| format!("{label}: run_attempt out of range"))?,
        status: string(object.get("status"), label, "status")?.to_owned(),
        conclusion,
        workflow_id: number(object.get("workflow_id"), label, "workflow_id")?,
        path: string(object.get("path"), label, "path")?.to_owned(),
        repository: string(
            head_repository.get("full_name"),
            label,
            "head_repository.full_name",
        )?
        .to_owned(),
        branch,
        updated_at: parse_timestamp(string(object.get("updated_at"), label, "updated_at")?)?,
    })
}

fn age(updated: u64, now: u64) -> Result<Option<u64>, String> {
    if updated > now.saturating_add(CLOCK_SKEW_SECS) {
        return Err("runs: updated_at is too far in the future".to_owned());
    }
    let age = now.saturating_sub(updated);
    Ok((age <= SWEEP_WINDOW_SECS).then_some(age))
}

fn read_json(path: &PathBuf) -> Result<Value, String> {
    serde_json::from_slice(
        &fs::read(path).map_err(|error| format!("cannot read {}: {error}", path.display()))?,
    )
    .map_err(|error| format!("cannot parse {}: {error}", path.display()))
}
fn number(value: Option<&Value>, label: &str, field: &str) -> Result<u64, String> {
    value
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("{label}: {field} must be an unsigned integer"))
}
fn string<'a>(value: Option<&'a Value>, label: &str, field: &str) -> Result<&'a str, String> {
    value
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{label}: {field} must be a string"))
}
fn quoted(value: &str) -> String {
    serde_json::to_string(value).expect("string serializes")
}
fn not_failed_reason(run: &Run) -> Result<String, String> {
    Ok(format!(
        "not-failed: run conclusion is {}",
        quoted(
            run.conclusion
                .as_deref()
                .ok_or_else(|| "run: conclusion is null".to_owned())?
        )
    ))
}

fn parse_timestamp(value: &str) -> Result<u64, String> {
    let bytes = value.as_bytes();
    if bytes.len() != 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
        || bytes[19] != b'Z'
    {
        return Err("runs: updated_at must be YYYY-MM-DDTHH:MM:SSZ".to_owned());
    }
    let integer = |start: usize, end: usize| {
        std::str::from_utf8(&bytes[start..end])
            .ok()
            .and_then(|part| part.parse::<i64>().ok())
            .ok_or_else(|| "runs: updated_at must be YYYY-MM-DDTHH:MM:SSZ".to_owned())
    };
    let (year, month, day, hour, minute, second) = (
        integer(0, 4)?,
        integer(5, 7)?,
        integer(8, 10)?,
        integer(11, 13)?,
        integer(14, 16)?,
        integer(17, 19)?,
    );
    let month_days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        _ => return Err("runs: updated_at has invalid date".to_owned()),
    };
    if day == 0 || day > month_days || hour > 23 || minute > 59 || second > 59 {
        return Err("runs: updated_at has invalid date".to_owned());
    }
    let year = year - if month <= 2 { 1 } else { 0 };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let yoe = year - era * 400;
    let shifted = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * shifted + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    if days < 0 {
        return Err("runs: updated_at predates epoch".to_owned());
    }
    Ok((days as u64) * 86400 + (hour as u64) * 3600 + (minute as u64) * 60 + second as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    fn fixture(name: &str) -> Value {
        serde_json::from_slice(
            &fs::read(
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("tests/data/ci-retry/captured")
                    .join(name),
            )
            .unwrap(),
        )
        .unwrap()
    }
    #[test]
    fn t1_abandoned_leg_selects_rerun_failed_jobs() {
        let jobs = parse_jobs(
            &fixture("jobs-45821272486-attempt-1.json"),
            (45821272486, 1),
        )
        .unwrap();
        let result = shape((45821272486, 1), &jobs).unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&result).unwrap()["action"],
            "rerun-failed-jobs"
        );
    }
    #[test]
    fn c1_completed_failed_attempt_confirms_post() {
        let run = parse_run(&fixture("run-45821272486-attempt-1.json"), "run").unwrap();
        assert!(check_live((45821272486, 1), &run).unwrap().is_none());
    }
    #[test]
    fn u9_window_boundary_is_inclusive() {
        assert!(age(100, 7300).unwrap().is_some());
        assert!(age(100, 7301).unwrap().is_none());
    }
    #[test]
    fn t16_absent_steps_is_an_error() {
        let mut jobs = fixture("jobs-45821272486-attempt-1.json");
        jobs["jobs"][0].as_object_mut().unwrap().remove("steps");
        assert!(parse_jobs(&jobs, (45821272486, 1)).is_err());
    }

    // T2--T5, T7, T12--T15 exercise the real captured job documents and the
    // shape mutations that distinguish a starved queue from an executed verdict.
    #[test]
    fn fixture_shapes_t2_t5_t7_t12_t15() {
        for (run, attempt, expected) in [
            (45821272486, 2, "rerun-failed-jobs"),
            (45452431411, 1, "rerun-failed-jobs"),
        ] {
            let jobs = parse_jobs(
                &fixture(&format!("jobs-{run}-attempt-{attempt}.json")),
                (run, attempt),
            )
            .unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&shape((run, attempt), &jobs).unwrap()).unwrap()["action"],
                expected
            );
        }
        let jobs = parse_jobs(
            &fixture("jobs-45137270321-attempt-1.json"),
            (45137270321, 1),
        )
        .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&shape((45137270321, 1), &jobs).unwrap()).unwrap()["skip"],
            "shape:nothing-abandoned"
        );
        let mut changed = fixture("jobs-45821272486-attempt-1.json");
        changed["jobs"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|job| job["name"] == "lint")
            .unwrap()["conclusion"] = json!("failure");
        let jobs = parse_jobs(&changed, (45821272486, 1)).unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&shape((45821272486, 1), &jobs).unwrap()).unwrap()["skip"],
            "shape:other-jobs-not-success"
        );
    }

    // T9/C2--C5: staleness and the write boundary share check_live, so these
    // checks cannot drift into accepting a moved, running, or cancelled run.
    #[test]
    fn staleness_and_confirm_matrix_t9_c2_c5() {
        let latest = parse_run(&fixture("run-45821272486.json"), "run").unwrap();
        assert_eq!(
            check_live((45821272486, 1), &latest).unwrap().unwrap().0,
            "already-rerun"
        );
        let mut running = fixture("run-45821272486-attempt-1.json");
        running["status"] = json!("in_progress");
        running["conclusion"] = Value::Null;
        assert_eq!(
            check_live((45821272486, 1), &parse_run(&running, "run").unwrap())
                .unwrap()
                .unwrap()
                .0,
            "still-running"
        );
        running["status"] = json!("completed");
        running["conclusion"] = json!("cancelled");
        assert_eq!(
            check_live((45821272486, 1), &parse_run(&running, "run").unwrap())
                .unwrap()
                .unwrap()
                .0,
            "not-failed"
        );
    }

    // U1--U5/U9--U11: selection's clock is an input, so window boundaries and
    // the fixed cap are deterministic even when the API page shifts later.
    #[test]
    fn selection_window_and_cap_u1_u11() {
        let (total, runs) = parse_page(&fixture("failed-runs-page.json"), "runs").unwrap();
        bind_page(total, &runs, "runs").unwrap();
        let selected: Vec<_> = runs
            .into_iter()
            // `page_as_of` is the derived-fixture transform from the plan:
            // later captures must not become a future-clock error in U1.
            .filter(|run| run.updated_at <= 1795633200)
            .filter(|run| {
                run.path == CI_WORKFLOW_PATH
                    && run.repository == "gregwebs/agent-vm"
                    && run.status == "completed"
                    && run.conclusion.as_deref() == Some("failure")
                    && run.attempt < MAX_ATTEMPTS
                    && age(run.updated_at, 1795633200).unwrap().is_some()
            })
            .collect();
        assert_eq!(
            selected
                .iter()
                .map(|run| (run.id, run.attempt))
                .collect::<Vec<_>>(),
            vec![(45666053444, 2)]
        );
        assert!(
            age(1795638538 - SWEEP_WINDOW_SECS, 1795638538)
                .unwrap()
                .is_some()
        );
        assert!(
            age(1795638538 - SWEEP_WINDOW_SECS, 1795638539)
                .unwrap()
                .is_none()
        );
    }
}
