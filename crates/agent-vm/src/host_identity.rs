//! Host-side git identity and host-credential snapshot I/O.
//!
//! [`HostGitIdentity`] and [`HostCredsSnapshot`] are host facts, not launch
//! decisions, so they live here instead of in `secrets`. Production
//! discovery keeps its 24h cache, `gh api user` call, `git config --global`
//! fallback and placeholder rejection; [`SystemHost`](crate::host_environment::SystemHost)
//! delegates to it unchanged.
//!
//! Snapshot paths resolve through the shared host-credential location constants
//! in [`crate::host_credential`], preserving the same `$HOME` lookup and file
//! set as before. `gh auth token` subprocess capture stays in `secrets.rs`; it
//! is deliberately outside the #871 host interface.

use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::host_credential::{
    ANTHROPIC_HOST_CREDENTIAL_FILE, OPENAI_HOST_CREDENTIAL_FILE, OPENCODE_HOST_CREDENTIAL_FILE,
    host_home_credential_path,
};
use crate::host_paths::{
    MAX_HOST_CREDENTIAL_FILE_BYTES, atomic_write, read_bounded_regular_file, state_root,
};

/// SHA-256 of each host credential file at launcher start. Compared
/// after the sandbox exits to flag unexpected mutations — the Phase 4
/// refresh hook may legitimately rewrite these files; anything else
/// touching them is a smell. See `verify_snapshot`.
#[derive(Debug, Default, Clone)]
pub struct HostCredsSnapshot {
    pub claude: Option<(PathBuf, String)>,
    pub codex: Option<(PathBuf, String)>,
    pub opencode: Option<(PathBuf, String)>,
}

/// Author identity to bake into the guest's `~/.gitconfig` so commits
/// made *inside* the VM are attributed to the real user, not the
/// `agent-vm` placeholder. Resolved from the host by
/// [`system_git_identity`].
#[derive(Debug, Clone)]
pub struct HostGitIdentity {
    pub name: String,
    pub email: String,
    /// gh login (e.g. `evgeny-boger`). Used to populate
    /// `gh-config/hosts.yml` `user:` field — kept distinct from `name`
    /// because gh's local `user:` is a *login*, not a display name.
    /// `None` when the identity came from host gitconfig fallback.
    pub gh_login: Option<String>,
}

/// Best-effort discovery of the user's git author identity *from the
/// host*. Tries `gh api user` first (most reliable — bypasses any
/// host-side `git config user.*` that itself was left behind by a
/// previous nested agent-vm). Falls back to the host's `git config
/// --global user.name/email` if gh isn't available.
///
/// Returns `None` if neither source yields a usable identity; in that
/// case the guest gitconfig is written without a `[user]` section,
/// which makes git refuse to commit rather than silently attribute to
/// `agent-vm`.
pub(crate) fn system_git_identity() -> Option<HostGitIdentity> {
    // `gh api user` is an HTTPS round-trip to api.github.com that costs
    // ~0.3–1.3s and runs on the *pre-boot critical path* of every
    // launch — yet the answer (your name/email/login) almost never
    // changes. Cache the resolved identity with a short TTL so only the
    // first launch in the window pays the network cost; subsequent
    // launches resolve it instantly. The cache holds only display-level
    // strings (already validated by `is_config_safe`), never tokens.
    if let Some(id) = read_identity_cache() {
        return Some(id);
    }
    let id = gh_api_user_identity().or_else(host_git_config_identity);
    if let Some(ref id) = id {
        write_identity_cache(id);
    }
    id
}

/// TTL for the cached host git identity. Long enough to take the
/// `gh api user` round-trip off essentially every launch, short enough
/// that switching `gh` accounts / editing `git config user.*` is
/// reflected the same day.
const GIT_IDENTITY_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(24 * 3600);

fn identity_cache_path() -> Option<PathBuf> {
    // A misconfigured state root fails the launch before this cache is read, so
    // `ok()?` here only means "do not cache the identity this time".
    Some(
        state_root()
            .ok()
            .flatten()?
            .join("cache")
            .join("host-git-identity"),
    )
}

/// Read the cached identity if present and fresher than
/// [`GIT_IDENTITY_CACHE_TTL`]. Re-validates with [`is_config_safe`] so a
/// tampered cache file can't smuggle gitconfig sections into the guest.
fn read_identity_cache() -> Option<HostGitIdentity> {
    let p = identity_cache_path()?;
    let age = std::fs::metadata(&p)
        .ok()?
        .modified()
        .ok()?
        .elapsed()
        .ok()?;
    if age > GIT_IDENTITY_CACHE_TTL {
        return None;
    }
    let data = std::fs::read_to_string(&p).ok()?;
    let mut lines = data.lines();
    let name = lines.next()?.to_string();
    let email = lines.next()?.to_string();
    let gh = lines.next().unwrap_or("");
    if name.is_empty() || email.is_empty() || !is_config_safe(&name) || !is_config_safe(&email) {
        return None;
    }
    Some(HostGitIdentity {
        name,
        email,
        gh_login: (!gh.is_empty()).then(|| gh.to_string()),
    })
}

/// Persist the resolved identity (best-effort; cache misses are cheap).
fn write_identity_cache(id: &HostGitIdentity) {
    let Some(p) = identity_cache_path() else {
        return;
    };
    if let Some(parent) = p.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let body = format!(
        "{}\n{}\n{}\n",
        id.name,
        id.email,
        id.gh_login.as_deref().unwrap_or("")
    );
    let _ = atomic_write(&p, body.as_bytes(), 0o600);
}

/// Cap on how long we'll wait for `gh api user`. The call is an HTTPS
/// round-trip to api.github.com; on a flaky network gh's own retries
/// can stall launch for tens of seconds with no progress output, so
/// we bound it tightly and fall through to the local gitconfig.
const GH_API_USER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

/// Run `gh api user` on the host and parse the response. Bounded by
/// [`GH_API_USER_TIMEOUT`] — if gh hangs (offline, captive portal,
/// hung credential helper) we abandon and let the caller fall back
/// to host gitconfig.
fn gh_api_user_identity() -> Option<HostGitIdentity> {
    let cmd = std::process::Command::new("gh");
    let out = spawn_with_timeout(cmd, &["api", "user"], GH_API_USER_TIMEOUT)?;
    if !out.status.success() {
        return None;
    }
    parse_gh_user_json(&out.stdout)
}

/// Spawn a subprocess with stdin closed and stdout/stderr piped, then
/// wait up to `timeout` for completion. On timeout, send SIGKILL by
/// pid and return None; the reader thread will observe child exit
/// and clean up its end.
///
/// Returns `None` if spawn fails, the process can't be waited on, or
/// the timeout elapses.
fn spawn_with_timeout(
    mut cmd: std::process::Command,
    args: &[&str],
    timeout: std::time::Duration,
) -> Option<std::process::Output> {
    use std::sync::mpsc;
    cmd.args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let child = cmd.spawn().ok()?;
    let pid = child.id();
    let (tx, rx) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        // `wait_with_output` consumes the child; if the outer thread
        // hit timeout and killed pid, this returns promptly.
        let _ = tx.send(child.wait_with_output());
    });
    match rx.recv_timeout(timeout) {
        Ok(Ok(out)) => Some(out),
        _ => {
            // Best-effort kill. PID reuse window is microseconds; the
            // child we just spawned is overwhelmingly the right one.
            #[cfg(unix)]
            unsafe {
                libc::kill(pid as libc::pid_t, libc::SIGKILL);
            }
            None
        }
    }
}

/// Pure parser for the `gh api user` JSON response. Split out so it
/// can be unit-tested against representative GitHub payloads (public
/// email, hidden email, missing name, …) without spawning `gh`.
pub(crate) fn parse_gh_user_json(bytes: &[u8]) -> Option<HostGitIdentity> {
    let json: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let login_raw = json.get("login")?.as_str()?.trim();
    if !is_valid_gh_login(login_raw) {
        return None;
    }
    let login = login_raw.to_string();
    // GitHub user ids are u64 on the wire; `as_u64` handles the full
    // range (an i64/2^53 reading would truncate large ids). Used to synthesize
    // the noreply email when `email` is private.
    let id = json.get("id").and_then(|v| v.as_u64());
    let name_raw = json
        .get("name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(login_raw);
    if !is_config_safe(name_raw) {
        return None;
    }
    // GitHub returns `email: null` when the user has email privacy on.
    // The `<id>+<login>@users.noreply.github.com` form is the
    // canonical no-leak address GitHub itself recommends for commits.
    let email_raw_owned: String = match json.get("email").and_then(|v| v.as_str()) {
        Some(s) if !s.trim().is_empty() => s.trim().to_string(),
        _ => format!("{}+{}@users.noreply.github.com", id?, login_raw),
    };
    if !is_config_safe(&email_raw_owned) {
        return None;
    }
    Some(HostGitIdentity {
        name: name_raw.to_string(),
        email: email_raw_owned,
        gh_login: Some(login),
    })
}

/// Fallback: read `user.name`/`user.email` from the host's
/// `~/.gitconfig`. Filters out the very placeholder this module
/// previously wrote (the nested-agent-vm case): without the filter,
/// a VM-inside-a-VM would inherit `agent-vm`/`agent-vm@msb.local`
/// transitively, defeating the fix.
fn host_git_config_identity() -> Option<HostGitIdentity> {
    let name = git_global_value("user.name")?;
    let email = git_global_value("user.email")?;
    if name == "agent-vm" && email == "agent-vm@msb.local" {
        return None;
    }
    // Same gitconfig-injection guard as the gh path — host gitconfig
    // is normally clean, but a poisoned `~/.gitconfig` (or a value
    // surreptitiously set by another tool) shouldn't be able to
    // smuggle in new sections via `\n[core]…`.
    if !is_config_safe(&name) || !is_config_safe(&email) {
        return None;
    }
    Some(HostGitIdentity {
        name,
        email,
        gh_login: None,
    })
}

fn git_global_value(key: &str) -> Option<String> {
    let cmd = std::process::Command::new("git");
    // Local read on the host gitconfig — a 1s timeout is generous
    // even on slow disks, and bounds the worst case if git itself
    // hangs (e.g. a `core.editor` hook misbehaving in a credential
    // helper triggered by config read).
    let out = spawn_with_timeout(
        cmd,
        &["config", "--global", "--get", key],
        std::time::Duration::from_secs(1),
    )?;
    if !out.status.success() {
        return None;
    }
    // Git config values are byte strings — a user.name in Latin-1 or
    // any non-UTF-8 encoding (legitimate on legacy dev boxes) would
    // make a strict `from_utf8` return None and drop the identity.
    // Lossy decode preserves the value; downstream `is_config_safe`
    // still rejects control chars.
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if s.is_empty() { None } else { Some(s) }
}

/// True iff `s` is safe to interpolate into a gitconfig value or YAML
/// scalar without escaping. We reject any ASCII control character —
/// in particular `\n`/`\r`, which would terminate the current value
/// and allow injection of a new gitconfig section / hosts.yml field.
/// Tab is also rejected since gitconfig uses leading-tab as the
/// key/value indent and we'd rather refuse than confuse the parser.
///
/// This is intentionally conservative — printable unicode (including
/// `[`, `]`, `=`, quotes, non-ASCII) is allowed, because those are
/// harmless inside a `key = VALUE` line whose terminator is a
/// newline.
pub(crate) fn is_config_safe(s: &str) -> bool {
    !s.is_empty() && !s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

/// GitHub logins are constrained to `[A-Za-z0-9-]`, max 39 chars, no
/// leading/trailing hyphen. We enforce that before interpolating the
/// login into `hosts.yml` (or the noreply email), so a future API
/// surprise can't smuggle in a colon, newline, or other YAML-breaking
/// character.
pub(crate) fn is_valid_gh_login(s: &str) -> bool {
    if s.is_empty() || s.len() > 39 || s.starts_with('-') || s.ends_with('-') {
        return false;
    }
    s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// SHA-256 the three host credential files. Files that don't exist or
/// can't be read are recorded as `None` — only files that successfully
/// hash become anchors for [`verify_snapshot`].
pub fn snapshot_host_creds() -> HostCredsSnapshot {
    HostCredsSnapshot {
        claude: host_home_credential_path(ANTHROPIC_HOST_CREDENTIAL_FILE)
            .and_then(|p| hash_file(&p).map(|h| (p, h))),
        codex: host_home_credential_path(OPENAI_HOST_CREDENTIAL_FILE)
            .and_then(|p| hash_file(&p).map(|h| (p, h))),
        opencode: host_home_credential_path(OPENCODE_HOST_CREDENTIAL_FILE)
            .and_then(|p| hash_file(&p).map(|h| (p, h))),
    }
}

/// Diff the saved [`HostCredsSnapshot`] against the current file
/// state. Emits a one-line summary to stderr listing the host cred
/// files that mutated during the session — the Phase 4 OAuth refresh
/// hook may legitimately rewrite them, but any other mutation is
/// worth surfacing. Non-fatal.
pub fn verify_snapshot(before: &HostCredsSnapshot) {
    let mut changed: Vec<&str> = Vec::new();
    for (label, entry) in [
        ("claude", &before.claude),
        ("codex", &before.codex),
        ("opencode", &before.opencode),
    ] {
        if let Some((path, before_hash)) = entry {
            let now = hash_file(path);
            match now.as_deref() {
                Some(after) if after == before_hash => {}
                Some(_) => changed.push(label),
                None => changed.push(label), // disappeared
            }
        }
    }
    if !changed.is_empty() {
        // A `Drop` impl (`SnapshotGuard` in launch_credentials/provisioning.rs) has nowhere to propagate
        // to and must never panic — which `eprintln` does on a stderr write
        // error, converting a clean launch failure back into an abrupt
        // exit-101 panic instead (issue #70). This safety-net notice is
        // best-effort by construction.
        use std::io::Write as _;
        let _ = writeln!(
            std::io::stderr(),
            "==> host credential file(s) changed during sandbox: {} (expected only on Phase 4 OAuth refresh; investigate if you didn't trigger one)",
            changed.join(", "),
        );
    }
}

pub(crate) fn hash_file(path: &Path) -> Option<String> {
    let bytes = read_bounded_regular_file(path, MAX_HOST_CREDENTIAL_FILE_BYTES).ok()?;
    let mut h = Sha256::new();
    h.update(&bytes);
    let digest = h.finalize();
    Some(digest.iter().map(|b| format!("{b:02x}")).collect())
}
