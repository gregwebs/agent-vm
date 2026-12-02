//! Pure-Rust, descriptor-anchored, bounded git metadata parser (#801).
//!
//! Reads `.git` (directory or `gitdir:` pointer + `commondir` + `config.worktree`),
//! `.git/config`, and `.gitmodules` directly in Rust without spawning `git`,
//! without following symlinks, without expanding `[include]`/`[includeIf]`, and
//! without walking ancestor directories above each scan root.

use std::ffi::OsStr;
use std::fs;
use std::os::fd::OwnedFd;
use std::path::{Component, Path, PathBuf};

use rustix::fs::{AtFlags, FileType, Mode, OFlags};
use rustix::io::Errno;

use super::{
    MAX_DETECTED_REPOS, MAX_GIT_METADATA_FILE_BYTES, RepoSlug, git_config_lines_within_limit,
};
use crate::git_metadata::{MAX_POINTER_BYTES, parse_pointer_bytes, resolve_lexically};
use crate::host_paths::{
    OpenNoFollowOutcome, ReadBoundedError, open_regular_no_follow_at_classified_checkpointed,
};
use crate::one_line;

const READ_ATTEMPTS: usize = 3;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DetectedRepo {
    pub(crate) slug: RepoSlug,
    pub(crate) provenance: String,
}

#[derive(Debug, Default)]
pub(crate) struct ScanResult {
    pub(crate) detected: Vec<DetectedRepo>,
    pub(crate) warnings: Vec<String>,
    /// True when more than `MAX_DETECTED_REPOS` (256) distinct GitHub repos were encountered.
    pub(crate) cap_exceeded: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IniKind {
    GitConfig,
    GitModules,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ParseLimit;

/// Scan `project_dir` and deduplicated `extra_mount_roots` for candidate GitHub
/// repository slugs.
pub(crate) fn scan_roots<'a>(
    project_dir: &Path,
    extra_mount_roots: impl IntoIterator<Item = &'a crate::mount::RepoScanRoot>,
) -> ScanResult {
    let mut result = ScanResult::default();
    scan_dir_into(project_dir, None, &mut result);
    if result.cap_exceeded {
        return result;
    }
    let project_canon = fs::canonicalize(project_dir).ok();
    for root in extra_mount_roots {
        if result.cap_exceeded {
            break;
        }
        if let (Some(project), Ok(mounted)) = (project_canon.as_ref(), root.host.canonicalize())
            && &mounted == project
        {
            continue;
        }
        scan_dir_into(&root.host, Some(&root.host), &mut result);
    }
    result
}

/// Scan a single root directory (`dir/.git` and `dir/.gitmodules`).
pub(crate) fn scan_dir(dir: &Path, label_prefix: Option<&Path>) -> ScanResult {
    let mut result = ScanResult::default();
    scan_dir_into(dir, label_prefix, &mut result);
    result
}

fn scan_dir_into(dir: &Path, label_prefix: Option<&Path>, out: &mut ScanResult) {
    let canon_dir = match fs::canonicalize(dir) {
        Ok(canon) => canon,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
        Err(error) => {
            out.warnings.push(warning_skipping(
                dir,
                &one_line::text(&error.to_string()).to_string(),
            ));
            return;
        }
    };
    let dir_fd = match rustix::fs::open(
        &canon_dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT | Errno::NOTDIR) => return,
        Err(Errno::LOOP) => {
            out.warnings
                .push(warning_skipping(dir, "symbolic links are not followed"));
            return;
        }
        Err(error) => {
            out.warnings.push(warning_skipping(
                dir,
                &one_line::text(&error.to_string()).to_string(),
            ));
            return;
        }
    };

    scan_dot_git(&dir_fd, &canon_dir, dir, label_prefix, out);
    if out.cap_exceeded {
        return;
    }
    scan_gitmodules(&dir_fd, dir, label_prefix, out);
}

fn scan_dot_git(
    dir_fd: &OwnedFd,
    canon_dir: &Path,
    display_root: &Path,
    label_prefix: Option<&Path>,
    out: &mut ScanResult,
) {
    let dot_git_display = display_root.join(".git");
    let stat = match rustix::fs::statat(dir_fd, OsStr::new(".git"), AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => stat,
        Err(Errno::NOENT) => return,
        Err(error) => {
            out.warnings.push(warning_skipping(
                &dot_git_display,
                &one_line::text(&error.to_string()).to_string(),
            ));
            return;
        }
    };
    let kind = FileType::from_raw_mode(stat.st_mode);
    match kind {
        FileType::Symlink => {
            out.warnings.push(warning_skipping(
                &dot_git_display,
                "symbolic links are not followed",
            ));
        }
        FileType::Directory => {
            let git_fd = match rustix::fs::openat(
                dir_fd,
                OsStr::new(".git"),
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                Ok(fd) => fd,
                Err(Errno::LOOP) => {
                    out.warnings.push(warning_skipping(
                        &dot_git_display,
                        "symbolic links are not followed",
                    ));
                    return;
                }
                Err(error) => {
                    out.warnings.push(warning_skipping(
                        &dot_git_display,
                        &one_line::text(&error.to_string()).to_string(),
                    ));
                    return;
                }
            };
            let source_label = label_in(label_prefix, ".git/config");
            scan_config_at(
                &git_fd,
                OsStr::new("config"),
                &dot_git_display.join("config"),
                &source_label,
                out,
            );
        }
        FileType::RegularFile => {
            let bytes = match read_regular_at(
                dir_fd,
                OsStr::new(".git"),
                &dot_git_display,
                MAX_POINTER_BYTES,
            ) {
                Ok(Some(bytes)) => bytes,
                Ok(None) => return,
                Err(reason) => {
                    out.warnings
                        .push(warning_skipping(&dot_git_display, &reason));
                    return;
                }
            };
            let Some(pointer) = parse_pointer_bytes(&bytes, b"gitdir: ") else {
                out.warnings.push(warning_skipping(
                    &dot_git_display,
                    "malformed gitdir pointer",
                ));
                return;
            };
            let Some(resolved_gitdir) = resolve_lexically(canon_dir, pointer) else {
                out.warnings.push(warning_skipping(
                    &dot_git_display,
                    "gitdir pointer escapes /",
                ));
                return;
            };
            let gitdir_fd = match open_dir_no_follow_components(canon_dir, &resolved_gitdir) {
                Ok(fd) => fd,
                Err(reason) => {
                    out.warnings
                        .push(warning_skipping(&resolved_gitdir, &reason));
                    return;
                }
            };

            let commondir_display = resolved_gitdir.join("commondir");
            match read_regular_at(
                &gitdir_fd,
                OsStr::new("commondir"),
                &commondir_display,
                MAX_POINTER_BYTES,
            ) {
                Ok(Some(common_bytes)) => {
                    let Some(common_rel) = parse_pointer_bytes(&common_bytes, b"") else {
                        out.warnings.push(warning_skipping(
                            &commondir_display,
                            "malformed commondir pointer",
                        ));
                        return;
                    };
                    let Some(resolved_common) = resolve_lexically(&resolved_gitdir, common_rel)
                    else {
                        out.warnings.push(warning_skipping(
                            &commondir_display,
                            "commondir pointer escapes /",
                        ));
                        return;
                    };
                    let common_fd =
                        match open_dir_no_follow_components(&resolved_gitdir, &resolved_common) {
                            Ok(fd) => fd,
                            Err(reason) => {
                                out.warnings
                                    .push(warning_skipping(&resolved_common, &reason));
                                return;
                            }
                        };
                    let common_label = label_in(label_prefix, ".git/config (worktree commondir)");
                    scan_config_at(
                        &common_fd,
                        OsStr::new("config"),
                        &resolved_common.join("config"),
                        &common_label,
                        out,
                    );
                    if out.cap_exceeded {
                        return;
                    }
                    let worktree_label = label_in(label_prefix, "config.worktree");
                    scan_config_at(
                        &gitdir_fd,
                        OsStr::new("config.worktree"),
                        &resolved_gitdir.join("config.worktree"),
                        &worktree_label,
                        out,
                    );
                }
                Ok(None) => {
                    let label = label_in(label_prefix, ".git/config");
                    scan_config_at(
                        &gitdir_fd,
                        OsStr::new("config"),
                        &resolved_gitdir.join("config"),
                        &label,
                        out,
                    );
                }
                Err(reason) => {
                    out.warnings
                        .push(warning_skipping(&commondir_display, &reason));
                }
            }
        }
        _ => {
            out.warnings.push(warning_skipping(
                &dot_git_display,
                "not a regular file or directory",
            ));
        }
    }
}

fn scan_gitmodules(
    dir_fd: &OwnedFd,
    display_root: &Path,
    label_prefix: Option<&Path>,
    out: &mut ScanResult,
) {
    let gitmodules_path = display_root.join(".gitmodules");
    let bytes = match read_regular_at(
        dir_fd,
        OsStr::new(".gitmodules"),
        &gitmodules_path,
        MAX_GIT_METADATA_FILE_BYTES,
    ) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return,
        Err(reason) => {
            out.warnings
                .push(warning_skipping(&gitmodules_path, &reason));
            return;
        }
    };
    let entries = match parse_git_ini_urls(&bytes, IniKind::GitModules) {
        Ok(entries) => entries,
        Err(ParseLimit) => {
            out.warnings.push(warning_skipping(
                &gitmodules_path,
                "exceeds maximum git config line count",
            ));
            return;
        }
    };
    let source_label = label_in(label_prefix, ".gitmodules");
    collect_urls(entries, "submodule", &source_label, out);
}

fn scan_config_at(
    dir_fd: &OwnedFd,
    name: &OsStr,
    display_path: &Path,
    source_label: &str,
    out: &mut ScanResult,
) {
    let bytes = match read_regular_at(dir_fd, name, display_path, MAX_GIT_METADATA_FILE_BYTES) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return,
        Err(reason) => {
            out.warnings.push(warning_skipping(display_path, &reason));
            return;
        }
    };
    let entries = match parse_git_ini_urls(&bytes, IniKind::GitConfig) {
        Ok(entries) => entries,
        Err(ParseLimit) => {
            out.warnings.push(warning_skipping(
                display_path,
                "exceeds maximum git config line count",
            ));
            return;
        }
    };
    collect_urls(entries, "remote", source_label, out);
}

fn collect_urls(
    entries: Vec<(String, String)>,
    entry_kind: &str,
    source_label: &str,
    out: &mut ScanResult,
) {
    for (subsection, url) in entries {
        let Some(slug) = parse_github_slug(&url) else {
            continue;
        };
        if out.detected.iter().any(|existing| existing.slug == slug) {
            continue;
        }
        if out.detected.len() >= MAX_DETECTED_REPOS {
            out.cap_exceeded = true;
            return;
        }
        let clean_sub = one_line::text(&subsection).to_string();
        let provenance = format!("{entry_kind} \"{clean_sub}\" in {source_label}");
        out.detected.push(DetectedRepo { slug, provenance });
    }
}

fn label_in(prefix: Option<&Path>, suffix: &str) -> String {
    match prefix {
        Some(path) => format!("{}/{suffix}", one_line::path(path)),
        None => suffix.to_owned(),
    }
}

fn warning_skipping(path: &Path, reason: &str) -> String {
    format!(
        "warning: skipping {}: {}",
        one_line::quoted_path(path),
        one_line::text(reason)
    )
}

/// Walk `resolved` component-wise with `O_NOFOLLOW | O_DIRECTORY`, anchoring at
/// the longest canonical prefix shared with `anchor_canon` (or `/` if none).
fn open_dir_no_follow_components(anchor_canon: &Path, resolved: &Path) -> Result<OwnedFd, String> {
    let anchor_parts = normal_components(anchor_canon)?;
    let resolved_parts = normal_components(resolved)?;
    let common_len = anchor_parts
        .iter()
        .zip(resolved_parts.iter())
        .take_while(|(a, b)| a == b)
        .count();

    let mut start_path = PathBuf::from("/");
    for part in &resolved_parts[..common_len] {
        start_path.push(part);
    }
    let mut cur = rustix::fs::open(
        &start_path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(classify_dir_open_errno)?;

    for part in &resolved_parts[common_len..] {
        cur = rustix::fs::openat(
            &cur,
            *part,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(classify_dir_open_errno)?;
    }
    Ok(cur)
}

fn normal_components(path: &Path) -> Result<Vec<&OsStr>, String> {
    let mut parts = Vec::new();
    for component in path.components() {
        match component {
            Component::RootDir => {}
            Component::Normal(part) => parts.push(part),
            Component::CurDir | Component::ParentDir | Component::Prefix(_) => {
                return Err("non-canonical path component".to_owned());
            }
        }
    }
    Ok(parts)
}

fn classify_dir_open_errno(error: Errno) -> String {
    match error {
        Errno::LOOP => "symbolic links are not followed".to_owned(),
        Errno::NOTDIR => "not a directory".to_owned(),
        Errno::NOENT => "directory does not exist".to_owned(),
        other => one_line::text(&other.to_string()).to_string(),
    }
}

fn read_regular_at(
    dir_fd: &OwnedFd,
    name: &OsStr,
    display_path: &Path,
    max_bytes: u64,
) -> Result<Option<Vec<u8>>, String> {
    for _ in 0..READ_ATTEMPTS {
        let opened = match open_regular_no_follow_at_classified_checkpointed(
            dir_fd,
            name,
            display_path,
            || {},
            || {},
        )
        .map_err(|error| one_line::text(&format!("{error:#}")).to_string())?
        {
            OpenNoFollowOutcome::File(opened) => opened,
            OpenNoFollowOutcome::Symlink => {
                return Err("symbolic links are not followed".to_owned());
            }
            OpenNoFollowOutcome::NotRegular(kind) => {
                return Err(format!("not a regular file ({kind:?})"));
            }
            OpenNoFollowOutcome::NotFound => return Ok(None),
        };
        if opened.facts().nlink == 0 {
            continue;
        }
        return match opened.read_bounded_classified(max_bytes) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(ReadBoundedError::TooLarge) => Err(format!("exceeds {max_bytes} byte limit")),
            Err(ReadBoundedError::Io(error)) => {
                Err(one_line::text(&format!("{error:#}")).to_string())
            }
        };
    }
    Err("file kept changing while being read".to_owned())
}

/// Extract `(subsection, url)` entries from a `.git/config` or `.gitmodules`
/// buffer without spawning `git` and without following `[include]` / `[includeIf]`.
fn parse_git_ini_urls(bytes: &[u8], kind: IniKind) -> Result<Vec<(String, String)>, ParseLimit> {
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let mut pos: usize = 0;
    let mut line_count: usize = 0;
    let mut current_section: Option<(String, Option<String>)> = None;
    let mut out = Vec::new();

    while let Some(line) = next_physical_line(bytes, &mut pos, &mut line_count)? {
        let mut rest = skip_hspace(line);
        while !rest.is_empty() {
            if rest[0] == b'#' || rest[0] == b';' {
                break;
            }
            if rest[0] == b'[' {
                match parse_section_header(rest) {
                    Some((section, subsection, after)) => {
                        current_section = Some((section, subsection));
                        rest = skip_hspace(after);
                        continue;
                    }
                    None => {
                        current_section = None;
                        break;
                    }
                }
            }

            let Some((key, after_key)) = parse_key_name(rest) else {
                break;
            };
            let after_ws = skip_hspace(after_key);
            if after_ws.is_empty() || after_ws[0] == b'#' || after_ws[0] == b';' {
                // Implicit boolean key without `=`.
                break;
            }
            if after_ws[0] != b'=' {
                break;
            }
            let val_start = skip_hspace(&after_ws[1..]);
            let Some(val) = parse_value(val_start, bytes, &mut pos, &mut line_count)? else {
                break;
            };

            if let Some((sec, Some(sub))) = &current_section {
                let wanted = match kind {
                    IniKind::GitConfig => {
                        sec == "remote"
                            && (key.eq_ignore_ascii_case("url")
                                || key.eq_ignore_ascii_case("pushurl"))
                    }
                    IniKind::GitModules => sec == "submodule" && key.eq_ignore_ascii_case("url"),
                };
                if wanted && !val.is_empty() {
                    out.push((sub.clone(), val));
                }
            }
            break;
        }
    }

    Ok(out)
}

fn next_physical_line<'a>(
    bytes: &'a [u8],
    pos: &mut usize,
    line_count: &mut usize,
) -> Result<Option<&'a [u8]>, ParseLimit> {
    if *pos >= bytes.len() {
        return Ok(None);
    }
    *line_count += 1;
    if !git_config_lines_within_limit(*line_count) {
        return Err(ParseLimit);
    }
    let start = *pos;
    let rel_end = bytes[start..]
        .iter()
        .position(|&b| b == b'\n')
        .unwrap_or(bytes.len() - start);
    let end = start + rel_end;
    *pos = if end < bytes.len() { end + 1 } else { end };
    let line = bytes[start..end]
        .strip_suffix(b"\r")
        .unwrap_or(&bytes[start..end]);
    Ok(Some(line))
}

fn skip_hspace(mut bytes: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = bytes {
        bytes = rest;
    }
    bytes
}

fn parse_section_header(line: &[u8]) -> Option<(String, Option<String>, &[u8])> {
    let mut rest = line.strip_prefix(b"[")?;
    let sec_len = rest
        .iter()
        .take_while(|&&b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        .count();
    if sec_len == 0 {
        return None;
    }
    let sec_raw = std::str::from_utf8(&rest[..sec_len]).ok()?;
    rest = skip_hspace(&rest[sec_len..]);
    if rest.starts_with(b"\"") {
        rest = &rest[1..];
        let mut sub_bytes = Vec::new();
        let mut closed = false;
        let mut idx = 0;
        while idx < rest.len() {
            match rest[idx] {
                b'"' => {
                    closed = true;
                    idx += 1;
                    break;
                }
                b'\\' => {
                    idx += 1;
                    if idx >= rest.len() {
                        return None;
                    }
                    sub_bytes.push(rest[idx]);
                    idx += 1;
                }
                b'\n' | b'\r' => return None,
                b => {
                    sub_bytes.push(b);
                    idx += 1;
                }
            }
        }
        if !closed {
            return None;
        }
        let after_quote = skip_hspace(&rest[idx..]);
        let after_bracket = after_quote.strip_prefix(b"]")?;
        let sub = String::from_utf8(sub_bytes).ok()?;
        Some((sec_raw.to_ascii_lowercase(), Some(sub), after_bracket))
    } else if let Some(after_bracket) = rest.strip_prefix(b"]") {
        if let Some((sec, sub)) = sec_raw.split_once('.') {
            Some((
                sec.to_ascii_lowercase(),
                Some(sub.to_ascii_lowercase()),
                after_bracket,
            ))
        } else {
            Some((sec_raw.to_ascii_lowercase(), None, after_bracket))
        }
    } else {
        None
    }
}

fn parse_key_name(line: &[u8]) -> Option<(&str, &[u8])> {
    let first = *line.first()?;
    if !first.is_ascii_alphabetic() {
        return None;
    }
    let len = line
        .iter()
        .take_while(|&&b| b.is_ascii_alphanumeric() || b == b'-')
        .count();
    let key = std::str::from_utf8(&line[..len]).ok()?;
    Some((key, &line[len..]))
}

fn parse_value(
    initial: &[u8],
    all_bytes: &[u8],
    pos: &mut usize,
    line_count: &mut usize,
) -> Result<Option<String>, ParseLimit> {
    let mut segment = initial;
    let mut in_quotes = false;
    let mut out = Vec::new();
    let mut trailing_unquoted_ws = 0_usize;

    loop {
        let mut idx = 0;
        let mut continued = false;
        while idx < segment.len() {
            let b = segment[idx];
            if in_quotes {
                match b {
                    b'"' => {
                        in_quotes = false;
                        trailing_unquoted_ws = 0;
                        idx += 1;
                    }
                    b'\\' => {
                        if idx + 1 == segment.len() {
                            continued = true;
                            break;
                        }
                        out.push(unescape_git_char(segment[idx + 1]));
                        trailing_unquoted_ws = 0;
                        idx += 2;
                    }
                    other => {
                        out.push(other);
                        trailing_unquoted_ws = 0;
                        idx += 1;
                    }
                }
            } else {
                match b {
                    b'"' => {
                        in_quotes = true;
                        trailing_unquoted_ws = 0;
                        idx += 1;
                    }
                    b'#' | b';' => {
                        break;
                    }
                    b' ' | b'\t' => {
                        out.push(b);
                        trailing_unquoted_ws += 1;
                        idx += 1;
                    }
                    b'\\' => {
                        if idx + 1 == segment.len() {
                            continued = true;
                            break;
                        }
                        out.push(unescape_git_char(segment[idx + 1]));
                        trailing_unquoted_ws = 0;
                        idx += 2;
                    }
                    other => {
                        out.push(other);
                        trailing_unquoted_ws = 0;
                        idx += 1;
                    }
                }
            }
        }
        if continued {
            if let Some(next_line) = next_physical_line(all_bytes, pos, line_count)? {
                segment = next_line;
                continue;
            }
            return Ok(None);
        }
        break;
    }

    if in_quotes {
        return Ok(None);
    }
    let keep = out.len().saturating_sub(trailing_unquoted_ws);
    out.truncate(keep);
    Ok(String::from_utf8(out).ok())
}

fn unescape_git_char(b: u8) -> u8 {
    match b {
        b'n' => b'\n',
        b't' => b'\t',
        b'b' => 0x08,
        other => other,
    }
}

/// Extract a validated `owner/repo` slug from a GitHub remote or submodule URL.
pub(crate) fn parse_github_slug(url: &str) -> Option<RepoSlug> {
    if url.contains("://") {
        let parsed = url::Url::parse(url).ok()?;
        match parsed.scheme() {
            "https" | "http" | "ssh" | "git" | "git+ssh" | "git+https" => {}
            _ => return None,
        }
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return None;
        }
        let host = parsed.host_str()?;
        let host = host.strip_suffix('.').unwrap_or(host);
        if !host.eq_ignore_ascii_case("github.com") {
            return None;
        }
        let trimmed = parsed.path().strip_prefix('/')?;
        return extract_owner_repo(trimmed);
    }

    let (user_host, path) = url.split_once(':')?;
    let (user, host) = user_host.split_once('@')?;
    if user.is_empty()
        || user
            .bytes()
            .any(|b| b == b'/' || b == b'@' || b.is_ascii_whitespace())
    {
        return None;
    }
    let host = host.strip_suffix('.').unwrap_or(host);
    if !host.eq_ignore_ascii_case("github.com") {
        return None;
    }
    if path.contains('?') || path.contains('#') {
        return None;
    }
    extract_owner_repo(path.trim_start_matches('/'))
}

fn extract_owner_repo(path_after_slash: &str) -> Option<RepoSlug> {
    let mut parts = path_after_slash.split('/');
    let owner = parts.next()?;
    let repo_raw = parts.next()?;
    let repo = repo_raw.strip_suffix(".git").unwrap_or(repo_raw);
    RepoSlug::parse(&format!("{owner}/{repo}")).ok()
}
