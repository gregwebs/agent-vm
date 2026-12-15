//! Guest paths the runtime tmpfs-mounts at boot.
//!
//! Shared, via `#[path]`, between the runtime (`launch_mounts.rs`, `mount.rs`,
//! `git_metadata.rs`) and the boot-free test harness (`tests/support/mod.rs`)
//! so the harness's "is this project root off tmpfs?" precondition can never
//! drift from the runtime's actual remap policy. Keep this module std-only and
//! test-module-free: `#[path]` collects any `#[cfg(test)]` module here into
//! every integration test binary. Integration tests link the `agent-vm` binary,
//! which exposes no library, so a plain `pub` item could not reach them.

use std::path::Path;

/// Paths that the guest will tmpfs-mount at boot, wiping anything our
/// `patch` builder baked into the rootfs underneath them. We refuse to mirror
/// a host project rooted here and fall back to `/workspace` instead.
pub(crate) const TMPFS_GUEST_PREFIXES: &[&str] = &["/tmp", "/run", "/dev/shm", "/var/run"];

/// Whether the guest can safely mirror a path: a path under one of the guest's
/// tmpfs mounts would be wiped at boot, so `resolve_project_guest_path` falls
/// back to `/workspace` there. `pub(crate)` because `git_metadata` asks the same
/// question about a Git metadata directory (#535) instead of restating the
/// prefix list.
pub(crate) fn guest_path_is_safe(project: &Path) -> bool {
    let s = match project.to_str() {
        Some(s) => s,
        None => return false,
    };
    !TMPFS_GUEST_PREFIXES
        .iter()
        .any(|p| s == *p || s.starts_with(&format!("{p}/")))
}

/// Whether `s` can be carried into the guest as a mount point at all.
///
/// Mount specs travel via the boot-params side channel, framed as
/// `KEY\tVALUE\n` lines. That transport is byte-transparent for everything
/// except a control character — a TAB or newline in the path would break
/// the framing, and other control bytes have no business in a mount point.
/// Such a path can't be mirrored and falls back to `/workspace`.
pub(crate) fn guest_path_is_mountable(s: &str) -> bool {
    !s.chars().any(|c| c.is_control())
}
