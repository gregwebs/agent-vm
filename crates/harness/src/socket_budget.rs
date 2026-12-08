//! Whether a state directory leaves room for the runtime's control socket.
//!
//! The runtime derives `<state>/msb-home/run/sandboxes/<24 hex>/control.sock`,
//! and the launcher refuses a path it cannot bind rather than truncating it
//! (#40). This is the harness's one measurement of that budget: `config_mounts`,
//! `persisted_network` and `egress_run` ask it before a boot, so a state dir that
//! would truncate is refused by name instead of failing a launch with a path the
//! control, not the operator, chose (#857).
//!
//! Two neighbours keep their own answer and are deliberately not routed through
//! here: `egress_launch::socket_paths` re-derives the layout from the real
//! sandbox name, and `egress_supervisor::scratch` keeps its own short root.

use std::path::Path;

/// `sockaddr_un.sun_path` is a 104-byte buffer on macOS (103 usable) and 108 on
/// Linux.
pub(crate) const SUN_PATH_USABLE: usize = if cfg!(target_os = "macos") { 103 } else { 107 };

/// The control socket the runtime derives from `state`, at the fixed length a
/// sandbox name hashes to.
fn control_socket(state: &Path) -> String {
    format!(
        "{}/msb-home/run/sandboxes/{}/control.sock",
        state.display(),
        "0".repeat(24)
    )
}

pub(crate) fn state_dir_fits(state: &Path) -> Result<(), String> {
    // Bytes, not characters: a multibyte path is measured in bytes.
    let length = control_socket(state).len();
    if length > SUN_PATH_USABLE {
        return Err(format!(
            "state directory does not fit the control socket budget ({length} > {SUN_PATH_USABLE}): {}",
            state.display()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// What the runtime adds under the state directory: the private root, the
    /// sandbox's fixed-width hashed name, and the socket leaf.
    const CONTROL_SOCKET_SUFFIX: usize = "/msb-home/run/sandboxes//control.sock".len() + 24;

    fn state_dir_of_length(length: usize) -> PathBuf {
        let base = Path::new("/tmp/s");
        let padding = length - base.as_os_str().len();
        PathBuf::from(format!("{}{}", base.display(), "s".repeat(padding)))
    }

    /// The comparison is `<=`, at the byte.
    #[test]
    fn a_state_dir_at_the_limit_fits_and_one_byte_more_does_not() {
        let limit = SUN_PATH_USABLE - CONTROL_SOCKET_SUFFIX;
        state_dir_fits(&state_dir_of_length(limit)).expect("the last state dir that fits");

        let error = state_dir_fits(&state_dir_of_length(limit + 1)).expect_err("one byte over");
        assert!(
            error.contains(&format!("{} > {SUN_PATH_USABLE}", SUN_PATH_USABLE + 1)),
            "{error}"
        );
    }

    #[test]
    fn an_ordinary_short_state_dir_fits() {
        state_dir_fits(Path::new("/tmp/pn-state")).expect("a short root");
    }
}
