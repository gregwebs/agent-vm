use std::{
    cell::Cell,
    ffi::{OsStr, OsString},
    sync::{Mutex, MutexGuard, OnceLock},
};

static ENV_MUTEX: OnceLock<Mutex<()>> = OnceLock::new();

thread_local! {
    /// Guards held by the current thread. `EnvGuard` holds a `MutexGuard`, so it
    /// cannot leave the thread that made it; a thread-local count answers "does
    /// this thread hold the guard?" without touching the lock.
    static HELD: Cell<usize> = const { Cell::new(0) };
}

/// Whether the calling thread holds an [`EnvGuard`].
///
/// The process environment is global, but the guard only serialises tests that
/// take it. A test that parses argv without holding it can observe a sibling's
/// malformed launch environment, and clap's binding then rejects the value; on a
/// non-direct route that error reaches `error.exit()` and takes down the whole
/// test binary instead of failing one test. Asserted where parsing happens.
pub(crate) fn guard_held() -> bool {
    HELD.with(|held| held.get() > 0)
}

pub(crate) struct EnvGuard {
    _lock: MutexGuard<'static, ()>,
    previous: Vec<(OsString, Option<OsString>)>,
}

pub(crate) fn guard() -> EnvGuard {
    let lock = ENV_MUTEX
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    HELD.with(|held| held.set(held.get() + 1));
    EnvGuard {
        _lock: lock,
        previous: Vec::new(),
    }
}

impl EnvGuard {
    pub(crate) fn set_var(&mut self, name: &'static str, value: impl AsRef<OsStr>) {
        self.record(OsString::from(name));
        // Tests cooperate through the process-wide guard, including child spawns.
        unsafe { std::env::set_var(name, value) };
    }

    pub(crate) fn remove_var(&mut self, name: &'static str) {
        self.record(OsString::from(name));
        // Tests cooperate through the process-wide guard, including child spawns.
        unsafe { std::env::remove_var(name) };
    }

    /// Remove **every** variable the predicate accepts.
    ///
    /// A literal list cannot be complete: the launcher's own reads include a
    /// configured prefix (`AGENT_VM_*`, `XDG_*`) and the names a credential file
    /// happens to select at run time. Removing by predicate is the only reset
    /// that stays complete when a case is added, and `Drop` restores every
    /// removed name in reverse order, exactly as [`Self::remove_var`] does.
    pub(crate) fn remove_matching(&mut self, predicate: impl Fn(&str) -> bool) {
        let names: Vec<OsString> = std::env::vars_os()
            .map(|(name, _)| name)
            .filter(|name| name.to_str().is_some_and(&predicate))
            .collect();
        for name in names {
            self.record(name.clone());
            // SAFETY: as `remove_var` — the guard serialises every test that
            // touches the process environment.
            unsafe { std::env::remove_var(&name) };
        }
    }

    fn record(&mut self, name: OsString) {
        if !self.previous.iter().any(|(recorded, _)| *recorded == name) {
            let previous = std::env::var_os(&name);
            self.previous.push((name, previous));
        }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (name, previous) in self.previous.drain(..).rev() {
            // The mutex remains held until after all exact prior values are restored.
            unsafe {
                match previous {
                    Some(value) => std::env::set_var(name, value),
                    None => std::env::remove_var(name),
                }
            }
        }
        HELD.with(|held| held.set(held.get().saturating_sub(1)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guard_restores_the_prior_value_after_panic() {
        let name = "AGENT_VM_TEST_ENV_GUARD";
        let prior = std::env::var_os(name);
        let _ = std::panic::catch_unwind(|| {
            let mut env = guard();
            env.set_var(name, "temporary");
            panic!("test unwind");
        });
        assert_eq!(std::env::var_os(name), prior);
    }

    #[test]
    fn guard_serializes_mutation_restores_the_parent_and_child_snapshot() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };

        let name = "AGENT_VM_TEST_ENV_GUARD_SERIALIZATION";
        let prior = std::env::var_os(name);
        let mut first = guard();
        first.set_var(name, "canary");
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let acquired = Arc::new(AtomicBool::new(false));
        let second_acquired = Arc::clone(&acquired);
        let prior_for_second = prior.clone();
        let join = std::thread::spawn(move || {
            started_tx.send(()).unwrap();
            let _second = guard();
            second_acquired.store(true, Ordering::SeqCst);
            assert_eq!(std::env::var_os(name), prior_for_second);
        });
        started_rx.recv().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        assert!(!acquired.load(Ordering::SeqCst));
        drop(first);
        join.join().unwrap();
        let _restored = guard();
        assert_eq!(std::env::var_os(name), prior);
        let output = std::process::Command::new("sh")
            .args(["-c", &format!("printf %s \"${name}-\"")])
            .output()
            .unwrap();
        let expected = format!(
            "{}-",
            prior.as_deref().unwrap_or_default().to_string_lossy()
        );
        assert_eq!(String::from_utf8_lossy(&output.stdout), expected);
    }
}
