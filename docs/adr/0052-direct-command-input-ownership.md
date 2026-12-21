# ADR-0052: Direct-command input ownership

## Status

Accepted.

Amended by [ADR-0092](0092-remove-project-runtime-hook.md): the project hook is removed and "Accepted bootstrap limits" is retired.

## Context

Direct launches (`agent-vm run PROGRAM` and `agent-vm -- PROGRAM`) run a guest
bootstrap that strips IPv6 nameservers, executes image seed hooks, sources
`.agent-vm.runtime.sh`, and then `exec`s `PROGRAM`. Streamed direct launches
previously lacked a stdin pipe, and sharing fd `0` across bootstrap steps
allowed hooks to consume the command's input. Using `tokio::io::stdin()` also
blocks `Runtime::drop` when a FIFO writer holds stdin open on an error path, and
unbounded buffering lets `yes | agent-vm run head -c 4` exhaust memory.

## Decision

- **Detached reader and bounded pump (`direct_input`):** Streamed direct
  launches (`DirectStream`) spawn a detached `std::thread` for blocking
  `read(2)`, a 1-slot `tokio::sync::mpsc` channel (64 KiB chunk), and a
  cancellable pump task writing `ExecStdin` frames. Because the reader thread is
  never joined, `Runtime::drop` and `process::exit` never hang on a parked stdin
  read.
- **Explicit EOF frame:** `InputChunk` rejects empty payloads. Only `close()`
  sends the empty `ExecStdin` EOF frame on host EOF. Host read errors, vanished
  reader threads, and non-`EPIPE` write errors fail the launch with status `125`
  instead of truncating input silently (`EPIPE` from early guest close preserves
  the guest's exit status).
- **Bootstrap `{ ... } </dev/null` group:** Direct streamed bootstrap wraps IPv6
  cleanup, seed hooks, `.agent-vm.runtime.sh`, and the program guard in
  `{ ... } </dev/null` before `exec -- PROGRAM ARGS...`. Using a brace group
  instead of a subshell keeps hook exports, `cd`, and `exit` intact while
  redirecting stdin only for setup and closing Bash's saved descriptor across
  `exec`.
- **Single lifecycle ownership (`stream_exec_with_cleanup`):** Owns the exec
  handle, runtime-wait future, stdin sink (`ExecEventSource::take_stdin`), and
  pump. Its `biased` select prioritizes pump results and expired
  transport-failure grace ahead of `Exited` and stdout, and every exit path
  releases resources in fixed order: stop pump (dropping sink), drop
  runtime-wait future, drop handle, then run teardown.
- **Direct PTY (`direct_pty`):** Interactive PTY direct launches (`DirectPty`)
  drive `exec_stream_with(... tty(true).stdin_pipe())` with a detached
  `std::thread` (`poll(2)` with self-pipe wakeup), bounded output queue with
  backpressure, and shared `direct_input::classify_stdin_error` `EPIPE` handling
  without patching the runtime. Forced PTY with redirected stdin fails before
  boot rather than reading `/dev/tty`.

## Alternatives

- **`tokio::io::stdin()` or unbounded buffering:** Rejected because blocking-pool
  tasks stall `Runtime::drop` and unbounded queues exhaust memory on
  early-closing guests.
- **Reserve fd `9`/`19` or use a subshell in guest bootstrap:** Rejected because
  Bash 3.2 leaks saved descriptors across setup children and subshells discard
  hook exports.
- **Deferred runtime stdin attach:** Deferred because keeping stdin outside the
  bootstrap shell process requires a runtime change.

## Consequences

- Streamed direct launches pass binary, empty, and large stdin cleanly, return
  guest exit statuses promptly on early stdin close, and exit `125` on host
  read or non-`EPIPE` transport failures.
- Launcher memory is bounded to about three chunks (192 KiB), which is also the
  maximum ahead-read loss if a process exits early while sharing stdin.
- **Accepted bootstrap limits:** Hooks must avoid file descriptors `>= 10`
  (collides with Bash's internal saved fd) and are trusted code inside the same
  shell process (`cat <&10` can still read the command's stdin).
