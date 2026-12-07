# Direct commands

Run a guest executable without a catalog entry:

```
agent-vm [launch options] run PROGRAM [ARG...]
agent-vm [launch options] -- PROGRAM [ARG...]
```

Both spellings are the same route: they execute exactly the program and argv you
write. Nothing about a same-named catalog tool is used — no command, default
`args`, `env`, credentials, network requests, transitive tools or declared
`persist`. `agent-vm [launch options] -- PROGRAM` consumes only that one
top-level separator.

Arguments are literal. No expansion, word splitting, globbing or deduplication
happens, and empty arguments are preserved:

```
agent-vm run printf '%s\n' '$HOME'   # prints the literal text $HOME
agent-vm run bash -c 'echo $HOME'    # shell syntax needs an explicit shell
agent-vm run make test -- --verbose --help   # --help belongs to make
```

`run` itself takes no options and has no help flag, so `run --help` is the
guest program `--help`; use `agent-vm help run` for the runner's help. A
non-Unicode argument is rejected with its position and never replaced; an absent
or empty PROGRAM is a usage error (status 2) before anything boots.

**Statuses.** The program's own status is passed through, including a nonzero or
reserved-looking one. The direct route adds only its own failures:

| status | meaning |
|---|---|
| 127 | the executable is absent from the effective guest `PATH` (also: a bare name that resolves to a *directory*, which `type -P` does not treat as an executable) |
| 126 | the path exists but is not executable, or a directory named by path |
| 128 + N | the guest reported that signal N killed it, **or** the launcher forced the shutdown after a host `SIGINT`/`SIGTERM` (see below) |
| 125 | the launcher itself failed: configuration, guest setup, stdin forwarding, transport/output or cleanup |
| 255 | the guest's own status is unknown and nothing reported a signal: a runtime too old to carry the guest's signal identity, or agentd losing its notification of the child's exit |
| 2 | a pre-boot usage error (absent/empty PROGRAM, invalid UTF-8, malformed launch options) |

125 does not cover panics, aborts or signals. Sink failures count as 125: a
direct launch whose stdout/stderr cannot be written fails instead of reporting a
guest success. Shell and catalog-tool launches keep their existing best-effort
output and their existing statuses.

**Interrupting a direct command.** While it runs, a host `SIGINT` or `SIGTERM` is
forwarded to the guest instead of ending the launcher, and the guest gets five
seconds to exit; its own status is then reported, including 0. A second
interrupt, or the five seconds running out, tears the sandbox down and reports
`128 + N` for the signal that ended it. A guest that ignores the signal is
therefore still stopped, and the VM is always torn down.

`128 + N` is never a guess at how the guest died. The guest reports its own
terminating signal (`WTERMSIG`, through agentd, the runtime and the SDK), so a
command that kills itself — `kill -TERM $$` with no host signal involved at all —
reports **143**, and a guest that dies of `SIGTERM` after receiving a forwarded
`SIGINT` reports **143**, not 130: the guest's identity outranks the host's. A
command that exits `143` on its own still reports `143` without claiming signal
death, and a session whose transport died before the guest reported is 125. The
launcher's *own* decision explains `128 + N` in exactly two cases, both of which it
states in an `Interrupted by signal N` notice: the fixed five-second grace expired
with the guest still running, or a second interrupt arrived (which reports the
interrupting signal's own number, so `INT` then `TERM` is 143, not 130). A runtime
too old to report identity keeps the previous behaviour: its `-1` is passed
through and the process exits **255**, as the table above says.

**What is retained.** Image selection, the project cwd, guest identity
(`--root` or the host user), mounts, the persistent HOME/state, default-deny
network authority, independent GitHub handling, bootstrap and the optional
project-root `.agent-vm.runtime.sh` hook all apply to a direct launch exactly as
to a tool. The hook runs before the executable lookup, so its `PATH` exports
affect it; a failing hook passes its status through and the program does not
run. A host executable with the same name is never run: the lookup happens in
the guest.

**What is not inherited.** No catalog entry is selected (not even the `shell`
fallback), so no catalog-declared credential capture, substitution route, bypass
configuration or `persist` link applies. Generic HOME/state furniture and
credentials the guest itself stored earlier remain — direct launches are not a
fresh-state guarantee. Image-capability furniture such as the Chrome DevTools MCP
entry in `claude.json` is retained: it belongs to the image, not to a catalog
entry.

> **`run` is reserved.** A tool declared with `name = "run"` is refused with a
> rename diagnostic. Rename it (for example `run-tool`) and launch it by the new
> name, or use `agent-vm run PROGRAM` for a direct launch.

**Input.** When the launch streams — stdin is a pipe, a file or a heredoc, or
`-T`/a redirected stdout selected streaming despite a terminal — the program owns
the host's input exclusively:

```sh
printf hello | agent-vm run cat          # prints hello, then exits at EOF
: | agent-vm -- wc -c                    # prints 0
printf 'a\0\377' | agent-vm run od -An -tx1
```

Bytes are forwarded unchanged, including NUL and non-UTF-8 bytes: the Unicode
rule above is a rule for argv, not for stdin. Host EOF closes the guest's stdin,
so an empty input and a command that waits for EOF both terminate normally.

That ownership is exclusive to a direct launch: a `shell` launch keeps its own
ordering, so a hook that reads stdin can block there. On a direct launch the
image seed hooks, the IPv6-nameserver strip and the project's
`.agent-vm.runtime.sh` run with stdin at `/dev/null` and see EOF, while their
exports, `cd` and exit status still apply to the program — setup runs in the
launch's own shell as one group, never a subshell. A hook's own
descriptors are inherited exactly as on any other launch, with one exception:
bash's internal range (10 and above) is unsafe for a hook, because one of those
numbers is bash's saved copy of the command's input and is closed when setup
ends. Keep hook descriptors below 10, or scope them to the command that uses
them.

This is not an isolation boundary. Runtime hooks are trusted code running inside
the launch's own shell process: the guarantee covers ordinary reads of stdin and
unintended inherited descriptors, not a hook that deliberately inspects bash's
internal saved descriptors.

Guest stdout and stderr stay separate and are written as they are produced, so a
long command's progress stays visible while input is still flowing. A guest that
stops reading early is not an error: the launcher stops feeding it and reports
the guest's own status. The launcher's own read-ahead is at most about three
chunks (192 KiB: one in the reader's hand, one queued, one in a pending write),
and **that is the only bound there is**. The runtime acknowledges a write when it
accepts a frame, not when the program reads it, and it queues accepted stdin
itself, so a guest that closes stdin early can leave substantially more than
192 KiB consumed but never read. There is no end-to-end loss bound. Host read
errors and stdin forwarding failures are launcher failures (125).

**Terminal or streamed I/O.** A direct command uses a PTY automatically only when
**both** stdin and stdout are terminals; stderr's terminal status is irrelevant.
Everything else streams: a redirected or piped stdout keeps the guest's stdout and
stderr separate, so a log file holds only guest stdout. Two launch options — before
`run` or the top-level `--` — decide explicitly:

| option | behavior |
|---|---|
| `-t`, `--tty` | force a PTY, even when stdout is redirected; refused (status 2) when stdin is a pipe or a file |
| `-T`, `--no-tty` | force streaming, even from a terminal (separate guest channels, streamed input) |

```sh
agent-vm -t run htop                    # force a PTY
agent-vm -T run build.sh >out.log       # force streaming; out.log is guest stdout only
agent-vm run npm test >out.log          # auto: redirected stdout streams
agent-vm run printf '%s\n' --tty -T     # after the program, both are guest argv
```

A launch on a terminal is also where the launcher asks about a refused network
request; see *Answering a refusal in the terminal* under
[Seeing what the sandbox refused](refusals.md#seeing-what-the-sandbox-refused).

They are direct-only: `shell` and catalog tools refuse them (status 2) instead of
changing their own behavior, and the same tokens after a tool verb are forwarded to
that tool. Under a PTY the guest's stdout and stderr are one merged terminal stream
(that is what a terminal is), input and resizes are forwarded from stdin's
terminal, and the guest's cwd, uid:gid and effective `PATH` are the launch's
ordinary ones. Direct commands have **no detach mode**: `Ctrl-]` reaches the guest
like any other byte, and the session ends when the guest exits. `shell` keeps its
detach escape.

Output backpressure is not an error: if the consumer of a PTY session stops
reading, the session stalls (bounded memory, nothing dropped) exactly as a native
terminal write would. Genuinely unwritable output (a closed pipe) is a launcher
failure: the host terminal is restored, the VM is torn down, and the status is
125 — a guest success is never reported over truncated output. The runtime
disappearing is a failure only *before* the guest has reported its exit, because
only then is the status unknown; once the guest has reported, a runtime that ends
or can no longer be observed can truncate what is left of its output but cannot
change the status, so the guest's own number stands and the truncation is not
reported separately. The host terminal is restored after a normal exit, an error,
and cancellation.

`Ctrl-C` means two different things here, and is never forwarded twice. Under a
PTY the terminal is in raw mode, so `Ctrl-C` is the byte `0x03` delivered to the
guest as ordinary input; the host raises no signal. With streaming I/O the
terminal stays cooked, so `Ctrl-C` *is* a host `SIGINT` and is forwarded as one,
with the grace and the `128 + N` convention above.
