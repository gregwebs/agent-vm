# Direct commands

Run any executable inside the guest without declaring a catalog tool:

```sh
agent-vm [launch options] run PROGRAM [ARG...]
agent-vm [launch options] -- PROGRAM [ARG...]
```

Both forms are equivalent. Arguments are passed literally with no shell expansion, word splitting, globbing, or catalog defaults:

```sh
agent-vm run printf '%s\n' '$HOME'          # prints literal $HOME
agent-vm run bash -c 'echo $HOME'           # invoke a shell explicitly for shell syntax
agent-vm run make test -- --verbose --help  # all tokens after `run` go to the program
```

Run `agent-vm help run` for runner help (`agent-vm run --help` tries to execute `--help` in the guest). Non-UTF-8 arguments are rejected before boot.

## What applies

- **Retained:** Image selection, project working directory, guest user (`--root` or host UID), mounts, persistent `$HOME`/state, default-deny egress, GitHub policy, image capabilities, and — only when the project config opts in (`runtime_hook = true`) and its exact bytes are approved — the `.agent-vm.runtime.sh` hook (sourced from a private guest temp file before `PATH` lookup).
- **Not inherited:** No catalog tool entry is selected (not even `shell`), so no tool `args`, `env`, `credentials`, `network_requests`, or `persist` links apply unless explicitly authored in `default_tools`.

## Exit statuses

The guest program's exit code passes through directly. Additional launcher statuses:

| Status | Meaning |
|---|---|
| `127` | Program not found on guest `PATH` |
| `126` | Path exists but is not executable (or is a directory) |
| `128 + N` | Guest killed by signal `N`, or launcher forced teardown after host signal `N` |
| `125` | Launcher, I/O, transport, or cleanup failure |
| `255` | Guest exit status unknown (for example an older runtime that omits signal identity) |
| `2` | Pre-boot usage error (missing program, bad flags, invalid UTF-8) |

## Signals

While a direct command runs, host `SIGINT` or `SIGTERM` is forwarded to the guest with a 5-second grace period to exit cleanly. A second interrupt or grace expiry tears down the VM and exits `128 + N`. If the guest reports its own terminating signal, that signal wins.

In PTY mode (`-t` or auto PTY), `Ctrl-C` is sent as byte `0x03` to the guest terminal. In streaming mode (`-T` or redirected I/O), `Ctrl-C` raises a host `SIGINT` and follows the signal forwarding rules above.

## Stdin and terminal modes

A direct command automatically uses a PTY only when **both** host stdin and stdout are terminals. Otherwise it uses streaming I/O with separate stdout and stderr.

| Option | Effect |
|---|---|
| `-t`, `--tty` | Force a PTY even with redirected stdout (fails with status `2` if stdin is not a terminal) |
| `-T`, `--no-tty` | Force streaming I/O even from a terminal |

```sh
agent-vm -t run htop
agent-vm -T run build.sh > out.log
printf hello | agent-vm run cat
```

- **Exclusive stdin:** In streaming mode, guest setup and an approved `.agent-vm.runtime.sh` receive `/dev/null` so the program owns host stdin and EOF exclusively. The hook is sourced from a guest temp file, so `BASH_SOURCE[0]` names `/tmp/.agent-vm-runtime-hook.<pid>`.
- **No detach mode:** `Ctrl-]` passes through to the guest as normal input; the session ends when the guest exits.
- **Strict output:** Unwritable stdout/stderr returns status `125` rather than reporting false success.
