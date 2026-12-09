# ADR-0083: No compiled-in runtime tools; the shipped definitions are templates

## Status

Accepted for [#750](https://github.com/gregwebs/agent-vm/issues/750). Release:
**0.8.8**. Completes the handover
[ADR-0079](0079-declaration-is-the-launch-authority.md) §8 deferred to #750 (the
compiled-in compatibility list), and reverses
[ADR-0015](0015-config-driven-tools.md)'s compiled-in fallback catalog.

Amends [ADR-0015](0015-config-driven-tools.md) (a launch verb list with no
declaration left),
[ADR-0016](0016-tool-declared-guest-env.md) (`shell` declares no `CODEX_HOME`;
`pi` inherits the pair through `tools`),
[ADR-0017](0017-tool-declared-provisioning.md) (a shell launch provisions only
what `default_tools` names),
[ADR-0035](0035-consume-user-owned-boot-images.md) (its `setup` scope: no
shipped defaults to verify, and a broken config verifies nothing and fails),
[ADR-0039](0039-non-authoritative-tool-network-requests.md) (no launch can reach
the unmet-request report; 0.8.20 deleted it),
[ADR-0044](0044-pi-reaches-host-codex-through-an-image-owned-provider.md)
(the claim that `pi` inherits no `CODEX_HOME`),
[ADR-0075](0075-explicit-tool-authorization.md) Decision 3 (`uses_defaults` no
longer describes a launch path),
[ADR-0076](0076-sources-tables-trust-and-allow.md) Decision 4 (the compiled-in
defaults apply to nothing) and
[ADR-0079](0079-declaration-is-the-launch-authority.md) Decisions 2, 3, 8, 10
and its *Accepted limits*.

Retires nothing here: [ADR-0039](0039-non-authoritative-tool-network-requests.md)'s
report renderer and `RequestTier::BuiltIn` became unreachable, and
[#783](https://github.com/gregwebs/agent-vm/issues/783) (blocked by #750) deleted
the code and its ADR rows in 0.8.20. Keeping that removal out of this change
kept this change's diff and mutation ledger honest.

Amended in **0.8.22** by [#474](https://github.com/gregwebs/agent-vm/issues/474):
a template may be *named-only* (`agy`). The no-argument starter leaves it out, so
§3's new-file command alone does not declare it; its refusal adds one line
telling the reader to append it by name (`builtin_print::NAMED_ONLY`).

## Context

ADR-0015 made the launch verbs a runtime fact read from config, but it kept the
seven shipped definitions as a **catalog**: `default_tools()` decoded
`default-tools.toml` into `Tool`s on every load, and when no readable tier
declared a tool the launcher adopted them. Two things followed.

- Authority sat in no user file. `agent-vm claude` launched a compiled-in
  definition, so what the sandbox would do was decided by the release, not by
  anything the user could read, diff or approve. ADR-0079 made a declaration the
  authority and left this one hole open on purpose: the handover in its §8.
- Every printed definition was also a live one. `agent-vm tools print` reads the
  same file, so "the templates are the paste source" and "the templates are the
  fallback catalog" could not be separated, and a semantic error in a
  print-only definition could break a no-config launch, `--help` or `doctor`.

#749 also removed the reason the fallback existed: `default_tools` is now the
authored grant the shell route receives, so the shipped compatibility list
(every shipped definition but `shell`) had an authored replacement for the first
time.

## Decision

1. **A declaration is the only source of a launch verb.** No readable `[[tools]]`
   in the user config, the project config or any source means no agent verb. What
   remains is the synthesized `shell` fallback and `run`/`--`.

2. **`default-tools.toml` is print-only templates, and one definition is still
   the runtime shell.** The file is the printer's **inventory**: `agent-vm tools
   print` renders it, the names and closure edges are read from it as untyped
   TOML to refuse an unconfigured template verb, and nothing else launches. The
   `shell` block is also the **one runtime definition**: it is cut out of the
   same text and decoded alone, so one file still serves the printer and the
   fallback, and a semantic error in a print-only agent template cannot break
   the runtime shell or `doctor`'s fallback row. The printer reads the same text
   differently: it decodes every block, so it refuses a declaration it cannot
   decode. That is deliberate and pinned by
   `an_invalid_agent_template_cannot_break_the_shell_fallback`; the printer is
   not a semantic validator, so a declaration the catalog would refuse still
   prints.

3. **An unconfigured template name is refused with the fix.** `agent-vm claude`
   (any template name but `shell`) exits 2 with the two commands that declare it:
   the new-file form, and the block-only append of the name with its `tools`
   closure, trimmed to the names the file lacks. One fixed message; it never
   stats the user config to choose a half.

4. **`default_tools` may name only declared tools.** The rule is unchanged — an
   entry resolves inside its declaring file — but where a shipped name used to
   reach the compiled-in catalog it is now a config error. So a starter's header
   names six tools that the same file declares.

5. **`setup` verifies only declarations.** A config that declares no tool has no
   verification target, and the boot is still made (`setup`'s job is the image);
   a config that cannot be built verifies nothing, says so, and **fails** with
   its own error rather than exit 0. Readable image settings keep their
   provisional status on their own.

6. **`shell` declares no `CODEX_HOME`, and `pi` declares only its own hosts.**
   `pi` declares `tools = ["claude", "codex"]`, and every facet folds over that
   closure, so the pair arrives for `pi` through `codex` and for a shell launch
   through a `default_tools` that names `codex`. Declaring it twice was the only
   remaining reason to edit two places.

7. **A bare `agent-vm` prints help; the affordance is `agent-vm shell`.** No
   argument, `--help`, `--version` and invalid argv are never a launch, and never
   an approval prompt. Booting a VM because someone typed the binary name to see
   what it does is a footgun, and the help text is the safer answer.

8. **The starter's authority is twelve exact destinations.** Under the printed
   starter — a bare `shell`, or a project `shell` that carries the same
   `default_tools` — a shell launch takes exactly these, each TCP/443:

   ```text
   cloudcode-pa.googleapis.com             oauth2.googleapis.com
   api.anthropic.com                       pi.dev
   mcp-proxy.anthropic.com                 platform.claude.com
   api.openai.com                          auth.openai.com
   chatgpt.com                             models.opencode.ai
   daily-cloudcode-pa.googleapis.com       daily-cloudcode-pa.sandbox.googleapis.com
   ```

   Pi's eleven (its own five, plus `claude`'s three and `codex`'s three, folded
   through `tools`) plus `models.opencode.ai`. `home:shell` does not inherit
   them: the grant belongs to the bare route, exactly as ADR-0079 §9 says.
   `dsh` and `copilot` declare no requests, so they add nothing.

## Consequences

- **The first run needs one command**, and the surfaces that described the old
  behavior were corrected with it: the migration guide, the prompt, `doctor`'s
  hint and the templates themselves. `>` is labelled for a file that does not
  exist yet, because an image-only or `[network]`-only file is a supported input
  and `>` would erase it. The append form adds **named blocks only** and says to
  name just what the file lacks: a top-level key appended after a table header
  belongs to that table, so `default_tools` is a separate, optional edit above
  the first one, never part of the append.
- **The generated file is ordinary authority**: a verified read (ADR-0040's
  trigger, since `default_tools` is authority-bearing), and egress granted per
  ADR-0059/ADR-0079. A first run after pasting therefore reaches more than
  default-deny, which is narrower than `--allow-internet-egress` and is stated
  where a reader meets it.
- **ADR-0039's unmet-request report became unreachable from a launch**: a declared
  tool's requests are granted, and nothing shipped is declared. 0.8.20 deleted it
  ([#783](https://github.com/gregwebs/agent-vm/issues/783)). Image-label requests
  are unaffected and stay non-authoritative — a different input with a different
  report, which still prints.
- **`doctor` and `--help` list one verb until a file exists**, and `doctor` names
  the reason and the command.
- **`declares_no_tools` is a report flag, not a launch path.** It survives as
  the `ConfigReport` boolean `doctor` reads to print its note; `uses_defaults`
  itself was removed with the catalog it selected. The `BuiltIn` rank arms are
  dead weight, not dead code, to the compiler. Their cleanup is separate from
  the unmet-report retirement
  ([#783](https://github.com/gregwebs/agent-vm/issues/783), which removed the
  report renderer and its `RequestTier::BuiltIn` tier label in 0.8.20), so this
  change did not churn the mutation rows that pin them.

## Alternatives rejected

- **Keep the compiled-in fallback for a first run.** Authority would sit in no
  user file, which is the property this issue exists to remove; and `doctor`
  could not show what a launch would do from anything the user owns.
- **Write the config automatically on first launch.** A write into ADR-0038's
  protected directory without consent, against the rule that agent-vm never
  writes the user's tool config.
- **A per-name template fallback** (so a bare `claude` still launches the
  shipped definition). Already rejected in ADR-0079: a repository could declare
  `pi` and silently inherit facets it never saw.
- **Decode the whole template file for the fallback.** One semantic error in an
  agent template that the printer refuses would then break a no-config launch,
  `--help` and `doctor` — a print-only definition failing a launch path.
- **Make a bare `agent-vm` launch the shell.** Cheaper to type, but it boots a
  VM on a keystroke that reads as "what does this do?", and it turns help,
  version and invalid argv into launch decisions.
