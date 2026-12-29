# Credentials and secrets

`agent-vm` keeps real credentials on the host. The guest holds placeholders, and the host TLS-intercept proxy injects real credentials into outbound requests to authorized hosts.

Host credential files are protected from live mounts and omitted from `:fork` copies; see [Protected host paths](mounts.md#protected-host-paths).

`bin/agent-vm-ccusage` uses a locally installed, pinned `ccusage` with `CLAUDE_CONFIG_DIR` limited to Claude `projects/` session directories; it is not a sandbox. See [Token usage](../../USAGE.md#clipboard-and-extras).

**Sign in on the host, never inside the VM.** Run `claude login`, `codex login`, and `gh auth login` on your host. Run `agent-vm doctor` to see which host credentials are detected and when your Claude token expires.

## Built-in providers

A launch provisions only the credentials declared by its tool and its `tools` closure (or `default_tools` for bare `shell`):

| Config name | Host source | Behavior when missing |
|---|---|---|
| `anthropic` | `~/.claude/.credentials.json` (or macOS Keychain `Claude Code-credentials`, whichever expires later) | Refuses launch before boot |
| `openai` | `~/.codex/auth.json` | Launches signed out |
| `opencode-static` | `~/.local/share/opencode/auth.json` (`zai`, `zhipuai`, `kimi-for-coding`, `moonshotai` providers) | Launches without static keys |
| `copilot` | Copilot host login | Refuses launch before boot |
| `antigravity` | `~/.pi/agent/auth.json` (`antigravity` entry) | Launches signed out |

- Real tokens are stored in host-only `<state-root>/<hash>.secrets/` (mode `0700`, outside guest bind mounts) and re-read per connection.
- Microsandbox's own host secret store is forced to its owner-private file backend (`MSB_SECRET_STORE=file`) at startup, so launches never prompt for macOS Keychain access. This is separate from `agent-vm secret`'s `dev.agent-vm.credentials` store.
- For Claude, Codex, and Antigravity, an expired token triggers a host-side OAuth refresh hook that rotates the host login and returns placeholders to the guest. Copilot and static keys recapture on relaunch.
- GitHub credentials (`gh auth token`) are independent of tool credentials and restricted to host-approved repositories (`agent-vm config repos`) plus `--repo OWNER/REPO` flags. Pass `--no-git` to disable GitHub injection. See [What repository approval grants](#what-repository-approval-grants).
- A placeholder sent to an allowed host that does not own its credential is forwarded unchanged (no secret value), so that host answers with its own auth error and `agent-vm access` shows nothing ([ADR-0093](../adr/0093-prefer-upstream-mechanisms-over-fork-patches.md)). Check the tool's base URL.
- A `403` (`secret_policy_denied`) means the host secret could not be read, or the destination is not an allowed one. Do not log in inside the guest; run `agent-vm access` on the host to inspect the refusal.

### What repository approval grants

Approval grants day-to-day work on the repository, not administration ([ADR-0095](../adr/0095-repository-approval-excludes-administration.md)):

| Area | Read | Write |
|---|---|---|
| `git` clone, fetch, push | yes | yes |
| Contents, commits, branches, tags, git data | yes | yes; not branch protection or branch rename |
| Issues, comments, labels, milestones | yes | yes |
| Pull requests, reviews, merge | yes | yes; not review dismissal |
| Check runs, check suites, commit statuses | yes | yes |
| Releases | yes | yes |
| Actions runs, jobs, artifacts, caches | yes | rerun, cancel, delete, workflow dispatch |
| The repository itself, rulesets, environments | yes | no |
| Collaborators, invitations, deploy keys, webhooks, runners, Actions permissions, secrets, variables, transfer | no | no |

Every other REST route gets a `403` that names it, and all GraphQL mutations are blocked. The exact list is [`repo_routes.rs`](../../crates/agent-vm/src/intercept_hook/repo_routes.rs).

This limits routes, not what the token may do on them: an admin token can still bypass branch protection when it pushes or merges. Use a [fine-grained token](https://github.com/settings/personal-access-tokens) limited to the repositories you approve, with read and write on Contents, Issues, Pull requests, Actions and Commit statuses, and no Administration permission. `gh` prefers `GH_TOKEN` over its stored login:

Linking issues (sub-issues, dependencies, related issues) takes a global issue ID in the request body, which the proxy does not check. A guest could link an issue from an unapproved repository that the token can see, then read it, body included, through the approved repository. GitHub requires a sub-issue to have the same repository owner; its API description states no limit for the others. A fine-grained token limits which repositories are exposed.

```bash
GH_TOKEN="$MY_FINE_GRAINED_TOKEN" agent-vm claude
```

### Agent notes (`pi`, `dsh`, `agy`)

- **`pi` and `dsh`:** Require no host credentials. In-guest logins persist per project under `~/.pi/agent` and `~/.dsh`. The starter `pi` template references `tools = ["claude", "codex"]`, which provisions Anthropic and OpenAI placeholders without failing if host logins are absent. For `dsh`'s web UI, run `agent-vm --auto-publish dsh --yes`.
- **`agy`:** Uses host Antigravity credentials when present (overwriting any guest token at `/agent-vm-state/home/.gemini/antigravity-cli/antigravity-oauth-token`) and launches signed out otherwise so interactive sign-in works. To opt out of host injection, remove `"antigravity"` from the tool's `credentials` (and ensure no other tool in the closure provisions it) or replace `antigravity` in `credentials.yaml`.

## Storing your own secrets (`agent-vm secret`)

Store API keys in `agent-vm`'s host OS credential store (`dev.agent-vm.credentials` on macOS Keychain or Linux Secret Service):

```bash
printf '%s' "$KEY" | agent-vm secret set my-service   # reads stdin, or prompts if a terminal
agent-vm secret ls                                   # lists names and status, never values
agent-vm secret rm my-service
```

- Names are 1-64 characters from `[a-zA-Z0-9._-]`, folded to lowercase.
- Never pass a secret as a CLI argument. Storing a value does not authorize its use; add an entry to `credentials.yaml` below.

## Authorizing custom credentials (`credentials.yaml`)

`$HOME/.config/agent-vm/credentials.yaml` maps a service name to a host credential source and the exact HTTPS origins and headers where it may be injected.

```yaml
credentials:
  - service: my-service
    required: true
    source: keychain         # keychain (default) | env | secretspec
    apiKey:
      name: MY_SERVICE_KEY
      sentinelEnv: true      # publishes `proxy-managed` in guest env
      inject:
        - domain: api.my-service.example
          header: x-api-key
          format: "%s"
        - domain: api-2.my-service.example:8443
          scheme: bearer
```

Request the service in a tool's `credentials = ["my-service"]` list in `config.toml`.

Rules:

- `credentials.yaml` must be a regular file owned by you and not writable by group or others.
- Each `inject` entry authorizes one exact HTTPS origin (port 443 unless specified) and header. Egress policy must also allow that origin.
- When `required: true` and the secret is missing or unreadable, launch fails before boot unless `--allow-missing-credentials` is passed.
- Defining a YAML entry with a built-in provider name (`anthropic`, `openai`, `opencode-static`, `copilot`, `antigravity`) replaces that provider's credential capture, placeholders, proxy injection, and OAuth refresh completely with no fallback to the built-in login.

### Reading from a host environment variable (`source: env`)

```yaml
credentials:
  - service: openai
    source: env
    apiKey:
      name: OPENAI_API_KEY
      sentinelEnv: true
      inject:
        - domain: api.openai.com
          scheme: bearer
```

`agent-vm` captures the host variable once at startup and removes it from its environment before spawning children. Empty values count as unset. `AGENT_VM_*`, `XDG_STATE_HOME`, and `XDG_CACHE_HOME` cannot be used as credential sources.

### Reading from SecretSpec (`source: secretspec`)

Requires SecretSpec 0.21+. `agent-vm` reads values through `secretspec serve --read-only` and never sets, generates, or prompts for secrets.

```yaml
credentials:
  - service: deepseek
    source: secretspec
    secretspec:
      executable: /opt/homebrew/bin/secretspec
      manifest: /Users/me/.config/agent-vm/secretspec.toml
      profile: default
      scope: agent-vm          # optional
      name: DEEPSEEK_API_KEY   # optional; defaults to apiKey.name
      reason: agent-vm launch  # optional audit reason
    required: true
    apiKey:
      name: DEEPSEEK_API_KEY
      sentinelEnv: true
      inject:
        - domain: api.deepseek.com
          scheme: bearer
```

## What the guest never sees in GitHub responses

GitHub repository objects can carry `temp_clone_token`, a live clone credential. The host replaces its value with `null` at any depth in `api.github.com` responses. GraphQL refuses the equivalent field. File downloads and renderings from the contents, readme, license and git blobs endpoints pass through unread. Elsewhere, a response that is not labelled JSON (a diff, archive or log) is edited only if it is in fact JSON.

A response the host cannot check is withheld with a `502` that names the reason. GitHub has already acted on the request by then, so check before you retry a write. The host withholds:

- Invalid JSON, or an unsupported `Content-Encoding`. The host asks GitHub for `gzip` or no compression.
- A gzip JSON response over 32 MiB decompressed. Every response is also limited to 2 MiB on the wire.
- A `206` partial response (except from those file endpoints) or a multipart one, which could cut out the token alone.
- A JSONP (`?callback=`) response.

Signed URLs pass through: a private file's `download_url` carries a `?token=`, and archive, log, artifact and release-asset downloads redirect (`Location`) to signed URLs. This is an accepted risk. `gh` and other clients need them to download, they are temporary, and they come from repositories you approved. A guest can use one outside the proxy until it expires.
