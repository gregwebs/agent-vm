//! `agent-vm tools print`: the built-in tool declarations as user-config TOML (#510).
//!
//! Renders the **raw** declarations of the embedded `default-tools.toml`, never a
//! validated [`super::Tool`]: the input is a compile-time constant, so no caller can
//! point this at a user's file, whose `args`/`env` values every diagnostic keeps out
//! of its output. Raw values are also the shipped spellings, where a `Tool` holds
//! normalized, folded and sorted forms.
//!
//! A hand-written emitter rather than `toml`'s `display` feature: that feature adds
//! `toml_writer` to the build and picks its own layout, for the few lines below whose
//! one subtle part — the basic-string escape — is property-tested against the parser
//! already shipped. Output uses only TOML 1.0 syntax.
//!
//! The source file's comments are not reproduced: its header describes the embedded
//! file's role, which is wrong once pasted into a user file. A generated header names
//! the build and where the comments live instead.

use std::collections::BTreeMap;

use anyhow::{Result, anyhow};

use super::{DEFAULT_TOOLS_TOML, RawTool, builtin_raw_config, quoted_str};

/// Templates the no-argument starter leaves out; each prints only when named.
///
/// Every declared tool is a `setup` verification target
/// (`setup::verification_targets`), so a starter declaring a command the
/// recommended boot image lacks would turn the documented first run —
/// `tools print > config.toml`, then `agent-vm setup` — into a failure.
/// `agy` (#474): the recommended v0.1.3 standard image predates it. Drop the
/// name once the recommended image ships the binary.
pub(super) const NAMED_ONLY: &[&str] = &["agy"];

/// Every starter tool (`names` empty), or exactly `names` in the given order, as
/// user-config TOML. Fails, before anything is rendered, on a name that is not built
/// in or is given twice.
///
/// The starter is every template but [`NAMED_ONLY`]; a named-only template prints
/// only when named.
///
/// The no-argument output is the **complete starter** (#749 E9): it carries the
/// explicit `default_tools` header above the declarations. A named subset is
/// blocks only and append-only: it must land under a file that already has its
/// own top-level header, so repeating `default_tools` there would make the
/// document invalid TOML.
pub(crate) fn builtin_tools_toml(names: &[String]) -> Result<String> {
    printed_from(DEFAULT_TOOLS_TOML, names)
}

/// [`builtin_tools_toml`] over an arbitrary document, so a test can prove the
/// printer refuses a declaration its own runtime path never decodes (#750).
pub(crate) fn printed_from(text: &str, names: &[String]) -> Result<String> {
    let raw = builtin_raw_config(text)?;
    let selected = select(&raw.tools, names)?;
    let defaults = names.is_empty().then(|| default_tool_names(&selected));
    Ok(render(&selected, defaults.as_deref()))
}

/// The shipped list in the starter's `default_tools` header: every
/// starter block but the shell itself — six names, five providers, and no
/// credential requirement (E5).
fn default_tool_names(tools: &[&RawTool]) -> Vec<String> {
    tools
        .iter()
        .map(|tool| tool.name.clone())
        .filter(|name| name != super::SHELL_TOOL_NAME)
        .collect()
}

/// Unknown names are all reported at once, and before a repeat: a typo is the more
/// likely mistake, and its message carries the whole built-in list, which is what a
/// user with a typo needs.
fn select<'a>(tools: &'a [RawTool], names: &[String]) -> Result<Vec<&'a RawTool>> {
    if names.is_empty() {
        return Ok(tools
            .iter()
            .filter(|tool| !NAMED_ONLY.contains(&tool.name.as_str()))
            .collect());
    }
    let mut selected = Vec::with_capacity(names.len());
    let mut unknown: Vec<&str> = Vec::new();
    for name in names {
        match tools.iter().find(|tool| tool.name == *name) {
            Some(tool) => selected.push(tool),
            None => {
                // One entry per distinct name, in request order: `nope nope` is one
                // spelling mistake to fix, not two.
                if !unknown.contains(&name.as_str()) {
                    unknown.push(name);
                }
            }
        }
    }
    if !unknown.is_empty() {
        // The built-in names are the compile-time constant's, so they print raw;
        // only argv is escaped.
        let builtin: Vec<&str> = tools.iter().map(|tool| tool.name.as_str()).collect();
        let unknown: Vec<String> = unknown.iter().map(|name| quoted_str(name)).collect();
        return Err(anyhow!(
            "agent-vm tools print: no built-in tool is named {}; built-in tools: {}",
            unknown.join(", "),
            builtin.join(", ")
        ));
    }
    if let Some(repeated) = names
        .iter()
        .enumerate()
        .find_map(|(index, name)| names[..index].contains(name).then_some(name))
    {
        return Err(anyhow!(
            "agent-vm tools print: {} is named more than once; a config file declares each tool once",
            quoted_str(repeated)
        ));
    }
    Ok(selected)
}

/// The refusal for a verb that names one of the shipped templates no config file
/// declares (#750, AC2), or `None` when `verb` is not such a name.
///
/// `shell` is never refused: it is the fallback, so it is always launchable. The
/// matched name and its transitive `tools` closure are read from the constant as
/// **untyped** TOML — names and edges only, no per-field validation — so the
/// same semantic error in a template that the printer refuses cannot break this
/// path either (Finding 1).
///
/// Nothing but a compile-time name is ever echoed, so this is safe on the
/// scrub-sensitive parse path, and it never stats the user's config: one fixed
/// message, as decided for Q2.
pub(crate) fn unconfigured_template_refusal(verb: &str) -> Option<String> {
    // `shell` is the synthesized fallback, so it is never unconfigured.
    if verb == super::SHELL_TOOL_NAME {
        return None;
    }
    let document: toml::Table = toml::from_str(DEFAULT_TOOLS_TOML).ok()?;
    let templates = document.get("tools")?.as_array()?;
    fn name_of(tool: &toml::Value) -> Option<&str> {
        tool.get("name").and_then(toml::Value::as_str)
    }
    if !templates.iter().any(|tool| name_of(tool) == Some(verb)) {
        return None;
    }
    // The verb, then its transitive raw `tools` closure in template order: `pi`
    // needs `claude` and `codex` in the same file, because a `tools` list
    // resolves only there.
    let mut names: Vec<&str> = Vec::new();
    let mut pending: Vec<&str> = vec![verb];
    while let Some(name) = pending.pop() {
        if names.contains(&name) {
            continue;
        }
        names.push(name);
        let edges = templates
            .iter()
            .find(|tool| name_of(tool) == Some(name))
            .and_then(|tool| tool.get("tools"))
            .and_then(toml::Value::as_array);
        // Reversed, so the list's own order is the order they are visited.
        for edge in edges
            .into_iter()
            .flatten()
            .filter_map(toml::Value::as_str)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
        {
            pending.push(edge);
        }
    }
    let mut text = format!(
        "{verb:?} is not configured: agent-vm launches only tools a config file declares.\n{}",
        starter_guidance(&names)
    );
    if names.len() > 1 {
        text.push_str(&format!(
            "\n  `{verb}` needs {} in the same file: a `tools` list resolves only there.",
            names[1..]
                .iter()
                .map(|name| format!("`{name}`"))
                .collect::<Vec<_>>()
                .join(" and ")
        ));
    }
    // The new-file command above writes the starter, which leaves this template
    // out, so a reader following it alone would be refused again.
    if NAMED_ONLY.contains(&verb) {
        text.push_str(&format!(
            "\n  `{verb}` is not in the no-argument starter: append it by name, to a new file too."
        ));
    }
    Some(text)
}

/// The two ways to put declarations in place, as the refusal, `doctor` and
/// `setup` spell them (#750, Finding 9, S1). `>` is a new file only: on a file
/// that exists it truncates, and an image-only or `[network]`-only file is a
/// supported input that would lose its settings.
///
/// `>>` offers **blocks only**, because TOML reads a top-level key after a
/// `[table]` header as one of that table's, and the no-argument output starts
/// with one. So `default_tools` is a separate, optional edit above the first
/// table — never an append — and the named command lists only what the file
/// lacks: a repeated declaration is refused, and the file may already declare
/// a refused verb's own dependency.
///
/// One helper, so the three surfaces cannot tell a reader different things about
/// the same file. `names` is what the caller knows is missing; empty means it
/// knows nothing, so the example names every starter tool — the same content the
/// no-argument output would declare, as blocks. None of them stats the user
/// config: the labels describe both cases at once, as decided for Q2.
pub(crate) fn starter_guidance(names: &[&str]) -> String {
    let names = if names.is_empty() {
        "dsh pi codex opencode claude copilot".to_owned()
    } else {
        names.join(" ")
    };
    format!(
        "Write a new file (`>` is for a file that does not exist yet; create its directory first):\n  \
         mkdir -p ~/.config/agent-vm && agent-vm tools print > ~/.config/agent-vm/config.toml\n\
         Or append blocks to a file that exists, keeping everything else it sets:\n  \
         agent-vm tools print {names} >> ~/.config/agent-vm/config.toml\n  \
         Name only tools the file does not declare: a second declaration of a name is\n  \
         refused. That command appends blocks only; `default_tools = [...]` is a\n  \
         separate, optional edit, and when you write it the line goes above the\n  \
         file's first [table] section.\n  \
         A project config whose `sources` list omits `home` never reads this file."
    )
}

/// The three facts a reader of a pasted block needs and cannot see in the TOML:
/// that nothing below is active until a config file declares it, that every
/// declaration is a launch verb (#749), and that a `tools` list resolves only
/// within its own file. All three are also why the source's rationale comments
/// are pointed at rather than reproduced.
fn header() -> String {
    // The rationale line names no revision: a dirty build's line 1 does name its base
    // commit, but that SHA cannot identify the local modifications the definitions may
    // include, and an `unknown` build names no commit at all — so "at that revision"
    // would be false for both.
    format!(
        "# Built-in tool definitions of agent-vm {}, printed by `agent-vm tools print`.\n\
         # agent-vm launches only declared tools: nothing below is active until a config\n\
         # file declares it.\n\
         # Every declared tool is a launch verb: run it by name, or as <source>:<name> for a sourced one.\n\
         # A tool's `tools` list may name only tools declared in the same file.\n\
         # Rationale comments: crates/agent-vm/src/default-tools.toml.\n",
        env!("AGENT_VM_BUILD_VERSION")
    )
}

/// The starter's grant header (#749 E9): what `agent-vm shell` provisions, what a
/// direct command does *not* unless this key is written, and the only way to
/// settle a bare name two sources declare. Every sentence is checked against the
/// reader by a test, so the printer cannot recommend a grammar the branch refuses.
fn defaults_header(defaults: &[String]) -> String {
    let list: Vec<String> = defaults.iter().map(|name| basic_string(name)).collect();
    format!(
        "\n# What `agent-vm shell` provisions automatically: these tools'\n\
         # credentials, persist paths, mounts, env and network requests.\n\
         # Adopting this file opts a direct command in too (`agent-vm run …`,\n\
         # `agent-vm -- …`); without the key a direct command provisions nothing.\n\
         default_tools = [{}]\n\
         # In a project `default_tools` list, a bare name two files declare is refused\n\
         # naming both; settle it there with the qualified spelling, e.g.\n\
         # use_tools = [\"repo:pi\"], or launch `repo:pi` directly. In this user file\n\
         # a bare entry means this file's own tool.\n",
        list.join(", ")
    )
}

fn render(tools: &[&RawTool], defaults: Option<&[String]>) -> String {
    let mut out = header();
    if let Some(defaults) = defaults {
        out.push_str(&defaults_header(defaults));
    }
    for tool in tools {
        out.push('\n');
        render_tool(&mut out, tool);
    }
    out
}

fn render_tool(out: &mut String, tool: &RawTool) {
    // No `..`: a new schema field must be a compile error here, not a silent gap in
    // the printed definitions.
    let RawTool {
        name,
        command,
        args,
        credentials,
        tools,
        persist,
        interactive_shell,
        env,
        network_requests,
        ignore_egress,
        herdr_agent,
        // Refused for the built-in tier, by presence, in `builtin_raw_config`.
        mounts: _,
    } = tool;
    out.push_str("[[tools]]\n");
    line(out, "name", &basic_string(name));
    line(out, "command", &basic_string(command));
    if !args.is_empty() {
        line(out, "args", &array(args));
    }
    if !credentials.is_empty() {
        line(out, "credentials", &array(credentials));
    }
    // Omitted and empty are the same thing since #749: an omitted list is `[]` for
    // every tool, and the shipped `shell` declares no `tools` of its own.
    if let Some(tools) = tools {
        line(out, "tools", &array(tools));
    }
    if !persist.is_empty() {
        line(out, "persist", &array(persist));
    }
    if *interactive_shell {
        line(out, "interactive_shell", "true");
    }
    if !env.is_empty() {
        line(out, "env", &inline_table(env));
    }
    if !network_requests.is_empty() {
        line(out, "network_requests", &array(network_requests));
    }
    if !ignore_egress.is_empty() {
        line(out, "ignore_egress", &array(ignore_egress));
    }
    if let Some(hint) = herdr_agent {
        line(out, "herdr_agent", &basic_string(hint));
    }
}

fn line(out: &mut String, key: &str, value: &str) {
    out.push_str(key);
    out.push_str(" = ");
    out.push_str(value);
    out.push('\n');
}

fn array(values: &[String]) -> String {
    let items: Vec<String> = values.iter().map(|value| basic_string(value)).collect();
    format!("[{}]", items.join(", "))
}

fn inline_table(pairs: &BTreeMap<String, String>) -> String {
    let items: Vec<String> = pairs
        .iter()
        .map(|(key, value)| format!("{} = {}", toml_key(key), basic_string(value)))
        .collect();
    format!("{{ {} }}", items.join(", "))
}

/// A bare key when TOML allows one, else a quoted key with the same escape.
fn toml_key(key: &str) -> String {
    let bare = !key.is_empty()
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-');
    if bare {
        key.to_owned()
    } else {
        basic_string(key)
    }
}

/// A TOML basic string. Every character TOML forbids literally (`"`, `\`, and the
/// control characters, DEL included) is escaped; only TOML 1.0 escapes are used.
fn basic_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for character in value.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            control if control.is_control() => {
                out.push_str(&format!("\\u{:04X}", u32::from(control)));
            }
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{
        ConfigPaths, PaneAgentHint, RawConfig, Tool, default_tools, load, starter_templates,
    };
    use crate::credential_provider::CredentialProvider;
    use proptest::prelude::*;

    /// `ignore_egress` prints like `network_requests`: a template that declares
    /// one must print it, or a pasted copy silently loses the ignore. A template
    /// without one prints no line, which is what keeps the goldens unchanged.
    #[test]
    fn render_tool_prints_ignore_egress() {
        let printed = printed_from(
            "[[tools]]\nname = \"t\"\ncommand = \"t\"\nignore_egress = [\"quiet.example\", \"b.example\"]\n",
            &["t".to_owned()],
        )
        .unwrap();
        assert!(
            printed.contains("\nignore_egress = [\"quiet.example\", \"b.example\"]\n"),
            "{printed}"
        );
        let plain = printed_from(
            "[[tools]]\nname = \"t\"\ncommand = \"t\"\n",
            &["t".to_owned()],
        )
        .unwrap();
        assert!(!plain.contains("ignore_egress"), "{plain}");
    }

    /// The printed block pasted into a **user** config — the tier a paste lands in,
    /// with no project file and no `$HOME`/cwd dependence. #749 needs no separate
    /// list: the pasted declarations are the launch verbs.
    fn load_as_user(text: &str) -> crate::config::ConfigReport {
        let dir = tempfile::tempdir().unwrap();
        let user = dir.path().join("config.toml");
        std::fs::write(&user, text).unwrap();
        load(&ConfigPaths::for_test(
            Some(user),
            dir.path().join("absent.toml"),
        ))
        .expect("the printed catalog loads as a user config")
    }

    fn names(tools: &[&Tool]) -> Vec<String> {
        tools.iter().map(|tool| tool.name().to_owned()).collect()
    }

    fn assert_same_definitions(pasted: &[&Tool], shipped: &[&Tool]) {
        assert_eq!(
            pasted.len(),
            shipped.len(),
            "the paste covers every expected definition"
        );
        for (pasted, shipped) in pasted.iter().zip(shipped) {
            let differing: Vec<&str> = pasted
                .differing_fields(shipped)
                .iter()
                .map(|field| field.as_str())
                .collect();
            assert!(
                pasted.same_definition(shipped),
                "{} differs after the round trip: {differing:?}",
                shipped.name()
            );
        }
    }

    /// The whole contract: the no-argument output pasted as a user file declares
    /// exactly the starter definitions, down to the per-entry provisioning a
    /// launch folds, and its `default_tools` header reaches the bare `shell`
    /// affordance. The `shell` entry is the trap — its omitted `tools` is `[]`
    /// like every other tool's, so the paste round-trips only because omission
    /// and `[]` agree.
    #[test]
    fn printed_catalog_round_trips_as_a_user_config() {
        let printed = builtin_tools_toml(&[]).unwrap();
        let shipped = starter_templates().unwrap();
        let report = load_as_user(&printed);
        assert!(
            !report.declares_no_tools(),
            "a paste must declare tools, not leave only the fallback"
        );
        assert!(report.conflicts().is_empty());

        {
            let pasted: Vec<&Tool> = report.declarations().launch_tools().collect();
            let shipped: Vec<&Tool> = shipped.iter().collect();
            assert_eq!(names(&pasted), names(&shipped));
            assert_same_definitions(&pasted, &shipped);
            // Spelled out rather than read back from `default_tools()`, so a
            // printer that silently dropped or invented a pane hint fails here
            // even though the two sides would then agree with each other.
            let hints: Vec<(&str, Option<&str>)> = pasted
                .iter()
                .map(|tool| (tool.name(), tool.herdr_agent().map(PaneAgentHint::as_str)))
                .collect();
            assert_eq!(
                hints,
                [
                    ("dsh", None),
                    ("pi", Some("pi")),
                    ("codex", Some("codex")),
                    ("opencode", Some("opencode")),
                    ("claude", Some("claude")),
                    ("copilot", Some("copilot")),
                    ("shell", None),
                ]
            );
        }

        let pasted_launch = report.catalog().expect("the pasted catalog resolves");
        // #749 E3: a *user*-pasted `shell` stays qualified as `home:shell`, so the
        // bare verb is the synthesized fallback appended after the declarations.
        // The paste therefore offers one entry more than it declares, and the
        // affordance that receives the starter's `default_tools` header is that
        // fallback.
        assert!(pasted_launch.has_shell_fallback());
        assert_eq!(pasted_launch.as_slice().len(), shipped.len() + 1);
        assert_eq!(pasted_launch.declarations().len(), shipped.len());
        for (pasted, shipped) in pasted_launch
            .as_slice()
            .iter()
            .take(shipped.len())
            .zip(&shipped)
        {
            assert_eq!(pasted.tool().name(), shipped.name());
            // A declaration is authority, so unlike the pre-#750 catalog its own
            // requests are granted egress rather than reported as unmet.
            assert!(
                pasted.is_authorized_egress(),
                "{} is a declaration",
                shipped.name()
            );
        }
        // The qualified declaration keeps its own facets.
        let pasted_shell = &pasted_launch.as_slice()[shipped.len() - 1];
        assert_eq!(pasted_shell.label(), "home:shell");
        assert!(pasted_shell.persist().is_empty());
        // The fallback carries the starter's `default_tools` grant: the union over
        // the six names the printed header declares, spelled out rather than read
        // back from the printer under test.
        let fallback = &pasted_launch.as_slice()[shipped.len()];
        assert_eq!(fallback.tool().name(), "shell");
        assert_eq!(
            fallback.provisioned().iter().collect::<Vec<_>>(),
            [
                CredentialProvider::Anthropic,
                CredentialProvider::OpenAi,
                CredentialProvider::OpencodeStatic,
                CredentialProvider::Copilot,
                CredentialProvider::Antigravity,
            ],
            "the starter's grant provisions five providers without requiring one"
        );
        assert_eq!(
            fallback
                .persist()
                .iter()
                .map(|path| path.as_path().display().to_string())
                .collect::<Vec<_>>(),
            [".dsh"],
            "`dsh` is the one starter tool that declares persist"
        );
        assert_eq!(
            fallback.guest_env().keys().collect::<Vec<_>>(),
            ["CODEX_HOME"],
            "`codex` is the one starter tool that declares env"
        );
    }

    #[test]
    fn a_named_subset_round_trips_in_request_order() {
        let printed = builtin_tools_toml(&["shell".to_owned(), "codex".to_owned()]).unwrap();
        let shipped = default_tools().unwrap();
        let report = load_as_user(&printed);
        let pasted: Vec<&Tool> = report.declarations().launch_tools().collect();
        assert_eq!(names(&pasted), ["shell", "codex"]);
        let expected: Vec<&Tool> = ["shell", "codex"]
            .iter()
            .map(|name| {
                shipped
                    .iter()
                    .find(|tool| tool.name() == *name)
                    .unwrap_or_else(|| panic!("{name} is shipped"))
            })
            .collect();
        assert_same_definitions(&pasted, &expected);
        assert!(report.catalog().is_ok());
    }

    /// The named-only contract: each name in [`NAMED_ONLY`] really is a shipped
    /// template, is never the shell fallback, and prints only when named. A name
    /// that stopped being shipped would otherwise silently stop being filtered.
    #[test]
    fn named_only_templates_are_shipped_and_left_out_of_the_starter() {
        for name in NAMED_ONLY {
            assert!(
                DEFAULT_TOOLS_TOML.contains(&format!("name = \"{name}\"\n")),
                "{name} is a shipped template"
            );
            assert_ne!(
                *name,
                crate::config::SHELL_TOOL_NAME,
                "the fallback is never filtered"
            );
            let starter = builtin_tools_toml(&[]).unwrap();
            assert!(
                !starter.contains(&format!("name = \"{name}\"\n")),
                "{name} is left out of the starter: {starter}"
            );
            let named = builtin_tools_toml(&[(*name).to_owned()]).unwrap();
            assert!(
                named.contains(&format!("name = \"{name}\"\n")),
                "{name} prints when named: {named}"
            );
        }
    }

    /// **R5.** The named-only refusal, in full: the same guidance `>` gives, then
    /// the one line that says the new-file command above does not declare it.
    #[test]
    fn the_named_only_refusal_is_pinned() {
        let guidance = "Write a new file (`>` is for a file that does not exist yet; create its \
                        directory first):\n  \
                        mkdir -p ~/.config/agent-vm && agent-vm tools print \
                        > ~/.config/agent-vm/config.toml\n\
                        Or append blocks to a file that exists, keeping everything else it sets:\n  \
                        agent-vm tools print agy >> ~/.config/agent-vm/config.toml\n  \
                        Name only tools the file does not declare: a second declaration of a name is\n  \
                        refused. That command appends blocks only; `default_tools = [...]` is a\n  \
                        separate, optional edit, and when you write it the line goes above the\n  \
                        file's first [table] section.\n  \
                        A project config whose `sources` list omits `home` never reads this file.";
        assert_eq!(
            unconfigured_template_refusal("agy").unwrap(),
            format!(
                "\"agy\" is not configured: agent-vm launches only tools a config file \
                 declares.\n{guidance}\n  \
                 `agy` is not in the no-argument starter: append it by name, to a new file too."
            )
        );
    }

    /// A named-only template is a complete, launchable definition when printed by
    /// name: four declared hosts, four ungranted ignored destinations, no provider
    /// or persist.
    #[test]
    fn a_named_only_template_round_trips_when_named() {
        let printed = builtin_tools_toml(&["agy".to_owned()]).unwrap();
        let report = load_as_user(&printed);
        let pasted: Vec<&Tool> = report.declarations().launch_tools().collect();
        assert_eq!(names(&pasted), ["agy"]);
        let shipped = default_tools().unwrap();
        let expected: Vec<&Tool> = shipped.iter().filter(|tool| tool.name() == "agy").collect();
        assert_same_definitions(&pasted, &expected);

        let agy = pasted[0];
        assert_eq!(agy.herdr_agent().map(PaneAgentHint::as_str), Some("agy"));
        assert_eq!(
            agy.credentials(),
            [crate::credential_provider::CredentialProvider::Antigravity]
        );
        assert_eq!(agy.credential_names().len(), 1);
        assert!(agy.declared_tools().is_empty());
        assert!(agy.persist().is_empty());
        assert_eq!(
            agy.guest_env()
                .iter()
                .map(|(key, value)| (key.as_str(), value.as_str()))
                .collect::<Vec<_>>(),
            [("AGY_CLI_FORCE_FILE_TOKEN_STORAGE", "1")]
        );
        assert_eq!(
            agy.argv(),
            [
                "--dangerously-skip-permissions",
                "--gemini_dir=/agent-vm-state/home/.gemini"
            ]
        );
        assert_eq!(
            agy.network_requests()
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            [
                "cloudcode-pa.googleapis.com",
                "daily-cloudcode-pa.googleapis.com",
                "oauth2.googleapis.com",
                "www.googleapis.com",
            ]
        );
        assert_eq!(
            agy.ignore_egress()
                .iter()
                .map(|name| name.as_str())
                .collect::<Vec<_>>(),
            [
                "aicode.googleapis.com",
                "lh3.googleusercontent.com",
                "play.googleapis.com",
                "www.gstatic.com",
            ]
        );
    }

    /// A subset is a fragment for a file that may already hold the rest: printing
    /// `pi` alone loads (syntax and schema are fine) but cannot resolve, and the
    /// header says why. Expanding the reference unasked would change what the user
    /// asked for.
    #[test]
    fn a_printed_reference_must_be_declared_in_the_same_file() {
        let printed = builtin_tools_toml(&["pi".to_owned()]).unwrap();
        let report = load_as_user(&printed);
        let error = report
            .catalog()
            .expect_err("a dangling reference is a catalog error");
        let text = format!("{error:#}");
        assert!(
            text.contains("\"claude\" names no tool in this configuration file"),
            "{text}"
        );
    }

    #[test]
    fn unknown_names_are_reported_together_with_the_builtin_names() {
        let error = builtin_tools_toml(&["codex".to_owned(), "nope".to_owned(), "zz".to_owned()])
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "agent-vm tools print: no built-in tool is named \"nope\", \"zz\"; built-in tools: dsh, pi, codex, opencode, claude, copilot, agy, shell"
        );
        // Each distinct name once, in request order, even when the request repeats
        // one: `zz nope zz` names two problems, not three.
        let error =
            builtin_tools_toml(&["zz".to_owned(), "nope".to_owned(), "zz".to_owned()]).unwrap_err();
        assert_eq!(
            error.to_string(),
            "agent-vm tools print: no built-in tool is named \"zz\", \"nope\"; built-in tools: dsh, pi, codex, opencode, claude, copilot, agy, shell"
        );
    }

    #[test]
    fn a_repeated_name_is_refused() {
        let error = builtin_tools_toml(&["pi".to_owned(), "codex".to_owned(), "pi".to_owned()])
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "agent-vm tools print: \"pi\" is named more than once; a config file declares each tool once"
        );
        // A typo is the likelier mistake, so an unknown name wins the message —
        // and its built-in list is what that user needs. The repeated name appears
        // once: it is one thing to fix.
        let error = builtin_tools_toml(&["nope".to_owned(), "nope".to_owned()]).unwrap_err();
        assert_eq!(
            error.to_string(),
            "agent-vm tools print: no built-in tool is named \"nope\"; built-in tools: dsh, pi, codex, opencode, claude, copilot, agy, shell"
        );
    }

    /// **AC2.** Every template name but `shell` is refused when no config declares
    /// it, in the printer's own words: the new-file command and the append
    /// command, both literal.
    #[test]
    fn an_unconfigured_template_verb_is_refused_with_both_commands() {
        for verb in ["dsh", "pi", "codex", "opencode", "claude", "copilot", "agy"] {
            let refusal = unconfigured_template_refusal(verb)
                .unwrap_or_else(|| panic!("{verb} is a shipped template"));
            assert!(
                refusal.starts_with(&format!(
                    "\"{verb}\" is not configured: agent-vm launches only tools a config file \
                     declares.\n"
                )),
                "{refusal}"
            );
            // Both commands, spelled out: the new file with its directory, and the
            // block-only append that keeps an existing file's other settings.
            assert!(
                refusal.contains(
                    "mkdir -p ~/.config/agent-vm && agent-vm tools print \
                     > ~/.config/agent-vm/config.toml"
                ),
                "{refusal}"
            );
            let append = format!("agent-vm tools print {verb}");
            assert!(refusal.contains(&append), "{refusal}");
            assert!(
                refusal.contains(">> ~/.config/agent-vm/config.toml"),
                "{refusal}"
            );
            // The no-argument starter carries a top-level key, which `>>` would
            // hand to the last table: it is never offered as an append.
            assert!(
                !refusal.contains("tools print >> ~/.config/agent-vm/config.toml"),
                "{refusal}"
            );
            assert!(
                refusal.contains("`default_tools = [...]` is a\n  separate, optional edit"),
                "{refusal}"
            );
            assert!(
                refusal.contains(
                    "A project config whose `sources` list omits `home` never reads this file."
                ),
                "{refusal}"
            );
            // Only a named-only template adds the line that says the new-file
            // command does not declare it.
            assert_eq!(
                refusal.contains("is not in the no-argument starter"),
                verb == "agy",
                "{refusal}"
            );
        }
    }

    /// `shell` is the fallback, so it is never unconfigured; a name that is not a
    /// template, or a spelling that only resembles one, gets clap's own error and
    /// no advice about a tool that does not exist.
    #[test]
    fn only_an_exact_template_name_is_refused() {
        for verb in ["shell", "nope", "", "pi ", " pi", "PI", "claude\n"] {
            assert!(unconfigured_template_refusal(verb).is_none(), "{verb:?}");
        }
    }

    /// `pi` names `claude` and `codex`, so the append command carries its
    /// closure: `tools print pi` alone would print a dangling reference. The
    /// whole text is pinned, so neither half can drift silently.
    #[test]
    fn the_refusal_of_a_template_with_a_closure_lists_the_closure() {
        let guidance = "Write a new file (`>` is for a file that does not exist yet; create its \
                        directory first):\n  \
                        mkdir -p ~/.config/agent-vm && agent-vm tools print \
                        > ~/.config/agent-vm/config.toml\n\
                        Or append blocks to a file that exists, keeping everything else it sets:\n  \
                        agent-vm tools print pi claude codex >> ~/.config/agent-vm/config.toml\n  \
                        Name only tools the file does not declare: a second declaration of a name is\n  \
                        refused. That command appends blocks only; `default_tools = [...]` is a\n  \
                        separate, optional edit, and when you write it the line goes above the\n  \
                        file's first [table] section.\n  \
                        A project config whose `sources` list omits `home` never reads this file.";
        assert_eq!(
            unconfigured_template_refusal("pi").unwrap(),
            format!(
                "\"pi\" is not configured: agent-vm launches only tools a config file \
                 declares.\n{guidance}\n  \
                 `pi` needs `claude` and `codex` in the same file: a `tools` list resolves \
                 only there."
            )
        );
        // A template with no closure prints one name and no closure sentence.
        let guidance = guidance.replace("pi claude codex", "claude");
        assert_eq!(
            unconfigured_template_refusal("claude").unwrap(),
            format!(
                "\"claude\" is not configured: agent-vm launches only tools a config file \
                 declares.\n{guidance}"
            )
        );
    }

    /// argv reaches a diagnostic here, so it must not be able to inject terminal
    /// control sequences.
    #[test]
    fn an_unknown_name_is_escaped() {
        let error = builtin_tools_toml(&["\u{1b}[31mx".to_owned()]).unwrap_err();
        let text = error.to_string();
        assert!(text.contains("\\x1b"), "{text}");
        assert!(!text.contains('\u{1b}'), "{text}");
    }

    // Keys deliberately out of order, and an env value holding every escape.
    const SYNTHETIC: &str = r#"[[tools]]
network_requests = ["b.example", "a.example"]
name = "full"
herdr_agent = "agent-x"
env = { Z = "1", "A.B" = "q\"\\\n\u0007\u007F" }
interactive_shell = true
persist = [".p"]
tools = []
credentials = ["openai"]
args = ["-x", ""]
command = "c"

[[tools]]
name = "bare"
command = "b"
interactive_shell = false
args = []
"#;

    /// Literal output bytes: the escapes are what `basic_string` emits, not TOML
    /// source.
    const EXPECTED: &str = r#"[[tools]]
name = "full"
command = "c"
args = ["-x", ""]
credentials = ["openai"]
tools = []
persist = [".p"]
interactive_shell = true
env = { "A.B" = "q\"\\\n\u0007\u007F", Z = "1" }
network_requests = ["b.example", "a.example"]
herdr_agent = "agent-x"

[[tools]]
name = "bare"
command = "b"
"#;

    /// The header spelled out, independent of [`header`]: both the golden test and
    /// the header test compare against this, so a deleted or reordered sentence
    /// cannot hide behind either of them agreeing with itself.
    fn expected_header() -> String {
        format!(
            "# Built-in tool definitions of agent-vm {}, printed by `agent-vm tools print`.\n\
             # agent-vm launches only declared tools: nothing below is active until a config\n\
             # file declares it.\n\
             # Every declared tool is a launch verb: run it by name, or as \
             <source>:<name> for a sourced one.\n\
             # A tool's `tools` list may name only tools declared in the same file.\n\
             # Rationale comments: crates/agent-vm/src/default-tools.toml.\n",
            env!("AGENT_VM_BUILD_VERSION")
        )
    }

    #[test]
    fn emits_the_canonical_layout() {
        let raw: RawConfig = toml::from_str(SYNTHETIC).expect("the synthetic catalog parses");
        let selected: Vec<&RawTool> = raw.tools.iter().collect();
        assert_eq!(
            render(&selected, None),
            format!("{}\n{EXPECTED}", expected_header()),
            "a named subset is blocks only: no `default_tools` above them"
        );
        // The starter's grant header, with the tool named by the SYNTHETIC list.
        assert_eq!(
            render(&selected, Some(&["only".to_owned()])),
            format!(
                "{}{}\n{EXPECTED}",
                expected_header(),
                defaults_header(&["only".to_owned()])
            )
        );
    }

    /// #749 E9: the complete starter carries the `default_tools` header.
    ///
    /// #750 AC3/AC4: the header key is the first content line, so a reader sees the
    /// grant before any block, and neither output claims a catalog is replaced.
    #[test]
    fn the_starter_carries_the_defaults_header() {
        let printed = builtin_tools_toml(&[]).unwrap();
        // A named-only template is in neither the blocks nor the header: `setup`
        // probes every declaration, and the recommended image predates agy.
        assert!(!printed.contains("name = \"agy\""), "{printed}");
        assert!(
            !printed.contains("replaces the whole built-in catalog"),
            "{printed}"
        );
        let document: toml::Table = toml::from_str(&printed).expect("the starter is TOML");
        assert_eq!(
            document
                .get("default_tools")
                .and_then(toml::Value::as_array),
            Some(
                &["dsh", "pi", "codex", "opencode", "claude", "copilot"]
                    .iter()
                    .map(|name| toml::Value::String((*name).to_owned()))
                    .collect::<Vec<_>>()
            )
        );
        assert_eq!(
            content_line(&printed),
            "default_tools = [\"dsh\", \"pi\", \"codex\", \"opencode\", \"claude\", \"copilot\"]",
            "the header key is the first thing a paste declares: {printed}"
        );
        // The shell block is printed with no `tools` line at all: its grants come
        // from the header above, not from an omitted-list wildcard.
        let shell_block = printed
            .split("[[tools]]\nname = \"shell\"\n")
            .nth(1)
            .expect("the shell block is printed");
        assert!(!shell_block.contains("tools ="), "{shell_block}");
        // A named subset is append-only: no second copy of the top-level key, and
        // the file's first content line is a block the caller can `>>`.
        let subset = builtin_tools_toml(&["codex".to_owned()]).unwrap();
        assert!(!subset.contains("default_tools"), "{subset}");
        assert!(
            !subset.contains("replaces the whole built-in catalog"),
            "{subset}"
        );
        assert_eq!(content_line(&subset), "[[tools]]", "{subset}");
        let replaced: toml::Table = toml::from_str(&subset).expect("the subset is TOML");
        assert_eq!(replaced.keys().collect::<Vec<_>>(), ["tools"]);
    }

    /// The first line that is neither blank nor a comment: what a reader sees, and
    /// what a `>>` makes effective, without the printer's own banner in the way.
    fn content_line(text: &str) -> &str {
        text.lines()
            .find(|line| !line.trim().is_empty() && !line.trim_start().starts_with('#'))
            .expect("the output has more than comments")
    }

    /// Finding 9: both commands, and `>` labelled for a file that does not exist.
    /// The refusal, `doctor` and `setup` print this same text, so none of them can
    /// offer the truncating form to a reader who already has a config file, or the
    /// no-argument starter as an append.
    #[test]
    fn the_guidance_labels_the_truncating_form_for_new_files_only() {
        let guidance = starter_guidance(&["pi", "claude"]);
        assert!(
            guidance.contains(
                "Write a new file (`>` is for a file that does not exist yet; create its directory \
                 first):"
            ),
            "{guidance}"
        );
        assert!(
            guidance.contains("mkdir -p ~/.config/agent-vm && agent-vm tools print >"),
            "{guidance}"
        );
        assert!(
            guidance.contains(
                "Or append blocks to a file that exists, keeping everything else it sets:"
            ),
            "{guidance}"
        );
        assert!(
            guidance.contains("agent-vm tools print pi claude >> ~/.config/agent-vm/config.toml"),
            "{guidance}"
        );
        assert!(
            guidance.contains(
                "`default_tools = [...]` is a\n  separate, optional edit, and when you write it \
                 the line goes above the\n  file's first [table] section."
            ),
            "{guidance}"
        );
        // A caller that knows no missing name still gets a concrete, block-only
        // example: the placeholder form would be unreadable, and the starter is
        // the one output `>>` must never be given.
        let unnamed = starter_guidance(&[]);
        assert!(
            unnamed.contains("agent-vm tools print dsh pi codex opencode claude copilot >>"),
            "{unnamed}"
        );
        assert!(!unnamed.contains("tools print >>"), "{unnamed}");
    }

    #[test]
    fn the_header_states_the_three_rules_a_reader_needs() {
        assert_eq!(header(), expected_header());
    }

    fn any_char() -> impl Strategy<Value = char> {
        prop_oneof![
            any::<char>(),
            proptest::char::range('\0', '\u{9f}'),
            Just('"'),
            Just('\\'),
        ]
    }

    fn any_text() -> impl Strategy<Value = String> {
        proptest::collection::vec(any_char(), 0..8)
            .prop_map(|chars| chars.into_iter().collect::<String>())
    }

    proptest! {
        /// The parser we already ship is the oracle for the escape table: a table
        /// missing DEL or a C1 control would fail here, not in a user's config.
        #[test]
        fn basic_string_round_trips_through_the_parser(value in any_text()) {
            let document = format!("v = {}\n", basic_string(&value));
            let parsed: toml::Table =
                toml::from_str(&document).expect(&document);
            prop_assert_eq!(parsed.get("v").and_then(|value| value.as_str()), Some(value.as_str()));
        }

        #[test]
        fn key_round_trips_through_the_parser(key in any_text()) {
            let document = format!("{} = 1\n", toml_key(&key));
            let parsed: toml::Table =
                toml::from_str(&document).expect(&document);
            prop_assert_eq!(parsed.len(), 1);
            prop_assert!(parsed.contains_key(&key), "{document}");
        }
    }
}
