//! T-accept-1 (ADR-0088 A1, A2, A4): the whole chain a declaration travels —
//! config file to launch grant to refusal feed to the hint and to `access`.
//!
//! Nothing here is hand-built between the config and the feed: the config is a
//! real file through `config::load`, the feed is the one `LaunchPlan::prepare`
//! started, and `run_in` is the production `access`. That is what makes a dropped
//! `LiveSetup.ignores`, a lost label or a mark the renderer ignores fail here.

use base64::Engine as _;

use super::*;

const AGY_IGNORES: [&str; 4] = [
    "play.googleapis.com",
    "aicode.googleapis.com",
    "lh3.googleusercontent.com",
    "www.gstatic.com",
];

fn cursor(offset: u64) -> microsandbox::logs::LogCursor {
    let mut bytes = vec![1u8];
    bytes.extend_from_slice(&0u64.to_le_bytes());
    bytes.extend_from_slice(&offset.to_le_bytes());
    base64::engine::general_purpose::STANDARD
        .encode(bytes)
        .parse()
        .expect("a cursor built in the engine's own encoding")
}

fn log_entry(
    record: &microsandbox::logs::NetworkLogRecord,
    offset: u64,
) -> microsandbox::logs::LogEntry {
    microsandbox::logs::LogEntry {
        timestamp: chrono::DateTime::from_timestamp_millis(1_760_000_000_000).unwrap(),
        source: microsandbox::logs::LogSource::Network,
        session_id: None,
        data: serde_json::to_vec(record).unwrap().into(),
        cursor: cursor(offset),
    }
}

/// The production `access` report over one project's sessions directory.
async fn read_rows(
    sessions: &std::path::Path,
    project: &crate::project::ProjectDir,
) -> (i32, String, String) {
    read_rows_with(sessions, project, None).await
}

/// [`read_rows`] as one `access` subcommand, so the same pre-boot fixture can be
/// read as adoption (`access ignores`) before any ingest, not only as refusals.
async fn read_rows_with(
    sessions: &std::path::Path,
    project: &crate::project::ProjectDir,
    command: Option<crate::access_cmd::AccessSubcommand>,
) -> (i32, String, String) {
    let dir = crate::refusal::log::SessionsDir::open(sessions)
        .expect("the sessions dir")
        .expect("the launch created it");
    let args = crate::access_cmd::Args {
        command,
        session: None,
        all: false,
    };
    let mut out = Vec::new();
    let mut err = Vec::new();
    let route = crate::access_cmd::command_route(&args);
    let view = crate::allowances::ProjectView::empty();
    let ctx = crate::access_cmd::CommandContext::with_directory(
        project,
        Some(&dir),
        &view,
        crate::refusal::feed::now_ms(),
        route,
    )
    .expect("a context over the caller's directory");
    let status =
        tokio::task::block_in_place(|| crate::access_cmd::run_in(ctx, &args, &mut out, &mut err))
            .expect("access succeeds");
    (
        status,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

/// The four ignored names are recorded, marked with their tool and announced by
/// nothing; the first refusal that is not ignored is the one the hint names, and
/// both the live and the ended `access` rows mark the four and keep their allow
/// commands.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agy_declaring_four_ignores_is_quiet_and_the_fifth_is_hinted() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    // A private user config: the tier an operator writes a tool in.
    let dir = tempfile::tempdir().unwrap();
    let user = dir.path().join("config.toml");
    std::fs::write(
        &user,
        format!("[[tools]]\nname = \"agy\"\ncommand = \"agy\"\nignore_egress = {AGY_IGNORES:?}\n"),
    )
    .unwrap();
    std::fs::set_permissions(&user, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut report = crate::config::load(&crate::config::ConfigPaths::for_test(
        Some(user),
        dir.path().join("absent-project.toml"),
    ))
    .expect("the fixture config parses");
    assert!(report.catalog().is_ok(), "the fixture catalog resolves");
    let target = LaunchTarget::Tool {
        entry: Box::new(report.take_entry("agy").expect("`agy` is a verb")),
        tool_args: Vec::new(),
    };
    let (plan, sink) = prepare_with(
        &env,
        target,
        stub_image(),
        env.args(&[]),
        CredentialPreflight::none(),
        false,
    )
    .await
    .expect("the launch prepares");
    assert!(
        String::from_utf8_lossy(&sink).contains("Egress policy"),
        "the fixture is a real launch: {sink:?}"
    );

    let parts = plan.into_boot_parts();
    let sessions = parts.session.sessions_dir();
    let live = parts.resources.live;
    // A session with no bound socket has no live view to assert, so the fixture
    // proves it bound one rather than silently measuring the degraded path.
    assert!(
        crate::refusal::log::SessionsDir::open(&sessions)
            .expect("the sessions dir")
            .expect("the launch created it")
            .socket_path(live.session_id())
            .exists(),
        "the session bound its control socket"
    );
    let refusals = live.refusals().expect("a live refusal feed");
    let (hint, lines) = crate::refusal::feed::Hint::capture();
    let hint = Arc::new(hint);
    let mut dirty = false;
    let mut cursor = None;
    let mut offset = 0;
    for name in AGY_IGNORES {
        offset += 1;
        crate::refusal::feed::accept(
            log_entry(&crate::refusal::tests::dns_query_now(name), offset),
            &refusals,
            &hint,
            &mut dirty,
            &mut cursor,
        );
    }
    assert!(
        lines.lock().unwrap().is_empty(),
        "four ignored refusals said nothing: {:?}",
        lines.lock().unwrap()
    );
    let snapshot = refusals.snapshot();
    assert_eq!(snapshot.entries.len(), AGY_IGNORES.len());
    for entry in &snapshot.entries {
        assert_eq!(
            entry
                .ignored
                .as_ref()
                .map(|mark| (mark.tool.as_str(), mark.count)),
            Some(("agy", 1)),
            "every ignored row names the declaring tool"
        );
    }

    // The first refusal that is not ignored is the one the hint names.
    crate::refusal::feed::accept(
        log_entry(
            &crate::refusal::tests::dns_query_now("fifth-not-ignored.example.org"),
            offset + 1,
        ),
        &refusals,
        &hint,
        &mut dirty,
        &mut cursor,
    );
    assert_eq!(
        lines.lock().unwrap()[..],
        [crate::refusal::feed::hint_line(Some(
            "fifth-not-ignored.example.org"
        ))]
    );

    // The live `access` rows: each ignored row's ACTION is the mark followed by
    // the exact unmarked command, and the fifth row is unmarked.
    let sid = live.session_id().as_str().to_owned();
    let ids: Vec<String> = snapshot
        .entries
        .iter()
        .map(|entry| entry.id.clone())
        .collect();
    let (status, table, err) = read_rows(&sessions, &env.project).await;
    assert_eq!(status, 0, "{err}");
    for id in &ids {
        assert!(
            table.contains(&format!(
                "ignored (tool agy); run `agent-vm access allow {id} --session {sid}` (session) or \
                 `agent-vm access allow {id} --session {sid} --project`"
            )),
            "the live row for {id}:\n{table}"
        );
    }
    assert_eq!(
        table.matches("ignored (tool agy);").count(),
        AGY_IGNORES.len(),
        "only the four declared names are marked:\n{table}"
    );

    // The ended session reads its rows from the log, marks included.
    live.finish().await;
    let (status, table, err) = read_rows(&sessions, &env.project).await;
    assert_eq!(status, 0, "{err}");
    for id in &ids {
        assert!(
            table.contains(&format!(
                "ignored (tool agy); session ended; run `agent-vm access allow {id} --session \
                 {sid} --project`"
            )),
            "the ended row for {id}:\n{table}"
        );
    }
}

/// Assemble one launch of tool `g` with a granted user `[network]` table, so the
/// A5 case can put a grant in every tier that carries one.
async fn prepare_with_user_network_pins(
    env: &TestEnv,
    target: LaunchTarget,
    args: Args,
    user_network: &crate::user_network::UserNetwork,
    pins: Option<LaunchPins>,
) -> (Result<LaunchPlan>, Vec<u8>) {
    let mut sink = Vec::new();
    let result = {
        let mut notices = LaunchNotices::new(&mut sink);
        let resources = match args.resource_ceiling() {
            Ok(resources) => resources,
            Err(err) => return (Err(err), sink),
        };
        let set_scopes = crate::config_sets::scope::SetScopes::empty();
        LaunchPlan::prepare(
            LaunchInputs {
                target,
                image: ImageAcquisition::TestStub(Box::new(stub_image())),
                user_network: Some(user_network),
                user_mounts: None,
                set_scopes: &set_scopes,
                credential_preflight: CredentialPreflight::none(),
                resources,
                trusted_sources: Vec::new(),
                args,
                project: &env.project,
                stdin_is_terminal: false,
                pins,
            },
            &mut notices,
        )
        .await
    };
    (result, sink)
}

/// What one assembled launch hands the runtime, as bytes.
struct Assembly {
    /// The whole sandbox configuration the runtime is given (`apply_to` has
    /// already turned the plan into the network policy and TLS ports).
    sandbox_config: String,
    /// The launch's own policy, serialized.
    policy: String,
    /// The same policy after the project's recorded allowances are folded in at
    /// adoption (`derive_for`), serialized.
    derived_policy: String,
    live: crate::session_control::LiveSession,
}

async fn assemble(
    env: &TestEnv,
    user_network: &crate::user_network::UserNetwork,
    with_ignores: bool,
) -> Assembly {
    assemble_with(env, user_network, with_ignores, None, false).await
}

async fn assemble_with(
    env: &TestEnv,
    user_network: &crate::user_network::UserNetwork,
    with_ignores: bool,
    pins: Option<LaunchPins>,
    root_mode: bool,
) -> Assembly {
    let ignores = if with_ignores {
        "ignore_egress = [\"granted.example\", \"ungranted.example\"]\n"
    } else {
        ""
    };
    let body = format!(
        "[[tools]]\nname = \"g\"\ncommand = \"g\"\nnetwork_requests = [\"api.example.com\"]\n{ignores}"
    );
    let mut report = report_from_user(&body);
    let extra: &[&str] = if root_mode {
        &["--root", "--allow-egress", "cdn.example.net"]
    } else {
        &["--allow-egress", "cdn.example.net"]
    };
    let (plan, sink) = prepare_with_user_network_pins(
        env,
        target_of(&mut report, "g"),
        env.args(extra),
        user_network,
        pins,
    )
    .await;
    assert!(
        String::from_utf8_lossy(&sink).contains("Egress policy"),
        "the fixture is a real launch: {sink:?}"
    );
    let plan = plan.expect("the fixture launch prepares");
    let sandbox_config =
        serde_json::to_string_pretty(plan.config()).expect("a serializable sandbox config");
    let parts = plan.into_boot_parts();
    let network_plan = &parts.network_plan;
    let policy = serde_json::to_string(&network_plan.live_policy_plan(None).policy())
        .expect("a serializable policy");
    let recorded = vec![
        crate::egress_policy::Allowance::parse("project.example").expect("a hostname record"),
        crate::egress_policy::Allowance::parse("tcp://[203.0.113.7]:443")
            .expect("an address record"),
    ];
    let (_, derived) = network_plan
        .live_policy_plan(None)
        .derive_for(recorded)
        .expect("a hostname record inside the launch's intercepted ports derives");
    Assembly {
        sandbox_config,
        policy,
        derived_policy: serde_json::to_string(&derived).expect("a serializable policy"),
        live: parts.resources.live,
    }
}

/// A5 adversarially (spec §2.7, decision 4): an ignore is not authority. With a
/// grant in every tier that can carry one — the verified user `[network]` table,
/// the launched tool's own `network_requests`, the command line, and the
/// project's recorded allowances folded in at adoption — the sandbox
/// configuration and the policies the runtime is handed are byte-identical with
/// and without an `ignore_egress` declaration.
///
/// The two declared names are the shapes the property is about: `granted.example`
/// is granted by the user table (an implementation that let an ignore narrow
/// egress would drop it) and `ungranted.example` is granted by nothing (one that
/// let it widen egress would add it).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ignore_egress_cannot_widen_or_narrow_any_grant_tier() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env._guard.set_var("AGENT_VM_DEBUG_CONFIG", "1");
    // A verified user `[network]` table: one hostname and one address.
    let user_network = crate::user_network::UserNetwork::for_test(
        "user.toml",
        crate::user_network::SavedGroups {
            internet: Some(true),
            lan: Some(true),
            host: None,
        },
        &["granted.example", "10.0.0.5/32"],
    );

    let without = assemble(&env, &user_network, false).await;
    drop(without.live);
    let with = assemble(&env, &user_network, true).await;

    assert_eq!(
        without.sandbox_config, with.sandbox_config,
        "the whole sandbox configuration is unchanged"
    );
    assert_eq!(without.policy, with.policy, "so is the launch's policy");
    assert_eq!(
        without.derived_policy, with.derived_policy,
        "and the policy with the project's recorded allowances folded in"
    );
    // Every tier's grant is still in the policy that carries it: the launch's own
    // (user `[network]`, the tool's requests, the command line), and — after
    // adoption — the project's recorded allowances.
    for granted in [
        "granted.example",
        "api.example.com",
        "cdn.example.net",
        "10.0.0.5",
    ] {
        assert!(
            with.policy.contains(granted) && with.derived_policy.contains(granted),
            "every granted destination is still in the policy: {granted}\n{}",
            with.policy
        );
    }
    for recorded in ["project.example", "203.0.113.7"] {
        assert!(
            with.derived_policy.contains(recorded),
            "the project's recorded grant is still there: {recorded}\n{}",
            with.derived_policy
        );
    }
    assert!(
        !with.policy.contains("ungranted.example")
            && !without.policy.contains("ungranted.example")
            && !with.derived_policy.contains("ungranted.example"),
        "an ignore grants nothing, in any tier"
    );

    // The positive control: this launch really did carry the declaration to its
    // refusal feed, so the equalities above are not two launches that both
    // dropped it.
    let refusals = with.live.refusals().expect("a live refusal feed");
    let mut dirty = false;
    for name in ["granted.example", "ungranted.example"] {
        assert!(
            refusals
                .ingest(
                    &crate::refusal::tests::dns_query_now(name),
                    &mut dirty,
                    crate::refusal::feed::now_ms(),
                )
                .is_some()
        );
    }
    let snapshot = refusals.snapshot();
    for name in ["granted.example", "ungranted.example"] {
        let row = snapshot
            .entries
            .iter()
            .find(|entry| entry.destination_cell().contains(name))
            .unwrap_or_else(|| panic!("no row for {name}: {snapshot:?}"));
        assert_eq!(
            row.ignored.as_ref().map(|mark| mark.tool.as_str()),
            Some("g"),
            "{name} is marked with its declaring tool"
        );
    }
    with.live.finish().await;
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
const B1_WITHOUT_CONFIG: &str = r#"{
  "name": "agent-vm-a915b1-1",
  "image": {
    "Oci": {
      "reference": "example/app:dev",
      "root_disk": {
        "kind": "managed",
        "size_mib": 16384
      }
    }
  },
  "resources": {
    "cpus": 1,
    "memory_mib": 512,
    "max_cpus": 2,
    "max_memory_mib": 8192
  },
  "runtime": {
    "workdir": "/private/tmp/a915b1/project",
    "shell": "/bin/sh",
    "scripts": {},
    "entrypoint": null,
    "cmd": null,
    "hostname": null,
    "user": "0:0",
    "log_level": null,
    "metrics_sample_interval_ms": 200,
    "disable_metrics_sample": false
  },
  "env": [
    {
      "key": "HOME",
      "value": "/root"
    },
    {
      "key": "USER",
      "value": "root"
    },
    {
      "key": "LOGNAME",
      "value": "root"
    },
    {
      "key": "IS_SANDBOX",
      "value": "1"
    },
    {
      "key": "LANG",
      "value": "C.UTF-8"
    }
  ],
  "labels": {},
  "rlimits": [],
  "mounts": [
    {
      "type": "Bind",
      "host": "/private/tmp/a915b1/state/agent-vm/302830063c2f",
      "guest": "/agent-vm-state",
      "options": {
        "readonly": false,
        "noexec": false,
        "nosuid": false,
        "nodev": false
      },
      "stat_virtualization": "strict",
      "host_permissions": "private",
      "follow_root_symlinks": false,
      "quota_mib": null
    },
    {
      "type": "Bind",
      "host": "/private/tmp/a915b1/project",
      "guest": "/private/tmp/a915b1/project",
      "options": {
        "readonly": false,
        "noexec": false,
        "nosuid": false,
        "nodev": false
      },
      "stat_virtualization": "strict",
      "host_permissions": "private",
      "follow_root_symlinks": false,
      "quota_mib": null
    }
  ],
  "patches": [
    {
      "Mkdir": {
        "path": "/private",
        "mode": null
      }
    },
    {
      "Mkdir": {
        "path": "/private/tmp",
        "mode": null
      }
    },
    {
      "Mkdir": {
        "path": "/private/tmp/a915b1",
        "mode": null
      }
    },
    {
      "Mkdir": {
        "path": "/private/tmp/a915b1/project",
        "mode": null
      }
    },
    {
      "Mkdir": {
        "path": "/root/.local",
        "mode": null
      }
    },
    {
      "Mkdir": {
        "path": "/root/.local/share",
        "mode": null
      }
    },
    {
      "Mkdir": {
        "path": "/root/.config",
        "mode": null
      }
    },
    {
      "Symlink": {
        "target": "/agent-vm-state/claude",
        "link": "/root/.claude",
        "replace": true
      }
    },
    {
      "Symlink": {
        "target": "/agent-vm-state/claude.json",
        "link": "/root/.claude.json",
        "replace": true
      }
    },
    {
      "Symlink": {
        "target": "/agent-vm-state/opencode",
        "link": "/root/.local/share/opencode",
        "replace": true
      }
    },
    {
      "Symlink": {
        "target": "/agent-vm-state/opencode-config",
        "link": "/root/.config/opencode",
        "replace": true
      }
    },
    {
      "Symlink": {
        "target": "/agent-vm-state/copilot",
        "link": "/root/.copilot",
        "replace": true
      }
    },
    {
      "Symlink": {
        "target": "/agent-vm-state/gitconfig",
        "link": "/root/.gitconfig",
        "replace": true
      }
    },
    {
      "Symlink": {
        "target": "/agent-vm-state/gh-config",
        "link": "/root/.config/gh",
        "replace": true
      }
    },
    {
      "Symlink": {
        "target": "/agent-vm-state/bash_history",
        "link": "/root/.bash_history",
        "replace": true
      }
    },
    {
      "Symlink": {
        "target": "/agent-vm-state/pi",
        "link": "/root/.pi",
        "replace": true
      }
    }
  ],
  "network": {
    "enabled": true,
    "interface": {},
    "ports": [],
    "policy": {
      "default_egress": "deny",
      "default_ingress": "allow",
      "rules": [
        {
          "direction": "egress",
          "destination": {
            "cidr": "10.0.0.5/32"
          },
          "protocols": [],
          "ports": [],
          "action": "allow"
        },
        {
          "direction": "egress",
          "destination": {
            "group": "host"
          },
          "protocols": [
            "udp",
            "tcp"
          ],
          "ports": [
            {
              "start": 53,
              "end": 53
            }
          ],
          "action": "allow"
        },
        {
          "direction": "egress",
          "destination": {
            "group": "public"
          },
          "protocols": [],
          "ports": [],
          "action": "allow"
        },
        {
          "direction": "egress",
          "destination": {
            "group": "private"
          },
          "protocols": [],
          "ports": [],
          "action": "allow"
        },
        {
          "direction": "egress",
          "destination": {
            "domain": "granted.example"
          },
          "protocols": [
            "tcp"
          ],
          "ports": [
            {
              "start": 443,
              "end": 443
            }
          ],
          "action": "allow"
        },
        {
          "direction": "egress",
          "destination": {
            "domain": "cdn.example.net"
          },
          "protocols": [
            "tcp"
          ],
          "ports": [
            {
              "start": 443,
              "end": 443
            }
          ],
          "action": "allow"
        },
        {
          "direction": "egress",
          "destination": {
            "domain": "api.example.com"
          },
          "protocols": [
            "tcp"
          ],
          "ports": [
            {
              "start": 443,
              "end": 443
            }
          ],
          "action": "allow"
        }
      ]
    },
    "dns": {
      "rebind_protection": true,
      "nameservers": [],
      "query_timeout_ms": 5000
    },
    "tls": {
      "enabled": true,
      "intercepted_ports": [
        443
      ],
      "bypass": [],
      "verify_upstream": true,
      "block_quic_on_intercept": true,
      "upstream_ca_cert": [],
      "scoped_upstream_ca_cert": [],
      "scoped_verify_upstream": [],
      "intercept_ca": {
        "cert_path": null,
        "key_path": null
      },
      "cache": {
        "capacity": 1000,
        "validity_hours": 24
      }
    },
    "strict": true,
    "secrets": {
      "secrets": [],
      "violation_action": "block-and-log"
    },
    "intercept": {
      "rules": [],
      "hook": null,
      "max_request_bytes": 65536
    },
    "max_connections": null,
    "nat64_prefixes": [
      "64:ff9b::/96"
    ],
    "trust_host_cas": false,
    "http": {
      "deny_response": true,
      "deny_response_format": "json"
    }
  },
  "init": null,
  "pull_policy": "IfMissing",
  "security_profile": "default",
  "deployment_profile": "single_tenant",
  "lifecycle": {
    "ephemeral": false,
    "max_duration_secs": null,
    "idle_timeout_secs": null
  },
  "manifest_digest": null,
  "external_mount_policy": "strict"
}"#;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
const B1_WITHOUT_POLICY: &str = r#"{"default_egress":"deny","default_ingress":"allow","rules":[{"direction":"egress","destination":{"cidr":"10.0.0.5/32"},"protocols":[],"ports":[],"action":"allow"},{"direction":"egress","destination":{"group":"host"},"protocols":["udp","tcp"],"ports":[{"start":53,"end":53}],"action":"allow"},{"direction":"egress","destination":{"group":"public"},"protocols":[],"ports":[],"action":"allow"},{"direction":"egress","destination":{"group":"private"},"protocols":[],"ports":[],"action":"allow"},{"direction":"egress","destination":{"domain":"granted.example"},"protocols":["tcp"],"ports":[{"start":443,"end":443}],"action":"allow"},{"direction":"egress","destination":{"domain":"cdn.example.net"},"protocols":["tcp"],"ports":[{"start":443,"end":443}],"action":"allow"},{"direction":"egress","destination":{"domain":"api.example.com"},"protocols":["tcp"],"ports":[{"start":443,"end":443}],"action":"allow"}]}"#;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
const B1_WITHOUT_DERIVED_POLICY: &str = r#"{"default_egress":"deny","default_ingress":"allow","rules":[{"direction":"egress","destination":{"cidr":"10.0.0.5/32"},"protocols":[],"ports":[],"action":"allow"},{"direction":"egress","destination":{"cidr":"203.0.113.7/32"},"protocols":["tcp"],"ports":[{"start":443,"end":443}],"action":"allow"},{"direction":"egress","destination":{"group":"host"},"protocols":["udp","tcp"],"ports":[{"start":53,"end":53}],"action":"allow"},{"direction":"egress","destination":{"group":"public"},"protocols":[],"ports":[],"action":"allow"},{"direction":"egress","destination":{"group":"private"},"protocols":[],"ports":[],"action":"allow"},{"direction":"egress","destination":{"domain":"granted.example"},"protocols":["tcp"],"ports":[{"start":443,"end":443}],"action":"allow"},{"direction":"egress","destination":{"domain":"cdn.example.net"},"protocols":["tcp"],"ports":[{"start":443,"end":443}],"action":"allow"},{"direction":"egress","destination":{"domain":"api.example.com"},"protocols":["tcp"],"ports":[{"start":443,"end":443}],"action":"allow"},{"direction":"egress","destination":{"domain":"project.example"},"protocols":["tcp"],"ports":[{"start":443,"end":443}],"action":"allow"}]}"#;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
const B1_WITH_CONFIG: &str = r#"{
  "name": "agent-vm-a915b1-1",
  "image": {
    "Oci": {
      "reference": "example/app:dev",
      "root_disk": {
        "kind": "managed",
        "size_mib": 16384
      }
    }
  },
  "resources": {
    "cpus": 1,
    "memory_mib": 512,
    "max_cpus": 2,
    "max_memory_mib": 8192
  },
  "runtime": {
    "workdir": "/private/tmp/a915b1/project",
    "shell": "/bin/sh",
    "scripts": {},
    "entrypoint": null,
    "cmd": null,
    "hostname": null,
    "user": "0:0",
    "log_level": null,
    "metrics_sample_interval_ms": 200,
    "disable_metrics_sample": false
  },
  "env": [
    {
      "key": "HOME",
      "value": "/root"
    },
    {
      "key": "USER",
      "value": "root"
    },
    {
      "key": "LOGNAME",
      "value": "root"
    },
    {
      "key": "IS_SANDBOX",
      "value": "1"
    },
    {
      "key": "LANG",
      "value": "C.UTF-8"
    }
  ],
  "labels": {},
  "rlimits": [],
  "mounts": [
    {
      "type": "Bind",
      "host": "/private/tmp/a915b1/state/agent-vm/302830063c2f",
      "guest": "/agent-vm-state",
      "options": {
        "readonly": false,
        "noexec": false,
        "nosuid": false,
        "nodev": false
      },
      "stat_virtualization": "strict",
      "host_permissions": "private",
      "follow_root_symlinks": false,
      "quota_mib": null
    },
    {
      "type": "Bind",
      "host": "/private/tmp/a915b1/project",
      "guest": "/private/tmp/a915b1/project",
      "options": {
        "readonly": false,
        "noexec": false,
        "nosuid": false,
        "nodev": false
      },
      "stat_virtualization": "strict",
      "host_permissions": "private",
      "follow_root_symlinks": false,
      "quota_mib": null
    }
  ],
  "patches": [
    {
      "Mkdir": {
        "path": "/private",
        "mode": null
      }
    },
    {
      "Mkdir": {
        "path": "/private/tmp",
        "mode": null
      }
    },
    {
      "Mkdir": {
        "path": "/private/tmp/a915b1",
        "mode": null
      }
    },
    {
      "Mkdir": {
        "path": "/private/tmp/a915b1/project",
        "mode": null
      }
    },
    {
      "Mkdir": {
        "path": "/root/.local",
        "mode": null
      }
    },
    {
      "Mkdir": {
        "path": "/root/.local/share",
        "mode": null
      }
    },
    {
      "Mkdir": {
        "path": "/root/.config",
        "mode": null
      }
    },
    {
      "Symlink": {
        "target": "/agent-vm-state/claude",
        "link": "/root/.claude",
        "replace": true
      }
    },
    {
      "Symlink": {
        "target": "/agent-vm-state/claude.json",
        "link": "/root/.claude.json",
        "replace": true
      }
    },
    {
      "Symlink": {
        "target": "/agent-vm-state/opencode",
        "link": "/root/.local/share/opencode",
        "replace": true
      }
    },
    {
      "Symlink": {
        "target": "/agent-vm-state/opencode-config",
        "link": "/root/.config/opencode",
        "replace": true
      }
    },
    {
      "Symlink": {
        "target": "/agent-vm-state/copilot",
        "link": "/root/.copilot",
        "replace": true
      }
    },
    {
      "Symlink": {
        "target": "/agent-vm-state/gitconfig",
        "link": "/root/.gitconfig",
        "replace": true
      }
    },
    {
      "Symlink": {
        "target": "/agent-vm-state/gh-config",
        "link": "/root/.config/gh",
        "replace": true
      }
    },
    {
      "Symlink": {
        "target": "/agent-vm-state/bash_history",
        "link": "/root/.bash_history",
        "replace": true
      }
    },
    {
      "Symlink": {
        "target": "/agent-vm-state/pi",
        "link": "/root/.pi",
        "replace": true
      }
    }
  ],
  "network": {
    "enabled": true,
    "interface": {},
    "ports": [],
    "policy": {
      "default_egress": "deny",
      "default_ingress": "allow",
      "rules": [
        {
          "direction": "egress",
          "destination": {
            "cidr": "10.0.0.5/32"
          },
          "protocols": [],
          "ports": [],
          "action": "allow"
        },
        {
          "direction": "egress",
          "destination": {
            "group": "host"
          },
          "protocols": [
            "udp",
            "tcp"
          ],
          "ports": [
            {
              "start": 53,
              "end": 53
            }
          ],
          "action": "allow"
        },
        {
          "direction": "egress",
          "destination": {
            "group": "public"
          },
          "protocols": [],
          "ports": [],
          "action": "allow"
        },
        {
          "direction": "egress",
          "destination": {
            "group": "private"
          },
          "protocols": [],
          "ports": [],
          "action": "allow"
        },
        {
          "direction": "egress",
          "destination": {
            "domain": "granted.example"
          },
          "protocols": [
            "tcp"
          ],
          "ports": [
            {
              "start": 443,
              "end": 443
            }
          ],
          "action": "allow"
        },
        {
          "direction": "egress",
          "destination": {
            "domain": "cdn.example.net"
          },
          "protocols": [
            "tcp"
          ],
          "ports": [
            {
              "start": 443,
              "end": 443
            }
          ],
          "action": "allow"
        },
        {
          "direction": "egress",
          "destination": {
            "domain": "api.example.com"
          },
          "protocols": [
            "tcp"
          ],
          "ports": [
            {
              "start": 443,
              "end": 443
            }
          ],
          "action": "allow"
        }
      ]
    },
    "dns": {
      "rebind_protection": true,
      "nameservers": [],
      "query_timeout_ms": 5000
    },
    "tls": {
      "enabled": true,
      "intercepted_ports": [
        443
      ],
      "bypass": [],
      "verify_upstream": true,
      "block_quic_on_intercept": true,
      "upstream_ca_cert": [],
      "scoped_upstream_ca_cert": [],
      "scoped_verify_upstream": [],
      "intercept_ca": {
        "cert_path": null,
        "key_path": null
      },
      "cache": {
        "capacity": 1000,
        "validity_hours": 24
      }
    },
    "strict": true,
    "secrets": {
      "secrets": [],
      "violation_action": "block-and-log"
    },
    "intercept": {
      "rules": [],
      "hook": null,
      "max_request_bytes": 65536
    },
    "max_connections": null,
    "nat64_prefixes": [
      "64:ff9b::/96"
    ],
    "trust_host_cas": false,
    "http": {
      "deny_response": true,
      "deny_response_format": "json"
    }
  },
  "init": null,
  "pull_policy": "IfMissing",
  "security_profile": "default",
  "deployment_profile": "single_tenant",
  "lifecycle": {
    "ephemeral": false,
    "max_duration_secs": null,
    "idle_timeout_secs": null
  },
  "manifest_digest": null,
  "external_mount_policy": "strict"
}"#;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
const B1_WITH_POLICY: &str = r#"{"default_egress":"deny","default_ingress":"allow","rules":[{"direction":"egress","destination":{"cidr":"10.0.0.5/32"},"protocols":[],"ports":[],"action":"allow"},{"direction":"egress","destination":{"group":"host"},"protocols":["udp","tcp"],"ports":[{"start":53,"end":53}],"action":"allow"},{"direction":"egress","destination":{"group":"public"},"protocols":[],"ports":[],"action":"allow"},{"direction":"egress","destination":{"group":"private"},"protocols":[],"ports":[],"action":"allow"},{"direction":"egress","destination":{"domain":"granted.example"},"protocols":["tcp"],"ports":[{"start":443,"end":443}],"action":"allow"},{"direction":"egress","destination":{"domain":"cdn.example.net"},"protocols":["tcp"],"ports":[{"start":443,"end":443}],"action":"allow"},{"direction":"egress","destination":{"domain":"api.example.com"},"protocols":["tcp"],"ports":[{"start":443,"end":443}],"action":"allow"}]}"#;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
const B1_WITH_DERIVED_POLICY: &str = r#"{"default_egress":"deny","default_ingress":"allow","rules":[{"direction":"egress","destination":{"cidr":"10.0.0.5/32"},"protocols":[],"ports":[],"action":"allow"},{"direction":"egress","destination":{"cidr":"203.0.113.7/32"},"protocols":["tcp"],"ports":[{"start":443,"end":443}],"action":"allow"},{"direction":"egress","destination":{"group":"host"},"protocols":["udp","tcp"],"ports":[{"start":53,"end":53}],"action":"allow"},{"direction":"egress","destination":{"group":"public"},"protocols":[],"ports":[],"action":"allow"},{"direction":"egress","destination":{"group":"private"},"protocols":[],"ports":[],"action":"allow"},{"direction":"egress","destination":{"domain":"granted.example"},"protocols":["tcp"],"ports":[{"start":443,"end":443}],"action":"allow"},{"direction":"egress","destination":{"domain":"cdn.example.net"},"protocols":["tcp"],"ports":[{"start":443,"end":443}],"action":"allow"},{"direction":"egress","destination":{"domain":"api.example.com"},"protocols":["tcp"],"ports":[{"start":443,"end":443}],"action":"allow"},{"direction":"egress","destination":{"domain":"project.example"},"protocols":["tcp"],"ports":[{"start":443,"end":443}],"action":"allow"}]}"#;

/// T-grant-2 / A1 literal baseline: the actual serialized `SandboxConfig`
/// (`serde_json::to_string_pretty(plan.config)`) and both policy strings are
/// pinned byte-for-byte from two independent base processes. The fixed root is
/// recreated under a Rust-held advisory lock and every host-derived serialized
/// input (sandbox name, hook executable, root identity, cache environment) is
/// pinned at fixture input; no byte is normalized.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[tokio::test]
async fn b1_assembled_config_and_policy_bytes_are_literal() {
    let env = TestEnv::new_fixed(
        std::path::Path::new("/private/tmp/a915b1"),
        std::path::Path::new("/private/tmp/a915b1.lock"),
    );
    let user_network = crate::user_network::UserNetwork::for_test(
        "user.toml",
        crate::user_network::SavedGroups {
            internet: Some(true),
            lan: Some(true),
            host: None,
        },
        &["granted.example", "10.0.0.5/32"],
    );
    let pins = LaunchPins {
        sandbox_name: "agent-vm-a915b1-1".to_owned(),
        credential_hook_executable: PathBuf::from("/private/tmp/a915b1/agent-vm-hook"),
    };

    let without = assemble_with(&env, &user_network, false, Some(pins.clone()), true).await;
    drop(without.live);
    let with = assemble_with(&env, &user_network, true, Some(pins), true).await;
    assert_eq!(
        without.sandbox_config, with.sandbox_config,
        "the whole sandbox configuration is unchanged by an ignore declaration"
    );
    assert_eq!(without.policy, with.policy, "so is the launch's policy");
    assert_eq!(
        without.derived_policy, with.derived_policy,
        "and the policy with recorded allowances folded in"
    );
    assert!(
        without
            .sandbox_config
            .contains("\"name\": \"agent-vm-a915b1-1\"")
    );
    assert!(without.policy.contains("granted.example"));
    assert!(without.derived_policy.contains("project.example"));

    let captured =
        crate::test_fixtures::capture_bytes(
            "without.config.json",
            without.sandbox_config.as_bytes(),
        ) | crate::test_fixtures::capture_bytes("without.policy.json", without.policy.as_bytes())
            | crate::test_fixtures::capture_bytes(
                "without.derived_policy.json",
                without.derived_policy.as_bytes(),
            )
            | crate::test_fixtures::capture_bytes(
                "with.config.json",
                with.sandbox_config.as_bytes(),
            )
            | crate::test_fixtures::capture_bytes("with.policy.json", with.policy.as_bytes())
            | crate::test_fixtures::capture_bytes(
                "with.derived_policy.json",
                with.derived_policy.as_bytes(),
            );
    if !captured {
        assert_eq!(without.sandbox_config, B1_WITHOUT_CONFIG);
        assert_eq!(without.policy, B1_WITHOUT_POLICY);
        assert_eq!(without.derived_policy, B1_WITHOUT_DERIVED_POLICY);
        assert_eq!(with.sandbox_config, B1_WITH_CONFIG);
        assert_eq!(with.policy, B1_WITH_POLICY);
        assert_eq!(with.derived_policy, B1_WITH_DERIVED_POLICY);
    }

    // Positive control: the declaration reached the launch's feed, so the
    // equalities are not two launches that both dropped it.
    let refusals = with.live.refusals().expect("a live refusal feed");
    let mut dirty = false;
    for name in ["granted.example", "ungranted.example"] {
        assert!(
            refusals
                .ingest(
                    &crate::refusal::tests::dns_query_now(name),
                    &mut dirty,
                    crate::refusal::feed::now_ms(),
                )
                .is_some()
        );
    }
    let snapshot = refusals.snapshot();
    for name in ["granted.example", "ungranted.example"] {
        let row = snapshot
            .entries
            .iter()
            .find(|entry| entry.destination_cell().contains(name))
            .unwrap_or_else(|| panic!("no row for {name}: {snapshot:?}"));
        assert_eq!(
            row.ignored.as_ref().map(|mark| mark.tool.as_str()),
            Some("g")
        );
    }
    with.live.finish().await;
}

/// #904 PR 1: the listing answers from the **fold a launch actually adopted**,
/// before any refusal exists, and a config edit after preparation changes
/// nothing.
///
/// The shell affordance is the entry that carries the `default_tools` closure, so
/// launching it makes the folded set one that includes an **inherited** name: the
/// row's label is the tool that declared it, not the entry that launched.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prepared_launch_lists_folded_ignores_before_ingest() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    let dir = tempfile::tempdir().unwrap();
    let user = dir.path().join("config.toml");
    std::fs::write(
        &user,
        "default_tools = [\"helper\"]\n\n\
         [[tools]]\nname = \"helper\"\ncommand = \"helper\"\n\
         ignore_egress = [\"inherited.example.com\"]\n",
    )
    .unwrap();
    std::fs::set_permissions(&user, std::fs::Permissions::from_mode(0o600)).unwrap();
    let project_config = dir.path().join("absent-project.toml");
    let mut report = crate::config::load(&crate::config::ConfigPaths::for_test(
        Some(user.clone()),
        project_config.clone(),
    ))
    .expect("the fixture config parses");
    assert!(report.catalog().is_ok(), "the fixture catalog resolves");
    let target = LaunchTarget::Tool {
        entry: Box::new(report.take_entry("shell").expect("the shell affordance")),
        tool_args: Vec::new(),
    };
    let (plan, _sink) = prepare_with(
        &env,
        target,
        stub_image(),
        env.args(&[]),
        CredentialPreflight::none(),
        false,
    )
    .await
    .expect("the launch prepares");

    let parts = plan.into_boot_parts();
    let sessions = parts.session.sessions_dir();
    let live = parts.resources.live;
    let id = live.session_id().as_str().to_owned();
    let modify = crate::project::ProjectDir::from_path_for_tests(dir.path()).unwrap();

    // Before any refusal: the inherited name is listed, under the tool that
    // declared it, and the report is the ignores table rather than the refusals
    // one.
    let ignores = || {
        Some(crate::access_cmd::AccessSubcommand::Ignores(
            crate::access_cmd::IgnoresArgs {
                session: Some(id.clone()),
            },
        ))
    };
    let (status, out, err) = read_rows_with(&sessions, &modify, ignores()).await;
    assert_eq!(status, 0, "{out}{err}");
    assert!(out.contains("tool helper"), "the declaring tool: {out}");
    assert!(out.contains("inherited.example.com"), "{out}");
    assert!(out.contains("adopted"), "{out}");
    assert!(
        !out.contains("COUNT") && !out.contains("FIRST-SEEN"),
        "no refusal row exists yet: {out}"
    );

    // The config changes after the launch prepared. The launch fixed its set
    // before its first refusal, so the answer does not change.
    std::fs::write(
        &user,
        "default_tools = [\"helper\"]\n\n\
         [[tools]]\nname = \"helper\"\ncommand = \"helper\"\n\
         ignore_egress = [\"changed.example.com\"]\n",
    )
    .unwrap();
    std::fs::set_permissions(&user, std::fs::Permissions::from_mode(0o600)).unwrap();
    let (status, out, err) = read_rows_with(&sessions, &modify, ignores()).await;
    assert_eq!(status, 0, "{out}{err}");
    assert!(out.contains("inherited.example.com"), "{out}");
    assert!(
        !out.contains("changed.example.com"),
        "a config edit cannot rewrite what this launch adopted: {out}"
    );
}

/// A real config that names one hostname from **two tools** reaches the listing as
/// one row under the first declarer.
///
/// `config.rs`'s fold is first-wins and `access_cmd/tests.rs` shows the first
/// label, but the listing's set there enters through `DeclaredIgnores::for_tests`.
/// This case closes that gap: two `[[tools]]` blocks, both carried by the same
/// `default_tools` closure, through the real prepared launch to the rendered
/// table. Under a last-wins fold the row would say `tool other`, and under a fold
/// that kept both it would appear twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prepared_launch_lists_one_row_for_a_name_two_tools_declare() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    let dir = tempfile::tempdir().unwrap();
    let user = dir.path().join("config.toml");
    std::fs::write(
        &user,
        "default_tools = [\"helper\", \"other\"]\n\n\
         [[tools]]\nname = \"helper\"\ncommand = \"helper\"\n\
         ignore_egress = [\"shared.example.com\", \"helper.example.com\"]\n\n\
         [[tools]]\nname = \"other\"\ncommand = \"other\"\n\
         ignore_egress = [\"shared.example.com\", \"other.example.com\"]\n",
    )
    .unwrap();
    std::fs::set_permissions(&user, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut report = crate::config::load(&crate::config::ConfigPaths::for_test(
        Some(user),
        dir.path().join("absent-project.toml"),
    ))
    .expect("the fixture config parses");
    assert!(report.catalog().is_ok(), "the fixture catalog resolves");
    let target = LaunchTarget::Tool {
        entry: Box::new(report.take_entry("shell").expect("the shell affordance")),
        tool_args: Vec::new(),
    };
    let (plan, _sink) = prepare_with(
        &env,
        target,
        stub_image(),
        env.args(&[]),
        CredentialPreflight::none(),
        false,
    )
    .await
    .expect("the launch prepares");

    let parts = plan.into_boot_parts();
    let sessions = parts.session.sessions_dir();
    let live = parts.resources.live;
    let id = live.session_id().as_str().to_owned();
    let project = crate::project::ProjectDir::from_path_for_tests(dir.path()).unwrap();
    let command = || {
        Some(crate::access_cmd::AccessSubcommand::Ignores(
            crate::access_cmd::IgnoresArgs {
                session: Some(id.clone()),
            },
        ))
    };
    let (status, out, err) = read_rows_with(&sessions, &project, command()).await;
    assert_eq!(status, 0, "{out}{err}");

    // The shared name: exactly one row, under the first declarer in fold order.
    assert_eq!(
        out.matches("shared.example.com").count(),
        1,
        "one destination, one row: {out}"
    );
    let shared = out
        .lines()
        .find(|line| line.ends_with("shared.example.com"))
        .unwrap_or_else(|| panic!("no shared row in {out}"));
    assert!(
        shared.contains("tool helper"),
        "the first declarer's label: {shared}"
    );
    assert!(
        !shared.contains("tool other"),
        "the second declarer must not relabel it: {shared}"
    );
    // Both tools still contribute their own names, so the closure really is the
    // two-tool one and not a fixture that collapsed to a single member.
    let helper = out
        .lines()
        .find(|line| line.ends_with("helper.example.com"))
        .unwrap_or_else(|| panic!("helper's own name in {out}"));
    assert!(helper.contains("tool helper"), "{helper}");
    let other = out
        .lines()
        .find(|line| line.ends_with("other.example.com"))
        .unwrap_or_else(|| panic!("other's own name in {out}"));
    assert!(other.contains("tool other"), "{other}");
    assert_eq!(
        out.matches("adopted").count(),
        3,
        "three destinations: {out}"
    );
}
