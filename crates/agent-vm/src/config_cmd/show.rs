//! `agent-vm config show`: the effective configuration, rendered from the
//! resolution state carried by CLI dispatch. It never discovers, stats, or loads
//! config itself; its header presence fact was captured before that load.
//!
//! Read-only. `show` never prints a CLI or environment override; it describes the
//! project's config files only. The renderers are `doctor`'s, so the two surfaces
//! cannot drift — except for `[network]`, where `show` prints the **complete**
//! resolved allowance while `doctor`'s bounded reference block stays supplemental
//! provenance (#739 findings 10 and C2).

use anyhow::{Context as _, Result};

use crate::config::ConfigReport;

pub(super) fn run(route: super::ConfigShowRoute) -> Result<i32> {
    let mut out = std::io::stdout().lock();
    let mut err = std::io::stderr().lock();
    run_with(route, &mut out, &mut err)
}

pub(super) fn run_with(
    route: super::ConfigShowRoute,
    out: &mut impl std::io::Write,
    err: &mut impl std::io::Write,
) -> Result<i32> {
    let (header, config) = match route {
        super::ConfigShowRoute::Observed { header, config } => (header, config),
        super::ConfigShowRoute::Refused(error) => return Err(error),
        #[cfg(test)]
        super::ConfigShowRoute::Unobserved => {
            return Err(anyhow::anyhow!(
                "internal: config show route was not observed"
            ));
        }
    };
    // The header precedes the body/error so a refusal still says which file it
    // describes, from the observation captured before the resolution load.
    let header = if header.found {
        format!(
            "project config: {} (found)\n",
            crate::one_line::path(&header.config_path)
        )
    } else {
        format!(
            "project config: {} (absent; the implicit home source applies)\n",
            crate::one_line::path(&header.config_path)
        )
    };
    out.write_all(header.as_bytes())
        .context("writing the project config header")?;

    match &config {
        crate::config::ConfigState::Loaded(report) => render(report, out, err),
        crate::config::ConfigState::LoadFailed { failure, .. } => {
            out.flush().context("writing `config show` output")?;
            let _ = writeln!(err, "error: {:#}", failure.error());
            Ok(1)
        }
    }
}

fn render(
    report: &ConfigReport,
    out: &mut impl std::io::Write,
    err: &mut impl std::io::Write,
) -> Result<i32> {
    use crate::doctor::{describe_image_tiers, describe_sources, describe_tier};

    // `show` borrows one loaded report throughout; its catalog failure exits 1
    // after the image rows.
    let sources = describe_sources(report.sources());
    let sources = if sources.is_empty() {
        format!(
            "sources: implicit\n  home {} [trust=true, allow=true]\n",
            describe_tier(report.user(), "user")
        )
    } else {
        sources
    };
    // R22: `config show` has no selection and never manufactures one, so it reads
    // no Dockerfile store and renders the pure `Pin: not checked` row.
    let image = describe_image_tiers(
        report.images(),
        &crate::boot_image::TierPinObservation::NoUsableSelection,
    );
    let choices = report.project_choices();
    let mounts = render_mounts(report);
    let network = report
        .user_network()
        .map(render_network)
        .unwrap_or_else(|| "network: none\n".to_owned());
    let egress_references = report
        .user_network()
        .map(crate::doctor::describe_egress_references)
        .unwrap_or_default();

    out.write_all(sources.as_bytes())
        .context("writing `config show` sources")?;
    out.write_all(b"image:\n")
        .context("writing `config show` image")?;
    for line in image.lines() {
        writeln!(out, "  {line}").context("writing `config show` image")?;
    }

    let catalog = match report.catalog() {
        Ok(catalog) => catalog,
        Err(error) => {
            out.flush().context("writing `config show` output")?;
            let _ = writeln!(err, "error: {error:#}");
            return Ok(1);
        }
    };
    let default_tools = if catalog.direct_defaults().is_empty() {
        "default_tools: none\n".to_owned()
    } else {
        crate::doctor::describe_default_tools(catalog)
    };
    out.write_all(default_tools.as_bytes())
        .context("writing `config show` default_tools")?;
    let line = |label: &str, values: &[String]| {
        if values.is_empty() {
            format!("{label}: none\n")
        } else {
            format!("{label}: {}\n", values.join(", "))
        }
    };
    out.write_all(line("use_tools", &choices.use_tools).as_bytes())
        .context("writing `config show` use_tools")?;
    out.write_all(line("use_mounts", &choices.use_mounts).as_bytes())
        .context("writing `config show` use_mounts")?;
    out.write_all(line("use_egress", &choices.use_egress).as_bytes())
        .context("writing `config show` use_egress")?;
    out.write_all(mounts.as_bytes())
        .context("writing `config show` mounts")?;
    out.write_all(network.as_bytes())
        .context("writing `config show` network")?;
    out.write_all(egress_references.as_bytes())
        .context("writing `config show` egress references")?;
    out.flush().context("writing `config show` output")?;
    Ok(0)
}

/// The merged top-level mount list. Tool-owned mounts are not top-level
/// authority and are not listed.
fn render_mounts(report: &ConfigReport) -> String {
    let Some(defaults) = report
        .user_mounts()
        .and_then(crate::config_mounts::UserMounts::defaults)
    else {
        return "mounts: none\n".to_owned();
    };
    let rows: Vec<String> = defaults
        .requests()
        .map(|request| {
            format!(
                "  {}: {}",
                request.origin,
                request
                    .mount
                    .source_spelling
                    .render(request.origin.declaration())
            )
        })
        .collect();
    if rows.is_empty() {
        return "mounts: none\n".to_owned();
    }
    format!("mounts:\n{}\n", rows.join("\n"))
}

/// `[network]` with the **complete** deduplicated resolved allowance.
///
/// Every resolved allowance is listed, whether the file wrote the literal itself
/// or reached it through a `set:` reference: an expansion is effective exactly
/// when the literal is, and filtering to direct entries reported `none` for a
/// project whose only grant came from a set. `doctor`'s bounded block below names
/// the provenance. Nothing is capped here: a legal set expanding past 64 grants
/// must not let `show` report success while omitting what is granted.
fn render_network(network: &crate::user_network::UserNetwork) -> String {
    let egress = network.egress();
    let files: Vec<String> = egress
        .files
        .iter()
        .map(|file| crate::one_line::path(file).to_string())
        .collect();
    let mut out = String::from("network:\n");
    out.push_str(&format!("  files: {}\n", files.join(", ")));
    for (label, value) in [
        ("internet", egress.internet),
        ("lan", egress.lan),
        ("host", egress.host),
    ] {
        if let Some(value) = value {
            out.push_str(&format!("  {label}: {value}\n"));
        }
    }
    let allowances: Vec<String> = network
        .allowances()
        .allowances()
        .map(ToString::to_string)
        .collect();
    if allowances.is_empty() {
        out.push_str("  allow_egress: none\n");
    } else {
        out.push_str(&format!("  allow_egress: {}\n", allowances.join(", ")));
    }
    out
}
