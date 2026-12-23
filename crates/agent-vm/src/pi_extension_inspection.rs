//! Read-only inspection of project-scoped guest Pi extension state.
//!
//! The image does not expose a runtime manifest for its Pi extensions. Keep the
//! small identity table here in sync with the Pi wrapper and default tool
//! configuration. This module only detects duplicates. It never changes guest
//! state or prevents a launch.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::host_paths::{EntryType, GuestStateDir};
use crate::pi_credential_inspection::{Json, member, parse_document};

const MAX_EXTENSION_ID_BYTES: usize = 128;
const MAX_RETAINED_FINDINGS: usize = 32;
const SETTINGS_PATH: &str = "pi/agent/settings.json";
const EXTENSIONS_PATH: &str = "pi/agent/extensions";

/// The image-owned Pi extension identities at this agent-vm revision.
///
/// There is no runtime image manifest. The package comes from the Pi wrapper's
/// `/opt/agent-vm/pi-packages` tree. The files come from its
/// `/opt/agent-vm/pi-extensions` tree. Keep this table in sync with those
/// image definitions when either changes.
const IMAGE_OWNED_EXTENSIONS: [ImageOwnedExtension; 3] = [
    ImageOwnedExtension {
        identity: "pi-claude-bridge",
        kind: ImageOwnedKind::Package,
    },
    ImageOwnedExtension {
        identity: "agent-vm-codex",
        kind: ImageOwnedKind::File,
    },
    ImageOwnedExtension {
        identity: "guest-credential-warning",
        kind: ImageOwnedKind::File,
    },
];

#[derive(Clone, Copy)]
struct ImageOwnedExtension {
    identity: &'static str,
    kind: ImageOwnedKind,
}

#[derive(Clone, Copy)]
enum ImageOwnedKind {
    Package,
    File,
}

impl ImageOwnedKind {
    fn label(self) -> &'static str {
        match self {
            Self::Package => "package",
            Self::File => "extension file",
        }
    }
}

/// The fixed header also gives driven launch tests a stable assertion target.
pub(crate) const LAUNCH_WARNING_HEADER: &str =
    "==> WARNING: duplicate Pi extensions in this project's persistent state";

/// Inspect user-installed Pi extension entries in `state_dir`.
///
/// Every guest-state acquisition failure is intentionally quiet. This is an
/// advisory scanner on the launch path. It must not turn a missing, malformed,
/// oversized or hostile state entry into a launch refusal.
pub(crate) fn inspect_project(state_dir: &Path) -> PiExtensionReport {
    let Ok(Some(guest)) = GuestStateDir::open_if_present(state_dir) else {
        return PiExtensionReport::default();
    };

    let mut identities = BTreeMap::new();
    inspect_packages(&guest, &mut identities);
    inspect_extension_files(&guest, &mut identities);
    PiExtensionReport::from_identities(identities)
}

#[derive(Default)]
pub(crate) struct PiExtensionReport {
    findings: Vec<Finding>,
    truncated: bool,
}

impl PiExtensionReport {
    fn from_identities(identities: BTreeMap<String, usize>) -> Self {
        let mut report = Self::default();
        for image in IMAGE_OWNED_EXTENSIONS {
            if identities.contains_key(image.identity) {
                report.push(Finding::ImageDuplicate(image));
            }
        }
        for (identity, count) in identities {
            if count > 1 {
                report.push(Finding::RepeatedUserIdentity { identity, count });
            }
        }
        report
    }

    fn push(&mut self, finding: Finding) {
        if self.findings.len() < MAX_RETAINED_FINDINGS {
            self.findings.push(finding);
        } else {
            self.truncated = true;
        }
    }

    /// The advisory launch warning, if duplicate identities were found.
    pub(crate) fn launch_warning(&self) -> Option<String> {
        if self.findings.is_empty() {
            return None;
        }

        let mut warning = String::from(LAUNCH_WARNING_HEADER);
        for finding in &self.findings {
            warning.push_str("\n    ");
            warning.push_str(&finding.render());
        }
        if self.truncated {
            warning.push_str("\n    Additional duplicate identities were not shown.");
        }
        warning.push_str(
            "\n    Remove the user-installed copy from guest ~/.pi/agent/settings.json or ~/.pi/agent/extensions.",
        );
        if self.findings.iter().any(Finding::is_bridge) {
            warning.push_str(
                "\n    Set AGENT_VM_PI_NO_BRIDGE=1 to disable the image-owned pi-claude-bridge package instead.",
            );
        }
        Some(warning)
    }
}

enum Finding {
    ImageDuplicate(ImageOwnedExtension),
    RepeatedUserIdentity { identity: String, count: usize },
}

impl Finding {
    fn is_bridge(&self) -> bool {
        matches!(
            self,
            Self::ImageDuplicate(ImageOwnedExtension {
                identity: "pi-claude-bridge",
                ..
            })
        )
    }

    fn render(&self) -> String {
        match self {
            Self::ImageDuplicate(image) => format!(
                "{}: user-installed copy duplicates the image-owned {}",
                crate::one_line::text(image.identity),
                image.kind.label()
            ),
            Self::RepeatedUserIdentity { identity, count } => format!(
                "{}: user extension identity appears {count} times",
                crate::one_line::text(identity)
            ),
        }
    }
}

fn inspect_packages(guest: &GuestStateDir, identities: &mut BTreeMap<String, usize>) {
    let Ok(Some(bytes)) = guest.read(Path::new(SETTINGS_PATH)) else {
        return;
    };
    let Some(document) = parse_document(&bytes) else {
        return;
    };
    let Some(Json::Array(items)) = document
        .as_object()
        .and_then(|members| member(members, "packages"))
    else {
        return;
    };
    for item in items {
        let source = match item {
            Json::String(source) => Some(source.as_str()),
            Json::Object(members) => member(members, "source").and_then(Json::as_str),
            _ => None,
        };
        if let Some(identity) = source.and_then(package_identity) {
            record(identities, identity);
        }
    }
}

fn inspect_extension_files(guest: &GuestStateDir, identities: &mut BTreeMap<String, usize>) {
    let Ok(Some(names)) = guest.list_dir(Path::new(EXTENSIONS_PATH)) else {
        return;
    };
    for name in names {
        let relative: PathBuf = Path::new(EXTENSIONS_PATH).join(&name);
        if !matches!(
            guest.entry_type(&relative),
            Ok(Some(EntryType::RegularFile))
        ) {
            continue;
        }
        let Some(name) = name.to_str() else {
            continue;
        };
        if let Some(identity) = extension_identity(name) {
            record(identities, identity);
        }
    }
}

fn extension_identity(name: &str) -> Option<String> {
    let stem = [".mjs", ".cjs", ".js", ".ts"]
        .into_iter()
        .find_map(|suffix| name.strip_suffix(suffix))
        .unwrap_or(name);
    bounded_identity(stem)
}

fn record(identities: &mut BTreeMap<String, usize>, identity: String) {
    let count = identities.entry(identity).or_default();
    *count = count.saturating_add(1);
}

fn package_identity(source: &str) -> Option<String> {
    let source = source
        .strip_prefix("npm:")
        .or_else(|| source.strip_prefix("file:"))
        .unwrap_or(source);
    if source.starts_with('@') || !source.contains('/') {
        return npm_package_identity(source);
    }

    let source = source.split(['#', '?']).next()?.trim_end_matches('/');
    let name = source
        .rsplit(['/', '\\'])
        .next()?
        .strip_suffix(".git")
        .unwrap_or(source.rsplit(['/', '\\']).next()?);
    bounded_identity(name)
}

fn npm_package_identity(source: &str) -> Option<String> {
    let last_slash = source.rfind('/').unwrap_or(0);
    let source = match source.rfind('@') {
        Some(version_at) if version_at > last_slash => &source[..version_at],
        _ => source,
    };
    bounded_identity(source)
}

fn bounded_identity(identity: &str) -> Option<String> {
    if identity.is_empty() || identity.len() > MAX_EXTENSION_ID_BYTES {
        return None;
    }
    Some(identity.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_sources_normalize_to_the_extension_identity() {
        for source in [
            "npm:pi-claude-bridge@0.13.3",
            "git+https://example.invalid/extensions/pi-claude-bridge.git#v1",
            "../extensions/pi-claude-bridge",
            "file:pi-claude-bridge",
        ] {
            assert_eq!(
                package_identity(source).as_deref(),
                Some("pi-claude-bridge")
            );
        }
    }

    #[test]
    fn extension_files_normalize_to_stems() {
        for name in [
            "pi-claude-bridge.js",
            "pi-claude-bridge.ts",
            "pi-claude-bridge.mjs",
            "pi-claude-bridge.cjs",
        ] {
            assert_eq!(
                extension_identity(name).as_deref(),
                Some("pi-claude-bridge")
            );
        }
    }

    #[test]
    fn report_keeps_image_duplicates_before_repeated_user_identities() {
        let report = PiExtensionReport::from_identities(BTreeMap::from([
            ("pi-claude-bridge".to_owned(), 2),
            ("third-party".to_owned(), 2),
        ]));
        let warning = report.launch_warning().unwrap();
        assert!(warning.contains("pi-claude-bridge: user-installed copy duplicates"));
        assert!(warning.contains("pi-claude-bridge: user extension identity appears 2 times"));
        assert!(warning.contains("third-party: user extension identity appears 2 times"));
        assert!(warning.contains("AGENT_VM_PI_NO_BRIDGE=1"));
    }
}
