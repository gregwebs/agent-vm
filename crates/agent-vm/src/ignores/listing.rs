//! One bounded page of a launch's adopted ignores, and the client's validation
//! of it (#904 PR 1).
//!
//! A child of [`super`] on purpose: it can read `DeclaredIgnores`'s map and the
//! private label rules without exposing either. The page is a **read** of what a
//! launch fixed before its first refusal, so nothing here can add, remove or
//! relabel a source; [`AdoptedIgnore`] is validated rather than deserializable so
//! no caller can build one from unchecked wire text.
//!
//! The cursor is the last returned **canonical name**, exclusive, so a page that
//! failed to make progress is detectable rather than silently repeating a name.

use super::{DeclaredIgnores, IgnoredName, displayable_label, label_prefix};
use crate::refusal::SessionId;
use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

/// The most names one page carries.
///
/// A 253-byte name with a 64-byte label, at JSON's worst-case expansion and with
/// framing, fits 512 of them far inside `session_control::MAX_REPLY_BYTES`; the
/// tests measure the real encoded reply rather than trusting the arithmetic. This
/// is a page size, not a launch limit: `MAX_IGNORES` bounds one declaration and
/// a fold can carry several.
pub(crate) const PAGE_NAMES: usize = 512;

/// The most capability tokens a page may advertise, and the longest.
pub(crate) const MAX_CAPABILITIES: usize = 8;
pub(crate) const MAX_CAPABILITY_BYTES: usize = 32;

/// One wire page: whatever the launcher put on the socket, decoded.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct IgnorePage {
    pub(crate) session: SessionId,
    /// `0` means "this set is immutable", which is the only value PR 1 writes.
    pub(crate) generation: u64,
    /// Empty means "no mutation capability is advertised". Never inferred from
    /// `v: 4` alone.
    pub(crate) capabilities: Vec<String>,
    pub(crate) rows: Vec<WireIgnore>,
    pub(crate) more: bool,
}

/// One name on the wire, with every source that adopted it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct WireIgnore {
    pub(crate) name: String,
    pub(crate) sources: Vec<WireSource>,
}

/// One adopted source.
///
/// Internally tagged so a later `session` or `project` source is a name this
/// build rejects rather than a shape it misreads; PR 1 produces and accepts only
/// `tool`. The `#[serde(tag)]` form is why an unknown kind fails the whole page:
/// that is the "unavailable listing" answer, never a row silently dropped.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub(crate) enum WireSource {
    Tool { label: String, clipped: bool },
}

impl WireSource {
    /// The cell a reader sees: `tool NAME`, or `tool NAME (label clipped)` when
    /// the launcher had to cut the name to fit a mark's field.
    pub(crate) fn cell(&self) -> String {
        match self {
            Self::Tool { label, clipped } => {
                let label = crate::config::escape_str(label);
                if *clipped {
                    format!("tool {label} (label clipped)")
                } else {
                    format!("tool {label}")
                }
            }
        }
    }
}

/// One validated name and its sources. Not `Deserialize`: the only way to hold
/// one is [`IgnorePage::checked`], so a caller cannot skip the validation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AdoptedIgnore {
    name: IgnoredName,
    sources: Vec<WireSource>,
}

impl AdoptedIgnore {
    pub(crate) fn name(&self) -> &IgnoredName {
        &self.name
    }

    pub(crate) fn sources(&self) -> &[WireSource] {
        &self.sources
    }
}

impl DeclaredIgnores {
    /// One page of this set, starting strictly after `after`.
    ///
    /// The label is the first declaring tool's, clipped exactly as the mark's
    /// label is, so the listing and `access`'s historical mark agree on the
    /// spelling. `generation` is `0` and `capabilities` is empty: this release
    /// exposes no mutation, and a client must never infer one from `v: 4`.
    pub(crate) fn page(&self, session: &SessionId, after: Option<&IgnoredName>) -> IgnorePage {
        let start = match after {
            Some(after) => std::ops::Bound::Excluded(after),
            None => std::ops::Bound::Unbounded,
        };
        let mut rows = Vec::new();
        let mut more = false;
        for (name, tool) in self.0.range((start, std::ops::Bound::Unbounded)) {
            if rows.len() == PAGE_NAMES {
                // The peek that makes `more` exact instead of a guess.
                more = true;
                break;
            }
            let label = label_prefix(tool);
            rows.push(WireIgnore {
                name: name.as_str().to_owned(),
                sources: vec![WireSource::Tool {
                    label: label.to_owned(),
                    clipped: label.len() != tool.len(),
                }],
            });
        }
        IgnorePage {
            session: session.clone(),
            generation: 0,
            capabilities: Vec::new(),
            rows,
            more,
        }
    }
}

impl IgnorePage {
    /// The page's rows and `more`, or why this build will not use the page.
    ///
    /// Every rejection uses a fixed sentence: a reason assembled from the page
    /// would echo a peer's bytes to the terminal, and the peer chooses them.
    pub(crate) fn checked(
        self,
        expected: &SessionId,
        after: Option<&IgnoredName>,
    ) -> Result<(Vec<AdoptedIgnore>, bool)> {
        if self.session != *expected {
            bail!("an ignores page named another session");
        }
        if self.rows.len() > PAGE_NAMES {
            bail!("an ignores page carried more names than this build reads");
        }
        check_capabilities(&self.capabilities)?;
        if self.more && self.rows.len() != PAGE_NAMES {
            bail!("an ignores page promised more without filling itself");
        }
        // Strict progress, within the page and relative to the cursor: a repeated
        // or out-of-order name would make a continuation loop forever, and a name
        // at or before `after` is one this build already holds.
        let mut previous = after.cloned();
        let mut rows = Vec::with_capacity(self.rows.len());
        for row in self.rows {
            let parsed = IgnoredName::parse(&row.name)
                .map_err(|_| anyhow::anyhow!("an ignores page carried a name that is not one"))?;
            if parsed.as_str() != row.name {
                bail!("an ignores page carried a name that is not canonical");
            }
            if let Some(previous) = &previous
                && parsed <= *previous
            {
                bail!("an ignores page repeated or reordered a name");
            }
            previous = Some(parsed.clone());
            // Exactly one displayable tool label per name: an empty source list
            // claims an adoption with no source, and a second source is a version
            // this build cannot read.
            let [WireSource::Tool { label, .. }] = row.sources.as_slice() else {
                bail!("an ignores page carried a source this build does not read");
            };
            if !displayable_label(label) {
                bail!("an ignores page carried a label this build does not show");
            }
            rows.push(AdoptedIgnore {
                name: parsed,
                sources: row.sources,
            });
        }
        Ok((rows, self.more))
    }
}

/// Bound the advertised capabilities: distinct ASCII tokens, short, few.
///
/// An unknown token is *ignored* rather than refused, so a launcher may add a
/// capability before this build reads it; nothing is enabled by default, and no
/// operation here consults the list at all.
fn check_capabilities(capabilities: &[String]) -> Result<()> {
    if capabilities.len() > MAX_CAPABILITIES {
        bail!("an ignores page advertised more capabilities than this build reads");
    }
    let mut seen: Vec<&str> = Vec::new();
    for capability in capabilities {
        if capability.is_empty()
            || capability.len() > MAX_CAPABILITY_BYTES
            || !capability
                .bytes()
                .all(|byte| byte.is_ascii_graphic() && byte != b'"' && byte != b'\\')
        {
            bail!("an ignores page advertised a capability this build does not read");
        }
        if seen.contains(&capability.as_str()) {
            bail!("an ignores page advertised a capability twice");
        }
        seen.push(capability);
    }
    Ok(())
}
