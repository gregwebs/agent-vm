//! The one resolver both set kinds and every referencing surface share (#738,
//! AC4): `set:NAME`, `set:ALIAS:NAME`, `use_mounts`/`use_egress`, `--mount` and
//! `--allow-egress`.
//!
//! Before #738 each surface re-derived the answer from a list of aliases: the
//! project config's own binder, `mount_selection::explicit_set` and
//! `egress_reference::resolve` each decided "is this alias declared, does that
//! file exist, does it declare the name, is there a conflict". Three copies of one
//! decision is three chances to disagree, and P2 gives them a namespace with more
//! than one holder, where the disagreement becomes reachable. So the decision lives
//! here once — as a proved kernel over five facts
//! ([`resolution`]) plus the lookup order that turns facts into a table read.
//!
//! The rule (B1.1):
//!
//! 1. A **qualified** reference never consults a local name: it is `Named` or
//!    `UnknownInSource`, and the kernel's `ensures` says so.
//! 2. The aliases are the project's *declared* ones, present or not, so a
//!    reference to a declared file that does not exist is "that source has no
//!    file", not "no such source".
//! 3. A named holder's **captured verdict** is checked before its contents are
//!    read (G9): an unverified, tools-only default user config cannot answer a
//!    lookup, and no sentence about its sets is ever printed.
//! 4. An unqualified name consults the project's own table first, then
//!    `use_mounts`/`use_egress`, then uniqueness across the sources, then a
//!    conflict naming every candidate and both ways to settle it (G2).
//!
//! Nothing here does I/O: every table was compiled by the read that measured it.

use super::reference::SetReference;
use crate::config_authority::{ReferenceTrust, UntrustedConfig};
use crate::config_sources::{AliasScope, SourceAlias};
use std::{
    fmt,
    path::{Path, PathBuf},
    sync::Arc,
};
use vstd::prelude::*;

verus! {

/// What the resolver knows before it reads a table (B1.2).
///
/// Facts, not a search: every field is one question about the bytes the load
/// already read, so the decision can be proved without a table in sight.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResolutionFacts {
    /// The reference names a holder (`set:ALIAS:NAME`), which is exactly what a
    /// sourced file may not write.
    pub qualified: bool,
    /// That holder's table declares the name. Meaningless unless `qualified`.
    pub alias_declares: bool,
    /// The project config itself declares the name.
    pub project_declares: bool,
    /// A `use_mounts`/`use_egress` entry targets the name.
    pub chosen: bool,
    /// How many source holders declare the name, saturated at two: the difference
    /// between "unique" and "conflict" is the only thing the number decides.
    pub others: u8,
}

/// The answer [`resolution`] returns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resolution {
    /// A qualified reference whose named holder declares the name.
    Named,
    /// A qualified reference whose named holder does not: never a fallback.
    UnknownInSource,
    /// The project config declares the name, so it wins unqualified.
    ProjectLocal,
    /// A `use_*` choice settles the unqualified name.
    Chosen,
    /// Exactly one source holder declares the name.
    Unique,
    /// No holder declares it.
    Unknown,
    /// Two or more source holders declare it and nothing settles it.
    Conflict,
}

/// The whole decision, stated so no wiring can let a local name answer a
/// qualified reference (the G9 shadow bypass).
pub fn resolution(f: ResolutionFacts) -> (r: Resolution)
    ensures
        f.qualified ==> (r == Resolution::Named || r == Resolution::UnknownInSource),
        f.qualified && f.alias_declares ==> r == Resolution::Named,
        f.qualified && !f.alias_declares ==> r == Resolution::UnknownInSource,
        !f.qualified && f.project_declares ==> r == Resolution::ProjectLocal,
        !f.qualified && !f.project_declares && f.chosen ==> r == Resolution::Chosen,
        !f.qualified && !f.project_declares && !f.chosen && f.others == 1
            ==> r == Resolution::Unique,
        !f.qualified && !f.project_declares && !f.chosen && f.others == 0
            ==> r == Resolution::Unknown,
        !f.qualified && !f.project_declares && !f.chosen && f.others >= 2
            ==> r == Resolution::Conflict,
{
    if f.qualified {
        return if f.alias_declares {
            Resolution::Named
        } else {
            Resolution::UnknownInSource
        };
    }
    if f.project_declares {
        return Resolution::ProjectLocal;
    }
    if f.chosen {
        return Resolution::Chosen;
    }
    if f.others == 1 {
        return Resolution::Unique;
    }
    if f.others == 0 {
        return Resolution::Unknown;
    }
    Resolution::Conflict
}

} // verus!

/// Which namespace a `use_*` key settles, and which table a reference reads.
///
/// Named rather than a `&'static str` pair at each call site: the key's spelling,
/// the table it reads and the noun its sentences use move together, and a
/// transposed pair would refuse `use_egress` with `use_mounts`' words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SetKey {
    Mounts,
    Egress,
}

impl SetKey {
    /// The key's own spelling, exactly as written in a project config.
    pub(crate) fn field(self) -> &'static str {
        match self {
            Self::Mounts => "use_mounts",
            Self::Egress => "use_egress",
        }
    }

    /// The noun its sentences use for what the key settles.
    pub(crate) fn noun(self) -> &'static str {
        match self {
            Self::Mounts => "mount set",
            Self::Egress => "egress set",
        }
    }

    /// The table a chosen name must be declared in.
    pub(crate) fn table(self) -> &'static str {
        match self {
            Self::Mounts => "[mount_sets]",
            Self::Egress => "[egress_sets]",
        }
    }
}

/// Who answered a lookup (G10). The project is its own holder: `set:project:NAME`
/// is not a spelling, because a source may be aliased `project`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Holder {
    Project,
    Source(SourceAlias),
}

/// What a resolved set *is* (G10): the file that declared it and its exact name.
///
/// Equality, hashing and deduplication use this and nothing else, so
/// `set:corp` and `set:home:corp` reaching one file are one identity while the
/// same name in two files is two. The spelling is deliberately absent: rendering
/// keeps the first use's (`ReferenceRow::first`), so single-file bytes never move.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct SetIdentity {
    file: Arc<Path>,
    name: Arc<str>,
}

impl SetIdentity {
    pub(crate) fn new(file: &Path, name: &str) -> Self {
        Self {
            file: Arc::from(file),
            name: Arc::from(name),
        }
    }

    pub(crate) fn file(&self) -> &Path {
        &self.file
    }

    pub(crate) fn name(&self) -> &str {
        &self.name
    }
}

/// The verdict a holder's own read captured (B1.2).
///
/// `ReadGate` is not "trusted": it is "the read already refused anything else",
/// which is true for the verified project config and for approved-pin bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum HolderGate {
    /// ADR-0040 / ADR-0076 R2.3: the default user config, and a non-default
    /// `trust = true` file.
    Measured(ReferenceTrust),
    /// The read itself was the gate.
    ReadGate,
}

impl HolderGate {
    /// The verdict, or `Ok` when the read was the gate. Attributed to a CLI
    /// reference, which is what both flags are.
    fn require(&self) -> Result<(), UntrustedConfig> {
        match self {
            Self::Measured(trust) => trust.require(),
            Self::ReadGate => Ok(()),
        }
    }
}

/// One compiled table a lookup can read, over its own closure type.
///
/// A shared handle, never a copy: a lookup must cost one refcount bump per row,
/// so the closure type is `Clone` and the tables hand out clones of it.
pub(crate) trait SetTable {
    type Closure: Clone;
    fn declares(&self, name: &str) -> bool;
    fn closure(&self, name: &str) -> Option<Self::Closure>;
}

/// One read source as a lookup holder: its alias, the file it read, the wording a
/// refusal uses for it, the verdict that read captured, and its compiled table.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct SourceHolder<T> {
    pub(crate) alias: SourceAlias,
    pub(crate) file: Arc<Path>,
    /// `describe_origin`'s wording: `user config "<file>"` for the default user
    /// config under any alias, `source ALIAS "<file>"` for everything else.
    pub(crate) describe: String,
    pub(crate) gate: HolderGate,
    pub(crate) table: T,
}

/// The project's own compiled table (P3; `None` in P2).
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct ProjectHolder<T> {
    pub(crate) file: Arc<Path>,
    pub(crate) table: T,
}

/// One validated `use_mounts`/`use_egress` entry: the source it names, the set
/// name inside that source, and where it was written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SetChoice {
    pub(crate) index: usize,
    pub(crate) alias: SourceAlias,
    pub(crate) name: String,
}

/// One set, resolved: what it is, who holds it, and its already-compiled closure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Resolved<C> {
    pub(crate) identity: SetIdentity,
    pub(crate) holder: Holder,
    /// How a view names the holder beside the spelling that asked for it, in
    /// `describe_origin`'s wording. Carried with the answer so `doctor` cannot
    /// rebuild a different sentence from the alias alone.
    pub(crate) describe: String,
    pub(crate) closure: C,
}

/// One project set entry after classification (B1.1).
///
/// A bare name the project declares is a **local graph edge**, so a forward local
/// reference can never bind to a source's set; a qualified reference and a bare
/// name the project does not declare are **foreign leaves**, already compiled
/// elsewhere, so they can never close the project's own cycle.
#[cfg_attr(not(test), allow(dead_code))] // P3's project set compiler
pub(crate) enum ProjectEdge<L, C> {
    Local(L),
    Foreign(Resolved<C>),
}

/// The lookups a project file may make before its own tables compile.
///
/// It holds **no** project table, so "does the project declare N?" cannot even be
/// asked here: that question is what P3's project compiler answers from its own
/// preindexed names, and asking it of an uncompiled table would be the bug this
/// type exists to make unrepresentable. [`Self::launch`] adds the compiled table
/// and returns the [`LaunchScope`] the project's consumers bind through.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct SourceScope<T: SetTable> {
    key: SetKey,
    /// The file the choices were written in, for their sentences.
    project_file: Option<Arc<Path>>,
    aliases: AliasScope,
    /// Read sources in `[[sources]]` order, default user file included.
    holders: Vec<SourceHolder<T>>,
    /// Every `use_*` entry, validated at construction whether used or not.
    choices: Vec<SetChoice>,
}

impl SetScopes {
    /// The scope pair a caller with no load behind it gets: no holder, no choice,
    /// no alias. What a broken catalog and a unit-test plan carry, and every
    /// reference through it is `Unknown` rather than a sentence about a file that
    /// was never read.
    pub(crate) fn empty() -> Self {
        let mounts = SourceScope::new(
            SetKey::Mounts,
            None,
            AliasScope::default(),
            Vec::new(),
            Vec::new(),
        )
        .expect("a scope with no choices validates nothing")
        .launch(None);
        let egress = SourceScope::new(
            SetKey::Egress,
            None,
            AliasScope::default(),
            Vec::new(),
            Vec::new(),
        )
        .expect("a scope with no choices validates nothing")
        .launch(None);
        Self { mounts, egress }
    }
}

/// What project consumers and both CLI flags resolve through.
///
/// The only place a project table can live. Its existence is the proof that the
/// project's own tables compiled before any of its consumers bound: a
/// [`SourceScope`] cannot answer `ProjectLocal` at all, and this type is the only
/// caller that can.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct LaunchScope<T: SetTable> {
    sources: SourceScope<T>,
    /// `None` in P2 and for a caller with no load behind it; P3's project sets.
    project: Option<ProjectHolder<T>>,
}

/// Both namespaces, after the reads (#738: `ConfigReport::set_scopes`).
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct SetScopes {
    pub(crate) mounts: LaunchScope<crate::config_mounts::MountSetTable>,
    pub(crate) egress: LaunchScope<crate::egress_reference::EgressNamespace>,
}

impl<T: SetTable> SourceScope<T> {
    /// Build one namespace's scope and validate every choice against it.
    ///
    /// A choice no reference consumes is still validated, so a stale choice
    /// cannot load silently — the `use_tools` shape (#749), because a project that
    /// asks for a set its source does not declare has made a mistake whether or
    /// not this launch happens to use it.
    pub(crate) fn new(
        key: SetKey,
        project_file: Option<&Path>,
        aliases: AliasScope,
        holders: Vec<SourceHolder<T>>,
        choices: Vec<SetChoice>,
    ) -> Result<Self, SetScopeError> {
        let scope = Self {
            key,
            project_file: project_file.map(Arc::from),
            aliases,
            holders,
            choices,
        };
        for choice in &scope.choices {
            scope.validate_choice(choice)?;
        }
        Ok(scope)
    }

    /// The namespace this scope answers in.
    ///
    /// A compiler that was handed a scope of the other namespace must refuse rather
    /// than answer from a table of the wrong set kind; this is the only reader.
    pub(super) fn key(&self) -> SetKey {
        self.key
    }

    /// The holder a declared alias's table lives in, if this load read one.
    fn holder(&self, alias: &SourceAlias) -> Option<&SourceHolder<T>> {
        self.holders.iter().find(|holder| &holder.alias == alias)
    }

    /// The alias a read file was declared under, if this load read it (#738 P3).
    ///
    /// The scope owns the alias inventory (G18 item 3), so a view that
    /// disambiguates two files holding one set name asks here rather than
    /// reconstructing an alias from a path.
    fn alias_for_file(&self, file: &Path) -> Option<&SourceAlias> {
        self.holders
            .iter()
            .find(|holder| holder.file.as_ref() == file)
            .map(|holder| &holder.alias)
    }

    fn project_label(&self) -> String {
        match &self.project_file {
            Some(file) => crate::one_line::quoted_path(file).to_string(),
            None => "\"<project>\"".to_owned(),
        }
    }

    /// One choice's existence, in the order that keeps the sentence about the
    /// thing the user must fix: the alias, then the file, then the table.
    fn validate_choice(&self, choice: &SetChoice) -> Result<(), SetScopeError> {
        if let Some(declared) = self.aliases.declared(&choice.alias)
            && !declared.present
        {
            return Err(SetScopeError::ChoiceAbsent {
                key: self.key,
                index: choice.index,
                alias: choice.alias.clone(),
                file: declared.path.clone(),
            });
        }
        let declared = match self.aliases.declared(&choice.alias) {
            Some(declared) => declared,
            None => {
                return Err(SetScopeError::ChoiceAlias {
                    key: self.key,
                    index: choice.index,
                    alias: choice.alias.clone(),
                    declared: self.aliases.names().cloned().collect(),
                });
            }
        };
        // G9: the same verdict-before-contents rule the qualified path applies.
        // A present, unsafe, tools-only default user config holds no namespace,
        // so reading its table first would answer "declares no such set" for a
        // file the launch must refuse on its verdict.
        let holder = self.holder(&declared.alias);
        if let Some(holder) = holder {
            holder
                .gate
                .require()
                .map_err(|refusal| SetScopeError::Untrusted {
                    file: declared.path.clone(),
                    refusal,
                })?;
        }
        if holder.is_some_and(|holder| holder.table.declares(&choice.name)) {
            return Ok(());
        }
        Err(SetScopeError::ChoiceMissing {
            key: self.key,
            index: choice.index,
            alias: choice.alias.clone(),
        })
    }

    /// Classify a reference written in the project's own `[mount_sets]` /
    /// `[egress_sets]` (B1.1).
    ///
    /// `local` is the project's preindexed name→id lookup, consulted **only** for
    /// a bare reference, and only to say "this is one of the project's own
    /// definitions". A hit is returned without any lookup, which is what stops a
    /// forward local reference from binding to a source's same-named set.
    #[cfg_attr(not(test), allow(dead_code))] // P3's project set compiler
    pub(crate) fn bind_project_entry<L: Copy>(
        &self,
        reference: &SetReference,
        local: impl Fn(&str) -> Option<L>,
    ) -> Result<ProjectEdge<L, T::Closure>, SetScopeError> {
        if !reference.is_qualified()
            && let Some(local) = local(reference.name())
        {
            return Ok(ProjectEdge::Local(local));
        }
        self.resolve_with(None, reference).map(ProjectEdge::Foreign)
    }

    /// Add the project's own compiled table and hand the result to its consumers.
    ///
    /// After this call every project `mounts` list, tool list and `[network]` binds
    /// through a scope that holds the project's table, so those consumers cannot
    /// bind before it compiled.
    pub(crate) fn launch(self, project: Option<ProjectHolder<T>>) -> LaunchScope<T> {
        LaunchScope {
            sources: self,
            project,
        }
    }

    /// The answer, given the project's compiled table when there is one.
    ///
    /// The table is a parameter rather than a field: this type holds no project
    /// table, so "the project declares N" can only be answered by the
    /// [`LaunchScope`] that owns the compiled one, and by
    /// [`Self::bind_project_entry`]'s own preindexed names.
    fn resolve_with(
        &self,
        project: Option<&ProjectHolder<T>>,
        reference: &SetReference,
    ) -> Result<Resolved<T::Closure>, SetScopeError> {
        let name = reference.name();
        let facts = ResolutionFacts {
            qualified: reference.is_qualified(),
            alias_declares: false,
            project_declares: project
                .is_some_and(|project| !reference.is_qualified() && project.table.declares(name)),
            chosen: !reference.is_qualified()
                && self.choices.iter().any(|choice| choice.name == name),
            others: 0,
        };
        if facts.qualified {
            let alias = reference
                .alias()
                .expect("a qualified reference carries an alias");
            let Some(declared) = self.aliases.declared(alias) else {
                return Err(SetScopeError::UnknownAlias {
                    key: self.key,
                    reference: reference.clone(),
                    declared: self.aliases.names().cloned().collect(),
                });
            };
            if !declared.present {
                return Err(SetScopeError::AbsentSource {
                    key: self.key,
                    reference: reference.clone(),
                    alias: alias.clone(),
                    file: declared.path.clone(),
                });
            }
            // G9: the named holder's captured verdict, before its contents. An
            // unverified, tools-only default user config must answer with its
            // verdict, never with a sentence about which sets it declares.
            let holder = self.holder(alias);
            if let Some(holder) = holder {
                holder
                    .gate
                    .require()
                    .map_err(|refusal| SetScopeError::Untrusted {
                        file: declared.path.clone(),
                        refusal,
                    })?;
            }
            let qualifies = holder.is_some_and(|holder| holder.table.declares(name));
            return match resolution(ResolutionFacts {
                alias_declares: qualifies,
                ..facts
            }) {
                Resolution::Named => {
                    let holder = holder.expect("a qualified hit has a holder");
                    Ok(self.resolved(holder, Holder::Source(holder.alias.clone()), name))
                }
                _ => Err(SetScopeError::UnknownInSource {
                    key: self.key,
                    reference: reference.clone(),
                    describe: holder.map_or_else(
                        || "the named source".to_owned(),
                        |holder| holder.describe.clone(),
                    ),
                }),
            };
        }

        let declaring: Vec<&SourceHolder<T>> = self
            .holders
            .iter()
            .filter(|holder| holder.table.declares(name))
            .collect();
        let facts = ResolutionFacts {
            alias_declares: false,
            others: u8::try_from(declaring.len().min(2)).expect("saturated at two"),
            ..facts
        };
        match resolution(facts) {
            Resolution::ProjectLocal => {
                let project = project.expect("ProjectLocal requires the project's own table");
                let closure =
                    project
                        .table
                        .closure(name)
                        .ok_or_else(|| SetScopeError::UnknownInSource {
                            key: self.key,
                            reference: reference.clone(),
                            describe: format!("the project config {}", self.project_label()),
                        })?;
                Ok(Resolved {
                    identity: SetIdentity::new(&project.file, name),
                    holder: Holder::Project,
                    describe: format!("project config {}", self.project_label()),
                    closure,
                })
            }
            Resolution::Chosen => {
                let choice = self
                    .choices
                    .iter()
                    .find(|choice| choice.name == name)
                    .expect("Chosen requires a choice targeting the name");
                let holder =
                    self.holder(&choice.alias)
                        .ok_or_else(|| SetScopeError::UnknownInSource {
                            key: self.key,
                            reference: reference.clone(),
                            describe: "the chosen source".to_owned(),
                        })?;
                holder
                    .gate
                    .require()
                    .map_err(|refusal| SetScopeError::Untrusted {
                        file: holder.file.to_path_buf(),
                        refusal,
                    })?;
                Ok(self.resolved(holder, Holder::Source(holder.alias.clone()), name))
            }
            Resolution::Unique => {
                let holder = declaring[0];
                holder
                    .gate
                    .require()
                    .map_err(|refusal| SetScopeError::Untrusted {
                        file: holder.file.to_path_buf(),
                        refusal,
                    })?;
                Ok(self.resolved(holder, Holder::Source(holder.alias.clone()), name))
            }
            Resolution::Conflict => Err(SetScopeError::Conflict {
                key: self.key,
                reference: reference.clone(),
                candidates: declaring
                    .iter()
                    .map(|holder| (holder.alias.clone(), holder.describe.clone()))
                    .collect(),
                default_user: self.aliases.default_user().cloned(),
            }),
            Resolution::Unknown => Err(SetScopeError::Unknown {
                key: self.key,
                reference: reference.clone(),
            }),
            // Handled above; the kernel's contract makes this unreachable for a
            // bare reference, and refusing keeps a wrong caller fail-closed.
            Resolution::Named | Resolution::UnknownInSource => Err(SetScopeError::Unknown {
                key: self.key,
                reference: reference.clone(),
            }),
        }
    }

    fn resolved(&self, holder: &SourceHolder<T>, who: Holder, name: &str) -> Resolved<T::Closure> {
        Resolved {
            identity: SetIdentity::new(&holder.file, name),
            holder: who,
            describe: holder.describe.clone(),
            closure: holder
                .table
                .closure(name)
                .expect("the caller reached this holder by `declares`"),
        }
    }
}

#[cfg(test)]
impl<T: SetTable + Clone> LaunchScope<T> {
    /// One holder, no choices: exactly what a single-file fixture's load would
    /// produce, for a test that has a table but no project config.
    pub(crate) fn single_holder(alias: SourceAlias, file: &Path, table: T) -> Self {
        let aliases = AliasScope::new(
            vec![crate::config_sources::DeclaredAlias {
                alias: alias.clone(),
                present: true,
                path: file.to_path_buf(),
            }],
            Some(alias.clone()),
        );
        let describe = if alias == SourceAlias::home() {
            format!("user config {}", crate::one_line::quoted_path(file))
        } else {
            format!(
                "source {} {}",
                alias.as_str(),
                crate::one_line::quoted_path(file)
            )
        };
        SourceScope::new(
            SetKey::Egress,
            None,
            aliases,
            vec![SourceHolder {
                alias,
                file: Arc::from(file),
                describe,
                gate: HolderGate::ReadGate,
                table,
            }],
            Vec::new(),
        )
        .expect("a single-holder fixture declares no choices")
        .launch(None)
    }
}

impl<T: SetTable> LaunchScope<T> {
    /// The alias a read file was declared under, or `None` for the project's own
    /// file — which has no alias and therefore renders a bare set name (G15).
    pub(crate) fn alias_of_file(&self, file: &Path) -> Option<&SourceAlias> {
        self.sources.alias_for_file(file)
    }

    /// The answer a project consumer or a CLI flag gets.
    pub(crate) fn resolve(
        &self,
        reference: &SetReference,
    ) -> Result<Resolved<T::Closure>, SetScopeError> {
        self.sources.resolve_with(self.project.as_ref(), reference)
    }
}

/// Why one reference or one choice resolved to nothing.
///
/// One renderer with two policies, chosen by [`SetKey`]: a mount sentence quotes
/// the reference it refused, as every mount diagnostic does, while an egress
/// sentence stays **value-free** (ADR-0039, A36/R28) and names the holder only,
/// because a source alias is not a secret but a set's name is the value a mistyped
/// entry carries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SetScopeError {
    /// A qualified reference names an alias the project does not declare.
    UnknownAlias {
        key: SetKey,
        reference: SetReference,
        declared: Vec<SourceAlias>,
    },
    /// A qualified reference names a declared file that does not exist.
    AbsentSource {
        key: SetKey,
        reference: SetReference,
        alias: SourceAlias,
        file: PathBuf,
    },
    /// The named holder's own read refused it. The verdict comes first (G9).
    Untrusted {
        file: PathBuf,
        refusal: UntrustedConfig,
    },
    /// The named holder has no file to declare the name in.
    UnknownInSource {
        key: SetKey,
        reference: SetReference,
        describe: String,
    },
    /// No file this load read declares the name.
    Unknown {
        key: SetKey,
        reference: SetReference,
    },
    /// Two or more source holders declare it and nothing settles it (G2, G8).
    Conflict {
        key: SetKey,
        reference: SetReference,
        /// `(alias, describe)` in `[[sources]]` order.
        candidates: Vec<(SourceAlias, String)>,
        default_user: Option<SourceAlias>,
    },
    /// A `use_*` entry names a source the project does not declare.
    ChoiceAlias {
        key: SetKey,
        index: usize,
        alias: SourceAlias,
        declared: Vec<SourceAlias>,
    },
    /// A `use_*` entry names a declared source whose file does not exist.
    ChoiceAbsent {
        key: SetKey,
        index: usize,
        alias: SourceAlias,
        file: PathBuf,
    },
    /// A `use_*` entry names a set its source does not declare.
    ChoiceMissing {
        key: SetKey,
        index: usize,
        alias: SourceAlias,
    },
}

/// `a`, `a and b`, `a, b and c`, with each element already escaped: the *and*
/// list, for holders that all declare the name.
fn joined(items: &[String]) -> String {
    match items.split_last() {
        None => String::new(),
        Some((last, [])) => last.clone(),
        Some((last, rest)) => format!("{} and {last}", rest.join(", ")),
    }
}

/// `a`, `a or b`, `a, b or c`: the *choice* list, because the reader writes one
/// of them.
fn alternatives(items: &[String]) -> String {
    match items.split_last() {
        None => String::new(),
        Some((last, [])) => last.clone(),
        Some((last, [only])) => format!("{only} or {last}"),
        Some((last, rest)) => format!("{}, or {last}", rest.join(", ")),
    }
}

impl fmt::Display for SetScopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownAlias {
                key,
                reference,
                declared,
            } => {
                let names: Vec<String> = declared
                    .iter()
                    .map(|alias| alias.as_str().to_owned())
                    .collect();
                let declares = if names.is_empty() {
                    "it declares no sources".to_owned()
                } else {
                    format!("it declares {}", names.join(", "))
                };
                match key {
                    SetKey::Mounts => write!(
                        f,
                        "{}: {} is not a source this project declares; {declares}",
                        crate::config::quoted_str(&reference.to_string()),
                        crate::config::quoted_str(alias_str(reference))
                    ),
                    SetKey::Egress => write!(
                        f,
                        "the reference's source alias is not one this project declares; {declares}"
                    ),
                }
            }
            Self::AbsentSource {
                key,
                reference,
                file,
                ..
            } => match key {
                SetKey::Mounts => write!(
                    f,
                    "{}: source {} {} does not exist, so it declares no mount set",
                    crate::config::quoted_str(&reference.to_string()),
                    alias_str(reference),
                    crate::one_line::quoted_path(file)
                ),
                SetKey::Egress => write!(
                    f,
                    "the named source {} does not exist, so it declares no egress set",
                    crate::one_line::quoted_path(file)
                ),
            },
            Self::Untrusted { file, refusal } => write!(
                f,
                "config: {}: {refusal}",
                crate::one_line::quoted_path(file)
            ),
            Self::UnknownInSource {
                key,
                reference,
                describe,
            } => match key {
                SetKey::Mounts => write!(
                    f,
                    "{}: {describe} declares no mount set {}",
                    crate::config::quoted_str(&reference.to_string()),
                    crate::config::quoted_str(reference.name())
                ),
                SetKey::Egress => write!(
                    f,
                    "the named source declares no egress set of that name: {describe}"
                ),
            },
            Self::Unknown { key, reference } => match key {
                SetKey::Mounts => write!(
                    f,
                    "{}: no file this project reads declares mount set {}",
                    crate::config::quoted_str(&reference.to_string()),
                    crate::config::quoted_str(reference.name())
                ),
                SetKey::Egress => {
                    f.write_str("no file this project reads declares an egress set of that name")
                }
            },
            Self::Conflict {
                key,
                reference,
                candidates,
                default_user,
            } => match key {
                SetKey::Mounts => {
                    let holders: Vec<String> = candidates
                        .iter()
                        .map(|(_, describe)| describe.clone())
                        .collect();
                    let spellings: Vec<String> = candidates
                        .iter()
                        .map(|(alias, _)| format!("set:{}:{}", alias.as_str(), reference.name()))
                        .collect();
                    // Advice uses the default user file's own alias, so a renamed
                    // default user settles with `set:dot:agent` (B1.2).
                    let settle = default_user
                        .as_ref()
                        .filter(|alias| candidates.iter().any(|(held, _)| held == *alias))
                        .or_else(|| candidates.first().map(|(alias, _)| alias))
                        .map(|alias| {
                            format!("use_mounts = [\"{}:{}\"]", alias.as_str(), reference.name())
                        });
                    write!(
                        f,
                        "{} is declared by {}; write {}, or settle it with {}",
                        crate::config::quoted_str(&reference.to_string()),
                        joined(&holders),
                        alternatives(&spellings),
                        settle.unwrap_or_else(|| "use_mounts".to_owned())
                    )
                }
                SetKey::Egress => {
                    let holders: Vec<String> = candidates
                        .iter()
                        .map(|(_, describe)| describe.clone())
                        .collect();
                    let spellings: Vec<String> = candidates
                        .iter()
                        .map(|(alias, _)| format!("set:{}:NAME", alias.as_str()))
                        .collect();
                    let choice = default_user
                        .as_ref()
                        .filter(|alias| candidates.iter().any(|(held, _)| held == *alias))
                        .or_else(|| candidates.first().map(|(alias, _)| alias))
                        .map(|alias| format!("use_egress = [\"{}:NAME\"]", alias.as_str()))
                        .unwrap_or_else(|| "use_egress".to_owned());
                    write!(
                        f,
                        "that egress-set name is declared by {}; qualify it as {}, or settle it \
                         with {choice}",
                        joined(&holders),
                        alternatives(&spellings)
                    )
                }
            },
            Self::ChoiceAlias {
                key,
                index,
                alias,
                declared,
            } => {
                let names: Vec<String> = declared
                    .iter()
                    .map(|name| crate::config::quoted_str(name.as_str()))
                    .collect();
                let declares = if names.is_empty() {
                    "it declares no sources".to_owned()
                } else {
                    format!("it declares {}", names.join(", "))
                };
                write!(
                    f,
                    "{}[{index}]: source {} is not a source this project declares; {declares}",
                    key.field(),
                    crate::config::quoted_str(alias.as_str())
                )
            }
            Self::ChoiceAbsent {
                key,
                index,
                alias,
                file,
            } => write!(
                f,
                "{}[{index}]: source {} has no config file {}; the choice must name a set that \
                 source declares",
                key.field(),
                crate::config::quoted_str(alias.as_str()),
                crate::one_line::quoted_path(file)
            ),
            Self::ChoiceMissing { key, index, alias } => write!(
                f,
                "{}[{index}]: source {} declares no {}; the choice must name a set that source \
                 declares",
                key.field(),
                crate::config::quoted_str(alias.as_str()),
                key.table()
            ),
        }
    }
}

/// The alias a reference was written with, raw: it is validated lowercase ASCII,
/// so it can neither forge a line nor need escaping.
fn alias_str(reference: &SetReference) -> &str {
    reference.alias().map_or("", SourceAlias::as_str)
}

#[cfg(test)]
mod tests;
