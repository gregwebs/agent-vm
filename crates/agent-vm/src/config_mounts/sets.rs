//! The mount leaf adapter over the shared set compiler (#882).
//!
//! The graph itself — sorted names, exact binding, local/foreign classification,
//! the cycle walk, deduplicated children, postorder closure compilation and the
//! proved 65,536-visit budget — is [`crate::config_sets::graph`]. This module owns
//! the mount *policy*: what one entry is, what a closure folds into, and every
//! sentence a refusal prints.
//!
//! `config_mounts` owns the *verified* configuration value and its diagnostics;
//! this private submodule owns the adapter those diagnostics describe, so no
//! caller — the CLI included — can reach a second named-set resolver.
//!
//! Two properties shape the implementation, and both are about cost rather than
//! what is valid:
//!
//! * **Every declared set's transitive closure is validated** at load, even
//!   unused and under `--no-config-mounts` (decision A2). A set whose own closure
//!   claims one guest path twice with differing declarations is a config error;
//!   two separately valid sets may still disagree at one guest path until a
//!   launch selects both. The same holds for every tool's own list (#396): it is
//!   parsed and checked at load, whether or not any launch reaches that tool.
//! * **That work is bounded** (decision R1). Guest-path lookup during closure
//!   compilation, tool-list parsing and the launch-time tool-closure fold is an
//!   index, never `mount::claim`'s growing-vector scan, and **one** global
//!   leaf-visit budget — continued across all three stages, never reset per set,
//!   per tool or per launch — turns a pathological config into a value-free
//!   config error instead of a hang. `mount::same_declaration` and
//!   `mount::claim_decision` stay the authority for whether two claims at one
//!   path agree; only the *lookup* is indexed. The engine charges each candidate
//!   it folds; this adapter charges its own consumer folds with the same counter.
//!
//! Nothing here opens, stats or canonicalizes a declared path. Every list holds
//! shared [`ConfigMountLeaf`] handles, so a shared child closure is iterated,
//! never copied or re-expanded, a diamond DAG cannot flatten exponentially, and
//! many catalog entries inheriting one list cost one handle each rather than one
//! payload each.

use super::{
    ConfigMountLeaf, EntrySite, MountSelector, MountSetName, MountValues, ResolvedMountList,
    ToolMountLists, UserMountsError, parse_selector,
};
use crate::config_sets::graph::{
    Compiled, CompiledId, EntryInput, ExpansionWork, GraphError, Item, LeafPolicy, Parsed,
    ReferenceFailure, Site, compile_scope, parse_file_sets,
};
use crate::config_sets::reference::ReferencePolicy;
use crate::mount::{
    ClaimDecision, ClaimFacts, ExtraMount, HostSyntax, MountOrigin, MountRequest, claim_decision,
    normalize_request, same_declaration,
};
use std::{
    collections::{BTreeMap, HashSet},
    path::{Path, PathBuf},
    sync::Arc,
};

/// The two namespaces' shared engine, specialized to mount declarations.
///
/// The whole per-domain surface the engine asks for: how one entry is
/// classified, which error a graph refusal becomes, what one closure's leaves
/// are, how one candidate folds, and what a finished closure is.
#[derive(Debug)]
pub(crate) struct MountPolicy;

/// What one file's set entries are parsed against: the declaring file (which a
/// leaf's [`MountOrigin`] names) and the host grammar its `~/` and relative
/// spellings expand through.
pub(crate) struct MountContext<'a> {
    file: &'a Path,
    syntax: HostSyntax<'a>,
}

/// One closure's fold: the guest-path index and the first-seen leaf handles.
///
/// The index is by path only; equivalence is still `mount::claim_decision`, so a
/// duplicate path costs one probe and one six-field comparison, never a scan.
#[derive(Default)]
pub(crate) struct MountFold<'a> {
    index: BTreeMap<&'a Path, &'a Arc<ConfigMountLeaf>>,
    unique: Vec<Arc<ConfigMountLeaf>>,
}

impl LeafPolicy for MountPolicy {
    const KEY: crate::config_sets::scope::SetKey = crate::config_sets::scope::SetKey::Mounts;
    type Context<'a> = MountContext<'a>;
    type Leaf = Arc<ConfigMountLeaf>;
    type Closure = ResolvedMountList;
    type Table = MountSetTable;
    type Error = UserMountsError;
    type Fold<'a> = MountFold<'a>;

    /// One set entry: a direct declaration becomes a leaf carrying its set
    /// origin, and a `set:` reference is handed to the graph to place.
    ///
    /// `parse_selector` owns the grammar and the *name* rule, so a malformed
    /// reference is refused here — before any qualification question — which is
    /// what keeps the mount half's `set:home:-x` a `MalformedSetReference`.
    fn parse_entry(
        ctx: &MountContext<'_>,
        input: EntryInput<'_>,
    ) -> Result<Item<Arc<ConfigMountLeaf>>, UserMountsError> {
        let site = set_site(input.site);
        match parse_selector(input.text, ctx.syntax) {
            Ok(MountSelector::Direct(mount)) => Ok(Item::Direct(leaf(
                MountOrigin::UserSet {
                    file: ctx.file.to_path_buf(),
                    // The engine's one allocation for this definition, shared by
                    // every leaf it declares: never a per-leaf copy of the key.
                    set: Arc::clone(input.name),
                    index: input.site.index,
                },
                site,
                mount,
                input.text,
                ctx.syntax,
            )?)),
            Ok(MountSelector::Set(reference)) => Ok(Item::Reference(reference)),
            Err(error) => Err(UserMountsError::selector(
                site, error, input.text, ctx.syntax,
            )),
        }
    }

    /// The graph's refusal, in this domain's words. Every variant keeps the
    /// sentence the entry used to get and the site it names.
    fn reference_error(
        input: EntryInput<'_>,
        _: &crate::config_sets::reference::SetReference,
        why: ReferenceFailure,
    ) -> UserMountsError {
        let site = set_site(input.site);
        match why {
            ReferenceFailure::MalformedName => UserMountsError::MalformedSetReference {
                site,
                declaration: input.text.to_string(),
            },
            ReferenceFailure::QualifiedInSource => UserMountsError::QualifiedReference {
                site,
                declaration: input.text.to_string(),
            },
            ReferenceFailure::UnknownLocal => UserMountsError::UnknownSet {
                site,
                declaration: input.text.to_string(),
            },
        }
    }

    fn leaves(closure: &ResolvedMountList) -> &[Arc<ConfigMountLeaf>] {
        closure.leaves()
    }

    /// One charged candidate: the shared guest-path claim, naming the declaring
    /// file when the two leaves came from different files.
    fn fold<'a>(
        state: &mut MountFold<'a>,
        leaf: &'a Arc<ConfigMountLeaf>,
    ) -> Result<(), UserMountsError> {
        admit_leaf(state, leaf)
    }

    fn finish(state: MountFold<'_>) -> ResolvedMountList {
        share(&state.unique)
    }
}

/// The engine's [`Site`] as the diagnostic site every mount sentence prints.
fn set_site(site: Site) -> EntrySite {
    EntrySite::SetEntry {
        definition: site.definition,
        index: site.index,
    }
}

/// Map the engine's refusal onto this domain's, preserving which question failed
/// and at which site. A policy error is already the domain's own sentence, so it
/// is unwrapped rather than re-wrapped.
fn mount_graph_error(error: GraphError<UserMountsError>) -> UserMountsError {
    match error {
        GraphError::NotTable => UserMountsError::SetsNotTable,
        GraphError::TopLevelKey { definition, key } => {
            UserMountsError::TopLevelKey { definition, key }
        }
        GraphError::Name { definition } => UserMountsError::SetName { definition },
        GraphError::NotArray { definition } => UserMountsError::SetNotArray { definition },
        GraphError::NotString(site) => UserMountsError::SetNotString {
            definition: site.definition,
            index: site.index,
        },
        GraphError::Entry { error, .. } | GraphError::Fold(error) => *error,
        GraphError::Cycle(site) => UserMountsError::Cycle {
            site: set_site(site),
        },
        GraphError::Scope { site, error } => UserMountsError::Scope {
            site: set_site(site),
            error,
        },
        GraphError::ExpansionWorkLimit => UserMountsError::ExpansionWorkLimit,
        GraphError::ReferenceOrder => UserMountsError::ReferenceOrder,
    }
}

/// One file's validated set namespace: exact names, and each declared set's
/// compiled closure, both owned by the engine's table.
///
/// A wrapper, never a parallel table: the name index and the closure vector are
/// the engine's one copy, and every lookup here is a checked read of it. The
/// closures are shared handles, so a lookup is an `Arc` bump rather than a payload
/// copy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MountSetTable(Compiled<ResolvedMountList>);

impl crate::config_sets::scope::SetTable for MountSetTable {
    type Closure = ResolvedMountList;

    /// Whether this file declares `name`, without compiling or cloning anything.
    fn declares(&self, name: &str) -> bool {
        self.0.declares(name)
    }

    /// The already-compiled closure, as a shared handle: a lookup is one refcount
    /// bump, never a payload copy and never a second validation pass.
    fn closure(&self, name: &str) -> Option<ResolvedMountList> {
        self.0.closure(name)
    }
}

impl MountSetTable {
    /// A namespace with no definitions.
    ///
    /// What a file that declares no `[mount_sets]` answers: a `set:NAME` inside
    /// it is refused as unknown, and a `--mount set:NAME` cannot select a name
    /// here.
    pub(crate) fn empty() -> Self {
        Self(Compiled::empty())
    }

    /// How many sets this file declares: what a per-file question needs, and what
    /// a presence decision must not mistake for a selection.
    fn count(&self) -> usize {
        self.0.count()
    }

    /// The declarations one named set expands to, or `None` when this file
    /// declares no such set.
    ///
    /// An exact lookup: no case folding, no trimming, no cwd path, no directory or
    /// tool discovery, and no second parser. The closure was validated at load, so
    /// this hands out the already-compiled shared list — it is never a second
    /// validation pass.
    #[cfg(test)]
    fn requests_for_set(&self, name: &MountSetName) -> Option<ResolvedMountList> {
        self.0
            .id(name.as_str())
            .and_then(|id| self.0.at(id))
            .cloned()
    }

    /// The selection one `set:` reference names, or why it cannot be one.
    ///
    /// The one place a consumer list's reference becomes a position, shared by the
    /// defaults binder and the tool-list binder, so the qualified refusal (AC3)
    /// and the name rule cannot differ per list. A *set definition's* reference is
    /// bound by the engine, which refuses the same two questions in the same
    /// order.
    fn reference_selection(
        &self,
        reference: &crate::config_sets::reference::SetReference,
        site: EntrySite,
        text: &str,
        policy: ReferencePolicy,
    ) -> Result<CompiledId, UserMountsError> {
        if reference.is_qualified() && policy == ReferencePolicy::SameFile {
            return Err(UserMountsError::QualifiedReference {
                site,
                declaration: text.to_string(),
            });
        }
        // `parse_selector` already validated the name; re-parsing keeps this
        // lookup total instead of trusting a caller for its argument type.
        let name = MountSetName::parse(reference.name()).map_err(|_| {
            UserMountsError::MalformedSetReference {
                site: site.clone(),
                declaration: text.to_string(),
            }
        })?;
        self.0
            .id(name.as_str())
            .ok_or_else(|| UserMountsError::UnknownSet {
                site,
                declaration: text.to_string(),
            })
    }

    /// The compiled closure at a position an earlier [`Self::reference_selection`]
    /// returned.
    ///
    /// A checked table read, not a selection: no name is involved, so a merge that
    /// already resolved its references cannot reach a second lookup by using it.
    fn list(&self, set: CompiledId) -> Option<&ResolvedMountList> {
        self.0.at(set)
    }
}

/// One verified user file's mount configuration: the file, its optional defaults,
/// its validated set namespace and every tool's own list.
///
/// [`Self::defaults`] and the table's own `requests_for_set` are *selection sources*
/// already normalized and deduplicated, so a later claim against `--mount` needs
/// no second pass. Neither mounts anything by being present, and neither does a
/// tool's own list until a launch of that tool folds it.
#[derive(Clone, Debug)]
pub(crate) struct UserMounts {
    file: PathBuf,
    /// Every file that contributed top-level `mounts`, in adoption order
    /// (ADR-0076 R4.2). One entry for a single-file load, so every notice's bytes
    /// are unchanged; `file` is the first.
    files: Vec<PathBuf>,
    /// The file that supplied this model's `[mount_sets]`, when one did (the
    /// default user config for the adopted model, a source for its own).
    sets_file: Option<PathBuf>,
    /// `Some` iff the file has a top-level `mounts` key, present-empty included.
    defaults: Option<ResolvedMountList>,
    /// The validated namespace the defaults list and every tool list selected
    /// their sets from, kept for `--mount`.
    sets: MountSetTable,
    /// Each full `[[tools]]` definition's own list, indexed by declaration.
    tool_lists: ToolMountLists,
    /// The raw graph entry count. Retained rather than recomputed so a test can
    /// assert the *work* bound instead of a wall-clock time: the resource rule is
    /// about admitted comparisons, and only a counter can show its shape. The
    /// leaf-visit counter itself belongs to the caller (#735, D6).
    #[cfg_attr(not(test), allow(dead_code))]
    entries: usize,
    /// Reference admissions across every **consumer** traversal, test-only for
    /// the same reason: the linearity guarantee is about raw-edge work that spends
    /// no leaf visit, and the count is what shows each list traversal uses the one
    /// indexed tracker rather than a growing `Vec`. Set-definition traversals are
    /// the engine's (`config_sets::graph`'s own tests cover them).
    #[cfg_attr(not(test), allow(dead_code))]
    references: usize,
}

impl UserMounts {
    pub(crate) fn file(&self) -> &Path {
        &self.file
    }

    /// Every file whose top-level `mounts` contributed, in adoption order.
    pub(crate) fn files(&self) -> &[PathBuf] {
        &self.files
    }

    /// The declarations this file selects automatically on every launch, after
    /// merging. A file with no top-level list selects nothing here even when its
    /// tools declare mounts: those are selected per tool.
    pub(crate) fn defaults(&self) -> Option<&ResolvedMountList> {
        self.defaults.as_ref()
    }

    /// How many declarations the defaults list selects after merging. The launch
    /// notice reports the *combined* automatic count instead, from
    /// `mount_selection`; this is for tests that assert the defaults half alone.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.defaults.as_ref().map_or(0, ResolvedMountList::len)
    }

    /// Whether the file declares a defaults list at all. Presence, not contents,
    /// is the fact `--no-config-mounts` turns on: a sets-only file has no
    /// automatic selection to skip and must not be reported as skipped.
    pub(crate) fn has_defaults(&self) -> bool {
        self.defaults.is_some()
    }

    /// The declarations one named set expands to, or `None` when this file
    /// declares no such set — the projection the resolver's table makes, and a
    /// test-only reader now that `--mount` answers through the scope.
    #[cfg(test)]
    pub(crate) fn requests_for_set(&self, name: &MountSetName) -> Option<ResolvedMountList> {
        self.sets.requests_for_set(name)
    }

    /// This file's validated namespace, as the resolver's table (#738). A cheap
    /// clone: the closures are shared handles, so a scope costs one `Arc` bump per
    /// set, never a copy of the leaves.
    pub(crate) fn set_table(&self) -> MountSetTable {
        self.sets.clone()
    }

    /// Take the tool lists out, so they can live on the validated tools and the
    /// CLI's namespace clone need not retain a second declaration map.
    ///
    /// Takes `&mut self` and leaves the empty map behind, so calling it twice
    /// cannot duplicate a tool's mounts.
    pub(crate) fn take_tool_lists(&mut self) -> ToolMountLists {
        std::mem::take(&mut self.tool_lists)
    }

    /// Raw graph entries walked (direct entries and references), test-only, so a
    /// reference-only chain can be shown linear rather than merely fast.
    #[cfg(test)]
    pub(crate) fn graph_entries(&self) -> usize {
        self.entries
    }

    /// Reference admissions across every consumer traversal. One admission per
    /// reference however wide the fan-out is, and zero for a traversal that scans
    /// a growing `Vec` instead of using the tracker — the wiring property this
    /// counter can actually witness. What each admission costs is O(1) by the
    /// indexed set's construction, not by this count. Test-only.
    #[cfg(test)]
    pub(crate) fn reference_admissions(&self) -> usize {
        self.references
    }

    /// Validate the file, every mount field and the caller's host grammar.
    ///
    /// `pub(super)` on purpose: [`crate::config_mounts::from_verified_value`] is the
    /// only caller for the user tier, and it demands the `AuthorizedConfig` token;
    /// [`crate::config_mounts::from_source_value`] is the one tokenless caller, for
    /// a source whose own read was its gate. Keeping the raw parser inside its
    /// owning module is what makes "no mount declaration is parsed from an
    /// unverified read" a compile-time property rather than a convention.
    ///
    /// Validation order is fixed, and each stage completes before the next, so the
    /// diagnostic a given file produces never depends on TOML key order: set names,
    /// set entries and their direct declarations, every reference (`UnknownSet`),
    /// the reference graph (`Cycle`), every declared closure (`Conflict`,
    /// `ExpansionWorkLimit`), then the defaults list, then each tool's own list in
    /// declaration order.
    pub(super) fn parse(
        file: PathBuf,
        values: MountValues<'_>,
        syntax: HostSyntax<'_>,
        policy: ReferencePolicy,
        work: &mut ExpansionWork<MountPolicy>,
    ) -> Result<Self, UserMountsError> {
        Self::build(file, values, syntax, policy, work)
    }

    /// [`Self::parse`], reporting the leaf visits it admitted even when it
    /// refuses. Test-only: on the error path the counter is otherwise observable
    /// only as the refusal, and the resource rule is about how far it got.
    #[cfg(test)]
    pub(super) fn parse_with_work(
        file: PathBuf,
        values: MountValues<'_>,
        syntax: HostSyntax<'_>,
        policy: ReferencePolicy,
    ) -> (Result<Self, UserMountsError>, usize) {
        let mut work = ExpansionWork::<MountPolicy>::fresh();
        let parsed = Self::build(file, values, syntax, policy, &mut work);
        (parsed, work.used())
    }

    fn build(
        file: PathBuf,
        values: MountValues<'_>,
        syntax: HostSyntax<'_>,
        policy: ReferencePolicy,
        work: &mut ExpansionWork<MountPolicy>,
    ) -> Result<Self, UserMountsError> {
        let context = MountContext {
            file: &file,
            syntax,
        };
        // The table first: every declared closure is validated here, unused sets
        // included, and its leaves are charged to the caller's one counter.
        let sets = match values.sets {
            Some(value) => {
                let parsed = parse_file_sets::<MountPolicy>(value, policy, &context)
                    .map_err(mount_graph_error)?;
                let compiled = compile_scope(parsed, None, work).map_err(mount_graph_error)?;
                MountSetTable(compiled)
            }
            None => MountSetTable::empty(),
        };

        // Defaults next. They are validated even when a launch suppresses them,
        // but they are not charged to the shared budget (decision R1, see
        // `Charge::Exempt`).
        let mut tracker = ConsumerTracker::default();
        let defaults = match bind_entries(
            values.defaults,
            ListSite::Defaults,
            &sets,
            syntax,
            policy,
            &file,
        )? {
            None => None,
            Some(bound) => Some(merge_entries(&bound, &sets, Charge::Exempt, &mut tracker)?),
        };

        // Every tool's own list last, in declaration order, and charged: unlike
        // the defaults merge this is a *new* list each time, so a file that
        // repeats a large set across many tools must not escape the bound.
        let tool_lists = bind_tool_lists(
            values.tools,
            &sets,
            syntax,
            policy,
            &file,
            &mut tracker,
            work,
        )?;

        let declares_sets = sets.count() > 0;
        let files = if defaults.is_some() {
            vec![file.clone()]
        } else {
            Vec::new()
        };
        let sets_file = declares_sets.then(|| file.clone());
        Ok(Self {
            file,
            files,
            sets_file,
            defaults,
            sets,
            tool_lists,
            entries: raw_entries(values),
            references: tracker.admissions,
        })
    }
}

/// How many raw entries the caller handed over: every string in the set table,
/// the defaults list and each tool list.
///
/// Counted from the values rather than from a traversal, so it stays available
/// after the engine has consumed the parsed table. A non-array is a shape error
/// raised before any model exists, so it contributes nothing here.
fn raw_entries(values: MountValues<'_>) -> usize {
    let sets = values
        .sets
        .and_then(toml::Value::as_table)
        .map_or(0, |table| {
            table
                .values()
                .filter_map(toml::Value::as_array)
                .map(Vec::len)
                .sum()
        });
    let defaults = values
        .defaults
        .and_then(toml::Value::as_array)
        .map_or(0, Vec::len);
    let tools = values
        .tools
        .iter()
        .filter_map(|tool| tool.value.as_array())
        .map(Vec::len)
        .sum::<usize>();
    sets + defaults + tools
}

/// Union every adopted top-level `mounts` list into the one automatic selection a
/// launch uses (ADR-0076 R4.2).
///
/// `contributions` arrive in adoption order — each `allow = true` source in
/// `[[sources]]` order, then the project config — and are merged with the same
/// claim rule `--mount` uses: an identical declaration at the same guest path
/// deduplicates first-seen, and differing declarations there are a hard load error
/// naming both files and both sites. `user_sets_mounts` carries the default user
/// config's own `[mount_sets]` namespace, which `--mount set:NAME` resolves
/// through for a single-file load (#738 P3 keeps a source's namespace in that
/// source's holder, not here).
///
/// Single-file behaviour is byte-identical: one contribution produces a
/// `UserMounts` whose `files` is that one file, and `mount_selection` renders it
/// exactly as before.
pub(crate) fn merge_adopted_mounts(
    contributions: Vec<(PathBuf, ResolvedMountList)>,
    user_sets_mounts: Option<UserMounts>,
) -> anyhow::Result<Option<UserMounts>> {
    let contributing_files: Vec<PathBuf> = contributions
        .iter()
        .filter(|(_, list)| !list.is_empty() || !contributions.is_empty())
        .map(|(file, _)| file.clone())
        .collect();
    if contributions.is_empty() {
        return Ok(user_sets_mounts);
    }
    // Fast path: the default user config is the only contributor, so nothing can
    // conflict and its own parsing is authoritative.
    if contributions.len() == 1
        && let Some(sets_mounts) = &user_sets_mounts
        && sets_mounts.file() == contributions[0].0
        && sets_mounts.defaults() == Some(&contributions[0].1)
    {
        return Ok(user_sets_mounts);
    }

    let mut index: std::collections::BTreeMap<&Path, (&PathBuf, &ConfigMountLeaf)> =
        std::collections::BTreeMap::new();
    let mut unique: Vec<&Arc<ConfigMountLeaf>> = Vec::new();
    for (file, list) in &contributions {
        for leaf in list.leaves() {
            let guest = leaf.request.mount.guest.as_path();
            match index.get(guest) {
                None => {
                    index.insert(guest, (file, leaf));
                    unique.push(leaf);
                }
                Some(&(first_file, first)) => {
                    let decision = crate::mount::claim_decision(crate::mount::ClaimFacts {
                        same_guest: true,
                        equivalent: crate::mount::same_declaration(
                            &first.request.mount,
                            &leaf.request.mount,
                        ),
                    });
                    match decision {
                        crate::mount::ClaimDecision::Merge => {}
                        crate::mount::ClaimDecision::Conflict
                        | crate::mount::ClaimDecision::Distinct => {
                            return Err(anyhow::anyhow!(
                                "config: {}: {} conflicts with {}: {}: both declare the same guest \
                                 path; remove or align one of them",
                                crate::one_line::quoted_path(file),
                                leaf.site,
                                crate::one_line::quoted_path(first_file),
                                first.site,
                            ));
                        }
                    }
                }
            }
        }
    }

    let merged = ResolvedMountList::from_leaves(unique.into_iter().cloned().collect());
    let first = contributions[0].0.clone();
    let (sets, sets_file) = match user_sets_mounts {
        Some(sets_mounts) => (sets_mounts.sets, sets_mounts.sets_file),
        None => (MountSetTable::empty(), None),
    };
    Ok(Some(UserMounts {
        file: first,
        files: contributing_files,
        sets_file,
        defaults: Some(merged),
        sets,
        tool_lists: ToolMountLists::empty(),
        entries: 0,
        references: 0,
    }))
}

/// The one tool-list loop, shared by the verified user parser and the inert
/// project/sourced parser (#735, D6).
///
/// Declaration order, `Charge::ToolMounts(work)` and the file's shared consumer
/// tracker: extracting it is what stops charging and conflict rules from
/// diverging between the entry points, because there is only one.
fn bind_tool_lists(
    tools: &[super::ToolMountValue<'_>],
    sets: &MountSetTable,
    syntax: HostSyntax<'_>,
    policy: ReferencePolicy,
    file: &Path,
    tracker: &mut ConsumerTracker,
    work: &mut ExpansionWork<MountPolicy>,
) -> Result<ToolMountLists, UserMountsError> {
    let mut tool_lists = ToolMountLists::empty();
    let mut ordered: Vec<&super::ToolMountValue<'_>> = tools.iter().collect();
    ordered.sort_by_key(|tool| tool.declaration);
    for tool in ordered {
        let bound = bind_entries(
            Some(tool.value),
            ListSite::Tool {
                declaration: tool.declaration,
            },
            sets,
            syntax,
            policy,
            file,
        )?
        .expect("a present tool list binds to a present list");
        let list = merge_entries(&bound, sets, Charge::ToolMounts(&mut *work), tracker)?;
        tool_lists.set(tool.declaration, list);
    }
    Ok(tool_lists)
}

/// One entry of a project config's mount list, before its references are looked
/// up (G11).
///
/// A direct entry is fully decided at parse: syntax, `~/`/`./` expansion and
/// normalization all happen early, so a malformed project loses to its own syntax
/// error rather than to a pending pin. A `set:` reference keeps only the words it
/// was written with; the lookup is the one thing that moves after the reads.
enum PendingEntry {
    Direct(Arc<ConfigMountLeaf>),
    Reference {
        reference: crate::config_sets::reference::SetReference,
        site: EntrySite,
    },
}

/// One entry after its references resolved: a local leaf, or an
/// already-compiled foreign closure with the identity it belongs to.
enum ProjectEntry {
    Direct(Arc<ConfigMountLeaf>),
    Foreign(crate::config_sets::scope::SetIdentity, ResolvedMountList),
}

/// The project config's mount declarations: parsed early, bound late (G11).
///
/// Two halves of one grammar. [`Self::parse`] does everything a decision about
/// the project's **own bytes** can do — entry syntax, direct-path normalization,
/// the direct–direct claim, the set names, the local edges between them and their
/// cycle walk — and keeps each `set:` reference unresolved. [`Self::compile_sets`]
/// then answers its own sets' references through the load's sources and compiles
/// the project table; [`Self::bind_consumers`] answers the defaults and tool lists
/// through the [`crate::config_sets::scope::LaunchScope`] that holds it.
///
/// Why the split: resolving a reference against a file whose content is not yet
/// approved would decide access from unapproved bytes, so a pending pin must
/// report first (G3). Nothing else moves.
pub(crate) struct ProjectMounts {
    /// The project's own parsed set table, compiled once the sources are read.
    parsed: Option<Parsed<MountPolicy>>,
    defaults: Option<Vec<PendingEntry>>,
    /// Each full `[[tools]]` definition's own list, in declaration order.
    tools: Vec<(usize, Vec<PendingEntry>)>,
}

impl ProjectMounts {
    /// Parse every mount field of a project config: its set table, the defaults
    /// list and each tool's own list, in declaration order.
    ///
    /// `pub(crate)` with no authority token on purpose (B3.4): the project tier's
    /// read is verified unconditionally by `read_project_tier`, before any of this
    /// text is decoded, so the caller cannot reach here from an unverified read.
    pub(crate) fn parse(
        file: &Path,
        values: super::MountValues<'_>,
        syntax: HostSyntax<'_>,
        work: &mut ExpansionWork<MountPolicy>,
    ) -> Result<Self, UserMountsError> {
        let context = MountContext { file, syntax };
        // The project's own set names, entry syntax, local edges and their cycle
        // walk are decided here (E4); only lookups move after the reads (G11).
        let parsed = match values.sets {
            Some(value) => Some(
                parse_file_sets::<MountPolicy>(value, ReferencePolicy::Project, &context)
                    .map_err(mount_graph_error)?,
            ),
            None => None,
        };
        let defaults = bind_pending_entries(values.defaults, ListSite::Defaults, syntax, file)?;
        let mut tools: Vec<(usize, Vec<PendingEntry>)> = Vec::new();
        let mut ordered: Vec<&super::ToolMountValue<'_>> = values.tools.iter().collect();
        ordered.sort_by_key(|tool| tool.declaration);
        for tool in ordered {
            let bound = bind_pending_entries(
                Some(tool.value),
                ListSite::Tool {
                    declaration: tool.declaration,
                },
                syntax,
                file,
            )?
            .expect("a present tool list binds to a present list");
            tools.push((tool.declaration, bound));
        }
        let parsed = Self {
            parsed,
            defaults,
            tools,
        };
        parsed.claim_direct_entries(work)?;
        Ok(parsed)
    }

    /// Compile the project's own `[mount_sets]` against the load's sources (L3).
    ///
    /// `scope` holds every read source and **no** project table, so this is the
    /// only place a project-local name can be told apart from a foreign one:
    /// [`crate::config_sets::scope::SourceScope::bind_project_entry`] consults the
    /// local index for a bare reference first and never for a qualified one. A
    /// foreign leaf is not an edge of this graph, so the project's cycle cannot
    /// escape into another file, and a foreign file's `x` cannot name this
    /// project's `x` because that file compiled without a project table.
    pub(crate) fn compile_sets(
        &mut self,
        scope: &crate::config_sets::scope::SourceScope<MountSetTable>,
        work: &mut ExpansionWork<MountPolicy>,
    ) -> Result<MountSetTable, UserMountsError> {
        match self.parsed.take() {
            None => Ok(MountSetTable::empty()),
            Some(parsed) => compile_scope(parsed, Some(scope), work)
                .map(MountSetTable)
                .map_err(mount_graph_error),
        }
    }

    /// The direct–direct claims, at their historical position (E5, E7).
    ///
    /// A claim cannot run without its charge (ADR-0018: charge before work), so a
    /// direct-only list is charged here and not again by the late merge. This is
    /// also what keeps `mounts = ["/a:/g:ro", "/b:/g:ro"]` a syntax-position
    /// refusal: it is decided before any source is read. Each direct leaf's one
    /// extra probe in the late merge is bounded by the charge this pass already
    /// spent on it.
    fn claim_direct_entries(
        &self,
        work: &mut ExpansionWork<MountPolicy>,
    ) -> Result<(), UserMountsError> {
        let mut tracker = ConsumerTracker::default();
        if let Some(defaults) = &self.defaults {
            let direct = direct_entries(defaults);
            merge_project(&direct, Charge::Exempt, true, &mut tracker)?;
        }
        for (_, entries) in &self.tools {
            let direct = direct_entries(entries);
            merge_project(&direct, Charge::ToolMounts(&mut *work), true, &mut tracker)?;
        }
        Ok(())
    }

    /// Answer every `set:` reference through `scope` and merge each list in
    /// written order (L4, L5).
    ///
    /// The defaults list first, then each tool's own list in declaration order, so
    /// a refusal names the same list the file wrote first. Foreign and reference
    /// leaves are charged; direct leaves are not, because the early claim did.
    pub(crate) fn bind_consumers(
        self,
        scope: &crate::config_sets::scope::LaunchScope<MountSetTable>,
        work: &mut ExpansionWork<MountPolicy>,
    ) -> Result<(Option<ResolvedMountList>, ToolMountLists), UserMountsError> {
        let mut tracker = ConsumerTracker::default();
        let defaults = match &self.defaults {
            None => None,
            Some(entries) => Some(merge_project(
                &resolve_entries(entries, scope)?,
                Charge::Exempt,
                false,
                &mut tracker,
            )?),
        };
        let mut lists = ToolMountLists::empty();
        for (declaration, entries) in &self.tools {
            let bound = resolve_entries(entries, scope)?;
            lists.set(
                *declaration,
                merge_project(&bound, Charge::ToolMounts(&mut *work), false, &mut tracker)?,
            );
        }
        Ok((defaults, lists))
    }
}

/// The direct subset of one list, for the early claim pass.
fn direct_entries(entries: &[PendingEntry]) -> Vec<ProjectEntry> {
    entries
        .iter()
        .filter_map(|entry| match entry {
            PendingEntry::Direct(leaf) => Some(ProjectEntry::Direct(Arc::clone(leaf))),
            PendingEntry::Reference { .. } => None,
        })
        .collect()
}

/// Bind one list's selectors, keeping every `set:` reference unresolved.
///
/// The reference's *name* is still checked here: a name no mount set could have is
/// a syntax error (E5), not an unknown one, so it must not wait for the reads.
fn bind_pending_entries(
    value: Option<&toml::Value>,
    site: ListSite,
    syntax: HostSyntax<'_>,
    file: &Path,
) -> Result<Option<Vec<PendingEntry>>, UserMountsError> {
    let Some(value) = value else {
        return Ok(None);
    };
    let entries = value.as_array().ok_or_else(|| site.not_array())?;
    let mut bound: Vec<PendingEntry> = Vec::with_capacity(entries.len());
    for (entry_index, entry) in entries.iter().enumerate() {
        let entry_site = site.entry(entry_index);
        let text = entry.as_str().ok_or_else(|| site.not_string(entry_index))?;
        bound.push(match parse_selector(text, syntax) {
            Ok(MountSelector::Direct(mount)) => PendingEntry::Direct(leaf(
                match site {
                    ListSite::Defaults => MountOrigin::UserConfig {
                        file: file.to_path_buf(),
                        index: entry_index,
                    },
                    ListSite::Tool { declaration } => MountOrigin::Tool {
                        file: file.to_path_buf(),
                        declaration,
                        index: entry_index,
                    },
                },
                entry_site,
                mount,
                text,
                syntax,
            )?),
            Ok(MountSelector::Set(reference)) => {
                MountSetName::parse(reference.name()).map_err(|_| {
                    UserMountsError::MalformedSetReference {
                        site: entry_site.clone(),
                        declaration: text.to_string(),
                    }
                })?;
                PendingEntry::Reference {
                    reference,
                    site: entry_site,
                }
            }
            Err(error) => return Err(UserMountsError::selector(entry_site, error, text, syntax)),
        });
    }
    Ok(Some(bound))
}

/// Answer every reference in one list, in written order.
fn resolve_entries(
    entries: &[PendingEntry],
    scope: &crate::config_sets::scope::LaunchScope<MountSetTable>,
) -> Result<Vec<ProjectEntry>, UserMountsError> {
    let mut bound: Vec<ProjectEntry> = Vec::with_capacity(entries.len());
    for entry in entries {
        match entry {
            PendingEntry::Direct(leaf) => bound.push(ProjectEntry::Direct(Arc::clone(leaf))),
            PendingEntry::Reference {
                reference, site, ..
            } => {
                let resolved =
                    scope
                        .resolve(reference)
                        .map_err(|error| UserMountsError::Scope {
                            site: site.clone(),
                            error: Box::new(error),
                        })?;
                bound.push(ProjectEntry::Foreign(resolved.identity, resolved.closure));
            }
        }
    }
    Ok(bound)
}

/// One candidate leaf, normalized through the shared claim with nothing else in
/// it.
///
/// One leaf and no core paths is exactly the work an entry needs, and it
/// deliberately avoids `mount::claim`'s growing-vector scan: a closure of *k*
/// leaves compiled against an index is linear, while the same *k* through
/// `claim` is quadratic and, once every declared closure is claimed, cubic.
fn leaf(
    origin: MountOrigin,
    site: EntrySite,
    mount: ExtraMount,
    text: &str,
    syntax: HostSyntax<'_>,
) -> Result<Arc<ConfigMountLeaf>, UserMountsError> {
    let request = normalize_request(MountRequest { origin, mount })
        .map_err(|error| UserMountsError::from_claim(error, &site, text, syntax))?;
    Ok(Arc::new(ConfigMountLeaf { request, site }))
}

/// Bind one entry list's selectors, whether it is the defaults list or a tool's
/// own. `None` means the field was absent.
///
/// One binder for all three list kinds: a list differs only in the site it names
/// and the schema sentence it prints, so a second `split(':')`/selector match
/// would be a second grammar. It receives the *validated namespace*, never a raw
/// name map, so a set entry has exactly one way to become a selection — the same
/// call `--mount` makes.
fn bind_entries(
    value: Option<&toml::Value>,
    site: ListSite,
    sets: &MountSetTable,
    syntax: HostSyntax<'_>,
    policy: ReferencePolicy,
    file: &Path,
) -> Result<Option<Vec<Entry>>, UserMountsError> {
    let Some(value) = value else {
        return Ok(None);
    };
    let entries = value.as_array().ok_or_else(|| site.not_array())?;
    let mut bound: Vec<Entry> = Vec::with_capacity(entries.len());
    for (entry_index, entry) in entries.iter().enumerate() {
        let entry_site = site.entry(entry_index);
        let text = entry.as_str().ok_or_else(|| site.not_string(entry_index))?;
        bound.push(match parse_selector(text, syntax) {
            Ok(MountSelector::Direct(mount)) => Entry::Direct(leaf(
                match site {
                    ListSite::Defaults => MountOrigin::UserConfig {
                        file: file.to_path_buf(),
                        index: entry_index,
                    },
                    ListSite::Tool { declaration } => MountOrigin::Tool {
                        file: file.to_path_buf(),
                        declaration,
                        index: entry_index,
                    },
                },
                entry_site,
                mount,
                text,
                syntax,
            )?),
            Ok(MountSelector::Set(reference)) => {
                Entry::Reference(sets.reference_selection(&reference, entry_site, text, policy)?)
            }
            Err(error) => return Err(UserMountsError::selector(entry_site, error, text, syntax)),
        });
    }
    Ok(Some(bound))
}

/// Which child sets one consumer list has already expanded.
///
/// The set-definition walk's child identity is the engine's now; what remains
/// here is the *consumer* traversal (the defaults list and every tool list), which
/// still needs one admission per repeated reference rather than a scan of
/// already-seen children.
///
/// The cost property is structural: one hash probe per admission, with the
/// per-list sets cleared between lists (O(children of that list), never an
/// O(number-of-sets) reset). One instance serves every list in the file —
/// including every tool list (#396) — and `admissions` is the only counter; it
/// exists to show that *every* consumer traversal uses this tracker (a revert of
/// one to a growing `Vec` drops the count); it cannot witness what `admit` itself
/// does. Nothing in-process can: a counter the traversal increments itself is
/// self-reported, so the linearity evidence for the tracker is instruction
/// scaling, not a kernel.
#[derive(Debug, Default)]
struct ConsumerTracker {
    /// Sets this list already expanded, by the position the table minted for the
    /// name: no per-list `String` and no second name index.
    local: HashSet<CompiledId>,
    /// Foreign identities this list already expanded (#738 B4.4). A project list
    /// may name the same foreign set twice; the closure is already unique, so the
    /// second visit is skipped *before* it is traversed, and the set is bounded by
    /// the file's distinct references rather than by the number of lists.
    foreign: HashSet<crate::config_sets::scope::SetIdentity>,
    admissions: usize,
}

impl ConsumerTracker {
    /// Start one list: nothing outside it has been admitted yet.
    fn next_list(&mut self) {
        self.local.clear();
        self.foreign.clear();
    }

    /// Admit one local set into the current list: `true` the first time it
    /// appears, so a repeated child is skipped before traversal.
    fn admit(&mut self, child: CompiledId) -> bool {
        self.admissions += 1;
        self.local.insert(child)
    }

    /// Admit one foreign identity into the current list: `true` the first time it
    /// appears.
    fn admit_foreign(&mut self, child: &crate::config_sets::scope::SetIdentity) -> bool {
        self.admissions += 1;
        self.foreign.insert(child.clone())
    }
}

/// One declaration in a consumer list, after name binding.
enum Entry {
    Direct(Arc<ConfigMountLeaf>),
    Reference(CompiledId),
}

/// Which list an entry list came from, so one binder can serve all three and each
/// still names its own site and its own schema sentence.
#[derive(Clone, Copy, Debug)]
enum ListSite {
    Defaults,
    Tool { declaration: usize },
}

impl ListSite {
    fn entry(self, index: usize) -> EntrySite {
        match self {
            Self::Defaults => EntrySite::Defaults { index },
            Self::Tool { declaration } => EntrySite::ToolEntry { declaration, index },
        }
    }

    fn not_array(self) -> UserMountsError {
        match self {
            Self::Defaults => UserMountsError::NotArray,
            Self::Tool { declaration } => UserMountsError::ToolListNotArray { declaration },
        }
    }

    fn not_string(self, index: usize) -> UserMountsError {
        match self {
            Self::Defaults => UserMountsError::NotString { index },
            Self::Tool { declaration } => UserMountsError::ToolListNotString { declaration, index },
        }
    }
}

/// Whether a list merge spends the shared leaf-visit budget.
///
/// An enum rather than `Option<&mut ExpansionWork<MountPolicy>>`, because the
/// defaults list's *exemption* is a documented decision (decision R1) and must not
/// read as a missing argument: its direct entries are bounded by the config file
/// size and every closure it can reference was already admitted when that closure
/// was compiled, so charging it again would double-count the same work.
///
/// #738 keeps that bound true once a defaults list may name a foreign set: each
/// distinct foreign closure is traversed **once per list** (the tracker's identity
/// key), and its size was charged when its holder compiled it, so the exempt work
/// never exceeds work the load has already admitted.
enum Charge<'a> {
    /// The one historical exemption: the top-level defaults merge.
    Exempt,
    /// A tool's own list, and the launch-time tool-closure fold.
    ToolMounts(&'a mut ExpansionWork<MountPolicy>),
}

impl Charge<'_> {
    /// Re-borrow for one candidate. The candidate is charged before it is looked
    /// up, so the budget bounds comparisons rather than being checked after them.
    fn borrow(&mut self) -> Option<&mut ExpansionWork<MountPolicy>> {
        match self {
            Self::Exempt => None,
            Self::ToolMounts(work) => Some(work),
        }
    }
}

/// Spend one consumer admission, or refuse the tool-stage sentence.
///
/// The engine maps its own failed admission to [`UserMountsError::ExpansionWorkLimit`];
/// a consumer fold is the stage the other sentence names, so the mapping is here
/// and only here.
fn spend(work: Option<&mut ExpansionWork<MountPolicy>>) -> Result<(), UserMountsError> {
    match work {
        None => Ok(()),
        Some(work) => work
            .admit()
            .map_err(|_| UserMountsError::ToolExpansionWorkLimit),
    }
}

/// Merge one project list into unique leaves, in written order.
///
/// A repeated foreign child is skipped **before** it is traversed: its closure is
/// already unique by guest path, so a second visit could contribute nothing but
/// duplicate candidates and a second charge. A first visit is charged, and a
/// direct leaf is not unless this is the early claim pass — the late merge's one
/// extra probe is bounded by the charge that pass already spent on it.
fn merge_project(
    entries: &[ProjectEntry],
    charge: Charge<'_>,
    charge_direct: bool,
    tracker: &mut ConsumerTracker,
) -> Result<ResolvedMountList, UserMountsError> {
    let mut state = MountFold::default();
    let mut charge = charge;
    tracker.next_list();
    for entry in entries {
        match entry {
            ProjectEntry::Direct(leaf) => {
                let early = if charge_direct { charge.borrow() } else { None };
                spend(early)?;
                admit_leaf(&mut state, leaf)?
            }
            ProjectEntry::Foreign(identity, closure) => {
                if !tracker.admit_foreign(identity) {
                    continue;
                }
                for leaf in closure.leaves() {
                    spend(charge.borrow())?;
                    admit_leaf(&mut state, leaf)?;
                }
            }
        }
    }
    Ok(share(&state.unique))
}

/// Merge one ordered entry list into unique leaves, indexed by normalized guest
/// path.
///
/// References are read out of the namespace the binder selected them from, by
/// position: the same shared closure the table stores, never a second name lookup.
fn merge_entries(
    entries: &[Entry],
    sets: &MountSetTable,
    charge: Charge<'_>,
    tracker: &mut ConsumerTracker,
) -> Result<ResolvedMountList, UserMountsError> {
    let mut state = MountFold::default();
    let mut charge = charge;
    tracker.next_list();
    for entry in entries {
        match entry {
            Entry::Direct(leaf) => {
                spend(charge.borrow())?;
                admit_leaf(&mut state, leaf)?;
            }
            Entry::Reference(child) => {
                if !tracker.admit(*child) {
                    continue;
                }
                let closure = sets.list(*child).ok_or(UserMountsError::ReferenceOrder)?;
                for leaf in closure.leaves() {
                    spend(charge.borrow())?;
                    admit_leaf(&mut state, leaf)?;
                }
            }
        }
    }
    Ok(share(&state.unique))
}

/// Fold one launch's own tool mount lists — already resolved, normalized and
/// deduplicated at load — into the single union its entry carries.
///
/// Not a second expander: it never parses a selector or walks a set edge. It
/// merges declarations that were individually valid in lists that can only
/// conflict when one launch selects them both, and it spends the *continued*
/// shared budget for every candidate, duplicates included, before the guest-index
/// lookup and the shared equivalence kernel.
pub(crate) fn merge_tool_mounts<'a>(
    lists: impl IntoIterator<Item = &'a ResolvedMountList>,
    work: &mut ExpansionWork<MountPolicy>,
) -> Result<ResolvedMountList, UserMountsError> {
    let mut state = MountFold::default();
    for list in lists {
        for leaf in list.leaves() {
            spend(Some(&mut *work))?;
            admit_leaf(&mut state, leaf)?;
        }
    }
    Ok(share(&state.unique))
}

fn share(unique: &[Arc<ConfigMountLeaf>]) -> ResolvedMountList {
    ResolvedMountList::from_leaves(unique.iter().map(Arc::clone).collect())
}

/// Adjudicate one candidate leaf against the list being built.
///
/// The order is the contract: the caller charges the budget, then the guest path
/// is looked up in the index, and only then is the shared equivalence kernel
/// reached. No candidate is copied, compared or normalized before its visit is
/// admitted, which is what bounds a hostile file to the limit rather than to its
/// size in comparisons.
///
/// A conflict names the declaring file when the two leaves came from different
/// files (#738 G4): one claim path, not two, and only the *sentence* differs,
/// because a reader with two edits to make needs to be told which file the other
/// one is in. A same-file conflict keeps `Conflict`'s bytes exactly.
fn admit_leaf<'a>(
    state: &mut MountFold<'a>,
    candidate: &'a Arc<ConfigMountLeaf>,
) -> Result<(), UserMountsError> {
    let guest: &'a Path = candidate.request.mount.guest.as_path();
    // Read before the mutable borrow, and only for the refusal sentence: the
    // candidate adjudication itself is shared with every other list.
    let first_file = state
        .index
        .get(guest)
        .and_then(|leaf| leaf.request.origin.config_file())
        .map(Path::to_path_buf);
    match state.index.get(guest) {
        None => {
            state.index.insert(guest, candidate);
            state.unique.push(Arc::clone(candidate));
            Ok(())
        }
        Some(&first) => match claim_decision(ClaimFacts {
            same_guest: true,
            equivalent: same_declaration(&first.request.mount, &candidate.request.mount),
        }) {
            ClaimDecision::Merge => Ok(()),
            ClaimDecision::Conflict | ClaimDecision::Distinct => {
                match (candidate.request.origin.config_file(), first_file) {
                    (Some(candidate_file), Some(first_file))
                        if candidate_file != first_file.as_path() =>
                    {
                        Err(UserMountsError::ForeignConflict {
                            site: candidate.site.clone(),
                            other_file: first_file,
                            other_site: first.site.clone(),
                        })
                    }
                    _ => Err(UserMountsError::Conflict {
                        site: candidate.site.clone(),
                        other: first.site.clone(),
                    }),
                }
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config_authority::{AuthorityTriggers, verify};
    use crate::config_mounts::{
        SelectorError, SelectorFacts, SelectorKind, from_verified_value_fresh,
        from_verified_value_with_work, mount_set_name_bytes, selector_kind,
    };
    use crate::config_sets::{MAX_MOUNT_SET_EXPANSION_WORK, mount_set_expansion_work_allowed};
    use crate::host_paths::read_bounded_regular_file_noting_symlink;
    use crate::mount::{MountPolicy as MountMode, MountSpecErrorKind, Spelling};
    use proptest::prelude::*;
    use std::{fs, os::unix::fs::PermissionsExt};

    /// One verified read of a throwaway `config.toml` whose *bytes* are `body`,
    /// handed to `f` as both the authorized token and the parsed mount values.
    ///
    /// The real token path, not a forged one: no other way to call
    /// [`UserMounts::parse`] exists, and a test able to bypass the verified read
    /// would not be testing that.
    fn with_authorized<T>(
        body: &str,
        f: impl FnOnce(&crate::config_authority::AuthorizedConfig<'_>, MountValues<'_>) -> T,
    ) -> T {
        let root = tempfile::tempdir().unwrap();
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let file = root.path().join("config.toml");
        fs::write(&file, body).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        let read = read_bounded_regular_file_noting_symlink(&file, 1 << 20).unwrap();
        let table: toml::Table = body.parse().expect("test body is TOML");
        let tool_values: Vec<super::super::ToolMountValue<'_>> = table
            .get("tools")
            .and_then(toml::Value::as_array)
            .map(|tools| {
                tools
                    .iter()
                    .enumerate()
                    .filter_map(|(declaration, tool)| {
                        tool.as_table()
                            .and_then(|table| table.get("mounts"))
                            .map(|value| super::super::ToolMountValue { declaration, value })
                    })
                    .collect()
            })
            .unwrap_or_default();
        let values = MountValues {
            defaults: table.get("mounts"),
            sets: table.get("mount_sets"),
            tools: &tool_values,
        };
        let authorized = verify(
            &read,
            AuthorityTriggers {
                network: false,
                mounts: crate::config_authority::mount_authority_present(
                    crate::config_authority::MountAuthorityFacts {
                        top_level: values.defaults.is_some(),
                        tool_field: !tool_values.is_empty(),
                    },
                ),
                mount_sets: values.sets.is_some(),
                egress_sets: table.get("egress_sets").is_some(),
                default_tools: false,
            },
        )
        .unwrap()
        .authorized
        .expect("a mount field makes the file authority-bearing");
        f(&authorized, values)
    }

    /// The one construction path a launch has: the verified facade that demands the
    /// token. The graph tests deliberately cannot reach a second one.
    fn parse_document(body: &str) -> Result<UserMounts, UserMountsError> {
        with_authorized(body, |authorized, values| {
            from_verified_value_fresh(authorized, values, Some(Path::new(HOME)))
        })
    }

    /// The same facade, handing back the load's one counter so a test can fund a
    /// fold from it exactly as `config::load` does (#735, D6).
    fn parse_document_keeping_work(
        body: &str,
    ) -> (
        Result<UserMounts, UserMountsError>,
        ExpansionWork<MountPolicy>,
    ) {
        with_authorized(body, |authorized, values| {
            let mut work = ExpansionWork::<MountPolicy>::fresh();
            let parsed = UserMounts::parse(
                authorized.file().to_path_buf(),
                values,
                crate::config_mounts::host_syntax(Some(Path::new(HOME)), None),
                ReferencePolicy::SameFile,
                &mut work,
            );
            (parsed, work)
        })
    }

    /// The same facade, also reporting how many leaf visits a refusal cost.
    fn parse_document_with_work(body: &str) -> (Result<UserMounts, UserMountsError>, usize) {
        with_authorized(body, |authorized, values| {
            from_verified_value_with_work(authorized, values, Some(Path::new(HOME)))
        })
    }

    /// A whole document: `[mount_sets]` definitions with no defaults list.
    fn sets(body: &str) -> Result<UserMounts, UserMountsError> {
        parse_document(&format!("[mount_sets]\n{body}"))
    }

    /// A whole document: a defaults list and `[mount_sets]` definitions.
    fn defaults_and_sets(defaults: &str, body: &str) -> Result<UserMounts, UserMountsError> {
        parse_document(&format!("mounts = {defaults}\n[mount_sets]\n{body}"))
    }

    /// The `$HOME` these fixtures' `~/` entries expand against.
    const HOME: &str = "/home/graph";

    fn rendered(result: Result<UserMounts, UserMountsError>) -> String {
        result.unwrap_err().to_string()
    }

    /// How a load sentence names an entry: the site, then the entry as the file
    /// wrote it, quoted and byte-escaped the way every config-chosen value is.
    fn at(site: &str, entry: &str) -> String {
        format!("{site} {}: ", crate::config::quoted_str(entry))
    }

    fn set(name: &str) -> MountSetName {
        MountSetName::parse(name).unwrap()
    }

    /// A set's expansion as `(source spelling, guest, read-only)` triples.
    fn expansion(mounts: &UserMounts, name: &str) -> Vec<(Spelling, String, bool)> {
        mounts
            .requests_for_set(&set(name))
            .unwrap_or_else(|| panic!("set {name} is declared"))
            .requests()
            .map(|request| {
                (
                    request.mount.source_spelling.clone(),
                    request.mount.guest.display().to_string(),
                    matches!(request.mount.policy, MountMode::BindReadOnly { .. }),
                )
            })
            .collect()
    }

    /// The defaults list's declarations, or nothing. A test fixture helper: a
    /// launch also carries the tool facet, so production reads `defaults()`.
    fn defaults_requests(mounts: &UserMounts) -> Vec<&MountRequest> {
        mounts
            .defaults()
            .map(|list| list.requests().collect())
            .unwrap_or_default()
    }

    fn names(mounts: &UserMounts) -> Vec<(Spelling, String)> {
        defaults_requests(mounts)
            .into_iter()
            .map(|request| {
                (
                    request.mount.source_spelling.clone(),
                    request.mount.guest.display().to_string(),
                )
            })
            .collect()
    }

    /// Decision A1, against an independent literal table.
    ///
    /// Both directions are exercised: the accepted column must parse *and* keep its
    /// exact spelling, and the rejected column must fail. `A`/`a` distinctness and
    /// the tool/route words are acceptance facts, not conveniences.
    #[test]
    fn mount_set_name_grammar_matches_the_decided_table() {
        for accepted in [
            "agent",
            "pi-agent",
            "_local",
            "a.b",
            "A",
            "a",
            "0",
            "_",
            "a-",
            "a..b",
            "pi",
            "shell",
            "run",
            "doctor",
            "settings.json",
        ] {
            let name = MountSetName::parse(accepted).expect(accepted);
            assert_eq!(name.as_str(), accepted);
        }
        assert_ne!(set("A"), set("a"));
        for rejected in [
            "", ".", "..", "...", "agent:ro", "-agent", "--mount", "-", "../x", "./x", "~x", "~",
            "$X", "a/b", "a b", "a\tb", "a\nb", "a\0b", "*", "a\\b", "é", "aé", "Ａ", " a", "a ",
            "a:b",
        ] {
            assert!(MountSetName::parse(rejected).is_err(), "{rejected:?}");
        }
        // The rejected name is never echoed: the sentence is a fixed grammar
        // statement, so a key that happens to be a secret cannot be printed.
        let error = MountSetName::parse("s3cr3t:SENTINEL")
            .unwrap_err()
            .to_string();
        assert!(!error.contains("SENTINEL"), "{error}");
    }

    /// The kernel's executable form, at the byte boundaries A1 names.
    #[test]
    fn mount_set_name_bytes_accepts_exactly_the_decided_alphabet() {
        assert!(mount_set_name_bytes(b"a"));
        assert!(mount_set_name_bytes(b"_"));
        assert!(mount_set_name_bytes(b"0"));
        assert!(mount_set_name_bytes(b"a.b-c_D9"));
        assert!(!mount_set_name_bytes(b""));
        assert!(!mount_set_name_bytes(b".a"));
        assert!(!mount_set_name_bytes(b"-a"));
        assert!(!mount_set_name_bytes(b"a/b"));
        assert!(!mount_set_name_bytes(b"a:b"));
        assert!(!mount_set_name_bytes("é".as_bytes()));
        assert!(!mount_set_name_bytes("aＡ".as_bytes()));
        // An all-dot name needs no clause of its own: byte zero already fails.
        for dots in [".", "..", "...", "...."] {
            assert!(!mount_set_name_bytes(dots.as_bytes()), "{dots:?}");
        }
    }

    proptest! {
        /// The byte kernel against an independent `char`-based oracle.
        #[test]
        fn mount_set_name_bytes_matches_an_independent_oracle(
            bytes in proptest::collection::vec(any::<u8>(), 0..8),
        ) {
            let oracle = !bytes.is_empty()
                && (bytes[0].is_ascii_alphanumeric() || bytes[0] == b'_')
                && bytes[1..].iter().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-')
                });
            prop_assert_eq!(mount_set_name_bytes(&bytes), oracle, "{:?}", bytes);
        }
    }

    /// The selector classification table: absolute and `~/` hosts keep the path
    /// grammar, a claimed `set:` is always a reference (two colons mean alias plus
    /// name, G9), a project-relative spelling is a path, and a bare word is refused
    /// with the migration (G1).
    ///
    /// Written as an explicit literal table rather than by calling the kernel, so a
    /// wrong body is caught here as well as by the proof.
    #[test]
    fn selector_classification_matches_the_table() {
        let home = HostSyntax::Config {
            home: Some("/h"),
            project: Some("/p"),
        };
        for (entry, expected) in [
            ("set:agent", "set:agent"),
            ("SET:agent", "set:agent"),
            ("  set:agent  ", "set:agent"),
            ("set:pi-agent", "set:pi-agent"),
            // G9: two colons are alias plus name, never a modifier.
            ("set:h:agent", "set:h:agent"),
            ("set:agent:ro", "set:agent:ro"),
            // Three colons, an empty half, or a bad alias: malformed, no lookup.
            ("set:a:b:c", "malformed"),
            ("set::b", "malformed"),
            ("set:a:", "malformed"),
            ("set:A:b", "malformed"),
            ("set:", "malformed"),
            ("set:", "malformed"),
            // `set://x` is not a reference claim: it is the direct grammar's host.
            ("set://x", "direct"),
            // A bare word is refused, with or without a modifier (G1).
            ("agent", "bare:agent"),
            ("pi-agent", "bare:pi-agent"),
            ("  agent  ", "bare:agent"),
            ("agent:ro", "bare:agent:ro"),
            ("agent:fork", "bare:agent:fork"),
            ("agent:/g", "bare:agent:/g"),
            ("agent:", "bare:agent:"),
            // The name grammar excludes a leading `-`, so this is the direct
            // parser's refusal rather than a bare word.
            ("-agent", "direct"),
            // Paths: absolute, `~/`, and the project-relative spellings #738 adds.
            (".", "direct"),
            ("..", "direct"),
            ("../x", "direct"),
            ("./x", "direct"),
            ("a/b", "direct"),
            ("~x", "direct"),
            ("~", "direct"),
            ("$X", "direct"),
            ("-", "direct"),
            ("a b", "direct"),
            ("", "direct"),
            (":/g", "direct"),
            ("/abs", "direct"),
            ("/abs:ro", "direct"),
            ("/abs:/g:fork", "direct"),
            ("/abs/ref/", "direct"),
            ("/abs/$HOME/x", "direct"),
            ("~/x", "direct"),
            ("~/x:ro", "direct"),
        ] {
            let actual = match parse_selector(entry, home) {
                Ok(MountSelector::Set(reference)) => reference.to_string(),
                Ok(MountSelector::Direct(_)) => "direct".to_string(),
                Err(SelectorError::BareWord(word)) => {
                    if word.modified {
                        format!("bare:{}", entry.trim())
                    } else {
                        format!("bare:{}", word.name.as_str())
                    }
                }
                Err(SelectorError::MalformedReference) => "malformed".to_string(),
                Err(SelectorError::Direct(_)) => "direct-refused".to_string(),
            };
            // `direct` and `direct-refused` are one classification: the path
            // grammar decides acceptance, not this table.
            let actual = match actual.as_str() {
                "direct-refused" => "direct".to_string(),
                other => other.to_string(),
            };
            assert_eq!(actual, expected, "{entry:?}");
        }
        // `set:` is malformed, and the empty body never becomes a lookup.
        assert!(matches!(
            parse_selector("set:", home),
            Err(SelectorError::MalformedReference)
        ));
        // The kernel's conflicting-facts row (G12): an absolute or `~/` host is a
        // path whatever else is true of it.
        assert_eq!(
            selector_kind(SelectorFacts {
                absolute_or_home: true,
                set_claim: true,
                relative_path: false,
                name_spelling: true,
            }),
            SelectorKind::Path
        );
        assert_eq!(
            selector_kind(SelectorFacts {
                absolute_or_home: true,
                set_claim: false,
                relative_path: true,
                name_spelling: true,
            }),
            SelectorKind::Path
        );
        // `--mount` keeps its absolute-only grammar: a relative spelling is still
        // the historical host refusal, not a project expansion.
        for refused in [
            "-agent", "..", "~", "~x", "$X", "a/b", "a b", "", ":/g", "./x",
        ] {
            assert!(
                matches!(
                    parse_selector(refused, HostSyntax::AbsoluteOnly),
                    Err(SelectorError::Direct(_))
                ),
                "{refused:?}"
            );
        }
        assert!(matches!(
            parse_selector("~/x", HostSyntax::AbsoluteOnly),
            Err(SelectorError::Direct(error)) if error.kind() == MountSpecErrorKind::HostNotAccepted
        ));
    }

    /// Every reference error names the site, and an entry that names no set is
    /// quoted back so a typo is visible beside the definitions it should have
    /// matched. A cycle names positions only: the entry that closes it is a set
    /// name already present in the file, and the site locates it.
    #[test]
    fn reference_errors_are_named_by_site() {
        // `[mount_sets]` sorted: agent < deep < docs for the multi-hop fixture.
        assert_eq!(
            rendered(defaults_and_sets("[\"set:ref\"]", "")),
            at("mounts[0]", "set:ref") + "unknown mount set name"
        );
        assert_eq!(
            rendered(defaults_and_sets("[\"/a:ro\", \"set:ref\"]", "")),
            at("mounts[1]", "set:ref") + "unknown mount set name"
        );
        assert_eq!(
            rendered(sets("unused = [\"set:nope\"]\n")),
            at("mount_sets[0][0]", "set:nope") + "unknown mount set name"
        );
        assert_eq!(
            rendered(sets("a = [\"set:a\"]\n")),
            "mount_sets[0][0]: mount-set reference cycle"
        );
        assert_eq!(
            rendered(sets("a = [\"set:b\"]\nb = [\"set:a\"]\n")),
            "mount_sets[1][0]: mount-set reference cycle"
        );
        assert_eq!(
            rendered(sets("a = [\"set:b\"]\nb = [\"set:c\"]\nc = [\"set:a\"]\n")),
            "mount_sets[2][0]: mount-set reference cycle"
        );
        // Disconnected from anything a launch would select, still refused.
        assert_eq!(
            rendered(sets("island = [\"set:island\"]\nroot = []\n")),
            "mount_sets[0][0]: mount-set reference cycle"
        );
        // Two sets that reference one shared child are a diamond, not a cycle.
        assert!(
            sets("a = [\"set:shared\"]\nb = [\"set:shared\"]\nshared = [\"/h/s:/s:ro\"]\n").is_ok()
        );
    }

    /// A set entry's own grammar refusals name the set's coordinates and quote the
    /// entry; a claim refusal keeps the site and its own sentence.
    ///
    /// Inverted in #738 (G1, G13): `agent:ro` used to be the `SetModifier`
    /// refusal. A bare word with a `:` is now the migration sentence, because the
    /// set spelling is `set:agent`; `./rel` used to be a refused relative host and
    /// is now a project-relative path, refused here only because this grammar has
    /// no captured project directory.
    #[test]
    fn set_entries_keep_the_direct_grammar_and_refuse_modifiers() {
        assert_eq!(
            rendered(sets("a = [\"agent:ro\"]\n")),
            at("mount_sets[0][0]", "agent:ro")
                + "a bare word is not a mount declaration; write set:agent for the set (modes go \
                   on its members), or \"./agent:ro\" for the path"
        );
        assert_eq!(
            rendered(sets("a = [\"/abs:ro:rw\"]\n")),
            at("mount_sets[0][0]", "/abs:ro:rw") + "conflicting modes `ro` and `rw`"
        );
        assert_eq!(
            rendered(sets("a = [\"./rel\"]\n")),
            at("mount_sets[0][0]", "./rel")
                + "a ./ or relative host path needs the project directory as a UTF-8 path"
        );
        assert_eq!(
            rendered(sets("a = [\"/abs:/a/../b\"]\n")),
            "mount_sets[0][0]: guest path must be absolute, must not be /, and must not contain \
             `..`, `:`, `;`, `,` or control characters"
        );
        assert_eq!(
            rendered(sets("a = 7\n")),
            "mount_sets[0]: must be an array of mount declarations or set names"
        );
        assert_eq!(
            rendered(sets("a = [7]\n")),
            "mount_sets[0][0]: must be a string"
        );
        assert_eq!(
            rendered(sets("a = [\"/abs:ro:x\"]\n")),
            at("mount_sets[0][0]", "/abs:ro:x")
                + "unknown mode keyword \"x\" (expected ro, rw, fork, follow-links, or \
                   exclude=REL)"
        );
        assert_eq!(
            rendered(sets("a = [\"/abs:\"]\n")),
            at("mount_sets[0][0]", "/abs:")
                + "empty segment (stray `:`); expected HOST[:GUEST][:MODE]..."
        );
        assert_eq!(
            rendered(sets("a = { b = 1 }\n")),
            "mount_sets[0]: must be an array of mount declarations or set names"
        );
        assert_eq!(
            rendered(parse_document("mount_sets = 7\n")),
            "mount_sets: must be a table of named arrays of mount declarations"
        );
    }

    /// A top-level key written after the `[mount_sets]` header is TOML-scoped into
    /// this table. The refusal names that key — a `'static` member of the config's own
    /// field vocabulary, never the file's bytes — and the fix, at the sorted position
    /// every other load-time site uses. `mounts` is the spelling that used to *load*:
    /// a well-shaped set that selected nothing.
    #[test]
    fn top_level_keys_are_reserved_set_names() {
        for (key, value) in [
            // #511 added the sixth top-level field, so a `[mount_sets]` key named
            // `egress_sets` is reserved here too: the reservation is the schema's,
            // not one table's.
            ("egress_sets", "{}"),
            ("image", "\"agent-vm-standard:local\""),
            ("mounts", "[\"/h/x:/g:ro\"]"),
            ("mount_sets", "{}"),
            ("network", "{}"),
            ("sources", "[]"),
            ("tools", "[]"),
        ] {
            assert_eq!(
                rendered(sets(&format!("{key} = {value}\n"))),
                format!(
                    "mount_sets[0]: {key} is not a mount set; a top-level {key} must be written \
                     before the first table header (keys after [mount_sets] belong to it)"
                ),
                "{key}"
            );
        }
        // Sorted, so a reservation follows the definitions before it.
        assert_eq!(
            rendered(sets("aaa = []\nimage = 7\n")),
            "mount_sets[1]: image is not a mount set; a top-level image must be written before the \
             first table header (keys after [mount_sets] belong to it)"
        );
        // The values are never read, let alone echoed.
        const SENTINEL: &str = "sk-live-SENTINEL";
        let error = rendered(sets(&format!("tools = [\"{SENTINEL}\"]\n")));
        assert!(!error.contains(SENTINEL), "{error}");
        // Tool and route words stay unreserved: only top-level *fields* are.
        assert!(sets("pi = [\"/h/pi:/pi:ro\"]\nshell = [\"/h/sh:/sh:ro\"]\n").is_ok());
    }

    /// An invalid definition *key* is named by its sorted position and never
    /// echoed, and the following definitions keep their numbers.
    #[test]
    fn invalid_set_names_are_numeric_and_value_free() {
        assert_eq!(
            rendered(sets("\"a b\" = []\n")),
            "mount_sets: definition 0 has an invalid name; a mount-set name is one or more ASCII \
             characters: [A-Za-z0-9_] first, then [A-Za-z0-9_.-]"
        );
        // A sentinel that cannot be a name at all, so the row tests the *invalid*
        // key path rather than a key that merely looks secret.
        const SENTINEL: &str = "s3cr3t SENTINEL/x";
        let error = rendered(sets(&format!("aa = []\n\"{SENTINEL}\" = []\n")));
        assert!(!error.contains(SENTINEL), "{error}");
        assert!(error.contains("definition 1"), "{error}");
        // Sorted, not TOML order: `aa` precedes `"ab c"`.
        assert!(rendered(sets("aa = []\n\"ab c\" = []\n")).contains("definition 1"));
    }

    /// Decision A2: a closure that disagrees with itself fails load even when no
    /// launch selects it, and two separately valid sets may still disagree until
    /// both are selected.
    #[test]
    fn per_set_closures_are_validated_independently() {
        assert_eq!(
            rendered(sets("a = [\"/h/x:/g:ro\", \"/h/y:/g:ro\"]\n")),
            "mount_sets[0][1]: claims the same guest path as mount_sets[0][0] with a different \
             declaration"
        );
        // Nested through a shared child, so the differing pair is not adjacent.
        assert_eq!(
            rendered(sets(
                "a = [\"set:b\", \"/h/y:/g:ro\"]\nb = [\"/h/x:/g:ro\"]\n"
            )),
            "mount_sets[0][1]: claims the same guest path as mount_sets[1][0] with a different \
             declaration"
        );
        // Identical declarations, reached twice, merge and keep the first origin.
        let mounts = sets("a = [\"/h/x:/g:ro\", \"set:b\"]\nb = [\"/h/x:/g//./:ro\"]\n").unwrap();
        assert_eq!(
            expansion(&mounts, "a"),
            [(Spelling::new("/h/x"), "/g".to_string(), true)]
        );
        // Two alternatives that only disagree at one guest path are each valid on
        // their own and are never claimed against each other at load.
        let mounts = sets("one = [\"/h/x:/g:ro\"]\ntwo = [\"/h/y:/g:ro\"]\n").unwrap();
        assert_eq!(expansion(&mounts, "one").len(), 1);
        assert_eq!(expansion(&mounts, "two").len(), 1);
        // Selecting both is refused by the shared claim, at load because both are
        // defaults-selected, and by `prepare` when argv selects the second.
        assert_eq!(
            rendered(defaults_and_sets(
                "[\"set:one\", \"set:two\"]",
                "one = [\"/h/x:/g:ro\"]\ntwo = [\"/h/y:/g:ro\"]\n"
            )),
            "mount_sets[1][0]: claims the same guest path as mount_sets[0][0] with a different \
             declaration"
        );
    }

    /// Defaults and a set that disagree at one guest path are refused at load,
    /// in either declaration order; identical ones merge with the first origin.
    #[test]
    fn defaults_and_selected_sets_share_one_claim() {
        // The sentence names the *second-seen* site first, so the row depends on
        // the list order and not on which kind of entry it was.
        assert_eq!(
            rendered(defaults_and_sets(
                "[\"/h/d:/g:ro\", \"set:s\"]",
                "s = [\"/h/s:/g:ro\"]\n"
            )),
            "mount_sets[0][0]: claims the same guest path as mounts[0] with a different declaration"
        );
        assert_eq!(
            rendered(defaults_and_sets(
                "[\"set:s\", \"/h/other:/g:ro\"]",
                "s = [\"/h/s:/g:ro\"]\n"
            )),
            "mounts[1]: claims the same guest path as mount_sets[0][0] with a different declaration"
        );
        // Identical in both places merges, and the first-seen origin is kept.
        let merged = defaults_and_sets("[\"set:s\", \"/h/s:/g:ro\"]", "s = [\"/h/s:/g:ro\"]\n")
            .expect("identical declarations merge");
        assert_eq!(merged.len(), 1);
        assert_eq!(
            merged
                .defaults()
                .expect("defaults exist")
                .requests()
                .next()
                .unwrap()
                .origin,
            MountOrigin::UserSet {
                file: merged.file().to_path_buf(),
                set: Arc::from("s"),
                index: 0,
            }
        );
        let mounts =
            defaults_and_sets("[\"set:s\", \"/h/d:/d:ro\"]", "s = [\"/h/s:/g:ro\"]\n").unwrap();
        assert_eq!(
            names(&mounts),
            [
                (Spelling::new("/h/s"), "/g".to_string()),
                (Spelling::new("/h/d"), "/d".to_string()),
            ]
        );
        // An unselected set is not claimed against the defaults, even when it
        // declares a different mount at the same guest path.
        let mounts =
            defaults_and_sets("[\"/h/d:/g:ro\"]", "s = [\"/h/s:/g:rw\", \"/h/s:/g2\"]\n").unwrap();
        assert_eq!(mounts.len(), 1);
    }

    /// `~/` expansion inside a set uses the captured host home and the same
    /// concatenation rules as the defaults list — in either path field (#530).
    #[test]
    fn set_entries_expand_the_host_home() {
        let mounts = sets("a = [\"~/ref:/g:ro\"]\n").unwrap();
        assert_eq!(
            expansion(&mounts, "a"),
            [(Spelling::new("/home/graph/ref"), "/g".to_string(), true)]
        );
        let mounts = sets("a = [\"~/ref/:/g:ro\"]\n").unwrap();
        assert_eq!(
            expansion(&mounts, "a"),
            [(Spelling::new("/home/graph/ref/"), "/g".to_string(), true)]
        );
        let mounts = sets("a = [\"~/ref:~/g:ro\"]\n").unwrap();
        assert_eq!(
            expansion(&mounts, "a"),
            [(
                Spelling::new("/home/graph/ref"),
                "/home/graph/g".to_string(),
                true
            )]
        );
        assert_eq!(
            with_authorized("[mount_sets]\na = [\"~/ref\"]\n", |authorized, values| {
                rendered(from_verified_value_fresh(authorized, values, None))
            }),
            at("mount_sets[0][0]", "~/ref") + "a ~/ host or guest path needs a UTF-8 $HOME"
        );
        // A claim refusal of a set entry that expanded a field shows the expansion,
        // naming the set's coordinates (#530/R8).
        assert_eq!(
            with_authorized("[mount_sets]\na = [\"~/a:~/x\"]\n", |authorized, values| {
                rendered(from_verified_value_fresh(
                    authorized,
                    values,
                    Some(Path::new("/h,o")),
                ))
            }),
            "mount_sets[0][0] \"~/a:~/x\" (expands to \"/h,o/a:/h,o/x\"): guest path must be \
             absolute, must not be /, and must not contain `..`, `:`, `;`, `,` or control characters"
        );
    }

    /// Every declared source may be absent: load never stats, opens or
    /// canonicalizes one, and an unselected set's source is never consulted.
    #[test]
    fn load_never_touches_a_source() {
        let missing = "/nonexistent-agent-vm-mount-set-probe";
        assert!(!Path::new(missing).exists());
        let mounts =
            defaults_and_sets("[\"set:a\"]", &format!("a = [\"{missing}:/g:fork\"]\n")).unwrap();
        assert_eq!(mounts.len(), 1);
        let mounts = sets(&format!("unused = [\"{missing}:/g:fork\"]\n")).unwrap();
        assert!(mounts.defaults().is_none());
    }

    /// Decision R1's boundary, over the real kernel and a real counter.
    #[test]
    fn mount_set_expansion_work_boundary() {
        for used in [0, 1, 65_534, 65_535] {
            assert!(mount_set_expansion_work_allowed(used), "{used}");
        }
        for used in [65_536, 65_537, usize::MAX] {
            assert!(!mount_set_expansion_work_allowed(used), "{used}");
        }
        // A counter one below the limit admits exactly one more visit, and an
        // exhausted counter refuses without advancing. The counter is lent, so
        // the only way to reach a given position is to admit up to it.
        let mut work = ExpansionWork::<MountPolicy>::fresh();
        for _ in 0..MAX_MOUNT_SET_EXPANSION_WORK - 1 {
            work.admit().expect("one below the limit admits");
        }
        assert_eq!(work.used(), MAX_MOUNT_SET_EXPANSION_WORK - 1);
        assert!(work.admit().is_ok());
        assert_eq!(work.used(), MAX_MOUNT_SET_EXPANSION_WORK);
        assert!(work.admit().is_err());
        assert_eq!(work.used(), MAX_MOUNT_SET_EXPANSION_WORK);
    }

    /// One *new* leaf per set, chained — the shape whose per-closure `claim` work
    /// is cubic, and the one the reviewer showed no other test supplied.
    ///
    /// The counter is the oracle, not the clock: 361 closures cost 361*362/2 =
    /// 65,341 admitted visits, so the 362nd closure is refused partway through,
    /// with a limit-specific sentence rather than a conflict or source error.
    #[test]
    fn mount_set_expansion_chain_is_bounded() {
        fn chain_document(length: usize) -> String {
            let mut body = String::new();
            for index in 0..length {
                if index + 1 < length {
                    body.push_str(&format!(
                        "s{index:04} = [\"/h/{index:04}:/g/{index:04}:ro\", \"set:s{:04}\"]\n",
                        index + 1
                    ));
                } else {
                    body.push_str(&format!(
                        "s{index:04} = [\"/h/{index:04}:/g/{index:04}:ro\"]\n"
                    ));
                }
            }
            body
        }

        let (ok, used) =
            parse_document_with_work(&format!("[mount_sets]\n{}", chain_document(361)));
        assert_eq!(used, 65_341);
        let ok = ok.unwrap();
        assert_eq!(ok.graph_entries(), 361 * 2 - 1);

        let limit = "mount_sets: expansion work exceeds limit of 65536 leaf visits";
        // The refusal is the point of the bound, so the counter is asserted too:
        // the file spends every visit it is allowed and then refuses the 65,537th
        // candidate without admitting it.
        for length in [362, 4_000] {
            let (parsed, used) =
                parse_document_with_work(&format!("[mount_sets]\n{}", chain_document(length)));
            assert_eq!(rendered(parsed), limit, "{length}");
            assert_eq!(
                used,
                crate::config_sets::MAX_MOUNT_SET_EXPANSION_WORK,
                "{length}: the refusal happens after every admitted visit"
            );
        }
    }

    /// A chain of references with no leaves costs no leaf visit, and one whose only
    /// leaf is at the end costs one per set: graph entry processing is linear either
    /// way, which is what a leafless chain needs to stay cheap.
    #[test]
    fn mount_set_reference_only_chains_are_linear() {
        fn chain_document(length: usize, with_leaf: bool) -> String {
            let mut body = String::new();
            for index in 0..length {
                let mut entries: Vec<String> = Vec::new();
                if with_leaf && index + 1 == length {
                    entries.push("\"/h/leaf:/leaf:ro\"".to_string());
                }
                if index + 1 < length {
                    entries.push(format!("\"set:s{:04}\"", index + 1));
                }
                body.push_str(&format!("s{index:04} = [{}]\n", entries.join(", ")));
            }
            body
        }

        let (empty, empty_work) =
            parse_document_with_work(&format!("[mount_sets]\n{}", chain_document(4_000, false)));
        assert_eq!(empty_work, 0);
        let empty = empty.unwrap();
        assert_eq!(empty.graph_entries(), 4_000 - 1);
        assert!(empty.requests_for_set(&set("s0000")).unwrap().is_empty());

        let (one_leaf, leaf_work) =
            parse_document_with_work(&format!("[mount_sets]\n{}", chain_document(4_000, true)));
        assert_eq!(leaf_work, 4_000);
        let one_leaf = one_leaf.unwrap();
        assert_eq!(one_leaf.graph_entries(), 4_000);
        assert_eq!(one_leaf.requests_for_set(&set("s0000")).unwrap().len(), 1);
    }

    /// A set's key is stored once, shared by every leaf's origin and by a clone of
    /// the model.
    ///
    /// The key's length is bounded only by the rest of the config file, and a set
    /// may hold thousands of leaves, so a per-leaf `String` copy turns one 40 KB key
    /// into 80 MB of retained provenance — below both the file limit and the
    /// leaf-visit budget. The oracle is the allocation itself: `Arc::ptr_eq` across
    /// leaves and across a clone, and a strong count only one shared name can reach.
    ///
    /// The leaves are distinct guest paths (plus one exact duplicate, so the merge
    /// is still exercised) because a retained model holds a handle per *surviving*
    /// leaf: with identical declarations the merge would collapse them and the
    /// strong count would measure the deduplication instead of the sharing.
    #[test]
    fn mount_set_key_is_stored_once_across_leaves_and_clones() {
        const LEAVES: usize = 2_000;
        let key = "a".repeat(40_000);
        let mut entries: Vec<String> = (0..LEAVES)
            .map(|index| format!("\"/h:/g{index:05}:ro\""))
            .collect();
        // One exact duplicate of the first leaf: the merge keeps the first and
        // drops this one, so the count below is `LEAVES`, not `LEAVES + 1`.
        entries.push("\"/h:/g00000:ro\"".to_string());
        let body = format!("[mount_sets]\n{key} = [{}]\n", entries.join(", "));
        assert!(
            body.len() < 1 << 20,
            "the fixture stays inside the file bound"
        );
        let mounts = parse_document(&body).expect("a long key is valid");
        let name = MountSetName::parse(&key).unwrap();
        let selected = mounts.requests_for_set(&name).expect("the set exists");
        assert_eq!(selected.len(), LEAVES, "the exact duplicate merges away");

        let shared = |request: &MountRequest| match &request.origin {
            MountOrigin::UserSet { set, .. } => Arc::clone(set),
            other => panic!("a set leaf must carry a set origin: {other:?}"),
        };
        let leaf = |index: usize| selected.requests().nth(index).expect("leaf exists");
        let first = shared(leaf(0));
        let second = shared(leaf(1));
        assert_eq!(first.len(), 40_000, "the name is kept in full");
        assert!(
            Arc::ptr_eq(&first, &second),
            "two leaves of one set must share one name allocation"
        );
        // Every leaf of the definition holds a handle, so one allocation serves
        // them all; per-leaf copies would each be their own Arc.
        assert!(
            Arc::strong_count(&first) >= LEAVES,
            "expected the arena's {} leaves to share one name, saw {}",
            LEAVES,
            Arc::strong_count(&first)
        );

        // A cloned model is what `cli`/`run` hand to a launch: it must share the
        // same allocations rather than copy the key — or even re-copy the leaf
        // handles — again.
        let before = Arc::strong_count(&first);
        let cloned = mounts.clone();
        let again = cloned.requests_for_set(&name).expect("the set exists");
        assert!(
            Arc::ptr_eq(
                &first,
                &shared(again.requests().next().expect("leaf exists"))
            ),
            "a clone must share the name"
        );
        // One extra handle is the clone's *shared index* entry — never a per-leaf
        // copy of the key, which would add one allocation per surviving leaf and
        // make this count roughly `2 * LEAVES`.
        assert_eq!(
            Arc::strong_count(&first),
            before + 1,
            "cloning the model shares the one index name rather than copying it per leaf"
        );
    }

    /// Wide empty-child fan-out is linear in consumer admissions, not quadratic
    /// in already-seen ids.
    ///
    /// One list naming N distinct empty children spends zero leaf visits (an
    /// empty closure contributes no leaf), so the leaf budget cannot see this
    /// work: it is the raw-edge processing the plan requires to be linear. The
    /// oracle is `admissions`: exactly one per reference, in *every* consumer
    /// traversal. That kills a revert of any traversal to a growing `Vec` (the
    /// count drops to zero), and it is honest about being a wiring check, not a
    /// cost check — what each admission costs is O(1) by the indexed set's
    /// construction, and a scan placed *inside* `admit` is invisible to any
    /// counter the traversal keeps itself (see ADR-0018: the tracker's linearity
    /// rests on instruction-scaling evidence, not on an in-process kernel).
    ///
    /// Set-definition traversals are the engine's now, so this counts the
    /// defaults list and every tool list: the consumer tracker.
    #[test]
    fn mount_set_wide_empty_fanout_is_linear() {
        // Three lists name every child, and the config read is bounded at 1 MiB,
        // so the fan-out is 16,000 distinct empty children: still far past any
        // quadratic scan, and every admission is counted exactly.
        const CHILDREN: usize = 16_000;
        let mut body = String::new();
        body.push_str("parent = [");
        for index in 0..CHILDREN {
            if index > 0 {
                body.push_str(", ");
            }
            body.push_str(&format!("\"set:c{index:05}\""));
        }
        body.push_str("]\n");
        for index in 0..CHILDREN {
            body.push_str(&format!("c{index:05} = []\n"));
        }
        let mut fanout = String::from("mounts = [");
        for index in 0..CHILDREN {
            if index > 0 {
                fanout.push_str(", ");
            }
            fanout.push_str(&format!("\"set:c{index:05}\""));
        }
        fanout.push_str("]\n");

        // A tool list naming every distinct empty child: one admission per
        // reference, and no leaf visit at all.
        let mut tool_list = String::from("[[tools]]\nname = \"t\"\ncommand = \"t\"\nmounts = [");
        for index in 0..CHILDREN {
            if index > 0 {
                tool_list.push_str(", ");
            }
            tool_list.push_str(&format!("\"set:c{index:05}\""));
        }
        tool_list.push_str("]\n");
        let (mounts, work) =
            parse_document_keeping_work(&format!("[mount_sets]\n{body}{tool_list}"));
        let mounts = mounts.expect("the fan-out is valid");
        assert_eq!(
            mounts.reference_admissions(),
            CHILDREN,
            "one admission per reference, not a scan of already-seen ids"
        );
        assert_eq!(work.used(), 0, "empty children spend no leaf");
        assert!(
            mounts.requests_for_set(&set("parent")).unwrap().is_empty(),
            "the parent selects nothing"
        );

        // The same fan-out in the *defaults* list beside the tool list: both
        // traversals must reach the same tracker, so the count doubles.
        let mounts = parse_document(&format!("{fanout}[mount_sets]\n{body}{tool_list}"))
            .expect("the defaults fan-out is valid");
        assert_eq!(
            mounts.reference_admissions(),
            CHILDREN * 2,
            "the defaults merge must use the tracker too"
        );
        assert!(mounts.defaults().is_some_and(|list| list.is_empty()));

        // Repeated references to *one* child cost one admission each and never
        // grow a seen set.
        let mut repeated = String::from("mounts = [");
        for index in 0..CHILDREN {
            if index > 0 {
                repeated.push_str(", ");
            }
            repeated.push_str("\"set:leaf\"");
        }
        repeated.push_str("]\n[mount_sets]\nleaf = [\"/h:/g:ro\"]\n");
        let mounts = parse_document(&repeated).expect("repeated defaults are valid");
        assert_eq!(mounts.reference_admissions(), CHILDREN);
        assert_eq!(mounts.len(), 1, "one leaf, however often it is named");
    }

    /// The indexed merge adjudicates exactly what `mount::claim` does, over every
    /// six-field equivalence difference the parser can isolate and every duplicate
    /// shape.
    ///
    /// The oracle is the *existing* claim — ordinary requests parsed by the shared
    /// grammar and adjudicated by `mount::claim`'s growing-vector scan — so a
    /// defect in the new index adapter cannot hide behind itself.
    #[test]
    fn mount_set_indexed_claim_matches_claim() {
        // One side is the *existing* claim: ordinary requests parsed by the shared
        // grammar and adjudicated by `mount::claim`, which is the growing-vector
        // scan this module replaces with an index. The other side is the indexed
        // merge through a set. A defect in the new adapter therefore cannot hide
        // behind itself.
        //
        // Every six-field equivalence fact has a row where that fact alone
        // differs at one guest path (`/g`), except `host`: the host is a function
        // of the spelling at parse time, so no fixture can differ in the host
        // while keeping both spellings equal, and the `/a` versus `/a/` row in
        // fact differs in the spelling only (`Path` equality ignores a trailing
        // slash). The rest of the list covers duplicates, a distinct-guest
        // parent/child pair, a pair that differs by an intermediate component the
        // guest normalizer removes, and order.
        let lists: [&[&str]; 14] = [
            &[],
            &["/a:/g"],
            &["/a:/g", "/a:/g"],
            &["/a:/g:ro", "/a:/g:ro"],
            &["/a:/g:ro", "/a:/g:rw"],
            // Spelling only: `/a` and `/a/` are the same `Path`.
            &["/a:/g:ro", "/a/:/g:ro"],
            // Read-only versus follow-links (which implies read-only).
            &["/a:/g:ro", "/a:/g:follow-links"],
            // Fork alone, read-write otherwise: the only fixture that isolates
            // the fork fact, so an adapter that ignores it merges and the claim
            // side refuses.
            &["/a:/g:fork", "/a:/g"],
            // Fork versus read-only, for the two-fact shape.
            &["/a:/g:fork", "/a:/g:ro"],
            // Fork exclusions differ, everything else equal.
            &["/a:/g:fork:exclude=x", "/a:/g:fork"],
            // Same declaration after guest normalization: merge, first kept.
            &["/a:/g//./x:ro", "/a:/g/x:ro"],
            // The config route's `~/` spelling versus its expanded twin.
            &["~/a:/g:ro", "/home/graph/a:/g:ro"],
            // A writable parent with a distinct child: distinct guests, so both
            // are kept rather than refused, in list order.
            &["/a:/g", "/b:/g/x"],
            // Distinct declarations keep list order.
            &["/a:/a", "/b:/b", "/c:/c:fork"],
        ];
        for list in lists {
            let claimed = ordinary_claim(list);
            let indexed = indexed_merge(list);
            match (claimed, indexed) {
                (Ok(claimed), Ok(indexed)) => {
                    assert_eq!(
                        describe(&claimed),
                        describe(&indexed),
                        "{list:?}: the indexed merge must keep the same declarations"
                    );
                    assert_eq!(
                        first_kept(&claimed),
                        first_kept(&indexed),
                        "{list:?}: the first equivalent declaration must be the one kept"
                    );
                }
                (Err(claimed), Err(indexed)) => assert_eq!(
                    claimed, indexed,
                    "{list:?}: both routes must refuse the same pair"
                ),
                (claimed, indexed) => panic!(
                    "{list:?}: claim {} disagreed with the indexed merge {}",
                    if claimed.is_ok() {
                        "accepted"
                    } else {
                        "refused"
                    },
                    if indexed.is_ok() {
                        "accepted"
                    } else {
                        "refused"
                    }
                ),
            }
        }
    }

    /// The declarations of one list, as `claim` returns them: `(spelling, host,
    /// guest, policy, exclusions)`.
    fn describe(
        requests: &[MountRequest],
    ) -> Vec<(Spelling, PathBuf, PathBuf, MountMode, Vec<PathBuf>)> {
        requests
            .iter()
            .map(|request| {
                (
                    request.mount.source_spelling.clone(),
                    request.mount.host.clone(),
                    request.mount.guest.clone(),
                    request.mount.policy,
                    request.mount.exclusions.clone(),
                )
            })
            .collect()
    }

    /// Which list entry each kept declaration came from, so "the first equivalent
    /// declaration wins" is compared rather than assumed.
    fn first_kept(requests: &[MountRequest]) -> Vec<usize> {
        requests
            .iter()
            .map(|request| match &request.origin {
                MountOrigin::UserConfig { index, .. }
                | MountOrigin::UserSet { index, .. }
                | MountOrigin::Tool { index, .. } => *index,
                // Neither route in this test tags anything `Cli` or automatic;
                // naming them keeps the match exhaustive rather than adding a
                // catch-all.
                MountOrigin::Cli | MountOrigin::GitMetadata { .. } => usize::MAX,
            })
            .collect()
    }

    /// A refusal, reduced to the fact both routes must agree on: which list entry
    /// was refused against an earlier one. The two routes render different
    /// sentences on purpose (a launch names both origins, a load names two sites),
    /// so comparing wording would compare diagnostics rather than decisions.
    #[derive(Debug, PartialEq, Eq)]
    enum Refusal {
        /// The declaration at this index disagreed with an earlier one.
        Conflict { second: usize },
        /// A refusal this fixture family must not produce.
        Unexpected,
    }

    /// A fold refusal reduced to the fact both routes must agree on.
    fn index_refusal(error: &UserMountsError) -> Refusal {
        match error {
            UserMountsError::Conflict {
                site: EntrySite::ToolEntry { index, .. },
                ..
            } => Refusal::Conflict { second: *index },
            _ => Refusal::Unexpected,
        }
    }

    /// The existing growing-vector claim over one ordinary list, with the same
    /// per-entry origins the config route uses.
    fn ordinary_claim(list: &[&str]) -> Result<Vec<MountRequest>, Refusal> {
        let mut requests = Vec::with_capacity(list.len());
        for (index, entry) in list.iter().enumerate() {
            let mount = crate::mount::parse_mount_spec(
                entry,
                crate::mount::HostSyntax::Config {
                    home: Some(HOME),
                    project: None,
                },
            )
            .expect("the fixture entries are valid declarations");
            requests.push(MountRequest {
                origin: MountOrigin::UserConfig {
                    file: PathBuf::from("/home/u/.config/agent-vm/config.toml"),
                    index,
                },
                mount,
            });
        }
        crate::mount::claim(requests, &[]).map_err(|error| match error {
            crate::mount::ClaimError::Conflict {
                second: MountOrigin::UserConfig { index, .. },
                ..
            } => Refusal::Conflict { second: index },
            _ => Refusal::Unexpected,
        })
    }

    /// The same list through the indexed merge, reached through one set.
    fn indexed_merge(list: &[&str]) -> Result<Vec<MountRequest>, Refusal> {
        let body = list
            .iter()
            .map(|entry| format!("\"{entry}\""))
            .collect::<Vec<_>>()
            .join(", ");
        parse_document(&format!("[mount_sets]\ns = [{body}]\n"))
            .map(|mounts| {
                mounts
                    .requests_for_set(&set("s"))
                    .expect("the set is declared")
                    .requests()
                    .cloned()
                    .collect()
            })
            .map_err(|error| match error {
                UserMountsError::Conflict {
                    site: EntrySite::SetEntry { index, .. },
                    ..
                } => Refusal::Conflict { second: index },
                _ => Refusal::Unexpected,
            })
    }

    /// Tool lists reuse the same selector, the same `~/` spelling rule and the
    /// same compiled set closures as the defaults list, and an inherited set leaf
    /// keeps the origin of the set that declared it.
    #[test]
    fn tool_lists_use_cached_set_closures_and_keep_leaf_origins() {
        let document = "[mount_sets]\n                        diamond = [\"set:nested\", \"set:nested\"]\n                        nested = [\"/h/n:/n:ro\", \"/h/n2:/n2:ro\"]\n                        empty = []\n                        [[tools]]\nname = \"a\"\ncommand = \"a\"\n                        mounts = [\"set:diamond\", \"/h/o:/o:rw\", \"~/home:/home:ro\"]\n";
        let mounts = parse_document(document).unwrap();
        // The set's compiled closure is what the tool list expands, so the two
        // agree declaration for declaration — a second expansion path would show
        // up as a difference here.
        let compiled = mounts.requests_for_set(&set("diamond")).expect("declared");
        let mut mounts = mounts;
        let list = mounts.take_tool_lists().get(0);
        assert_eq!(
            list.requests()
                .take(2)
                .map(|request| request.mount.guest.display().to_string())
                .collect::<Vec<_>>(),
            ["/n", "/n2",]
                .iter()
                .map(|guest| guest.to_string())
                .collect::<Vec<_>>()
        );
        for (from_tool, from_set) in list.requests().zip(compiled.requests()) {
            assert!(
                same_declaration(&from_tool.mount, &from_set.mount),
                "the tool list must reuse the compiled closure"
            );
            assert_eq!(from_tool.origin, from_set.origin);
        }
        // The `~/` spelling expands against the captured home, exactly as in the
        // defaults list and inside a set.
        assert_eq!(
            list.requests()
                .map(|request| request.mount.source_spelling.clone())
                .collect::<Vec<_>>(),
            [
                Spelling::new("/h/n"),
                Spelling::new("/h/n2"),
                Spelling::new("/h/o"),
                Spelling::new("/home/graph/home"),
            ]
        );
        // The direct leaves keep the tool site; the inherited ones the set's.
        let origins: Vec<String> = list
            .requests()
            .map(|request| request.origin.to_string())
            .collect();
        assert!(
            origins[0].starts_with("mount_sets[\"nested\"][0]"),
            "{origins:?}"
        );
        assert!(
            origins[1].starts_with("mount_sets[\"nested\"][1]"),
            "{origins:?}"
        );
        assert!(origins[2].starts_with("tools[0].mounts[1]"), "{origins:?}");
        assert!(origins[3].starts_with("tools[0].mounts[2]"), "{origins:?}");

        // A direct tool list shares the defaults list's selector: a bare name is
        // refused with the migration sentence (G1, inverted from the `SetModifier`
        // refusal this row used to pin), and a `set:` reference is a lookup.
        assert_eq!(
            rendered(parse_document(
                "[[tools]]\nname = \"a\"\ncommand = \"a\"\nmounts = [\"empty:ro\"]\n"
            )),
            at("tools[0].mounts[0]", "empty:ro")
                + "a bare word is not a mount declaration; write set:empty for the set (modes \
                   go on its members), or \"./empty:ro\" for the path"
        );
        assert_eq!(
            rendered(parse_document(
                "[[tools]]\nname = \"a\"\ncommand = \"a\"\nmounts = [\"set:modified\"]\n"
            )),
            at("tools[0].mounts[0]", "set:modified") + "unknown mount set name"
        );
        // An empty set costs no leaf and selects nothing.
        let mut mounts = parse_document(
            "[mount_sets]\nempty = []\n[[tools]]\nname = \"a\"\ncommand = \"a\"\n             mounts = [\"set:empty\"]\n",
        )
        .unwrap();
        assert!(mounts.take_tool_lists().get(0).is_empty());
    }

    /// The shared budget continues across set compilation, tool lists **and** the
    /// launch-time fold, and never resets per list, per tool or per launch.
    ///
    /// #735 (D6): the counter is the caller's, so the parse hands it back and the
    /// *same* value funds the fold — one counter per load, in the test as in
    /// production.
    #[test]
    fn mount_budget_is_shared_by_sets_tool_lists_and_launch_folds() {
        // Sets first: one set with two leaves costs 2.
        let document = "[mount_sets]\ns = [\"/h/a:/a:ro\", \"/h/b:/b:ro\"]\n                        [[tools]]\nname = \"t\"\ncommand = \"t\"\nmounts = [\"set:s\", \"/h/c:/c:ro\"]\n";
        let (mounts, mut work) = parse_document_keeping_work(document);
        let mut mounts = mounts.unwrap();
        // 2 for the set closure + 3 for the tool list (2 set leaves + 1 direct).
        assert_eq!(work.used(), 5);
        let lists = mounts.take_tool_lists();
        // The fold re-admits the tool list's three leaves: 5 + 3 = 8.
        let folded = merge_tool_mounts([&lists.get(0)], &mut work).unwrap();
        assert_eq!(work.used(), 8);
        assert_eq!(folded.len(), 3);

        // Two launches of one entry each re-fold: the counter is continued, not
        // cloned per launch.
        merge_tool_mounts([&lists.get(0)], &mut work).unwrap();
        assert_eq!(work.used(), 5 + 3 + 3);
    }

    /// Many tools selecting one large set are bounded by the shared budget: the
    /// same leaf payloads are re-admitted per list rather than escaping the cap by
    /// being cached once.
    #[test]
    fn many_tools_selecting_one_large_set_are_budgeted() {
        const LEAVES: usize = 2_000;
        let mut body = String::from("[mount_sets]\nbig = [\n");
        for index in 0..LEAVES {
            body.push_str(&format!("\"/h/{index:05}:/g{index:05}:ro\",\n"));
        }
        body.push_str("]\n");
        // 40 tools each selecting the same set: 2,000 + 40*2,000 admissions, so
        // the file is refused long before it finishes.
        for index in 0..40 {
            body.push_str(&format!(
                "[[tools]]\nname = \"t{index:02}\"\ncommand = \"t\"\nmounts = [\"set:big\"]\n"
            ));
        }
        assert!(
            body.len() < 1 << 20,
            "the fixture stays inside the file bound"
        );
        assert_eq!(
            rendered(parse_document(&body)),
            "mounts: expansion work exceeds limit of 65536 leaf visits across mount sets and \
             tool mounts"
        );
        // The refusal is at the shared cap, not a per-list one: one tool alone is
        // comfortably inside it.
        let mut one = String::from("[mount_sets]\nbig = [\n");
        for index in 0..LEAVES {
            one.push_str(&format!("\"/h/{index:05}:/g{index:05}:ro\",\n"));
        }
        one.push_str("]\n[[tools]]\nname = \"t\"\ncommand = \"t\"\nmounts = [\"set:big\"]\n");
        assert!(parse_document(&one).is_ok());
    }

    /// Wide empty-child fan-out across **consumer lists** stays linear: one
    /// tracker for every list in the file, so a tool-scoped set costs no per-list
    /// allocation and no O(number-of-sets) reset.
    #[test]
    fn empty_set_fanout_across_tool_lists_uses_indexed_tracking() {
        const CHILDREN: usize = 5_000;
        let mut body = String::from("[mount_sets]\n");
        for index in 0..CHILDREN {
            body.push_str(&format!("c{index:05} = []\n"));
        }
        let references = |count: usize| {
            (0..count)
                .map(|index| format!("\"set:c{index:05}\""))
                .collect::<Vec<_>>()
                .join(", ")
        };
        body.push_str(&format!("parent = [{}]\n", references(CHILDREN)));
        // The defaults list names every child once, and two tool lists each name
        // the (empty) parent once: no leaf visit is spent, so the count is pure
        // reference work across three consumer traversals.
        let tools = "[[tools]]\nname = \"a\"\ncommand = \"a\"\nmounts = [\"set:parent\"]\n             [[tools]]\nname = \"b\"\ncommand = \"b\"\nmounts = [\"set:parent\"]\n";
        let (mounts, work) = parse_document_keeping_work(&format!(
            "mounts = [{}]\n{body}{tools}",
            references(CHILDREN)
        ));
        let mounts = mounts.expect("the fan-out is valid");
        // one admission per defaults reference (CHILDREN) + one per tool list (+2).
        assert_eq!(
            mounts.reference_admissions(),
            CHILDREN + 2,
            "every traversal must reach the one indexed tracker"
        );
        assert_eq!(work.used(), 0, "empty children spend no leaf");
        let mut mounts = mounts;
        let lists = mounts.take_tool_lists();
        assert!(lists.get(0).is_empty());
        assert!(lists.get(1).is_empty());
    }

    /// The indexed tool-closure merge agrees with the existing `claim` over tool
    /// lists: success, refusal, order and first-kept origin.
    ///
    /// A list that a single tool declares is validated at load, so it can only be
    /// internally valid here; a genuine cross-list conflict needs two tools, which
    /// is exactly the case the closure fold exists for.
    #[test]
    fn tool_mount_indexed_merge_matches_common_claim() {
        let valid: [&[&str]; 5] = [
            &["/a:/g"],
            &["/a:/g", "/a:/g"],
            &["/a:/g//./x:ro", "/a:/g/x:ro"],
            &["~/a:/g:ro", "/home/graph/a:/g:ro"],
            &["/a:/a", "/b:/b", "/c:/c:fork"],
        ];
        for list in valid {
            let entries = list
                .iter()
                .map(|entry| format!("\"{entry}\""))
                .collect::<Vec<_>>()
                .join(", ");
            let body = format!("[[tools]]\nname = \"t\"\ncommand = \"t\"\nmounts = [{entries}]\n");
            let (mounts, mut work) = parse_document_keeping_work(&body);
            let mut mounts = mounts.expect("the tool list parses alone");
            let tool = mounts.take_tool_lists().get(0);
            let kept: Vec<MountRequest> = merge_tool_mounts([&tool], &mut work)
                .expect("a valid list folds")
                .requests()
                .cloned()
                .collect();
            let claimed = ordinary_claim(list).expect("the same list claims");
            assert_eq!(describe(&kept), describe(&claimed), "{list:?}");
            assert_eq!(first_kept(&kept), first_kept(&claimed), "{list:?}");
        }

        // Cross-list conflicts: each declaration is valid in its own list, so only
        // the launch that selects both can be refused — and both routes must agree
        // on the decision and on which pair it was.
        for (first, second) in [
            ("/a:/g:ro", "/a:/g:rw"),
            ("/a:/g:fork", "/a:/g"),
            ("/a:/g:fork:exclude=x", "/a:/g:fork"),
            ("/a:/g:ro", "/b:/g:ro"),
        ] {
            let body = format!(
                "[[tools]]\nname = \"a\"\ncommand = \"a\"\nmounts = [\"{first}\"]\n[[tools]]\nname = \"b\"\ncommand = \"b\"\nmounts = [\"{second}\"]\n"
            );
            let (mounts, mut work) = parse_document_keeping_work(&body);
            let mut mounts = mounts.expect("each list parses alone");
            let lists = mounts.take_tool_lists();
            let folded = merge_tool_mounts([&lists.get(0), &lists.get(1)], &mut work);
            let claimed = ordinary_claim(&[first, second]);
            match (folded, claimed) {
                (Ok(folded), Ok(claimed)) => {
                    let kept: Vec<MountRequest> = folded.requests().cloned().collect();
                    assert_eq!(describe(&kept), describe(&claimed), "{first} {second}");
                }
                (Err(folded), Err(_)) => {
                    assert_eq!(
                        index_refusal(&folded),
                        Refusal::Conflict { second: 0 },
                        "{first} {second}: the second list's first entry is refused"
                    );
                }
                (folded, claimed) => panic!(
                    "{first} {second}: fold {} but claim {}",
                    folded.is_ok(),
                    claimed.is_ok()
                ),
            }
        }
    }

    /// An unknown name is never a directory, a tool or a relative path: a name
    /// exists only if the user declared it, and case matters.
    #[test]
    fn a_name_is_only_ever_a_declared_set() {
        let mounts = sets("pi = [\"/h/pi:/pi:ro\"]\n").unwrap();
        assert_eq!(mounts.requests_for_set(&set("pi")).unwrap().len(), 1);
        assert!(mounts.requests_for_set(&set("shell")).is_none());
        assert!(mounts.requests_for_set(&set("PI")).is_none());
    }
}
