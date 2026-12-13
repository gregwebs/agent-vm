//! The two-phase set compiler: one grammar, one walk, one fold, two leaf kinds
//! (#881).
//!
//! ```text
//! &toml::Value + ReferencePolicy + P::Context
//!   parse_file_sets: sorted names -> per-entry [P::parse_entry] -> local DFS
//!     -> Parsed<P>            (owned; nothing borrows the TOML or the host)
//!   compile_scope: bind each pending foreign leaf against the read sources
//!     -> postorder fold through [P::leaves]/[P::fold] under one work counter
//!     -> Compiled<P::Closure> (named shared closures, sorted id order)
//! ```
//!
//! The split is deliberate: everything the file alone decides (names, grammar,
//! local edges, cycles) is answered before any source is consulted, so a project
//! table that is wrong on its own terms is refused without a lookup, and a foreign
//! leaf can never become an edge of the local graph.
//!
//! [LeafPolicy] is the whole per-domain surface. The engine owns sorted name
//! validation, local/foreign classification, the walk, binding, child identity,
//! charging and compilation; a policy owns entry grammar, leaf construction, its
//! typed errors, the fold and the closure representation. `config_mounts`'s
//! `MountPolicy` and `egress_reference`'s `EgressPolicy` are the two production
//! adapters (#882), and this module's tests use their own two test-only ones.
//!
//! Nothing here reads a file, the environment, a catalog or an approval, and no
//! type here can grant authority: a closure is a value the caller folds.

use super::reference::{ReferencePolicy, SetReference};
use super::scope::{ProjectEdge, SetIdentity, SetKey, SetScopeError, SetTable, SourceScope};
use super::{
    VisitDecision, VisitState, egress_set_expansion_work_allowed, mount_set_expansion_work_allowed,
    visit_decision,
};
use std::{collections::BTreeMap, collections::HashSet, marker::PhantomData, sync::Arc};

/// Where one entry was written: the definition's sorted position and the entry's
/// written position, both zero-based. The same pair a domain diagnostic prints.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Site {
    pub(crate) definition: usize,
    pub(crate) index: usize,
}

/// One entry as the policy sees it.
///
/// `text` is the entry exactly as written: a policy that quotes the entry in its
/// error must quote what the user typed, never a rendering of the parsed value.
/// `name` is the declaring definition's one shared allocation, so an error or a
/// leaf can carry it without copying the key per entry.
#[derive(Clone, Copy)]
pub(crate) struct EntryInput<'a> {
    pub(crate) site: Site,
    pub(crate) name: &'a Arc<str>,
    pub(crate) text: &'a str,
    pub(crate) policy: ReferencePolicy,
}

/// What one entry is, once its policy has classified the whole text.
///
/// The policy classifies the *whole* entry rather than a graph-supplied prefix
/// split: a mount selector trims and a `set://` scheme is an egress syntax error,
/// so only the domain knows which text is a reference at all.
pub(crate) enum Item<L> {
    Direct(L),
    Reference(SetReference),
}

/// Why the graph refused a reference the policy accepted.
///
/// A policy turns these into its own typed error, preserving which question failed
/// and at which site; the engine never renders one itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReferenceFailure {
    /// The target name is not one either namespace could declare.
    MalformedName,
    /// A sourced file wrote a qualified reference, which it cannot resolve.
    QualifiedInSource,
    /// A bare reference names no set this same file declares.
    UnknownLocal,
}

/// One leaf kind's half of the compiler.
///
/// `KEY` is the namespace the closures belong to: it selects the proved work limit
/// and is what a source scope must match before it can answer a lookup. `Table` is
/// the *lookup* type a read source stores, which is not necessarily the compiled
/// output type; `Closure` is what one set compiles to.
pub(crate) trait LeafPolicy: Sized {
    const KEY: SetKey;
    type Context<'a>;
    type Leaf: 'static;
    type Closure: Clone + 'static;
    type Table: SetTable<Closure = Self::Closure>;
    type Error;
    type Fold<'a>: Default;

    /// Classify one entry: a direct leaf, or a reference for the graph to place.
    fn parse_entry(
        ctx: &Self::Context<'_>,
        input: EntryInput<'_>,
    ) -> Result<Item<Self::Leaf>, Self::Error>;

    /// Turn one graph refusal into the policy's own error.
    fn reference_error(
        input: EntryInput<'_>,
        reference: &SetReference,
        why: ReferenceFailure,
    ) -> Self::Error;

    /// One compiled closure's leaves, in the order the fold stores them.
    fn leaves(closure: &Self::Closure) -> &[Self::Leaf];

    /// Fold one charged candidate into the closure being built.
    fn fold<'a>(state: &mut Self::Fold<'a>, leaf: &'a Self::Leaf) -> Result<(), Self::Error>;

    /// Finish one closure, including the zero-entry one.
    fn finish(state: Self::Fold<'_>) -> Self::Closure;
}

/// Why a set table was refused.
///
/// Every diagnostic is a site or a schema spelling, never a key or an entry's
/// bytes: a set name is exactly the value a mistyped definition carries, so the
/// domain's renderer names the position and quotes the entry it was handed.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum GraphError<E> {
    NotTable,
    TopLevelKey {
        definition: usize,
        key: &'static str,
    },
    Name {
        definition: usize,
    },
    NotArray {
        definition: usize,
    },
    NotString(Site),
    Entry {
        site: Site,
        error: Box<E>,
    },
    Cycle(Site),
    Scope {
        site: Site,
        error: Box<SetScopeError>,
    },
    Fold(Box<E>),
    ExpansionWorkLimit,
    ReferenceOrder,
}

/// A set's position in the sorted definition order, which is also the number every
/// diagnostic about it prints. Private: a caller names a set by name, never by this.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct SetId(usize);

/// One entry after classification.
///
/// `Foreign` is a leaf already compiled elsewhere: it is *not* an edge, so a cycle
/// can neither leave this file through it nor be closed by it.
#[derive(Debug)]
enum Entry<L, F> {
    Direct(L),
    Local(SetId),
    Foreign(F),
}

/// A project entry whose lookup waits for the source reads.
#[derive(Debug)]
struct Pending(SetReference);

/// A foreign set already resolved to its declaring file's compiled closure.
struct External<C> {
    identity: SetIdentity,
    closure: C,
}

/// One file's table after parsing and the local walk.
///
/// Owned throughout: neither the TOML it came from nor the host it was parsed for
/// can be borrowed past [`parse_file_sets`], so a compile cannot re-read either.
pub(crate) struct Parsed<P: LeafPolicy> {
    policy: ReferencePolicy,
    index: BTreeMap<Arc<str>, SetId>,
    definitions: Vec<Vec<Entry<P::Leaf, Pending>>>,
    /// Dependency-first postorder over every definition, used and unused.
    order: Vec<SetId>,
}

// Hand-written so a parse result can be compared and unwrapped in a test without
// demanding `Clone`/`PartialEq` on a leaf (a mount leaf is an `Arc` whose payload
// has no value equality, and the engine never asks a leaf to be either).
impl<P: LeafPolicy> std::fmt::Debug for Parsed<P>
where
    P::Leaf: std::fmt::Debug,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Parsed")
            .field("policy", &self.policy)
            .field("index", &self.index)
            .field("definitions", &self.definitions)
            .field("order", &self.order)
            .finish()
    }
}

/// Every declared set's compiled closure.
///
/// `closures` is in sorted id order, not DFS order, so a lookup is the index and
/// one `Arc` bump. A `Closure` handle is shared, never copied: `SetTable::closure`
/// clones only the handle, so two lookups of one set are the same allocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Compiled<C> {
    index: BTreeMap<Arc<str>, SetId>,
    closures: Vec<C>,
}

/// A set's position in a [`Compiled`] table, as `id` returned it.
///
/// Opaque so no caller can mint one from an arbitrary number and index with it;
/// the only number it exposes is [`CompiledId::index`], whose documented use is an
/// offset into an array this table itself sized through [`Compiled::count`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct CompiledId(usize);

impl<C: Clone> Compiled<C> {
    /// A table that declares nothing: what a file with no set table answers.
    ///
    /// Its lookups fail closed like any other table's, so a consumer needs no
    /// separate "there was no table" branch beyond constructing this one.
    pub(crate) fn empty() -> Self {
        Self {
            index: BTreeMap::new(),
            closures: Vec::new(),
        }
    }

    /// The position `name` was declared at; `None` when this table does not
    /// declare it. The accessor a consumer uses instead of keeping its own name
    /// index: ids mean the same thing to every reader of one table.
    pub(crate) fn id(&self, name: &str) -> Option<CompiledId> {
        self.index.get(name).map(|set| CompiledId(set.0))
    }

    /// The closure at a position [`Compiled::id`] returned, or `None` for an id
    /// this table did not mint. Checked, never indexing: a consumer that stores an
    /// id across a table's lifetime can fail closed rather than panic in a loader.
    pub(crate) fn at(&self, id: CompiledId) -> Option<&C> {
        self.closures.get(id.0)
    }

    /// How many sets this table declares: the size a consumer's per-list `seen`
    /// array needs when it tracks children by [`CompiledId::index`].
    pub(crate) fn count(&self) -> usize {
        self.closures.len()
    }
}

impl CompiledId {
    /// This id as an offset into an array sized by [`Compiled::count`] of the same
    /// table. Never an index into anything else, and never a lookup: reading a
    /// closure from the table itself is [`Compiled::at`].
    ///
    /// Both production consumers key their per-list deduplication on
    /// `HashSet<CompiledId>`, so no caller needs the offset today; it is kept as
    /// the one documented way to size a `count()`-sized array, and scoped here so
    /// an unused accessor does not justify a crate-wide allowance.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn index(self) -> usize {
        self.0
    }
}

impl<C: Clone> SetTable for Compiled<C> {
    type Closure = C;

    fn declares(&self, name: &str) -> bool {
        self.index.contains_key(name)
    }

    fn closure(&self, name: &str) -> Option<C> {
        // A checked lookup, not indexing: the index and the closure vector are built
        // together, so an out-of-range id would be a defect here. Answering "does not
        // declare it" keeps that defect a refusal rather than a panic in a loader.
        self.id(name).and_then(|id| self.at(id)).cloned()
    }
}

/// One namespace's leaf-visit counter, supplied by the caller.
///
/// Owned and lent, never copied or reseeded: the caller decides where a namespace's
/// budget starts and how it continues (mounts charge tool claims, source reads,
/// project sets and catalog folds to one counter; egress starts fresh per file).
/// The type parameter keeps a mount counter out of an egress compile, and the
/// proved predicate below is the same one each domain's own counter applies.
#[derive(Debug)]
pub(crate) struct ExpansionWork<P: LeafPolicy> {
    used: usize,
    policy: PhantomData<fn() -> P>,
}

impl<P: LeafPolicy> ExpansionWork<P> {
    pub(crate) fn fresh() -> Self {
        Self {
            used: 0,
            policy: PhantomData,
        }
    }

    /// How many candidates have been admitted, whether the last was refused or not.
    pub(crate) fn used(&self) -> usize {
        self.used
    }

    /// Admit one candidate, or refuse before anything else happens.
    ///
    /// The pre-increment check is the contract (ADR-0018): the budget bounds the
    /// probe and the fold that follow, so it cannot be checked after them.
    pub(crate) fn admit(&mut self) -> Result<(), GraphError<P::Error>> {
        let allowed = match P::KEY {
            SetKey::Mounts => mount_set_expansion_work_allowed(self.used),
            SetKey::Egress => egress_set_expansion_work_allowed(self.used),
        };
        if !allowed {
            return Err(GraphError::ExpansionWorkLimit);
        }
        self.used += 1;
        Ok(())
    }
}

/// Validate one already-deserialized set table and walk its local edges.
///
/// `value` is the whole set table (`[mount_sets]`/`[egress_sets]`); a caller that
/// finds no such table is not asked to call this, because absence and an empty
/// table are different facts (#882 owns that decision).
pub(crate) fn parse_file_sets<P: LeafPolicy>(
    value: &toml::Value,
    policy: ReferencePolicy,
    ctx: &P::Context<'_>,
) -> Result<Parsed<P>, GraphError<P::Error>> {
    let table = value.as_table().ok_or(GraphError::NotTable)?;
    // Sorted exact keys: a forward reference must resolve, and every definition
    // number a diagnostic prints must not depend on TOML's key order.
    let mut pairs: Vec<(&String, &toml::Value)> = table.iter().collect();
    pairs.sort_by(|a, b| a.0.cmp(b.0));

    // Names first, all of them, before any value is inspected: a reserved key or an
    // invalid name is a mistake about the *table*, and it would otherwise be hidden
    // by a shape error in an earlier definition.
    let mut names: Vec<Arc<str>> = Vec::with_capacity(pairs.len());
    let mut index: BTreeMap<Arc<str>, SetId> = BTreeMap::new();
    for (definition, (key, _)) in pairs.iter().enumerate() {
        // Reserved on the *name*, before the shape check, because shape is what
        // hides it: `network = { … }` is a valid definition that would silently
        // replace the defaults. The sentence names the schema spelling, never bytes.
        if let Some(top_level) = crate::config::top_level_field(key) {
            return Err(GraphError::TopLevelKey {
                definition,
                key: top_level,
            });
        }
        if !super::reference::mount_set_name_bytes(key.as_bytes()) {
            return Err(GraphError::Name { definition });
        }
        // One allocation per definition, shared by its index entry and every entry's
        // input: a key may be as long as the file allows.
        let name: Arc<str> = Arc::from(key.as_str());
        index.insert(Arc::clone(&name), SetId(definition));
        names.push(name);
    }

    let mut definitions: Vec<Vec<Entry<P::Leaf, Pending>>> = Vec::with_capacity(pairs.len());
    for (definition, (_, value)) in pairs.iter().enumerate() {
        let entries = value
            .as_array()
            .ok_or(GraphError::NotArray { definition })?;
        let mut bound: Vec<Entry<P::Leaf, Pending>> = Vec::with_capacity(entries.len());
        for (index_in_set, entry) in entries.iter().enumerate() {
            let site = Site {
                definition,
                index: index_in_set,
            };
            // One order inside a definition: the shape, then the entry's own
            // grammar, then whether the set it names exists.
            let text = entry.as_str().ok_or(GraphError::NotString(site))?;
            let input = EntryInput {
                site,
                name: &names[definition],
                text,
                policy,
            };
            let item = P::parse_entry(ctx, input).map_err(|error| GraphError::Entry {
                site,
                error: Box::new(error),
            })?;
            bound.push(bind_entry::<P>(&index, policy, input, item)?);
        }
        definitions.push(bound);
    }

    let order = walk(&definitions).map_err(GraphError::Cycle)?;
    Ok(Parsed {
        policy,
        index,
        definitions,
        order,
    })
}

/// Place one entry: a local edge, a foreign leaf, or a refusal.
///
/// A bare name this file declares is an **edge** even when it is written before its
/// definition, which is what stops a forward reference from binding to a source's
/// same-named set. A qualified spelling is never a local edge, whatever the file
/// declares.
fn bind_entry<P: LeafPolicy>(
    index: &BTreeMap<Arc<str>, SetId>,
    policy: ReferencePolicy,
    input: EntryInput<'_>,
    item: Item<P::Leaf>,
) -> Result<Entry<P::Leaf, Pending>, GraphError<P::Error>> {
    let site = input.site;
    let reference = match item {
        Item::Direct(leaf) => return Ok(Entry::Direct(leaf)),
        Item::Reference(reference) => reference,
    };
    // Fail-closed backstop only: each policy's own grammar already refused every
    // name it rejects, in its own precedence, so this cannot preempt a domain error.
    if !super::reference::mount_set_name_bytes(reference.name().as_bytes()) {
        return Err(GraphError::Entry {
            site,
            error: Box::new(P::reference_error(
                input,
                &reference,
                ReferenceFailure::MalformedName,
            )),
        });
    }
    if !reference.is_qualified()
        && let Some(target) = index.get(reference.name()).copied()
    {
        return Ok(Entry::Local(target));
    }
    let why = if reference.is_qualified() {
        ReferenceFailure::QualifiedInSource
    } else {
        ReferenceFailure::UnknownLocal
    };
    match policy {
        // A sourced file resolves inside itself only (AC3).
        ReferencePolicy::SameFile => Err(GraphError::Entry {
            site,
            error: Box::new(P::reference_error(input, &reference, why)),
        }),
        // The project's foreign leaves are answered after the reads (G3, G11).
        ReferencePolicy::Project => Ok(Entry::Foreign(Pending(reference))),
    }
}

/// Reject every cycle and return the dependency-first postorder.
///
/// Explicit frames with a colour per set, never recursion: a chain may be as long
/// as the file allows, and the Rust stack must not decide whether a config loads.
/// Every definition is a root, so a cycle inside a component nothing references is
/// still refused; a set enters the postorder only when complete, which is what
/// makes the result dependency-first. Foreign leaves are not edges.
///
/// Every `Local` id was minted by the same sorted enumeration that sized `colors`,
/// so indexing with it cannot leave the color vector or the definition slice.
fn walk<L, F>(definitions: &[Vec<Entry<L, F>>]) -> Result<Vec<SetId>, Site> {
    let mut colors = vec![VisitState::Unseen; definitions.len()];
    let mut order: Vec<SetId> = Vec::with_capacity(definitions.len());
    let mut stack: Vec<(SetId, usize)> = Vec::new();
    for root in 0..definitions.len() {
        if colors[root] != VisitState::Unseen {
            continue;
        }
        colors[root] = VisitState::Active;
        stack.push((SetId(root), 0));
        while let Some((set, next)) = stack.last_mut() {
            let entries = &definitions[set.0];
            if *next == entries.len() {
                colors[set.0] = VisitState::Complete;
                order.push(*set);
                stack.pop();
                continue;
            }
            let index = *next;
            *next += 1;
            let target = match &entries[index] {
                Entry::Local(target) => *target,
                // A direct leaf, or a project entry's foreign leaf: no local edge,
                // so it can neither close nor extend this file's own cycle.
                Entry::Direct(_) | Entry::Foreign(_) => continue,
            };
            match visit_decision(colors[target.0]) {
                VisitDecision::Enter => {
                    colors[target.0] = VisitState::Active;
                    stack.push((target, 0));
                }
                // Named by the entry that closes the cycle, so the reader can find
                // the line without the sentence echoing a key.
                VisitDecision::Cycle => {
                    return Err(Site {
                        definition: set.0,
                        index,
                    });
                }
                VisitDecision::Skip => {}
            }
        }
    }
    Ok(order)
}

/// Resolve every pending foreign leaf, then compile every definition once in
/// postorder.
///
/// `sources` must be exactly what the policy's phase implies: a sourced file binds
/// its own entries during parse and has no source scope, and a project file binds
/// foreign leaves against the read sources of *its own* namespace. An inconsistent
/// pair is refused rather than answered from the wrong namespace.
pub(crate) fn compile_scope<P: LeafPolicy>(
    parsed: Parsed<P>,
    sources: Option<&SourceScope<P::Table>>,
    work: &mut ExpansionWork<P>,
) -> Result<Compiled<P::Closure>, GraphError<P::Error>> {
    let Parsed {
        policy,
        index,
        definitions,
        order,
    } = parsed;
    match (policy, sources) {
        (ReferencePolicy::SameFile, None) => {}
        (ReferencePolicy::Project, Some(scope)) if scope.key() == P::KEY => {}
        _ => return Err(GraphError::ReferenceOrder),
    }

    let bound = bind_foreign::<P>(&index, definitions, sources)?;
    let ordered = validated_order::<P, _>(&index, &bound, &order)?;

    let mut slots: Vec<Option<P::Closure>> = (0..bound.len()).map(|_| None).collect();
    for id in ordered {
        let definition = bound.get(id.0).ok_or(GraphError::ReferenceOrder)?;
        let compiled = compile_one::<P>(definition, &slots, work)?;
        let slot = slots.get_mut(id.0).ok_or(GraphError::ReferenceOrder)?;
        *slot = Some(compiled);
    }
    let closures = slots
        .into_iter()
        .collect::<Option<Vec<P::Closure>>>()
        .ok_or(GraphError::ReferenceOrder)?;
    Ok(Compiled { index, closures })
}

/// Bind every pending entry, in sorted definition then written entry order.
///
/// The whole table is bound before any fold is charged, so a binding error is
/// reported before work that a later, refused lookup would make pointless. Every
/// precedence question — choice validation, the named holder's verdict before its
/// contents, unqualified choice, uniqueness, conflict — is the resolver's, not this
/// loop's.
fn bind_foreign<P: LeafPolicy>(
    index: &BTreeMap<Arc<str>, SetId>,
    definitions: Vec<Vec<Entry<P::Leaf, Pending>>>,
    sources: Option<&SourceScope<P::Table>>,
) -> Result<Vec<BoundEntries<P>>, GraphError<P::Error>> {
    let mut bound = Vec::with_capacity(definitions.len());
    for (definition, entries) in definitions.into_iter().enumerate() {
        let mut bound_entries = Vec::with_capacity(entries.len());
        for (index_in_set, entry) in entries.into_iter().enumerate() {
            let entry = match entry {
                Entry::Direct(leaf) => Entry::Direct(leaf),
                Entry::Local(target) => Entry::Local(target),
                Entry::Foreign(Pending(reference)) => {
                    let site = Site {
                        definition,
                        index: index_in_set,
                    };
                    let scope = sources.ok_or(GraphError::ReferenceOrder)?;
                    match scope.bind_project_entry(&reference, |name| index.get(name).copied()) {
                        Err(error) => {
                            return Err(GraphError::Scope {
                                site,
                                error: Box::new(error),
                            });
                        }
                        // Bare local hits were indexed during parse, so the resolver
                        // cannot report one here; a wrong answer would be an
                        // unwalked edge.
                        Ok(ProjectEdge::Local(_)) => return Err(GraphError::ReferenceOrder),
                        Ok(ProjectEdge::Foreign(resolved)) => Entry::Foreign(External {
                            identity: resolved.identity,
                            closure: resolved.closure,
                        }),
                    }
                }
            };
            bound_entries.push(entry);
        }
        bound.push(bound_entries);
    }
    Ok(bound)
}

/// Fail closed unless the walk ordered every definition exactly once.
///
/// A definition left out would be silently uncompiled and unvalidated, which is the
/// whole property the walk exists for, so this is a refusal and not an assertion.
fn validated_order<'a, P: LeafPolicy, F>(
    index: &BTreeMap<Arc<str>, SetId>,
    definitions: &[Vec<Entry<P::Leaf, F>>],
    order: &'a [SetId],
) -> Result<&'a [SetId], GraphError<P::Error>> {
    let expected = index.len();
    if definitions.len() != expected || order.len() != expected {
        return Err(GraphError::ReferenceOrder);
    }
    let mut seen = vec![false; expected];
    for id in order {
        let slot = seen.get_mut(id.0).ok_or(GraphError::ReferenceOrder)?;
        if std::mem::replace(slot, true) {
            return Err(GraphError::ReferenceOrder);
        }
    }
    if seen.iter().any(|ordered| !ordered) {
        return Err(GraphError::ReferenceOrder);
    }
    Ok(order)
}

/// One definition's entries once every foreign leaf is bound.
///
/// A named alias rather than an inline pair of nested vectors: the point of
/// [`bind_foreign`]'s output type is that no `Pending` survives, and a reader
/// should see that at the type, not inside a `Result`.
type BoundEntries<P> = Vec<Entry<<P as LeafPolicy>::Leaf, External<<P as LeafPolicy>::Closure>>>;

/// One distinct child of a definition: a set this file declares, or a foreign
/// set's identity.
///
/// Two keys rather than one string: `(file, exact name)` is what a foreign set *is*,
/// so the same source reached by two spellings is one child while the same name in
/// two files is two.
#[derive(Hash, PartialEq, Eq)]
enum ChildKey {
    Local(SetId),
    Foreign(SetIdentity),
}

/// Fold one definition's entries into its closure.
///
/// Iteration follows the definition's written order and each child's stored order,
/// so the first candidate wins and a conflict names both sites. A repeated child is
/// skipped **before** its closure is traversed, which is what makes a diamond cost
/// one visit per distinct edge rather than one per path; candidates inside a child
/// are still charged once each, because the budget bounds visits, not distinct
/// values.
fn compile_one<'a, P: LeafPolicy>(
    entries: &'a [Entry<P::Leaf, External<P::Closure>>],
    slots: &'a [Option<P::Closure>],
    work: &mut ExpansionWork<P>,
) -> Result<P::Closure, GraphError<P::Error>> {
    let mut state: P::Fold<'a> = <P::Fold<'a> as Default>::default();
    let mut children: HashSet<ChildKey> = HashSet::new();
    for entry in entries {
        match entry {
            Entry::Direct(leaf) => admit_candidate::<P>(&mut state, leaf, work)?,
            Entry::Local(child) => {
                if !children.insert(ChildKey::Local(*child)) {
                    continue;
                }
                let closure = slots
                    .get(child.0)
                    .and_then(Option::as_ref)
                    .ok_or(GraphError::ReferenceOrder)?;
                for leaf in P::leaves(closure) {
                    admit_candidate::<P>(&mut state, leaf, work)?;
                }
            }
            Entry::Foreign(external) => {
                if !children.insert(ChildKey::Foreign(external.identity.clone())) {
                    continue;
                }
                for leaf in P::leaves(&external.closure) {
                    admit_candidate::<P>(&mut state, leaf, work)?;
                }
            }
        }
    }
    Ok(P::finish(state))
}

/// Charge one candidate, then fold it.
///
/// The charge precedes the leaf probe, the equivalence check and the conflict, so
/// the budget bounds the work that follows it (ADR-0018). A refusal leaves the
/// counter where the last admission put it: a failed compile does not roll back.
fn admit_candidate<'a, P: LeafPolicy>(
    state: &mut P::Fold<'a>,
    candidate: &'a P::Leaf,
    work: &mut ExpansionWork<P>,
) -> Result<(), GraphError<P::Error>> {
    work.admit()?;
    P::fold(state, candidate).map_err(|error| GraphError::Fold(Box::new(error)))
}

#[cfg(test)]
mod tests;
