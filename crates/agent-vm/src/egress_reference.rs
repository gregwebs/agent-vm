//! ADR-0059/#511/#735: the `set:NAME` egress reference, and the one namespace it
//! resolves against.
//!
//! `set:NAME` grants a `[egress_sets]` entry's compiled closure (#738: in any
//! config file the launch reads). It is a *reference*, not a grant: the authority
//! it confers is whatever a file the user entrusted already declares, so a set
//! changes only when its own file is edited — and a sourced file's `set:NAME`
//! resolves inside that file alone, so a checkout cannot name another file's
//! set.
//!
//! #735 (ADR-0075) removed the `tool:NAME` reference: a tool's own
//! `network_requests` are granted when a launch selects it, so nothing
//! needs to name a tool from an egress list. [`expand`] survives as that one
//! grant path's converter.
//!
//! **That is post-migration behaviour, and the migration is the exception.**
//! Upgrading *into* 0.7.31 rebinds an existing `tool:P` entry from the hostname
//! `tool` on port `P` to a tool of that name, silently if such a tool exists
//! (R27). "Never on upgrade" would be false for that one step, which is why
//! USAGE's *Upgrade note (0.7.31)* tells the reader to rewrite the entry as
//! `tcp://tool:P` **before** upgrading, and why ADR-0059 records the break in
//! full.
//!
//! **Same-file resolution is the default.** A sourced file — the default user
//! config included — resolves `set:NAME` against its own compiled
//! `[egress_sets]` and refuses a qualified spelling; the project config's
//! `[network]` and both CLI flags resolve through the load's one
//! [`crate::config_sets::scope::LaunchScope`], which may name any holder with
//! `set:ALIAS:NAME`. [`EgressNamespace`] is one file's namespace — its compiled
//! sets, the file, and (for a sourced file) the verdict its read captured —
//! built once per read, before the cross-tier merge.
//!
//! #511 adds `set:NAME`, a reference to a list the same file declares in its own
//! `[egress_sets]` table. It is the same kind of thing — a name for allowances
//! the file already contains, never a new source of authority — so it shares the
//! namespace, the namespace's trust verdict, the reference rows and the
//! attribution. What differs is what a name *resolves to*: a set resolves to a
//! closure compiled once at load by [`crate::config_sets::graph`] through this
//! module's [`EgressPolicy`] adapter, tools included, rather than to one tool's
//! request list.
//!
//! **Routing is proved, for both kinds.** [`AllowanceEntry::parse`] is a trusted
//! `&str` adapter over the [`reference_claim`] and [`set_reference_claim`]
//! kernels: text either kernel claims never reaches `egress_policy::Allowance`'s
//! grammar, and text neither claims is parsed by exactly the grammar it always
//! was. That is what makes "is this text a reference?" a decision rather than a
//! series of prefix comparisons scattered through the config paths (ADR-0018).
//!
//! **Expansion re-enters the grammar.** [`expand`] renders `tcp://HOST:PORT`
//! and parses it with the same unchanged `Allowance::parse`, so every hostname
//! allowance in launch policy still passed the proved scheme/target/hostname
//! kernels; nothing can construct an allowance the grammar would refuse. Since
//! #735 the one caller is an authorized tool's own `network_requests`, which are
//! granted on launch instead of referenced by name (ADR-0075).
//!
//! Parsing and resolution are deliberately two steps. The persisted path must
//! report a `[network]` *syntax* error before it reports a `[egress_sets]`
//! error, and a *resolution* error after it — so `user_network` parses entries
//! where it always parsed them and calls [`resolve`] once, after
//! `validate_tools`.

use crate::config_authority::ReferenceTrust;
use crate::config_sets::graph::{
    Compiled, EntryInput, ExpansionWork, GraphError, Item, LeafPolicy, ReferenceFailure,
    compile_scope, parse_file_sets,
};
use crate::config_sets::reference::ReferencePolicy;
use crate::config_sets::scope::SetKey;
use crate::egress_grammar::AllowanceError;
use crate::egress_hostname::HostnameAllowance;
use crate::egress_policy::Allowance;
use crate::network_requests::NetworkRequests;
use microsandbox_network::policy::DomainName;
use std::{collections::HashSet, fmt, path::Path, sync::Arc};

// The claim is the kernel in `config_sets::reference` (#881); this re-export is the
// path this module's own callers use.
pub(crate) use crate::config_sets::reference::set_reference_claim;

pub(crate) use crate::config_sets::MAX_EGRESS_SET_EXPANSION_WORK;
/// The engine's parse output, re-exported so a tier that stores one across the
/// source reads names it without reaching into the engine's module.
pub(crate) use crate::config_sets::graph::Parsed;

/// The four claimed bytes of `set:`, ASCII by the claim.
const SET_PREFIX_LEN: usize = 4;

const MALFORMED_SET: &str = "an egress reference must be set:NAME or set:ALIAS:NAME with a valid source alias ([a-z] first, then [a-z0-9_-]) and egress-set name ([A-Za-z0-9_] first, then [A-Za-z0-9_.-])";
const UNEXPANDABLE: &str = "a declared network request could not be expanded as an exact hostname allowance (internal error; please report it)";

/// One user-declared egress-set name, in its exact spelling.
///
/// A distinct type from `config_mounts::MountSetName` on purpose: one name type
/// for both namespaces would let a mount-set name reach an egress lookup (and the
/// reverse) with the compiler's blessing. The *rule* is shared — both ask the one
/// proved [`crate::config_sets::reference::mount_set_name_bytes`], so the two
/// grammars cannot drift — but the value one table produced stays inside that
/// table.
///
/// Case is preserved: `Corp` and `corp` are two sets.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct EgressSetName(String);

impl EgressSetName {
    /// The proved mount-set name rule, stated once for both namespaces.
    fn parse(raw: &str) -> Result<Self, InvalidEgressSetName> {
        if !crate::config_sets::reference::mount_set_name_bytes(raw.as_bytes()) {
            return Err(InvalidEgressSetName);
        }
        Ok(Self(raw.to_owned()))
    }

    fn as_str(&self) -> &str {
        &self.0
    }
}

/// A name that failed the shared name rule. Carries no bytes: every sentence this
/// turns into names the numeric site instead, because the key is exactly the
/// value a mistyped definition would carry (ADR-0039).
#[derive(Debug)]
struct InvalidEgressSetName;

impl fmt::Display for InvalidEgressSetName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(
            "an egress-set name is one or more ASCII characters: [A-Za-z0-9_] first, then \
             [A-Za-z0-9_.-]",
        )
    }
}

/// Why one `[egress_sets]` table was refused.
///
/// Every variant's text is fixed. Two of them may name a *top-level field*
/// spelling, which is a `&'static str` from the schema rather than bytes read from
/// the file, and none names a key or an entry: those are exactly the values a
/// mistyped definition carries (ADR-0039, #511 R28).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum EgressSetError {
    NotTable,
    /// A key equal to a top-level field name, i.e. a TOML-scoping mistake rather
    /// than a set definition.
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
    NotString {
        definition: usize,
        index: usize,
    },
    /// The entry's own error, reported at the entry's site.
    Entry {
        definition: usize,
        index: usize,
        error: EntryError,
    },
    /// The entry that closes a reference cycle.
    Cycle {
        definition: usize,
        index: usize,
    },
    /// A project entry's lookup, refused after the reads (#738 G3): the set
    /// resolver's value-free sentence at this entry's site.
    Scope {
        definition: usize,
        index: usize,
        error: Box<crate::config_sets::scope::SetScopeError>,
    },
    ExpansionWorkLimit,
    ReferenceOrder,
}

impl fmt::Display for EgressSetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotTable => f.write_str(
                "egress_sets: must be a table of named arrays of egress allowances and references",
            ),
            // The key is a schema spelling, never a value: a top-level field
            // written after `[egress_sets]` is scoped into it by TOML, so the
            // sentence names the fix instead of only the position.
            Self::TopLevelKey { definition, key } => write!(
                f,
                "egress_sets[{definition}]: {key} is not an egress set; a top-level {key} must be \
                 written before the first table header (keys after [egress_sets] belong to it)"
            ),
            Self::Name { definition } => write!(
                f,
                "egress_sets: definition {definition} has an invalid name; {InvalidEgressSetName}"
            ),
            Self::NotArray { definition } => {
                write!(f, "egress_sets[{definition}]: must be an array of strings")
            }
            Self::NotString { definition, index } => {
                write!(f, "egress_sets[{definition}][{index}]: must be a string")
            }
            Self::Entry {
                definition,
                index,
                error,
            } => write!(f, "egress_sets[{definition}][{index}]: {error}"),
            Self::Cycle { definition, index } => write!(
                f,
                "egress_sets[{definition}][{index}]: egress-set reference cycle"
            ),
            Self::Scope {
                definition,
                index,
                error,
            } => write!(f, "egress_sets[{definition}][{index}]: {error}"),
            Self::ExpansionWorkLimit => write!(
                f,
                "egress_sets: expansion work exceeds limit of {MAX_EGRESS_SET_EXPANSION_WORK} \
                 allowance visits"
            ),
            Self::ReferenceOrder => {
                f.write_str("egress_sets: internal reference order was not resolved (agent-vm bug)")
            }
        }
    }
}

/// The egress namespace's half of the shared compiler.
///
/// The engine owns sorted names, exact binding, the walk, child identity and the
/// charge; this adapter owns what one entry is — the literal-or-reference
/// classification — and what a closure folds into.
#[derive(Debug)]
pub(crate) struct EgressPolicy;

impl LeafPolicy for EgressPolicy {
    const KEY: SetKey = SetKey::Egress;
    type Context<'a> = ();
    type Leaf = Allowance;
    type Closure = Arc<[Allowance]>;
    type Table = EgressNamespace;
    type Error = EntryError;
    type Fold<'a> = (HashSet<Allowance>, Vec<Allowance>);

    /// The one policy call: `AllowanceEntry::parse_in_file` decides literal versus
    /// reference, keeps `set://` a scheme error, and refuses a qualified spelling
    /// in a sourced file *before* the name it carries. Nothing here mints an
    /// allowance of its own; claimed text never reaches the grammar.
    fn parse_entry(_: &(), input: EntryInput<'_>) -> Result<Item<Allowance>, EntryError> {
        match AllowanceEntry::parse_in_file(input.text, input.policy)? {
            AllowanceEntry::Literal(allowance) => Ok(Item::Direct(allowance)),
            AllowanceEntry::Reference(reference) => Ok(Item::Reference(reference.written.clone())),
        }
    }

    /// The graph's refusal in this domain's words: a name no set can have is a
    /// syntax error, a qualified spelling in a sourced file is AC3's refusal, and
    /// a bare name this file does not declare is the resolver's unknown-set
    /// sentence — all fixed text, no echoed bytes.
    fn reference_error(
        _: EntryInput<'_>,
        reference: &crate::config_sets::reference::SetReference,
        why: ReferenceFailure,
    ) -> EntryError {
        match why {
            ReferenceFailure::MalformedName => EntryError::MalformedSetReference,
            ReferenceFailure::QualifiedInSource => EntryError::QualifiedInSourcedFile,
            ReferenceFailure::UnknownLocal => EntryError::Scope(Box::new(
                crate::config_sets::scope::SetScopeError::Unknown {
                    key: SetKey::Egress,
                    reference: reference.clone(),
                },
            )),
        }
    }

    fn leaves(closure: &Arc<[Allowance]>) -> &[Allowance] {
        &closure[..]
    }

    /// The ordered, deduplicated union: first occurrence keeps its position, and a
    /// canonical value reached twice is one entry.
    fn fold<'a>(state: &mut Self::Fold<'a>, allowance: &'a Allowance) -> Result<(), EntryError> {
        if state.0.insert(allowance.clone()) {
            state.1.push(allowance.clone());
        }
        Ok(())
    }

    fn finish(state: Self::Fold<'_>) -> Arc<[Allowance]> {
        Arc::from(state.1)
    }
}

/// Map the engine's refusal onto this domain's, preserving every numeric site and
/// wrapping an entry error at its definition/index.
fn egress_graph_error(error: GraphError<EntryError>) -> EgressSetError {
    match error {
        GraphError::NotTable => EgressSetError::NotTable,
        GraphError::TopLevelKey { definition, key } => {
            EgressSetError::TopLevelKey { definition, key }
        }
        GraphError::Name { definition } => EgressSetError::Name { definition },
        GraphError::NotArray { definition } => EgressSetError::NotArray { definition },
        GraphError::NotString(site) => EgressSetError::NotString {
            definition: site.definition,
            index: site.index,
        },
        GraphError::Entry { site, error } => EgressSetError::Entry {
            definition: site.definition,
            index: site.index,
            error: *error,
        },
        GraphError::Cycle(site) => EgressSetError::Cycle {
            definition: site.definition,
            index: site.index,
        },
        GraphError::Scope { site, error } => EgressSetError::Scope {
            definition: site.definition,
            index: site.index,
            error,
        },
        // The egress fold never refuses, so a fold refusal is an ordering bug
        // rather than a config error: the same sentence every other impossible
        // order gets.
        GraphError::Fold(_) => EgressSetError::ReferenceOrder,
        GraphError::ExpansionWorkLimit => EgressSetError::ExpansionWorkLimit,
        GraphError::ReferenceOrder => EgressSetError::ReferenceOrder,
    }
}

/// Parse one file's `[egress_sets]` table into names, bound entries and the local
/// walk — the whole syntax decision, before any source is consulted.
///
/// Token-free on purpose: a set declaration grants nothing, so the caller's own
/// read is the gate. The user and project tiers differ only in the reference
/// policy they pass, never in this parse.
pub(crate) fn parse_egress_sets(
    value: &toml::Value,
    policy: ReferencePolicy,
) -> Result<Parsed<EgressPolicy>, EgressSetError> {
    parse_file_sets::<EgressPolicy>(value, policy, &()).map_err(egress_graph_error)
}

/// One `set:NAME` or `set:ALIAS:NAME` reference. The name is byte-exact: the
/// prefix is case-insensitive, the name it holds is not.
///
/// The name is minted only by [`EgressSetName::parse`], over the same rule
/// `[mount_sets]` uses, so a reference can only name a set some file could
/// declare — and [`Display`] is safe to render. The alias, when present, was
/// validated by the shared reference grammar (G9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EgressReference {
    /// The written shape, kept so a diagnostic can name the whole reference.
    written: crate::config_sets::reference::SetReference,
    name: EgressSetName,
}

impl EgressReference {
    /// How a collapsed launch line names this reference when no view has two
    /// holders: the set's own name (#631). Test-only now — a rendered view reads
    /// [`ReferenceLabels`], which is where the two-holder rule lives.
    #[cfg(test)]
    pub(crate) fn notice_label(&self) -> String {
        self.name.as_str().to_owned()
    }

    /// The set it names.
    pub(in crate::egress_reference) fn set_name(&self) -> &EgressSetName {
        &self.name
    }
}

impl fmt::Display for EgressReference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.written.fmt(f)
    }
}

/// One `allow_egress` entry, already classified.
///
/// `Literal` is what the entry always was; `Reference` is resolved later
/// against [`EgressNamespace`]. Nothing else converts text into an allowance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum AllowanceEntry {
    Literal(Allowance),
    Reference(EgressReference),
}

impl AllowanceEntry {
    /// The trusted `&str` adapter over [`set_reference_claim`] (ADR-0018).
    ///
    /// Claimed text never reaches `Allowance::parse`; unclaimed text is parsed by
    /// it unchanged, so every text whose meaning did not change keeps exactly the
    /// `Ok` or error it had. `set://x.example` is still the scheme error, byte for
    /// byte, and #735's removal of the `tool:` claim means `tool:NAME` is now
    /// parsed as an ordinary allowance text: `tool:443` is the hostname `tool` on
    /// port 443, and `tool:codex` fails as a malformed port.
    pub(crate) fn parse(text: &str) -> Result<Self, EntryError> {
        Self::parse_in_file(
            text,
            crate::config_sets::reference::ReferencePolicy::Project,
        )
    }

    /// [`Self::parse`] under a file's reference policy.
    ///
    /// A **sourced** file may not write a qualified reference (AC3): it cannot
    /// know which alias a project gave it, so `<alias>:NAME` is refused at parse,
    /// before any resolution could look it up elsewhere.
    pub(crate) fn parse_in_file(
        text: &str,
        policy: crate::config_sets::reference::ReferencePolicy,
    ) -> Result<Self, EntryError> {
        if set_reference_claim(text.as_bytes()) {
            // R3: the name is accepted iff a mount set could be called it, so a
            // name no set can have is a *syntax* error, never "unknown set".
            let body = text
                .get(SET_PREFIX_LEN..)
                .ok_or(EntryError::MalformedSetReference)?;
            let written = crate::config_sets::reference::SetReference::parse_body(body)
                .map_err(|_| EntryError::MalformedSetReference)?;
            if written.is_qualified()
                && policy == crate::config_sets::reference::ReferencePolicy::SameFile
            {
                return Err(EntryError::QualifiedInSourcedFile);
            }
            let name = EgressSetName::parse(written.name())
                .map_err(|_| EntryError::MalformedSetReference)?;
            return Ok(Self::Reference(EgressReference { written, name }));
        }
        Allowance::parse(text)
            .map(Self::Literal)
            .map_err(EntryError::Allowance)
    }
}

/// Why one entry, or one reference, was refused.
///
/// Every variant's text is fixed: ADR-0039 forbids echoing user or repository
/// values in a diagnostic, and a reference's name is exactly the value a
/// mistyped entry would carry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum EntryError {
    /// The unchanged allowance error, rendered by its own `Display`.
    Allowance(AllowanceError),
    MalformedSetReference,
    /// A qualified reference inside a sourced file (AC3, G9). Value-free: the
    /// sentence names no entry and no name. A *parse* refusal, so it stays here
    /// rather than in the resolver: no lookup is attempted.
    QualifiedInSourcedFile,
    /// The resolver's own answer (#738): one renderer for both flags, value-free
    /// for egress. The lookup, the alias inventory, the conflict and the verdict
    /// all live in `set_scope`, so no surface can answer differently.
    ///
    /// Boxed: a refusal carries a reference and its candidates, which must not
    /// be paid for by every `[network]` entry that resolves.
    Scope(Box<crate::config_sets::scope::SetScopeError>),
}

impl fmt::Display for EntryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Allowance(error) => error.fmt(f),
            Self::MalformedSetReference => f.write_str(MALFORMED_SET),
            Self::Scope(error) => error.fmt(f),
            Self::QualifiedInSourcedFile => f.write_str(
                "a qualified set reference is for the project config and the command line; \
                 inside a sourced file write set:NAME, which resolves in this file only",
            ),
        }
    }
}

/// Why one `network_requests` entry could not be expanded into an allowance.
///
/// A single sentence, because there is a single cause: the grammar proved the
/// rendered `tcp://HOST:PORT` is not a hostname allowance. A declaration that
/// cannot be rendered is a programming error in the *validator*, never user
/// input — `NetworkRequests` already constrained the name and port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ExpandRequestError;

impl fmt::Display for ExpandRequestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(UNEXPANDABLE)
    }
}

impl std::error::Error for ExpandRequestError {}

/// The zero-based position of the first failing entry, with its reason.
///
/// The position is part of the error rather than a call-site variable because
/// both callers number entries differently (`network.allow_egress[N]` is
/// zero-based, `--allow-egress #N` one-based), and a caller that lost the index
/// could only re-derive it by guessing.
#[derive(Debug)]
pub(crate) struct EntryFailure {
    pub(crate) index: usize,
    pub(crate) error: EntryError,
}

/// One file's validated `[egress_sets]` namespace, as the resolver's table (#738).
///
/// Built once per read, from that tier's own `[egress_sets]`, before the cross-tier
/// merge and from the same read as `trust`. Owned data: [`resolve`] performs no
/// I/O, so resolution can neither re-read the file nor re-measure its directory
/// (A31, A32).
///
/// #735 removed the `[[tools]] network_requests` map: a `tool`'s requests are
/// granted when a launch selects it, not by an egress reference (ADR-0075). What
/// is left is the compiled set table, the file it came from and the verdict for
/// it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EgressNamespace {
    /// The read's verdict for a **sourced** file. `None` for the project, whose
    /// verified read is its own gate and whose sets are declared by the project
    /// tier itself.
    trust: Option<ReferenceTrust>,
    /// The file that declared these sets: every set's identity, and the author of
    /// every reference the file writes.
    file: std::path::PathBuf,
    /// Every declared set's closure, compiled here and nowhere else.
    ///
    /// Boxed because a namespace is carried by `cli::Dispatch`'s launch arm, and
    /// the table would otherwise tip that enum past clippy's large-variant
    /// threshold — the fix belongs here, not in the launch types.
    sets: Box<Compiled<Arc<[Allowance]>>>,
    /// How many leaf visits compiling this file cost. A field of the production
    /// type rather than a test-only one: the budget's exact arithmetic is the
    /// property the tests discriminate, and every file gets its own fresh counter
    /// (#511 R17).
    work: usize,
}

impl EgressNamespace {
    /// Compile one table with a **fresh** counter, so a file's budget can never be
    /// continued from — or spend — another file's.
    fn compiled(
        trust: Option<ReferenceTrust>,
        file: &Path,
        egress_sets: Option<Parsed<EgressPolicy>>,
        scope: Option<&crate::config_sets::scope::SourceScope<Self>>,
    ) -> Result<Self, EgressSetError> {
        let mut work = ExpansionWork::<EgressPolicy>::fresh();
        let sets = match egress_sets {
            None => Compiled::empty(),
            Some(parsed) => compile_scope(parsed, scope, &mut work).map_err(egress_graph_error)?,
        };
        Ok(Self {
            trust,
            file: file.to_path_buf(),
            sets: Box::new(sets),
            work: work.used(),
        })
    }

    /// Compile one verified file's egress sets.
    ///
    /// A set is compiled whether or not anything references it, so an unused set
    /// cannot smuggle an unknown reference past the load.
    pub(crate) fn new(
        trust: ReferenceTrust,
        egress_sets: Option<Parsed<EgressPolicy>>,
    ) -> Result<Self, EgressSetError> {
        let file = trust.file().to_path_buf();
        Self::compiled(Some(trust), &file, egress_sets, None)
    }

    /// Compile the **project** config's egress sets against the load's scopes
    /// (#738 P3).
    ///
    /// No verdict travels with this table: the project tier's read is its gate,
    /// and the sources a foreign leaf names carry their own captured verdicts,
    /// which `SourceScope` consults before reading a table (G9).
    pub(crate) fn project(
        file: &Path,
        egress_sets: Option<Parsed<EgressPolicy>>,
        scope: &crate::config_sets::scope::SourceScope<Self>,
    ) -> Result<Self, EgressSetError> {
        Self::compiled(None, file, egress_sets, Some(scope))
    }

    /// Compile a **declared** file's egress sets, with no verdict of its own: the
    /// read that approved its exact bytes was the gate (#738 P3). Every reference
    /// in it resolved inside itself at parse, so no scope is consulted.
    pub(crate) fn declared(
        file: &Path,
        egress_sets: Option<Parsed<EgressPolicy>>,
    ) -> Result<Self, EgressSetError> {
        Self::compiled(None, file, egress_sets, None)
    }

    /// An empty namespace for `file`: what a read with no `[egress_sets]` answers.
    ///
    /// A holder must exist for every read source even when it declares no set,
    /// because its verdict and its alias are what a qualified reference asks for
    /// (A1).
    pub(crate) fn empty_for(file: &Path) -> Self {
        Self {
            trust: None,
            file: file.to_path_buf(),
            sets: Box::new(Compiled::empty()),
            work: 0,
        }
    }

    /// The file whose `[egress_sets]` this is: the identity of every set it
    /// declares, and the author of every reference it writes.
    pub(crate) fn file(&self) -> &Path {
        &self.file
    }

    /// How many leaf visits compiling this file cost, test-only: on the error path
    /// the counter is otherwise observable only as the refusal, and the resource
    /// rule is about how far it got.
    #[cfg(test)]
    pub(crate) fn work(&self) -> usize {
        self.work
    }
}

impl crate::config_sets::scope::SetTable for EgressNamespace {
    type Closure = Arc<[Allowance]>;

    fn declares(&self, name: &str) -> bool {
        EgressSetName::parse(name)
            .ok()
            .is_some_and(|name| self.sets.declares(name.as_str()))
    }

    /// The already-compiled closure, as a shared handle: a lookup is one refcount
    /// bump, never a payload copy (#738 B4.4).
    fn closure(&self, name: &str) -> Option<Arc<[Allowance]>> {
        EgressSetName::parse(name)
            .ok()
            .and_then(|name| self.sets.closure(name.as_str()))
    }
}

/// Where one entry's `set:` reference resolves (#738, B3.2).
///
/// A **sourced** file — the default user config included — resolves inside itself
/// and has no access to a project's scope; the project config's own `[network]`
/// and both CLI flags resolve through the load's [`LaunchScope`].
pub(crate) enum ReferenceScope<'a> {
    /// The file's own namespace, under the alias the project gave it.
    SameFile {
        namespace: &'a EgressNamespace,
        alias: &'a crate::config_sources::SourceAlias,
    },
    /// The project config's `[network]`, or `--allow-egress`: the one scope.
    Project {
        scope: &'a crate::config_sets::scope::LaunchScope<EgressNamespace>,
        file: &'a Path,
    },
}

impl ReferenceScope<'_> {
    fn resolve(&self, reference: &EgressReference) -> Result<ResolvedScope, EntryError> {
        match self {
            Self::SameFile { namespace, alias } => {
                use crate::config_sets::scope::SetTable as _;
                // R21: the file before its contents, unchanged for a sourced
                // `[network]` (the verdict was captured by its own read). A
                // project table has no such verdict — its read was the gate — so
                // this only refuses for a sourced file, where `trust` is present.
                if let Some(trust) = &namespace.trust {
                    trust.require().map_err(|refusal| {
                        EntryError::Scope(Box::new(
                            crate::config_sets::scope::SetScopeError::Untrusted {
                                file: namespace.file().to_path_buf(),
                                refusal,
                            },
                        ))
                    })?;
                }
                let closure = namespace
                    .closure(reference.set_name().as_str())
                    .ok_or_else(|| {
                        EntryError::Scope(Box::new(
                            crate::config_sets::scope::SetScopeError::Unknown {
                                key: crate::config_sets::scope::SetKey::Egress,
                                reference: reference.written.clone(),
                            },
                        ))
                    })?;
                Ok(ResolvedScope {
                    identity: crate::config_sets::scope::SetIdentity::new(
                        namespace.file(),
                        reference.set_name().as_str(),
                    ),
                    holder: crate::config_sets::scope::Holder::Source((*alias).clone()),
                    // A sourced file is always its own holder, so its rows print
                    // the spelling alone; the wording is kept for the one view
                    // that shows two holders (#738 B4.2).
                    describe: format!(
                        "source {} {}",
                        alias.as_str(),
                        crate::one_line::quoted_path(namespace.file())
                    ),
                    closure,
                })
            }
            Self::Project { scope, .. } => {
                let resolved = scope
                    .resolve(&reference.written)
                    .map_err(|error| EntryError::Scope(Box::new(error)))?;
                Ok(ResolvedScope {
                    identity: resolved.identity,
                    holder: resolved.holder,
                    describe: resolved.describe,
                    closure: resolved.closure,
                })
            }
        }
    }

    /// The file that *wrote* the reference this entry carries.
    fn author(&self) -> &Path {
        match self {
            Self::SameFile { namespace, .. } => namespace.file(),
            Self::Project { file, .. } => file,
        }
    }
}

/// One resolved reference, before the row it becomes is registered.
struct ResolvedScope {
    identity: crate::config_sets::scope::SetIdentity,
    holder: crate::config_sets::scope::Holder,
    describe: String,
    closure: std::sync::Arc<[Allowance]>,
}

/// Turn every entry into the allowances it grants, or refuse the first bad one.
///
/// Entry order is preserved: persisted entries before CLI entries, as the union
/// has always been. Deduplication is by canonical value, so a duplicate reference
/// grants once and an allowance reached both directly and through a reference is
/// one entry attributed to all of them.
pub(crate) fn resolve(
    entries: Vec<AllowanceEntry>,
    scope: Option<ReferenceScope<'_>>,
) -> Result<ResolvedAllowances, EntryFailure> {
    let mut resolved = ResolvedAllowances::default();
    for (index, entry) in entries.into_iter().enumerate() {
        let fail = |error| EntryFailure { index, error };
        match entry {
            AllowanceEntry::Literal(allowance) => resolved.insert(allowance, true, None),
            AllowanceEntry::Reference(reference) => {
                let Some(scope) = scope.as_ref() else {
                    return Err(fail(EntryError::Scope(Box::new(
                        crate::config_sets::scope::SetScopeError::Unknown {
                            key: crate::config_sets::scope::SetKey::Egress,
                            reference: reference.written.clone(),
                        },
                    ))));
                };
                let named = scope.resolve(&reference).map_err(fail)?;
                // R23 at the identity-aware branch: a reference whose set was
                // already granted contributes nothing but its author, and the
                // skip happens before the row, the expansion or any allowance is
                // cloned.
                if let Some(slot) = resolved.reference_index(&named.identity) {
                    resolved.record_author(slot, scope.author(), reference);
                    continue;
                }
                let slot = resolved.push_reference(ReferenceRow {
                    identity: named.identity,
                    holder: named.holder,
                    describe: named.describe,
                    first: reference.clone(),
                    authors: vec![(std::sync::Arc::from(scope.author()), reference)],
                    expansion: named.closure,
                });
                let expansion = std::sync::Arc::clone(&resolved.references[slot].expansion);
                for allowance in expansion.iter().cloned() {
                    resolved.insert(allowance, false, Some(slot));
                }
            }
        }
    }
    Ok(resolved)
}

/// Render an authorized tool's own declarations as exact allowances.
///
/// Re-enter the proved grammar instead of constructing an allowance directly, so
/// every hostname allowance in policy passed the scheme, target and hostname
/// kernels (ADR-0018). The port is always explicit — including 443 — because an
/// expanded name must be pinned to exactly the port the request declared: a bare
/// request grants `tcp://HOST:443` and never widens to another port.
///
/// This is the single converter from `network_requests` into egress (ADR-0075),
/// called by `EgressAuthority::resolve` for a launch of an authorized tool.
pub(crate) fn expand(requests: &NetworkRequests) -> Result<Vec<Allowance>, ExpandRequestError> {
    requests
        .iter()
        .map(|request| {
            let text = format!("tcp://{}:{}", request.name().as_str(), request.port());
            match Allowance::parse(&text) {
                Ok(hostname @ Allowance::Hostname(_)) => Ok(hostname),
                _ => Err(ExpandRequestError),
            }
        })
        .collect()
}

/// One allowance in a resolved set, and how it was reached.
#[derive(Clone, Debug, PartialEq, Eq)]
struct SourcedAllowance {
    allowance: Allowance,
    /// Granted by a literal entry, so it would exist without any reference.
    direct: bool,
    /// Indices into [`ResolvedAllowances::references`], first use first.
    via: Vec<usize>,
}

/// One resolved egress reference (G10): what it *is*, who holds it, the spelling
/// first used, every persisted author and its own spelling, and what it grants.
///
/// Identity is [`SetIdentity`] — the declaring file and the exact name — so
/// `set:corp` and `set:home:corp` reaching one file are one row, while the same
/// name in two files is two. The spelling is provenance, never equality: `first`
/// is what a notice prints, which is what keeps single-file bytes in place, and
/// `authors` is what `doctor` attributes each file's own words through.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReferenceRow {
    identity: crate::config_sets::scope::SetIdentity,
    holder: crate::config_sets::scope::Holder,
    /// `describe_origin`'s wording for the holder, so `doctor` prints the same
    /// sentence a refusal would.
    describe: String,
    /// The first use's spelling, in the order the load folded its files.
    first: EgressReference,
    /// `(file, spelling)` in first-use order. A row written by two files prints
    /// under each of them in `doctor`; a CLI row lives in the CLI's own
    /// `ResolvedAllowances`, so persisted and CLI provenance never merge.
    authors: Vec<(std::sync::Arc<Path>, EgressReference)>,
    expansion: std::sync::Arc<[Allowance]>,
}

impl fmt::Display for ReferenceRow {
    /// The first-use spelling: what a single-holder view has always printed, and
    /// the closest thing to "the reference" a row has.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.first.fmt(f)
    }
}

impl ReferenceRow {
    pub(crate) fn identity(&self) -> &crate::config_sets::scope::SetIdentity {
        &self.identity
    }

    /// How this row's holder is described, in `describe_origin`'s wording.
    pub(crate) fn describe(&self) -> &str {
        &self.describe
    }

    /// Every persisted author and its own spelling, in first-use order.
    pub(crate) fn authors(&self) -> &[(std::sync::Arc<Path>, EgressReference)] {
        &self.authors
    }

    pub(crate) fn expansion(&self) -> &[Allowance] {
        &self.expansion
    }
}

/// Allowances in first-occurrence order, plus each reference's row.
///
/// Private fields and no other constructor public to the crate: an allowance in
/// one of these either came from `Allowance::parse` on a literal or from
/// [`expand`], so "how it was granted" cannot be forged.
#[derive(Clone, Debug, Default)]
pub(crate) struct ResolvedAllowances {
    entries: Vec<SourcedAllowance>,
    /// One row per distinct identity, in first-use order.
    references: Vec<ReferenceRow>,
    /// Identity to row, so a repeated reference is skipped in constant time
    /// rather than by a linear scan (#738 B4.1).
    index: std::collections::HashMap<crate::config_sets::scope::SetIdentity, usize>,
    /// How many times [`Self::insert`] was called, deduplicated calls included.
    ///
    /// The bound R23 promises — one tier's *insert* work is bounded by its distinct
    /// references, not by how often each was written — is invisible in the output,
    /// because `insert` folds both repeated values and repeated provenance. So the
    /// work itself is counted, and equality ignores it: a work measure is not part
    /// of the value.
    insertions: usize,
}

impl PartialEq for ResolvedAllowances {
    fn eq(&self, other: &Self) -> bool {
        self.entries == other.entries && self.references == other.references
    }
}

impl Eq for ResolvedAllowances {}

/// How one entry reached one allowance, per tier.
///
/// `via` borrows the reference rows so a caller can name them without cloning.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct EntryOrigin<'a> {
    pub(crate) direct: bool,
    pub(crate) via: Vec<&'a ReferenceRow>,
}

impl ResolvedAllowances {
    fn insert(&mut self, allowance: Allowance, direct: bool, via: Option<usize>) {
        self.insertions += 1;
        // First occurrence keeps its position: the union's order is the entry
        // order, which is what notices and tests read.
        match self
            .entries
            .iter_mut()
            .find(|entry| entry.allowance == allowance)
        {
            Some(existing) => {
                existing.direct |= direct;
                if let Some(index) = via
                    && !existing.via.contains(&index)
                {
                    existing.via.push(index);
                }
            }
            None => self.entries.push(SourcedAllowance {
                allowance,
                direct,
                via: via.into_iter().collect(),
            }),
        }
    }

    /// Fold another resolved set of allowances into this one (ADR-0076 R4.3).
    ///
    /// Rows merge by **identity**, not by position: a reference two files both
    /// wrote is one row with two authors, and `via` is remapped through that map
    /// rather than by offset. First occurrence keeps its position, so the union's
    /// order is the adoption order the caller folded in.
    pub(crate) fn extend_from(&mut self, other: &ResolvedAllowances) {
        let mut map: Vec<usize> = Vec::with_capacity(other.references.len());
        for row in &other.references {
            match self.index.get(&row.identity).copied() {
                Some(slot) => {
                    map.push(slot);
                    for (file, spelling) in &row.authors {
                        let known = self.references[slot]
                            .authors
                            .iter()
                            .any(|(seen, written)| seen == file && written == spelling);
                        if !known {
                            self.references[slot]
                                .authors
                                .push((std::sync::Arc::clone(file), spelling.clone()));
                        }
                    }
                }
                None => {
                    let slot = self.references.len();
                    self.index.insert(row.identity.clone(), slot);
                    self.references.push(row.clone());
                    map.push(slot);
                }
            }
        }
        for entry in &other.entries {
            self.insertions += 1;
            let via = entry
                .via
                .iter()
                .map(|index| map[*index])
                .collect::<Vec<_>>();
            let allowance = entry.allowance.clone();
            match self
                .entries
                .iter_mut()
                .find(|existing| existing.allowance == allowance)
            {
                Some(existing) => {
                    existing.direct |= entry.direct;
                    for index in via {
                        if !existing.via.contains(&index) {
                            existing.via.push(index);
                        }
                    }
                }
                None => self.entries.push(SourcedAllowance {
                    allowance,
                    direct: entry.direct,
                    via,
                }),
            }
        }
    }

    /// The row already registered for `identity`, if it has one.
    fn reference_index(&self, identity: &crate::config_sets::scope::SetIdentity) -> Option<usize> {
        self.index.get(identity).copied()
    }

    /// Register one reference's row. Called only when [`Self::reference_index`]
    /// found no row for the identity.
    fn push_reference(&mut self, row: ReferenceRow) -> usize {
        let slot = self.references.len();
        self.index.insert(row.identity.clone(), slot);
        self.references.push(row);
        slot
    }

    /// Record that `file` wrote `spelling` for an already-registered row.
    fn record_author(&mut self, slot: usize, file: &Path, spelling: EgressReference) {
        let row = &mut self.references[slot];
        if row
            .authors
            .iter()
            .any(|(seen, written)| seen.as_ref() == file && *written == spelling)
        {
            return;
        }
        row.authors.push((std::sync::Arc::from(file), spelling));
    }

    pub(crate) fn allowances(&self) -> impl Iterator<Item = &Allowance> {
        self.entries.iter().map(|entry| &entry.allowance)
    }

    pub(crate) fn has_hostnames(&self) -> bool {
        self.entries
            .iter()
            .any(|entry| matches!(entry.allowance, Allowance::Hostname(_)))
    }

    /// How `allowance` was reached, per tier.
    pub(crate) fn entry_origin(&self, allowance: &Allowance) -> EntryOrigin<'_> {
        self.origin_matching(|candidate| candidate == allowance)
    }

    /// How the allowance(s) for one hostname were reached: the union of
    /// [`Self::hostname_grants`], so the notice and a row view derive a name's
    /// origins from one traversal.
    pub(crate) fn hostname_origin(&self, name: &DomainName) -> EntryOrigin<'_> {
        let mut origin = EntryOrigin::default();
        for (_, grant) in self.hostname_grants(name) {
            origin.direct |= grant.direct;
            for reference in grant.via {
                if !origin.via.iter().any(|seen| same_row(seen, reference)) {
                    origin.via.push(reference);
                }
            }
        }
        origin
    }

    /// Each allowance naming `name`, with how this tier reached *that* allowance
    /// — the per-allowance view `hostname_origin` unions (#631: a row's ports are
    /// its own grants' ports, because one name may be granted bare and pinned to
    /// several ports by different entries).
    pub(crate) fn hostname_grants(
        &self,
        name: &DomainName,
    ) -> Vec<(&HostnameAllowance, EntryOrigin<'_>)> {
        self.entries
            .iter()
            .filter_map(|entry| match &entry.allowance {
                Allowance::Hostname(hostname) if hostname.domain() == name => Some((
                    hostname,
                    EntryOrigin {
                        direct: entry.direct,
                        via: entry
                            .via
                            .iter()
                            .map(|index| &self.references[*index])
                            .collect(),
                    },
                )),
                _ => None,
            })
            .collect()
    }

    fn origin_matching(&self, wanted: impl Fn(&Allowance) -> bool) -> EntryOrigin<'_> {
        let mut origin = EntryOrigin::default();
        for entry in self.entries.iter().filter(|entry| wanted(&entry.allowance)) {
            origin.direct |= entry.direct;
            for index in &entry.via {
                let reference = &self.references[*index];
                if !origin.via.iter().any(|seen| same_row(seen, reference)) {
                    origin.via.push(reference);
                }
            }
        }
        origin
    }

    /// Every distinct reference that granted something, in first-use order.
    pub(crate) fn references(&self) -> impl ExactSizeIterator<Item = &ReferenceRow> {
        self.references.iter()
    }

    /// Every distinct reference whose **own expansion** contains a hostname, in
    /// first-use order.
    ///
    /// The proxy refusal names what a reader can delete to stop granting a
    /// hostname, so a reference that expands to addresses only, or to nothing,
    /// does not belong in it: `set:num` naming `10.0.0.1` is not why a hostname
    /// allowance exists (R26, G4). Narrower than [`Self::references`], which is
    /// what notices and `doctor` want.
    pub(crate) fn hostname_references(&self) -> impl Iterator<Item = &ReferenceRow> {
        self.references.iter().filter(|row| {
            row.expansion
                .iter()
                .any(|allowance| matches!(allowance, Allowance::Hostname(_)))
        })
    }

    /// Each reference with the exact allowances it expanded to. Test-only: the
    /// views read a row's own expansion, and the only other caller was the merged
    /// table's reference-file guess, which identity-keyed attribution replaced.
    #[cfg(test)]
    pub(crate) fn expansions(&self) -> impl Iterator<Item = (&ReferenceRow, &[Allowance])> {
        self.references
            .iter()
            .map(|row| (row, row.expansion.as_ref()))
    }
}

/// Two rows are the same reference when their identities are, whatever their
/// spellings: one set reached by two spellings is one row (G10).
fn same_row(a: &ReferenceRow, b: &ReferenceRow) -> bool {
    a.identity == b.identity
}

/// The one label policy both the launch notice and the proxy refusal read (B4.2).
///
/// Built once per view from the rows the view can name:
/// * a name exactly one identity in the view holds renders as it always has —
///   `NAME` in a notice, `set:NAME` in a refusal — so every single-holder launch
///   is byte-identical;
/// * a name two identities hold renders `ALIAS:NAME` for a source and bare `NAME`
///   for the project. Bare `NAME` is exactly what resolves to the project's set,
///   and `project:` would not work as a label because a source may be aliased
///   `project` (G15).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ReferenceLabels {
    labels: std::collections::HashMap<crate::config_sets::scope::SetIdentity, (String, String)>,
}

impl ReferenceLabels {
    pub(crate) fn new<'a>(incoming: impl IntoIterator<Item = &'a ReferenceRow>) -> Self {
        // Deduplicated by identity first: a caller may hand the same row twice
        // (the proxy refusal chains the view's order with the saved tier's own
        // list), and counting it twice would invent a collision.
        let mut rows: Vec<&ReferenceRow> = Vec::new();
        for row in incoming {
            if !rows.iter().any(|seen| seen.identity == row.identity) {
                rows.push(row);
            }
        }
        let mut counts: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
        for row in &rows {
            *counts.entry(row.identity.name()).or_default() += 1;
        }
        let mut labels = std::collections::HashMap::with_capacity(rows.len());
        for row in rows {
            let shared = counts.get(row.identity.name()).copied().unwrap_or(0) > 1;
            let (notice, listing) = match (&row.holder, shared) {
                (_, false) => (row.identity.name().to_owned(), row.first.to_string()),
                (crate::config_sets::scope::Holder::Source(alias), true) => (
                    format!("{}:{}", alias.as_str(), row.identity.name()),
                    format!("set:{}:{}", alias.as_str(), row.identity.name()),
                ),
                (crate::config_sets::scope::Holder::Project, true) => (
                    row.identity.name().to_owned(),
                    row.identity.name().to_owned(),
                ),
            };
            labels.insert(row.identity.clone(), (notice, listing));
        }
        Self { labels }
    }

    /// The notice's label for one row.
    pub(crate) fn notice<'a>(&'a self, row: &'a ReferenceRow) -> &'a str {
        self.labels
            .get(&row.identity)
            .map_or(row.identity.name(), |(notice, _)| notice.as_str())
    }

    /// The refusal's label for one row: always the `set:` spelling for a unique
    /// name, so the pre-#738 bytes come back unchanged.
    pub(crate) fn listing(&self, row: &ReferenceRow) -> &str {
        self.labels
            .get(&row.identity)
            .map_or_else(|| "", |(_, listing)| listing.as_str())
    }
}

/// Render references as a list: `a`, `a and b`, `a, b and c`.
///
/// One place, because the notice tag, the proxy refusal and `doctor` must word
/// the same set identically.
pub(crate) fn render_list(labels: &ReferenceLabels, references: &[&ReferenceRow]) -> String {
    let rendered: Vec<&str> = references.iter().map(|row| labels.listing(row)).collect();
    match rendered.split_last() {
        None => String::new(),
        Some((last, [])) => (*last).to_owned(),
        Some((last, rest)) => format!("{} and {last}", rest.join(", ")),
    }
}

#[cfg(test)]
mod tests;

/// The test-only namespace and resolution helpers live in the test module with
/// everything else test-only; this re-export keeps `egress_reference::test_support`
/// the path other modules' tests already use.
#[cfg(test)]
pub(crate) use tests::test_support;
