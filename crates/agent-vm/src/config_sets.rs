//! The shared grammar, lookup and compilation of named sets — `[mount_sets]` and
//! `[egress_sets]` are one feature with two leaf types, so their naming rule, their
//! reference grammar and their resolver live here once rather than once per domain
//! (#881, ADR-0018).
//!
//! ```text
//! file's set table + leaf policy
//!   -> parse_file_sets: sorted names -> entries -> local walk
//!   -> compile_scope: foreign leaves bound against the read sources -> folds
//!   -> immutable named closures
//! ```
//!
//! [`graph`] is compiled in normal builds and verified like the rest of the crate;
//! nothing calls it yet, which is why that one module carries a scoped `dead_code`
//! allowance rather than the crate. Its leaf-adapter seam is **provisional**: #882
//! type-checks the real mount and egress adapters and chooses the consumer
//! representation.
//!
//! Two compatibility paths, both deliberate:
//!
//! * `crate::set_reference` and `crate::set_scope` are re-exports of
//!   [`reference`] and [`scope`] (#882 migrates their callers), so one move landed
//!   without a second copy of either decision and without editing the load path in
//!   this change.
//! * `crate::config_mounts::{mount_set_name_bytes, VisitState, VisitDecision,
//!   visit_decision, MAX_MOUNT_SET_EXPANSION_WORK, mount_set_expansion_work_allowed}`
//!   and `crate::egress_reference::{set_reference_claim,
//!   MAX_EGRESS_SET_EXPANSION_WORK, egress_set_expansion_work_allowed}` are
//!   re-exports of the kernels below. The mount and egress graphs still compile
//!   their own tables in this change; both reach the *same* proved items, so no
//!   kernel exists twice while the migration is pending.

#[cfg_attr(not(test), allow(dead_code))] // the engine has no production caller until #882
pub(crate) mod graph;
pub(crate) mod reference;
pub(crate) mod scope;

use vstd::prelude::*;

verus! {
/// How many leaf visits the whole user file may spend admitting mount candidates
/// (decision R1, widened by #396).
///
/// A *leaf visit* is one candidate considered while compiling a set's closure,
/// while merging a tool's own list, or while folding one launch's tool closure —
/// including a candidate later deduplicated, and including the same leaf reached
/// through different parents. The counter is global, never reset per root, per
/// tool, per list or per launch: 65,536 admits hundreds of ordinary small sets
/// (100 sets of 100 leaves costs 10,000) while bounding the worst admitted work to
/// 65,536 guest-index lookups, insertions and six-field equivalence checks — so a
/// crafted config cannot turn load *or* catalog construction into a hang.
pub const MAX_MOUNT_SET_EXPANSION_WORK: usize = 65_536;

/// Exhaustion polarity. Checked *before* an increment, so the counter can reach
/// the limit exactly and never overflow.
pub fn mount_set_expansion_work_allowed(used: usize) -> (r: bool)
    ensures r == (used < MAX_MOUNT_SET_EXPANSION_WORK),
{
    used < MAX_MOUNT_SET_EXPANSION_WORK
}

/// How many allowance visits the whole user file may spend compiling egress-set
/// closures (#511 R17).
///
/// A *visit* is one candidate allowance considered while compiling a set's
/// closure: a literal entry, one allowance of a child set's closure, or one
/// allowance of a `set:NAME` reference's expansion. The counter is global and never reset, so
/// a crafted table cannot turn load into a hang by fanning out widely; 65,536
/// admits hundreds of ordinary sets (100 sets of 100 allowances costs 10,000)
/// while bounding the admitted work to 65,536 hash probes and inserts. The
/// number and the reasoning are the mount graph's (`MAX_MOUNT_SET_EXPANSION_WORK`),
/// kept as a separate counter because a set reference is a different expansion
/// from a mount selection and one must not be able to exhaust the other.
pub const MAX_EGRESS_SET_EXPANSION_WORK: usize = 65_536;

/// Exhaustion polarity. Checked *before* an increment, so the counter can reach
/// the limit exactly and never overflow.
pub fn egress_set_expansion_work_allowed(used: usize) -> (r: bool)
    ensures r == (used < MAX_EGRESS_SET_EXPANSION_WORK),
{
    used < MAX_EGRESS_SET_EXPANSION_WORK
}

/// The colour of one set in the reference walk.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Structural)]
pub enum VisitState {
    /// Not reached yet.
    Unseen,
    /// On the path being walked: a set we are inside of.
    Active,
    /// Finished, so a reference back to it is shared structure.
    Complete,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Structural)]
pub enum VisitDecision {
    /// Descend: this is the first time this set is seen.
    Enter,
    /// Refuse: the edge closes a cycle.
    Cycle,
    /// Do not descend: the set's closure is already compiled.
    Skip,
}

/// ADR-0018 kernel: the one decision the reference walk takes for one edge.
///
/// Total and exhaustive over the three colours, with `Active` — a set currently
/// on the walk's own path — exactly the forbidden cycle. A `Complete` set is a
/// shared subgraph, which a DAG may reference any number of times; that is what
/// distinguishes a legal diamond from a cycle. It is also why `tools` reference
/// cycles stay legal: what makes them legal is that they are a *different*
/// walker reaching a fixed point, and nothing here is reused for them.
///
/// Stated plainly: what is proved is the state-to-action correspondence, **not**
/// that the walker reaches the right states. The explicit stack, the colours and
/// the postorder order are trusted adapters with their own tests.
pub fn visit_decision(state: VisitState) -> (d: VisitDecision)
    ensures
        (state == VisitState::Unseen) == (d == VisitDecision::Enter),
        (state == VisitState::Active) == (d == VisitDecision::Cycle),
        (state == VisitState::Complete) == (d == VisitDecision::Skip),
{
    match state {
        VisitState::Unseen => VisitDecision::Enter,
        VisitState::Active => VisitDecision::Cycle,
        VisitState::Complete => VisitDecision::Skip,
    }
}
} // verus!
