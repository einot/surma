//! The typed boundary between the backend and the kernel
//! (docs/linux-agent-security-spec.md §25 "Outcome of a batch" and "Reading
//! the table", §42 "Changes by other tools"; ADR 0002 section 2 and "Public
//! API").

use alloc::string::String;
use alloc::vec::Vec;

use surma_ipc::ruleset::{SetDecl, SetElement};

use crate::plan::{Plan, Policy};

/// What one netlink batch builds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Batch<'a> {
    pub plan: &'a Plan,
    /// Empty for the failsafe.
    pub sets: &'a [SetDecl],
    pub elements: &'a [SetElement],
}

/// How a batch failed (§25 Outcome of a batch).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApplyFailure {
    /// Nothing changed.
    Refused { errno: u16 },
    /// The kernel may or may not have committed.
    Ambiguous,
    /// The event socket did not rejoin the nf_tables group (ADR 0002, U1).
    EventsLost { errno: u16 },
}

/// A failed read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueryError {
    /// The positive errno, or 0 if there was none.
    pub errno: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hook {
    Input,
    Output,
    Other(u32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BaseChain {
    pub hook: Hook,
    pub priority: i32,
    pub policy: Policy,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedChain {
    pub name: String,
    pub base: Option<BaseChain>,
    pub rules: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedSet {
    pub name: String,
    pub anonymous: bool,
    /// Intervals, counted for named sets only.
    pub elements: u32,
}

/// `table inet surma` as read (§25 Reading the table).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Observed {
    pub present: bool,
    pub table_flags: u32,
    pub chains: Vec<ObservedChain>,
    pub sets: Vec<ObservedSet>,
    /// The userdata comment text of each rule in `surma_meta`, in kernel
    /// order; empty for a rule without a well-formed comment.
    pub meta_comments: Vec<Vec<u8>>,
    /// The table may have changed while it was read.
    pub inconsistent: bool,
}

impl Observed {
    /// An absent table.
    pub fn new() -> Observed {
        Observed {
            present: false,
            table_flags: 0,
            chains: Vec::new(),
            sets: Vec::new(),
            meta_comments: Vec::new(),
            inconsistent: false,
        }
    }
}

impl Default for Observed {
    fn default() -> Self {
        Observed::new()
    }
}

/// What the change notifications said.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Events {
    pub surma_touched: bool,
    pub foreign_chains_touched: bool,
    /// Events were lost.
    pub overrun: bool,
    pub generation: Option<u32>,
}

/// The kernel operations the backend needs.
pub trait Kernel {
    /// The current nftables generation.
    fn generation(&mut self) -> Result<u32, QueryError>;
    /// Has the kernel validate the batch without committing it (§25 Kernel
    /// features).
    fn probe(&mut self, batch: &Batch<'_>) -> Result<(), ApplyFailure>;
    /// Applies the batch atomically.
    fn apply(&mut self, batch: &Batch<'_>) -> Result<(), ApplyFailure>;
    /// Replaces `out` with the table as it is now.
    fn read_table(&mut self, out: &mut Observed) -> Result<(), QueryError>;
    /// Base chains of other tables on Surma's hooks (§42).
    fn foreign_base_chains(&mut self) -> Result<u16, QueryError>;
    /// Reads the queued change notifications without blocking.
    fn drain_events(&mut self) -> Result<Events, QueryError>;
}

/// How much of a table is read: more than any table the helper builds has, so
/// that an extra object is seen as a difference, and bounded, so that another
/// tool cannot make the helper allocate without limit (§34).
#[derive(Clone, Copy)]
pub(crate) struct ObservedCapacity {
    pub(crate) chains: usize,
    pub(crate) sets: usize,
    pub(crate) comments: usize,
}

pub(crate) fn observed_capacity(limits: surma_ipc::ruleset::Limits) -> ObservedCapacity {
    let sets = usize::try_from(limits.max_sets).unwrap_or(usize::MAX);
    // Each kernel rule of a record may have one anonymous set, and the fixed
    // parts have four.
    let anonymous = usize::try_from(limits.max_rules)
        .unwrap_or(usize::MAX)
        .saturating_mul(2)
        .saturating_add(4);
    ObservedCapacity {
        chains: 64,
        sets: sets.saturating_add(anonymous).saturating_add(64),
        comments: 4,
    }
}

impl ObservedCapacity {
    pub(crate) fn observed(self) -> Observed {
        Observed {
            chains: Vec::with_capacity(self.chains),
            sets: Vec::with_capacity(self.sets),
            meta_comments: Vec::with_capacity(self.comments),
            ..Observed::new()
        }
    }
}
