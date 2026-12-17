//! The Firewall Helper's backend: the view of the table, the reconciliation
//! target, the status and the self-heal (docs/linux-agent-security-spec.md §4,
//! §19, §25, §42; ADR 0002 sections 6, 8 and 9, revisions R1, R2, R8 and V2).
//!
//! A read that stays inconsistent after its attempts is inconclusive (§42
//! "Inconclusive reads"): it is read again one second after its pass, causes
//! no re-apply by itself, and leaves the view and the evidence of a
//! difference as they were.

use alloc::vec::Vec;

use surma_ipc::ruleset::{FORMAT_VERSION, Limits, Mode, SUPPORTED_FEATURES, SetDecl, SetElement};
use surma_ipc::{ApplyError, Backend, RulesetView, StartupReason, Status, TableState, TableView};

use crate::config::{ConfigError, Host, Millis};
use crate::intervals::{self, Intervals};
use crate::kernel::{
    ApplyFailure, BaseChain, Batch, Hook, Kernel, Observed, QueryError, observed_capacity,
};
use crate::marker::{Marker, MarkerText};
use crate::plan::{CHAINS, ChainName, Expr, Plan, Policy, icmp_set_limit, icmp_set_name};
use crate::text::Text;
use crate::{HELPER_SCHEMA, probe};

/// A broken invariant: the helper must exit without answering (§35).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fatal {
    /// The outcome of a batch is unknown.
    Ambiguous,
    /// The table could not be read.
    Query { errno: u16 },
    /// The committed ruleset is not the reconciliation target.
    TargetMismatch,
    /// The event socket did not rejoin the nf_tables group (ADR 0002, U1).
    EventsLost { errno: u16 },
}

/// Why the backend could not start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InitError {
    Config(ConfigError),
    /// The table or the generation could not be read; errno 0 also for a
    /// table that never held still.
    Query {
        errno: u16,
    },
    /// The kernel cannot apply what the helper builds (§25 Kernel features).
    Probe(ApplyFailure),
}

/// Re-applies are at least this far apart (§42).
const REAPPLY_INTERVAL_MS: u64 = 1_000;
const BACKOFF_FIRST_MS: u64 = 1_000;
const BACKOFF_MAX_MS: u64 = 64_000;
/// One read and at most three repeats (§25 Reading the table).
const READ_ATTEMPTS: u8 = 4;
/// A read still inconsistent after its attempts is read again this long after
/// the start of its pass (§42 Inconclusive reads).
const REPEAT_INTERVAL_MS: u64 = 1_000;
/// `protected` falls this long after the first inconclusive read (§42).
const PROTECTED_LAPSE_MS: u64 = 10_000;
/// The refusal of `failsafe_enter` without a failsafe policy (§19; ADR 0002
/// R1).
const EOPNOTSUPP: u16 = 95;
/// The refusal of a plan that does not hold the whole table (§25 The batch;
/// ADR 0002 R8).
const EMSGSIZE: u16 = 90;

/// The ruleset the helper holds committed.
#[derive(Clone, Copy)]
struct Committed {
    generation: u64,
    digest: [u8; 32],
    mode: Mode,
}

/// The table the last accepted batch built (§42).
#[derive(Clone, Copy)]
enum Target {
    None,
    Committed,
    Failsafe(Marker),
}

#[derive(Clone, Copy)]
struct NamedSet {
    name: Text<32>,
    intervals: u32,
}

/// What the Milestone 1a comparison looks at, for the reconciliation target
/// (§42). Recorded from the batch the kernel accepted.
struct Shape {
    marker: MarkerText,
    input_policy: Policy,
    /// Rules per chain, in the order of `CHAINS`.
    rules: [u32; 9],
    sets: Vec<NamedSet>,
    anonymous: u32,
}

impl Shape {
    fn record(&mut self, plan: &Plan, sets: &[SetDecl], elements: &[SetElement]) {
        self.marker = plan.marker().encode();
        self.input_policy = plan.policy(ChainName::Input).unwrap_or(Policy::Drop);
        self.rules = [0; 9];
        self.anonymous = 0;
        for rule in plan.rules() {
            for (count, chain) in self.rules.iter_mut().zip(CHAINS) {
                if chain == rule.chain() {
                    *count = count.saturating_add(1);
                }
            }
            // `IcmpTypeInSet` is a shared named set and never counts.
            for expr in rule.exprs() {
                if let Expr::IcmpType { types } = expr {
                    let n: u32 = types
                        .iter()
                        .map(|b| b.count_ones())
                        .fold(0, u32::saturating_add);
                    if n > 1 {
                        self.anonymous = self.anonymous.saturating_add(1);
                    }
                }
            }
        }
        self.sets.clear();
        // The plan was built from at most `max_sets` sets and holds at most
        // the preallocated number of shared ICMP sets. Neither is pushed
        // beyond the capacity.
        for set in sets {
            if self.sets.len() >= self.sets.capacity() {
                break;
            }
            let count = Intervals::new(intervals::of_set(elements, set.id)).count();
            self.sets.push(NamedSet {
                name: Text::new(set.name()),
                intervals: u32::try_from(count).unwrap_or(u32::MAX),
            });
        }
        // The shared ICMP sets are named sets without the interval flag: the
        // kernel lists each type as one element.
        for (index, list) in plan.icmp_lists().iter().enumerate() {
            if self.sets.len() >= self.sets.capacity() {
                break;
            }
            let types = list
                .types
                .iter()
                .map(|b| b.count_ones())
                .fold(0, u32::saturating_add);
            self.sets.push(NamedSet {
                name: icmp_set_name(index),
                intervals: types,
            });
        }
    }

    fn matches(&self, seen: &Observed) -> bool {
        if !seen.present || seen.table_flags != 0 {
            return false;
        }
        let marker = self.marker.as_str().as_bytes();
        if !matches!(seen.meta_comments.as_slice(), [m] if m.as_slice() == marker) {
            return false;
        }
        if seen.chains.len() != CHAINS.len() {
            return false;
        }
        let chains = CHAINS.iter().zip(self.rules).all(|(&chain, rules)| {
            let base = match chain {
                ChainName::Input => Some(BaseChain {
                    hook: Hook::Input,
                    priority: 0,
                    policy: self.input_policy,
                }),
                ChainName::Output => Some(BaseChain {
                    hook: Hook::Output,
                    priority: 0,
                    policy: Policy::Accept,
                }),
                _ => None,
            };
            seen.chains
                .iter()
                .any(|c| c.name == chain.as_str() && c.base == base && c.rules == rules)
        });
        let named = seen.sets.iter().filter(|s| !s.anonymous).count();
        let anonymous = seen.sets.len().saturating_sub(named);
        chains
            && named == self.sets.len()
            && u32::try_from(anonymous).ok() == Some(self.anonymous)
            && self.sets.iter().all(|want| {
                seen.sets.iter().any(|s| {
                    !s.anonymous && s.name == want.name.as_str() && s.elements == want.intervals
                })
            })
    }
}

/// Whether a helper without a target sees the table as it read it at startup.
/// The flags are compared with 0, never with the startup value (§42).
fn unchanged_since_startup(startup: &Observed, seen: &Observed) -> bool {
    let named = |o: &Observed| o.sets.iter().filter(|s| !s.anonymous).count();
    startup.present == seen.present
        && seen.table_flags == 0
        && startup.meta_comments == seen.meta_comments
        && startup.chains.len() == seen.chains.len()
        && startup.chains.iter().all(|c| seen.chains.contains(c))
        && startup.sets.len() == seen.sets.len()
        && named(startup) == named(seen)
        && startup
            .sets
            .iter()
            .filter(|s| !s.anonymous)
            .all(|s| seen.sets.contains(s))
}

/// The marker of a table that holds exactly one readable one.
fn marker_of(observed: &Observed) -> Option<Marker> {
    match observed.meta_comments.as_slice() {
        [comment] => Marker::parse(comment),
        _ => None,
    }
}

/// Whether Surma's table is in place, as `status().protected` reports it: the
/// view is present and the observation that set it found the table flags 0
/// (§19 Status; ADR 0002 R2).
fn protects(view: &TableView, table_flags: u32) -> bool {
    view.state == TableState::Present && table_flags == 0
}

/// The view of a table as read (§42 Table marker).
fn view_of(observed: &Observed) -> TableView {
    let mut view = TableView {
        state: TableState::Absent,
        generation: 0,
        digest: [0; 32],
        failsafe_active: false,
    };
    if !observed.present {
        return view;
    }
    view.state = TableState::SchemaOutdated;
    if let Some(marker) = marker_of(observed) {
        if marker.schema == HELPER_SCHEMA {
            view.state = TableState::Present;
        }
        view.generation = marker.generation;
        view.digest = marker.digest;
        view.failsafe_active = marker.failsafe;
    }
    view
}

/// Reads the table, again while it was changing (§25).
fn read_stable<K: Kernel>(kernel: &mut K, out: &mut Observed) -> Result<(), QueryError> {
    for _ in 0..READ_ATTEMPTS {
        kernel.read_table(out)?;
        if !out.inconsistent {
            break;
        }
    }
    Ok(())
}

/// Implements [`surma_ipc::Backend`] over a [`Kernel`].
pub struct NftBackend<K: Kernel> {
    host: Host,
    limits: Limits,
    kernel: K,
    plan: Plan,
    /// The table as last built or read. Its failsafe flag is the marker's;
    /// while there is a target, the target's replaces it.
    view: TableView,
    committed: Option<Committed>,
    target: Target,
    shape: Shape,
    /// The table as read at startup.
    startup: Observed,
    /// Room for later reads.
    observed: Observed,
    restore_count: u32,
    /// The evidence of a difference (§42): set by `new` for a table found with
    /// flags that are not 0; set by an event that names the table, unless there
    /// is neither a target nor a table at startup; set to the result of the
    /// comparison by a consistent read; cleared by an accepted batch. An
    /// inconclusive read does not change it.
    drift_detected: bool,
    foreign_base_chains: u16,
    kernel_generation: u32,
    ready: bool,
    /// Set together with `view`, by [`protects`], at startup and by a
    /// consistent read; set to true by an accepted batch. An inconclusive read
    /// leaves it, except that it becomes false 10 s after the first one (see
    /// `first_inconclusive`).
    protected: bool,
    fatal: Option<Fatal>,
    last_reapply: Option<Millis>,
    /// The wait after the next refused re-apply.
    backoff_ms: u64,
    /// Until when a refused re-apply is not retried.
    backoff_until: Option<Millis>,
    /// When a waiting re-apply is due.
    pending: Option<Millis>,
    /// When the table is read again after an inconclusive read: `now + 1000`
    /// of the pass that made it. Any consistent read removes it; a read that
    /// another cause makes takes its place (§42 Inconclusive reads).
    repeat: Option<Millis>,
    /// The `now` of the first inconclusive read since the last accepted batch
    /// or consistent read.
    first_inconclusive: Option<Millis>,
    /// A read after a batch is due: set where `Kernel::apply` returns without
    /// a fatal outcome, cleared by the `service` pass that drains events.
    read_due: bool,
}

impl<K: Kernel> NftBackend<K> {
    /// Reads the generation, probes the kernel's features, reads the table and
    /// counts foreign base chains (ADR 0002 "Public API").
    pub fn new(host: Host, limits: Limits, mut kernel: K) -> Result<Self, InitError> {
        if limits.max_sets > u32::from(u16::MAX) {
            return Err(InitError::Config(ConfigError::LimitsTooLarge));
        }
        let kernel_generation = kernel
            .generation()
            .map_err(|e| InitError::Query { errno: e.errno })?;
        probe_features(&host, &mut kernel)?;

        let capacity = observed_capacity(limits);
        let mut startup = capacity.observed();
        read_stable(&mut kernel, &mut startup).map_err(|e| InitError::Query { errno: e.errno })?;
        if startup.inconsistent {
            // Calling it unreadable would admit any signed ruleset (§19).
            return Err(InitError::Query { errno: 0 });
        }
        let foreign_base_chains = kernel
            .foreign_base_chains()
            .map_err(|e| InitError::Query { errno: e.errno })?;

        let view = view_of(&startup);
        let enforcing = protects(&view, startup.table_flags);
        let drift_detected = startup.present && startup.table_flags != 0;
        let max_sets = usize::try_from(limits.max_sets).unwrap_or(0);
        Ok(NftBackend {
            plan: Plan::new(limits, &host),
            shape: Shape {
                marker: Marker {
                    generation: 0,
                    schema: HELPER_SCHEMA,
                    mode: Mode::Enforce,
                    failsafe: false,
                    digest: [0; 32],
                }
                .encode(),
                input_policy: Policy::Drop,
                rules: [0; 9],
                sets: Vec::with_capacity(max_sets.saturating_add(icmp_set_limit(limits))),
                anonymous: 0,
            },
            host,
            limits,
            kernel,
            view,
            committed: None,
            target: Target::None,
            startup,
            observed: capacity.observed(),
            restore_count: 0,
            drift_detected,
            foreign_base_chains,
            kernel_generation,
            ready: enforcing,
            protected: enforcing,
            fatal: None,
            last_reapply: None,
            backoff_ms: BACKOFF_FIRST_MS,
            backoff_until: None,
            pending: None,
            repeat: None,
            first_inconclusive: None,
            read_due: false,
        })
    }

    /// The self-heal pass (§42 Changes by other tools). `committed` is the
    /// ruleset the helper's state machine holds committed.
    pub fn service(&mut self, now: Millis, committed: Option<&RulesetView<'_>>) {
        if self.fatal.is_some() {
            return;
        }
        // Checked on every pass, before any kernel call.
        let target_ruleset = match self.target {
            Target::Committed => {
                let matching = committed.filter(|view| {
                    self.committed.is_some_and(|c| {
                        c.generation == view.header.generation && c.digest == view.digest
                    })
                });
                let Some(view) = matching else {
                    self.fail(Fatal::TargetMismatch);
                    return;
                };
                Some(view)
            }
            Target::None | Target::Failsafe(_) => None,
        };

        let events = match self.kernel.drain_events() {
            Ok(events) => events,
            Err(e) => return self.fail(Fatal::Query { errno: e.errno }),
        };
        let after_batch = self.read_due;
        self.read_due = false;
        if let Some(generation) = events.generation {
            self.kernel_generation = generation;
        }
        // The value read now is the one kept.
        if after_batch {
            match self.kernel.generation() {
                Ok(generation) => self.kernel_generation = generation,
                Err(e) => return self.fail(Fatal::Query { errno: e.errno }),
            }
        }
        if after_batch || events.foreign_chains_touched || events.overrun {
            match self.kernel.foreign_base_chains() {
                Ok(count) => self.foreign_base_chains = count,
                Err(e) => return self.fail(Fatal::Query { errno: e.errno }),
            }
        }
        let retry_due = self.pending.is_some_and(|at| now >= at);
        let repeat_due = self.repeat.is_some_and(|at| now >= at);
        if !(after_batch || events.surma_touched || events.overrun || retry_due || repeat_due) {
            return;
        }
        // An event that names the table is evidence of a difference, whatever
        // the read finds; without a target and without a table at startup
        // there is nothing to compare with (§42 Inconclusive reads).
        let comparable = !matches!(self.target, Target::None) || self.startup.present;
        if events.surma_touched && comparable {
            self.drift_detected = true;
        }
        if let Err(e) = read_stable(&mut self.kernel, &mut self.observed) {
            return self.fail(Fatal::Query { errno: e.errno });
        }
        if self.observed.inconsistent {
            // Inconclusive: the view and the evidence stay as they were.
            self.repeat = Some(Millis(now.0.saturating_add(REPEAT_INTERVAL_MS)));
            let first = *self.first_inconclusive.get_or_insert(now);
            if now.0 >= first.0.saturating_add(PROTECTED_LAPSE_MS) {
                self.protected = false;
            }
        } else {
            self.repeat = None;
            self.first_inconclusive = None;
            self.view = view_of(&self.observed);
            self.protected = protects(&self.view, self.observed.table_flags);
            self.drift_detected = match self.target {
                // No table at startup, so nothing to compare with.
                Target::None if !self.startup.present => false,
                Target::None => !unchanged_since_startup(&self.startup, &self.observed),
                Target::Committed | Target::Failsafe(_) => !self.shape.matches(&self.observed),
            };
            if !self.drift_detected {
                self.pending = None;
                self.backoff_until = None;
            }
        }
        if !self.drift_detected || matches!(self.target, Target::None) {
            return;
        }

        let rate_limit = self
            .last_reapply
            .map(|at| Millis(at.0.saturating_add(REAPPLY_INTERVAL_MS)));
        if let Some(earliest) = rate_limit.max(self.backoff_until)
            && now < earliest
        {
            self.pending = Some(earliest);
            return;
        }
        self.reapply(now, target_ruleset);
    }

    /// When `service` next has something to do without an event.
    pub fn next_deadline(&self) -> Option<Millis> {
        if self.fatal.is_some() {
            None
        } else if self.read_due {
            Some(Millis(0))
        } else {
            match (self.pending, self.repeat) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            }
        }
    }

    /// Whether the helper may report `READY=1` (§4).
    pub fn ready(&self) -> bool {
        self.ready
    }

    pub fn fatal(&self) -> Option<Fatal> {
        self.fatal
    }

    pub fn kernel(&self) -> &K {
        &self.kernel
    }

    pub fn kernel_mut(&mut self) -> &mut K {
        &mut self.kernel
    }

    fn fail(&mut self, fatal: Fatal) {
        self.fatal = Some(fatal);
        self.pending = None;
        self.repeat = None;
    }

    /// Rebuilds the target and sends it again. `ruleset` is the committed one
    /// when the target is committed.
    fn reapply(&mut self, now: Millis, ruleset: Option<&RulesetView<'_>>) {
        let (sets, elements): (&[SetDecl], &[SetElement]) = match (self.target, ruleset) {
            (Target::Committed, Some(view)) => {
                self.plan.build_ruleset(&self.host, view);
                (view.sets, view.elements)
            }
            (Target::Failsafe(marker), _) => {
                self.plan.build_failsafe(&self.host, &marker);
                (&[], &[])
            }
            _ => return,
        };
        self.last_reapply = Some(now);
        match self.apply_plan(sets, elements) {
            Ok(()) => {
                self.accept(sets, elements);
                self.restore_count = self.restore_count.saturating_add(1);
            }
            Err(ApplyFailure::Refused { .. }) => {
                let until = Millis(now.0.saturating_add(self.backoff_ms));
                self.backoff_until = Some(until);
                self.pending = Some(until);
                self.backoff_ms = self.backoff_ms.saturating_mul(2).min(BACKOFF_MAX_MS);
            }
            Err(ApplyFailure::Ambiguous) => self.fail(Fatal::Ambiguous),
            Err(ApplyFailure::EventsLost { errno }) => self.fail(Fatal::EventsLost { errno }),
        }
    }

    /// Hands the plan that was just built to the kernel, unless it does not
    /// hold the whole table: that is a refusal with nothing sent (§25 The
    /// batch; ADR 0002 R8).
    fn apply_plan(
        &mut self,
        sets: &[SetDecl],
        elements: &[SetElement],
    ) -> Result<(), ApplyFailure> {
        if self.plan.is_incomplete() {
            return Err(ApplyFailure::Refused { errno: EMSGSIZE });
        }
        let result = self.kernel.apply(&Batch {
            plan: &self.plan,
            sets,
            elements,
        });
        // The one place where `Kernel::apply` returns: a read follows unless
        // the outcome is fatal (§42).
        if !matches!(
            result,
            Err(ApplyFailure::Ambiguous | ApplyFailure::EventsLost { .. })
        ) {
            self.read_due = true;
        }
        result
    }

    /// Sends the plan that was just built, for a request of the state machine.
    fn send(&mut self, sets: &[SetDecl], elements: &[SetElement]) -> Result<(), ApplyError> {
        match self.apply_plan(sets, elements) {
            Ok(()) => {
                self.accept(sets, elements);
                Ok(())
            }
            Err(ApplyFailure::Refused { errno }) => Err(ApplyError { errno }),
            Err(ApplyFailure::Ambiguous) => {
                self.fail(Fatal::Ambiguous);
                Err(ApplyError { errno: 0 })
            }
            Err(ApplyFailure::EventsLost { errno }) => {
                self.fail(Fatal::EventsLost { errno });
                Err(ApplyError { errno: 0 })
            }
        }
    }

    /// The kernel accepted the plan: the view and the comparison follow it in
    /// the same step (§42).
    fn accept(&mut self, sets: &[SetDecl], elements: &[SetElement]) {
        self.shape.record(&self.plan, sets, elements);
        let marker = *self.plan.marker();
        self.view = TableView {
            state: TableState::Present,
            generation: marker.generation,
            digest: marker.digest,
            failsafe_active: marker.failsafe,
        };
        self.protected = true;
        self.first_inconclusive = None;
        self.drift_detected = false;
        self.pending = None;
        self.backoff_until = None;
        self.backoff_ms = BACKOFF_FIRST_MS;
    }

    fn apply_ruleset(&mut self, ruleset: &RulesetView<'_>) -> Result<(), ApplyError> {
        if self.fatal.is_some() {
            return Err(ApplyError { errno: 0 });
        }
        self.plan.build_ruleset(&self.host, ruleset);
        self.send(ruleset.sets, ruleset.elements)?;
        self.committed = Some(Committed {
            generation: ruleset.header.generation,
            digest: ruleset.digest,
            mode: ruleset.header.mode,
        });
        self.target = Target::Committed;
        Ok(())
    }

    fn failsafe_active(&self) -> bool {
        match self.target {
            Target::None => self.view.failsafe_active,
            Target::Committed => false,
            Target::Failsafe(_) => true,
        }
    }

    /// The marker of the failsafe batch, from the first source that applies
    /// (§42 Failsafe batch).
    fn failsafe_marker(&self) -> Marker {
        let (generation, digest) = match (self.committed, self.target) {
            (Some(c), _) => (c.generation, c.digest),
            (None, Target::Failsafe(marker)) => return marker,
            (None, _) => (self.view.generation, self.view.digest),
        };
        Marker {
            generation,
            schema: HELPER_SCHEMA,
            mode: Mode::Enforce,
            failsafe: true,
            digest,
        }
    }
}

/// Has the kernel validate the full ENFORCE batch of the probe ruleset.
fn probe_features<K: Kernel>(host: &Host, kernel: &mut K) -> Result<(), InitError> {
    // Only a damaged constant could fail here; then nothing was probed.
    let ruleset = probe::ruleset().ok_or(InitError::Probe(ApplyFailure::Ambiguous))?;
    let view = RulesetView {
        header: ruleset.header,
        sets: &ruleset.sets,
        elements: &ruleset.elements,
        rules: &ruleset.rules,
        digest: ruleset.digest,
    };
    // Sized for the probe, whatever the configured limits are.
    let limits = Limits {
        max_sets: u32::from(ruleset.header.n_sets),
        max_set_elements: ruleset.header.n_elements,
        max_rules: ruleset.header.n_rules,
        max_icmp_types: 32,
    };
    let mut plan = Plan::new(limits, host);
    plan.build_ruleset(host, &view);
    // A partial batch would prove nothing about what was left out (ADR 0002
    // R8).
    if plan.is_incomplete() {
        return Err(InitError::Probe(ApplyFailure::Refused { errno: EMSGSIZE }));
    }
    kernel
        .probe(&Batch {
            plan: &plan,
            sets: view.sets,
            elements: view.elements,
        })
        .map_err(InitError::Probe)
}

impl<K: Kernel> Backend for NftBackend<K> {
    fn table(&mut self) -> TableView {
        TableView {
            failsafe_active: self.failsafe_active(),
            ..self.view
        }
    }

    fn commit(&mut self, ruleset: &RulesetView<'_>) -> Result<(), ApplyError> {
        self.apply_ruleset(ruleset)?;
        self.ready = true;
        Ok(())
    }

    fn startup_complete(&mut self, _reason: StartupReason) {
        self.ready = true;
    }

    fn failsafe_enter(&mut self) -> Result<(), ApplyError> {
        if self.fatal.is_some() {
            return Err(ApplyError { errno: 0 });
        }
        // A request of the peer is never a reason to exit (§19, §35; ADR 0002
        // R1).
        if !self.host.has_failsafe() {
            return Err(ApplyError { errno: EOPNOTSUPP });
        }
        let marker = self.failsafe_marker();
        self.plan.build_failsafe(&self.host, &marker);
        self.send(&[], &[])?;
        self.target = Target::Failsafe(marker);
        Ok(())
    }

    fn failsafe_leave(&mut self, committed: &RulesetView<'_>) -> Result<(), ApplyError> {
        self.apply_ruleset(committed)
    }

    fn status(&mut self) -> Status {
        let failsafe_active = self.failsafe_active();
        let enforcement_mode = if failsafe_active {
            Mode::Enforce as u8
        } else {
            self.committed.map_or(0, |c| c.mode as u8)
        };
        Status {
            active_generation: self.committed.map_or(0, |c| c.generation),
            enforcement_mode,
            table_state: self.view.state as u8,
            protected: self.protected,
            failsafe_active,
            restore_count: self.restore_count,
            drift_detected: self.drift_detected,
            foreign_base_chains: self.foreign_base_chains,
            kernel_generation: self.kernel_generation,
            ruleset_digest: self.committed.map_or([0; 32], |c| c.digest),
            helper_schema: HELPER_SCHEMA,
            format_version: FORMAT_VERSION,
            supported_features: SUPPORTED_FEATURES,
            max_sets: u16::try_from(self.limits.max_sets).unwrap_or(u16::MAX),
            max_set_elements: self.limits.max_set_elements,
            max_rules: self.limits.max_rules,
            max_icmp_types: self.limits.max_icmp_types,
        }
    }
}
