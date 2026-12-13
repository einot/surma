//! `NftBackend` against a fake `Kernel`: startup, the view, the batches, the
//! failsafe marker, status, drift and self-heal, and the fatal outcomes (spec
//! §19 "Startup and failsafe" and "Status", §25, §42; ADR 0002 sections 6, 8,
//! 9 and "Public API").

#![allow(
    dead_code,
    unused_imports,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use std::collections::VecDeque;

use common::*;
use surma_ipc::ruleset::{DEFAULT_LIMITS, Family, Limits, Mode, Prefix};
use surma_ipc::{ApplyError, Backend, StartupReason, Status, TableState};
use surma_nft::{
    ApplyFailure, BaseChain, Batch, CHAINS, ChainName, ConfigError, Events, Expr, Fatal, Hook,
    Host, InitError, Kernel, Marker, Millis, NftBackend, Observed, ObservedChain, ObservedSet,
    Plan, Policy, QueryError,
};

// ---------------------------------------------------------------------------
// Fake kernel
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Call {
    Generation,
    Probe,
    Apply,
    Read,
    Foreign,
    Drain,
}

/// What a batch held.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Applied {
    marker: Marker,
    input_policy: Option<Policy>,
    rows: Vec<Row>,
    sets: Vec<(u16, Family, String)>,
    elements: Vec<(u16, Prefix)>,
}

fn capture(batch: &Batch<'_>) -> Applied {
    Applied {
        marker: *batch.plan.marker(),
        input_policy: batch.plan.policy(ChainName::Input),
        rows: rows(batch.plan.rules()),
        sets: batch
            .sets
            .iter()
            .map(|s| (s.id, s.family, s.name().to_string()))
            .collect(),
        elements: batch
            .elements
            .iter()
            .map(|e| (e.set_id, e.prefix))
            .collect(),
    }
}

struct Fake {
    calls: Vec<Call>,
    generation: Result<u32, QueryError>,
    probe: Result<(), ApplyFailure>,
    /// Outcomes of the next `apply` calls; then `apply_default`.
    applies: VecDeque<Result<(), ApplyFailure>>,
    apply_default: Result<(), ApplyFailure>,
    /// The next reads; then `table`.
    reads: VecDeque<Result<Observed, QueryError>>,
    table: Result<Observed, QueryError>,
    foreign: Result<u16, QueryError>,
    events: VecDeque<Result<Events, QueryError>>,
    probed: Option<Applied>,
    applied: Vec<Applied>,
}

impl Fake {
    fn new(table: Observed) -> Fake {
        Fake {
            calls: Vec::new(),
            generation: Ok(77),
            probe: Ok(()),
            applies: VecDeque::new(),
            apply_default: Ok(()),
            reads: VecDeque::new(),
            table: Ok(table),
            foreign: Ok(3),
            events: VecDeque::new(),
            probed: None,
            applied: Vec::new(),
        }
    }
}

impl Kernel for Fake {
    fn generation(&mut self) -> Result<u32, QueryError> {
        self.calls.push(Call::Generation);
        self.generation
    }

    fn probe(&mut self, batch: &Batch<'_>) -> Result<(), ApplyFailure> {
        self.calls.push(Call::Probe);
        self.probed = Some(capture(batch));
        self.probe
    }

    fn apply(&mut self, batch: &Batch<'_>) -> Result<(), ApplyFailure> {
        self.calls.push(Call::Apply);
        self.applied.push(capture(batch));
        self.applies.pop_front().unwrap_or(self.apply_default)
    }

    fn read_table(&mut self, out: &mut Observed) -> Result<(), QueryError> {
        self.calls.push(Call::Read);
        let next = self.reads.pop_front().unwrap_or_else(|| self.table.clone());
        match next {
            Ok(observed) => {
                *out = observed;
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    fn foreign_base_chains(&mut self) -> Result<u16, QueryError> {
        self.calls.push(Call::Foreign);
        self.foreign
    }

    fn drain_events(&mut self) -> Result<Events, QueryError> {
        self.calls.push(Call::Drain);
        self.events.pop_front().unwrap_or_else(|| Ok(quiet()))
    }
}

fn quiet() -> Events {
    Events {
        surma_touched: false,
        foreign_chains_touched: false,
        overrun: false,
        generation: None,
    }
}

fn touched() -> Events {
    Events {
        surma_touched: true,
        ..quiet()
    }
}

fn refused(errno: u16) -> ApplyFailure {
    ApplyFailure::Refused { errno }
}

// ---------------------------------------------------------------------------
// Table shapes, written from spec §25
// ---------------------------------------------------------------------------

/// Rules per chain, in the order of `CHAINS`. With three controller addresses
/// and two ports, `input` has 19 rules and `output` 11.
const MINIMAL_COUNTS: [u32; 9] = [1, 1, 0, 0, 0, 0, 0, 19, 11];
const REFERENCE_COUNTS: [u32; 9] = [1, 4, 1, 2, 0, 5, 1, 19, 11];
/// Four failsafe prefixes after deduplication.
const FAILSAFE_COUNTS: [u32; 9] = [1, 4, 0, 0, 0, 0, 0, 19, 11];
/// The anonymous sets of the fixed parts: input rules 4, 5, 12 and 13.
const FIXED_ANONYMOUS: usize = 4;

const INPUT: usize = 7;
const OUTPUT: usize = 8;

fn observed(
    marker: &str,
    input: Policy,
    counts: [u32; 9],
    sets: &[(&str, u32)],
    anonymous: usize,
) -> Observed {
    let mut o = Observed::new();
    o.present = true;
    o.table_flags = 0;
    o.chains = CHAINS
        .iter()
        .zip(counts)
        .map(|(c, rules)| {
            let base = match c {
                ChainName::Input => Some(BaseChain {
                    hook: Hook::Input,
                    priority: 0,
                    policy: input,
                }),
                ChainName::Output => Some(BaseChain {
                    hook: Hook::Output,
                    priority: 0,
                    policy: Policy::Accept,
                }),
                _ => None,
            };
            ObservedChain {
                name: c.as_str().to_string(),
                base,
                rules,
            }
        })
        .collect();
    o.sets = sets
        .iter()
        .map(|(name, elements)| ObservedSet {
            name: (*name).to_string(),
            anonymous: false,
            elements: *elements,
        })
        .collect();
    for i in 0..anonymous {
        o.sets.push(ObservedSet {
            name: format!("__set{i}"),
            anonymous: true,
            elements: 0,
        });
    }
    o.meta_comments = vec![marker.as_bytes().to_vec()];
    o
}

/// A table with the given marker and the shape of `minimal`.
fn marked(marker: &str) -> Observed {
    observed(
        marker,
        Policy::Drop,
        MINIMAL_COUNTS,
        &[("p_mgmt_hosts_v4", 1)],
        FIXED_ANONYMOUS,
    )
}

fn minimal_marker() -> String {
    marker_text(42, 1, 'e', 0, &vector_digest("minimal"))
}

fn minimal_table() -> Observed {
    marked(&minimal_marker())
}

fn failsafe_table(generation: u64, digest: &[u8; 32]) -> Observed {
    observed(
        &marker_text(generation, 1, 'e', 1, digest),
        Policy::Drop,
        FAILSAFE_COUNTS,
        &[],
        FIXED_ANONYMOUS,
    )
}

fn absent() -> Observed {
    Observed::new()
}

// ---------------------------------------------------------------------------
// Backends
// ---------------------------------------------------------------------------

type B = NftBackend<Fake>;

fn start_with(kernel: Fake) -> B {
    NftBackend::new(host(), DEFAULT_LIMITS, kernel).unwrap()
}

fn start(table: Observed) -> B {
    start_with(Fake::new(table))
}

/// Started over no table, `minimal` committed, and the kernel showing what that
/// batch built.
fn committed_minimal() -> (B, Rs) {
    let mut b = start(absent());
    let rs = Rs::vector("minimal");
    b.commit(&rs.view()).unwrap();
    b.kernel_mut().table = Ok(minimal_table());
    (b, rs)
}

fn count(b: &B, call: Call) -> usize {
    b.kernel().calls.iter().filter(|c| **c == call).count()
}

fn applies(b: &B) -> usize {
    b.kernel().applied.len()
}

fn last_applied(b: &B) -> &Applied {
    b.kernel().applied.last().expect("a batch was applied")
}

/// One event about Surma's table, then `service`.
fn notify(b: &mut B, now: u64, committed: Option<&Rs>) {
    b.kernel_mut().events.push_back(Ok(touched()));
    tick(b, now, committed);
}

/// `service` with whatever events are queued.
fn tick(b: &mut B, now: u64, committed: Option<&Rs>) {
    let view = committed.map(Rs::view);
    b.service(Millis(now), view.as_ref());
}

fn view_of(b: &mut B) -> (TableState, u64, [u8; 32], bool) {
    let t = b.table();
    (t.state, t.generation, t.digest, t.failsafe_active)
}

/// The Status of a helper that has just started over no table.
fn fresh_status() -> Status {
    Status {
        active_generation: 0,
        enforcement_mode: 0,
        table_state: 2,
        protected: false,
        failsafe_active: false,
        restore_count: 0,
        drift_detected: false,
        foreign_base_chains: 3,
        kernel_generation: 77,
        ruleset_digest: [0; 32],
        helper_schema: 1,
        format_version: 1,
        supported_features: 0,
        max_sets: 1024,
        max_set_elements: 65536,
        max_rules: 4096,
    }
}

fn outdated_marker() -> String {
    marker_text(9, 2, 'a', 0, &[0x59; 32])
}

// ---------------------------------------------------------------------------
// Initialization
// ---------------------------------------------------------------------------

#[test]
fn new_reads_generation_probes_reads_the_table_and_counts_chains() {
    let b = start(absent());
    assert_eq!(
        b.kernel().calls,
        [Call::Generation, Call::Probe, Call::Read, Call::Foreign]
    );
    assert_eq!(b.fatal(), None);
    assert_eq!(b.next_deadline(), None);
}

/// Spec §25 Kernel features, ADR 0002 revision R4: the full ENFORCE batch of
/// the reference ruleset with one TCP REJECT record appended, a copy of
/// `sctp-reject` labelled `probe-tcp-reset`.
#[test]
fn the_probe_is_the_reference_ruleset_with_a_tcp_reject_appended() {
    let b = start(absent());
    let rs = Rs::vector("reference");
    let h = host();
    let mut plan = Plan::new(DEFAULT_LIMITS, &h);
    plan.build_ruleset(&h, &rs.view());
    let reference = rows(plan.rules());

    let probed = b.kernel().probed.as_ref().unwrap();
    assert_eq!(probed.marker.mode, Mode::Enforce);
    assert_eq!(probed.input_policy, Some(Policy::Drop));
    assert_eq!(probed.sets.len(), 5);
    assert_eq!(probed.elements.len(), 8);
    assert_eq!(applies(&b), 0, "the probe is not an apply");

    let mut others = probed.rows.clone();
    let at = others
        .iter()
        .position(|r| {
            r.2.as_deref()
                .is_some_and(|c| c.starts_with("probe-tcp-reset "))
        })
        .expect("the appended record");
    let added = others.remove(at);
    // All but the marker rule, whose digest is the probe ruleset's own.
    assert_eq!(others[1..], reference[1..]);

    let (chain, exprs, _) = reference[at - 1].clone();
    assert_eq!(
        reference[at - 1].2.as_deref(),
        Some("sctp-reject c5a1e9d7b3f20864")
    );
    let exprs: Vec<X> = exprs
        .into_iter()
        .map(|x| match x {
            X::E(Expr::L4proto(132)) => X::E(Expr::L4proto(6)),
            X::E(Expr::RejectPortUnreachable) => X::E(Expr::RejectTcpReset),
            other => other,
        })
        .collect();
    assert_eq!((added.0, added.1), (chain, exprs));
}

fn full_length(prefix: &Prefix) -> bool {
    prefix.len
        == match prefix.family {
            Family::Ipv4 => 32,
            Family::Ipv6 => 128,
        }
}

fn type_count(types: &[u8; 32]) -> u32 {
    types.iter().map(|b| b.count_ones()).sum()
}

/// The form of spec §25 Kernel features that an expression is.
fn form(x: &X) -> &'static str {
    let X::E(e) = x else {
        return "Log";
    };
    match e {
        Expr::Nfproto(_) => "Nfproto",
        Expr::L4proto(_) => "L4proto",
        Expr::Addr { prefix, .. } if full_length(prefix) => "Addr, full length",
        Expr::Addr { .. } => "Addr, shorter",
        Expr::AddrInSet {
            family: Family::Ipv4,
            ..
        } => "AddrInSet, IPv4",
        Expr::AddrInSet {
            family: Family::Ipv6,
            ..
        } => "AddrInSet, IPv6",
        Expr::Port { first, last, .. } if first == last => "Port, one value",
        Expr::Port { .. } => "Port, range",
        Expr::IcmpType { types } if type_count(types) == 1 => "IcmpType, one",
        Expr::IcmpType { .. } => "IcmpType, several",
        Expr::Hoplimit(_) => "Hoplimit",
        Expr::CtState(_) => "CtState",
        Expr::Iif(_) => "Iif",
        Expr::Oif(_) => "Oif",
        Expr::SkUid(_) => "SkUid",
        Expr::Counter => "Counter",
        Expr::Limit => "Limit",
        // Already compared by text, so never here.
        Expr::Log(_) => "Log",
        Expr::Accept => "Accept",
        Expr::Drop => "Drop",
        Expr::Jump(_) => "Jump",
        Expr::RejectTcpReset => "RejectTcpReset",
        Expr::RejectPortUnreachable => "RejectPortUnreachable",
    }
}

const FORMS: [&str; 23] = [
    "Nfproto",
    "L4proto",
    "Addr, full length",
    "Addr, shorter",
    "AddrInSet, IPv4",
    "AddrInSet, IPv6",
    "Port, one value",
    "Port, range",
    "IcmpType, one",
    "IcmpType, several",
    "Hoplimit",
    "CtState",
    "Iif",
    "Oif",
    "SkUid",
    "Counter",
    "Limit",
    "Log",
    "Accept",
    "Drop",
    "Jump",
    "RejectTcpReset",
    "RejectPortUnreachable",
];

/// Revision R4: the probe asks the kernel for everything the helper can.
#[test]
fn the_probe_holds_every_expression_in_every_form() {
    let b = start(absent());
    let probed = b.kernel().probed.as_ref().unwrap();
    assert!(!probed.sets.is_empty());
    assert!(!probed.elements.is_empty());

    let held: Vec<&str> = probed.rows.iter().flat_map(|r| &r.1).map(form).collect();
    let missing: Vec<&str> = FORMS
        .into_iter()
        .filter(|name| !held.contains(name))
        .collect();
    assert!(missing.is_empty(), "the probe lacks {missing:?}");
}

fn init_error(kernel: Fake) -> Option<InitError> {
    NftBackend::new(host(), DEFAULT_LIMITS, kernel).err()
}

#[test]
fn any_failure_at_initialization_is_an_init_error() {
    let mut k = Fake::new(absent());
    k.generation = Err(QueryError { errno: 5 });
    assert_eq!(init_error(k), Some(InitError::Query { errno: 5 }));

    let mut k = Fake::new(absent());
    k.probe = Err(refused(95));
    assert_eq!(init_error(k), Some(InitError::Probe(refused(95))));

    let mut k = Fake::new(absent());
    k.probe = Err(ApplyFailure::Ambiguous);
    assert_eq!(
        init_error(k),
        Some(InitError::Probe(ApplyFailure::Ambiguous))
    );

    let mut k = Fake::new(absent());
    k.table = Err(QueryError { errno: 11 });
    assert_eq!(init_error(k), Some(InitError::Query { errno: 11 }));

    let mut k = Fake::new(absent());
    k.foreign = Err(QueryError { errno: 12 });
    assert_eq!(init_error(k), Some(InitError::Query { errno: 12 }));
}

fn inconsistent(mut o: Observed) -> Observed {
    o.inconsistent = true;
    o
}

#[test]
fn an_inconsistent_startup_read_is_repeated_up_to_four_reads() {
    for bad in 1..=3 {
        let mut k = Fake::new(minimal_table());
        for _ in 0..bad {
            k.reads.push_back(Ok(inconsistent(absent())));
        }
        let b = start_with(k);
        assert_eq!(count(&b, Call::Read), bad + 1);
        assert!(b.ready(), "the consistent read counts");
        assert_eq!(count(&b, Call::Probe), 1);
    }
}

/// ADR 0002 assumption 17: an unreadable marker would admit any signed ruleset,
/// so this is an error, not a classification.
#[test]
fn a_startup_read_that_stays_inconsistent_is_an_error() {
    let mut k = Fake::new(inconsistent(minimal_table()));
    k.reads = (0..4).map(|_| Ok(inconsistent(minimal_table()))).collect();
    assert_eq!(init_error(k), Some(InitError::Query { errno: 0 }));

    // A fifth read would have been consistent; it is never made.
    let mut k = Fake::new(minimal_table());
    k.reads = (0..4).map(|_| Ok(inconsistent(minimal_table()))).collect();
    assert_eq!(init_error(k), Some(InitError::Query { errno: 0 }));
}

#[test]
fn more_than_65535_sets_cannot_be_configured() {
    let limits = |max_sets| Limits {
        max_sets,
        max_set_elements: 65536,
        max_rules: 4096,
    };
    assert_eq!(
        NftBackend::new(host(), limits(65536), Fake::new(absent())).err(),
        Some(InitError::Config(ConfigError::LimitsTooLarge))
    );
    assert!(NftBackend::new(host(), limits(65535), Fake::new(absent())).is_ok());
}

// ---------------------------------------------------------------------------
// The initial view
// ---------------------------------------------------------------------------

#[test]
fn an_absent_table_is_viewed_as_absent() {
    let mut b = start(absent());
    let t = b.table();
    assert_eq!(t.state, TableState::Absent);
    assert_eq!(t.generation, 0);
    assert!(!t.failsafe_active);
}

#[test]
fn a_current_schema_marker_is_viewed_as_present_with_its_values() {
    for (failsafe, flag) in [(0, false), (1, true)] {
        let mut b = start(marked(&marker_text(7, 1, 'a', failsafe, &[0x31; 32])));
        assert_eq!(view_of(&mut b), (TableState::Present, 7, [0x31; 32], flag));
    }
}

#[test]
fn another_schema_is_viewed_as_outdated_with_the_marker_values() {
    for (failsafe, flag) in [(0, false), (1, true)] {
        let text = format!(
            "{} later=field",
            marker_text(9, 2, 'e', failsafe, &[0x59; 32])
        );
        let mut b = start(marked(&text));
        assert_eq!(
            view_of(&mut b),
            (TableState::SchemaOutdated, 9, [0x59; 32], flag)
        );
    }
}

fn unreadable_tables() -> Vec<(&'static str, Observed)> {
    let good = marker_text(7, 1, 'e', 1, &[0x31; 32]);
    let mut none = marked(&good);
    none.meta_comments.clear();
    let mut two = marked(&good);
    two.meta_comments.push(good.as_bytes().to_vec());
    vec![
        ("no comment", none),
        ("two comments", two),
        ("another text", marked("hello")),
        ("trailing field", marked(&format!("{good} x=1"))),
        ("trailing NUL", marked(&format!("{good}\0"))),
    ]
}

/// Spec §42 Table marker: schema-outdated with generation 0.
#[test]
fn any_other_present_table_is_outdated_with_generation_zero() {
    for (name, table) in unreadable_tables() {
        let mut b = start(table);
        assert_eq!(
            view_of(&mut b),
            (TableState::SchemaOutdated, 0, [0; 32], false),
            "{name}"
        );
        assert!(!b.ready(), "{name}");
        assert!(!b.status().protected, "{name}");
    }
}

// ---------------------------------------------------------------------------
// Readiness and protected
// ---------------------------------------------------------------------------

#[test]
fn only_a_current_schema_table_is_ready_and_protected_at_startup() {
    for (table, expected) in [
        (absent(), false),
        (marked(&outdated_marker()), false),
        (marked("garbage"), false),
        (minimal_table(), true),
    ] {
        let mut b = start(table);
        assert_eq!(b.ready(), expected);
        assert_eq!(b.status().protected, expected);
    }
}

#[test]
fn a_successful_commit_makes_the_helper_ready_and_protected() {
    let mut b = start(absent());
    b.commit(&Rs::vector("minimal").view()).unwrap();
    assert!(b.ready());
    assert!(b.status().protected);
}

#[test]
fn a_refused_commit_makes_nothing_ready_or_protected() {
    let mut b = start(absent());
    b.kernel_mut().apply_default = Err(refused(1));
    assert!(b.commit(&Rs::vector("minimal").view()).is_err());
    assert!(!b.ready());
    assert!(!b.status().protected);
}

#[test]
fn startup_complete_makes_ready_but_not_protected() {
    for reason in [StartupReason::NoRuleset, StartupReason::RulesetInvalid] {
        let mut b = start(absent());
        b.startup_complete(reason);
        assert!(b.ready());
        assert!(!b.status().protected);
    }
}

/// Spec §19: a failsafe batch alone does not make the helper ready.
#[test]
fn a_failsafe_batch_protects_but_does_not_make_ready() {
    let mut b = start(absent());
    b.failsafe_enter().unwrap();
    assert!(!b.ready());
    assert!(b.status().protected);
}

#[test]
fn table_status_and_startup_complete_make_no_kernel_call() {
    let mut b = start(absent());
    let before = b.kernel().calls.len();
    let _ = b.table();
    let _ = b.status();
    b.startup_complete(StartupReason::NoRuleset);
    assert_eq!(b.kernel().calls.len(), before);
}

// ---------------------------------------------------------------------------
// Commit, failsafe_enter, failsafe_leave
// ---------------------------------------------------------------------------

#[test]
fn commit_applies_the_plan_sets_and_elements_once() {
    let mut b = start(absent());
    let rs = Rs::vector("reference");
    let h = host();
    let mut plan = Plan::new(DEFAULT_LIMITS, &h);
    plan.build_ruleset(&h, &rs.view());

    assert_eq!(b.commit(&rs.view()), Ok(()));
    assert_eq!(applies(&b), 1);
    let a = last_applied(&b);
    assert_eq!(a.marker, *plan.marker());
    assert_eq!(a.rows, rows(plan.rules()));
    let sets: Vec<(u16, Family, String)> = rs
        .sets
        .iter()
        .map(|s| (s.id, s.family, s.name().to_string()))
        .collect();
    assert_eq!(a.sets, sets);
    let elements: Vec<(u16, Prefix)> = rs.elements.iter().map(|e| (e.set_id, e.prefix)).collect();
    assert_eq!(a.elements, elements);

    assert_eq!(
        view_of(&mut b),
        (TableState::Present, 42, vector_digest("reference"), false)
    );
    assert_eq!(b.fatal(), None);
}

#[test]
fn the_failsafe_batch_has_no_sets_or_elements() {
    let mut b = start(absent());
    b.commit(&Rs::vector("reference").view()).unwrap();
    assert_eq!(b.failsafe_enter(), Ok(()));
    assert_eq!(applies(&b), 2);
    let a = last_applied(&b);
    assert!(a.sets.is_empty());
    assert!(a.elements.is_empty());
    assert!(a.marker.failsafe);
    assert_eq!(a.input_policy, Some(Policy::Drop));
}

#[test]
fn a_refused_batch_changes_nothing() {
    let mut b = start(absent());
    let minimal = Rs::vector("minimal");
    b.commit(&minimal.view()).unwrap();

    // A refused commit.
    let view = view_of(&mut b);
    let status = b.status();
    b.kernel_mut().applies.push_back(Err(refused(17)));
    assert_eq!(
        b.commit(&Rs::vector("audit_mode").view()),
        Err(ApplyError { errno: 17 })
    );
    assert_eq!(view_of(&mut b), view);
    assert_eq!(b.status(), status);

    // A refused failsafe_enter.
    b.kernel_mut().applies.push_back(Err(refused(1)));
    assert_eq!(b.failsafe_enter(), Err(ApplyError { errno: 1 }));
    assert_eq!(view_of(&mut b), view);
    assert_eq!(b.status(), status);

    // A refused failsafe_leave.
    b.failsafe_enter().unwrap();
    let view = view_of(&mut b);
    let status = b.status();
    b.kernel_mut().applies.push_back(Err(refused(95)));
    assert_eq!(
        b.failsafe_leave(&minimal.view()),
        Err(ApplyError { errno: 95 })
    );
    assert_eq!(view_of(&mut b), view);
    assert_eq!(b.status(), status);
    assert_eq!(b.fatal(), None);
    assert_eq!(applies(&b), 5, "each call applied once");
}

/// Spec §25: an ambiguous outcome is a broken invariant; nothing more is sent.
#[test]
fn an_ambiguous_outcome_is_fatal_in_every_batch_method() {
    let rs = Rs::vector("minimal");
    for method in 0..3 {
        let mut b = start(absent());
        if method == 2 {
            b.commit(&rs.view()).unwrap();
            b.failsafe_enter().unwrap();
        }
        let view = view_of(&mut b);
        b.kernel_mut()
            .applies
            .push_back(Err(ApplyFailure::Ambiguous));
        let result = match method {
            0 => b.commit(&rs.view()),
            1 => b.failsafe_enter(),
            _ => b.failsafe_leave(&rs.view()),
        };
        assert_eq!(result, Err(ApplyError { errno: 0 }), "method {method}");
        assert_eq!(b.fatal(), Some(Fatal::Ambiguous));
        assert_eq!(view_of(&mut b), view);

        let sent = applies(&b);
        assert_eq!(b.commit(&rs.view()), Err(ApplyError { errno: 0 }));
        assert_eq!(b.failsafe_enter(), Err(ApplyError { errno: 0 }));
        assert_eq!(b.failsafe_leave(&rs.view()), Err(ApplyError { errno: 0 }));
        b.kernel_mut().table = Ok(absent());
        notify(&mut b, 10_000, Some(&rs));
        assert_eq!(
            applies(&b),
            sent,
            "nothing is applied after a fatal outcome"
        );
        assert_eq!(b.fatal(), Some(Fatal::Ambiguous));
    }
}

/// Spec §19, ADR 0002 revision R1: a request from the peer is never a reason
/// to exit.
#[test]
fn failsafe_enter_without_a_policy_is_refused_and_not_fatal() {
    let mut cfg = host_config();
    cfg.failsafe_ssh_from = None;
    let h = Host::new(cfg).unwrap();
    let mut b = NftBackend::new(h, DEFAULT_LIMITS, Fake::new(absent())).unwrap();
    let view = view_of(&mut b);
    let status = b.status();
    let calls = b.kernel().calls.len();

    // EOPNOTSUPP.
    assert_eq!(b.failsafe_enter(), Err(ApplyError { errno: 95 }));
    assert_eq!(b.kernel().calls.len(), calls);
    assert_eq!(b.fatal(), None);
    assert_eq!(view_of(&mut b), view);
    assert_eq!(b.status(), status);

    assert_eq!(b.commit(&Rs::vector("minimal").view()), Ok(()));
    assert_eq!(applies(&b), 1);
}

/// Spec §25 The batch, ADR 0002 revision R8: an incomplete plan never reaches
/// the kernel.
#[test]
fn a_ruleset_beyond_the_limits_is_refused_without_a_kernel_call() {
    let limits = Limits {
        max_sets: 1,
        max_set_elements: 1,
        max_rules: 1,
    };
    let mut b = NftBackend::new(host(), limits, Fake::new(absent())).unwrap();
    let view = view_of(&mut b);
    let status = b.status();
    let calls = b.kernel().calls.len();

    // EMSGSIZE.
    assert_eq!(
        b.commit(&Rs::vector("reference").view()),
        Err(ApplyError { errno: 90 })
    );
    assert_eq!(applies(&b), 0);
    assert_eq!(b.kernel().calls.len(), calls);
    assert_eq!(b.fatal(), None);
    assert_eq!(view_of(&mut b), view);
    assert_eq!(b.status(), status);
}

#[test]
fn failsafe_leave_applies_the_committed_ruleset_in_its_mode() {
    let mut b = start(absent());
    let rs = Rs::vector("audit_mode");
    b.commit(&rs.view()).unwrap();
    let committed = last_applied(&b).clone();
    b.failsafe_enter().unwrap();
    assert_eq!(last_applied(&b).input_policy, Some(Policy::Drop));

    assert_eq!(b.failsafe_leave(&rs.view()), Ok(()));
    assert_eq!(applies(&b), 3);
    assert_eq!(*last_applied(&b), committed);
    assert_eq!(
        last_applied(&b).marker,
        Marker {
            generation: 43,
            schema: 1,
            mode: Mode::Audit,
            failsafe: false,
            digest: vector_digest("audit_mode"),
        }
    );
    assert_eq!(last_applied(&b).input_policy, Some(Policy::Accept));
    assert!(!b.table().failsafe_active);
}

// ---------------------------------------------------------------------------
// The failsafe marker (spec §42 Failsafe batch)
// ---------------------------------------------------------------------------

fn failsafe_marker(generation: u64, digest: [u8; 32]) -> Marker {
    Marker {
        generation,
        schema: 1,
        mode: Mode::Enforce,
        failsafe: true,
        digest,
    }
}

fn entered_marker(b: &mut B) -> Marker {
    b.failsafe_enter().unwrap();
    last_applied(b).marker
}

/// Source 1: the committed ruleset, whatever the table's marker was.
#[test]
fn failsafe_marker_from_the_committed_ruleset() {
    let mut b = start(marked(&marker_text(999, 1, 'e', 0, &[0x31; 32])));
    let rs = Rs::vector("audit_mode");
    b.commit(&rs.view()).unwrap();
    let want = failsafe_marker(43, vector_digest("audit_mode"));
    assert_eq!(entered_marker(&mut b), want);
    // The committed ruleset still decides while the failsafe is the target.
    assert_eq!(entered_marker(&mut b), want);
}

/// Source 2: the failsafe target's marker again, not the view's.
#[test]
fn failsafe_marker_from_the_failsafe_target() {
    let mut b = start(marked(&marker_text(7, 1, 'e', 0, &[0x31; 32])));
    let want = failsafe_marker(7, [0x31; 32]);
    assert_eq!(entered_marker(&mut b), want);

    // Another tool writes another marker and the restore is refused, so the
    // view shows the other marker.
    b.kernel_mut().table = Ok(marked(&marker_text(500, 1, 'e', 0, &[0x77; 32])));
    b.kernel_mut().applies.push_back(Err(refused(1)));
    notify(&mut b, 10_000, None);
    assert_eq!(b.table().generation, 500);

    assert_eq!(entered_marker(&mut b), want);
}

/// Source 3: a present table's generation and digest, always as ENFORCE.
#[test]
fn failsafe_marker_from_a_present_table() {
    let mut b = start(marked(&marker_text(7, 1, 'a', 0, &[0x31; 32])));
    assert_eq!(entered_marker(&mut b), failsafe_marker(7, [0x31; 32]));
}

/// Source 3: a readable marker of an earlier or later helper.
#[test]
fn failsafe_marker_from_a_readable_outdated_table() {
    let mut b = start(marked(&outdated_marker()));
    assert_eq!(entered_marker(&mut b), failsafe_marker(9, [0x59; 32]));
}

#[test]
fn failsafe_marker_over_an_absent_table_is_zero() {
    let mut b = start(absent());
    assert_eq!(entered_marker(&mut b), failsafe_marker(0, [0; 32]));
    assert_eq!(entered_marker(&mut b), failsafe_marker(0, [0; 32]));
}

#[test]
fn failsafe_marker_over_an_unreadable_table_is_zero() {
    for (name, table) in unreadable_tables() {
        let mut b = start(table);
        assert_eq!(
            entered_marker(&mut b),
            failsafe_marker(0, [0; 32]),
            "{name}"
        );
    }
}

/// The view is updated by events, and source 3 reads it.
#[test]
fn failsafe_marker_from_a_table_seen_after_startup() {
    let mut b = start(absent());
    b.kernel_mut().table = Ok(marked(&marker_text(12, 1, 'e', 0, &[0x12; 32])));
    notify(&mut b, 10_000, None);
    assert_eq!(entered_marker(&mut b), failsafe_marker(12, [0x12; 32]));
}

// ---------------------------------------------------------------------------
// The failsafe flag of the view
// ---------------------------------------------------------------------------

#[test]
fn the_failsafe_flag_follows_the_target() {
    let mut b = start(marked(&marker_text(7, 1, 'e', 1, &[0x31; 32])));
    assert!(b.table().failsafe_active, "no target: the startup marker");

    let rs = Rs::vector("minimal");
    b.commit(&rs.view()).unwrap();
    assert!(!b.table().failsafe_active);
    b.failsafe_enter().unwrap();
    assert!(b.table().failsafe_active);
    b.failsafe_leave(&rs.view()).unwrap();
    assert!(!b.table().failsafe_active);
}

#[test]
fn another_tool_does_not_change_the_failsafe_flag() {
    let mut b = start(absent());
    b.failsafe_enter().unwrap();
    b.kernel_mut().table = Ok(absent());
    b.kernel_mut().apply_default = Err(refused(1));
    notify(&mut b, 10_000, None);
    assert_eq!(b.table().state, TableState::Absent);
    assert!(b.table().failsafe_active);

    let (mut b, rs) = committed_minimal();
    b.kernel_mut().table = Ok(failsafe_table(42, &vector_digest("minimal")));
    b.kernel_mut().apply_default = Err(refused(1));
    notify(&mut b, 10_000, Some(&rs));
    assert!(!b.table().failsafe_active);
}

// ---------------------------------------------------------------------------
// Status (spec §19 Status)
// ---------------------------------------------------------------------------

#[test]
fn status_of_a_helper_started_over_no_table() {
    let mut b = start(absent());
    assert_eq!(b.status(), fresh_status());
}

/// The ruleset fields stay 0 whatever the marker records.
#[test]
fn status_at_startup_over_each_kind_of_table() {
    let present = Status {
        table_state: 1,
        protected: true,
        ..fresh_status()
    };
    let mut b = start(marked(&marker_text(7, 1, 'a', 0, &[0x31; 32])));
    assert_eq!(b.status(), present);

    let mut b = start(marked(&marker_text(7, 1, 'a', 1, &[0x31; 32])));
    assert_eq!(
        b.status(),
        Status {
            enforcement_mode: 1,
            failsafe_active: true,
            ..present
        }
    );

    let outdated = Status {
        table_state: 3,
        ..fresh_status()
    };
    let mut b = start(marked(&outdated_marker()));
    assert_eq!(b.status(), outdated);
    let mut b = start(marked("garbage"));
    assert_eq!(b.status(), outdated);
}

#[test]
fn status_after_each_batch() {
    let mut b = start(absent());
    let minimal = Rs::vector("minimal");
    let audit = Rs::vector("audit_mode");

    b.commit(&minimal.view()).unwrap();
    let after_minimal = Status {
        active_generation: 42,
        enforcement_mode: 1,
        table_state: 1,
        protected: true,
        ruleset_digest: vector_digest("minimal"),
        ..fresh_status()
    };
    assert_eq!(b.status(), after_minimal);

    b.commit(&audit.view()).unwrap();
    let after_audit = Status {
        active_generation: 43,
        enforcement_mode: 2,
        ruleset_digest: vector_digest("audit_mode"),
        ..after_minimal
    };
    assert_eq!(b.status(), after_audit);

    b.failsafe_enter().unwrap();
    assert_eq!(
        b.status(),
        Status {
            enforcement_mode: 1,
            failsafe_active: true,
            ..after_audit
        }
    );

    b.failsafe_leave(&audit.view()).unwrap();
    assert_eq!(b.status(), after_audit);
}

#[test]
fn status_of_a_failsafe_without_a_committed_ruleset() {
    let mut b = start(absent());
    b.failsafe_enter().unwrap();
    assert_eq!(
        b.status(),
        Status {
            enforcement_mode: 1,
            table_state: 1,
            protected: true,
            failsafe_active: true,
            ..fresh_status()
        }
    );
}

#[test]
fn status_reports_the_configured_limits() {
    let limits = Limits {
        max_sets: 16,
        max_set_elements: 32,
        max_rules: 48,
    };
    let mut b = NftBackend::new(host(), limits, Fake::new(absent())).unwrap();
    let s = b.status();
    assert_eq!((s.max_sets, s.max_set_elements, s.max_rules), (16, 32, 48));
}

// ---------------------------------------------------------------------------
// service: what it reads
// ---------------------------------------------------------------------------

/// The kernel calls one `service` makes: (drain, foreign, read).
fn service_calls(events: Events) -> (usize, usize, usize) {
    let (mut b, rs) = committed_minimal();
    b.kernel_mut().calls.clear();
    b.kernel_mut().events.push_back(Ok(events));
    tick(&mut b, 10_000, Some(&rs));
    assert_eq!(applies(&b), 1, "nothing to restore");
    assert_eq!(b.fatal(), None);
    (
        count(&b, Call::Drain),
        count(&b, Call::Foreign),
        count(&b, Call::Read),
    )
}

#[test]
fn service_reads_only_what_the_events_call_for() {
    assert_eq!(service_calls(quiet()), (1, 0, 0));
    assert_eq!(service_calls(touched()), (1, 0, 1));
    let foreign = Events {
        foreign_chains_touched: true,
        ..quiet()
    };
    assert_eq!(service_calls(foreign), (1, 1, 0));
    let overrun = Events {
        overrun: true,
        ..quiet()
    };
    assert_eq!(service_calls(overrun), (1, 1, 1));
    let generation = Events {
        generation: Some(5),
        ..quiet()
    };
    assert_eq!(service_calls(generation), (1, 0, 0));
}

#[test]
fn service_keeps_the_foreign_chain_count_and_the_generation() {
    let (mut b, rs) = committed_minimal();
    b.kernel_mut().foreign = Ok(5);
    b.kernel_mut().events.push_back(Ok(Events {
        foreign_chains_touched: true,
        generation: Some(78),
        ..quiet()
    }));
    tick(&mut b, 10_000, Some(&rs));
    let s = b.status();
    assert_eq!(s.foreign_base_chains, 5);
    assert_eq!(s.kernel_generation, 78);
}

#[test]
fn lost_events_lead_to_a_restore() {
    let (mut b, rs) = committed_minimal();
    b.kernel_mut().table = Ok(absent());
    b.kernel_mut().events.push_back(Ok(Events {
        overrun: true,
        ..quiet()
    }));
    tick(&mut b, 10_000, Some(&rs));
    assert_eq!(applies(&b), 2);
    assert_eq!(b.status().restore_count, 1);
}

// ---------------------------------------------------------------------------
// Drift (spec §42, Milestone 1a comparison)
// ---------------------------------------------------------------------------

/// The same table in any order, with other anonymous set names.
#[test]
fn the_table_as_built_is_not_drift_in_any_order() {
    let (mut b, rs) = committed_minimal();
    let mut table = minimal_table();
    table.chains.reverse();
    table.sets.reverse();
    for (i, set) in table.sets.iter_mut().filter(|s| s.anonymous).enumerate() {
        set.name = format!("__set{}", 100 + i);
    }
    b.kernel_mut().table = Ok(table);
    notify(&mut b, 10_000, Some(&rs));
    assert_eq!(count(&b, Call::Read), 2, "startup and this check");
    assert_eq!(applies(&b), 1);
    assert!(!b.status().drift_detected);
    assert_eq!(b.next_deadline(), None);
}

type Change = (&'static str, fn(&mut Observed));

fn changes() -> Vec<Change> {
    vec![
        ("table deleted", |o: &mut Observed| *o = Observed::new()),
        ("dormant table", |o: &mut Observed| o.table_flags = 1),
        ("input policy accept", |o: &mut Observed| {
            o.chains[INPUT].base.as_mut().unwrap().policy = Policy::Accept;
        }),
        ("output policy drop", |o: &mut Observed| {
            o.chains[OUTPUT].base.as_mut().unwrap().policy = Policy::Drop;
        }),
        ("input priority", |o: &mut Observed| {
            o.chains[INPUT].base.as_mut().unwrap().priority = 10;
        }),
        ("input hook", |o: &mut Observed| {
            o.chains[INPUT].base.as_mut().unwrap().hook = Hook::Other(2);
        }),
        ("input no longer a base chain", |o: &mut Observed| {
            o.chains[INPUT].base = None;
        }),
        (
            "a layer chain turned into a base chain",
            |o: &mut Observed| {
                o.chains[1].base = Some(BaseChain {
                    hook: Hook::Input,
                    priority: 0,
                    policy: Policy::Accept,
                });
            },
        ),
        ("a rule added", |o: &mut Observed| o.chains[1].rules += 1),
        ("a rule removed", |o: &mut Observed| {
            o.chains[INPUT].rules -= 1;
        }),
        ("a rule in an empty chain", |o: &mut Observed| {
            o.chains[5].rules = 1;
        }),
        ("a chain added", |o: &mut Observed| {
            o.chains.push(ObservedChain {
                name: "extra".to_string(),
                base: None,
                rules: 0,
            });
        }),
        ("a chain removed", |o: &mut Observed| {
            o.chains.remove(4);
        }),
        ("a chain renamed", |o: &mut Observed| {
            o.chains[4].name = "other".to_string();
        }),
        ("marker removed", |o: &mut Observed| o.meta_comments.clear()),
        ("marker doubled", |o: &mut Observed| {
            let m = o.meta_comments[0].clone();
            o.meta_comments.push(m);
        }),
        ("marker altered", |o: &mut Observed| {
            o.meta_comments[0] = marker_text(43, 1, 'e', 0, &[0; 32]).into_bytes();
        }),
        ("an interval added", |o: &mut Observed| {
            o.sets[0].elements = 2
        }),
        ("an interval removed", |o: &mut Observed| {
            o.sets[0].elements = 0;
        }),
        ("a named set renamed", |o: &mut Observed| {
            o.sets[0].name = "other".to_string();
        }),
        ("a named set removed", |o: &mut Observed| {
            o.sets.remove(0);
        }),
        ("a named set added", |o: &mut Observed| {
            o.sets.push(ObservedSet {
                name: "extra".to_string(),
                anonymous: false,
                elements: 1,
            });
        }),
        ("an anonymous set removed", |o: &mut Observed| {
            o.sets.pop();
        }),
        ("an anonymous set added", |o: &mut Observed| {
            o.sets.push(ObservedSet {
                name: "__set9".to_string(),
                anonymous: true,
                elements: 0,
            });
        }),
    ]
}

/// Each compared property: a difference is reported and restored.
#[test]
fn every_compared_property_is_checked() {
    for (name, change) in changes() {
        let (mut b, rs) = committed_minimal();
        let mut table = minimal_table();
        change(&mut table);
        b.kernel_mut().table = Ok(table);
        b.kernel_mut().applies.push_back(Err(refused(1)));
        notify(&mut b, 10_000, Some(&rs));
        assert!(b.status().drift_detected, "{name}: drift");
        assert_eq!(applies(&b), 2, "{name}: one re-apply");
        assert_eq!(b.fatal(), None, "{name}");
    }
}

/// Spec §25: adjacent prefixes are one interval.
#[test]
fn adjacent_prefixes_are_counted_as_one_interval() {
    let rs = Rs::vector("adjacent_elements");
    let marker = marker_text(42, 1, 'e', 0, &rs.digest);
    for (intervals, expect_applies) in [(1, 1), (2, 2)] {
        let mut b = start(absent());
        b.commit(&rs.view()).unwrap();
        b.kernel_mut().table = Ok(observed(
            &marker,
            Policy::Drop,
            MINIMAL_COUNTS,
            &[("p_mgmt_hosts_v4", intervals)],
            FIXED_ANONYMOUS,
        ));
        notify(&mut b, 10_000, Some(&rs));
        assert_eq!(applies(&b), expect_applies, "{intervals} intervals");
    }
}

#[test]
fn the_reference_table_as_built_is_not_drift() {
    let rs = Rs::vector("reference");
    let mut b = start(absent());
    b.commit(&rs.view()).unwrap();
    b.kernel_mut().table = Ok(observed(
        &marker_text(42, 1, 'e', 0, &rs.digest),
        Policy::Drop,
        REFERENCE_COUNTS,
        &[
            ("p_mgmt_hosts_v4", 1),
            ("p_mgmt_hosts_v6", 1),
            ("p_zabbix_servers_v4", 1),
            ("t_rc_nfs_servers_v4", 1),
            ("m_load_balancers_v4", 1),
        ],
        FIXED_ANONYMOUS,
    ));
    notify(&mut b, 10_000, Some(&rs));
    assert!(!b.status().drift_detected);
    assert_eq!(applies(&b), 1);
}

/// One anonymous set per record rule with more than one ICMP type; each rule of
/// a LOG_DROP pair has its own.
#[test]
fn anonymous_sets_of_record_rules_are_counted() {
    let rules = [
        R::new(1, TENANT, IN, ACCEPT, ICMP).icmp(&[0, 8, 13]),
        R::new(2, TEAM, IN, LOG_DROP, ICMPV6).icmp(&[128, 129]),
        R::new(3, TEAM, IN, ACCEPT, ICMP).icmp(&[8]),
    ];
    let rs = Rs::from_bytes(&ruleset_bytes(50, ENFORCE, &[], &[], &rules));
    let marker = marker_text(50, 1, 'e', 0, &rs.digest);
    let counts = [1, 0, 0, 1, 0, 3, 0, 19, 11];
    for (anonymous, expect_applies) in [(7, 1), (6, 2), (4, 2), (8, 2)] {
        let mut b = start(absent());
        b.commit(&rs.view()).unwrap();
        b.kernel_mut().table = Ok(observed(&marker, Policy::Drop, counts, &[], anonymous));
        notify(&mut b, 10_000, Some(&rs));
        assert_eq!(applies(&b), expect_applies, "{anonymous} anonymous sets");
    }
}

#[test]
fn an_audit_target_expects_an_accepting_input_chain() {
    let rs = Rs::vector("audit_mode");
    let marker = marker_text(43, 1, 'a', 0, &rs.digest);
    for (policy, expect_applies) in [(Policy::Accept, 1), (Policy::Drop, 2)] {
        let mut b = start(absent());
        b.commit(&rs.view()).unwrap();
        b.kernel_mut().table = Ok(observed(
            &marker,
            policy,
            MINIMAL_COUNTS,
            &[("p_mgmt_hosts_v4", 1)],
            FIXED_ANONYMOUS,
        ));
        notify(&mut b, 10_000, Some(&rs));
        assert_eq!(applies(&b), expect_applies, "{policy:?}");
    }
}

#[test]
fn an_inconsistent_read_is_repeated() {
    let (mut b, rs) = committed_minimal();
    b.kernel_mut().calls.clear();
    for _ in 0..2 {
        b.kernel_mut().reads.push_back(Ok(inconsistent(absent())));
    }
    notify(&mut b, 10_000, Some(&rs));
    assert_eq!(count(&b, Call::Read), 3);
    assert_eq!(applies(&b), 1);
    assert!(!b.status().drift_detected);
}

/// Spec §25 Reading the table: still inconsistent counts as different.
#[test]
fn a_read_that_stays_inconsistent_counts_as_different() {
    let (mut b, rs) = committed_minimal();
    b.kernel_mut().calls.clear();
    b.kernel_mut().table = Ok(inconsistent(minimal_table()));
    b.kernel_mut().applies.push_back(Err(refused(1)));
    notify(&mut b, 10_000, Some(&rs));
    assert_eq!(count(&b, Call::Read), 4);
    assert_eq!(applies(&b), 2);
    assert!(b.status().drift_detected);
    assert_eq!(b.fatal(), None);
}

// ---------------------------------------------------------------------------
// Self-heal: re-apply, rate limit, backoff
// ---------------------------------------------------------------------------

#[test]
fn a_successful_reapply_restores_the_target() {
    let (mut b, rs) = committed_minimal();
    let committed = last_applied(&b).clone();
    b.kernel_mut().table = Ok(absent());
    notify(&mut b, 10_000, Some(&rs));

    assert_eq!(applies(&b), 2);
    assert_eq!(*last_applied(&b), committed);
    let s = b.status();
    assert_eq!(s.restore_count, 1);
    assert!(!s.drift_detected);
    assert_eq!(s.active_generation, 42);
    assert!(!s.failsafe_active);
    assert_eq!(b.next_deadline(), None);
    assert_eq!(b.table().state, TableState::Present);
}

#[test]
fn reapplies_are_limited_to_one_per_second() {
    let (mut b, rs) = committed_minimal();
    b.kernel_mut().table = Ok(absent());
    notify(&mut b, 10_000, Some(&rs));
    assert_eq!(applies(&b), 2);

    notify(&mut b, 10_500, Some(&rs));
    assert_eq!(applies(&b), 2, "too soon");
    assert!(b.status().drift_detected);
    assert_eq!(b.next_deadline(), Some(Millis(11_000)));

    let reads = count(&b, Call::Read);
    tick(&mut b, 10_999, Some(&rs));
    assert_eq!(applies(&b), 2);
    assert_eq!(count(&b, Call::Read), reads, "no retry is due yet");

    tick(&mut b, 11_000, Some(&rs));
    assert_eq!(applies(&b), 3);
    assert_eq!(count(&b, Call::Read), reads + 1);
    assert_eq!(b.status().restore_count, 2);
    assert!(!b.status().drift_detected);
    assert_eq!(b.next_deadline(), None);
}

/// Spec §42: a refused re-apply is retried from 1 s doubling to 64 s, and
/// events in between do not shorten the wait.
#[test]
fn a_refused_reapply_backs_off_from_one_to_sixty_four_seconds() {
    let (mut b, rs) = committed_minimal();
    b.kernel_mut().table = Ok(absent());
    b.kernel_mut().apply_default = Err(refused(1));
    let mut now = 10_000;
    notify(&mut b, now, Some(&rs));
    let mut sent = 2;
    assert_eq!(applies(&b), sent);

    for delay in [
        1_000, 2_000, 4_000, 8_000, 16_000, 32_000, 64_000, 64_000, 64_000,
    ] {
        assert_eq!(b.next_deadline(), Some(Millis(now + delay)), "{delay}");
        notify(&mut b, now + delay - 1, Some(&rs));
        assert_eq!(applies(&b), sent, "before the {delay} ms deadline");
        now += delay;
        tick(&mut b, now, Some(&rs));
        sent += 1;
        assert_eq!(applies(&b), sent, "at the {delay} ms deadline");
    }
    let s = b.status();
    assert_eq!(s.restore_count, 0, "only successes are counted");
    assert!(s.drift_detected);
    assert_eq!(b.fatal(), None);

    // A success resets the backoff.
    b.kernel_mut().apply_default = Ok(());
    now += 64_000;
    tick(&mut b, now, Some(&rs));
    assert_eq!(b.status().restore_count, 1);
    assert!(!b.status().drift_detected);
    assert_eq!(b.next_deadline(), None);

    b.kernel_mut().apply_default = Err(refused(1));
    now += 100_000;
    notify(&mut b, now, Some(&rs));
    assert_eq!(b.next_deadline(), Some(Millis(now + 1_000)));
}

#[test]
fn any_successful_batch_ends_the_wait_and_resets_the_backoff() {
    for method in 0..3 {
        let (mut b, rs) = committed_minimal();
        b.kernel_mut().table = Ok(absent());
        b.kernel_mut().apply_default = Err(refused(1));
        notify(&mut b, 10_000, Some(&rs));
        tick(&mut b, 11_000, Some(&rs));
        tick(&mut b, 13_000, Some(&rs));
        assert_eq!(b.next_deadline(), Some(Millis(17_000)));

        b.kernel_mut().apply_default = Ok(());
        match method {
            0 => b.commit(&rs.view()).unwrap(),
            1 => b.failsafe_enter().unwrap(),
            _ => b.failsafe_leave(&rs.view()).unwrap(),
        }
        assert_eq!(b.next_deadline(), None, "method {method}");
        assert!(!b.status().drift_detected, "method {method}");

        b.kernel_mut().apply_default = Err(refused(1));
        notify(&mut b, 100_000, Some(&rs));
        assert_eq!(b.next_deadline(), Some(Millis(101_000)), "method {method}");
    }
}

#[test]
fn a_waiting_reapply_is_dropped_when_the_difference_goes_away() {
    let (mut b, rs) = committed_minimal();
    b.kernel_mut().table = Ok(absent());
    b.kernel_mut().applies.push_back(Err(refused(1)));
    notify(&mut b, 10_000, Some(&rs));
    assert_eq!(b.next_deadline(), Some(Millis(11_000)));

    b.kernel_mut().table = Ok(minimal_table());
    notify(&mut b, 10_500, Some(&rs));
    assert!(!b.status().drift_detected);
    assert_eq!(b.next_deadline(), None);
    tick(&mut b, 11_000, Some(&rs));
    assert_eq!(applies(&b), 2);
}

/// ADR 0002 I3: a difference that comes and goes does not reset the backoff.
#[test]
fn the_backoff_is_kept_when_a_difference_goes_away_and_returns() {
    let (mut b, rs) = committed_minimal();
    b.kernel_mut().table = Ok(absent());
    b.kernel_mut().apply_default = Err(refused(1));
    notify(&mut b, 10_000, Some(&rs));
    assert_eq!(b.next_deadline(), Some(Millis(11_000)));
    tick(&mut b, 11_000, Some(&rs));
    assert_eq!(b.next_deadline(), Some(Millis(13_000)));

    b.kernel_mut().table = Ok(minimal_table());
    notify(&mut b, 11_500, Some(&rs));
    assert_eq!(b.next_deadline(), None);
    assert!(!b.status().drift_detected);

    b.kernel_mut().table = Ok(absent());
    notify(&mut b, 100_000, Some(&rs));
    assert_eq!(applies(&b), 4);
    assert_eq!(b.next_deadline(), Some(Millis(104_000)), "not 1 s again");
}

/// Spec §42: while the target is the failsafe table, the failsafe table is
/// restored, never the committed ruleset.
#[test]
fn a_failsafe_target_is_restored_and_stays_active() {
    for committed in [false, true] {
        let mut b = start(absent());
        let rs = Rs::vector("minimal");
        if committed {
            b.commit(&rs.view()).unwrap();
        }
        b.failsafe_enter().unwrap();
        let entered = last_applied(&b).clone();
        let sent = applies(&b);

        b.kernel_mut().table = Ok(absent());
        notify(&mut b, 10_000, committed.then_some(&rs));
        assert_eq!(b.fatal(), None);
        assert_eq!(applies(&b), sent + 1, "committed {committed}");
        assert_eq!(*last_applied(&b), entered);
        assert!(b.table().failsafe_active);
        let s = b.status();
        assert!(s.failsafe_active);
        assert_eq!(s.restore_count, 1);
        assert!(!s.drift_detected);
    }
}

/// Spec §42: the target is the last batch the kernel accepted; a refused batch
/// leaves it unchanged.
#[test]
fn the_target_is_the_last_accepted_batch() {
    // A refused commit does not replace the target.
    let (mut b, rs) = committed_minimal();
    let committed = last_applied(&b).clone();
    b.kernel_mut().applies.push_back(Err(refused(1)));
    assert!(b.commit(&Rs::vector("audit_mode").view()).is_err());
    b.kernel_mut().table = Ok(absent());
    notify(&mut b, 10_000, Some(&rs));
    assert_eq!(b.fatal(), None);
    assert_eq!(*last_applied(&b), committed);

    // After failsafe_leave the target is the committed ruleset again.
    let (mut b, rs) = committed_minimal();
    let committed = last_applied(&b).clone();
    b.failsafe_enter().unwrap();
    b.failsafe_leave(&rs.view()).unwrap();
    b.kernel_mut().table = Ok(absent());
    notify(&mut b, 10_000, Some(&rs));
    assert_eq!(b.fatal(), None);
    assert_eq!(applies(&b), 4);
    assert_eq!(*last_applied(&b), committed);
}

#[test]
fn the_failsafe_table_as_built_is_not_drift() {
    let mut b = start(absent());
    b.failsafe_enter().unwrap();
    b.kernel_mut().table = Ok(failsafe_table(0, &[0; 32]));
    notify(&mut b, 10_000, None);
    assert!(!b.status().drift_detected);
    assert_eq!(applies(&b), 1);
}

// ---------------------------------------------------------------------------
// Without a target
// ---------------------------------------------------------------------------

#[test]
fn without_a_target_a_change_is_detected_and_not_restored() {
    for startup in [minimal_table(), marked("garbage")] {
        let mut b = start(startup.clone());
        notify(&mut b, 10_000, None);
        assert!(!b.status().drift_detected, "unchanged");

        let mut changed = startup.clone();
        changed.chains[1].rules += 1;
        b.kernel_mut().table = Ok(changed);
        notify(&mut b, 20_000, None);
        assert!(b.status().drift_detected);
        assert_eq!(b.next_deadline(), None);

        b.kernel_mut().table = Ok(startup);
        notify(&mut b, 30_000, None);
        assert!(!b.status().drift_detected, "a later check finds none");
        assert_eq!(applies(&b), 0);
        assert_eq!(b.fatal(), None);
    }
}

#[test]
fn without_a_target_or_a_startup_table_there_is_no_drift() {
    let mut b = start(absent());
    b.kernel_mut().table = Ok(minimal_table());
    notify(&mut b, 10_000, None);
    assert!(!b.status().drift_detected);
    assert_eq!(applies(&b), 0);
}

/// Spec §42: the view is updated by every event the helper handles.
#[test]
fn the_view_follows_the_events() {
    let mut b = start(minimal_table());
    b.kernel_mut().table = Ok(absent());
    notify(&mut b, 10_000, None);
    assert_eq!(b.table().state, TableState::Absent);
    assert_eq!(b.status().table_state, 2);
    assert!(b.status().drift_detected);

    b.kernel_mut().table = Ok(marked(&marker_text(88, 1, 'e', 0, &[0x88; 32])));
    notify(&mut b, 20_000, None);
    let t = b.table();
    assert_eq!(
        (t.state, t.generation, t.digest),
        (TableState::Present, 88, [0x88; 32])
    );
    assert_eq!(b.status().active_generation, 0);
    assert_eq!(applies(&b), 0);
}

/// Spec §42, ADR 0002 assumption 28: without a target the failsafe flag is part
/// of the view.
#[test]
fn without_a_target_the_failsafe_flag_follows_the_last_marker_read() {
    let mut b = start(minimal_table());
    assert!(!b.table().failsafe_active);

    let active = marker_text(42, 1, 'e', 1, &vector_digest("minimal"));
    for (now, table, want) in [
        (10_000, marked(&active), true),
        (20_000, absent(), false),
        (30_000, marked(&active), true),
        (40_000, marked("garbage"), false),
    ] {
        b.kernel_mut().table = Ok(table);
        notify(&mut b, now, None);
        assert_eq!(b.table().failsafe_active, want, "at {now}");
    }
    assert_eq!(applies(&b), 0);
}

/// Spec §25 Reading the table, §42: such a read does not change the view.
#[test]
fn an_inconsistent_read_leaves_the_view_unchanged() {
    let elsewhere = marked(&marker_text(500, 1, 'e', 1, &[0x77; 32]));
    for table in [absent(), elsewhere] {
        let mut b = start(minimal_table());
        let before = view_of(&mut b);
        b.kernel_mut().calls.clear();
        b.kernel_mut().table = Ok(inconsistent(table));
        notify(&mut b, 10_000, None);
        assert_eq!(count(&b, Call::Read), 4);
        assert_eq!(view_of(&mut b), before);
        assert_eq!(b.fatal(), None);
    }
}

/// Spec §4 and §42, ADR 0002 assumption 31: a dormant table enforces nothing.
#[test]
fn a_dormant_table_at_startup_is_neither_ready_nor_protected() {
    let mut dormant = minimal_table();
    dormant.table_flags = 1;
    let mut b = start(dormant);
    assert_eq!(
        view_of(&mut b),
        (TableState::Present, 42, vector_digest("minimal"), false)
    );
    assert!(!b.ready());
    let s = b.status();
    assert!(!s.protected);
    assert!(s.drift_detected);

    b.commit(&Rs::vector("minimal").view()).unwrap();
    assert!(b.ready());
    let s = b.status();
    assert!(s.protected);
    assert!(!s.drift_detected);
}

// ---------------------------------------------------------------------------
// `protected` follows the table (spec §19 Status, ADR 0002 revision R2)
// ---------------------------------------------------------------------------

#[test]
fn protected_falls_with_a_deleted_table_and_returns_with_the_reapply() {
    let (mut b, rs) = committed_minimal();
    assert!(b.status().protected);
    b.kernel_mut().table = Ok(absent());
    b.kernel_mut().applies.push_back(Err(refused(1)));
    notify(&mut b, 10_000, Some(&rs));
    let s = b.status();
    assert!(!s.protected);
    assert_eq!(s.table_state, 2);

    tick(&mut b, 11_000, Some(&rs));
    assert_eq!(applies(&b), 3);
    assert!(b.status().protected);
}

#[test]
fn a_dormant_table_that_cannot_be_restored_is_not_protected() {
    let (mut b, rs) = committed_minimal();
    let mut dormant = minimal_table();
    dormant.table_flags = 1;
    b.kernel_mut().table = Ok(dormant);
    b.kernel_mut().applies.push_back(Err(refused(1)));
    notify(&mut b, 10_000, Some(&rs));
    let s = b.status();
    assert!(!s.protected);
    assert!(s.drift_detected);
}

#[test]
fn without_a_target_a_deleted_table_is_not_protected() {
    let mut b = start(minimal_table());
    assert!(b.status().protected);
    b.kernel_mut().table = Ok(absent());
    notify(&mut b, 10_000, None);
    assert!(!b.status().protected);
    assert_eq!(applies(&b), 0);
}

#[test]
fn protected_is_set_by_every_consistent_read() {
    let mut b = start(minimal_table());
    let mut dormant = minimal_table();
    dormant.table_flags = 1;
    for (now, table, want) in [
        (10_000, marked(&outdated_marker()), false),
        (20_000, minimal_table(), true),
        (30_000, marked("garbage"), false),
        (40_000, minimal_table(), true),
        (50_000, dormant, false),
        (60_000, minimal_table(), true),
        (70_000, absent(), false),
        (80_000, minimal_table(), true),
    ] {
        b.kernel_mut().table = Ok(table);
        notify(&mut b, now, None);
        assert_eq!(b.status().protected, want, "at {now}");
    }
    assert_eq!(applies(&b), 0);
}

#[test]
fn a_read_that_stays_inconsistent_leaves_protected_as_it_was() {
    let mut b = start(minimal_table());
    b.kernel_mut().table = Ok(inconsistent(absent()));
    notify(&mut b, 10_000, None);
    assert!(b.status().protected);

    let mut b = start(absent());
    b.kernel_mut().table = Ok(inconsistent(minimal_table()));
    notify(&mut b, 10_000, None);
    assert!(!b.status().protected);

    // With a target, where the re-apply that follows is refused.
    let (mut b, rs) = committed_minimal();
    b.kernel_mut().table = Ok(inconsistent(absent()));
    b.kernel_mut().applies.push_back(Err(refused(1)));
    notify(&mut b, 10_000, Some(&rs));
    assert!(b.status().protected);
}

#[test]
fn startup_complete_does_not_change_protected() {
    for (table, want) in [
        (absent(), false),
        (marked(&outdated_marker()), false),
        (minimal_table(), true),
    ] {
        let mut b = start(table);
        b.startup_complete(StartupReason::RulesetInvalid);
        assert_eq!(b.status().protected, want);
    }
}

#[test]
fn a_successful_failsafe_enter_makes_the_host_protected() {
    for table in [absent(), marked(&outdated_marker())] {
        let mut b = start(table);
        assert!(!b.status().protected);
        b.failsafe_enter().unwrap();
        assert!(b.status().protected);
    }
}

// ---------------------------------------------------------------------------
// Readiness (spec §4, §42; ADR 0002 revision R9)
// ---------------------------------------------------------------------------

#[test]
fn readiness_comes_from_a_commit_not_a_failsafe_and_is_never_withdrawn() {
    let mut b = start(absent());
    b.failsafe_enter().unwrap();
    assert!(!b.ready());

    let rs = Rs::vector("minimal");
    b.commit(&rs.view()).unwrap();
    assert!(b.ready());

    b.kernel_mut().table = Ok(absent());
    b.kernel_mut().apply_default = Err(refused(1));
    notify(&mut b, 10_000, Some(&rs));
    assert_eq!(b.table().state, TableState::Absent);
    assert!(b.ready());
}

#[test]
fn startup_complete_makes_ready_over_a_dormant_outdated_table() {
    let mut dormant = marked(&outdated_marker());
    dormant.table_flags = 1;
    let mut b = start(dormant);
    assert!(!b.ready());
    b.startup_complete(StartupReason::NoRuleset);
    assert!(b.ready());
}

// ---------------------------------------------------------------------------
// Fatal outcomes in service
// ---------------------------------------------------------------------------

#[test]
fn a_reapply_without_the_target_ruleset_is_fatal() {
    let minimal = Rs::vector("minimal");
    let wrong_digest = Rs {
        digest: [0x99; 32],
        ..Rs::vector("minimal")
    };
    let mut wrong_generation = Rs::vector("minimal");
    wrong_generation.header.generation = 43;

    for given in [None, Some(&wrong_digest), Some(&wrong_generation)] {
        let mut b = start(absent());
        b.commit(&minimal.view()).unwrap();
        b.kernel_mut().table = Ok(absent());
        notify(&mut b, 10_000, given);
        assert_eq!(b.fatal(), Some(Fatal::TargetMismatch));
        assert_eq!(applies(&b), 1, "nothing is re-applied");
    }
}

/// Spec §42, ADR 0002 assumption 27: the target ruleset is checked first, on
/// every pass, before any kernel call.
#[test]
fn a_target_mismatch_is_found_on_every_pass() {
    let wrong = Rs {
        digest: [0x99; 32],
        ..Rs::vector("minimal")
    };
    for given in [None, Some(&wrong)] {
        let (mut b, _) = committed_minimal();
        b.kernel_mut().calls.clear();
        tick(&mut b, 10_000, given);
        assert_eq!(b.fatal(), Some(Fatal::TargetMismatch));
        assert_eq!(count(&b, Call::Drain), 0);
        assert!(b.kernel().calls.is_empty(), "{:?}", b.kernel().calls);
        assert_eq!(applies(&b), 1, "only the commit");
    }

    // A failsafe target needs no committed ruleset.
    let (mut b, _) = committed_minimal();
    b.failsafe_enter().unwrap();
    b.kernel_mut().table = Ok(failsafe_table(42, &vector_digest("minimal")));
    tick(&mut b, 10_000, None);
    assert_eq!(b.fatal(), None);
}

#[test]
fn a_failed_read_in_service_is_fatal() {
    let error = QueryError { errno: 9 };
    let fatal = Some(Fatal::Query { errno: 9 });

    let (mut b, rs) = committed_minimal();
    b.kernel_mut().events.push_back(Err(error));
    tick(&mut b, 10_000, Some(&rs));
    assert_eq!(b.fatal(), fatal, "drain_events");
    assert_eq!(b.commit(&rs.view()), Err(ApplyError { errno: 0 }));
    assert_eq!(b.failsafe_enter(), Err(ApplyError { errno: 0 }));
    assert_eq!(applies(&b), 1);

    let (mut b, rs) = committed_minimal();
    b.kernel_mut().table = Err(error);
    notify(&mut b, 10_000, Some(&rs));
    assert_eq!(b.fatal(), fatal, "read_table");
    assert_eq!(applies(&b), 1);

    let (mut b, rs) = committed_minimal();
    b.kernel_mut().foreign = Err(error);
    b.kernel_mut().events.push_back(Ok(Events {
        foreign_chains_touched: true,
        ..quiet()
    }));
    tick(&mut b, 10_000, Some(&rs));
    assert_eq!(b.fatal(), fatal, "foreign_base_chains");
    assert_eq!(applies(&b), 1);
}

#[test]
fn an_ambiguous_reapply_is_fatal() {
    let (mut b, rs) = committed_minimal();
    b.kernel_mut().table = Ok(absent());
    b.kernel_mut()
        .applies
        .push_back(Err(ApplyFailure::Ambiguous));
    notify(&mut b, 10_000, Some(&rs));
    assert_eq!(b.fatal(), Some(Fatal::Ambiguous));
    assert_eq!(b.status().restore_count, 0);

    notify(&mut b, 100_000, Some(&rs));
    assert_eq!(applies(&b), 2, "never again");
}
