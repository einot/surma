//! Deterministic seed corpora, generated from `testdata/ruleset/vectors.txt`
//! and the worked examples of §24. The `nft_*` seeds come from neither: they
//! are built by the harness's own netlink writer (`netlink.rs`) and marker
//! formatter (`nft_seeds.rs`), from the spec and ADR 0002 (§25, §27, §42).
//! The `agent_inputs` seeds are texts written out in `agent_seeds.rs`, from
//! ADR 0004 D4 and ADR 0005 D2 and D6; the `saved_ruleset` seeds there are
//! the vectors, and files built from the header of the vector `minimal`.

use crate::agent_seeds::{self, AgentExpected};
use crate::examples::{
    HOST, SESSION, ZERO_SESSION, e, event, failsafe, frame, hello, message, minimal, raw_message,
    records, staging,
};
use crate::nft_seeds::{self, NftExpected};
use crate::session::LIMITS;
use crate::spec::*;
use crate::vectors::{Expect, vectors};
use crate::{SessionSummary, TARGETS};

/// What a session seed must make `run_session` report.
pub struct Expected {
    pub responses: Vec<(u8, u8, u16)>,
    pub commits: usize,
    pub accepted_commits: usize,
    pub failsafe_enters: usize,
    pub failsafe_leaves: usize,
    pub startup_completes: usize,
}

impl Expected {
    /// Compares a summary with the expectation; the error says what differs.
    pub fn check(&self, name: &str, s: &SessionSummary) -> Result<(), String> {
        let want = SessionSummary {
            responses: self.responses.clone(),
            commits: self.commits,
            accepted_commits: self.accepted_commits,
            failsafe_enters: self.failsafe_enters,
            failsafe_leaves: self.failsafe_leaves,
            startup_completes: self.startup_completes,
        };
        if *s == want {
            Ok(())
        } else {
            Err(format!("seed {name}: got {s:?}, expected {want:?}"))
        }
    }
}

pub struct Seed {
    pub name: String,
    pub bytes: Vec<u8>,
    pub expected: Option<Expected>,
    /// What an `nft_*` seed must make the crate return.
    pub nft: Option<NftExpected>,
    /// What an `agent_inputs` or `saved_ruleset` seed must make the crate
    /// return.
    pub agent: Option<AgentExpected>,
}

fn seed(name: impl Into<String>, bytes: Vec<u8>) -> Seed {
    Seed {
        name: name.into(),
        bytes,
        expected: None,
        nft: None,
        agent: None,
    }
}

fn ok(n: usize) -> Vec<(u8, u8, u16)> {
    vec![(0, 0, 0); n]
}

/// All seeds, per target, in the order of `TARGETS`.
pub fn all() -> Vec<(&'static str, Vec<Seed>)> {
    let seeds = [
        ruleset_decode(),
        ruleset_verify(),
        ruleset_validator(),
        ipc_frame(),
        ipc_session(),
        nft_seeds::acks(),
        nft_seeds::events(),
        nft_seeds::marker(),
        nft_seeds::read(),
        agent_seeds::agent_inputs(),
        agent_seeds::saved_ruleset(),
    ];
    TARGETS
        .iter()
        .zip(seeds)
        .map(|((name, _), s)| (*name, s))
        .collect()
}

fn ruleset_decode() -> Vec<Seed> {
    vectors()
        .vectors
        .iter()
        .map(|v| seed(format!("vector-{}", v.name), v.ruleset.clone()))
        .collect()
}

fn ruleset_verify() -> Vec<Seed> {
    vectors()
        .vectors
        .iter()
        .map(|v| {
            let Ok(l) = u8::try_from(v.signature.len()) else {
                panic!("harness: signature of vector {} is too long", v.name);
            };
            let mut b = vec![l];
            b.extend_from_slice(&v.signature);
            b.extend_from_slice(&v.ruleset);
            seed(format!("vector-{}", v.name), b)
        })
        .collect()
}

fn ruleset_validator() -> Vec<Seed> {
    let mut out = Vec::new();
    for v in &vectors().vectors {
        let Some(recs) = records(v) else { continue };
        let mut b = Vec::new();
        for (kind, rec) in recs {
            b.push(kind);
            b.extend_from_slice(rec);
        }
        b.push(4);
        out.push(seed(format!("vector-{}", v.name), b));
    }
    // Record sequences from `minimal`: H header, S set, E element, R rule.
    let first_of = |kind: u8| match records(minimal()) {
        Some(recs) => match recs.into_iter().find(|(k, _)| *k == kind) {
            Some((_, rec)) => rec.to_vec(),
            None => panic!("harness: minimal has no record of kind {kind}"),
        },
        None => panic!("harness: minimal is not as long as its header says"),
    };
    let orders = [
        ("order-before-header", "S"),
        ("order-second-header", "HH"),
        ("order-element-before-set", "HE"),
        ("order-rule-before-element", "HSR"),
        ("order-set-after-element", "HSES"),
        ("order-set-beyond-count", "HSS"),
        ("order-element-beyond-count", "HSEE"),
        ("order-rule-beyond-count", "HSERR"),
        ("order-incomplete", "HSE"),
    ];
    for (name, letters) in orders {
        let mut b = Vec::new();
        for l in letters.chars() {
            let kind = match l {
                'H' => 0,
                'S' => 1,
                'E' => 2,
                'R' => 3,
                _ => panic!("harness: bad record letter {l}"),
            };
            b.push(kind);
            b.extend_from_slice(&first_of(kind));
        }
        b.push(4);
        out.push(seed(name, b));
    }
    out
}

/// `ctl` of an `ipc_frame` input for a prepared state and flag bits.
fn frame_ctl(state: u8, flags: u8) -> u8 {
    (state << 3) | flags
}

fn ipc_frame() -> Vec<Seed> {
    let mut out = Vec::new();
    for state in 0..4u8 {
        for n in 1..=8u64 {
            let mut b = vec![frame_ctl(state, 0)];
            b.extend_from_slice(&e(n));
            out.push(seed(format!("e{n}-state{state}"), b));
        }
    }
    let s1 = frame_ctl(1, 0);
    let with = |ctl: u8, m: Vec<u8>| {
        let mut b = vec![ctl];
        b.extend_from_slice(&m);
        b
    };
    let ping = |rid: u64| message(OP_PING, &SESSION, rid, &[]);
    out.push(seed("x1", with(s1, vec![1, 2])));
    out.push(seed("x2", with(s1 | 1, ping(9))));
    out.push(seed("x3", with(s1 | 2, ping(9))));
    out.push(seed("x4", with(s1 | 4, ping(9))));
    out.push(seed(
        "x5",
        with(
            s1,
            raw_message(1, OP_PING, [0, 0], &SESSION, 9, 227, &[0; 227]),
        ),
    ));
    out.push(seed(
        "x6",
        with(s1, raw_message(1, OP_PING, [0, 0], &SESSION, 9, 1, &[])),
    ));
    out.push(seed(
        "x7",
        with(s1, raw_message(2, OP_PING, [0, 0], &SESSION, 9, 0, &[])),
    ));
    out.push(seed(
        "x8",
        with(s1, raw_message(1, 0x7f, [0, 0], &SESSION, 9, 0, &[])),
    ));
    out.push(seed(
        "x9",
        with(s1, raw_message(1, OP_PING, [1, 0], &SESSION, 9, 0, &[])),
    ));
    out.push(seed(
        "x10",
        with(s1, message(OP_PING, &ZERO_SESSION, 9, &[])),
    ));
    out.push(seed(
        "x13",
        with(s1, raw_message(1, OP_PING, [0, 0], &SESSION, 9, 1, &[0])),
    ));
    out.push(seed("x19", with(s1, failsafe(OP_FAILSAFE_ENTER, 9))));
    out.push(seed(
        "startup-complete",
        with(s1, message(OP_STARTUP_COMPLETE, &SESSION, 2, &[1])),
    ));
    let s3 = frame_ctl(3, 0x20);
    out.push(seed(
        "failsafe-enter-state3",
        with(s3, failsafe(OP_FAILSAFE_ENTER, 8)),
    ));
    out.push(seed(
        "failsafe-leave-state3",
        with(s3, failsafe(OP_FAILSAFE_LEAVE, 8)),
    ));
    out
}

/// A `run_session` input under construction.
struct Session(Vec<u8>);

impl Session {
    fn new(config: u8) -> Self {
        Session(vec![config])
    }

    fn msg(&mut self, m: &[u8]) -> &mut Self {
        self.0.extend_from_slice(&frame(0, None, m));
        self
    }

    fn msgs(&mut self, ms: &[Vec<u8>]) -> &mut Self {
        for m in ms {
            self.msg(m);
        }
        self
    }

    fn with(&mut self, ctl: u8, ev: Option<[u8; 42]>, m: &[u8]) -> &mut Self {
        self.0.extend_from_slice(&frame(ctl, ev.as_ref(), m));
        self
    }
}

/// `counts` are the commit calls, the accepted commits, the failsafe
/// enters and leaves and the startup completes.
fn seed_session(name: &str, s: Session, responses: Vec<(u8, u8, u16)>, counts: [usize; 5]) -> Seed {
    let [
        commits,
        accepted_commits,
        failsafe_enters,
        failsafe_leaves,
        startup_completes,
    ] = counts;
    Seed {
        name: name.to_string(),
        bytes: s.0,
        expected: Some(Expected {
            responses,
            commits,
            accepted_commits,
            failsafe_enters,
            failsafe_leaves,
            startup_completes,
        }),
        nft: None,
        agent: None,
    }
}

fn digest_of_minimal() -> [u8; 32] {
    minimal().digest
}

fn ipc_session() -> Vec<Seed> {
    let mut out = Vec::new();
    let v = vectors();
    let e_all: Vec<Vec<u8>> = (1..=8).map(e).collect();

    // S1: the worked examples E1-E8.
    let mut s = Session::new(0);
    s.msgs(&e_all);
    out.push(seed_session("spec-e1-e8", s, ok(8), [1, 1, 0, 0, 0]));

    // S2: E9, a reload after a service restart.
    let ev = event(1, 42, &digest_of_minimal(), 0);
    let mut s = Session::new(0);
    s.with(0, Some(ev), &e(1));
    for n in [3, 4, 5, 6, 7] {
        s.msg(&e(n));
    }
    let mut again = e(3);
    again[20..28].copy_from_slice(&8u64.to_le_bytes());
    s.msg(&again);
    let mut r = ok(6);
    r.push((ST_REJECTED, 5, 0));
    out.push(seed_session("spec-e9", s, r, [1, 1, 0, 0, 0]));

    // S3: every vector that is accepted and fits the session's limits.
    let mut s3 = 0usize;
    for vec in &v.vectors {
        if vec.decode != Expect::Ok || vec.verify != Expect::Ok {
            continue;
        }
        let h = &vec.ruleset;
        let ns = usize::from(u16::from_le_bytes([h[36], h[37]]));
        let ne = u32::from_le_bytes([h[38], h[39], h[40], h[41]]);
        let nr = u32::from_le_bytes([h[42], h[43], h[44], h[45]]);
        if h[10..26] != HOST
            || u32::try_from(ns).map_or(true, |n| n > LIMITS.max_sets)
            || ne > LIMITS.max_set_elements
            || nr > LIMITS.max_rules
        {
            continue;
        }
        let Some(stage) = staging(vec, 2) else {
            continue;
        };
        let next = 2 + stage.len() as u64;
        let mut s = Session::new(0);
        s.msg(&hello(1))
            .msgs(&stage)
            .msg(&crate::examples::get_status(next));
        let n = stage.len() + 2;
        out.push(seed_session(
            &format!("vector-{}", vec.name),
            s,
            ok(n),
            [1, 1, 0, 0, 0],
        ));
        s3 += 1;
    }
    if s3 != 8 {
        panic!("harness: {s3} session seeds from the vectors, expected 8");
    }

    // S4: two commits.
    let audit = v.by_name("audit_mode");
    let mut s = Session::new(0);
    s.msg(&hello(1));
    let first = staging(minimal(), 2).unwrap_or_default();
    let second = staging(audit, 2 + first.len() as u64).unwrap_or_default();
    s.msgs(&first).msgs(&second);
    let n = 1 + first.len() + second.len();
    out.push(seed_session("two-commits", s, ok(n), [2, 2, 0, 0, 0]));

    // S5: failsafe.
    let mut s = Session::new(1);
    s.msg(&e(1)).msg(&failsafe(OP_FAILSAFE_ENTER, 2));
    let staged: Vec<Vec<u8>> = (3..=7).map(e).collect();
    s.msgs(&staged);
    s.msg(&failsafe(OP_FAILSAFE_ENTER, 8))
        .msg(&failsafe(OP_FAILSAFE_LEAVE, 9))
        .msg(&crate::examples::get_status(10));
    out.push(seed_session("failsafe", s, ok(10), [1, 1, 2, 1, 0]));

    // S6: startup.
    let mut s = Session::new(0);
    s.msg(&e(1))
        .msg(&message(OP_STARTUP_COMPLETE, &SESSION, 2, &[3]))
        .msg(&message(OP_STARTUP_COMPLETE, &SESSION, 3, &[1]));
    out.push(seed_session(
        "startup",
        s,
        vec![(0, 0, 0), (ST_BAD_PAYLOAD, BP_STARTUP_REASON, 0), (0, 0, 0)],
        [0, 0, 0, 0, 1],
    ));

    // S7: the kernel refuses the commit.
    let mut s = Session::new(0);
    s.msg(&e(1));
    for n in 3..=6 {
        s.msg(&e(n));
    }
    s.with(0x08, None, &e(7));
    let mut r = ok(5);
    r.push((ST_APPLY_FAILED, 0, REFUSED_ERRNO));
    out.push(seed_session("apply-failed", s, r, [1, 0, 0, 0, 0]));

    // S8: the table changed during staging.
    let mut s = Session::new(0);
    s.with(0, Some(event(1, 42, &digest_of_minimal(), 0)), &e(1));
    for n in 3..=6 {
        s.msg(&e(n));
    }
    s.with(0, Some(event(1, 43, &digest_of_minimal(), 0)), &e(7));
    let mut r = ok(5);
    r.push((ST_REJECTED, 5, 0));
    out.push(seed_session("table-changed", s, r, [0, 0, 0, 0, 0]));

    // S9: the ICMP types limit, reached at rule k of `too_many_icmp_types`.
    let icmp = v.by_name("too_many_icmp_types");
    let Some(k) = crate::ruleset_oracles::icmp_scan(&icmp.ruleset, LIMITS.max_icmp_types)
        .and_then(|scan| scan.first_over)
    else {
        panic!("harness: too_many_icmp_types does not exceed the session's ICMP types limit");
    };
    let got = surma_ruleset::decode(&icmp.ruleset, LIMITS);
    let want = Err(surma_ruleset::Error {
        code: surma_ruleset::Code::LimitExceeded,
        record: surma_ruleset::Record::Rule(k),
    });
    if got != want {
        panic!(
            "harness: too_many_icmp_types gave {got:?} under the session limits, wanted {want:?}"
        );
    }
    let k = k as usize;
    let h = &icmp.ruleset;
    let ns = usize::from(u16::from_le_bytes([h[36], h[37]]));
    let ne = u32::from_le_bytes([h[38], h[39], h[40], h[41]]) as usize;
    let stage = staging(icmp, 2).unwrap_or_default();
    let cut = 1 + ns + ne + k + 1;
    let mut s = Session::new(0);
    s.msg(&hello(1)).msgs(stage.get(..cut).unwrap_or(&[]));
    let mut r = ok(2 + ns + ne + k);
    r.push((ST_REJECTED, 7, 0));
    out.push(seed_session("icmp-limit", s, r, [0, 0, 0, 0, 0]));

    // S10: a second failsafe_enter writes the failsafe target's generation.
    let mut s = Session::new(1);
    s.msg(&e(1)).msg(&failsafe(OP_FAILSAFE_ENTER, 2));
    s.with(
        0x10,
        Some(event(1, 50, &digest_of_minimal(), 0)),
        &crate::examples::ping(3),
    );
    s.msg(&failsafe(OP_FAILSAFE_ENTER, 4));
    s.msgs(&staging(minimal(), 5).unwrap_or_default());
    out.push(seed_session("failsafe-target", s, ok(9), [1, 1, 2, 0, 0]));

    // X16: a rule before the set and the element, then a set after the
    // rejection.
    let m = minimal();
    let slice = |a: usize, b: usize| match m.ruleset.get(a..b) {
        Some(x) => x.to_vec(),
        None => panic!("harness: minimal has no bytes {a}..{b}"),
    };
    let mut s = Session::new(0);
    s.msgs(&[e(1), e(2), e(3)])
        .msg(&message(OP_SYNC_RULE, &SESSION, 4, &slice(101, 223)))
        .msg(&message(OP_SYNC_SET, &SESSION, 5, &slice(46, 81)));
    let mut r = ok(3);
    r.push((ST_REJECTED, 30, 0));
    r.push((ST_BAD_STATE, 0, 0));
    out.push(seed_session("spec-x16", s, r, [0, 0, 0, 0, 0]));

    // X17: a commit with the element and the rule missing.
    let mut s = Session::new(0);
    s.msgs(&(1..=5).map(e).collect::<Vec<_>>()).msg(&message(
        OP_SYNC_COMMIT,
        &SESSION,
        6,
        &m.signature,
    ));
    let mut r = ok(5);
    r.push((ST_REJECTED, 8, 0));
    out.push(seed_session("spec-x17", s, r, [0, 0, 0, 0, 0]));

    // The connection ends after a commit: the committed generation still
    // counts, so the same ruleset is refused.
    let load: Vec<Vec<u8>> = (3..=7).map(e).collect();
    let mut s = Session::new(0);
    s.msg(&e(1)).msgs(&load);
    s.with(0x20, None, &e(1)).msg(&e(3));
    let mut r = ok(7);
    r.push((ST_REJECTED, 5, 0));
    out.push(seed_session("disconnect-committed", s, r, [1, 1, 0, 0, 0]));

    // The connection ends during staging: the old session ID is refused, and
    // the ruleset can be staged again from the start.
    let mut s = Session::new(0);
    s.msgs(&[e(1), e(3), e(4)]).with(0x20, None, &e(2));
    s.msg(&e(1)).msgs(&load);
    let mut r = ok(3);
    r.push((ST_BAD_SESSION, 0, 0));
    r.extend(ok(6));
    out.push(seed_session("disconnect-staging", s, r, [1, 1, 0, 0, 0]));

    // The connection ends after an accepted STARTUP_COMPLETE: a second one
    // is refused.
    let startup = message(OP_STARTUP_COMPLETE, &SESSION, 2, &[1]);
    let mut s = Session::new(0);
    s.msg(&e(1)).msg(&startup);
    s.with(0x20, None, &e(1)).msg(&startup);
    let mut r = ok(3);
    r.push((ST_BAD_STATE, 0, 0));
    out.push(seed_session("disconnect-startup", s, r, [0, 0, 0, 0, 1]));

    out
}
