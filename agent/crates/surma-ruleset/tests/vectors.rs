//! Runs the shared test vectors in testdata/ruleset/vectors.txt, which the Go
//! implementation generates and also passes.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use surma_ruleset::{
    ANY_PORT, Action, Code, DEFAULT_LIMITS, Direction, Family, HEADER_SIZE, Layer, Limits, Match,
    Mode, PortRange, Protocol, PublicKey, RULE_RECORD_SIZE, SET_DECL_SIZE, SET_ELEMENT_SIZE,
    Validator, decode, digest, verify, verify_digest,
};

const VECTORS: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../testdata/ruleset/vectors.txt"
));

struct Vector {
    name: String,
    ruleset: Vec<u8>,
    signature: Vec<u8>,
    digest: Vec<u8>,
    decode: String,
    verify: String,
}

struct Vectors {
    limits: Limits,
    keys: Vec<(u8, PublicKey)>,
    vectors: Vec<Vector>,
}

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd-length hex");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn parse() -> Vectors {
    let mut limits = None;
    let mut keys = Vec::new();
    let mut vectors = Vec::new();
    let mut cur: Option<Vector> = None;
    for (n, line) in VECTORS.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split_whitespace().collect();
        match (f.as_slice(), cur.as_mut()) {
            (["limits", s, e, r, i], None) => {
                limits = Some(Limits {
                    max_sets: s.parse().unwrap(),
                    max_set_elements: e.parse().unwrap(),
                    max_rules: r.parse().unwrap(),
                    max_icmp_types: i.parse().unwrap(),
                });
            }
            (["key", id, k], None) => {
                let bytes: [u8; 32] = hex(k).try_into().unwrap();
                keys.push((id.parse().unwrap(), PublicKey::from_bytes(&bytes).unwrap()));
            }
            (["vector", name], None) => {
                cur = Some(Vector {
                    name: name.to_string(),
                    ruleset: Vec::new(),
                    signature: Vec::new(),
                    digest: Vec::new(),
                    decode: String::new(),
                    verify: String::new(),
                });
            }
            (["ruleset", h], Some(v)) => v.ruleset = hex(h),
            (["signature", h], Some(v)) => v.signature = hex(h),
            (["digest", h], Some(v)) => v.digest = hex(h),
            (["decode", r], Some(v)) => v.decode = r.to_string(),
            (["verify", r], Some(v)) => v.verify = r.to_string(),
            (["end"], Some(_)) => vectors.push(cur.take().unwrap()),
            _ => panic!("vectors line {}: {line:?}", n + 1),
        }
    }
    assert!(cur.is_none(), "unterminated vector");
    Vectors {
        limits: limits.expect("limits line"),
        keys,
        vectors,
    }
}

fn code<T>(r: Result<T, surma_ruleset::Error>) -> String {
    match r {
        Ok(_) => "ok".to_string(),
        Err(e) => e.code.as_str().to_string(),
    }
}

#[test]
fn vectors_match_go_implementation() {
    let vs = parse();
    assert_eq!(vs.limits, DEFAULT_LIMITS);
    assert!(vs.vectors.len() > 50, "too few vectors");
    let mut failures = Vec::new();
    for v in &vs.vectors {
        if digest(&v.ruleset).as_slice() != v.digest.as_slice() {
            failures.push(format!("{}: digest", v.name));
        }
        let got = code(decode(&v.ruleset, vs.limits));
        if got != v.decode {
            failures.push(format!("{}: decode = {got}, want {}", v.name, v.decode));
        }
        let got = code(verify(&v.ruleset, &v.signature, &vs.keys));
        if got != v.verify {
            failures.push(format!("{}: verify = {got}, want {}", v.name, v.verify));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Feeds every decodable vector through the record-by-record Validator, as
/// the Firewall Helper does, and checks it reaches the same digest and
/// signature result.
#[test]
fn streaming_validator_matches_decode() {
    let vs = parse();
    for v in vs.vectors.iter().filter(|v| v.decode == "ok") {
        let b = &v.ruleset;
        let mut val = Validator::new(vs.limits);
        let h = val.header(b[..HEADER_SIZE].try_into().unwrap()).unwrap();
        let mut off = HEADER_SIZE;
        for _ in 0..h.n_sets {
            val.set_decl(b[off..off + SET_DECL_SIZE].try_into().unwrap())
                .unwrap();
            off += SET_DECL_SIZE;
        }
        for _ in 0..h.n_elements {
            val.element(b[off..off + SET_ELEMENT_SIZE].try_into().unwrap())
                .unwrap();
            off += SET_ELEMENT_SIZE;
        }
        for _ in 0..h.n_rules {
            val.rule(b[off..off + RULE_RECORD_SIZE].try_into().unwrap())
                .unwrap();
            off += RULE_RECORD_SIZE;
        }
        assert_eq!(off, b.len(), "{}", v.name);
        let (_, d) = val.finish().unwrap();
        assert_eq!(d.as_slice(), v.digest.as_slice(), "{}", v.name);
        let got = code(verify_digest(&d, h.signing_key_id, &v.signature, &vs.keys));
        assert_eq!(got, v.verify, "{}", v.name);
    }
}

#[test]
fn records_out_of_order_are_rejected() {
    let vs = parse();
    let v = vs.vectors.iter().find(|v| v.name == "minimal").unwrap();
    let b = &v.ruleset;
    let mut val = Validator::new(vs.limits);
    val.header(b[..HEADER_SIZE].try_into().unwrap()).unwrap();
    // A rule before the set and element it depends on.
    let rule_off = b.len() - RULE_RECORD_SIZE;
    let e = val.rule(b[rule_off..].try_into().unwrap()).unwrap_err();
    assert_eq!(e.code, Code::UnexpectedRecord);
    // A second header.
    let e = val
        .header(b[..HEADER_SIZE].try_into().unwrap())
        .unwrap_err();
    assert_eq!(e.code, Code::UnexpectedRecord);
}

/// Checks the minimal vector field by field against values taken from the
/// specification, independently of the Go code that generated it.
#[test]
fn minimal_vector_fields() {
    let vs = parse();
    let v = vs.vectors.iter().find(|v| v.name == "minimal").unwrap();
    let r = decode(&v.ruleset, DEFAULT_LIMITS).unwrap();

    assert_eq!(r.header.format_version, 1);
    assert_eq!(r.header.required_features, 0);
    assert_eq!(
        r.header.host_id,
        [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff
        ]
    );
    assert_eq!(r.header.generation, 42);
    assert_eq!(r.header.mode, Mode::Enforce);
    assert_eq!(r.header.signing_key_id, 1);
    assert_eq!(
        (r.header.n_sets, r.header.n_elements, r.header.n_rules),
        (1, 1, 1)
    );

    assert_eq!(r.sets.len(), 1);
    assert_eq!(r.sets[0].id, 0);
    assert_eq!(r.sets[0].family, Family::Ipv4);
    assert_eq!(r.sets[0].name(), "p_mgmt_hosts_v4");

    assert_eq!(r.elements.len(), 1);
    let e = r.elements[0];
    assert_eq!(e.set_id, 0);
    assert_eq!(e.prefix.family, Family::Ipv4);
    assert_eq!(e.prefix.len, 24);
    assert_eq!(e.prefix.addr[..4], [10, 46, 10, 0]);

    assert_eq!(r.rules.len(), 1);
    let rl = r.rules[0];
    assert_eq!(rl.index, 0);
    assert_eq!(rl.rule_id, [0x6f, 0x1c, 0x2a, 0x9e, 0x0b, 0x7d, 0x4e, 0x11]);
    assert_eq!(rl.label(), "mgmt-ssh");
    assert_eq!(rl.layer, Layer::Platform);
    assert_eq!(rl.direction, Direction::Inbound);
    assert_eq!(rl.action, Action::Accept);
    assert_eq!(rl.protocol, Protocol::Tcp);
    assert_eq!(rl.src, Match::Set(0));
    assert_eq!(rl.dst, Match::Any);
    assert_eq!(rl.src_ports, ANY_PORT);
    assert_eq!(
        rl.dst_ports,
        PortRange {
            first: 22,
            last: 22
        }
    );
    assert_eq!(rl.icmp_types, [0; 32]);
}
