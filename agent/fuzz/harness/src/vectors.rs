//! `testdata/ruleset/vectors.txt`, parsed once.

use std::sync::LazyLock;

use surma_ruleset::{Code, Limits, PublicKey};

use crate::hex::from_hex;
use crate::spec::{ALL_CODES, CODE_NAMES};

/// What a vector expects of `decode` or `verify`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Expect {
    Ok,
    Code(Code),
}

pub struct Vector {
    pub name: String,
    pub ruleset: Vec<u8>,
    pub signature: Vec<u8>,
    pub digest: [u8; 32],
    pub decode: Expect,
    pub verify: Expect,
}

pub struct Vectors {
    pub limits: Limits,
    pub keys: Vec<(u8, PublicKey)>,
    pub key_ids: Vec<u8>,
    pub vectors: Vec<Vector>,
}

impl Vectors {
    pub fn by_name(&self, name: &str) -> &Vector {
        match self.vectors.iter().find(|v| v.name == name) {
            Some(v) => v,
            None => panic!("harness: no vector named {name}"),
        }
    }

    /// The vector that is signed and decodable, that is with `verify ok` and
    /// `decode ok`, whose ruleset is exactly `bytes`.
    pub fn signed_ruleset(&self, bytes: &[u8]) -> Option<&Vector> {
        self.vectors
            .iter()
            .find(|v| v.verify == Expect::Ok && v.decode == Expect::Ok && v.ruleset == bytes)
    }
}

static VECTORS: LazyLock<Vectors> = LazyLock::new(parse);

pub fn vectors() -> &'static Vectors {
    &VECTORS
}

fn expect(word: &str) -> Expect {
    if word == "ok" {
        return Expect::Ok;
    }
    match CODE_NAMES
        .iter()
        .position(|n| *n == word)
        .and_then(|i| ALL_CODES.get(i))
    {
        Some(c) => Expect::Code(*c),
        None => panic!("harness: vectors.txt: unknown rejection code {word:?}"),
    }
}

fn hex_field(word: &str) -> Vec<u8> {
    match from_hex(word) {
        Ok(b) => b,
        Err(e) => panic!("harness: vectors.txt: {e}"),
    }
}

#[derive(Default)]
struct Pending {
    name: String,
    ruleset: Option<Vec<u8>>,
    signature: Option<Vec<u8>>,
    digest: Option<[u8; 32]>,
    decode: Option<Expect>,
    verify: Option<Expect>,
}

fn parse() -> Vectors {
    let text = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../testdata/ruleset/vectors.txt"
    ));
    let mut limits = None;
    let mut keys = Vec::new();
    let mut key_ids = Vec::new();
    let mut vectors = Vec::new();
    let mut cur: Option<Pending> = None;
    for line in text.lines() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let mut w = line.split(' ');
        let word = w.next().unwrap_or("");
        let arg = w.next();
        let more = w.next();
        match (word, arg, more, cur.as_mut()) {
            ("limits", Some(s), Some(e), None) => {
                let r = w.next();
                let t = w.next();
                let extra = w.next();
                let (Ok(s), Ok(e), Some(Ok(r)), Some(Ok(t)), None) = (
                    s.parse::<u32>(),
                    e.parse::<u32>(),
                    r.map(str::parse::<u32>),
                    t.map(str::parse::<u32>),
                    extra,
                ) else {
                    panic!("harness: vectors.txt: bad limits line {line:?}");
                };
                limits = Some(Limits {
                    max_sets: s,
                    max_set_elements: e,
                    max_rules: r,
                    max_icmp_types: t,
                });
            }
            ("key", Some(id), Some(k), None) => {
                let (Ok(id), key) = (id.parse::<u8>(), hex_field(k)) else {
                    panic!("harness: vectors.txt: bad key line {line:?}");
                };
                let Ok(key) = <[u8; 32]>::try_from(key.as_slice()) else {
                    panic!("harness: vectors.txt: key is not 32 bytes");
                };
                let Some(pk) = PublicKey::from_bytes(&key) else {
                    panic!("harness: vectors.txt: key {id} is not a public key");
                };
                keys.push((id, pk));
                key_ids.push(id);
            }
            ("vector", Some(name), None, None) => {
                cur = Some(Pending {
                    name: name.to_string(),
                    ..Pending::default()
                });
            }
            ("ruleset", a, None, Some(p)) => p.ruleset = Some(hex_field(a.unwrap_or(""))),
            ("signature", a, None, Some(p)) => p.signature = Some(hex_field(a.unwrap_or(""))),
            ("digest", Some(a), None, Some(p)) => {
                let Ok(d) = <[u8; 32]>::try_from(hex_field(a).as_slice()) else {
                    panic!("harness: vectors.txt: digest is not 32 bytes");
                };
                p.digest = Some(d);
            }
            ("decode", Some(a), None, Some(p)) => p.decode = Some(expect(a)),
            ("verify", Some(a), None, Some(p)) => p.verify = Some(expect(a)),
            ("end", None, None, Some(_)) => {
                let Some(p) = cur.take() else { continue };
                let (Some(ruleset), Some(signature), Some(digest), Some(decode), Some(verify)) =
                    (p.ruleset, p.signature, p.digest, p.decode, p.verify)
                else {
                    panic!("harness: vectors.txt: vector {} is incomplete", p.name);
                };
                vectors.push(Vector {
                    name: p.name,
                    ruleset,
                    signature,
                    digest,
                    decode,
                    verify,
                });
            }
            _ => panic!("harness: vectors.txt: unexpected line {line:?}"),
        }
    }
    if cur.is_some() {
        panic!("harness: vectors.txt: last vector has no end");
    }
    let Some(limits) = limits else {
        panic!("harness: vectors.txt: no limits line");
    };
    Vectors {
        limits,
        keys,
        key_ids,
        vectors,
    }
}
