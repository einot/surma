//! Harness for the Surma fuzz targets (ADR 0003): the input layouts; the
//! oracles, which come from docs/linux-agent-security-spec.md §16-§24 and not
//! from the crates under test; the seed corpora, generated from
//! testdata/ruleset/vectors.txt and the worked examples of §24; and the
//! loader for the regression inputs in agent/fuzz/regressions/.

/// Reports an oracle violation. The message starts with `oracle:` and
/// renders input bytes only as lowercase hex.
macro_rules! oracle {
    ($cond:expr, $($arg:tt)+) => {
        if !($cond) {
            panic!("oracle: {}", format!($($arg)+));
        }
    };
}

mod encode;
mod examples;
mod hex;
mod model;
mod order;
mod ruleset_oracles;
mod selfcheck;
mod session;
mod spec;
mod vectors;

pub mod regress;
pub mod seeds;

pub use session::{SessionSummary, ipc_frame, ipc_session, run_session};

pub use ruleset_oracles::{ruleset_decode, ruleset_validator, ruleset_verify};

/// Each fuzz target and its `-max_len`.
pub const TARGETS: [(&str, usize); 5] = [
    ("ruleset_decode", 4096),
    ("ruleset_verify", 4161),
    ("ruleset_validator", 4096),
    ("ipc_frame", 300),
    ("ipc_session", 8192),
];

/// Runs the harness function of the named target. Returns false if there is
/// no such target.
pub fn run_target(name: &str, data: &[u8]) -> bool {
    match name {
        "ruleset_decode" => ruleset_decode(data),
        "ruleset_verify" => ruleset_verify(data),
        "ruleset_validator" => ruleset_validator(data),
        "ipc_frame" => ipc_frame(data),
        "ipc_session" => ipc_session(data),
        _ => return false,
    }
    true
}

/// Checks `vectors.txt` against the crate's `decode` and `verify`, with the
/// vector file's limits and keys. A disagreement is an error, not a panic:
/// it means the file or the crate is wrong, whatever the fuzz targets say.
pub fn check_vectors() -> Result<(), String> {
    spec::check_tables();
    let v = vectors::vectors();
    if v.limits != spec::SPEC_LIMITS {
        return Err("vectors.txt: the limits line differs from spec §20".to_string());
    }
    for x in &v.vectors {
        let got = match surma_ruleset::decode(&x.ruleset, v.limits) {
            Ok(rs) => {
                if rs.digest != x.digest {
                    return Err(format!("vector {}: digest differs", x.name));
                }
                vectors::Expect::Ok
            }
            Err(e) => vectors::Expect::Code(e.code),
        };
        if got != x.decode {
            return Err(format!(
                "vector {}: decode gave {got:?}, file says {:?}",
                x.name, x.decode
            ));
        }
        let got = match surma_ruleset::verify(&x.ruleset, &x.signature, &v.keys) {
            Ok(()) => vectors::Expect::Ok,
            Err(e) => vectors::Expect::Code(e.code),
        };
        if got != x.verify {
            return Err(format!(
                "vector {}: verify gave {got:?}, file says {:?}",
                x.name, x.verify
            ));
        }
    }
    Ok(())
}
