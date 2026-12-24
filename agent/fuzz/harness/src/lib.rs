//! Harness for the Surma fuzz targets (ADR 0003): the input layouts; the
//! oracles, which come from docs/linux-agent-security-spec.md §16-§24 for
//! the IPC and ruleset targets, from §25, §27 and §42 and ADR 0002 for the
//! nftables targets, from ADR 0004 D4 for `agent_inputs` and
//! `saved_ruleset`, and from ADR 0005 D2 and D6 for `agent_inputs`, and
//! not from the crates under test; the seed corpora,
//! generated from testdata/ruleset/vectors.txt, the worked examples of §24,
//! the harness's own netlink writer and the texts in `agent_seeds.rs`; and
//! the loader for the regression inputs in agent/fuzz/regressions/.

/// Reports an oracle violation. The message starts with `oracle:` and
/// renders input bytes only as lowercase hex.
macro_rules! oracle {
    ($cond:expr, $($arg:tt)+) => {
        if !($cond) {
            panic!("oracle: {}", format!($($arg)+));
        }
    };
}

mod agent_inputs;
mod agent_seeds;
mod encode;
mod examples;
mod hex;
mod model;
mod netlink;
mod nft_acks;
mod nft_events;
mod nft_marker;
mod nft_read;
mod nft_seeds;
mod order;
mod ruleset_oracles;
mod saved_ruleset;
mod selfcheck;
mod session;
mod spec;
mod vectors;

pub mod regress;
pub mod seeds;

pub use session::{SessionSummary, ipc_frame, ipc_session, run_session};

pub use ruleset_oracles::{ruleset_decode, ruleset_validator, ruleset_verify};

pub use nft_acks::nft_acks;
pub use nft_events::nft_events;
pub use nft_marker::nft_marker;
pub use nft_read::{CallResult, nft_read};
pub use nft_seeds::{CallExpected, NftExpected, NftObserved, TableExpected};

pub use agent_inputs::agent_inputs;
pub use agent_seeds::{AgentExpected, AgentObserved, KeyExpected, SavedSummary};
pub use saved_ruleset::saved_ruleset;

/// Each fuzz target and its `-max_len`.
pub const TARGETS: [(&str, usize); 11] = [
    ("ruleset_decode", 4096),
    ("ruleset_verify", 4161),
    ("ruleset_validator", 4096),
    ("ipc_frame", 300),
    ("ipc_session", 8192),
    ("nft_acks", 1024),
    ("nft_events", 4096),
    ("nft_marker", 128),
    ("nft_read", 8192),
    ("agent_inputs", 4096),
    ("saved_ruleset", 4096),
];

/// What a harness function gave back, after its oracles held.
pub enum Ran {
    /// A target whose seeds are checked by other means: nothing is returned.
    Other,
    /// An `nft_*` target: what the crate returned, the value its oracle
    /// compared with the model.
    Nft(NftObserved),
    /// `agent_inputs` or `saved_ruleset`: what the crate returned, never the
    /// oracle's prediction.
    Agent(AgentObserved),
}

/// Runs the harness function of the named target. Returns `None` if there
/// is no such target.
pub fn run_target(name: &str, data: &[u8]) -> Option<Ran> {
    Some(match name {
        "ruleset_decode" => {
            ruleset_decode(data);
            Ran::Other
        }
        "ruleset_verify" => {
            ruleset_verify(data);
            Ran::Other
        }
        "ruleset_validator" => {
            ruleset_validator(data);
            Ran::Other
        }
        "ipc_frame" => {
            ipc_frame(data);
            Ran::Other
        }
        "ipc_session" => {
            ipc_session(data);
            Ran::Other
        }
        "nft_acks" => Ran::Nft(nft_acks(data)),
        "nft_events" => Ran::Nft(nft_events(data)),
        "nft_marker" => Ran::Nft(nft_marker(data)),
        "nft_read" => Ran::Nft(nft_read(data)),
        "agent_inputs" => Ran::Agent(agent_inputs(data)),
        "saved_ruleset" => Ran::Agent(saved_ruleset(data)),
        _ => return None,
    })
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
