//! `surma-fuzz-corpus <out>`: writes the seed corpora and the regression
//! inputs of every fuzz target under `<out>` (ADR 0003), after running every
//! seed through its harness function. A session seed must make `run_session`
//! report what it expects, and an `nft_*` seed must make the crate return
//! what it expects (`nft_observe`), before the harness function runs.

use std::fs;
use std::path::Path;
use std::process::ExitCode;

use surma_fuzz_harness::{
    TARGETS, check_vectors, nft_observe, regress, run_session, run_target, seeds,
};

fn name_ok(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'-')
}

fn run(out: &Path) -> Result<(), String> {
    check_vectors()?;
    let seeds_dir = out.join("seeds");
    let regressions_dir = out.join("regressions");
    for d in [&seeds_dir, &regressions_dir] {
        if d.exists() {
            return Err(format!("{} exists; remove it first", d.display()));
        }
    }
    for (t, _) in TARGETS {
        for d in [&seeds_dir, &regressions_dir] {
            let p = d.join(t);
            fs::create_dir_all(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        }
    }
    let mut counts = Vec::new();
    for (target, list) in seeds::all() {
        let Some((_, max_len)) = TARGETS.iter().find(|(t, _)| *t == target) else {
            return Err(format!("seeds for unknown target {target}"));
        };
        if list.is_empty() {
            return Err(format!("no seeds for {target}"));
        }
        for s in &list {
            if !name_ok(&s.name) {
                return Err(format!("seed name {:?} is not [a-z0-9_-]+", s.name));
            }
            if s.bytes.len() > *max_len {
                return Err(format!(
                    "seed {target}/{} is {} bytes, over -max_len {max_len}",
                    s.name,
                    s.bytes.len()
                ));
            }
            if let Some(exp) = &s.expected {
                exp.check(&s.name, &run_session(&s.bytes))?;
            }
            if let Some(exp) = &s.nft {
                let Some(got) = nft_observe(target, &s.bytes) else {
                    return Err(format!("no nft observer for {target}"));
                };
                exp.check(&s.name, &got)?;
            }
            if !run_target(target, &s.bytes) {
                return Err(format!("no harness function for {target}"));
            }
            let p = seeds_dir.join(target).join(&s.name);
            fs::write(&p, &s.bytes).map_err(|e| format!("{}: {e}", p.display()))?;
        }
        counts.push((target, list.len()));
    }
    let regs = regress::load(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../regressions"))?;
    for r in &regs {
        let p = regressions_dir.join(r.target).join(&r.stem);
        fs::write(&p, &r.bytes).map_err(|e| format!("{}: {e}", p.display()))?;
    }
    for (target, n) in counts {
        let m = regs.iter().filter(|r| r.target == target).count();
        println!("{target}: {n} seeds, {m} regression inputs");
    }
    Ok(())
}

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let (Some(out), None) = (args.next(), args.next()) else {
        eprintln!("usage: surma-fuzz-corpus <out>");
        return ExitCode::from(2);
    };
    match run(Path::new(&out)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("surma-fuzz-corpus: {e}");
            ExitCode::FAILURE
        }
    }
}
