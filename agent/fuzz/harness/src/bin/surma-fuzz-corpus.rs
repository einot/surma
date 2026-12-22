//! `surma-fuzz-corpus <out>`: writes the seed corpora and the regression
//! inputs of every fuzz target under `<out>` (ADR 0003), after running every
//! seed through its harness function. A session seed must make `run_session`
//! report what it expects, before the harness function runs. An `nft_*`,
//! `agent_inputs` or `saved_ruleset` seed goes through its harness function
//! first, which checks its oracle; the value that function returns is what
//! the crate gave it, and must be what the seed expects.

use std::fs;
use std::path::Path;
use std::process::ExitCode;

use surma_fuzz_harness::{Ran, TARGETS, check_vectors, regress, run_session, run_target, seeds};

fn name_ok(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'-')
}

/// Names the target and the seed if a panic unwinds while this is alive, as
/// in `run_session` or a harness function. The panic is not caught: it still
/// ends the tool. The seed name has been checked against `[a-z0-9_-]+`, and
/// the target name is one of `TARGETS`.
struct PanicNames<'a>(&'a str, &'a str);

impl Drop for PanicNames<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("seed {}/{}: the harness function panicked", self.0, self.1);
        }
    }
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
            let _guard = PanicNames(target, &s.name);
            if let Some(exp) = &s.expected {
                exp.check(&s.name, &run_session(&s.bytes))?;
            }
            let Some(ran) = run_target(target, &s.bytes) else {
                return Err(format!("no harness function for {target}"));
            };
            match (&s.nft, &s.agent, ran) {
                (Some(exp), None, Ran::Nft(got)) => exp.check(&s.name, &got)?,
                (None, Some(exp), Ran::Agent(got)) => exp.check(&s.name, &got)?,
                (None, None, Ran::Other) => {}
                (None, _, Ran::Nft(_)) => {
                    return Err(format!(
                        "seed {target}/{}: an nftables seed has no expected result",
                        s.name
                    ));
                }
                (_, None, Ran::Agent(_)) => {
                    return Err(format!(
                        "seed {target}/{}: an agent seed has no expected result",
                        s.name
                    ));
                }
                (Some(_), _, _) => {
                    return Err(format!(
                        "seed {target}/{}: the harness function returned no nftables result",
                        s.name
                    ));
                }
                (None, Some(_), Ran::Other) => {
                    return Err(format!(
                        "seed {target}/{}: the harness function returned no agent result",
                        s.name
                    ));
                }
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
