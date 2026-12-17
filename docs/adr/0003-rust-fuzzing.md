# ADR 0003: Fuzzing the Firewall Helper's input parsers

- Status: Proposed
- Date: 2026-12-16
- Scope: Milestone 1a; the fuzz targets that
  `docs/linux-agent-security-spec.md` §57 step 2 and §44 "Test harness"
  call for, and that ADR 0001 (Consequences) deferred until a pinned
  nightly was approved. Closes the "Rust fuzzing" entry under *Disabled CI
  coverage* in `CLAUDE.md`.
- Spec sections: §16-§24 (what the targets check); this ADR changes the
  fuzzing bullet of §44 "Test harness". Its third round clarified §19
  (Order of checks) and §23 (Staging order): the staging order is checked
  before the §20 checks on a record.
- Builds on: the user's approval of 2026-12-01 of the toolchain, the
  crates and their versions, the absence of cargo-fuzz, the separate
  workspace, the minimum set of targets and the CI requirements listed
  under Context; ADR 0001 (the IPC wire format and the `Backend` contract);
  ADR 0002 (the limits of §20, including `MAX_ICMP_TYPES`).
- Implemented by: `agent/fuzz/` (new); the `fuzz` job in
  `.github/workflows/ci.yml`.

## Context

`surma-ipc` (the IPC parser and session state machine) and `surma-ruleset`
(the ruleset decoder, record validator and signature verification) parse
input that crosses the Firewall Helper's trust boundary (§16, SO-5). Until
now only the Go decoder was fuzzed; a deterministic robustness test stood in
for a Rust fuzz target (ADR 0001, Consequences), and ADR 0002 (open item 8)
named the nftables codec's decoders of kernel replies as candidates once
Rust fuzzing is on.

The user approved, and this ADR takes as fixed:

- the nightly toolchain `nightly-2026-12-01` (rustc 1.102.0-nightly
  75a3786af), for the fuzz workspace only;
- the crates `libfuzzer-sys` 0.4.13 and `arbitrary` 1.5.0, and their
  build-time dependencies `cc` 1.12.0, `find-msvc-tools` 0.1.16, `shlex`
  2.0.1, `jobserver` 0.1.32 and `libc` 0.2.189, at exactly these versions;
- no cargo-fuzz: plain `cargo` with the nightly's sanitizer and coverage
  flags;
- a separate workspace in `agent/fuzz/` with its own `Cargo.toml`,
  `Cargo.lock`, `rust-toolchain.toml` and `deny.toml`;
- at least the IPC frame parser and state machine and the ruleset decoder,
  validator and verifier as targets, seeded from the existing test
  vectors;
- in CI, each target for a fixed, bounded time on every change, with least
  privilege, actions pinned to full SHAs, a crash failing the job, and
  crashing inputs kept as regression inputs, using no new action and no new
  tool.

## Decision

### D1. Toolchain

`agent/fuzz/rust-toolchain.toml` pins `nightly-2026-12-01` with the minimal
profile and the `clippy` and `rustfmt` components. rustup installs it in
`agent/fuzz/` and verifies each component against the release manifest, as
it does for the stable toolchain. The shipped agent never builds with it.

rustup does not verify the manifest's signature, so the manifest is recorded
here. The dated manifest
`https://static.rust-lang.org/dist/2026-12-01/channel-rust-nightly.toml` has
SHA-256 `83821119ab300f6967bb73ce7ea98795598403dfdee4ac132af71f5898b86f7d`,
equal to its published `.sha256`. On 2026-12-16 the session checked its
signature with a throwaway keyring against the Rust release signing key,
fingerprint `108F 6620 5EAE B0AA A8DD 5E1C 85AB 96E6 FA1B E5FE`, and it was
good.

CI downloads the same manifest before installing the toolchain and fails if
its SHA-256 differs (D7). That detects a manifest replaced on the server. It
does not bind rustup to the bytes checked: rustup fetches the manifest again
itself and keeps a re-serialized copy, not the bytes it downloaded.

### D2. Dependencies

`agent/fuzz/Cargo.toml` depends on `libfuzzer-sys = "=0.4.13"` with default
features off and only `link_libfuzzer` on, which builds the bundled
libFuzzer sources (C++17, through `cc`). The `arbitrary-derive` feature is
off. The harness does not use `arbitrary` directly. It reads byte layouts of
its own (D4), so that seeds can be generated from the vectors.

### D3. Workspace

`agent/fuzz/` is a workspace with two members:

- `surma-fuzz`: one `[[bin]]` per target, each a single `fuzz_target!` call;
- `surma-fuzz-harness`: the input layouts, the oracles, the canonical
  encoder, the fake backend, the vector parser and the seed and regression
  tool `surma-fuzz-corpus`. It depends only on `surma-ipc` and
  `surma-ruleset`, by path.

No file outside `agent/fuzz/` changes for the targets. The shipped crates
have no fuzzing-specific code and no `cfg(fuzzing)` path. In particular,
nothing weakens or skips signature verification: the session target
reaches a successful commit with seeds that carry real signatures from
`testdata/ruleset/vectors.txt`.

### D4. Targets and oracles

The oracles take sizes, codes, code names, offsets and limits from the
spec, written as literals in the harness, never from the crates' constants.
The harness checks once that the crate's compiled-in limits and the limits
line of `vectors.txt` equal the spec's (§20, Limits), and that the crate's
name and wire number for each rejection code are §17's. It reads the code
names in `vectors.txt` through §17's table, not through the crate. Where an
expected result follows from the input bytes and the spec, the harness
computes it from them instead of taking it from the crate under test. Every
target also fails on a panic, an AddressSanitizer report, a debug assertion
or an arithmetic overflow.

| Target | API | Oracles |
|---|---|---|
| `ruleset_decode` | `decode` | Fewer than 46 bytes is `truncated` at the header. The header checks of §19, predicted from the header's bytes in their order (format version 1, no required feature bit, host ID not zero, generation not zero, mode 1 or 2): the first that fails is the result, and if none fails the result is none of them. Header counts: decoding with limits equal to them gives the identical result; one less in any non-zero count gives `limit_exceeded`, unless a header check failed, in which case the result is unchanged. ICMP types in lists (§20, Limits), counted from the raw records: decoding fails no later than the first rule that takes the sum above the limit; `limit_exceeded` at a rule occurs only at exactly that rule; because the sum is the last check of a record, the result equals that of decoding with the limit lifted, except that it is `limit_exceeded` at that rule when the lifted decode passes it; and an accepted ruleset whose sum is T decodes identically with a limit of T and, if T > 0, fails with `limit_exceeded` at its last counted rule with T-1. On `Ok`: re-encoding the value gives exactly the input (§20 "exactly one encoding"); `digest` agrees; and every rule of §20 holds on the accepted value, restated independently. |
| `ruleset_verify` | `verify`, `verify_digest` | `verify` equals `verify_digest` over `digest` and byte 35. No keys gives `unknown_key`; a known key with a signature that is not 64 bytes gives `bad_signature`. `Ok` only for a pair that `vectors.txt` lists as `verify ok` (no forgery, no malleability). |
| `ruleset_validator` | `Validator` | The staging order of §23, predicted from the sequence of record kinds and the counts in the accepted header's bytes: a record before the header, a second header, a set after n_sets sets or after any element or rule, an element before n_sets sets, after n_elements elements or after any rule, and a rule before n_sets sets, before n_elements elements or after n_rules rules are `unexpected_record`, whatever their contents; no other record is. The first header's result is predicted from its bytes as for `ruleset_decode`, with `limit_exceeded` for counts above the limits. If every record was accepted, `finish` is `bad_length` exactly when fewer records were staged than announced, succeeds exactly when `decode` accepts the same bytes, and on success the two agree on header, digest and records. |
| `ipc_frame` | `Machine::handle` | One message in one of four prepared states (no session; idle; staging; idle with `minimal` committed). The model below. |
| `ipc_session` | `Machine::handle` | A sequence of messages, with table changes by "other tools" and refused batches between them. The model below. |

The IPC model predicts each response before it is handled. It covers §24
steps 2-11; step 13's HELLO and STARTUP_COMPLETE checks; the §23 state
table with the §19 conditions; and the ruleset checks in the §19 order. It
predicts the header checks, the host ID and the generation rule from the
header's bytes, and the staging order of §23 and the record count at
`SYNC_COMMIT` (`bad_length`) from the records staged. It uses a shadow
`Validator` only for the §20 checks on a record's contents, and the shadow
must not answer `unexpected_record` for a record that is in order. It
checks:

- every response byte (§17);
- the heartbeat (§24, §41) and request-ID consumption (§22);
- the state transitions (§23), including "any non-OK response in STAGING
  returns to IDLE";
- that the record buffers are at least the configured limits and never
  change capacity (§18);
- that each backend call happens exactly when the model says it should, and
  that each batch is given the ruleset the model staged or holds committed.

The fake backend follows the `Backend` contract of `surma-ipc` (ADR 0001;
§19 Startup and failsafe; §42 Failsafe batch).

The signature soundness check does not depend on the crate's verifier:
whatever `Backend::commit` or `failsafe_leave` is given must be, re-encoded
byte for byte, a ruleset that `vectors.txt` lists as signed (`verify ok`)
and valid (`decode ok`), with that vector's digest and the configured host
ID.

### D5. Build

`cargo build --locked --release --target <host triple> -p surma-fuzz --bins`
with:

`-Cpasses=sancov-module -Cllvm-args=-sanitizer-coverage-level=4 -Cllvm-args=-sanitizer-coverage-inline-8bit-counters -Cllvm-args=-sanitizer-coverage-pc-table -Cllvm-args=-sanitizer-coverage-trace-compares -Cllvm-args=-simplifycfg-branch-fold-threshold=0 -Zsanitizer=address --cfg fuzzing -Cdebug-assertions=on -Coverflow-checks=on -Ccodegen-units=1`

plus `-Cllvm-args=-sanitizer-coverage-stack-depth` on Linux. These are
cargo-fuzz's default flags (Sources), plus debug assertions and overflow
checks. The explicit `--target` keeps RUSTFLAGS off build scripts and proc
macros. The release profile keeps debug assertions, overflow checks and
line tables.

### D6. Seeds and regression inputs

Seeds are not committed. `surma-fuzz-corpus <dir>` generates them on every
run from `testdata/ruleset/vectors.txt` and from the worked examples of
§24, which are built from the spec's header layout and the `minimal`
vector, so they cannot drift. The tool runs each seed through its harness
and checks the expected outcomes of the session seeds: E1-E9, X14, X15,
X16, X17, X20 and X24 of §24, a commit of every signed vector that fits the
session's limits, the failsafe, and a ruleset rejected with
`limit_exceeded` at the `SYNC_RULE` that passes the ICMP-types limit, a rule
found by counting the types in the raw records. So the corpus provably
reaches a successful commit. `ruleset_validator` also gets record sequences
from `minimal` that break each rule of §23's staging order.

Regression inputs are committed as
`agent/fuzz/regressions/<target>/<name>.hex`, with `<name>` of
`[a-z0-9_-]+`: hex text, whitespace ignored, `#` comment lines allowed. The
tool decodes them into `<dir>/regressions/<target>/`. It rejects a
directory that is not a target name, a file that is not a valid
`<name>.hex`, and invalid hex.

### D7. CI

The `fuzz` job in `.github/workflows/ci.yml`, in `agent/fuzz/`:

1. downloads the nightly's dated release manifest and checks
   its SHA-256 (D1), then installs the toolchain through rustup and checks
   its exact version;
2. checks the lock file with `agent/fuzz/lock-check.awk` (D8), then runs the
   same program against six altered copies of the lock file and fails
   unless it refuses each with exit status 1;
3. runs `cargo fmt --check` and `cargo clippy --locked --all-targets -- -D warnings`;
4. runs `cargo deny --locked check` with `agent/fuzz/deny.toml` (the
   agent's policy plus the NCSA license and arm64 macOS);
5. builds the targets (D5), and refuses to if `CARGO_ENCODED_RUSTFLAGS`,
   `RUSTC`, `RUSTC_WRAPPER`, `RUSTC_WORKSPACE_WRAPPER` (or their
   `CARGO_BUILD_` forms), `CUSTOM_LIBFUZZER_PATH` or
   `CUSTOM_LIBFUZZER_STD_CXX` is set: each would replace the flags, the
   compiler or the bundled libFuzzer;
6. writes the corpus and checks that the corpus tool's targets, the binaries
   the build produced and the job's list are the same;
7. replays every regression input and seed (`-runs=0`);
8. fuzzes each target for 30 seconds, failing on any crash; on a target
   that ran fewer than 1,000 inputs; on libFuzzer's warning that no input
   was interesting, which it prints, and then carries on, when it sees no
   coverage; and on a target whose coverage once the seeds and regression
   inputs have run (the `cov:` figure of the `INITED` line) is below its
   floor;
9. after any failure, prints each crashing input as hex with the command
   that saves it as a regression input.

Steps 7 and 8 refuse to run if `RUST_LIBFUZZER_DEBUG_PATH`, `ASAN_OPTIONS`
or `LSAN_OPTIONS` is set. Steps 7 to 9 stop the runner's processing of
workflow commands (`::stop-commands::` with a random token) before any
target output, because libFuzzer prints input bytes as text. A count read
from libFuzzer's output must be one decimal integer without a sign or a
leading zero, or the step fails, so a malformed log cannot pass a
comparison. A target's coverage floor is 80% of its `INITED` figure on the
runner, rounded down to a multiple of ten, and is written next to its
`-max_len` in the workflow. `docs/development.md` (Fuzzing the Rust agent,
Coverage floors) says when and how to change it.

The job has `permissions: contents: read`, `persist-credentials: false`, no
caches, `timeout-minutes: 30`, and uses only `actions/checkout`.

### D8. Lock file agreement

`agent/fuzz/Cargo.lock` is to be created by copying `agent/Cargo.lock` and
then letting Cargo resolve the fuzz workspace, which removes every entry the
workspace does not use (the procedure is in `docs/development.md`, Fuzzing
the Rust agent, The lock file). Whatever produced the file, the program
`agent/fuzz/lock-check.awk` checks, on every CI run and when developers run
it, that:

1. The file holds only Cargo's header and `[[package]]` entries: no other
   section, no non-blank line outside an entry, and a header (everything
   before the first entry) identical to `agent/Cargo.lock`'s.
2. No two entries have the same name.
3. An entry for a crate that `agent/Cargo.lock` also has is byte-identical
   to one of that file's entries: same version, source, checksum and
   dependency list. A crate the shipped agent uses therefore cannot appear
   here at another version or with other contents, `libc` included.
4. Every other entry is one of:
   - `surma-fuzz` 0.1.0 or `surma-fuzz-harness` 0.1.0, each a path package
     (no source, no checksum) whose dependencies are exactly those of its
     manifest: `libfuzzer-sys` and `surma-fuzz-harness`; `surma-ipc` and
     `surma-ruleset`;
   - one of the seven approved crates at its approved version, from
     crates.io, with a checksum, with only the keys Cargo writes, and
     depending only on approved crates.
5. Both Surma fuzz packages are present.

Entries of `agent/Cargo.lock` that the fuzz workspace does not use do not
appear. Cargo removes them when it resolves, and `--locked` refuses a lock
file that would change, so requiring them would fail as soon as the agent
workspace has a crate the targets do not depend on; the nftables backend
adds several. The check is textual and fetches nothing. Cargo verifies each
crate against its checksum when it downloads it, and cargo-deny checks
advisories, licenses, duplicate versions and sources (D7).

CI also runs the program against six altered copies of the file and fails
unless it refuses each with exit status 1 (D7 step 2). So the check is
tested on every run with the runner's own `awk`, which the job prints, not
only with the `awk` it was written against.

## Assumptions

These are judgment calls, not requirements from the user, the spec or an
earlier ADR, except where an item names a decision of the user.

1. 30 seconds per target, run one after another: 2.5 minutes of fuzzing
   per change, and about 8-10 minutes for the whole job, which is dominated
   by building. Every change pays for it, and the seeds already start
   deep, so short runs mainly catch regressions; long runs are for
   developers. `timeout-minutes: 30` leaves room for a slow runner.
2. `-max_len`:
   - 4096 for `ruleset_decode` and `ruleset_validator`: about 33 rules,
     enough for the largest vector (2,419 bytes) and for crossing the
     ICMP-types limit, which takes at least 17 rules;
   - 4161 for `ruleset_verify`: 1 length byte, 64 signature bytes and 4096
     ruleset bytes;
   - 300 for `ipc_frame`: one control byte and a message longer than
     `MAX_IPC_MESSAGE`, to reach `TOO_LONG`;
   - 8192 for `ipc_session`: several complete sessions.
3. `-timeout=10` seconds per input and `-rss_limit_mb=2048` (libFuzzer's
   default, made explicit).
4. AddressSanitizer, as in cargo-fuzz. The standard library is not
   rebuilt: ASan works with uninstrumented code, and it is exempt from
   rustc's sanitizer target-modifier check. No MemorySanitizer or
   ThreadSanitizer.
5. The flags follow cargo-fuzz's defaults as read on 2026-12-16. Debug
   assertions and overflow checks are added (cargo-fuzz adds debug
   assertions only with `-a`), so that an overflow is a crash.
6. `--cfg fuzzing` changes nothing that is built for the target. On
   2026-12-16 only `proc-macro2` and `syn` used it among the shipped
   crates' dependencies, and both run on the host only. The `lib.rs` of
   `libfuzzer-sys` 0.4.13 has no `cfg`. The other new crates are checked
   when the lock is created.
7. The session target's limits are 8 sets, 16 elements, 24 rules and 4096
   ICMP types:
   - all eight signed, decodable vectors fit;
   - the ICMP-types limit equals the spec's, so `icmp_types_at_limit` can
     be staged, and `too_many_icmp_types` reaches `limit_exceeded` at a
     `SYNC_RULE`;
   - the two record buffers stay small enough to allocate for every input.
8. A refused batch returns errno 105 (ENOBUFS, as in X20).
9. In the fake backend, a "table change by another tool" sets the table's
   state and its marker's generation and digest. It changes the failsafe
   flag only while the helper has applied no batch, and then sets it false
   if the table is absent (the `Backend` contract; §19 Startup and
   failsafe).
10. The fake backend's `failsafe_enter` writes the marker's generation and
    digest from the committed ruleset, else from the failsafe target, else
    from the view (0 and all zero if the table is absent), as the `Backend`
    contract prescribes. The real backend reads the old marker's digest
    itself; the fake takes the view's.
11. Host ID, session ID S, the key and the Status reported by GET_STATUS
    are those of the §24 common setup and E8.
12. libFuzzer chooses a new random seed on each run, so successive CI runs
    explore differently. A crash is printed in full and can be replayed
    from the printed hex.
13. A crash stops that CI run: later targets do not run.
14. Fewer than 1,000 executed inputs in 30 seconds means the target is not
    really fuzzing; the job fails (a tripwire). The count alone does not
    show that inputs were explored: a target without coverage feedback, or
    one that skips its body, still executes many inputs. The coverage floor
    and the check for libFuzzer's warning cover those cases (D7).
15. The harness prints inputs only as hex, but libFuzzer prints input bytes
    as text: a crashing input of up to 256 bytes, and the dictionary entries
    on each `NEW` line and in its recommended dictionary, escaping only `\`
    and `"` (Sources). The runner recognizes a workflow command in the `::`
    form at the start of a line, and in the older `##[` form anywhere in a
    line, so prefixing lines would not be enough. The steps that print
    target output therefore stop command processing first, with a token of
    16 bytes from `/dev/urandom`, new in every step. A pull-request author
    who commits such an input already controls the workflow of their own
    run. The protection is for the job's log, which is the only copy of a
    crash.
16. The shipped crates are compiled with the nightly for fuzzing. Any
    difference from 1.98.1 is assumed not to affect the properties checked.
17. The system C++ compiler (GCC on the runner, Apple clang on macOS) is
    not pinned. It is in the same position as the system linker every Rust
    build uses.
18. Dependabot does not watch `agent/fuzz/`. An update in `agent/Cargo.lock`
    of a crate the fuzz workspace also uses fails D8's check until the fuzz
    lock gets the same change. An update of a crate it does not use needs no
    change. A fuzzing-crate or nightly update is proposed by hand.
19. No corpus is kept between CI runs (no caches, by policy). Each run
    starts from the generated seeds and the regression inputs.
20. Some variables make a run pass without fuzzing what was meant:
    - `RUST_LIBFUZZER_DEBUG_PATH` makes a target skip its body;
    - `ASAN_OPTIONS` and `LSAN_OPTIONS` can change the exit status or
      suppress reports;
    - `CARGO_ENCODED_RUSTFLAGS` replaces `RUSTFLAGS`;
    - `RUSTC`, the wrappers and `CUSTOM_LIBFUZZER_PATH` replace the compiler
      or libFuzzer.
    CI refuses to build or run while any of them is set (D7). The list is
    not exhaustive (a `.cargo/config.toml` could set a wrapper), and the
    coverage floor is the backstop for what it misses.
21. A mutation cannot produce a valid Ed25519 signature, so an accepted
    signature outside the vectors is a bug, not chance.
22. Who writes regression inputs to the repository is for the user to
    decide (left open when this ADR was written); none exist yet.
23. D8 allows an approved crate to depend on any approved crate, instead of
    pinning each one's exact dependency list. Cargo derives that list from
    the crate's manifest, and `--locked` refuses a lock file whose list
    disagrees. The two Surma fuzz packages' lists are pinned exactly.
24. D8 lets the fuzz lock omit entries of `agent/Cargo.lock` instead of
    requiring all of them, because the shipped workspace may contain crates
    the targets do not build. The cost is that nothing checks that the fuzz
    lock was refreshed after a change to a crate it does not use. Such
    crates do not affect what is fuzzed.
25. `-runs=0`, given corpus directories, runs every input in them and then
    stops. The LLVM documentation does not state this. The replays of
    2026-12-16 and 2026-12-17 are consistent with it but do not prove it:
    every target exited 0 after at least as many runs as it had seed files,
    and on 2026-12-16 a regression input reached a temporary assertion
    (Sources).
26. The harness does not check the response buffer beyond the response's
    length: §17 and ADR 0001 define only `response[..len]`.
27. Regression input names are `[a-z0-9_-]+`, which libFuzzer's
    `crash-<sha1>` names fit.
28. Coverage floors (D7) are 80% of each target's `INITED` coverage on the
    runner, rounded down to a multiple of ten. The margin is a judgment
    call.
    - It should be far above run-to-run variation. Seeds are generated, so
      the inputs never vary. But `sha2` and `curve25519-dalek` choose code
      paths by CPU feature at run time, and runners differ in CPU.
    - It should be far below what a lost instrumentation flag or a skipped
      body costs, which is nearly all coverage.
    The first floors were set from the CI run on 90397a0, whose `INITED`
    coverage was 1100, 627, 831, 1718 and 1947 for `ruleset_decode`,
    `ruleset_verify`, `ruleset_validator`, `ipc_frame` and `ipc_session`.
    The pull request that introduces the floors may raise any of them to
    80% of the figure from its own first CI run; lowering one there needs
    the user's approval, given in that pull request. After that, a floor
    is raised or lowered only as `docs/development.md` (Fuzzing the Rust
    agent, Coverage floors) says: after finding out why the figure
    changed, with the reason in the pull request's description. A pull
    request that moves to a new nightly may also lower a floor, with the
    reason in its description (the user's decision of 2026-12-17). The
    floors in force are those in the `Fuzz` step. They are taken from the
    CI runner because the job compares them with the runner's figures.
29. The variables refused in D7 are:
    - those that libfuzzer-sys 0.4.13's sources read (`RUST_LIBFUZZER_DEBUG_PATH`;
      `CUSTOM_LIBFUZZER_PATH` and `CUSTOM_LIBFUZZER_STD_CXX` in `build.rs`);
    - the option variables of the sanitizer the targets use (`ASAN_OPTIONS`,
      `LSAN_OPTIONS`);
    - Cargo's variables that override `RUSTFLAGS` or replace the compiler.
    Among the files `build.rs` compiles, libFuzzer's own C++ sources read
    only `TMPDIR`. Its `afl/` driver, which reads more, is in a
    subdirectory that is not compiled.
30. The stop-commands token is 16 random bytes, new in each step, as
    GitHub's documentation asks ("randomly generated and unique for each
    run").
31. The six altered lock files (D7 step 2) are chosen to reach the rules of
    D8:
    - rule 1 by a `[metadata]` section;
    - rule 2 by a second `libc` entry;
    - rule 3 by a changed `sha2` checksum, a changed `sha2` dependency list
      and a CRLF line ending in the `sha2` entry;
    - rule 4 by an unapproved crate.
    Rule 5 (both Surma fuzz packages present) and rule 4's exact dependency
    lists of the two path packages are not exercised.
32. The staging order is checked before the §20 checks on the record (§19,
    Order of checks, clarified in round 3; this was already the crates'
    behaviour and X16's). In the `Validator` API, which has no state check,
    a record before the header and a second header are also
    `unexpected_record`. Over IPC both are stopped earlier, at the state
    check (`BAD_STATE`).
33. The header prediction treats every `required_features` bit as unknown,
    because no feature is defined yet (§19). The accepted-value oracle
    already assumed this.
34. The ICMP oracle's lifted limit is `u32::MAX`. With `-max_len` 4096 no
    input comes near it, so the lifted decode never fails on that limit.
35. X16 does not give the request ID of the `SYNC_SET` that follows it. The
    seed uses 5.
36. `agent/fuzz/.gitignore` ignores libFuzzer's artifact names only at the
    top of `agent/fuzz/`, so that regression inputs named `crash-<sha1>.hex`
    (assumption 27) are never ignored.
37. The session's check of the nightly manifest's signature on 2026-12-16
    (D1) is recorded as reported, not reproduced here.
38. The manifest's signature is checked by the developer who proposes a
    new nightly, not in CI (the user's decision). gpg is a developer tool
    used only for that check, and it is not pinned: like `nft` in ADR
    0002 D3, it is an exception to the pinning rule of `CLAUDE.md`
    (the user's decision of 2026-12-17). The trust anchor is the key
    fingerprint recorded in `docs/development.md`, which the check compares
    with the primary fingerprint of the signing key; it was cross-checked
    against Keybase on 2026-12-17 (Sources). An expired or revoked Rust
    key, or a different key, stops the update for the user to decide
    rather than being accepted.

## Consequences

- The §44 bullet on fuzzing names libFuzzer and `agent/fuzz/` instead of
  cargo-fuzz. The Network Agent's handling of controller messages gets
  targets when it exists.
- The deterministic robustness test in `surma-ipc` stays. It runs in
  `cargo test` without the nightly.
- A change in `agent/Cargo.lock` to a crate the fuzz workspace also uses
  (for example `libc`, `sha2` or `ed25519-dalek`) needs the same change in
  `agent/fuzz/Cargo.lock`, or the fuzzing job fails (D8). Changes to crates
  the fuzz workspace does not use need nothing.
- A change to the ruleset limits, the vectors or the IPC contract needs the
  harness's spec literals and seeds to follow; the corpus tool's checks
  fail until they do.
- Changing the nightly or a fuzzing crate is a dependency change: it needs
  the user's approval and, under `CLAUDE.md`, a senior security audit
  before it merges.
- The nftables codec's decoders of kernel replies (ADR 0002, open item 8)
  can now get targets of their own; this ADR does not add them.
- The lock check lives in one file, `agent/fuzz/lock-check.awk`. CI and
  developers run the same file, and CI tests it against six altered lock
  files on every run.
- A change that lowers a target's `INITED` coverage below its floor fails
  the job until the floor is changed in the same pull request, with the
  reason (docs/development.md, Fuzzing the Rust agent, Coverage floors).
- Changing the nightly follows `docs/development.md` (Fuzzing the Rust
  agent, The nightly toolchain): the developer checks the new manifest's
  signature and records its SHA-256 (D1), and the same pull request
  changes the URL and SHA-256 in the CI step that checks it and the rustc
  version the job expects. That pull request may lower a coverage floor,
  with the reason in its description (assumption 28).

## Alternatives considered

- **cargo-fuzz:** not approved. It only composes the flags in D5 and runs
  the binaries.
- **Fuzz targets as members of `agent/`:** would put the nightly and
  libFuzzer into the shipped agent's lock file.
- **A committed seed corpus:** drifts from `vectors.txt`.
- **Binary regression inputs:** a reviewer cannot read them.
- **Uploading crashes as a workflow artifact:** needs an action that was
  not approved; the log carries them instead.
- **Structured inputs through `arbitrary`'s derive:** the feature was not
  approved, and its byte format makes seeds hard to generate.
- **One job per target in a matrix:** builds everything five times.
- **A `cfg(fuzzing)` switch that skips signature verification to reach
  deeper states:** rejected. Shipped code never gets one; signed seeds
  reach a successful commit instead.
- **A lock check that requires every entry of `agent/Cargo.lock`:** fails
  once the agent workspace has crates the targets do not use (D8).

## Sources

- cargo-fuzz, `src/project.rs`, main branch, read 2026-12-16,
  https://github.com/rust-fuzz/cargo-fuzz/blob/main/src/project.rs — the
  RUSTFLAGS cargo-fuzz composes: `-Cpasses=sancov-module`, sanitizer
  coverage level 4, inline 8-bit counters, PC table, trace-compares
  (unless disabled), `--cfg fuzzing`,
  `-simplifycfg-branch-fold-threshold=0`, stack depth on `-linux-`
  triples only, `-Ccodegen-units=1` in release, `-Cdebug-assertions` only
  for non-release builds or with `-a`, `--target <triple>`, and `--release`
  with `debug="line-tables-only"`. Used in D5 and assumption 5.
- cargo-fuzz, `src/rustc_version.rs`, read 2026-12-16 — the release that
  stabilizes sanitizers is a placeholder no compiler reaches, so
  cargo-fuzz passes `-Zsanitizer` to every current compiler. Used in D5.
- libfuzzer-sys 0.4.13, `Cargo.toml.orig`,
  https://docs.rs/crate/libfuzzer-sys/0.4.13/source/Cargo.toml.orig —
  `default = ["link_libfuzzer"]`, `arbitrary-derive = ["arbitrary/derive"]`,
  `arbitrary = "1"`, build dependency `cc` with `parallel`, license
  `(MIT OR Apache-2.0) AND NCSA`. Used in D2 and deny.toml.
- libfuzzer-sys 0.4.13, `build.rs`,
  https://docs.rs/crate/libfuzzer-sys/0.4.13/source/build.rs — with
  `link_libfuzzer` it compiles every `.cpp` in its `libfuzzer` directory
  as C++17 through `cc`, unless `CUSTOM_LIBFUZZER_PATH` is set, in which
  case it links that library, with `CUSTOM_LIBFUZZER_STD_CXX` choosing the
  C++ library. Used in D5, D7 and assumptions 17 and 29.
- libfuzzer-sys 0.4.13, `src/lib.rs`,
  https://docs.rs/crate/libfuzzer-sys/0.4.13/source/src/lib.rs — no `cfg`
  attributes; `fuzz_target!` expands to `#[no_mangle]` functions; a panic
  aborts; `RUST_LIBFUZZER_DEBUG_PATH` makes the target skip its body
  (lines 75-79 and 261-274: read once; when set, `rust_fuzzer_test_input`
  writes the input to that file and returns before the body). Used in D7
  and assumptions 6, 20 and 29.
- LLVM, libFuzzer documentation, https://llvm.org/docs/LibFuzzer.html —
  new inputs are written to the first corpus directory; files given
  instead of directories are re-run without fuzzing; defaults of `-runs`,
  `-max_len`, `-max_total_time`, `-timeout` (1200), `-rss_limit_mb`
  (2048), `-artifact_prefix`, `-print_final_stats`, `-detect_leaks`,
  `-seed`; exit codes 77, 70 and 71. Used in D7 and assumption 3.
  This page does not state that `-runs=0` still executes every input in the
  given directories. The session ran the replay (`-runs=0`, regression and
  seed directories) with `nightly-2026-12-01` on `aarch64-apple-darwin`,
  on 2026-12-16 and on 2026-12-17. On 2026-12-16, against the first
  implementation, every target exited 0 and each `Done N runs` line had N
  equal to its number of seed files plus one; no regression inputs were
  present in that run. The red check was run by the implementing agent
  (coder), not the session: coder added a temporary assertion, wrote a
  regression input that hits it, saw the target exit 77 with
  `deadly signal` and write a `crash-` artifact, then removed both; the
  session read that result in coder's transcript. On 2026-12-17, after
  the harness was adapted to the merged main, every target exited 0;
  seed files and `Done` lines were: ruleset_decode 67, 68 runs;
  ruleset_verify 67, 68; ruleset_validator 61, 62; ipc_frame 47, 48;
  ipc_session 17, 19. For ipc_session, libFuzzer printed
  `17 files found in …/seeds/ipc_session`, `seed corpus: files: 17` and
  `INITED … corp: 17/18Kb`. The run counts exceeded the seed counts by
  one, or by two for ipc_session on 2026-12-17; the reason was not
  established. Used in D7 and assumption 25.
- The Rust Unstable Book, "sanitizer",
  https://doc.rust-lang.org/unstable-book/compiler-flags/sanitizer.html —
  AddressSanitizer supports `aarch64-apple-darwin` and
  `x86_64-unknown-linux-gnu`, and "works with non-instrumented code
  although it will impede its ability to detect some bugs". Used in
  assumption 4.
- rust-lang/rust pull request 138736, merged 2025-09-05 (1.91),
  https://github.com/rust-lang/rust/pull/138736 — sanitizers become target
  modifiers "except for these: AddressSanitizer, LeakSanitizer". Used in
  assumption 4.
- libfuzzer-sys 0.4.13, `libfuzzer/`, the copy of the published crate in
  the local Cargo registry, read 2026-12-17:
  - `FuzzerLoop.cpp`:
    - `kMaxUnitSizeToPrint = 256` (line 39);
    - `DumpCurrentUnit` prints a crashing input of up to that size as hex
      and then as text (174-187);
    - `PrintStats` prints `cov: N` only when N is not zero (325-356);
    - after the seed corpora it prints the `INITED` line, and if no input
      was interesting it prints `WARNING: no interesting inputs were found
      so far. Is the code instrumented for coverage?`, adds a fake input and
      carries on (843-864);
    - artifact names are the prefix, then `crash-`, `leak-`, `timeout-`,
      `oom-` or `slow-unit-`, then a hash (644-655 and the callers).
  - `FuzzerDriver.cpp` line 465: `minimized-from-`.
  - `FuzzerUtil.cpp` 38-53: bytes 32-126 are printed as themselves, `\`
    and `"` are escaped, and other bytes are printed in octal.
  - `FuzzerMutate.cpp` 493-519: the recommended dictionary and the `DE:`
    part of each `NEW` line print dictionary entries, which can come from
    the input, as text.
  - A search of `libfuzzer/` for `getenv` found only `TMPDIR` among the
    files `build.rs` compiles.
  Used in D7 and assumptions 14, 15, 29 and 36.
- The Cargo Book, Configuration, https://doc.rust-lang.org/cargo/reference/config.html,
  read 2026-12-17:
  - `build.rustflags`: "There are four mutually exclusive sources of extra
    flags. They are checked in order, with the first one being used",
    `CARGO_ENCODED_RUSTFLAGS` first, then `RUSTFLAGS`;
  - `build.rustc`: `CARGO_BUILD_RUSTC` or `RUSTC`;
  - `build.rustc-wrapper`: `CARGO_BUILD_RUSTC_WRAPPER` or `RUSTC_WRAPPER`;
  - `build.rustc-workspace-wrapper`: `CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER`
    or `RUSTC_WORKSPACE_WRAPPER`.
  Used in D7 and assumption 29.
- Sanitizers wiki, "SanitizerCommonFlags",
  https://github.com/google/sanitizers/wiki/SanitizerCommonFlags, read
  2026-12-17. The common flags, read from `ASAN_OPTIONS`, `LSAN_OPTIONS`
  and the like, include:
  - `exitcode` ("Override the program exit status if the tool found an
    error");
  - `detect_leaks`;
  - `include` ("read more options from the given file").
  Used in assumptions 20 and 29.
- GitHub Docs, Workflow commands, "Stopping and starting workflow
  commands",
  https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-commands,
  read 2026-12-17: `::stop-commands::{endtoken}` "Stops processing any
  workflow commands"; `::{endtoken}::` resumes; "Make sure the token you're
  using is randomly generated and unique for each run." Used in D7 and
  assumptions 15 and 30.
- actions/runner, `src/Runner.Common/ActionCommand.cs` and
  `src/Runner.Worker/ActionCommandManager.cs`, main branch, read 2026-12-17
  through a fetch tool that summarized the files; the statements here rest
  on the lines it quoted:
  - the `::` form is recognized only at the start of a line after leading
    whitespace (`TrimStart`, `StartsWith`);
  - the older `##[` form is recognized anywhere in a line (`IndexOf`);
  - `stop-commands` applies to both forms, and a token longer than six
    characters is masked.
  Used in assumption 15.
- rustup, `src/dist/manifestation.rs`, master, read 2026-12-17 through the
  same fetch tool: the manifest rustup keeps in the toolchain is written
  from the parsed manifest (`new_manifest.clone().stringify()`), not from
  the downloaded bytes, and each component is downloaded against the hash
  in the manifest. Used in D1.
- Rust Forge, "Other installation methods",
  https://forge.rust-lang.org/infra/other-installation-methods.html, read
  2026-12-17: the Rust release signing key is published at
  https://static.rust-lang.org/rust-key.gpg.ascii, and release artifacts
  have detached `.asc` signatures. Used in assumption 38 and in
  `docs/development.md`, The nightly toolchain.
- Keybase, user lookup for `rust`,
  https://keybase.io/_/api/1.0/user/lookup.json?usernames=rust&fields=public_keys, read
  2026-12-17. This is a secondhand source, a third party's record of the
  key rather than Rust's own publication: its PGP key fingerprint is
  `108F66205EAEB0AAA8DD5E1C85AB96E6FA1BE5FE`, the same as the one
  recorded in D1. Used in assumption 38.
- GnuPG, `doc/DETAILS`, https://raw.githubusercontent.com/gpg/gnupg/master/doc/DETAILS,
  read 2026-12-17: the `--status-fd` lines `GOODSIG`, `BADSIG`, `ERRSIG`,
  `EXPSIG`, `EXPKEYSIG` and `REVKEYSIG`, and `VALIDSIG`, whose last field
  is the primary key's fingerprint. Used in `docs/development.md`, The
  nightly toolchain.
