# Development

Surma is security-critical, so every toolchain, dependency and code
generator is pinned to an exact version with checksums committed to the
repository, apart from the recorded exceptions (`CLAUDE.md`, Supply chain).
Nothing is installed globally except:

- the Go and Rust toolchain managers themselves;
- GnuPG, for the one check that proposing a new nightly needs (Fuzzing the
  Rust agent, The nightly toolchain);
- a C++17 compiler, which builds libFuzzer into the fuzz targets (Fuzzing
  the Rust agent);
- the system's C toolchain, which includes the system linker, and its C
  library. The Rust toolchain links every binary, including the shipped
  agent, through the first and against the second. On Linux, Go's race
  tests use both too.

None of the last three is pinned (ADR 0003, assumptions 38 and 39; Pinned
toolchains and dependencies, below).

This guide describes the code on `main` as it is today. The agent is three
programs (ADR 0005): two services, and one that creates the host's ID. None of
them may be shipped yet:

- `surma-helper` is the Firewall Helper. It takes its listening socket as
  standard input, starts only with the user and the privileges of its unit,
  reports readiness at `boot_wait_limit` at the latest and sends systemd a
  status text.
- `surma-agent` is the Network Agent. It starts only as a user of its own
  without any capability, connects to `/run/surma/helper.sock`, offers the
  saved ruleset `/var/lib/surma/ruleset.bin`, and connects again when the
  connection ends. It does not contact a controller, and nothing writes that
  file yet. It tells systemd nothing.
- `surma-host-id` creates `/etc/surma/identity/host-id` once and ends. It never
  replaces an existing one. It runs as root and checks of its privileges only
  that its GID is not 0.

The two services read their files in `/etc/surma` (ARCHITECTURE.md §25.1). All
three programs use the libraries `surma-agent-core` and `surma-agent-io`. Only
tests start them so far, those by hand under systemd included (systemd tests by
hand, below).

Their systemd units are in `agent/packaging/systemd/`, and the files for the
users and groups, `/run/surma` and the kernel modules beside them in
`sysusers.d/`, `tmpfiles.d/` and `modules-load.d/`. No package installs them yet
(#55). `agent/crates/surma-helper/tests/units.rs`, an ordinary test, compares
the units, `sysusers.d` and `tmpfiles.d` with the texts of ADR 0005, D2 and D3.
Nothing in CI starts a unit or runs `systemd-analyze verify` (ADR 0005, U17). A
unit that is written as planned but does not work therefore passes CI. After a
change to a unit, or to what a program does under one, run the systemd tests by
hand.

Still to come: each shipped program is built by itself
(`cargo build -p <crate>`), so that a feature one of them needs is not switched
on in another.

## Pinned toolchains and dependencies

| What | Pinned in | Verified by |
|---|---|---|
| Go toolchain | `go.mod` (`go 1.27.5`) | Go checksum database, when a toolchain is downloaded |
| Go dependencies | `go.mod`, `go.sum` | Go checksum database (`sum.golang.org`) |
| buf, protoc-gen-go, protoc-gen-go-grpc | `tools/go.mod`, `tools/go.sum` | Go checksum database |
| Rust toolchain | `rust-toolchain.toml` (`1.98.1`) | rustup, SHA-256 against the release manifest |
| Rust dependencies | `agent/Cargo.toml` (`=x.y.z`), `agent/Cargo.lock` | Cargo, SHA-256 per crate |
| Rust nightly, for fuzzing only | `agent/fuzz/rust-toolchain.toml` (`nightly-2026-12-01`) | rustup, SHA-256 against the release manifest; the manifest's SHA-256 and signing key are recorded (Fuzzing the Rust agent, The nightly toolchain); CI checks the manifest's SHA-256 |
| Fuzzing dependencies | `agent/fuzz/Cargo.toml` (`=x.y.z`), `agent/fuzz/Cargo.lock` | Cargo, SHA-256 per crate; CI checks that every entry shared with `agent/Cargo.lock` is identical |

gRPC and Protocol Buffers were dropped on 2026-12-28 for a protocol of Surma's own
(ADR 0007). `buf`, both protoc plugins, the gRPC and protobuf modules in `go.mod`,
`proto/` and `gen/` are still here and are still checked. They go in one step of
their own (ADR 0007, Implementation steps, step 2), together with the commands and
CI steps for them below.

The build tools live in a separate module (`tools/`), so that their
dependencies never enter Surma's own binaries. For the same reason the fuzz
targets live in a separate workspace (`agent/fuzz/`, ADR 0003): neither the
nightly toolchain nor libFuzzer reaches the shipped agent. libFuzzer's C++
sources are compiled by the system's C++ compiler, which is not pinned. That
is a recorded exception, the user's decision, on the condition that nothing
it compiles reaches the shipped agent in any way (ADR 0003, assumption 39):
the shipped workspace does not use the `cc` crate, none of its build
scripts compiles C or C++ or links a library, and on Linux the only
library its crates link by a `#[link]` attribute is the system C library,
through `libc`. `agent/deny.toml` bans `cc`, `gcc` (`cc`'s old name),
`cmake` and `bindgen`, which compile C or C++ or run libclang, and
`pkg-config` and `vcpkg`, which find a C or C++ library for a build script
to link, so `cargo deny` fails if one of them enters the shipped
workspace's dependencies, build and dev dependencies included. Not caught:
a build script that runs a compiler itself, or that links a library or
sets the linker's search path or arguments with `cargo:rustc-link-lib`,
`rustc-link-search`, `rustc-flags` or `rustc-link-arg`; a library linked
by a `#[link]` attribute in a crate's Rust source, of any kind, with no
build script (`libc`'s links to the system C library are the accepted
case); prebuilt object files or archives shipped in a crate; a fork of
one of those crates under another name; and dependencies only for targets
other than the two Linux targets the policy checks. Adding any of these,
like adding those crates, needs the user's decision.

The build host's system linker and C library are not pinned either. To link
a binary, the shipped agent included, `rustc` runs the host's C compiler
driver (`cc`), which runs a linker and links against the host's C library.
On some targets `rustc` may have `cc` run the linker that the Rust toolchain
ships, which is pinned with it, instead of the system's; `cc` and the C
library are the host's either way
([rustc book](https://doc.rust-lang.org/1.98.1/rustc/codegen-options/index.html),
`linker` and `linker-features`). So this exception, unlike the C++
compiler's, does reach the shipped agent. It is recorded too, the user's
decision of 2026-12-17 (`CLAUDE.md`, Supply chain; see also ADR 0003,
assumption 39).

The build host's C toolchain, which includes the system linker, and its C
library are also a recorded exception for Go's race tests on Linux only. The
race detector needs cgo there, so `go test -race` compiles C code of the Go
standard library (in `runtime/race`, `runtime/cgo` and `net`) with the
host's C compiler and links it against the host's C library. The C sources
are pinned with the Go toolchain; the host's toolchain and library are not.
What they build serves the test run, and none of it is shipped. CI sets
`CGO_ENABLED=0` for its whole Go job and `CGO_ENABLED=1` for the race tests,
so no other step of that job builds with them.

The exception covers the standard library's C code only. Before the race
tests, a CI step therefore fails, naming the packages, if a package outside
the standard library has C or SWIG code that the race tests would compile,
or a prebuilt object file (`.syso`). Go links such a file without a C
compiler, even with `CGO_ENABLED=0`, so the step looks for them in every way
CI builds Go code: our module as the race tests build it, our module as the
other steps build it, without cgo and `-race`, and the build tools
(`tools/`). It only lists packages (`go list`), for the platform CI runs on,
and compiles nothing. It is not part of the local merge
bar: only a Go dependency, or such code of our own, can make it fail, and CI
runs it on every pull request.

The exception, the CI setting and having such a check are the user's
decisions of 2026-12-23 (`CLAUDE.md`, Supply chain); the check's form is
the architect's. To keep to the exception on your own Linux machine, set
`CGO_ENABLED` as CI does (the architect's addition):

```bash
export CGO_ENABLED=0
CGO_ENABLED=1 go test -race ./...
```

On macOS nothing needs setting: there the race detector and the standard
library's `net` and `os/user` need no C compiler
([Go 1.20 release notes](https://go.dev/doc/go1.20)).

Before adding or upgrading a dependency:

- prefer the standard library, especially in the Firewall Helper;
- use a release that has been public for at least a week;
- pin the exact version, with default features off where possible;
- review what it pulls in (`go mod graph`, `cargo tree`).

To pin the exact Go toolchain rather than a minimum, set
`GOTOOLCHAIN=go1.27.5`, as CI will.

## Common tasks

Run everything from the repository root unless noted.

```bash
go test ./...
```

```bash
cd agent && cargo test --locked && cargo clippy --locked --all-targets -- -D warnings
```

Lint the former protobuf contract and regenerate the Go code in `gen/go` (the
generated code is committed). CI checks both until ADR 0007's step 2 removes them:

```bash
go tool -modfile=tools/go.mod buf lint
```

```bash
go tool -modfile=tools/go.mod buf generate
```

Regenerate the shared ruleset test vectors after changing the format. Both
implementations must then pass them:

```bash
go test ./internal/ruleset -run TestVectors -update
```

Fuzz the Go ruleset decoder:

```bash
go test ./internal/ruleset -run '^$' -fuzz FuzzDecode -fuzztime 5m
```

## Fuzzing the Rust agent

The Firewall Helper's input parsers, and those of the agent's bootstrap
inputs and saved ruleset (ADR 0004, D4), are fuzzed with libFuzzer (ADR
0003). The targets live in their own workspace, `agent/fuzz/`, with a pinned
nightly toolchain (`agent/fuzz/rust-toolchain.toml`), lock file and
cargo-deny policy (`agent/fuzz/deny.toml`); nothing in it is part of the
shipped agent. There is no cargo-fuzz: the targets are built with plain
`cargo`.

| Target | Drives | `-max_len` |
|---|---|---|
| `ruleset_decode` | `surma_ruleset::decode` | 4096 |
| `ruleset_verify` | `surma_ruleset::verify` and `verify_digest` | 4161 |
| `ruleset_validator` | `surma_ruleset::Validator`, records in any order | 4096 |
| `ipc_frame` | `surma_ipc::Machine::handle`, one message in a prepared state | 300 |
| `ipc_session` | `surma_ipc::Machine::handle` and `disconnect`, a sequence of messages | 8192 |
| `nft_acks` | `surma_nft::AckCollector`, the replies to a batch | 1024 |
| `nft_events` | `surma_nft::classify_events` and `NetlinkKernel::drain_events` | 4096 |
| `nft_marker` | `surma_nft::Marker::parse` and `encode` | 128 |
| `nft_read` | `NetlinkKernel::read_table`, `generation` and `foreign_base_chains`, over a scripted socket | 8192 |
| `agent_inputs` | `surma_agent_core`'s parsers of `surma.conf`, `agent.conf`, `helper.conf`, `failsafe.conf`, key file names, key files and `host-id`, one per input | 4096 |
| `saved_ruleset` | `surma_agent_core::SavedRuleset`, the saved `ruleset.bin` | 4096 |

Each target checks more than "does not crash". ADR 0003 lists the checks,
which come from the spec and the ADRs; the input layouts are documented in
`agent/fuzz/harness/src/`.

Building libFuzzer needs a C++17 compiler: `g++` on Linux (Ubuntu package
`g++`), the Xcode Command Line Tools on macOS (`xcode-select --install`).
It is not pinned (Pinned toolchains and dependencies, above).

Run everything below in `agent/fuzz/`. `rustup toolchain install` installs
the pinned nightly the first time. Set your machine's target triple:

```bash
export FUZZ_TRIPLE=aarch64-apple-darwin   # x86_64-unknown-linux-gnu on Linux
```

Build the targets, instrumented for libFuzzer and AddressSanitizer. The
explicit `--target` keeps these flags off build scripts and proc macros. On
Linux, add `-Cllvm-args=-sanitizer-coverage-stack-depth`, as CI does:

```bash
RUSTFLAGS='-Cpasses=sancov-module -Cllvm-args=-sanitizer-coverage-level=4 -Cllvm-args=-sanitizer-coverage-inline-8bit-counters -Cllvm-args=-sanitizer-coverage-pc-table -Cllvm-args=-sanitizer-coverage-trace-compares -Cllvm-args=-simplifycfg-branch-fold-threshold=0 -Zsanitizer=address --cfg fuzzing -Cdebug-assertions=on -Coverflow-checks=on -Ccodegen-units=1' \
  cargo build --locked --release --target "$FUZZ_TRIPLE" -p surma-fuzz --bins
```

Write the seed corpora and the committed regression inputs into a working
directory. The seeds are generated from `testdata/ruleset/vectors.txt`, the
worked examples of spec §24, for the `nft_` targets the netlink layouts of
ADR 0002 and the marker grammar of spec §25, and for `agent_inputs` texts
written from ADR 0004, D4. The tool also checks that the session seeds
produce the responses the spec gives, and that each seed of the `nft_`
targets, `agent_inputs` and `saved_ruleset` gives its expected result. A
change to a rule that a seed stands on therefore fails here until the seed
follows. The tool refuses to overwrite `seeds/` or `regressions/`:

```bash
w="$PWD/target/fuzz-work"
rm -rf "$w/seeds" "$w/regressions"
cargo run --locked --release -p surma-fuzz-harness --bin surma-fuzz-corpus -- "$w"
```

Fuzz one target, here `ipc_session` for ten minutes, with its `-max_len`
from the table. New inputs go to the first directory, `corpus/`, which you
may keep between runs; crashes go to `artifacts/`:

```bash
t=ipc_session
mkdir -p "$w/corpus/$t" "$w/artifacts/$t"
"target/$FUZZ_TRIPLE/release/$t" -max_total_time=600 -max_len=8192 \
  -timeout=10 -rss_limit_mb=2048 -artifact_prefix="$w/artifacts/$t/" \
  "$w/corpus/$t" "$w/seeds/$t" "$w/regressions/$t"
```

Replay a single input, for example a crash, by passing the file instead of
directories:

```bash
"target/$FUZZ_TRIPLE/release/$t" -artifact_prefix="$w/artifacts/$t/" "$w/artifacts/$t/crash-<sha1>"
```

LeakSanitizer is not available on macOS, so leaks are detected only on
Linux, which includes CI.

### Regression inputs

Every crashing input is kept as a regression input, committed with its fix,
and replayed on every CI run. Regression inputs live in
`agent/fuzz/regressions/<target>/<name>.hex`, where `<name>` is
`[a-z0-9_-]+` (libFuzzer's `crash-<sha1>` fits). The file is hex text:
whitespace is ignored, and a line whose first non-blank character is `#` is
a comment, so a reviewer can read what the input is and why it is there.
Working through this repository's agents, the session does not write the
file but gives the hex to `test-author` (last paragraph of this section).
By hand: for a crash in CI, the job's last step prints the command that
writes the file. For a local crash:

```bash
f="$w/artifacts/$t/crash-<sha1>"
mkdir -p "regressions/$t"
printf '%s\n' "$(od -An -v -tx1 "$f" | tr -d ' \n')" > "regressions/$t/<name>.hex"
```

Name it after what the input does. Check that the replay fails before the
fix and passes after it:

```bash
rm -rf "$w/seeds" "$w/regressions"
cargo run --locked --release -p surma-fuzz-harness --bin surma-fuzz-corpus -- "$w"
mkdir -p "$w/artifacts/$t"
"target/$FUZZ_TRIPLE/release/$t" -runs=0 -artifact_prefix="$w/artifacts/$t/" "$w/regressions/$t"
```

Pass `-artifact_prefix` to every run, as above. Without it, libFuzzer
writes `crash-`, `leak-`, `timeout-`, `oom-`, `slow-unit-` and
`minimized-from-` files into the current directory. `agent/fuzz/.gitignore`
ignores such files only at the top of `agent/fuzz/`, so that a regression
input named `crash-<sha1>.hex` under `regressions/` is never ignored.

The tool rejects a directory under `regressions/` that is not a target name
and a file that is not a valid `<name>.hex`, so an input cannot silently
stop being replayed.

In this repository the `test-author` agent writes regression input files:
the user decided on 2026-12-22 to extend its guard to allow writing to
`agent/fuzz/regressions/` (ADR 0003, assumption 22). The rest is the
session's convention: the session gives `test-author` the exact hex,
`test-author` adds a `#` comment line saying what the input is and why it
is kept, and the session commits the file with the fix. The guard admits
`agent/fuzz/regressions/*/*.hex` for writing and no reads under
`agent/fuzz/regressions/`, so `test-author` writes each file whole. The
guard also admits deeper `.hex` paths; use only `<target>/<name>.hex`.
The guard of `coder` and `junior-coder` refuses them any write there.

### Checks

CI also runs, in `agent/fuzz/`:

```bash
awk -f lock-check.awk ../Cargo.lock Cargo.lock
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo deny --locked check
```

### Coverage floors

The fuzzing job fails unless each target, in its 30 seconds (160 on the
nightly run):

- ran at least 1,000 inputs;
- never printed libFuzzer's warning `no interesting inputs were found`;
- printed the harness's self-check line (below);
- reached at least its coverage floor.

The coverage is the `cov:` figure of the target's `INITED` line: the number
of code locations the seeds and regression inputs reach before any
mutation. The seeds are generated, not sampled, so on one machine the
figure changes only when the code does. Between runners it can vary a
little, because `sha2` and `curve25519-dalek` choose code by CPU feature.
Uninstrumented code, or a target that skips its body, shows a figure near
zero.

The floors are in the `Fuzz` step of `.github/workflows/ci.yml`, next to
each target's `-max_len`. Each is 80% of the target's `INITED` figure on
the runner, rounded down to a multiple of ten. The step prints both numbers
for every target.

When a change takes a target below its floor, find out why first. A lost
compiler flag, or a harness that stopped reaching code, is a bug. If the
loss is intended (code was removed), set that floor to 80% of the new
figure in the same pull request and say why in its description. A floor
may be raised the same way after coverage grows, also with the reason in
the description. A pull request that moves to a new nightly may lower a
floor to 80% of the new figure, with the reason in its description
(The nightly toolchain). Take the figure from the CI job's output, not
from a local run: the floor is compared with what CI measures.

Some variables and files can make a run pass without fuzzing what was
meant, so the job refuses them:

- it refuses to build if any of these is set:
  - a `CARGO_` variable other than `CARGO_HOME` and `CARGO_TERM_COLOR`;
  - a `RUSTUP_` variable other than `RUSTUP_HOME`, such as
    `RUSTUP_TOOLCHAIN`;
  - `RUSTC` or a `RUSTC_` variable;
  - `CUSTOM_LIBFUZZER_PATH` or `CUSTOM_LIBFUZZER_STD_CXX`;
  - a `cc` crate variable for the C++ compiler, the archiver, their flags
    or the C++ library (`CXX`, `CXXFLAGS`, `AR` and the rest, with their
    `HOST_`, `TARGET_` and per-triple forms), or one of its `CC_` or
    `CRATE_CC_` switches or `CROSS_COMPILE`;
  - a variable that GCC or Clang reads to find headers, subprograms or
    options (`CPATH`, `GCC_EXEC_PREFIX` and the like);
  - `LIBRARY_PATH` or `LD_RUN_PATH`, which change the libraries the
    targets are linked against or load;
  - `BASH_ENV`, an exported shell function (a `BASH_FUNC_` variable),
    `SHELLOPTS` or `BASHOPTS`, any of which can change what the build
    step runs; its shell already ignores all four (below), so this is a
    second layer;
- it refuses to build if a `.cargo/config` or `.cargo/config.toml` exists in
  `agent/fuzz/`, any directory above it, or `CARGO_HOME`;
- it refuses to build unless `rustc --version` is the nightly's exact
  version, checked again in the build step; that step also prints `HOME`,
  and whether `CARGO_HOME` and `RUSTUP_HOME` are set, and trusts all three
  as the runner's environment (ADR 0003, assumption 29);
- it refuses to run the targets if `RUST_LIBFUZZER_DEBUG_PATH`,
  `ASAN_OPTIONS` or `LSAN_OPTIONS` is set.

The build, replay and fuzz steps run in bash's privileged mode: their
shell is `bash --noprofile --norc -p -eo pipefail {0}`, GitHub's command
for `shell: bash` with `-p` added. In that mode bash does not run the file
that `BASH_ENV` names, imports no exported function, and ignores
`SHELLOPTS` and `BASHOPTS` (and `CDPATH` and `GLOBIGNORE`) from the
environment. Without it, all of these act before a step's first line,
where no refusal can see them: an exported function named like a command
the checks use, such as `exit`, or named `command`, or `SHELLOPTS=noexec`,
which makes bash read the step without running it and pass, would defeat
the checks. The session's runs of these steps on a Linux VM showed each of
these, and that `-p` stops them (ADR 0003, Sources). bash still reads
`POSIXLY_CORRECT` and `BASH_COMPAT` in privileged mode; the session's
check found that neither changes what the three steps do, and both are
trusted (below).

These refusals, and privileged mode, catch a stray or misconfigured
setting: one in the runner image or the workflow, or one that an earlier
step wrote to `$GITHUB_ENV` or `$GITHUB_PATH` by mistake. They do not
defend against a hostile earlier step in the same job, which runs as the
same user and could just as well change `~/.rustup`, `~/.cargo`, the
extracted crate sources, the compiler or `bash` itself directly. Within
that limit `HOME`, `PATH`, `LD_PRELOAD`, `LD_LIBRARY_PATH`, `CARGO_HOME`,
`RUSTUP_HOME`, `POSIXLY_CORRECT`, `BASH_COMPAT` and `EXECIGNORE` are
trusted as the runner's environment (ADR 0003, assumption 20).
`EXECIGNORE`, which hides commands from bash's search of `PATH`, is
trusted on reasoning, not on a test: hiding a command either fails the
step or runs another file of that name from `PATH`, which a change to
`PATH` could do as well.

Only the build, replay and fuzz steps run in privileged mode. Every other
run step, in the fuzzing job and in the Go, Rust and nftables jobs, runs
under a shell that runs the `BASH_ENV` file, imports exported functions
and honours `SHELLOPTS` and `BASHOPTS`, so a stray setting of one of them
could make such a step pass without running, the Rust job's `cargo deny`
check included. A setting that reaches the whole workflow (from the runner
image or the workflow's top-level `env:`) also reaches the fuzzing job's
build step, which refuses it and fails the run, although the other jobs
still show as passed; that refusal is what catches it, as long as every
job runs on the same image with the same top-level environment. A setting
that reaches only one other job (its own `env:`, or a write to
`$GITHUB_ENV` by one of its steps) is not caught; adding one to `ci.yml`
is a reviewed change. This is a recorded limit (ADR 0003, assumption 20).

ADR 0003, D7 and assumptions 20 and 29, gives the reasons and the full
lists. Two checks then confirm what the refusals protect:

- after the build, each binary must contain `__asan_init`, the
  AddressSanitizer runtime's initializer;
- the harness checks, once per process before its first input, that a
  debug assertion and an integer overflow each panic, and prints
  `surma-fuzz-harness: self-check passed: debug assertions and overflow checks are on`.
  If either does not panic, the target, and the corpus tool, panic with
  `harness: self-check: …` before any input runs. The job fails if a
  target's log lacks the line.

### The nightly toolchain

rustup installs `nightly-2026-12-01` from the dated release manifest
`https://static.rust-lang.org/dist/2026-12-01/channel-rust-nightly.toml`,
whose SHA-256 is:

```text
83821119ab300f6967bb73ce7ea98795598403dfdee4ac132af71f5898b86f7d
```

This equals the published `channel-rust-nightly.toml.sha256`. On 2026-12-16
the session also checked the manifest's signature, with a throwaway keyring
holding only the Rust release signing key, fingerprint
`108F 6620 5EAE B0AA A8DD 5E1C 85AB 96E6 FA1B E5FE`, and it was good.

rustup verifies each component against the SHA-256 in the manifest, but it
does not verify the manifest's signature. The manifest is therefore trusted
because TLS reaches `static.rust-lang.org`. To check it yourself:

```bash
curl -fsSL --proto '=https' --tlsv1.2 -o channel-rust-nightly.toml https://static.rust-lang.org/dist/2026-12-01/channel-rust-nightly.toml
echo "83821119ab300f6967bb73ce7ea98795598403dfdee4ac132af71f5898b86f7d  channel-rust-nightly.toml" | sha256sum --check --strict
```

On macOS, use `shasum -a 256 --check` instead of `sha256sum --check
--strict`.

CI downloads the same manifest before installing the toolchain
and fails if its SHA-256 differs (step "Nightly release manifest"). That
detects a manifest replaced on the server. It does not make rustup use the
bytes checked, because rustup fetches the manifest again itself.

A new nightly is a dependency change, and Dependabot does not watch
`agent/fuzz/`, so it is proposed by hand:

1. Choose a nightly that has been public for at least a week, and get the
   user's approval for it.
2. Check the new manifest's signature and hash it with the script below.
3. In one pull request, change:
   - `agent/fuzz/rust-toolchain.toml`;
   - the URL and SHA256 of the CI step "Nightly release manifest";
   - the rustc version string that the fuzzing job's "Toolchain" and
     "Build the fuzz targets" steps expect;
   - the URL, hash and date in this subsection, and the nightly's row in
     the table under Pinned toolchains and dependencies;
   - ADR 0003, D1 and Context, recording the user's approval.
4. If the new nightly changes a target's `INITED` figure, the same pull
   request may lower that floor to 80% of the new figure, with the reason
   in its description (Coverage floors).
5. `senior-security-auditor` audits the pull request before it merges.

The check needs GnuPG 2 (`gpg`), which macOS does not ship. gpg is a
developer tool, used only for this check: CI does not use it, and nothing
is built with it.
It is not pinned (ADR 0003, assumption 38); the trust
anchor is the key fingerprint below, which the script checks.

The Rust release signing key is published at
`https://static.rust-lang.org/rust-key.gpg.ascii` (Rust Forge, Other
installation methods). The script trusts a signature only if the primary
fingerprint of the key that made it is
`108F 6620 5EAE B0AA A8DD 5E1C 85AB 96E6 FA1B E5FE`, the one recorded
above.

The script runs in a subshell with `set -eu`. It works in a new temporary
directory with a throwaway keyring, so it changes neither your own
keyring nor the current directory, and it stops at the first command that
fails. It deletes the directory when it exits. Run it from any directory:

```bash
d=YYYY-MM-DD   # the new nightly's date
(
  set -eu
  k="$(mktemp -d)"
  export GNUPGHOME="$k/gnupg"
  trap 'gpgconf --kill all >/dev/null 2>&1 || true; rm -rf "$k"' EXIT
  cd "$k"
  mkdir -m 700 "$GNUPGHOME"
  curl -fsSL --proto '=https' --tlsv1.2 -o rust-key.gpg.ascii https://static.rust-lang.org/rust-key.gpg.ascii
  curl -fsSL --proto '=https' --tlsv1.2 -o channel-rust-nightly.toml "https://static.rust-lang.org/dist/$d/channel-rust-nightly.toml"
  curl -fsSL --proto '=https' --tlsv1.2 -o channel-rust-nightly.toml.asc "https://static.rust-lang.org/dist/$d/channel-rust-nightly.toml.asc"
  gpg --batch --quiet --import rust-key.gpg.ascii
  gpg --batch --status-fd 1 --verify channel-rust-nightly.toml.asc channel-rust-nightly.toml >status
  awk -v fpr=108F66205EAEB0AAA8DD5E1C85AB96E6FA1BE5FE '
    $1 != "[GNUPG:]" { next }
    $2 == "GOODSIG" { good++ }
    $2 == "VALIDSIG" { valid++; if ($NF == fpr) ok++ }
    $2 ~ /^(BADSIG|ERRSIG|EXPSIG|EXPKEYSIG|REVKEYSIG)$/ { bad++ }
    END { if (good == 1 && valid == 1 && ok == 1 && !bad) print "signature: ok"
          else { print "signature: NOT OK"; exit 1 } }' status
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum channel-rust-nightly.toml
  else
    shasum -a 256 channel-rust-nightly.toml
  fi
)
```

The check passes only if the subshell exits with status 0 and prints
`signature: ok` followed by the manifest's hash; record that hash in
step 3. Anything else stops the update. If the Rust key has expired, been
revoked or been replaced, do not trust another key: the user decides.

### The lock file

`agent/fuzz/Cargo.lock` holds libFuzzer's dependencies and those of the
shipped crates the targets use. The lock check, `agent/fuzz/lock-check.awk`,
which the fuzzing job runs in the step "Lock file agrees with the agent's"
of `.github/workflows/ci.yml`, enforces that:

- an entry for a crate that `agent/Cargo.lock` also has is identical to that
  file's entry: same version, source, checksum and dependencies;
- every other entry is `surma-fuzz` or `surma-fuzz-harness`, or one of the
  crates approved for fuzzing, from crates.io: `libfuzzer-sys` 0.4.13,
  `arbitrary` 1.5.0, `cc` 1.12.0, `find-msvc-tools` 0.1.16, `shlex` 2.0.1,
  `jobserver` 0.1.32 and `libc` 0.2.189 (normally also in
  `agent/Cargo.lock`, so the first rule applies to it);
- no crate appears twice, and the file holds nothing but Cargo's header and
  `[[package]]` entries.

Crates in `agent/Cargo.lock` that the targets do not use, such as the
socket layer `surma-nlsock` and `rustix`, do not appear.

The next step of the job runs the same program against six altered copies
of the file:

- a changed checksum in the shared `sha2` entry;
- a second `libc` entry;
- a `[metadata]` section;
- a CRLF line ending on the shared `sha2` entry's checksum line;
- an unapproved crate;
- a changed dependency list in the shared `sha2` entry.

The step fails unless the program refuses each copy with exit status 1 and
prints the `lock check:` message of the rule that copy breaks (ADR 0003,
assumption 31). So it is tested on every run with the runner's own `awk`,
and a copy refused for the wrong reason fails the step.

The file is written only by Cargo, in `agent/fuzz/`:

1. To create it: `cp ../Cargo.lock Cargo.lock`, then
   `cargo update --workspace`. Cargo drops every entry the fuzz workspace
   does not use. Then, for each approved crate that Cargo resolved to
   another version, run `cargo update -p <crate> --precise <approved version>`.
2. When `agent/Cargo.lock` changes a crate that also appears here, make the
   same change:
   `cargo update -p <crate>@<old version> --precise <version in agent/Cargo.lock>`.
3. Then run the lock check here:
   `awk -f lock-check.awk ../Cargo.lock Cargo.lock`. It prints
   `lock check: pass, …` and exits 0, or prints one `lock check:` line per
   problem and exits 1.

Changing a fuzzing dependency or the nightly is a dependency change like
any other: it needs the user's approval and a senior security audit before
it merges.

## Tier 2 tests (real kernel)

The Firewall Helper's netlink code and the agent's Linux I/O are tested
against a real Linux kernel (`docs/linux-agent-security-spec.md` §44,
ADR 0002 section 10, ADR 0004 D15, ADR 0005 Test plan). There are three kinds
of test:

- **Ordinary tests.** A plain `cargo test` runs them. Some need Linux, but no
  privilege.
- **Tier 2 tests, marked ignored.** They need a capability or a network
  namespace. A plain `cargo test` skips them.
- **Whole-program tests,** also marked ignored, with names that begin with
  `whole_program_`. They need root and have a command of their own.

Run all three before opening a pull request that touches `agent/`. On macOS
that takes a virtual machine.

### Check the Linux-only code on macOS

`surma-nlsock`, the Linux parts of `surma-agent`, `surma-helper` and
`surma-host-id`, and most of `surma-agent-io` (all but a part of its logging)
are empty on macOS, so check them for the Linux targets. This needs no linker
and no virtual machine:

```bash
rustup target add --toolchain 1.98.1 x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu
```

```bash
cd agent && cargo clippy --locked --all-targets --target aarch64-unknown-linux-gnu -- -D warnings
```

### The virtual machine

The user approved this setup on 2026-12-13. The virtual machine is a Lima
instance named `surma-test`, running the Ubuntu 24.04 cloud image of
2026-10-17 for arm64. The image's SHA-256 below matches the published
`SHA256SUMS`; the signature of that file was not verified.

1. Save this as a file outside the repository, with the path of your
   checkout filled in:

   ```yaml
   vmType: vz
   cpus: 4
   memory: 6GiB
   disk: 30GiB
   images:
     - location: "https://cloud-images.ubuntu.com/releases/noble/release-20261017/ubuntu-24.04-server-cloudimg-arm64.img"
       arch: aarch64
       digest: "sha256:50e24e1fb79e89116e939d90aa7738f7af48c442fa1bc2510131e0b39c50348e"
   mounts:
     - location: "/path/to/Surma"
       writable: false
   containerd:
     system: false
     user: false
   ssh:
     loadDotSSHPubKeys: false
     forwardAgent: false
   portForwards:
     - guestIP: "0.0.0.0"
       guestPortRange: [1, 65535]
       proto: any
       ignore: true
   ```

2. Create it and open a shell in it:

   ```bash
   limactl start --name=surma-test /path/to/surma-test.yaml
   ```

   ```bash
   limactl shell surma-test
   ```

3. In the virtual machine, install the packages from Ubuntu's archive
   snapshot of 2026-12-06, so that the versions cannot drift:

   ```bash
   sudo apt update --snapshot 20261206T000000Z
   ```

   ```bash
   sudo apt install --no-install-recommends --snapshot 20261206T000000Z \
     gcc gcc-13=13.3.0-6ubuntu2~24.04.1 libc6-dev=2.39-0ubuntu8.12 \
     binutils=2.42-4ubuntu2.11 nftables=1.0.9-1ubuntu0.2 \
     libnftables1=1.0.9-1ubuntu0.2 libnftnl11=1.2.6-2build1
   ```

4. Install rustup 1.29.3 and the pinned toolchain:

   ```bash
   curl -fsSL --proto '=https' --tlsv1.2 -o rustup-init \
     https://static.rust-lang.org/rustup/archive/1.29.3/aarch64-unknown-linux-gnu/rustup-init
   echo "9f608c142e0e38a78957d0661ba1dfaf0b6fb37184cfaa4b9a0aa57af6184282  rustup-init" | sha256sum --check --strict
   chmod +x rustup-init
   ./rustup-init -y --default-toolchain none --profile minimal
   . "$HOME/.cargo/env"
   rustup set auto-self-update disable
   rustup toolchain install 1.98.1 --profile minimal
   ```

### Run the tests

Run these in the virtual machine, in `agent/` of the mounted checkout. The
mount is read-only, so the build output goes elsewhere. Build first, because
the test namespace has no network:

```bash
export CARGO_TARGET_DIR="$HOME/surma-target"
```

```bash
cargo test --locked --no-run --workspace
```

Then the ordinary and the Tier 2 tests:

```bash
sudo unshare -n -- setpriv --reuid="$(id -u)" --regid="$(id -g)" --clear-groups \
  --inh-caps=+net_admin --ambient-caps=+net_admin -- \
  env "PATH=$PATH" "HOME=$HOME" "CARGO_TARGET_DIR=$CARGO_TARGET_DIR" \
  cargo test --locked --offline --workspace -- --include-ignored --skip whole_program_
```

`unshare -n` creates a private network namespace as root. `setpriv` then
runs the tests as your own user with one capability, `CAP_NET_ADMIN`, which
is close to how the Firewall Helper itself runs. Keep `--workspace`: with
crates named one by one, the ignored tests of a crate that is not named are
skipped and nothing shows it.

Last, the whole-program tests, as root:

```bash
(
  set -eu
  export CARGO_TERM_COLOR=never
  expected=15
  out="$(cargo test --locked --offline --no-run --workspace 2>&1)" || {
    printf '%s\n' "$out"
    exit 1
  }
  printf '%s\n' "$out"
  bins="$(printf '%s\n' "$out" | sed -n 's|^ *Executable .*(\(.*\))$|\1|p')"
  found=0
  root_bins=""
  for bin in $bins; do
    bin="$(realpath "$bin")"
    list="$("$bin" --list --ignored whole_program_)"
    count="$(printf '%s\n' "$list" | grep -c ': test$' || true)"
    if [ "$count" -gt 0 ]; then
      found=$((found + count))
      root_bins="$root_bins $bin"
    fi
  done
  echo "whole_program_ tests: $found found, $expected expected"
  test "$found" -eq "$expected"
  for bin in $root_bins; do
    sudo unshare -n -- env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin \
      "$bin" --ignored --test-threads=1 whole_program_
  done
)
```

These tests start the built programs with `setpriv`: `surma-helper` as UID
64998 with only `CAP_NET_ADMIN`; `surma-agent`, or a client in its place, as
UID 64999 without any capability; and `surma-host-id` as UID 0 with GID 64997
and without any capability. Three cases start `surma-host-id` with GID 0
instead, also without any capability; it then refuses the GID, or an argument,
before it looks at any file. Keep `--workspace`: the test of both programs
together takes `surma-helper` from the build output beside `surma-agent`.

- cargo does not run as root. Only the built test programs that contain such
  tests do, with an empty environment but for `PATH`.
- The command asks every test program of the workspace, as your own user, how
  many of these tests it has, and fails unless the sum is the number in
  `expected`. The command above skips them by name, so a lost test, or one in
  an unexpected file, would otherwise go unnoticed. When you add or remove a
  `whole_program_` test, change the number here and in
  `.github/workflows/ci.yml` (`WHOLE_PROGRAM_TESTS`).
- Run them only in the virtual machine. They are root there, and only the
  network namespace separates them from it.

The tests with `worst_case` in their name apply rulesets at the limits. With
another listener to nf_tables events, which one of them opens itself, the
virtual machine's available memory fell by about 530 MiB (spec §40; ADR 0002,
V1). To see the times they print, add `--nocapture` after `--include-ignored`.

### What the tests need from the host

- **Only `lo` in a new network namespace.** Every test that touches nftables
  refuses to run if it sees another interface, because those tests flush the
  ruleset. If a tunnel module (`ipip`, `sit`, `ip_gre`, `ip6_tunnel`) is
  loaded on the host, the kernel adds a fallback device to each new
  namespace, and every such test fails. Do not weaken the check; fix the
  host.
- **Root, `setpriv`, `unshare`, and none of `/etc/surma`, `/run/surma` and
  `/var/lib/surma`** for the whole-program tests. Not as root, they fail and
  say so. They create the directories they need and remove them at the end. If
  one exists, they fail and leave it as it is. A run that was killed leaves
  them behind, and possibly a running program. Clean up before
  anything else, and only in the virtual machine:

  ```bash
  sudo pkill -x surma-helper
  sudo pkill -x surma-agent
  sudo pkill -x surma-host-id
  sudo rm -rf /etc/surma /run/surma /var/lib/surma /tmp/surma-helper-* /tmp/surma-agent-* /tmp/surma-host-id-*
  ```

  After a test of one of the services, `/etc/surma` holds a test key as a
  trusted ruleset key, and its private half can be derived from this public
  repository. Never install Surma over it.
- **No `/etc/surma`, and no root,** for ordinary tests of `surma-host-id`. Two
  of them start the built program and refuse to if `/etc/surma` exists, because
  as root it would create a real host ID. One needs a directory that it cannot
  write to, and fails as root, by design. So does one in `surma-agent-io`,
  which needs an `identity/` that it cannot enter (mode 0050).
- **No root, no `CAP_SYS_PTRACE`, and Yama's `kernel.yama.ptrace_scope` at 0
  or 1** for `core_dumps_are_disabled` in `surma-agent-io`. This is an ordinary
  test, so a plain `cargo test` as root fails on it, by design. The test shows
  that a parent process can open the memory of its child before the call and
  no longer after it. As root, or with that capability, the second attempt
  would succeed as well. With `ptrace_scope` 2 or 3 the first one fails
  already, and the test says that it proves nothing. (That 2 and 3 forbid it
  is read from the source of Linux 5.15, `security/yama/yama_lsm.c` and
  `fs/proc/base.c`, not tried.)
- **The `mkfifo` command** for the file tests.
- **The nf_tables modules, and `nf_log_syslog`.** The helper's startup probe
  uses `log`, which needs a log backend. In the virtual machine the kernel
  loaded all of them itself. If one is missing, the probe is refused and most
  tests fail.
- **`net.core.rmem_default` at 212992**, the kernel's default in the
  virtual machine. The event overflow test has to fill a socket's receive
  buffer, and neither the helper nor the tests set one, so every socket gets
  this value. With a much larger value the test fails at its own
  precondition, "the event socket overflowed". The value is one for the
  whole host: a new network namespace has no copy of its own, so `sysctl`
  inside the test namespace cannot change it (from Linux 6.11 it can read
  it there; on 6.8 it cannot even do that). Check it, and set it on the
  host if it differs:

  ```bash
  sysctl net.core.rmem_default
  sudo sysctl -w net.core.rmem_default=212992
  ```

  The kernel computes its default from the size of its own socket buffer
  structures, so a kernel built differently can start with another value.
  GitHub's `ubuntu-24.04` runner starts with 1048576, for a reason not yet
  known (ADR 0002, D4).

## systemd tests by hand

These tests install the built programs and their units in a virtual machine,
start them under systemd, reboot five times, measure the memory of the Helper's
unit and remove everything again. CI does not run them (ADR 0005, U17); #57 will
automate such tests. ADR 0005 has the results so far ("Virtual machine results so
far", sixth run). The blocks below stand in the form in which they last passed,
except for `SRC` in `lib.sh`: all of them, in this order, on both machines on
2026-12-28, with the final units. There is no `b-v12` any more: `b-v17` and
`b-v18` replace it.

### The two machines

| | `surma-test` | `surma-test-22` |
|---|---|---|
| Ubuntu | 24.04 | 22.04 |
| systemd | 255 | 249 |
| Linux | 6.8 | 5.15 |
| `nft` | 1.0.9 | 1.0.2 |

`surma-test` is the machine of "The virtual machine", above. The user approved
`surma-test-22` on 2026-12-25, and what is installed in it on 2026-12-28. It is
for these tests only. The whole-program tests, which run as root, belong to
`surma-test` and CI (ADR 0005, U16).

To create `surma-test-22`:

1. Use the Lima file of "The virtual machine" with this image. Its SHA-256 is
   that of the published `SHA256SUMS`; the signature of that file was not
   verified:

   ```yaml
   images:
     - location: "https://cloud-images.ubuntu.com/releases/jammy/release-20261213/ubuntu-22.04-server-cloudimg-arm64.img"
       arch: aarch64
       digest: "sha256:da58081ede3524e4807735659f93c34e5ca15a329a382f720bbc4ea0b7d3b0fb"
   ```

   ```bash
   limactl start --name=surma-test-22 /path/to/surma-test-22.yaml
   ```

2. In the virtual machine, take the packages from Ubuntu's archive snapshot of
   2026-12-14, so that the versions cannot drift. `apt --snapshot` does not work
   here, because the image uses `ports.ubuntu.com`, which does not support it.
   Instead, `/etc/apt/sources.list` names the snapshot itself, with nothing else
   in the file:

   ```
   deb https://snapshot.ubuntu.com/ubuntu/20261214T000000Z jammy main universe
   deb https://snapshot.ubuntu.com/ubuntu/20261214T000000Z jammy-updates main universe
   deb https://snapshot.ubuntu.com/ubuntu/20261214T000000Z jammy-security main universe
   ```

   So that cloud-init does not write the old list again at a start,
   `/etc/cloud/cloud.cfg.d/99-surma-test-apt.cfg` holds:

   ```yaml
   apt: {preserve_sources_list: true}
   ```

   Automatic upgrades are off:

   ```bash
   sudo systemctl disable --now apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service
   ```

3. Install the packages. `nftables`, `libnftables1`, `libnftnl11` and `binutils`
   are in the image already, at the versions that the command names for three of
   them; 24 packages are new. If apt offers to change any other package, answer
   no:

   ```bash
   sudo apt update
   ```

   ```bash
   sudo apt install --no-install-recommends \
     gcc=4:11.2.0-1ubuntu1 gcc-11=11.4.0-1ubuntu1~22.04.4 \
     libc6-dev=2.35-0ubuntu3.19 binutils=2.38-4ubuntu2.14 \
     nftables=1.0.2-1ubuntu3.1 libnftnl11=1.2.1-1build1
   ```

4. Install rustup and Rust with step 4 of "The virtual machine".

The packages are verified by apt's archive signatures only.

### Rules

- Tell the user before starting a virtual machine, and why. Stop it afterwards.
- **Every `sudo` below runs inside one of the two virtual machines and nowhere
  else.** On the host nothing runs as root.
- The rulesets are signed with a test key whose private half is public. They
  must never be on a real host. All are in audit mode, so they do not cut the
  connection to the machine.
- Run the blocks in the order in which they stand here. The order is not that of
  their numbers: `b-v8` comes before `b-v6`, and `b-v15` and `b-v16` before the
  reboots.
- **A block has passed only if its last line is `END OF BLOCK <name>` and no
  line begins with `FAIL`.** Anything else is a failure, also if no `FAIL` is
  printed. Lines that begin with `NOTE` only help to find the place; alone they
  are not failures.
- After a failure, keep the output and go on with "Clean-up". Do not repair and
  repeat silently. A new attempt starts at "Prepare", with a new `~/e6`.
- Whatever happens, finish with "Clean-up".
- Keep all output. Do not publish host names or paths from it.

### Prepare

On the host, in the checkout, with `bash -eu`. If `mkdir` fails, `~/e6` exists
already: stop and find out why. For the second machine, write `surma-test-22`
instead of `surma-test`, here and below.

```bash
FIX=$(mktemp -d)
go test ./internal/ruleset -run '^TestLargestRuleset$' -count=1 -saved-ruleset-dir="$FIX"
limactl start surma-test
limactl shell surma-test sh -c 'mkdir -m 700 "$HOME/e6"'
limactl copy "$FIX"/ruleset-1.bin "$FIX"/ruleset-2.bin "$FIX"/audit.bin "$FIX"/1.pub "$FIX"/host-id "$FIX"/digests surma-test:e6/
```

Then open a shell with `limactl shell surma-test`. Save each block below in the
virtual machine under the name in its heading, for example `~/e6/b-v3`, and
`lib.sh` as `~/e6/lib.sh`. Block `b-1` builds the programs without a network, so
fetch the crates first, in `agent/` of the checkout:

```bash
. ~/.cargo/env
cargo fetch --locked
```

Run each block in a shell that has read `~/.cargo/env`. `b-1` does not find
`cargo` otherwise:

```bash
. ~/.cargo/env
bash -eu ~/e6/b-v3 > ~/e6/b-v3.out 2>&1; cat ~/e6/b-v3.out
```

### `lib.sh`: what the blocks share

Fill in `SRC`, the checkout as the virtual machine sees it. In the first run it
was a copy of the checkout in the home directory of the virtual machine.

```bash
set -Eeuo pipefail
shopt -s inherit_errexit
export LC_ALL=C
SRC=/path/to/Surma
E=$HOME/e6
P=$SRC/agent/packaging
BLOCK=$(basename "$0")
DONE=0
UNITS="surma.target surma-helper.socket surma-helper.service surma-agent.service surma-host-id.service"
HS=surma-helper.service; AS=surma-agent.service; IS=surma-host-id.service
RESTORED='answer phase=restore operation=SYNC_COMMIT status=0 reason=0 detail=0'
RELOADED='answer phase=reload operation=SYNC_COMMIT status=0 reason=0 detail=0'

# ---- failing: never call fail or wait_for inside $( ), it would end only the subshell
trap 'echo "NOTE: $BLOCK line $LINENO (called from ${BASH_LINENO[*]}): $BASH_COMMAND" >&2' ERR
trap 'rc=$?; if [ "$DONE" != 1 ]; then echo "FAIL: $BLOCK stopped before its end, status $rc"; [ "$rc" != 0 ] || exit 1; fi' EXIT
end() { DONE=1; echo "END OF BLOCK $BLOCK"; }
fail() { echo "FAIL: $BLOCK: $*"; exit 1; }
same() { [ "$1" = "$2" ] || fail "$3: '$1', expected '$2'"; }
differ() { { [ -n "$1" ] && [ "$1" != "$2" ]; } || fail "$3 did not change: '$1'"; }
rc_is() { # expected exit status, then a command
  local want=$1 r=0; shift
  "$@" >/dev/null 2>&1 || r=$?
  [ "$r" = "$want" ] || fail "status $r, expected $want: $*"
}

# ---- waiting
try_for() { # seconds, then a command
  local left=$(($1 * 4)); shift
  until "$@" >/dev/null 2>&1; do
    left=$((left - 1)); [ "$left" -gt 0 ] || return 1
    sleep 0.25
  done
}
wait_for() { local s=$1; shift; try_for "$s" "$@" || fail "not within $s s: $*"; }

# ---- files
absent() {
  same "$(sudo sh -c 'if [ -e "$1" ] || [ -L "$1" ]; then echo yes; else echo no; fi' sh "$1")" no "$1 exists"
}
is() { same "$(sudo stat -c '%U:%G %a' "$1")" "$2" "$1"; }

# ---- units
prop() { systemctl show "$1" -p "$2" --value; }
prop_is() { [ "$(prop "$1" "$2")" = "$3" ]; }
inactive() { case "$(prop "$1" ActiveState)" in inactive | failed) return 0 ;; *) return 1 ;; esac; }
pid_of() { local p; p=$(prop "$1" MainPID) && [ "$p" -gt 0 ] && echo "$p"; }
cgdir() { local g; g=$(prop "$1" ControlGroup) && [ -n "$g" ] && echo "/sys/fs/cgroup$g"; }
failed_units() { systemctl --failed --no-legend --plain | awk '{print $1}' | sort; }
failed_as_before() { local f; f=$(failed_units) && [ "$f" = "$(cat "$E/failed-before")" ]; }
stop_all() {
  local u
  sudo systemctl stop surma.target
  for u in surma-helper.socket $HS $AS; do wait_for 20 inactive "$u"; done
}

# ---- journal: cur writes a line of its own and prints its cursor
cur() {
  local id out i
  sleep 1
  id=$(cat /proc/sys/kernel/random/uuid)
  logger -t e6 -- "$id"
  for i in $(seq 40); do
    out=$(sudo journalctl -b -t e6 -n 1 -o cat --show-cursor --no-pager)
    case "$out" in "$id"*) sed -n 's/^-- cursor: //p' <<<"$out"; return 0 ;; esac
    sleep 0.25
  done
  return 1
}
lines() { sudo journalctl --cursor="$1" -u "$2" -o cat --no-pager; }
has() { local l; l=$(lines "$1" "$2") && grep -Fx -- "$3" <<<"$l"; }
has_part() { local l; l=$(lines "$1" "$2") && grep -F -- "$3" <<<"$l"; }
hasnt() {
  local l
  sudo journalctl --sync
  l=$(lines "$1" "$2") || fail "cannot read the journal of $2"
  if grep -F -- "$3" <<<"$l"; then fail "$2 logged: $3"; fi
}
boot_log() { sudo journalctl -b -u "$1" -o cat --no-pager; }
boot_has() { local l; l=$(boot_log "$1") && grep -Fx -- "$2" <<<"$l"; }
boot_has_part() { local l; l=$(boot_log "$1") && grep -F -- "$2" <<<"$l"; }

# ---- the table
table() { sudo nft list table inet surma; }
no_table() {
  local t
  t=$(sudo nft list tables) || return 1
  case "$t" in *'table inet surma'*) return 1 ;; *) return 0 ;; esac
}
drop_table() { no_table || sudo nft delete table inet surma; no_table || fail "table still there"; }
marker() { table | grep -o 'surma1 g=[0-9]* s=[0-9]* m=[ae] f=[01] d=[0-9a-f]*' | sort -u; }
gen_of() { awk -v f="$1" '$1 == f {print $2}' "$E/digests"; }
digest_of() { awk -v f="$1" '$1 == f {print $3}' "$E/digests"; }
want() { awk -v f="$1" '$1 == f {print "surma1 g=" $2 " s=1 m=a f=0 d=" $3}' "$E/digests"; }
marker_is() { local w; w=$(want "$1") && [ -n "$w" ] && [ "$(marker)" = "$w" ]; }
handle() {
  sudo nft -j list tables | python3 -I -c 'import json, sys
for o in json.load(sys.stdin)["nftables"]:
    t = o.get("table", {})
    if (t.get("family"), t.get("name")) == ("inet", "surma"): print(t["handle"])'
}
new_handle() { local h; h=$(handle) && [ -n "$h" ] && [ "$h" != "$1" ]; }
put() {
  sudo install -o surma-agent -g surma-agent -m 0600 "$E/$1" /var/lib/surma/ruleset.bin.e6
  sudo mv -T /var/lib/surma/ruleset.bin.e6 /var/lib/surma/ruleset.bin
}

# ---- nothing of ours is there
nothing_there() {
  local p u n l
  for p in /etc/surma /run/surma /var/lib/surma /usr/lib/surma /usr/lib/sysusers.d/surma.conf \
           /usr/lib/tmpfiles.d/surma.conf /usr/lib/modules-load.d/surma.conf; do absent "$p"; done
  for u in $UNITS; do absent "/usr/lib/systemd/system/$u"; done
  l=$(sudo find /etc/systemd/system -name '*surma*')
  same "$l" "" "in /etc/systemd/system"
  for n in surma-agent surma-helper; do rc_is 2 getent passwd "$n"; done
  for n in surma surma-agent surma-helper; do rc_is 2 getent group "$n"; done
  for n in surma-agent surma-helper surma-host-id; do rc_is 1 pgrep -x "$n"; done
  no_table || fail "table inet surma exists, or the tables cannot be listed"
}

# ---- crash files
crash_new() { { ls -A /var/crash 2>/dev/null || true; } | sort | comm -13 "$E/crash-before" -; }
remove_control_crash() {
  local f l
  l=$(crash_new) || return 1
  while IFS= read -r f; do
    if [[ "$f" =~ ^_usr_bin_sleep\.[0-9]+\.crash$ ]]; then
      sudo rm -- "/var/crash/$f" </dev/null || return 1
    fi
  done <<<"$l"
}

# ---- boots
reboot_now() { cat /proc/sys/kernel/random/boot_id > "$E/boot"; end; sync; sudo systemctl reboot; }
rebooted() {
  [ -s "$E/boot" ] || fail "no boot ID from before"
  differ "$(cat /proc/sys/kernel/random/boot_id)" "$(cat "$E/boot")" "the boot ID"
}
booted() {
  local j
  rebooted
  timeout 120 systemctl is-system-running --wait || true
  wait_for 90 prop_is network-pre.target ActiveState active
  j=$(sudo journalctl -b -o cat --no-pager)
  [ -n "$j" ] || fail "no journal of this boot"
  if grep -i 'ordering cycle' <<<"$j"; then fail "ordering cycle"; fi
  try_for 10 failed_as_before || { failed_units; fail "failed units differ from those before the run"; }
}

# ---- the folders, as the package will make them: each only if it is missing
missing_dir() {
  if sudo test -e "$1" || sudo test -L "$1"; then return 0; fi
  sudo install -d -o root -g "$2" -m 0750 "$1"
}
make_missing() {
  missing_dir /etc/surma surma
  missing_dir /etc/surma/identity surma
  missing_dir /etc/surma/ruleset-keys surma-helper
}
```

### `b-0`: nothing of Surma is there

If this block fails, something on the machine is not the run's own. The clean-up
then removes nothing.

```bash
. "$HOME/e6/lib.sh"
[ ! -e "$E/block0-passed" ] || fail "an earlier run was not cleaned up"
[ -d "$P/systemd" ] || fail "SRC is wrong"
nothing_there
{ systemctl is-enabled nftables.service || true; } > "$E/nftables-before"
{ ls -A /var/crash 2>/dev/null || true; } | sort > "$E/crash-before"
failed_units > "$E/failed-before"; cat "$E/failed-before"
{ uname -rm; systemctl --version; cat /proc/sys/kernel/core_pattern; free -m; nft --version; python3 --version; } > "$E/system"
cat "$E/system"
touch "$E/block0-passed"      # last: the clean-up acts only if this exists
end
```

### `b-pre`: configured before the installation

The first of the two orders of ADR 0005, D2: the groups and `/etc/surma` exist
before the package does its work. The block removes them again.

```bash
. "$HOME/e6/lib.sh"
[ -e "$E/block0-passed" ] || fail "block 0 has not passed"
gids() { getent group surma surma-agent surma-helper | cut -d: -f1,3; }
for n in surma surma-agent surma-helper; do sudo groupadd --system $n; done
sudo install -d -o root -g surma -m 0750 /etc/surma
printf 'e6 kept\n' | sudo tee /etc/surma/surma.conf
sudo chown root:surma /etc/surma/surma.conf
sudo chmod 0640 /etc/surma/surma.conf
g=$(gids); d=$(sudo stat -c '%i %U:%G %a' /etc/surma)
sudo systemd-sysusers "$P/sysusers.d/surma.conf"
same "$(gids)" "$g" "the groups"
for n in surma-agent surma-helper; do same "$(id -gn $n)" $n "main group of $n"; done
make_missing
same "$(sudo stat -c '%i %U:%G %a' /etc/surma)" "$d" /etc/surma
same "$(sudo cat /etc/surma/surma.conf)" 'e6 kept' surma.conf
is /etc/surma/identity 'root:surma 750'
is /etc/surma/ruleset-keys 'root:surma-helper 750'
sudo rm -rf /etc/surma
for n in surma-agent surma-helper; do sudo userdel $n; done
for n in surma-agent surma-helper surma; do if getent group $n >/dev/null; then sudo groupdel $n; fi; done
nothing_there
end
```

### `b-1`: build and install

The second order: the package first. No package exists yet (#55), so the block
does its work by hand.

```bash
. "$HOME/e6/lib.sh"
[ -e "$E/block0-passed" ] || fail "block 0 has not passed"
export CARGO_TARGET_DIR="$HOME/surma-target"
cd "$SRC/agent"
cargo build --locked --offline --release -p surma-agent -p surma-helper -p surma-host-id
B=$CARGO_TARGET_DIR/release
sudo install -d -o root -g root -m 0755 /usr/lib/surma
sudo install -o root -g root -m 0755 "$B/surma-agent" "$B/surma-helper" "$B/surma-host-id" /usr/lib/surma/
for u in $UNITS; do sudo install -o root -g root -m 0644 "$P/systemd/$u" "/usr/lib/systemd/system/$u"; done
sudo install -o root -g root -m 0644 "$P/sysusers.d/surma.conf" /usr/lib/sysusers.d/surma.conf
sudo install -o root -g root -m 0644 "$P/tmpfiles.d/surma.conf" /usr/lib/tmpfiles.d/surma.conf
sudo install -o root -g root -m 0644 "$P/modules-load.d/surma.conf" /usr/lib/modules-load.d/surma.conf
sudo systemd-sysusers /usr/lib/sysusers.d/surma.conf
sudo systemd-tmpfiles --create /usr/lib/tmpfiles.d/surma.conf
make_missing
sudo systemctl daemon-reload
sudo systemctl enable surma.target surma-helper.service surma-agent.service
for u in $UNITS; do
  cmp "$P/systemd/$u" "/usr/lib/systemd/system/$u"
  same "$(prop "$u" NeedDaemonReload)" no "$u NeedDaemonReload"
done
for u in surma.target $HS $AS; do same "$(systemctl is-enabled "$u")" enabled "$u"; done
id surma-agent; id surma-helper
end
```

### `b-v1`: systemd understands the units

A control with an unknown setting shows that `verify` would report one. On
22.04 it also reports Ubuntu's own `snapd.service`, which uses a setting that
systemd 249 does not know. That file is left out.

```bash
. "$HOME/e6/lib.sh"
files=""; for u in $UNITS; do files="$files /usr/lib/systemd/system/$u"; done
r=0; systemd-analyze verify $files > "$E/v1-verify" 2>&1 || r=$?
cat "$E/v1-verify"; echo "verify: status $r"          # record
mkdir "$E/bad"
sed 's/^\[Service\]$/&\nE6Unknown=1/' "$P/systemd/$AS" > "$E/bad/$AS"
o=$(systemd-analyze verify "$E/bad/$AS" 2>&1 || true)
grep -F E6Unknown <<<"$o" || fail "the control was not reported"
r=0; grep -v '/snapd\.service:' "$E/v1-verify" > "$E/v1-ours" || r=$?   # Ubuntu's own unit, 22.04
[ "$r" -le 1 ] || fail "grep status $r"
rc_is 1 grep -Ei 'unknown (key|section|lvalue)|failed to parse|invalid' "$E/v1-ours"
end
```

### `b-v2`: the directories, and that nothing resets them

```bash
. "$HOME/e6/lib.sh"
is /etc/surma 'root:surma 750'
is /etc/surma/identity 'root:surma 750'
is /etc/surma/ruleset-keys 'root:surma-helper 750'
is /run/surma 'root:root 755'
# nothing resets a folder that exists
sudo chown root:root /etc/surma/identity
sudo chmod 0777 /etc/surma/identity
sudo systemd-tmpfiles --create /usr/lib/tmpfiles.d/surma.conf
make_missing
is /etc/surma/identity 'root:root 777'
sudo chown root:surma /etc/surma/identity
sudo chmod 0750 /etc/surma/identity
is /etc/surma/identity 'root:surma 750'
end
```

### `b-v3`: configured, without a token

```bash
. "$HOME/e6/lib.sh"
mkdir "$E/conf"; cd "$E/conf"
printf '[controller]\naddresses = 10.46.10.5, 2001:db8:46:10::5\nstream_port = 9443\nenrollment_port = 9444\n' > surma.conf
printf '[controller]\nendpoint = surma.example.com\n' > agent.conf
printf '[timers]\nboot_wait_limit = 30\n' > helper.conf
printf '[failsafe]\nallow_ssh_from = 10.46.99.0/24\n' > failsafe.conf
printf 'e6 dummy\n' > ca.pem; printf 'e6 dummy\n' > bootstrap-token
sudo install -o root -g surma -m 0640 surma.conf /etc/surma/surma.conf
sudo install -o root -g surma-agent -m 0640 agent.conf /etc/surma/agent.conf
sudo install -o root -g surma-agent -m 0640 ca.pem /etc/surma/ca.pem
sudo install -o root -g surma-helper -m 0640 helper.conf /etc/surma/helper.conf
sudo install -o root -g surma-helper -m 0640 failsafe.conf /etc/surma/failsafe.conf
sudo install -o root -g surma-helper -m 0640 "$E/1.pub" /etc/surma/ruleset-keys/1.pub
c=$(cur)
sudo systemctl start surma.target
wait_for 30 has "$c" $AS 'answer phase=startup_complete:no_ruleset operation=STARTUP_COMPLETE status=0 reason=0 detail=0'
wait_for 10 has "$c" $HS 'host_id_unusable file=host-id kind=missing errno=0'
wait_for 10 prop_is $HS ActiveState active
wait_for 10 prop_is $AS ActiveState active
[ "$(prop $IS ConditionTimestampMonotonic)" -gt 0 ] || fail "the condition was not looked at"
same "$(prop $IS ConditionResult)" no ConditionResult
same "$(prop $IS ExecMainStartTimestampMonotonic)" 0 "surma-host-id ran"
absent /etc/surma/identity/host-id
is /var/lib/surma 'surma-agent:surma-agent 700'
end
```

### `b-v4`: the host ID is created

```bash
. "$HOME/e6/lib.sh"
stop_all
l=$(sudo find /var/lib/surma -mindepth 1)
same "$l" "" "in /var/lib/surma"
sudo install -o root -g surma-agent -m 0640 "$E/conf/bootstrap-token" /etc/surma/bootstrap-token
c=$(cur)
sudo systemctl start surma.target
wait_for 40 has "$c" $IS 'host_id_created'
wait_for 40 prop_is $HS ActiveState active
same "$(prop $IS Result)" success Result
same "$(prop $IS ExecMainStatus)" 0 ExecMainStatus
f=$(prop $IS SystemCallFilter); echo "filter: $f"; [ -n "$f" ] || fail "no filter"
is /etc/surma/identity/host-id 'root:surma 640'
same "$(sudo stat -c '%s %h' /etc/surma/identity/host-id)" '37 1' "size and links"
sudo grep -Ex '[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}' /etc/surma/identity/host-id || fail "not a version 4 UUID"
absent /etc/surma/identity/.host-id.new
[ "$(prop $HS ExecMainStartTimestampMonotonic)" -gt "$(prop $IS ExecMainExitTimestampMonotonic)" ] || fail "the Helper started first"
wait_for 20 has "$c" $HS 'connected'
hasnt "$c" $HS 'host_id_unusable'
end
```

### `b-v5`: the lock, a missing `identity/`, a supplied ID

```bash
. "$HOME/e6/lib.sh"
stop_all
sudo rm /etc/surma/identity/host-id
sudo systemctl reset-failed $IS || true
sudo systemd-run --unit=e6-lock flock /etc/surma/identity sleep 120
held() { local r=0; sudo flock -n -E 75 /etc/surma/identity true || r=$?; [ "$r" = 75 ]; }
wait_for 5 held
c=$(cur)
sudo systemctl start surma.target
wait_for 30 has "$c" $IS 'host_id_not_created errno=11'
wait_for 10 prop_is $IS ExecMainStatus 14
wait_for 30 has "$c" $HS 'host_id_unusable file=host-id kind=missing errno=0'
wait_for 30 prop_is $HS ActiveState active
absent /etc/surma/identity/host-id
held || fail "the lock was not held to the end"
sudo systemctl stop e6-lock.service

stop_all
sudo systemctl reset-failed $IS
sudo mv /etc/surma/identity /etc/surma/identity.e6
c=$(cur)
sudo systemctl start surma.target
wait_for 30 prop_is $IS ExecMainStatus 226
wait_for 30 has "$c" $HS 'host_id_unusable file=identity kind=missing errno=0'
wait_for 30 prop_is $HS ActiveState active
stop_all
sudo mv /etc/surma/identity.e6 /etc/surma/identity
sudo systemctl reset-failed $IS

sudo install -o root -g surma -m 0640 "$E/host-id" /etc/surma/identity/host-id
before=$(prop $IS ConditionTimestampMonotonic)
c=$(cur)
sudo systemctl start surma.target
wait_for 30 has "$c" $HS 'connected'
[ "$(prop $IS ConditionTimestampMonotonic)" -gt "$before" ] || fail "the condition was not looked at again"
same "$(prop $IS ConditionResult)" no ConditionResult
hasnt "$c" $HS 'host_id_unusable'
sudo cmp "$E/host-id" /etc/surma/identity/host-id
end
```

### `b-v8`: a saved ruleset is restored

`b-v6` and `b-v7` need the restored ruleset, so this block comes before them.

```bash
. "$HOME/e6/lib.sh"
stop_all
drop_table
put audit.bin
c=$(cur)
sudo systemctl start surma.target
wait_for 30 has "$c" $AS "$RESTORED"
wait_for 10 marker_is audit.bin
t=$(table); u=$(id -u surma-agent)
grep -E "skuid $u( |\$)" <<<"$t" || fail "the Agent's UID is not in the rules"
wait_for 10 prop_is $HS StatusText 'protected, surma-agent connected'
end
```

### `b-v6`: identity, privileges, limits, descriptors

```bash
. "$HOME/e6/lib.sh"
H=$(pid_of $HS); A=$(pid_of $AS)
field() { sudo sed -n "s/^$2:[[:space:]]*//p" "/proc/$1/status" | tr -s '\t ' ' ' | sed 's/ $//'; }
fds() { sudo ls "/proc/$1/fd" | wc -l; }
check() { # pid, user, permitted sets
  local u g extra gs s
  u=$(id -u "$2"); g=$(id -g "$2"); extra=$(getent group surma | cut -d: -f3)
  gs=$(printf '%s\n' "$g" "$extra" | sort -n | xargs)
  same "$(field "$1" Uid)" "$u $u $u $u" "$2 Uid"
  same "$(field "$1" Gid)" "$g $g $g $g" "$2 Gid"
  same "$(field "$1" Groups)" "$gs" "$2 Groups"
  same "$(field "$1" NoNewPrivs)" 1 "$2 NoNewPrivs"
  for s in CapEff CapPrm CapBnd; do same "$(field "$1" $s)" "$3" "$2 $s"; done
  for s in CapInh CapAmb; do same "$(field "$1" $s)" 0000000000000000 "$2 $s"; done
  sudo grep -E '^Max open files +64 +64 ' "/proc/$1/limits" || fail "$2: open files"
  sudo grep -E '^Max core file size +0 +0 ' "/proc/$1/limits" || fail "$2: core size"
  sudo ls -l "/proc/$1/fd"
}
check "$H" surma-helper 0000000000001000
check "$A" surma-agent 0000000000000000
hd=$(cgdir $HS); ad=$(cgdir $AS)
same "$(cat "$hd/pids.max") $(cat "$hd/pids.current")" '4 1' "Helper tasks"
same "$(cat "$ad/pids.max") $(cat "$ad/pids.current")" '8 2' "Agent tasks"
same "$(fds "$H")" 8 "Helper descriptors"
same "$(fds "$A")" 4 "Agent descriptors"
l=$(sudo ls "/proc/$H/fd")
for f in $l; do
  case "$(sudo readlink "/proc/$H/fd/$f")" in socket:*) ;; *) fail "Helper descriptor $f" ;; esac
done
same "$(sudo readlink "/proc/$A/fd/0")" /dev/null "Agent standard input"

sudo systemctl stop $AS
wait_for 10 prop_is $HS StatusText 'protected, waiting for surma-agent'
cat > "$E/fds.py" <<'EOF'
import array, os, socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
s.settimeout(5)
s.connect("/run/surma/helper.sock")
fds = array.array("i", [os.open("/dev/null", os.O_RDONLY) for _ in range(8)])
s.sendmsg([bytes(30)], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, fds)])
r = s.recv(512)
if len(r) < 34 or r[30] == 0:
    sys.exit("unexpected answer: " + r.hex())
print("refused with status", r[30])
EOF
c=$(cur)
sudo runuser -u surma-agent -- python3 -I - < "$E/fds.py"
wait_for 10 has_part "$c" $HS 'connection_ended reason='
same "$(fds "$H")" 7 "Helper descriptors without a connection"
same "$(pid_of $HS)" "$H" "Helper process"
hasnt "$c" $HS 'accept_failed'
sudo systemctl start $AS
wait_for 30 prop_is $HS StatusText 'protected, surma-agent connected'
end
```

### `b-v7`: who can read and connect

```bash
. "$HOME/e6/lib.sh"
S=/run/surma/helper.sock
is /run/surma 'root:root 755'; is $S 'surma-agent:surma-agent 600'
reads() { # user, yes or no, files
  local u=$1 w=$2 f out got; shift 2
  for f in "$@"; do
    sudo test -s "$f" || fail "$f is missing or empty"
    if out=$(sudo runuser -u "$u" -- cat "$f" 2>&1 >/dev/null); then got=yes; else got=no; fi
    same "$got" "$w" "$u reads $f"
    if [ "$w" = no ]; then case "$out" in *'Permission denied'*) ;; *) fail "$u $f: $out" ;; esac; fi
  done
}
C=/etc/surma
BOTH="$C/surma.conf $C/identity/host-id"
AG="$C/agent.conf $C/ca.pem $C/bootstrap-token /var/lib/surma/ruleset.bin"
HE="$C/helper.conf $C/failsafe.conf $C/ruleset-keys/1.pub"
reads surma-agent yes $BOTH $AG;  reads surma-agent no $HE
reads surma-helper yes $BOTH $HE; reads surma-helper no $AG
reads nobody no $BOTH $AG $HE
conn='import socket; s=socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET); s.connect("/run/surma/helper.sock"); print("connected")'
o=$(sudo runuser -u surma-agent -- python3 -I -c "$conn")
same "$o" connected "surma-agent connects"
for n in surma-helper nobody; do
  o=$(sudo runuser -u $n -- python3 -I -c "$conn" 2>&1 || true)
  grep -F PermissionError <<<"$o" || fail "$n was not refused: $o"
done
i=$(sudo stat -c %i $S)
for n in surma-agent surma-helper nobody; do
  o=$(sudo runuser -u $n -- unlink $S 2>&1 || true)
  grep -F 'Permission denied' <<<"$o" || fail "$n: unlink: $o"
done
same "$(sudo stat -c %i $S)" "$i" "the socket"
end
```

### `b-v9`: the commands of ADR 0005, D3

```bash
. "$HOME/e6/lib.sh"
inv() { prop "$1" InvocationID; }
m=$(marker); [ -n "$m" ] || fail "no table"

c=$(cur); sudo systemctl stop surma-helper.service; sleep 30
for u in $HS surma-helper.socket; do inactive $u || fail "$u runs"; done
has_part "$c" $AS 'connect_failed errno=' || fail "the Agent did not try"
same "$(marker)" "$m" "rules after the stop"
c=$(cur); sudo systemctl start surma-helper.service
wait_for 30 has "$c" $AS "$RELOADED"

h=$(inv $HS); a=$(inv $AS); c=$(cur); sudo systemctl restart surma-agent.service
wait_for 30 has "$c" $HS 'connected'
same "$(inv $HS)" "$h" "Helper"; differ "$(inv $AS)" "$a" "Agent"

sudo systemctl stop surma-agent.service; sleep 10
inactive $AS || fail "the Agent runs"; same "$(inv $HS)" "$h" "Helper"
c=$(cur); sudo systemctl start surma-agent.service; wait_for 30 has "$c" $HS 'connected'
same "$(inv $HS)" "$h" "Helper"

stop_all; same "$(marker)" "$m" "rules after the stop of the target"
c=$(cur); sudo systemctl start surma.target; wait_for 30 has "$c" $AS "$RELOADED"
sudo systemctl stop surma-helper.service
c=$(cur); sudo systemctl start surma.target; wait_for 30 has "$c" $AS "$RELOADED"
h=$(inv $HS); a=$(inv $AS); c=$(cur); sudo systemctl restart surma.target
wait_for 30 has "$c" $AS "$RELOADED"
differ "$(inv $HS)" "$h" "Helper"; differ "$(inv $AS)" "$a" "Agent"

sudo systemctl stop surma-agent.service; h=$(inv $HS)
sudo systemctl try-restart surma-helper.service surma-agent.service; sleep 10
differ "$(inv $HS)" "$h" "Helper"; inactive $AS || fail "try-restart started the Agent"
c=$(cur); sudo systemctl start surma-agent.service; wait_for 30 has "$c" $AS "$RELOADED"
end
```

### `b-v10`: hang and crash

```bash
. "$HOME/e6/lib.sh"
new_pid() { local p; p=$(pid_of "$1") && [ "$p" != "$2" ]; }
frozen() { sudo grep -E '^State:[[:space:]]+T' "/proc/$1/status"; }

H=$(pid_of $HS); A=$(pid_of $AS); c=$(cur)
sudo kill -STOP "$H"
wait_for 2 frozen "$H"
wait_for 60 has_part "$c" $HS 'Watchdog timeout'
wait_for 30 new_pid $HS "$H"
wait_for 30 has "$c" $AS "$RELOADED"
same "$(pid_of $AS)" "$A" "Agent after the Helper's hang"

H=$(pid_of $HS); rh=$(prop $HS NRestarts); c=$(cur)
sudo kill -KILL "$H"
wait_for 20 new_pid $HS "$H"
wait_for 30 has "$c" $AS "$RELOADED"
same "$(prop $HS NRestarts)" $((rh + 1)) "Helper restarts"
same "$(pid_of $AS)" "$A" "Agent"

H=$(pid_of $HS); ra=$(prop $AS NRestarts); c=$(cur)
sudo kill -KILL "$A"
wait_for 20 new_pid $AS "$A"
wait_for 30 has "$c" $HS 'connected'
same "$(prop $AS NRestarts)" $((ra + 1)) "Agent restarts"
same "$(pid_of $HS)" "$H" "Helper"
end
```

### `b-v15`: wrong owner, group or permissions

The rule of ADR 0005, D2. The comment "VARIANT A" near the end is from the plan of
the run. It means the exception for `agent.conf`, which the user approved (U17).

```bash
. "$HOME/e6/lib.sh"
C=/etc/surma
SG=$(getent group surma | cut -d: -f3)
HG=$(getent group surma-helper | cut -d: -f3)
AG=$(getent group surma-agent | cut -d: -f3)
m=$(marker); [ -n "$m" ] || fail "no table"
more_restarts() { [ "$(prop "$1" NRestarts)" -gt "$2" ]; }
status_shows() { local s; s=$(sudo systemctl status --no-pager -l -n 20 "$1" || true); grep -F -- "$2" <<<"$s"; }
refuses() { # path, found, expected, units, then the fault
  local p=$1 found=$2 want=$3 units=$4 own mode c u n; shift 4
  own=$(sudo stat -c '%U:%G' "$p"); mode=$(sudo stat -c '%a' "$p")
  stop_all
  sudo "$@" "$p"
  c=$(cur)
  sudo systemctl start surma.target || true
  for u in $units; do
    wait_for 30 has "$c" "$u" "wrong_permissions path=$p $found $want"
    wait_for 10 has "$c" "$u" 'exit name=Configuration code=11'
    wait_for 10 status_shows "$u" 'status=11'
    n=$(prop "$u" NRestarts); wait_for 20 more_restarts "$u" "$n"
  done
  same "$(marker)" "$m" "the rules in the kernel"
  sudo chown "$own" "$p"
  sudo chmod "$mode" "$p"
  wait_for 40 has "$c" $AS "$RELOADED"
  echo "CASE DONE $p"
}
like_root='chown root:root "$1" && chmod 0600 "$1"'
refuses $C "owner=0 group=$SG mode=0755" "expected_owner=0 expected_group=$SG expected_mode=0750" "$HS $AS" chmod 0755
refuses $C/surma.conf "owner=0 group=0 mode=0600" "expected_owner=0 expected_group=$SG expected_mode=0640" "$HS $AS" sh -c "$like_root" sh
refuses $C/helper.conf "owner=0 group=$HG mode=0600" "expected_owner=0 expected_group=$HG expected_mode=0640" $HS chmod 0600
refuses $C/ruleset-keys/1.pub "owner=0 group=$HG mode=0644" "expected_owner=0 expected_group=$HG expected_mode=0640" $HS chmod 0644
refuses $C/identity "owner=0 group=$SG mode=0770" "expected_owner=0 expected_group=$SG expected_mode=0750" $HS chmod 0770
refuses $C/identity/host-id "owner=0 group=0 mode=0640" "expected_owner=0 expected_group=$SG expected_mode=0640" $HS chown root:root

# VARIANT A (question 1 is yes): agent.conf does not stop the Network Agent
stop_all
sudo chmod 0644 $C/agent.conf
c=$(cur); sudo systemctl start surma.target
wait_for 30 has "$c" $AS "wrong_permissions path=$C/agent.conf owner=0 group=$AG mode=0644 expected_owner=0 expected_group=$AG expected_mode=0640"
wait_for 10 has "$c" $AS 'no_controller_contact'
wait_for 30 has "$c" $AS "$RELOADED"
sudo chmod 0640 $C/agent.conf
sudo systemctl restart surma-agent.service
wait_for 30 prop_is $HS StatusText 'protected, surma-agent connected'
end
```

### `b-v16`: rules restored without a usable `agent.conf`

`b-v15` leaves the rules in the kernel, so there the Network Agent only reloads
them. Here the table is deleted first, and the Network Agent must restore it.

```bash
. "$HOME/e6/lib.sh"
C=/etc/surma
AG=$(getent group surma-agent | cut -d: -f3)
stop_all; drop_table
sudo chmod 0644 $C/agent.conf
c=$(cur); sudo systemctl start surma.target
wait_for 30 has "$c" $AS "wrong_permissions path=$C/agent.conf owner=0 group=$AG mode=0644 expected_owner=0 expected_group=$AG expected_mode=0640"
wait_for 10 has "$c" $AS 'no_controller_contact'
wait_for 30 has "$c" $AS "$RESTORED"
[ -n "$(marker)" ] || fail "no table"
sudo chmod 0640 $C/agent.conf
sudo systemctl restart surma-agent.service
wait_for 30 prop_is $HS StatusText 'protected, surma-agent connected'
end
```

### `b-v11a1` to `b-v11d2`: four boots

Each boot has two blocks: one before it, one after it. After a boot, open a new
shell with `limactl shell surma-test`. If Lima does not reconnect, run
`limactl stop surma-test` and `limactl start surma-test` on the host; that is a
boot as well.

`booted` compares the failed units with those before the run. In all four boots
the list must be the same. In boot c the two services are not in it: they wait
for their next restart.

**`b-v11a1`, everything in place**

```bash
. "$HOME/e6/lib.sh"
reboot_now
```

**`b-v11a2`**

```bash
. "$HOME/e6/lib.sh"
booted
wait_for 40 boot_has $AS "$RESTORED"
wait_for 10 prop_is $HS ActiveState active
marker_is audit.bin || fail "the rules are not those of audit.bin"
l=$(boot_log $HS)
grep -Fx connected <<<"$l" || fail "the Helper's journal is not complete"
if grep -F boot_wait_limit_reached <<<"$l"; then fail "the boot waited for its limit"; fi
t=$(prop $HS ActiveEnterTimestampMonotonic)
[ "$t" -gt 0 ] || fail "the Helper was never active"
[ "$t" -lt "$(prop network-pre.target ActiveEnterTimestampMonotonic)" ] || fail "the network came first"
[ "$(prop systemd-modules-load.service ExecMainExitTimestampMonotonic)" -gt 0 ] || fail "the modules were not loaded"
[ "$(prop systemd-modules-load.service ExecMainExitTimestampMonotonic)" -lt "$(prop $HS ExecMainStartTimestampMonotonic)" ] || fail "the modules came later"
end
```

**`b-v11b1`, without the Network Agent**

```bash
. "$HOME/e6/lib.sh"
sudo systemctl disable surma-agent.service
reboot_now
```

**`b-v11b2`**

```bash
. "$HOME/e6/lib.sh"
booted
same "$(prop $AS ExecMainStartTimestampMonotonic)" 0 "the Agent ran"
wait_for 60 boot_has $HS 'boot_wait_limit_reached protected=0'
n=$(prop network-pre.target ActiveEnterTimestampMonotonic); s=$(prop $HS ExecMainStartTimestampMonotonic)
[ "$s" -gt 0 ] || fail "the Helper did not start"
d=$(((n - s) / 1000000)); echo "the network waited $d s"
{ [ "$d" -ge 29 ] && [ "$d" -le 40 ]; } || fail "delay"
no_table || fail "there is a table"
sudo systemctl enable surma-agent.service
end
```

**`b-v11c1`, a mistake in `surma.conf`**

```bash
. "$HOME/e6/lib.sh"
echo 'e6_wrong = 1' | sudo tee -a /etc/surma/surma.conf
reboot_now
```

**`b-v11c2`**

```bash
. "$HOME/e6/lib.sh"
booted
wait_for 20 boot_has_part $HS 'input_error file=surma.conf kind=unknown_key'
wait_for 20 boot_has $HS 'exit name=Configuration code=11'
n=$(prop $HS NRestarts); sleep 15
[ "$(prop $HS NRestarts)" -gt "$n" ] || fail "no retries"
no_table || fail "there is a table"
c=$(cur)
sudo install -o root -g surma -m 0640 "$E/conf/surma.conf" /etc/surma/surma.conf
wait_for 40 has "$c" $AS "$RESTORED"
end
```

**`b-v11d1`, with `nftables.service`**

```bash
. "$HOME/e6/lib.sh"
grep -E '^flush ruleset' /etc/nftables.conf || fail "no flush in the file"
rc_is 1 grep -w drop /etc/nftables.conf
if [ "$(cat "$E/nftables-before")" != enabled ]; then touch "$E/nftables-enabled-by-run"; fi
sudo systemctl enable nftables.service
reboot_now
```

**`b-v11d2`**

```bash
. "$HOME/e6/lib.sh"
booted
same "$(prop nftables.service Result)" success nftables
[ "$(prop nftables.service ExecMainStartTimestampMonotonic)" -gt 0 ] || fail "nftables did not run"
[ "$(prop nftables.service ActiveEnterTimestampMonotonic)" -lt "$(prop $HS ExecMainStartTimestampMonotonic)" ] || fail "order"
wait_for 40 marker_is audit.bin
old=$(handle); [ -n "$old" ] || fail "no handle"
sudo systemctl reload nftables.service
wait_for 20 new_handle "$old"
marker_is audit.bin || fail "not repaired"
if [ -e "$E/nftables-enabled-by-run" ]; then
  sudo systemctl disable nftables.service
  rm "$E/nftables-enabled-by-run"
fi
end
```

### `b-v17`: the socket cannot be created, on a running system

A drop-in gives the socket a user that does not exist, and is removed again.
systemd must keep trying to start the Helper, and must leave one alone that was
stopped on purpose. The lines marked "record" are for comparison with ADR 0005.

```bash
. "$HOME/e6/lib.sh"
S=surma-helper.socket
D=/etc/systemd/system/$S.d
more() { [ "$(prop $HS NRestarts)" -gt "$1" ]; }
break_socket() {
  local l
  sudo install -d -o root -g root -m 0755 $D
  printf '[Socket]\nSocketUser=e6nosuchuser\n' | sudo tee $D/e6.conf
  sudo systemctl daemon-reload
  l=$(prop $S DropInPaths)
  grep -F "$D/e6.conf" <<<"$l" || fail "drop-in not loaded"
}
mend_socket() { sudo rm $D/e6.conf; sudo rmdir $D; sudo systemctl daemon-reload; }
tries_go_on() { # about one in 5 s
  local n d
  n=$(prop $HS NRestarts); sleep 60
  d=$(($(prop $HS NRestarts) - n)); echo "new tries in 60 s: $d"
  { [ "$d" -ge 6 ] && [ "$d" -le 13 ]; } || fail "tries in 60 s: $d"
  rc_is 1 pgrep -x surma-helper
}
m=$(marker); [ -n "$m" ] || fail "no table"

# 1. a first start
stop_all; break_socket
c=$(cur); sudo systemctl start surma.target || echo "start: status $?"
wait_for 20 prop_is $S ActiveState failed
n=$(prop $HS NRestarts); wait_for 30 more "$n"
tries_go_on
echo "Helper: $(prop $HS ActiveState)/$(prop $HS SubState), result $(prop $HS Result)"   # record
lines "$c" $HS                                                                          # record
same "$(marker)" "$m" "the rules in the kernel"
c=$(cur); mend_socket
wait_for 30 has "$c" $AS "$RELOADED"
wait_for 30 prop_is $HS StatusText 'protected, surma-agent connected'

# 2. a restart after a crash
A=$(pid_of $AS); H=$(pid_of $HS); break_socket
n=$(prop $HS NRestarts); sudo kill -KILL "$H"
wait_for 30 more $((n + 1))
tries_go_on
same "$(marker)" "$m" "the rules in the kernel"
same "$(pid_of $AS)" "$A" "Agent"

# 3. a stop on purpose stays a stop, also when the fault is gone
sudo systemctl stop $HS
n=$(prop $HS NRestarts); sleep 30
for u in $HS $S; do inactive $u || fail "$u runs"; done
same "$(prop $HS NRestarts)" "$n" "tries after the stop"
mend_socket; sleep 15
inactive $HS || fail "the Helper was started"
c=$(cur); sudo systemctl start surma.target
wait_for 30 has "$c" $AS "$RELOADED"
wait_for 30 prop_is $HS StatusText 'protected, surma-agent connected'

# 4. only the socket is stopped: the Helper goes on and can still be reached
H=$(pid_of $HS); sudo systemctl stop $S; sleep 10
same "$(pid_of $HS)" "$H" "Helper after the stop of the socket"
c=$(cur); sudo systemctl restart $AS
wait_for 30 has "$c" $HS 'connected'
c=$(cur); sudo systemctl restart $HS
wait_for 30 has "$c" $AS "$RELOADED"
wait_for 10 prop_is $S ActiveState active
end
```

### `b-v18a` and `b-v18b`: the same fault at a boot

**`b-v18a`**

```bash
. "$HOME/e6/lib.sh"
D=/etc/systemd/system/surma-helper.socket.d
sudo install -d -o root -g root -m 0755 $D
printf '[Socket]\nSocketUser=e6nosuchuser\n' | sudo tee $D/e6.conf
sudo systemctl daemon-reload
reboot_now
```

**`b-v18b`**

It does not use `booted`, because the socket is a failed unit here.

```bash
. "$HOME/e6/lib.sh"
S=surma-helper.socket
D=/etc/systemd/system/$S.d
more() { [ "$(prop $HS NRestarts)" -gt "$1" ]; }
rebooted
timeout 120 systemctl is-system-running --wait || true
wait_for 90 prop_is network-pre.target ActiveState active
j=$(sudo journalctl -b -o cat --no-pager)
[ -n "$j" ] || fail "no journal of this boot"
if grep -i 'ordering cycle' <<<"$j"; then fail "ordering cycle"; fi
echo "network-pre.target: $(prop network-pre.target ActiveEnterTimestampMonotonic) us"   # record
wait_for 20 prop_is $S ActiveState failed
f=$(failed_units | sed '/^surma-helper\.socket$/d')
same "$f" "$(cat "$E/failed-before")" "other failed units"
no_table || fail "there is a table"
n=$(prop $HS NRestarts); wait_for 30 more "$n"
c=$(cur)
sudo rm $D/e6.conf; sudo rmdir $D; sudo systemctl daemon-reload
wait_for 40 has "$c" $AS "$RESTORED"
wait_for 10 marker_is audit.bin
wait_for 10 prop_is $HS StatusText 'protected, surma-agent connected'
try_for 10 failed_as_before || { failed_units; fail "failed units differ from those before the run"; }
end
```

### `b-v13`: no core dumps

"V13 SHOWS NOTHING" is not a pass, even with the `END` line: the control left no
dump, so the block proves nothing about the services. If a file is left in
`/var/crash`, note its name and delete nothing by guess.

```bash
. "$HOME/e6/lib.sh"
sleeps() { local p; p=$(pid_of e6-abort.service) && [ "$(cat "/proc/$p/comm")" = sleep ]; }
touch "$E/crash-control-made"
sudo systemd-run --unit=e6-abort --property=LimitCORE=infinity /usr/bin/sleep 300
wait_for 10 sleeps
sudo systemctl kill -s SIGABRT e6-abort.service
wait_for 20 prop_is e6-abort.service ActiveState failed
sleep 15; crash_new > "$E/crash-control"; cat "$E/crash-control"
[ -s "$E/crash-control" ] || echo "V13 SHOWS NOTHING: the control left no file"
for u in $HS $AS; do
  p=$(pid_of $u); c=$(cur)
  sudo kill -ABRT "$p"
  wait_for 20 has_part "$c" $u 'status=6/ABRT'
done
sleep 15
same "$(crash_new)" "$(cat "$E/crash-control")" "new files in /var/crash"
sudo systemctl reset-failed e6-abort.service || true
remove_control_crash
rm "$E/crash-control-made"
same "$(crash_new)" "" "left in /var/crash"
wait_for 30 prop_is $HS StatusText 'protected, surma-agent connected'
end
```

### `b-v14`: do the limits leave a reserve

A test with **stricter** limits than the shipped ones, undone at the end.
`RESERVE: NOT enough` is a result, not a failure of the block. The block fails if
the stricter limits were not in force.

```bash
. "$HOME/e6/lib.sh"
HD=/etc/systemd/system/$HS.d; AD=/etc/systemd/system/$AS.d
stop_all; drop_table
sudo install -d -o root -g root -m 0755 $HD $AD
printf '[Service]\nLimitNOFILE=16\nTasksMax=1\n' | sudo tee $HD/e6.conf
printf '[Service]\nLimitNOFILE=16\nTasksMax=2\n' | sudo tee $AD/e6.conf
sudo systemctl daemon-reload
for u in $HS $AS; do
  same "$(prop $u LimitNOFILE) $(prop $u LimitNOFILESoft)" '16 16' "$u open files"
  same "$(prop $u NeedDaemonReload)" no "$u NeedDaemonReload"
done
same "$(prop $HS TasksMax) $(prop $AS TasksMax)" '1 2' "TasksMax"

c=$(cur); sudo systemctl start surma.target || echo "start: status $?"
if try_for 40 has "$c" $AS "$RESTORED"; then
  for u in $HS $AS; do
    p=$(pid_of $u)
    sudo grep -E '^Max open files +16 +16 ' "/proc/$p/limits" || fail "$u: the limit of 16 files is not in force"
  done
  hd=$(cgdir $HS); ad=$(cgdir $AS)
  same "$(cat "$hd/pids.max") $(cat "$ad/pids.max")" '1 2' "limits of tasks in force"
  refused=$(cat "$hd/pids.events" "$ad/pids.events" | awk '$1 == "max" {s += $2} END {print s + 0}')
  restarts="$(prop $HS NRestarts) $(prop $AS NRestarts)"
  if [ "$refused" = 0 ] && [ "$restarts" = '0 0' ]; then echo "RESERVE: enough"
  else echo "RESERVE: NOT enough, $refused tasks were refused, restarts of Helper and Agent: $restarts"; fi
else
  echo "RESERVE: NOT enough, the rules were not restored"
fi
lines "$c" $HS; lines "$c" $AS

stop_all
sudo rm $HD/e6.conf $AD/e6.conf
sudo rmdir $HD $AD
sudo systemctl daemon-reload
for u in $HS $AS; do same "$(prop $u LimitNOFILE)" 64 "$u back to normal"; done
same "$(prop $HS TasksMax) $(prop $AS TasksMax)" '4 8' "TasksMax back to normal"
end
```

### `b-m`: the memory of the Helper's unit

Six runs with the largest ruleset (spec §40), three without and three with
another program that listens to nf_tables events. Each has three steps in one
Helper process:

- M1: the first commit, generation 7, by the real Network Agent;
- M2: generation 8 replaces the held generation 7, by the test client;
- M3: the Helper repairs its table after a change by root.

What to report:

- For each step, `memory.peak` after the step if it is higher than before it.
  Otherwise "no higher than" the value before, and the highest sample.
- Without `memory.peak`, as on Linux 5.15, only the samples of `memory.current`
  remain. A sample can miss a short peak, so report them as "at least".
- For the host, the largest drop of `MemAvailable` in each step. In M2 it includes
  the client.
- The highest peak of all steps. The value of `MemoryMax=` is the user's decision.

The samples are in `~/e6/m-<listener>-<run>-M<step>`: time, `memory.current` in
bytes, `MemAvailable` in KiB.

The client `replace.py` stands in for the Network Agent in this test only; it is not part of Surma and is never installed.

```bash
. "$HOME/e6/lib.sh"
mkdir "$E/big"; cd "$E/big"
{ printf '[controller]\naddresses = '
  for i in 1 2 3 4 5 6 7 8; do [ $i = 1 ] || printf ', '; printf '10.46.10.%s, 2001:db8:46:10::%s' $i $i; done
  printf '\nstream_port = 9443\nenrollment_port = 9444\n'; } > surma.conf
{ printf '[failsafe]\nallow_ssh_from = '
  for i in $(seq 1 32); do [ $i = 1 ] || printf ', '; printf '10.47.%s.0/24, fd00:%s::/48' $i $i; done
  printf '\n'; } > failsafe.conf
rc_is 1 awk 'length > 1024 {f=1} END {exit !f}' surma.conf failsafe.conf

cat > "$E/replace.py" <<'EOF'
# A stand-in for the Network Agent: replaces the ruleset a running Helper holds.
# Arguments: old generation, old digest, new generation, new digest.
# Standard input: the new saved ruleset (ruleset, then signature).
import os, socket, struct, sys

old = (int(sys.argv[1]), bytes.fromhex(sys.argv[2]))
new = (int(sys.argv[3]), bytes.fromhex(sys.argv[4]))
if len(old[1]) != 32 or len(new[1]) != 32:
    sys.exit("a digest has the wrong length")
data = sys.stdin.buffer.read()
if len(data) != 863342:
    sys.exit("the file has %d bytes" % len(data))

HELLO, GET_STATUS, SYNC_BEGIN, SYNC_COMMIT = 0x01, 0x03, 0x10, 0x14
messages = [(SYNC_BEGIN, data[:46])]
at = 46
for op, count, size in ((0x11, 1024, 35), (0x12, 16384, 20), (0x13, 4096, 122)):
    for _ in range(count):
        messages.append((op, data[at:at + size]))
        at += size
signature = data[at:]
if len(signature) != 64:
    sys.exit("the signature has the wrong length")

HEAD = struct.Struct("<BBH16sQH")
sock = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
sock.settimeout(60)
sock.connect("/run/surma/helper.sock")
session = os.urandom(16)
last_id = 0

def call(op, payload, body_size, sent_session):
    global last_id
    last_id += 1
    sock.send(HEAD.pack(1, op, 0, sent_session, last_id, len(payload)) + payload)
    r = sock.recv(512)
    if len(r) < 34:
        sys.exit("operation %#x: answer of %d bytes" % (op, len(r)))
    version, r_op, flags, r_session, r_id, size = HEAD.unpack_from(r)
    if r[30] != 0:
        sys.exit("operation %#x, request %d: status %d reason %d" % (op, last_id, r[30], r[31]))
    if (version, r_op, flags, r_session, r_id) != (1, op | 0x80, 0, session, last_id):
        sys.exit("operation %#x: wrong header %s" % (op, r[:30].hex()))
    if size != 4 + body_size or len(r) != 34 + body_size:
        sys.exit("operation %#x: wrong length" % op)
    return r[34:]

def held():
    body = call(GET_STATUS, b"", 81, session)
    return struct.unpack_from("<Q", body)[0], body[23:55]

call(HELLO, struct.pack("<H", 1) + session, 0, bytes(16))
if held() != old:
    sys.exit("the Helper does not hold the old ruleset")
for op, payload in messages:
    call(op, payload, 0, session)
result = call(SYNC_COMMIT, signature, 40, session)
if (struct.unpack_from("<Q", result)[0], result[8:40]) != new:
    sys.exit("the commit's answer names another ruleset")
if held() != new:
    sys.exit("the Helper does not hold the new ruleset")
print("replaced %d by %d" % (old[0], new[0]))
EOF

inode() { local d; d=$(cgdir $HS) && stat -c %i "$d"; }
mem() { # label
  local d f
  d=$(cgdir $HS); echo "== $1 inode=$(stat -c %i "$d") pid=$(pid_of $HS)"
  for f in memory.peak memory.current memory.events memory.stat; do
    if [ -e "$d/$f" ]; then echo "$f:"; cat "$d/$f"; else echo "$f: none"; fi
  done
}
sample() { # file; ends by itself after 300 s
  local d; d=$(cgdir $HS); F=$1; touch "$E/sampling"
  ( stop=$((SECONDS + 300))
    while [ -e "$E/sampling" ] && [ "$SECONDS" -lt "$stop" ]; do
      echo "$(date +%s.%N) $(cat "$d/memory.current") $(awk '/MemAvailable/ {print $2}' /proc/meminfo)"
      sleep 0.02
    done ) > "$F" 2>&1 &
  S=$!
}
stop_sample() { rm "$E/sampling"; wait "$S"; [ -s "$F" ] || fail "no samples in $F"; }
listens() { sudo nft add table inet e6probe && sudo nft delete table inet e6probe && grep -F e6probe "$1"; }
gone() {
  local l
  l=$(sudo nft list chains inet) || return 1
  case "$l" in *e6probe*) return 1 ;; *'table inet surma'*) return 0 ;; *) return 1 ;; esac
}

runs() {
  local L R T N c i t H old out prev="" g1 d1 g2 d2
  g1=$(gen_of ruleset-1.bin); d1=$(digest_of ruleset-1.bin)
  g2=$(gen_of ruleset-2.bin); d2=$(digest_of ruleset-2.bin)
  same "$g1 $g2" "7 8" "generations"
  for L in 0 1; do for R in 1 2 3; do
    T="listener=$L run=$R"; N="$E/m-$L-$R"
    stop_all; drop_table; put ruleset-1.bin
    rc_is 1 pgrep -x nft
    if [ $L = 1 ]; then
      sudo systemd-run --unit=e6-monitor -p "StandardOutput=file:$N-monitor" -p StandardError=inherit \
        stdbuf -oL nft monitor
      wait_for 10 listens "$N-monitor"
    fi

    # M1: first commit, by the real Network Agent
    c=$(cur); sudo systemctl start --no-block surma-helper.service
    wait_for 20 pid_of $HS
    wait_for 20 prop_is $HS StatusText 'UNPROTECTED, the rules are missing or cannot be confirmed'
    H=$(pid_of $HS); i=$(inode)
    differ "$i" "$prev" "the inode of the Helper's cgroup"; prev=$i
    mem "$T M1 before"; sample "$N-M1"
    sudo systemctl start surma-agent.service
    wait_for 40 has "$c" $AS "$RESTORED"
    sleep 5; stop_sample; mem "$T M1 after"
    marker_is ruleset-1.bin || fail "generation 7 is not in the kernel"
    t=$(table); grep -F 10.46.10.8 <<<"$t" >/dev/null || fail "not the largest host configuration"

    # M2: generation 8 replaces generation 7 in the same process, by the stand-in client
    sudo systemctl stop surma-agent.service
    wait_for 10 prop_is $HS StatusText 'protected, waiting for surma-agent'
    old=$(handle); [ -n "$old" ] || fail "no handle"
    mem "$T M2 before"; sample "$N-M2"
    out=$(sudo runuser -u surma-agent -- python3 -I -c "$(cat "$E/replace.py")" \
      "$g1" "$d1" "$g2" "$d2" < "$E/ruleset-2.bin")
    same "$out" "replaced 7 by 8" "the client"
    sleep 5; stop_sample; mem "$T M2 after"
    marker_is ruleset-2.bin || fail "generation 8 is not in the kernel"
    new_handle "$old" || fail "the table was not replaced"
    same "$(pid_of $HS) $(inode)" "$H $i" "Helper process and cgroup"

    # M3: the same process repairs its table
    old=$(handle); mem "$T M3 before"; sample "$N-M3"
    sudo nft add chain inet surma e6probe
    wait_for 20 gone
    sleep 5; stop_sample; mem "$T M3 after"
    marker_is ruleset-2.bin || fail "generation 8 was not repaired"
    new_handle "$old" || fail "the table was not sent again"
    same "$(pid_of $HS) $(inode)" "$H $i" "Helper process and cgroup"

    if [ $L = 1 ]; then
      same "$(prop e6-monitor.service ActiveState)" active "the listener"
      grep -w surma "$N-monitor" >/dev/null || fail "the listener saw nothing"
      sudo systemctl stop e6-monitor.service
      wait_for 10 prop_is e6-monitor.service LoadState not-found
    fi
    echo "RUN COMPLETE $T"
  done; done
}

stop_all
sudo install -o root -g surma -m 0640 surma.conf /etc/surma/surma.conf
sudo install -o root -g surma-helper -m 0640 failsafe.conf /etc/surma/failsafe.conf
runs 2>&1 | tee "$E/m-figures"
same "$(grep -c '^RUN COMPLETE ' "$E/m-figures")" 6 "finished runs"

# for comparison, a small ruleset
stop_all; drop_table; put audit.bin
c=$(cur); sudo systemctl start surma.target
wait_for 40 has "$c" $AS "$RESTORED"
wait_for 10 marker_is audit.bin
sleep 5; mem "small ruleset"
end
```

### Clean-up

Run `b-clean` always, also after an abort. It acts only if `b-0` passed, because
only then is everything it removes the run's own. If a `PROBLEM` line appears,
it does not reboot and can be run again.

**`b-clean`**

```bash
. "$HOME/e6/lib.sh"
if [ ! -e "$E/block0-passed" ]; then
  echo "block 0 did not pass, or this run is already cleaned up: nothing is removed"
  end; exit 0
fi
BAD=0
problem() { echo "PROBLEM: $*"; BAD=1; }
try() { "$@" || problem "$*"; }
rm -f "$E/sampling"
for u in e6-lock e6-monitor e6-abort surma.target $AS $HS surma-helper.socket $IS; do
  case "$u" in e6-*) u=$u.service ;; esac
  if [ "$(prop "$u" LoadState)" = loaded ]; then try sudo systemctl stop "$u"; fi
done
sudo systemctl reset-failed e6-abort.service || true
for u in surma.target $HS $AS; do
  if [ -e "/usr/lib/systemd/system/$u" ]; then try sudo systemctl disable "$u"; fi
done
for n in surma-agent surma-helper surma-host-id; do
  r=0; pgrep -x "$n" || r=$?
  [ "$r" = 1 ] || problem "$n still runs, or cannot be looked for"
done
if l=$(sudo nft list tables); then
  for t in e6probe surma; do
    if grep -Fx "table inet $t" <<<"$l"; then try sudo nft delete table inet "$t"; fi
  done
else problem "the tables cannot be listed"; fi
for d in surma-helper.socket.d surma-helper.service.d surma-agent.service.d; do
  if [ -d "/etc/systemd/system/$d" ]; then
    try sudo rm -f "/etc/systemd/system/$d/e6.conf"
    try sudo rmdir "/etc/systemd/system/$d"
  fi
done
for u in $UNITS; do
  try sudo rm -f "/usr/lib/systemd/system/$u"
  sudo systemctl reset-failed "$u" 2>/dev/null || true
done
try sudo rm -f /usr/lib/sysusers.d/surma.conf /usr/lib/tmpfiles.d/surma.conf /usr/lib/modules-load.d/surma.conf
try sudo systemctl daemon-reload
try sudo rm -f /usr/lib/surma/surma-agent /usr/lib/surma/surma-helper /usr/lib/surma/surma-host-id
if [ -d /usr/lib/surma ]; then try sudo rmdir /usr/lib/surma; fi
try sudo rm -rf /etc/surma /var/lib/surma
try sudo rm -f /run/surma/helper.sock
if [ -d /run/surma ]; then try sudo rmdir /run/surma; fi
for n in surma-agent surma-helper; do if getent passwd $n >/dev/null; then try sudo userdel $n; fi; done
for n in surma-agent surma-helper surma; do if getent group $n >/dev/null; then try sudo groupdel $n; fi; done
if [ -e "$E/nftables-enabled-by-run" ]; then
  if sudo systemctl disable nftables.service; then rm "$E/nftables-enabled-by-run"
  else problem "nftables.service is still enabled"; fi
fi
if [ -e "$E/crash-control-made" ]; then
  if remove_control_crash; then rm "$E/crash-control-made"
  else problem "the control's crash file is still there"; fi
fi
[ "$BAD" = 0 ] || fail "see the PROBLEM lines"
rm "$E/block0-passed"
reboot_now
```

If `b-clean` printed that block 0 did not pass, there is no reboot, and `b-final`
does not apply. Otherwise, after the reboot:

**`b-final`**

```bash
. "$HOME/e6/lib.sh"
rebooted
nothing_there
same "$(systemctl is-enabled nftables.service || true)" "$(cat "$E/nftables-before")" "nftables.service"
try_for 60 failed_as_before || { failed_units; fail "failed units differ from those before the run"; }
same "$(crash_new)" "" "left in /var/crash"
end
```

If it names a file in `/var/crash`, note the name and delete nothing by guess.
Then:

1. In `surma-test`, run the whole-program tests ("Run the tests", above). They
   refuse to run if the clean-up left one of Surma's directories.
2. Copy the results to the host with `limactl copy -r surma-test:e6 <directory>`,
   then run `rm -r ~/e6` in the machine.
3. On the host: `limactl stop surma-test`, and delete the directory in `FIX`.

## Continuous integration

`.github/workflows/ci.yml` runs on every push to `main` and every pull
request, in four jobs, and every night on `main`, where only the fuzzing
job runs (Nightly fuzzing, below):

- **Go:** module checksums and tidiness (both modules), formatting, vet, a
  check that no package outside the Go standard library brings C code to the
  race tests, or a prebuilt object file (Pinned toolchains and dependencies,
  above), tests with the race detector (including the ruleset test vectors),
  60 seconds of fuzzing, `buf lint`, a check that the generated code is up to date
  (both until ADR 0007, step 2), and `govulncheck`.
- **Rust:** formatting, clippy with warnings as errors, tests (including the
  shared vectors), and `cargo-deny` (RustSec advisories, licenses, duplicate
  versions, crates.io only, and a ban on `cc`, `gcc`, `cmake`, `bindgen`,
  `pkg-config` and `vcpkg`, ADR 0003 assumption 39; policy in
  `agent/deny.toml`). `cargo-deny` checks
  the two Linux targets Surma ships, so it skips `errno`, `windows-sys` and
  `windows-link`, which are only in `Cargo.lock` for other platforms. Before
  adding a build that compiles them (another target, Miri, or
  `--cfg=rustix_use_libc`), extend that check (spec §49).
- **nftables (Tier 2):** on `ubuntu-24.04`, installs the pinned Rust
  toolchain and the `nftables`, `libnftables1` and `libnftnl11` versions of
  "The virtual machine" above, then checks the preconditions of "What the
  tests need from the host": it prints the kernel version and the runner's
  `net.core.rmem_default`, sets that to 212992 (`sudo sysctl -w`) and reads
  it back, failing if it is not 212992; it loads `nf_tables` and
  `nf_log_syslog` (`sudo modprobe`); and it prints the interfaces of a new
  network namespace (the tests themselves refuse to run if there is more
  than `lo`). It builds the tests of the whole workspace, then runs them with
  the commands of "Run the tests", without `CARGO_TARGET_DIR`: first the
  ordinary and the Tier 2 tests as the runner's user (`sudo unshare -n` and
  `setpriv`, `--include-ignored --skip whole_program_`), then the
  whole-program tests as root, whose number must be the one written in the
  workflow. Between them, no test is skipped.
- **Rust fuzzing:** in `agent/fuzz/`:
  - a check of the nightly's release manifest against its
    recorded SHA-256;
  - the lock check (`lock-check.awk`: every lock-file entry shared with
    `agent/Cargo.lock` is identical to it, and every other entry is
    approved for fuzzing), and a run of it against six altered lock files,
    each of which it must refuse with the message of the rule it breaks;
  - formatting, clippy with warnings as errors, and `cargo-deny` (policy in
    `agent/fuzz/deny.toml`);
  - the instrumented build, which it refuses to start while a variable or
    a Cargo configuration file that could change the flags, the toolchain,
    the compilers, the libraries linked, libFuzzer or a command the step
    runs is present, or unless
    the nightly's exact version is in use, and after which every binary
    must contain the AddressSanitizer runtime;
  - a check that the job, the corpus tool and the build agree on the list
    of targets;
  - a replay of every seed and committed regression input;
  - 30 seconds of fuzzing per target (ADR 0003), 160 on the nightly run.

  The job fails on a crash, and also on a target that ran fewer than 1,000
  inputs, found no interesting input, did not print the harness's
  self-check line, or stayed below its coverage floor (Fuzzing the Rust
  agent, Coverage floors). Its last step prints each
  crashing input as hex, with the command that saves it as a regression
  input.

**Nightly fuzzing.** Every night at 02:37 UTC the workflow runs on the
latest commit of `main` (a `schedule` trigger; the user's decision of
2026-12-22). Only the fuzzing job runs, and the other three show as
skipped. Each target fuzzes for 160 seconds instead of 30, just under 30
minutes in all for the eleven targets, with the same checks, and the job's
time limit is 60 minutes instead of 30. Whoever adds a target sets the time
per target again, so that the total stays at 30 minutes. The run has a concurrency group of its own, so it neither waits for
nor holds up a run on `main`, though a pull request that edits the
workflow can still cancel or delay it (ADR 0003, assumption 50). No corpus
is kept: each night starts again from the seeds and regression inputs
(ADR 0003, D7 and assumption 50).

When a nightly run fails, GitHub notifies the user who created the
workflow, or whoever last changed its `cron` line or re-enabled it, if
Actions notifications are on in their GitHub settings. The run is also
listed on the Actions tab and on the commit it tested; nothing else
reports it. A failure can be a crash, a coverage floor, a new RustSec
advisory against a crate in `agent/fuzz/Cargo.lock`, or any other check of
the job; the log says which. Keep a crash as in Fuzzing the Rust agent,
Regression inputs. In a public repository GitHub disables scheduled
workflows after 60 days without activity in the repository; enable the
workflow again on the Actions tab.

A schedule runs only from the default branch. Test a change to the nightly
run before it merges with a temporary commit on its branch that gives
pull-request runs the nightly values in every expression that tests for
`schedule`, check that run's raw log, and push the revert only after the
run has finished. Keep the pull request a draft until the revert's run has
passed: with the temporary commit as its head, the skipped required checks
count as passed. Only the first nightly run after the merge shows the
`cron` trigger, the scheduled run's ref, its `cancel-in-progress` and the
notifications (ADR 0003, assumption 50).

The Tier 2 job is the one the user approved in ADR 0002, D4; the session
added it on 2026-12-15. Its first run on a GitHub runner, on 2026-12-16,
stopped at the `net.core.rmem_default` check before any test ran, without
showing the runner's value; since then the job prints the value and sets it
(ADR 0002, T5). Its first successful run, the same day, on Linux
`7.0.0-1020-azure` (x86_64), found the runner's value at 1048576, met every
other precondition, and passed all 56 tests (ADR 0002, D4). On 2026-12-24
the user approved two changes to it: its commands cover the whole workspace,
and one step runs the whole-program tests as root (ADR 0005, U14; ADR 0002,
D2).

Supply-chain rules for the workflow:

- The only action is `actions/checkout`, pinned to a full commit SHA.
- Toolchains are the pinned versions above, installed and checksum-verified
  by `GOTOOLCHAIN` and rustup; there is no `setup-go` or third-party Rust
  action.
- `cargo-deny` is the released binary at a fixed version, checked against a
  SHA-256 recorded in the workflow.
- There are four exceptions to pinning in the workflow. The first is the
  `nft` test oracle of the Tier 2 job: three Ubuntu packages (`nftables`,
  `libnftables1`, `libnftnl11`) at exact versions, verified only by apt's
  archive signatures, with no committed checksum, and with their own
  dependencies taken from the runner's archive (the user's decision, ADR
  0002 D3). The second is the runner's C++ compiler, which the fuzzing job
  uses to build libFuzzer's sources into the fuzz targets and for nothing
  else, and whose version it prints (the user's decision, ADR 0003
  assumption 39). The third is the runner's C toolchain, which
  includes the system linker, and its C library: the Rust toolchain links
  every binary it builds through the first and against the second (the
  user's decision; Pinned toolchains and dependencies, above). The fourth
  is the same C toolchain and C library in the Go job, for the race tests
  only: the job sets `CGO_ENABLED=0`, and only the race tests, and the check
  before them, which compiles nothing, set it to 1 (the user's decision;
  same section).
- The Tier 2 job uses `sudo` to install the oracle, to set
  `net.core.rmem_default`, to load the modules, to create the test
  namespaces and to run the whole-program tests as root (ADR 0002, D2). Its network namespace and `CAP_NET_ADMIN`
  give fidelity to how the Firewall Helper runs, not confinement: the
  runner's user keeps passwordless sudo, so no job may be given a secret or
  a write permission.
- Crashing inputs reach developers through the fuzzing job's log, not as
  an uploaded artifact, so the workflow needs no other action. The
  repository is public, and so is that log: every run of the job publishes
  what it finds, a crash, a violated oracle or a memory-safety error, with
  the input and where it failed. The log's expiry or deletion does not
  recall copies already taken. The user decided to keep printing them until
  the first release, and is asked again then (ADR 0003, assumption 15).
- Every step of the fuzzing job that prints fuzz target output first stops
  the runner from processing workflow commands, with `::stop-commands::`
  and a random token (GitHub's documented mechanism). libFuzzer prints
  input bytes as text, and without this the runner would act on a command
  such an input contains.
- The fuzzing job downloads the nightly's dated release
  manifest with `curl` and checks it against the SHA-256 recorded in the
  workflow and in Fuzzing the Rust agent, The nightly toolchain, before
  rustup installs the toolchain. This detects a replaced manifest; it does
  not make rustup use the bytes checked.
- No caches, no secrets, no default permissions, and checkout does not keep
  credentials.

`.github/dependabot.yml` proposes weekly updates for actions, Go modules and
crates, skipping releases younger than seven days. Its pull requests are
reviewed like any other change and never merged automatically. It does not
watch `agent/fuzz/`. A Dependabot update in `agent/Cargo.lock` of a crate
the fuzz targets also use fails the fuzzing job until
`agent/fuzz/Cargo.lock` gets the same change (Fuzzing the Rust agent, The
lock file).

## Agents and guard hooks

`.claude/` holds the delegation-based agent system (architect, coder,
junior-coder, test-author, reviewer, security-auditor,
senior-security-auditor, supervisor), adapted for Surma from the
agent-kit-skills kit
(`github.com/einot/agent-kit-skills`, MIT). Governance is in `CLAUDE.md`;
the wiring is in `.claude/settings.json`.

The two guard scripts and the kit's skills are vendored, unedited, from
kit commit `4a4fae9` (CI green). Nothing is fetched at install time.
Verify the scripts with:

```bash
shasum -a 256 .claude/hooks/path-guard.sh .claude/hooks/bash-guard.sh
```

```text
db4d021269f21ddac9eca4beabda6e10639c9293a26e6d2420a70c5562415cb1  .claude/hooks/path-guard.sh
533a3d5109a9284437901b4e07c9444c13cf964513034836b2f8024a1ecc67d0  .claude/hooks/bash-guard.sh
```

To update them, copy the new versions from a reviewed kit commit, update
this record, and treat it as a security-relevant change (it goes to
`senior-security-auditor`). Never edit the scripts in place. Requires
`bash` and `jq` (macOS's `/bin/bash` 3.2 is fine for the guards enabled
here; see the kit's README for the one difference under bash 3.2).

The guards were hardened after an audit of this deployment (zsh runs
approved commands, the macOS volume is case-insensitive, and `grep` is
ugrep). A guarded path outside printable ASCII is refused, `DENY_GLOBS`
match without regard to case (`ALLOW_GLOBS` and `EXEMPT_GLOBS` stay
exact), and the Bash guard refuses a parenthesis or `~[` outside quotes, a
command over 2,048 bytes, and ugrep's command-running options. `test-author`
reads through an allowlist. The security auditors still have no Bash;
`CLAUDE.md`, under *Disabled CI coverage*, says what has to happen before
it comes back.

A guard is only proven by a real dispatch that it refuses; the wiring
cannot be verified by reading `settings.json`. After changing any policy,
dispatch a probe that attempts something the policy must refuse and check
that the refusal text begins `path guard:` or `bash guard:`.

## Rust toolchain installation

rustup was installed from the version-pinned archive
(`https://static.rust-lang.org/rustup/archive/1.29.1/x86_64-apple-darwin/rustup-init`)
after checking its published SHA-256, with `--no-modify-path`. Add
`~/.cargo/bin` to `PATH` to use `cargo` directly.

### macOS arm64 development machine (installed 2026-12-13)

1. rustup: `rustup-init` 1.29.3, downloaded from
   `https://static.rust-lang.org/rustup/archive/1.29.3/aarch64-apple-darwin/rustup-init`
   and checked against SHA-256
   `63752a1919a3a4793173ec70f8f212621a7ce38ba6a246095984482f4de20f9f`. It
   was run with `-y --default-toolchain none --profile minimal`, followed by
   `rustup set auto-self-update disable`.
2. Rust toolchain: the one pinned in `rust-toolchain.toml` (1.98.1, with
   `clippy` and `rustfmt`), installed with `rustup toolchain install`.
3. `cargo-deny` 0.20.2: the release archive
   `https://github.com/EmbarkStudios/cargo-deny/releases/download/0.20.2/cargo-deny-0.20.2-aarch64-apple-darwin.tar.gz`,
   checked against SHA-256
   `fe67d82a10d8597a3549364cb733a3f9cc1bfff9031b7ae46384a9f2a72090c3`; the
   binary was copied to `~/.cargo/bin`.

Limit of these checks: each checksum was obtained from the same place as
the file it checks, and rustup does not verify signatures. A server that
was compromised at the time of the first download would therefore not have
been detected.
