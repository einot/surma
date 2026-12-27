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
three programs use the libraries `surma-agent-core` and `surma-agent-io`. No
unit starts any of them yet: only the tests do. Still to come: each shipped
program is built by itself (`cargo build -p <crate>`), so that a feature one of
them needs is not switched on in another.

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

Lint the protobuf contract and regenerate the Go code in `gen/go` (the
generated code is committed):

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

## Continuous integration

`.github/workflows/ci.yml` runs on every push to `main` and every pull
request, in four jobs, and every night on `main`, where only the fuzzing
job runs (Nightly fuzzing, below):

- **Go:** module checksums and tidiness (both modules), formatting, vet, a
  check that no package outside the Go standard library brings C code to the
  race tests, or a prebuilt object file (Pinned toolchains and dependencies,
  above), tests with the race detector (including the ruleset test vectors),
  60 seconds of fuzzing, `buf lint`, a check that the generated code is up to date, and
  `govulncheck`.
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
