# Surma

Surma is a centralized microsegmentation and distributed firewall platform
for Linux servers. Administrators define firewall policy in one place; a
controller compiles it into a signed ruleset for each host, and an agent on
each host verifies that ruleset and enforces it with nftables. The aim is
one source of truth for host firewall policy, with safe delegation between
platform, tenant and team administrators, and later enforcement of the same
policy on routers and switches in the forwarding path.

## Status

**Surma is in early development. There is no runnable controller and nothing
deployable yet. Agent binaries exist, but they are development builds that
must not be shipped or run on a production host:** the systemd units of the
agent's two services and of `surma-host-id` exist, but no package installs them
yet, and Landlock and the services' seccomp filters are missing
([`docs/linux-agent-security-spec.md`](docs/linux-agent-security-spec.md),
Section 57). What exists today is:

- the former gRPC contract between agent and controller and the Go code
  generated from it. An own small protocol replaces it
  ([ADR 0007](docs/adr/0007-agent-protocol.md)), of which only the design exists,
  and these files will be removed;
- the canonical ruleset format, with decoding and signature verification
  implemented twice, in Go and in Rust, and a shared set of test vectors
  that both implementations must agree on;
- the Firewall Helper's IPC protocol: the message parser and the session
  state machine, in Rust;
- the Firewall Helper's nftables backend, which turns a verified ruleset into
  one netlink batch, tested against a real Linux kernel;
- the agent's two services as programs: the Firewall Helper, `surma-helper`,
  and the Network Agent, `surma-agent`, which connects to it and has it
  restore a saved ruleset. The Network Agent has no connection to a
  controller, so it cannot enroll or receive a ruleset, and nothing saves a
  ruleset for it yet. Only tests start the two so far;
- the program that creates the host's ID, `surma-host-id`. Only tests start it so far;
- the systemd units of these three programs, with their users, sandboxing and
  limits, as files. No package installs them yet, and CI only compares their
  text. The programs have run under them by hand, in virtual machines with
  systemd 249 and 255
  ([`docs/development.md`](docs/development.md), systemd tests by hand);
- fuzz targets for the parsers of the ruleset format, the IPC messages, the
  kernel's netlink replies and the agent's local files;
- the architecture, the Linux agent security specification and the
  architecture decision records;
- the build, CI and dependency policy.

"How it works" below describes the complete design, of which only the parts
listed here exist.

## How it works

```
   Controller (Go)                         Managed Linux host
  +--------------------+                  +--------------------------------+
  | policy compiler    |  mTLS (TLS 1.3)  | Network Agent (no capabilities)|
  | CA, enrollment     | <--------------- |   holds the controller stream  |
  | ruleset signing    |  agent connects  |            |  typed IPC      |
  +--------------------+   outbound only  |            v  (Unix socket)    |
                                          | Firewall Helper (CAP_NET_ADMIN)|
                                          |   verifies signature, applies  |
                                          |   table inet surma via netlink |
                                          +--------------------------------+
```

- **Controller** (Go): holds the policy, compiles a complete ruleset for
  each host, signs it with an Ed25519 key, and acts as the certificate
  authority for agents.
- **Agent** (Rust): two independent systemd services, each with its own user,
  neither of them root. The *Network Agent* (`surma-agent`) has no
  capabilities and talks to the controller. The *Firewall Helper*
  (`surma-helper`) holds only `CAP_NET_ADMIN`, treats everything from the
  Network Agent as untrusted, verifies the controller's signature on every
  ruleset, and applies it as one atomic netlink batch to its own nftables
  table. They talk over a Unix socket that systemd creates and that only the
  Network Agent's user may connect to. If one stops, the other keeps running.
  A third, tiny program (`surma-host-id`) runs as root once, without network
  access, to create the host's ID
  ([ADR 0005](docs/adr/0005-two-services.md)).
- **Connection**: the agent opens an outbound connection over mTLS, through an
  HTTP proxy if one is configured; the controller pushes rulesets over it, in a
  small protocol of Surma's own with fixed message formats
  ([ADR 0007](docs/adr/0007-agent-protocol.md)). Enrollment uses a separate port and a
  bootstrap token for one key, which names its host unless the host is new and
  the controller can check its address; the agent generates its key pair locally.
- **Rulesets**: canonical fixed-format records, not nftables text. The controller signs exactly the bytes the helper
  verifies, and rulesets carry required feature bits so that an agent
  rejects anything it cannot apply exactly.

## Security design goals

These are properties the design aims for. No deployable software delivers
any of them yet. *Today* says what the code on `main` does towards a goal; a
goal without it is design only.

- **No listening agent.** Agents only connect outbound and never listen on
  a port. See `ARCHITECTURE.md` Sections 1.1 and 9. *Today:* the agent opens
  no TCP or UDP socket at all, because its connection to the controller is
  not written yet.
- **Least privilege on the host.** Two services with separate users, neither
  of them root; the Network Agent has no capabilities, the Firewall Helper
  only `CAP_NET_ADMIN`, confined by seccomp, Landlock and systemd
  sandboxing. Only the program that creates the host's ID runs as root, once.
  See
  [`docs/linux-agent-security-spec.md`](docs/linux-agent-security-spec.md).
  *Today:* each service refuses to start as root or with other capabilities
  than its own, exactly `CAP_NET_ADMIN` for the Firewall Helper and none for
  the Network Agent. `surma-host-id` checks only that its group is not root's,
  because its unit is to confine it. The units, with the two users and the systemd
  sandboxing, exist as files, but nothing installs them on a host yet. There is
  no Landlock, and no seccomp filter for the two services.
- **Signed, fail-closed rulesets.** The helper applies only rulesets the
  controller signed for that host, and rejects any ruleset that needs a
  feature it does not implement. See `ARCHITECTURE.md` Section 9.3 and the
  security spec. *Today:* the helper code makes these checks before it
  applies a ruleset; there is no controller to sign one.
- **Fixed safety rules.** The preamble, the agent's self-preservation rules
  and the default deny are built into the helper, so the controller cannot
  remove them. See `ARCHITECTURE.md` Sections 4.2 and 8.3. *Today:* the
  helper code adds them to every table it builds. For a ruleset in audit
  mode, the default deny only logs.
- **Fail-static.** If the controller is unreachable, the host keeps
  enforcing its last committed ruleset, including across reboots. See
  `ARCHITECTURE.md` Sections 8.4 and 8.5. *Today:* the agent can restore a
  saved ruleset at start, but does not save one.
- **Host-generated keys.** Agent private keys never leave the host;
  certificates are short-lived and revocable. See `ARCHITECTURE.md`
  Section 10.
- **Honest about the controller.** A compromised controller can push any
  policy; the design limits what that policy can do. See `ARCHITECTURE.md`
  Section 22.4.

## Repository layout

| Path | Contents |
|---|---|
| `proto/surma/agent/v1/` | Former agent gRPC contract, to be removed (ADR 0007, step 2) |
| `gen/go/` | Go code generated from `proto/` (committed), to be removed with it |
| `internal/ruleset/` | Go ruleset format: encoding, signing, decoding and signature verification |
| `agent/` | Rust workspace of the host agent |
| `agent/crates/surma-ruleset/` | Ruleset format: decoding, validation and signature verification |
| `agent/crates/surma-ipc/` | Firewall Helper IPC parser and session state machine |
| `agent/crates/surma-nft/` | nftables backend: rulesets to netlink messages, and the kernel's replies |
| `agent/crates/surma-nlsock/` | The Firewall Helper's netlink sockets (Linux only) |
| `agent/crates/surma-agent-core/` | Agent logic that needs no operating system: input parsers, helper loop, IPC client |
| `agent/crates/surma-agent-io/` | Linux code the agent's programs share: sockets, file checks, privilege queries, clock, logging |
| `agent/crates/surma-helper/` | The `surma-helper` binary, the Firewall Helper: start order, listening socket, bootstrap inputs and loop |
| `agent/crates/surma-agent/` | The `surma-agent` binary, the Network Agent: start order, connection to the Firewall Helper, its configuration, the saved ruleset and its own watchdog |
| `agent/fuzz/` | libFuzzer targets, a separate workspace that is not part of the shipped agent |
| `agent/packaging/` | Files for a future package: the systemd units, the users and groups (sysusers.d), `/run/surma` (tmpfiles.d) and the kernel modules to load at boot (modules-load.d) |
| `testdata/ruleset/vectors.txt` | Test vectors both implementations must pass |
| `testdata/nftables/` | Expected `nft` listing of a reference ruleset |
| `tools/` | Pinned build tools (govulncheck; buf and the protoc plugins until `proto/` is removed), a separate Go module |
| `docs/` | Agent security specification, development guide, architecture decision records (`docs/adr/`) and the controller recovery design |
| `.github/` | CI workflow and Dependabot configuration |

## Building and testing

Install the pinned Go and Rust toolchains as described in
[`docs/development.md`](docs/development.md). Run from the repository root:

```bash
go mod verify && go mod tidy -diff
go -C tools mod verify && go -C tools mod tidy -diff
gofmt -l .            # must print nothing
go vet ./...
go test -race ./...
go tool -modfile=tools/go.mod buf lint
go tool -modfile=tools/go.mod buf generate   # must leave gen/ unchanged
go tool -modfile=tools/go.mod govulncheck ./...
```

On Linux, set `CGO_ENABLED=0` for every Go command except `go test -race`,
as CI does (`docs/development.md`, "Pinned toolchains and dependencies").

In `agent/`:

```bash
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo deny --locked check
```

The Firewall Helper's parsers, and those of the agent's bootstrap inputs and
saved ruleset, are also fuzzed with libFuzzer, from a separate workspace
with its own pinned nightly toolchain, `agent/fuzz/`; see
`docs/development.md`, "Fuzzing the Rust agent". In `agent/fuzz/`:

```bash
awk -f lock-check.awk ../Cargo.lock Cargo.lock
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo deny --locked check
```

After changing the ruleset format, regenerate the shared vectors (both
implementations must then pass them), and fuzz the Go decoder:

```bash
go test ./internal/ruleset -run TestVectors -update
go test ./internal/ruleset -run '^$' -fuzz FuzzDecode -fuzztime 5m
```

CI (`.github/workflows/ci.yml`) runs the same checks on every push to
`main` and every pull request. It also runs the fuzz targets, and the Tier 2
tests, which run the agent's Linux code against a real kernel
(`docs/development.md`, "Tier 2 tests"). Every night it runs on `main`, on a
schedule, with only the fuzzing job.

## Supply chain

Every dependency, tool, code generator and toolchain is pinned to an exact
version with committed checksums (`go.sum`, `tools/go.sum`,
`agent/Cargo.lock`, `rust-toolchain.toml`, and for the fuzz targets only,
`agent/fuzz/Cargo.lock` and `agent/fuzz/rust-toolchain.toml`). Five
exceptions are recorded, each the project owner's decision:

- the `nft` test oracle of the Tier 2 CI job, installed at exact versions
  but without committed checksums;
- `gpg`, for checking a new nightly's signature, which is not pinned;
- the system C++ compiler that builds libFuzzer into the fuzz targets, which
  is not pinned;
- the build host's C toolchain, which includes the system linker, and its C
  library, for Go's race tests on Linux only. They are not pinned, and
  nothing they build for those tests is shipped. CI fails if a Go dependency
  brings C code to those tests, or a prebuilt object file;
- the same C toolchain and C library, not pinned, for the Rust toolchain,
  which links every binary through the first and against the second.

The first four do not reach the shipped agent. The fifth does, because the
shipped agent is linked in the same way. On some targets the Rust toolchain
may use the linker it ships, which is pinned with it, instead of the
system's, but the host's C toolchain still runs it and the host's C library
is still used (`CLAUDE.md`, Supply chain; ADR 0003, assumption 39).

The standard library is preferred, and nothing is added or upgraded without
an explicit decision by the project owner. CI actions are pinned to full
commit SHAs, and dependency updates are reviewed, never merged
automatically.

## Development process

Work is done by delegated AI agents (architect, coder, junior coder,
test-author, reviewer, security auditors and a supervisor) under the rules in
[`CLAUDE.md`](CLAUDE.md), with each agent limited to its own part of the
repository. Every significant change is made on a feature branch and
reaches `main` only through a pull request.

## Documentation

- [`ARCHITECTURE.md`](ARCHITECTURE.md): the architecture, including
  milestones (Section 23).
- [`docs/linux-agent-security-spec.md`](docs/linux-agent-security-spec.md):
  security requirements for the Linux agent, its IPC and ruleset format.
- [`docs/adr/`](docs/adr/): architecture decision records.
- [`docs/development.md`](docs/development.md): pinned toolchains, common
  tasks and CI.
- [`CHANGES`](CHANGES): user-visible changes.

## Licence

Proprietary; all rights reserved. No licence is granted
to use, copy, modify or distribute the software without the prior written
permission of the copyright holder. See [`LICENSE`](LICENSE).
