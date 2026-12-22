# Surma

Surma is a centralized microsegmentation and distributed firewall platform
for Linux servers. Administrators define firewall policy in one place; a
controller compiles it into a signed ruleset for each host, and an agent on
each host verifies that ruleset and enforces it with nftables. The aim is
one source of truth for host firewall policy, with safe delegation between
platform, tenant and team administrators, and later enforcement of the same
policy on routers and switches in the forwarding path.

## Status

**Surma is in early development. There is no runnable controller, no
runnable agent and nothing deployable yet.** What exists today is:

- the agent-to-controller gRPC contract and the Go code generated from it;
- the canonical ruleset format, with decoding and signature verification
  implemented twice, in Go and in Rust, and a shared set of test vectors
  that both implementations must agree on;
- the architecture and the Linux agent security specification;
- the build, CI and dependency policy.

The Firewall Helper's IPC protocol and its nftables backend are being
designed and are not yet on `main`. Everything under "How it
works" and "Security design goals" below describes the design, not
working software.

## How it works

```
   Controller (Go)                         Managed Linux host
  +--------------------+                  +--------------------------------+
  | policy compiler    |   gRPC / mTLS    | Network Agent (no capabilities)|
  | CA, enrollment     | <--------------- |   holds the controller stream  |
  | ruleset signing    |  agent connects  |            |  typed IPC      |
  +--------------------+   outbound only  |            v                   |
                                          | Firewall Helper (CAP_NET_ADMIN)|
                                          |   verifies signature, applies  |
                                          |   table inet surma via netlink |
                                          +--------------------------------+
```

- **Controller** (Go): holds the policy, compiles a complete ruleset for
  each host, signs it with an Ed25519 key, and acts as the certificate
  authority for agents.
- **Agent** (Rust): one systemd unit, two processes, never root. The
  *Network Agent* has no capabilities and talks to the controller. The
  *Firewall Helper* holds only `CAP_NET_ADMIN`, treats everything from the
  Network Agent as untrusted, verifies the controller's signature on every
  ruleset, and applies it as one atomic netlink batch to its own nftables
  table.
- **Connection**: the agent opens an outbound gRPC stream over mTLS; the
  controller pushes rulesets over it. Enrollment uses a separate port and a
  single-use bootstrap token; the agent generates its key pair locally.
- **Rulesets**: canonical fixed-format records, not nftables text and not
  protobuf messages. The controller signs exactly the bytes the helper
  verifies, and rulesets carry required feature bits so that an agent
  rejects anything it cannot apply exactly.

## Security design goals

These are properties the design aims for. None of them is delivered by
running software yet.

- **No listening agent.** Agents only connect outbound and never listen on
  a port. See `ARCHITECTURE.md` Sections 1.1 and 9.
- **Least privilege on the host.** Never root; the Network Agent has no
  capabilities, the Firewall Helper only `CAP_NET_ADMIN`, confined by
  seccomp, Landlock and systemd sandboxing. See
  [`docs/linux-agent-security-spec.md`](docs/linux-agent-security-spec.md).
- **Signed, fail-closed rulesets.** The helper applies only rulesets the
  controller signed for that host, and rejects any ruleset that needs a
  feature it does not implement. See `ARCHITECTURE.md` Section 9.3 and the
  security spec.
- **Fixed safety rules.** The preamble, the agent's self-preservation rules
  and the default deny are built into the helper, so the controller cannot
  remove them. See `ARCHITECTURE.md` Sections 4.2 and 8.3.
- **Fail-static.** If the controller is unreachable, the host keeps
  enforcing its last committed ruleset, including across reboots. See
  `ARCHITECTURE.md` Sections 8.4 and 8.5.
- **Host-generated keys.** Agent private keys never leave the host;
  certificates are short-lived and revocable. See `ARCHITECTURE.md`
  Section 10.
- **Honest about the controller.** A compromised controller can push any
  policy; the design limits what that policy can do. See `ARCHITECTURE.md`
  Section 22.4.

## Repository layout

| Path | Contents |
|---|---|
| `proto/surma/agent/v1/` | Agent gRPC contract (enrollment and agent stream) |
| `gen/go/` | Go code generated from `proto/` (committed) |
| `internal/ruleset/` | Go ruleset format: decoding and signature verification |
| `agent/` | Rust workspace; `crates/surma-ruleset` decodes and verifies rulesets |
| `testdata/ruleset/vectors.txt` | Test vectors both implementations must pass |
| `tools/` | Pinned build tools (buf, protoc plugins), a separate Go module |
| `docs/` | Agent security specification and development guide |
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

In `agent/`:

```bash
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo deny --locked check
```

The Firewall Helper's parsers are also fuzzed with libFuzzer, from a
separate workspace with its own pinned nightly toolchain, `agent/fuzz/`; see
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
`main` and every pull request.

## Supply chain

Every dependency, tool, code generator and toolchain is pinned to an exact
version with committed checksums (`go.sum`, `tools/go.sum`,
`agent/Cargo.lock`, `rust-toolchain.toml`, and for the fuzz targets only,
`agent/fuzz/Cargo.lock` and `agent/fuzz/rust-toolchain.toml`). Three
exceptions are recorded, each the project owner's decision: the `nft` test
oracle of the Tier 2 CI job, `gpg` for checking a new nightly's signature,
and the system C++ compiler that builds libFuzzer into the fuzz targets.
None of them reaches the shipped agent (`docs/development.md`). The
standard library is preferred, and nothing is added or upgraded without an
explicit decision by the project owner. CI actions are pinned to full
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
- [`docs/development.md`](docs/development.md): pinned toolchains, common
  tasks and CI.
- [`CHANGES`](CHANGES): user-visible changes.

## Licence

Proprietary and confidential; all rights reserved. No licence is granted
to use, copy, modify or distribute the software without the prior written
permission of the copyright holder. See [`LICENSE`](LICENSE).
