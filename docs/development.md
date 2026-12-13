# Development

Surma is security-critical, so every toolchain, dependency and code
generator is pinned to an exact version with checksums committed to the
repository. Nothing is installed globally except the Go and Rust toolchain
managers themselves.

## Pinned toolchains and dependencies

| What | Pinned in | Verified by |
|---|---|---|
| Go toolchain | `go.mod` (`go 1.27.1`) | Go checksum database, when a toolchain is downloaded |
| Go dependencies | `go.mod`, `go.sum` | Go checksum database (`sum.golang.org`) |
| buf, protoc-gen-go, protoc-gen-go-grpc | `tools/go.mod`, `tools/go.sum` | Go checksum database |
| Rust toolchain | `rust-toolchain.toml` (`1.98.1`) | rustup, SHA-256 against the release manifest |
| Rust dependencies | `agent/Cargo.toml` (`=x.y.z`), `agent/Cargo.lock` | Cargo, SHA-256 per crate |

The build tools live in a separate module (`tools/`), so that their
dependencies never enter Surma's own binaries.

Before adding or upgrading a dependency:

- prefer the standard library, especially in the Firewall Helper;
- use a release that has been public for at least a week;
- pin the exact version, with default features off where possible;
- review what it pulls in (`go mod graph`, `cargo tree`).

To pin the exact Go toolchain rather than a minimum, set
`GOTOOLCHAIN=go1.27.1`, as CI will.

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

## Continuous integration

`.github/workflows/ci.yml` runs on every push to `main` and every pull
request, in two jobs:

- **Go:** module checksums and tidiness (both modules), formatting, vet, tests
  with the race detector (including the ruleset test vectors), 60 seconds of
  fuzzing, `buf lint`, a check that the generated code is up to date, and
  `govulncheck`.
- **Rust:** formatting, clippy with warnings as errors, tests (including the
  shared vectors), and `cargo-deny` (RustSec advisories, licenses, duplicate
  versions, crates.io only; policy in `agent/deny.toml`).

Supply-chain rules for the workflow:

- The only action is `actions/checkout`, pinned to a full commit SHA.
- Toolchains are the pinned versions above, installed and checksum-verified
  by `GOTOOLCHAIN` and rustup; there is no `setup-go` or third-party Rust
  action.
- `cargo-deny` is the released binary at a fixed version, checked against a
  SHA-256 recorded in the workflow.
- No caches, no secrets, no default permissions, and checkout does not keep
  credentials.

`.github/dependabot.yml` proposes weekly updates for actions, Go modules and
crates, skipping releases younger than seven days. Its pull requests are
reviewed like any other change and never merged automatically.

## Agents and guard hooks

`.claude/` holds the delegation-based agent system (architect, coder,
test-author, reviewer, security-auditor, senior-security-auditor,
supervisor), adapted for Surma from the agent-kit-skills kit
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
