# Development

Surma is security-critical, so every toolchain, dependency and code
generator is pinned to an exact version with checksums committed to the
repository. Nothing is installed globally except the Go and Rust toolchain
managers themselves.

## Pinned toolchains and dependencies

| What | Pinned in | Verified by |
|---|---|---|
| Go toolchain | `go.mod` (`go 1.27.5`) | Go checksum database, when a toolchain is downloaded |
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

## Tier 2 tests (real kernel)

The Firewall Helper's netlink code is tested against a real Linux kernel
(`docs/linux-agent-security-spec.md` §44, ADR 0002 section 10). These tests
are marked ignored, so a plain `cargo test` skips them. Run them before
opening a pull request that touches `agent/`. On macOS that takes a virtual
machine.

### Check the Linux-only code on macOS

`surma-nlsock` is empty on macOS, so check it for the Linux targets. This
needs no linker and no virtual machine:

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
cargo test --locked --no-run -p surma-nlsock
```

```bash
sudo unshare -n -- setpriv --reuid="$(id -u)" --regid="$(id -g)" --clear-groups \
  --inh-caps=+net_admin --ambient-caps=+net_admin -- \
  env "PATH=$PATH" "HOME=$HOME" "CARGO_TARGET_DIR=$CARGO_TARGET_DIR" \
  cargo test --locked --offline -p surma-nlsock -- --include-ignored
```

`unshare -n` creates a private network namespace as root. `setpriv` then
runs the tests as your own user with one capability, `CAP_NET_ADMIN`, which
is close to how the Firewall Helper itself runs.

The tests with `worst_case` in their name apply rulesets at the limits. With
another listener to nf_tables events, which one of them opens itself, the
virtual machine's available memory fell by about 530 MiB (spec §40; ADR 0002,
V1). To see the times they print, add `--nocapture` after `--include-ignored`.

### What the tests need from the host

- **Only `lo` in a new network namespace.** Every test refuses to run if it
  sees another interface, because the tests flush the nftables ruleset. If a
  tunnel module (`ipip`, `sit`, `ip_gre`, `ip6_tunnel`) is loaded on the host,
  the kernel adds a fallback device to each new namespace, and every test
  fails. Do not weaken the check; fix the host.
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
request, in three jobs:

- **Go:** module checksums and tidiness (both modules), formatting, vet, tests
  with the race detector (including the ruleset test vectors), 60 seconds of
  fuzzing, `buf lint`, a check that the generated code is up to date, and
  `govulncheck`.
- **Rust:** formatting, clippy with warnings as errors, tests (including the
  shared vectors), and `cargo-deny` (RustSec advisories, licenses, duplicate
  versions, crates.io only; policy in `agent/deny.toml`). `cargo-deny` checks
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
  than `lo`). It builds the tests, then runs them with the
  command of "Run the tests" (`sudo unshare -n` and `setpriv`,
  `--include-ignored`, without `CARGO_TARGET_DIR`), so no test is skipped.

The Tier 2 job is the one the user approved in ADR 0002, D4; the session
added it on 2026-12-15. Its first run on a GitHub runner, on 2026-12-16,
stopped at the `net.core.rmem_default` check before any test ran, without
showing the runner's value; since then the job prints the value and sets it
(ADR 0002, T5). Its first successful run, the same day, on Linux
`7.0.0-1020-azure` (x86_64), found the runner's value at 1048576, met every
other precondition, and passed all 56 tests (ADR 0002, D4).

Supply-chain rules for the workflow:

- The only action is `actions/checkout`, pinned to a full commit SHA.
- Toolchains are the pinned versions above, installed and checksum-verified
  by `GOTOOLCHAIN` and rustup; there is no `setup-go` or third-party Rust
  action.
- `cargo-deny` is the released binary at a fixed version, checked against a
  SHA-256 recorded in the workflow.
- The one exception to checksum pinning is the `nft` test oracle of the
  Tier 2 job: three Ubuntu packages (`nftables`, `libnftables1`,
  `libnftnl11`) at exact versions, verified only by apt's archive
  signatures, with no committed checksum, and with their own dependencies
  taken from the runner's archive (the user's decision, ADR 0002 D3).
- The Tier 2 job uses `sudo` to install the oracle, to set
  `net.core.rmem_default`, to load the modules and to create the test
  namespace (ADR 0002, D2). Its network namespace and `CAP_NET_ADMIN`
  give fidelity to how the Firewall Helper runs, not confinement: the
  runner's user keeps passwordless sudo, so no job may be given a secret or
  a write permission.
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
