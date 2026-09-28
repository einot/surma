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

## Rust toolchain installation

rustup was installed from the version-pinned archive
(`https://static.rust-lang.org/rustup/archive/1.29.1/x86_64-apple-darwin/rustup-init`)
after checking its published SHA-256, with `--no-modify-path`. Add
`~/.cargo/bin` to `PATH` to use `cargo` directly.
