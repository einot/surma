# ADR 0008: The controller stays in Go, the agent in Rust

- Status: Decided by the user for the controller. The reasons below are my
  account and the session's, for the user's review.
- Date: 2026-12-28
- Goes with: ADR 0007 (the connection between them)

## User decision

2026-12-28. Asked: "Do you approve dropping gRPC for our own small protocol, with
HTTP proxy support and the five security conditions, and keeping Go for the
controller?" The user: "yes to both, drop gRPC and keep Go". Before that the user
had wanted the simpler connection studied first and the language decided then.

The agent's language was not in question.

## Context

The agent is Rust because it handles untrusted input next to a privileged process:
no garbage collector, no runtime threads that a strict seccomp filter would have to
allow, and `unsafe` is forbidden in our own code. The question was whether the
controller should be Rust too, so that there is one language.

Third-party packages, counted by the session by resolving versions; nothing was
built. The variants differ in the TLS and database libraries.

| | With gRPC | Without gRPC |
|---|---|---|
| Controller in Go | 11 modules | 6 or 7 |
| Controller in Rust | 148 packages | 107 to 113 |
| Agent (28 today) | 116, or 88 without the libraries for certificate requests and X.509 | 33 to 39, with fixed formats |
| Go build tools | 93 modules | 6 |

A Go module can hold more than a Rust package, so the numbers of the two languages
are not the same measure. The order of magnitude is what counts.

## Reasons for Go

- **Few outside packages in the program that holds the keys.** TLS, X.509, HTTP, JSON,
  Ed25519 and random numbers come with Go's standard library, from one maintained
  source with its own vulnerability database. In Rust each is a separate choice, and
  TLS without C code is unsolved (ADR 0007, D11).
- **A Go build runs no code of a dependency.** Rust build scripts and macros do run,
  on developers' machines and in CI.
- **Two independent readings of the ruleset.** Go writes and signs what Rust checks. A
  misunderstanding of the format shows as a failed vector. One shared library would
  make the same mistake on both sides.
- **It exists.** The ruleset format in Go (697 lines) is written, fuzzed and agrees
  with Rust.

## Reasons for Rust, which are given up

- One language, one set of tools, one place to learn and to review.
- Every message format would be written once. Now each is written twice, and ADR 0007
  adds about sixteen messages to that.
- Rust's compiler prevents data races and unhandled cases of an enumeration. Go finds
  races only when a test runs into them (`go test -race`), and a forgotten case in a
  `switch` not at all.
- A careless Go panic ends the whole controller; ADR 0007, D6 needs a rule for it.

I judged it a fairly close decision, at about 65 % for Go. Dropping gRPC removes most
of Go's tool dependencies and so speaks for Go; writing each format twice speaks
against it.

## Consequences

- Shared test vectors for every format that both languages handle, not only the
  ruleset (ADR 0007, D4).
- `reviewer` looks in Go code for races, missing cases and panics in particular.
- Go releases are followed: the standard library's faults are ours (examples in ADR
  0007, D12).

## What would reopen this

- A Rust TLS stack without C code that is audited and runs on every supported
  processor.
- Ruleset signing moves to a service of its own (ARCHITECTURE.md, Open Question 14).
  That small program could be written in either language, on its own merits.
- The user weighs one language higher than the above, for example because of who will
  maintain Surma.

## Assumptions

- The controller's needs are those of Milestones 1a to 4. No code was written in both
  languages to compare them.
- The separation of the two builds protects the signing key from a bad agent package
  only if they do not share a machine. Where releases are built is undecided (#55), so
  this is not counted as a reason.
