# ADR 0002: The Firewall Helper's nftables backend

- Status: Proposed, with the user's decisions made. Decisions D1, D2 and
  D3 were **accepted by the user on 2026-12-13**: D1 option A, the
  helper's own nf_tables encoder plus `rustix` =1.1.6 (this replaces the
  choice of `nftnl-rs` recorded earlier in ARCHITECTURE.md §0.1 and §23.1
  and spec §49); D2, the CI job that uses `sudo` for the sysctl, the
  modules and the package; D3, the Ubuntu `nftables` package at an exact
  version in CI, for tests only, the version to be told to the user before
  it is added. The rest of the design is the architect's proposal, open to
  review. Revised on 2026-12-13 after the review and security audits of
  the first implementation: "Revisions after review" (R1-R9, I1-I6).
  Revised again on 2026-12-13 while preparing `surma-nlsock` and the
  Tier 2 tests: "Revisions for `surma-nlsock`" (N1-N7). The user decided
  N1 (option b), N2 (approved) and the versions for D3 on 2026-12-13; N3
  is deferred to the unit that needs it. Revised again on 2026-12-13 after
  the first run on a real kernel: "Revisions after the first kernel run"
  (T1-T8, with the measurements of T4 added the same day). The user
  decided T3 on 2026-12-13: options A, B and C together. The design that
  follows is in "Revisions for the T3 decision" (U1-U5); where it differs
  from the text before it, it wins. The user decided U4 on 2026-12-14: the
  agent reports the new limit, in a separate change, made on 2026-12-17
  (U4). Options A, B and C are implemented. Revised on
  2026-12-14: "Revisions after the measurement at the limits" (V1, the
  measurement; V2, reads that stay inconsistent), which wins over the text
  before it. The user decided on 2026-12-15, as the architect recommended:
  the release condition of spec §20 includes the measurement on x86_64
  and on a baseline kernel (V1 a); `protected` becomes 0 after 10 s
  of inconclusive reads (V2 a); and a helper with a target re-applies
  only on evidence of a difference, never after inconclusive reads alone
  (V2 b). V1 (b), a minimum of memory for a host, is still open. Revised
  on 2026-12-16 after the first run on a GitHub runner, as the user
  approved that day: the Tier 2 job sets `net.core.rmem_default` instead
  of only checking it (T5, with notes in D2 and D4). The results of the
  job's first successful run on a GitHub runner, the same day, are recorded
  in D4, N1, T5, V1, Sources and Not verified. Amended on 2026-12-24: by a
  new decision of the user's, one step of the Tier 2 job runs tests as root
  (D2). Notes of 2026-12-28 in V1 and "Not verified": the memory of the
  helper's own unit is measured. No decision changed.
- **Partly superseded on 2026-12-23 by ADR 0005** (two services). The text
  below is unchanged. No decision about the backend, the encoding or the
  limits changes. What differs since step 4 of ADR 0005:
  - where the text says that shared fate, or a fatal outcome or missed
    heartbeats, restart the unit or both processes, a fatal outcome or the
    helper's own watchdog restarts `surma-helper.service` only, and a missed
    heartbeat ends only the connection between the services;
  - `agent_uid` is the Network Agent's user, which the helper takes from the
    owner of the socket file, not the helper's own user;
  - the event loop (N3) also polls the listening socket.
- Date: 2026-12-13
- Scope: Milestone 1a, implementation step 3 of
  `docs/linux-agent-security-spec.md` §57 ("nftables backend (typed
  operations to netlink batches), tested in the namespace harness (§44)")
- Spec sections: §1, §25, §27, §42, §44, §49 and §57 of
  `docs/linux-agent-security-spec.md`; ARCHITECTURE.md §0.1, §8.4 step 6,
  §13.1, §13.2 and §23.1
- Builds on: ADR 0001 (the `Backend` trait, the failsafe contract, the
  marker rules of assumptions 36, 54-56); it changes none of them
- Implemented by: `agent/crates/surma-nft` and `agent/crates/surma-nlsock`
  (both new)

## Context

ADR 0001 left the Firewall Helper's kernel side to this unit: the
`surma-ipc` state machine calls a `Backend` it does not implement, and no
code touches nftables. The documents disagreed about how rules reach the
kernel:

- ARCHITECTURE.md §0.1 ("Helper netlink library: nftnl-rs (over libnftnl
  and libmnl)"), §23.1 ("atomic netlink apply (nftnl-rs)") and spec §49
  chose Mullvad's `nftnl` crate, a wrapper over two C libraries.
- Spec §25 allowed "a library or direct kernel API" and forbade only
  invoking `nft` or a shell. Read literally, it admitted `libnftables`, the
  library behind `nft`, whose interface takes nftables script text, while
  ARCHITECTURE.md §0.1 says rulesets are "never nftables text".
- The workspace sets `unsafe_code = "forbid"`, and `nftnl` cannot be built
  or tested without libnftnl and libmnl installed, so none of it could be
  built on the development machine (macOS, arm64).
- Spec §44 compared `nft -j list` output with golden JSON, which needs the
  `nft` program in CI; nothing recorded that as a tool dependency.

The trait contract, the marker, the failsafe and the self-heal are already
specified (§19, §42; ADR 0001). What was missing: the crates and their
boundary, the exact translation from a verified ruleset to kernel objects,
the batch, what counts as success, how the table is read back after a
restart, what drift Milestone 1a detects, the behaviour on each kernel
error, the kernel features required, and how all of it is tested.

## Decision

### 1. Rules reach the kernel only as netlink messages the helper builds

The helper builds nf_tables netlink messages from typed data and sends them
on a `NETLINK_NETFILTER` socket. No nftables script text exists anywhere in
the helper: it does not run `nft`, does not link `libnftables`, and does not
generate or parse nft syntax. `nft` appears only in CI, as an
out-of-process test oracle (decision D3). Spec §25 now says so; the
ARCHITECTURE.md §13.1 listing is documentation, not an input.

Why: the property worth having is that nothing between the signed records
and the kernel interprets a language. libnftables would put an nft parser
(and its `include` handling) inside the privileged process; script text
would re-open the injection surface that fixed-format records closed. This
also matches what ARCHITECTURE.md §0.1 and §8.1 already said; only spec §25
was looser.

### 2. Crates and the boundary with `surma-ipc` (the socket layer per D1: `rustix`)

```
surma-ruleset   (unchanged)   records, validation, signatures
      ▲
surma-ipc       (unchanged)   wire format, state machine, Backend trait
      ▲
surma-nft       (new, pure)   translation, marker, netlink codec, the
                              backend (implements surma_ipc::Backend)
      ▲
surma-nlsock    (new, Linux)  the two NETLINK_NETFILTER sockets; the only
                              crate with an external dependency (rustix, D1)
```

`surma-nft` is `#![no_std]` with `alloc`, `#![forbid(unsafe_code)]`, no
I/O, no clock and no dependency except `surma-ipc` (which re-exports
`surma-ruleset`). It builds and is tested on any operating system. It has
three layers, each public so that it can be tested on its own:

1. **Plan**: `RulesetView` (or the failsafe policy) plus the host's fixed
   configuration → a typed `Plan` of chains, rules and expressions at the
   level of nft semantics (spec §25 Translation). Deterministic.
2. **Backend**: `NftBackend<K: Kernel>` implements `surma_ipc::Backend`,
   keeps the view, the reconciliation target, the status counters and the
   self-heal. It talks to the kernel only through the typed `Kernel` trait,
   so its logic is tested with a fake.
3. **Codec**: `NetlinkKernel<C: Socket, E: EventSocket>` implements `Kernel`
   by encoding a `Plan` into one batch, classifying the replies
   (`AckCollector`), dumping and decoding the table, and classifying
   events. It talks to the kernel through the raw byte `Socket` trait.

`surma-nlsock` implements `Socket` and `EventSocket` for Linux. On other
operating systems it compiles to an empty library, so the workspace builds
and tests everywhere. It is the whole of the helper's netlink I/O. During
initialization: open, bind, set and read socket options, read the port ID.
Afterwards: send one datagram, receive one datagram, and, on the event
socket only, the `bind()` calls that leave and rejoin the nf_tables group
around each batch (U1).

`surma-ipc` does not change. The `Backend` trait can be implemented
correctly as it stands; two things it cannot express are handled on the
concrete type instead (section 9, "Two things the trait does not carry").

### 3. Translation (spec §25 Translation)

One table, `inet surma`, flags 0. Nine chains, always all nine, in this
order: `surma_meta`, `platform_in`, `platform_out`, `tenant_in`,
`tenant_out`, `team_in`, `team_out`, and the base chains `input` (filter,
hook input, priority 0) and `output` (filter, hook output, priority 0). The
fixed rules of the base chains, the record-to-rule rules and the failsafe
layer chains are listed in spec §25; ARCHITECTURE.md §13.1 shows the
result for the shared `reference` vector. The points that were decisions:

- **Expansion instead of sets in the fixed parts.** Each controller address
  and port pair gets its own self-preservation rule, in a fixed order
  (IPv4 before IPv6, addresses ascending, ports ascending). The fixed parts
  use no named sets, so no controller-chosen set name can collide with
  them.
- **ICMP type lists.** One type is a comparison. A list in a record is a
  constant named set shared by every rule with that list (U2). A list in a
  fixed rule of `input` is an anonymous constant set (`__set%d`, the kernel
  picks the number), created in the batch immediately before its rule, as
  `nft` itself does it.
- **LOG_DROP is two kernel rules.** In nftables a `limit` that is exceeded
  ends the rule without a verdict and evaluation continues with the next
  rule. `limit ... log ... drop` in one rule would therefore let every
  packet above the log rate through to later rules and layers: fail open.
  The first rule logs at the limited rate with no verdict; the second
  drops unconditionally. The base chains' default deny keeps the single
  rule of §13.1, because the chain policy drops what it lets through.
- **Explicit family checks.** Every address, ICMP or ICMPv6 match is
  preceded by `meta nfproto`, and every protocol other than ANY by
  `meta l4proto`, because payload offsets mean nothing without them in an
  `inet` table.
- **DHCPv4 is IPv4 only.** §13.1 showed `udp sport 67 udp dport 68 accept`
  without a family; it now carries `meta nfproto ipv4`.
- **Adjacent prefixes are merged** into one interval when a set is
  encoded. Membership is unchanged; it avoids relying on how a given
  kernel's interval set treats an end and a start at the same key.

### 4. Comments, log prefixes and the marker (spec §25, §42)

Comments are rule userdata in the TLV form `nft` uses (one attribute of
type 0, the text, a NUL), so that `nft list` shows them. A rule's comment
is `<label> <rule_id as 16 lowercase hex>`, or the hex alone when the label
is empty. A LOG_DROP rule logs with the prefix
`SURMA-<PLATFORM|TENANT|TEAM>-<rule_id hex> `.

The marker is the comment of the one rule in `surma_meta`:

```
surma1 g=<generation> s=<schema> m=<e|a> f=<0|1> d=<digest>
```

Decimal generation and schema without leading zeros, `e` for ENFORCE and
`a` for AUDIT, the full 32-byte digest as 64 lowercase hex digits. At most
112 characters, so it fits the 128-byte comment limit of `nft` with room to
spare. The limit binds every schema and binds reading as well as writing
(revision R5): `Marker::parse` returns `None` for a text longer than 112
bytes. `surma1` names the marker encoding, which never changes (ADR 0001
assumption 55); a later schema may append ` key=value` fields, and a
current-schema marker with anything appended is unreadable. ARCHITECTURE.md
§13.1 showed a longer `gen=42 schema=1 ...` form; no helper has shipped, so
this is the first fixed encoding.

### 5. The batch and its outcome (spec §25 The batch, Outcome)

Every commit, failsafe batch and re-apply is one batch, in the order
NEWTABLE, DELTABLE, NEWTABLE, named sets with their elements (the
ruleset's, then the shared ICMP sets), the nine chains, then the rules
chain by chain (each anonymous set just before its rule), in one
`sendmsg()`. Only the last command message carries `NLM_F_ACK`. The event
socket leaves its group around the batch (U1).

The kernel's batch handler (net/netfilter/nfnetlink.c,
`nfnetlink_rcv_batch`, Sources) processes the whole batch inside
`sendmsg()`, keeps going after an error so that every error is reported,
aborts the transaction on any error or on a failed commit, and then
delivers the errors and the requested acks. Two consequences shaped the
rule:

- an ack of 0 for a message does **not** mean the batch was committed (an
  aborted batch still acks the messages that asked for it);
- any negative error **does** mean that nothing was committed.

So: any negative error is a refusal (`APPLY_FAILED`, the first errno seen),
even if later replies were lost; success needs exactly one ack of 0, for
the last command message, and nothing else, with nothing lost. Anything
else is **ambiguous**: the helper cannot tell whether the kernel committed.
An ambiguous outcome is a broken invariant (§35): the backend records it as
fatal, the helper's loop exits without sending the response, and shared
fate restarts the unit, whose new helper reads the table as it really is
(§42 Startup). The kernel's rules are never touched on the way out.

A batch longer than the bound computed from the limits at initialization
is refused with `EMSGSIZE` before it is sent; the send buffer is sized so
that the kernel accepts every batch up to that bound (revision N4; the
kernel doubles the requested size, so it would accept somewhat more, and
the helper's own check is the one that refuses). The backend itself
never passes an incomplete `Plan` to the `Kernel` (revision R8): it
refuses it with `EMSGSIZE` without a kernel call.

### 6. Reading the table back (spec §25 Reading the table, §42 Startup)

At initialization, before the helper's loop starts, the backend reads the
nftables generation, runs the feature probe (section 7), reads the table
and counts other tables' base chains on Surma's hooks. Reading the table is
a get of the table, a dump of the `inet` chains, dumps of the rules and sets
of `inet surma` (the requests name the table, revision R3), and a dump of
each named set's elements, all filtered again to `inet surma` in the
helper. Names are handled as revision R7 says. A table whose
`surma_meta` chain holds exactly one rule with a readable marker is
classified by the marker's schema; anything else is unreadable (§42 Table
marker: schema-outdated, generation 0). A read during which the nftables
generation changed, or that the kernel marks interrupted, is repeated up to
three times. If it is still inconsistent it shows nothing; the self-heal
makes it again a second later (V2).

### 7. Kernel features and versions (spec §1, §25 Kernel features)

The supported baseline is unchanged: Linux 5.15, or a distribution kernel
with the features backported (RHEL 9's 5.14). Every kernel feature used
here is older than that baseline as far as I can establish, but rather
than trust version numbers the backend proves the features at startup
(spec §1): it sends a **validation-only batch**, the full ENFORCE batch for
an embedded probe ruleset (the canonical bytes of the shared `reference`
vector with two records appended, revisions R4 and U2; decoded and
validated at startup and not verified, since nothing is applied),
without the `BATCH_END` message. The AUDIT variant uses no expression the
ENFORCE one lacks. The kernel then validates every message, aborts the
transaction, and reports an error for anything it cannot apply (a missing
expression module, interval sets, userdata), so nothing changes and no
event is raised. A refusal is a startup error.

No nftables userspace is needed at runtime. `nft` 1.0 or later should list
Surma's table (Ubuntu 22.04 ships 1.0.2), but only 1.0.9 is tested: it is
the version pinned as the test oracle (D3).

### 8. Drift detection in Milestone 1a (spec §42)

After the events of a change that touched `inet surma` (or after the
event socket overflowed, or after a batch of its own, U1), the backend reads the table and compares it with
the reference: the reconciliation target's expected shape, or, for a
helper that has no target yet, the table as it was read at startup. It
compares:

- presence of the table, and its flags (0: a dormant table enforces
  nothing);
- the marker, exactly;
- each base chain's hook, priority and policy;
- object counts: the chain names, the rules in each chain, the named sets
  and the elements in each (counted as intervals), and the number of
  anonymous sets.

The base-chain properties and the table flags were not in §42 before. Both
are cheap to read, and without them another tool could disable the whole
policy (`policy accept`, or a dormant table) while every count and the
marker stayed equal. Rule-by-rule comparison remains Milestone 1b.

### 9. The backend's state and behaviour

`NftBackend` keeps, and updates in the same step as the kernel accepts a
batch: the view (`TableView`), the reconciliation target (none, the
committed ruleset identified by generation and digest, or the failsafe
table with its marker), the committed ruleset's generation, digest and mode,
the reference shape for drift, `restore_count`, `drift_detected`,
`foreign_base_chains`, `kernel_generation`, readiness and `protected`.

- `commit` and `failsafe_leave` build the plan from the given ruleset and
  apply it; `failsafe_enter` builds the failsafe plan with the marker of
  §42 Failsafe batch (committed ruleset, else the failsafe target, else the
  view, reading the old digest from the last observed marker). `Ok` and
  `Err` follow the trait's contract exactly.
- `service(now, committed)` is the self-heal entry point the helper's loop
  calls when the event socket is readable or `next_deadline()` has passed.
  It drains events, recounts foreign base chains when another table's
  chains changed, re-reads the table when ours was touched, makes a
  complete read after every batch of the helper's own (U1), reads again a
  second after a read that stayed inconsistent (V2), sets the drift
  flag, and re-applies the target if one exists and there is evidence that
  the table differs from it (V2), at most once per second.
  A re-apply the kernel refuses is retried with backoff (1 s doubling to
  64 s) while the drift lasts.
- Readiness (§4): true once the table was found present with the current
  schema and table flags 0 at startup, a commit has succeeded, or
  `startup_complete` was called; never withdrawn once true. A failsafe
  batch or a re-apply alone does not make the helper ready (§19).
- `protected` (§19 Status, revision R2): true exactly while the view is
  `Present` and the observation that set the view (an accepted batch or a
  consistent read) found table flags 0, and reads have not stayed
  inconsistent for 10 seconds since (V2).
- `failsafe_enter` without a failsafe policy (revision R1): `Err(ApplyError
  { errno: 95 })` (`EOPNOTSUPP`), no kernel call, not fatal, nothing
  changes.

#### Two things the trait does not carry

1. **The committed records for a re-apply.** The trait hands `commit` a
   borrowed view of the machine's buffer; the backend cannot keep it. A
   third copy of the ruleset would break the two-buffer rule of §18. The
   loop therefore passes `machine.committed()` to `service`, and the
   backend checks that its generation and digest are the target's before
   using it; a mismatch is a broken invariant (fatal).
2. **A fatal outcome.** An ambiguous batch outcome, a failed read of the
   table, or a target mismatch cannot be reported as `APPLY_FAILED`, which
   promises that nothing changed. (A `failsafe_enter` without a failsafe
   policy was fatal in the first version; it is now a refusal, revision
   R1.) The backend sets a fatal flag (`fatal()`); the
   trait method returns `Err(ApplyError { errno: 0 })` and does nothing
   else, and every later batch method does the same without touching the
   kernel. A later `service` does nothing at all. This holds for every
   `Fatal`, whatever its cause (assumption 63). The loop checks `fatal()` after every `handle` and every
   `service`, and exits non-zero without sending the response.

Neither needs a change to `surma-ipc`, so ADR 0001's API stands.

### 10. Testing (spec §44)

**Tier 1, any operating system, no privileges** (`cargo test`, macOS and
CI): plan tests against the translation rules (the `reference`,
`minimal`, `audit_mode` and `adjacent_elements` vectors, decoded with
`surma_ipc::ruleset::decode`, the re-export of `surma-ruleset`); marker grammar; `AckCollector` and event
classification on hand-built netlink datagrams; the backend with a fake
`Kernel` (target, failsafe marker sources, status fields, readiness,
drift, rate limit, backoff, fatal); determinism of the encoding; the
batch-length bound at the limits; the expression attributes and set key
types of "Netlink encoding"; `generation`, `read_table` and
`foreign_base_chains` of `NetlinkKernel` through a scripted fake `Socket`;
the probe's coverage (R4).

**Tier 2, Linux, in a private network namespace, as a non-root user with
only `CAP_NET_ADMIN`** (N1, option b): the real sockets and kernel. Apply the `reference` ruleset and compare
`nft list table inet surma` with `testdata/nftables/reference.nft`; read
the table back; a batch the kernel refuses (an encoded batch in which the
test renames one expression, `counter` to `counteX`, sent on the real
socket) is classified as refused and leaves the table unchanged; the probe
passes on the CI kernel; deletion or alteration by `nft` (including a
dormant table and a changed policy) is detected and restored; the failsafe
sequences of §44. A refused probe is a Tier 1 test with the fake kernel. These tests are `#[ignore]`d so that `cargo test`
skips them, and the CI job `nftables (Tier 2)` (D4) and the developer's
virtual machine run them with `--include-ignored` as N1 says
(`docs/development.md`, Tier 2 tests).

Added to Tier 2 on 2026-12-13 (revision N6), from the security audits:
membership at the first and last address of a merged interval and just
outside it, and of a prefix that ends at the family's last address,
checked with `nft get element`, which asks the kernel's set for the
interval containing a key (the closest check without a packet path); the
startup probe leaving the ruleset and the nftables generation unchanged
and raising no event; no drift, no re-apply and no pending deadline right
after a commit; a datagram from a non-zero netlink port, unicast to either
socket or multicast to the nf_tables group, never passed on; the
worst-case batch at `DEFAULT_LIMITS` and the largest host accepted by the
kernel; and many commits in a row, each `Ok`, which tests that every
reply has arrived when `sendmsg()` returns (Not verified). The listing is
compared as `nft --stateless list table inet surma`, so that counter
values cannot make it differ.

**Tier 3, later units**: packet-path tests across two namespaces (a
platform DROP cuts an established connection; a team DROP does not; every
packet above a `LOG_DROP` rule's log rate is still dropped; packets at the
first and last address of a merged interval match and those just outside
do not), and boot tests in virtual machines on the baseline kernels
(§44). CI's runner
kernel is newer than the baseline, so the baseline is not covered by this
unit.

Byte-level golden batches (`testdata/nftables/*.batch.hex`) are adopted only
after Tier 2 has passed on the same encoding: before that, a golden would
only pin whatever the encoder produces.

## Decisions for the user

**D1. How the helper opens its netlink sockets, and which dependency that
adds.** *Accepted by the user on 2026-12-13: option A.* This replaces the
choice of `nftnl-rs` (option B below) that ARCHITECTURE.md §0.1 and §23.1
and spec §49 recorded before this ADR. The options considered and the
reasons for rejecting B, C and D are kept below. `std` cannot open an `AF_NETLINK` socket and the
workspace forbids `unsafe`, so some crate must. Options, with the facts I
could establish from crates.io on 2026-12-13 (every version below was public
for at least a week):

- **A. Hand-written codec in `surma-nft` (no dependency) plus `rustix` for
  the socket. Recommended; chosen.**
  - `rustix` **1.1.6**, published 2026-10-27, checksum
    `e5e76742e5294153d4dde1207dbec5bdd81eef6fabdc0d2118babadabfd858aa`,
    license `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT`,
    Bytecode Alliance, actively maintained (1.1.5 2026-09-16, 1.1.6
    2026-10-27). Used with `default-features = false, features = ["net"]`.
    On Linux x86_64 and aarch64 it makes system calls directly (its
    `linux_raw` backend), so its `libc` and `errno` dependencies are not
    built.
  - Transitive: `bitflags` **2.13.2** (2026-09-10,
    `3ded4057c258ba199e2d26386d3af3780957ecaee6c4ef4041c6b4b8b97c0b06`,
    MIT OR Apache-2.0); `linux-raw-sys` **0.12.1** (2025-12-23,
    `32a66949e030da00e8c7d4434b251670a91556f4144941d37452769c25d58a53`,
    same license as rustix).
  - `unsafe`: rustix is a system-call layer and is full of it (inline
    assembly, raw pointers); linux-raw-sys is generated bindings. I could
    not establish counts.
  - It provides everything the socket needs: `socket`, `bind` with a
    netlink address and group mask, `sendmsg`/`recvmsg`,
    `SO_SNDBUFFORCE`/`SO_RCVBUFFORCE`, receive timeouts. It does not
    provide `NETLINK_CAP_ACK` or `NETLINK_ADD_MEMBERSHIP`; the design needs
    neither (the event group is joined through `bind`).
  - Pinned as `rustix = { version = "=1.1.6", default-features = false,
    features = ["net"] }` in `[workspace.dependencies]`, a Linux-only
    dependency of `surma-nlsock`; the three checksums in `Cargo.lock`.
    (Corrected 2026-12-13 by N2: the lock file records six new entries,
    three of them for other platforms only, which the user approved.)
  - Consequences: our code stays free of `unsafe` and of C; the
    nf_tables encoding is ours to get right (mitigated by the kernel's own
    validation, the probe, Tier 2 and the `nft` oracle); and rustix becomes
    the obvious choice for the helper's other system calls (capabilities,
    `prctl`, `poll`, `socketpair`, `recvmsg` with descriptors), which later
    units would still put to you one by one.
- **B. The status quo in the documents: `nftnl`.** `nftnl` **0.9.4**
  (2026-08-11,
  `6f6d338cb46ff5b5614179474ce3775cf309f241ab512056a24428a13a89c671`,
  MIT OR Apache-2.0, Mullvad, maintained) depends on `nftnl-sys` **0.6.4**
  (2025-11-26,
  `cffa28b4c81eea6a8a4fd454634d425e1a559250a50a926de4517dd9607fe9a4`),
  `bitflags`, `log` and `nix` (^0.31.2), and needs a socket layer: `mnl`
  **0.3.1** (2026-02-10,
  `528ab362254419b09757228dc96e0d834e75392c52870d759df2274753007065`)
  with `mnl-sys` (not checked). It links the C libraries libnftnl and
  libmnl from the distribution, which `Cargo.lock` and `cargo-deny` cannot
  pin or check, and its FFI is `unsafe`. It cannot be built on the
  development machine. Expression coverage against §25 is not verified.
- **C. `nix` for the socket.** `nix` **0.31.4** (2026-11-17,
  `2bc81ce8148d3b4f3274da811f11cdd824ae661ee4ef732cdb229825cf5be7f7`, MIT),
  with `bitflags`, `cfg-if`, `libc` (with `extra_traits`) and
  `cfg_aliases` (build). Same role as rustix, through libc, more `unsafe`
  wrappers and one more crate. `nix` 0.32.0 (2026-11-14) exists; I did not
  check its dependencies.
- **D. `libc` alone, in one crate allowed to use `unsafe`.** `libc` is
  already in `Cargo.lock` (0.2.189, 2026-07-21,
  `3eaf3ede3fee6db1a4c2ee091bf8a8b4dccdc6d17f656fb07896ee72867612f2`,
  pulled in by `cpufeatures`). About 150 lines of our own FFI, and an
  exception to `unsafe_code = "forbid"` for that crate. No new crate, but
  we would own and audit the unsafe code ourselves.
- **Not options:** `rustables` (0.9.0) is GPL-3.0-or-later, which
  `deny.toml` does not allow and which does not fit proprietary
  distribution. `nftables` and similar crates drive the `nft` program
  (forbidden by §25). `neli` and the `netlink-*` crates were not
  evaluated in depth: they would replace only the socket layer that
  rustix covers, with more crates.

Recommendation: **A**; the user chose A. Why B, C and D were rejected: B
puts C code that `Cargo.lock` and `cargo-deny` cannot pin or check into the
privileged process, uses `unsafe` FFI, and cannot be built on the
development machine; C does the same job as A through libc, with more
`unsafe` wrappers and one more crate; D would make us write, own and audit
`unsafe` FFI ourselves and need an exception to `unsafe_code = "forbid"`.

Not new dependencies under A beyond the three crates named: the user's
decision covers `rustix` =1.1.6 (default features off, feature `net`),
`bitflags` 2.13.2 and `linux-raw-sys` 0.12.1, pinned as above. Any other
crate, version or feature still needs its own decision.

**D2. A CI job that uses `sudo` once.** *Accepted by the user on
2026-12-13:* the job may use `sudo` to set
`kernel.apparmor_restrict_unprivileged_userns=0`, to load the nf_tables
modules and to install the package of D3; the tests themselves run without
root inside `unshare -Urn`. The analysis follows. Ubuntu 24.04 restricts
unprivileged user namespaces through AppArmor
(`kernel.apparmor_restrict_unprivileged_userns`, Sources), so `unshare
-Urn` fails on the `ubuntu-24.04` runner unless the job first runs `sudo
sysctl -w kernel.apparmor_restrict_unprivileged_userns=0`. The job also
loads the nf_tables modules with `sudo modprobe`, because I could not
establish that the kernel autoloads them from inside a user namespace. The
tests themselves then run without root. Alternative: run the tests as root
in a fresh network namespace (`sudo unshare -n`), which needs no sysctl
change but tests a root process. Recommendation: the sysctl and `unshare
-Urn`, which keeps the tests in the helper's real privilege model.
(Found after the decision, 2026-12-13: inside a user namespace the
helper's forced send buffer is refused, so `unshare -Urn` is not the
helper's real privilege model in that respect; see N1.)

*Changed by the user on 2026-12-13 (N1, option b):* the job creates the
namespace with `sudo unshare -n` and runs the tests as a non-root user with
only an ambient `CAP_NET_ADMIN`, instead of `unshare -Urn`. The AppArmor
sysctl is therefore no longer needed.

*Added on 2026-12-16, under the user's approval of that day to settle the
first runner run (D4):* the job also runs `sudo sysctl -w
net.core.rmem_default=212992` before the tests (T5). Like `sudo modprobe`,
it puts the runner's host into the state the tests need, and it is fidelity,
not confinement: production hosts keep whatever value they have, because the
helper's event socket takes the host's default, and the job's user keeps its
passwordless `sudo` whether or not the job uses it. The value is one for the
whole host, so it cannot be set inside the test namespace instead (T5). The
job's uses of `sudo` are now: the package of D3, this sysctl, the modules,
and `unshare -n` (twice: once to print the interfaces of a new namespace,
once for the tests).

*Changed by the user on 2026-12-24 (ADR 0005, U14):* one further step of the
job runs tests as root. Until then, no test ran as root. All other tests of the
job still run without root, as changed by N1. For step 4 of ADR 0005 the user
approved the same day (U15): six more such tests, for `surma-agent`, 13 in
total; that they create and remove `/var/lib/surma`; and one case that starts
`surma-agent` as root, without privileges, to show that it refuses to run. For
step 5 the user approved on 2026-12-25 (U16) two tests that start
`surma-host-id` as root without any special privileges, 15 in total. The
other details below are the architect's.
- *What runs as root:* the built test programs with the `whole_program_` tests,
  one of `surma-helper`, from step 4 of ADR 0005 on one of `surma-agent`, and
  from step 5 on one of `surma-host-id`, and what they start: `nft`, `setpriv`,
  for one test of each of the first two `unshare`, and for `surma-host-id`
  `sh` and `cat`, without any capability. cargo does not run as root. `setpriv` starts the Firewall Helper as UID 64998 with only
  `CAP_NET_ADMIN`, and a client or the Network Agent as UID 64999 with no
  capability. Some tests give one of these two services wrong privileges on
  purpose, UID 0 among them, and it must refuse to start. `surma-host-id` is
  started as UID 0 without any capability, which is its user in production.
- *Why:* the tests start each built program the way systemd will, with its own
  user and privileges. Only root can become another user, own `/etc/surma` and
  `/run/surma`, and give the socket and `/var/lib/surma` to the Network Agent's
  user. No other automatic test shows that a built program accepts the right
  privileges.
- *What limits it:* the tests run in a private network namespace, so they do
  not touch the runner's firewall, and with a cleared environment. They
  refuse to start if a directory that they would create exists (`/etc/surma`,
  `/run/surma`, and for the Network Agent `/var/lib/surma`; for
  `surma-host-id` only `/etc/surma`), and remove them afterwards. Nothing else
  confines them: they are root on the runner's file system. That gives the job no new power, because its user has passwordless
  `sudo` anyway. The runner is discarded after the job, which has no secret
  and no write permission, and must never get one.
- *Uses of `sudo`:* those listed above, and one more `unshare -n` for each
  such test program: one until step 4 of ADR 0005, two from then on, and three
  from step 5 on.

**D3. `nft` in CI as a test oracle.** *Accepted by the user on
2026-12-13:* CI may install the Ubuntu `nftables` package at an exact
version, for tests only, on the condition that the user is told the
version first. *Versions decided by the user on 2026-12-13:*
`nftables=1.0.9-1ubuntu0.2`, `libnftables1=1.0.9-1ubuntu0.2`,
`libnftnl11=1.2.6-2build1`. The analysis follows. Tier 2 compares
`nft list table inet surma` with a listing written by hand from the spec,
which catches encoder errors that our own decoder would share. It needs the
`nftables` package from the Ubuntu archive, installed in CI at an exact
version (`apt-get install nftables=<version>`, verified by apt's archive
signatures) and recorded in `docs/development.md`. Without it, Tier 2 relies
on our own read-back and on the kernel's validation. Recommendation: install
it.

**D4. Who adds the Tier 2 job to CI.** *Decided by the user on 2026-12-13:*
the session may edit `.github/workflows/ci.yml` once, to add the Tier 2
job, after the new limits (T3) are implemented. `senior-security-auditor`
audits the change before it merges. The permission covers nothing else.
*Done on 2026-12-15:* the session added the job, and
`senior-security-auditor` audited it with four low findings: the first run
on a GitHub runner is still to be checked; the oracle is pinned by version
only (D3), now stated as an exception in the workflow, `CLAUDE.md` and
`docs/development.md`; `sudo` stays available to the tests, which is
fidelity, not confinement (the user kept the command of D2 as changed by
N1); and the documents were out of date, corrected on 2026-12-16.
*First run on a GitHub runner, 2026-12-16:* the job stopped at the first
line of its preconditions, the check that `net.core.rmem_default` is
212992, before any test ran. The log showed only the exit status, so the
runner's value was not known then. The user approved the same day that the
architect settle it and that the session edit the workflow: the job now
prints the kernel version and the value, sets the value and checks it again
(T5).

*First successful run on a GitHub runner, 2026-12-16* (commit cead589;
Sources): every precondition of T5 held, and every Tier 2 test passed. The
runner was image `ubuntu-24.04` version 20261129.29.1, Linux
`7.0.0-1020-azure`, x86_64.
- `net.core.rmem_default` was 1048576 before the job set it, which
  confirms what T5 inferred from the first run: the runner's value differs
  from 212992. After `sudo sysctl -w` it read back 212992.
- `sudo modprobe` loaded `nf_tables` and `nf_log_syslog`, and a new network
  namespace held only `lo`.
- The command of "Run the tests" (`docs/development.md`) worked as it is:
  `setpriv` is on the runner, and `cargo` found the pinned toolchain through
  the `PATH` and `HOME` passed to it. The forced send buffer of N1 works
  there too: the `limits` tests fail with `ENOBUFS` without it.
- All 56 tests ran with `--include-ignored` and passed, none skipped,
  among them the event overflow test of T5 and the three tests of `limits`,
  which apply the largest ruleset on the largest host. The job took 58 s.
- Of the oracle's packages (D3), apt upgraded `nftables` and
  `libnftables1` from 1.0.9-1ubuntu0.1, which the image has preinstalled,
  to the pinned 1.0.9-1ubuntu0.2, and found `libnftnl11` already at the
  pinned 1.2.6-2build1. Nothing was downgraded, so the job's
  `--allow-downgrades` had no effect on this image. Whether the job keeps
  it is the user's decision, not made here.

What the run does not settle. Linux 7.0 is newer than the baseline, not a
baseline kernel. And the job measures nothing at the limits: it samples no
memory, and `cargo test` shows the times that the `limits` tests print only
with `--nocapture`, which the job does not pass. The passing `limits` tests show
only that this kernel accepts the largest ruleset on x86_64. The release
condition of V1 (a), the measurement on x86_64 and on a baseline kernel,
therefore still stands. Why the runner's value is 1048576 is not known
(Not verified).

## Revisions after review (2026-12-13)

The review and two security audits of the first implementation
(`agent/crates/surma-nft`, commit e2fc8ee) raised the questions below. Each
is decided by the architect, with the reason, and written into the spec
where an implementer and a test author find it. None needs a change to
`surma-ipc` or a new dependency.

- **R1. One source for "a failsafe policy is configured".** `Machine`
  gates `FAILSAFE_ENTER` on `Config.failsafe_configured`; the first backend
  made `failsafe_enter` fatal when `Host` had no failsafe policy. If the two
  disagreed, the Network Agent could hold the helper in a restart loop by
  repeating one message, which §35 forbids. Decision: `Host::has_failsafe`
  becomes public, and the helper SHALL set `Config.failsafe_configured`
  from it (spec §9 Helper inputs); the backend, asked anyway, refuses with
  `Err(ApplyError { errno: 95 })` (`EOPNOTSUPP`), makes no kernel call and
  stays non-fatal (spec §19). `Fatal::NoFailsafePolicy` is removed. Why a
  refusal and not fatal: nothing reached the kernel, so `APPLY_FAILED`'s
  promise that nothing changed is true, and a request from the peer must
  never be a reason to exit.
- **R2. `protected` follows the table.** The first version set it on the
  first accepted batch and never cleared it, so `GET_STATUS` could report 1
  while the table was absent and every re-apply was refused. Decision:
  `protected` is 1 exactly while the view is `Present` and the observation
  that set it (accepted batch, or consistent read) found table flags 0
  (spec §19 Status). It is independent of `drift_detected`. Why: the
  controller reads `protected` as "Surma's table is in place now"; a value
  that cannot fall is not a status.
- **R3. Rule and set dumps name the table.** Every read dumped the rules
  and sets of all `inet` tables, so another tool's large table could make
  the single-threaded helper miss heartbeats. Decision: the `GETRULE` dump
  request carries `NFTA_RULE_TABLE` and the `GETSET` dump request
  `NFTA_SET_TABLE`, both `surma`, family `inet`; the chain dump request
  stays as it is (family `inet`, no table attribute); the helper keeps its
  own filter (spec §25 Reading the table). What I verified, from Linux
  v5.15 and v5.14 `net/netfilter/nf_tables_api.c` read through summarizing
  fetches (Sources): `nf_tables_dump_rules_start` sets a table filter when
  `NFTA_RULE_TABLE` is present and `nf_tables_dump_rules` skips tables
  whose name differs (`strcmp`), so a missing table gives an empty dump,
  not an error; `nf_tables_getset` looks the table up from
  `NFTA_SET_TABLE` before its `NLM_F_DUMP` branch, so a missing table is
  an error reply (`ENOENT`) and not a dump, and `nf_tables_dump_sets`
  skips tables other than the one found; `nf_tables_dump_chains` filters
  by family only and the `GETCHAIN` dump passes no table to it, so the
  chain dump is not filtered by table. What I could not verify: RHEL 9's
  own kernel source (upstream v5.14 was read); the exact functions were
  read through fetches that quoted excerpts, not the full text; whether
  later kernels filter chain dumps by table (the helper does not rely on
  it either way). Residual cost: the chain dump still lists every `inet`
  chain, and `foreign_base_chains` dumps every chain of every family;
  chains are far fewer than rules and elements in practice, and the
  rule-by-rule cost that motivated R3 is gone. A time bound on a whole read
  is not designed here (the crate has no clock); the heartbeat and
  watchdog of §41 and §4 remain the backstop.
- **R4. The probe covers TCP reset.** Vector `reference` has no TCP
  `REJECT` record, so `reject` with `NFT_REJECT_TCP_RST` was never probed.
  Decision: the probe ruleset is `reference` with one record appended: a
  copy of its last record (index 11, `sctp-reject`, TEAM layer) with index
  12, protocol TCP (6), label `probe-tcp-reset` and a `rule_id` used by no
  other record of the vector, and the header's `n_rules` raised from 12 to
  13. It stays an embedded hex constant in `surma-nft` that is decoded and
  validated with `surma_ipc::ruleset::decode`; `testdata/ruleset/vectors.txt`
  is unchanged, so the Go side is unaffected. The spec now states the
  coverage rule (spec §25 Kernel features), and a Tier 1 test checks the
  probe batch against it. Why not change `reference`: it is shared with
  the Go implementation and the `nft` listing golden, and a coverage rule
  for the probe should not move a cross-language vector. (U2 appends a
  second record.)
- **R5. The 112-character marker limit binds reading.** `Marker::parse`
  set no length limit. Decision: a text longer than 112 bytes is
  unreadable, in every schema (spec §25). Why: one grammar for every
  reader; a current-schema marker cannot exceed 112 anyway, and a longer
  comment can only come from another tool or a schema that broke the rule.
  Consequence accepted: an older helper treats a later helper's over-long
  marker as unreadable (schema-outdated, generation 0), the same window as
  any damaged marker (§42 Table marker, §56).
- **R6. The worst-case batch.** At `DEFAULT_LIMITS` (1024 / 65536 / 4096)
  and the largest host (16 addresses, 2 ports, 64 failsafe prefixes),
  `max_batch_len` is 53,402,244 bytes. Recorded in spec §25 The batch and
  §40, where `MemoryMax=` is decided, and tied to §27's forced send buffer.
  **Withdrawn in part on 2026-12-13, by the architect's own decision: the
  acceptance of the limits below, which was also the architect's, looked
  only at the size of the batch, not at what the kernel builds from it. The
  user decided what replaces the limits on 2026-12-13 (T3); the new bound
  is 14,630,532 bytes (U2).** Original decision: the current limits are accepted for Milestone 1a; `MemoryMax=`
  is set only from the §44 resource measurement at the configured limits,
  never below it. Why: the figure is an upper bound dominated (about 90%)
  by every record being a `LOG_DROP` over all 256 ICMP types, the
  userspace buffer is touched only as far as a batch fills it, and the
  right lever, if the measurement is too large, is the ruleset format, not
  this unit.
- **R7. A name the read cannot hold exactly.** A foreign set name of 254
  valid bytes and one invalid byte was shortened to a clean 254-byte name;
  the element dump for that name failed with `ENOENT` and the read was
  fatal, so the helper could not start while the set existed. Decision
  (spec §25 Reading the table): a name that is valid UTF-8 with no NUL
  before its terminating NUL is kept exactly; any other name is recorded
  as exactly `"\u{FFFD}"`, never shortened; a read
  names an object in a request only by a name it holds exactly, so it
  sends no element dump for a named set whose recorded name contains
  U+FFFD and records 0 elements for it. Why: a read must never ask the
  kernel about an object under a name the kernel did not give, and another
  tool's choice of name must not stop the helper.
- **R8. The backend refuses an incomplete plan.** Only the encoder refused
  a `Plan` whose capacity was exceeded. Decision: the backend checks before
  every `Kernel::apply` and `Kernel::probe` and refuses with `EMSGSIZE`
  (90) without a kernel call: `Err(ApplyError { errno: 90 })` from
  `commit`, `failsafe_enter` and `failsafe_leave`, nothing changed and not
  fatal; a refused re-apply with backoff in `service`;
  `InitError::Probe(ApplyFailure::Refused { errno: 90 })` from `new`
  (spec §25 The batch). Why: the typed `Kernel` boundary is where the
  backend's guarantees are tested; a fake kernel must never see a plan that
  the real encoder would refuse, and the outcome must not depend on which
  `Kernel` is behind it.
- **R9. Carried forward.** The source-port rule is now a SHALL in spec §25
  (Outcome of a batch) and §27. The dormant-table wording is settled in
  assumption 31 and spec §42: readiness comes from the startup table, the
  first successful commit or an accepted `STARTUP_COMPLETE`, never from a
  failsafe batch or a re-apply, and is never withdrawn; `protected` follows
  R2.

Choices the first implementation made where the documents were silent,
reviewed and **accepted** (none rejected):

- **I1.** `encode_batch` bounds the batch by the limits and host its `Plan`
  was built with (`Plan::new`), not by `DEFAULT_LIMITS`. The plan is the
  only place both are known.
- **I2.** `max_batch_len` raises limits below 16 sets, 32 elements and 32
  rules to those values, so that the startup probe always fits the send
  buffer. A helper configured with tiny limits must still be able to probe.
  The probe of R4 (5 sets, 8 elements, 13 rules) fits.
- **I3.** When a later check finds no difference, the waiting retry is
  dropped, but the doubled backoff delay is kept until a batch succeeds. A
  difference that comes and goes therefore cannot reset the backoff and
  make the helper fight another tool at the rate limit.
- **I4.** A probe constant that fails to decode yields
  `InitError::Probe(ApplyFailure::Ambiguous)`: nothing was probed, so
  whether the kernel supports the features is unknown. Reaching it needs a
  damaged build; no test can produce it.
- **I5.** A read keeps at most 64 chains, `MAX_SETS + 2 * MAX_RULES + 68`
  (since U2 `MAX_SETS + L + 68`) sets and 4 `surma_meta` comments, with no overflow flag (spec §25
  Reading the table). Each bound is above what the helper builds, so
  reaching it is already a difference from every target. Known blind spot,
  accepted for Milestone 1a: a helper without a target compares with its
  startup read, and a change confined to objects beyond a bound is not
  seen; Milestone 1b's rule-by-rule comparison replaces this.
- **I6.** `foreign_base_chains` repeats a chain dump that the kernel marks
  interrupted up to three times in all, then uses the last count. The
  count is informational and has no target to restore.

## Revisions for `surma-nlsock` (2026-12-13)

Found by the architect while preparing `surma-nlsock` and the Tier 2
tests, from the kernel and rustix sources (Sources). N1 and N2 were
questions for the user and are decided; N3 is deferred; the rest are
decided here and open to review.

- **N1. The forced send buffer is not available inside `unshare -Urn`.**
  *Decided by the user on 2026-12-13: option (b).* `SO_SNDBUFFORCE` and `SO_RCVBUFFORCE` check
  `capable(CAP_NET_ADMIN)`, which is the capability in the *initial* user
  namespace (Linux v5.15 `net/core/sock.c`, `sock_setsockopt`), while
  nf_tables and netlink check `ns_capable()` against the network
  namespace's owner. The helper has `CAP_NET_ADMIN` in the initial
  namespace (§13), so production is unaffected; but in the Tier 2 harness
  of D2 the forced size fails with `EPERM`, and plain `SO_SNDBUF` is capped
  at `net.core.wmem_max` (212,992 bytes by default, a host-wide sysctl), far
  below the 53,402,244-byte worst case. Decided here: the socket layer
  falls back to `SO_SNDBUF` only on `EPERM` and verifies the size it got
  (N4), so it is correct in either environment and fails closed. The
  question put to the user was how Tier 2 gets a large enough buffer. (a) Keep
  D2 and let the CI job also run `sudo sysctl -w
  net.core.wmem_max=67108864` (a fourth use of `sudo`, which D2 does not
  cover); the tests then exercise the fallback, never the forced path.
  (b) Replace the user namespace: `sudo unshare -n` creates the network
  namespace, and the tests run in it as an unprivileged user with exactly
  `CAP_NET_ADMIN` as an ambient capability (`setpriv --reuid ... --regid
  ... --clear-groups --inh-caps=+net_admin --ambient-caps=+net_admin`, from
  util-linux; its presence on the runner was not verified then, and the
  runner's run of 2026-12-16 showed it, D4). That is the
  helper's real privilege state (§13: not root, only `CAP_NET_ADMIN`, in
  the initial user namespace), exercises the forced path, and needs
  neither the AppArmor sysctl nor any change to `wmem_max`; it is a change
  to D2, so it is the user's to make. Recommendation: (b). The Tier 2
  tests use small limits except the worst-case test, but even the
  smallest bound (assumption I2's floor, about 0.4 MB by the architect's
  estimate) is close to what plain `SO_SNDBUF` gives under the default
  `wmem_max` (425,952 usable bytes), so under D2 as accepted, without (a),
  the Tier 2 job cannot be relied on. The first run used option (b) and
  confirmed that `setpriv` is present on Ubuntu 24.04 and that the forced
  buffer works there. A consequence: no test reaches the `SO_SNDBUF`
  fallback of N4, because `SO_SNDBUFFORCE` no longer fails with `EPERM`.
- **N2. `Cargo.lock` gains six entries, not three.** *Approved by the user
  on 2026-12-13: `errno` 0.3.15, `windows-sys` 0.61.2 and `windows-link`
  0.2.1.* Cargo resolves target-specific dependencies "as-if all
  platforms are enabled" (Cargo reference, Resolver, Sources), so the lock
  file records rustix's dependencies for every platform, although none of
  the extra ones is built for Linux on x86_64 or aarch64 (rustix's
  `linux_raw` backend) or on macOS (where `surma-nlsock` has no rustix
  dependency). rustix 1.1.6 declares `errno` ^0.3.10 for its libc backend
  and for Windows, and `windows-sys` >=0.52, <0.62 for Windows; `errno`
  0.3.15 declares `libc` ^0.2 (Unix) and `windows-sys` (Windows);
  `windows-sys` 0.61.2 declares `windows-link` ^0.2.1. The resolver
  therefore adds `errno` 0.3.15 (2026-11-12,
  `e35d6e78f4cebb90e51d543db8fe41528851d6deeef6ef21ebd4bfdc1e784776`),
  `windows-sys` 0.61.2 (2025-10-06,
  `ae137229bcbd6cdf0f7b80a31df61766145077ddf49416a728b02cb3921ff3fc`) and
  `windows-link` 0.2.1 (2025-10-06,
  `f0805222e57f7521d6a62e36fa9163bc891acd422f971defe97d64e70d0a4fe5`),
  all `MIT OR Apache-2.0`, besides the three approved crates. They depend
  on nothing but each other and `libc`, which is already in the lock file
  (0.2.189 satisfies both requirements on it). `cargo deny` checks
  only the Linux targets of `deny.toml` and does not see them (T6). They
  needed the user's decision because D1's decision named three crates.
  There is no alternative short of patching the dependency graph, which
  would be worse. Checked by the session on 2026-12-13: the downloaded
  archives of rustix, bitflags and linux-raw-sys match their checksums in
  `Cargo.lock` and their unpacked sources, and only rustix's `net` feature
  is on. Not done: comparing the archives with the upstream git tags.
- **N3. `std::os::fd::AsFd` cannot be implemented with the approved
  features (question for the user, deferred).** With `default-features =
  false` rustix is `no_std` and uses its own copies of `OwnedFd`,
  `BorrowedFd` and `AsFd` (rustix 1.1.6 `src/lib.rs`,
  `src/maybe_polyfill/no_std/os/fd`), which are not the standard
  library's; converting between the two needs `unsafe`, which the
  workspace forbids. `surma-nlsock` therefore does not implement
  `std::os::fd::AsFd` in this unit, and offers `port_id()` instead, which is
  all the Tier 2 tests need. The helper's event loop (step 4 of §57) needs
  the event socket's descriptor for `poll()`, which rustix provides only
  behind its `event` feature; that unit will ask the user for `event` and,
  probably, `std` together. Adding `std` would add no crate (it enables
  `bitflags/std` and rustix's `alloc`). Resolved by ADR 0004, D2:
  `NetlinkSocket` implements rustix's own `rustix::fd::AsFd`, which is the
  trait `rustix::event::poll` takes, so `std` is not needed; `event` is
  asked for there.
- **N4. Sizing the send buffer.** `NetlinkSocket::command(send_buffer)`
  sets `SO_SNDBUFFORCE` to `send_buffer`; if and only if that fails with
  `EPERM`, it sets `SO_SNDBUF` to `send_buffer`. Then it reads the size back
  (`SO_SNDBUF`) and fails with `ENOBUFS` (105) unless the size is at least
  `send_buffer + 32`, the most `netlink_sendmsg()` accepts being the
  buffer's size less 32 (Linux v5.15 `net/netlink/af_netlink.c`, Sources).
  Any other error is returned as it is. Receive buffers are left at the
  kernel's default: a batch asks for one acknowledgement, a dump is
  produced as it is read, and an event overflow is already handled (§42).
- **N5. Source check without an unbounded loop or a panic.** `recv`
  receives with `recvfrom` and `MSG_TRUNC`, so that it learns the
  datagram's real length. A datagram is passed on only if its source
  address has family `AF_NETLINK`, a length of at least 12 bytes (the size
  of `sockaddr_nl`) and port ID 0. rustix's conversion to
  `SocketAddrNetlink` asserts the length, which would panic, so the length
  and family are checked first; an absent or other address is `EPROTO`
  (71). A datagram from any other port is discarded and the receive
  continues, but one call discards at most 64 such datagrams: after the
  64th it returns `Recv::WouldBlock` without receiving again. Otherwise a
  process with `CAP_NET_ADMIN` could keep the single-threaded helper in one
  call indefinitely. The bound is a number of datagrams, not a time: with
  `wait` set, each receive may block for up to the 2-second timeout, so a
  sender that spaces its datagrams just under 2 seconds apart can hold one
  call for about 128 seconds. That is accepted: the sender needs
  `CAP_NET_ADMIN`, and the missed heartbeats then restart the unit (§41)
  while the rules stay in the kernel. On the event socket the rest stays queued and is read
  on the next pass; on the command socket a missing reply then makes the
  read failed or the batch ambiguous, which ends the helper (§35) and
  restarts the unit. Only a process with `CAP_NET_ADMIN` in the helper's
  network namespace can send these datagrams, and such a process can
  already delete the table (§56).
- **N6. Tier 2 additions** (section 10 above): the audit findings that
  Tier 2 can check, and those that wait for the packet path of Tier 3.
- **N7. Corrections to the record.** Section 5 no longer says that the
  kernel refuses an over-long batch "the same way" (the kernel doubles the
  requested size). rustix 1.1.6's `recvfrom` and `recvmsg` do return the
  sender's address for a netlink datagram (moved from Not verified to
  Sources): they return it whenever the address length is not 0, and
  `netlink_recvmsg()` always writes a `sockaddr_nl` with the sender's port
  ID.

## Revisions after the first kernel run (2026-12-13)

The session ran the Tier 2 tests for the first time on Ubuntu 24.04
(Linux 6.8.0-147, arm64, 6 GiB of memory, nft 1.0.9) with the harness of N1
option (b). `sockets` passed 11 of 11, `apply` 8 of 10, `failsafe` 4 of 6
and `self_heal` 0 of 9. Every one of these failures was the listing
comparison of T1, and the assertions after it have not run yet. The
worst-case test of `limits` did not finish (T2). T3 is a question for the
user; the rest are decided here and open to review.

- **T1. The expected listing was wrong about the burst.** `nft` 1.0.9
  prints `limit rate 5/minute burst 5 packets`; the listing in
  `testdata/nftables/reference.nft` had `limit rate 5/minute`. The rules
  are right: assumption 8 and "Netlink encoding" fix the burst at 5 and
  the helper sends it. The kernel would also store 5 for an absent or zero
  burst (Linux v5.15 and v6.8 `nft_limit.c`), so no other encoding of the
  same rule would be listed differently. The listing was a prediction of
  how `nft` prints, and the prediction was wrong. Decision: both `limit`
  lines of `reference.nft` gain ` burst 5 packets`; spec §25 states the
  burst; ARCHITECTURE.md §13.1 shows it. No code changes.
- **T2. Why the worst-case batch exhausts the host.** Both of the
  session's hypotheses are right: both mechanisms are in the source of
  Linux v6.8 and of the v5.15 baseline (Sources), and T4 measured each of
  them on 6.8. They act one after the other.
  1. *Time, while the batch is processed.* The kernel queues one
     transaction per rule, set and set element. When a rule binds an
     anonymous set, `__nft_set_trans_bind` (v5.15: `nft_set_trans_bind`)
     walks the whole queue and never stops early. `nft_set_lookup_byid`
     walks it again to find the set, because the name `__set%d` matches
     nothing. The time therefore grows with the number of rules that have
     an anonymous set times the length of the queue. Named sets cost
     neither walk: they are found by name, and binding returns at once.
  2. *Memory, at commit.* If any socket on the host listens to
     `NFNLGRP_NFTABLES` (corrected by U5: the first version said "in the
     network namespace"), the kernel allocates one notification for every
     transaction, set elements included. It merges and sends them only
     after the last one has been allocated. Each is
     `nlmsg_new(NLMSG_GOODSIZE)`, which with 4 KiB pages is slightly more
     than one page and so takes an 8 KiB block. The helper's own event
     socket is always such a listener.

  The test batch has 8192 rules, each with an anonymous set of 256 types,
  and 65536 intervals of two elements each: about 2.25 million
  transactions. At the 8 KiB for each object that T4 measured, that is
  about 17 GiB of notifications, and 65536 intervals without any ICMP type
  list are about 1 GiB. Both are calculations.

  What supports this for the failed run itself: the one stack sample is in
  the first walk; slab memory grew roughly with the square root of time,
  as a quadratic cost predicts; and the out-of-memory report names an
  order-1 allocation with the flags that `kmalloc_reserve()` adds for a
  socket buffer, which is what this notification asks for. What is
  inferred, not observed: that the batch had reached its commit when
  memory ran out. The times of T4 scale to 3.5 to 5 minutes for the walks
  of this batch, and memory ran out after about 3, so the estimate neither
  proves nor excludes it.

  In production, as far as the source and the failed run show. These buffers and the transactions are plain `GFP_KERNEL`
  allocations, not charged to a memory cgroup (on v5.15 neither are the
  rules, sets and elements), which is why `MemoryMax=` did not contain
  them. The out-of-memory killer can therefore hit any process on the
  host. The batch also holds the nf_tables commit lock throughout, so other
  firewall tools wait, and the helper misses its heartbeat (§41). Nothing
  fails open in the kernel: the old rules stay until the commit. But the
  host may stop responding or lose other processes. Since the rules come
  from the controller's signed rulesets, this needs no attacker on the
  host, only a large or badly chosen policy.
- **T3. How to bound this.** **Decided by the user on 2026-12-13: options
  A, B and C together.** The limits of C for one ruleset: 16384 set
  elements (was 65536), a new limit of 4096 ICMP types in lists, and 1024
  sets and 4096 rules as before. The user states that no single host needs
  more than 16384 address entries. D and E are not chosen. The measurement
  through the helper at the new limits is still required before a release.
  The design is in U1-U5. The question as it was put, counting 8 KiB for
  each object created or deleted:

  | Option | Effect | Cost |
  |---|---|---|
  | A. The event socket leaves the nf_tables group just before each batch and rejoins right after it, then the helper reads the whole table | Removes the memory cost of T2, unless another program on the host listens (for example `nft monitor`) | Still one atomic batch. Changes by others during the batch raise no event, so the read after rejoining is mandatory, not optional. If rejoining fails the helper must exit (§35). `bind()` joins the helper's seccomp allowlist |
  | B. ICMP type lists become constant named sets, one per distinct list, shared by the rules that use it, with names the ruleset format cannot produce (an upper-case letter) | Removes the quadratic time for the rules of a ruleset; only the four fixed rules keep anonymous sets. Halves the elements of a `LOG_DROP` pair | Still one atomic batch, no format change. Changes the translation (§25), the drift counts and the probe. Does not bound the worst case: 4096 different lists are still 1 million elements |
  | C. Lower limits, with a new limit on the total number of ICMP types in lists | The only option that bounds the worst case on every host | Still one atomic batch. A ruleset over the limit is refused whole and the old one stays. Format change: Go, Rust, the vectors and the limits the agent reports. Larger policies do not compile |
  | D. The helper refuses a batch with more than a fixed number of objects (`EMSGSIZE`) | Bounds the worst case without a format change | Fail-closed, the old rules stay. But the controller learns of it only from a refused commit, for a ruleset it thought valid |
  | E. Build the new table in several batches and switch to it in a last small one | Bounds memory per batch at any size | Only the switch is atomic. A crash leaves parts to clean up, and the marker, the drift check and the failsafe all need a new design. Not for Milestone 1a |

  Recommendation: A, B and C together. C is what makes the bound hold on
  every host; A makes the usual cost small; B makes the time linear. As
  figures for C: `MAX_SET_ELEMENTS` 16384 and at most 4096 ICMP types in
  lists in one ruleset, with `MAX_SETS` 1024 and `MAX_RULES` 4096
  unchanged. Rechecked against T4 on 2026-12-13: the figures stay, the
  memory estimate rises from 0.5 to about 0.6 GiB. With B, a ruleset at
  those limits that replaces another one at them has about 60,000 objects,
  and T4 measured up to 9.9 KiB of peak use for each object, everything
  included. That peak occurs only if another program listens; with A and
  no other listener the estimate is about 0.1 GiB. Without A the helper
  itself listens, so the higher figure is the normal one. Without B, the
  times of T4 scale to about 5 s for the same ruleset, the example
  `HEARTBEAT_TIMEOUT` of §41; with B they stay well under 1 s. These are
  estimates for a shape that was not measured: T4 loaded about 41,000
  objects, with simpler rules and over no old table. The worst case at the
  adopted limits has to be measured through the helper before a release
  (spec §44; V1 has the first measurement and what is still open). Not
  recommended: leaving the limits as they are.
- **T4. The measurements.** Taken by the session on 2026-12-13 on Ubuntu
  24.04, Linux 6.8.0-147, arm64, 4 CPUs, 6 GiB, with `nft -f` as root in a
  private network namespace. Intervals are single, non-adjacent addresses
  (two elements each); rules match two ICMPv6 types; the listener is `nft
  monitor`. Both predictions made from T2 beforehand held: about 780 MiB
  more with the listener at 50,000 intervals, and four times the time for
  twice the rules with anonymous sets.

  | Load, no listener | Anonymous set per rule | One shared named set |
  |---|---|---|
  | 2000 rules | 0.180 s | 0.012 s |
  | 4000 rules | 0.795 s | 0.018 s |
  | 8000 rules | 3.784 s | 0.034 s |
  | 50,000 intervals and 4000 rules | 9.524 s | 0.067 s |
  | 50,000 intervals, no rules | 0.053 s | |

  (System time.)

  | Load | Largest drop in available memory, no listener | With a listener |
  |---|---|---|
  | 50,000 intervals | 66 MiB (one run, sampled every 0.05 s) | 852, 852, 845 MiB |
  | 16,384 intervals and 8192 rules, named set | 88, 37, 49 MiB | 389, 396, 388 MiB |

  All runs but the one marked were sampled without pause. The listener adds
  about 8 KiB for each object in both loads. Not measured: the worst-case
  batch with the listener removed, the helper's own batches, Linux 5.15,
  and x86_64.
- **T5. What Tier 2 needs from the host.** Written down in
  `docs/development.md`: a new network namespace that contains only `lo`
  (a loaded tunnel module adds fallback devices to it, and the guard then
  refuses to run, which is the safe outcome), the nf_tables modules with a
  log backend (`nf_log_syslog`) for the probe's `log`, and the default
  `net.core.rmem_default` for the overflow test. In the virtual machine no
  module had to be loaded by hand. Each missing precondition makes tests
  fail, never pass.

  *Revised on 2026-12-16, after the first run on a GitHub runner (D4).*
  The overflow test needs `net.core.rmem_default` at 212992, the value of
  the virtual machine, because neither the helper's event socket
  (`NetlinkSocket::events`) nor the test's second event socket sets
  `SO_RCVBUF`: both get the default. The kernel sources (Sources, revision
  T5) settle where that value lives:
  - It is one global variable, `sysctl_rmem_default` in
    `net/core/sock.c`, which `sock_init_data_uid()` copies into every new
    socket's `sk_rcvbuf`; netlink sockets are made with `sock_init_data()`
    and overflow against `sk_rcvbuf`. It has no copy per network namespace
    in v6.8, v6.11 or the current mainline.
  - In v6.8 and v6.10 the sysctl is registered for the initial namespace
    only (`net_core_table`), so it does not exist under `/proc/sys` inside
    a new namespace. From v6.11 (commit 19249c0724f2, "net: make
    net.core.{r,w}mem_{default,max} namespaced") it is listed in every
    namespace, but still points at the same global, and outside the initial
    namespace it is read-only.
  - So a namespace made by `unshare -n` gets neither the compiled-in
    default nor a copy: its sockets read the one host value, whatever it is
    when they are created.

  Decision: the CI job prints the kernel version and the host's value, sets
  the value with `sudo sysctl -w net.core.rmem_default=212992` in the
  initial namespace, and reads it back with `test`, failing if it is not
  212992. That is the documents' rule, "fix the host", done by the job
  itself; a host whose value cannot be set, or does not stay set, still
  fails the step. The overflow test's own precondition, an `ENOBUFS` on the
  second socket, still guards against a buffer that does not overflow for
  any other reason, so the test fails rather than passes without proving
  anything. The value is printed before it is changed, so that the runner's
  own default is in every log.

  Rejected:
  - *Check only, as before.* It fails on every runner whose value differs
    and says nothing about why.
  - *Check or set inside the test namespace* (`sudo unshare -n sysctl ...`).
    It reads the same global as the initial namespace, so it adds nothing;
    on Linux 6.8 and 6.10 the file does not exist there, so it would fail in
    the virtual machine; and from 6.11 a write there is refused.
  - *Set `SO_RCVBUF` on the sockets* (in the helper or in the test). In the
    helper it changes production behaviour to suit a test; in the test only
    the second socket could be sized, and the backend's socket, whose
    overflow is what the test is about, would still take the host's value.
  - *Size the load from the buffer the kernel gave* (read `SO_RCVBUF` and
    load as many chains as it takes). It would make the test independent of
    the host, but it is a test change, larger than this fix, and it is still
    open as a later improvement.

  Assumptions (not fixed by the spec, the user or an earlier decision):
  - 212992 is the value to set because it is the one the virtual machine
    has (Linux 6.8, arm64) and the one the test was written and passed
    under there. How far above it the 5,000 chains still overflow a socket
    was not measured.
  - The runner's value differs from 212992. That was inferred from the
    failure; the log of the first run did not show it. The kernel computes
    its default from the size of its socket buffer structures
    (`include/net/sock.h`), so a kernel built differently can start with
    another value; whether Ubuntu's Azure kernel does is not known.
    *Confirmed on 2026-12-16* by the next run (D4): the runner's value was
    1048576. Why it is 1048576, whether the Azure kernel computes that
    default or something on the image sets it, is still not known.
  - Changing the value on a disposable runner affects only sockets created
    after it, and no other step of the job depends on it.

  *Result, 2026-12-16* (D4, Sources). The first successful run on the
  runner, Linux `7.0.0-1020-azure` on x86_64, printed 1048576, set 212992
  and read it back. Every precondition of T5 held: the modules loaded, and
  a new network namespace held only `lo`. The overflow test passed, so
  5,000 chains overflow a receive buffer of 212992 bytes on that kernel as
  well as on Linux 6.8 in the virtual machine. Moved from Not verified the
  same day: the runner's value and kernel, that the runner meets these
  preconditions and has `setpriv`, and the overflow on the runner's kernel.
  Still not verified: why the runner's value is 1048576, and the overflow
  on kernels that a later runner image may bring. A host where it does not
  overflow fails the test's own precondition rather than passing it.
- **T6. `cargo-deny` and the three lock-only crates.** Its `targets` are
  the two targets Surma ships, so it checks what is shipped and skips
  `errno`, `windows-sys` and `windows-link`. `errno` would be compiled only
  for another target, under Miri, or with `--cfg=rustix_use_libc`, and
  Surma builds none of these. Decision: no change to `deny.toml` now; spec
  §49 requires the check to be extended before such a build is added.
  Rejected: checking every platform now, which would fail or need
  exceptions for crates that are never compiled.
- **T7. More Tier 2 tests.** Added: `FAILSAFE_ENTER` after a restart, then
  the table deleted; `FAILSAFE_ENTER` over a schema-outdated table; a
  commit the kernel refuses, through the backend; a refused re-apply; and
  the two sides of N4 that the harness can reach (a size the kernel cannot
  give fails with `ENOBUFS`, and a datagram of exactly the requested size
  is accepted). Every refusal is the kernel's own, produced in two ways:
  - *Over an intact committed table.* `NetlinkKernel` takes any `Socket`,
    so the test wraps the real command socket in one that, when armed,
    renames the first `counter` expression of the outgoing batch to
    `counteX`. The kernel refuses the unknown expression with `ENOENT` (2),
    which the first run observed for the same change, and aborts the batch.
    An aborted batch raises no event, so a self-heal pass right after it
    would read nothing and the check could not fail. The test therefore
    adds and deletes an empty chain in `inet surma` first: the pass then
    reads a table equal to the target. If the refused commit had changed
    the target or the reference, the pass would re-apply or stop.
  - *Over a table another socket owns* (`NFT_TABLE_F_OWNER`): the kernel
    answers `EPERM`. Ownership cannot be added to an existing table, so
    this cannot be used over Surma's intact table, only over an owned one
    that replaces it or appears where there was none. The first version of
    the test for "no re-apply follows" used only this, with no target, and
    could not fail on that point.
- **T8. Drift without a reference.** Spec §42 said that a helper which
  found no table at startup reports no drift until it has a target, and
  also that the table flags are "always" compared with 0. Decision: with
  no table at startup and no target there is no comparison at all, so
  `drift_detected` stays 0 even for a table with non-zero flags; the flags
  rule applies wherever a comparison is made. Why: drift is a difference
  from something known, and the fields that matter to the controller
  already tell it (`protected` is 0, and `table_state` shows the table).
  This is what assumption 18 says and what the code does
  (`agent/crates/surma-nft/src/backend.rs`, `service`), so no code
  changes.

## Revisions for the T3 decision (2026-12-13)

The user chose options A, B and C of T3 and the four limits. Everything
else here is the architect's design and open to review; assumptions 52-62
list the choices. None needs a new dependency or dependency feature.

- **U1. The helper does not listen while it sends (option A).**
  - *Mechanism.* The event socket leaves and joins the group by a second
    `bind()` with its own port ID: an empty group mask, then the group's
    mask. rustix's `net` feature has this `bind` already. Rejected: closing
    the socket and opening another, because it needs `socket()` after
    initialization (which seccomp would otherwise deny), drops the queued
    events and changes the port ID. Rejected: `NETLINK_DROP_MEMBERSHIP`,
    which rustix does not offer.
  - *Which batches.* Every one that can commit: commit, failsafe enter and
    leave, re-apply. Not the startup probe: it has no `BATCH_END`, never
    commits and raises no event.
  - *Order and failures.* Encode, leave, send and read the replies, join.
    The exact contract is under "Public API", `NetlinkKernel::apply`. A
    failed leave refuses the batch before anything is sent, which is the
    truth. A failed join is fatal in every case, even if the batch was
    refused: a helper that cannot see changes cannot keep its promise to
    restore the table. Shared fate restarts the unit; the kernel keeps the
    rules.
  - *Events already queued* stay queued. The next pass drains them first,
    as before. They make it read what it reads anyway. If one names Surma's
    table and that read is inconclusive, they also cause one re-apply that
    may not have been needed (V2).
  - *The read after a batch.* After every batch handed to the kernel
    interface (`Kernel::apply`), accepted or refused, a complete read is
    due: generation, foreign base chains, table. That includes a batch
    refused because the socket could not leave the group, which never
    reaches the kernel. Generation is read because the helper no longer
    receives the event that carried it. `next_deadline()` is
    `Some(Millis(0))`, so the loop runs the pass before the next message;
    after a re-apply, one waiting message comes first (spec §42, §53; V2).
  - *Why no change to Surma's table is missed.* (Corrected 2026-12-14, V2.)
    Let J be the moment the socket has joined again. The read starts after
    J. A change before J is in the kernel when the read starts, so a
    *consistent* read sees it (a change to Surma's table before the batch
    committed is gone, because the batch replaced the table). A change to
    Surma's table after J raises an event that names the table, and the next
    pass reads again. A read that stays inconsistent shows nothing: it does
    not mean that Surma's table changed after J, because a commit to any
    table in the network namespace changes the generation, and the event of
    such a commit makes no pass read Surma's table. Such a read is therefore
    made again until one is consistent (V2), and that one sees the changes
    before J. How long the window is does not matter. At startup the
    socket is joined before the first read, and a read that stays
    inconsistent there is a startup error.
  - *Why the read is not inside `commit`.* `commit` has to report what the
    kernel answered to the batch. A failed read afterwards does not change
    that answer, and could not be reported by `APPLY_FAILED`, which
    promises that nothing changed.
  - *`protected`, drift, readiness.* Unchanged: an accepted batch sets
    them as before, and the read corrects `protected` and `drift_detected`
    if another process changed the table meanwhile. Readiness is never
    withdrawn. Between the response to `SYNC_COMMIT` and the read, the
    helper handles no other message, so no status is reported from that
    moment. After a re-apply one may be (V2).
  - *No busy loop.* One batch causes one read pass. If the read finds a
    difference, the re-apply is subject to the rate limit and the backoff.
    If it stays inconsistent, the next one waits a second (V2). Where a
    pass takes longer than a second, neither wait has an effect; V2 says
    what holds then.
- **U2. Shared ICMP sets (option B).**
  - *Which lists.* Lists of two or more types in records. The key is the
    protocol (ICMP or ICMPv6) and the 256-bit type map; every rule with
    the same key uses the same set, across layers, directions and actions.
    The four fixed lists of `input` stay anonymous: four walks cost little,
    and the fixed rules and their listing do not change. The failsafe
    table has no records and so no shared set.
  - *Names.* `ICMP_<n>`, n from 1 without leading zeros, in the order in
    which `Plan::rules()` first uses the lists. A `SetDecl.name` matches
    `[a-z][a-z0-9_]*` and both decoders enforce it, so it cannot contain the
    upper-case letters. Anonymous sets are `__set<n>`. Sets and chains have
    separate names in the kernel.
  - *Encoding.* A constant set without the interval flag, then one
    NEWSETELEM with every type in ascending order ("Netlink encoding"). The
    sets follow the ruleset's sets and come before the chains. Once a rule
    uses a constant set, the kernel refuses to change its elements or delete
    it (Sources), so another tool has to replace rules to get around it. The
    1a comparison sees that only if a count changes; 1b compares the rules.
  - *Counting.* They count against neither `MAX_SETS` nor
    `MAX_SET_ELEMENTS`. L = min(`MAX_ICMP_TYPES` / 2, `MAX_RULES`) is the
    most a valid ruleset can need, 2048 by default. `Plan` preallocates L
    entries; a plan that would need more is incomplete (R8).
  - *The bound.* `max_batch_len` is, with S, E, R and T the four limits
    raised to at least 16, 32, 32 and 32 (I2), L computed from the raised
    values, and B = base-chain rules of the host + 1 marker rule +
    failsafe prefixes:

    ```
    256                          framing and table messages
    + S * 180                    a named set and its first NEWSETELEM
    + E * 72 + (E / 256) * 80    intervals, further NEWSETELEMs
    + 9 * 100                    chains
    + B * 1536                   fixed rules
    + 4 * 4352                   anonymous sets
    + R * 2 * 1536               record rules
    + L * 180 + T * 16           shared ICMP sets and their elements
    ```

    For the largest host B is 147. At the limits of T3 this is
    **14,630,532 bytes** (was 53,402,244). The send buffer follows from it
    (N4).
  - *Read-back.* A read keeps at most `MAX_SETS + L + 68` sets (3140 by
    default), above what the helper builds.
  - *The probe* gets a second extra record, index 13: TEAM, INBOUND,
    ACCEPT, protocol ICMP, types 8 and 13, any source and destination, no
    ports, label `probe-icmp-types` and a `rule_id` no other record uses.
    `n_rules` becomes 14. `reference` and its listing do not change: its
    only ICMP record has one type.
  - *Remaining cost.* The kernel finds a named set by comparing names along
    the table's list. With 3072 sets and 8192 rules that is calculated as
    at most about 38 million comparisons. Not measured on its own; the
    commit times of V1 include it.
- **U3. The limits (option C).** `Limits` gains `max_icmp_types`
  (`MaxICMPTypes` in Go) as its last field. Defaults: 1024, 16384, 4096,
  4096. Spec §20 has the exact counting rule.
  - *Where.* In both decoders: the three old limits with the header, the
    new one as the last check of each rule record, after `bad_icmp_types`.
    The error is the existing `limit_exceeded`. Over IPC the `SYNC_RULE` is
    rejected with it and the staged ruleset is discarded (spec §19). The Go
    compiler has no second check: it SHALL pass the result of `Encode`
    through `Decode` with the same limits before it signs.
  - *Why counted before sharing.* Counting distinct lists needs a table of
    lists in the privileged validator. The simple count is never smaller
    than the number of types the kernel gets, so it bounds what it has to.
    Its price: a list repeated in many records counts each time.
  - *No new format version.* No byte changes its place or meaning, and the
    limits were never in the encoding. A ruleset over the limit is refused
    whole. A new version would make both sides refuse each other's
    rulesets for no gain.
  - *IPC.* No message changes. The largest ruleset shrinks to 863,278
    bytes.
  - *Vectors.* Four are added: `too_many_elements`, `icmp_types_at_limit`,
    `icmp_types_single_not_counted`, `too_many_icmp_types`. The limits line
    of the file gains the fourth number. The other vectors keep their
    bytes. The Go tests generate the file.
  - *Estimate.* As in T3: about 60,000 objects, 0.1 GiB without another
    listener, 0.6 GiB with one. V1 measured about 60 MiB and 530 MiB on one
    machine.
- **U4. Reporting the new limit.** **Decided by the user on 2026-12-14: the
  agent reports the ICMP limit to the controller, as a separate small change
  before the first release (issue einot/surma#106).** Made on 2026-12-17,
  in the change for that issue: the helper's `Status` gains
  `max_icmp_types: u32` as its last field, at offset 77, so it grows from
  77 to 81 bytes and the `GET_STATUS` response from 111 to 115 (spec §17,
  §19, §24 E8); the agent's `Limits` message in `proto/` gains
  `uint32 max_icmp_types = 4`. No version changes: not the IPC protocol
  version, the helper schema or the format version. The details and their
  reasons are in ADR 0001, Amendment of 2026-12-17. Before the change, a
  controller with a larger limit than the helper's learned of it only from
  a rejected ruleset (`limit_exceeded`): closed, but late.
- **U5. Who counts as a listener.** T2 said "in the network namespace".
  That is wrong: the kernel keeps one listener mask per netlink protocol
  for the whole host, so a listener in any network namespace makes every
  commit on the host build the notifications (v5.15 and v6.8 source). A
  process can join the group in a network namespace it administers. Where
  the host allows unprivileged user namespaces, or runs containers with
  `CAP_NET_ADMIN`, the memory cost can therefore be caused from there. So
  A lowers the usual cost, and only C bounds it. The figure to plan for is
  the one with a listener.

## Revisions after the measurement at the limits (2026-12-14)

- **V1. The measurement at the limits.** Taken by the session on 2026-12-14
  with options A, B and C in place, in the virtual machine of
  `docs/development.md`: Ubuntu 24.04, arm64, 4 CPUs, 6 GiB, Linux
  6.8.0-147. The test program `agent/crates/surma-nlsock/tests/limits.rs`,
  a debug build, drives the helper's backend and sockets; the helper
  process does not exist yet. Largest ruleset (1024 sets of 16 intervals,
  4096 `LOG_DROP` records, 2048 shared ICMP sets of two types) on the
  largest host; the bound of a batch is 14,630,532 bytes. One run of each
  test.

  | Step | No other listener | Another listener open |
  |---|---|---|
  | First commit, over no table | 394 and 404 ms (two tests) | 488 ms |
  | Commit that replaces such a table | 397 ms | 453 ms |
  | The pass with the complete read after it | 172 ms | 172 ms |
  | Largest drop of `MemAvailable` | about 60 MiB | about 530 MiB |

  `MemAvailable` was sampled every 50 ms, so a shorter peak can be missed,
  and the drop includes the test process. The kernel logged nothing about
  memory or lockups. Before A, B and C, the worst-case test exhausted the
  same 6 GiB after about three minutes (T2).

  - *What it shows.* In these runs the host stayed intact, and the
    estimates of T3 and U3 (well under 1 s, 0.1 GiB, 0.6 GiB) were of the
    right size. The longest commit is about a tenth of the 5 s that spec
    §41 gives as an example for `HEARTBEAT_TIMEOUT`.
  - *What is still open.* x86_64; the baseline kernels (5.15, and RHEL 9's
    5.14); a host with little memory; more than one run; the helper in its
    own unit, which is what `MemoryMax=` needs (spec §40). *Note of
    2026-12-16:* the worst-case tests passed on a GitHub runner, x86_64
    with Linux 7.0, which is newer than the baseline (D4). That shows the
    kernel accepted the largest ruleset there; it is not a measurement,
    because the job records neither time nor memory. x86_64 stays open.
    *Note of 2026-12-28:* the memory of the helper's own unit is measured,
    twice six runs each on Linux 6.8 and 5.15, both arm64 with 6 GiB (ADR
    0005, Virtual machine results so far, sixth run; spec §40). The highest
    peak was 41.4 MiB, on 6.8. Linux 5.15 has no `memory.peak`, so its
    figures are samples and lower bounds. The largest drop of the host's
    `MemAvailable` was up to 44 and 51 MiB without another listener, and 487
    and 494 MiB with one. Still open: x86_64; the commit times on 5.15; RHEL
    9's 5.14; a host with little memory; and the value of `MemoryMax=`, which
    the user decides (ADR 0005, O10). The release condition in (a) below is
    therefore not met yet.
  - *Another listener.* The roughly 530 MiB are the kernel's, and Surma can
    neither prevent nor limit them beyond the limits of C (U5). They are
    needed for a moment at every batch of this size, re-applies included. On
    a host that does not have that much to spare, the kernel may kill any
    process. Smaller rulesets need less, about in proportion to their
    objects (T4). Decision: spec §40 requires the installation
    documentation to tell the operator (assumption 67).
  - **Decided by the user on 2026-12-15:** (a) the release condition of
    spec §20 includes the measurement on x86_64 and on a baseline kernel,
    as the architect recommended: Surma ships for x86_64, and 5.15 was
    never measured.
  - **Still open, for the user:** (b) whether Surma should state a minimum
    of memory for a host. The architect proposes no number from one run on
    one machine.
- **V2. A read that stays inconsistent is made again.** A review of the
  implementation of U1 found that, without a target, a read that stays
  inconsistent was never repeated. The finding is right:
  - *The gap.* The nftables generation is one counter for each network
    namespace, and every commit raises it, whatever table it changes
    (Sources). This still holds: another tool that keeps loading its own
    tables can make all four attempts inconsistent, and its events name
    only its own tables and cause no read of Surma's. What follows was the
    behaviour before V2. If Surma's table was deleted while
    the helper did not listen, nothing made the helper look again:
    `service` returned with no deadline, and `GET_STATUS` went on reporting
    `table_state` PRESENT and `protected` 1. A read after lost events had
    the same gap. A read after an event about Surma's table had it too,
    although there the event had shown that something changed. With a
    target there was no permanent gap, because such a read counts as a
    difference and leads to a re-apply and another read; but while a
    refused re-apply waited for its backoff, the status could be wrong for
    up to 64 s.
  - *The rule* (spec §42). An *inconclusive read* is one that is still
    inconsistent after its four attempts. After each one in a self-heal
    pass, whatever caused it and with or without a target, the table is read
    again in the first pass at least 1 s after the pass that made it, until
    a read is consistent. `next_deadline()` is then the earlier of that time
    and the time of a waiting re-apply. A read for any other reason is not
    delayed and takes the repeat's place: if it is inconclusive too, the
    second starts again from it. The repeat reads the table, not the
    generation or the foreign base chains.
  - *A second finding.* The first version of this rule kept assumption 17:
    with a target, an inconclusive read counted as a difference. A review
    showed what follows at the limits, calculated from V1. Such a pass reads
    four times and re-applies, 4 x 172 ms + about 400 ms = 1.09 s. The pass
    after it is due at once and starts more than a second after the last
    re-apply, so the rate limit has run out and it re-applies again, and so
    on while another tool keeps committing. The loop ran each such pass
    before the next message, so the Network Agent was not answered at all,
    and after `HEARTBEAT_TIMEOUT` both processes would have exited. The
    finding is right. The next two rules settle it.
  - *Evidence of a difference.* An inconclusive read causes no re-apply by
    itself. The helper has evidence from the moment a consistent read finds
    a difference, or an event names Surma's table, until a consistent read
    finds none or a batch is accepted. `drift_detected` is exactly this
    evidence, so it needs no further state. With evidence and a target the
    re-apply follows at once, within the rate limit and the backoff, also
    when the read of that pass is inconclusive. Without evidence the helper
    only reads again. Lost events are no evidence: other tables' changes
    cause them too. So a change of other tables alone never makes the
    helper replace an intact table. (One re-apply can be unnecessary: an
    event about Surma's table from before a batch, drained after it, next
    to an inconclusive read.)
  - *Messages and passes take turns* (spec §53). After a message, a due pass
    runs before the next message; after any pass, one waiting message is
    handled before the next pass, also when that pass is due at once. The
    bound: the Network Agent has one request outstanding, so a request waits
    for at most one pass, which is at most four reads and one batch. With
    V1's figures, 4 x 172 ms + 488 ms = about 1.2 s; and about 1.7 s until
    the answer if the request is a commit that takes 488 ms itself. The
    example `HEARTBEAT_TIMEOUT` is 5 s. This is calculated from one run on
    one machine. It leaves out waiting for another program's nftables
    transaction, reading queued events and repeated counts of foreign base
    chains, and it grows on a slower host.
    What does not depend on speed is the order: never more than one pass
    between two looks at the IPC socket. The price: a `GET_STATUS` between a
    re-apply and the read after it reports the re-apply's outcome before it
    is confirmed. A batch that a message caused is still followed by its
    read before the next message.
  - *How long a change can last.* A change that raised an event naming the
    table is repaired as promptly as before, whatever the reads show. A
    change without one, made in the window of a batch or among lost events,
    waits for the first consistent read, one try a second, and is then
    repaired in that pass, unless the rate limit or the backoff still has
    time left. There is no fixed limit while another tool
    keeps committing. For a *deleted* table a short pause is enough, because
    reading a missing table takes three short requests; that is an argument
    from the code, not a measurement. An *altered* table needs a pause as
    long as a whole read, 172 ms at the limits in V1.
  - *When reads are inconclusive at all.* Only a batch, an event that names
    the table, lost events or a waiting re-apply start a read. Another
    tool's commits therefore make no read inconclusive on a host where
    nothing else happened since the last consistent one.
  - *No busy loop.* An event about another table causes no read, so another
    tool that keeps committing causes one repeat per second, of at most
    four attempts. Events that name Surma's table, and lost events, cause a
    read in the pass that handles them, as before; the helper's own reads
    raise no event. At the limits, four attempts are calculated from V1 as
    at most about 0.7 s in a debug build, so in the worst case the helper
    is busy for most of each second while the other tool goes on. On a host
    where a pass takes longer than a second it is busy all the time, and
    only the turns above let it answer.
  - *The status meanwhile.* The view and so `table_state` stay as they were,
    and so does `drift_detected`, unless an event names the table; in the
    scenario of the first finding it is therefore 0 until the first
    consistent read. `protected` stays as it was for 10 s and then becomes
    0: precisely, an inconclusive read made at least 10 s
    after the first one since the last accepted batch or consistent read
    sets it to 0. The next accepted batch or consistent read sets it as
    usual (R2). Why: `protected` says that the table is in place now, and
    after 10 s without a usable read the helper does not know that; an
    unknown state must not be reported as the safe one. Why not at once: a
    container start or a firewall reload would raise false alarms on a host
    whose table is untouched. After 10 s the same can happen: an intact
    table that cannot be read is reported as not protected. Readiness is
    never withdrawn.
  - *Rejected:*
    - Repeating only without a target: a second rule for the same case, and
      with a target a change without evidence would then never be read.
    - Repeating at once, or with more attempts in one pass: a busy loop, or
      a longer pass, against a tool that does not stop.
    - Doubling the delay as for a re-apply: the wait exists to limit load,
      and one pass per second does that; doubling would only keep the
      status wrong for longer.
    - Reading after every event about any table: every Docker rule would
      cost a read of Surma's table.
    - Delaying the reads that events cause while a repeat waits: it would
      bound the load from lost events too, but it delays detection, and a
      tool that overflows the event socket already costs this much today.
    - Taking the generation out of the check: then a torn read would pass
      for a whole one.
    - Treating an inconclusive read as an absent table: the helper does not
      know that, and an absent table admits any signed ruleset (§19 case a).
    - A new status value for "unknown": a change of the IPC format and of
      `proto/`; `protected` 0 beside `table_state` PRESENT says enough.
    - Counting the rate limit from the end of the last re-apply, alone: it
      breaks the chain, but an intact table is still replaced about every
      two seconds, and the bound would depend on every later change of the
      rules for passes. The backend has no clock either.
    - Re-applying after inconclusive reads for a fixed time or number, for
      example 10 s: an intact table is still replaced again and again, only
      more slowly, each time with the kernel's time and memory for a whole
      batch (V1). It was put to the user and rejected on 2026-12-15 (see the
      decision record below).
    - Only the turns, with inconclusive reads still a difference: the
      Network Agent is answered, but the table is replaced without pause.
    - Handling a message before the read that follows a commit: the status
      of a commit could then be reported before it is confirmed, for no
      gain, since one pass is bounded.
    - Treating lost events as evidence: a tool whose own changes overflow the
      event socket would have Surma's intact table replaced each time.
    - Taking a missing table as certain even in an inconsistent read (the
      kernel answers that with one reply): sound as far as the source was
      read, but one more rule, and a missing table is quick to read
      consistently anyway.
  - *Known limits, accepted.* `foreign_base_chains` still uses its last count
    if three dumps were interrupted (I6). If that happens right after a
    batch, a foreign chain created while the helper did not listen can stay
    uncounted until the next event about a chain or a table. The count is
    informational. And `table_state` PRESENT with `protected` 0 now has two
    meanings: a dormant table, or a table that could not be read for 10 s.
  - **Decided by the user on 2026-12-15,** as the architect recommended:
    - (a) `protected` becomes 0 after 10 s of inconclusive reads, counted
      as in *The status meanwhile* above. The 1 s between repeats was not put
      to the user and stays the architect's assumption (64).
    - (b) A helper with a target re-applies only on evidence of a
      difference, never after inconclusive reads alone. The price, accepted
      with it: a change that raised no event the helper saw stays until a
      read is consistent. That change can be a deleted table, which leaves
      the host without Surma's rules. `protected` 0 after 10 s is then the
      only sign. The rejected alternative was to re-apply once reads had
      been inconclusive for 10 s. It would have limited that time, but
      replaced an intact table about every 10 s for as long as the other
      tool went on, each time with its counters restarted, about 0.4 s of
      work and, with another listener, up to about 530 MiB of memory at
      the limits.

## Assumptions

Each item is a value or rule chosen here, not fixed before by the spec,
`CLAUDE.md`, an earlier ADR or the user. Each is open to challenge.

1. **Two crates, split at the I/O boundary**, rather than one Linux-only
   crate. It keeps every decision testable on macOS.
2. **The `Kernel` trait is typed, not bytes.** The backend's logic, where
   the security properties live, is tested without nf_tables encodings.
3. **The base chains have priority 0 (`filter`)** and type `filter`, as
   §13.1 showed.
4. **Loopback is `meta iif 1` / `meta oif 1`.** Linux gives the loopback
   device index 1 in every network namespace; matching the index avoids a
   name lookup.
5. **Fixed-part order and limits:** at most 16 controller addresses and 64
   failsafe prefixes; addresses and prefixes sorted (IPv4 first, then by
   address, then by length) and deduplicated; ports sorted and
   deduplicated. The bootstrap's configuration is refused at startup if it
   exceeds these or contains a prefix with host bits set.
6. **The failsafe rules** are `meta nfproto, meta l4proto tcp, saddr,
   tcp dport 22, counter, accept`, comment `failsafe-ssh`, in
   `platform_in`; the other layer chains are empty. §25.3 shows the same
   policy with the matches in another order.
7. **REJECT** is a TCP reset for TCP and ICMPx port-unreachable otherwise.
   ARCHITECTURE.md §4.3 says "ICMP unreachable or a TCP reset" without the
   code.
8. **Log rate** is 5 packets per minute with a burst of 5, for every
   LOG_DROP rule and for the default deny; no log level is set (the
   kernel's default). §13.1 used 5/minute for the default deny only.
9. **Counters** go on every rule built from a record (on the drop rule of
   a LOG_DROP pair), on the failsafe rules and on the marker rule, not on
   the other fixed rules. §20 requires them only on record rules.
10. **The AUDIT default deny** is `limit, log "SURMA-WOULD-DROP "` with no
    verdict, ahead of the chain's `accept` policy.
11. **Comment and prefix texts:** `<label> <hex>`; `SURMA-<LAYER>-<hex> `
    with the layer in capitals; the marker grammar of section 4.
12. **NEWSETELEM messages carry at most 256 intervals**, so that the
    nested element list stays far below the 64 KiB attribute limit.
13. **Only the last command message asks for an ack**, so that a large
    batch never fills the receive buffer with acks.
14. **An ambiguous outcome, a failed read and a target mismatch are fatal**
    (controlled termination, §35), not `APPLY_FAILED`. A persistent cause
    would make the unit restart repeatedly; the rules stay in the kernel
    throughout, and the logs and the controller see it.
15. **The startup probe refuses to start the helper** if the kernel refuses
    it, rather than starting and failing every commit.
16. **The command socket blocks with a 2-second receive timeout** for
    dumps; a timeout is a failed read. The event socket is non-blocking.
    The receive buffer for dumps is 64 KiB; a truncated datagram is a
    failed read.
17. **Inconsistent reads are retried three times**, then are made again a
    second later (V2, assumption 64). *Changed on 2026-12-14:* they no
    longer count as a difference, which with a target caused a re-apply
    (assumption 69). At
    startup, where there is nothing to compare with, a read that stays
    inconsistent is a startup error rather than an unreadable marker,
    because an unreadable marker would admit any signed ruleset (§19 case
    b with generation 0).
18. **The drift reference without a target** is the table read at
    startup. A helper that started with no table has no reference and
    reports no drift until it has a target.
19. **`drift_detected`** is true from the check that found a difference
    until a batch or re-apply succeeds or a later check finds none. Since V2
    an event that names the table sets it too (assumption 69).
20. **`restore_count`** counts successful re-applies only.
21. **`protected`** (superseded by revision R2 on 2026-12-13; the first
    version was "true once the table was found present with the current
    schema and table flags 0 at startup or any batch has succeeded since
    startup", which could report 1 for a deleted table). Now: true exactly
    while the view is `Present` and the last batch or consistent read that
    set it found table flags 0; `STARTUP_COMPLETE` does not change it.
    Since V2 (2026-12-14) it also falls when reads stay inconsistent for 10
    s (assumption 66).
22. **Backoff after a refused re-apply**: 1 s doubling to 64 s, reset by
    any successful batch. The rate limit of §42 (one per second) is the
    floor.
23. **Events are filtered by table**: attribute 1 of every nf_tables
    message type is the table name (checked for every type the backend
    reads, Sources). Events about other tables only trigger a recount of
    foreign base chains when they create or delete a chain or a table.
24. **The failsafe is implemented now** although it is enabled only in
    Milestone 1b (ADR 0001 assumption 24): the trait requires it, and a
    stub would have to return `APPLY_FAILED` for a batch that was never
    sent.
25. **Status fields not fixed by §19**: `kernel_generation` is the last
    nftables generation seen (startup read, `NEWGEN` event, or the read
    after a batch, U1);
    `max_sets` is `limits.max_sets`, refused at initialization above
    65535.
26. **Received `nlmsg_pid` and `nlmsg_flags` are never checked; the sender
    is authenticated by its source address.** Added 2026-12-13, after the
    earlier rule ("an ack with pid 0") was found wrong: in Linux v5.15 and
    v5.14 `netlink_ack()` writes `NETLINK_CB(in_skb).portid`, the requesting
    socket's own port ID, into the reply's `nlmsg_pid`, and sets
    `NLM_F_CAPPED` on an acknowledgement (Sources). With that rule, every
    real commit would have been ambiguous and therefore fatal. The
    acknowledgement is identified by its error 0, its `nlmsg_seq` and the
    `nlmsg_seq` of the request header it echoes (which must be equal);
    the source port ID 0 is checked by the socket layer, because only the
    kernel can send with it. Not verified against a RHEL 9 kernel source;
    upstream v5.14 has the same code.
27. **Self-heal checks the target ruleset first, on every pass.** While
    the target is a committed ruleset, `service` compares `committed` with
    it before any kernel call, whether or not a re-apply would follow. The
    mismatch is a broken invariant whenever it exists; finding it early
    costs nothing.
28. **Without a target, the failsafe flag is part of the view** and follows
    the last marker read (spec §42 already said the view follows events;
    the T1 brief's "follows the startup marker" was imprecise). A read that
    stays inconsistent leaves the view unchanged.
29. **Limits are counted as configured**, duplicates included: the
    configuration is bounded before it is processed.
30. **A `/0` failsafe prefix is refused** (`BadPrefix`); a configured empty
    failsafe list is accepted and gives a failsafe table with no SSH rule.
    Both are judgement calls: the first refuses a policy that opens SSH to
    every address, the second never opens anything.
31. **A table found with non-zero flags at startup** is classified by its
    marker as usual (so the reload of §42 works), but it neither makes the
    helper ready nor the host protected, and `drift_detected` is set from
    initialization: the flags are always compared with 0, never with the
    startup observation. If the reload is refused, readiness waits for a
    successful commit (or, if the marker is of another schema or
    unreadable, an accepted `STARTUP_COMPLETE`) or the start timeout,
    which is loud rather than silent. A failsafe batch does not make the
    helper ready; it does make the host protected (R2), because the
    failsafe table it builds is present with flags 0. (Wording settled by
    revision R9: the first version said both "until a batch succeeds" and,
    for `ready()`, a commit or `startup_complete`.)
32. **Every marker byte is printable ASCII**, appended fields included;
    anything else is unreadable. This binds later schemas too.
33. **Dump replies must carry the dump request's sequence number**;
    `nlmsg_pid` is not checked there either (the kernel writes the
    requester's port ID). Event messages carry the port ID and sequence
    number of whichever process made the change and are not checked at
    all.
34. **`EOPNOTSUPP` (95)** is the detail of the refusal of R1. Any errno
    would do; this one names the cause. Added 2026-12-13.
35. **`protected` ignores drift** (R2). A table whose base-chain policy
    another tool changed is reported `protected` 1 and `drift_detected` 1;
    the controller sees both. Folding drift into `protected` would make the
    two fields say the same thing.
36. **The non-representable-name sentinel is exactly `"\u{FFFD}"`** (R7)
    rather than a lossy conversion of the whole name: it is bounded (3
    bytes), cannot collide with a helper name (those are `[a-z0-9_]` or
    the fixed chain names), and two such names comparing equal costs only
    a missed difference between two foreign objects, which already differ
    from every target. A valid name that itself contains U+FFFD gets no
    element dump either (its element count is 0); it is foreign for the
    same reason.
37. **An error reply during a read whose generation changed is an
    inconsistent read**, not a failed one (spec §25). The first
    implementation already did this; it is now written down, because R3
    makes `ENOENT` the normal reply to a set dump whose table was deleted
    between the get and the dump. An error reply is an `NLMSG_ERROR`, or
    an `NLMSG_DONE` that ends a dump, with the request's sequence number
    and a negative error. That definition is this ADR's; the spec does not
    give one. A body that holds the 4-byte error is enough, whatever its
    length: a read uses nothing after the error, and the message's own
    sequence number ties it to the request. `AckCollector` requires the
    full 20 bytes, because it finds the acknowledgement by the echoed
    header, and because a refusal there says that nothing was committed.
    Only the kernel can send either reply (assumption 26). Its
    `NLMSG_ERROR` always echoes the header (spec §25), so a real one is
    never short. Its `NLMSG_DONE` never does, and its body may be just the
    error (https://docs.kernel.org/userspace-api/netlink/intro.html), so a
    read must accept one of 4 bytes. Requiring 20 bytes of an
    `NLMSG_ERROR` in a read would change this rule, not only the code.
    An `NLMSG_ERROR` with error 0 is not an error reply, and
    neither is a send or receive error, whatever its errno: these fail the
    read. Until 2026-12-18 the implementation made any failure during a
    read whose generation changed an inconsistent read, and took a receive
    error `ENOENT` on GETTABLE for an absent table. That an error reply's
    errno is returned for every read request is this ADR's choice too: it
    is what `InitError::Query` and `Fatal::Query` report.
38. **The probe's extra record** (R4) is a copy of `sctp-reject` with
    protocol TCP: the smallest change to a record the vector already
    validates that yields `RejectTcpReset`. Its label and `rule_id` are
    free choices.
39. **`EMSGSIZE` (90)** is the detail of the refusal of R8, the same as the
    encoder's for an over-long batch, so that the outcome does not depend
    on which layer noticed.
40. **The chain dump request names no table** (R3): an attribute whose
    effect on the baseline kernels is not established is not sent, even if
    it is ignored there.
41. **The `SO_SNDBUF` fallback is taken only on `EPERM`** from
    `SO_SNDBUFFORCE` (N4), and the size is always verified afterwards. Added
    2026-12-13; it exists for test harnesses without initial-namespace
    `CAP_NET_ADMIN` and never runs in the helper's real privilege state.
42. **`ENOBUFS` (105)** reports a send buffer smaller than required (N4).
    Any errno would do; this one names the cause.
43. **At most 64 foreign datagrams are discarded per `recv`** (N5); the
    call ends with `Recv::WouldBlock` right after the 64th. The number is a
    judgement call: far above anything legitimate (no legitimate sender
    exists) and small enough to bound one call. It bounds datagrams, not
    time: a waiting call can last up to about 128 seconds (N5).
44. **`recv` retries `EINTR`** itself; `send` does not, and returns
    `EINTR` like any other error (a refusal: a datagram that did not reach
    the kernel changed nothing). A short send, which netlink does not
    produce, is `EIO` (5); even then the kernel would have received a
    batch without `BATCH_END`, which it aborts.
45. **On the event socket `wait` has no effect**: the socket is
    non-blocking (§27). On the command socket `wait == false` receives with
    `MSG_DONTWAIT`, and `wait == true` blocks up to the 2-second timeout,
    after which the result is `Recv::WouldBlock`.
46. **`NetlinkSocket::port_id`** (N3) is the socket's kernel-assigned port
    ID, from `getsockname`. It exists for the Tier 2 tests and for logs.
47. **Tier 2 compares `nft --stateless list table inet surma`**, not the
    stateful listing, so that counter values cannot make the comparison
    depend on traffic (N6).
48. **Tier 2 checks interval membership with `nft get element`** (N6),
    which asks the kernel's set (its `get` operation) for the containing
    interval. It is not the packet path's `lookup` operation, so Tier 3
    repeats the check with packets.
49. *Settled on 2026-12-14: options A, B and C of T3 are implemented, and
    the worst-case tests pass (V1).* Until then they were skipped by name in
    the documented command. Nothing is skipped any more.
50. **A build that compiles the lock-only crates first extends
    `cargo-deny`** (T6, spec §49). The rule is the architect's; neither the
    audit nor the user asked for it in this form.
51. *Superseded by the user's decision of T3.* The default limits were not
    to ship before it. What remains, and is the user's, is the measurement
    before a release: V1 has the first one and what is still open.

The following were added on 2026-12-13 with U1-U5. The user decided the
options and the four limits, and on 2026-12-14 approved 52; nothing else
below.

52. **How ICMP types are counted** (U3): only lists of two or more, once for
    each record, before lists are shared. A list used by 100 records counts
    100 times. *Approved by the user on 2026-12-14:* a list counts once for
    each rule that uses it.
53. **Where the count is checked**: as the last check of each `RuleRecord`,
    with the existing code `limit_exceeded`.
54. **The format version stays 1 and no feature bit is added** (U3).
55. **Leaving and joining use `bind()`** on the open socket, not a new
    socket (U1), and the seccomp rule limits it to that descriptor.
56. **A failed leave refuses the batch; a failed join is fatal**, also when
    the batch was refused (U1).
57. **The read after a batch is a separate self-heal pass**, due at once,
    not part of `commit` (U1). The response to `SYNC_COMMIT` is therefore
    sent before the read. The read follows refused batches too. After a
    re-apply one waiting message may come before it (V2, assumption 70).
58. **The shared sets' names** `ICMP_<n>`, their order, their flags, and
    that ICMP and ICMPv6 lists are never shared (U2).
59. **The fixed rules of `input` keep anonymous sets** (U2).
60. **Shared ICMP sets do not count** against `MAX_SETS` or
    `MAX_SET_ELEMENTS` (U2).
61. **The second probe record** (U2): its label, `rule_id` and types are
    free choices.
62. **The floor of 32 ICMP types** in `max_batch_len` (U2), for the same
    reason as I2.
63. **A fatal backend is silent, whatever the cause**: no kernel call of any
    kind, reads and event drains included, and the first cause is kept. The
    helper no longer knows the kernel's state or cannot trust its own, so
    acting on more input could only do harm; nothing it read could be used,
    because it exits without reporting; and a read could block or fail and
    so delay the exit or hide the first cause. The new helper reads
    everything. Added 2026-12-14.

The following were added on 2026-12-14 with V1 and V2. On 2026-12-15 the
user decided the parts of 66, 68 and 69 marked there; nothing else below.

64. **An inconclusive read is made again after 1 s**, always the same delay,
    counted from the start of the pass that made it (V2). The figure is that
    of the re-apply's rate limit.
65. **The repeat is the same with and without a target**, reads only the
    table, and does not delay or replace the reads that batches, events and
    waiting re-applies cause (V2).
66. **`protected` becomes 0 after 10 s of inconclusive reads**, counted from
    the first one since the last accepted batch or consistent read, and
    nothing else in the status changes (V2). The figure is a judgement call:
    far longer than a usual burst of commits by another tool, and shorter
    than the 30 s between two `GET_STATUS` polls. A refused batch does not
    restart the count, because it is no evidence of a table. *Decided by the
    user on 2026-12-15:* that `protected` becomes 0, and after 10 s. How the
    10 s are counted is still the architect's.
67. **The operator is told about other listeners, without a number for the
    least memory** (V1, spec §40).
68. **The release condition of spec §20 includes x86_64 and a baseline
    kernel** (V1). *Decided by the user on 2026-12-15.*
69. **An inconclusive read is no evidence of a difference**; an event that
    names Surma's table is, and lost events are not (V2).
    `drift_detected` reports this evidence. *Decided by the user on
    2026-12-15:* a helper with a target re-applies only on evidence, never
    after inconclusive reads alone. That lost events are no evidence is
    still the architect's.
70. **Messages and self-heal passes take turns in the helper's loop** (V2,
    spec §53). The times given for it are calculated from V1. The helper's
    loop does not exist yet, so nothing tests this rule so far.
71. **`HEARTBEAT_TIMEOUT` has to cover one longest pass besides the longest
    commit** (spec §41).

The following was added on 2026-12-15 after a supervisor finding. The user
has not decided it.

72. **The helper judges its heartbeat timer only after it has handled a
    waiting message, and `HEARTBEAT_TIMEOUT` is also larger than
    `HEARTBEAT_INTERVAL` plus one longest pass** (spec §41, §53). Without
    the first rule, a `PING` that arrived during a pass could be judged
    late although the Network Agent sent it on time, because the timer
    restarts only when the helper sends a response. The second is a
    margin on top of the first, so that a configuration can be checked
    from its values alone; with the example values it costs nothing
    (about 2.2 s against 5 s). Nothing required `HEARTBEAT_TIMEOUT` to be
    larger than `HEARTBEAT_INTERVAL` before.

## Consequences

- The spec now pins the table byte-for-byte in principle (translation plus
  ADR 0002's encoding), and the Tier 2 listing golden pins it in practice.
- Another process with `CAP_NET_ADMIN` can still do anything to Surma's
  table. New observations: it can create `inet surma` with the
  `NFT_TABLE_F_OWNER` flag (Linux 5.12 and later), after which Surma's
  batches are refused with `EPERM` (reported as `APPLY_FAILED` and drift);
  a helper that starts while the table is owned has its probe refused and
  does not start, so the unit keeps restarting until the owner's socket
  closes, which deletes the table;
  and it can write a marker with a huge generation, which, while the helper
  has no target, makes every ruleset `bad_generation`. Neither is new in
  kind (§56: such a process can delete the table); both are recorded.
- The 1a drift check reads the whole table after every change to it. That
  is one read per batch of the helper's own, refused ones included (U1),
  one per foreign change to the table, and one per second while reads stay
  inconsistent (V2), bounded by the limits.
- A policy that one host cannot hold within the limits of T3 fails when
  the controller compiles it; it is never sent.

## Open items outside this unit

Not designed here; recorded so that they are not lost.

1. `nftables_version` in `EnrollRequest` and `AgentStatus` (ARCHITECTURE.md
   §9.3): the helper runs no nftables userspace, so there is no version to
   report. Report the kernel release instead, or drop the field (a
   `.proto` change).
2. Packaging: `modules-load.d` lists only `nf_tables` and `nfnetlink`
   (spec §39). The expressions used here also need `nft_ct`, `nft_limit`,
   `nft_log`, `nft_reject_inet` and a log backend (`nf_log_syslog`, or
   `nf_log_ipv4`/`nf_log_ipv6` on older kernels), on kernels where they are
   modules. The list should be derived from the probe. Resolved by
   ADR 0004, D13.
3. The helper's event loop (§53, step 4 of §57): `poll()` on the event
   socket and `next_deadline()`, `service()` with `machine.committed()`,
   `READY=1` from `ready()`, and exit without a response when `fatal()`.
   Resolved by ADR 0004, D5 and D6.
4. `NFT_TABLE_F_OWNER` with `NFT_TABLE_F_PERSIST` (newer kernels than the
   baseline) would stop other tools from changing Surma's table at all.
   Worth evaluating when the baseline moves.
5. A marker field with the table's expected counts would let a restarted
   helper detect drift before it has a target (Milestone 1b, with the
   rule-by-rule comparison).
6. A forged marker with a huge generation blocks every ruleset while the
   helper has no target (Consequences). Whether the controller's recovery
   procedure (`docs/controller-recovery-design.md`) should recognise it is
   for that document.
7. Packet-path tests and boot tests on the baseline kernels (Tier 3).
8. Rust fuzzing covers the IPC parser, the ruleset format and the codec's
   decoders of kernel replies (ADR 0003, D4). The exchange of a batch with
   the kernel, `apply` and `probe`, has no target yet (ADR 0003,
   assumption 47).

## Netlink encoding

Normative for the codec; constants are those of the kernel UAPI headers at
tag v5.15 (`include/uapi/linux/netlink.h`, `netfilter.h`,
`netfilter/nfnetlink.h`, `netfilter/nf_tables.h`), which win over anything
written here. Integers in netlink headers are host order; nf_tables
attribute integers are big-endian unless the UAPI says otherwise; data
values are raw bytes (addresses and ports in network order; `ct state`,
`iif`, `oif`, `skuid` as host-order `u32`).

Messages: type `(NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_*`, flags
`NLM_F_REQUEST` plus those below, `nlmsg_pid` 0, sequence numbers
consecutive from the batch's first (the codec's counter; golden tests use
1), each followed by `nfgenmsg { family, NFNETLINK_V0, res_id 0 }`. The
batch is framed by `NFNL_MSG_BATCH_BEGIN` and `NFNL_MSG_BATCH_END`
(family `AF_UNSPEC`, `res_id = NFNL_SUBSYS_NFTABLES` big-endian), and the
probe omits `BATCH_END`. Attributes are written in the order listed.

| Message | Flags | Attributes |
|---|---|---|
| NEWTABLE | CREATE | TABLE_NAME `surma`, TABLE_FLAGS 0 |
| DELTABLE | — | TABLE_NAME `surma` |
| NEWSET (named) | CREATE | SET_TABLE, SET_NAME, SET_FLAGS `INTERVAL`, SET_KEY_TYPE (nft's `ipv4_addr` 7 / `ipv6_addr` 8), SET_KEY_LEN 4/16, SET_ID |
| NEWSET (shared ICMP) | CREATE | SET_TABLE, SET_NAME `ICMP_<n>`, SET_FLAGS `CONSTANT` (0x2), SET_KEY_TYPE (nft's `icmp_type` / `icmpv6_type`), SET_KEY_LEN 1, SET_ID |
| NEWSET (anonymous) | CREATE | SET_TABLE, SET_NAME `__set%d`, SET_FLAGS `ANONYMOUS\|CONSTANT`, SET_KEY_TYPE (nft's `icmp_type` / `icmpv6_type`), SET_KEY_LEN 1, SET_ID |
| NEWSETELEM | CREATE | SET_ELEM_LIST_TABLE, SET_ELEM_LIST_SET (name), SET_ELEM_LIST_SET_ID, SET_ELEM_LIST_ELEMENTS (each: SET_ELEM_KEY/DATA_VALUE, and SET_ELEM_FLAGS `INTERVAL_END` on an end) |
| NEWCHAIN | CREATE | CHAIN_TABLE, CHAIN_NAME; base chains also CHAIN_HOOK (HOOK_HOOKNUM `NF_INET_LOCAL_IN`/`LOCAL_OUT`, HOOK_PRIORITY 0), CHAIN_POLICY, CHAIN_TYPE `filter` |
| NEWRULE | CREATE\|APPEND | RULE_TABLE, RULE_CHAIN, RULE_EXPRESSIONS, RULE_USERDATA (if a comment) |

`RULE_USERDATA`, when present, is exactly one libnftnl udata TLV: a type
byte 0 (`NFTNL_UDATA_RULE_COMMENT`), a length byte (the text's length plus
one), the text, and a NUL.

Received messages: the kernel's replies to the command socket carry, in
`nlmsg_pid`, that socket's own kernel-assigned port ID, and an
acknowledgement carries `NLM_F_CAPPED` (0x100) in `nlmsg_flags`; neither
field is checked (assumptions 26, 33).

`SET_ID` is 1, 2, ... in emission order across all sets: the ruleset's
named sets, the shared ICMP sets, then the anonymous sets.
An interval is a start element at its first address and, unless its last
address is all ones, an end element at last + 1.

Expressions (all loads into `NFT_REG_1`):

| Plan expression | Kernel expressions |
|---|---|
| `Nfproto(f)` | meta `NFPROTO` → cmp eq u8 (`NFPROTO_IPV4` 2 / `IPV6` 10) |
| `L4proto(p)` | meta `L4PROTO` → cmp eq u8 |
| `Addr` (full length) | payload network (v4 saddr 12/daddr 16 len 4; v6 saddr 8/daddr 24 len 16) → cmp eq |
| `Addr` (shorter) | the same payload → bitwise (mask, xor 0) → cmp eq network address |
| `AddrInSet` | the same payload → lookup (set name and set ID) |
| `Port` | payload transport (sport 0 / dport 2, len 2) → cmp eq (first = last) or range eq first..last |
| `IcmpType` | payload transport 0 len 1 → cmp eq (one type) or lookup in the rule's anonymous set |
| `IcmpTypeInSet` | payload transport 0 len 1 → lookup (`ICMP_<index + 1>` and its set ID) |
| `Hoplimit(n)` | payload network 7 len 1 → cmp eq |
| `CtState(m)` | ct `STATE` → bitwise (mask m, xor 0, len 4) → cmp neq 0 |
| `Iif(i)` / `Oif(i)` | meta `IIF` / `OIF` → cmp eq u32 |
| `SkUid(u)` | meta `SKUID` → cmp eq u32 |
| `Counter` | counter (0 bytes, 0 packets) |
| `Limit` | limit rate 5, unit 60, burst 5, type `PKTS`, flags 0 |
| `Log(p)` | log prefix p (NUL-terminated) |
| `Accept` / `Drop` / `Jump(c)` | immediate to `NFT_REG_VERDICT`: `NF_ACCEPT` / `NF_DROP` / `NFT_JUMP` with chain c |
| `RejectTcpReset` | reject type `NFT_REJECT_TCP_RST` |
| `RejectPortUnreachable` | reject type `NFT_REJECT_ICMPX_UNREACH`, code `NFT_REJECT_ICMPX_PORT_UNREACH` |

`ct state` bits: invalid 1, established 2, related 4 (nftables'
`NF_CT_STATE_*_BIT`).

Expression attributes (normative, added 2026-12-13 so that Tier 1 can pin
them). `NFTA_RULE_EXPRESSIONS` is a nested list of `NFTA_LIST_ELEM`, one
per kernel expression, each holding `NFTA_EXPR_NAME` (the name below,
NUL-terminated) and a nested `NFTA_EXPR_DATA` with exactly the attributes
listed, in this order. Nested attributes carry `NLA_F_NESTED` (0x8000) in
their type. "u32" and "u64" are big-endian; "data(v)" is a nested
attribute holding one `NFTA_DATA_VALUE` with the raw bytes `v`.

| Kernel expression | `NFTA_EXPR_DATA` |
|---|---|
| `meta` | META_DREG u32 1, META_KEY u32 key |
| `cmp` | CMP_SREG u32 1, CMP_OP u32 (EQ 0 / NEQ 1), CMP_DATA data(value) |
| `payload` | PAYLOAD_DREG u32 1, PAYLOAD_BASE u32 (network 1 / transport 2), PAYLOAD_OFFSET u32, PAYLOAD_LEN u32 |
| `bitwise` | BITWISE_SREG u32 1, BITWISE_DREG u32 1, BITWISE_LEN u32 n, BITWISE_MASK data(mask, n bytes), BITWISE_XOR data(n zero bytes) |
| `range` | RANGE_SREG u32 1, RANGE_OP u32 0 (EQ), RANGE_FROM_DATA data(first, 2 bytes BE), RANGE_TO_DATA data(last, 2 bytes BE) |
| `lookup` | LOOKUP_SET string (set name, or `__set%d`), LOOKUP_SREG u32 1, LOOKUP_SET_ID u32 |
| `ct` | CT_DREG u32 1, CT_KEY u32 0 (STATE) |
| `counter` | COUNTER_BYTES u64 0, COUNTER_PACKETS u64 0 |
| `limit` | LIMIT_RATE u64 5, LIMIT_UNIT u64 60, LIMIT_BURST u32 5, LIMIT_TYPE u32 0 (PKTS), LIMIT_FLAGS u32 0 |
| `log` | LOG_PREFIX string (the prefix, NUL-terminated); no LOG_GROUP |
| `immediate` | IMMEDIATE_DREG u32 0 (VERDICT), IMMEDIATE_DATA nested { DATA_VERDICT nested { VERDICT_CODE u32, VERDICT_CHAIN string only for a jump } } |
| `reject` (TCP reset) | REJECT_TYPE u32 1 (TCP_RST) |
| `reject` (ICMPx) | REJECT_TYPE u32 2 (ICMPX_UNREACH), REJECT_ICMP_CODE 1 byte 1 (ICMPX_PORT_UNREACH) |

Values in `cmp` data: `Nfproto` one byte (2 / 10); `L4proto` one byte;
addresses 4 or 16 bytes in network order (a shorter prefix: the network
address, after a `bitwise` whose mask has the prefix's bits set); ports 2
bytes big-endian; ICMP type and hop limit one byte; `ct state` mask and the
`NEQ` value 0, `iif`, `oif` and `skuid` 4 bytes in host order. A named-set
lookup carries the set's name and the set ID `SetDecl.id + 1`; a lookup in
a shared ICMP set carries `ICMP_<index + 1>` and the set ID `number of
SetDecls + index + 1`; an anonymous-set lookup carries `__set%d` and the set ID of the anonymous
set emitted just before the rule. Verdict codes: `NF_ACCEPT` 1, `NF_DROP`
0, `NFT_JUMP` −3 (0xFFFFFFFD) with the chain's name. Named-set key types:
`ipv4_addr` 7 with key length 4, `ipv6_addr` 8 with 16; shared and anonymous ICMP
sets: `icmp_type` 14, `icmpv6_type` 29 (the latter for a rule that matches
`meta l4proto icmpv6`), key length 1, elements one byte each with no
interval flag. The four nftables datatype numbers are nftables'
`include/datatype.h`; 14 and 29 remain in Not verified.

Read requests (all with `NLM_F_REQUEST`, `nlmsg_pid` 0, each its own
sequence number, each its own datagram):

| Request | Flags | Family | Attributes | Reply |
|---|---|---|---|---|
| GETGEN | — | `UNSPEC` | none | NEWGEN with GEN_ID u32 |
| GETTABLE | — | `inet` | TABLE_NAME `surma` | NEWTABLE (TABLE_FLAGS u32), or an error, `ENOENT` for an absent table |
| GETCHAIN (table read) | `NLM_F_DUMP` | `inet` | none | NEWCHAIN… then `NLMSG_DONE` |
| GETRULE | `NLM_F_DUMP` | `inet` | RULE_TABLE `surma` | NEWRULE… then `NLMSG_DONE` |
| GETSET | `NLM_F_DUMP` | `inet` | SET_TABLE `surma` | NEWSET… then `NLMSG_DONE`, or an error (`ENOENT`) |
| GETSETELEM | `NLM_F_DUMP` | `inet` | SET_ELEM_LIST_TABLE `surma`, SET_ELEM_LIST_SET name | NEWSETELEM… then `NLMSG_DONE`, or an error |
| GETCHAIN (foreign count) | `NLM_F_DUMP` | `UNSPEC` | none | NEWCHAIN… then `NLMSG_DONE` |

`read_table` starts and ends with GETGEN; between them it gets the table
(and stops there if it is absent), then dumps chains, rules and sets, then
the elements of each named set it may name (R7). The order of the dumps is
not part of the contract.

The nft datatype numbers for the set key types and the `ct state` bits
come from nftables, not the kernel; the kernel stores the key type without
interpreting it. The coder confirms them against nftables' `datatype.h`
and `ct.h` at the version CI pins, and records the source in a comment.

## Public API for tests

The minimal interface the tests may rely on. The implementation may add
private and public items; tests use only these. Everything not listed is
unspecified.

### `surma-nft`

Crate properties: `#![no_std]` with `alloc`, `#![forbid(unsafe_code)]`,
`[lints] workspace = true`, sole dependency the path dependency on
`surma-ipc`, no features.

```rust
pub const HELPER_SCHEMA: u16 = 1;
pub const MAX_CONTROLLER_ADDRESSES: usize = 16;
pub const MAX_FAILSAFE_PREFIXES: usize = 64;

pub struct Millis(pub u64);            // monotonic milliseconds; Copy, Ord

pub struct Address { pub family: ruleset::Family, pub addr: [u8; 16] }

pub struct HostConfig {                // what the bootstrap read (§9)
    pub controller_addresses: Vec<Address>,
    pub stream_port: u16,
    pub enrollment_port: u16,
    pub agent_uid: u32,
    pub failsafe_ssh_from: Option<Vec<ruleset::Prefix>>,
}
pub struct Host { /* private */ }      // validated and normalized
impl Host {
    pub fn new(config: HostConfig) -> Result<Host, ConfigError>;
    pub fn has_failsafe(&self) -> bool; // failsafe_ssh_from was Some (R1)
}
pub enum ConfigError { NoControllerAddress, TooManyAddresses, BadAddress,
    ZeroPort, TooManyFailsafePrefixes, BadPrefix, LimitsTooLarge }
// BadAddress: an IPv4 address with a non-zero byte after the first four.
// BadPrefix: a failsafe prefix longer than its family allows, or with
// host bits or (IPv4) bytes after the fourth set. LimitsTooLarge:
// limits.max_sets above 65535 (returned by NftBackend::new as
// InitError::Config). Checked in this order: addresses (none, too many,
// bad), ports, failsafe prefixes (too many, bad).

pub enum ChainName { Meta, PlatformIn, PlatformOut, TenantIn, TenantOut,
    TeamIn, TeamOut, Input, Output }
impl ChainName { pub const fn as_str(self) -> &'static str; }
pub const CHAINS: [ChainName; 9];      // the order of spec §25

pub enum AddrField { Src, Dst }
pub enum PortField { Src, Dst }
pub enum Policy { Accept, Drop }

pub enum Expr {
    Nfproto(ruleset::Family),
    L4proto(u8),
    Addr { field: AddrField, prefix: ruleset::Prefix },
    AddrInSet { field: AddrField, family: ruleset::Family, set_id: u16 },
    Port { field: PortField, first: u16, last: u16 },
    IcmpType { types: [u8; 32] },      // bitmap as in RuleRecord; one type,
                                       // or a list of a fixed rule
    IcmpTypeInSet { index: u16 },      // a record's list: icmp_lists()[index]
    Hoplimit(u8),
    CtState(u32),                      // matches if any bit is set
    Iif(u32),
    Oif(u32),
    SkUid(u32),
    Counter,
    Limit,                             // 5/minute, burst 5
    Log(LogPrefix),
    Accept,
    Drop,
    Jump(ChainName),
    RejectTcpReset,
    RejectPortUnreachable,
}
pub struct LogPrefix { /* private */ }
impl LogPrefix { pub fn as_str(&self) -> &str; }

pub struct PlanRule { /* private */ }
impl PlanRule {
    pub fn chain(&self) -> ChainName;
    pub fn exprs(&self) -> &[Expr];
    pub fn comment(&self) -> Option<&str>;
}

pub struct Marker {
    pub generation: u64,
    pub schema: u16,
    pub mode: ruleset::Mode,
    pub failsafe: bool,
    pub digest: [u8; 32],
}
pub struct MarkerText { /* private */ }
impl MarkerText { pub fn as_str(&self) -> &str; }
impl Marker {
    pub fn encode(&self) -> MarkerText;
    pub fn parse(text: &[u8]) -> Option<Marker>;   // None: unreadable
}

/// One shared ICMP set (U2). Ipv4: ICMP types; Ipv6: ICMPv6 types.
pub struct IcmpList { pub family: ruleset::Family, pub types: [u8; 32] }

pub struct Plan { /* private, preallocated */ }
impl Plan {
    /// The shared ICMP sets; entry i is the set ICMP_<i + 1>. Empty for
    /// the failsafe.
    pub fn icmp_lists(&self) -> &[IcmpList];
    pub fn new(limits: ruleset::Limits, host: &Host) -> Plan;
    pub fn build_ruleset(&mut self, host: &Host, ruleset: &RulesetView<'_>);
    pub fn build_failsafe(&mut self, host: &Host, marker: &Marker);
    pub fn marker(&self) -> &Marker;
    pub fn policy(&self, chain: ChainName) -> Option<Policy>; // base chains
    pub fn rules(&self) -> &[PlanRule];   // batch order: CHAINS order, then rule order
    pub fn capacity(&self) -> usize;      // rules it can hold; never grows
}

pub struct Batch<'a> {
    pub plan: &'a Plan,
    pub sets: &'a [ruleset::SetDecl],       // empty for the failsafe
    pub elements: &'a [ruleset::SetElement],
}

pub enum ApplyFailure { Refused { errno: u16 }, Ambiguous,
    EventsLost { errno: u16 } }             // the event socket did not rejoin (U1)
pub struct QueryError { pub errno: u16 }    // 0 if there was none

pub enum Hook { Input, Output, Other(u32) }
pub struct BaseChain { pub hook: Hook, pub priority: i32, pub policy: Policy }
pub struct ObservedChain { pub name: String, pub base: Option<BaseChain>, pub rules: u32 }
pub struct ObservedSet { pub name: String, pub anonymous: bool, pub elements: u32 }
pub struct Observed {
    pub present: bool,
    pub table_flags: u32,
    pub chains: Vec<ObservedChain>,
    pub sets: Vec<ObservedSet>,          // elements: intervals, named sets only
    pub meta_comments: Vec<Vec<u8>>,     // userdata comment text of each rule in surma_meta, in kernel order
    pub inconsistent: bool,
}
impl Observed { pub fn new() -> Observed; } // absent, everything empty

pub struct Events {
    pub surma_touched: bool,
    pub foreign_chains_touched: bool,
    pub overrun: bool,
    pub generation: Option<u32>,
}

pub trait Kernel {
    fn generation(&mut self) -> Result<u32, QueryError>;
    fn probe(&mut self, batch: &Batch<'_>) -> Result<(), ApplyFailure>;
    fn apply(&mut self, batch: &Batch<'_>) -> Result<(), ApplyFailure>;
    fn read_table(&mut self, out: &mut Observed) -> Result<(), QueryError>;
    fn foreign_base_chains(&mut self) -> Result<u16, QueryError>;
    fn drain_events(&mut self) -> Result<Events, QueryError>;
}

pub enum Fatal { Ambiguous, Query { errno: u16 }, TargetMismatch,
    EventsLost { errno: u16 } }             // NoFailsafePolicy removed (R1)
pub enum InitError { Config(ConfigError), Query { errno: u16 }, Probe(ApplyFailure) }

pub struct NftBackend<K: Kernel> { /* private */ }
impl<K: Kernel> NftBackend<K> {
    pub fn new(host: Host, limits: ruleset::Limits, kernel: K) -> Result<Self, InitError>;
    pub fn service(&mut self, now: Millis, committed: Option<&RulesetView<'_>>);
    pub fn next_deadline(&self) -> Option<Millis>;
    pub fn ready(&self) -> bool;
    pub fn fatal(&self) -> Option<Fatal>;
    pub fn kernel(&self) -> &K;
    pub fn kernel_mut(&mut self) -> &mut K;
}
impl<K: Kernel> surma_ipc::Backend for NftBackend<K> { /* trait methods */ }

pub trait Socket {
    fn send(&mut self, datagram: &[u8]) -> Result<(), u16>;            // errno
    fn recv(&mut self, buf: &mut [u8], wait: bool) -> Result<Recv, u16>; // kernel-sent datagrams only
}
pub enum Recv { Data { len: usize, truncated: bool }, WouldBlock }

/// The socket that receives nf_tables events (U1). Errors are errnos.
pub trait EventSocket: Socket {
    /// Leaves the nf_tables group. Datagrams already queued stay queued.
    /// No effect if the socket is not in the group.
    fn leave(&mut self) -> Result<(), u16>;
    /// Joins the nf_tables group. No effect if the socket is in it.
    fn join(&mut self) -> Result<(), u16>;
}

pub struct AckCollector { /* private */ }
impl AckCollector {
    pub fn new(first_seq: u32, ack_seq: u32) -> AckCollector;
    pub fn feed(&mut self, datagram: &[u8]);
    pub fn feed_errno(&mut self, errno: u16);
    pub fn finish(self) -> Result<(), ApplyFailure>;
}
pub fn classify_events(datagram: &[u8], into: &mut Events);

pub fn max_batch_len(limits: ruleset::Limits, host: &Host) -> usize;
pub fn encode_batch(batch: &Batch<'_>, first_seq: u32, out: &mut Vec<u8>) -> Result<(), ApplyFailure>;

pub struct NetlinkKernel<C: Socket, E: EventSocket> { /* private */ }
impl<C: Socket, E: EventSocket> NetlinkKernel<C, E> {
    pub fn new(command: C, events: E, limits: ruleset::Limits, host: &Host) -> Self;
    pub fn event_socket(&self) -> &E;   // added by ADR 0004, D2
}
impl<C: Socket, E: EventSocket> Kernel for NetlinkKernel<C, E> {}
```

Every public enum and plain struct above derives `Clone, Debug, PartialEq,
Eq` (and `Copy` where its fields allow); `Plan`, `NftBackend`,
`NetlinkKernel` and `AckCollector` derive nothing that is not needed.
`String` and `Vec` are `alloc`'s.

Semantics the tests rely on, beyond spec §25 and §42:

- `NftBackend::new` calls, in order, `generation`, `probe` (once, with the
  probe batch, in ENFORCE), `read_table` (up to four times while the
  result is `inconsistent`), `foreign_base_chains`, and returns
  `InitError` if any fails; a read still inconsistent after the fourth
  attempt is `InitError::Query { errno: 0 }`. It makes no other kernel
  call. The view it starts with: an absent table is `Absent`; a table
  whose `meta_comments` is exactly one readable marker is `Present` (that
  marker's schema is `HELPER_SCHEMA`) or `SchemaOutdated` (another
  schema), with the marker's generation, digest and failsafe flag; any
  other present table is `SchemaOutdated` with generation 0, an all-zero
  digest and the failsafe inactive.
- Once `fatal()` is `Some`, for any `Fatal`, the backend makes no kernel
  call of any kind (assumption 63). The call that sets it makes none
  after setting it. Every later `service` returns at once, before the
  target check and `drain_events`, and changes nothing; every later
  `commit`, `failsafe_enter` and `failsafe_leave` returns `Err(ApplyError
  { errno: 0 })`, also where 90 or 95 would otherwise apply. `fatal()`
  keeps its first value. The semantics below are those of a backend that
  is not fatal.
- `commit`, `failsafe_enter` and `failsafe_leave` call `apply` exactly
  once, except where they refuse without a kernel call: while the backend is
  fatal (errno 0), `failsafe_enter` without a failsafe policy (95, R1), and
  a plan that overflowed its capacity (90, R8). `table`, `status` and
  `startup_complete` make no kernel call.
- A *read after a batch* becomes due with every return of `Kernel::apply`,
  `Ok` or `Err`, that leaves `fatal()` `None` (U1), from `commit`,
  `failsafe_enter`, `failsafe_leave` and a re-apply in `service`. It does
  not become due when `apply` was not called (errors 90 and 95), nor from
  `new`. The next `service` pass that drains events clears it.
- `service` calls `drain_events` once; `generation` once if a read after a
  batch is due, and never otherwise; `foreign_base_chains` once if that
  read is due or the events report `foreign_chains_touched` or `overrun`;
  `read_table` once (or up to four times while the result is
  `inconsistent`) if that read is due, the events report `surma_touched` or
  `overrun`, a waiting re-apply is due, or a repeat is due (next item); and
  `apply` at most once. `drain_events`
  comes first; `generation` sets `status().kernel_generation`; an `Err` of
  any of them is `Fatal::Query`.
- *Inconclusive reads* (V2). A read in `service` that is still `inconsistent`
  after the fourth `read_table` is inconclusive. It sets the time of the
  *repeat* to `now + 1000` of that pass, whatever caused the read and
  whether or not there is a target; a consistent read removes it. A pass
  whose `now` is at or after that time reads the table, and for that reason
  alone calls neither `generation` nor `foreign_base_chains`. An
  inconclusive read changes neither the view nor `drift_detected`.
- *Evidence and `drift_detected`* (V2). A pass whose events report
  `surma_touched` sets `status().drift_detected` to true before its read;
  `overrun` alone does not. A consistent read then sets it to whether the
  table differs from the target, or without a target from the table at
  startup; an accepted batch sets it to false; a refused batch leaves it.
  Without a target and without a table at startup it is always false. After
  a read, consistent or not, a pass re-applies exactly if there is a target,
  `drift_detected` is true, and neither the rate limit nor the backoff has
  time left. If one has, the re-apply waits until then, and the pass at that
  time decides in the same way.
- `next_deadline` is `None` while `fatal()` is `Some`;
  `Some(Millis(0))` while a read after a batch is due; otherwise the
  earlier of the time at which a re-apply waiting for the rate limit or the
  backoff may be sent and the time of the repeat, or the one that exists,
  or `None`. A refused re-apply therefore shows
  its backoff only after the next pass, which reads and finds the
  difference still there.
- `Kernel::apply` returning `EventsLost { errno }` sets `Fatal::EventsLost
  { errno }`; the trait method returns `Err(ApplyError { errno: 0 })`, as
  for `Ambiguous`.
- `NetlinkKernel::apply` (U1): a batch that cannot be encoded is `Refused`
  with no call on either socket. Otherwise `leave()` once, before `send`.
  If it fails with e, nothing is sent, `join()` is called once, and the
  result is `Refused { errno: e }`. Otherwise the batch is sent, the
  replies are read, and `join()` is called once after the last receive on
  the command socket, also when `send` failed. If `join()` fails with e the
  result is `EventsLost { errno: e }`, whatever the batch's outcome or the
  result of `leave()`. `join()` is never retried. `apply` neither reads nor
  drops queued events. No other method of `NetlinkKernel`, `new` and
  `probe` included, calls `leave` or `join`.
- The drift comparison matches chains and named sets by name, in any
  order; anonymous sets are compared by count only, whatever their names.
  A shared ICMP set is a named set whose `elements` is its number of types
  (U2). The number of anonymous sets is 4 for every target. A chain or set name the target does not have, or a missing one, is a
  difference.
- `classify_events` only ever sets fields: it never clears one, so calls
  accumulate. A datagram it cannot parse sets `overrun`, which makes the
  backend read everything, as for lost events.
- `AckCollector::finish` is `Refused` with the first negative error fed
  (its absolute value, or 0 above 65535) whenever one was fed; otherwise
  `Ok` exactly when one ack was fed, nothing else was fed, and no errno
  was fed; otherwise `Ambiguous`. An ack is an `NLMSG_ERROR` of at least
  16 + 20 bytes with error 0 whose own `nlmsg_seq` is `ack_seq` and whose
  echoed request header has the same `nlmsg_seq`. `nlmsg_pid` (outer and
  echoed) and `nlmsg_flags` are never checked (assumption 26). A negative
  error is a refusal whatever its seq, pid or echo.
- `Socket::recv` returns only datagrams sent by the kernel (source port
  ID 0); `surma-nlsock` discards others (assumption 26). Fakes in tests
  stand for the kernel.
- `service` first checks, while the target is a committed ruleset, that
  `committed` is `Some` with the target's generation and digest; otherwise
  it sets `Fatal::TargetMismatch` and makes no kernel call at all, not even
  `drain_events` (assumption 27).
- Without a target, `table().failsafe_active` is the failsafe flag of the
  last marker read (startup or a later read), false for an absent table or
  an unreadable marker; a read still inconsistent after four attempts
  changes nothing in the view (assumption 28).
- A startup table with `table_flags != 0` gets its view from its marker as
  any other, `status().drift_detected` is true from `new` on, and
  (assumption 31, R9): `ready()` stays false until `commit` returns `Ok`
  or `startup_complete` is called, never because of `failsafe_enter`,
  `failsafe_leave` or a re-apply, and once true it stays true;
  `status().protected` follows R2.
- `status().protected` (R2) is true exactly while `table().state` is
  `Present`, the accepted batch or consistent read that last set the
  view found table flags 0, and reads have not been inconclusive for 10 s
  since (below): true after any `Ok` from `commit`,
  `failsafe_enter` or `failsafe_leave` and after a successful re-apply;
  set from the read by every consistent read in `service` (false for an
  absent table, a table whose marker is unreadable or of another schema,
  or flags not 0); unchanged by a refused batch and by `startup_complete`.
  An inconclusive read leaves it unchanged, except that it becomes false
  when that read's pass has a `now` at least 10,000 ms after the `now` of
  the first inconclusive read since the last accepted batch or consistent
  read (V2). It then stays false until the next accepted batch or
  consistent read sets it.
- `failsafe_enter` on a backend whose `Host` has no failsafe policy (R1)
  returns `Err(ApplyError { errno: 95 })`, makes no kernel call, leaves
  `fatal()` `None` and changes nothing; later calls work as usual.
- The backend never passes an incomplete plan to `Kernel::apply` or
  `Kernel::probe` (R8). `commit`, `failsafe_enter` and `failsafe_leave`
  with a plan that overflowed its capacity return `Err(ApplyError { errno:
  90 })`, make no kernel call, leave `fatal()` `None` and change nothing;
  in `service` such a re-apply counts as refused (backoff); in `new` it is
  `InitError::Probe(ApplyFailure::Refused { errno: 90 })` and `probe` is
  not called. A plan overflows, for example, when `NftBackend::new` was
  given limits smaller than the ruleset later committed.
- The probe batch (R4) contains, among its plan rules, every `Expr`
  variant; `Addr` with a full-length and a shorter prefix; `Port` with
  `first == last` and with `first < last`; `IcmpType` with one type and
  with several; `IcmpTypeInSet`; `AddrInSet` for both families; and both `RejectTcpReset`
  and `RejectPortUnreachable`. Its `Batch` carries the probe ruleset's
  named sets and elements.
- `Marker::parse` returns `None` for any text longer than 112 bytes (R5).
- `NetlinkKernel::read_table` (R3, R7): the GETRULE and GETSET dump
  requests carry the table name as in "Read requests" above; objects of
  other families or tables in any dump are still ignored; a name (the
  attribute without its one terminating NUL) that is not valid UTF-8 or
  contains a NUL is recorded as exactly `"\u{FFFD}"`; no GETSETELEM is
  sent for an anonymous set or for a named set whose recorded name
  contains U+FFFD, and such a set's `elements` is 0; an error reply to any
  request between the two GETGENs gives `Ok` with `inconsistent == true`
  if the two GETGEN replies differ, and `Err(QueryError { errno })`
  otherwise, except that `ENOENT` in reply to GETTABLE is an absent table.
  Every other failure, a failed GETGEN included, is `Err` whether or not
  the generation changed (assumption 37). An error reply to either GETGEN
  gives `Err(QueryError { errno })` with that reply's errno, whatever
  happened between the two.
- `NetlinkKernel::read_table` records at most 64 chains, `max_sets +
  min(max_icmp_types / 2, max_rules) + 68` sets and 4 `meta_comments` (I5,
  U2). A rule counts in
  `rules` of the recorded chain whose name equals its `NFTA_RULE_CHAIN`;
  `meta_comments` holds, for each rule of `surma_meta` in dump order, the
  comment text (without its NUL) if the rule's userdata is exactly one
  type-0 TLV whose length byte equals the rest and whose text ends with a
  NUL, and an empty vector otherwise. A base chain's policy is `Drop` only
  for `NF_DROP` (0), and `Accept` for any other 4-byte value or none; hook 1
  is `Input`, hook 3 `Output`, any other `Other(n)`. A set is anonymous if
  `NFT_SET_ANONYMOUS` (1) is set in its flags; `elements` counts the
  elements without `NFT_SET_ELEM_INTERVAL_END`. A dump reply message whose
  `nlmsg_seq` is not the request's, a reply of an unexpected type, a
  truncated datagram, or no reply (the receive returns `WouldBlock`) is a
  failed read, `Err`; `NLM_F_DUMP_INTR` (0x10) on any dump message makes
  the read inconsistent.
- What `read_table` needs from the replies. Must be present:
  `NFTA_GEN_ID` in a GETGEN reply (for `generation` too),
  `NFTA_CHAIN_NAME`, `NFTA_RULE_CHAIN`, `NFTA_SET_NAME`, and the hook
  number and priority in an `NFTA_CHAIN_HOOK`. May be absent:
  `NFTA_TABLE_FLAGS`, `NFTA_SET_FLAGS` and `NFTA_SET_ELEM_FLAGS` (then 0),
  `NFTA_CHAIN_HOOK` (then not a base chain), `NFTA_CHAIN_POLICY` and
  `NFTA_RULE_USERDATA` (above), and `NFTA_SET_ELEM_LIST_ELEMENTS` (then no
  elements). The generation ID, hook number, priority, policy and the
  three flags are 4 bytes long where present; the policy is read only in a
  chain with a hook. A reply, or an object of `inet surma`, that breaks
  this is a failed read, `Err`, and so is one whose attributes, hook,
  element list or element are malformed, also for an object beyond the
  number recorded. Failing instead of assuming a value is this ADR's
  choice, as for `foreign_base_chains` below. How an attribute that the
  read uses is taken if it appears twice is left open (ADR 0003,
  assumption 41); the rest of this rule still holds.
- `NetlinkKernel::generation` sends GETGEN and returns `NFTA_GEN_ID`; an
  error reply is `Err(QueryError { errno })` with its errno. The errno of
  an error reply to any read request is the error's absolute value, or 0
  above 65535.
- `NetlinkKernel::foreign_base_chains` counts the chains of one
  `UNSPEC` chain dump that have `NFTA_CHAIN_HOOK` with hook 1 or 3, whose
  family is `inet` (1), `ip` (2) or `ip6` (10), and that are not of table
  `surma` in family `inet`; a dump marked interrupted is repeated, three
  dumps in all, and the last count is used (I6). An error reply to any of
  the dumps is `Err(QueryError { errno })` with its errno. Any other
  failure that would fail a dump of `read_table`, such as a reply of an
  unexpected type, is `Err`. So is a defect in any chain of a dump,
  whatever the chain's family, table or hook number: a malformed attribute
  stream; or, in a chain with one `NFTA_CHAIN_HOOK`, a hook that is
  malformed, lacks a hook number or a priority, or holds a single one that
  is not 4 bytes long. Failing on every such chain, also on one that would
  not be counted, is this ADR's choice: a reply that cannot be read in
  full is not trusted in part. Whether a defect in one copy of a hook,
  hook number or priority that appears twice fails the count is left open
  (ADR 0003, assumption 41).
- `Host::new` counts addresses and failsafe prefixes before removing
  duplicates; a failsafe prefix of length 0 is `BadPrefix`;
  `Some(vec![])` is accepted and the failsafe plan's `platform_in` is
  empty (assumptions 29, 30).
- `Marker::parse` returns `None` for any byte outside 0x20..=0x7E,
  including in appended fields of a later schema (assumption 32).

### `surma-nlsock`

`#![forbid(unsafe_code)]`, `[lints] workspace = true`, dependencies
`surma-nft` (path) and, on Linux only, `rustix` (D1: `=1.1.6`,
`default-features = false`, `features = ["net"]`). Its one
dev-dependency is `surma-ipc` (path, a workspace crate), so that its Tier 2
tests can name `surma_ipc` items (`RulesetView`, `Backend`,
`ruleset::decode`); dev-dependencies are not part of the helper binary.
On other operating systems the crate is empty.

`recv` receives with the sender's address and returns only datagrams whose
sender's port ID is 0 (the kernel); a datagram from any other sender is
discarded and the receive continues, at most 64 times per call (N5), and a
datagram without a netlink sender address is a receive error (`EPROTO`,
71). rustix 1.1.6's `recvfrom` returns the address (N7).

```rust
#[cfg(target_os = "linux")]
pub struct NetlinkSocket { /* private */ }
#[cfg(target_os = "linux")]
impl NetlinkSocket {
    /// NETLINK_NETFILTER, close-on-exec, bound to port 0 (the kernel
    /// assigns one), no groups. Blocking, 2-second receive timeout; send
    /// buffer sized and verified as in N4.
    pub fn command(send_buffer: usize) -> Result<NetlinkSocket, u16>;
    /// NETLINK_NETFILTER, close-on-exec, non-blocking, bound to port 0
    /// and joined to NFNLGRP_NFTABLES (7) through the bind's group mask.
    pub fn events() -> Result<NetlinkSocket, u16>;
    /// The kernel-assigned port ID (assumption 46).
    pub fn port_id(&self) -> Result<u32, u16>;
}
#[cfg(target_os = "linux")]
impl surma_nft::Socket for NetlinkSocket {}
/// Both by bind(2) with the socket's own port ID (U1). On a socket from
/// command() they return Err(95) and do nothing.
#[cfg(target_os = "linux")]
impl surma_nft::EventSocket for NetlinkSocket {}
// No std::os::fd::AsFd (N3). ADR 0004, D2 adds:
#[cfg(target_os = "linux")]
impl rustix::fd::AsFd for NetlinkSocket {}
```

`Socket::send` sends the datagram to the kernel (port 0, no groups) with
one `sendto`. `Socket::recv` behaves as N5 and assumptions 44 and 45 say;
it returns `Recv::Data { len, truncated }` with `len` the bytes written
to `buf` and `truncated` true when the datagram was longer than `buf`;
`EAGAIN` is `Recv::WouldBlock`; any other error is its errno, `ENOBUFS`
included (the codec treats it as lost replies or events). Errors are
rustix's `Errno` as a positive number, or 0 if it does not fit in `u16`.

## Sources

- Linux v5.15, `net/netfilter/nfnetlink.c`, `nfnetlink_rcv_batch`,
  `nfnl_err_add`, `nfnl_err_deliver`:
  https://raw.githubusercontent.com/torvalds/linux/v5.15/net/netfilter/nfnetlink.c
  — read through a summarizing fetch, not quoted in full. Taken from it:
  the batch is processed in the sender's context; processing continues
  after an error; any error, and a failed commit, aborts the transaction;
  acks requested with `NLM_F_ACK` and all errors are delivered after the
  commit or abort; a batch without `BATCH_END` is aborted after
  validation; a module autoload replays the batch.
- Linux v5.15, `net/netlink/af_netlink.c`:
  https://raw.githubusercontent.com/torvalds/linux/v5.15/net/netlink/af_netlink.c
  — read through fetches that quoted short excerpts. Taken from it:
  `netlink_ack()` builds the reply with
  `__nlmsg_put(skb, NETLINK_CB(in_skb).portid, nlh->nlmsg_seq, NLMSG_ERROR, ...)`;
  `netlink_sendmsg()` sets `NETLINK_CB(skb).portid = nlk->portid` (so the
  reply's `nlmsg_pid` is the requester's port ID); `netlink_bind()` with
  `nl_pid` 0 autobinds, starting from `task_tgid_vnr(current)`;
  `netlink_recvmsg()` reports the sender's `NETLINK_CB(skb).portid` as the
  source `nl_pid`; sending to another socket or a group needs
  `NL_CFG_F_NONROOT_SEND` or `CAP_NET_ADMIN` (`netlink_allowed`); a reply
  that does not fit the receive buffer is dropped and sets `ENOBUFS`
  (`netlink_attachskb`, `netlink_overrun`).
- Linux v5.14, `net/netlink/af_netlink.c`:
  https://raw.githubusercontent.com/torvalds/linux/v5.14/net/netlink/af_netlink.c
  — the same `__nlmsg_put` call in `netlink_ack()`; an acknowledgement
  (error 0) echoes only the request header and sets `NLM_F_CAPPED`. RHEL
  9's own kernel source was not checked.
- Linux v5.15, `include/uapi/linux/netfilter/nf_tables.h`:
  https://raw.githubusercontent.com/torvalds/linux/v5.15/include/uapi/linux/netfilter/nf_tables.h
  — message numbers, attribute 1 of every message type being the table
  name, set flags, meta keys, payload bases, reject types,
  `NFT_USERDATA_MAXLEN` 256, `NFT_TABLE_F_OWNER`.
- Linux v5.15, `include/uapi/linux/netfilter/nfnetlink.h`:
  https://raw.githubusercontent.com/torvalds/linux/v5.15/include/uapi/linux/netfilter/nfnetlink.h
  — `NFNLGRP_NFTABLES` 7, `NFNL_SUBSYS_NFTABLES` 10, the batch messages,
  `nfgenmsg`.
- Linux v5.15 and v5.14, `net/netfilter/nf_tables_api.c` (revision R3,
  read 2026-12-13):
  https://raw.githubusercontent.com/torvalds/linux/v5.15/net/netfilter/nf_tables_api.c,
  https://raw.githubusercontent.com/torvalds/linux/v5.14/net/netfilter/nf_tables_api.c
  — read through summarizing fetches that quoted short excerpts, not the
  full text. Taken from it, for both versions: `nf_tables_dump_rules_start`
  allocates a filter when `nla[NFTA_RULE_TABLE] || nla[NFTA_RULE_CHAIN]`;
  `nf_tables_dump_rules` skips a table when
  `ctx && ctx->table && strcmp(ctx->table, table->name) != 0`, and
  `nf_tables_getrule` starts the dump without looking the table up (no
  error for a missing table); `nf_tables_getset` calls
  `nft_table_lookup(net, nla[NFTA_SET_TABLE], ...)` when the attribute is
  present, before its `NLM_F_DUMP` branch, and returns the lookup's error;
  `nf_tables_dump_sets` skips with `if (ctx->table && ctx->table != table)`;
  `nf_tables_dump_chains` filters only with
  `if (family != NFPROTO_UNSPEC && family != table->family)`. For v5.15
  also: `nf_tables_getsetelem` looks up the table from
  `NFTA_SET_ELEM_LIST_TABLE` and the set from `NFTA_SET_ELEM_LIST_SET`
  before dumping and returns the lookup's error.
- Linux v5.15, `include/uapi/linux/netfilter/nf_tables.h` (the expression
  attribute numbers of "Netlink encoding", re-read 2026-12-13 through a
  fetch that listed the enumerator values).
- crates.io API (versions, checksums, dates, licenses, dependencies) for
  rustix, linux-raw-sys, bitflags, nftnl, nftnl-sys, mnl, nix, libc,
  rustables, e.g. https://crates.io/api/v1/crates/rustix/versions and
  https://crates.io/api/v1/crates/rustix/1.1.6/dependencies.
- rustix 1.1.6 `src/net/sockopt.rs` and the docs.rs page of
  `rustix::net::netlink`:
  https://raw.githubusercontent.com/bytecodealliance/rustix/v1.1.6/src/net/sockopt.rs,
  https://docs.rs/rustix/1.1.6/rustix/net/netlink/index.html
  — the forced buffer sizes exist; `NETLINK_CAP_ACK` and
  `NETLINK_ADD_MEMBERSHIP` do not; `SocketAddrNetlink` and `NETFILTER`
  exist behind the `net` feature.
- Revisions N1-N7 (read 2026-12-13, through fetches that quoted short
  excerpts):
  Linux v5.15 `net/core/sock.c`
  (https://raw.githubusercontent.com/torvalds/linux/v5.15/net/core/sock.c):
  `SO_SNDBUFFORCE` and `SO_RCVBUFFORCE` require `capable(CAP_NET_ADMIN)`;
  `SO_SNDBUF` caps the value at `sysctl_wmem_max`; both store twice the
  value. Linux v5.15 `net/netlink/af_netlink.c` (URL above):
  `netlink_sendmsg()` refuses `len > sk->sk_sndbuf - 32` with `EMSGSIZE`
  and needs `netlink_allowed()` (`ns_capable` of the network namespace's
  owner) to send to a port or group; `netlink_recvmsg()` returns the full
  length with `MSG_TRUNC` and fills `nl_family`, `nl_pid` (the sender's
  port ID) and `msg_namelen = sizeof(*addr)`. rustix 1.1.6
  `src/backend/linux_raw/net/syscalls.rs` (`recvfrom`, `recvmsg` return
  `addr.into_any_option()`), `src/net/socket_addr_any.rs` (`None` only for
  length 0), `src/backend/linux_raw/net/read_sockaddr.rs`
  (`read_sockaddr_netlink` returns `AFNOSUPPORT` for another family and
  asserts the length), `src/net/types.rs` (`SocketAddrNetlink`),
  `src/lib.rs` and `src/maybe_polyfill/no_std/os/fd/mod.rs` (the `no_std`
  fd types), and `Cargo.toml` (`std = ["bitflags/std", "alloc", ...]`), all
  under https://raw.githubusercontent.com/bytecodealliance/rustix/v1.1.6/;
  docs.rs pages of `recvfrom`, `recvmsg`, `SocketAddrAny`,
  `SocketAddrNetlink`, `sockopt` (`set_socket_send_buffer_size_force`,
  `set_socket_recv_buffer_size_force`, `set_socket_timeout`) and
  `rustix::net::netlink` (`NETFILTER`) at
  https://docs.rs/rustix/1.1.6/. crates.io API for the dependencies of
  rustix 1.1.6, errno 0.3.15, windows-sys 0.61.2 and windows-link 0.2.1, and
  the versions of errno, windows-sys and windows-link. The Cargo reference,
  https://doc.rust-lang.org/cargo/reference/resolver.html ("resolved as-if
  all platforms are enabled"). The `nft(8)` manual page of Ubuntu 24.04,
  https://manpages.ubuntu.com/manpages/noble/en/man8/nft.8.html (`get
  element` returns the containing interval; `--stateless`).
- Revisions T1-T8 (read 2026-12-13, through summarizing fetches that
  quoted short excerpts, not the full text). Linux v5.15 and v6.8
  `net/netfilter/nf_tables_api.c`
  (https://raw.githubusercontent.com/torvalds/linux/v5.15/net/netfilter/nf_tables_api.c,
  https://raw.githubusercontent.com/torvalds/linux/v6.8/net/netfilter/nf_tables_api.c):
  the binding walk covers the whole commit list in both versions;
  `nf_tables_bind_set` calls it; `nft_add_set_elem` allocates one
  transaction per element; `nf_tables_commit` calls a notify function for
  each NEWSETELEM, NEWSET, NEWRULE and DELRULE transaction, and
  `nft_commit_notify` merges the queued messages after that loop, with no
  cap; `nf_tables_setelem_notify` returns early only without a listener
  and without `NLM_F_ECHO`, and otherwise calls
  `nlmsg_new(NLMSG_GOODSIZE, GFP_KERNEL)`; `nft_trans_alloc` uses
  `GFP_KERNEL`; v6.8 uses `GFP_KERNEL_ACCOUNT` for rules and elements. In
  both, `nft_set_lookup_byid` walks the commit list and is the fallback
  after the name. For v5.15 only: `nft_expr_type_get` ends in `ENOENT` for
  an expression no module provides; `nft_flush_table` queues one deletion per rule
  and per set, none per element; `nft_table_lookup` returns `EPERM` for a
  table owned by another port; the owner flag cannot be added to an
  existing table; `nft_flush` skips tables owned by another port; an owned
  table is released when its owner's socket closes. Linux v6.8
  `include/linux/netlink.h` (`NLMSG_GOODSIZE` is
  `SKB_WITH_OVERHEAD(PAGE_SIZE)` below 8 KiB pages),
  `include/net/netlink.h` (`nlmsg_new` adds the message header),
  `include/linux/skbuff.h` and `net/core/skbuff.c` (`kmalloc_reserve` adds
  the overhead back, rounds up and sets `__GFP_NOMEMALLOC |
  __GFP_NOWARN`): the 8 KiB figure follows from these, and T4 measured it.
  Linux v5.15 `include/linux/netlink.h` (the same `NLMSG_GOODSIZE`) and
  `net/core/skbuff.c` (`__alloc_skb` adds the overhead, `kmalloc_reserve`
  sets the same flags). Linux v5.15 and
  v6.8 `net/netfilter/nft_limit.c`: a packet limit with burst 0 becomes 5,
  and the dump always carries the burst. Linux v5.15
  `net/netlink/af_netlink.c`: a second `bind()` with the socket's own port
  ID and no groups leaves the group (T3 A); `netlink_rcv_skb` skips types
  below `NLMSG_MIN_TYPE`. Linux v5.15 `net/core/sock.c`: the forced send
  buffer is capped at `INT_MAX / 2` before it is doubled. rustix 1.1.6
  `src/backend/linux_raw/net/sockopt.rs`: the size is converted to `c_int`.
  Lima's `templates/default.yaml` and https://snapshot.ubuntu.com/ for the
  keys and options used in `docs/development.md`.
- Revisions U1-U5 (read 2026-12-13, through summarizing fetches that quoted
  excerpts or described the code, not the full text). Linux v5.15 and v6.8
  `net/netlink/af_netlink.c`
  (https://raw.githubusercontent.com/torvalds/linux/v5.15/net/netlink/af_netlink.c,
  https://raw.githubusercontent.com/torvalds/linux/v6.8/net/netlink/af_netlink.c):
  `netlink_has_listeners` tests the mask in `nl_table[protocol]`, one for
  the whole host, and `netlink_update_listeners` builds it from every bound
  socket with no namespace check (both versions). `netlink_bind` on a bound
  socket returns `EINVAL` if the port ID differs, and with the same port ID
  and an empty mask clears the subscriptions and returns 0 (v6.8; v5.15
  under T1-T8 above); it does not touch the receive queue (v5.15); joining a
  group needs `netlink_allowed`, which checks `CAP_NET_ADMIN` in the user
  namespace that owns the network namespace (v5.15). Linux v5.15
  `net/netfilter/nf_tables_api.c`: `nft_set_lookup` finds a set by walking
  the table's list and comparing names; adding or deleting elements of a
  constant set that a rule uses, and deleting a set in use, are `EBUSY`; a
  named set may be bound by many rules; `nft_set_trans_bind` returns at
  once for a set that is not anonymous; `nf_tables_commit` queues its
  notifications before it releases the commit lock; `__nf_tables_abort`
  sends none.
- Revision V2 (read 2026-12-14, through summarizing fetches that quoted
  excerpts, not the full text). Linux v5.15 and v6.8
  `net/netfilter/nf_tables_api.c` (URLs above): the generation, `base_seq`,
  is a field of the per-network-namespace `struct nftables_pernet`;
  `nf_tables_commit` raises it for every commit that is not empty and
  passes validation, without looking at the table. For v5.15 also:
  `nf_tables_fill_gen_info` reports it as `NFTA_GEN_ID`, and
  `nf_tables_abort` does not change it.
- Revision T5 of 2026-12-16 (read that day, through summarizing fetches
  that quoted short excerpts, not the full text). Linux v6.8
  `net/core/sysctl_net_core.c`
  (https://raw.githubusercontent.com/torvalds/linux/v6.8/net/core/sysctl_net_core.c):
  `rmem_default` is in `net_core_table` with `.data =
  &sysctl_rmem_default`; `sysctl_core_init` registers that table with
  `register_net_sysctl(&init_net, "net/core", net_core_table)` only;
  `netns_core_table`, registered for every namespace by
  `sysctl_core_net_init`, holds `rps_default_mask`, `somaxconn`,
  `optmem_max` and `txrehash`. Linux v6.10, the same file
  (https://raw.githubusercontent.com/torvalds/linux/v6.10/net/core/sysctl_net_core.c):
  the same placement. Linux v6.11, the same file
  (https://raw.githubusercontent.com/torvalds/linux/v6.11/net/core/sysctl_net_core.c):
  `rmem_default` is in `netns_core_table`, still with `.data =
  &sysctl_rmem_default`, under the comment "sysctl_core_net_init() will set
  the values after this to readonly in network namespaces"; for a namespace
  other than `init_net` the loop that moves `.data` to the namespace stops
  at `&sysctl_wmem_max`, and the entries from there on get `mode &=
  ~0222`. The current mainline file
  (https://raw.githubusercontent.com/torvalds/linux/master/net/core/sysctl_net_core.c):
  the same, with `.data = &sysctl_rmem_default`. The commit:
  https://github.com/torvalds/linux/commit/19249c0724f2 ("The following
  sysctl are global and can't be read from a netns ... Make the following
  sysctl parameters available readonly from within a network namespace").
  Linux v6.8 `net/core/sock.c`
  (https://raw.githubusercontent.com/torvalds/linux/v6.8/net/core/sock.c):
  `__u32 sysctl_rmem_default __read_mostly = SK_RMEM_MAX;` and, in
  `sock_init_data_uid`, `sk->sk_rcvbuf = READ_ONCE(sysctl_rmem_default);`;
  the current mainline `net/core/sock.c` the same line, with the
  initializer `SK_RMEM_DEFAULT`, which the mainline `include/net/sock.h`
  (https://raw.githubusercontent.com/torvalds/linux/master/include/net/sock.h)
  defines as `_SK_MEM_OVERHEAD * _SK_MEM_PACKETS`, under a comment that the
  `struct sk_buff` overhead "is non-constant across platforms". Linux v6.8
  `net/netlink/af_netlink.c` (URL above, at v6.8): `__netlink_create`
  calls `sock_init_data(sock, sk)`; `netlink_broadcast_deliver` delivers
  only while `atomic_read(&sk->sk_rmem_alloc) <= sk->sk_rcvbuf`;
  `netlink_overrun` sets `sk_err` to `ENOBUFS` unless the socket asked for
  `NETLINK_NO_ENOBUFS`. The runner image's own settings,
  https://raw.githubusercontent.com/actions/runner-images/main/images/ubuntu/scripts/build/configure-environment.sh:
  its sysctl file sets `vm.max_map_count` (Ubuntu 22 only),
  `fs.inotify.max_user_watches`, `fs.inotify.max_user_instances` and
  `vm.mmap_rnd_bits`, and nothing under `net.core`; I did not search the
  rest of the image's scripts.
- The first successful run of the Tier 2 job on a GitHub runner (D4, N1,
  T5): CI run 49877931120, job 153705422721, commit cead589, 2026-12-16.
  These are the session's reading of the job log; the architect did not
  see the log. Runner image `ubuntu-24.04`, image version 20261129.29.1,
  region eastus2, runner version 2.338.2. `uname -r` printed
  `7.0.0-1020-azure`; the machine is x86_64 (the toolchain installed was
  `1.98.1-x86_64-unknown-linux-gnu`). `net.core.rmem_default` printed as
  1048576 before the step set it, and read back 212992 after `sudo sysctl
  -w`. `sudo modprobe -a nf_tables nf_log_syslog` succeeded. `sudo unshare
  -n cat /proc/self/net/dev` listed only `lo`. apt upgraded `nftables` and
  `libnftables1` from 1.0.9-1ubuntu0.1, preinstalled on the image, to
  1.0.9-1ubuntu0.2, and reported `libnftnl11` "already the newest version
  (1.2.6-2build1)". `rustup toolchain install` installed 1.98.1 and the
  version check passed; `cargo` found it under `sudo unshare -n ...
  setpriv ... env "PATH=$PATH" "HOME=$HOME"`. With `--include-ignored`, 56
  tests ran: 56 passed, 0 failed, 0 ignored (`apply` 12, `failsafe` 8,
  `limits` 3 in 12.70 s, `self_heal` 14, `sockets` 19); `self_heal`
  includes `a_change_lost_in_an_event_overflow_is_found_by_a_full_read`.
  The test build took 14.31 s, the whole job 58 s.
- Ubuntu's restriction of unprivileged user namespaces, secondhand:
  https://github.com/actions/runner-images/issues/10443 and
  https://discourse.ubuntu.com/t/understanding-apparmor-user-namespace-restriction/58007
  — I found no GitHub statement of the runner image's current setting.
- `NFT_TABLE_F_PERSIST`, secondhand (patch discussion):
  https://patchwork.kernel.org/project/netdevbpf/patch/20240129145807.8773-3-fw@strlen.de
  — the flag exists from 2024; I did not establish the release.

## Not verified

- Whether the kernel delivers every reply of a batch before `sendmsg()`
  returns in all cases (the design depends on it; Tier 2 tests it).
- That a batch without `BATCH_END` reports validation errors on 5.14 and
  5.15 kernels (the probe depends on it).
- That the kernel autoloads nf_tables expression modules from inside an
  unprivileged user namespace.
- The nft datatype numbers for `icmp_type`/`icmpv6_type` set keys and the
  128-byte comment limit of `nft` (libnftnl `NFTNL_UDATA_COMMENT_MAXLEN`).
- Why GitHub's `ubuntu-24.04` runner has `net.core.rmem_default` at
  1048576: whether its Azure kernel computes that default or something on
  the image sets it (T5). Its value, its kernel and that it meets the
  preconditions of T5 and has `setpriv` were moved to Sources on
  2026-12-16.
- That 5,000 chains overflow a receive buffer of 212992 bytes on every
  kernel CI may use. It was seen on Linux 6.8 in the virtual machine and,
  on 2026-12-16, on the runner's `7.0.0-1020-azure` (T5); a later runner
  image may bring another kernel.
- The source of `nft` 1.0.9's listing of a `limit` (T1): neither
  netfilter.org nor the Debian source site served it. The evidence is the
  listing it printed.
- That the out-of-memory failure of T2 happened during the commit; the
  calculated figures of T2 and T3; any measurement on Linux 5.15 or on
  x86_64; the size of one notification on v5.15 (`include/net/netlink.h`
  and `include/linux/skbuff.h` could not be fetched at that version; what
  was read there, `NLMSG_GOODSIZE` and `__alloc_skb()`, matches v6.8); and
  whether kernels after 6.8 behave differently.
- The cost at the limits on x86_64, on Linux 5.14 and 5.15, and on a host
  with little memory. V1 measured it once, on arm64 with Linux 6.8 and 6
  GiB. On 2026-12-16 the worst-case tests passed on x86_64 with Linux 7.0
  on a GitHub runner, but the job measures neither time nor memory (D4).
  Since 2026-12-28 the memory on Linux 5.15, on arm64, is measured, but not
  the times (V1, note of that day).
- The scenario of V2 on a real kernel: how often another tool's commits make
  four reads in a row inconsistent was not measured.
- That leaving the group takes effect before the batch is sent, on 5.15.
  The `bind()` is synchronous in the source; a Tier 2 test shows the
  effect on the kernel it runs on.
- RHEL 9's kernel for T2 and T3. Red Hat backports nf_tables changes, so
  upstream v5.14 or v5.15 does not settle it.
- The `netlink_ack()` of RHEL 9's kernel (upstream v5.14 was checked).
- The amount of `unsafe` code in every crate under D1; audits (for
  example cargo-vet records) for rustix; the current RustSec status of the
  crates (`cargo deny` checks it in CI).
- How `nft` 1.0.x prints every expression; the Tier 2 golden settles it.
- RHEL 9's own `nf_tables_api.c` (R3; upstream v5.14 was read), and
  whether kernels after the baseline filter chain dumps by table.
- nftables' `datatype.h` could not be fetched on 2026-12-13 (the
  netfilter.org git web asks for JavaScript); `icmp_type` 14 and
  `icmpv6_type` 29 are still unconfirmed, as before.
- Whether the kernel charges a netlink batch's buffer and the nf_tables
  objects it creates to the unit's memory cgroup (R6, spec §40); the §44
  resource measurement settles what `MemoryMax=` must allow. *Note of
  2026-12-28:* the unit is measured on Linux 6.8 and 5.15 (V1, note of that
  day). After the largest ruleset was replaced, the unit was charged 13.4 MiB
  of kernel memory on 6.8 and 0.6 MiB (slab) on 5.15. Still open: how much of
  that is the batch's buffer and how much the objects, and why the two kernels
  differ.
