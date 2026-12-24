# ADR 0003: Fuzzing the Firewall Helper's input parsers

- Status: Proposed
- Date: 2026-12-16
- Affected by ADR 0005 (two services), noted on 2026-12-23. The text below
  describes the targets as they are. With issue #29:
  - the IPC target also ends and restarts the connection between messages,
    and checks that the committed ruleset stays and nothing of the session
    does. This change is made, and D4 describes it;
  - `host-id` is created by root and read by the helper from
    `/etc/surma/identity/`, so no unprivileged user can write it any more.
    The `agent_inputs` target stays, and stays required before the first
    release;
  - `agent.conf` is divided into `surma.conf`, `agent.conf` and `helper.conf`
    (ADR 0005, D2 and U13), each with a parser of its own. The line grammar
    does not change. This change is made, with step 2a of ADR 0005's
    "Implementation steps", and D4 describes it.
- Scope: Milestone 1a; the fuzz targets that
  `docs/linux-agent-security-spec.md` §57 step 2 and §44 "Test harness"
  call for, and that ADR 0001 (Consequences) deferred until a pinned
  nightly was approved. Closes the "Rust fuzzing" entry under *Disabled CI
  coverage* in `CLAUDE.md`. It also covers the nftables codec's decoders
  of kernel replies, which ADR 0002 (open item 8) named as candidates, and,
  since 2026-12-23, the parsers of the agent's bootstrap inputs and saved
  ruleset (ADR 0004, D15).
- Spec sections: §16-§24 (what the IPC and ruleset targets check); §25,
  §27 and §42 (what the nftables targets check); §9, §20 and §42 Reboots
  (what the agent targets check); this ADR changes the
  fuzzing bullet of §44 "Test harness". Its third round clarified §19
  (Order of checks) and §23 (Staging order): the staging order is checked
  before the §20 checks on a record.
- Builds on: the user's approval of 2026-12-01 of the toolchain, the
  crates and their versions, the absence of cargo-fuzz, the separate
  workspace, the minimum set of targets and the CI requirements listed
  under Context; ADR 0001 (the IPC wire format and the `Backend` contract);
  ADR 0002 (the limits of §20, including `MAX_ICMP_TYPES`; for the
  nftables targets, its "Netlink encoding", "Read requests" and "Public
  API for tests"); the user's approval of follow-up F7, targets for the
  nftables codec's decoders, relayed to the architect by the session on
  2026-12-17; the user's approval of 2026-12-22 of a nightly fuzz run
  with about 30 minutes of fuzzing (D7, assumption 50); ADR 0004 (D4, the
  grammars and limits of the agent's inputs) and the user's acceptance of
  its decision U5 on 2026-12-22, which made `agent_inputs` and
  `saved_ruleset` a unit of their own.
- Implemented by: `agent/fuzz/` (new); the `fuzz` job in
  `.github/workflows/ci.yml`; the `[bans]` deny list in `agent/deny.toml`
  (assumption 39).

## Context

`surma-ipc` (the IPC parser and session state machine) and `surma-ruleset`
(the ruleset decoder, record validator and signature verification) parse
input that crosses the Firewall Helper's trust boundary (§16, SO-5). Until
now only the Go decoder was fuzzed; a deterministic robustness test stood in
for a Rust fuzz target (ADR 0001, Consequences), and ADR 0002 (open item 8)
named the nftables codec's decoders of kernel replies as candidates once
Rust fuzzing is on. The user later approved targets for them (follow-up
F7). `surma-nft` decodes acknowledgements, change notifications and dump
replies that the kernel sends to the Firewall Helper, and the table
marker, which another tool in the network namespace can change (§42).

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
  tool `surma-fuzz-corpus`. It depends only on `surma-agent-core`,
  `surma-ipc`, `surma-nft` and `surma-ruleset`, by path, and uses only
  their public APIs. For the
  nftables targets it implements `surma-nft`'s `Socket` and `EventSocket`
  traits with fakes that stand for the kernel (D4, assumption 43).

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
names in `vectors.txt` through §17's table, not through the crate. It also
checks once that `surma_nft::HELPER_SCHEMA` is 1, the current schema of
§25. Where an
expected result follows from the input bytes and the spec, the harness
computes it from them instead of taking it from the crate under test. Every
target also fails on a panic, an AddressSanitizer report, a debug assertion
or an arithmetic overflow. So that the last two cannot be lost without
notice, the harness checks them once per process, before its first input:
a `debug_assert!` of a false condition and an overflowing `u8` addition
must each panic. It catches both panics with the panic hook silenced, puts
the hook back, and then prints this line to standard error:

`surma-fuzz-harness: self-check passed: debug assertions and overflow checks are on`

If either probe does not panic, it panics with
`harness: self-check: debug assertions are off` or
`harness: self-check: overflow checks are off` before any input runs. The
check has no conditional compilation of its own and reads no environment
variable (assumption 20).

| Target | API | Oracles |
|---|---|---|
| `ruleset_decode` | `decode` | Fewer than 46 bytes is `truncated` at the header. The header checks of §19, predicted from the header's bytes in their order (format version 1, no required feature bit, host ID not zero, generation not zero, mode 1 or 2): the first that fails is the result, and if none fails the result is none of them. Header counts: decoding with limits equal to them gives the identical result; one less in any non-zero count gives `limit_exceeded`, unless a header check failed, in which case the result is unchanged. ICMP types in lists (§20, Limits), counted from the raw records: decoding fails no later than the first rule that takes the sum above the limit; `limit_exceeded` at a rule occurs only at exactly that rule; because the sum is the last check of a record, the result equals that of decoding with the limit lifted, except that it is `limit_exceeded` at that rule when the lifted decode passes it; and an accepted ruleset whose sum is T decodes identically with a limit of T and, if T > 0, fails with `limit_exceeded` at its last counted rule with T-1. On `Ok`: re-encoding the value gives exactly the input (§20 "exactly one encoding"); `digest` agrees; and every rule of §20 holds on the accepted value, restated independently. |
| `ruleset_verify` | `verify`, `verify_digest` | `verify` equals `verify_digest` over `digest` and byte 35. No keys gives `unknown_key`; a known key with a signature that is not 64 bytes gives `bad_signature`. `Ok` only for a pair that `vectors.txt` lists as `verify ok` (no forgery, no malleability). |
| `ruleset_validator` | `Validator` | The staging order of §23, predicted from the sequence of record kinds and the counts in the accepted header's bytes: a record before the header, a second header, a set after n_sets sets or after any element or rule, an element before n_sets sets, after n_elements elements or after any rule, and a rule before n_sets sets, before n_elements elements or after n_rules rules are `unexpected_record`, whatever their contents; no other record is. The first header's result is predicted from its bytes as for `ruleset_decode`, with `limit_exceeded` for counts above the limits. If every record was accepted, `finish` is `bad_length` exactly when fewer records were staged than announced, succeeds exactly when `decode` accepts the same bytes, and on success the two agree on header, digest and records. |
| `ipc_frame` | `Machine::handle` | One message in one of four prepared states (no session; idle; staging; idle with `minimal` committed). The model below. |
| `ipc_session` | `Machine::handle`, `Machine::disconnect` | A sequence of messages, with table changes by "other tools", refused batches and ended connections between them. The model below. |
| `nft_acks` | `AckCollector` | A batch's first and acknowledged sequence numbers, then datagrams and receive errors. Each datagram is split into messages (assumption 40). An `NLMSG_ERROR` (2) with at least 20 body bytes is a reply: a negative error is a refusal, with its absolute value as errno, or 0 above 65535; error 0 whose `nlmsg_seq` and echoed sequence number (body offset 12) both equal the acknowledged one is the acknowledgement. Every other message, a framing defect (which ends the datagram), an empty datagram and a receive error is something else. `finish` is `Refused` with the first refusal's errno if there was one; else `Ok` exactly when there was one acknowledgement and nothing else; else `Ambiguous`; never `EventsLost` (§25 Outcome of a batch; ADR 0002, Public API for tests). |
| `nft_events` | `classify_events`, `NetlinkKernel::drain_events` | Initial `Events`, then datagrams, truncated datagrams, receive errors and empty receives. Each datagram is classified from the initial value, and the same items are drained through a fake event socket. A message of a subsystem other than nf_tables (10), with a body under 4 bytes or with malformed attributes is lost events (`overrun`). `NEWGEN` (15) sets `generation` from a 4-byte `NFTA_GEN_ID`, the last one winning, and is lost events without one. Any other message without a table name (attribute 1) is lost events; family `inet` (1) with table `surma` sets `surma_touched`; otherwise `NEWTABLE`, `DELTABLE`, `NEWCHAIN` and `DELCHAIN` (0, 2, 3, 5) set `foreign_chains_touched`. A framing defect is lost events and ends the datagram; an empty datagram is lost events. No field is ever cleared. Draining, a truncated datagram and `ENOBUFS` (105) are lost events, another receive error is `Err` with its errno, and `WouldBlock` ends the pass with `Ok`; the command socket, `leave` and `join` are not used (§27; §42 Changes by other tools; ADR 0002, Public API for tests). |
| `nft_marker` | `Marker::parse`, `Marker::encode` | The input is the text. `parse` gives a marker exactly when the text has §25's form: at most 112 bytes, each 0x20 to 0x7E; `surma1 g=<G> s=<S> m=<e|a> f=<0|1> d=<D>` with `G` and `S` decimal without leading zeros, `G` at most 2^64-1, `S` from 1 to 65535 (assumption 49), `D` 64 lowercase hex digits; nothing appended when `S` is 1, and otherwise nothing or text that starts with a space. Its fields are the text's, and `encode` gives the text without what was appended. |
| `nft_read` | `NetlinkKernel::read_table`, `generation`, `foreign_base_chains` | One operation over a scripted command socket. The model below. |
| `agent_inputs` | `parse_surma_conf`, `parse_agent_conf`, `parse_helper_conf`, `parse_failsafe_conf`, `parse_key_name`, `parse_key_file`, `parse_host_id` | One input goes to one parser. The checks below. |
| `saved_ruleset` | `SavedRuleset::new`, `generation`, `message_count`, `message` | One saved file. The checks below. |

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
- after an ended connection (bit 0x20 of a frame's `ctl`, handled before the
  frame's table event and message): the state is NO_SESSION, the last request
  ID is 0, and the committed ruleset and the buffers' capacities are as
  before. That the session ID and the staged ruleset are gone, and that an
  accepted `STARTUP_COMPLETE` is not forgotten, shows in the answers to the
  messages that follow;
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

The nftables targets drive `surma-nft` through its public API only.
`nft_events` and `nft_read` build `NetlinkKernel` over fakes of `Socket`
and `EventSocket` that stand for the kernel and record every call
(assumption 43). Their oracles read netlink as the kernel writes it
(assumption 40). They take message types, attribute types, flags,
families and errnos from the UAPI headers (Sources) and ADR 0002
("Netlink encoding", "Read requests"). They restate the rules of §25
(Outcome of a batch, Reading the table), §42 (Changes by other tools) and
ADR 0002 ("Public API for tests") without calling the crate's parsers.

The `nft_read` model walks the recorded calls. It checks every request
against ADR 0002's "Read requests": one message per datagram; its type,
flags, family and attributes; `nlmsg_pid` 0; `nfgenmsg` version 0 and
resource ID 0; and a sequence number that no earlier request used. Every
receive on the command socket must wait (§27), and the event socket is
never used. `read_table` must send GETGEN; GETTABLE; the chain, rule and
set dumps, once each, in any order; after the set dump, one GETSETELEM
dump for each recorded set that is not anonymous and whose name does not
contain U+FFFD; and GETGEN again. After a failed request only the last
GETGEN follows, and after a failed first GETGEN nothing does.

A get's reply is one datagram holding one message; a dump's reply runs up
to an `NLMSG_DONE` or an `NLMSG_ERROR`. Every message must carry its
request's sequence number. An `NLMSG_ERROR` with a negative error, and an
`NLMSG_DONE` with one, is an error reply, whatever follows the error in
its body. Any other `NLMSG_ERROR`, one too short to hold an error
included, a message of another type than the expected one, a truncated or
empty datagram, a receive or send error and `WouldBlock` are failures
(ADR 0002, assumption 37 and Public API for tests). `NLM_F_DUMP_INTR` on
any dump message makes the read inconsistent. An object of another family
is ignored. An `inet` object is the table's if its table name is `surma`,
and then its attributes must be well-formed, and present and of the length
that ADR 0002 requires (Public API for tests, "What `read_table` needs
from the replies"), or the read fails. An `inet` object with a
malformed attribute before any table name fails the read too, because it
may be the table's.

The model predicts the recorded table (§25 Reading the table; ADR 0002,
Public API for tests): the first 64 chains, with hook, priority and
policy for base chains; the rules of each recorded chain; the comments
of the first four rules of `surma_meta`; and the first `max_sets +
min(max_icmp_types / 2, max_rules) + 68` sets, with their element
counts. The result is `Ok` with exactly that table, `inconsistent` when a
dump was interrupted or the two GETGEN replies differ. After an error
reply to a request between the two GETGENs, it is `Ok` with
`inconsistent` when the two GETGEN replies differ, and `Err` with the
reply's errno when they are equal (assumption 42). An error reply
`ENOENT` (2) to GETTABLE is an absent table. An error reply to either
GETGEN is `Err` with that reply's errno, whatever happened between the
two. After any other failure it is `Err`. `generation` and
`foreign_base_chains` are checked the same way against ADR 0002: an error
reply is `Err` with its errno, and any other failure is `Err`.

In `foreign_base_chains`, a defect in any chain fails the count, whatever
the chain's family, table or hook number (ADR 0002). A defect is a
malformed attribute stream of the chain, or, in a well-formed stream, a
hook that is malformed or lacks a 4-byte number or a 4-byte priority. The
order of the attributes does not matter. A chain without a defect is
counted unless one fact excludes it: a family other than `inet`, `ip` and
`ip6`; no hook, or a hook number other than 1 and 3; or, in family
`inet`, the table name `surma`.

**`agent_inputs`.** `host-id` is written by the service user and read by
the privileged process (ADR 0004, D4), so this target is required before
the first release.

*Layout.* Byte 0 modulo 11 selects the parser, and the rest is its input,
except for the values 5, 6, 9 and 10:

| Value | Input |
|---|---|
| 0 | `surma.conf`: the text |
| 1 | `failsafe.conf`: the text |
| 2 | a key file's name |
| 3 | a key file's content |
| 4 | `host-id`'s content |
| 5 | `surma.conf` at the size limit: byte 1 gives the length, 65,529 plus its low four bits; the text is the rest, an LF, and comment lines of at most 1,024 bytes up to that length |
| 6 | the same for `failsafe.conf` |
| 7 | `helper.conf`: the text |
| 8 | `agent.conf`: the text |
| 9 | as value 5, for `helper.conf` |
| 10 | as value 5, for `agent.conf` |

An empty input is an empty `surma.conf`. Values 5, 6, 9 and 10 reach the
65,536-byte limit from both sides with inputs of a few bytes (assumption 51).
A change of the modulus gives an old input another parser. An input kept in
`agent/fuzz/regressions/` SHALL therefore have the plain value as byte 0, not
a larger byte with the same remainder, and new parsers get new values at the
end.

*Configuration files.* The harness lists the faults of each line instead of
predicting the order in which a parser would meet them, because ADR 0004
fixes only that the first error in file order is returned. The result must
be:
- for a file over 65,536 bytes, `TooLarge` at line 0;
- otherwise, if any line has a fault, an error at the first such line whose
  kind is one of that line's faults;
- otherwise `MissingSection` at line 0 without the required section, or
  `MissingKey` at line 0 without a required key;
- otherwise `Ok` with exactly the values of the text, in file order.

What is required (ADR 0005, D2): in `surma.conf`, `[controller]` with all its
three keys; in `agent.conf`, `[controller]` with `endpoint`; in
`failsafe.conf`, what ADR 0004, D4 says; in `helper.conf`, nothing. For
`helper.conf` the value is `boot_wait_limit` in milliseconds, 30,000 without
the key. For `agent.conf`, `Ok` holds no value yet.

The faults of a line (ADR 0004, D4) are:
- `LineTooLong` over 1,024 bytes, and `BadByte` for a byte other than TAB
  and 0x20-0x7E. A line with either has no other fault;
- `Syntax` for a line that is neither blank, a section nor a pair. It has
  no other fault;
- for a section, `UnknownSection` or `DuplicateSection`;
- for a pair, `OutsideSection`; otherwise `UnknownKey`; otherwise
  `DuplicateKey` and the faults of its value, which can occur together;
- for a value: `BadPort`; `BadAddress` and `TooManyAddresses`, together or
  alone; `BadPrefix` and `TooManyPrefixes`, likewise; `BadBootWaitLimit`
  (ADR 0005, D6). The other values of `agent.conf` and `helper.conf` have no
  faults until they are checked (issues #31, #37, #41).

The harness reads a line in one pass, byte by byte, and reads addresses
with a parser of its own, written from RFC 4291 section 2.2 and ADR 0004's
exclusions. It calls neither `core::net`, which the crate uses, nor any
function of the crate for a prediction (assumption 52).

*Key names and `host-id`.* The oracle writes the text instead of reading
it:
- `parse_key_name` gives `Some(n)` exactly when the name is one of the 256
  names `0.pub` to `255.pub`;
- `parse_host_id` gives `Some(id)` only if `id` is not zero and the text is
  `id` written as a canonical lowercase UUID, with or without one LF. It
  gives `None` only if the text does not have that form or all its digits
  are 0.

*Key files.* `parse_key_file` gives a key exactly when the text is 64
lowercase hexadecimal digits, with or without one LF, and
`PublicKey::from_bytes` accepts the 32 bytes, which is ADR 0004's rule. The
key must be the one of those bytes (assumption 53).

**`saved_ruleset`.** *Layout.* If byte 0 is even, the rest is the file. If
it is odd, the harness builds the file: byte 1 modulo 5 minus 2 is an offset
from -2 to 2; the next 46 bytes, padded with zeros, are the header; the rest
is a pattern. The file's length is the one the header announces, with the
signature, plus the offset, or 110 bytes if the header announces more than
863,342. Each byte after the header mixes the pattern with its own position,
so that a message cut at a wrong offset differs (assumption 54).

*Checks.*
- `new` accepts the file exactly when it has at least 110 bytes, the header
  checks of §19 predicted from its bytes pass as for `ruleset_decode`, the
  counts are at most 1,024, 16,384 and 4,096, and the length is 46 + 35 ·
  n_sets + 20 · n_elements + 122 · n_rules + 64. A file whose records or
  signature are wrong is accepted, because the client does not validate
  further (ADR 0004, D4).
- For an accepted file:
  - `generation` is the header's;
  - `message_count` is n_sets + n_elements + n_rules + 2;
  - the messages are one `SYNC_BEGIN` of 46 bytes, the announced numbers of
    `SYNC_SET` (35), `SYNC_ELEMENT` (20) and `SYNC_RULE` (122), and one
    `SYNC_COMMIT` of 64, in this order, and concatenate to the file;
  - `message` gives `None` for the three indices tried past the last: the
    count, the count plus one and the largest `usize`.

What these two targets cannot find is in assumption 55.

Assumption 41 lists the inputs whose outcome neither the spec nor ADR
0002 gives, and says what stays checked for some of them. Beyond that, a
target checks for them only what holds for every input: no crash, a
result of a documented form, the bounds of §25 and §34 on what is
recorded, and, in `nft_read`, the checks above of each single request and
receive and of the event socket, but not of the order and number of the
requests.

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
session's limits, two commits in one session, the failsafe, a second
`FAILSAFE_ENTER` after a change of the table's generation, and a ruleset
rejected with `limit_exceeded` at the `SYNC_RULE` that passes the ICMP-types
limit, a rule found by counting the types in the raw records. Three more
seeds end the connection and go on with a new one: after a commit, whose
ruleset is then refused as not newer; during staging, after which the old
session ID is refused and the ruleset is staged again from the start; and
after an accepted `STARTUP_COMPLETE`, after which a second one is refused. So
the corpus provably reaches a successful commit. `ruleset_validator` also gets record sequences
from `minimal` that break each rule of §23's staging order.

The nftables targets' seeds are built by the harness's own netlink
writer, from the UAPI layouts (Sources) and ADR 0002 ("Netlink encoding",
"Read requests") written as literals in the harness. The marker seeds are
built by the harness's own formatter of §25's grammar. Neither uses
`surma-nft`'s encoder, so a change to the crate cannot change them. Each
carries its expected result as a literal. The tool runs the seed through
the target function and checks the literal against what that function
returns, which is what the crate gave it (assumption 28). So the corpus
provably reaches an acknowledged batch, refusals and ambiguous outcomes;
each event class, a generation, lost events and a receive error; a
readable marker of each mode and of a later schema; and a read that
records base chains on both hooks with both policies, rules, a marker
comment, named and anonymous sets and their elements, as well as an
absent table, inconsistent reads and the caps of §25. The `nft_read`
seeds follow the order in which `surma-nft` sends its dumps, which ADR
0002 does not fix (assumption 46). A change of that order makes their
checks fail, and then the seeds are reordered, not the oracle.

The seeds of `agent_inputs` are texts written in the harness from the rules
of ADR 0004, D4 and ADR 0005, D2 and D6: the worked examples of
ARCHITECTURE.md §25.1 (three files) and §25.3, key 1 of `vectors.txt`, at
least one text for each error kind, keys in the wrong file, and the last
accepted and the first refused value of each numeric limit. At the edges of
the allowed bytes, of the refused address ranges and of the digits and
letters there are samples, not a text on both sides of every edge
(assumption 51). No line has faults of two kinds, so that each result is
exact. The seeds of `saved_ruleset` are the file of every vector of
`vectors.txt` (its ruleset, then its signature) and built files at the
length rule and at each count limit, the largest file, 863,342 bytes,
included. As for the nftables targets, each carries its expected result,
and the tool checks it against the value the target function returns, which
is what the crate gave. The result is a literal, except that for the vectors the harness lists by name
which files are refused, and takes an accepted file's generation and counts
from its header's bytes.

No seed is taken from a real host. The addresses are in 10.46.0.0/16 or a
documentation range (RFC 5737, RFC 3849), are special-purpose addresses
that ADR 0004, D4 or assumption 52 names, or are one of three accepted
neighbours of a refused range: `223.255.255.255`, `feff::1` and
`::fffe:192.0.2.1`. The last two are in space reserved by the IETF. The
first is the last address before the IPv4 multicast range. It is not a
documentation address: 223.0.0.0/8 is allocated to APNIC (Sources). It is
used for its position only, and the target parses it without contacting
anything. The only host name is `surma.example.com`. The keys are the
public test key and two published constants, the Ed25519 base point and an
encoding that is no point. The host IDs are that of the vectors and made-up
patterns.

Regression inputs are committed as
`agent/fuzz/regressions/<target>/<name>.hex`, with `<name>` of
`[a-z0-9_-]+`: hex text, whitespace ignored, `#` comment lines allowed. The
tool decodes them into `<dir>/regressions/<target>/`. It rejects a
directory that is not a target name, a file that is not a valid
`<name>.hex`, and invalid hex.

### D7. CI

The `fuzz` job in `.github/workflows/ci.yml`, in `agent/fuzz/`, on every
push to `main`, every pull request and every night (below):

1. downloads the nightly's dated release manifest and checks
   its SHA-256 (D1), then installs the toolchain through rustup and checks
   its exact version;
2. checks the lock file with `agent/fuzz/lock-check.awk` (D8), then runs the
   same program against six altered copies of the lock file and fails
   unless it refuses each with exit status 1 and prints the `lock check:`
   message of the rule that copy breaks (assumption 31);
3. runs `cargo fmt --check` and `cargo clippy --locked --all-targets -- -D warnings`;
4. runs `cargo deny --locked check` with `agent/fuzz/deny.toml` (the
   agent's policy plus the NCSA license and arm64 macOS, and without the
   agent's ban on `cc`, `gcc`, `cmake`, `bindgen`, `pkg-config` and
   `vcpkg`, assumption 39);
5. builds the targets (D5). It first prints `HOME`, and whether
   `CARGO_HOME` and `RUSTUP_HOME` are set, and their values. It refuses to
   build while a variable or a Cargo configuration file is present that
   could replace the flags, the Rust toolchain, the C++ compiler, the
   libraries the targets are linked against, the bundled libFuzzer or a
   command the step runs: any `CARGO_` variable other than `CARGO_HOME`
   and `CARGO_TERM_COLOR`; any `RUSTUP_` variable other than
   `RUSTUP_HOME`; `RUSTC` or any `RUSTC_` variable;
   `CUSTOM_LIBFUZZER_PATH` or `CUSTOM_LIBFUZZER_STD_CXX`; a variable
   through which the `cc` crate chooses the C++ compiler, the archiver,
   their flags or the C++ library, in any of its per-target forms, or one
   of its switches; a variable that GCC or Clang reads to find headers,
   subprograms or options; `LIBRARY_PATH` or `LD_RUN_PATH`; `BASH_ENV`, an
   exported shell function (a `BASH_FUNC_` variable), `SHELLOPTS` or
   `BASHOPTS`, which the step's shell already ignores (below); or a
   `.cargo/config` or `.cargo/config.toml` in `agent/fuzz/`, in any
   directory above it or in `CARGO_HOME` (assumption 29). The test of a
   name against the refused pattern fails closed: the pattern must first
   match five names that it refuses, and any result of the test other than
   a match or no match fails the step. The step runs `env`, `rustc` and
   `cargo` through bash's `command`, which skips a shell function named
   `env`, `rustc` or `cargo`, but not a function named `command`, nor one
   named like another command the checks use, such as `exit`, `read`,
   `echo` or `[`; only privileged mode keeps exported functions out. It
   then checks the exact rustc version again, as in step 1, because an
   earlier step can change a later step's environment. These checks catch
   a stray or misconfigured setting, not a hostile earlier step
   (assumption 20). After the build it fails unless every binary contains
   `__asan_init`, the AddressSanitizer runtime's initializer;
6. writes the corpus and checks that the corpus tool's targets, the binaries
   the build produced and the job's list are the same;
7. replays every regression input and seed (`-runs=0`);
8. fuzzes each target for 30 seconds, or 160 on the nightly run, failing
   on any crash; on a target
   that ran fewer than 1,000 inputs; on libFuzzer's warning that no input
   was interesting, which it prints, and then carries on, when it sees no
   coverage; on a target whose log lacks the harness's self-check line
   (D4); and on a target whose coverage once the seeds and regression
   inputs have run (the `cov:` figure of the `INITED` line) is below its
   floor;
9. after any failure, prints each crashing input as hex with the command
   that saves it as a regression input.

Steps 5, 7 and 8 run in bash's privileged mode. Their `shell` is
`bash --noprofile --norc -p -eo pipefail {0}`: the command GitHub runs for
`shell: bash`, with `-p` added (Sources), which is the line the CI run on
1fff2ab shows for these three steps. In that mode bash does not run the
file that `BASH_ENV` names, imports no exported function, and ignores
`SHELLOPTS` and `BASHOPTS` from the environment, so none of them can act
before a step's first line, where no check in the step could see it
(assumption 20). The manual says so, and the session's runs of 1fff2ab's
steps on a Linux VM showed it (Sources). Step 5's refusals of the same
variables stay as a second layer. bash still reads `POSIXLY_CORRECT` and
`BASH_COMPAT` in privileged mode. They are trusted as the runner's
environment: the session's check found that neither changes what the
three steps do (assumption 20).

Only these three steps run in privileged mode. Every other run step, in
this job and in the `go`, `rust` and `nftables` jobs, runs under a shell
line without `-p`, which runs the `BASH_ENV` file, imports exported
functions and honours `SHELLOPTS` and `BASHOPTS`. A stray setting of one
of them could make such a step pass without running, the `rust` job's
`cargo deny` check included. A setting that reaches the whole workflow
also reaches step 5, which refuses it and fails the run; that refusal is
what catches it. A setting that reaches only another job is not caught
(assumption 20).

Steps 7 and 8 refuse to run if `RUST_LIBFUZZER_DEBUG_PATH`, `ASAN_OPTIONS`
or `LSAN_OPTIONS` is set. Steps 7 to 9 stop the runner's processing of
workflow commands (`::stop-commands::` with a random token) before any
target output, because libFuzzer prints input bytes as text. A count read
from libFuzzer's output must be one decimal integer without a sign or a
leading zero, or the step fails, so a malformed log cannot pass a
comparison. A target's coverage floor is 80% of its `INITED` figure on the
runner, rounded down to a multiple of ten. The provisional floors that
assumption 28 describes were used only within two pull requests, until CI
had measured the figures; the job has none now, nor the check that failed
it while one was left. The floor is written next to the target's
`-max_len` in the workflow. Both are cleared before each target's are set,
so that a target written without them fails instead of taking the previous
target's. `docs/development.md` (Fuzzing the Rust agent, Coverage floors)
says when and how to change it.

The job has `permissions: contents: read`, `persist-credentials: false`, no
caches, `timeout-minutes: 30` (60 on the nightly run), and uses only
`actions/checkout`.

The workflow also runs on a schedule, at 02:37 UTC every night, on the
latest commit of `main`. The user decided on 2026-12-22 that the fuzz run
is nightly, with about 30 minutes of fuzzing. On that event only this job
runs; the `go`, `rust` and `nftables` jobs are skipped. `FUZZ_SECONDS` is
160 instead of 30, so the eleven targets fuzz for just under 30 minutes in
all, and the `Fuzz` step fails unless `FUZZ_SECONDS` is 30 or 160. Every
other step and
check is the same on both events: the coverage floors, which measure
coverage before any mutation, the 1,000 inputs, the self-check line and the
printing of crashing inputs. The event's name is read only in expressions
of the workflow, never in a script. The scheduled run has a concurrency
group of its own, `ci-nightly`: in the group of the pushes to `main`,
whose ref it shares, the runs would wait for each other, and a newer
waiting run would cancel an older one (assumption 50).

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
     manifest: `libfuzzer-sys` and `surma-fuzz-harness`;
     `surma-agent-core`, `surma-ipc`, `surma-nft` and `surma-ruleset`;
   - one of the seven approved crates at its approved version, from
     crates.io, with a checksum, with only the keys Cargo writes, and
     depending only on approved crates.
5. Both Surma fuzz packages are present.

Entries of `agent/Cargo.lock` that the fuzz workspace does not use do not
appear. Cargo removes them when it resolves, and `--locked` refuses a lock
file that would change, so requiring them would fail as soon as the agent
workspace has a crate the targets do not depend on, such as the socket
layer `surma-nlsock` and `rustix` with its dependencies. The check is
textual and fetches nothing. Cargo verifies each crate against its
checksum when it downloads it, and cargo-deny checks advisories,
licenses, duplicate versions and sources (D7).

CI also runs the program against six altered copies of the file and fails
unless it refuses each with exit status 1 and the message of the rule that
copy breaks (D7 step 2; assumption 31). So the check is tested on every run
with the runner's own `awk`, which the job prints, not only with the `awk`
it was written against, and a copy refused by the wrong rule fails the job.

## Assumptions

These are judgment calls, not requirements from the user, the spec or an
earlier ADR, except where an item names a decision of the user.

1. 30 seconds per target, run one after another: 5.5 minutes of fuzzing
   per change for the eleven targets. With nine targets, six successful CI
   runs' `Rust fuzzing` jobs took 339 to 353 seconds from start to finish;
   in run 51098038388 the `Fuzz` step took 280 seconds and every other step
   about 67 together (the session's reading of the runs, 2026-12-22), so
   fuzzing, not building, takes most of the time. The two targets added on
   2026-12-23 add about 62 seconds of fuzzing and start-up, so the job is
   expected to take about seven minutes (not yet measured). An earlier
   estimate here of 10-13 minutes for the whole job was wrong. Every change
   pays for it, and the seeds already start deep, so short runs mainly
   catch regressions; long runs are for the nightly run (D7) and for
   developers. `timeout-minutes: 30`, about four times the expected job,
   leaves room for a slow runner. On the nightly run each target fuzzes
   for 160 seconds. The user decided on 2026-12-22 that the run is
   nightly, with about 30 minutes of fuzzing; reading that as the total
   over all the targets, split evenly, is the session's and the
   architect's judgment (assumption 50).
2. `-max_len`:
   - 4096 for `ruleset_decode` and `ruleset_validator`: about 33 rules,
     enough for the largest vector (2,419 bytes) and for crossing the
     ICMP-types limit, which takes at least 17 rules;
   - 4161 for `ruleset_verify`: 1 length byte, 64 signature bytes and 4096
     ruleset bytes;
   - 300 for `ipc_frame`: one control byte and a message longer than
     `MAX_IPC_MESSAGE`, to reach `TOO_LONG`;
   - 8192 for `ipc_session`: several complete sessions;
   - 1024 for `nft_acks`: the sequence numbers and many replies. The
     collector reads at most 36 bytes of a reply, so a longer one only adds
     bytes it skips;
   - 4096 for `nft_events`: several datagrams of several notifications;
   - 128 for `nft_marker`: past the 112-byte limit of §25, so that the
     limit is reached from both sides;
   - 8192 for `nft_read`: the seeds that pass the 64-chain and 74-set caps
     (about 2,700 and 3,700 bytes) with the rest of a read;
   - 4096 for `agent_inputs`: the whole example of ARCHITECTURE.md §25.1
     (about 1,000 bytes) and lines on both sides of the 1,024-byte limit.
     The 65,536-byte file limit is reached by padding (assumption 51);
   - 4096 for `saved_ruleset`: the file of the largest vector (2,419 + 64
     bytes). Larger files are built from a header (assumption 54).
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
    explore differently, the nightly runs included. A crash is printed in
    full and can be replayed from the printed hex. No corpus is kept
    between runs (assumption 19), so each night starts again from the
    seeds and regression inputs: the nightly runs are many separate runs of
    160 seconds per target, not one campaign that grows (noted
    2026-12-22; 200 seconds until 2026-12-23).
13. A crash stops that CI run: later targets do not run. This holds for
    the nightly run too, so that both events behave alike (the architect's
    judgment of 2026-12-22; the user decided only the run's frequency and
    length). The cost: until a crash is fixed, a night on which an earlier
    target crashes again fuzzes none of the later ones. A crash is fixed
    first in any case, and a developer can fuzz the other targets locally.
14. Fewer than 1,000 executed inputs in a target's fuzzing time (30
    seconds, or 160 on the nightly run, where the same threshold is kept,
    2026-12-22) means the target is not really fuzzing; the job fails (a
    tripwire). The count alone does not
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
    The repository is public. On 2026-12-22 the session found that an
    unauthenticated request for one of its job logs got HTTP 403 while the
    run's page loaded without signing in, which fits the documentation:
    a signed-in account is needed to read the logs, and any account will
    do (Sources). That a signed-in stranger can read them rests on the
    documentation only. Every run of the job, on a pull request, a push to
    `main` or the schedule, therefore publishes what it finds: a panic; a
    violated oracle, such as a ruleset the Firewall Helper accepts or
    commits and must refuse; an AddressSanitizer report of a memory-safety
    error or a LeakSanitizer report of a leak; or an input that ran past
    `-timeout` or used more memory than `-rss_limit_mb`. libFuzzer prints
    the failing input, up to 256 bytes; the harness's oracle and model panic
    messages carry the whole input as hex; the job's last step prints every
    artifact as hex, timeouts, out-of-memory and leak inputs included; and
    the oracle's message, panic or sanitizer report says what failed and
    where. The log stays until it expires (at most 90 days) or is deleted,
    and neither recalls a copy already taken. Before the first release no
    Firewall Helper is deployed, so a published input threatens no host;
    the intention is to fix such a bug before a release ships, but nothing
    enforces that. After it, an input published before its fix is deployed
    gives anyone who can reach the parser it hits a ready crash, a way past
    a check the Helper must make, or a memory-safety error to exploit, and
    the log says which. On 2026-12-22 the user first agreed to "let nightly
    runs print crashing inputs in the public log until we revisit it before
    the first release" (assumption 50). Told the same day of the wider risk
    above, timeout, out-of-memory and leak inputs included, and asked
    "Knowing that published inputs can show how to get past a security
    check, do you want fuzzing runs to keep printing them in the public log
    until the first release?", the user answered "yes to both, keep
    printing them and push the nightly branch". The decision holds only
    until the first release: the user is asked again in that release's
    audit (`CLAUDE.md`, Security audit routing).
16. The shipped crates are compiled with the nightly for fuzzing. Any
    difference from 1.98.1 is assumed not to affect the properties checked.
17. The system C++ compiler (GCC on the runner, Apple clang on macOS) is
    not pinned. That is a recorded exception to the pinning rule of
    `CLAUDE.md`, the user's decision, with its condition (assumption 39).
18. Dependabot does not watch `agent/fuzz/`. An update in `agent/Cargo.lock`
    of a crate the fuzz workspace also uses fails D8's check until the fuzz
    lock gets the same change. An update of a crate it does not use needs no
    change. A fuzzing-crate or nightly update is proposed by hand.
19. No corpus is kept between CI runs (no caches, by policy), the nightly
    runs included (2026-12-22). Each run starts from the generated seeds
    and the regression inputs.
20. Some variables and files make a run pass without fuzzing what was meant:
    - `RUST_LIBFUZZER_DEBUG_PATH` makes a target skip its body;
    - `ASAN_OPTIONS` and `LSAN_OPTIONS` can change the exit status or
      suppress reports;
    - Cargo's variables can replace the flags (`CARGO_ENCODED_RUSTFLAGS`
      comes before `RUSTFLAGS`), the compiler, a wrapper, the linker or the
      profile. A Cargo configuration file can set the compiler, a wrapper,
      the linker or the profile; its `rustflags` are not used while
      `RUSTFLAGS` is set. Through its `[env]` table it can set variables
      for build scripts, `CUSTOM_LIBFUZZER_PATH` included, without them
      being in the step's environment. Through `include` it can pull in
      further files;
    - `CUSTOM_LIBFUZZER_PATH` and `CUSTOM_LIBFUZZER_STD_CXX` replace the
      bundled libFuzzer, and the `cc` crate's variables and those GCC and
      Clang read replace the C++ compiler, its flags or what it includes;
    - `RUSTUP_TOOLCHAIN`, which rustup's `cargo` and `rustc` proxies obey
      ahead of `agent/fuzz/rust-toolchain.toml`, replaces the toolchain;
    - `LIBRARY_PATH` and `LD_RUN_PATH` change which libraries the targets
      are linked against, or load when they run;
    - `BASH_ENV` names a file that bash runs before the step's script; an
      exported shell function (a `BASH_FUNC_<name>%%` variable) is
      imported by bash and runs in place of a command or builtin of the
      same name; and `SHELLOPTS` and `BASHOPTS` turn on shell options
      before the script's first line, among them `noexec`, with which bash
      reads the script without running it and exits 0. Any of them can
      replace what the step runs, its checks included (senior security
      audit of 896202f; review and senior security audit of 1d79768; the
      session's VM runs, Sources).
    CI refuses to run the targets while one of the first two kinds is set,
    and to build while one of the others is set or such a file exists;
    the shell of the build, replay and fuzz steps also ignores `BASH_ENV`,
    exported functions, `SHELLOPTS` and `BASHOPTS`, but no other step has
    that shell (D7; the lists are in assumption 29). Refusing the file also
    covers `include`, which only a file can set. `--config` on Cargo's
    command line would override both variables and files. The workflow's
    cargo command lines pass none, and they are reviewed code, so nothing
    checks for it. The lists follow what libfuzzer-sys 0.4.13, cc 1.12.0
    and Cargo read; the `RUSTUP_` prefix and the two linker variables were
    added after the review and senior security audit of f6750dd,
    `BASH_ENV` and the `BASH_FUNC_` prefix after the senior security audit
    of 896202f, and `SHELLOPTS`, `BASHOPTS` and privileged mode after the
    review and senior security audit of 1d79768 (assumption 29). The
    refusals have a limit, which the review
    and senior security audit of 896202f asked to be stated. They catch a
    variable or a configuration file that is present by mistake: set by
    the runner image or the workflow, or written to `$GITHUB_ENV` or
    `$GITHUB_PATH` by an earlier step that did not mean to change the
    build. They do not defend against a hostile earlier step in the same
    job. Every earlier step runs as the same user as the build step, and
    some run code that is not Surma's: rustup and the toolchain it
    installs, the build scripts and proc macros of the pinned crates, which
    `cargo clippy` compiles and runs, cargo-deny, and the runner image's
    own tools. Code in any of them that meant harm could just as well edit
    `~/.rustup`, `~/.cargo`, the extracted crate sources or the compiler
    directly, or set a variable that is trusted below, and no check inside
    the build step would see it. Such code is trusted as far as its pin
    is: the toolchain against the release manifest (D1), the crates against
    the lock file's checksums and D8, and cargo-deny against its SHA-256;
    rustup and the image's tools are trusted as the runner's environment.
    Within that limit, the following are trusted as the runner's
    environment and are not refused, as in every other job: `HOME`,
    `PATH` (which `$GITHUB_PATH` extends, and in which GitHub looks for
    `bash`), `LD_PRELOAD`, `LD_LIBRARY_PATH`, `CARGO_HOME`, `RUSTUP_HOME`,
    `POSIXLY_CORRECT`, `BASH_COMPAT` and `EXECIGNORE` (below), and which
    compiler is installed (assumption 29 says what `HOME`, `CARGO_HOME`
    and `RUSTUP_HOME` select).
    No check inside a step can see what bash does before the step's first
    line. Started without privileged mode, bash first runs the file that
    `BASH_ENV` names, imports exported functions, and turns on the options
    that `SHELLOPTS` and `BASHOPTS` list, and each of these can defeat the
    refusals: a `BASH_ENV` file that unsets `BASH_ENV`; an exported
    function named like a command or builtin the checks use, such as
    `exit`, `read`, `echo` or `[`, or named `command`, which can filter
    what `env -0` lists (with `BASH_FUNC_exit%%` set to `() { :; }`, the
    build step prints its refusal and builds anyway); or `SHELLOPTS`
    holding `noexec`, with which bash reads the step without running a
    line of it and the step passes (review and senior security audit of
    1d79768). The session's runs of 1fff2ab's build step on a Linux VM,
    under the shell line without `-p`, showed each of these: a `BASH_ENV`
    file that unset `BASH_ENV` ran and the step built; with the `exit`
    function the step printed its refusal and built; a `command` function
    that dropped `BASH_FUNC_` names from `env`'s output hid them, and the
    step built; and with `SHELLOPTS=noexec` the step printed nothing and
    exited 0 (Sources). The build, replay and fuzz steps therefore run in
    privileged
    mode (D7): their shell is GitHub's command for `shell: bash`,
    `bash --noprofile --norc -eo pipefail {0}`, with `-p` added. In that
    mode bash does not process the `BASH_ENV` and `ENV` files, imports no
    function from the environment, and ignores `SHELLOPTS`, `BASHOPTS`,
    `CDPATH` and `GLOBIGNORE` if they are in it (Sources). The session's VM
    runs under the line with `-p` showed this for `BASH_ENV`, exported
    functions, `SHELLOPTS` and `BASHOPTS`: no `BASH_ENV` file ran, no
    function was imported and neither option was applied; the build step
    refused `BASH_ENV`, `BASH_FUNC_exit%%`, `BASH_FUNC_command%%` and
    `SHELLOPTS`; and with `SHELLOPTS=noexec` the fuzz step ran its targets
    (Sources). `-p` also keeps
    an effective user id that differs from the real one, which bash would
    otherwise reset; on the runner the two are the same, so that changes
    nothing. The three steps do not use `cd`, and the only words they
    leave to pathname expansion are the target names, which hold no
    pattern characters, so `CDPATH` and `GLOBIGNORE` did not affect them
    before either. The build step still refuses `BASH_ENV`, exported
    functions, `SHELLOPTS` and `BASHOPTS`, as a second layer that does not
    depend on the shell line; the replay and fuzz steps refuse none of
    them. Privileged mode has the same limit as the refusals: a hostile
    earlier step can change the files these steps use, or `bash` itself.
    Privileged mode covers only the build, replay and fuzz steps; the CI
    run on 1fff2ab shows `-p` on those three and on no other step of the
    run (Sources). Every other run step, in this job and in the `go`,
    `rust` and `nftables` jobs, runs under a shell line without `-p`:
    `bash --noprofile --norc -e -o pipefail {0}` in this job, from its
    `shell: bash` default, and `bash -e {0}` in the others, which set no
    shell (the same run's log, Sources). Those steps run the `BASH_ENV`
    file, import exported functions and honour `SHELLOPTS` and `BASHOPTS`,
    so a stray setting of one of them could make such a step pass without
    running what it should, the `rust` job's `cargo deny` check, the
    tripwire of assumption 39, included (senior security audit of
    1fff2ab). Nothing in the workflow refuses these variables outside the
    build step, and that step is what catches them: a setting that
    reaches the whole workflow, from the runner image or the workflow's
    top-level `env:`, reaches the build step too, which refuses it and
    fails the run, although the other jobs still show as passed. The
    runner of the CI run on 1fff2ab set none of them (Sources). This holds
    only while every job runs on the same image and gets the workflow's
    top-level environment. A setting that reaches only one job other than
    this one, through that job's or a step's `env:` or a write to
    `$GITHUB_ENV` by one of its steps, is not caught; adding one to
    `ci.yml` is a reviewed change. This is a recorded limit, within the
    threat model above, not a defence.
    Privileged mode does not keep out every variable bash reads at
    startup. Under `-p` bash still reads `POSIXLY_CORRECT`, which puts it
    in POSIX mode, and `BASH_COMPAT`, which sets its compatibility level
    (senior security audit of 1fff2ab), and the build step does not
    refuse them. They are trusted as the runner's environment (above):
    the session ran every case of its 144-case VM harness that runs a
    step under `-p` again with `POSIXLY_CORRECT=1`, with `BASH_COMPAT=3.1`
    and with `BASH_COMPAT=4.4`, and every exit status and output was the
    same as without them, while a probe showed that each took effect
    (Sources). That was bash 5.2.21 on aarch64, not the runner's bash,
    whose version the log does not show; Ubuntu 24.04's bash is also
    5.2.21 to the architect's knowledge, which was not checked. A later
    runner image whose bash behaves differently in POSIX mode or at those
    levels would not be detected: the check was run once, not in CI.
    `EXECIGNORE`, which hides matching files from bash's search of
    `PATH`, is trusted on reasoning, not on a test (review of 1fff2ab):
    hiding `env`, `rustc`, `cargo`, `grep`, `sed`, `od` or another command
    a step runs either makes the step fail, because the command is not
    found, or runs another file of that name found later on `PATH`, which
    a change to `PATH`, already trusted, could do as well.
    What one of the listed variables or files could take away is also
    checked positively:
    - coverage instrumentation, and a target that skips its body: the
      coverage floor and the check for libFuzzer's warning;
    - AddressSanitizer: each binary must contain `__asan_init`. That shows
      the runtime is linked, which needs `-Zsanitizer=address` at the final
      link; it does not show that every crate was instrumented;
    - debug assertions and overflow checks: the harness's self-check (D4).
      It shows them on in the harness's own code, which is compiled with
      the same `RUSTFLAGS` and profile as the crates under test; it does
      not test those crates separately. If the targets were ever built
      with `panic = "abort"`, the first probe would abort the process
      before any input, which also fails the job;
    - the Rust toolchain: the build step checks the exact rustc version
      again before it builds. That shows which toolchain rustup chose, not
      that its files are the ones rustup verified when it installed them
      (assumption 29, `RUSTUP_HOME`).
    The coverage floor alone cannot detect a lost sanitizer, debug
    assertions or overflow checks, which change little coverage. An earlier
    version of this assumption called it the backstop for what the list
    missed, which overstated it (senior security audit of 2f957e5).
21. A mutation cannot produce a valid Ed25519 signature, so an accepted
    signature outside the vectors is a bug, not chance.
22. Regression inputs are written by the `test-author` agent. The user
    decided on 2026-12-22 to extend its path guard to allow writing to
    `agent/fuzz/regressions/` (asked "Do you want me to ... extend the
    `test-author` path guard to allow writing to
    `agent/fuzz/regressions/`?", the user answered "yes, set up the
    nightly fuzz run and extend the guard"), which settled what this
    assumption left open. The rest is the session's convention, not the
    user's decision: the session gives `test-author` the exact hex;
    `test-author` adds a `#` comment line saying what the input is and why
    it is kept; the session commits the file with its fix; and the guard
    admits `agent/fuzz/regressions/*/*.hex` for writing and gives no read
    access to that folder, so `test-author` writes each file whole and does
    not edit one. The guard's `*` matches `/`, so it also admits a `.hex`
    file deeper than `<target>/<name>.hex`; only `test-author`'s
    instructions limit it to that form. Such a file fails the job instead
    of being skipped: the corpus tool rejects any entry of a target's
    directory that is not a regular file named `<name>.hex` with `<name>`
    of `[a-z0-9_-]+`, a subdirectory included (the session's reading of
    `agent/fuzz/harness/src/regress.rs`; not yet run with such a
    directory). A `test-author` dispatch of 2026-12-22 proved the
    guard: it wrote a `.hex` file in a target's directory and was refused a
    `.rs` file there, `agent/fuzz/harness/src/`, `agent/fuzz/` itself and a
    crate's `src/`, each with text beginning `path guard:`. The replay runs
    every committed input (D7 step 7). None existed when the user decided.
    Asked on 2026-12-22 "Do you want me to block `coder` and `junior-coder`
    from the fuzz regressions folder, push the guard branch and open its
    pull request, and let nightly runs print crashing inputs in the public
    log until we revisit it before the first release?", the user answered
    "Carry on with your recommendations." The globs are the session's: it
    added `agent/fuzz/regressions` and `agent/fuzz/regressions/*` to the
    deny list of `coder` and `junior-coder`, so `test-author` is the only
    agent whose guard admits writes there.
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
    stops. The LLVM documentation does not state this, but libfuzzer-sys
    0.4.13's copy of libFuzzer shows it (Sources). When not every input is
    a file, `FuzzerDriver.cpp` calls `Loop` (922-923). `Loop` first calls
    `ReadAndExecuteSeedCorpora` (`FuzzerLoop.cpp` 872), which runs the
    empty input once (810-812) and then every seed file (831-840) without
    consulting `-runs`. `-runs` (`MaxNumberOfRuns`, `FuzzerDriver.cpp`
    721-722) is first checked in the fuzzing loop (`FuzzerLoop.cpp` 891),
    so with `-runs=0` that loop stops before any mutation. The empty input
    is the one run more than the seed files in the replays of 2026-12-16
    and 2026-12-17. A seed can also run a second time in
    `TryDetectingAMemoryLeak` (680-696) when the run allocated more than it
    freed and the LeakSanitizer interface is present. That may be
    ipc_session's second extra run on 2026-12-17, which was not
    established.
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
    The fix round for the review of einot/surma#111, whose changes are in
    einot/surma#112, raised them to 900, 500, 720, 1430 and 1640: 80% of
    the `INITED` figures 1130, 627, 912, 1799 and 2051 from the CI run on
    2f957e5, rounded down to a multiple of ten. It did so under the rule
    below for the pull request that introduces the floors, which was a
    misreading: that rule does not apply to a later fix pull request. The
    user was not asked at the time, and no reason for the coverage growth
    was given. The review of f6750dd found that this assumption
    misattributed the raise to that rule. The user then approved these
    floors on 2026-12-17: "I approve the 900/500/720/1430/1640 floors".
    This is no precedent: later raises and cuts follow the rules in the
    rest of this assumption and in `docs/development.md` (Fuzzing the
    Rust agent, Coverage floors).
    The pull request that adds `nft_acks`, `nft_events`, `nft_marker` and
    `nft_read` introduces their floors, so the rule below applies to these
    four there. Its first push carries provisional floors, because the job
    fails for a target without a floor and no CI figure exists before the
    first run. Each is half of the target's `INITED` figure in a local
    replay on aarch64-apple-darwin, rounded down to a multiple of ten. It
    is half, not 80%, because that figure comes from another architecture.
    A provisional floor is never merged: while one is left, the `Fuzz`
    step runs every target with every check and then fails, naming the
    targets. The first run is therefore red by design, and its log has the
    figures.
    A later commit of the same pull request sets each floor to 80% of the
    target's figure, rounded down to a multiple of ten. The figure comes
    from the CI run of the last commit that changes what it depends on:
    `agent/`, `testdata/`, or the fuzzing job other than its floors. That
    run measures the merge of the commit with `main`. The commit that sets
    the floors changes only the four numbers, the provisional marks with
    their check, and the record here: the measured commit, the commit of
    `main` it was merged with, the run's URL and attempt and, for each
    target, the local and the CI figure.
    Whoever reviews that commit checks two logs. The recorded run must
    show the recorded figures. The commit's own run, whose `Fuzz` step
    prints `INITED coverage X, floor Y` for every target, must show for
    each of the four a Y that is 80% of X, rounded down to a multiple of
    ten. If one does not fit and `main` changed those inputs between the
    two runs, the commit's own run counts, and the floors and the record
    are set again from it. If only the runner's CPU can explain it, the
    recorded run counts, the floor stays, and the pull request's
    description gives both figures. Any other difference is explained
    before the merge. A final
    floor below its provisional value needs the user's approval, given in
    that pull request; with provisional values of half the local figure,
    that should be rare. If a later commit of the pull request changes any
    of those inputs, a merge of `main` into the branch included, the
    figures are taken again from its run, and the floors and the record
    follow, under the rule below. After the review of the floor commit, a
    change on `main` that the branch does not merge obliges nobody.
    The four floors were set from commit
    70ea6740a4df089d3cdc0bad8ab0a50bac0a8fc2, merged with `main` at
    e3d9c7d9e8c3dd6ef5ced59b8f15d97787521be0, in
    https://github.com/einot/surma/actions/runs/50731677990, attempt 1.
    The local figures are from a replay of the same commit on
    aarch64-apple-darwin.
    - `nft_acks`: local 129, CI 128, floor 100;
    - `nft_events`: local 428, CI 432, floor 340;
    - `nft_marker`: local 203, CI 203, floor 160;
    - `nft_read`: local 1465, CI 1422, floor 1130.
    The CI figures are those of the `Fuzz` step; the replay step of the
    same run gave `nft_read` 1421. The floor of `nft_acks` is the 100 that
    the paragraph below works out, so it would catch a target that stops
    calling the crate by about one, if at all: that copy was measured
    locally, not on the runner, and on an earlier harness, on which the
    intact target replayed at 133 instead of today's 129. Its figure on the
    current harness was not measured. The seed check (D6) is what catches
    it.

    This procedure covers only these four targets in that pull request and
    is no precedent. The user was asked whether it should be general and
    gave no specific answer, so the session chose the narrow form.

    The pull request that adds `agent_inputs` and `saved_ruleset` followed
    the same procedure for these two targets: a
    provisional floor of half the local `INITED` figure with the check that
    kept the job red, then 80% of the CI figure, with the same record, the
    same two logs for the reviewer and the same need for the user's approval
    of a final floor below its provisional value. The user decided on
    2026-12-23 to reuse the procedure, with a first CI run that fails on
    purpose and floors of 80% of the CI figure, for these two targets in
    that pull request only; it is no general rule. The session
    asked: "Coverage minimums: may I set the two new ones as we did for the
    nft_* tests? CI's first run fails on purpose and measures the coverage.
    I then set each minimum to 80% of that figure. The earlier approval
    covered only that one PR." The user answered "yes to all three"; the
    other two questions were about `CLAUDE.md` and pushing. The architect
    added one point, which the user was not asked about: the commit that
    sets the floors also takes the provisional floors out of the `Fuzz`
    step's comment.
    The two floors were set from commit
    e9453b2416a0b4734c2a8e03e0ff56f43385d93e of pull request 128, merged
    with `main` at 1ef33653ac7ed074bf0fe5f19ac3c496aeaa798f, in
    https://github.com/einot/surma/actions/runs/51192322661, attempt 1 (the
    session's reading of the job log). The `Fuzz` step was the only one that
    failed, and only because the two floors were provisional. The local
    figures are from the same code on aarch64-apple-darwin, with all 258
    seeds of the two targets.
    - `agent_inputs`: local 1487, CI 1479, floor 1180;
    - `saved_ruleset`: local 203, CI 202, floor 160.
    The provisional floors were 740 and 100. The 740 was half of 1485, the
    local figure before the last six seeds of `agent_inputs` were added;
    half of 1487 rounds down to the same value. Both final floors are above
    their provisional values, so they needed no further approval.

    The pull request that introduces the floors may raise any of them to
    80% of the figure from its own CI run, chosen as above (until
    2026-12-18: its first CI run); lowering one there needs
    the user's approval, given in that pull request. After that, a floor
    is raised or lowered only as `docs/development.md` (Fuzzing the Rust
    agent, Coverage floors) says: after finding out why the figure
    changed, with the reason in the pull request's description. A pull
    request that moves to a new nightly may also lower a floor, with the
    reason in its description (the user's decision of 2026-12-17). The
    floors in force are those in the `Fuzz` step. They are taken from the
    CI runner because the job compares them with the runner's figures.
    A floor does not show that a target still calls the crate. The session
    cut the call out of two targets and replayed the seeds on
    aarch64-apple-darwin (2026-12-18). `nft_acks`, whose model still ran,
    fell from 133 to 99; `nft_marker`, whose model was cut too, fell from
    196 to 19. Floors of 80% would be 100 and 150, so `nft_acks` would
    have been noticed by a margin of one. The corpus tool therefore checks
    each nftables seed's expected result against the value the target
    function returns, which is what the crate gave it (D6). That does not
    depend on the architecture. A tighter floor for `nft_acks` would, and
    would leave less room for differences between runners. The remaining
    risk is accepted: a target that returns its model's result as the
    crate's, or does not compare the two, is left to review.
29. The variables and files refused in D7 are:
    - those that libfuzzer-sys 0.4.13's sources read (`RUST_LIBFUZZER_DEBUG_PATH`;
      `CUSTOM_LIBFUZZER_PATH` and `CUSTOM_LIBFUZZER_STD_CXX` in `build.rs`);
    - the option variables of the sanitizer the targets use (`ASAN_OPTIONS`,
      `LSAN_OPTIONS`);
    - every `CARGO_` variable except `CARGO_HOME` and `CARGO_TERM_COLOR`,
      and `RUSTC` and every `RUSTC_` variable. A configuration key that has
      a variable maps to `CARGO_<KEY>`, uppercased, with dots and dashes
      as underscores. Examples: `CARGO_BUILD_RUSTC_WRAPPER`
      (`build.rustc-wrapper`); `CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS` and
      `CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS`
      (`profile.<name>.debug-assertions` and
      `profile.<name>.overflow-checks`); and `CARGO_TARGET_<tuple>_LINKER`
      (`target.<tuple>.linker`). Every such variable begins with `CARGO_`,
      so refusing that prefix covers every such variable except the two
      exempted above, without listing the keys that matter. Cargo also reads
      `RUSTC`, `RUSTC_WRAPPER`, `RUSTC_WORKSPACE_WRAPPER`,
      `CARGO_ENCODED_RUSTFLAGS` and `RUSTFLAGS` for the compiler and its
      flags (Sources). The prefixes refuse the first four. `RUSTFLAGS` is
      not refused, because the step sets it itself. Not every key has a
      variable: only integer, boolean, string and some array values do.
      `paths`, `include`, `net.ssh.known-hosts`,
      `profile.<name>.package.<name>` and every `source.<name>.*` key are
      marked as not supported, and `target.<cfg>.linker` and
      `target.<cfg>.runner` have no variable. A key without a variable can
      come only from a configuration file or `--config` (assumption 20).
      `CARGO_TARGET_DIR` is refused too, harmlessly. The job sets only
      `CARGO_TERM_COLOR` (`term.color`). `CARGO_HOME` is exempt as the
      runner's environment, which may set it; the build step prints
      whether it is set. Its configuration file is checked as a file. It
      also selects the folder of extracted registry sources: Cargo checks a
      crate's checksum when it downloads it, extracts it into
      `registry/src/<index>/<name>-<version>/` and marks the folder with
      `.cargo-ok`, and a later build that finds the mark compiles the
      folder's files without checking them again (senior security audit of
      f6750dd). Those files include libFuzzer's C++ sources. The job keeps
      no cache, so on the runner the folder holds this job's own downloads
      and whatever the image put there. A `CARGO_HOME` that points
      elsewhere is therefore trusted as much as the runner's default
      `~/.cargo`, and nothing more is checked. Cargo
      takes the flags from the first of four sources it finds, in this
      order: `CARGO_ENCODED_RUSTFLAGS`; `RUSTFLAGS`; all matching
      `target.<tuple>.rustflags` and `target.<cfg>.rustflags` entries,
      joined together; `build.rustflags`. It does not merge the four
      sources with each other. While the step's
      `RUSTFLAGS` is set, only `CARGO_ENCODED_RUSTFLAGS`, which is refused,
      could replace them;
    - every `RUSTUP_` variable except `RUSTUP_HOME`. `RUSTUP_TOOLCHAIN`
      chooses the toolchain ahead of `agent/fuzz/rust-toolchain.toml`
      (review of f6750dd), and the exact version check in the Toolchain
      step does not cover the build step, whose environment an earlier step
      can change through `$GITHUB_ENV`. The rest are refused by prefix
      rather than listed: rustup is the runner's, not pinned (the image the
      session read lists Rustup 1.29.3, Sources), and a prefix also covers
      variables that a later rustup adds, as `CARGO_` does for Cargo. A
      runner that sets another `RUSTUP_` variable fails the build, which
      names it; such a variable is then exempted here, with its reason, as
      the runner's environment. `RUSTUP_HOME` is exempt as the runner's
      environment, which may set it; the build step prints whether it is
      set. It selects the installed toolchains, whose files rustup checked
      against the release manifest when it installed them (D1) and does
      not check again when it runs them, and rustup's settings file, which
      can hold a toolchain override for a directory. A `RUSTUP_HOME` that
      points elsewhere is therefore trusted as much as the runner's default
      `~/.rustup`. The build step's second exact version check shows which
      toolchain was chosen, not that its files are unchanged. When
      `CARGO_HOME` is not set, Cargo uses `$HOME/.cargo`, and when
      `RUSTUP_HOME` is not set, rustup uses `$HOME/.rustup`, so `HOME` then
      selects the same directories, trusted in the same way
      (assumption 20). The build step prints `HOME` beside the two, so
      that a log that reports both as not set, as the CI run on 896202f
      did, also shows where they are (senior security audit of 896202f);
    - `LIBRARY_PATH`, which the GCC driver that links the targets for rustc
      searches for `-l` libraries, and `LD_RUN_PATH`, which ld writes into
      a binary as its run-time search path when it is given no `-rpath`
      (review and senior security audit of f6750dd). cc 1.12.0 leaves
      `LIBRARY_PATH` out of its list of compiler variables because it only
      changes linking (Sources), which is why the earlier list missed it.
      `LD_LIBRARY_PATH` is not refused: like `LD_PRELOAD`, it changes every
      dynamically linked program the step runs, `bash` and `cargo`
      included, so it is the runner's environment (assumption 20);
    - the variables through which `cc` 1.12.0, which libfuzzer-sys's
      `build.rs` calls (lines 24-38), chooses the compiler, the archiver,
      their flags and the C++ library: `CC`, `CXX`, `CFLAGS`, `CXXFLAGS`,
      `CPPFLAGS`, `AR`, `ARFLAGS`, `RANLIB`, `RANLIBFLAGS`, `CXXSTDLIB`,
      `CXXSTDLIB_STATIC` and `NVCC`, each also with a `HOST_` or `TARGET_`
      prefix and with any `_` or `-` suffix, which covers cc's per-triple
      forms such as `CXX_x86_64-unknown-linux-gnu` and
      `CXX_x86_64_unknown_linux_gnu`; its `CC_` switches
      (`CC_FORCE_DISABLE`, `CC_SHELL_ESCAPED_FLAGS`,
      `CC_KNOWN_WRAPPER_CUSTOM` and others); `CRATE_CC_NO_DEFAULTS`; and
      `CROSS_COMPILE`;
    - the variables that cc 1.12.0 lists as read by GCC and Clang
      themselves, to find headers, subprograms or options: `CPATH`,
      `C_INCLUDE_PATH`, `CPLUS_INCLUDE_PATH`, `OBJC_INCLUDE_PATH`,
      `OBJCPLUS_INCLUDE_PATH`, `COMPILER_PATH`, `GCC_EXEC_PREFIX`,
      `CCC_OVERRIDE_OPTIONS` and `CLANG_NO_DEFAULT_CONFIG`.
      `SOURCE_DATE_EPOCH`, in the same list, only changes timestamps and is
      not refused. The Apple-only variables are not refused, because CI
      builds on Linux;
    - `BASH_ENV`; every variable whose name begins with `BASH_FUNC_`,
      which is how bash passes an exported function to the bash it starts
      (`BASH_FUNC_<name>%%`); and `SHELLOPTS` and `BASHOPTS`, which a bash
      started without `-p` reads to turn on options before the script's
      first line. The `BASH_FUNC_` prefix matches the variable of every
      exported function, whatever its name, so no name is listed. That is
      a statement about the pattern, not about protection: a refusal runs
      only after bash has imported the functions, so without `-p` a
      function named like a command the checks use, or named `command`,
      would act first (assumption 20). The step's shell is
      `bash --noprofile --norc -p -eo pipefail {0}`, which ignores all four
      (assumption 20; senior security audit of 896202f; review and senior
      security audit of 1d79768; the session's VM runs, Sources). They are
      refused as well, as a second layer: each is cheap to refuse and, in
      a build step, can only be a setting that arrived by mistake. Under
      `-p` bash does not import an exported function but still passes its
      `BASH_FUNC_<name>%%` variable on to the programs it starts, so
      `env -0` lists it and the refusal sees it; and with `SHELLOPTS`
      holding `noexec`, which `-p` ignores, the step runs and refuses it
      (the session's VM runs, Sources). The refusals also make this step
      the one that catches any of the four set for the whole workflow,
      which the steps without `-p` do not resist (assumption 20). If the
      shell line ever lost `-p`, the refusals alone would not be enough:
      `noexec` would stop the script before them, and an exported function
      could defeat them, as the same runs showed. A runner that sets one of
      them fails the build, which names it, as for an unexpected `RUSTUP_`
      variable; the runner of the CI run on 1fff2ab set none (Sources).
      `POSIXLY_CORRECT` and `BASH_COMPAT`, which bash reads even under
      `-p`, and `EXECIGNORE` are not refused but trusted as the runner's
      environment (assumption 20);
    - a `.cargo/config` or `.cargo/config.toml` in `agent/fuzz/` or any
      directory above it, up to `/`, or in `CARGO_HOME` (else
      `$HOME/.cargo`). Those are the places Cargo reads configuration
      files from. Where both names exist in one directory, Cargo uses the
      one without the extension; both are refused. Such a file could set
      keys that have no variable, and could pull in other files through
      `include`. Its `[env]` table sets variables for build scripts, rustc
      and `cargo run`: by default only those not already in the
      environment, such as `CUSTOM_LIBFUZZER_PATH`, and with
      `force = true` even over the environment (Sources).
    The variables are taken from `env -0`, not from the shell's own
    variables, so that a name the shell cannot hold, such as
    `CXX_x86_64-unknown-linux-gnu`, is seen too. The step fails if that
    listing does not include `PATH`. It runs `env`, and later `rustc` and
    `cargo`, through bash's `command`, which skips a shell function named
    `env`, `rustc` or `cargo`. That is a second layer behind privileged
    mode: `command` does not skip a function named `command` itself, and
    does not protect the builtins the checks use, such as `exit` or `read`
    (assumption 20). Each name is tested against one extended
    regular expression with bash's `[[ =~ ]]`, which returns 0 on a match,
    1 on no match and 2 when the pattern does not compile (Sources). An
    `if` would treat 2 as no match and admit every variable (review of
    896202f), so the test fails closed in two ways: before reading the
    environment, the step checks that the pattern matches
    `RUSTUP_TOOLCHAIN`, `CXX_x86_64-unknown-linux-gnu`, `LIBRARY_PATH`,
    `BASH_ENV` and `BASH_FUNC_probe%%`; and in the loop, any status other
    than 0 and 1 fails the step.
    Among the files `build.rs` compiles, libFuzzer's own C++ sources read
    only `TMPDIR`. Its `afl/` driver, which reads more, is in a
    subdirectory that is not compiled.
30. The stop-commands token is 16 random bytes, new in each step, as
    GitHub's documentation asks ("randomly generated and unique for each
    run").
31. The six altered lock files (D7 step 2) are chosen to reach the rules of
    D8, and each must produce the message of its rule:
    - rule 1 by a `[metadata]` section (`unexpected section [metadata]`);
    - rule 2 by a second `libc` entry (`more than one entry named libc`);
    - rule 3 by a changed `sha2` checksum, a changed `sha2` dependency list
      and a CRLF line ending on the `sha2` entry's checksum line (each
      `differs from every entry of agent/Cargo.lock, which also has
      sha2`). The CR is on the checksum line so that the entry keeps its
      name. Until round 10 it was on the name line. There the name no longer
      matched `sha2`, and the copy was refused by rule 4's fallthrough
      instead, which the senior security audit of 2f957e5 found;
    - rule 4 by an unapproved crate (`unapproved-crate 1.0.0: not in
      agent/Cargo.lock and not approved for fuzzing`).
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
39. The system C++ compiler is not pinned. It is the compiler that builds
    libFuzzer's C++ sources for the fuzz targets, which libfuzzer-sys
    0.4.13's `build.rs` calls through `cc` 1.12.0: `c++` from the runner
    image in CI, whose version the job prints, and the Xcode Command Line
    Tools' clang on macOS. Like `nft` in ADR 0002 D3 and `gpg` in
    assumption 38, it is an exception to the pinning rule of `CLAUDE.md`
    (the user's decision of 2026-12-17). The user's condition is that the
    C++ code does not end up in the product binaries in any way. On
    2026-12-17 the session checked it, and the architect checked the same
    files at 2f957e5:
    - `cc` is not in `agent/Cargo.lock`, so no shipped crate's build can
      call it;
    - the agent workspace's members are the crates under `agent/crates/`:
      four on that day, six since ADR 0004 added `surma-agent-core` and
      `surma-agent`, seven since ADR 0005 added `surma-agent-io`.
      `agent/fuzz/` is a separate workspace (D3);
    - no shipped crate has a build script (`build.rs` or a `build` key);
    - of the 28 crates the shipped crates depend on, five have build
      scripts: `curve25519-dalek` 5.1.0, `libc` 0.2.189, `proc-macro2`
      1.0.107, `quote` 1.0.47 and `rustix` 1.1.6. The other 23 have none:
      22 declare `build = false`, and `curve25519-dalek-derive` 0.1.1 has
      no `build` or `links` key and no top-level `build.rs`. The five run
      `rustc` probes and set `cfg`s. `libc`'s also runs `emcc
      -dumpversion` if `emcc` is on `PATH`, and `freebsd-version` if
      `LIBC_CI` is set. That output only sets `cfg`s that select
      Emscripten, FreeBSD and VxWorks code, which no Linux build compiles.
      None of the five compiles C or C++ or links a library;
    - the shipped binaries are linked through the build host's C toolchain,
      which includes the system linker, against its C library, the system C
      library. That library is C, not C++, and this decision does not
      change it. The linker itself may be the system's or, on some targets,
      the one the Rust toolchain ships (`rust-lld`, by default on
      `x86_64-unknown-linux-gnu`; Sources). It is a tool that joins the
      binary. Whatever language it is written in, its own code is not
      linked into the agent. That the C toolchain and the C library are not
      pinned is an exception of its own in `CLAUDE.md` (the user's decision
      of 2026-12-17, worded more exactly on 2026-12-23).
    On 2026-12-23 the architect checked the first four points again, by
    reading the files, for the six crates there were then, and they hold:
    `cc` is not in `agent/Cargo.lock`, none of the six has a build script or
    a `#[link]` attribute, and they still depend on 28 crates, of which the
    same five, at the same versions, have build scripts (Sources).
    The seventh crate, `surma-agent-io`, was not part of that check. It holds
    code moved from `surma-agent`, which had neither a build script nor a
    `#[link]` attribute, and is to have neither itself. Its only direct
    outside dependency is `rustix`, at the same version and with features the
    workspace already used, so the 28 crates stay the same. The pull request
    that adds the crate checks both.
    The exception lasts only while that stays true. A change that brings
    `cc`, or any other C or C++ compilation, or that links a C or C++
    library beyond the system C library above, into `agent/Cargo.lock` or
    a shipped crate's build needs the user's decision again.
    A tripwire enforces part of the condition (the user's choice of
    2026-12-17, after the senior security audit of f6750dd, extended by the
    user's decisions of 2026-12-17 after the senior security audit of
    896202f, "ban pkg-config and vcpkg", and after the review and senior
    security audit of 1d79768, "yes, run fix round 7 and ban gcc").
    `agent/deny.toml` bans the crates `cc`, `gcc`, `cmake`, `bindgen`,
    `pkg-config` and `vcpkg`, each with a reason that cites this
    assumption, so `cargo deny --locked check` fails the `rust` job if one
    of them enters `agent/Cargo.lock`'s graph for the targets that its
    `[graph]` lists. In the session's runs of the pinned cargo-deny 0.20.2,
    the check failed with `error[banned]` when a package named after any of
    `cc`, `gcc`, `cmake`, `bindgen`, `pkg-config` and `vcpkg` was added to
    a workspace crate as a build dependency, and when `cc` was added as a
    dev dependency (Sources). For `gcc`, added in round 7, the run used
    1fff2ab's policy and gave exit 2 with exactly one error,
    `error[banned]: crate 'gcc = 0.1.0' is explicitly banned`, with the
    entry's reason; under 1d79768's policy the same case passes. The
    `rust` job runs this check under `bash -e {0}`, without bash's
    privileged mode (the CI run on 1fff2ab, Sources), so a stray shell
    setting could make the step pass without running it; assumption 20
    says what catches that and what does not. `cc` compiles C or C++ from
    a build script, and so
    does `gcc`, the name under which `cc` was published before it was
    renamed; `cmake` runs CMake and the C or C++ compiler, and `bindgen`
    runs libclang over C headers. `pkg-config` and `vcpkg` find a C or C++
    library, installed on the system or built by vcpkg, for a build script
    to link, so its code would enter the shipped binaries without being
    compiled in the build. None of `gcc`, `pkg-config` and `vcpkg` is in
    `agent/Cargo.lock` or `agent/fuzz/Cargo.lock` (checked by the session
    on 2026-12-17 for `pkg-config` and `vcpkg`, and for `gcc` by the
    architect's search of both files at 1d79768 and at 1fff2ab and by the
    session at 1fff2ab). `[graph]` does not set
    `exclude-dev`, so the ban covers dev-dependencies too, which never
    reach the shipped binaries; that is stricter than the condition, and
    such a change also goes to the user.
    The tripwire does not catch:
    - a build script that runs a compiler itself, for example `c++` or
      `clang`;
    - a build script that links a library without `pkg-config` or `vcpkg`,
      with a bare `cargo:rustc-link-lib` instruction, usually in a package
      with a `links` key;
    - a build script's other link instructions: `cargo:rustc-link-search`,
      which adds a directory to the library search path (`-L`);
      `cargo:rustc-flags`, which passes `-l` and `-L`; and
      `cargo:rustc-link-arg` and its per-target forms
      (`rustc-link-arg-bins` and the like), which pass any argument to the
      linker (`-C link-arg`), a library or an object file included
      (Sources);
    - a native library linked by a `#[link(name = ...)]` attribute on an
      `extern` block in a crate's Rust source, which needs no build script.
      Its `kind` is `dylib` by default, or `static`; `raw-dylib`, with
      which the compiler generates the import library itself, is valid
      only for Windows targets (Sources), so on the two Linux targets it
      fails to compile rather than link. `libc` 0.2.189 links the system C
      library this way: on Linux, built without its `std` feature, `c`,
      `m`, `rt` and `pthread` (`src/unix/mod.rs` 604-610); with `std`, it
      leaves them to the standard library (439-441). That is the system C
      library above, the accepted case. The architect's search on
      2026-12-17 found no other `#[link]` attribute for Linux in the
      shipped crates or their dependencies (Sources);
    - prebuilt object files or archives (`.o`, `.a`) shipped in a crate and
      linked from its build script;
    - a fork or copy of one of the banned crates under another name;
    - dependencies only for targets outside `[graph]`.
    A change of any of these kinds still needs the user's decision, and only
    review finds it. `agent/fuzz/deny.toml` does not have the ban, because
    libfuzzer-sys builds libFuzzer with `cc`.
40. Netlink framing (D4) is the kernel's, as `NLMSG_OK` and `NLMSG_NEXT`
    (`linux/netlink.h`) and `nla_ok` and `nla_next` (`net/netlink.h`)
    define it (Sources). A message has a 16-byte header and an
    `nlmsg_len` from 16 up to the bytes that remain. The next message
    starts at `nlmsg_len` rounded up to 4, or the datagram ends if that is
    past its end. An attribute has a 4-byte header and an `nla_len` from 4
    up to the bytes that remain. The next attribute starts at `nla_len`
    rounded up to 4. Its type is `nla_type` without the flags 0x8000 and
    0x4000. Leftover bytes that do not form a message or an attribute make
    the stream malformed; the kernel's own loops would skip them, but it
    never sends them, so the targets read them as a defect. Netlink and
    `nlmsgerr` fields are in host byte order, and `nfgenmsg`'s resource ID
    and nf_tables integer attributes are big-endian. A string attribute's
    value is its bytes without one terminating NUL. A get's reply is one
    datagram of exactly one message. Neither the spec nor ADR 0002 writes
    these rules out.
41. Inputs with no outcome in the spec or ADR 0002 are checked only as D4
    and this list say for them:
    - an attribute that the read or the classification uses, appearing
      twice in one stream (the kernel never sends one);
    - in `foreign_base_chains`, a chain whose hook, hook number or
      priority, or in family `inet` table name, appears twice. It stays
      checked in two cases. It fails the count if its attribute stream is
      malformed, or if its only hook is malformed, lacks a number or a
      priority, or holds a single one that is not 4 bytes long. It is not
      counted if another fact excludes it (D4) and no copy of the hook,
      its number or its priority is defective;
    - in `nft_events`, a message with such a duplicate leaves open only
      what it could set. `NFTA_GEN_ID` twice: `generation` may stay as it
      was or take any of the message's 4-byte values, and `overrun` may be
      set; if none of the values has 4 bytes, the message is lost events.
      The table name twice: `overrun` may be set; `surma_touched` may be
      set if the family is `inet` and one of the names is `surma`; and
      `foreign_chains_touched` may be set if the message type sets it and
      the family is not `inet` or one of the names is not `surma`. Every
      other field stays checked. A flag that another message sets must be
      set, and a later `NEWGEN` with one 4-byte `NFTA_GEN_ID` fixes
      `generation` again;
    - in `read_table`, an `inet` object with a malformed attribute after a
      table name other than `surma`;
    - in a read, bytes after the `NLMSG_DONE` or `NLMSG_ERROR` that ends a
      dump, in the same datagram;
    - an `NLMSG_DONE` with a body under 4 bytes or a positive error;
    - a name of 256 bytes or more (§25 does not bound names, and
      `NFT_NAME_MAXLEN` is 256 with the NUL);
    - the `rules` of recorded chains that share a name, if a rule names
      that name; the rest of the table stays checked;
    - two sets with the same name that both get an element dump;
    - an element of `NFTA_SET_ELEM_LIST_ELEMENTS` whose type is not
      `NFTA_LIST_ELEM` (1);
    - the errno of a failed read that is not an error reply;
    - the recorded table, other than `inconsistent`, after a failure that
      makes a read inconsistent.
    The `nft_read` model stops at an open point: from there on it checks
    neither the call's result nor the order and number of its requests,
    only what D4 keeps for every input. So a base chain with two names
    and a policy of 2 bytes must fail the read, but the target does not
    check it. An error reply or other failure met first keeps its outcome
    (D4), unless the reply to the last GETGEN is open. Only the entries on
    `rules`, on the errno and on the recorded table leave open no more
    than they name. This limits the target, not `surma-nft`: ADR 0002
    holds for the crate.
    The GETTABLE reply's own family and table name, and the GETSETELEM
    reply's set name, are not consulted: the request names them, and the
    kernel answers only for them.
42. Error replies and other failures (D4) follow spec §25 and ADR 0002
    (Public API for tests; assumption 37). Only an error reply, an
    `NLMSG_ERROR` or `NLMSG_DONE` with a negative error, to a request
    between the two GETGENs of a read whose two GETGEN replies differ
    makes the read inconsistent. An error reply to a GETGEN, and every
    other failure, fails the read, whatever the generation. An
    `NLMSG_ERROR` with error 0 in reply to a read request is such a
    failure. An error reply's errno is its absolute value, or 0 above
    65535, as for a batch. At 713c96d `surma-nft` disagreed in two
    places: `read_table` made any failure during a read whose generation
    changed an inconsistent read, and a receive error with errno `ENOENT`
    (2) on GETTABLE read as an absent table. Both were fixed in
    `surma-nft` before these targets merged. The `nft_read` seeds
    `failure-generation-changed` and `recv-enoent-table` failed against
    713c96d.
43. The fakes follow the `Socket` contract of `surma-nft` (ADR 0002,
    assumption 26): they pass on only what stands for kernel-sent
    datagrams, so the targets do not cover the sender check, which
    belongs to `surma-nlsock`. The fake command socket gives every reply
    datagram of a stamped item the last request's sequence number, so
    that mutations of replies are not all spent on mismatched numbers.
    Raw items keep their bytes, so mismatches are still reached. The
    fakes share their records with the harness, because `NetlinkKernel`
    does not give its sockets back.
44. `nft_read` uses the limits 2 sets, 16 elements, 8 rules and 8 ICMP
    types, so the set cap is 2 + min(4, 8) + 68 = 74 and is reachable
    within `-max_len`. The host has one controller, 192.0.2.1 (an RFC 5737
    documentation address), ports 443 and 8443, agent UID 990 and no
    failsafe. The host affects only the bound of the send buffer.
45. `nft_events` drains from a fresh `Events`, as `drain_events` does, and
    classifies every datagram item directly, truncated ones included,
    because their bytes are valid input to `classify_events`. The last
    `NEWGEN` sets the generation (ADR 0002, assumption 25).
46. ADR 0002 does not fix the order of the chain, rule and set dumps, so
    the `nft_read` model accepts any order, each once, and counts rules
    into recorded chains whatever the order. A GETSETELEM must follow the
    set dump. The seeds follow the crate's current order. Requests are
    checked for `NLM_F_REQUEST` (0x1), with `NLM_F_DUMP` (0x300) for
    dumps, and no other flag.
47. Not fuzzed: the exchange of `apply` and `probe` (sending, the receive
    loop and its bound, `leave` and `join`), which feeds `AckCollector`;
    and `encode_batch`, which reads no kernel input.
48. A seed's expected result is a literal written from the spec. Where
    the spec fixes no errno, the expectation is `Err` with any errno.
49. §25 bounds neither `G` nor `S` in the marker. The harness takes `G` as
    an unsigned 64-bit number, the width of the ruleset header's
    generation (§19), and `S` as a number from 1 to 65535. A marker with a
    larger value is unreadable.
50. The nightly run (D7). The user decided on 2026-12-22 that it runs
    nightly with about 30 minutes of fuzzing (asked "Do you want me to set
    up a 30-minute nightly fuzz run", the user answered "yes, set up the
    nightly fuzz run and extend the guard"). The rest is the architect's
    judgment of the same day:
    - The 30 minutes are the total over all the targets. With nine it was
      200 seconds each. With the eleven of 2026-12-23 it is 160 seconds
      each, 29 minutes 20 seconds in all. 200 seconds each would have taken
      almost 37 minutes, and nothing showed a need for more than the user
      had decided. Another target would make it 32 minutes, so whoever adds
      one sets the time again.
    - The run starts at 02:37 UTC. GitHub delays scheduled runs most at
      the start of every hour, and under high load may drop queued jobs
      (Sources); 02:37 is off the hour and the half-hour. A night whose run
      is dropped is not detected.
    - `timeout-minutes` is 60 on the nightly run. The run is expected to
      take about 31 minutes: 1,760 seconds of fuzzing, about 12 seconds of
      libFuzzer's own start-up over the eleven targets, and about 67 seconds
      for the other steps, as measured on pull-request runs (assumption
      1). 60 minutes is nearly twice that, which leaves room for a slow
      runner or slow downloads, since nothing is cached, and still ends a
      hung run within the hour. Pushes and pull requests keep 30.
    - One job serves both events, in `ci.yml`, so the nightly job cannot
      drift from the one that gates every change. A separate workflow
      would hold a second copy of the job, which is most of the file and
      changes often. A reusable workflow would avoid the copy, but GitHub
      names the check of a called job `<calling job> / <called job>`, so
      the required check `Rust fuzzing` and branch protection would have
      to change (the architect's knowledge, not checked against GitHub's
      documentation). The cost of one job is an `if:` on each of the other
      three jobs and three expressions on `github.event_name`, which GitHub
      sets and a contributor cannot choose. The event's name is read only
      in those expressions, never in a script.
    - The `go`, `rust` and `nftables` jobs are skipped on a schedule,
      because the user approved a nightly fuzz run, not a nightly run of
      them. GitHub reports a skipped job as successful, even to a required
      check (Sources). That cannot let a pull request into `main` merge: a
      scheduled run tests the latest commit of `main`, which is the head of
      no open pull request into `main`. A pull request into another branch
      could have that commit as its head, and which of two check runs of
      the same name GitHub then counts is not verified. Today the only
      ruleset covers the default branch (the session's check, 2026-12-22),
      so nothing is exposed; protecting another branch with these checks
      needs this revisited. The fuzz job's own `cargo deny` check runs
      nightly, so a night can fail on a new RustSec advisory against a
      crate in `agent/fuzz/Cargo.lock`, not only on a crash; the log says
      which. A
      nightly `govulncheck` and `cargo deny` of the shipped code would
      catch new advisories against it too; that is for the user to decide.
    - Concurrency groups are shared by the whole repository, at most one
      run waits in a group, and a newer waiting run cancels an older one
      (Sources). A scheduled run has the ref of `main`. In the group of
      the pushes to `main`, a nightly run of about 31 minutes would hold up
      a push run, and either run, waiting, could be cancelled by the other.
      The nightly run's group is therefore `ci-nightly`, which no run of
      the unmodified workflow can share, because a ref begins with `refs/`.
      A pull request that edits the workflow chooses its own group and
      `cancel-in-progress`, so its run could cancel or hold up a nightly
      run, as it already can a push run on `main`; GitHub offers no way to
      reserve a group name (the senior security audit of this change). The
      repository requires approval of pull-request runs from forks only
      for first-time contributors (the session's check, 2026-12-22). A
      night cancelled this way is not detected, any more than a dropped
      one. Two nightly runs start a day apart and stop within an hour, but
      a queue delay or a manual re-run can still make them meet; the later
      one then waits.
    - When a scheduled run fails, GitHub notifies the user who created the
      workflow or, after another user changed its `cron` syntax or
      re-enabled it, that user, if Actions notifications are on in their
      settings, where they can be limited to failed runs (Sources). This
      change adds the `cron` line, so the user whose commit adds it to
      `main` is expected to be notified. The session's commits carry the
      owner's git identity and the owner merges the pull requests, so that
      is expected to be the owner's account, `einot`; this is not verified.
      The run also
      shows on the Actions tab and on the commit it tested. Nothing else
      reports it: opening an issue would need a write permission or a new
      action, which the workflow's rules exclude. The architect did not
      check the owner's notification settings.
    - In a public repository GitHub disables scheduled workflows after 60
      days without activity in the repository (Sources). The workflow
      cannot notice. It is enabled again on the Actions tab, and whoever
      does so then gets the notifications.
    - A schedule runs only from the default branch (Sources), so the
      change that adds it is tested in two parts. Before it merges, its
      pull request's run shows that the workflow is valid and that pushes
      and pull requests keep every job and 30 seconds per target. A
      temporary commit on the branch then replaces `'schedule'` with
      `'pull_request'` in all six expressions (the three `if:`, the group,
      the timeout and `FUZZ_SECONDS`), so its run shows the skipped jobs,
      the `ci-nightly` group, a run with the nightly time per target and its
      duration on the runner. Its raw log is checked for every target's
      final statistics
      and for the `::<token>::` line that resumes workflow commands.
      `cancel-in-progress` tests `'pull_request'` and is not among the six,
      so it stays true in that run. While the temporary commit is the pull
      request's head, the skipped required checks count as passed, so it
      could be merged with the nightly values; the pull request therefore
      stays a draft, which GitHub does not merge, until the revert's own
      run has passed. The revert is pushed only after the temporary run has
      finished. The `cron` trigger, the scheduled run's ref, its
      `cancel-in-progress` and the notifications stay untested until the
      first nightly run. `workflow_dispatch` is not added: it too works
      only once the workflow is on the default branch, and a scheduled run
      can be re-run from the Actions tab.
    - What the log publishes, and the user's decision on it: assumption 15.
51. One `agent_inputs` input drives one parser, chosen by its first byte,
    instead of all seven. A mutation then works on one grammar, and a crash
    names its parser. libFuzzer divides the time between the parsers by
    itself, so nothing guarantees `host-id` a share. Its form is small, and
    the seeds cover each of its rules: an ID with and without the LF, and
    refused texts with a digit too few or too many, a missing or misplaced
    hyphen, an uppercase text, the letter `g`, the all-zero ID and other
    endings.
    The seeds of the seven parsers do not stand at every edge (D6). Among
    those without a seed are the bytes next to TAB and LF (0x08 and 0x0B),
    the first address of each multicast range (only the failsafe prefixes
    `224.0.0.0/4` and `ff00::/8` start there), the first address after the
    IPv4-mapped range, and most characters next to the digits and letters
    that names, keys and IDs allow. There the oracle, which checks every
    input against ADR 0004's rules, has to find a fault, if a mutation
    reaches it.
    The harness pads a configuration file to the 65,536-byte limit. A
    `-max_len` above the limit would reach it too, but libFuzzer would then
    spend its time on inputs of that size.
52. Points that ADR 0004, D4 leaves open, and how the `agent_inputs` oracle
    reads them:
    - it accepts any of a line's faults (D4), so a change in the order of
      the crate's checks within a line is not a violation;
    - a file over the size limit is `TooLarge` whatever its lines hold;
    - an over-long line and a line with a refused byte have no other fault;
    - the items of `allow_ssh_from` are trimmed like those of `addresses`,
      and a blank next to a prefix's `/` is a `BadPrefix`;
    - RFC 4291's text form allows uppercase digits, and `::` stands for at
      least one group. An embedded dotted quad must be last and, like an
      IPv4 address, has no leading zeros;
    - an address that ADR 0004 does not exclude is accepted: loopback,
      link-local, `240.0.0.0/4` other than the broadcast address, and
      IPv4-compatible IPv6 (`::192.0.2.1`).
    If the crate disagrees with one of these, that is a question about ADR
    0004 for the architect; the oracle is not changed to match the crate.
    The harness writes the known sections and keys as literals. Once per
    process it checks that `MAX_CONFIG_FILE`, `MAX_CONFIG_LINE` and
    `MAX_SAVED_RULESET` equal ADR 0004's values, and that `SURMA_CONF_KEYS`,
    `AGENT_CONF_KEYS`, `HELPER_CONF_KEYS`, `BOOT_WAIT_MIN_SECONDS`,
    `BOOT_WAIT_MAX_SECONDS` and `BOOT_WAIT_DEFAULT` equal ADR 0005's.
53. `PublicKey` has neither an accessor for its bytes nor `PartialEq`, and no
    shipped crate changes for the targets (D3). The harness therefore
    compares a parsed key with `PublicKey::from_bytes` of the expected bytes
    through their `Debug` text, which today prints the bytes. Once per
    process it checks that this text differs for two different keys, so that
    the comparison cannot become empty unnoticed. Independently of `Debug`,
    the seed of key 1 must give a key that verifies the signature of vector
    `minimal`, and the seed of the base point one that does not.
    Whether 32 bytes are a valid key is left to `PublicKey::from_bytes`,
    which ADR 0004 names as the rule; a fault in it is not found here.
54. Few mutations of a saved file keep its length equal to what its header
    announces, so the odd layout of `saved_ruleset` builds files that fit
    the header. A header that announces more than 863,342 bytes gets a
    110-byte file, because `new` must refuse it at any length: its counts
    exceed the limits. This keeps such inputs fast.
55. Not found by `agent_inputs` and `saved_ruleset`:
    - a misreading of ADR 0004 that the crate and the oracle share. The
      literal results of the seeds guard the boundaries they stand on;
    - anything outside `surma-agent-core`: the file checks, the read bound,
      the number of key files and the order in which files are read. These
      have Tier 2 tests (ADR 0004, D15);
    - `helper_config`, `notify_target`, and the digest that the client
      compares with `CommitResult`, which is not public. These have Tier 1
      tests;
    - a missing check of the smallest or the largest size in
      `SavedRuleset::new`. The length rule alone already refuses every file
      under 110 bytes and, at the default limits, every file over 863,342,
      so removing either check changes no result;
    - which of a line's several faults is reported (assumption 52);
    - a loop or an allocation that is slow but ends within the 10-second
      timeout and the memory limit.

## Consequences

- The §44 bullet on fuzzing names libFuzzer and `agent/fuzz/` instead of
  cargo-fuzz. The Network Agent's handling of controller messages gets
  targets when it exists.
- The deterministic robustness test in `surma-ipc` stays. It runs in
  `cargo test` without the nightly.
- A change in `agent/Cargo.lock` to a crate the fuzz workspace also uses
  (for example `libc`, `sha2`, `ed25519-dalek` or `surma-nft`) needs the
  same change in
  `agent/fuzz/Cargo.lock`, or the fuzzing job fails (D8). Changes to crates
  the fuzz workspace does not use need nothing.
- A change to the ruleset limits, the vectors, the IPC contract, ADR
  0002's netlink encoding or read rules, §25's marker grammar, or the
  grammars and limits of ADR 0004, D4 and ADR 0005, D2 and D6 needs the
  harness's spec literals and seeds to follow; the corpus tool's checks fail
  until they do. A new key in one of the configuration files, or a check of a
  value that is accepted unchecked today (issues #31, #37, #41), is such a
  change.
- Changing the nightly or a fuzzing crate is a dependency change: it needs
  the user's approval and, under `CLAUDE.md`, a senior security audit
  before it merges.
- The system C++ compiler is unpinned under a recorded exception with a
  condition (assumption 39). A change that would bring C or C++
  compilation, or a linked C or C++ library beyond the system C library,
  into the shipped agent's build, such as the `cc` crate in
  `agent/Cargo.lock`, needs the user's decision again. `cargo deny` fails
  the `rust` job if `cc`, `gcc`, `cmake`, `bindgen`, `pkg-config` or
  `vcpkg` enters the agent's graph; a build script that runs a compiler
  or links a library without them, a library linked by a `#[link]`
  attribute, and prebuilt object files in a crate, are left to review
  (assumption 39).
- The nftables codec's decoders of kernel replies (ADR 0002, open item 8)
  have targets: `nft_acks`, `nft_events`, `nft_marker` and `nft_read`
  (D4). The batch exchange of `apply` and `probe` has none yet
  (assumption 47).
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
- **One job per target in a matrix:** builds everything once per target.
- **A `cfg(fuzzing)` switch that skips signature verification to reach
  deeper states:** rejected. Shipped code never gets one; signed seeds
  reach a successful commit instead.
- **A lock check that requires every entry of `agent/Cargo.lock`:** fails
  once the agent workspace has crates the targets do not use (D8).
- **A separate workflow for the nightly run:** a second copy of the fuzz
  job, which would drift from the one that gates changes (assumption 50).
- **A reusable workflow called by both:** renames the required check
  `Rust fuzzing` (assumption 50).
- **Fuzzing the later targets after a crash on the nightly run:** makes
  the two events behave differently (assumption 13).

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
  one, or by two for ipc_session on 2026-12-17. The one is the empty input
  libFuzzer runs before the seeds (`FuzzerLoop.cpp` 810-812, below); the
  second for ipc_session was not established. Used in D7 and assumption 25.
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
- libfuzzer-sys 0.4.13, the copy of the published crate in the local Cargo
  registry, read 2026-12-17 for round 10:
  - `build.rs` 1-40: `CUSTOM_LIBFUZZER_PATH` is read with `std::env::var`
    (line 3), so a Cargo configuration file's `[env]` table reaches it;
    otherwise `cc::Build` compiles every `.cpp` in `libfuzzer/` as C++17
    (24-38). Used in D7 and assumptions 20, 29 and 39.
  - `src/lib.rs` 59-73 and 82-97: `LLVMFuzzerTestOneInput` runs the target
    under `catch_unwind` and aborts on a panic, and `initialize` installs a
    panic hook that calls the previous hook and then aborts. Used in D4.
  - `libfuzzer/FuzzerDriver.cpp`: `-runs` sets `MaxNumberOfRuns`
    (721-722); when not every input is a file, the driver reaches `Loop`
    (756, 862-882, 922-923). `libfuzzer/FuzzerLoop.cpp`: each callback
    counts one run (594-597); `Loop` calls `ReadAndExecuteSeedCorpora`
    first (872), which runs the empty input once (810-812) and then every
    seed file (831-840) without consulting `MaxNumberOfRuns`;
    `TryDetectingAMemoryLeak` can run an input again (680-696); the warning
    about no interesting inputs is printed only when `MaxNumberOfRuns` is
    not zero (853-857); `MaxNumberOfRuns` is first checked in the fuzzing
    loop (891). Used in assumption 25.
- cc 1.12.0, `src/lib.rs`, the copy in the local Cargo registry, read
  2026-12-17: the documented variables (65-183); the per-target forms
  `<VAR>_<triple>`, `<VAR>_<triple with underscores>`, `HOST_<VAR>` or
  `TARGET_<VAR>`, and `<VAR>` (5506-5523), used for the compiler
  (`env_tool`, 4564), `CXXSTDLIB` (4654), `CXXSTDLIB_STATIC` (4731), `AR`
  (4794), `RANLIB` (4839) and the flag variables (`envflags`, 5543-5565);
  `CRATE_CC_NO_DEFAULTS` (2856); `CPPFLAGS` and `CXXFLAGS` (2884-2885);
  the variables GCC and Clang read themselves (5415-5442); `c++` as the
  default C++ compiler on Linux (4271-4290). Used in D7 and assumption 29.
- The manifests and build scripts of the shipped crates' dependencies, in
  the local Cargo registry, read 2026-12-17. Five have a build script:
  `curve25519-dalek` 5.1.0, `libc` 0.2.189 (78-141, 318-374),
  `proc-macro2` 1.0.107, `quote` 1.0.47 and `rustix` 1.1.6. Of the other
  23, 22 declare `build = false`, and `curve25519-dalek-derive` 0.1.1 has
  no `build` or `links` key and no top-level `build.rs` (found by the
  supervisor's review of round 10). Used in assumption 39.
- The Cargo Book, read 2026-12-17 by the session through its fetch tool.
  https://doc.rust-lang.org/cargo/reference/environment-variables.html
  was read in full in one fetch.
  https://doc.rust-lang.org/cargo/reference/config.html was read in two
  fetches. The first returned the page's first ~39,900 characters
  verbatim and the rest only as a model-written summary. The second
  returned the rest of the page as page text, from character 39,938,
  covering "[install]" to "[term]", including "[profile]" and "[target]".
  The statements below were not checked character by character against
  the pages:
  - "Hierarchical structure": configuration files are read from
    `<dir>/.cargo/config.toml` in the current directory and every parent
    up to `/`, then from `$CARGO_HOME/config.toml`; the legacy name
    `.cargo/config` is also read, and wins if both exist in one directory;
  - "Command-line overrides": `--config` overrides environment variables,
    which override configuration files;
  - "Including extra configuration files": a top-level `include` key;
  - "Environment variables" (configuration page): keys map to
    `CARGO_<KEY>`; only integer, boolean, string and some array values are
    supported;
  - "Environment: not supported" is marked on `paths`, `include`,
    `net.ssh.known-hosts`, `profile.<name>.package.<name>` and every
    `source.<name>.*` key, and `target.<cfg>.linker` and
    `target.<cfg>.runner` have no "Environment:" line;
  - "[profile]" and "[target]", and "Configuration environment variables"
    on the environment variables page: `CARGO_PROFILE_<name>_DEBUG_ASSERTIONS`
    (`profile.<name>.debug-assertions`),
    `CARGO_PROFILE_<name>_OVERFLOW_CHECKS`
    (`profile.<name>.overflow-checks`) and `CARGO_TARGET_<tuple>_LINKER`
    (`target.<tuple>.linker`);
  - "[env]": sets variables for build scripts, rustc invocations,
    `cargo run` and `cargo build`; it does not override variables already
    set unless `force = true`;
  - the environment variables page: Cargo reads `CARGO_HOME`,
    `CARGO_TERM_COLOR` (`term.color`), `RUSTC`, `RUSTC_WRAPPER`,
    `RUSTC_WORKSPACE_WRAPPER`, `RUSTFLAGS` and `CARGO_ENCODED_RUSTFLAGS`;
  - "build.rustflags" (configuration page): the flags come from the first
    of four sources found, in this order: `CARGO_ENCODED_RUSTFLAGS`;
    `RUSTFLAGS`; "All matching `target.<tuple>.rustflags` and
    `target.<cfg>.rustflags` config entries, joined together";
    `build.rustflags`. The four sources are not merged with each other.
  Used in D7 and assumptions 20 and 29.
- cargo-deny, the bans configuration page,
  https://embarkstudios.github.io/cargo-deny/checks/bans/cfg.html, and the
  configuration page's package specs and `[graph]` sections,
  https://embarkstudios.github.io/cargo-deny/checks/cfg.html, read
  2026-12-17 by the architect through a fetch tool that summarized the
  pages; the statements here rest on the lines it quoted. The pages show
  no version: they are the current documentation, not a copy for the
  pinned 0.20.2, so a run of 0.20.2 settles that it accepts the syntax.
  - `deny` "Determines specific crates that are denied"; each entry is a
    package spec, as a string or as a table with a `crate` key, with an
    optional `reason` ("surfaced in diagnostic output"), `wrappers` and
    `use-instead`;
  - a package spec that is just a crate name matches every version ("`*`
    meaning it will match against all versions");
  - the older `name`/`version` table form "is deprecated and should not be
    used";
  - `[graph]`: "By default, cargo-deny will consider every single crate
    that is resolved by cargo, including target specific dependencies",
    narrowed by `targets`; dev-dependencies are left out only with
    `exclude-dev`. The pages do not say whether build-dependencies are in
    the graph; the session's run of 0.20.2, below, shows that they are.
  Used in assumption 39 and `agent/deny.toml`.
- cc 1.12.0, `src/lib.rs` 1768-1770, the copy in the local Cargo registry,
  read 2026-12-17 by the architect: variables "that only change
  diagnostics, logs, temporary files or linking are left out" of cc's
  list, "such as `GCC_COLORS`, `CC_PRINT_OPTIONS`, `TMPDIR` and
  `LIBRARY_PATH`". Used in assumption 29.
- The local Cargo registry, read 2026-12-17 by the architect: the folder
  `registry/src/index.crates.io-1949cf8c6b5b557f/libfuzzer-sys-0.4.13/`
  holds a `.cargo-ok` file. That Cargo compiles a marked folder without
  checking it again is the senior security audit's finding on f6750dd,
  not read in Cargo's source here. Used in assumption 29.
- actions/runner-images, `images/ubuntu/Ubuntu2404-Readme.md`, Image
  Version 20261129.29.1, read by the session on 2026-12-17 and recorded as
  reported (the architect did not read it): its Rust Tools section lists
  Cargo 1.100.1, Rust 1.100.1, Rustdoc 1.100.1, Rustup 1.29.3 and Rustfmt
  1.11.0, and the file names neither `CARGO_HOME` nor `RUSTUP_HOME`. Used
  in assumption 29.
- The session's runs of the pinned cargo-deny 0.20.2 on 2026-12-17, on
  scratch copies of the workspace, recorded as reported (the architect
  did not run them). Against 896202f's policy:
  - with that policy, `agent/` and `agent/fuzz/` each exit 0;
  - `cc` added to the workspace crate `surma-ruleset` as a build
    dependency: exit 2, `error[banned]`, with the ban's reason quoted;
  - `cc` added to `surma-ruleset` as a dev dependency: exit 2,
    `error[banned]`;
  - path packages named `cmake` and `bindgen` added to `surma-ruleset` as
    build dependencies: exit 2, `error[banned]` for each;
  - the `cc` build-dependency case under the policy before the ban (no
    `deny` list): exit 0, with no banned output.
  Against the policy with `pkg-config` and `vcpkg` added to the ban (this
  change's `agent/deny.toml`, applied to a scratch copy of 896202f):
  - with that policy, `agent/` and `agent/fuzz/` each exit 0;
  - path packages named `pkg-config` and `vcpkg`, each added on its own to
    `surma-ruleset` as a build dependency: exit 2, with exactly one error,
    `error[banned]`, quoting that crate's reason;
  - the `pkg-config` case under 896202f's `agent/deny.toml`: exit 0, with
    no banned output.
  Against 1fff2ab's policy, with `gcc` added to the ban in round 7, on a
  scratch copy of 1fff2ab's tree:
  - with that policy, `agent/` and `agent/fuzz/` each exit 0;
  - a path package named `gcc`, version 0.1.0, added to `surma-ruleset` as
    a build dependency: exit 2, with exactly one error,
    `error[banned]: crate 'gcc = 0.1.0' is explicitly banned`, quoting the
    `gcc` entry's reason and showing the path
    `(build) surma-ruleset v0.1.0`;
  - the same case under 1d79768's `agent/deny.toml`: exit 0, with no
    `banned` output;
  - neither lock file contains `gcc`.
  Used in assumption 39.
- GNU Bash manual, "Conditional Constructs", the `[[…]]` entry,
  https://www.gnu.org/software/bash/manual/html_node/Conditional-Constructs.html,
  read 2026-12-17 by the architect through a fetch tool that quoted it:
  with `=~`, "The return value is 0 if the string matches the pattern, and
  1 if it does not. If the regular expression is syntactically incorrect,
  the conditional expression returns 2." Used in assumption 29. The
  manual's pages on shell functions and the `command` builtin could not
  be read on 2026-12-17 (the server answered HTTP 429), so what D7 and
  assumptions 20 and 29 say about exported functions
  (`BASH_FUNC_<name>%%`) and `command` rests on the reviews and senior
  security audits of 896202f and 1d79768 and on the architect's
  knowledge, not on the manual. The session's VM runs of 2026-12-17
  (below) showed, for bash 5.2.21, what bash does with an exported
  function with and without `-p`, including one named `exit` and one
  named `command`. That `command` skips a function named `env`, `rustc`
  or `cargo` was not among them and still rests on knowledge.
- GNU Bash manual, read 2026-12-17 by the architect through a fetch tool
  that summarized the pages and quoted short excerpts; the statements
  here rest on those excerpts and summaries, not on a full reading:
  - "Bash Startup Files",
    https://www.gnu.org/software/bash/manual/html_node/Bash-Startup-Files.html:
    a non-interactive bash "looks for the variable `BASH_ENV` in the
    environment" and uses its expanded value "as the name of a file to
    read and execute"; started with unequal effective and real user (group)
    ids, "no startup files are read, shell functions are not inherited from
    the environment", "the `SHELLOPTS`, `BASHOPTS`, `CDPATH`, and
    `GLOBIGNORE` variables, if they appear in the environment, are
    ignored", and the effective user id is set to the real one; "If the -p
    option is supplied at invocation, the startup behavior is the same, but
    the effective user id is not reset."
  - the one-page manual, https://www.gnu.org/software/bash/manual/bash.html,
    "The Set Builtin": `-p` begins "Turn on privileged mode. In this mode,
    the `$BASH_ENV` and `$ENV` files are not processed," and, as the tool
    summarized the rest of the entry, shell functions are not inherited
    from the environment and `SHELLOPTS`, `BASHOPTS`, `CDPATH` and
    `GLOBIGNORE` are ignored if they appear in it; `-n` is "Read commands
    but do not execute them", and `-o noexec` is the same as `-n`. The
    separate pages "The Set Builtin" and "Bash Variables" could not be
    read (HTTP 429, twice each).
  Used in D7 and assumptions 20 and 29. The session's VM runs below
  showed the same for `BASH_ENV`, exported functions, `SHELLOPTS` and
  `BASHOPTS`; what `-p` does with `ENV`, `CDPATH`, `GLOBIGNORE` and the
  effective user id rests on the manual alone. Neither source says which
  other variables bash still reads under `-p`; that it reads
  `POSIXLY_CORRECT` and `BASH_COMPAT` comes from the senior security
  audit of 1fff2ab and the session's check below.
- GitHub Docs, Workflow syntax for GitHub Actions,
  https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax,
  read 2026-12-17 by the architect through the same fetch tool: with
  `shell: bash` the runner runs `bash --noprofile --norc -eo pipefail {0}`,
  and with no shell on Linux `bash -e {0}`; a step's `shell` overrides the
  job's default; a custom shell is a template
  `command [options] {0} [more_options]`, whose first word is the command
  and whose `{0}` is replaced by the script's file name, and with which
  "You can take full control over shell parameters", so the template here
  gives `-e` and `-o pipefail` itself. Used in D7 and assumption 20.
- The Cargo Book, Build scripts,
  https://doc.rust-lang.org/cargo/reference/build-scripts.html, read
  2026-12-17 by the architect through the same fetch tool: `rustc-link-arg`
  and its `-bin`, `-bins`, `-tests`, `-examples`, `-benches` and `-cdylib`
  forms pass `-C link-arg=FLAG`; `rustc-link-lib` passes `-l`;
  `rustc-link-search` passes `-L` "to add a directory to the library
  search path"; `rustc-flags` "only allows the `-l` and `-L` flags, and is
  equivalent to using `rustc-link-lib` and `rustc-link-search`". The page
  writes them `cargo::KEY=VALUE`; `cargo:KEY=VALUE` is the form for Cargo
  before 1.77. Used in assumption 39.
- The Rust Reference, External blocks,
  https://doc.rust-lang.org/reference/items/external-blocks.html, read
  2026-12-17 by the architect through the same fetch tool: the `link`
  attribute "specifies the name of a native library that the compiler
  should link with for the items within an `extern` block"; its `kind` is
  `dylib` (the default), `static`, `framework` (macOS only) or
  `raw-dylib`, which "instructs the compiler to generate an import library
  during compilation", and "`raw-dylib` is only supported on Windows.
  Using it when targeting other platforms will result in a compiler
  error." Used in assumption 39.
- The four shipped crates in the worktree at 1d79768, and the 28 crates
  they depend on in the local Cargo registry, searched 2026-12-17 by the
  architect for `#[link`, `link(name`, `rustc-link-` and `rustc-flags`.
  In libc 0.2.189's `src/unix/mod.rs`, Linux without the `std` feature
  reaches the last branch, which links `c`, `m`, `rt` and `pthread`
  (604-610), and with `std` libc links nothing itself (439-441); its other
  `#[link]` attributes are for other systems. The only other matches are
  in `windows-link` and `windows-sys`, which are only for Windows. The
  shipped crates have none, and none of the five build scripts emits a
  link instruction. Used in assumption 39.
- The session's runs on a Linux VM on 2026-12-17, recorded as reported
  (the architect did not run them): GNU bash 5.2.21(1)-release on
  aarch64, with GNU tools and stub `cargo` and `rustc`, each case in a
  clean environment (`env -i`). A harness of 144 cases, all as intended.
  Each new case ran 1fff2ab's build step under GitHub's line for
  `shell: bash` (`bash --noprofile --norc -eo pipefail`) and under the
  same line with `-p`:
  - `BASH_ENV` naming a file that prints a marker and unsets `BASH_ENV`:
    without `-p` the marker printed and the step built (exit 0); with
    `-p` no marker, and the step refused `BASH_ENV` (exit 1). Without the
    `unset`, the line without `-p` printed the marker and then refused
    (exit 1);
  - `BASH_FUNC_exit%%=() { :; }`: without `-p` the step printed
    `BASH_FUNC_exit%% is set; refusing to build the fuzz targets.` and
    built anyway (exit 0); with `-p` the same line and exit 1;
  - an exported `command` function that drops `BASH_FUNC_` names from
    `env`'s output: without `-p` no refusal and the step built (exit 0);
    with `-p`,
    `BASH_FUNC_command%% is set; refusing to build the fuzz targets.`
    (exit 1);
  - `SHELLOPTS=noexec`: without `-p` no output and exit 0; with `-p`,
    `SHELLOPTS is set; refusing to build the fuzz targets.` (exit 1). The
    fuzz step with `SHELLOPTS=noexec`: without `-p` no output and exit 0;
    with `-p` the targets ran;
  - `BASHOPTS=nocasematch`: refused under both lines (exit 1);
  - a probe script with `SHELLOPTS=noglob`, `BASHOPTS=nocasematch` and
    `BASH_FUNC_exit%%`: without `-p` both options applied and the
    function was imported; with `-p` both were ignored and the function
    was not imported;
  - under `-p` bash does not import an exported function but passes its
    `BASH_FUNC_<name>%%` variable on to its children, so `env` lists it
    and the refusal sees it (also checked with `bash -p -c env`);
  - the near-miss names `SHELLOPTSX` and `MY_BASHOPTS` are not refused.
  In a second check the whole harness was run four times: as above, and
  with `POSIXLY_CORRECT=1`, with `BASH_COMPAT=3.1` and with
  `BASH_COMPAT=4.4` added to every case run under `-p` (the build,
  replay and fuzz steps and their variants). Each run passed 144 of 144,
  with every exit status and output the same as in the run without them,
  apart from the output directory's name and the random stop-commands
  token. A probe under `bash --noprofile --norc -p -eo pipefail` showed
  that each took effect: `set -o` shows `posix on` with
  `POSIXLY_CORRECT=1`, and `shopt` shows `compat31` on with
  `BASH_COMPAT=3.1` and `compat44` on with `BASH_COMPAT=4.4`.
  `EXECIGNORE` was not tested. Used in D7 and assumptions 20 and 29.
- GitHub Actions run 50112660137 of the workflow on 1fff2ab, on
  `ubuntu-24.04` runners, read by the session on 2026-12-17 and recorded
  as reported (the architect did not read the log); all four jobs
  passed. In the "Rust fuzzing" job the log shows
  `shell: /usr/bin/bash --noprofile --norc -p -eo pipefail {0}` for
  "Build the fuzz targets", "Replay regression inputs and seeds" and
  "Fuzz", and `shell: /usr/bin/bash --noprofile --norc -e -o pipefail {0}`
  for the job's other run steps. In the "Go", "Rust" and
  "nftables (Tier 2)" jobs every run step shows
  `shell: /usr/bin/bash -e {0}`, the "Rust" job's "Dependency policy"
  step, which runs `cargo deny`, included. The build step printed
  `HOME is set: /home/runner` and refused nothing, so the runner sets none
  of the refused names, `SHELLOPTS` and `BASHOPTS` included. The
  `INITED` coverage figures were 1131, 628, 913, 1800 and 2052; this
  round does not change the floors. Used in D7 and assumptions 20, 29
  and 39.
- Linux v5.15, `include/uapi/linux/netlink.h`, read 2026-12-17,
  https://raw.githubusercontent.com/torvalds/linux/v5.15/include/uapi/linux/netlink.h
  — `struct nlmsghdr` (16 bytes: length, type, flags, sequence number,
  port ID), `NLMSG_ALIGN` to 4, `NLMSG_OK`, `NLMSG_NEXT`, `NLMSG_NOOP` 1,
  `NLMSG_ERROR` 2, `NLMSG_DONE` 3, `struct nlmsgerr` (an `int` error and
  the request's header), `NLM_F_REQUEST` 0x1, `NLM_F_MULTI` 0x2,
  `NLM_F_DUMP` 0x300, `NLM_F_DUMP_INTR` 0x10, `struct nlattr` (4 bytes),
  `NLA_F_NESTED` 0x8000, `NLA_F_NET_BYTEORDER` 0x4000, `NLA_TYPE_MASK`,
  `NLA_ALIGN` to 4. Used in D4 and assumption 40.
- Linux v5.15, `include/net/netlink.h`, read 2026-12-17,
  https://raw.githubusercontent.com/torvalds/linux/v5.15/include/net/netlink.h
  — `nla_ok` (the remaining length holds a header and `nla_len` is at
  least the header and at most the remaining length) and `nla_next`
  (advance by `NLA_ALIGN(nla_len)`). Used in assumption 40.
- Linux v5.15, `include/uapi/linux/netfilter/nf_tables.h`, read
  2026-12-17,
  https://raw.githubusercontent.com/torvalds/linux/v5.15/include/uapi/linux/netfilter/nf_tables.h
  — the message types `NFT_MSG_NEWTABLE` 0 to `NFT_MSG_GETGEN` 16; the
  attributes of tables, chains, hooks, rules, sets, set elements, element
  lists and generations; `NFT_SET_ANONYMOUS` 0x1;
  `NFT_SET_ELEM_INTERVAL_END` 0x1; `NFT_NAME_MAXLEN` 256. Used in D4 and
  assumptions 40, 41 and 46.
- Linux v5.15, `include/uapi/linux/netfilter/nfnetlink.h`, read
  2026-12-17,
  https://raw.githubusercontent.com/torvalds/linux/v5.15/include/uapi/linux/netfilter/nfnetlink.h
  — `struct nfgenmsg` (family, version, big-endian resource ID),
  `NFNETLINK_V0` 0, `NFNL_SUBSYS_ID`, `NFNL_SUBSYS_NFTABLES` 10,
  `NFNLGRP_NFTABLES` 7. Used in D4.
- Linux v5.15, `include/uapi/linux/netfilter.h`, read 2026-12-17,
  https://raw.githubusercontent.com/torvalds/linux/v5.15/include/uapi/linux/netfilter.h
  — `NF_DROP` 0, `NF_ACCEPT` 1, `NF_INET_LOCAL_IN` 1,
  `NF_INET_LOCAL_OUT` 3, and the `NFPROTO_` values `UNSPEC` 0, `INET` 1,
  `IPV4` 2, `ARP` 3, `NETDEV` 5, `BRIDGE` 7, `IPV6` 10. Used in D4.
  The five headers were read through a fetching tool that returns a
  model's account of the page, quoting the definitions, so they are
  secondhand to that degree. The architect also checked that every
  constant the decoders use in `surma-nft`'s `uapi.rs` agrees with them.
- GitHub Docs, read 2026-12-22 by the architect through a fetch tool that
  quoted or summarized the pages; the statements rest on its quotations:
  - Events that trigger workflows, `schedule`,
    https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows:
    scheduled workflows run on the latest commit on the default branch;
    "High load times include the start of every hour"; "some queued jobs
    may be dropped"; "In a public repository, scheduled workflows are
    automatically disabled when no repository activity has occurred in 60
    days"; a user with write permission whose commit changes the `cron`
    schedule becomes the runs' actor. `workflow_dispatch` triggers only if
    the workflow file is on the default branch. Used in D7 and assumption
    50.
  - Notifications for workflow runs,
    https://docs.github.com/en/actions/concepts/workflows-and-actions/notifications-for-workflow-runs:
    notifications for scheduled workflows go to the user who created the
    workflow; after another user changes the cron syntax, to that user;
    after a re-enable, to the user who re-enabled it; notifications can be
    limited to failed runs. The events page says instead "the user who
    last modified the cron syntax"; the two agree for a workflow one
    person maintains. Used in assumption 50.
  - Using conditions to control job execution,
    https://docs.github.com/en/actions/using-jobs/using-conditions-to-control-job-execution:
    "A job that is skipped will report its status as "Success". It will
    not prevent a pull request from merging, even if it is a required
    check." Used in assumption 50.
  - Using concurrency,
    https://docs.github.com/en/actions/using-jobs/using-concurrency: group
    names are shared by the repository's workflows; by default at most one
    run is pending in a group, and a new one cancels a pending one. Used in
    D7 and assumption 50.
  - Workflow syntax and Contexts (context availability),
    https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax
    and
    https://docs.github.com/en/actions/reference/workflows-and-actions/contexts:
    cron runs in UTC by default; the workflow-level concurrency group may
    use the `github`, `inputs` and `vars` contexts; `jobs.<job_id>.if`,
    `jobs.<job_id>.env` and `jobs.<job_id>.timeout-minutes` may use the
    `github` context. Used in D7.
- GitHub Docs, Using workflow run logs, the pages for GitHub Enterprise
  Server and Enterprise Cloud found by a web search on 2026-12-22, not the
  github.com page, so secondhand for this repository: a signed-in account
  is needed to view workflow run information, also for a public
  repository; logs are kept 90 days by default, adjustable from 1 to 90
  days for a public repository; a user with write access can delete a
  run's logs. Used in assumption 15.
- RFC 4291, section 2.2, https://www.rfc-editor.org/rfc/rfc4291.txt, read
  2026-12-23 by the architect through a fetch tool that quoted parts and
  summarized the rest: the preferred form is eight groups of "one to four
  hexadecimal digits"; `::` stands for one or more groups of zeros and "can
  only appear once in an address"; the mixed form ends in four decimal
  values "d.d.d.d". Its examples use uppercase digits. Used in D4 and
  assumption 52.
- curve25519-dalek 5.1.0, `src/edwards.rs` 1971-2030, the copy in the local
  Cargo registry, read 2026-12-23 by the architect: the test
  `decompression_rfc8032` lists the encoding of y = 2 (`02`, then 31 zero
  bytes) as one that `decompress` refuses. ed25519-dalek 3.0.0,
  `src/verifying.rs` 76-80 and 175-183: `VerifyingKey`'s `Debug` prints the
  compressed bytes and the point, and `from_bytes` refuses only what
  `decompress` refuses. Used in D6 and assumption 53.
- The rustc book for 1.98.1, Codegen Options,
  https://doc.rust-lang.org/1.98.1/rustc/codegen-options/index.html, read
  2026-12-23 by the architect through a fetch tool that quoted it:
  `linker`: on Unix-like targets "the C compiler (for example `cc` or
  `clang`) is used as the "linker" here, serving as a linker driver. It
  will invoke the actual linker"; `linker-features` and
  `link-self-contained`: on `x86_64-unknown-linux-gnu` the linker that
  `rustc` ships, `rust-lld`, is used by default, through `cc`, and `rustc`
  retries without it if that causes a linking error. Which linker a given
  build used is read from the binary, not from this page. Used in
  assumption 39.
- The six shipped crates in the main checkout on
  `feat/agent-input-fuzzing`, `agent/Cargo.lock`, and the 28 crates it
  names in the local Cargo registry, searched 2026-12-23 by the architect:
  no `build.rs`, `build` or `links` key, `#[link` or `extern "C"` under
  `agent/crates/`; no `cc` entry in the lock file; and of the 28 crates, a
  `build.rs` in `curve25519-dalek` 5.1.0, `libc` 0.2.189, `proc-macro2`
  1.0.107, `quote` 1.0.47 and `rustix` 1.1.6 only, `build = false` in 22,
  and neither in `curve25519-dalek-derive` 0.1.1. Used in assumption 39.
- IANA, IPv4 Address Space Registry,
  https://www.iana.org/assignments/ipv4-address-space/ipv4-address-space.xhtml,
  and Internet Protocol Version 6 Address Space,
  https://www.iana.org/assignments/ipv6-address-space/ipv6-address-space.xhtml,
  read 2026-12-23 by the architect through a fetch tool that quoted the
  rows: 223/8 is "ALLOCATED" to APNIC; `::/8` and `fec0::/10`, which holds
  `feff::1`, are "Reserved by IETF". Used in D6.
