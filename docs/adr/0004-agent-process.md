# ADR 0004: Single-process agent: bootstrap inputs, event loop, restore and readiness

- Status: Proposed, with the user's decisions made. Decisions U1-U7 were
  **accepted by the user on 2026-12-22**, all as recommended: U1, U2 with
  all three rustix features (`event`, `process`, `rand`), U3, U4, U5, U6
  and U7 ("User decisions").
- Amended 2026-12-22, during implementation: D7 *Answers*, D10's fields
  and levels, D5 B.4 (A40, A41); D4, the `InputFile` of key errors (A42); `EINTR` in D3 and D8 (A43); D2,
  the exit line off Linux (A44); reasons for unusable state files, more
  log lines, and the binary's pure decisions moved to the core crate
  (A45-A47).
- Amended 2026-12-23: D15 *Fuzzing*, A29 and U5 point to the design of the
  two fuzz targets in ADR 0003, D4. No decision changes.
- **Partly superseded on 2026-12-23 by ADR 0005** (two services). The text
  below is unchanged, except for a note in D14. It described the code on
  `main` until step 4 of ADR 0005 ("Implementation steps") replaced the single
  process with two services. ADR 0005, "What this ADR
  supersedes", has the exact list. In short: D2, D3 and D14 (one program, the
  start order, the fork split), D6 (the combined loop), the exits of D5, D7
  and D9 for a lost connection, the notices of D8 (only the helper sends
  them), some log lines of D10, and in D4 the file `agent.conf`, which is now
  three files (ADR 0005, D2 and U13; in the code on `main` too), and the
  place and owner of `host-id`. Since 2026-12-27 the file checks of D4 are
  stricter in `/etc/surma`: the group is checked too, and the mode is narrower.
  The exact owner was required before. And wrong permissions of `host-id` end
  the helper (ADR 0005, D2, D8 and U17). The line grammar and the other file
  checks of D4, the order of work in D5, D11-D13, D15 and U3-U7 stay.
  From step 2b to step 4 of ADR 0005, the single process on `main` also
  differed from the text below. The main points are these; ADR 0005, D5, D6
  and "Behaviour per call", has the rest. What they say of `combined_step`
  and the exits 20 to 23 ended with step 4, which removed both; the others
  hold for the two services too:
  - D3 step 8 and D5: the heartbeat timer starts at `accepted`, which the
    first `combined_step` calls, and not when the loop is created;
  - D5: readiness is also reported at the boot wait limit, and a
    `WATCHDOG=1` that failed with `EAGAIN` is tried again after 100 ms.
    `wake_at` has more terms;
  - D5 to D7: the loops report the end of a connection, and only
    `combined_step` turns it into the exits 20 to 23. When it ends on the
    helper's side, the helper loop first does the rest of its step. If
    `READY=1` finally fails there, the exit is 31 instead of 20, 21 or 22;
  - D7: a response with `BAD_VERSION` is not recorded as an answer, and with
    an `active_generation` other than 0 the client goes to Steady;
  - D8: the notices `STATUS=` and `EXTEND_TIMEOUT_USEC=` are new. They and
    `WATCHDOG=1` can still be sent after the heartbeat has been judged
    expired, in the rest of that step;
  - D10: the levels of failed notices other than `READY=1`; the names
    `EXTEND_TIMEOUT` and `STATUS` in `notify_failed`; and a new line,
    `<3>boot_wait_limit_reached protected=<0|1>`.
- Date: 2026-12-22
- Issues: einot/surma#28, #17, #26
- Builds on: ADR 0001 (IPC wire format), ADR 0002 (nftables backend),
  ADR 0003 (Rust fuzzing)
- Spec: docs/linux-agent-security-spec.md §4, §9, §15, §16, §17, §19, §24,
  §25, §33, §35, §36, §37, §39, §41, §42, §43, §44, §53, §54, §56, §57

## Context

Step 4 of spec §57 is the single-process agent: one binary that reads the
helper's local inputs (§9), runs the Firewall Helper's event loop (§53)
with the IPC state machine (ADR 0001) and the nftables backend (ADR 0002),
restores the saved ruleset at boot (§42 Reboots), and tells systemd when
the host's starting state is settled (§4 Readiness). Process separation,
capabilities and sandboxing come later (§57 steps 5-10; issues #29-#34).

ADR 0002 left two items open that belong here: the event loop (open item
3) and the modules-load list (open item 2, #26). ADR 0001 left three items
on the failsafe and the marker (#17). ADR 0002 N3 deferred the question of
how the event loop gets the event socket's descriptor.

## Decisions

### D1. Scope

This unit (#28) contains:

- the parsers and file checks for the helper's inputs (D4);
- the IPC socketpair and its Linux transport (§16);
- the helper loop (D5) and the combined single-process loop (D6);
- a minimal Network Agent, the client (D7), which:
  - restores or reloads `/var/lib/surma/ruleset.bin` or sends
    `STARTUP_COMPLETE`;
  - keeps the heartbeat;
- readiness, watchdog and `NOTIFY_SOCKET` (D8);
- exit codes (D9) and logging (D10);
- the #17 and #26 items (D11-D13).

It does not contain:

- **#42:** writing `ruleset.bin` after a controller commit (the only commits
  here are of the file itself, so rewriting it would change nothing), the
  unit's `Type=notify` and watchdog configuration, and boot verification in
  virtual machines.
- **#41:** any controller connection, polling of `GET_STATUS` after
  startup, and the failsafe timing (`FAILSAFE_ENTER`/`FAILSAFE_LEAVE`). The
  client sends neither.
- **#37:** the Network Agent's own reading of `agent.conf`, its certificate,
  key and CA pinning. The bootstrap's grammar for `agent.conf` (D4) is the
  one #37 extends.
- **#29-#34:** `fork()`, capabilities, Landlock, seccomp, FD hygiene and
  limits, and sandboxing.
- **#55:** packaging other than the `modules-load.d` file (D13).

### D2. Crates and dependencies

Two new workspace members (user decision U1, accepted on 2026-12-22):

- `agent/crates/surma-agent-core`:
  - `#![no_std]` with `alloc`, `#![forbid(unsafe_code)]`,
    `[lints] workspace = true`, no features.
  - Its dependencies are the path dependencies on `surma-ipc` and
    `surma-nft` only.
  - It holds everything that can be computed without the operating system:
    the parsers, `helper_config`, the saved-ruleset splitter, `NOTIFY_SOCKET`
    parsing, the helper loop, the client and the exit codes. All of it is
    testable at Tier 1 on any host and can be fuzzed by the harness of
    ADR 0003.
- `agent/crates/surma-agent`, a library and a binary named `surma-agent`:
  - `#![forbid(unsafe_code)]`, `[lints] workspace = true`.
  - Its dependencies are `surma-agent-core`, `surma-ipc`, `surma-nft`, and,
    on Linux only, `surma-nlsock` and `rustix` with
    `features = ["net", "event", "process", "rand"]` (U2).
  - It holds the Linux I/O (files, clock, stderr logging, the notify socket,
    the socketpair, `poll`) and `main`.
  - On any target other than Linux, `run()` logs the exit line of D10 and
    returns exit code 3. It does nothing else (A44).

Changes to existing crates (API additions, no new dependency):

- `surma-nft`: `NetlinkKernel::event_socket(&self) -> &E`.
- `surma-nlsock`: `impl rustix::fd::AsFd for NetlinkSocket`. It returns the
  socket's descriptor, so that the loop can pass the event socket to
  `rustix::event::poll`. This resolves ADR 0002 N3:
  - rustix's own `AsFd` is the trait its `poll` takes;
  - `std::os::fd::AsFd` and rustix's `std` feature are not needed.

The new rustix features:

| Feature | Why | Cost |
|---|---|---|
| `event` | Needed for `rustix::event::poll`, which uses `ppoll` on Linux. std has no `poll`. | rustix 1.1.6 declares it as `event = []`. |
| `process` | `getuid()` and `geteuid()` for D3 step 2 and the `agent_uid` of the self-preservation rules. | `process = ["linux-raw-sys/prctl"]`; linux-raw-sys 0.12.1 is already locked, and the feature adds a module of constants. |
| `rand` | `getrandom()` for the session ID (§21). | `rand = []`. |

None of the three adds a package, so `Cargo.lock` changes only by the two
new members. `agent/deny.toml` is unchanged. Neither the fuzz workspace's
lock file nor its harness changes in this unit (D15).

### D3. Process start order (single-process build)

`run()` does the following, in this order. The exit codes are those of D9.

1. If `argv` has any element beyond the program name: exit 2.
2. If `getuid() == 0`, or `getuid() != geteuid()`: exit 10.
   `agent_uid = getuid()`.
3. Parse `NOTIFY_SOCKET` (D8). If it is invalid: exit 10. The bootstrap
   reads no other environment variable.
4. Read the helper inputs (D4). On any error: exit 11. An unusable
   `host-id` is not an error; it is logged with its reason (D10). Then
   `helper_config(inputs, agent_uid, DEFAULT_LIMITS)`; on a `ConfigError`,
   exit 11.
5. Create the socketpair: `AF_UNIX`, `SOCK_SEQPACKET`,
   `SOCK_CLOEXEC | SOCK_NONBLOCK`. On failure: exit 13. One end is the
   helper's, the other the client's.
6. Initialize the helper. In the separated build this step comes after
   `fork()` (D14).
   1. Connect the notify socket (D8). On failure: exit 10.
   2. Create the netlink sockets:
      `NetlinkSocket::command(max_batch_len(DEFAULT_LIMITS, &host))` and
      `NetlinkSocket::events()`. Build `NetlinkKernel::new` and
      `NftBackend::new(host, DEFAULT_LIMITS, kernel)`, which runs the
      startup probe (§25 Kernel features). On any error: exit 12.
   3. Create `Machine::new(config)`.
7. Initialize the client. Read `ruleset.bin` (D4). If it is `Missing` or
   `Invalid`, log that, an invalid one with its reason (D10), whatever the
   table's state,
   which the client learns only later. Draw the session ID with
   `getrandom` (blocking flags). Draw again if it is all zero, at most four
   draws in all. `EINTR` is retried and is not counted as a draw (A43). On
   any other failure: exit 13.
8. Enter the loop (D6). The helper's heartbeat timer starts here (§41).

Every descriptor is close-on-exec. Files are closed before step 8. Nothing
is shared between the helper and client sides except the socketpair (D14).

### D4. Bootstrap inputs

The files (spec §9; ARCHITECTURE.md §24.1, §25.1, §25.3):

| File | Required | Owner | Limit | Error |
|---|---|---|---|---|
| `/etc/surma/agent.conf` | yes | 0 | 64 KiB | exit 11 |
| `/etc/surma/failsafe.conf` | no; missing means no failsafe | 0 | 64 KiB | exit 11 |
| `/etc/surma/ruleset-keys/` | yes; 1-16 entries | 0 | 65 bytes per entry | exit 11 |
| `/var/lib/surma/host-id` | no | service uid | 37 bytes | none: no host ID |
| `/var/lib/surma/ruleset.bin` (client) | no | service uid | `MAX_SAVED_RULESET` | none: `NO_RULESET` or `RULESET_INVALID` |

**File checks.** Every file and directory is checked in this order:

1. `lstat` (`std::fs::symlink_metadata`):
   - it must exist and must not be a symlink;
   - a file must be regular and a directory a directory;
   - the owner uid must be the table's owner;
   - `mode & 0o022` must be 0 (not group- or world-writable).
2. For a file, it is then opened read-only with `O_NONBLOCK | O_NOCTTY`
   (`open_for_reading`: `std::fs::OpenOptions` with `custom_flags`) and
   checked again with `fstat`: still regular, and the same `st_dev` and
   `st_ino` as the `lstat`. `O_NONBLOCK` makes the open return at once if
   the file was replaced by a FIFO after the `lstat`. `O_NOCTTY` stops a
   terminal device swapped in from becoming the service's controlling
   terminal (A17). Neither has an effect on reading a regular file.
3. It is read with a bound: at most the limit plus one byte. Reading the
   extra byte means the file is too large.

**Order** (A39). A directory is checked before anything in it is opened, and the
first failure is returned:
1. `/etc/surma` (`ConfigDir`);
2. `agent.conf`, then `failsafe.conf`;
3. `ruleset-keys/` (`KeysDir`), then its entries in the order the directory
   yields them;
4. `/var/lib/surma`, then `host-id`.

`ruleset.bin` is read later by the client (D3 step 7), after its own check
of `/var/lib/surma`. A directory that fails is reported as the directory,
never as a file in it. A wrong owner of one file therefore shows only under
a directory with the right owner, which an unprivileged test cannot arrange
(D15).

The directories `/etc/surma` and `/etc/surma/ruleset-keys` are checked with
owner 0, and `/var/lib/surma` with the service uid. No parent above them is
checked (A17). A failure of either directory in `/etc/surma` is exit 11. If
`/var/lib/surma` fails its check, missing included, `host-id` is treated as
unusable (no host ID) and `ruleset.bin` as invalid (`Saved::Invalid`), and
the service starts: the service user owns that directory, and a startup
error would hand it a restart loop (§35, A38).

`O_NONBLOCK` is the constant 2048 (0o4000) and `O_NOCTTY` the constant 256
(0o400); `OPEN_FLAGS` is their union, 2304. Both are the same on both
supported targets, x86_64 and aarch64 Linux (linux-raw-sys 0.12.1,
`general.rs` of each). `surma-agent` refuses to compile for Linux on any
other architecture (`compile_error!`; A37). `O_NOFOLLOW` is not used: it
differs between the two targets, and the `st_dev`/`st_ino` comparison
already rejects a file replaced by a symlink.

**`agent.conf` grammar.** This is a subset of INI, read whole and rejected
whole.

- **Bytes:**
  - Only TAB, 0x20-0x7E and LF are allowed. Anything else, CR and NUL
    included, is `BadByte`.
  - Lines end with LF. The last line may lack one.
  - A file over `MAX_CONFIG_FILE` (65,536 bytes) is `TooLarge`. A line over
    `MAX_CONFIG_LINE` (1,024 bytes, without its LF) is `LineTooLong`.
- **Comments:** `#` starts a comment that runs to the end of the line,
  anywhere on the line. A line that is empty, or only spaces and tabs,
  after removing the comment, is ignored.
- **Section:** `[` *name* `]`, with optional spaces or tabs around it and
  inside the brackets. A *name* is `[a-z][a-z0-9_]*`.
- **Pair:** *name* `=` *value*, with optional spaces or tabs around each
  part.
  - The value is everything after the first `=` up to the comment or the
    end of the line, trimmed of spaces and tabs.
  - The value may be empty.
  - A pair before any section is `OutsideSection`.
  - Any other line is `Syntax`.
- **Duplicates and unknown names:**
  - A second section of the same name is `DuplicateSection`.
  - A second key of the same name in a section is `DuplicateKey`.
  - A section or key not in `AGENT_CONF_KEYS` is `UnknownSection` or
    `UnknownKey` (user decision U4, accepted on 2026-12-22).
- **Known keys** (from ARCHITECTURE.md §25.1):
  - `[controller]`: `endpoint`, `stream_port`, `enrollment_port`,
    `addresses`, `ca_cert`;
  - `[bootstrap]`: `token_file`;
  - `[security]`: `landlock_required`;
  - `[timers]`: `heartbeat_interval`, `status_poll_interval`,
    `failsafe_timeout`, `reconnect_max_backoff`;
  - `[logging]`: `level`.
  - *Since then:* ADR 0005, D2 distributes the keys over three files, and ADR
    0007, D8 adds `proxy_address`, `proxy_port` (`surma.conf`) and
    `enrollment_endpoint` (`agent.conf`), which the code does not know yet.
- **Keys the bootstrap interprets:** only `[controller]` `addresses`,
  `stream_port` and `enrollment_port`, all three required. A missing
  section is `MissingSection` and a missing key is `MissingKey`. The other
  known keys are accepted with any value. The issues that use them
  (#31, #37, #41) add their own checks.
- **`addresses`:**
  - A comma-separated list of 1 to `MAX_CONTROLLER_ADDRESSES` (16)
    addresses, each trimmed of spaces and tabs. More is `TooManyAddresses`.
  - Each address is an IPv4 dotted quad without leading zeros in any
    octet, or an IPv6 address in RFC 4291 text form without a zone.
  - These are rejected as `BadAddress`: an empty item, the unspecified
    address (`0.0.0.0`, `::`), the IPv4 broadcast address, multicast
    (`224.0.0.0/4`, `ff00::/8`), IPv4-mapped IPv6 (`::ffff:0:0/96`), and
    anything else that does not parse.
  - Rust 1.98.1's `core::net` parsers already reject leading zeros and
    zones, but accept IPv4-mapped addresses (`::ffff:1.2.3.4`), so that
    rejection needs its own check after parsing.
  - IPv4 becomes `Address { family: Ipv4, addr: [a, b, c, d, 0, ...] }`.
- **Ports:** decimal 1-65535, no sign, no leading zero. Anything else is
  `BadPort`. The two ports may be equal.

**`failsafe.conf`.**
- The same line grammar as `agent.conf`, with exactly one known section
  `[failsafe]` and one key `allow_ssh_from`, which is required when the file
  exists.
- The value is a comma-separated list of 0 to `MAX_FAILSAFE_PREFIXES` (64)
  prefixes. More is `TooManyPrefixes`.
- An empty value means a failsafe policy is configured with no prefixes:
  `Some(vec![])`.
- Each prefix is *address* `/` *length*. The address follows the rules
  above, except that the unspecified address is allowed. The length is
  decimal without a leading zero, from 1 to 32 or 128, and is never
  implied. Length 0 and set host bits are `BadPrefix`: spec §25 refuses a
  failsafe prefix of length 0 at bootstrap (SSH from every address is not a
  failsafe policy), and `Host::new` refuses it too. Any other fault of a
  prefix, its address included, is `BadPrefix`, and so is an empty item
  (an empty value is the empty list).

**`ruleset-keys/`.**
- The directory must hold 1 to `MAX_KEYS` (16) entries. Zero entries is
  `NoKeys`; reading stops at the 17th entry, which is `TooManyKeys`.
- Every entry must be a file named `<id>.pub`, with *id* a decimal 0-255
  without a leading zero (`parse_key_name`). Any other entry, including a
  directory, a hidden file or an editor backup, is `BadKeyName`.
- The content is exactly 64 lowercase hexadecimal digits, optionally
  followed by one LF. It must pass `PublicKey::from_bytes`
  (`parse_key_file`); otherwise it is `BadKey`.
- Keys are passed to `Machine` sorted by ID.
- An error about the directory as a whole carries `KeysDir`: `NoKeys`,
  `TooManyKeys`, and a failure to list the directory or read one of its
  entries. An error about one entry carries `Key`: `BadKeyName`, `BadKey`,
  and any failure of the entry's own file check, so a symlinked entry is
  `Key`/`Symlink` (A42).

**`host-id`.**
- The content is the canonical lowercase UUID text (8-4-4-4-12 hexadecimal
  digits with hyphens, 36 bytes), optionally followed by one LF.
- The 16 bytes are the hexadecimal digits in text order.
- The all-zero UUID is invalid.
- Any problem leaves the helper without a host ID: missing, wrong owner,
  wrong mode, too large, malformed, or a failed check of `/var/lib/surma`.
  `Config.host_id` is then all zero.
  The header check rejects an all-zero host ID (`bad_host_id`, §20), so
  every ruleset is rejected until the file is repaired and the service is
  restarted. This is logged at warning level. It is never a startup error,
  because the service user can write the file (§9, §56): a startup error
  would hand the Network Agent a restart loop (§35).

**`ruleset.bin`** (read by the client).
- The content is the canonical encoding followed by the 64-byte signature
  (§42 Reboots). It has no magic and no version beyond the header's.
- `SavedRuleset::new` accepts the file only when:
  - its length is at least `HEADER_SIZE + SIGNATURE_SIZE`;
  - its first 46 bytes pass `ruleset::Validator::new(DEFAULT_LIMITS).header`;
  - its length equals `header.encoded_len() + 64`.
- A file over `MAX_SAVED_RULESET` (863,342 bytes, the length at
  `DEFAULT_LIMITS`: 46 + 1024·35 + 16384·20 + 4096·122 + 64) is rejected
  before it is read.
- The outcome is one of three:
  - missing: `Saved::Missing`, which leads to `NO_RULESET`;
  - every other failure, ownership and mode included, and a failed check
    of `/var/lib/surma`: `Saved::Invalid`, which leads to
    `RULESET_INVALID`;
  - otherwise `Saved::Present`.
- The client does not validate further. The helper verifies everything
  (§42).

**Reasons** (A45). Why `host-id` or `ruleset.bin` is unusable is returned
beside the value as an `InputError`, so that it can be logged (D10):
- its `file` is `StateDir` for a failed check of `/var/lib/surma`, and
  otherwise `HostId` or `SavedRuleset`;
- its `kind` is that of the failed check, or `Malformed` when the content
  fails `parse_host_id` or `SavedRuleset::new`;
- a missing `ruleset.bin` is `SavedRuleset`/`Missing`.

It never stops the start.

### D5. The helper loop

The helper loop has two steps: A, `HelperLoop::pass(io, events_ready)`,
and B, `HelperLoop::message(io)`. `HelperLoop::turn(io, events_ready)` is A
followed by B; it is what the helper's own loop calls in the separated
build (D14). The combined loop calls A and B separately (D6). Each step
reads `io.now()` afresh for every comparison and every deadline.

**A, `pass`:**

1. **R** (readiness, below).
2. **Pass:** runs if `events_ready`, or if `backend.next_deadline()` is
   `Some(d)` with `d <= now`.
   - Call `backend.service(now, machine.committed())`.
   - If the backend is fatal: return `Err(Exit::BackendFatal)`.
   - Then R.

**B, `message`:**

1. **R.**
2. **One message:** `io.recv(&mut buf)`.
   - **`Message { len, transport }`:**
     1. Call `machine.handle(&buf[..len], transport, backend, &mut out)`.
     2. If the backend is now fatal: return `Err(Exit::BackendFatal)`.
        Nothing is sent (§35, ADR 0002 open item 3).
     3. Otherwise send `out[..outcome.len]`. A failed send returns
        `Err(Exit::ChannelFailed)`.
     4. If `outcome.heartbeat`, set the heartbeat deadline to
        `now + HEARTBEAT_TIMEOUT`, with `now` read after the send (§41).
     5. Then R.
   - **`Nothing`:** go on.
   - **`Closed`:** return `Err(Exit::ChannelClosed)`.
   - **An errno:** return `Err(Exit::ChannelFailed)`.
3. **Heartbeat:** if `now >= heartbeat_deadline`, return
   `Err(Exit::HelperHeartbeat)`. This is judged only after B.2 (§53).
4. **Watchdog:** if `now >= next_watchdog`, send `Notice::Watchdog`. A
   failure is logged by the binary's `HelperIo::notify` (D10) and otherwise
   ignored. Then set
   `next_watchdog = now + WATCHDOG_INTERVAL`.

**R:** if READY has not been sent:
1. If an earlier attempt failed with `EAGAIN` and
   `now >= first_failure + READY_RETRY_LIMIT` (5 s), return
   `Err(Exit::ReadyFailed)`. This is judged on every R while READY is
   pending, before any attempt and whether or not a retry is due. A and B
   both begin with R, so in a step where the limit and the heartbeat fall
   due together, the limit is judged first.
2. Otherwise, if `backend.ready()` is true and no retry is pending or its
   retry time has come, send `Notice::Ready`:
   - on success, READY has been sent; it is sent at most once per process;
   - on `EAGAIN` (errno 11: the notify socket's queue is full), READY stays
     pending and its retry time is `now + READY_RETRY_INTERVAL` (100 ms);
     the first such failure sets `first_failure = now`;
   - on any other error, return `Err(Exit::ReadyFailed)`.

`HelperLoop::new(machine, backend, now)` sets the heartbeat deadline to
`now + HEARTBEAT_TIMEOUT` and `next_watchdog = now`.

`wake_at()` is the minimum of the heartbeat deadline, `next_watchdog`,
`backend.next_deadline()` and, while READY waits for a retry, the earlier
of its retry time and `first_failure + READY_RETRY_LIMIT`. A pending READY
therefore wakes the loop every 100 ms rather than continuously, and only
until it is sent or the 5 s have passed, when R ends the process.

This order meets §53:
- a pass due at once after a batch runs before the next message;
- after every pass, one waiting message is handled;
- the timer is judged only after that, and in the combined loop also only
  after the Network Agent has had a turn since the pass (D6).

On Linux, `io.recv` does the following:
- One `recvmsg` with `MSG_CMSG_CLOEXEC | MSG_DONTWAIT`, a data buffer of
  `MAX_IPC_MESSAGE` and a control buffer of `cmsg_space!(ScmRights(8))`
  bytes. It holds at least 8 descriptors; rustix adds alignment slack, so
  on a 64-bit target 8 to 10 fit, depending on where the buffer starts
  (A30). It never uses `MSG_PEEK` or `MSG_TRUNC`
  as input flags.
- `EINTR` is retried. `EAGAIN` is `Nothing`. A return value of 0 is
  `Closed`.
- Every received message in the control buffer is drained before
  returning, which closes every descriptor it carried (§16).
- The transport facts are:
  - `truncated` is `MSG_TRUNC` in the returned flags;
  - `control_truncated` is `MSG_CTRUNC`;
  - `ancillary` is true if the drain yielded any message.

`io.send` is one `send` with `MSG_NOSIGNAL | MSG_DONTWAIT`. `EINTR` is
retried; any other error is returned (§16 Sending).

### D6. The combined loop (single-process build only)

Each iteration does the following:

1. Compute `wake = min(helper.wake_at(), client.wake_at())`.
2. Compute the poll timeout: `wake - now` milliseconds if `wake > now`,
   otherwise 0. `now` is whole milliseconds since a `std::time::Instant`
   taken at start, rounded down. Steps 1 and 2 are
   `poll_timeout(helper.wake_at(), client.wake_at(), now)` (A46).
3. Call `rustix::event::poll` on three descriptors, each with `POLLIN`:
   - the helper's IPC end;
   - the event socket (`kernel.event_socket()`);
   - the client's IPC end.
4. Handle the result:
   - `EINTR`: start the next iteration.
   - Any other poll error, or `POLLNVAL` on any descriptor:
     `Exit::PollInvariant`.
   - `POLLERR` or `POLLHUP` on an IPC end is left to its `recv`, which
     reports `Closed` or an errno.
5. Call `combined_step(helper, client, helper_io, client_io, events_ready)`.
   `events_ready` is true when the event socket's `revents` is not empty.
   `combined_step` calls, in this order:
   1. `helper.pass(helper_io, events_ready)`;
   2. `client.turn(client_io)`;
   3. `helper.message(helper_io)`;
   4. `client.turn(client_io)`.

The first `Err` from any of them ends the process with its code (D9).

Both IPC ends are non-blocking, so no step blocks on the other side. The
two sides do share one thread, however: while the helper's pass runs, the
Network Agent cannot run, which it could as a separate process. Step 5.2
restores what the separated build has. A Network Agent whose `PING` fell
due during the pass sends it in 5.2, and the helper hears it in 5.3 before
it judges its timer. So the time spent in the helper's own pass does not
count against the Network Agent (§53). Without 5.2, a pass longer than the
heartbeat's remaining time would end the helper with exit 22, and a tool
that kept committing could hold the unit in a restart loop.

The Network Agent's own wait for an answer is real time in both builds,
and §41 already requires `HEARTBEAT_TIMEOUT` to cover the longest commit
plus one pass. Step 5.4 lets the Network Agent read the answer to 5.3 at
once rather than after the next pass. `HelperLoop` and `Client` are the
same in both builds; only `combined_step`'s order of calls is particular to
this loop.

### D7. The minimal Network Agent (client)

**Messages.**
- Request IDs start at 1 and increase by 1 for every request.
- `HELLO` carries an all-zero header `session_id` and a payload of
  `protocol_version` 1 and the session ID. Every later request carries the
  session ID.
- At most one request is outstanding (§16).

**Sequence.**
1. Send `HELLO`; then `GET_STATUS`.
2. Branch on `table_state` and the saved file:

   | `table_state` | Saved | Next |
   |---|---|---|
   | Absent or SchemaOutdated | Present | **Restore**: `SYNC_BEGIN`, every `SYNC_SET`, `SYNC_ELEMENT`, `SYNC_RULE` in file order, `SYNC_COMMIT` |
   | Absent or SchemaOutdated | Missing | `STARTUP_COMPLETE(NO_RULESET)` |
   | Absent or SchemaOutdated | Invalid | `STARTUP_COMPLETE(RULESET_INVALID)` |
   | Present | Present | **Reload**: the same sequence |
   | Present | Missing or Invalid | Steady |

3. Restore (sending stops at the first response that is not `OK`):
   - `SYNC_COMMIT` answered `OK`: Steady.
   - `REJECTED` or `APPLY_FAILED` at any step:
     `STARTUP_COMPLETE(RULESET_INVALID)`. The helper has already
     discarded the staging (§23).
4. Reload: the same sequence, and sending stops at the first response that
   is not `OK`. After `SYNC_COMMIT` answered `OK`, or `REJECTED` or
   `APPLY_FAILED` at any step (for example `bad_generation`, §42 Reload),
   the client goes to Steady and sends no `STARTUP_COMPLETE`. Every other
   status is `Exit::ClientResponse`, as in the restore.
5. `STARTUP_COMPLETE` answered `OK` or `BAD_STATE`: Steady.
   §42 Failsafe at startup shows that `BAD_STATE` can occur. Both answers
   are recorded (Answers, below) and logged by the binary (D10).
6. Steady: send `PING` when nothing is outstanding and nothing has been sent
   for `HEARTBEAT_INTERVAL`: `now >= last_send + HEARTBEAT_INTERVAL`, where
   `last_send` is `now` read after the client's last send.

**Checks (§17 Response checks in the Network Agent).** Every response must
satisfy all of these:
- its length is at least `HEADER_SIZE + 4` and equals
  `HEADER_SIZE + payload_len`;
- `version` is 1 and `flags` is 0;
- `operation` is the request's code `| 0x80`, or `0xFF`;
- `request_id` is the request's;
- `session_id`:
  - is the session ID when the status is `OK`;
  - is the session ID or all zero otherwise;
  - for `HELLO`'s `OK` response, is the new session ID;
- `status` is 0-12, and `reason`/`detail` are as §17 allows for that
  status;
- for `OK`, the body has exactly the size of §19 and every field is in
  range:
  - `Status`: every field as §19 Status defines it;
  - `CommitResult`: `generation` equals the saved header's generation, and
    `digest` equals `ruleset::digest` of the canonical part of the file.

A receive with `truncated`, `control_truncated` or `ancillary` set fails
the checks. So does a message when nothing is outstanding.

These are `Err(Exit::ClientResponse)`:
- a failed check;
- a status the branch above does not name, in a phase where it is not
  named;
- no response within `HEARTBEAT_TIMEOUT` of the request being sent: judged
  after the turn's receive as `now >= sent + HEARTBEAT_TIMEOUT`, where
  `sent` is `now` read after the send. A response received in the same
  turn is checked first and ends the wait.

`Closed` is `Exit::ChannelClosed`; any other receive or send failure is
`Exit::ChannelFailed`.

**Answers** (A40). The crate logs nothing, so the client records the
outcomes an operator needs to see, and the binary logs them (D10). §17
says the Network Agent reports `REJECTED`, `UNSUPPORTED` and
`APPLY_FAILED`, and §42 Reboots that a missing or rejected saved ruleset is
"logged prominently".
- The client records an `Answer` for every response that passed the checks
  and either has a status other than `OK`, or answers `SYNC_COMMIT` or
  `STARTUP_COMPLETE`.
- It is recorded after the checks and before the phase moves on. A
  response whose status ends the process with `Exit::ClientResponse` is
  therefore recorded too. A response that fails the checks records nothing,
  because its fields are not trusted.
- `Answer` holds:
  - `phase`: the client's phase when the response arrived, before it moves
    on;
  - `operation`: the request answered, not the response's code, which may
    be `0xFF`;
  - `status`, `reason` and `detail` as received. The checks have bounded
    them to §17's ranges.
- The client holds at most two answers, oldest first, in a fixed array;
  recording allocates nothing. Each `turn` receives at most one message, so
  one `combined_step` records at most two. If a third is recorded before
  any is taken, the oldest is discarded.
- `take_answer()` removes and returns the oldest, or `None`. Nothing else
  removes an answer.
- The binary calls `take_answer()` until it returns `None` after every
  `combined_step`, whether it returned `Ok` or `Err`, and before it logs an
  exit. In the separated build the Network Agent does so after every
  `turn`.

**Timing.** `wake_at()` returns:
- `Some(Millis(0))` when the client has a request to send now;
- the response deadline when a request is outstanding;
- the next PING time in Steady.

### D8. Readiness, watchdog and `NOTIFY_SOCKET`

`notify_target(value)` maps the environment variable as follows:

| Value | Result |
|---|---|
| unset | `NotifyTarget::None`: nothing is ever sent; logged once at notice level |
| starts with `/`, 1-107 bytes, no NUL | `Path` |
| starts with `@`, then 0-107 bytes with no NUL | `Abstract(name)`, the name without the `@`, bound with a leading NUL |
| empty, relative, `vsock:...`, too long, or containing NUL | invalid: exit 10 |

The helper connects an `AF_UNIX`, `SOCK_DGRAM`, `SOCK_CLOEXEC` socket once,
at initialization (§4), and only writes to it. Each notice is one datagram
of exactly `READY=1` or `WATCHDOG=1`, sent with
`MSG_NOSIGNAL | MSG_DONTWAIT`.

`EINTR` (A43):
- on a notice's send, it is retried, as for the IPC send (D5); any other
  error is returned to the loop;
- on the connect, it is not retried: it is a failure like any other
  (exit 10).

- READY is sent when `backend.ready()` first holds (§4, cases 1-3; the
  backend decides). A full notify socket (`EAGAIN`) is retried every
  100 ms for up to 5 s (D5, R).
- WATCHDOG is sent every `WATCHDOG_INTERVAL` (10 s), including before
  readiness, where systemd ignores it. It is never sent after the heartbeat
  has been judged expired, because the process has exited by then.
- `WATCHDOG_USEC` is not read.

### D9. Fatal errors, exit codes and signals

```rust
#[repr(u8)]
pub enum Exit {
    Usage = 2,            // arguments given
    NotLinux = 3,         // built for another OS
    Environment = 10,     // uid, NOTIFY_SOCKET, notify connect
    Configuration = 11,   // helper inputs, Host::new
    KernelInit = 12,      // netlink sockets, NftBackend::new (probe)
    IpcSetup = 13,        // socketpair, session ID
    ChannelClosed = 20,   // EOF on an IPC end (§16, §41)
    ChannelFailed = 21,   // recv or send error (§16)
    HelperHeartbeat = 22, // helper timer expired (§41)
    ClientResponse = 23,  // client check failed or response timed out (§17, §41)
    BackendFatal = 30,    // broken invariant in the backend (§35)
    ReadyFailed = 31,     // READY=1 could not be sent
    PollInvariant = 32,   // poll error other than EINTR, or POLLNVAL
}
```

- The process exits with `std::process::exit(code)` straight away. It
  makes no firewall change and runs no cleanup (§41, §43).
- Code 0 is never used, and code 1 is left to the Rust runtime.
- A panic aborts (`panic = "abort"`, §35).
- SIGTERM, SIGINT and SIGHUP keep their default disposition, so the process
  ends at once (U6, accepted on 2026-12-22):
  - every nftables change is one atomic batch, so nothing is left half
    done;
  - systemd counts SIGTERM, SIGINT, SIGHUP and SIGPIPE as a clean exit;
  - the Rust runtime ignores SIGPIPE, and every send uses `MSG_NOSIGNAL`.

### D10. Logging

- One line per event on stderr, beginning with an sd-daemon(3) priority
  prefix: `<2>` for a fatal exit, `<3>` for an error, `<4>` for a warning,
  `<5>` for a notice, `<6>` for information.
- A line names the event and, where they apply, only these fields: a fixed
  file label, a line number, an error kind, an errno, a fixed side and call
  name (`channel_failed`), and, for an answer
  (D7), the phase, the operation and the `status`, `reason` and `detail`
  numbers. The last three come from the helper, but the client has checked
  them against §17's ranges before recording them. They are logged as
  decimal numbers, never as text; the phase and the operation are logged as
  fixed names.
- File contents, IPC payloads and environment values are never logged
  (§36).
- Every exit is logged with its `Exit` name and code before
  `process::exit`.
- `surma-agent-core` logs nothing. The binary logs, besides exits and its
  own I/O errors:
  - every answer taken with `take_answer()` (D7), before any exit line of
    the same step, at the level `answer_priority` gives (A41, A46):

    | Phase | Operation | Status | Level |
    |---|---|---|---|
    | Restore or Reload | `SYNC_COMMIT` | `OK` | `<6>` |
    | Restore | any | `REJECTED`, `APPLY_FAILED` | `<3>` |
    | Reload | any | `REJECTED`, `APPLY_FAILED` | `<4>` |
    | StartupComplete(`RULESET_INVALID`) | `STARTUP_COMPLETE` | `OK` | `<3>` |
    | StartupComplete(`NO_RULESET`) | `STARTUP_COMPLETE` | `OK` | `<4>` |
    | StartupComplete(any) | `STARTUP_COMPLETE` | `BAD_STATE` | `<4>` |
    | any other answer; `Exit::ClientResponse` follows | | | `<3>` |

  - every failed notice, in its `HelperIo::notify`, with the notice and the
    errno: a failed `Watchdog` at `<4>` (D5 B.4); a failed `Ready` with
    `EAGAIN` at `<4>` the first time only, since R retries it every 100 ms;
    a failed `Ready` with any other errno at `<3>`, which exit 31 follows.
    `NoticeLog` decides the level and the once-only rule (A46).
  - an unusable `host-id` at `<4>` (D3 step 4) and an invalid `ruleset.bin`
    at `<4>` (D3 step 7), each with the file label, kind and errno of its
    reason (D4 Reasons, A45); a missing `ruleset.bin` at `<5>` (D3 step 7),
    with no fields, since its reason is always `SavedRuleset`/`Missing`;
  - every failed receive or send on an IPC end, in its `ChannelIo`, at
    `<3>` with the side, the call and the errno. Each one ends the process
    with `ChannelFailed` (D5, D7), so the exit line follows (A47);
  - on `Exit::BackendFatal`, before the exit line, the backend's
    `fatal()` at `<3>` as a kind and an errno, 0 if it has none (A47).

**Lines** (pinned; `<P>` is the priority; fields are separated by one
space):

```
<4>host_id_unusable file=<label> kind=<kind> errno=<n>
<4>saved_ruleset_unusable file=<label> kind=<kind> errno=<n>
<5>saved_ruleset_missing
<3>channel_failed side=<helper|client> call=<recv|send> errno=<n>
<3>backend_fatal kind=<ambiguous|query|target_mismatch|events_lost> errno=<n>
<P>answer <Answer's Display>
<P>notify_failed notice=<READY|WATCHDOG> errno=<n>
```

The labels are `state_dir`, `host-id` and `ruleset.bin`. The kinds are
those of the existing `input_error` line, plus `malformed`. `Answer`'s
`Display` is
`phase=<phase> operation=<operation> status=<n> reason=<n> detail=<n>`.
- The phase names are `hello`, `status`, `restore`, `reload`,
  `startup_complete:no_ruleset`, `startup_complete:ruleset_invalid` and
  `steady`.
- The operations are named as in §19, upper case with underscores
  (`SYNC_BEGIN`).

### D11. A marker of a later schema (#17, first item)

A marker whose schema differs from `HELPER_SCHEMA` is treated as
schema-outdated, later or earlier alike:
- the view is `SchemaOutdated` with the marker's generation and digest;
- the helper does not report readiness for it at startup;
- the saved ruleset at the marker's generation passes case b (§19) and
  rebuilds the table with this helper's fixed parts.

A downgraded helper cannot know what a later schema's fixed parts do. A
rebuild is the only way to make the table its own, and the generation rule
already allows it. Refusing to start would leave the host without its
saved ruleset at boot.

This is the behaviour of `surma-nft` today, and existing tests in
`agent/crates/surma-nft/tests/backend.rs` cover most of it. Its
`outdated_marker()` is a marker of schema 2, later than `HELPER_SCHEMA`:
- `another_schema_is_viewed_as_outdated_with_the_marker_values` covers the
  view, with an appended field;
- `only_a_current_schema_table_is_ready_and_protected_at_startup` covers
  readiness and `protected` at startup;
- `failsafe_marker_from_a_readable_outdated_table` covers the failsafe
  batch's marker.

One test is missing, in `backend.rs`:
1. The table starts with a marker of schema 2 whose generation is that of
   vector `minimal`.
2. `surma_ipc::Machine` with this backend handles `HELLO` and the `SYNC_*`
   sequence of `minimal`.
3. The commit is `OK` (case b), the view is `Present`, and `ready()` is
   true.

This ADR settles the behaviour as intended, and spec §42 says so (edit S8).
No wire format changes.

Trailing-space markers (#101) are separable and stay open. The existing
test `another_schema_may_append_fields` in `surma-nft/tests/marker.rs`
pins `"{base} "` as readable.

### D12. Tests for #17 (second and third items)

Existing coverage, in `agent/crates/surma-nft/tests/backend.rs`:
- `a_failsafe_batch_protects_but_does_not_make_ready` and
  `readiness_comes_from_a_commit_not_a_failsafe_and_is_never_withdrawn`
  cover (b) at the backend: a failsafe batch does not make the helper
  ready, and a later commit does. They do not use `Machine` and send no
  `STARTUP_COMPLETE`.
- `failsafe_marker_from_the_committed_ruleset` covers (c) with the table
  present. It does not delete the table.

What is missing:
- (b) **FAILSAFE_ENTER before STARTUP_COMPLETE.** In `backend.rs`, using
  `surma_ipc::Machine` (with `failsafe_configured` from the host's
  `has_failsafe()`) with `NftBackend` over the fake kernel, the table absent
  and a failsafe configured:
  1. `HELLO`.
  2. `FAILSAFE_ENTER` gives `OK`; `ready()` is false.
  3. `STARTUP_COMPLETE` gives `BAD_STATE`; `ready()` is still false.
  4. The `SYNC_*` sequence of vector `minimal` gives `OK`; `ready()` is true
     and the failsafe is inactive.

  In `surma-agent-core`'s tests, the same sequence through `HelperLoop`
  shows that no `Notice::Ready` is sent before step 4's commit.
- (c) **FAILSAFE_ENTER after another tool deleted the table.** In
  `backend.rs`:
  1. Start with the table absent and commit a vector ruleset.
  2. The fake kernel's table becomes absent (another tool deleted it), and
     only the next apply is refused, so that the pass's re-apply fails and a
     later `failsafe_enter` is accepted.
  3. Run a pass, so that the view is `Absent`.
  4. `failsafe_enter` succeeds, and the failsafe batch's marker carries the
     committed ruleset's generation and digest, not generation 0.

### D13. The modules-load list (#26)

**Mapping.** The probe's batch (§25 Kernel features) contains every
expression and chain type the plans use. On the baseline kernels (Linux
5.15 and 6.1, and RHEL 9's 5.14) they map to modules as follows (Sources):

| Probe contents | Module |
|---|---|
| expressions `meta`, `cmp`, `payload`, `bitwise`, `lookup`, `immediate`, `range`; chain type `filter`; set backends | `nf_tables` (built into it) |
| netlink transport | `nfnetlink` |
| `counter` | `nft_counter` up to Linux 5.16 and on RHEL 9 (CentOS Stream 9); part of `nf_tables` from 5.17 |
| `ct` | `nft_ct` |
| `limit` | `nft_limit` |
| `log` | `nft_log`, plus the log backend `nf_log_syslog` |
| `reject` (inet table) | `nft_reject_inet` |

**The packaged file.** `agent/packaging/modules-load.d/surma.conf`
(installed as `/usr/lib/modules-load.d/surma.conf`) is, exactly (pinned;
the `nft_counter` line by U3, accepted on 2026-12-22):

```
# Surma: modules the Firewall Helper's startup probe needs (spec §39).
nfnetlink
nf_tables
nft_counter
nft_ct
nft_limit
nft_log
nf_log_syslog
nft_reject_inet
```

On a kernel where a listed name is not a module, systemd-modules-load
(v249; v255 and v257 likewise) logs `Failed to find module` at error level,
skips the name and does not fail.

**Ordering.** The unit gains `After=systemd-modules-load.service`. With
`DefaultDependencies=no` it is otherwise not ordered after it.

**Tripwire.** A Tier 1 test in `agent/crates/surma-nft/tests/modules_load.rs`
captures the probe's `Batch` through a fake `Kernel` and encodes it with
`encode_batch`.

**Messages.** The encoded batch is a sequence of netlink messages. Each
starts with a 16-byte `nlmsghdr`, in native byte order: `nlmsg_len` u32,
counting the header; `nlmsg_type` u16; flags u16; seq u32; pid u32. Each
message is padded to 4 bytes. For a message whose `nlmsg_type` is
`(NFNL_SUBSYS_NFTABLES << 8) | op`, with `NFNL_SUBSYS_NFTABLES` = 10, the
4-byte `nfgenmsg` follows the header and is skipped; the attributes follow
it. Every other message (the batch's begin and end) is skipped.

**Attributes.** An attribute is `nla_len` u16 (counting its 4-byte header),
then `nla_type` u16, then the payload, padded to 4 bytes. Its type is
`nla_type & 0x3FFF`, which masks `NLA_F_NESTED` (0x8000) and
`NLA_F_NET_BYTEORDER` (0x4000). A trailing NUL in a string payload is not
part of the name.

The test walks:
- every message with `op` = `NFT_MSG_NEWRULE` (6): its
  `NFTA_RULE_EXPRESSIONS` (4) → each `NFTA_LIST_ELEM` (1) →
  `NFTA_EXPR_NAME` (1);
- every message with `op` = `NFT_MSG_NEWCHAIN` (3): its `NFTA_CHAIN_TYPE`
  (7), present only on base chains.

It asserts:
- the names are exactly {`meta`, `cmp`, `payload`, `bitwise`, `lookup`,
  `immediate`, `range`, `ct`, `counter`, `limit`, `log`, `reject`};
- the chain types are exactly {`filter`};
- mapped through the table above, they give exactly the module lines of the
  packaged file (read with `include_str!`), ignoring comments.

A new expression in a plan fails the test until both this table and the
file are updated.

### D14. How #29's fork split fits

The single-process build already has the split's shape:
- `run()` is the bootstrap: steps 1-5 of D3;
- the helper side is D3 step 6 and `HelperLoop`;
- the client side is D3 step 7 and `Client`.

#29 replaces D6's combined loop with one loop per process.

Invariants this unit keeps so that the split stays mechanical:
- no threads (§33);
- every descriptor close-on-exec;
- every descriptor owned by exactly one side:
  - the notify socket, the netlink sockets and the helper's IPC end are
    the helper's;
  - `ruleset.bin`, the session ID and the client's IPC end are the
    client's;
- files are closed before the loop;
- only `NOTIFY_SOCKET` is read from the environment.

Open for #29, not decided here (A35):
- `fork()` has no safe interface: rustix's `kernel_fork` is an `unsafe fn`
  behind its `runtime` feature, and std has none.
- `std::env::remove_var` is `unsafe` in edition 2024.
- A re-exec design (`std::process::Command`, passing the socket as the
  child's stdin, `env_remove`) would need neither. It would need rustix's
  `std` feature, so that its `OwnedFd` is std's, and a change to §9, which
  prescribes `fork()`. Under it the child inherits the ambient
  `CAP_NET_ADMIN` across `execve` until it drops it.

Each path is a user decision for #29.

*Note of 2026-12-23:* the user decided on two services with separate users
instead (ADR 0005, U1). There is no `fork()` and no re-exec.

### D15. Testing tiers and fuzzing

- **Tier 1** (`cargo test`, any host):
  - every parser and `notify_target`;
  - `SavedRuleset`;
  - `helper_config`;
  - `HelperLoop` with a fake `HelperIo` and a fake backend, and with
    `NftBackend` over a fake kernel;
  - `Client` with a fake `ChannelIo`;
  - a combined simulation of `HelperLoop` and `Client` over an in-memory
    channel, with `Machine`, `NftBackend` and a fake kernel;
  - `combined_step` with a fake backend whose pass advances the fake clock
    past the heartbeat deadline while the client's `PING` falls due: the
    helper does not exit (D6);
  - the READY retry (D5):
    - one `EAGAIN`, then READY is sent at the retry;
    - `EAGAIN` for `READY_RETRY_LIMIT` gives exit 31;
    - any other error gives exit 31 at once;
    - `wake_at()` is the retry time (or the limit, if earlier) while READY
      is pending;
  - D12 and D13;
  - `poll_timeout`, `answer_priority`, `Answer`'s `Display` and `NoticeLog`
    (A46).
- **Tier 2** (Linux, `#[ignore]`, run as in docs/development.md):
  - `Channel` with real `SCM_RIGHTS` (descriptors closed, checked through
    `/proc/self/fd`), an oversize message, EOF and a full peer;
  - `open_for_reading` on a FIFO with no writer returns at once;
  - `OPEN_FLAGS` is 2304 (`O_NONBLOCK | O_NOCTTY`);
  - the built binary, run as a subprocess (`CARGO_BIN_EXE_surma-agent`),
    for D3's order and D9's codes:
    - an extra argument gives 2, whatever the environment;
    - an invalid `NOTIFY_SOCKET` gives 10, before any input is read;
    - as a non-root user, with `NOTIFY_SOCKET` unset and no `/etc/surma`,
      11 (`#[ignore]`);
    - on any other OS, 3.

    All but the third need no kernel and are not `#[ignore]`. Codes 12 and
    13, 10 from a failed notify connect, and the owner check of a single
    file need injected faults or another user's file, and are left to
    review;
  - left to review as well (A45-A47):
    - the `Changed` branch of D4 step 2, which needs a file swapped between
      the `lstat` and the open;
    - the glue of the combined loop in `surma-agent`: converting
      `poll_timeout` to the poll's `Timespec`, draining answers after
      every step, and which line is logged where (A46);
    - the lines of D3 steps 4 and 7, `host_id_unusable`,
      `saved_ruleset_unusable` and `saved_ruleset_missing`: which one is
      logged at which level, and their text, kind names included. The
      reasons themselves are tested through the return values of
      `read_helper_inputs` and `read_saved_ruleset` (A45);
    - the `channel_failed` and `backend_fatal` lines (A47);
  - `Notifier` by path and by abstract name;
  - the file checks in temporary directories, with `Owners` set to the test
    user;
  - a startup with the real kernel, driving `HelperLoop` and `Client` turn
    by turn.
- **Tier 3** (#57): the binary under systemd. This covers boot ordering,
  the watchdog, SIGTERM and the modules-load file.
- **Fuzzing:**
  - `agent_inputs` covers `parse_agent_conf`, `parse_failsafe_conf`,
    `parse_key_name`, `parse_key_file` and `parse_host_id`. `host-id` is
    written by the service user and read by the privileged process, so this
    target is required before release.
  - `saved_ruleset` covers `SavedRuleset::new`: it accepts exactly when the
    length rule holds, and the messages concatenate back to the input.
  - Both belong to a follow-up unit (U5, accepted on 2026-12-22). ADR 0003,
    D4, as amended on 2026-12-23, defines their input layouts and checks,
    its D6 their seeds, and its assumptions 51-55 what was assumed and what
    they cannot find. They need the harness to depend on
    `surma-agent-core`, which changes `agent/fuzz/Cargo.lock` and
    `lock-check.awk`. They also need coverage floors and a new nightly time
    per target in `ci.yml`, which is a CI change that the senior auditor
    must audit.

**CI.** This unit (#28) adds its Tier 2 tests to CI. The Tier 2 job of
`.github/workflows/ci.yml` builds and runs only `-p surma-nlsock`, in its
steps "Build" and "Tier 2 tests"; both steps gain `-p surma-agent`, and the
job's comment names ADR 0004.
- No agent may edit `.github/`, so the session makes the change, in the
  same pull request as the tests.
- It is a change to a CI workflow, so `senior-security-auditor` audits it
  before the pull request merges (CLAUDE.md, Security audit routing,
  item 2).
- The Tier 2 commands in `docs/development.md` (Tier 2 tests, Run the
  tests) gain `-p surma-agent` in the same pull request, and its macOS
  check names `surma-agent` beside `surma-nlsock`. Until the crate exists,
  `cargo test -p surma-agent` fails, so neither document names it earlier.
- No coverage is switched off, so CLAUDE.md's "Disabled CI coverage" needs
  no entry.

## Public API for tests

The minimal interface the tests may rely on. The implementation may add
items; tests use only these. The derives tests may rely on:
- `Clone, Debug, PartialEq, Eq` (and `Copy` where marked): `Exit`,
  `ParseError`, `ParseErrorKind`, `ControllerConfig`, `SavedRuleset`,
  `Saved`, `NotifyTarget`, `Notice`, `Received`, `Phase`, `Answer`,
  `NoticeLog` (also Copy), `InputFile`,
  `InputErrorKind`, `InputError`, `Paths`, `Owners`.
- `Clone, Debug` only: `HelperInputs`, which holds `PublicKey`.
- None: `HelperLoop`, because `Machine` derives nothing; `Client`;
  `Channel` and `Notifier`, which own descriptors; and `Clock`.

### `surma-agent-core`

Crate properties: `#![no_std]` with `alloc`, `#![forbid(unsafe_code)]`,
`[lints] workspace = true`, dependencies `surma-ipc` and `surma-nft`
(path), no features.

```rust
use surma_ipc as ipc;
use surma_ipc::ruleset;
use surma_nft as nft;
use surma_nft::Millis;

pub const HEARTBEAT_INTERVAL: Millis = Millis(1_000);
pub const HEARTBEAT_TIMEOUT: Millis = Millis(5_000);
pub const WATCHDOG_INTERVAL: Millis = Millis(10_000);
pub const MAX_CONFIG_FILE: usize = 65_536;
pub const MAX_CONFIG_LINE: usize = 1_024;
pub const MAX_KEYS: usize = 16;
pub const MAX_SAVED_RULESET: usize = 863_342;
pub const READY_RETRY_INTERVAL: Millis = Millis(100);
pub const READY_RETRY_LIMIT: Millis = Millis(5_000);
/// Known sections and keys of agent.conf (ARCHITECTURE.md §25.1).
pub const AGENT_CONF_KEYS: &[(&str, &[&str])] = &[
    ("controller", &["endpoint", "stream_port", "enrollment_port", "addresses", "ca_cert"]),
    ("bootstrap", &["token_file"]),
    ("security", &["landlock_required"]),
    ("timers", &["heartbeat_interval", "status_poll_interval", "failsafe_timeout",
                 "reconnect_max_backoff"]),
    ("logging", &["level"]),
];

#[repr(u8)]
pub enum Exit { Usage = 2, NotLinux = 3, Environment = 10, Configuration = 11,
    KernelInit = 12, IpcSetup = 13, ChannelClosed = 20, ChannelFailed = 21,
    HelperHeartbeat = 22, ClientResponse = 23, BackendFatal = 30,
    ReadyFailed = 31, PollInvariant = 32 }          // also Copy
impl Exit { pub const fn code(self) -> u8; }

// ---- D4 parsers -------------------------------------------------------
pub struct ParseError { pub line: u32, pub kind: ParseErrorKind } // line 0: whole file; lines count from 1
pub enum ParseErrorKind { TooLarge, LineTooLong, BadByte, Syntax, OutsideSection,
    DuplicateSection, DuplicateKey, UnknownSection, UnknownKey, MissingSection,
    MissingKey, BadAddress, TooManyAddresses, BadPort, BadPrefix, TooManyPrefixes }
// The first error in file order is returned; MissingSection and MissingKey
// (line 0) only if the file has no error on any line.

pub struct ControllerConfig {
    pub addresses: Vec<nft::Address>,   // in file order
    pub stream_port: u16,
    pub enrollment_port: u16,
}
pub fn parse_agent_conf(text: &[u8]) -> Result<ControllerConfig, ParseError>;
pub fn parse_failsafe_conf(text: &[u8]) -> Result<Vec<ruleset::Prefix>, ParseError>;
pub fn parse_key_name(name: &[u8]) -> Option<u8>;           // b"7.pub" -> Some(7)
pub fn parse_key_file(text: &[u8]) -> Option<ruleset::PublicKey>;
pub fn parse_host_id(text: &[u8]) -> Option<[u8; 16]>;      // None also for all zero

pub struct HelperInputs {
    pub controller: ControllerConfig,
    pub failsafe: Option<Vec<ruleset::Prefix>>, // None: no failsafe.conf
    pub keys: Vec<(u8, ruleset::PublicKey)>,    // sorted by ID, 1..=MAX_KEYS
    pub host_id: Option<[u8; 16]>,              // None: no usable host-id
}
/// Builds both configurations from one reading (§9): Host::new, then
/// ipc::Config { host_id: host_id or all zero, keys, limits,
/// failsafe_configured: host.has_failsafe() }.
pub fn helper_config(inputs: HelperInputs, agent_uid: u32, limits: ruleset::Limits)
    -> Result<(nft::Host, ipc::Config), nft::ConfigError>;

// ---- D4 saved ruleset -------------------------------------------------
pub struct SavedRuleset { /* private */ }
impl SavedRuleset {
    pub fn new(file: Vec<u8>) -> Option<SavedRuleset>;   // the D4 length rule
    pub fn generation(&self) -> u64;
    /// 1 + n_sets + n_elements + n_rules + 1
    pub fn message_count(&self) -> usize;
    /// SyncBegin(header), SyncSet.., SyncElement.., SyncRule.., SyncCommit(signature)
    pub fn message(&self, index: usize) -> Option<(ipc::Operation, &[u8])>;
}
pub enum Saved { Missing, Invalid, Present(SavedRuleset) }

// ---- D8 ---------------------------------------------------------------
pub enum NotifyTarget { None, Path(Vec<u8>), Abstract(Vec<u8>) }
pub fn notify_target(value: Option<&[u8]>) -> Option<NotifyTarget>; // None: invalid
pub enum Notice { Ready, Watchdog }                                  // also Copy
impl Notice { pub const fn datagram(self) -> &'static [u8]; }        // b"READY=1", b"WATCHDOG=1"

// ---- D5-D7 I/O --------------------------------------------------------
pub enum Received { Message { len: usize, transport: ipc::Transport }, Nothing, Closed }
pub trait ChannelIo {
    fn now(&mut self) -> Millis;
    fn recv(&mut self, buf: &mut [u8; ipc::MAX_IPC_MESSAGE]) -> Result<Received, u16>;
    fn send(&mut self, message: &[u8]) -> Result<(), u16>;
}
pub trait HelperIo: ChannelIo {
    fn notify(&mut self, notice: Notice) -> Result<(), u16>;
}

// ---- D5 ---------------------------------------------------------------
pub trait HelperBackend: ipc::Backend {
    fn service(&mut self, now: Millis, committed: Option<&ipc::RulesetView<'_>>);
    fn next_deadline(&self) -> Option<Millis>;
    fn ready(&self) -> bool;
    fn is_fatal(&self) -> bool;
}
impl<K: nft::Kernel> HelperBackend for nft::NftBackend<K> {} // delegates; is_fatal = fatal().is_some()

pub struct HelperLoop<B: HelperBackend> { /* private */ }
impl<B: HelperBackend> HelperLoop<B> {
    pub fn new(machine: ipc::Machine, backend: B, now: Millis) -> Self;
    pub fn pass(&mut self, io: &mut dyn HelperIo, events_ready: bool) -> Result<(), Exit>;
    pub fn message(&mut self, io: &mut dyn HelperIo) -> Result<(), Exit>;
    pub fn turn(&mut self, io: &mut dyn HelperIo, events_ready: bool) -> Result<(), Exit>;
    pub fn wake_at(&self) -> Millis;
    pub fn ready_sent(&self) -> bool;
    pub fn machine(&self) -> &ipc::Machine;
    pub fn backend(&self) -> &B;
    pub fn backend_mut(&mut self) -> &mut B;
}

// ---- D7 ---------------------------------------------------------------
pub enum Phase { Hello, Status, Restore, Reload, StartupComplete(ipc::StartupReason), Steady }
// Phase is also Copy.
/// A response the binary logs (D7 Answers). Also Copy.
pub struct Answer {
    pub phase: Phase,              // when the response arrived
    pub operation: ipc::Operation, // the request answered
    pub status: u8,
    pub reason: u8,
    pub detail: u16,
}
pub struct Client { /* private */ }
impl Client {
    pub fn new(session_id: [u8; 16], saved: Saved, now: Millis) -> Option<Client>; // None if all zero
    pub fn turn(&mut self, io: &mut dyn ChannelIo) -> Result<(), Exit>;
    pub fn wake_at(&self) -> Option<Millis>;
    pub fn phase(&self) -> Phase;
    pub fn take_answer(&mut self) -> Option<Answer>; // oldest first; at most two held
}

// ---- D6, D10 (A46): the binary's pure decisions ------------------------
/// D6 steps 1-2: min(helper_wake, client_wake) - now, or 0 if not later.
pub fn poll_timeout(helper_wake: Millis, client_wake: Option<Millis>, now: Millis) -> Millis;
/// D10's answer table: the sd-daemon priority, 3, 4 or 6.
pub const fn answer_priority(answer: &Answer) -> u8;
impl core::fmt::Display for Answer {} // D10 Lines: "phase=... operation=... status=.. reason=.. detail=.."
pub struct NoticeLog { /* private */ }
impl NoticeLog {
    pub const fn new() -> NoticeLog;
    /// D10 failed notices: Some(4) for Watchdog; Some(4) for the first Ready
    /// with errno 11 and None for later ones; Some(3) for Ready with any
    /// other errno.
    pub fn priority(&mut self, notice: Notice, errno: u16) -> Option<u8>;
}

// ---- D6 ---------------------------------------------------------------
pub fn combined_step<B: HelperBackend>(
    helper: &mut HelperLoop<B>,
    client: &mut Client,
    helper_io: &mut dyn HelperIo,
    client_io: &mut dyn ChannelIo,
    events_ready: bool,
) -> Result<(), Exit>;
```

Behaviour per call:

- `Client::turn`:
  1. Calls `io.recv` once and checks any message, recording an `Answer`
     as D7 says.
  2. Judges the response deadline.
  3. If nothing is outstanding, sends at most one request.
- `HelperLoop::pass` calls neither `io.recv` nor `io.send`.
  `HelperLoop::message` calls `io.recv` at most once and `io.send` at most
  once. `HelperLoop::turn` is `pass`, then `message` if `pass` returned
  `Ok`.
- `combined_step` calls `helper.pass`, `client.turn`, `helper.message` and
  `client.turn`, in this order, and stops at the first `Err` (D6).

### `surma-agent`

Crate properties: `#![forbid(unsafe_code)]`, `[lints] workspace = true`; a
library and a binary `surma-agent`. Everything below except `run` is
`#[cfg(target_os = "linux")]`.

```rust
pub fn run() -> u8;                       // the binary: std::process::exit(i32::from(run()))

pub struct Channel { /* private */ }      // one end of the socketpair
pub fn channel_pair() -> Result<(Channel, Channel), u16>; // SEQPACKET, CLOEXEC, NONBLOCK
impl Channel {
    pub fn recv(&mut self, buf: &mut [u8; surma_ipc::MAX_IPC_MESSAGE])
        -> Result<surma_agent_core::Received, u16>;      // D5
    pub fn send(&mut self, message: &[u8]) -> Result<(), u16>; // D5
}
impl rustix::fd::AsFd for Channel {}

pub struct Notifier { /* private */ }
impl Notifier {
    /// Ok(None) for NotifyTarget::None.
    pub fn connect(target: &surma_agent_core::NotifyTarget) -> Result<Option<Notifier>, u16>;
    pub fn send(&mut self, notice: surma_agent_core::Notice) -> Result<(), u16>;
}

pub struct Paths { pub config_dir: std::path::PathBuf, pub state_dir: std::path::PathBuf }
impl Paths { pub fn production() -> Paths; }   // /etc/surma, /var/lib/surma
pub struct Owners { pub config_uid: u32, pub state_uid: u32 } // production: 0, getuid()

pub enum InputFile { ConfigDir, AgentConf, FailsafeConf, KeysDir, Key,
    StateDir, HostId, SavedRuleset }
pub enum InputErrorKind { Missing, Symlink, NotRegular, NotDirectory, Owner, Mode,
    Changed, TooLarge, Io { errno: u16 }, Parse(surma_agent_core::ParseError),
    NoKeys, TooManyKeys, BadKeyName, BadKey, Malformed }
pub struct InputError { pub file: InputFile, pub kind: InputErrorKind }
/// The Option is Some exactly when `host_id` is None: why (D4 Reasons).
pub fn read_helper_inputs(paths: &Paths, owners: &Owners)
    -> Result<(surma_agent_core::HelperInputs, Option<InputError>), InputError>;
/// The Option is Some exactly when the Saved is Missing or Invalid: why.
pub fn read_saved_ruleset(paths: &Paths, owners: &Owners)
    -> (surma_agent_core::Saved, Option<InputError>);

/// D4 step 2: O_NONBLOCK (2048) | O_NOCTTY (256).
pub const OPEN_FLAGS: i32 = 2304;
/// D4 step 2: read-only, OPEN_FLAGS, close-on-exec.
pub fn open_for_reading(path: &std::path::Path) -> std::io::Result<std::fs::File>;

pub fn session_id() -> Result<[u8; 16], u16>;  // D3 step 7

pub struct Clock { /* private */ }
impl Clock { pub fn new() -> Clock; pub fn now(&self) -> surma_nft::Millis; }
```

### Additions to existing crates

```rust
// surma-nft
impl<C: Socket, E: EventSocket> NetlinkKernel<C, E> {
    pub fn event_socket(&self) -> &E;
}
// surma-nlsock
#[cfg(target_os = "linux")]
impl rustix::fd::AsFd for NetlinkSocket {}   // the socket's own descriptor
```

## Assumptions

Each item below is my own judgement, not a requirement from the issues, the
spec or an earlier ADR.

- **A1.** The scope boundaries of D1, between #28, #37, #41 and #42.
- **A2.** The client sends no `FAILSAFE_ENTER`/`FAILSAFE_LEAVE` and never
  re-polls `GET_STATUS`.
- **A3.** The exit code values of D9. Neither the spec nor systemd assigns
  them.
- **A4.** `HEARTBEAT_INTERVAL` = 1 s and `HEARTBEAT_TIMEOUT` = 5 s. §41
  gives them as examples; here they are fixed constants, not configurable.
  The `[timers] heartbeat_interval` key of `agent.conf` is the controller
  stream's, not this one.
- **A5.** The watchdog is fixed at 10 s (§4) and `WATCHDOG_USEC` is not
  read. If a unit's `WatchdogSec=` were shorter than 10 s, systemd would
  kill the service.
- **A6.** A failed `WATCHDOG=1` is ignored. `READY=1` is retried on
  `EAGAIN` every 100 ms for up to 5 s, and is fatal after that or on any
  other error, because the start would otherwise time out silently. The
  100 ms and the 5 s are my choice: short against `TimeoutStartSec=30s`,
  long against a momentarily full queue.
- **A7.** `NOTIFY_SOCKET` behaviour:
  - when it is unset, nothing is sent, which allows manual runs and tests;
  - when it is empty or invalid, the start fails;
  - `vsock:` is unsupported;
  - the length limits come from the 108-byte `sun_path`.
- **A8.** The `agent.conf` line grammar of D4: comments anywhere, the size
  limits, lowercase names, LF only, empty values allowed.
- **A9.** Unknown sections and keys are errors (U4, accepted on 2026-12-22).
- **A10.** The known-key list is copied from ARCHITECTURE.md §25.1.
  `endpoint`, `ca_cert` and the rest are not interpreted here.
- **A11.** The address rules: at most 16 addresses, no leading zeros, no
  zones; unspecified, broadcast, multicast and IPv4-mapped addresses are
  rejected. The leading-zero and zone rules are also what Rust 1.98.1's
  parsers do. The other rejections need checks of their own.
- **A12.** Ports have no leading zero, and the stream and enrollment ports
  may be equal.
- **A13.** `failsafe.conf` rules:
  - the file is optional;
  - an empty `allow_ssh_from` means "configured with no prefixes";
  - a prefix length is always explicit;
  - set host bits are rejected.

  Length 0 is refused. That is not an assumption: spec §25 requires it and
  `Host::new` enforces it.
- **A14.** Key files:
  - the content is 64 lowercase hex digits plus an optional LF;
  - the directory holds 1-16 entries;
  - any other entry is an error;
  - zero keys is a startup error rather than a helper that rejects every
    ruleset.

  Neither ARCHITECTURE.md §10.6 nor §24.1 specifies a format, so the
  provisioning tooling must write this one.
- **A15.** `host-id` is the canonical lowercase UUID text, its bytes in
  text order (RFC 9562 network order). Any problem leaves the host ID all
  zero and is not a startup error. #37's writer must produce this format,
  with the same bytes the controller puts in the ruleset header.
- **A16.** `ruleset.bin`:
  - it has no magic;
  - the client checks only its length and its header;
  - its owner is the service uid;
  - an ownership or mode failure is `RULESET_INVALID`, not `NO_RULESET`.
- **A17.** The file checks are `lstat`, then an open with `O_NONBLOCK`,
  then `fstat` with the same `st_dev` and `st_ino`, with no `O_NOFOLLOW`.
  Only the immediate directory is checked.
  - In `/etc/surma`, replacing a file between the checks needs root.
  - In `/var/lib/surma`, the service user owns the directory and can swap
    `host-id` or `ruleset.bin` between the `lstat` and the open:
    - The inode comparison catches a symlink or any other file swapped in.
    - A FIFO would make a blocking open wait for a writer, holding up every
      start until `TimeoutStartSec`. `O_NONBLOCK` makes that open return at
      once, and the comparison then rejects the FIFO.
    - The outcome is then that of any other bad file there: no host ID, or
      `RULESET_INVALID`.
  - A device node swapped in is opened, then rejected by the comparison
    before it is read. One such open would have a lasting effect.
    - The service is a session leader without a controlling terminal, so
      opening a terminal device without `O_NOCTTY` would make it the
      controlling terminal.
    - A process of the service user that holds the pty's master could then
      end the helper with SIGHUP, which keeps its default disposition (U6),
      and restart the unit.
    - `O_NOCTTY` closes this.
  - What remains is an open with a side effect on some other device that
    the service user may open. I know of none an unprivileged user can open
    by default, and accept this risk (Not verified).
- **A18.** Running as uid 0 or with `uid != euid` is refused, and
  `agent_uid` is `getuid()`.
- **A19.** The session ID comes from blocking `getrandom`, with at most four
  draws. At early boot this may wait for the kernel's random pool.
- **A20.** The client's request IDs start at 1; it PINGs after 1 s idle and
  gives up after 5 s without a response.
- **A21.** `BAD_STATE` in answer to `STARTUP_COMPLETE` leads to Steady, not
  an exit.
- **A22.** The client checks `CommitResult` against its own file's
  generation and digest.
- **A23.** Signals keep their default disposition (U6, accepted on 2026-12-22).
- **A24.** The logging format of D10.
- **A25.** The module mapping is derived from the kernel Makefiles of 5.15,
  5.16, 5.17 and 6.1, and of CentOS Stream 9's development branch. Each
  RHEL 9 release is assumed to match CentOS Stream 9. `nft_counter` is
  listed (U3, accepted on 2026-12-22).
- **A26.** `After=systemd-modules-load.service` is added to the unit.
- **A27.** A later schema is treated as outdated (D11). Nobody needs
  downgrade detection.
- **A28.** #101 is left open.
- **A29.** Fuzz targets are deferred to a follow-up unit (U5, accepted on
  2026-12-22). That unit is designed in ADR 0003, D4 (2026-12-23).
- **A30.** The control buffer is `cmsg_space!(ScmRights(8))` bytes: at
  least 8 descriptors, and up to 10 on a 64-bit target because of rustix's
  alignment slack. The exact number does not matter. The peer is the
  agent's own other half, which sends none. The kernel delivers at most as
  many as fit, and sets `MSG_CTRUNC` when it delivers fewer than were sent;
  the drain closes those delivered (§16). The kernel releases the
  undelivered ones: `scm_detach_fds` ends with `__scm_destroy(scm)`, which
  frees the list (checked by the session; Sources). The Tier 2 descriptor
  count checks it as well.
- **A31.** `POLLNVAL` and any poll error other than `EINTR` are fatal.
  `POLLERR` and `POLLHUP` on an IPC end are left to `recv`.
- **A32.** The clock is `std::time::Instant` in whole milliseconds rounded
  down, and poll timeouts are computed from it.
- **A33.** The order of the combined loop's calls (D6): helper pass,
  client, helper message, client. The spec prescribes only the order
  within the helper (§53); the client's turn after the pass is what keeps
  the pass from counting against the Network Agent in one thread.
- **A34.** The helper and the client use `DEFAULT_LIMITS`;
  `MAX_SAVED_RULESET` is computed from them.
- **A35.** No build tripwire stops the single-process binary being shipped.
  A merge-order rule and the absence of packaging do (U7, accepted on 2026-12-22). The
  fork questions of D14 are left to #29.
- **A36.** Up to 16 key IDs are allowed, although ARCHITECTURE.md §10.6
  expects at most two to be active.
- **A37.** `O_NONBLOCK` and `O_NOCTTY` are written as the constants 2048
  and 256 rather than taken from a crate, and `surma-agent` refuses to
  compile for Linux on any architecture other than x86_64 and aarch64.
  Taking them from rustix would need rustix's `fs` feature, a new decision
  for the user. The constant `OPEN_FLAGS` makes their value testable.
- **A38.** A failed check of `/var/lib/surma` is treated like a bad file in
  it (D4), not as a startup error.
- **A39.** The order of D4's checks is my choice. Spec §9 and
  ARCHITECTURE.md §24.1 name no order.
  - Security needs only one part of it: a directory is checked before
    anything in it is opened.
  - The order between files (`agent.conf`, `failsafe.conf`,
    `ruleset-keys/` and its entries, then `/var/lib/surma` and `host-id`)
    only decides which error is reported when several are present. Among
    key files it follows the directory, so it is not fixed.
  - The Tier 2 case "a missing config directory gives `ConfigDir`/`Missing`"
    follows from this order and is my addition.
- **A40.** The client records answers and the binary logs them (D7
  Answers). §17 and §42 require that the outcomes are reported and logged,
  but not how. My choices:
  - which answers are recorded: every checked status other than `OK`, and
    every answer to `SYNC_COMMIT` and `STARTUP_COMPLETE`. Successful
    `HELLO`, `GET_STATUS`, `SYNC_*` records before the commit, and `PING`
    are not;
  - an answer that leads to `Exit::ClientResponse` is recorded, so that the
    log shows the status that ended the process;
  - the capacity of two, and discarding the oldest when full. The binary
    drains after every step, so nothing is discarded in practice;
  - `status` is the raw `u8` rather than `ipc::StatusCode`, which has no
    conversion from a code; the checks already bound it to 0-12;
  - `Phase` gains `Copy` in the documented API, because `Answer` holds it.
  - A present table with a missing or invalid saved file goes to Steady
    without a request, so it records no answer. The file's state is logged
    at D3 step 7 instead (A45), as spec §44 requires ("logged").
- **A41.** The levels of D10's answer table and failed notices. Neither the
  spec nor an earlier ADR assigns them.
  - A restore refused, or `STARTUP_COMPLETE(RULESET_INVALID)` accepted, is
    an error, because the host then runs without its saved rules (§42
    Reboots: "logged prominently").
  - `STARTUP_COMPLETE(NO_RULESET)` is a warning, because a host that has
    never received a ruleset is expected to start this way.
  - A refused reload is a warning: the table stays as it is, and the helper
    holds no ruleset until the controller's next commit (§42 Reload).
  - A failed `WATCHDOG=1` is a warning on every failure; at most one is
    sent per 10 s. Only the first `EAGAIN` of `READY=1` is logged, because
    the retries could otherwise write 50 lines.
- **A42.** Which `InputFile` a key error carries (D4). D4's order implies
  it but did not state it. An error that concerns no single entry, or that
  occurs before an entry's name is known, is the directory's (`KeysDir`).
  Every other error is the entry's (`Key`). An entry that is a directory is
  `BadKeyName` even if its name is valid, as D4 already says.
- **A43.** Where `EINTR` is retried. No signal handler is installed (U6),
  so `EINTR` should hardly ever occur.
  - A send of one datagram or one `SEQPACKET` message that fails with
    `EINTR` has sent nothing. Repeating it is therefore safe. This holds for
    the IPC send and receive (D5) and for the notify send (D8).
  - `getrandom` with the blocking flags can be interrupted while it waits
    for the random pool. A 16-byte request returns no partial result, so it
    is repeated. A repeat is not one of the four draws, which count only
    calls that returned 16 bytes.
  - The notify socket's connect is not retried. After `EINTR` a connect
    may still be completing, and repeating it is not the same as the first
    call. An `AF_UNIX` datagram connect does not block, so this is a
    failure that should not occur, and exit 10 is acceptable.
- **A44.** Off Linux, `run()` logs its exit line (D10: every exit is
  logged) before it returns 3. Nothing else is done there. The earlier
  wording, "does nothing else", contradicted D10.
- **A45.** How the reasons for an unusable `host-id` or `ruleset.bin` reach
  the log (D4 Reasons, D3 steps 4 and 7).
  - **Mechanism.** They are returned beside the value from
    `read_helper_inputs` and `read_saved_ruleset`, which changes both
    signatures, rather than read a second time.
  - **When.** The saved file's state is logged at step 7 whatever the
    table's state. The binary does not know the table's state then, and
    with a present table this line is the only sign that the helper will
    hold no ruleset (§42 Reload).
  - **Levels.** An invalid file and an unusable `host-id` are warnings. A
    missing `ruleset.bin` is a notice: until #42 writes the file, every
    host starts without one.
- **A46.** The pure decisions of the binary's loop move to
  `surma-agent-core` so that Tier 1 tests reach them:
  - the poll timeout;
  - the answer levels;
  - the answer line's text;
  - the once-only rule for failed notices.

  Rejected: a Tier 2 test that reads the built binary's stderr. It would
  need `/etc/surma` owned by root and `/var/lib/surma` owned by the test
  user. The test command does not set these up, and
  `missing_config_exits_11` needs `/etc/surma` to be absent. Paths may not
  come from the environment or the arguments. What is left in the binary
  is glue, and it is left to review (D15); Tier 3 (#57) runs the binary
  under systemd.
- **A47.** `channel_failed` and `backend_fatal` lines are added at error
  level. Every failed IPC receive or send, and every fatal backend state,
  ends the process. The exit line alone would lose the errno and the kind,
  and both are fixed numbers and names (§36).

## Consequences

- The helper's whole loop and the client run at Tier 1 without a kernel,
  and a Tier 2 run exercises them with the real kernel.
- **Not protected while single-process:** the client's code runs with
  `CAP_NET_ADMIN` in the helper's process, with no capability drop, no
  Landlock, no seccomp and no sandbox. This build must not run on a
  production host (§57, edit S13). It reads no network data, which reduces
  but does not remove the risk.
- The modules-load file is checked against the probe on every
  `cargo test`.
- This unit changes the CI workflow so that CI runs the Tier 2 tests of
  `surma-agent`; `senior-security-auditor` audits that change before it
  merges (D15).
- A config error stops the service before readiness. systemd restarts it
  every 5 s, and boot continues after `TimeoutStartSec` (§4, a deliberate
  fail-open at boot). The host runs without Surma's rules until the
  configuration is fixed; the journal shows why.

## User decisions

The user accepted all seven decisions on 2026-12-22, as recommended
("yes to all seven"): U1; U2 with all three features `event`, `process` and
`rand`; U3; U4; U5; U6; U7. Each entry below keeps, as the recorded
alternative, what a "no" would have changed.

- **U1.** Accept the two new crates `surma-agent-core` and `surma-agent`.
  **Accepted on 2026-12-22.**
  - **If no:** this cannot be carried out by deleting text. D2, D15 and the
    Public API need a new design round.
- **U2.** Accept the rustix features, each on its own. **All three accepted
  on 2026-12-22.**
  - `event`:
    - **If no:** #28 has no `poll`; a new design round.
  - `process`:
    - **If no:** a new design round. Without `getuid()` there is no sound
      source for `agent_uid` and `Owners.state_uid`. The owner of
      `/var/lib/surma` is not one:
      - the directory may be missing, which A38 treats as a bad file, not
        a startup error;
      - if root owns it by mistake, the self-preservation rules would
        exempt root's traffic instead of the agent's.
  - `rand`:
    - **If no:** `session_id()` reads 16 bytes from `/dev/urandom` with std.
    - D2's table, D3 step 7 and A19 change.
- **U3.** List `nft_counter` in the modules-load file. **Accepted on
  2026-12-22.**
  - **If no**, remove:
    - the `nft_counter` line from D13's pinned file;
    - `` `nft_counter`, `` from spec §39's sentence "The file is therefore
      ...";
    - §39's sentence "Where a listed name is not a module, as `nft_counter`
      is not on Linux 5.17 and later, systemd-modules-load logs that it
      cannot find it and carries on."
  - In D13's tripwire, `counter` then maps to no line of the file, because
    it is loaded on demand.
  - D13's table and A25 stay.
- **U4.** Reject unknown sections and keys in `agent.conf`. **Accepted on
  2026-12-22.**
  - **If no:**
    - D4: such a line is ignored and logged at warning level.
    - `UnknownSection` and `UnknownKey` leave `ParseErrorKind`.
    - A9 changes.
    - In spec §9, "or names an unknown key" is removed.
- **U5.** Defer the fuzz targets to a follow-up unit. **Accepted on
  2026-12-22.** The follow-up unit is designed in ADR 0003, D4
  (2026-12-23).
  - **If no:** D15's fuzzing bullet moves into this unit, together with an
    amendment to ADR 0003 D4, coverage floors in `ci.yml`, a change to
    `agent/fuzz/Cargo.lock`, and the senior audit of the CI change.
- **U6.** Keep the default signal disposition. **Accepted on 2026-12-22.**
  - **If no:**
    - Spec §54 keeps its original text.
    - The §44 boot test "SIGTERM: the process ends at once, the table stays
      unchanged (§43, §54)" is dropped.
    - D9's last bullet and A23 need a handler design in a new round.
- **U7.** No controller-facing code merges before #29. **Accepted on
  2026-12-22.**
  - **If no:** only A35 changes; no document text depends on this decision.
  - The §57 rule that the single-process build is never shipped stands
    either way.

## Sources

- systemd.service(5),
  https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html:
  - SIGHUP, SIGINT, SIGTERM and SIGPIPE count as a clean exit, besides
    status 0;
  - the watchdog becomes active once start-up has completed;
  - `WATCHDOG_USEC` is passed to the service;
  - `Restart=always` restarts whatever the exit;
  - `TimeoutStartSec=` marks the start as failed.
- sd_notify(3),
  https://www.freedesktop.org/software/systemd/man/latest/sd_notify.html:
  - if `NOTIFY_SOCKET` is unset, nothing is sent;
  - a value starting with `/` is a path and one starting with `@` an
    abstract socket;
  - `vsock:` is accepted;
  - each message is one datagram.

  The page does not say what an empty value means.
- sd-daemon(3),
  https://www.freedesktop.org/software/systemd/man/latest/sd-daemon.html:
  `<N>` prefixes encode a log level in lines on stderr; an unprefixed line
  is logged at info level.
- systemd v249, `src/shared/module-util.c` and
  `src/modules-load/modules-load.c` (tag v249 on github.com/systemd/systemd):
  - an unknown module name logs `Failed to find module '%s'` at error level
    and returns `-ENOENT`;
  - `modules-load` skips `-ENOENT` without counting it as a failure;
  - a built-in module is logged at info level.
- Checked by the session, not by me: systemd v255 and v257
  `src/modules-load/modules-load.c` still ignore `-ENOENT` from
  `module_load_and_warn`.
- Linux v5.15 and v6.1, `net/netfilter/Makefile` (github.com/torvalds/linux
  tags), read by me:
  - in 5.15, `nf_tables-objs` holds meta, cmp, payload, bitwise, lookup,
    immediate, range, the set backends and `nft_chain_filter`;
  - in 5.15, `nft_counter`, `nft_ct`, `nft_limit`, `nft_log`,
    `nft_reject_inet` and `nf_log_syslog` are separate modules;
  - in 6.1, `nft_counter.o` is in `nf_tables-objs`.
- Fetched by the session, not by me, `net/netfilter/Makefile` at kernel
  tags on raw.githubusercontent.com/torvalds/linux:
  - `nft_counter` is its own module in v5.16 and in `nf_tables-objs` in
    v5.17 and v6.1;
  - `nf_log_syslog` is present in v5.13 and absent in v5.12.
- Fetched by the session: CentOS Stream 9's kernel, branch `main`
  (gitlab.com/redhat/centos-stream/src/kernel/centos-stream-9,
  `net/netfilter/Makefile`). `nft_counter`, `nft_ct`, `nft_limit`,
  `nft_log`, `nft_reject_inet` and `nf_log_syslog` are separate modules
  there. This is the development branch, not every RHEL 9 release.
- rustix 1.1.6 sources (crates.io archive, as locked):
  - `Cargo.toml` feature definitions;
  - `rustix::event::poll` (ppoll on Linux);
  - `rustix::net::recvmsg` and `RecvAncillaryBuffer::drain`, which yields
    `ScmRights` (descriptors closed on drop) and `ScmCredentials` and skips
    other types;
  - `RecvFlags::CMSG_CLOEXEC` and `DONTWAIT`, `ReturnFlags::TRUNC` and
    `CTRUNC`, `SendFlags::NOSIGNAL` and `DONTWAIT`;
  - `rustix::process::getuid` and `geteuid`, `rustix::rand::getrandom`;
  - `kernel_fork`, an `unsafe fn` behind `runtime`.
- linux-raw-sys 0.12.1:
  - its `prctl` feature adds no dependency;
  - `O_NONBLOCK` is 2048 and `O_NOCTTY` is 256 in both
    `src/x86_64/general.rs` and `src/aarch64/general.rs` (`O_NOCTTY` read by
    me and confirmed by the session);
  - `O_NOFOLLOW` is 131072 and 32768 respectively.
- recv(2) and unix(7), as already cited in spec §16.
- Linux v6.1 `net/core/scm.c` (raw.githubusercontent.com/torvalds/linux),
  fetched by me:
  - `scm_max_fds` is `(msg_controllen - sizeof(struct cmsghdr)) /
    sizeof(int)`;
  - `scm_detach_fds` delivers at most that many and sets `MSG_CTRUNC` when
    it delivers fewer than were queued.
- Read by the session, not by me: Linux v6.1 `net/core/scm.c` at
  git.kernel.org. `scm_detach_fds` ends with `__scm_destroy(scm)`, with the
  comment "All of the files that fit in the message have had their usage
  counts incremented, so we just free the list."
- rustix 1.1.6 `src/net/send_recv/msg.rs`, read by me: `__cmsg_space` adds
  `align_of::<cmsghdr>()` before `CMSG_SPACE`, and the receive buffer's
  start is aligned by skipping up to that many bytes.
- Run by the session with Rust 1.98.1: `Ipv4Addr` rejects `010.0.0.1`;
  `Ipv6Addr` rejects `fe80::1%eth0` and accepts `::ffff:1.2.3.4`.
- Compiled by the session, not run: a crate with rustix 1.1.6,
  `default-features = false` and `net,event,process,rand`, using
  `socketpair`, `recvmsg` with `cmsg_space!(ScmRights(8))` and
  `RecvAncillaryBuffer`, `event::poll`, `getuid`, `getrandom` and
  `SocketAddrUnix::new_abstract_name`. It builds with Rust 1.98.1 for
  x86_64-unknown-linux-gnu and aarch64-unknown-linux-gnu.

## Not verified

1. The module layout of each RHEL 9 release. Only CentOS Stream 9's
   development branch was read.
2. That on 5.17 and later libkmod finds no module or alias named
   `nft_counter`, so that systemd-modules-load gets `-ENOENT`, which it
   skips, rather than another error.
3. What systemd does with an empty `NOTIFY_SOCKET`.
4. That Linux attaches no ancillary data other than `SCM_RIGHTS` from the
   peer while `SO_PASSCRED`, `SO_PASSSEC` and `SO_PASSPIDFD` are unset. This
   matters because rustix's drain skips unknown types.
5. How long blocking `getrandom` takes at early boot on the baseline
   kernels.
6. That a restore at the limits finishes within `TimeoutStartSec=30s` on a
   baseline host.
7. The #29 re-exec route (D14): `Stdio::from(OwnedFd)` with rustix `std`,
   and ambient capabilities across `execve`.
8. That the UUID text byte order matches the bytes the controller writes
   into the ruleset header. No writer exists yet.
9. That `EAGAIN` is the only transient failure of the notify socket worth
   retrying, and that 5 s of retries is enough.
10. That the rustix calls behave at run time as D5 says. The session's
    check compiled them for x86_64 and aarch64 and ran nothing; the Tier 2
    tests will run them.
11. That no device other than a terminal has a side effect when an
    unprivileged user opens it, on the baseline distributions (A17).
