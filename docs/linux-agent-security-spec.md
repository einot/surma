# Linux/systemd + Rust Security Specification

## Least-Privilege Firewall Agent

## 1. Scope

This specification defines the Linux security architecture and Rust implementation requirements for a firewall agent consisting of two processes:

1. **Network Agent**

   * Communicates with the external management service.
   * Has no Linux capabilities.
   * May establish outbound TCP/TLS connections.
   * Processes untrusted external input.

2. **Firewall Helper**

   * Receives structured commands from the Network Agent.
   * Modifies nftables state.
   * Runs as a non-root user.
   * Retains only `CAP_NET_ADMIN`.
   * Does not communicate directly with the external network.

The implementation language is Rust.

### Supported platform baseline

```
Linux kernel   5.15 or later, or a distribution kernel with the
               required features backported (e.g. RHEL 9's 5.14)
systemd        249 or later
Reference      Ubuntu 22.04, Debian 12, RHEL 9
```

At startup the agent checks for the kernel features it needs (nf_tables with interval sets and rule userdata, the `NFNLGRP_NFTABLES` event group, Landlock), not for version numbers. Landlock availability on the RHEL 9 kernel must be verified. If Landlock is unavailable, the agent refuses to start unless `landlock_required = false` is set (§31).

The security design emphasizes:

* no UID 0;
* capability separation;
* minimal kernel authority;
* small privileged codebase;
* bounded memory;
* strict IPC;
* seccomp;
* Landlock;
* systemd sandboxing;
* explicit file-descriptor management;
* deterministic privilege transitions.

Linux capabilities are per-thread security attributes, and `CAP_NET_ADMIN` is separate from UID 0. Systemd supports assigning selected capabilities to a non-root service through `CapabilityBoundingSet=` and `AmbientCapabilities=`.

---

# 2. Security Objectives

The implementation MUST satisfy these primary objectives.

### SO-1: No root

Neither long-running process SHALL run with UID 0.

The dedicated service account SHALL have a non-zero UID.

### SO-2: Network Agent has no capabilities

The Network Agent SHALL have:

```
Effective capabilities = 0
Permitted capabilities = 0
Ambient capabilities = 0
```

It SHALL NOT retain `CAP_NET_ADMIN`.

### SO-3: Firewall Helper has only CAP_NET_ADMIN

The Firewall Helper SHALL retain:

```
CAP_NET_ADMIN
```

and SHALL NOT retain any other capability.

The capability bounding set SHALL contain only:

```
CAP_NET_ADMIN
```

`CAP_NET_ADMIN` is broader than nftables administration and includes other network-administration operations. The architecture therefore relies on additional restrictions rather than treating the capability as an nftables-only permission.

### SO-4: No arbitrary privileged command execution

The Firewall Helper SHALL NOT execute shell commands or arbitrary external programs in response to IPC requests.

### SO-5: IPC is an untrusted boundary

Every IPC request SHALL be treated as attacker-controlled input.

### SO-6: Bounded resource usage

The Firewall Helper SHALL avoid attacker-controlled unbounded allocations.

### SO-7: Defense in depth

The helper SHALL use:

```
Linux capabilities
seccomp
Landlock where applicable
systemd resource restrictions
FD hygiene
strict IPC validation
```

No single mechanism SHALL be considered the complete security boundary.

---

# 3. Linux Security Context

The service uses a dedicated system user:

```
User: firewall-agent
```

The account SHALL:

* have no interactive login;
* have no password;
* have no supplementary groups unless explicitly required;
* own no sensitive host resources;
* have no shell access;
* have no unnecessary filesystem permissions.

The application SHALL not rely on UID 0.

---

# 4. systemd Service

The service SHALL run under the dedicated system user with this security context:

```
UID                   = firewall-agent
GID                   = firewall-agent
CAP_NET_ADMIN         = present
CapabilityBoundingSet = CAP_NET_ADMIN
NoNewPrivileges       = yes
```

Baseline unit. The sandboxing options in §39 are added to it in production.

```
[Unit]
Description=Surma Firewall Agent
DefaultDependencies=no
Wants=network-pre.target
Before=network-pre.target shutdown.target
After=local-fs.target systemd-sysusers.service nftables.service
Conflicts=shutdown.target
RequiresMountsFor=/etc/surma /var/lib/surma
StartLimitIntervalSec=0

[Service]
Type=notify
NotifyAccess=main
ExecStart=/usr/lib/surma/surma-agent
TimeoutStartSec=30s
WatchdogSec=30s
Restart=always
RestartSec=5s
KillMode=control-group

User=firewall-agent
Group=firewall-agent
StateDirectory=surma
StateDirectoryMode=0700

CapabilityBoundingSet=CAP_NET_ADMIN
AmbientCapabilities=CAP_NET_ADMIN
NoNewPrivileges=yes

[Install]
WantedBy=sysinit.target
```

### Readiness

`Type=notify` makes systemd wait for an explicit readiness message instead of treating the service as started as soon as the process exists. With `Type=simple`, `Before=network-pre.target` would only guarantee that the process had been started before networking, not that any rule was in place.

The Firewall Helper is the service's main process: the bootstrap process continues as the helper after `fork()` (§51). It SHALL send `READY=1` only when the host is protected, that is, when one of these is true:

1. At startup, `table inet surma` already exists and its marker matches this helper's schema version (§42). This is the normal case after a service restart: the rules survived in the kernel.
2. The first `SYNC_COMMIT` succeeded. At boot, this is the restore of the saved ruleset (§42).
3. The Network Agent sent `STARTUP_COMPLETE` because nothing can be restored: the host has not enrolled yet, or the saved ruleset is missing or failed validation. The helper then reports the host as unprotected in `GET_STATUS`, and the agent reports it to the controller.

The helper reports readiness, not the Network Agent, because the helper is the process that commits and observes the kernel ruleset. `NotifyAccess=main` means the Network Agent cannot send systemd any notification at all (`READY=1`, `WATCHDOG=1`, `MAINPID=`). The bootstrap also removes `NOTIFY_SOCKET` and `WATCHDOG_USEC` from the Network Agent's environment (§9).

The helper connects a datagram socket to `$NOTIFY_SOCKET` during initialization, before Landlock and seccomp are applied, and keeps the descriptor (§15). Afterwards it only writes to that socket; it never creates sockets or resolves paths (§27, §32).

### Startup timeout

If the helper has not reported readiness within `TimeoutStartSec=30s`, systemd marks the start as failed and stops the unit, and `Restart=always` starts it again. `network-pre.target` waits only until the start job has finished, successfully or not, so a failing restore delays network configuration by at most 30 seconds and never blocks boot.

This is a deliberate fail-open at boot. A host whose network never comes up cannot be repaired remotely, and the host receives its ruleset as soon as the agent reaches the controller. The failure is logged and reported to the controller.

### Watchdog

The helper sends `WATCHDOG=1` every 10 seconds, but only while its IPC heartbeat with the Network Agent is healthy (§41). This closes a gap in shared fate: if the helper hangs, for example inside a netlink call, the Network Agent exits on heartbeat loss, but a hung helper never notices, and systemd would still see the main process alive. With `WatchdogSec=30s`, systemd kills and restarts the unit instead. The watchdog becomes active once the service has reported readiness.

### Restart policy

Shared-fate exits (§41) are routine, so the unit SHALL never stop restarting. `StartLimitIntervalSec=0` disables systemd's default limit of five starts in ten seconds. Without it, a crash loop would leave the unit failed, and after the next reboot the saved ruleset would never be restored. `RestartSec=5s` keeps a crash loop from consuming the host. systemd 254 and later can also grow the delay with `RestartSteps=` and `RestartMaxDelaySec=`; the baseline (systemd 249, §1) does not have them.

The processes SHALL NOT exit because of invalid input (§35). Otherwise, whoever controls the input could hold the unit in a restart loop.

### Ordering

The unit follows the pattern of the distributions' own `nftables.service`: no default dependencies, started before `network-pre.target`, stopped at shutdown.

* `After=nftables.service`: if the distribution's `nftables.service` is enabled, its `flush ruleset` runs before Surma restores its table, not after. Later flushes are repaired by the helper (§42).
* firewalld is not supported alongside Surma. The package declares a conflict with it, and the agent reports its presence. The unit does not use `Conflicts=firewalld.service`, which would silently stop an administrator's firewall when Surma is installed.
* `After=local-fs.target` and `RequiresMountsFor=` are needed because `DefaultDependencies=no` removes the implicit ordering after local filesystems, and the restore reads `/var/lib/surma`.
* The Network Agent retries the controller connection until the network is available (ARCHITECTURE.md §8.4).

### Stopping

Stopping the unit, including at shutdown, SHALL NOT change firewall state (§43); the rules stay in the kernel. To remove Surma's rules, an administrator stops the unit and then deletes `table inet surma`.

`AmbientCapabilities=` is specifically intended for executing a program as a non-privileged user while retaining selected capabilities (§5).

---

# 5. Why AmbientCapabilities Is Used

The service is deliberately started as a non-root user.

Without a mechanism to propagate the selected capability into the executed process, a non-root `execve()` would not simply acquire `CAP_NET_ADMIN`.

The ambient capability mechanism allows the selected capability to survive execution of a non-privileged executable and become part of its permitted/effective capabilities. Ambient capabilities must also be present in the inheritable set.

Systemd's:

```
AmbientCapabilities=CAP_NET_ADMIN
```

is therefore preferred over installing `CAP_NET_ADMIN` as a file capability on the executable.

This avoids making the executable itself privileged.

---

# 6. No File Capabilities

The executable SHALL NOT have file capabilities such as:

```
cap_net_admin+ep
```

The capability should originate from the systemd service context.

This provides a cleaner security model:

```
executable
    +
systemd service policy
    =
capability
```

rather than:

```
executable itself
    =
privileged executable
```

This also makes deployment and security review more explicit.

---

# 7. NoNewPrivileges

The service SHALL use:

```
NoNewPrivileges=yes
```

This sets Linux `no_new_privs`, which prevents `execve()` from granting privileges that the process could not otherwise obtain. In particular, file capabilities and set-user-ID transitions cannot be used to acquire additional privileges after the flag is set.

This is particularly valuable because the architecture does not need to use `execve()` to acquire additional privileges.

The initial process already possesses the only required capability.

---

# 8. Process Topology

The initial process starts as:

```
UID = firewall-agent
CAP_NET_ADMIN = present
```

It creates the IPC channel:

```
socketpair(AF_UNIX, SOCK_SEQPACKET, 0, fds)
```

and then forks.

The resulting architecture is:

```
systemd
   │
   ▼
bootstrap
   │
   │ CAP_NET_ADMIN
   │
   ├───────────────┐
   │               │
   │ fork()        │
   ▼               ▼
Network Agent   Firewall Helper
CAP = 0         CAP_NET_ADMIN
```

There is no root process.

---

# 9. Bootstrap Responsibilities

The bootstrap phase SHALL be intentionally small. It runs in the service's main process before `fork()` and is responsible for:

1. validating the startup environment, including the kernel features in §1 and Landlock availability (§31);
2. verifying the capability state;
3. reading the helper's local inputs (below);
4. creating the IPC socketpair;
5. forking;
6. establishing the security state of each process;
7. closing unused file descriptors;
8. transferring control to the respective process loops.

The bootstrap SHALL NOT process untrusted network data.

### Helper inputs

The Firewall Helper needs a few values that must come neither from the controller nor through the Network Agent. The bootstrap reads them before `fork()`:

```
From /etc/surma (root-owned, read-only to the service user):
    controller addresses, stream and enrollment ports   self-preservation rules
    failsafe prefixes, if configured                    failsafe policy
    ruleset verification public keys                    §19

From /var/lib/surma:
    host ID                                             §19
```

The parser SHALL be small and hand-written for exactly these keys, not a general configuration library (§49). The host ID file is writable by the service user; §56 describes what this allows a compromised Network Agent to do.

The Network Agent reads everything else (`agent.conf`, its certificate and private key, the saved ruleset) itself after `fork()`.

### Per-process setup after fork()

Network Agent (child):

* Call `prctl(PR_SET_PDEATHSIG, SIGKILL)`, then check that `getppid()` still returns the helper's PID. If the helper died between `fork()` and `prctl()`, the signal will never arrive, so the agent SHALL exit.
* Remove `NOTIFY_SOCKET` and `WATCHDOG_USEC` from its environment (§4).
* Drop all capabilities (§12).

Firewall Helper (parent, the service's main process):

* Open its netlink sockets and connect the systemd notification socket (§4, §27).
* Clear its inheritable and ambient capabilities (§10).

Both then close unneeded descriptors (§15) and apply Landlock and seccomp (§31, §28).

---

# 10. Capability State After fork()

Immediately after `fork()`, both processes initially inherit the parent's capability state.

The Network Agent therefore MUST explicitly drop `CAP_NET_ADMIN`.

The Firewall Helper retains it.

Target state:

```
Network Agent:

    UID:            firewall-agent
    Permitted:      empty
    Effective:      empty
    Inheritable:    empty
    Ambient:        empty

Firewall Helper:

    UID:            firewall-agent
    Permitted:      CAP_NET_ADMIN
    Effective:      CAP_NET_ADMIN
    Inheritable:    empty
    Ambient:        empty
```

The helper never calls `execve()`, so it has no use for the inheritable or ambient sets. It SHALL clear both after fork. systemd needs `AmbientCapabilities=` only to get the capability across the service's initial `execve()`; after that, keeping it in those sets would only let a later `execve()` pass it on.

The exact capability sets SHALL be verified at runtime rather than assumed.

Linux capability state is per-thread, so if the implementation later introduces multiple threads, capability state and sandbox application must be considered on a per-thread basis.

---

# 11. Rust Capability Management

The implementation SHOULD use a minimal capability API rather than invoking external tools such as:

```
capsh
setpriv
```

The Rust implementation should:

1. query current capabilities;
2. verify the expected startup state;
3. drop all capabilities in the Network Agent;
4. verify that the resulting sets are empty;
5. verify that the Firewall Helper retains only `CAP_NET_ADMIN`.

A failure to establish the expected capability state SHALL be fatal.

The application must fail closed rather than continuing with an unexpected privilege configuration.

---

# 12. Network Agent Capability Drop

The Network Agent SHALL execute the following logical sequence immediately after fork:

```
close(helper_fd)

drop effective CAP_NET_ADMIN
drop permitted CAP_NET_ADMIN
drop inheritable CAP_NET_ADMIN
clear ambient capabilities

verify:
    effective = empty
    permitted = empty
    inheritable = empty
    ambient = empty

establish seccomp
close unnecessary FDs
enter network-agent loop
```

The process SHALL NOT process external management traffic before completing this sequence.

---

# 13. Firewall Helper Capability State

The Firewall Helper SHALL retain:

```
CAP_NET_ADMIN
```

and nothing else.

It SHALL verify that:

```
effective == { CAP_NET_ADMIN }
```

and:

```
permitted == { CAP_NET_ADMIN }
```

and that the inheritable and ambient sets are empty after it has cleared them (see §10).

The capability bounding set inherited from systemd SHALL remain:

```
{ CAP_NET_ADMIN }
```

The helper SHALL NOT attempt to acquire additional capabilities.

---

# 14. Capability Bounding Set

Systemd establishes:

```
CapabilityBoundingSet=CAP_NET_ADMIN
```

This is a critical defense because the bounding set limits capabilities that can be gained through future `execve()` operations.

The application SHOULD verify the expected bounding-set state during startup.

The architecture should assume that a compromised helper cannot simply execute another binary and acquire an arbitrary capability.

---

# 15. File Descriptor Policy

After fork, each process SHALL close all descriptors belonging to the other process.

Network Agent:

```
retain:
    IPC socket
    required network sockets
    required event/timer descriptors
```

Firewall Helper:

```
retain:
    IPC socket
    nftables/netlink descriptors
    systemd notification socket (§4)
    required event/timer descriptors
```

All other descriptors SHALL be closed.

The helper SHALL NOT inherit:

* configuration-file descriptors;
* writable log descriptors unless explicitly required;
* directory descriptors;
* listening sockets;
* unrelated Unix sockets;
* TTYs;
* descriptors referring to privileged resources.

FD inheritance is considered part of the process's security authority.

---

# 16. IPC Transport

The IPC transport SHALL be:

```
AF_UNIX
SOCK_SEQPACKET
socketpair()
```

No filesystem pathname is required.

The socketpair provides:

* private process-to-process communication;
* message boundaries;
* reliable ordered delivery;
* no network listener;
* no discoverable Unix socket pathname.

The IPC socket SHALL NOT be passed to any additional process.

---

# 17. IPC Message Format

The wire format SHALL be fixed-format and binary. All integers are little-endian, and structures have no padding.

```
struct Header {
    version:      u8,
    operation:    u8,
    flags:        u16,        // no flags defined yet; must be 0
    session_id:   [u8; 16],   // all zero only in HELLO
    request_id:   u64,
    payload_len:  u16,
}
```

The 30-byte header is followed by a fixed-format, operation-specific payload.

A maximum message size SHALL be defined at compile time:

```
const MAX_IPC_MESSAGE: usize = 256;
```

Every response fits in one message and carries the `request_id` of the request it answers.

The helper SHALL reject:

* oversized packets;
* undersized packets;
* invalid versions;
* unknown operations;
* invalid flags;
* incorrect payload lengths;
* an unknown session ID;
* operations that are not allowed in the current state (§23);
* messages that carry ancillary data (§24).

---

# 18. Rust IPC Buffer

The helper SHOULD use a stack-allocated or otherwise permanently allocated receive buffer:

```
const MAX_IPC_MESSAGE: usize = 256;

let mut buffer = [0u8; MAX_IPC_MESSAGE];
```

The exact size is a protocol decision.

The parser SHALL NOT allocate memory based directly on an attacker-controlled length field.

A length field may determine which part of the fixed buffer is interpreted, but SHALL NOT determine the allocation size.

---

# 19. IPC Operations

```
HELLO             protocol_version, session_id   establish the session (§21)
PING / PONG                                      heartbeat (§41)

SYNC_BEGIN        RulesetHeader                  start staging a ruleset
SYNC_SET          SetDecl                        declare one address set
SYNC_ELEMENT      SetElement                     add one prefix to a set
SYNC_RULE         RuleRecord                     stage one rule
SYNC_COMMIT       signature: [u8; 64]            verify, then apply atomically
SYNC_ABORT                                       discard the staged ruleset

STARTUP_COMPLETE  reason                         nothing to restore (§4)
FAILSAFE_ENTER                                   apply the local failsafe policy
FAILSAFE_LEAVE                                   re-apply the committed ruleset

GET_STATUS                                       status (below)
```

Policy is always sent as a complete **ruleset**, never as individual changes. The records are defined in §20.

### Ruleset header

```
struct RulesetHeader {
    format_version:     u16,        // record format (§20)
    required_features:  u64,        // bitmask
    host_id:            [u8; 16],
    generation:         u64,
    enforcement_mode:   u8,         // ENFORCE | AUDIT
    signing_key_id:     u8,
    n_sets:             u16,
    n_elements:         u32,
    n_rules:            u32,
}
```

### Canonical encoding and signature

The canonical encoding of a ruleset is the concatenation of its payloads in staging order:

```
RulesetHeader || SetDecl* || SetElement* || RuleRecord*
```

The controller produces exactly these bytes, signs them, and sends them to the agent (ARCHITECTURE.md §9.3). The Network Agent splits them into IPC messages without re-encoding. The helper feeds each payload into a SHA-256 hash as it is staged, so verification needs no extra memory. `SYNC_COMMIT` carries an Ed25519 signature over:

```
SHA-256("surma-ruleset-v1" || canonical encoding)
```

which the helper verifies with public key `signing_key_id`, read at bootstrap (§9). The Network Agent saves the same bytes and signature on disk for restore at boot (§42).

### Validation

The helper SHALL reject a ruleset, discarding everything staged and leaving the active ruleset unchanged, if:

* `format_version` is not supported, or `required_features` contains a bit the helper does not implement. New match conditions always come with a new format version or feature bit, so an older helper rejects a ruleset it cannot apply exactly instead of applying it with conditions missing;
* `host_id` differs from the host ID read at bootstrap;
* `generation` is not greater than the active generation. Exceptions: the table is absent (restore at boot), or the generation is equal and the table's marker shows an older helper schema (§42);
* `n_sets`, `n_elements` or `n_rules` exceed `MAX_SETS`, `MAX_SET_ELEMENTS` or `MAX_RULES`. The staging buffers are allocated once, at these sizes, during initialization;
* records arrive out of order. The order is all `SetDecl`, then all `SetElement`, then all `RuleRecord`, with rule indices consecutive from 0 and rules grouped by layer in layer order (PLATFORM, TENANT, TEAM);
* a set ID or set name repeats, an element names an undeclared set or has the wrong family, or an element overlaps or duplicates an element already staged in the same set. The kernel rejects overlapping intervals in one set; `nft` merges them in userspace, which the helper does not use. The controller therefore merges prefixes before signing (ARCHITECTURE.md §11.2);
* any record fails the checks in §20;
* at `SYNC_COMMIT`, fewer records were staged than announced, or the signature does not verify.

The commit is one nftables netlink batch that replaces `table inet surma` (§42). The helper SHALL NOT touch any other table.

### Enforcement mode

In AUDIT mode (ARCHITECTURE.md §4.4), the helper builds Layer 3 as log-and-accept instead of log-and-drop. Explicit rules in every layer, the preamble and the self-preservation rules are unchanged.

### Startup and failsafe

`STARTUP_COMPLETE` (reason `NO_RULESET` or `RULESET_INVALID`) is accepted once, before the first commit, and only while the table is absent or its schema is outdated. The helper then reports readiness (§4) and marks the host unprotected in `GET_STATUS`.

`FAILSAFE_ENTER` replaces the layer chains with the local failsafe policy read at bootstrap (§9); `FAILSAFE_LEAVE` re-applies the committed ruleset. Neither changes the active generation; the table marker records whether the failsafe is active. A compromised Network Agent can enter the failsafe, but it could already withhold rulesets, so this adds no capability.

### Status

```
struct Status {
    active_generation:     u64,
    enforcement_mode:      u8,
    table_state:           u8,        // PRESENT | ABSENT | SCHEMA_OUTDATED
    protected:             u8,        // 0 after STARTUP_COMPLETE without a ruleset
    failsafe_active:       u8,
    restore_count:         u32,       // re-applies from memory (§42)
    drift_detected:        u8,
    foreign_base_chains:   u16,       // other tables' base chains on Surma's hooks
    kernel_generation:     u32,       // last nftables ruleset generation seen
    ruleset_digest:        [u8; 32],
    helper_schema:         u16,
    format_version:        u16,
    supported_features:    u64,
    max_sets:              u16,
    max_set_elements:      u32,
    max_rules:             u32,
}
```

The Network Agent polls `GET_STATUS` (every 30 seconds by default) and reports changes to the controller. The helper never sends unsolicited messages.

No generic:

```
EXEC
SHELL
NFT_COMMAND
SET_RULE
```

operation is permitted.

---

# 20. Addresses and Ruleset Records

IPv4 addresses are four raw bytes and IPv6 addresses sixteen. No textual representation is used inside the helper.

```
struct Prefix {
    family:         u8,         // IPV4 | IPV6
    prefix_length:  u8,
    address:        [u8; 16],   // IPv4 uses the first 4 bytes; the rest must be 0
}
```

Address bits past `prefix_length` SHALL be zero. A prefix with non-zero host bits SHALL be rejected, not silently masked.

### Records

```
struct SetDecl {
    set_id:  u16,
    family:  u8,
    name:    [u8; 32],   // 1-31 characters [a-z0-9_], NUL-padded
}

struct SetElement {
    set_id:  u16,
    prefix:  Prefix,
}

struct RuleRecord {
    index:       u32,
    rule_id:     [u8; 8],    // first 8 bytes of the controller's rule UUID
    label:       [u8; 24],   // 0-23 characters [A-Za-z0-9_.-], NUL-padded
    layer:       u8,         // PLATFORM | TENANT | TEAM
    direction:   u8,         // INBOUND | OUTBOUND
    action:      u8,         // ACCEPT | DROP | REJECT | LOG_DROP
    protocol:    u8,         // ANY | TCP | UDP | SCTP | ICMP | ICMPV6
    src:         Match,
    dst:         Match,
    src_ports:   PortRange,
    dst_ports:   PortRange,
    icmp_types:  [u8; 32],   // bitmap of types; all zero = any
}

struct Match {
    kind:    u8,             // ANY | PREFIX | SET
    set_id:  u16,            // SET only
    prefix:  Prefix,         // PREFIX only
}

struct PortRange { first: u16, last: u16 }   // first <= last; 0..=65535 = any
```

A `RuleRecord` is 122 bytes and fits in `MAX_IPC_MESSAGE` with the header.

In the kernel:

* each set is named after its `SetDecl.name`;
* each rule carries a counter, and its comment (rule userdata) holds its label and `rule_id` in hex;
* `LOG_DROP` rules log with the prefix `SURMA-<layer>-<rule_id> `, so every log line identifies its rule.

A rule with several port ranges is sent as several records. The controller does the expansion, and every record counts against `MAX_RULES`.

### Encoding values

```
family            IPV4 = 4, IPV6 = 6
enforcement_mode  ENFORCE = 1, AUDIT = 2
layer             PLATFORM = 1, TENANT = 2, TEAM = 3
direction         INBOUND = 1, OUTBOUND = 2
action            ACCEPT = 1, DROP = 2, REJECT = 3, LOG_DROP = 4
protocol          IANA numbers: ANY = 0, ICMP = 1, TCP = 6, UDP = 17,
                  ICMPV6 = 58, SCTP = 132
match kind        ANY = 0, PREFIX = 1, SET = 2
```

Every other value is invalid. An unused field is all zero: a Match of kind ANY is 21 zero bytes, and the `prefix` of a SET match is 18 zero bytes.

Port ranges: `0..=65535` means any port. Protocols without ports (ANY, ICMP, ICMPv6) SHALL use exactly `0..=65535` in both ranges.

ICMP types: type `t` is bit `t % 8`, least significant bit first, of byte `t / 8`.

### Canonical order

Every valid ruleset has exactly one encoding:

* `set_id` values are `0, 1, 2, ...` in declaration order, and set names are unique.
* Elements are grouped by `set_id` in ascending order. Within a set, they are sorted by first address, ascending, and no element may overlap or duplicate the one before it. Adjacent prefixes are allowed.
* Rule `index` values are `0, 1, 2, ...`, and rules are grouped by layer in layer order.
* `host_id` is not all zero, and `generation` is at least 1.

### Limits

The helper's compiled-in limits are `MAX_SETS = 1024`, `MAX_SET_ELEMENTS = 65536` and `MAX_RULES = 4096`. These values are provisional until they are measured against the heartbeat timeout (§41).

### Validation

Semantic validation SHALL reject:

* unknown enum values;
* non-zero bytes in fields that the record's `kind` or `protocol` does not use (for example `prefix` when `kind` is SET, or `icmp_types` on TCP);
* names or labels outside their character sets, or not NUL-padded;
* `src` and `dst` of different families (unless one is ANY), including through the family of a referenced set, and ICMP with IPv6 or ICMPv6 with IPv4;
* port ranges other than `0..=65535` on protocols without ports, reversed port ranges, and ICMP types on protocols other than ICMP and ICMPv6;
* references to undeclared sets;
* anything that breaks the canonical order above.

Each rejection has a stable code (for example `element_overlap`), and the checks are made in a fixed order: header fields, total length, then each record in wire order. Both implementations SHALL report the same code for the same input.

### Implementations and test vectors

The controller, written in Go, produces these records (ARCHITECTURE.md §9.3). The implementations are:

```
internal/ruleset/                     Go: encoder, decoder, signing
agent/crates/surma-ruleset/           Rust: record-by-record validator,
                                      signature verification
testdata/ruleset/vectors.txt          shared test vectors
```

The Go tests generate the vectors, including one invalid vector for each rejection code and signature failures. Both implementations must reach the expected decode and verify result for every vector. The Go tests also check the encoder against a byte layout written out by hand, and the Rust tests check the decoded fields of the same ruleset independently.

The set of fields is deliberately closed. There is no generic match or expression field, and there is no FORWARD direction because Surma does not manage the forward hook (ARCHITECTURE.md §13.4).

---

# 21. Session Establishment

The Network Agent SHALL establish an IPC session before sending operational commands.

Example:

```
HELLO
    protocol_version
    session_id
```

The `session_id` SHALL be a cryptographically random 128-bit value.

The helper stores the current session ID.

Every subsequent request SHALL include it.

Requests with an unknown session ID SHALL be rejected.

---

# 22. Request IDs

Each request SHALL contain a monotonically increasing request ID.

The helper SHALL return the request ID in the response.

Example:

```
request:
    request_id = 1001

response:
    request_id = 1001
    status = OK
```

The request ID SHALL NOT itself be used as an authorization mechanism.

---

# 23. IPC Authorization

The helper SHALL enforce an explicit state machine. The Network Agent is outside the helper's trusted computing base, so the helper never relies on it to send operations in a sensible order.

```
Operation          NO_SESSION   IDLE                       STAGING
HELLO              allowed      —                          —
PING               —            allowed                    allowed
GET_STATUS         —            allowed                    allowed
SYNC_BEGIN         —            allowed                    —
SYNC_SET           —            —                          while staging sets
SYNC_ELEMENT       —            —                          after sets, before rules
SYNC_RULE          —            —                          after elements
SYNC_COMMIT        —            —                          all announced records staged
SYNC_ABORT         —            —                          allowed
STARTUP_COMPLETE   —            once, before first commit  —
FAILSAFE_ENTER     —            allowed                    —
FAILSAFE_LEAVE     —            while failsafe is active   —
```

No other operation is accepted. A rejected operation during STAGING discards the staged ruleset and returns to IDLE.

`HELLO` is accepted once per process lifetime. Under shared fate (§41), a session never needs to be re-established.

Authorization SHALL be implemented inside the helper rather than relying on the Network Agent to enforce policy.

---

# 24. IPC Parser Requirements

The parser SHALL:

1. receive exactly one `SOCK_SEQPACKET` message with `recvmsg()`, using `MSG_CMSG_CLOEXEC` and a control buffer;
2. reject the message if `MSG_TRUNC` or `MSG_CTRUNC` is set;
3. reject the message if it carried any ancillary data, after closing every file descriptor received with it (`SCM_RIGHTS`);
4. verify message length;
5. validate protocol version;
6. validate operation;
7. validate flags;
8. validate session ID;
9. check that the operation is allowed in the current state (§23);
10. validate request ID (strictly increasing);
11. validate exact payload length;
12. decode fixed-format structures;
13. perform semantic validation (§19, §20);
14. execute the operation only after validation.

The parser SHALL contain no shell parsing and no generic expression language.

---

# 25. Firewall Helper nftables Interface

The helper SHALL communicate with nftables through a library or direct kernel API.

It SHALL NOT invoke:

```
/bin/sh -c ...
nft ...
system(...)
Command::new("sh") ...
```

The firewall operation should be represented internally as typed Rust data.

For example:

```
enum FirewallOperation {
    ReplaceRuleset { generation: u64, sets: &[AddressSet], rules: &[Rule] },
}
```

The nftables backend converts this typed representation into the required netlink/nftables operation.

---

# 26. Network Agent Networking

The Network Agent does not need `CAP_NET_ADMIN` to make outbound TCP/TLS connections. It needs these socket types:

```
AF_UNIX
AF_INET, AF_INET6
AF_NETLINK with NETLINK_ROUTE
```

`NETLINK_ROUTE` is needed for two reasons. glibc's `getaddrinfo()` opens a `NETLINK_ROUTE` socket to learn the host's addresses when it resolves names. The agent also watches link and route changes so that it can reconnect promptly (ARCHITECTURE.md §8.4). Without `CAP_NET_ADMIN`, the agent can only read through this socket.

### Per-process enforcement

systemd's `RestrictAddressFamilies=` applies to the whole unit, so the unit sets the union of what the two processes need:

```
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
```

Each process then narrows this in its own seccomp policy (§30):

```
Network Agent:    socket(domain ∈ {AF_UNIX, AF_INET, AF_INET6})
                  socket(AF_NETLINK, protocol = NETLINK_ROUTE)
Firewall Helper:  no socket() or socketpair() after initialization (§27)
```

For the Network Agent, a `socket()` call outside this list SHALL fail with `EAFNOSUPPORT` (`SECCOMP_RET_ERRNO`) instead of killing the process, so that libraries which probe optional families degrade gracefully.

DNS resolution under the final policy is part of the §29 workloads. Whether the agent uses the system resolver (glibc NSS), an in-process resolver, or IP-literal endpoints is decided together with the toolchain (§49), because the choice changes the seccomp and Landlock policies.

---

# 27. Firewall Helper Networking

The helper does not communicate with the external management service. During initialization it opens:

```
NETLINK_NETFILTER socket   nftables batches and queries
NETLINK_NETFILTER socket   subscribed to NFNLGRP_NFTABLES events (§42)
AF_UNIX datagram socket    systemd notifications (§4)
```

in addition to the inherited IPC socket. After initialization its seccomp policy denies `socket()` and `socketpair()` entirely. This is stricter than an address-family list: the helper cannot open `NETLINK_ROUTE` or any other netlink protocol, so `CAP_NET_ADMIN` cannot be used to change routes or interfaces.

If the nftables library (§49) opens a new socket for each operation, the helper's wrapper SHALL open one during initialization and reuse it. The exact requirements must be verified experimentally.

---

# 28. Seccomp Strategy

Seccomp SHALL be used as a syscall-level defense.

Linux seccomp filters can restrict system calls based on syscall number and arguments. Installing an unprivileged seccomp filter requires `no_new_privs` or the appropriate privilege.

The architecture SHALL use:

```
SECCOMP_MODE_FILTER
```

with a deny-by-default policy where practical.

The final allowlist SHALL be generated from the actual implementation.

It SHALL NOT be copied from a generic Rust example.

---

# 29. Seccomp Development Process

The syscall policy SHALL be developed in stages.

### Stage 1 — Instrumentation

Run the real application under representative workloads and collect syscalls.

Workloads SHALL include:

* startup;
* IPC;
* TLS connection;
* dual-stack DNS resolution under the final policies, with the chosen libc or static toolchain;
* nftables operations;
* error paths;
* reconnect;
* restart;
* logging.

### Stage 2 — Candidate allowlist

Generate an allowlist from the observed requirements.

### Stage 3 — Negative testing

Attempt operations that should not be possible.

### Stage 4 — Enforce

Change the policy from logging/auditing to deny-by-default.

### Stage 5 — Regression testing

Run the complete integration test suite with the seccomp policy active.

---

# 30. Seccomp Process Policy

The Network Agent and Firewall Helper SHALL have different seccomp policies.

The Network Agent will require networking-related syscalls.

The Firewall Helper will require a much narrower set, but the exact list depends heavily on:

* Rust standard library;
* allocator;
* selected nftables library;
* libc usage;
* threading model;
* logging implementation;
* event mechanism.

The helper's final allowlist should therefore be derived empirically.

---

# 31. Landlock Strategy

Landlock SHALL be used as an additional restriction for both processes. If the kernel does not support Landlock, the agent SHALL refuse to start unless `landlock_required = false` is set in `agent.conf`.

The Network Agent's policy allows read-only access to `/etc/surma`, read-write access to `/var/lib/surma`, and read access to whatever its TLS stack and resolver need (for example `/etc/resolv.conf`, `/etc/hosts`, `/etc/nsswitch.conf` and the NSS libraries when glibc is used). Like the seccomp policy, the exact list is derived from the real implementation.

The rest of this section and §32 describe the Firewall Helper.

The helper should initialize required resources before enforcing the filesystem policy.

The sequence is:

```
load required libraries/resources
    ↓
initialize nftables backend
    ↓
close unnecessary file descriptors
    ↓
establish Landlock ruleset
    ↓
enforce Landlock
    ↓
install final seccomp restrictions
    ↓
enter IPC loop
```

Landlock restrictions are additive and can restrict filesystem operations for the process and its future children. Open file descriptors obtained before sandboxing require particular attention because Landlock does not retroactively subject them to the filesystem restrictions.

---

# 32. Landlock Policy

The helper should ideally require no filesystem access after initialization.

The intended policy is therefore approximately:

```
filesystem:
    read    = none
    write   = none
    execute = none
    create  = none
    remove  = none
    rename  = none
```

The exact Landlock ruleset must account for unavoidable runtime requirements.

Landlock does not restrict every possible file-related operation, so it must not be treated as a complete filesystem sandbox.

---

# 33. Threading Model

The Firewall Helper SHALL be single-threaded. `PR_SET_PDEATHSIG` fires when the parent *thread* exits, so a multi-threaded helper would also break the Network Agent's death detection (§9).

This simplifies:

* capability reasoning;
* seccomp;
* Landlock;
* memory accounting;
* FD management;
* signal handling;
* IPC state;
* auditing.

If concurrency is required later, it should be introduced deliberately.

Capability state is per-thread, and Landlock has explicit considerations for multi-threaded enforcement. Modern Landlock provides mechanisms to enforce rules across threads, but the simpler design is to avoid unnecessary helper threading.

---

# 34. Memory Allocation Policy

The Firewall Helper SHOULD have a bounded allocation model.

Preferred:

```
fixed-size stack buffers
fixed-capacity collections
bounded queues
bounded request counts
bounded nftables transaction sizes
```

Avoid:

```
attacker-controlled Vec growth
attacker-controlled String allocation
unbounded queues
unbounded caches
arbitrary JSON values
```

Rust's allocator can still be used where necessary, but allocation sizes must be bounded by protocol or configuration limits.

---

# 35. Panic Policy

The Firewall Helper SHALL NOT rely on panic recovery for security.

Invalid input is never a reason to exit. An IPC message, a ruleset from the controller or a saved ruleset that fails validation is rejected and reported, and the process continues in its current state. A process that exits on bad input can be held in a restart loop by whoever controls the input.

A broken internal invariant results in controlled termination. Under shared fate (§41), both processes then exit, and systemd restarts the unit (§4).

Release builds SHALL use `panic = "abort"`, so that a panic terminates the process immediately instead of unwinding through partially updated state.

---

# 36. Logging

The Firewall Helper should avoid directly writing arbitrary log files.

Preferred approaches are:

```
stderr → systemd/journald
```

or a dedicated logging interface that does not require filesystem write access.

Log messages SHALL NOT include attacker-controlled strings without bounded encoding.

Particularly sensitive data such as raw IPC payloads should not be logged by default.

---

# 37. Environment

The service SHOULD use a minimal environment.

It should not rely on:

```
PATH
LD_PRELOAD
LD_LIBRARY_PATH
shell aliases
user-specific configuration
```

The systemd unit should define a predictable environment.

Where practical:

```
Environment=
UnsetEnvironment=...
```

should be used to avoid accidental influence from the service manager environment.

---

# 38. Executable and Library Integrity

The executable and required libraries should be installed in root-owned, non-writable locations.

The `firewall-agent` user SHALL NOT be able to modify:

```
/usr/bin/firewall-agent
required shared libraries
systemd unit files
configuration directories
```

If statically linking the Rust application is practical, it should be evaluated because it can reduce runtime library dependencies.

However, static linking does not remove the need for kernel-level restrictions.

---

# 39. systemd Sandboxing

The production unit SHALL add:

```
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
RestrictSUIDSGID=yes
RestrictNamespaces=yes
RestrictRealtime=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
IPAddressDeny=any
IPAddressAllow=localhost <controller addresses> <DNS resolvers>
```

`IPAddressDeny=` and `IPAddressAllow=` are enforced by the kernel for the whole unit's cgroup. They limit where a compromised Network Agent can connect, independently of seccomp. The package generates the allow list from `agent.conf` as a drop-in.

The unit SHALL NOT use `PrivateUsers=`, `PrivateNetwork=` or any other option that creates a user or network namespace. `CAP_NET_ADMIN` would then apply to the new namespace instead of the host, and the helper would configure a firewall that no traffic passes through.

`ProtectKernelModules=` does not prevent nf_tables modules from being loaded on demand, because the kernel loads them itself. The package still ships a `modules-load.d` file for `nf_tables` and `nfnetlink`, so that the early-boot restore does not depend on on-demand loading.

These options must be tested against the nftables backend, because some generic systemd restrictions can interfere with legitimate kernel interfaces.

The principle is:

> Start restrictive, then explicitly permit only what the application actually requires.

---

# 40. Resource Limits

The systemd unit SHOULD define:

```
LimitNOFILE=
LimitNPROC=
MemoryMax=
TasksMax=
CPUQuota=
```

as appropriate.

The values should be derived from measured application requirements rather than arbitrary small numbers.

The Firewall Helper should additionally enforce protocol-level limits such as:

```
maximum IPC message size
maximum pending operations
maximum operation rate
maximum firewall transaction size
```

---

# 41. Restart Semantics

The two processes share one fate: **if either one fails, both exit and systemd restarts the whole service.** Neither process tries to recover or reconnect to the other. The IPC socketpair cannot be re-created once one end is gone, and a single restart path is easier to reason about than partial recovery.

Failure is detected in three ways:

* **Death.** If one process exits, its end of the socketpair closes, and the survivor sees EOF or `ECONNRESET` immediately. The Network Agent also sets `PR_SET_PDEATHSIG` and checks `getppid()` afterwards (§9).
* **Hang of either process.** The Network Agent sends `PING` every `HEARTBEAT_INTERVAL` (e.g. 1 s), and the helper answers `PONG`. If either side hears nothing from the other for `HEARTBEAT_TIMEOUT` (e.g. 5 s), measured on the monotonic clock, it treats the peer as dead. Any valid message resets the timer, not just `PING` and `PONG`.
* **Hang of the helper.** A stuck helper cannot notice that the agent has gone. The helper feeds the systemd watchdog only while the heartbeat is healthy, so systemd restarts the unit (§4).

The survivor SHALL exit immediately with a non-zero status and SHALL NOT change firewall state while exiting. The unit uses `Restart=always`, `StartLimitIntervalSec=0` and `KillMode=control-group` (§4), so the whole service is torn down and started fresh.

A long nftables commit must not trip the heartbeat. `HEARTBEAT_TIMEOUT` SHALL be larger than the worst-case measured commit time at the configured limits.

The Network Agent must never assume that an operation was applied merely because it was sent.

---

# 42. Firewall State Reconciliation

The system distinguishes the **desired state**, held by the controller, from the **observed state** in the kernel. The Network Agent keeps a copy of the last committed ruleset on disk only to restore it at boot; the copy is never the source of truth.

### Table marker

Kernel rules outlive the processes. In the same atomic batch as the rules, the helper records a marker in `table inet surma`:

```
generation, ruleset digest, enforcement mode, failsafe flag, helper schema version
```

The marker is stored as the comment (userdata) of a rule in a chain that nothing jumps to. Rule comments work on every supported kernel. Table comments need Linux 5.10 or later and are not used.

The helper schema version identifies the fixed parts that the helper builds itself: preamble, self-preservation rules and default deny. When an agent upgrade changes them, the marker's schema no longer matches, and the table is rebuilt from the saved ruleset even though the generation has not changed.

### Startup

```
Helper starts and reads the marker
    ├─ table present, schema matches  → READY=1 (service restart; rules survived)
    └─ table absent or schema outdated → wait for the Network Agent
HELLO
Network Agent: GET_STATUS
    ├─ restore needed and saved ruleset present
    │     → SYNC_BEGIN ... SYNC_COMMIT → helper sends READY=1 on success
    └─ nothing restorable, or the restore was rejected
          → STARTUP_COMPLETE → READY=1, host reported unprotected
Network Agent connects to the controller and reports the active
    generation and supported features
Controller sends a newer signed ruleset if its desired generation is higher
```

### Generations

The helper SHALL reject a ruleset whose generation is not greater than the active one, except when restoring: the table is absent, or its schema is outdated and the generation is equal. This stops a stale ruleset, from a delayed message or a race between controller instances, from replacing a newer one. The controller never reuses a generation; a rollback recompiles the old content under a new generation (ARCHITECTURE.md §16.5).

### Reboots

Kernel rules do not survive a reboot. So that fail-static also holds when a host reboots while the controller is unreachable:

* After every successful commit, the Network Agent writes the canonical ruleset and its signature to `/var/lib/surma/ruleset.bin` (write a temporary file, `fsync`, rename).
* At boot, the Network Agent reads the file and sends it through the normal `SYNC_*` sequence. The helper verifies the signature, host ID and format as it would for any ruleset, so a tampered file is rejected.
* The helper never reads the file; it has no filesystem access (§32).

If the saved ruleset is missing or rejected, the agent sends `STARTUP_COMPLETE`, and the host runs without Surma's rules until the controller is reachable. This is logged prominently and reported.

### Changes by other tools

Any process with `CAP_NET_ADMIN` can change or delete `table inet surma`. The most common cause is the distribution's `nftables.service`, whose configuration usually starts with `flush ruleset`. Restoring the table SHALL NOT depend on the controller:

* The helper keeps the committed ruleset in its preallocated staging buffers.
* It subscribes to the `NFNLGRP_NFTABLES` netlink group and receives an event after every ruleset change on the host.
* After each event it checks `table inet surma`. If the table is missing, or its marker or object counts differ from the committed ruleset, the helper re-applies the ruleset from memory at once, increments `restore_count`, and logs the event.
* Re-applies are rate-limited to at most one per second, so the helper and another tool cannot fight at full speed. The count and the logs make such a conflict visible.
* To remove Surma's rules deliberately, stop the unit first (§4).

The helper also counts base chains from other tables on Surma's hooks, because their drops affect Surma's policy (ARCHITECTURE.md §4.2). The helper's single-threaded loop waits on the IPC socket, the event socket and its timers with `poll()` (§53).

Milestone 1a compares table presence, the marker and object counts. Milestone 1b adds a rule-by-rule comparison: the helper re-encodes each committed rule's netlink attributes and compares them with the kernel's dump, instead of decoding the kernel's rules.

### Commit batch

```
NEWTABLE inet surma       (does nothing if the table exists)
DELTABLE inet surma
NEWTABLE inet surma
sets, elements, layer chains, rules, marker chain
base chains: preamble, jumps, default deny
```

Deleting a table that does not exist would fail the whole batch, so the batch always creates the table first. This is the same idiom `nft -f` uses. The kernel applies the batch atomically: either the complete new ruleset is in place, or the old one is untouched.

---

# 43. IPC Failure Semantics

If the IPC channel closes or the heartbeat times out, **both** processes SHALL:

```
stop processing requests
leave the kernel firewall state untouched
exit with a non-zero status
```

and systemd restarts the service (§41). No idle state or in-process recovery path exists.

The exact fail-safe policy for firewall rules while the controller is unreachable must be a product requirement. See ARCHITECTURE.md.

---

# 44. Security Testing

The implementation SHALL include the following tests.

### Capability tests

```
Network Agent:
    no effective, permitted, inheritable or ambient capabilities

Firewall Helper:
    exactly CAP_NET_ADMIN in effective and permitted
    inheritable and ambient empty
```

### IPC tests

```
truncated packet (MSG_TRUNC)
oversized packet
ancillary data (SCM_RIGHTS with a file descriptor)
unknown opcode, invalid version, invalid flags, invalid payload size
wrong session ID; request-ID reuse and wraparound
operations in the wrong state (§23)
invalid prefixes (host bits set, wrong family, bad length)
overlapping or duplicate set elements
invalid set names and rule labels
unknown format version or required feature bit
wrong host ID
generation not greater than the active one
invalid or missing signature; unknown signing key
fewer records than announced at SYNC_COMMIT
```

### Resource tests

```
IPC flood
maximum packet rate
maximum ruleset size at MAX_SETS, MAX_SET_ELEMENTS, MAX_RULES
repeated connect/disconnect
repeated helper restart
memory exhaustion attempts
```

### Sandbox tests

Verify that the helper cannot:

```
read arbitrary files
write arbitrary files
execute programs
create sockets after initialization
acquire additional capabilities
```

Verify that the Network Agent resolves the controller's name, over IPv4 and IPv6, under its final seccomp and Landlock policies.

### nftables tests

```
apply a ruleset to an empty host
replace a ruleset (all layers changed, one layer changed)
abort while staging; a rejected ruleset leaves the previous one active
IPv4, IPv6, prefixes and sets
ENFORCE and AUDIT modes
a platform DROP cuts an established connection; a team DROP does not
table deleted by another tool (nft flush ruleset,
    systemctl restart nftables) → restored from memory
table altered by another tool → restored, drift reported
helper schema upgrade → table rebuilt from the saved ruleset
kernel error during commit
```

### Boot and service tests (in virtual machines)

```
reboot with the controller unreachable: ruleset restored and READY=1
    sent before network-pre.target
no saved ruleset, or a corrupted one: STARTUP_COMPLETE; boot continues
restore hangs: boot continues after TimeoutStartSec
helper hangs: the watchdog restarts the unit
repeated crashes: the unit keeps restarting
nftables.service enabled at boot: Surma's table is present afterwards
```

### Test harness

* The helper's nftables tests run in an unprivileged user and network namespace (`unshare -Urn`). This gives `CAP_NET_ADMIN` over a private network namespace with its own nf_tables state, so CI needs no root. It requires CI hosts that allow unprivileged user namespaces.
* Golden tests compare `nft -j list table inet surma` with the expected JSON for each reference ruleset.
* cargo-fuzz targets cover the IPC parser, the record decoders and the Network Agent's handling of controller messages.
* The Go controller and the Rust agent share test vectors for the canonical encoding and signatures (§19, §20).

---

# 45. Capability Verification Tests

The production binary should expose an internal diagnostic mode or test interface that allows automated tests to inspect:

```
/proc/self/status
```

and capability state.

The test suite should verify fields such as:

```
CapInh
CapPrm
CapEff
CapBnd
CapAmb
```

The expected Firewall Helper state is conceptually:

```
CapEff = CAP_NET_ADMIN
CapPrm = CAP_NET_ADMIN
CapBnd = CAP_NET_ADMIN
CapInh = 0
CapAmb = 0
```

The expected Network Agent state is:

```
CapEff = 0
CapPrm = 0
CapInh = 0
CapAmb = 0
CapBnd = CAP_NET_ADMIN   (expected; see §46)
```

---

# 46. Important Capability-Dropping Detail

The Network Agent should not merely clear `CAP_NET_ADMIN` from its effective set.

That would leave the capability potentially present in other capability sets.

The security requirement is:

```
Effective = 0
Permitted = 0
Ambient = 0
Inheritable = 0
```

This ensures the Network Agent cannot later regain `CAP_NET_ADMIN` through its existing capability state.

### Bounding set is intentionally left alone

The Network Agent **cannot** empty its bounding set. `prctl(PR_CAPBSET_DROP)` requires `CAP_SETPCAP` in the effective set, and the unit's bounding set (`CAP_NET_ADMIN` only) means the process never has it.

It also doesn't need to. With `NoNewPrivileges=yes` and empty permitted, inheritable and ambient sets, no `execve()` can give it `CAP_NET_ADMIN`: a file capability or set-user-ID binary would be the only route, and `no_new_privs` blocks both. The bounding set only caps what could be gained, and nothing can be gained here.

Tests SHALL therefore expect `CapBnd = CAP_NET_ADMIN` for the Network Agent, and the implementation SHALL NOT treat a failed bounding-set drop as an error.

Linux explicitly prevents a process from adding a capability to its permitted set if it does not already possess it, while the capability bounding set constrains capabilities that can be acquired through `execve()`.

---

# 47. Firewall Helper Capability Lockdown

The helper SHALL retain only `CAP_NET_ADMIN` and SHALL clear its inheritable and ambient sets after `fork()` (§10).

It SHALL NOT attempt to set securebits. `prctl(PR_SET_SECUREBITS)` requires `CAP_SETPCAP`, which the helper can never have (§46), so bits such as `SECBIT_NO_CAP_AMBIENT_RAISE` cannot be set.

Clearing the sets is not permanent by itself: a thread may move a capability from its permitted set back into its inheritable set and then raise it as ambient. The ambient set, however, only matters across `execve()`, and the helper's seccomp policy denies `execve()` (§48). The primary restrictions remain the bounding set from systemd and `no_new_privs`:

```
CapabilityBoundingSet=CAP_NET_ADMIN
NoNewPrivileges=yes
```

The helper should not attempt to modify this policy in a way that expands its authority.

---

# 48. No Privilege Escalation Through execve()

Because:

```
NoNewPrivileges=yes
```

and:

```
CapabilityBoundingSet=CAP_NET_ADMIN
```

the helper should not be able to execute another binary and acquire additional privileges.

Nevertheless, the helper SHOULD NOT execute other programs at all.

This makes the security property easier to reason about:

```
no execve()
    ↓
no external program execution
    ↓
no executable search/path attacks
    ↓
no shell
    ↓
smaller attack surface
```

---

# 49. Rust Dependency Policy

The Firewall Helper SHOULD minimize dependencies.

Particular scrutiny should be applied to:

```
serialization
IPC
nftables/netlink
logging
asynchronous runtimes
```

The privileged process should preferably depend on a small set of well-audited components.

The Network Agent can have a larger dependency set because it is not privileged, although its attack surface remains important.

### nftables library

For Milestone 1a the helper uses the `nftnl` crate (Mullvad's nftnl-rs), which wraps the C libraries libnftnl and libmnl. It sits behind the narrow typed interface of §25, so that it can later be replaced by a pure-Rust netlink encoder without touching the IPC or validation code.

Consequences:

* C code runs in the privileged process. Both libraries are mature and are what the `nft` tool itself uses.
* The helper links them dynamically unless a static build is arranged, which affects §38.
* The seccomp allowlist must be derived with these libraries in use (§29).
* The crate's expression coverage must be checked against the reference ruleset (ARCHITECTURE.md §13.1). Missing expressions are added in the wrapper or upstream.

---

# 50. Recommended Rust Architecture

The binary can be structured approximately as:

```
src/
    main.rs

    bootstrap/
        mod.rs
        capabilities.rs
        process.rs
        fd.rs

    ipc/
        mod.rs
        protocol.rs
        transport.rs
        parser.rs

    network/
        mod.rs
        client.rs

    firewall/
        mod.rs
        nftables.rs

    sandbox/
        mod.rs
        seccomp.rs
        landlock.rs

    security/
        capabilities.rs
        limits.rs
```

The Firewall Helper should depend only on:

```
ipc
firewall
sandbox
security
```

It should not depend on:

```
network
TLS
external management protocol
large configuration parser
```

This keeps the privileged codebase small.

---

# 51. Recommended Main Flow

Conceptually:

```
fn main() -> Result<()> {
    security::verify_startup_state()?;

    let inputs = bootstrap::read_helper_inputs()?;   // §9
    let ipc = ipc::create_socketpair()?;

    match unsafe { fork()? } {
        Child => {
            ipc.close_parent();

            security::drop_all_capabilities()?;
            security::close_unneeded_fds()?;
            sandbox::install_network_seccomp()?;

            network::run(ipc.child)
        }

        Parent => {
            ipc.close_child();

            security::verify_firewall_capability()?;
            security::close_unneeded_fds()?;
            sandbox::install_firewall_landlock()?;
            sandbox::install_firewall_seccomp()?;

            firewall::run(ipc.parent)
        }
    }
}
```

This is intentionally pseudocode. The final implementation must carefully account for Rust runtime initialization, allocator behaviour, threads, signal handling, and async runtimes.

---

# 52. Async Runtime Recommendation

The Firewall Helper SHOULD initially avoid a general-purpose async runtime.

A simple blocking event loop is preferable if throughput requirements permit it.

Conceptually:

```
loop {
    receive_request();
    validate_request();
    execute_firewall_operation();
    send_response();
}
```

This minimizes:

* threads;
* syscalls;
* runtime dependencies;
* memory;
* scheduler complexity;
* seccomp requirements.

The Network Agent can use an asynchronous runtime if its external networking workload warrants it.

There is no requirement for both processes to use the same execution model.

---

# 53. Firewall Helper Event Loop

Preferred model:

```
IPC socket
     │
     ▼
recvmsg()
     │
     ▼
parse fixed message
     │
     ▼
validate
     │
     ▼
nftables transaction
     │
     ▼
response
     │
     └──────► next request
```

No worker pool is required unless measurements demonstrate a need for concurrency.

The loop waits with `poll()` on the IPC socket, the nftables event socket (§42) and a timer for the heartbeat and watchdog (§4, §41). It remains single-threaded.

---

# 54. Signal Handling

The helper should have a minimal signal surface.

SIGTERM should result in:

```
stop accepting new operations
optionally finish current operation
close IPC
exit cleanly
```

SIGINT can be treated similarly.

Unexpected signals should not be converted into complex recovery behaviour.

Systemd remains responsible for process supervision.

---

# 55. Security Boundary Summary

The final security boundaries are:

```
External Network
      │
      ▼
┌─────────────────────┐
│ Network Agent       │
│                     │
│ Rust memory safety  │
│ CAP = none          │
│ seccomp             │
│ resource limits     │
└──────────┬──────────┘
           │
           │ untrusted structured IPC
           ▼
┌─────────────────────┐
│ Firewall Helper     │
│                     │
│ non-root            │
│ CAP_NET_ADMIN       │
│ seccomp             │
│ Landlock            │
│ bounded memory      │
│ strict validation   │
│ no exec             │
└──────────┬──────────┘
           │
           ▼
       nftables
           │
           ▼
      Linux kernel
```

---

# 56. Final Security Properties

If implemented according to this specification:

### Remote compromise of the Network Agent

Does not provide:

```
root
CAP_NET_ADMIN
nftables access outside table inet surma
arbitrary filesystem access
the ability to install a ruleset the controller did not sign
```

Within `table inet surma`, the attacker can:

* withhold updates, leaving the current ruleset in place;
* enter the local failsafe policy;
* report false status to the controller;
* at boot, while the table is absent, restore an older ruleset signed for this host;
* change `/var/lib/surma/host-id`, which the service user can write, so that after the next restart the helper accepts rulesets signed for a different host.

Every ruleset the attacker can install was signed by the controller. The attacker can also use whatever the Network Agent itself can do: outbound connections allowed by `IPAddressAllow=`, and files in `/var/lib/surma`.

### Compromise of the Firewall Helper

Does not provide UID 0.

The attacker remains constrained by:

```
CAP_NET_ADMIN
seccomp (no new sockets, no execve)
Landlock
resource limits
FD restrictions
no-new-privileges
```

`CAP_NET_ADMIN` remains a significant privilege. With the socket restrictions, the helper can use it only through its `NETLINK_NETFILTER` sockets, but those still allow changes to any nftables table on the host.

### Compromise of the controller

The controller holds the ruleset signing key, so signatures do not protect against it: it can sign any ruleset for any host. What still holds is that the preamble, self-preservation rules and default deny are fixed in the helper, and that no other table is touched (ARCHITECTURE.md §22.4).

### Kernel compromise

None of the application-level mechanisms can guarantee protection against a kernel vulnerability that permits escaping the relevant security boundaries.

The architecture therefore reduces application privilege and attack surface but does not establish an absolute security guarantee.

---

# 57. Implementation Order

The implementation SHOULD proceed in this order:

1. IPC and ruleset record formats (§17, §19, §20), with test vectors shared with the Go controller, including signatures.
2. IPC parser and state machine, with fuzz targets.
3. nftables backend (typed operations to netlink batches), tested in the namespace harness (§44).
4. Single-process agent: bootstrap inputs, helper loop, restore, readiness notification.
5. `fork()` process separation, capability verification and dropping.
6. systemd unit (§4), FD hygiene and resource limits.
7. Landlock for both processes.
8. seccomp in logging mode; allowlists derived from real workloads (§29).
9. seccomp enforcement.
10. systemd sandboxing (§39).
11. Adversarial integration tests; boot and service tests in virtual machines.
12. Verify the final process state from `/proc`.
13. Document the tested kernel and systemd versions.

Milestone 1a ships only after all of these steps. It ships with seccomp enforcing and Landlock enabled (subject to `landlock_required`, §31).

---

# 58. Acceptance Criteria

The implementation is considered security-architecture compliant only if all of the following are true.

```
[ ] No application process has UID 0.

[ ] Network Agent has zero capabilities.

[ ] Firewall Helper has exactly CAP_NET_ADMIN.

[ ] No unexpected capability is present in any capability set.

[ ] Network Agent cannot modify nftables directly.

[ ] Firewall Helper has no external network connection.

[ ] Firewall Helper cannot execute arbitrary programs.

[ ] IPC messages are bounded.

[ ] IPC parser performs independent validation.

[ ] IPC has no shell/command interpretation.

[ ] Helper memory consumption is bounded.

[ ] Unnecessary file descriptors are closed.

[ ] Landlock policy is tested.

[ ] Seccomp policy is tested.

[ ] Systemd sandboxing is tested.

[ ] Death or heartbeat loss of either process exits both, and systemd restarts the unit.

[ ] Kernel firewall state survives a service restart and is reconciled by generation.

[ ] After a reboot, the saved ruleset is applied before the network comes up.

[ ] The unit reports ready only after the host is protected, or after the agent reported that nothing can be restored.

[ ] The helper rejects rulesets with an invalid signature, another host's ID, an older generation, or unknown required features.

[ ] If another tool deletes or changes table inet surma, the helper restores it from memory without the controller.

[ ] A hung helper is restarted by the systemd watchdog.

[ ] Each process's seccomp policy restricts socket() to its own address families.

[ ] IPC session state prevents stale requests.

[ ] Fuzz testing covers the IPC parser.

[ ] Capability state is verified automatically in integration tests.

[ ] The final seccomp policy is generated from the actual implementation rather than a generic template.
```

---

# 59. Key Design Decision

The fundamental design decision is:

> **The application never needs root. Systemd starts the service under a dedicated non-root account with only `CAP_NET_ADMIN`. The process then forks into two security domains: the Network Agent permanently drops all capabilities, while the Firewall Helper retains only `CAP_NET_ADMIN`. Both processes are subsequently restricted with independent kernel-level sandboxing and resource controls.**

This gives the system a privilege hierarchy of:

```
Network Agent
    ↓
no capabilities

Firewall Helper
    ↓
CAP_NET_ADMIN

root
    ↓
never required
```

The resulting architecture minimizes the amount of code that needs meaningful kernel privilege while avoiding the complexity and security risks of a root-based bootstrap.

