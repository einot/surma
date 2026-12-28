# ADR 0005: Two services: separate users, a systemd socket, independent life cycles

- Status: Proposed, with the user's decisions made ("User decisions").
  No question of the design is open here; the value of a memory limit is still
  to be decided (O10). Q1, Q2, Q3 and Q5 were answered on 2026-12-23
  and are now U9 to U12; U13 followed the same day. Q4 (a certificate lost at enrollment) and O3
  (clones) are answered by ADR 0006.
- Date: 2026-12-23
- Amended the same day after three reviews and a flood test: D2-D11, the
  interfaces, the test plan and the virtual machine results. Amended again
  for U9 to U12: the time the network waits is configurable (D6). Amended
  for ADR 0006: the retry at enrollment and what follows from it (D2, D8,
  Q4, A19, O1, O3), and when the failsafe is left (D5). Amended for the
  implementation: the interfaces a coder would have had to guess, and the
  steps. Amended for U13: three configuration files instead of one (D2, D6,
  D7, the interfaces, the test plan, and step 2 in two parts).
- Amended 2026-12-24 for step 2b: "Behaviour per call" is more exact (A23),
  and U13 records the user's answer on the failsafe. Amended the same day for
  step 3: the listener, the check of the privileges, which tests are
  ordinary ones, and the labels in the log lines (A24); for the user's
  decisions on CI and the rustix features (U14); and, after the audit and the
  review of step 3, for the groups, the PID namespace (D3, D7, A24) and the
  number of whole-program tests ("Test plan"). Amended the same day for
  step 4: the Network Agent's start, its loop and its log lines (D4, D6, D7),
  the interfaces, the test plan, and step 4 in two parts (A25).
- Amended 2026-12-25 for step 5: `surma-host-id` checks its directories and
  takes a lock (D7, D8, the interfaces, the test plan, A26), configuring a
  host in advance (D8, O9), and the user's decision on its tests as root (U16).
- Amended 2026-12-27 for U17: a wrong owner, group or mode in `/etc/surma`
  ends the program, except for `agent.conf`; the rule, its log lines and what
  it means for the host (D2, D7, D8, the interfaces, the test plan, A27); a
  service has exactly one group besides its own (D7); and who creates the
  directories (D2, O9).
- Amended the same day for the unit files (#30): their complete text, the
  limits, what they cost at boot (D3), what `surma-host-id` does under its unit
  when `identity/` is missing (D7, D8), their test (D11, the test plan), what
  the questions behind U17 were, and A28.
- Amended 2026-12-28 for the run of the real programs under systemd 249 and 255:
  its results and the memory of the Helper's unit ("Virtual machine results so
  far", sixth run), what they confirm (D3, D7, D8, A28, O5, O10, "Not
  verified"), what `systemctl status` does not show (D3, D7), and the user's
  approval of the packages (U17). No decision changed.
- Amended the same day for U18: the Helper's unit has `Wants=` on its socket
  instead of `Requires=`, so that systemd keeps trying when the socket fails (D3,
  the test plan, the sixth run, A28, O5, Sources, "Not verified"); and for the
  last run, with the final units: the memory was measured again (D3, O10, the
  sixth run).
- Amended the same day for ADR 0007: no gRPC, an optional HTTP proxy with two keys
  in `surma.conf` and one key in `agent.conf` (D2), no name resolution (D6, O7), and
  no further threads (D10).
- Issue: einot/surma#29
- Builds on: ADR 0001 (IPC wire format), ADR 0002 (nftables backend),
  ADR 0003 (Rust fuzzing), ADR 0004 (agent process)
- Supersedes parts of ADRs 0001, 0002, 0003 and 0004 ("What this ADR
  supersedes")
- Spec: docs/linux-agent-security-spec.md §1-§18, §19, §21-§23, §25-§27,
  §30, §31, §33, §35, §37-§59

This ADR describes the target. "Implementation steps" says how the code gets
there. From step 4 on, the code on `main` is the two services instead of the
single process of ADR 0004, and from step 5 on it has `surma-host-id` too. The
unit files (#30) are in `agent/packaging/` (D3, D11), but no package installs
them yet (#55), so nothing starts the programs on a host. Landlock (#31) and
seccomp for the two services (#32) are still missing.

## Context

ADR 0004 built the agent as one process and left the split to #29. The spec
then prescribed one systemd unit whose process forks into the Network Agent
and the Firewall Helper, with one user, a socketpair, and one fate: if
either process ended, both did.

That design has these weaknesses:

- `fork()` has no safe interface in Rust, and the workspace forbids
  `unsafe` (ADR 0004, D14).
- Both processes have the same UID, so the Network Agent may signal the
  Firewall Helper and change its resource limits.
- The Network Agent holds `CAP_NET_ADMIN` until it drops it.
- The code that will speak TLS is part of the privileged program.
- The Network Agent can force a new helper process by exiting, and a new
  helper process is what opens the window for an older ruleset (spec §56).
- The service user can write `host-id` (spec §56).

The user chose two systemd services with separate users.

## Decisions

### D1. Two services, three programs

| Program | Unit | User | Capability | Life |
|---|---|---|---|---|
| `/usr/lib/surma/surma-helper` | `surma-helper.service` | `surma-helper` | `CAP_NET_ADMIN` | long-running |
| `/usr/lib/surma/surma-agent` | `surma-agent.service` | `surma-agent` | none | long-running |
| `/usr/lib/surma/surma-host-id` | `surma-host-id.service` | root | none | until the host has an ID, then never again; ends at once (D8) |

`surma-helper.socket` holds the socket, and `surma.target` groups the two
services. The controller-facing code, TLS included, is only in
`surma-agent`.

No program forks, executes another program or changes its environment. There
is no `unsafe`.

### D2. Users, groups and files

The users `surma-agent` and `surma-helper` each have a primary group of the
same name. `surma` is a supplementary group of both and owns nothing.
`agent/packaging/sysusers.d/surma.conf` creates them. Its whole text:

```
# docs/linux-agent-security-spec.md §3, §4; ADR 0005 D2.
g surma -
u surma-agent - "Surma Network Agent"
u surma-helper - "Surma Firewall Helper"
m surma-agent surma
m surma-helper surma
```

| Path | Owner:group | Mode | Who may read it |
|---|---|---|---|
| `/etc/surma/` | root:surma | 0750 | both services |
| `/etc/surma/surma.conf` | root:surma | 0640 | both services |
| `/etc/surma/identity/` | root:surma | 0750 | both services |
| `/etc/surma/identity/host-id` | root:surma | 0640 | both services |
| `/etc/surma/helper.conf` (optional) | root:surma-helper | 0640 | Helper |
| `/etc/surma/agent.conf` | root:surma-agent | 0640 | Agent |
| `/etc/surma/failsafe.conf` | root:surma-helper | 0640 | Helper |
| `/etc/surma/ruleset-keys/` | root:surma-helper | 0750 | Helper |
| `/etc/surma/ruleset-keys/<id>.pub` | root:surma-helper | 0640 | Helper |
| `/etc/surma/ca.pem` | root:surma-agent | 0640 | Agent |
| `/etc/surma/bootstrap-token` | root:surma-agent | 0640 | Agent |
| `/var/lib/surma/` | surma-agent:surma-agent | 0700 | Agent |
| `enroll-key.pem`, `credentials.pem`, `credentials.new.pem`, `continuity` (ADR 0006, D8 and D15), `ruleset.bin`, `ruleset.bin.new`, and the `.tmp` file of each, in it | surma-agent:surma-agent | 0600 | Agent |
| `/run/surma/` | root:root | 0755 | everyone |
| `/run/surma/helper.sock` | surma-agent:surma-agent | 0600 | only the Agent may connect |
| `/usr/lib/surma/` and the programs | root:root | 0755 | everyone |

- Root can read everything. Nobody but root can write anything in
  `/etc/surma`, and nobody but the Network Agent and root can write in
  `/var/lib/surma`.
- What the group `surma` gives is: entry to `/etc/surma` and
  `/etc/surma/identity`, and reading `surma.conf` and `host-id`. It gives no
  write access.
- The Firewall Helper writes no file.
- There are no status files. The state of a service is in `systemctl
  status` (D6), the journal and the controller.

The user confirmed that all of the agent's configuration is in `/etc/surma`
and the controller's in `/etc/surma-controller` (U9, which also says what the
answer does not mention). The directory `identity/` within `/etc/surma` is my
choice (D8).

**Owner, group and mode are checked** (U17; the exact rule is mine, A27). Each
path in `/etc/surma` that a program reads SHALL have:

| | Rule |
|---|---|
| Owner | exactly root |
| Group | exactly the one in the table above |
| Mode | no bit that the table does not have, the setuid, setgid and sticky bits included; and at least what the group needs: read for a file, search (`x`) for a directory, and for `ruleset-keys/` read as well |

- *Accepted:* a stricter mode that still lets the group in, such as 0440 or
  0550.
- *Refused:* 0644 and 0755; `root:root 0600`, as a wrong group; 0600 with the
  right group, as a wrong mode; another group, also one chosen on purpose.
- *ACLs* are not looked at. With an ACL, the group bits of the mode show the
  ACL's mask (Sources). A further reader within 0640 therefore goes unnoticed,
  and a mask that allows writing is refused.
- *How a program knows the group IDs.* It looks up no names (A5). A service's
  own GID is `surma-helper` or `surma-agent`, and the one other group it has
  is `surma` (D7). `surma-host-id` uses its own GID, which its unit sets to
  `surma`.
- *What a fault does* is in D7. It ends the program, with one exception, which
  the user approved: `agent.conf`.
- *Not under this rule:* `/var/lib/surma` and `ruleset.bin` in it. Their check
  stays as it was: the owner, and not writable by group or others. A fault
  there does not end the Network Agent (D7).
- *Not checked yet:* `ca.pem` and `bootstrap-token`. No program reads them so
  far; systemd only looks whether the token exists (D8). Their check comes
  with the code that reads them, in #37.

**Who creates the directories** (U17). The package creates `/etc/surma`,
`identity/` and `ruleset-keys/` once, when it is installed, and only those
that are missing. It never changes one that exists, and nothing else resets
their owner, group or mode. The script is for #55. It runs after
`systemd-sysusers`, because it needs the groups. A name that exists, a
symlink included, is not missing.

A configuration management tool such as Ansible can write the files:

- *after the package was installed:* it fills the directories, and then
  `surma.target` is started. Installing the package therefore SHALL NOT start
  Surma (#55);
- *before the package is installed:* it first creates the groups `surma`,
  `surma-agent` and `surma-helper`, then the directories and files with the
  owners, groups and modes above. The `sysusers.d` file leaves existing groups
  alone (Sources), and the package adds only what is missing. If the tool uses
  another group, nothing corrects that, and the programs end with an error
  that names the path (D7).

`tmpfiles.d` is not used for these directories. In systemd 249 its type `d`
adjusts the owner and mode of an existing directory, which is more than
creating a missing one, and I found no form in that version's manual that only
creates (Sources).

**Three configuration files** (U13). ADR 0004 has one, `agent.conf`. An
earlier version of this ADR had one for both services, `surma.conf`. Now
`surma.conf` holds only the settings that both services use, and each service
has a file of its own that the other never opens:

| File | Section | Key | Required | Default |
|---|---|---|---|---|
| `surma.conf` | `[controller]` | `addresses`, `stream_port`, `enrollment_port` | all | none |
| `agent.conf` | `[controller]` | `endpoint` | yes | none |
| | | `ca_cert` | no | `/etc/surma/ca.pem` |
| | `[bootstrap]` | `token_file` | no | `/etc/surma/bootstrap-token` |
| | `[security]` | `landlock_required` | no | `true` |
| | `[timers]` | `heartbeat_interval` | no | 60 |
| | | `status_poll_interval` | no | 30 |
| | | `failsafe_timeout` | no | 0 |
| | | `reconnect_max_backoff` | no | 60 |
| | `[logging]` | `level` | no | `info` |
| `helper.conf` | `[timers]` | `boot_wait_limit` | no | 30 |
| | `[security]` | `landlock_required` | no | `true` |

- ADR 0007 (D8) adds optional keys, which the code does not know yet:
  `proxy_address` and `proxy_port` in `surma.conf`, both or neither, because both
  services use them; and `enrollment_endpoint` in `agent.conf`.
- `surma.conf` and `agent.conf` are required. `helper.conf` is optional. An
  empty `helper.conf` is valid and means the defaults.
- `landlock_required` is two settings with one name: each service has its
  own, and one can be relaxed without the other.
- All three have the line grammar, the size limits and the file checks of
  `agent.conf` in ADR 0004, D4, with the rule above for owner, group and mode.
  Each service checks each of its files as a whole, unknown sections and keys
  included, and rejects it as a whole.
- A key in the wrong file is therefore an error, `UnknownSection` or
  `UnknownKey`, with the file and the line, from every service that reads
  that file. The error does not name the right file; ARCHITECTURE.md §25.1
  does. A kind of its own would mean that the Helper's parser knows the
  Network Agent's keys.
- An `agent.conf` of ADR 0004 is never accepted in silence. Without
  `surma.conf` that file is reported as missing. With it, the first of the
  three keys that moved (`addresses`, `stream_port`, `enrollment_port`) is an
  `UnknownKey` in `agent.conf`. If the old file is renamed to `surma.conf`,
  `endpoint`, `ca_cert` or the first section other than `[controller]` is the
  error.

D7 says what a missing or faulty file does.

### D3. The units

This is the whole text of each file in `agent/packaging/` that systemd reads,
except `sysusers.d/surma.conf` (D2) and `modules-load.d/surma.conf` (spec §39),
with one abbreviation. The line `<SHARED>` in the three services
stands for these 16 lines, which each file has in full at that place and in
this order. They are the list of spec §39, `LimitCORE=0` (D7) included:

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
LimitCORE=0
```

`systemd/surma.target`:

```
# docs/linux-agent-security-spec.md §4; ADR 0005 D3.
[Unit]
Description=Surma
DefaultDependencies=no
Conflicts=shutdown.target
Before=shutdown.target

[Install]
WantedBy=sysinit.target
```

`systemd/surma-helper.socket`:

```
# docs/linux-agent-security-spec.md §4, §16; ADR 0005 D3, D4.
[Unit]
Description=Surma Firewall Helper socket
DefaultDependencies=no
PartOf=surma-helper.service
After=systemd-sysusers.service
Conflicts=shutdown.target
Before=shutdown.target
StartLimitIntervalSec=0

[Socket]
ListenSequentialPacket=/run/surma/helper.sock
SocketUser=surma-agent
SocketGroup=surma-agent
SocketMode=0600
DirectoryMode=0755
Accept=no
Backlog=8
TriggerLimitIntervalSec=0
```

`systemd/surma-helper.service`:

```
# docs/linux-agent-security-spec.md §4, §39, §40; ADR 0005 D3.
[Unit]
Description=Surma Firewall Helper
DefaultDependencies=no
PartOf=surma.target
Wants=surma-helper.socket surma-host-id.service network-pre.target
After=surma-helper.socket surma-host-id.service local-fs.target
After=systemd-sysusers.service systemd-modules-load.service nftables.service
Before=network-pre.target shutdown.target
Conflicts=shutdown.target
RequiresMountsFor=/etc/surma
StartLimitIntervalSec=0

[Service]
Type=notify
NotifyAccess=main
ExecStart=/usr/lib/surma/surma-helper
StandardInput=socket
StandardOutput=journal
StandardError=journal
TimeoutStartSec=45s
WatchdogSec=30s
Restart=always
RestartSec=5s
KillMode=control-group
User=surma-helper
Group=surma-helper
UMask=0077
CapabilityBoundingSet=CAP_NET_ADMIN
AmbientCapabilities=CAP_NET_ADMIN
NoNewPrivileges=yes
RestrictAddressFamilies=AF_UNIX AF_NETLINK
IPAddressDeny=any
InaccessiblePaths=-/var/lib/surma
ProtectProc=invisible
ProcSubset=pid
<SHARED>
LimitNOFILE=64
TasksMax=4

[Install]
WantedBy=surma.target
```

`systemd/surma-agent.service`:

```
# docs/linux-agent-security-spec.md §4, §39, §40; ADR 0005 D3.
[Unit]
Description=Surma Network Agent
DefaultDependencies=no
PartOf=surma.target
After=surma-helper.socket surma-host-id.service local-fs.target
After=systemd-sysusers.service systemd-tmpfiles-setup.service
Before=shutdown.target
Conflicts=shutdown.target
RequiresMountsFor=/etc/surma /var/lib/surma
StartLimitIntervalSec=0

[Service]
Type=exec
NotifyAccess=none
ExecStart=/usr/lib/surma/surma-agent
TimeoutStartSec=30s
TemporaryFileSystem=/run:ro
BindReadOnlyPaths=/run/surma
Restart=always
RestartSec=5s
KillMode=control-group
User=surma-agent
Group=surma-agent
UMask=0077
StateDirectory=surma
StateDirectoryMode=0700
CapabilityBoundingSet=
AmbientCapabilities=
NoNewPrivileges=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
IPAddressDeny=any
SocketBindDeny=any
ProtectProc=invisible
<SHARED>
LimitNOFILE=64
TasksMax=8

[Install]
WantedBy=surma.target
```

`systemd/surma-host-id.service`:

```
# docs/linux-agent-security-spec.md §4, §9 Host ID, §39; ADR 0005 D3, D8.
[Unit]
Description=Create the Surma host ID (first start only)
DefaultDependencies=no
After=local-fs.target systemd-sysusers.service
Before=surma-helper.service surma-agent.service shutdown.target
Conflicts=shutdown.target
RequiresMountsFor=/etc/surma /var/lib/surma
ConditionPathExists=!/etc/surma/identity/host-id
ConditionPathExists=/etc/surma/bootstrap-token
ConditionDirectoryNotEmpty=!/var/lib/surma

[Service]
Type=oneshot
ExecStart=/usr/lib/surma/surma-host-id
TimeoutStartSec=30s
User=root
Group=surma
UMask=0027
CapabilityBoundingSet=
NoNewPrivileges=yes
ReadWritePaths=/etc/surma/identity
InaccessiblePaths=-/etc/surma/bootstrap-token
PrivateNetwork=yes
RestrictAddressFamilies=none
IPAddressDeny=any
ProtectProc=invisible
ProcSubset=pid
SystemCallFilter=@system-service
SystemCallFilter=~@network-io @aio kill tkill tgkill rt_sigqueueinfo rt_tgsigqueueinfo pidfd_open pidfd_send_signal
SystemCallErrorNumber=EPERM
<SHARED>
```

`tmpfiles.d/surma.conf`:

```
# docs/linux-agent-security-spec.md §4; ADR 0005 D3.
d /run/surma 0755 root root -
```

- **The Network Agent has a `/run` of its own, into which the unit puts only
  `/run/surma`** (U11). In the test, a
  directory named `systemd` was there as well, and none of the sockets tried
  could be reached: systemd's, D-Bus's, udev's and the journal's (G1). D6 has
  the reason and the limits. Notes on the two lines:
  - `/run/surma` is bound as a directory, not the socket file, because the
    socket is a new file after every restart of the Helper. systemd does not
    remove the directory when the socket stops, so the new file shows
    through.
  - The directory must exist when the Network Agent starts, or systemd
    refuses the start and tries again after 5 s. `tmpfiles.d` creates it at
    boot, and the package runs `systemd-tmpfiles --create` for it, so that
    the Network Agent starts even if the Helper has never been started.
  - A read-only mount does not prevent connecting to a socket in it.
  - Its standard error still reaches the journal: systemd opens that
    connection before it starts the program.
- The package generates the Network Agent's `IPAddressAllow=` from
  `surma.conf` as a drop-in (spec §39, #55): the controller's addresses, or the
  proxy's if one is configured (ADR 0007, D8). There is none yet. Until #41 the
  Network Agent contacts nothing over IP, so `IPAddressDeny=any` alone is right
  until then.
- `SystemCallFilter=` for the two long-running services follows from
  measurement (spec §29) and is not part of this ADR. #32 SHALL deny them
  io_uring (`io_uring_setup`, `io_uring_enter`, `io_uring_register`): a
  seccomp filter does not see the operations inside a ring, so a ring can
  get around rules on `socket()`, `connect()` and `accept4()`, and around
  `RestrictAddressFamilies=`.
- No unit may use `RuntimeDirectory=surma`: systemd would give `/run/surma`
  to a service user, who could then replace the socket.
- Neither service's unit may put it in a PID namespace of its own
  (`PrivatePIDs=`, new in systemd 257). Each service reads `SO_PEERCRED` of
  the other end (D4): the Helper sees the Network Agent, the Network Agent
  sees systemd. If that process has no number in the reader's PID namespace,
  the kernel gives PID 0. rustix 1.1.6 puts the answer into a type in which
  the PID cannot be 0, and does not check it, so 0 is undefined behaviour in
  a program that is meant to have none. In a test by the session on 2026-12-24
  the Helper then took the connection for one that could not be checked and
  closed it, but nothing guarantees that. An attacker cannot cause it; a
  change to a unit can. Both services therefore also check it at their start
  (D7).

Why the units are arranged like this:

- **The socket is `PartOf=` the Helper.** Stopping `surma-helper` therefore
  stops the socket too, and no later connection can start the Helper again.
  While that stop is pending, systemd accepts no connection. The socket
  is created anew at every restart of the Helper, automatic ones included,
  and connections waiting on it are closed.
- **The Helper has `Wants=` on the socket, not `Requires=`** (U18). Starting the
  Helper starts both either way. The difference shows when the socket cannot be
  created:
  - With `Requires=`, systemd gave up the Helper's start job, and `Restart=` does
    not cover that, because no process of the Helper was started. The Helper then
    stayed down, also after the fault was gone (sixth run, V12).
  - With `Wants=`, systemd goes on to start the Helper and fails, because
    `StandardInput=socket` has no socket. (The journal then says "Got no
    socket.", but on systemd 255 not for every try, V17.) That is a failed
    start of the service, so `Restart=always` applies: about every 5 s systemd
    tries again, the socket included. No process of the Helper runs without the
    socket (V17, V18).
  - Stopping only the socket no longer stops the Helper. It keeps the listening
    socket that it has, and the Network Agent can still connect. A restart of the
    Helper starts the socket unit again (V17). Whether `systemctl start
    surma.target` does so while the Helper runs was not tried. By its source,
    systemd refuses to start a socket whose service is running.
  - No unit may have `Requires=`, `Requisite=` or `BindsTo=`, so that systemd gives
    up none of them because of another unit. What remains are the mounts that `RequiresMountsFor=` and `PrivateTmp=yes`
    need (spec §4, Risks at boot).
- **`StopPropagatedFrom=` is not used,** although its description fits.
  `PartOf=` already stops the socket when the Helper is stopped. According to
  the source of systemd 249, `StopPropagatedFrom=` also acts when the Helper
  ends unexpectedly. This was not tried.
- **The Network Agent has only an ordering on the socket.** With `Wants=` or
  `Requires=`, a restart of the Network Agent would start a Helper that was
  stopped on purpose, or stopping the Helper would stop the Network Agent.
- **The Network Agent is not ordered after `surma-helper.service`.** At boot
  the Helper is ready only after the Network Agent has restored the
  ruleset, so each would wait for the other.
- **The two services have no dependency on each other** (D5).

**Limits.** The user approved the values, no CPU limit, and no memory limit
until it is measured (U17). The counts are read from the code, and the reasons
are mine (A28). The run of 2026-12-27 and 2026-12-28 confirmed the counts of
running services on systemd 249 and 255: 8 descriptors and 1 task in the Helper,
4 descriptors and 2 tasks in the Network Agent (sixth run, V6). It did not
measure the most at once. Both services also started, connected and restored a
small ruleset with stricter limits: 16 open files each, and 1 and 2 tasks (V14).

| | Helper | Network Agent |
|---|---|---|
| Descriptors: standard input, output and error | 3 | 3 |
| Descriptors kept open | 5: a duplicate of the listening socket, the notify socket, two netlink sockets, one connection | 1: the connection |
| Descriptors open for a moment | up to 10 that a peer sent with one message, closed at once | the same |
| Most descriptors at once | 18 | 14 |
| `LimitNOFILE=` | 64 | 64 |
| Threads | 1 | 2: the loop and its watchdog |
| `TasksMax=` | 4 | 8 |

- The programs also open files, but only while they hold fewer descriptors than
  this: the Helper before it opens its netlink sockets, the Network Agent while
  it has no connection.
- How many descriptors arrive with a message depends on the space for them, not
  on the limit: from 8 to 10 (ADR 0004, A30). The kernel drops the rest.
- *Why limits.* They leave room above the count, and they bound what a hijacked
  service can open or start: `TasksMax=` stops a fork bomb.
- *Too low* would be worse than none. A service might not start, and systemd
  would try again every 5 s; a Helper that cannot start leaves a host without
  Surma's rules after a boot. A Helper that runs out of descriptors later
  cannot accept a connection, logs `accept_failed`, tries again every second
  (D4), and keeps its rules.
- *No `LimitNPROC=`:* it counts all threads of the user, not those of the unit
  (Sources). `TasksMax=` counts the unit's.
- *No `CPUQuota=`:* it would stretch a large commit, during which the Helper
  answers no heartbeat and feeds no watchdog.
- *No `MemoryMax=`:* the Helper's unit is measured now, with 41.4 MiB as the
  highest peak (sixth run). The value is the user's decision and still open
  (O10). A value that is too low would end the Helper in the middle of a restore, again at each
  new start, and at a boot the host would stay without rules. For the Network
  Agent it also waits for #41, with which its need changes.
- `surma-host-id` has none of these limits. It lives for a moment and has a time
  limit of 30 s, and spec §40 speaks of the two services only.
- #41 SHALL count the Network Agent's descriptors and threads again.

**What can go wrong at boot** is in spec §4, Risks at boot: `/etc/surma` or `/var`
on a network file system, and a mount that fails, above all.

What the administrator sees:

| Command | Effect |
|---|---|
| `systemctl stop surma-helper` | The Helper and its socket stop and stay stopped. The rules stay in the kernel and are not repaired. |
| `systemctl start surma-helper` | The socket and the Helper start. The Network Agent reconnects. |
| `systemctl stop surma-helper.socket` | Only the socket unit. The Helper keeps running and can still be reached. `systemctl restart surma-helper` starts the socket unit again. |
| `systemctl stop`, `start` or `restart surma-agent` | Only the Network Agent. |
| `systemctl stop surma.target` | Both services and the socket. |
| `systemctl start` or `restart surma.target` | Both services, also one that was stopped on purpose. |
| `systemctl status surma-helper` | The service, with a status text that also says whether the Network Agent is connected (D6). |
| `systemctl status surma-agent` | Only whether the program runs, and while it does its last log lines. It has no status text. |
| `systemctl status surma.target` | Only that the target is active, not whether the services are. |
| `journalctl -u surma-helper`, `journalctl -u surma-agent` | The service's log. While systemd waits to restart a service that failed, `systemctl status` shows none of our log lines, only the exit status; the reason is here (seen on systemd 255). |

A stop lasts until the next boot; `systemctl disable` lasts longer. After
an upgrade the package runs `systemctl try-restart surma-helper.service
surma-agent.service`, which restarts whichever of them are running and does
not start one that was stopped.

### D4. The socket and the connection

**Creation.** systemd creates `/run/surma` as root and binds the socket in
it. The Firewall Helper gets the listening socket as its standard input
(`StandardInput=socket`). Taking it as descriptor 3, the usual way, needs
`unsafe` in Rust.

**The Helper's start.** Before it uses the socket, the Helper checks that:

- standard input is an `AF_UNIX`, `SOCK_SEQPACKET` socket that is listening,
  and its bound name is `/run/surma/helper.sock`;
- `/run/surma` is a directory owned by root and not writable by group or
  others;
- `/run/surma/helper.sock` is a socket (`lstat`), its mode grants nothing to
  group or others, and its owner is neither root nor the Helper's own UID.

A failed check ends the start (exit 13). The owner of the socket file is
**the Network Agent's UID**: the Helper uses it for the self-preservation
rules (spec §25, `<agent uid>`) and for the peer check below. systemd, as
root, set that owner from `SocketUser=`, and only root could have changed
it before the Helper starts.

**Accepting.** While it has no connection, the Helper accepts one at a time
with `accept4` (`SOCK_CLOEXEC | SOCK_NONBLOCK`), then:

1. It reads `SO_PEERCRED`. If the UID is not the Network Agent's, root's
   included, it closes the connection and logs it.
2. If the peer has already hung up (`poll` reports `POLLHUP`), it closes the
   connection. Without this, every attempt the Network Agent gave up on
   while the Helper was busy would be taken for the present one.
3. Otherwise this is the connection. The Helper accepts no other until it
   ends.

If the credentials cannot be read, or the `poll` of step 2 fails, the Helper
closes the connection, logs `connection_unchecked` with the errno, and goes on
as if there had been no connection. A connection that could not be checked is
never used. The likely cause is a seccomp filter or a security module that
denies the call. Without the line, nothing would show why the Network Agent
cannot connect. If the line appears in spite of the check of the PID namespace
(D3, D7), because the peer is in a namespace that the Helper cannot see, its
errno means nothing: it is then made from bytes of the credentials.

At least `ACCEPT_INTERVAL` (100 ms) lies between two accepts, whatever came
of the first. The loop polls the listening socket only while it may accept.
Otherwise a waiting connection would make every `poll` return at once and
the loop would spin. `EAGAIN`, `EINTR` and `ECONNABORTED` are not failures:
there was no connection, and the next accept is due after `ACCEPT_INTERVAL`.
`EMFILE`, `ENFILE`, `ENOBUFS` and `ENOMEM` are logged and tried again after
`ACCEPT_RETRY` (1 s). Any other error ends the Helper (exit 24): the
listening socket is unusable, and only systemd can make another.

The Helper ends in the same way if `poll` reported `POLLHUP`, `POLLRDHUP` or
`POLLERR` on the listening socket and the accept then found no connection, or
one that could not be checked: the socket was shut down. These events are the
listening socket's, not the connection's, so ending is right in both cases.
The accept alone does not always show the shutdown. In Linux 5.15 it fails with `EINVAL` if the socket was shut down in both
directions, but gives `EAGAIN` if only its receiving side was (Sources),
while `poll` goes on reporting the socket as readable.

`SO_PEERCRED` proves which user opened the connection. It does not prove
which program did, nor who holds the descriptor now. The Helper trusts
nothing the peer says; the signature on the ruleset remains the protection.

**Connecting.** The Network Agent connects with a non-blocking socket and
then checks that `SO_PEERCRED` shows UID 0: on a connecting socket the
kernel reports the process that called `listen()`, which is systemd. This
proves that root created the socket, not that the Helper answers.
A failed connect, `EAGAIN` for a full queue included, or a failed check is
tried again after `RECONNECT_INTERVAL` (1 s). Not every attempt is logged,
because a Helper that was stopped on purpose would fill the journal. Each of
the two kinds of failure is logged the first time after a successful
connection or the start, when its errno or UID differs from the one last
logged, and again every `CONNECT_LOG_INTERVAL` (60 s) while it lasts. The two
kinds are counted apart: a failure of one kind neither delays nor repeats a
line of the other. A connection whose check failed is not a successful one. A
failed connect is a warning. A failed check is an error: a process other than
root's made the socket listen, in a directory where only root can create one,
so something is badly misconfigured or an attack. No message is sent on such
a connection.

The errno of a failed connect says what is wrong: 2 (`ENOENT`), there is no
socket file; 111 (`ECONNREFUSED`), there is one, but nothing listens on it; 11
(`EAGAIN`), the queue is full; 13 (`EACCES`), the file's owner or mode is
wrong. If `SO_PEERCRED` cannot be read, that errno is logged as a failed
connect too, and the connection is closed.

**One peer at a time.** A second connection waits in the queue. If the
first belongs to a process that has died, the kernel closes it and the
Helper takes the next. If it belongs to one that hangs, the Helper drops it
after `HEARTBEAT_TIMEOUT` (5 s).

### D5. Independent life cycles

The shared fate of the two processes ends. A lost connection is no reason
to exit for either of them.

**States of the Helper:**

```
              start checks, inputs, netlink, probe, lock-down
                                 │
                                 ▼
   ┌──────────────────────►  LISTENING  ──── accept, checks passed ───┐
   │                       no connection                              ▼
   │                                                              CONNECTED
   │                                                     NO_SESSION, IDLE or
   └──── the connection ends: Machine::disconnect() ────     STAGING (§23)
```

The self-heal passes (spec §42), readiness and the watchdog run in both
states.

**A connection ends** when:

- the peer closed it, or `recvmsg()` failed with an error other than
  `EINTR` or `EAGAIN`;
- a response could not be sent, `EAGAIN` included;
- the Helper heard nothing valid for `HEARTBEAT_TIMEOUT`. The timer exists
  only in CONNECTED. It starts at the accept and restarts as spec §41 says.

The Helper then closes the descriptor and goes to LISTENING:

| Reset | Kept |
|---|---|
| the session ID (all zero again) | the committed ruleset and its generation |
| the last consumed request ID (0 again) | the reconciliation target, the failsafe state and the view of the table |
| the staged ruleset | the kernel's table |
| the state (NO_SESSION) | `restore_count` and the drift flag |
| the heartbeat timer | that a `STARTUP_COMPLETE` was accepted, and readiness |

What is kept describes the Helper and the kernel. What is reset describes
the conversation. A message that arrived before the peer closed the
connection is still handled, so a commit may succeed although its response
cannot be sent. The Network Agent learns of it from the next `GET_STATUS`.

**The Helper still exits** on a broken invariant (spec §35), a failed
readiness message, a `poll` failure, or an unusable listening socket.

**The Network Agent** drops the connection when it is closed, when a send
or receive fails, when a response is missing for `HEARTBEAT_TIMEOUT` or
fails a check of spec §17. It connects again after `RECONNECT_INTERVAL`,
with a new session ID and with request IDs from 1.

**Before every connection it reads the saved ruleset from disk again,**
after it has finished any repair that is due (D9), and builds a new
`Client` from what it read. It never offers a copy read earlier. The Network
Agent can outlive many Helpers. If it kept the ruleset it read at its own
start, it would offer that one to a restarted Helper; on a host whose table
is gone the Helper would accept it, and the host would go back to an old
policy. From #37 on it also reads `host-id` again at this point (D8).

Its sequence after `HELLO` and `GET_STATUS` gains one rule before those of
ADR 0004, D7: **if `active_generation` is not 0, it goes to Steady** and
sends neither the saved ruleset nor `STARTUP_COMPLETE`. The Helper already
holds a ruleset, and by the generation rule it would refuse the saved one.
If `active_generation` is 0, a pending ruleset is tried first (D9), and then
the table of D7 applies as before.

If the failsafe is active and the Helper holds a ruleset, the Network Agent
leaves the failsafe active until the controller has accepted it, and then
sends `FAILSAFE_LEAVE` (#41). (Until ADR 0006: "until it has reached the
controller". Its D12 names the event, because a controller that is reached
can also refuse the host.) Under shared fate, every restart of the
Network Agent ended the failsafe through the reload.

**Version mismatch.** The two programs are separate files, so during an
upgrade a running process and its peer can be of different releases. The
Network Agent recognises this by a response whose first byte is not its own
protocol version, or by the status `BAD_VERSION`. It logs it at error level,
drops the connection and tries again after `VERSION_RETRY_INTERVAL` (60 s).
It does not exit. The Helper keeps its ruleset and the table.

The package restarts both services (D3), so the state lasts only while an
upgrade is under way or if someone replaces the files by hand. From the
first release on, **every change to the IPC format raises
`PROTOCOL_VERSION`**. It stays 1 now, because nothing has been released and
the format does not change.

### D6. Readiness, watchdog and status text

**The Helper sends `READY=1`** at the first of:

1. the three cases of spec §4: the table is present with the current schema
   and flags 0, the first `SYNC_COMMIT` succeeded, or `STARTUP_COMPLETE`
   was accepted;
2. **the boot wait limit: 30 s after its start, unless `helper.conf` sets
   another value.** The host may then have none of Surma's rules. The Helper
   logs this at error level, its status text says so, and `GET_STATUS`
   reports `protected` as it is, which the Network Agent passes to the
   controller.

The default of 30 s is the user's (U6): with it, the network never starts
earlier than with the former `TimeoutStartSec=30s`. `TimeoutStartSec=` of the
Helper is 45 s, so that systemd does not end the start first. The 15 s
between them (`START_MARGIN`) are my choice. They cover the 5 s for which a
full notify socket is retried (`READY_RETRY_LIMIT`) and the longest pass and
commit (about 1.7 s, calculated, spec §53).

**The limit is configurable** (U10). The name, the bounds and the way it
works are my design. It is in `helper.conf` (U13):

```
[timers]
boot_wait_limit = 30      # seconds, 10 to 300
```

- *Grammar.* A decimal number without sign, unit or leading zero, from 10 to
  300. A missing file, section or key means 30. Anything else is
  `BadBootWaitLimit`, and the file is rejected as a whole, as for a bad port.
  Only the Helper reads the file.
- *What a missing file costs.* If `helper.conf` is lost, a limit above 30 s
  is back at 30 s. The Helper logs that it uses the defaults (D7).
- *What an invalid value costs.* What any error in `helper.conf` costs: the
  Helper does not start (exit 11). At a boot the network then does not wait,
  and the host has none of Surma's rules until the file is corrected. After a
  change, restart `surma-helper.service`: the rules in the kernel stay, and a
  mistake shows at once instead of at the next boot.
- *Below 30 s* the network may start earlier without rules than it did before
  this ADR. The administrator chooses that. The lower bound of 10 s leaves
  time for one restart of the Network Agent (`RestartSec=5s`, a connect
  interval of 1 s and a restore). **0 is not allowed**: the network would
  start without waiting for the restore at every boot.
- *Above 30 s* a host whose rules cannot be restored is without a network for
  longer. The upper bound of 300 s limits how long.
- *Not a unit setting only.* With a drop-in alone the administrator would
  have to keep two values in two files in step.

*Telling systemd.* If the limit is above 30 s, the Helper sends
`EXTEND_TIMEOUT_USEC=` once from its loop, so that nothing in the unit needs
to be changed. The value is the time left until the limit plus
`START_MARGIN`, both counted from the start of the process.

- In systemd 249 this sets the start timeout to the given time from now, but
  only if that is later than the present one: it can lengthen the 45 s and
  never shorten them. One message is enough if it arrives before the 45 s
  are over. For a limit of 30 s or less it would change nothing and is not
  sent.
- If it cannot be sent, the Helper tries again every 100 ms until it is sent
  or `READY=1` is. A failure never ends the process. If systemd has not read
  it after 45 s, it ends the start then, and the network starts before the
  configured limit, but not before 45 s.

| `boot_wait_limit` | Nothing restored: network after | Helper hangs in its loop: after | Helper hangs before its loop: after |
|---|---|---|---|
| 10 | 10 s | 45 s | 45 s |
| 30 (default) | 30 s | 45 s | 45 s |
| 60 | 60 s | 75 s | 45 s |
| 300 | 300 s | 315 s | 45 s |

The times count from the start of the Helper. "In its loop" means after the
message was sent. With systemd 255, a test program was ready after 10, 30 and
60 s, and a hang with the default limit ended at 45 s (V8, H1, H2). The
values 75 and 315 s, and everything on systemd 249, are worked out from the
source: in H3 the program was still running at about 75 s, when the
observation stopped. To shorten the 45 s, a
drop-in for `surma-helper.service` can set a lower `TimeoutStartSec=`. It
should be at least the limit plus 15 s, or systemd may end a Helper that is
about to report ready. I rejected a shorter value in the unit that the Helper
always extends: with a lost message or an early hang, the network would then
start earlier than U6 allows.

`surma-host-id.service` gets no key. Its 30 s apply once per host, and a
drop-in with another `TimeoutStartSec=` is enough.

*A restore that is still running at the limit.* The Helper is
single-threaded and judges the limit only after it has handled a waiting
message, as it does the heartbeat.

- If it is inside a commit, it sends `READY=1` when the kernel has answered.
  The commit's outcome then decides whether the host is protected.
- If records are still arriving, it sends `READY=1`, boot continues, and the
  restore continues too. Its commit takes effect after the network may
  already have started.
- If it hangs in the kernel until the start timeout (45 s, or later as
  above), systemd ends the start and tries again after `RestartSec=`. Boot
  continues at that moment. An nftables batch is atomic, so the table is
  either the old one or the new one.

A Helper that hangs before it is ready thus delays the network by up to 45 s
with the default limit, where it was 30 s. The user accepted this (U10).

**The Helper's watchdog.** The Helper sends `WATCHDOG=1` every 10 s from its
loop, whether or not a peer is connected. `WatchdogSec=30s` ends it if it
hangs.

If systemd's notify socket is full (`EAGAIN`), the Helper tries again every
`WATCHDOG_RETRY_INTERVAL` (100 ms) until the message is sent; the next one
is due 10 s after that. Any other error is logged, and the next attempt is
10 s later. Neither ends the process. The reason for the retry is that the
notify socket is one queue for the whole host, and any local program can
fill it. The retry gives the Helper more chances to get its message in. In a
test with a flood of 50 s it was what kept the Helper from being restarted
(G5). It does nothing for systemd itself, which is what such a flood harms
most (below).

**The Network Agent tells systemd nothing** (U11).

*Why.* In a test, a program running as `surma-agent.service` with 16 threads
sent 2,000-byte datagrams to `/run/systemd/notify`. systemd, process 1,
stopped answering for the whole host: `systemctl start`, `stop`, `kill` and
`show` failed with timeouts until the machine was shut down about 28 minutes
later. `NotifyAccess=` does not help, because systemd judges a message only
after it has received it. Its source (v249) suggests why the effect is so
strong (my reading, not measured): it reads one notify message per turn of
its main loop, and that queue has a higher priority than ended processes and
signals. Handling a
message probably costs systemd more than sending it costs the sender, so I
do not expect CPU or task limits on the Network Agent to prevent this.

This weakness is not new. The socket is open to every local program, and the
single unit with one user of the earlier design had it too, although spec §4
said that the Network Agent "cannot send systemd any notification". That
was true only in effect: systemd ignored the content. My first version of
this section named only the Helper's watchdog as the thing at risk. That was
wrong; the whole host is.

*What.* The Network Agent gets no way to systemd's sockets, instead of a
promise not to misuse them:

- `TemporaryFileSystem=/run:ro` and `BindReadOnlyPaths=/run/surma` (D3). An
  allow list, because `/run` holds many services' sockets and a list of
  forbidden ones is never complete. `/dev/log` and `/var/run` lead into
  `/run`, so they are closed too.
- `NotifyAccess=none`. systemd then does not set `NOTIFY_SOCKET`, and would
  ignore a message if one arrived.
- `Type=exec`: the start succeeds when systemd has executed the program.
  Nothing is ordered after the Network Agent, so nothing needs its
  readiness.
- No `WatchdogSec=`. The Network Agent watches itself.

*Its own watchdog.* The loop counts up an atomic number at every turn, and
turns at least every `BEAT_INTERVAL` (10 s). A second thread looks at the
number once per second. When it has not changed for `HUNG_TICKS` (30) looks
in a row, the thread calls `std::process::abort()`. Counting looks rather
than time means that a process that was paused and continues is not ended by
mistake. The number is counted up at the beginning of every turn, also one
whose `poll` was interrupted. It wraps around at 2^32.

- `abort()` ends the process with SIGABRT, as systemd's watchdog does, and
  `Restart=always` starts it again after 5 s. There is no exit code; the
  journal shows `status=6/ABRT`. The thread writes no log line: the loop may
  hang while writing to the log, and the thread would then hang too.
- The thread is started after Landlock and before seccomp. It inherits the
  Landlock rules; #32 SHALL apply the seccomp filter to all threads
  (`SECCOMP_FILTER_FLAG_TSYNC`). If the thread cannot be started, the
  Network Agent logs `watchdog_thread_failed` and exits (13).
- Drawing a session ID waits until the kernel's random generator is seeded.
  If that takes longer than 30 s at a boot, the thread ends the process and
  systemd starts it again. The Helper does not depend on it: it reports ready
  at its boot wait limit.
- It uses std only, no `unsafe` and no new dependency. The Helper stays
  single-threaded (spec §33).

*What it does not do.* A process that is stopped as a whole (SIGSTOP) is not
restarted; only its own user or root can do that. A hang before the thread
starts, while the program reads its local files, is not noticed. A hijacked
Network Agent can keep the number counting, as it could keep systemd's
watchdog fed. In all these cases the Helper keeps protecting the host and
its status text shows whether the Network Agent is connected.

*What stays open to the Network Agent:*

- its standard error, which goes to the journal. Writing without pause
  costs the journal service work; systemd's rate limit only bounds what is
  stored;
- sockets outside `/run`, for example a database's in `/var/lib`, and
  abstract sockets, which have no path. The abstract names belong to the
  network namespace, which the Network Agent must share with the host.
  As far as I know, systemd's own sockets are all in `/run` ("Not
  verified", 12). Landlock can shut out
  abstract sockets from Linux 6.12 on; #31 decides whether to use that where
  it exists;
- `TasksMax=` (D3, Limits) bounds how many threads can do this, but is not what
  protects systemd. The units set no `CPUQuota=`.

*Name resolution.* Often `/etc/resolv.conf` points into `/run`
(`/run/systemd/resolve`, `/run/NetworkManager`, `/run/resolvconf`), and
those files are not in the Network Agent's `/run`. *Settled by ADR 0007, D7: the
Network Agent resolves no names, as recommended here. The rest of this paragraph
is the reasoning of 2026-12-23.* No code resolves names
yet. #41 decides how the controller is found (spec §26). I recommend that it
connects to the `addresses` of `surma.conf`, which must cover every address
of `endpoint` (`agent.conf`) anyway, and uses `endpoint` only as the name to
check in the certificate. Then no name resolution is needed. If #41 decides otherwise, it
adds exactly the directories needed, each with `-` and as a directory,
because these files are replaced rather than rewritten. `/run/systemd/resolve`
also holds a socket of systemd-resolved.

*What remains for the Helper.* It needs the notify socket: the network waits
for its `READY=1`. A hijacked Helper could therefore flood it, and seccomp
cannot prevent that. A hijacked Helper already holds `CAP_NET_ADMIN`. Other
local programs on the host can flood the socket too. Surma cannot prevent
that; if they do, the kernel keeps Surma's rules, and the Helper keeps
repairing them as long as systemd does not restart it.

**Status text.** The Helper sends `STATUS=` with one of these fixed texts
when it changes, at most once per `STATUS_INTERVAL` (1 s); of several
changes in that time only the last text is sent. A failed `STATUS=` is tried
again after the same interval, so that an outdated "protected" does not stay
for long. The first text that applies is used. An unprotected host always
says so first.

| Helper | When |
|---|---|
| `UNPROTECTED, and no usable host-id: every ruleset is refused` | `protected` is 0 and no host ID was read |
| `UNPROTECTED, the rules are missing or cannot be confirmed` | `protected` is 0 |
| `rules in place, but no usable host-id: every ruleset is refused` | no host ID was read |
| `failsafe active` | `failsafe_active` is 1 |
| `rules in place, but no ruleset held: changes are not repaired` | `active_generation` is 0 |
| `protected, surma-agent has another protocol version` | LISTENING, and the last connection ended without a session after a `BAD_VERSION` |
| `protected, waiting for surma-agent` | LISTENING |
| `protected, surma-agent connected` | CONNECTED |

The Network Agent has no status text. What an administrator needs to know
about it is in the last three of these, in its log lines, and, for the
controller connection, at the controller.

The fifth is the state after a restart of the Helper until the reload has
succeeded (spec §42). It lasts only if the reload failed or no Network Agent
connects, and it is then what an administrator needs to know.

**Failed notices in the log** (ADR 0004, D10). `Ready` stays as it is. For
`ExtendStart`, `Watchdog` and `Status`, the first failure is logged at warning level, and
further ones only after one has been sent again. Otherwise a flood of the
notify socket would also flood the journal.

### D7. Start order

**No core dumps.** Before anything else but the check for arguments, each of
the three programs makes itself non-dumpable (`PR_SET_DUMPABLE` 0,
`rustix::process::set_dumpable_behavior`) and reads the setting back. If that
fails, it does not start (exit 10). The units also set `LimitCORE=0`
(spec §39).

- *Why.* In the test, a stand-in that ended with SIGABRT had its memory
  written to `/var/crash`, readable by the service user. The Network Agent's
  memory holds its private key and the token, and both watchdogs end a
  process with SIGABRT, as does a panic.
- *Why both.* `LimitCORE=0` prevents a core file. If `core_pattern` names a
  program, as on Ubuntu (apport) and with systemd-coredump, the kernel
  ignores the limit, and it is up to that program to respect it. For a
  non-dumpable process the kernel starts no such program at all. `LimitCORE=`
  remains for the moment between the program's start and the call, in which
  it has read no secret. Both together were tried with apport (H4), neither
  alone.
- *A second effect.* No other process can trace a non-dumpable one or read
  its memory, not even one of the same user, unless it has
  `CAP_SYS_PTRACE`.
- *What it costs.* The files of the process in `/proc/<pid>` belong to root.
  Those that everyone may read, such as `status`, stay readable, and the
  process may still open its own `/proc/self/fd`. The programs read nothing
  in `/proc`. The kernel always lets a process see itself, so
  `ProtectProc=invisible` changes nothing here. Capabilities, `SO_PEERCRED`
  and systemd, which is root, are not affected. Debugging needs root.
- *It lasts.* The kernel resets the setting when a process changes its user
  or group, gains permitted capabilities or executes a program. None of the
  three does. Clearing the inheritable and ambient sets (step 2 below) does
  not reset it. The setting holds for all threads.

**Helper:**

1. An argument given: exit 2. Then no core dumps (above): exit 10.
2. Checks: the user and the groups (below); `no_new_privs` set;
   effective and permitted sets and the bounding set exactly
   `{CAP_NET_ADMIN}`. Otherwise exit 10. Then it clears the inheritable and
   ambient sets, reads everything again and checks it again, now with these
   two empty. A set that cannot be read or cleared is exit 10 as well. Last,
   the PID namespace (below): exit 10.
3. `NOTIFY_SOCKET` (ADR 0004, D8): exit 10.
4. The socket checks of D4: exit 13.
5. The inputs: `/etc/surma`, `surma.conf`, `helper.conf`, `failsafe.conf`,
   `ruleset-keys/` and its entries, `identity/`, `host-id`, checked and read
   as in ADR 0004, D4, with the rule of D2 for owner, group and mode. Exit 11,
   except for a missing `helper.conf`, which means its defaults, a missing
   `failsafe.conf`, and an `identity/` or `host-id` that is missing or faulty
   in another way than its permissions: that only leaves the Helper without a
   host ID (D8).
6. The notify socket (exit 10), the netlink sockets, the probe (exit 12).
7. Landlock and seccomp (#31, #32), before the first accept.
8. The loop, in LISTENING.

**Network Agent:**

1. An argument given: exit 2. Then no core dumps (above): exit 10.
2. Checks: the user and the groups (below); `no_new_privs` set; all
   five capability sets empty. Otherwise exit 10. Then the PID namespace
   (below): exit 10.
3. `/etc/surma` and `surma.conf`: exit 11. Then `agent.conf`: missing or
   faulty, wrong permissions included, the start goes on without contact to
   the controller (below). Its other inputs belong to #37.
4. Landlock (#31), the watchdog thread (exit 13), seccomp (#32) (D6).
5. The loop: finish a repair (D9, #42), read the saved ruleset and, from #37
   on, `host-id`, draw a session ID, connect, then ADR 0004, D7 with D5's
   rules. This is repeated for every connection.

The Network Agent does not read `NOTIFY_SOCKET`.

| Step | Fails with | Line before the exit line | Exit |
|---|---|---|---|
| 1 | an argument was given | none | 2 |
| 1 | the process stays dumpable | `core_dumps_not_disabled` | 10 |
| 2 | the privileges cannot be read | `privileges_unreadable` | 10 |
| 2 | the privileges are not the expected ones | `privileges_unexpected` | 10 |
| 2 | the parent is not visible | `pid_namespace_unexpected` | 10 |
| 3 | `/etc/surma` or `surma.conf` | `input_error` | 11 |
| 3 | `agent.conf` | `input_error`, `no_controller_contact` | none, goes on |
| 4 | the watchdog thread | `watchdog_thread_failed` | 13 |
| 5 | no session ID | `session_id_failed` | 13 |
| 5 | `poll` | `poll_failed` or `poll_invalid_descriptor` | 32 |

In step 3, the line `wrong_permissions` comes directly before `input_error` if
the owner, the group or the mode is wrong ("Log lines").

Once the loop runs, only the causes in the last two rows and the watchdog end
the Network Agent. No failure of the Helper, the connection or the saved ruleset does.

The session ID is drawn as in ADR 0004, D3 step 7: an all-zero result is
drawn again, at most four draws in all, and any other failure is exit 13,
also at a later connection.

*A saved ruleset that cannot be used* does not stop the start or a
connection. If `ruleset.bin` is missing or unusable, or `/var/lib/surma` is
missing, has another owner or is writable by others, the Network Agent logs it
and connects all the same. The Helper is then told that nothing can be
restored (`STARTUP_COMPLETE`, ADR 0004, D7). The file is read again before
every connect, also before one that then fails. While the Helper is stopped,
this is one read per second. The line is therefore written only when the
outcome differs from that of the read before (below).

**The user and the groups,** for both services alike:

- the UID is not 0 and equals the effective UID;
- the GID is not 0 and equals the effective GID;
- group 0 is not among the supplementary groups;
- besides the service's own GID, which systemd also puts in that list, there
  is exactly one supplementary group. A group that is in the list more than
  once counts once.

Notes:

- *Why the groups.* Group 0 or a group such as `disk` or `shadow` gives access
  to files that Surma's units never meant to give, and neither
  `no_new_privs` nor the capability sets show it.
- *Which one other group.* It should be `surma`. The services do not look up
  names (A5), so they cannot compare it here. They take its GID as that of
  `surma` when they check the files (D2). If it is another group, `/etc/surma`
  has a wrong group for them, and they end with exit 11 and a line with both
  numbers.
- *Why not none.* Without a second group a service does not know which group
  `/etc/surma` must have. Until U17 none was accepted, because the group of
  the files was not checked.
- *Why a repeated group counts once.* A drop-in with
  `SupplementaryGroups=surma` gives nothing new, but by its source systemd 249
  then appends the group a second time, and Linux 5.15 keeps both entries
  (Sources; not tried). Counting entries would stop the service at every start
  although nothing is wrong.
- *The price.* An administrator who adds a service's user to a further group
  stops that service at its next start, with a log line that shows the groups.
  This is as strict as the rule for capabilities.
- *Saved and filesystem IDs are not read.* A saved UID of 0 would let a
  process call `setuid(0)`. But no program can start with one that differs
  from its effective UID: at every `execve()` the kernel copies the effective
  UID and GID to the saved and the filesystem ones (Sources). The services
  change none of these IDs, so checking the effective ones covers all.
  rustix has no call that reads them, so the only source would be
  `/proc/thread-self/status`: one more text to parse in the privileged
  program, for values the kernel has already fixed.
- *How it is read:* `getuid`, `geteuid`, `getgid`, `getegid` and `getgroups`,
  all safe functions of rustix with the features already approved.

**The PID namespace,** for both services (the reason is in D3). The service
does not start if its parent process has no number in its own PID namespace,
that is, if `getppid()` gives 0. The parent of a service is systemd. In a PID
namespace made for one unit, systemd is outside, and the service itself is
PID 1. In a container that runs its own systemd the check passes, and is meant
to. It does not notice a peer that connects from outside such a container.
Only root of the host could arrange that. The check also passes if a wrapper
inside the same private namespace starts the service, because the parent is
then visible; the units exclude this, because `ExecStart=` runs the program
directly (D3).

**What a missing or faulty configuration file does:**

| File | Helper | Network Agent |
|---|---|---|
| `/etc/surma` or `surma.conf`, missing or faulty | exit 11 | exit 11 |
| `helper.conf` missing | starts with the defaults, one log line | not affected |
| `helper.conf` faulty | exit 11 | not affected |
| `failsafe.conf` missing | no failsafe | not affected |
| `failsafe.conf` faulty; `ruleset-keys/` or a key in it, missing or faulty | exit 11 | not affected |
| `identity/` or `host-id`: wrong owner, group or mode, or access denied | exit 11 | does not read it before #37 |
| `identity/` or `host-id`: missing, or any other fault | runs without a host ID and refuses every ruleset (D8) | does not read it before #37 |
| `agent.conf` missing or faulty, wrong permissions included | not affected | restores the rules, no contact to the controller |

- *Missing* means only that the name does not exist (`ENOENT`), after
  `/etc/surma` itself has passed its check. A file removed between the
  `lstat` and the open counts as missing, as for `failsafe.conf`. *Faulty* is
  everything else: a symlink, dangling or not; not a regular file; an owner,
  group or mode that D2 does not allow; not readable for another reason;
  exchanged while it was opened; too large; or an error of the grammar, an
  unknown or missing key or a refused value. A faulty `helper.conf` never
  leads to its defaults.
- The programs check owner, group and mode, in this order, by the rule of D2:
  before a file is opened, and again on the opened file. The first that is
  wrong is reported. What this does not explain, for example a denial by an
  ACL or by SELinux, shows as a file that cannot be read (`kind=io errno=13`)
  and is treated like wrong permissions.
- *Keys and their checks.* The Helper interprets the three keys of
  `surma.conf` and `boot_wait_limit` (D6), and, once #31 is implemented, its
  own `landlock_required`. #31 defines that check for both services: `true`
  or `false`, anything else is an error, and a missing key means `true`. The
  other keys of `agent.conf` are accepted with any value until the issues
  that use them (#31, #37, #41) check them. `endpoint` must be present.

**What wrong permissions mean for the host** (U17). The user decided that Surma
ends with an error. A27 says which of these consequences the user had been
told. They are those of a fault that ends a program. For `agent.conf` the next
part applies instead: the rules are restored, and after the correction the
administrator restarts `surma-agent.service`.

- The programs read `/etc/surma` only when they start. A wrong `chmod` is
  therefore noticed at the next restart, upgrade or boot, not at once. (From
  #37 on, the Network Agent reads `host-id` more often. What it does if it
  then finds wrong permissions, #37 decides.)
- On a running host the rules stay in the kernel, but nobody repairs them as
  long as the Helper does not start.
- **After a boot the host has none of Surma's rules until the permissions are
  corrected, and its network starts.** The start fails at once, so the network
  does not wait for the boot wait limit.
- systemd tries again every 5 s. Once the permissions are right, Surma starts
  by itself and restores the rules.
- For `surma.conf`, `helper.conf`, `failsafe.conf` and the keys this is the
  same as with a mistake in their content. For `host-id` it is not: a
  malformed one leaves the Helper running without an ID (D8).
- `systemctl status` shows the failed start and the exit status, 11, but while
  systemd waits for the next try none of our log lines (seen on systemd 255).
  `journalctl -u surma-helper` or `journalctl -u surma-agent` shows the reason:
  the path, what was found and what is expected ("Log lines").

**The Network Agent without a usable `agent.conf`** (U13; from step 4 of
"Implementation steps" on). It is not enough that the Helper runs. At a boot,
the Network Agent is the one that offers the saved ruleset. If it ended
because of a mistake in a file of its own, nobody would offer it, and the
host would start its network without Surma's rules, although the Helper is
healthy. Separate files alone therefore do not protect the host at the next
boot. This holds for wrong permissions of the file too. The user approved it as
the exception to the rule that wrong permissions end the program (U17). So the
Network Agent:

- takes nothing from the file, not even keys whose lines are correct, and
  treats `landlock_required` as `true`;
- logs `input_error` for the file, with `wrong_permissions` before it if that
  is the fault, and then `no_controller_contact`, all at error level, once;
- connects to the Helper, restores or reloads the saved ruleset, and keeps
  the connection, in every respect as usual. No exit code belongs to this
  state;
- does not contact the controller: no stream, no enrollment, no renewal of
  the certificate. The controller sees the host as disconnected. Whether a
  Network Agent is in this state is only in its log: the Helper's status text
  does not tell;
- does not send `FAILSAFE_ENTER`, because `failsafe_timeout` is in the file.
  A mistake in `agent.conf` thus also switches off a configured failsafe. A
  failsafe that is active already stays, by the rule of D5;
- does not read the file again. The administrator corrects it and restarts
  `surma-agent.service`.

A missing `agent.conf` is treated in the same way, because the file is
required: `endpoint` has no default, so without it there is no controller to
contact. The kind in the log line is then `missing`.

The strict setting has a price. On a kernel without Landlock, a host needs
`landlock_required = false` in `agent.conf`. If the file is unusable there,
the Network Agent does not start, by the rule and with the exit code of #31,
and nothing restores the rules at a boot. The alternative would be to run
without Landlock although no readable setting allows it.

The issues that add checks (#31, #37, #41) SHALL treat a refused value in
`agent.conf` in the same way. What a fault in the files it names does (the CA
certificate, the token), wrong permissions included, is for #37 to decide. No
program reads these two files yet.

**Exit codes** (ADR 0004, D9). `ChannelClosed` 20, `ChannelFailed` 21,
`HelperHeartbeat` 22 and `ClientResponse` 23 are retired and their numbers
not used again. `ListenerFailed` is 24. `HostIdFailed` is 14 and used by
`surma-host-id` only. The others stay. All three programs use the same
codes, and code 1 stays with the Rust runtime.

`surma-host-id` ends with:

| Code | When |
|---|---|
| 0 | the ID was created, or the name `host-id` existed |
| 2 | an argument was given |
| 3 | built for another operating system |
| 10 | core dumps could not be disabled, or its GID is 0 |
| 14 | the ID could not be created: a directory failed its check, no random bytes, another instance is at work, or a file operation failed |

These are the program's own codes. If `identity/` is missing, systemd does not
get as far as starting the program: the unit's `ReadWritePaths=` names the
directory without a leading `-`, so preparing its view of the file system fails,
with systemd's status 226 (`NAMESPACE`; Sources; tested on systemd 249 and 255,
sixth run, V5). For a missing
`identity/`, the lines `input_error file=identity kind=missing` and
`host_id_not_created errno=2` and the code 14 therefore appear only if someone
starts the program by hand. If `/etc/surma` itself is missing, so is the token
in it, and the unit's conditions skip the start without an error. In both cases the Helper's own log names the directory.

It does not check its own user or capabilities. Its unit confines it (D8), and
run by hand it can do no more than the user who runs it. It does check that its
GID is not 0, because it takes this GID as that of `surma` (D2). Started by
hand as root without the group, it would otherwise find fault with directories
that are right, and name root's group as the expected one. As the only one of
the three it can end with 0; ADR 0004's "code 0 is never used" holds for the
services. On another operating system each program only logs the exit line
and gives 3, whatever its arguments, as in ADR 0004, A44.

**Log lines** added to those of ADR 0004, D10 (same form):

```
<3>wrong_permissions path=<path> owner=<n> group=<n> mode=<octal> expected_owner=<n> expected_group=<n> expected_mode=<octal>
<5>config_defaults file=helper.conf
<3>no_controller_contact
<5>connected
<4>connection_refused uid=<n>
<4>connection_unchecked errno=<n>
<4>connection_ended reason=<closed|recv|send|silent|no_answer|bad_response> errno=<n>
<3>helper_version_mismatch
<3>host_id_unusable file=<label> kind=<kind> errno=<n>
<4>saved_ruleset_stale errno=<n>
<3>boot_wait_limit_reached protected=<0|1>
<3>privileges_unreadable errno=<n>
<3>privileges_unexpected uid=<n> euid=<n> gid=<n> egid=<n> groups=<list> no_new_privs=<0|1> effective=<hex> permitted=<hex> inheritable=<hex> ambient=<hex> bounding=<hex>
<3>privileges_not_cleared errno=<n>
<3>pid_namespace_unexpected
<3>core_dumps_not_disabled errno=<n>
<3>listener_unusable kind=<kind>
<3>socket_file_refused kind=<kind>
<4>accept_failed errno=<n>
<3>listener_failed errno=<n>
<4>connect_failed errno=<n>
<3>wrong_listener uid=<n>
<3>watchdog_thread_failed errno=<n>
<3>group_unexpected gid=0
<5>host_id_created
<5>host_id_exists
<3>host_id_not_created errno=<n>
```

`<hex>` is 16 lowercase hexadecimal digits. `<list>` is every supplementary
group as a decimal number, in the kernel's order, separated by commas without
spaces, or `-` if there is none.

*`wrong_permissions`* comes directly before the `input_error` of a wrong owner,
group or mode, and before no other line. For example:

```
<3>wrong_permissions path=/etc/surma/surma.conf owner=0 group=0 mode=0600 expected_owner=0 expected_group=997 expected_mode=0640
<3>input_error file=surma.conf kind=group line=0 errno=0
<2>exit name=Configuration code=11
```

- `<path>` is the full path, one of the fixed paths of D2. For a key it is
  `/etc/surma/ruleset-keys/<id>.pub`, with the ID as a number. A name found
  on disk is never logged.
- `<octal>` is the mode in at least four octal digits, without the file type.
  `expected_mode` is that of D2; a stricter one is accepted too (D2).
- The numbers are IDs, not names, because the programs look up no names (A5).
- The line is defined only for a path in `/etc/surma` with a required group.
  For `state_dir`, `ruleset.bin`, an entry of `ruleset-keys/` whose name is not
  a key name, or an error without a required group, `log::input_error` leaves
  it out and writes only its own line. No program logs such an `input_error`
  for a wrong owner, group or mode.

The sides use these lines:

| Line | Helper | Network Agent |
|---|---|---|
| `core_dumps_not_disabled`, `privileges_unreadable`, `privileges_unexpected`, `pid_namespace_unexpected`, `wrong_permissions` | yes | yes |
| `connected` | after an accept that passed its checks | after a connect that passed its check |
| `connection_ended reason=` | `closed`, `recv`, `send`, `silent` | `closed`, `recv`, `send`, `no_answer`, `bad_response` |
| `config_defaults`, `privileges_not_cleared`, `connection_refused`, `connection_unchecked`, `accept_failed`, `listener_failed`, `listener_unusable`, `socket_file_refused`, `boot_wait_limit_reached` | yes | no |
| `no_controller_contact`, `helper_version_mismatch`, `connect_failed`, `wrong_listener`, `watchdog_thread_failed` | no | yes |

The Network Agent also uses these lines of ADR 0004, D10: `input_error`,
`answer`, `session_id_failed`, `channel_failed`, `poll_failed`,
`poll_invalid_descriptor`, the exit line, and:

```
<5>saved_ruleset_missing
<4>saved_ruleset_unusable file=<state_dir|ruleset.bin> kind=<kind> errno=<n>
```

`saved_ruleset_missing` means that `ruleset.bin` does not exist in a directory
that passed its check. A missing `/var/lib/surma` is
`saved_ruleset_unusable file=state_dir kind=missing errno=0`. Either line is
logged at the first read if it applies, and later only if the outcome, that is
the file, the kind and the errno, differs from that of the read before. A
usable file ends the comparison: the next failure is logged again.

`connected` and `connection_ended` have no limit on their rate. A Helper that
closes every connection at once causes about one of each per second.

`connection_ended` gives
`Closed` as `closed`, `RecvFailed` as `recv`, `SendFailed` as `send`,
`Silent` as `silent`, `NoAnswer` as `no_answer` and `BadResponse` as
`bad_response`, with the errno where there is one and 0 otherwise.
`Lost::Version` gives `helper_version_mismatch` instead. `channel_failed`
(ADR 0004, D10) stays, with `side=helper` or `side=agent`, `call=recv` or
`call=send`, and its error level. It is written during the turn, so it comes
before the answers and before `connection_ended`. A connection that
had already hung up is not logged. `connect_failed` and `wrong_listener` are
repeated at a low rate while the failure lasts (D4). `notify_failed`
names the new notices `EXTEND_TIMEOUT` and `STATUS`. The parse error
`BadBootWaitLimit` is logged as `bad_boot_wait_limit`. The programs write
all lines; `surma-agent-core` writes none.

The kind in `listener_unusable` and `socket_file_refused` is the name of the
error's variant, for example `kind=WrongName`, as in `config_refused` and
`kernel_init_failed`. The variant `Io` is followed by its errno:
`kind=Io { errno: 13 }`. `listener_failed` gives errno 0 if the socket was shut
down and the accept itself did not fail (D4).

*Labels.* `input_error`, `config_defaults`, `host_id_unusable` and
`saved_ruleset_unusable` (ADR 0004, D10) use these fixed labels and no others:

| `file=` | The input |
|---|---|
| `config_dir` | `/etc/surma` itself |
| `surma.conf`, `agent.conf`, `helper.conf`, `failsafe.conf` | that file |
| `ruleset-keys` | the directory, or the number of its entries |
| `ruleset-keys/entry` | one entry of it; the line does not say which. Only a `wrong_permissions` before it does |
| `identity` | the directory `/etc/surma/identity` |
| `host-id` | `/etc/surma/identity/host-id` |
| `state_dir` | `/var/lib/surma` itself |
| `ruleset.bin` | the saved ruleset |

| `kind=` | Meaning |
|---|---|
| `missing` | the name does not exist |
| `symlink`, `not_regular`, `not_directory` | not the type it must be |
| `owner` | the wrong owner |
| `group` | the wrong group; only for a path in `/etc/surma` |
| `mode` | in `/etc/surma`, a mode that D2 does not allow: too open, or closed to the group. For `state_dir` and `ruleset.bin`, writable by group or others |
| `changed` | the opened file is not the one that was checked, or not a regular file |
| `too_large` | over the size limit of that file |
| `io` | any other failed call; only here is `errno` not 0 |
| `no_keys`, `too_many_keys` | the number of entries in `ruleset-keys/` |
| `bad_key_name`, `bad_key` | the name of an entry, or the content of a key file |
| `malformed` | the content of `host-id` or `ruleset.bin` |
| `line_too_long`, `bad_byte`, `syntax`, `outside_section`, `duplicate_section`, `duplicate_key`, `unknown_section`, `unknown_key`, `missing_section`, `missing_key` | the grammar of a configuration file |
| `bad_address`, `too_many_addresses`, `bad_port`, `bad_prefix`, `too_many_prefixes`, `bad_boot_wait_limit` | a refused value in a configuration file |

Only `input_error` has the field `line`. It is the line of an error of the last
two rows, and 0 for `missing_section`, `missing_key` and every other kind.

The Helper logs `config_defaults` if `helper.conf` is missing,
not for a file that leaves keys out. The Network Agent logs
`no_controller_contact` directly after the `input_error` of an unusable
`agent.conf`. An `input_error` that ends a program is followed by the exit
line instead.

The Helper logs `boot_wait_limit_reached` once, when it becomes ready only
because the boot wait limit has passed (D6). `protected` is the value that
`GET_STATUS` reports at that moment.

`host_id_unusable` was a warning in ADR 0004 and is now an error. Each
service logs it when the state changes, not at every read. It is not used for
wrong permissions of `identity/` or `host-id`, nor for access denied to them:
those are an `input_error` and end the Helper.

The last four lines are `surma-host-id`'s. The exit line with code 10 follows
`group_unexpected`. In `host_id_not_created`, `errno` is that of the call that
failed, or 0 if there is none. It is 2 if `/etc/surma` or `identity/` is
missing (under its unit the program does not run then, "Exit codes"), 11 if
another instance holds the lock (D8), 13 if the program cannot enter one of the
two directories to look for the name, and 0 if it could look and one of them is
there but fails its check. If one of them is missing or
fails its check, the program first logs the reason as the services do:
`input_error` with `file=config_dir` or `file=identity`, and
`wrong_permissions` before it where it applies. The usual exit line follows
`host_id_not_created`, as it follows every failure. After `host_id_created`
and `host_id_exists` there is none: the program ends with 0, and the exit line
is for failures. The ID itself is not logged.

The Network Agent logs every answer (ADR 0004, D7 and D10) after each turn,
also after the turn that ended the connection, and then `connection_ended`.
An answer that ends the exchange is therefore still in the log, before the
line that says so.

### D8. The host ID

**Creation.** `surma-host-id.service` is pulled in by the Helper, and
systemd finishes it before it starts the Helper. This happens at every start
of the Helper, not only at the first boot. If the token is placed on a
running host and the Helper is then restarted, the program runs with the
network up and perhaps with the Network Agent running. systemd runs the
program only if all of these hold:

1. `/etc/surma/identity/host-id` does not exist;
2. `/etc/surma/bootstrap-token` exists: the host is about to be enrolled. A
   virtual machine template without a token gets no ID;
3. `/var/lib/surma` is empty or missing: the host has not been enrolled. The
   Network Agent therefore SHALL write nothing there before it has read a
   host ID.

systemd evaluates the conditions itself, so none of this is decided by a
program of Surma's.

**The program:**

1. ends with success and changes nothing if the name `identity/host-id`
   exists (`lstat`), whatever it is. Only "does not exist" counts as missing;
   any other error is a failure. systemd's condition follows symlinks and this
   check does not, so a dangling symlink starts the program, which leaves it
   alone;
2. checks `/etc/surma` and then `identity/` as the services do: a directory, no
   symlink, with the owner, group and mode of D2. Only the first fault is
   logged. It makes this check also if
   the look for the name failed, so that the log can name the reason; the
   program fails in either case;
3. draws 16 bytes with blocking `getrandom()` and makes a version 4 UUID of
   them. `/proc/sys/kernel/random/uuid` is not used: in Linux 5.15 it does
   not wait until the random generator is seeded, and the first boot of many
   clones is where that matters;
4. opens `identity/`, takes an exclusive `flock` on it without waiting, and
   looks for the name again. If another process holds the lock, it fails;
5. removes a leftover `identity/.host-id.new`, creates that file anew
   (`O_CREAT | O_EXCL`), writes the text form of ADR 0004, D4, sets mode
   0640 whatever the umask, and syncs the file;
6. makes the hard link `identity/host-id`, which fails if that name exists,
   and never replaces it. That failure counts as "already existed";
7. removes the temporary name and syncs the directory. If this step fails, the
   program ends with 14 although the ID exists and is complete; the next start
   finds it.

A crash leaves no `host-id` or a complete one. After a crash between steps 6
and 7, both names are one file. The next run therefore must not open the
leftover for writing: that would overwrite the finished ID. Steps 1 and 4
find the name first, and step 5 removes a leftover instead of opening it.
Under systemd the second name then stays, because the unit's condition stops
the next run. It does no harm. A full reset (ADR 0006, D18) deletes only
`host-id`; the run that follows the new token removes the second name and
draws a new ID.

The group is right without a `chown`, because the unit sets `Group=surma`.
Before step 1, the program ends with 10 if its GID is 0 (D7). A file with the
group root would stop the Helper.

*An existing ID is never replaced,* also if it is malformed or has a wrong
owner, group or mode. The program does not look at it and reports
`host_id_exists`; the Helper judges it (below). This is my design. U4 is only
about a `host-id` that was deleted.

*Why the lock.* The temporary name is fixed. Without the lock, a second
instance could remove the first one's `.host-id.new` and create its own, still
empty. The first one's link would then publish the empty file as `host-id`,
which is never replaced. systemd does not run a oneshot twice at once, but root
can start the program by hand.

*What it costs.* `flock` needs no write access, and both service users may open
`identity/`. Either can therefore hold the lock and prevent the creation. The
effect is that of any failed creation: no ID, so the Helper refuses every
ruleset, and the next start tries again. It concerns only a host without an ID.

**Configuring a host in advance.** `/etc/surma` and everything in it may be put
in place before the first start, for example by a configuration management
tool. The program then only adds `identity/host-id`, under the three conditions
above.

- `identity/` must exist with the owner, group and mode of D2. If it is
  missing, a symlink, or has a wrong owner, group or mode, the creation fails
  and nothing is created. If it is missing, the unit fails with systemd's status
  226 before the program runs (D7, "Exit codes"); the Helper starts all the same
  and logs `host_id_unusable file=identity kind=missing errno=0` (both tested on
  systemd 249 and 255: sixth run, V5). The package
  creates the directory if it is missing, and never changes one that the tool
  has made (D2).
- A `host-id` supplied in advance is kept. It must be a different one on every
  host: the controller refuses an ID that another host has or has had.

**It is a root process.** Both services stay non-root; this program is the
one exception, accepted by the user. What limits it:

- It ends at once, reads the content of no file and has no capability.
- `ProtectSystem=strict` makes the whole file system read-only for it, and
  `ReadWritePaths=` opens only `/etc/surma/identity`. `surma.conf`,
  `agent.conf`, `helper.conf`, `failsafe.conf` and `ruleset-keys/` are
  therefore read-only for it, and one that does not exist cannot be created
  by it.
- UID 0 without a capability is still powerful: root may ask systemd or
  D-Bus over their Unix sockets to do anything, and may signal other root
  processes. `PrivateNetwork=` does not prevent the first, because these
  sockets have pathnames. The unit therefore denies every socket family and
  every socket call, and the calls that send signals. It also denies `@aio`:
  `@system-service` allows io_uring, through which a process can create and
  connect sockets without the calls that the filter denies.

*Why a directory of its own.* If `host-id` were directly in `/etc/surma`,
the program would need write access to that directory. `ReadOnlyPaths=` can
protect files that exist, but one that does not exist (`failsafe.conf` and
`helper.conf` are optional) could then be created by the program. The
directory closes this.

**Read-only `/etc`.** The unit fails and systemd reports it. The Helper
starts and refuses every ruleset. Such an image must supply
`identity/host-id` itself. A file supplied in advance is accepted if its
content is valid and its owner, group and mode are those of D2.

**When the services read it.** The Helper reads it once, at its start. The
Network Agent can outlive an administrator's repair, so it reads the file
again before every connection to the Helper and before every attempt to
enroll, and keeps no older copy (from #37 on). It reads the token again at
every attempt too. Without a usable ID it does not try to enroll and writes
nothing to `/var/lib/surma`; it tries again with the usual delays. So a
token that arrives later, followed by a restart of the Helper, is enough. If
the ID differs from the one in the Network Agent's certificate, it reports
that to the controller (`state.host_id_mismatch`) and carries on; the Helper
decides about rulesets.

**Enrollment** (interface: ADR 0007, D4 and D5, and ARCHITECTURE.md §8.4, §9.3,
§10.2 and §20.1):

- **A token gives one certificate to one key** (ADR 0006, D1; this replaces
  "a token works exactly once"). If the answer is lost, the Network Agent asks
  again with the same token, key and host ID, and gets the same certificate,
  until that certificate has been used for the first time.
  - If the token has expired by then, the administrator replaces the token
    file. Nothing has to be removed on the host, which keeps `host-id` and its
    key. The Network Agent reads the new token at its next attempt, without a
    restart. For the controller this is a re-enrollment (below) with the same
    ID and the same key. It accepts both and revokes the certificate that was
    lost.
- The Network Agent saves its key, file and directory synced, before the first
  request, and key, certificate and chain as one file in the same way before it
  first uses them. A crash therefore never leaves a used certificate without
  its key.
- The Network Agent sends the ID in `EnrollRequest`. The controller rejects
  a request whose ID is not 16 bytes or is all zero.
- The controller keeps it in its own field, `hosts.agent_host_id`, which is
  unique. `hosts.id` stays the key of the inventory record. A re-installed
  host has a new ID, and a key that other tables refer to must not change.
- The ruleset header and the certificate carry `agent_host_id`. The
  controller finds the host by the certificate's serial number.
- An ID that another host has or has had is refused.
- The Network Agent checks that the response and the certificate carry the
  ID it sent.
- **A token must name its host** where the controller does not check the
  connection's source address. Otherwise a hijacked Network Agent that
  holds an unused token of the same tenant and team could enroll under
  another host's name with its own ID, and receive that host's policy signed
  for itself. Since ADR 0006 (D2) it must also name every host that has been
  enrolled before.

**Re-enrollment.** With a valid token, the controller replaces the stored
ID, revokes the host's certificates, and compiles a new ruleset for the new
ID. Rulesets signed for the old ID are useless from then on.

**Deletion.** If `host-id` is deleted on an enrolled host:

- the connection to the controller still works; it uses the certificate;
- a running Helper is not affected, because it read the ID at its start;
- once the Helper restarts, it refuses every ruleset (`bad_host_id`). The
  table stays, but the Helper no longer holds a ruleset and does not repair
  it;
- after a reboot the host has none of Surma's rules.

No new ID is created, because `/var/lib/surma` is not empty. A new ID would
leave the host just as unprotected and hide the cause. Both services log
the missing file at error level, and the Network Agent reports it.

**Recovery.** Either:

- the administrator takes the host's ID from the controller, writes it to
  `identity/host-id` (root:surma, 0640) and restarts `surma-helper`. The
  source is the controller and not the certificate in `/var/lib/surma`,
  which the Network Agent can write; or
- the administrator enrolls the host again: stop `surma.target`, remove
  `identity/host-id` and the contents of `/var/lib/surma`, place a new
  token, and reboot (ADR 0006, D18, Full reset, which also gives the reason
  for the reboot and the smaller procedures for other cases).

The second procedure also resets a clone of a virtual machine. A clone of an
*enrolled* machine has the original's key, certificate and ID. The controller
notices it once both have connected (ADR 0006, Part 2).

**A missing or malformed `host-id` does not stop the Helper.** It runs with the
all-zero ID and refuses every ruleset. The same holds for any other fault of
`identity/` or `host-id` that does not concern permissions: a symlink, the
wrong type, too large, exchanged while it was opened, or a failed call other
than "permission denied". A host has no ID before its enrollment, so a missing
one must not be an error; and the Helper keeps repairing a failsafe table and
keeps reporting its state.

**Wrong permissions of `identity/` or `host-id` stop it** (U17): a wrong owner,
group or mode, or access denied, is exit 11. Until 2026-12-27 a wrong owner or
mode counted as unusable too, for the reason just given. For this fault the
reason is given up:

- *What is lost.* While the Helper does not run, a failsafe table stays in the
  kernel, but nobody repairs it, and nobody can ask the Helper for its state.
- *Why it is given up.* The user decided that wrong permissions end the
  program. The reasons for the exceptions do not apply here. A missing ID is
  normal before enrollment; wrong permissions never are, and only root can
  cause or repair them. The Network Agent without `agent.conf` restores the
  rules; the Helper without a usable ID refuses every ruleset, so it could not
  protect the host by running.
- *What is gained.* The administrator sees a failed service and a line with
  the path and the expected values, instead of a service that runs and
  protects nothing. An ID with a wrong owner, or one that others could write,
  was not used before either.

### D9. Saving the ruleset around SYNC_COMMIT

Under shared fate, a Network Agent that died between a commit and the
saving of the file took the Helper with it. The new Helper then held
nothing, reported generation 0, and the controller sent the ruleset again.
Now the Helper survives and reports the new generation, the controller
sends nothing, and the file would stay old until the next change. A reboot
would then restore the older ruleset.

The Network Agent therefore saves in this order:

1. finish a repair that is due (below);
2. save the ruleset and its signature as `ruleset.bin.new`;
3. send `SYNC_BEGIN` ... `SYNC_COMMIT`;
4. on `OK`, rename it to `ruleset.bin` and sync the directory. Any other
   answer leaves it in place.

*Save* means: write `ruleset.bin.tmp`, sync it, rename it, and **sync the
directory**. So a crash or a full disk never damages the file that is there,
and a file counts as saved only when a power failure cannot undo its name.
Step 3 SHALL NOT begin before the directory sync of step 2 has succeeded or
failed; without that sync, a power failure just after the commit could lose
the file that step 2 exists for. A leftover `ruleset.bin.tmp` is deleted.

If any part of step 2 fails, it reports the error and commits anyway, because
enforcement now matters more than the copy for the next boot.

**A pending ruleset** is one in `ruleset.bin.new` that is not known to be
committed: the answer was lost, or it was refused. It is kept until a
ruleset at least as new is saved as `ruleset.bin`. It is not enough that a
newer one has been committed: until that one is saved, the pending ruleset
is the newest one on the disk. A refusal does not remove the file, because
the cause may lie elsewhere and pass: the kernel was out of memory
(`APPLY_FAILED`), `host-id` was missing (`bad_host_id`), a key was not
installed yet (unknown key), or the Helper was an older version. Deleting it
would then throw away the ruleset in force, and the older one would return.

After every `GET_STATUS` the Network Agent decides (`resolve_pending`), by
the first rule that applies:

| Condition | Action |
|---|---|
| the pending file fails the checks of ADR 0004, D4 | delete |
| the Helper holds a ruleset with the pending one's digest | rename: it was committed |
| `ruleset.bin` is valid and its generation is not smaller | delete: that one was committed, and it is saved |
| the Helper holds another ruleset, older or newer | keep. A newer one is saved by the repair below, and the rule above then deletes this file |
| the Helper holds nothing, and an attempt is left | **try it first** |
| the Helper holds nothing, and no attempt is left | keep, and go on with `ruleset.bin` |

If the Helper holds an older ruleset, the controller sends the newer one
again on the next stream. After a refusal it does not do so on the same
stream (`docs/controller-recovery-design.md`, Resend), so a ruleset refused
for a passing reason can wait for as long as the stream stays open. That gap
is older than this ADR (O8).

*Try it first* means the normal `SYNC_*` sequence with the pending ruleset:

- `OK`: rename it, and go to Steady;
- `REJECTED` or `APPLY_FAILED`: keep it, report it, and go on with
  `ruleset.bin` on this connection by the table of ADR 0004, D7. If there is
  no valid `ruleset.bin` either and the table is absent or schema-outdated,
  that is `STARTUP_COMPLETE(RULESET_INVALID)`;
- the connection is lost: keep it. It is tried again on the next connection.

*Attempts.* There is one attempt per connection. After `PENDING_ATTEMPTS`
(2) connections lost while this ruleset was being sent, counted by its
digest since the Network Agent started and including the first send for the
controller, it is not tried again until the Network Agent restarts. A
ruleset that makes the Helper fail therefore cannot keep the older one from
being restored.

*Why it is tried.* The host may have rebooted, or the Helper may have
restarted, just after the kernel accepted the ruleset. The pending file is
then the ruleset in force and the only copy on the host.

*When an older policy can still return.* The Helper checks the pending
ruleset like any other, and the generation rule (spec §19) decides:

| Table | Pending ruleset | Then `ruleset.bin` |
|---|---|---|
| present, the marker records the pending ruleset | case d: accepted, changes no policy | not needed |
| present, the marker records an older generation | case c: accepted. It is newer, and the controller had sent it for this host | not needed |
| present, the marker records a newer generation | refused | refused |
| present with an outdated schema | case b: accepted unless the marker's generation is newer | not needed, or refused as well |
| absent | case a: accepted | not needed |

The last column is for the case that the pending ruleset is accepted. If it
is refused, or the attempts are used up, `ruleset.bin` follows:

- where the table is present and its marker records the pending ruleset,
  `ruleset.bin` is refused as older, and the table stays;
- **where the table is absent, or its marker records generation 0,
  `ruleset.bin` is accepted, and an older policy of this host's comes into
  force,** although a newer one may have been in force before the reboot. It
  stays until the controller is reachable or the pending ruleset succeeds at
  a later start. I accept this, because the alternative is a host with none
  of Surma's rules. The Network Agent reports it
  (`state.older_ruleset_restored`);
- if a third ruleset arrives while one is pending, it takes its place in
  `ruleset.bin.new`. If that one is refused too and the host then reboots,
  the second is lost and `ruleset.bin` follows;
- if the newest ruleset was committed but could not be saved, for example
  because the disk was full, and the host goes down before a repair
  succeeds, the newest one that was saved comes back: the pending one if
  there is one, otherwise `ruleset.bin`. The Network Agent has then reported
  the stale copy since the commit (`state.ruleset_not_saved`).

Before this ADR, a reboot between a commit and the saving of the file always
brought back the older policy. What remains is much rarer, but it is not
nothing.

**Repairing the copy.** The Network Agent keeps two rulesets in memory, apart
from each other: the one it is *sending*, and the *confirmed* one, which is
the last that was answered with `OK`. When an `OK` arrives, the sent one
becomes the confirmed one. A sent ruleset whose answer was lost becomes
confirmed only if a later `GET_STATUS` reports its digest, which proves the
commit.

As long as the Helper holds a ruleset and `ruleset.bin` does not have the
digest that `GET_STATUS` reports, the saved copy is stale. At every
`GET_STATUS` poll (30 s), and before step 2 above, the Network Agent repairs
it:

- if `ruleset.bin.new` has the reported digest, it is renamed and the
  directory synced;
- otherwise, if the confirmed ruleset has the reported digest, that one is
  saved as `ruleset.bin`;
- otherwise nothing is written. Nothing but a ruleset with exactly the
  reported digest is ever saved as `ruleset.bin`.

If a repair fails and `ruleset.bin.new` holds the reported ruleset, a new
ruleset does not overwrite it: the Network Agent skips step 2, commits, and
repairs the copy with the new one later.

The Network Agent reports a stale copy as an `AgentError` with the code
`state.ruleset_not_saved`, once until it is repaired, and logs it. If the
confirmed ruleset is no longer in memory, after a restart of the Network
Agent, it can only report it. The next ruleset repairs it.

The digest is a SHA-256, which the workspace has (`ruleset::digest`).

The pending ruleset and the repair are implemented with the code that writes
the file (#42). Reading the file again before every connection (D5) belongs
to #29.

### D10. Sandboxing and seccomp

- systemd now restricts each service by itself (D3, spec §39). The union of
  both processes' needs is gone.
- The Helper needs `accept4` for its whole life, on the listening descriptor
  only. `socket()`, `socketpair()` and `connect()` stay denied after
  initialization.
- The Network Agent still creates `AF_UNIX` sockets after initialization, to
  connect again. A seccomp filter cannot see which address it connects to,
  so what it can reach is limited by its own `/run` (D3, D6).
- The Network Agent has a second thread, its watchdog (D6). Creating further
  threads is denied after it has started. #41 needs none: the connection to the
  controller runs in the same loop (ADR 0007, D7).
- What systemd cannot do is unchanged: tighten the rules after the start,
  forbid `execve()`, or check most arguments. Whether its filters are enough
  for a first release is decided in #31 and #32, not here.

### D11. Crates and dependencies

| Crate | Content |
|---|---|
| `surma-agent-core` (exists) | everything pure: parsers, `HelperLoop`, `Client`, status texts, host-ID text |
| `surma-agent-io` (new, library) | Linux code the programs share: `Channel`, `Clock`, file checks, logging, privilege queries and their check at the start, random bytes, the path of the socket |
| `surma-helper` (new, library and binary) | the Helper: listener, `Notifier`, start, loop. `Notifier` is here and not in the shared library, so that the Network Agent does not contain it (U11) |
| `surma-agent` (exists, library and binary) | the Network Agent: connect, start, loop; later TLS and the protocol of ADR 0007 |
| `surma-host-id` (new, library and binary) | D8 |

- `surma-nlsock` and `surma-nft`'s backend are used by the Helper only.
  `surma-agent-core` uses `surma-nft` for its types.
- Each binary is built by itself (`cargo build -p <crate>`), so that
  features one of them needs are not switched on in another. A Tier 1 test
  SHALL fail if `surma-helper`'s dependency tree in `Cargo.lock` holds a
  package outside a fixed list.
- `surma-helper` and `surma-agent` SHALL NOT depend on each other, not even
  as a dev-dependency. `Cargo.lock` lists a package's normal, build and
  dev-dependencies together, so the tests that read it count all three. That
  is intended: what only a test of the privileged program needs is also
  code that runs on developers' machines, and a list with exceptions for
  tests would hide a real dependency. A test's needs are therefore no reason
  to extend the list. "Test plan" says how the two programs are tested
  together without such a dependency.
- `rustix` stays at 1.1.6 with the same checksum. Two features are added,
  approved by the user on 2026-12-23:

| Feature | Why |
|---|---|
| `std` | the listening socket is taken from `std::io::stdin()` without `unsafe`: rustix's descriptor types become std's |
| `thread` | read the capability sets, clear the inheritable and ambient sets |

- `std` also turns on rustix's `alloc` and the `std` feature of `bitflags`.
  Neither adds a package. The user's approval of 2026-12-24 includes both
  (U14). The session checked with `cargo tree -e features`, for both Linux
  targets, that no other outside feature is new. It had checked on
  2026-12-23 that `Cargo.lock` is unchanged by `std` and `thread`, that both Linux targets
  pass `cargo check`, and that `cargo deny` passes.
- Step 4 changes `surma-agent`'s own entries only. It no longer uses
  `surma-nlsock`. Its line for rustix names `event` and `std` instead of
  `event` and `process`: `connect_helper` turns rustix's descriptor into
  std's, and nothing in it asks for process data any more. Both features are
  approved and already on in the same build through `surma-agent-io`, so no
  outside package, version or feature changes.

The unit files are in `agent/packaging/systemd/`, the others in
`agent/packaging/sysusers.d/surma.conf` and
`agent/packaging/tmpfiles.d/surma.conf`, beside
`agent/packaging/modules-load.d/surma.conf`. #30 writes them, because its
tests need them; #55 puts them into the package. A Tier 1 test,
`agent/crates/surma-helper/tests/units.rs`, reads them with `include_str!` and
compares them with the texts of D2 and D3, comments and empty lines aside
("Test plan"). Whoever changes a unit changes D3, spec §4 and that test with it.

## What the relaxed rules cost

| Rule before | Now | Cost | Decision |
|---|---|---|---|
| No process of Surma's is ever root | `surma-host-id` is, once | a fault in it, or in its unit, acts as root. D8 limits it | U3 |
| If either process ends, both restart | each lives on its own | a Helper that is faulty but not frozen, and still feeds its watchdog, is no longer restarted when the Network Agent stops. A version mismatch does not heal itself | U5 |
| The start fails if no rules are settled in 30 s | the Helper reports ready at 30 s, or at the configured limit | systemd shows the service as active on an unprotected host. The status text, the log and the controller say so | U6 |
| A frozen Network Agent is ended from outside: its missing heartbeats restarted both processes | it ends itself when its loop hangs (D6) | if the whole process is stopped, or hangs before its watchdog thread runs, nothing restarts it, and until an administrator does, no updates arrive | U11 |
| The Helper inherits no listening socket | it keeps one | a hijacked Network Agent can queue connections. `accept4` stays allowed | U8 |
| The Helper feeds the watchdog only with a healthy peer | always | systemd no longer notices a Helper whose peer is missing. The Network Agent notices and reports it | U8 |
| The IPC channel is a socketpair without a name | a socket in the file system | another process can try to connect. Owner, mode, the start checks and the peer check stand against it | U1 |
| A response that fails its checks ends the process | it ends the connection | a Helper that keeps sending bad responses is not restarted; the Network Agent logs each one and reconnects | U5 |
| An active failsafe ends when the Network Agent restarts, through the reload | it stays until the Network Agent has reached the controller (now: until the controller has accepted the host, ADR 0006, D12) | the host keeps the failsafe policy longer | follows from U5. The session told the user on 2026-12-23, before the answers to Q1-Q5; the user did not object and was not asked for a decision |
| No unit may use a network namespace of its own | the two services may not; the one-time program must | none: it has no network and configures no firewall | U3 ("no network access") |
| A saved ruleset is one the Helper has accepted | one whose outcome is unknown, or that was refused, is kept and tried once per connection at a start | an attempt more. If it does not succeed and the table is absent, an older policy comes into force (D9). Before, that happened after every reboot between commit and saving | none; my design, stricter in effect |
| The controller sends its ruleset whenever the host reports an older one | after three sends in a row without an outcome it stops and alerts an operator (`docs/controller-recovery-design.md`) | a host whose connection fails three times just after a send keeps its older ruleset, or none, until an operator acts or a newer ruleset is compiled | U12 |
| Boot waits at most 30 s for Surma | up to 45 s if the Helper hangs before it is ready; up to 30 s more on a start that creates the host ID; and the limit can be configured (D6) | with the default, the network comes up later, never earlier. An administrator who configures less than 30 s accepts that it may come up earlier without rules; one who configures more accepts a longer wait | U10 |
| An error in `agent.conf` ends the start (ADR 0004, D4: exit 11) | from step 4 on, the Network Agent keeps running without the file and restores the rules (D7) | no updates and no renewal of the certificate until the file is corrected and the service restarted, and a configured failsafe is off. Only the Network Agent's log and a disconnected host at the controller show it | U13, and U17 for wrong permissions of the file; that the failsafe is off is my choice (A22), which the user accepted on 2026-12-24 |

## Threats

**Gone:**

- The Network Agent signalling the Helper, changing its limits or reading
  its `/proc` files: the users differ.
- The Network Agent holding `CAP_NET_ADMIN`, even for a moment. Its bounding
  set is empty as well.
- TLS and controller protocol code in the privileged program.
- The Network Agent changing `host-id`, which made the Helper accept
  rulesets signed for another host.
- The Network Agent flooding systemd's notify socket, or reaching any other
  socket of systemd's, D-Bus's or udev's (D6; U11).
- The Network Agent forcing a new Helper process by exiting or by closing
  the channel. I know of no other way that is left to it. The window in
  which an older ruleset is accepted (spec §56) needs a Helper process that
  has committed nothing. It is now open only from a start of the Helper to
  its first commit, which a hijacked Network Agent can delay by sending no
  ruleset. A reconnect does not open it: "this helper process has
  committed" in the generation rule (spec §19) spans connections.
- A restart loop of both processes caused by a commit longer than
  `HEARTBEAT_TIMEOUT` (spec §41).

**New:**

- A socket with a pathname. Its safety rests on root owning `/run/surma` and
  on the unit's `SocketUser=` and `SocketMode=`.
- Any process of the user `surma-agent` can try to connect, not only
  Surma's program.
- Repeated reconnects. Each gives a fresh session with the rights every
  session has. One accept per 100 ms bounds the cost. The state that could
  leak from one session to the next is the point to test and to fuzz.
- The two services can be stopped, disabled, configured or upgraded apart.
- Users and capabilities come from the unit files. The start checks (D7)
  turn a wrong unit into a refused start.

**Unchanged:**

- A hijacked Network Agent can withhold updates, enter the failsafe, report
  a false status, and restore an older ruleset for this host in the window
  above.
- **The notify flood from elsewhere.** Every local program outside Surma, and
  a hijacked Helper, can still flood systemd's notify socket (D6). In the
  test systemd then stopped answering for the whole host. No service can be
  started, stopped or restarted while it lasts. A Helper whose `READY=1`
  fails for 5 s ends its start (ADR 0004, D5), and one whose `WATCHDOG=1`
  fails for 30 s is restarted once systemd gets to it: without the 100 ms
  retry that happened at the end of a flood of 50 s, with the retry it did
  not (G5). A new Helper process holds no ruleset. The kernel's rules stay.
- Root, the kernel and a compromised controller are outside what this
  protects.

## Alternatives rejected

- **`fork()` and a socketpair** (the spec until now): needs `unsafe`, one
  user for both, and keeps the capability window.
- **One service that starts the second process by executing itself again**
  (passing the socket as standard input): no `unsafe`, and no pathname. I
  recommended this one first. It keeps one user for both processes, so
  signals and resource limits stay possible, and the Network Agent starts
  with the ambient capability. The user chose two services.
- **Shared fate between two services:** simpler to reason about, and a
  version mismatch heals itself. But the Helper loses its ruleset whenever
  the Network Agent fails, a hijacked Network Agent can force a new Helper,
  and a slow commit can restart both again and again.
- **D-Bus:** a third process between the two that must be trusted, a general
  message format to parse in the privileged process, and a bus that is not
  running when the Helper must restore the rules at early boot.
- **A TCP or UDP socket on the loopback interface:** every local user can
  connect, the kernel does not say who the peer is, and Surma would have to
  authenticate its own two halves. The Helper would also need an Internet
  socket family.
- **An abstract Unix socket:** it has no owner and no mode, and any process
  may take the name first.
- **The Helper binds the socket itself:** it would need a directory it can
  write and `bind()`, and the user asked that systemd secures both.
- **The newest connection replaces the present one:** any process of the
  Network Agent's user could then keep pushing out the real one.
- **A build identifier in `HELLO`:** every rebuild would be a mismatch.
- **`host-id` from `/etc/machine-id`:** no program is needed, but other
  tools may change that file, and the host would then silently have another
  identity.
- **`host-id` created by a shell command:** no program of Surma's as root,
  but a shell is, and the atomic write is harder to get right and to test.
- **`host-id` directly in `/etc/surma`:** see D8.
- **The Network Agent notifies systemd about itself** (`Type=notify`,
  `WatchdogSec=`), as the user approved in U8: it needs the notify socket,
  through which a hijacked Network Agent can stop systemd (D6).
- **`InaccessiblePaths=` on systemd's sockets,** the variant that was tested:
  it works, but it left the sockets of uuidd, snapd, systemd-resolved and
  others open, and every new one in `/run` would have to be added.
- **The Network Agent's heartbeat to the Helper as its watchdog:** the Helper
  cannot restart another service, and should not be able to.
- **`host-id` chosen by the controller and written by the Network Agent**
  (ARCHITECTURE.md until now): the weakness of spec §56.

## Public interfaces for coder and test-author

The minimal interface the tests may rely on, in the form of ADR 0004's. All
crates keep `#![forbid(unsafe_code)]` and `[lints] workspace = true`. What
is not listed stays as in ADR 0004.

### `surma-ipc`

```rust
impl Machine {
    /// The connection has ended (D5). Discards the staged ruleset, sets the
    /// session ID to all zero and the last request ID to 0, and returns to
    /// NO_SESSION. Keeps the committed ruleset and whether a
    /// STARTUP_COMPLETE was accepted. Calls nothing on any backend. Calling
    /// it again changes nothing.
    pub fn disconnect(&mut self);
}
```

`record_capacity()` is unchanged by it.

### `surma-agent-core`

```rust
pub const BOOT_WAIT_DEFAULT: Millis = Millis(30_000);
pub const BOOT_WAIT_MIN_SECONDS: u32 = 10;
pub const BOOT_WAIT_MAX_SECONDS: u32 = 300;
/// Unit's TimeoutStartSec= (45 s) less BOOT_WAIT_DEFAULT.
pub const START_MARGIN: Millis = Millis(15_000);
pub const EXTEND_RETRY_INTERVAL: Millis = Millis(100);
pub const ACCEPT_INTERVAL: Millis = Millis(100);
pub const ACCEPT_RETRY: Millis = Millis(1_000);
pub const RECONNECT_INTERVAL: Millis = Millis(1_000);
pub const VERSION_RETRY_INTERVAL: Millis = Millis(60_000);
pub const WATCHDOG_RETRY_INTERVAL: Millis = Millis(100);
pub const STATUS_INTERVAL: Millis = Millis(1_000);
pub const PENDING_ATTEMPTS: u8 = 2;                                    // #42

#[repr(u8)]
pub enum Exit { Usage = 2, NotLinux = 3, Environment = 10, Configuration = 11,
    KernelInit = 12, IpcSetup = 13, HostIdFailed = 14, ListenerFailed = 24,
    BackendFatal = 30, ReadyFailed = 31, PollInvariant = 32 }
// ListenerFailed came in step 3 of "Implementation steps", 20-23 went in step
// 4b, and HostIdFailed came in step 5.

// ---- D2, D7: the three configuration files ------------------------------
pub const SURMA_CONF_KEYS: &[(&str, &[&str])] = &[
    ("controller", &["stream_port", "enrollment_port", "addresses"]),
];
pub const AGENT_CONF_KEYS: &[(&str, &[&str])] = &[
    ("controller", &["endpoint", "ca_cert"]),
    ("bootstrap", &["token_file"]),
    ("security", &["landlock_required"]),
    ("timers", &["heartbeat_interval", "status_poll_interval", "failsafe_timeout",
        "reconnect_max_backoff"]),
    ("logging", &["level"]),
];
pub const HELPER_CONF_KEYS: &[(&str, &[&str])] = &[
    ("timers", &["boot_wait_limit"]),
    ("security", &["landlock_required"]),
];
/// What parse_agent_conf of ADR 0004 gave: the three keys, all required.
pub fn parse_surma_conf(text: &[u8]) -> Result<ControllerConfig, ParseError>;
/// The Network Agent's settings. No field yet: #31, #37 and #41 add them with
/// their checks, and this function's signature stays.
/// Clone, Debug, PartialEq, Eq.
pub struct AgentConfig {}
/// The whole file is checked. MissingSection without [controller], MissingKey
/// without endpoint; every value is accepted.
pub fn parse_agent_conf(text: &[u8]) -> Result<AgentConfig, ParseError>;
/// Default: BOOT_WAIT_DEFAULT. Clone, Copy, Debug, PartialEq, Eq, Default.
pub struct HelperConfig { pub boot_wait_limit: Millis }
/// No section and no key is required.
pub fn parse_helper_conf(text: &[u8]) -> Result<HelperConfig, ParseError>;
// ParseErrorKind gains BadBootWaitLimit, on the line of the pair.
// HelperInputs gains, after `controller`:
//     /// `None`: no helper.conf; the defaults apply.
//     pub helper: Option<HelperConfig>,

// ---- D7 privileges: what the I/O crate read, judged here ---------------
pub struct Privileges {              // each set is a bit mask by capability number
    pub uid: u32, pub euid: u32, pub gid: u32, pub egid: u32,
    /// The supplementary groups, as the kernel gives them.
    pub groups: alloc::vec::Vec<u32>,
    pub no_new_privs: bool,
    pub effective: u64, pub permitted: u64, pub inheritable: u64,
    pub ambient: u64, pub bounding: u64,
}                                    // Clone, Debug, PartialEq, Eq; not Copy
impl Privileges {                    // all three: the user and the groups of D7 too
    /// Before the Helper clears its sets: inheritable and ambient ignored.
    pub fn helper_start_ok(&self) -> bool;
    /// After: inheritable and ambient empty as well.
    pub fn helper_ok(&self) -> bool;
    pub fn agent_ok(&self) -> bool;
    /// The one supplementary group other than the GID, however often it is listed;
    /// None if there is none or more than one.
    pub fn shared_gid(&self) -> Option<u32>;
}   // the three above now need exactly one other group (U17, A27)

// ---- D6 ---------------------------------------------------------------
pub enum ServiceStatus { UnprotectedNoHostId, Unprotected, NoHostId, Failsafe,
    NotHeld, AgentVersion, WaitingForAgent, AgentConnected }   // D6's order. Copy
pub enum Peer { None, OtherVersion, Connected }                         // Copy
pub fn helper_status(host_id: bool, status: &ipc::Status, peer: Peer)
    -> ServiceStatus;
pub enum Notice { Ready, ExtendStart(Millis), Watchdog, Status(ServiceStatus) } // Copy
impl Notice {
    /// b"STATUS=..." as in D6; ExtendStart: b"EXTEND_TIMEOUT_USEC=" and the
    /// time in microseconds, decimal. Only the latter is allocated.
    pub fn datagram(self) -> alloc::borrow::Cow<'static, [u8]>;
}
impl NoticeLog {
    /// Ready: as in ADR 0004. ExtendStart(_), Watchdog, Status(_): Some(4) for the first
    /// failure since the last `sent` of that kind, whatever the errno and
    /// the text; None for later ones.
    pub fn priority(&mut self, notice: Notice, errno: u16) -> Option<u8>;
    pub fn sent(&mut self, notice: Notice);
}

// ---- D5 ---------------------------------------------------------------
pub enum Disconnect { Closed, RecvFailed(u16), SendFailed(u16), Silent } // Copy

impl<B: HelperBackend> HelperLoop<B> {
    /// Starts in LISTENING. `started`: when the process started.
    /// `boot_wait_limit`: from HelperInputs.helper, or its default.
    pub fn new(machine: ipc::Machine, backend: B, host_id: bool, started: Millis,
        boot_wait_limit: Millis) -> Self;
    pub fn is_connected(&self) -> bool;
    /// Not connected, and the last accept is long enough ago. The caller polls
    /// the listening socket, and calls Listener::accept, only while this is
    /// true.
    pub fn may_accept(&self, now: Millis) -> bool;
    pub fn accepted(&mut self, now: Millis);       // CONNECTED; the timer starts
    pub fn refused(&mut self, now: Millis);        // next accept after ACCEPT_INTERVAL
    pub fn accept_failed(&mut self, now: Millis);  // next accept after ACCEPT_RETRY
    pub fn pass(&mut self, io: &mut dyn HelperIo, events_ready: bool) -> Result<(), Exit>;
    /// Some: the connection has ended, Machine::disconnect() was called,
    /// and the caller closes the descriptor.
    pub fn message(&mut self, io: &mut dyn HelperIo) -> Result<Option<Disconnect>, Exit>;
    pub fn turn(&mut self, io: &mut dyn HelperIo, events_ready: bool)
        -> Result<Option<Disconnect>, Exit>;
    /// Some(protected) exactly once, after `message` first found the boot
    /// wait limit passed while none of the three cases of D6 held.
    /// `protected` is the backend's status at that moment. The program calls
    /// this after every turn, also one that returned Err, and logs
    /// boot_wait_limit_reached.
    pub fn take_limit_reached(&mut self) -> Option<bool>;
    pub fn wake_at(&self, now: Millis) -> Millis;
}

pub enum Lost { Closed, RecvFailed(u16), SendFailed(u16), NoAnswer,
    BadResponse, Version }                                              // Copy
impl Lost { pub const fn retry_after(self) -> Millis; }
/// What the Helper reported in the last GET_STATUS.
pub struct Held { pub generation: u64, pub digest: [u8; 32], pub failsafe_active: bool }
/// One Client is one connection. The caller reads `saved` from disk just
/// before it (D5); a Client is never reused.
impl Client {
    pub fn turn(&mut self, io: &mut dyn ChannelIo) -> Result<(), Lost>;
    pub fn held(&self) -> Option<Held>;            // None before the first answer
}

pub const BEAT_INTERVAL: Millis = Millis(10_000);
pub const HUNG_TICKS: u32 = 30;                        // one tick per second

/// The judgement of the Network Agent's watchdog thread (D6). Pure.
pub struct HangCheck { /* private */ }
impl HangCheck {
    pub fn new(beat: u32) -> Self;
    /// Called once per second with the loop's counter. True: the counter has
    /// had the same value for HUNG_TICKS calls in a row, the first call that
    /// saw it unchanged included. A changed value starts the count again.
    pub fn tick(&mut self, beat: u32) -> bool;
}

/// The Network Agent's own schedule: reconnecting and waking. Pure, like
/// HelperLoop.
pub struct AgentLoop { /* private */ }
impl AgentLoop {
    pub fn new(now: Millis) -> Self;               // not connected; may connect at once
    pub fn may_connect(&self, now: Millis) -> bool;
    pub fn connect_failed(&mut self, now: Millis); // next after RECONNECT_INTERVAL
    pub fn connected(&mut self, client: Client);
    pub fn client(&self) -> Option<&Client>;
    pub fn client_mut(&mut self) -> Option<&mut Client>;
    /// Some: the connection has ended, the Client is dropped, may_connect is
    /// false for Lost::retry_after(), and the caller closes the descriptor.
    /// The answers not yet taken from the Client are kept for take_answer.
    pub fn turn(&mut self, io: &mut dyn ChannelIo) -> Option<Lost>;
    /// The oldest answer not yet taken (ADR 0004, D7), also after the turn
    /// that ended the connection. The program calls this until it returns None
    /// after every turn, also one that returned Some, and before it logs
    /// connection_ended or helper_version_mismatch.
    pub fn take_answer(&mut self) -> Option<Answer>;
    /// Never later than `now` + BEAT_INTERVAL.
    pub fn wake_at(&self, now: Millis) -> Millis;
}

pub const CONNECT_LOG_INTERVAL: Millis = Millis(60_000);
pub enum ConnectFailure { Io(u16), WrongPeer(u32) }                     // Copy
/// Which failed connects are logged (D4). Pure.
pub struct ConnectLog { /* private */ }
impl ConnectLog {
    pub fn new() -> Self;
    /// The log level if this failure is to be logged now: Some(4) for Io,
    /// Some(3) for WrongPeer. The two kinds are counted apart.
    pub fn failed(&mut self, failure: ConnectFailure, now: Millis) -> Option<u8>;
    /// A connection was made: the next failure of either kind is logged.
    pub fn connected(&mut self);
}
impl Default for ConnectLog {}                         // the same as new()

/// How long a loop's poll may wait: `wake` - `now`, or Millis(0) if `wake` is
/// not later than `now`. Both services use it.
pub fn poll_timeout(wake: Millis, now: Millis) -> Millis;

// ---- D9 (#42) -----------------------------------------------------------
pub struct RulesetId { pub generation: u64, pub digest: [u8; 32] }      // Copy
impl SavedRuleset { pub fn id(&self) -> RulesetId; }
pub enum PendingAction { Rename, Delete, Try, Keep }
/// D9's table, for a valid pending file. `saved`: a valid ruleset.bin.
/// Delete only if `saved` has a generation that is not smaller; never
/// because of what `held` reports. `attempt_left`: not yet tried on this connection, and fewer than
/// PENDING_ATTEMPTS connections lost with it.
pub fn resolve_pending(pending: &RulesetId, saved: Option<&RulesetId>, held: &Held,
    attempt_left: bool) -> PendingAction;
pub enum Repair { None, RenamePending, WriteConfirmed, Impossible }
/// D9, Repairing the copy. None: the Helper holds nothing, or ruleset.bin
/// has the reported digest. Only digests equal to held.digest are chosen.
pub fn repair(saved: Option<&RulesetId>, pending: Option<&RulesetId>,
    confirmed: Option<&RulesetId>, held: &Held) -> Repair;
// #42 also gives Client the pending ruleset and a way to hand the file work
// to the caller; its brief fixes that interface.

// ---- D8 ---------------------------------------------------------------
pub fn host_id_from_random(random: [u8; 16]) -> [u8; 16];  // version 4, RFC 9562
pub fn host_id_text(id: &[u8; 16]) -> [u8; 37];            // with the LF
```

Behaviour per call:

*`HelperLoop::message`.* R is the readiness step of ADR 0004, D5.

- It does, in this order:
  1. R;
  2. if connected: one receive, the handling of the message, the response,
     the restart of the heartbeat timer, and R;
  3. the heartbeat, if connected;
  4. the boot wait limit, then R;
  5. `ExtendStart`;
  6. the watchdog;
  7. the status text.
- While not connected, it calls neither `io.recv` nor `io.send`. The other
  steps are the same.
- When the connection ends (receive, send or heartbeat), it calls
  `Machine::disconnect()` at once, allows the next accept after
  `ACCEPT_INTERVAL`, does the remaining steps as not connected, and returns
  `Ok(Some(reason))` last. An `Err` of a later step wins. If there were more
  reasons than one, the first is returned.
- If the backend is fatal after a message was handled, it returns
  `Err(BackendFatal)` at once, with no response and no notice.
- If the response cannot be sent, the heartbeat timer does not restart. The R
  after the boot wait limit runs in every call, so readiness gained by that
  message is reported in the same call.
- A received length beyond the buffer is `RecvFailed(90)`, and an impossible
  response length `SendFailed(90)` (90 is `EMSGSIZE`).
- `ReadyFailed` for a full notify socket stays as in ADR 0004, D5.

*Readiness and the boot wait limit.*

- The three cases of D6 are judged where ADR 0004, D5 judges readiness. The
  limit is judged only in `message`, and only while `Ready` has not been
  sent, the backend is not ready and the limit has not been recorded. It has
  passed when `now` >= `started` + `boot_wait_limit`.
- What `take_limit_reached` gives is recorded before `Ready` is tried, so the
  line is logged even if `Ready` fails or there is no notify socket. From
  then on R treats the backend as ready.

*Notices.* One for which `notify` returned `Ok` counts as sent.

- `ExtendStart` is attempted only in `message`. It is due from the first call
  on, if `boot_wait_limit` is above `BOOT_WAIT_DEFAULT`, neither it nor
  `Ready` has been sent, and its value, `started` + `boot_wait_limit` +
  `START_MARGIN` - `now`, is positive. After a failure, whatever the errno,
  it is tried again after `EXTEND_RETRY_INTERVAL`, with the value of that
  moment. It never causes an `Err`.
- The first `Watchdog` is due at `started`. After one that failed with
  `EAGAIN` (11), the next is due after `WATCHDOG_RETRY_INTERVAL`; after
  success or any other error, after `WATCHDOG_INTERVAL`.
- The status text is computed once per `message`, from `Backend::status()`.
  It is sent if it differs from the text last sent successfully and
  `STATUS_INTERVAL` has passed since the last attempt, sent or failed. The
  first is due at once. Neither `Watchdog` nor `Status` ever causes an `Err`.
- The loop does not check for a fatal backend after its own calls of
  `Backend::status()`.

*Accepting.*

- `may_accept` is true while not connected and once the time of the next
  accept has come, which is `started` at first. `accepted` starts the
  heartbeat timer at its `now`. None of `accepted`, `refused` and
  `accept_failed` touches the `Machine`.
- `HelperLoop` passes `Peer::OtherVersion` to `helper_status` from the end of
  a connection on which it answered `BAD_VERSION` and no session was ever
  established, until the next `accepted`. `refused` and `accept_failed` do
  not end it.

*`HelperLoop::wake_at`* is the earliest of:

- the heartbeat deadline, only if connected;
- the next watchdog;
- the next permitted attempt of the status text, only if the text computed
  last differs from the one last sent, or if none has been computed since
  `new` or `accepted`;
- the backend's deadline;
- `started` + `boot_wait_limit`, only while the limit would be judged (above);
- while a retry of `Ready` is pending, its limit of 5 s (ADR 0004, D5), and
  its time only if `Ready` may be sent: the backend is ready, or the boot
  wait limit has been recorded. Otherwise R would not act on that time;
- the next attempt of `ExtendStart`, only if one is due at `now`;
- while not connected, the next accept, only if later than `now`.

After a `message` at `now` that returned `Ok`, `wake_at(now)` is thus later
than `now`, unless the backend's own deadline has come. A time on which no
step acts would make every `poll` return at once, and the loop would spin.

*`Client`.*

- A response is `Lost::Version` if it has a first byte and that is not
  `PROTOCOL_VERSION`, or if it has a byte 30, the status, and that is
  `BAD_VERSION`. This is judged before every other check, those of the
  transport and of an outstanding request included. It records no answer,
  because only a response that passed the checks is recorded (ADR 0004, D7).
  `helper_version_mismatch` reports it.
- A response that is missing for `HEARTBEAT_TIMEOUT` is `NoAnswer`. End of
  file is `Closed`. Receive and send errors carry their errno; a received
  length beyond the buffer is `RecvFailed(90)`. Everything else that was
  `ClientResponse` in ADR 0004 is `BadResponse`.
- `held` is set by every `GET_STATUS` response that passed the checks. A
  later commit does not change it.
- With `active_generation` not 0, the phase after `Status` is `Steady`,
  whatever the table's state and the saved ruleset are. From then on only
  `PING` is sent.

*`AgentLoop`.*

- `turn` calls `Client::turn` if connected, and nothing otherwise. When the
  connection ends, it keeps the answers not yet taken (at most two), drops
  the `Client`, and allows the next connect at `io.now()` +
  `Lost::retry_after()`.
- `take_answer` gives the present `Client`'s answers while connected, and
  after the end of a connection those that were kept, oldest first.
  `connected` discards any that are left. An answer never delays or prevents
  a reconnect.
- `wake_at` is the earlier of `now` + `BEAT_INTERVAL` and either
  `Client::wake_at`, if connected, or the next connect. It may lie in the
  past.

*`HangCheck`.*

- `new(beat)` counts as the look that saw `beat` first. After it, 29 calls of
  `tick` with the same value return false and the 30th returns true. A call
  with another value returns false, and the 30 are counted from that value.
- Any other value is a change, a smaller one included, so a counter that
  wraps around is one that moves.

*`ConnectLog`.* For each of the two kinds it keeps the value last logged, that
is the errno or the UID, and when.

- `failed` gives a level if nothing of that kind has been logged since `new`
  or the last `connected`, if the value differs from the one last logged, or
  if `now` is at least `CONNECT_LOG_INTERVAL` after the time it was logged.
  Only then are the value and the time recorded.
- Two errnos in turn are therefore logged every time.
- A failure of one kind changes nothing for the other.

*Removed.*

- `combined_step`, the exits 20 to 23 and `poll_timeout`'s client argument, all
  of ADR 0004, no longer exist (step 4b of "Implementation steps").

### `surma-agent-io` (Linux only, except part of `log`)

The module `log` with `line`, `exit` and the three constants exists on every
operating system. Everything else is Linux only. `Channel`,
`Clock`, `Paths`, `Owners`, `InputFile`, `InputErrorKind`, `InputError`,
`OPEN_FLAGS` and `open_for_reading` moved here from `surma-agent` unchanged.
Since U17, `Owners`, `InputFile` and `InputErrorKind` differ (below).
`channel_pair` of ADR 0004 no longer exists (step 4b): a service has only one
end of a connection.
`Notifier` moves to `surma-helper`. Changed or new:

```rust
pub mod log {
    pub const ERROR: u8 = 3;
    pub const WARNING: u8 = 4;
    pub const NOTICE: u8 = 5;
    pub fn line(priority: u8, args: std::fmt::Arguments<'_>);
    pub fn exit(exit: surma_agent_core::Exit);
    // Linux only:
    pub fn failure(event: &str, errno: u16);
    pub fn refusal(event: &str, kind: &dyn std::fmt::Debug);
    pub fn input_error(error: &crate::InputError);
    pub fn unusable(priority: u8, event: &str, error: &crate::InputError);
}
/// The errno as a positive number, or 0 if it does not fit.
pub fn errno(error: rustix::io::Errno) -> u16;
pub fn random_bytes() -> Result<[u8; 16], u16>;              // blocking, EINTR retried
impl InputErrorKind {
    /// Missing for a path that does not exist, otherwise Io with the errno.
    pub fn from_io(error: &std::io::Error) -> InputErrorKind;
}
/// The file checks of ADR 0004, D4 (type, owner, group, mode, inode, limit) for
/// one directory or file, with what `owners` requires of `file` (below). `file`
/// is also what the error names.
pub fn check_directory(path: &Path, owners: &Owners, file: InputFile) -> Result<(), InputError>;
pub fn read_checked(path: &Path, owners: &Owners, limit: usize, file: InputFile) -> Result<Vec<u8>, InputError>;

// With surma-helper, which is the first to use them. Channel::new needs the
// rustix feature `std`, the two capability functions need `thread`, and
// `wait` needs only `event`:
impl Channel { pub fn new(socket: std::os::fd::OwnedFd) -> Channel; }
/// Of the calling thread. The bounding and ambient sets are asked for one
/// capability at a time, from 0 to 63. EINVAL ends the search only at a number
/// above 40, the last capability of Linux 5.15; below that it is an error.
pub fn privileges() -> Result<surma_agent_core::Privileges, u16>;
/// Of the calling thread. Changes no other set.
pub fn clear_inheritable_and_ambient() -> Result<(), u16>;
/// D7, the PID namespace: whether the parent process has a number in this
/// process's PID namespace (getppid() is not 0). Used by both services.
pub fn parent_is_visible() -> bool;
/// D7: makes the process non-dumpable and reads the setting back. Used by all
/// three programs, before they read any file. An unexpected value is EPERM.
pub fn disable_core_dumps() -> Result<(), u16>;
/// identity/ and host-id below Paths.config_dir, with the owner, group and mode
/// that Owners::required gives. Both services use it: the Helper once at its
/// start, the Network Agent (from #37 on) before every connection and every
/// attempt to enroll.
pub fn read_host_id(paths: &Paths, owners: &Owners) -> Result<[u8; 16], InputError>;
/// One poll. Ok(false): interrupted, the caller starts its turn again. A
/// failure or an invalid descriptor is logged and is Exit::PollInvariant.
pub fn wait(fds: &mut [rustix::event::PollFd<'_>], timeout: surma_nft::Millis)
    -> Result<bool, surma_agent_core::Exit>;
// InputFile gains IdentityDir (label `identity`).

// In step 4a of "Implementation steps", moved here from surma-helper, so that
// both services have one definition of each:
/// Where systemd binds the Helper's socket (D4).
pub const SOCKET_PATH: &str = "/run/surma/helper.sock";
/// D7 step 2: reads the privileges and judges them with `ok`, which is one of
/// the methods of Privileges. Err: Exit::Environment, after the line
/// privileges_unreadable or privileges_unexpected was written, also if `ok` is
/// satisfied but shared_gid() is None. (Until U17: Ok was the UID.)
pub fn check_privileges(ok: fn(&Privileges) -> bool) -> Result<ServiceIds, Exit>;

// Earlier, in step 2a of "Implementation steps": InputFile gains SurmaConf
// (label `surma.conf`) and HelperConf (label `helper.conf`); AgentConf (label
// `agent.conf`) stays. The module log gains, Linux only:
//     /// <5>config_defaults file=<label>
//     pub fn config_defaults(file: crate::InputFile);

// U17: owner, group and mode (D2).
pub struct ServiceIds { pub uid: u32, pub gid: u32, pub shared_gid: u32 }
/// The real GID of the process.
pub fn own_gid() -> u32;

pub struct Owners { pub config_uid: u32, pub state_uid: u32, pub own_gid: u32, pub shared_gid: u32 }
impl Owners { pub fn required(&self, file: InputFile) -> Required; }

/// mode is st_mode & 0o7777.
pub struct Access { pub uid: u32, pub gid: u32, pub mode: u32 }
/// gid None: not checked. Every bit of mode must be in max_mode, and every
/// bit of min_mode must be in mode.
pub struct Required { pub uid: u32, pub gid: Option<u32>, pub max_mode: u32, pub min_mode: u32 }
pub struct WrongAccess { pub found: Access, pub required: Required }

// InputErrorKind: Owner(WrongAccess), Group(WrongAccess) (new), Mode(WrongAccess).
// Checked in this order; the first that fails is reported.
impl InputErrorKind {
    /// Owner, Group, Mode, or Io with errno 13 (EACCES).
    pub fn is_access_fault(&self) -> bool;
}
// InputFile::Key becomes Key(Option<u8>): None if the entry's name is not a
// key name, otherwise the key's ID. The label stays `ruleset-keys/entry`.
```

`ServiceIds`, `Access`, `Required` and `WrongAccess` derive `Clone, Copy,
Debug, PartialEq, Eq`. `Owners::required` gives:

| `InputFile` | uid | gid | max_mode | min_mode |
|---|---|---|---|---|
| `ConfigDir`, `IdentityDir` | `config_uid` | `shared_gid` | 0750 | 0010 |
| `SurmaConf`, `HostId` | `config_uid` | `shared_gid` | 0640 | 0040 |
| `KeysDir` | `config_uid` | `own_gid` | 0750 | 0050 |
| `AgentConf`, `HelperConf`, `FailsafeConf`, `Key` | `config_uid` | `own_gid` | 0640 | 0040 |
| `StateDir`, `SavedRuleset` | `state_uid` | None | 7755 | 0 |

- The last row is the check that these two had before U17: no group, and no
  mode but one that group or others can write is refused. It is wider than the
  0700 and 0600 of D2.
- The files are checked by `lstat` before the open and by `fstat` after it, as
  before.
- `log::input_error` writes `wrong_permissions` (D7) directly before its own
  line for `Owner`, `Group` and `Mode`, and for no other kind. It leaves it out
  if the file is `StateDir`, `SavedRuleset` or `Key(None)`, or if
  `required.gid` is `None`. `log::unusable` never writes it.
- `own_gid` uses rustix's `getgid`, whose feature is already on.

### `surma-helper` (Linux only, except `run`)

```rust
/// Moved here from surma-agent, unchanged (ADR 0004, D8).
pub struct Notifier { /* private */ }
pub fn run() -> u8;
/// From step 4a on, surma-agent-io's.
pub use surma_agent_io::SOCKET_PATH;

/// Moved here from surma-agent, same signature and order of checks (D7 step 5),
/// with identity/ and host-id in place of /var/lib/surma. The Option is
/// Some exactly when `host_id` is None: why. An error of read_host_id for which
/// is_access_fault() is true is this function's error instead (U17). In
/// production, Owners.state_uid is the owner of the socket file.
pub fn read_helper_inputs(paths: &Paths, owners: &Owners)
    -> Result<(surma_agent_core::HelperInputs, Option<InputError>), InputError>;

pub struct Listener { /* private */ }
pub enum ListenerError { NotSocket, WrongDomain, WrongType, NotListening,
    WrongName, Io { errno: u16 } }
impl Listener {
    /// The checks of D4 on the descriptor, in the order of the variants; then
    /// makes it non-blocking.
    pub fn new(socket: std::os::fd::OwnedFd, name: &std::path::Path)
        -> Result<Listener, ListenerError>;
    /// A duplicate of standard input, close-on-exec, checked with SOCKET_PATH.
    pub fn from_stdin() -> Result<Listener, ListenerError>;
    /// One accept. The UID is judged before the hang-up. Err: every errno but
    /// EAGAIN, EINTR and ECONNABORTED, which are Nothing. A connection that
    /// could not be checked is closed, logged here (connection_unchecked) and
    /// Nothing too.
    pub fn accept(&self, agent_uid: u32) -> Result<Accepted, u16>;
}
impl std::os::fd::AsFd for Listener {}                       // for poll
pub enum Accepted { Peer(surma_agent_io::Channel), Nothing, WrongUid { uid: u32 }, HungUp }
// After Nothing, WrongUid and HungUp the loop calls HelperLoop::refused.

pub enum SocketFileError { Missing, NotDirectory, NotSocket, Owner, Mode, Io { errno: u16 } }
/// The file checks of D4: the owner of the socket, which is the Network
/// Agent's UID. `dir_uid` is 0 in production. First the directory: type,
/// owner, mode; then the file: type, mode, owner. Nothing follows a symlink.
pub fn socket_owner(path: &std::path::Path, dir_uid: u32, own_uid: u32)
    -> Result<u32, SocketFileError>;
/// D7 steps 6 and 8 (and step 7 from #31 and #32 on), after all checks and
/// inputs. Returns only when the process must end. The program calls it with
/// Listener::from_stdin(), the socket file's owner and the production inputs;
/// tests call it with a socket they made. No argument, variable or file of
/// the program skips the checks before it.
/// `clock` was created at the start of `run`, so `started` is Millis(0).
pub fn serve(listener: Listener, agent_uid: u32,
    inputs: surma_agent_core::HelperInputs,
    notify: &surma_agent_core::NotifyTarget,
    clock: surma_agent_io::Clock) -> surma_agent_core::Exit;
```

### `surma-agent` (Linux only, except `run`)

```rust
pub fn run() -> u8;
// The types of surma-agent-io that these signatures use, re-exported:
pub use surma_agent_io::{Channel, Clock, InputError, InputErrorKind, InputFile,
    Owners, Paths};

/// Clone, Copy, Debug, PartialEq, Eq.
pub enum ConnectError { WrongPeer { uid: u32 }, Io { errno: u16 } }
/// D4. One attempt with a new non-blocking, close-on-exec SOCK_SEQPACKET
/// socket; it never waits. Then SO_PEERCRED: another UID than `listener_uid`
/// is WrongPeer, and the socket is closed with nothing sent on it. Any call
/// that fails is Io with its errno. `listener_uid` is 0 in production.
/// The caller has seen parent_is_visible() give true (D7).
pub fn connect_helper(path: &std::path::Path, listener_uid: u32)
    -> Result<Channel, ConnectError>;

/// agent.conf below Paths.config_dir, which the caller has checked: checked,
/// read and parsed as a whole. A missing file is InputErrorKind::Missing; wrong
/// permissions are an error like any other here (U17).
pub fn read_agent_conf(paths: &Paths, owners: &Owners)
    -> Result<surma_agent_core::AgentConfig, InputError>;
pub struct AgentInputs {
    pub controller: surma_agent_core::ControllerConfig,
    /// Err: why agent.conf is unusable. The Network Agent then restores the
    /// rules and does not contact the controller (D7).
    pub settings: Result<surma_agent_core::AgentConfig, InputError>,
}
/// D7 step 3: /etc/surma and surma.conf, whose failures are the error, then
/// read_agent_conf. It opens no other file, neither the Helper's nor one in
/// /var/lib/surma. It logs nothing. #37 extends the result with the Network
/// Agent's other files.
pub fn read_agent_inputs(paths: &Paths, owners: &Owners)
    -> Result<AgentInputs, InputError>;
/// Stays here, unchanged (ADR 0004). Called before every connect, also one
/// that then fails. Owners.state_uid is the Network Agent's own UID.
pub fn read_saved_ruleset(paths: &Paths, owners: &Owners)
    -> (surma_agent_core::Saved, Option<InputError>);
/// Stays here. Draws again if the result is all zero (D7), so it never
/// returns an ID that Client::new refuses.
pub fn session_id() -> Result<[u8; 16], u16>;
/// D6: starts the thread that calls HangCheck::tick with `beat` every second
/// and `on_hang` once it returns true; the thread then ends. Production passes
/// a function that calls std::process::abort; a test passes something it can
/// observe. Err: the thread could not be started.
pub fn start_watchdog(beat: std::sync::Arc<std::sync::atomic::AtomicU32>,
    on_hang: fn()) -> std::io::Result<()>;
/// D7 step 5, repeated for every connection. Returns only when the process
/// must end: PollInvariant, or IpcSetup if no session ID can be drawn.
/// `beat` is counted up at every turn (D6). Production passes SOCKET_PATH, 0
/// and the production paths; tests pass their own. No argument, variable or
/// file of the program skips the checks before it.
pub fn serve(socket: &std::path::Path, listener_uid: u32, paths: &Paths,
    owners: &Owners, beat: &std::sync::atomic::AtomicU32,
    clock: Clock) -> surma_agent_core::Exit;
```

*One turn of `serve`,* in this order:

1. Count up `beat`.
2. If `AgentLoop::may_connect`: read the saved ruleset and log its outcome if
   it is due (D7); draw a session ID, or end with 13; `connect_helper`.
   - Success: `Client::new` with what was just read, `AgentLoop::connected`,
     `ConnectLog::connected`, the line `connected`.
   - Failure: `AgentLoop::connect_failed`, and the line `connect_failed` or
     `wrong_listener` if `ConnectLog` gives a level.
3. `poll` on the connection, or on nothing if there is none, until
   `AgentLoop::wake_at`. If it was interrupted, the next turn begins.
4. `AgentLoop::turn`. A failed receive or send writes `channel_failed`.
5. One `answer` line for each answer that `take_answer` gives.
6. If the connection ended: close it, then `connection_ended` or
   `helper_version_mismatch`.

### `surma-host-id` (Linux only, except `run`)

```rust
/// The codes of D7: 0, or an Exit's: Usage, NotLinux, Environment, HostIdFailed.
/// Order: arguments, core dumps, a GID of 0 (Environment, after the line
/// group_unexpected), then D8: whether the name exists; if it does, 0. If not,
/// or if that could not be found out, the two directories, whose first fault
/// goes to log::input_error; then, if both looks succeeded, the random bytes
/// and `create`. The errno in host_id_not_created is that of the look for the
/// name if it failed. Owners: config_uid and state_uid are 0, shared_gid and
/// own_gid its own GID. Nothing it checks uses state_uid or own_gid.
pub fn run() -> u8;
/// Clone, Copy, Debug, PartialEq, Eq.
pub enum Created { New, Existed }
/// D8 steps 4 to 7. The caller has checked the directory. It looks for the name
/// itself, under the lock: Existed, whatever the name is, and nothing changed,
/// a leftover included. Existed also if the link finds the name. If another
/// process holds the lock, it does not wait: an error whose raw_os_error() is
/// 11 (EAGAIN).
pub fn create(identity_dir: &std::path::Path, id: &[u8; 16])
    -> std::io::Result<Created>;
```

## Test plan

- **Tier 1** (any host, `cargo test`):
  - `Machine::disconnect` in every state: what is reset and what is kept
    (D5); a new `HELLO` with request ID 1 is accepted; the old session ID is
    `BAD_SESSION`; after a commit and a disconnect, an equal and a smaller
    generation are refused, also with the table absent;
  - `HelperLoop` in LISTENING: passes, repairs, readiness, watchdog, no
    receive, no heartbeat; the timer starts at the accept; every
    `Disconnect`; accept intervals;
  - the boot wait limit, with 10, 30 and 300 s: `READY=1` not before it;
    after a waiting message has been handled; the commit in that message
    decides the status text;
  - the three configuration files: the examples of ARCHITECTURE.md §25.1; each
    required section and key missing; every key in each of the files it does
    not belong to; an `agent.conf` of ADR 0004, as `agent.conf` and renamed to
    `surma.conf`; an empty `helper.conf`;
  - `boot_wait_limit` in `helper.conf`: section missing, key missing: 30; 10
    and 300 accepted; 9, 301, 0, 010, +30, -30, 30s, `30 30`, empty and a
    number too large for 32 bits: `BadBootWaitLimit` with the line; given
    twice: `DuplicateKey`;
  - `ExtendStart`: limits of 10 and 30: never sent; 31 and 300: sent once at
    the first call, with the exact datagram; `EAGAIN` and another error:
    again after 100 ms with a value that is smaller by that time, no exit;
    not sent once `Ready` has been, in particular if the table is present at
    startup;
  - `Client`: `active_generation` not 0; every `Lost`; the version mismatch;
  - `AgentLoop`: the reconnect times for each `Lost`; `wake_at`, never later
    than 10 s, also during the 60 s after a version mismatch; an answer whose
    status ends the connection: `turn` returns `Some(BadResponse)`, and
    `take_answer` then gives that answer once and `None` after it; after
    `connected`, no answer of an earlier connection;
  - `HangCheck`: 29 unchanged ticks, 30, a change in between, the counter
    wrapping around;
  - `WATCHDOG=1` in the Helper's loop: `EAGAIN` for 25 s, then success: tried
    every 100 ms, no exit, next one 10 s after the success; another error:
    next attempt 10 s later;
  - `STATUS=` in the Helper's loop: at most one per second, the last text
    wins, a failed one is sent again;
  - `helper_status`: every combination of `protected`, host ID, failsafe,
    generation and connection; `protected` 0 always gives a text that begins
    `UNPROTECTED`;
  - `NoticeLog`: each kind's first failure, later ones, and after `sent`;
  - `ConnectLog`: the first failure, the same one within and after 60 s, another
    errno or UID, the two kinds alternating, and after `connected`;
  - `HelperLoop` and `AgentLoop` against each other, over a pair of stand-in
    channels: a restore, readiness after the commit, a refused restore, and a
    reconnect that finds the ruleset held;
  - (#42) `resolve_pending` and `repair`: every row of D9, equal and smaller
    generations included; `repair` never chooses a ruleset with another
    digest than the reported one, in particular not the one being sent;
  - (#42) with `Machine` and `NftBackend` over the fake kernel: commit G1, then
    G2 pending with its answer lost: (a) the Helper kept running: renamed;
    (b) the Helper restarted, marker G2: the pending one is accepted (case
    d) and renamed; (c) the table absent: G2 is applied, not G1; (d) the
    pending one is refused, once each with `APPLY_FAILED`, `bad_host_id` and
    an unknown key: G1 follows, the file stays, and after the next restart
    of the Helper G2 is tried again and succeeds; (e) two connections lost:
    G1 follows, the file stays, no third attempt until the Network Agent
    restarts; (f) G3 committed but not saved, neither as `ruleset.bin.new`
    nor by a repair: G2's file stays, and after a reboot G2 is tried before
    G1; once G3 is saved as `ruleset.bin`, G2's file is deleted; (g) the
    rename of G2
    fails, G3 arrives: G2 is saved first, or G3 does not overwrite it;
    (h) G2 confirmed but not saved, G3 sent and refused: G2 is what is
    saved; (i) the order of the file work, recorded by a stand-in: file
    sync, rename and directory sync all come before `SYNC_BEGIN`, and a
    directory sync follows the rename to `ruleset.bin`;
  - `Privileges`: exactly one other group is accepted, also if it or the own
    group is listed twice; none, only the own one, or two others are refused;
    `shared_gid` in each case;
  - the datagrams, the host-ID text;
  - the dependency list of `surma-helper` (D11), dev- and build-dependencies
    included; from step 3 on;
  - `surma-agent`'s dependencies in `Cargo.lock`, dev- and build-dependencies
    included and followed to the end, do not include `surma-helper`, which
    holds the only `Notifier`, nor `surma-nlsock`; from step 4 on, because
    the single process used `surma-nlsock`;
  - `surma-host-id`'s direct dependencies in `Cargo.lock` are exactly
    `surma-agent-core` and `surma-agent-io`, and everything it reaches is on
    a fixed list: that of `surma-helper` without `surma-helper` and
    `surma-nlsock`, and with `surma-host-id`; from step 5 on;
  - the unit files (#30), in `surma-helper/tests/units.rs`, on any system and
    without systemd:
    - each unit has exactly the settings of D3, in the same order and sections,
      and `sysusers.d` and `tmpfiles.d` exactly the lines of D2 and D3;
    - apart from that, so that a mistake in the pinned text shows too: each
      service has the list of spec §39, each key once. No unit has
      `Requires=`, `Requisite=` or `BindsTo=` (D3, U18), `RuntimeDirectory=`,
      `PrivatePIDs=`, `PrivateUsers=` or `StopPropagatedFrom=` (D3, spec §39), a setting that would pass a program
      a further descriptor (`Sockets=`, `OpenFile=`, `FileDescriptorStoreMax=`),
      `SupplementaryGroups=`, `EnvironmentFile=`, `ExecStartPre=` or
      `ExecStartPost=`. The two services have no `PrivateNetwork=` and, until the
      user has decided its value (O10), no `MemoryMax=`. The Network Agent does not depend on the Helper
      and is not ordered after it. No line of `tmpfiles.d` names a path in
      `/etc`;
    - `TimeoutStartSec=` and `WatchdogSec=` of the Helper fit
      `BOOT_WAIT_DEFAULT`, `START_MARGIN` and `WATCHDOG_INTERVAL` in the code,
      and, on Linux only, the socket's path fits `SOCKET_PATH`;
  - in Go, the largest ruleset (`internal/ruleset/largest_ruleset_test.go`): one
    at every limit of spec §20 is encoded, decoded and verified, and one more
    ICMP type is refused. With the flag `-saved-ruleset-dir` the test also
    writes the files that the virtual machine run needs to measure the memory.
    They are signed with the public test key and must never be on a real host.
    The Rust tests cannot sign, and a signer there would be a new dependency.
- **In a virtual machine, by hand** (#30): the real programs under the real
  units, on systemd 255 and, in the second machine that the user approved (U17),
  on systemd 249. First made on 2026-12-27 and 2026-12-28; the results are below
  (sixth run), and `docs/development.md` has all steps (systemd tests by hand).
  It covers:
  - `systemd-analyze verify` on the five units;
  - both orders of configuring and installing (D2), with the package's work done
    by hand, and that nothing resets an existing directory;
  - the creation of the ID under the unit's filter, a held lock, a missing
    `identity/` (status 226) and an ID supplied in advance;
  - users, groups, capabilities, limits, threads and descriptors of the running
    services (spec §15), and who can read each file of D2 and reach the socket;
  - a restore; the commands of D3; a hang of the Helper and a kill of each
    service; wrong permissions (U17);
  - boots with everything in place, without the Network Agent, with a mistake in
    `surma.conf`, and with `nftables.service` enabled;
  - a socket that cannot be created (spec §4, Risks at boot), at a first start,
    after a kill of the Helper and at a boot: systemd keeps trying, and a Helper
    stopped on purpose stays stopped; a stop of the socket alone;
  - core dumps, and whether tighter limits than those of D3 still suffice;
  - the memory of the Helper's unit (spec §40).
- **Tier 2** (Linux, as in `docs/development.md`):
  - From step 3 on, a new or moved test is marked `#[ignore]` only if it needs
    a capability, a network namespace or root. One that needs nothing but
    Linux is an ordinary test, so that a plain `cargo test` on Linux runs it
    (ADR 0004, D15 marked those too);
  - `helper.conf` missing: the defaults; faulty in each way that D7 lists and a
    test can arrange: an error, never the defaults. `agent.conf` missing or
    faulty does not affect `read_helper_inputs`, and none of the Helper's files
    affects `read_agent_inputs`;
  - owner, group and mode (U17), in ordinary tests that use their own UID and
    GID in `Owners`:
    - `Owners::required` for every `InputFile`;
    - each single bit beyond `max_mode` is refused, setuid, setgid and sticky
      included, and so is each missing bit of `min_mode`; 0440, 0550 and, for
      `ConfigDir`, 0710 are accepted;
    - owner, group and mode are judged in this order, and the error holds what
      was found and what is required; `is_access_fault` for every kind;
    - `read_host_id`: a wrong group; an `identity/` of mode 0050 gives `HostId`
      with errno 13. The last proves nothing as root, so the test fails there
      and says so;
    - `read_helper_inputs`: an access fault of `identity/` or `host-id` is the
      error; missing, malformed, too large or of the wrong type gives inputs
      without a host ID, and why;
    - `read_agent_inputs`: a wrong `shared_gid` is `ConfigDir`'s error; a wrong
      `own_gid` is `agent.conf`'s, in `settings`; 0644 is refused;
    - `read_saved_ruleset`: a group or a mode of 0644 is no fault, as before;
  - (from step 4 on) `read_agent_inputs`: `surma.conf` missing or faulty: the
    error; `agent.conf` missing, faulty in its file or in its text: `settings`
    is that error, and `controller` is there all the same; both faulty:
    `surma.conf`'s error;
  - a listening socket made by the test: `Listener` checks, wrong UID, a
    connection already hung up, a second connection, reconnect;
  - **the two programs together**, without either crate depending on the other
    (D11). Each side's logic is in the shared crates, so each service's own
    loop is tested against the other side's real logic, and the two built
    programs against each other:
    - in `surma-helper/tests`: `surma_helper::serve` in a thread, with a
      listening socket the test made and the real kernel. The client is the
      Network Agent's own, `AgentLoop` and `Client` over a
      `surma_agent_io::Channel`. It commits, disconnects and connects again,
      and the table is repaired in between. The test ends the loop by
      shutting down the listening socket (exit 24);
    - in `surma-agent/tests`: `surma_agent::serve` in a thread. The Helper's
      side is its own logic, `HelperLoop` and `Machine` over a `Channel` that
      the test accepted, with a stand-in for the kernel behind
      `HelperBackend`, because `surma-nlsock` may not be used there;
    - in `surma-agent/tests`: both built programs over one socket, as root
      (whole programs, below);
  - `connect_helper` with a wrong peer UID, no socket file, a socket that does
    not listen, and a full queue, for which it returns at once. After a wrong
    peer UID the listener's side sees the end of the connection and no byte;
  - `serve` does not spin: with a connection in Steady, and without one, its
    thread uses almost no processor time;
  - the lines of `serve`, from a process of its own: each of them once where
    D4 and D7 say once, although the attempt behind it is repeated;
  - commit G2, restart the Helper, the reload sends G2, in
    `surma-agent/tests` with the Helper's side as above: the Network Agent
    side starts with G1 in `ruleset.bin`, the file is replaced by G2, the
    Helper side is created anew, and the same running Network Agent side
    offers G2 on its next connection (in #29 the test writes the file; from
    #42 on the Network Agent does);
  - `start_watchdog` calls `on_hang` when the counter stands still, and not
    while it moves;
  - **the Network Agent sends systemd nothing (U11), through `serve`.** The
    test binds a datagram socket and a listening socket, and starts itself
    again with `NOTIFY_SOCKET` naming the first. The child sends one datagram
    `control` to the socket named in its environment and then calls
    `surma_agent::serve`. The parent answers the connection until the Network
    Agent is in Steady, keeps it open for longer than `BEAT_INTERVAL`, closes
    it and waits for the next `HELLO`. It must have received `control` and
    nothing else. `control` shows that a message would have arrived, and the
    second `HELLO` that the loop ran on;
  - **whole programs.** Tests whose names begin with `whole_program_` run as
    root in a private network namespace and start the built programs with
    `setpriv`: another UID and GID, for the Helper its own group and one more
    as supplementary groups, as systemd gives them, for a client none,
    `--no-new-privs`, and for the Helper inheritable, ambient and bounding
    sets of exactly `CAP_NET_ADMIN`, for the Network Agent all empty. The test
    copies the program to a directory that UID can reach. It creates
    `/etc/surma`, `/run/surma` and, where the Network Agent needs a saved
    ruleset, `/var/lib/surma`, removes them at the end, and fails without
    touching anything if one of them exists. These tests run one at a time
    (`--test-threads=1`), because they share these paths. The Network Agent
    gets its own group and one more, as the Helper does. The one more is the
    same for both and stands for `surma`, and what the test creates in
    `/etc/surma` has the groups and modes of D2. Every wait has a limit, and a
    program that is still running at the end of a test is killed.
    That something is absent is checked only after an event which shows that
    it would have been there.
    - Not as root, each of them SHALL fail with a message that says so. It
      SHALL NOT pass or return early. The ordinary Tier 2 command runs as an
      ordinary user with `--include-ignored` and would therefore fail on
      them, so it gets `--skip whole_program_`, in `docs/development.md` and
      in CI, in the step that adds the first such test (step 3). A further
      command, also with `--workspace`, runs only them, as root;
    - Helper: with a listening socket as standard input it passes its checks and
      answers `HELLO` and `GET_STATUS` from a client with the socket owner's
      UID. The client restores a saved ruleset, and the rules in the kernel
      name the socket owner's UID, not the Helper's. With one capability more
      in the bounding set, without `no_new_privs`, with UID 0, GID 0, group 0,
      no further group or two, or in a PID namespace of its own, it exits with
      10. With a `boot_wait_limit` of 10 s and no client it logs
      `boot_wait_limit_reached protected=0`. Without `helper.conf` it logs
      `config_defaults file=helper.conf` and starts; with a valid one it
      starts without that line; with an unknown key in it, it logs
      `input_error` with that file, the kind and the line, does not log
      `config_defaults`, and exits with 11 (from step 3 on). Also: each socket
      check of D4 that a test can make fail, and the order of the start checks.
    - Helper, permissions (U17). Each of these gives exit 11, with the complete
      `wrong_permissions` line directly before the only `input_error`:
      - a wrong owner of `/etc/surma`, `surma.conf`, `helper.conf`,
        `failsafe.conf`, `ruleset-keys/`, a key, `identity/` and `host-id`;
      - a wrong group of `surma.conf`, `helper.conf`, `ruleset-keys/` and
        `identity/`;
      - a wrong mode: `/etc/surma` 0755, `surma.conf` and a key 0644,
        `helper.conf` 0600, `identity/` 2750.

      With a malformed `host-id` of the right owner, group and mode it logs
      `host_id_unusable file=host-id kind=malformed errno=0` and runs.
    - Network Agent (from step 4 on): it passes its checks and completes
      `HELLO` with the test's listening socket, which root made. With
      `NOTIFY_SOCKET` set as above, the notify socket stays empty for longer
      than `BEAT_INTERVAL` and past a second `HELLO`. First, a control process
      with the same user and privileges sends one datagram to it, which must
      arrive. With a capability left, without `no_new_privs`, with UID 0, GID 0,
      group 0, no further group or two, or in a PID namespace of its own, it
      exits with 10. With `agent.conf` missing, with an unknown key in it, and
      with a wrong owner, a wrong group or mode 0644, it logs `input_error` for
      that file, in the last three cases with `wrong_permissions` directly
      before it, and then `no_controller_contact`, does not exit, and offers
      the saved ruleset; without `surma.conf`, with a wrong owner of it or of
      `/etc/surma`, with `surma.conf` of group 0, or with `/etc/surma` of mode
      0755, it exits with 11. With `/var/lib/surma` owned by root it logs
      `saved_ruleset_unusable file=state_dir kind=owner errno=0` and does not
      exit. From #41 on, the test also checks that it opens no connection
      to the controller's address in this state.
    - Both together (from step 4 on, in `surma-agent/tests`): the Helper and
      the Network Agent, each with its own user and privileges, over one
      listening socket that root made. A signed ruleset in
      `/var/lib/surma/ruleset.bin` is applied to the kernel. Then the file is
      replaced by one with a higher generation, and after that the Helper is
      ended and started again: the Network Agent, still the same process,
      connects again, and the new ruleset is applied. The test finds `surma-helper` by
      its path, in the directory of `CARGO_BIN_EXE_surma-agent`. That is not a
      dependency, so D11's tests are not affected. Cargo puts it there if the
      command covers the whole workspace (`--workspace`), as the Tier 2
      commands do from step 3 on ("Implementation steps"); otherwise it may be
      missing or old. If it is missing, the test SHALL fail and say which
      command builds it;
    - `surma-host-id` (from step 5 on): two tests, `/etc/surma` the only one of
      the three directories they create. The program is started as UID 0, its
      user in production, with GID 64997 in place of the group `surma`, no
      supplementary group, `--no-new-privs`, no capability and a umask of 077.
      The first test: the ID is created, `host_id_created`, exit 0, root:64997,
      mode 0640, no leftover; a second run gives `host_id_exists` and changes
      nothing; after a leftover second name and a removed `host-id`, a new ID.
      The second: a malformed `host-id` of another owner and a dangling symlink
      stay as they are, with exit 0, and so does an existing `host-id` in an
      `identity/` that its group may write to, because the name is looked for
      before the directories are checked. Without a `host-id`, `identity/`
      missing (`errno=2`), a symlink or writable by its group (`errno=0`), not
      writable by root either, or of another owner and group, so that the
      program cannot enter it (both `errno=13`), `identity/` with the group
      root, and `/etc/surma` of another owner or of mode 0755 (each `errno=0`)
      each give 14 and nothing is written. The case that
      cannot be entered shows that only "does not exist" counts as missing. The
      complete output is compared: `input_error` comes before
      `host_id_not_created`, and `wrong_permissions` before that where owner,
      group or mode is the fault. Only the `identity/` that root cannot write,
      mode 0550, has neither, because it passes the check. With GID 0 the
      program logs `group_unexpected gid=0` and gives 10, and an argument gives
      2; nothing is written in either case;
    - They run in the virtual machine and in CI. In CI they are the one step
      that runs tests as root. The user decided this on 2026-12-24 (U14). It
      departs from the decision of 2026-12-13 that the CI job's tests run
      without root, and ADR 0002, D2 is amended;
    - The command that runs them looks in every test program of the workspace
      and compares the number it finds with a number written beside it, in CI
      and in `docs/development.md`. Whoever adds or removes such a test
      changes both numbers. Without this, a test in an unexpected file, or one
      that was lost, would be run nowhere, because the ordinary command skips
      all of them by name. The number is 7 after step 3, 13 after step 4a and
      15 after step 5. The cases of U17 are added to these 15 and do not change
      the number;
    - A run that was killed cannot remove `/etc/surma`, which then holds a
      test key whose private half is public or, after a test of
      `surma-host-id`, perhaps a host ID, nor `/run/surma` and
      `/var/lib/surma`. The next run
      refuses to start until they are gone. `docs/development.md` gives the
      commands. The runner in CI is discarded. A private mount namespace would
      avoid the leftovers, but the directories must not exist beforehand, so
      it would take an overlay over `/etc` and a new `/run`, set up by more
      commands as root;
  - `serve` in a process without any capability ends with
    `Exit::KernelInit` (12), whether or not the test itself has
    `CAP_NET_ADMIN`;
  - as an ordinary user, each of the three built programs gives exit 2 for an
    argument. Without one, the two services give exit 10 for unexpected
    privileges, and `surma-host-id`, on a host without `/etc/surma`, gives
    exit 14 after `input_error file=config_dir kind=missing line=0 errno=0` and
    `host_id_not_created errno=2`. If the test itself runs with GID 0, the
    program gives exit 10 after `group_unexpected gid=0`. The two tests of
    `surma-host-id` fail without starting it if `/etc/surma` exists, because as
    root it could create a real ID there;
  - after `disable_core_dumps`, in a process of its own: `PR_GET_DUMPABLE`
    gives 0, also after `clear_inheritable_and_ambient` and in a second
    thread; `/proc/self/fd` can still be listed; its parent, a process of the
    same user without `CAP_SYS_PTRACE`, can open its `/proc/<pid>/mem` before
    the call and no longer after it. It must be the parent, and the first
    attempt must succeed: where Yama restricts tracing to a process's
    descendants, any other process is refused without this measure too, and
    the test would show nothing;
  - (#37) `host-id` replaced while the Network Agent runs: the next
    connection and the next attempt to enroll use the new one; missing: no
    attempt, and nothing written to the state directory;
  - `create`, in ordinary tests, which need no privilege:
    - new: the exact text, mode 0640 also under a umask of 077, one link, no
      leftover, and `read_host_id` accepts it;
    - the name exists as another ID, a malformed file, an empty one, one of
      mode 0666, a directory, a dangling symlink or a FIFO, each with and
      without a leftover: `Existed`, and nothing changes;
    - a leftover that is a separate file, a symlink or a hard link to a file
      elsewhere: `New`, and that file is not written to;
    - a leftover that is a second name of a complete `host-id`, as after a crash
      between steps 6 and 7: `Existed`, content unchanged. Once `host-id` is
      removed, as in a reset: `New`, with the new ID;
    - a leftover that is a directory, a missing directory (2) and one that
      cannot be written (13): an error and no `host-id`. The last case proves
      nothing as root, so the test fails there and says so;
    - the lock held by the test: errno 11 at once, and nothing changes;
    - four threads at once: exactly one `New`, and `host-id` holds its ID.
  - No test covers for `surma-host-id`: the order of the syncs and the link; a
    kill or a power failure at a given point (the states they leave are
    tested); a failure of step 7; a name that appears between steps 4 and 6;
    that the program disables core dumps at all (only the shared function is
    tested, in `surma-agent-io`), and exit 10 if it cannot; the wait for the random
    generator, and exit 14 when no random bytes can be had; and the line
    `host_id_not_created errno=11` from the built program (only `create`'s
    errno 11 is tested).
- **Tier 3** (systemd in virtual machines, #57), automated, and also on what the
  run of #30 leaves out: systemd 252, RHEL 9, hostile programs, clones, and boot
  wait limits other than the default. Until then nothing in CI starts a unit or
  runs `systemd-analyze verify` (U17), so a unit that is written as planned but
  does not work shows only in a run by hand. It covers: the units themselves; boot
  order; the commands of D3; both watchdogs; each stop alone; the
  boot wait limit: with 10, 30 and 60 s and no Network Agent, the network
  starts at that time; with 60 s and a Helper stopped after its message, at
  75 s; stopped before it, at 45 s; upgrade; file modes; the conditions and the confinement of
  `surma-host-id`, `io_uring_setup` refused included; SELinux; and for the
  Network Agent's `/run`:
  - a hostile program in place of `surma-agent` finds no socket in `/run` but
    `/run/surma/helper.sock` (what else is there is recorded), and cannot
    connect to systemd's notify and private sockets, the journal's sockets, `/dev/log`, D-Bus or udev; `systemctl` keeps
    answering while it tries;
  - it connects again after the Helper, and with it the socket, has been
    restarted, stopped and started;
  - it starts at boot, and when the Helper has never been started;
  - its log lines arrive, also after a restart of the journal service;
  - a flood of the notify socket from a program outside Surma: what happens
    to the Helper is recorded; the kernel's rules stay.

  And for each of the two services: ended with SIGABRT, on a system with
  apport and on one with systemd-coredump, it leaves nothing in `/var/crash`,
  in `/var/lib/systemd/coredump` or as a core file.
- **Fuzzing** (ADR 0003): the IPC target calls `disconnect` between
  messages and checks that the committed ruleset stays and nothing of the
  session does.

### Virtual machine results so far

Run by the session on 2026-12-23: Ubuntu 24.04.5, systemd 255, kernel
6.8.0-147, aarch64, with **Python programs standing in for Surma's**. S2, S3
and S9 used earlier units. T1-T9 used the units of D3 as they were then,
with the §39 list from `ProtectSystem=` to `SystemCallArchitectures=`, and
these differences: `host-id` directly in `/etc/surma` with
`ReadWritePaths=/etc/surma`; `RestrictAddressFamilies=AF_UNIX` and no
`SystemCallFilter=` for the oneshot; a ready limit of 20 s and
`TimeoutStartSec=30s`.

| | Result |
|---|---|
| S2 | Only `surma-agent` could connect; `surma-helper` and `nobody` got "permission denied". Neither service user could delete the socket or create a file in `/run/surma`. |
| S3 | The Helper saw the Agent's user; the Agent saw PID 1 and UID 0. |
| S9 | The Helper had `CAP_NET_ADMIN` in every set, the Agent none in any. |
| T1 | `stop surma-helper`, 60 s with the Agent retrying and restarted once: it stayed stopped, and `systemctl` gave no warning. |
| T2 | Start and restart of the Helper and restart of the target worked each time. |
| T3 | Helper killed 20 times: 20 restarts; the Agent reconnected 20 times without restarting. |
| T4 | The Helper kept its process ID while the Agent was killed, frozen and stopped. |
| T5 | Helper alone: ready after 20 s, the stand-in's value; no restart loop. |
| T6 | Reboot with both enabled: no failed unit, the Helper active 0.12 s before `network-pre.target`. |
| T7 | ID created only with a token, no existing ID and an empty state directory. Killed half-way: no `host-id`. An existing ID was kept. The stand-in left no visible file; a leftover temporary name was not checked separately. |
| T8 | Token placed after the first start, then the target restarted: ID created before the Helper read it, mode 0640 root:surma. The oneshot's capability sets were empty. |
| T9 | `try-restart` left a stopped Agent stopped. |

A second run by the session on 2026-12-23, on the same machine, used the
units as in D3 with the list of spec §39, but without what was added
afterwards: `@aio` in the oneshot's filter, `LimitCORE=0`, `LimitNOFILE=`,
`TasksMax=` and the changes of U11 to the Network Agent's unit. The oneshot and
one Helper stand-in were small Rust programs (rustc 1.98.1), the rest Python.

| | Result |
|---|---|
| V1 | A deliberately hostile oneshot: writing `surma.conf` and creating `failsafe.conf` or a key gave "read-only file system"; reading the token "permission denied"; connecting to `/run/systemd/private` and to the D-Bus system socket, and signalling PID 1, "operation not permitted". |
| V2 | A Rust program starts, runs and logs under the oneshot's filter. |
| V3 | Oneshot ended half-way: the temporary file stayed, no `host-id`. The next run replaced it and created the ID, 0640 root:surma. |
| V4 | `/etc/surma` read-only (bind mount): the oneshot failed, both services started. |
| V5 | `surma-agent` could read `surma.conf`, `host-id` and the token, not `ruleset-keys/`. `surma-helper` could read `surma.conf`, `host-id` and `ruleset-keys/`, not the token. `nobody` could read none of them. |
| V6 | A Rust program with `StandardInput=socket` accepted a connection, served it, and accepted again after a restart of the Agent. `ProcSubset=pid` did not hinder it. It was denied `/var/lib/surma`. |
| V7 | Helper alone: not ready at 28 s, ready at 30.3 s, by the journal. |
| V8 | Helper frozen 1 s after its start: systemd ended it at 45 s and started it again 5 s later. |
| V9 | Reboot with the Agent disabled: the Helper active 32.8 s after boot, `network-pre.target` right after it, no failed unit. |
| V10 | Reboot with both enabled: the Helper active 0.05 s before `network-pre.target`, no failed unit. |

A third run by the session on 2026-12-23, on the same machine. In F1-F3 a
hostile Rust program ran as `surma-agent.service`.

| | Result |
|---|---|
| F1 | Units as in V1-V10, 16 threads sending 2,000-byte datagrams to `/run/systemd/notify`: systemd stopped answering for the whole host. `systemctl start`, `stop`, `kill` and `show` failed with timeouts until the machine was shut down about 28 minutes later. |
| F2 | In F1, the Helper stand-in, sending `WATCHDOG=1` every 10 s without a short retry, missed up to 120 s of watchdogs. It was not ended, because systemd was too busy, and it kept running. |
| F3 | With `Type=exec`, `NotifyAccess=none`, no `WatchdogSec=`, and `InaccessiblePaths=` on `/run/systemd/notify`, `/run/systemd/private`, `/run/systemd/journal`, `/run/dbus` and `/run/udev`: every attempt to connect to these and to `/dev/log` gave "permission denied", and `systemctl` kept answering. Logging through standard error worked, and so did looking up `localhost`. The sockets of uuidd, snapd, systemd-resolved and others in `/run` could still be reached. |
| F4 | The same unit with a watchdog thread in the program: a main loop that hung was ended after 30 s, and systemd started the program again after 5 s. A program frozen with SIGSTOP was not restarted. |
| F5 | `kernel.io_uring_disabled` was 0. With the oneshot's filter as in V1-V10, `io_uring_setup` succeeded. With `@aio` denied as in D3, it gave "operation not permitted", and the ID was still created. |
| F6 | `surma-helper` could read `failsafe.conf` and not `ca.pem`; `surma-agent` the reverse. |

A fourth run by the session on 2026-12-23, on the same machine, used the
units and the `tmpfiles.d` file as in D3, except what was added afterwards:
`LimitCORE=0`, because of G6, and `LimitNOFILE=` and `TasksMax=`. All
stand-ins were Rust programs.

| | Result |
|---|---|
| G1 | In the Agent's `/run` there were only `surma` and a directory `systemd`. `/run/systemd/notify`, `/run/systemd/private`, the journal's sockets, `/dev/log`, D-Bus and snapd: "no such file or directory". Writing in `/run` and `/run/surma`: "read-only file system". Connecting to `helper.sock` through the read-only bind mount worked. |
| G2 | After a restart and after a kill of the Helper, the Agent connected again through the bound directory without restarting, 0.3 s after the Helper was ready. |
| G3 | A hung main loop: the watchdog thread ended the Agent after 30.6 s, and systemd started it again 5 s later. The thread ran without a seccomp filter. |
| G4 | The `tmpfiles.d` file, applied by hand and at a reboot: no failed unit, the Helper active before `network-pre.target`, the Agent connected. |
| G5 | The user `nobody` flooded `/run/systemd/notify` for 50 s with 16 threads. `systemctl` did not answer during the flood and did afterwards. A Helper without the short retry had five failed `WATCHDOG=1` in a row; it was not ended during the flood, but by the watchdog at about its end, and then restarted. With the 100 ms retry every `WATCHDOG=1` got through, after 1 to 14 failures, with a longest gap of 11.5 s, and the Helper was not restarted. |
| G6 | Stand-ins that ended with SIGABRT had their memory written to `/var/crash` by apport (`kernel.core_pattern` was a pipe), readable by the service user. |
| G7 | `io_uring_setup` in the oneshot was refused again, as in F5. |

A fifth run by the session on 2026-12-23, on the same machine and therefore
with systemd 255 only. H1-H3 used a small Rust program in a `Type=notify`
unit with `TimeoutStartSec=45s`, not the units of D3.

| | Result |
|---|---|
| H1 | Limits of 10, 30 and 60 s: ready after 10, 30 and 60 s. With 60 s the program sent one `EXTEND_TIMEOUT_USEC=` of 75 s at its start. |
| H2 | Limit 30 s, the program hung: systemd ended it at 45 s. |
| H3 | Limit 60 s, the program hung after the message: it had not been ended at about 75 s, when the observation stopped. The expected end was not seen. |
| H4 | A program that ended with `abort()` without the measures of D7 left a file in `/var/crash` (apport). With `PR_SET_DUMPABLE` 0 and `LimitCORE=0` together it left none. |

The code of step 3 was tested without systemd. The session reported on
2026-12-24, for Linux on aarch64 in a virtual machine and the code before the
changes that followed the audit and the review: the ordinary tests, the
Tier 2 tests and the six `whole_program_` tests of that time pass, and `setpriv` gives
exactly the capability sets that the Helper expects. The unit gives it the same
sets (V6 of the sixth run).

A sixth run by the session on 2026-12-27 and 2026-12-28 was the first with
**Surma's own programs under the unit files of D3**, on two virtual machines with
aarch64, 4 CPUs and 6 GiB:

| | `surma-test` | `surma-test-22` |
|---|---|---|
| Ubuntu | 24.04 | 22.04.5 |
| systemd | 255 | 249 (249.11-0ubuntu3.23) |
| Linux | 6.8 | 5.15.0-208 |
| nftables | 1.0.9 | 1.0.2-1ubuntu3.1 |

The steps are in `docs/development.md` (systemd tests by hand), in blocks whose
names have the numbers below. V1 to V18 here are not the V1 to V10 of the second
run. Every block up to V15 passed on both machines: on 22.04 in one run, on 24.04
in two. In the first of these the memory block, `b-m`, stopped with a mistake of
the script: it read the Helper's process ID too early. After the correction the
setup blocks and `b-m` ran again and passed. The scripts had other mistakes
before, which the session corrected too; no program of Surma had to be changed.

One unit was changed afterwards, because of V12: `surma-helper.service` has
`Wants=` on its socket instead of `Requires=` (D3, U18). Before the user decided,
the session tried the unit that D3 now shows in a copy, on 2026-12-28, with one
run on each machine: every block but V12, which V17 and V18 replace, and `b-m`.
All passed.

**The last run,** on the same day, was made after the change, with the final units
and code: all blocks as they stand in `docs/development.md`, in that order, `b-m`
included, once on each machine. All passed. The clean-up left nothing of Surma
behind.

| | Result, the same on both unless it says otherwise |
|---|---|
| Before V1 | With the groups and `/etc/surma` made first, the package's work, done by hand, kept both and added only the missing directories. The other order, the package first, worked too (D2). |
| V1 | `systemd-analyze verify` reported no unknown setting and no wrong value in the five units. It did report one put in on purpose. |
| V2 | The directories had the owners, groups and modes of D2. Nothing reset an `identity/` whose owner and mode had been changed by hand. |
| V3 | Configured, without a token: both services ran, `surma-host-id` was not started, the Helper logged `host_id_unusable file=host-id kind=missing`. |
| V4 | With a token and an empty state directory, the ID was created under the unit's filter: a version 4 UUID, 0640 root:surma, one name, before the Helper started. |
| V5 | Lock held by another process: `host_id_not_created errno=11`, status 14. **`identity/` missing: status 226.** Both times the Helper started and logged that it had no ID. An ID supplied in advance was kept and used. |
| V6 | Both services had their user, their group and `surma` and no other group. The Helper had `CAP_NET_ADMIN` in the effective, permitted and bounding set and nothing in the other two, the Agent nothing in any. Helper: 8 descriptors, all sockets, and 1 task; Agent: 4 and 2. The Helper answered a message that carried 8 descriptors with an error and closed them. It kept running after that connection had ended. |
| V7 | Each service user could read exactly the files meant for it, `nobody` none. Only `surma-agent` could connect to the socket. None of the three could remove it. |
| V8 | A saved ruleset was restored and in the kernel. The rules named the Agent's UID. |
| V9 | `systemctl stop`, `start`, `restart` and `try-restart` did what D3 says. The rules stayed in the kernel while the Helper was stopped. The three `systemctl status` rows of the table in D3 were not checked here. V15 ran `systemctl status` for both services, but only while they were failing, and looked only for the exit status. V6, V8 and others read the Helper's status text, with `systemctl show`. Nothing checked the row of `surma.target`. |
| V10 | A frozen Helper was ended by the watchdog and started again. After that and after a kill, the Agent, still the same process, reloaded the rules. A killed Agent was started again and connected to the same Helper. |
| V11 | Four boots. a) Everything in place: rules restored and the Helper active before `network-pre.target`, without waiting for the limit. b) Without the Agent: **the network waited 30 s.** c) A mistake in `surma.conf`: exit 11, a new try again and again, no rules; once corrected, the rules came back by themselves. d) With `nftables.service`: it ran first; after its reload the Helper repaired the table. No boot had an ordering cycle or another failed unit than before the run. |
| V12 | *With `Requires=` on the socket, as D3 had it then.* **The socket could not be created** (a user that does not exist): the socket failed, the Helper stayed inactive with 0 restarts, and systemd did not try again in the 60 s watched. On 24.04 the same happened after a kill of a running Helper: it stayed down, also in the 30 s after the fault was gone, until `systemctl start surma.target`. D3 was changed because of this; V17 and V18 replace the block. |
| V13 | Ended with SIGABRT, neither service left a file in `/var/crash` (apport). A control without the measures of D7 did. |
| V14 | Both started and restored a small ruleset with 16 open files each and with 1 and 2 tasks. No task was refused and nothing restarted. |
| V15 | Each case of wrong permissions tried (`/etc/surma`, `surma.conf`, `helper.conf`, a key, `identity/`, `host-id`) ended the services that D7 names with 11 and a line with path, found and expected values; the rules stayed in the kernel, and after the correction Surma started by itself. `agent.conf` with 0644: the Agent logged it and reloaded the rules, which were still in the kernel. |
| V16 | Added on 2026-12-28: `agent.conf` with 0644 and no table in the kernel. The Agent logged the error and `no_controller_contact`, and restored the rules (`phase=restore`). Not tried at a boot. |
| V17 | *With `Wants=` on the socket.* While the socket could not be created, systemd made 11 new tries in 60 s, both at a first start and after a kill. The journal and the result were recorded for the part with the first start only. There the result was `protocol` on 24.04 and `resources` on 22.04. On 22.04 all 13 recorded starts logged "Got no socket.", on 24.04 only 7 of 13; the other 6 have only "Failed with result 'protocol'". The last run showed the same numbers. No process of the Helper ran, and the rules stayed in the kernel. Once the fault was gone, the Helper came back by itself. A Helper stopped during the fault stayed stopped, also after the repair. Stopping only the socket left the Helper running and reachable, and a restart of the Helper started the socket again. |
| V18 | The same fault at a boot: the network came up without rules and did not wait for the Helper (`network-pre.target` after 3.7 s on 24.04 and 5.3 s on 22.04; in the last run after 2.7 s and 2.9 s). systemd kept trying, and once the fault was gone the rules were restored by themselves. |

*Seen on 24.04:* while systemd waits to restart a failed service, `systemctl
status` shows the exit status and none of our log lines. A check for one was
therefore taken out of V15; `journalctl -u` shows them. Nobody looked at this on
22.04.

**Memory of the Helper's unit,** with the largest ruleset (863,278 bytes, 863,342
with its signature) and the largest host configuration. It was measured twice on
each machine, first with the unit as it was before U18, then in the last run with
the final one. Each measurement had three runs without and three with another
program that listened to nf_tables events. In each run one Helper process made
three steps:

- M1: the first commit, sent by the real Network Agent;
- M2: a ruleset of the next generation replaced the one it held. **It was sent by
  a test client, `replace.py`,** because the Network Agent cannot replace a
  ruleset yet (spec §40);
- M3: the Helper repaired a change to its table.

Where the two measurements differ, both figures stand, "first / second":

| MiB | 24.04, `memory.peak` | 22.04, highest sample of `memory.current` |
|---|---|---|
| Before the first commit | 2.6 to 2.7 | 2.4 |
| M1 | 27.5 | at least 15.1 |
| M2 | 41.2 to 41.3 | at least 16.7 |
| M3 | at most 0.1 above M2 | at least 16.7 |
| Highest of all steps | 41.3 / **41.4** | at least 16.7 |
| After M2: the program's own (anonymous) memory | 14.7 | 14.7 |
| After M2: memory of the kernel charged to the unit | 13.4 | 0.6 (slab only) |
| A small ruleset, for comparison | 2.8 / 2.9 | 2.4 (one reading each time) |
| Host: largest drop of `MemAvailable`, no listener | 34 / 44 | 51 / 48 |
| Host: the same with a listener | 487 / 480 | 478 / 494 |

- The change of the unit made no difference that can be seen.
- A listener made no difference to the unit, only to the host. Its cost is the
  kernel's and is not charged to the unit, as spec §40 says.
- Linux 5.15 has no `memory.peak`. There a sample was taken about every 20 ms,
  in the second measurement about every 24 ms, so a shorter peak can be missed:
  "at least". The two columns cannot be compared.
- Why the older kernel charges so little of its memory to the unit was not
  examined.
- The highest peak of both measurements is **41.4 MiB** (43,433,984 bytes; in the
  first it was 43,356,160). It is the figure to build `MemoryMax=` on. The value is
  the user's decision (O10).
- Not measured: x86_64, a host with little memory, and the replacement by the
  Network Agent itself, which spec §40 requires once #41 makes it possible.

On 2026-12-28 the session also ran the Rust tests of the final code in
`surma-test`: 936 tests in a plain run, 1001 in the Tier 2 run and the 15
`whole_program_` tests, without a failure. Of 18 faults planted to test
`units.rs` before U18, it caught 18. For U18, with the old unit, exactly
`surma_helper_service_is_the_pinned_one` and `no_unit_requires_another_unit`
failed, and the other 17 tests of `units.rs` that ran passed. One more exists for
Linux only.

**Not tested:** that systemd ends a Helper that hangs after
`EXTEND_TIMEOUT_USEC=`, and when; the real Helper hanging before it is ready; a
boot with a limit other than the default; the restore with an unusable
`agent.conf` at a boot; a start of `surma.target` while the Helper runs and its
socket unit is stopped; a mount that fails; each of the two measures against
core dumps alone, and both with systemd-coredump; the watchdog thread under a
seccomp filter; a flood longer than 50 s with the 100 ms retry;
systemd 252; RHEL 9 with SELinux; an `/etc` that is read-only as a whole; the
real programs under systemd on x86_64.

### Implementation steps

1. `surma-agent-io` and `Machine::disconnect`; the program does not change.
2. In two pull requests (U13):
   - **2a, configuration.** The three files of D2. **From this step on the
     single process reads `surma.conf`, `helper.conf` and `agent.conf`**, each
     by D7: first the Helper's inputs, with `/var/lib/surma/host-id` last,
     then `agent.conf`. A missing or faulty `agent.conf` ends it with exit 11,
     although it uses no value from the file yet. That the rules are restored
     all the same is the Network Agent's behaviour and comes in step 4.
     `boot_wait_limit` is checked but has no effect until 2b. The files change
     here and not later, because from step 3 on two programs use the same
     parsers and labels.
   - **2b, loops.** The new logic of D5 and D6 in `surma-agent-core`. The
     single process runs on it, and `boot_wait_limit` takes effect.
     `combined_step` stays for now, with its signature. If the helper loop is
     not connected, it first calls `accepted`; then it makes its calls in the
     order of ADR 0004, D6. The first end of a connection or error ends the
     step, and it turns `Disconnect` and `Lost` into the exits of ADR 0004:

     | Exit | From `Disconnect` | From `Lost` |
     |---|---|---|
     | `ChannelClosed` (20) | `Closed` | `Closed` |
     | `ChannelFailed` (21) | `RecvFailed`, `SendFailed` | `RecvFailed`, `SendFailed` |
     | `HelperHeartbeat` (22) | `Silent` | |
     | `ClientResponse` (23) | | `NoAnswer`, `BadResponse`, `Version` |

     `AgentLoop`, with `take_answer`, comes in this step too, with its Tier 1
     tests, although the single process does not use it: the tests of
     `surma-helper` in step 3 need it as their client. What no earlier step
     needs comes with the program that uses it: `Privileges` in step 3,
     `HangCheck` and `ConnectLog` in step 4, the host-ID functions in step 5.
3. `surma-helper`, beside the single process, which keeps its own
   `read_helper_inputs`, `Notifier` and `/var/lib/surma/host-id`.
4. `surma-agent` becomes the Network Agent. It restores the rules also
   without a usable `agent.conf` (D7), with `read_agent_inputs`, the line
   `no_controller_contact` and their tests. No code contacts the controller
   yet; #41 SHALL keep to D7 when it adds that. What steps 2 and 3 kept is
   removed. The step has two parts, which can be reviewed apart:
   - **4a, the program.** `surma-agent` is the Network Agent, with `HangCheck`
     and `ConnectLog` in `surma-agent-core`. The single process ends here, and
     with it `surma-agent`'s own `read_helper_inputs`, `Notifier` and use of
     `surma-nlsock`. The tests of both programs together come here.
   - **4b, the rest.** What nothing uses after 4a goes: `combined_step`, the
     exits 20 to 23, `poll_timeout`'s client argument and `channel_pair`. No
     program behaves differently afterwards.
   - *Not in step 4:* saving a ruleset and repairing the copy (D9, #42), so
     `ruleset.bin` is only read; `host-id` in the Network Agent (#37); Landlock
     and seccomp (#31, #32).
5. `surma-host-id`. This completes #29.

Steps 1 to 5 are done. This completes #29. The checks of owner, group and mode
(U17, A27) followed in a pull request of their own. After them come the units in
#30 (spec §57 step 6), in two pull requests: the first has the files of
`agent/packaging/` with the list of spec §39, the limits but `MemoryMax=`, and
their test; the second has what the user decides from the measured memory. The
measurement was made on 2026-12-27 and 2026-12-28 ("Virtual machine results so
far", sixth run); the user has not decided yet (O10).

On 2026-12-23 the user approved five points with "yes to all five". (The
first speaks of five pull requests. Splitting step 2 makes them six, which the
user approved later that day, U13. Splitting step 4 into 4a and 4b makes them
seven, which the user approved on 2026-12-24, U15.)

- starting the code for the two services, in the five pull requests above;
- the internal crates `surma-agent-io`, `surma-helper` and `surma-host-id`;
- no separate audit for a change that only adds internal crates, once the
  session has verified that nothing from outside changes;
- that the session deletes files which both the brief and the worker's
  report name, because no agent can delete a file;
- the systemd units (#30) directly afterwards, before any controller code.

The change to CI in step 3 has two parts. The user approved both on 2026-12-24
(U14):

- The two existing Tier 2 commands, the one that builds and the one that
  runs the tests, cover the whole workspace (`--workspace`) instead of
  naming `surma-nlsock` and `surma-agent`, and the second gets
  `--skip whole_program_`. With names, the kernel tests of a crate that is
  not named are skipped and nothing shows it. That would have happened in
  step 3 to the ignored tests of `surma-helper` and `surma-agent-io`. The channel tests,
  which move from `surma-agent` to `surma-agent-io`, need no privilege and
  become ordinary tests ("Test plan", Tier 2), so they are not affected. The
  cost is that the ordinary tests of every crate run a
  second time in that job. `docs/development.md` gets the same commands.
- A further step runs the `whole_program_` tests as root ("Test plan", whole
  programs; ADR 0002, D2). cargo does not run as root, only the built test
  program does, in a private network namespace and with a cleared
  environment.

How the root step finds these tests is not part of what the user approved. It
was added afterwards and is my choice (A24): the step looks in every test
program of the workspace and fails unless it finds exactly the number of such
tests that is written in it ("Test plan").

## What this ADR supersedes

- **ADR 0001:**
  - `HELLO` once per process: now once per connection.
  - Assumptions 29 and 40, where they end the process: now they end the
    connection.
  - Assumption 71 (one executable, so the versions cannot differ): no longer
    true. D5's version rule replaces it.
  - The wire format, the generation rule and every other decision stay.
- **ADR 0002:**
  - N3's statement of what the loop polls: the listening socket is added.
  - Where a fatal outcome "restarts the unit" through shared fate, it now
    restarts the Helper only.
  - `agent_uid` is the owner of the socket file (D4), not the process's own
    UID.
  - D2: one step of the CI job runs tests as root (U14).
- **ADR 0003:**
  - The reasoning of the `agent_inputs` target that the service user writes
    `host-id`. The target stays.
  - The IPC target gains disconnects.
- **ADR 0004:**
  - D1's scope line for #29; D2 (crates, features); D3 (start order).
  - D4: the one file `agent.conf`, which becomes the three of D2, with their
    keys and what a missing or faulty one does (D7), and the location, owner
    and reasoning of `host-id`. `[timers] boot_wait_limit` is new. The line
    grammar stays. U4 (unknown sections and keys are rejected) now holds for
    each file by itself. Of the file checks, that of the mode is stricter in
    `/etc/surma`, and the group is checked too (D2); the exact owner was
    required before. That a problem
    with `host-id` never stops the Helper no longer holds for wrong
    permissions (D8).
  - D5: where the loop returns an `Exit` for the channel or the heartbeat,
    and `R`, which gains the boot wait limit. The order of work stays.
  - D6 (the combined loop) ends.
  - D7: the exits; the rule for `active_generation`; the version check; and
    the answers: the Network Agent takes them from `AgentLoop`, which keeps
    them past the end of a connection, and a response with `BAD_VERSION` is
    no longer recorded. The rest stays.
  - D8: the notices gain `STATUS=` and `EXTEND_TIMEOUT_USEC=`. Only the Helper
    sends notices and reads `NOTIFY_SOCKET`.
  - D9: codes 20-23 are retired, 14 and 24 are new. Code 0 is used by
    `surma-host-id`.
  - D10: `side=` in `channel_failed` names the service; the exit lines for a
    lost channel become lines for a lost connection (D7).
  - D10, A45: an unusable `host-id` is logged as an error, no longer as a
    warning. The file is now created by root, so this is a fault an
    administrator must repair, not something the service user can cause.
  - D5 B.4 and A6: a failed `WATCHDOG=1` is tried again (D6). A41: the
    level rule for repeated failures.
  - D3 step 7: the saved ruleset is read and the session ID drawn before
    every connection, not once.
  - D14 and A35: answered by this ADR. D14's "no threads" now holds for the
    Helper only.
  - A15, A18, A38, A39 and A45, where they concern `host-id`,
    `/var/lib/surma` as the Helper's input, or `agent_uid`.
  - U1 (crates) and U2 (features) are extended. U7 stays: no
    controller-facing code merges before #29.

## User decisions

- **U1. Two services with separate users** (2026-12-23): "Separate users.
  Have the systemd make sure the unix socket file and its containing
  directory are secure."
- **U2. Groups** (2026-12-23): "own default groups, surma only as an extra
  group".

Also on 2026-12-23, "yes" to each of:

- **U1a.** Two program files.
- **U2a.** The rustix features `std` and `thread` (D11).

The user answered six further questions on 2026-12-23 with "yes to all six,
have architect write the spec changes". As the session put them:

- **U3.** A tiny program may run as root once to create `host-id`. It has no
  network access and ends immediately. "As root it could change the ruleset
  keys in /etc/surma, so systemd makes those read-only for it."
- **U4.** If `host-id` is deleted on an enrolled host, Surma refuses to
  create a new one. The administrator restores it from the controller, or
  enrolls the host again.
- **U5.** The two services are fully independent. The package restarts
  whichever of them are running after an upgrade. The user was told that a
  Helper that is faulty but not frozen is no longer restarted when the
  Network Agent stops.
- **U6.** Boot may continue if no rules could be installed in time; the
  Helper then reports that the host is unprotected. The limit is 30 s, so
  that the network never starts earlier than before. (U10 makes the limit
  configurable; 30 s is the default.)
- **U7.** An enrollment token must name its host where the controller cannot
  check the host's address.
- **U8.** Three relaxed rules: the Network Agent may report its own health to
  systemd; the Helper may keep the listening socket systemd gives it; the
  Helper's watchdog no longer depends on the Network Agent being connected.
  The design no longer uses the first of the three (U11).

Later on 2026-12-23 the user answered Q1, Q2, Q3 and Q5:

- **U9. File locations** (Q1): "Better put everything in etc under /etc/surma
  and make separate /etc/surma-controller".
  - All of the agent's configuration is under `/etc/surma`;
    `/etc/surma/identity/host-id` is too. The controller's is under
    `/etc/surma-controller`.
  - The answer does not mention the other locations. The session had proposed
    them in the same question, and the user did not object: the socket
    `/run/surma/helper.sock`, state in `/var/lib/surma`, and no status files.
  - The name `surma.conf` is not in the answer either. It comes from the
    user's own question: "Where to put the configuration, socket file and
    possible status files? /etc/surma/surma.conf, /var/run/surma for the
    socket /var/db/surma or something?"
  - The session proposed in the same question that `failsafe.conf`,
    `ruleset-keys/` and the token stay separate files, each readable by one
    service only. The answer does not mention this.
  - U13 later divided the settings of `surma.conf` among three files.
- **U10. How long the network may wait** (Q2): "yes, but can we make it
  configurable?" The yes is to up to 45 s if the Helper hangs before it is
  ready, and up to 30 s more on the start that creates the host ID. D6 has
  the setting; its name, bounds and working are my design.
- **U11. The Network Agent without access to systemd** (Q3). In U8 the user
  had allowed it to report its own health to systemd. A test then showed that
  a program that can do so can also stop systemd from answering for the whole
  host (F1), so the design takes the access away and lets the Network Agent
  watch itself (D6).
  - The user's words: "If that's better that way. What happens if agent gets
    stuck somehow?" The approval thus has a condition, that it is better.
  - The session answered: a hung main loop is ended by the agent's own
    watchdog after about 30 s, and systemd restarts it 5 s later; an agent
    frozen as a whole is not restarted, and the Helper's status and the
    controller show that it is missing; the Helper keeps guarding the rules.
    The session said that it regards this as better and records it as
    approved.
- **U12. A ruleset that never gets an answer** (Q5): "yes". After three sends
  in a row without an outcome, the controller stops sending that ruleset and
  alerts an operator (`docs/controller-recovery-design.md`, Sends without an
  outcome). The number three, a default, is my choice.

Later on 2026-12-23 the user also approved five points about carrying out
this design. They are recorded under "Implementation steps".

After that, on the same day:

- **U13. Three configuration files.**
  - *The user asked:* "Do they have common settings or do they just have
    their own sections in the same file? I wonder if it would be neater to
    have /etc/surma/{agent,helper}.conf files separately?"
  - *The session proposed* `surma.conf` for how to reach the controller,
    `endpoint` and `ca_cert` included, read by both services; `agent.conf` for
    the token file, the Network Agent's timers, logging and its
    `landlock_required`; and `helper.conf` for `boot_wait_limit` and the
    Helper's `landlock_required`. The last two could be optional, with
    defaults and a log line when missing. Its reasons: a mistake in a setting
    of the Network Agent's alone must not stop the Helper and leave the host
    without rules at the next boot; the controller's addresses are not
    written twice; Landlock can be relaxed for one service alone.
  - *The answer:* "yes to both, use the three-file layout". (The other of the
    two is not a matter of this ADR.)
  - *Then four questions were put,* the first of them because the first reason
    is only partly true: separate files keep the Helper running, but the
    Network Agent restores the rules at a boot (D7). *The answer:* "yes to
    all but 3. Use surma.conf only for settings that are used by both."
    1. Yes: with a mistake in `agent.conf`, the Network Agent ignores the
       file, uses the strict Landlock setting, restores the saved rules, logs
       the error and does not contact the controller until the file is
       corrected and the service restarted. The user was told that the
       controller then sees the host as disconnected, and that this is built
       in step 4.
    2. Yes: one log line when an optional file is missing, and a report of a
       missing `agent.conf` to the controller once there is a connection. The
       user was told what a missing file means: `failsafe_timeout` is off,
       and a boot wait above 30 s is back at 30 s.
    3. No to leaving `endpoint` and `ca_cert` in `surma.conf`. The user was
       told that moving them divides the settings for the controller between
       two files and makes `agent.conf` required.
    4. Yes: step 2 in two pull requests, six for #29 instead of five. The
       user was told that until 2b `boot_wait_limit` is checked but has no
       effect.
  - *What follows, and is my reading:* the third answer makes `agent.conf`
    required, so only `helper.conf` is optional. A missing `agent.conf` is an
    error like any other in that file, and the first answer applies. The
    report to the controller in the second answer then has no case left:
    without the file there is no `endpoint` and no connection to report over.
  - *The failsafe after a mistake:* that a configured failsafe is then not
    entered follows from ignoring the file, and is my choice (A22). Before
    answering, the user was told only that `failsafe_timeout` is off when the
    file is missing. That the same holds for any mistake in it, the user was
    told after the answer, on 2026-12-23. Asked on 2026-12-24 whether it is
    acceptable that any mistake in `agent.conf` also turns off a configured
    `failsafe_timeout`, the user accepted it: "yes to both". (The other
    question is not a matter of this ADR.)
  - *The limits of the answers:* they do not mention the sections, which keys
    are required, the defaults other than those named above, owners and modes,
    what counts as missing, or the log lines. Those are mine (A22).

On 2026-12-24, for step 3:

- **U14. CI and the rustix features.** The user answered three questions with
  "yes to all three":
  1. The two Tier 2 commands in CI cover the whole workspace and skip the
     `whole_program_` tests ("Implementation steps").
  2. A further step of that CI job runs the `whole_program_` tests as root.
     This departs from the user's decision of 2026-12-13 (ADR 0002, D2).
  3. The approved rustix features include what `std` turns on: rustix's
     `alloc` and the `std` feature of `bitflags` (D11).

The same day, for step 4:

- **U15. Two pull requests, the tests as root and the dependencies.** The
  session asked:

  > 1. Two pull requests: split step 4 into 4a, the network agent, and 4b,
  >    which only removes unused code. I recommend it.
  > 2. Root tests in CI: add six tests for `surma-agent`, 13 in total. They
  >    create and remove `/var/lib/surma`, and one case starts `surma-agent` as
  >    root, without privileges, to show that it refuses to run.
  > 3. Dependencies of `surma-agent`: remove our own internal crate
  >    `surma-nlsock`, and change the `rustix` features from `event` and
  >    `process` to `event` and `std`. No outside crate or version changes.
  >
  > Do you approve all three?

  The user answered: "Yes." Nothing else was approved with it. What else the
  two parts contain and the tests check is mine (A25).

On 2026-12-25, for step 5:

- **U16. Two more tests as root.** The session asked: "Do you approve adding
  these two root tests to CI and the test virtual machine?" The user answered:
  "Then it's okay."
  - The session had described the tests: they start `surma-host-id` as root but
    without any special privileges, the way systemd will later; they create and
    remove only `/etc/surma` and a temporary folder, and refuse to run if
    `/etc/surma` already exists; 15 root tests in total.
  - Nothing else was approved with it. What the tests check, and the lock and
    the checks of the directories in D8, are mine (A26).

On 2026-12-25 and 2026-12-27, before #30:

- **U17. Wrong owner, group or permissions.**
  - *On 2026-12-25 the session asked:* "Do you approve all five: the scope with
    two pull requests, the three folders created by Surma's setup file, the
    limits, creating the Ubuntu 22.04 virtual machine, and keeping systemd out
    of CI for now?" *The user answered:* "Yes to all except: 2. I think surma
    should just exit with an error if the ownership and/or permissions are not
    what they should be."
  - *On 2026-12-27 the session asked:* "Do you approve all three: keeping
    `agent.conf` as an exception that logs the error and still restores the
    rules, letting the package create only the missing folders at
    installation, and a separate pull request for the permission checks?" *The
    user answered:* "yes to all three".
  - *What the points of 2026-12-25 were,* in the session's list:
    1. *Scope.* #30 includes the full hardening list of spec §39 and comes in two
       pull requests, the second with the memory limit once it is measured.
       Trying further options stays in #34. *Approved.*
    2. *Folders.* Surma's `tmpfiles.d` file creates `/etc/surma`, `identity/` and
       `ruleset-keys/`. *Not approved;* the answer of 2026-12-27 takes its
       place: the package creates only the missing ones, at installation (D2).
    3. *Limits.* At most 64 open files for each service, 4 threads for the
       Helper and 8 for the Network Agent, no CPU limit, and no memory limit
       until it is measured (D3). *Approved.* The user is asked for the value of
       the memory limit then, and whether Surma states how much memory a host
       needs at least (ADR 0002, V1). It is measured since 2026-12-28; both
       answers are still open (O10).
    4. *An older system.* A second virtual machine with Ubuntu 22.04. *Approved.*
       The user sees the exact versions of the compiler and `nft` packages
       first, and they are installed only after a separate yes. *Given on
       2026-12-28:* the session asked for two things, of which one was to install
       the 24 packages, rustup 1.29.3 and Rust 1.98.1 in that machine and to run
       the same systemd checks there. The user answered: "Yes to both. Carry on".
       The other thing did not concern this ADR. The 15 tests as root (U16) are
       not part of it and were not run there.
    5. *CI.* No systemd in CI for now: until #57, CI compares the unit files as
       text and never starts them, `systemd-analyze verify` runs only in the
       virtual machines, and there are no new tests as root. *Approved.*

  The exact rules for owner, group and mode are mine. They are in A27, with what
  the session had told the user before the second answer. What I added to the
  units is in A28.

On 2026-12-28, for #30:

- **U18. systemd keeps trying when the socket fails.** The session asked: "Do you
  approve changing the Helper's unit, in this pull request, so that systemd
  keeps trying when the socket fails?" The user answered: "yes to both". The
  other question, and the rest of the answer, did not concern this ADR. How the
  unit does it is mine (D3, A28).

Everything else in this ADR is a design decision of its author, not the
user's.

### Open questions

None. The other questions are answered (U9 to U13); Q4 keeps its number.

- **Q4. A certificate lost at enrollment.** Closed: see ADR 0006, D1 to D6.
  The user first answered: "This must be investigated more thoroughly". It was
  investigated, and on 2026-12-23 the user had the retry written as a design,
  together with a way to notice copies of a host (ADR 0006, User decisions).

## Assumptions

Each item is my own judgement, not a requirement from the user, the issue,
the spec or an earlier ADR.

- **A1.** The numbers: `Backlog=8`; `ACCEPT_INTERVAL` 100 ms;
  `ACCEPT_RETRY` 1 s; `RECONNECT_INTERVAL` 1 s; `VERSION_RETRY_INTERVAL`
  60 s; `WATCHDOG_RETRY_INTERVAL` 100 ms; `STATUS_INTERVAL` 1 s;
  `PENDING_ATTEMPTS` 2; `TimeoutStartSec=` 45 s for the Helper and 30 s for
  the other two (accepted by the user for the Helper and `surma-host-id`,
  U10); `boot_wait_limit` from 10 to 300 s; `EXTEND_RETRY_INTERVAL` 100 ms.
  The default of 30 s is the user's.
- **A2.** The boot wait limit counts from the start of the process, not from
  the start of the unit's job, which is slightly earlier.
- **A3.** On a first start, `surma-host-id` may take up to 30 s before the
  Helper starts, if the kernel's random generator is not seeded. The network
  waits for both. This can happen once per host.
- **A4.** The unit and program names, the status texts, exit codes 14 and 24,
  and `surma-host-id`'s use of the services' codes.
- **A5.** The Helper learns the Network Agent's UID from the socket file.
  Looking up the name would need a parser for `/etc/passwd` or the C
  library's name service in the privileged process.
- **A6.** Root is refused as a peer. Nothing of Surma's connects as root,
  and tests use their own UID.
- **A7.** The Helper accepts the first connection, not the newest.
- **A8.** A version mismatch leads to retries, not to an exit. An exit would
  help only if the Network Agent is the older of the two.
- **A9.** `/var/lib/surma` not being empty is the sign of an enrolled host. A
  stray file there prevents the creation of an ID, which is reported and
  easily repaired. The opposite mistake would be silent.
- **A10.** The condition on the token names the default path. A host whose
  `agent.conf` sets another `token_file` needs a drop-in for the unit, or a
  `host-id` supplied in advance.
- **A11.** `host-id` is a version 4 UUID. The Helper and the controller
  accept any 16 bytes that are not all zero.
- **A12.** A failed `STATUS=` is tried again once per second and never ends
  the process.
- **A13.** If `ruleset.bin.new` cannot be written, the commit goes ahead.
- **A14.** While the Helper holds no ruleset, a pending `ruleset.bin.new` is
  tried before `ruleset.bin` (D9), although nothing shows that it was
  committed: it is signed for this host, newer than `ruleset.bin`, and the
  controller wanted it in force. My first version deleted it. That was
  wrong: it could have thrown away the ruleset in force and brought back an
  older one.
  - It is kept after every refusal, not only after those whose cause is
    known to lie elsewhere. A refused attempt costs little and changes
    nothing, and a list of codes could be wrong.
  - The attempts are counted in memory only, so a restart of the Network
    Agent starts the count again. A ruleset that makes the Helper fail then
    costs up to two failures of the Helper at every boot, until a newer
    ruleset is committed. If the Helper fails before it is ready, boot
    continues without waiting for it (spec §4).
- **A15.** The Network Agent reports a missing Helper to the controller
  (`AgentStatus.helper_state`), and the controller sends no ruleset while it
  is missing (`docs/controller-recovery-design.md`, The helper is missing).
- **A16.** The Helper needs no more than the listener and one connection at
  a time; both are created by it or given to it.
- **A17.** `BEAT_INTERVAL` 10 s, one look per second and `HUNG_TICKS` 30
  give the Network Agent the same 30 s as systemd's watchdog gave it.
- **A18.** `abort()` rather than an exit code: `exit()` runs code that can
  wait for a lock which the hung loop holds. SIGABRT would normally leave a
  core dump; D7 prevents that.
- **A19.** A host whose answer was lost at enrollment keeps its ID and key,
  and the controller accepts both again, with the same token (ADR 0006, D1) or
  with a new one (D8).
- **A20.** The codes `state.ruleset_not_saved`,
  `state.older_ruleset_restored` and `state.host_id_mismatch`.
- **A21.** The interface of `serve`, `take_limit_reached`, `wait`,
  `ConnectLog` and the module `log`; the log lines of D7 that are not in ADR
  0004; `CONNECT_LOG_INTERVAL` 60 s; `Notifier` in `surma-helper` only; the
  place of the packaging files; how the tests of the whole programs work (that
  they run as root in CI is U14, and for `surma-agent` U15); where
  the tests of both programs together are, and that dev-dependencies count in
  D11's lists; `AgentLoop::take_answer`; and the content of the
  implementation steps, the configuration files and `AgentLoop` in step 2
  included. The user approved starting the code in five pull requests in this
  order, and later step 2 in two (U13) and step 4 in two (U15;
  "Implementation steps").
- **A22.** For the three configuration files, everything that U13 does not
  quote or list as told to the user:
  - the sections, and `[controller]` in two files. The name says what the
    keys are about, and a key in the wrong one of the two is an error;
  - `endpoint` as the one required key of `agent.conf`, and the default of
    `ca_cert`, the path that D2 gives the file. A CA certificate that is not
    there cannot be mistaken for one that is;
  - owners, groups and modes; what is missing and what is faulty; the read
    order; the two new log lines; no hint at the right file for a misplaced
    key; the types and functions;
  - that the Network Agent does not use correct lines of a faulty
    `agent.conf`, does not read it again, and does not enter the failsafe
    without it, also when `failsafe_timeout` is set in it. The user accepted
    the last of these three on 2026-12-24 (U13); that answer does not cover
    the other two;
  - exit 11 for an unusable `agent.conf` in the single process, and that
    `endpoint` is required there although nothing uses it yet. The file that
    is valid now then stays valid, as far as its keys go, when #37 and #41
    use it.
- **A23.** Of "Behaviour per call" and the mapping in step 2b, everything that
  D5 and D6 do not say. Among it: errno 90 for an impossible length; that the
  steps after the end of a connection are still done in the same call, and
  that an `Err` of theirs wins; that the status text is computed once per
  `message`; when each time counts in `wake_at`; and that `held` does not
  follow a commit.
- **A24.** For step 3, everything about the listener, the privileges and the
  tests that D4 and D7 did not say before 2026-12-24: that a listening socket
  that was shut down ends the Helper; the pause after an accept that found
  nothing; the order of the checks within the listener and the socket file;
  the second reading of the privileges and the line `privileges_not_cleared`;
  how the bounding and ambient sets are read, and the number 40 in it; that a
  connection which cannot be checked is closed and logged, and does not end
  the Helper by itself; the labels in D7, which ADR 0004 had left to the code
  for the most part; and which tests are ordinary ones. Also the rule for the
  groups, then at most one besides the service's own and now exactly one (A27),
  that a repeated one counts once, and that this one is not compared with
  `surma`; that saved and filesystem IDs are not read; that a service without
  a visible parent does not start; that all groups are logged, however many; that the number of whole-program tests is written down and
  compared (that it is 13 after step 4a is U15, and 15 after step 5 U16); and
  that leftovers of
  a killed run are removed by hand.
- **A25.** For step 4, everything about the Network Agent's start, its loop and
  its log lines that this ADR did not say before the amendment for step 4:
  - that the saved ruleset is read before the connect and not after it. While
    the Helper is stopped, this reads the file once per second for nothing. In
    return the log shows an unusable file also while the Helper is missing,
    and no reading of files delays the first message on a connection;
  - that the line about the saved ruleset is repeated only when the outcome
    changes, and that a missing `/var/lib/surma` counts as unusable and not as
    missing. It does not end the program;
  - no limit on the rate of `connected` and `connection_ended`;
  - that the two kinds in `ConnectLog` do not influence each other, that two
    errnos in turn are logged every time, and that a failed `SO_PEERCRED` is
    logged as `connect_failed`;
  - that the wait for the kernel's random generator counts against the
    watchdog's 30 s;
  - that the thread of `start_watchdog` ends after `on_hang`;
  - the order of the lines in one turn;
  - `check_privileges` and `SOCKET_PATH` in `surma-agent-io`;
  - what the two parts of the step contain and what the six tests check, as
    far as U15 does not say it;
  - that no test shows exit 13 for a watchdog thread that cannot start, exit
    32, or that the program itself aborts when it hangs: a test would need a
    way into the program that production does not have. The review reads this
    code, and Tier 3 tests both watchdogs.
- **A26.** For step 5, everything about `surma-host-id` that this ADR did not
  say before the amendment for it:
  - the lock, that it is never waited for, and its cost: a service user can
    prevent the creation (D8);
  - that `/etc` is not on NFS. According to flock(2), an exclusive lock there
    needs a file opened for writing, so the creation would fail;
  - the check of `/etc/surma` and `identity/` before anything is written;
  - that only "does not exist" counts as missing;
  - that an existing `host-id` which is malformed or has a wrong owner, group or
    mode is left alone and reported as `host_id_exists`. That an existing name is
    never replaced was in D8 before;
  - that a second name left by a crash stays until a reset;
  - exit 14 for a failure after the link, although the ID exists;
  - the errno values 2, 11 and 0 in `host_id_not_created` (D7);
  - the test of its dependencies, and the names and cases of all its tests, as
    far as U16 does not say it.
- **A27.** For the checks of owner, group and mode, everything that U17 does
  not quote.
  - *What the session had told the user* before the second answer. The user did
    not object, but was not asked to decide these points one by one:
    - the group counts too, and so do permissions that are too open: 0644 and
      0755 are now refused;
    - a missing or malformed host ID does not stop the Helper, wrong
      permissions on it do;
    - `/var/lib/surma` works as before;
    - no program reads the CA certificate and the enrollment token yet, and
      their checks come with the code that reads them;
    - a running host keeps its rules without repair, and after a reboot it has
      none of Surma's rules until the permissions are corrected.
  - *The rule* (D2): the exact owner and group; the highest and the lowest mode
    for each path; that a stricter mode is accepted, and that one which shuts
    the group out is refused although the kernel would refuse the read anyway,
    because the log then names the cause; the special bits; ACLs.
  - *The groups* (D7): the IDs are taken from the process and not looked up, so
    a service needs exactly one other group, and `surma-host-id` a GID that is
    not 0. A service with a wrong second group reports the files as wrong,
    although the service is.
  - *What a fault does:* that access denied counts like wrong permissions; that
    `identity/` and `host-id` are among the paths that end the Helper, against
    my own earlier design (D8); that `/var/lib/surma` does not end the Network
    Agent. systemd sets the owner and mode of that directory at each start of
    the service (`StateDirectory=`), and a Network Agent that ends because of a
    bad file there could never receive the ruleset that replaces it.
  - *The two log lines,* that they show numbers and the highest mode only, and
    the order of the checks in `surma-host-id`.
  - *The directories* (D2): their owners, groups and modes; that the package
    creates them after `systemd-sysusers`; that a symlink counts as existing;
    that installing does not start Surma; both orders for a configuration
    management tool; and that `tmpfiles.d` is not used. The user approved that
    the package creates only the missing folders at installation.
  - *The interface and the tests.* No test covers ACLs, SELinux or the
    package's script (#55).
- **A28.** For the unit files, everything that U17 does not say:
  - the comment line at the top of each file; that the shared list and then the
    limits come last in `[Service]`; no `IPAddressAllow=` before #41;
  - the reasons for the limits, and the counts they rest on (D3), which I read
    from the code. The sixth run confirmed the counts of running services, not
    the most at once; no `LimitNPROC=`; no limits for `surma-host-id`;
  - that `identity/` has no `-` in `ReadWritePaths=`, so that a missing one
    fails the unit before the program runs (D7);
  - that the programs do not look for further open descriptors at their start.
    It would mean reading `/proc` in the privileged program, to guard against
    something that only root can cause (spec §15);
  - that a network file system for `/etc/surma` or `/var` is not supported (spec
    §4, Risks at boot);
  - what `units.rs` forbids besides comparing the text, and what the run in the
    virtual machine covers;
  - that a test client replaces the ruleset when the memory is measured (spec
    §40); the three steps of that measurement; that the highest peak of all of
    them is the figure for `MemoryMax=`; and the stricter limits of V14;
  - for U18: `Wants=` as the way to do it, its cost that a stop of the socket
    alone no longer stops the Helper, the rule against `Requires=`, `Requisite=`
    and `BindsTo=` in every unit, and that the mounts stay an exception.

## Consequences

- The rules are repaired while the Network Agent is down, restarted or
  upgraded.
- An administrator can treat the two as ordinary services.
- From step 4 on, a mistake in `agent.conf` stops neither service and leaves
  the rules in force, also after a boot, except on a kernel without Landlock
  (D7). Its cost is silence: the host gets no updates, its certificate is not
  renewed, a configured failsafe is switched off, and only the Network
  Agent's log and the controller's view of a disconnected host show it. A
  mistake in `surma.conf` or `helper.conf` still leaves a host without
  Surma's rules at the next boot, so a service should be restarted after its
  file was changed.
- Wrong permissions have the same effect (U17): a wrong owner, group or mode of
  `/etc/surma` or of anything the Helper reads there leaves the host without
  Surma's rules after a boot until it is corrected, and only a restart shows it
  earlier (D7). A tool that writes these files must set all three. A host that
  has worked with 0644 or with another group no longer starts Surma.
- Operators have new steps: place the token before `surma.target` starts, or
  restart it afterwards; restart both services after replacing files by
  hand; reset clones; restore a lost `host-id` from the controller.
- The Helper gains the code that accepts and drops connections. I estimate
  100 to 150 lines in the loop and the listener and about 10 in
  `surma-ipc`, from reading the present code.
- `/etc/surma` and `/var` must not be on a network file system (spec §4, Risks
  at boot).
- Until #29-#34 are complete, neither service must be shipped (spec §57).

## Open items

- **O1.** Closed: Q4 is answered by ADR 0006.
- **O2.** #31 and #32: how much of Landlock and seccomp is left to systemd
  for the first release. #32 also denies io_uring to both services (D3).
- **O3.** Closed: the controller notices two hosts with one certificate by the
  continuity value of ADR 0006, Part 2.
- **O4.** Whether the programs in `/usr/lib/surma` get the right SELinux
  label on RHEL 9, and which domain the services run in.
- **O5.** The remaining virtual machine tests ("Not tested" above), on
  systemd 252 first: automatic restarts, the socket's `PartOf=` and the new tries
  after the socket failed depend on the version. On 249 and 255 they work (sixth
  run, V9, V10, V17 and V18).
- **O6.** A saved ruleset that stays stale because the Network Agent
  restarted before it could repair the copy (D9). The controller could send
  the ruleset again for saving only. Nothing is designed for this.
- **O7.** Closed: the Network Agent finds the controller by the configured
  addresses, or through the configured proxy (ADR 0007, D7 and D8).
- **O8.** A ruleset refused for a passing reason, for example
  `APPLY_FAILED` because the kernel was out of memory, is not sent again
  while the stream stays open: the controller sends a snapshot at most once
  per stream for each active generation. The host then keeps its older
  ruleset until the next stream or the next ruleset. This gap is older than
  this ADR. Nothing is designed for it.
- **O9.** Closed: the package creates `/etc/surma`, `identity/` and
  `ruleset-keys/` once, at its installation, each only if it is missing, and
  never changes an existing one (U17, D2). The script is part of #55.
- **O10.** The value of the Helper's `MemoryMax=`, and whether Surma states how
  much memory a host needs at least (ADR 0002, V1). The user decides both (U17).
  The unit is measured: the highest peak was 41.4 MiB, and with a listener the
  host's available memory fell by up to 494 MiB for a moment ("Virtual machine
  results so far", sixth run; spec §40).

## Sources

Read by me through a tool that summarises pages, so short quotations were
checked and whole files were not:

- systemd v249, https://raw.githubusercontent.com/systemd/systemd/v249/:
  - `src/core/socket.c`, `src/shared/socket-label.c`: who creates the
    directory and the socket, when the owner is set, a pending stop
    refuses connections, and the socket cannot start while its service
    runs;
  - `src/core/unit-dependency-atom.c`, `src/core/transaction.c`,
    `src/core/job.c`, `src/core/unit.c`, `src/core/service.c`: `PartOf=`
    passes on stops and restarts; `StopPropagatedFrom=` also acts on an
    unexpected stop; the order of restarts; which notification fields are
    handled, and that `NotifyAccess=main` compares the sender's PID;
  - `src/core/manager.c`: a notification is assigned to a unit by the
    sender's PID; there is one notify socket, a datagram socket at
    `systemd/notify` in the runtime directory; one message is read per
    dispatch, with priority "normal minus 8", ahead of ended processes
    (minus 7) and signals (minus 6);
  - `src/core/service.c`: `NOTIFY_SOCKET` is not set for the main process if
    `NotifyAccess=none`;
  - `src/core/service.c`, `man/sd_notify.xml`: `EXTEND_TIMEOUT_USEC=` moves
    a running timeout to the given time from now, only ever to a later
    moment; 0 and an invalid number have no effect; the first message must
    arrive before the original timeout is over;
  - `src/core/namespace.c`: the source of a bind mount is looked up in the
    host's tree, and a missing source without `-` is an error;
  - `src/coredump/coredump.c`: systemd-coredump stores nothing if the
    process's core limit is below one page;
  - `src/shared/condition.c`: the conditions of D8. `ConditionPathExists=` uses
    `access()`, which follows symlinks;
  - `src/shared/seccomp-util.c`: the members of `@network-io`, `@process`,
    `@aio` (which includes the three `io_uring_` calls) and
    `@system-service` (which includes `@aio`, and lists `flock` and
    `getrandom` directly);
  - `src/systemctl/systemctl-util.c`: the warning names only active
    triggering units;
  - `man/systemd.exec.xml`: `StandardInput=socket`; `ReadWritePaths=` inside
    read-only trees; `ProtectSystem=strict`; `RestrictAddressFamilies=none`,
    which does not affect sockets passed in;
  - `man/systemd.socket.xml`, `man/systemd.unit.xml`,
    `man/systemd.service.xml`, `man/sysusers.d.xml`.
- Linux v5.15, https://raw.githubusercontent.com/torvalds/linux/v5.15/:
  - `net/unix/af_unix.c`: connecting needs write permission on the socket
    file; what `SO_PEERCRED` shows on each side; what accept and `poll` give
    for a listening socket that was shut down, with `net/core/datagram.c` for
    a non-blocking accept;
  - `drivers/char/random.c`, `lib/uuid.c`: `/proc/sys/kernel/random/uuid`
    does not wait for the generator to be seeded; `getrandom()` does, and
    meanwhile collects entropy itself, about once a second;
  - `fs/coredump.c`: a non-dumpable process is not dumped, by file or pipe;
    `RLIMIT_CORE` does not limit a pipe;
  - `kernel/ptrace.c`: tracing a non-dumpable process needs
    `CAP_SYS_PTRACE`, and a process may always see itself;
  - `kernel/cred.c`: when the setting is reset; `fs/proc/base.c`,
    `fs/proc/fd.c`: who owns the files in `/proc/<pid>`, and access to one's
    own `fd`;
  - `security/commoncap.c`: at every successful `execve()` the saved and the
    filesystem UID are set to the effective UID, and the GIDs likewise;
  - `kernel/groups.c`: `setgroups()` sorts the list and keeps duplicates, and
    `getgroups()` returns it as it is;
  - `net/core/sock.c`, `kernel/pid.c`: `SO_PEERCRED` gives the peer's PID as
    seen from the reader's PID namespace, and 0 if it has none there.
- execve(2), https://man7.org/linux/man-pages/man2/execve.2.html: the
  effective IDs are copied to the saved ones. It does not mention the
  filesystem IDs.
- pid_namespaces(7), https://man7.org/linux/man-pages/man7/pid_namespaces.7.html:
  `getppid()` gives 0 if the parent is in another PID namespace; which
  processes are visible.
- systemd, https://raw.githubusercontent.com/systemd/systemd/:
  `v249/src/core/execute.c`: the supplementary groups of a service are those
  of its user in the group database, with its GID, and then those of
  `SupplementaryGroups=`, appended without removing duplicates; all three GIDs
  are set;
  `main/man/systemd.exec.xml`: `PrivatePIDs=` came with version 257 and makes
  the service PID 1 of a new namespace.
- PR_SET_DUMPABLE(2const),
  https://man7.org/linux/man-pages/man2/PR_SET_DUMPABLE.2const.html.
- unix(7), https://man7.org/linux/man-pages/man7/unix.7.html.
- flock(2), https://man7.org/linux/man-pages/man2/flock.2.html: an exclusive
  lock needs no particular open mode, except on NFS, where the file must be
  open for writing; two descriptors opened separately conflict, also in one
  process.
- acl(5), https://man7.org/linux/man-pages/man5/acl.5.html: "If the ACL has an
  ACL_MASK entry, the group permissions correspond to the permissions of the
  ACL_MASK entry."
- systemd's manuals for D2, who creates the directories:
  - `tmpfiles.d`, v249,
    https://raw.githubusercontent.com/systemd/systemd/v249/man/tmpfiles.d.xml:
    for `d`, "The mode and ownership will be adjusted if specified." The current
    manual, https://www.freedesktop.org/software/systemd/man/latest/tmpfiles.d.html,
    has a prefix `:` for values that count only when the directory is created.
    I did not find it in that of v249;
  - `sysusers.d`, v249,
    https://raw.githubusercontent.com/systemd/systemd/v249/man/sysusers.d.xml:
    systemd-sysusers "will do nothing if the specified users or groups already
    exist".
- `systemd.exec`, v249,
  https://www.freedesktop.org/software/systemd/man/249/systemd.exec.html: if an
  existing `StateDirectory=` has another owner or group, systemd changes both
  for it and everything below it, and it adjusts the mode of the directory
  itself (A27).
- For the unit files:
  - `systemd.exec`, v249,
    https://raw.githubusercontent.com/systemd/systemd/v249/man/systemd.exec.xml:
    a path in `ReadWritePaths=` with a leading `-` is ignored if it does not
    exist; status 226 means "Failed to set up mount, UTS, or IPC namespacing";
    `PrivateTmp=` brings requirements for the mounts of `/tmp` and `/var/tmp`
    and the order after `systemd-tmpfiles-setup.service`. In
    `src/core/unit.c` of the same version, only `/var/tmp` is a requirement; for
    `/tmp` there is a weaker dependency on `tmp.mount`;
  - `systemd.mount`, v249,
    https://raw.githubusercontent.com/systemd/systemd/v249/man/systemd.mount.xml:
    network mounts are ordered after `network.target` and
    `network-online.target`. `systemd.special`, in the same place: "All network
    management software orders itself after" `network-pre.target`;
  - `systemd.resource-control`, v249, in the same place: `TasksMax=` is "the
    maximum number of tasks that may be created in the unit";
  - setrlimit(2), https://man7.org/linux/man-pages/man2/setrlimit.2.html:
    `RLIMIT_NPROC` counts the threads "for the real user ID of the calling
    process";
  - Linux v5.15,
    https://raw.githubusercontent.com/torvalds/linux/v5.15/net/core/scm.c: the
    kernel delivers as many descriptors as fit the receiver's buffer;
  - Linux v6.8,
    https://raw.githubusercontent.com/torvalds/linux/v6.8/net/netfilter/nf_tables_api.c:
    tables, chains and rules are allocated with `GFP_KERNEL_ACCOUNT`, which
    charges them to the memory cgroup of the process. In the same file of v5.15
    the rule has plain `GFP_KERNEL`. The part with sets and elements was cut off
    by the tool in both versions (spec §40).
- For `Wants=` on the socket (D3, U18), systemd v249, v252 and v255,
  https://raw.githubusercontent.com/systemd/systemd/ and then the version. The
  tool cut off parts of the longer files:
  - `src/core/unit-dependency-atom.c`: the failure of a unit's start reaches a
    unit that has `Requires=` on it, not one that has `Wants=`; a stop likewise;
  - `src/core/execute.c`, in v255 `src/core/exec-invoke.c`: a service with
    `StandardInput=socket` is refused without a socket, "Got no socket.";
  - `src/core/service.c`: `Restart=always` covers a start that failed in this way;
  - `src/core/socket.c`: a socket does not start while its service runs. In v249,
    stopping it closes only systemd's own descriptor and leaves the file; this
    was not read for the other two;
  - `man/systemd.unit.xml`, v255: with `Requires=` and `After=`, a unit is not
    started if the other one fails;
  - `man/systemd.socket.xml`, v249: it advises `Requires=` for a service that
    must not start without its socket. Here `StandardInput=socket` prevents that.
- The Rust standard library: `File::try_lock`, stable since 1.89.0, is `flock`
  without waiting, https://doc.rust-lang.org/std/fs/struct.File.html. Neither
  that page nor https://doc.rust-lang.org/std/fs/enum.TryLockError.html says
  whether the error for a held lock carries an errno once it is converted, so
  `create` sets 11 itself. `hard_link` is `linkat` without flags and fails if
  the name exists, https://doc.rust-lang.org/std/fs/fn.hard_link.html.
- RFC 9562, section 5.4 and appendix A.3 (a test vector),
  https://www.rfc-editor.org/rfc/rfc9562.txt.
- rustix 1.1.6 sources (crates.io archive, as locked): `accept_with`,
  `socket_peercred`, `socket_acceptconn`, `getsockname`, `ioctl_fionbio`,
  `capabilities`, `set_capabilities`, `clear_ambient_capability_set`,
  `capability_is_in_bounding_set` and `no_new_privs` are safe functions; so
  are `set_dumpable_behavior` and `dumpable_behavior` in the module
  `process`, whose feature is already enabled, and `getgid`, `getegid`,
  `getgroups` (with `alloc`) and `getppid` there. `UCred` holds a PID that
  cannot be 0, and `socket_peercred` fills it with the kernel's bytes
  unchecked. There is no function for the saved or filesystem IDs.

## Not verified

1. Everything listed as not tested above.
2. That `StopPropagatedFrom=` also acts when the Helper ends unexpectedly (D3). It
   is read from the source of systemd 249 only.
3. How the Helper's retry every 100 ms fares under a flood that is longer or
   stronger than G5. That the order in which systemd serves its queues is the reason for F1 is my
   reading of its source, not a measurement, and so is the opinion that CPU
   and task limits would not prevent it.
4. unix(7) describes `SO_PEERCRED` for stream sockets. The source and test
   S3 show that it works for `SOCK_SEQPACKET`.
5. What systemd does with `SocketBindDeny=` on a kernel without support for
   it.
6. Settled by the sixth run: the real Helper runs with `ProcSubset=pid`.
7. That connecting to a socket through a read-only bind mount, and connecting
   again after the Helper was restarted, work on RHEL 9's kernel and on systemd
   252. On Linux 5.15 with systemd 249 and on 6.8 with 255 they do (sixth run,
   V8 to V10).
8. That Landlock does not restrict connecting to a socket by its pathname on
   the baseline kernels, which the Network Agent does after its lock-down.
9. How long blocking `getrandom()` takes at early boot (ADR 0004, Not
   verified 5).
10. The issue texts, which I cannot read. The issue numbers are those of
    ADR 0004.
11. That io_uring reaches sockets past systemd's filters on the baseline
    kernels. F5 shows only that a ring could be created. The rest I take
    from the way seccomp works (it sees the system call, not the operations
    in the ring) and from the reviewer. Denying it costs these programs
    nothing.
12. That systemd has no listening socket outside `/run` or in the abstract
    namespace on the supported versions. I saw the paths of the notify
    socket in v249 only.
13. That apport respects `LimitCORE=0`. I take it from the session. The
    design does not depend on it, because the kernel does not start apport
    for a non-dumpable process.
14. What the directory `systemd` in the Agent's `/run` (G1) is for, what
    makes it, and all of its contents. Only this was observed: it is there,
    and none of the sockets tried could be reached.
15. `EXTEND_TIMEOUT_USEC=` in a running systemd other than 255. For v249, D6
    rests on the source alone. With 255, a start of 60 s was not ended at
    45 s (H1); the end of an extended start was not seen (H3).
16. Whether other units have time limits of their own that a long
    `boot_wait_limit` exceeds, for example a file system on a device that
    appears only with the network. An administrator who sets more than the
    default should test a boot in which nothing is restored.
17. That systemd gives the services exactly the groups that D7 accepts, on
    versions other than 249 and 255. On these two it does (sixth run, V6). That
    `SupplementaryGroups=surma` in a drop-in lists the group twice was not tried
    (D7).
18. That kernels other than 5.15 set the saved and filesystem IDs at
    `execve()` in the same way. execve(2) says it in general for the saved
    ones only.
19. That the filter of `surma-host-id.service` allows `flock` in versions of
    systemd other than 249 and 255. On these two it does (sixth run, V4 and V5).
20. Settled by the sixth run for systemd 249 and 255: `surma-host-id` works under
    its unit (V3 to V5). That a hostile program in its place is confined was
    tried only with the units of the earlier runs (second run, V1; F5, G7).
21. What D2 says about ACLs. It follows from acl(5); nothing was tried.
22. What a package's script can do on each distribution. For #55. The two orders
    for a configuration management tool in D2 worked on Ubuntu 22.04 and 24.04
    with the package's work done by hand (sixth run).
23. The unit files with the real programs on systemd 252 and on RHEL 9; the most
    descriptors at once in D3 (18 and 14), which are still only counted from the
    code; and the limits of 1 and 2 tasks with a large ruleset (V14 used a small
    one).
24. What spec §4, Risks at boot, marks as not tried.
25. Whether `systemctl status` on systemd 249 hides our log lines while it waits
    for a restart, as 255 does; and why Linux 5.15 charges so little kernel
    memory to the Helper's unit (sixth run).
26. For `Wants=` on the socket (D3): that systemd 252 refuses the Helper without
    its socket and keeps trying, which is read from its source; that `systemctl
    start surma.target` does not bring the socket unit back while the Helper
    runs, also from the source; that systemd gives up a service whose mount
    fails, as it did with the socket before; and why on systemd 255 some tries
    do not log "Got no socket." (V17).
