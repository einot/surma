# Linux/systemd + Rust Security Specification

## Least-Privilege Firewall Agent

## 1. Scope

This specification defines the Linux security architecture and Rust implementation requirements for a firewall agent consisting of two processes, each a systemd service of its own with its own user (§4; ADR 0005):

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

A third program, `surma-host-id`, runs once as root to create the host's ID and then ends (§9).

The implementation language is Rust.

### Implementation status

This specification describes the target. The code on `main` has the two services as separate programs, `surma-helper` and `surma-agent`. Each checks its user and capabilities (§10, §13), prevents core dumps, checks its peer on the socket (§16), and outlives the other (§41). Readiness with the boot wait limit, the helper's status text and its watchdog messages work as §4 describes, and the Network Agent watches itself.

The program `surma-host-id` creates the host's ID as §9 describes.

The systemd units, the users and groups, the sandboxing list and the limits exist as files in `agent/packaging/` (§3, §4, §39, §40). A test compares them with ADR 0005, and nothing in CI starts them. On 2026-12-27 and 2026-12-28 the three programs were run under them by hand in two virtual machines, with systemd 249 and 255 (ADR 0005, Virtual machine results so far, sixth run; the steps are in `docs/development.md`, systemd tests by hand).

Still missing are the package that installs them (issue #55), Landlock (§31), seccomp for the two services (§28-§30) and `MemoryMax=`, whose value the user has yet to decide (§40). Until there is a package, nothing starts any of the three programs on a host. The Network Agent restores `ruleset.bin` but does not write it, and has no code that contacts the controller. None of the three programs SHALL be shipped (§57). ADR 0005, Implementation steps, lists what follows.

### Terms

* *Network Agent* (or *agent*) is the program of `surma-agent.service`, and *Firewall Helper* (or *helper*) that of `surma-helper.service`.
* *Bootstrap* is the start-up phase of a service's process, before its loop (§9).
* *Service restart*, where this document speaks of what the helper holds or of the table, is a restart of `surma-helper.service`. A restart of the Network Agent alone is a new connection to the same helper (§41).

### Supported platform baseline

```
Linux kernel   5.15 or later, or a distribution kernel with the
               required features backported (e.g. RHEL 9's 5.14)
systemd        249 or later
Reference      Ubuntu 22.04, Debian 12, RHEL 9
```

At startup the agent checks for the kernel features it needs (nf_tables with interval sets and rule userdata, the `NFNLGRP_NFTABLES` event group, Landlock), not for version numbers. The nf_tables features are checked by a validation-only batch that the kernel validates and aborts (§25 Kernel features). Landlock availability on the RHEL 9 kernel must be verified. If Landlock is unavailable, each service refuses to start unless `landlock_required = false` is set (§31).

The security design emphasizes:

* no UID 0 in any long-running process;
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

Both dedicated service accounts SHALL have a non-zero UID.

This objective covers the two long-running processes. One program does run with UID 0: `surma-host-id`, which systemd starts before the helper until the host has an ID, and never again. It has no capabilities and no network access, and ends immediately (§9; accepted by the user on 2026-12-23, ADR 0005 U3).

### SO-2: Network Agent has no capabilities

The Network Agent SHALL have:

```
Effective capabilities = 0
Permitted capabilities = 0
Inheritable capabilities = 0
Ambient capabilities = 0
Capability bounding set = 0
```

It SHALL NOT hold `CAP_NET_ADMIN` at any time.

### SO-3: Firewall Helper has only CAP_NET_ADMIN

The Firewall Helper SHALL retain:

```
CAP_NET_ADMIN
```

and SHALL NOT retain any other capability.

Its capability bounding set SHALL contain only:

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

Each service uses a dedicated system user with a primary group of the same name:

```
Network Agent:     User: surma-agent     Group: surma-agent
Firewall Helper:   User: surma-helper    Group: surma-helper
Both:              supplementary group surma
```

The supplementary group `surma` SHALL give read access to what both services must read and neither may change, and nothing else. That is entry to `/etc/surma` and `/etc/surma/identity`, and reading `surma.conf` and `host-id`. §9 lists every file with its owner, mode and readers.

Because the users differ, neither process can signal the other, change its resource limits, or trace it.

Each account SHALL:

* have no interactive login;
* have no password;
* have no supplementary groups other than `surma`;
* own no sensitive host resources;
* have no shell access;
* have no unnecessary filesystem permissions.

Neither service SHALL rely on UID 0.

Each service SHALL verify its user and groups at start-up and SHALL NOT start otherwise: neither its UID nor its GID is 0, each equals the effective one, group 0 is not among its supplementary groups, and besides its own group there is exactly one. That one should be `surma`. The service looks up no names, so it takes the group's ID as that of `surma` when it checks the files (§9). The saved and filesystem IDs need no check, because `execve()` sets them to the effective ones (ADR 0005, D7).

---

# 4. systemd Service

Surma runs as two services (ADR 0005). They SHALL run with these security contexts:

```
                        surma-helper.service   surma-agent.service
UID                     surma-helper           surma-agent
GID                     surma-helper           surma-agent
Capability              CAP_NET_ADMIN          none
CapabilityBoundingSet   CAP_NET_ADMIN          empty
NoNewPrivileges         yes                    yes
```

There are five units. They are given here with the sandboxing options that differ between them; the options that all three services share are in §39, and the limits of the two long-running ones in §40.

The files are in `agent/packaging/`: the units in `systemd/`, the users and groups of §3 in `sysusers.d/surma.conf`, and `/run/surma` in `tmpfiles.d/surma.conf`. ADR 0005, D2 and D3 have the whole text of each, and a Tier 1 test, `agent/crates/surma-helper/tests/units.rs`, compares the files with it. A change to a unit SHALL change this section, ADR 0005 and that test together.

```
# surma.target
[Unit]
Description=Surma
DefaultDependencies=no
Conflicts=shutdown.target
Before=shutdown.target
[Install]
WantedBy=sysinit.target
```

```
# surma-helper.socket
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

```
# surma-helper.service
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
[Install]
WantedBy=surma.target
```

```
# surma-agent.service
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
[Install]
WantedBy=surma.target
```

```
# surma-host-id.service (§9 Host ID)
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
```

```
# tmpfiles.d/surma.conf
d /run/surma 0755 root root -
```

The Network Agent has a `/run` of its own, into which the unit puts only `/run/surma`, so that it cannot reach systemd's sockets or those of other services there (No notifications from the Network Agent, below). In the test, a directory named `systemd` was there as well, and none of the sockets tried could be reached (ADR 0005, G1). `/run/surma` is bound as a directory, because the socket in it is a new file after every restart of the helper. The `tmpfiles.d` file creates the directory at boot, so that the Network Agent can start before the helper ever has; without the directory systemd refuses the start and repeats it.

No unit SHALL set `RuntimeDirectory=surma`. systemd would then give `/run/surma` to the unit's user, who could replace the socket (§16).

The two services have no dependency on each other. The Network Agent has only an ordering on the socket, never `Wants=` or `Requires=`, so that starting it cannot start a helper that was stopped on purpose. The socket is part of the helper's service, so that stopping the helper stops the socket too and no connection can start the helper again. The helper has `Wants=` on its socket, not `Requires=` (Restart policy, below). ADR 0005, D3 gives the reasons, and what each `systemctl` command does.

### Readiness

`Type=notify` makes systemd wait for an explicit readiness message instead of treating the service as started as soon as the process exists. With `Type=simple`, `Before=network-pre.target` would only guarantee that the process had been started before networking, not that any rule was in place.

The network waits only for the Firewall Helper. It SHALL send `READY=1` at the first of these. In cases 1 to 3 the host's starting state is settled; in case 4 it is not:

1. At startup, `table inet surma` already exists, its marker matches this helper's schema version (§42), and its table flags are 0 (a dormant table enforces nothing). This is the normal case after a service restart: the rules survived in the kernel.
2. The first `SYNC_COMMIT` succeeded. At boot, this is the restore of the saved ruleset (§42).
3. The Network Agent sent `STARTUP_COMPLETE` because nothing can be restored: the host has not enrolled yet, or the saved ruleset is missing or failed validation. `protected` is then 0 in `GET_STATUS`, because the table is absent or its schema is outdated (§19 Status), and the agent reports this to the controller.
4. The boot wait limit has passed since the helper's process started, whatever the state of the table. It is 30 seconds unless `boot_wait_limit` in `helper.conf` sets another value (Startup timeout, below). The host may then have none of Surma's rules. The helper SHALL log this at error level and show it in its status text (below). `GET_STATUS` reports `protected` as it is, and the Network Agent reports it to the controller.

The helper judges case 4 only after it has handled a message that was waiting (§53). If it is carrying out a commit when the limit passes, it therefore reports readiness once the kernel has answered. If records of a restore are still arriving, it reports readiness, boot continues, and so does the restore; its commit may then take effect after the network has started.

The helper decides when boot may continue, not the Network Agent, because the helper is the process that commits and observes the kernel ruleset. Nothing is ordered after the Network Agent. With `Type=exec`, its start has succeeded when systemd has executed the program.

The helper connects a datagram socket to `$NOTIFY_SOCKET` during initialization, before Landlock and seccomp are applied, and keeps the descriptor (§15). Afterwards it only writes to that socket; it never creates sockets or resolves paths (§27, §32). If `NOTIFY_SOCKET` is unset, the helper sends no notification. If it is set but empty, does not name an absolute path or an abstract socket (`@`), or is too long for a Unix socket address, the helper does not start (ADR 0004, D8).

### No notifications from the Network Agent

The Network Agent SHALL NOT send systemd any notification, and its unit SHALL give it no way to: none of systemd's sockets in `/run` exists in its view of the file system. `NotifyAccess=none` alone would not be enough. systemd has one notify socket for the whole host, reads every message sent to it, and only then decides whether to ignore it. In a test, a program that sent to this socket without pause stopped systemd from answering for the whole host (ADR 0005, F1). Earlier versions of this document said that the Network Agent cannot notify systemd, but that was true only in effect: systemd ignored what it could nevertheless send.

`/run` is closed as a whole, with one exception, instead of forbidding single sockets, because many services keep theirs there. The Network Agent writes its log to standard error, which systemd has connected to the journal before it starts the program. What this does not close: sockets outside `/run`, and abstract sockets, which have no path and belong to the host's network namespace. Whatever the Network Agent needs from `/run` for name resolution SHALL be added one directory at a time, when that is decided (§26).

The user had allowed the Network Agent to report its own health to systemd (ADR 0005, U8). This section does not use that permission. It is stricter; ADR 0005, U11 records the user's answer and its condition.

### Status text

The helper sends a short, fixed status text (`STATUS=`) when its state changes, which `systemctl status` shows: whether the host is protected, whether it has a host ID, whether the failsafe is active, whether it holds a ruleset with which it can repair the table, and whether the Network Agent is connected or speaks another protocol version. The Network Agent has no status text. If the host is unprotected, the text SHALL always say so first, whatever else is wrong. ADR 0005, D6 has the texts and their order. There are no status files.

### Startup timeout

`network-pre.target` waits until the helper's start job has finished, successfully or not. The helper reports readiness at the boot wait limit at the latest (Readiness, case 4), so a failing or missing restore delays network configuration by at most that time, 30 seconds by default, and never blocks boot.

The limit is `boot_wait_limit` in the `[timers]` section of `helper.conf`, in whole seconds from 10 to 300: decimal digits without a sign, a unit or a leading zero. A missing key, section or file means 30. Any other value is an error in `helper.conf` like every other: the file is rejected as a whole, the helper does not start, and at a boot the network then does not wait for it (§9). 0 is not allowed, because the network would then start without waiting for the restore at every boot. With less than 30 seconds, the network may start earlier without rules; with more, a host whose rules cannot be restored is without a network for longer.

`TimeoutStartSec=45s` is longer than the default limit on purpose, so that systemd does not end a helper that is about to report readiness. It applies to a helper that hangs before it can: systemd then marks the start as failed and stops the unit, `Restart=always` starts it again, and boot continues after 45 seconds. If the limit is above 30 seconds, the helper SHALL ask systemd for more time with `EXTEND_TIMEOUT_USEC=`, up to 15 seconds after the limit, so that the administrator sets one value in one place. It sends this once, from its loop, and tries again every 100 ms until it is sent or the helper is ready. A failure SHALL NOT end the process. In systemd 249 the message can only lengthen the start timeout, never shorten it. A helper that hangs afterwards delays boot until 15 seconds after the limit, and one that hangs before that until 45 seconds.

On the start that creates the host's ID, `surma-host-id.service` runs before the helper and may take up to 30 seconds more if the kernel's random generator is not yet seeded. The user accepted both delays and asked for the limit to be configurable (ADR 0005, U10). The name, the bounds and the rest are the architect's; ADR 0005, D6 has the reasons and the cost of each value.

This is a deliberate fail-open at boot. A host whose network never comes up cannot be repaired remotely, and the host receives its ruleset as soon as the agent reaches the controller. The failure is logged and reported to the controller.

### Watchdog

**Helper.** It sends `WATCHDOG=1` every 10 seconds from its loop, whether or not a Network Agent is connected. If it hangs, for example inside a netlink call, its messages stop, and with `WatchdogSec=30s` systemd kills and restarts the service. The watchdog becomes active once the helper has reported readiness.

Any local program can fill systemd's notify socket. If `WATCHDOG=1` fails with `EAGAIN`, the helper SHALL therefore try again every 100 ms until it is sent. A failed `WATCHDOG=1` never ends the process by itself. This does not help systemd itself, which such a flood harms most (§56).

**Network Agent.** It watches itself, because it has no way to notify systemd (above). Its loop counts up a number at every turn, and turns at least every 10 seconds. A second thread, which does nothing else, looks at the number every second and calls `abort()` when it has not changed 30 times in a row. The process then ends with SIGABRT, and systemd restarts it. This does not repair a process that is stopped as a whole (SIGSTOP), nor a hang before the thread has started. The helper keeps protecting the host in these cases, and its status text shows that the Network Agent is not connected. The thread SHALL be started after Landlock is applied and before seccomp, and the seccomp filter SHALL apply to all threads (`SECCOMP_FILTER_FLAG_TSYNC`). ADR 0005, D6 has the details.

Either watchdog shows only that the loop runs. A helper that is faulty but not hung keeps feeding it, and nothing else restarts such a helper: the end of the connection no longer does (§41; accepted by the user on 2026-12-23, ADR 0005 U5, U8).

### Restart policy

The units SHALL never stop restarting. `StartLimitIntervalSec=0` disables systemd's default limit of five starts in ten seconds. Without it, a crash loop would leave the unit failed, and after the next reboot the saved ruleset would never be restored. `TriggerLimitIntervalSec=0` does the same for the socket. `RestartSec=5s` keeps a crash loop from consuming the host. systemd 254 and later can also grow the delay with `RestartSteps=` and `RestartMaxDelaySec=`; the baseline (systemd 249, §1) does not have them.

`Restart=` acts only when a process of the service has ended or could not be started. If a start fails because a required unit failed, systemd gives up and does not try again. No unit SHALL therefore have `Requires=`, `Requisite=` or `BindsTo=`; a Tier 1 test forbids them (`agent/crates/surma-helper/tests/units.rs`). What remains are the mounts that `RequiresMountsFor=` and `PrivateTmp=yes` need (Risks at boot, below). The helper is not started without its socket all the same: with `StandardInput=socket`, systemd refuses to run it, counts that as a failed start, and tries both again (ADR 0005, D3 and U18).

The processes SHALL NOT exit because of invalid input (§35). Otherwise, whoever controls the input could hold the unit in a restart loop. A mistake in root's own files in `/etc/surma` is not such input: at its start, a service does end because of one, with the exceptions in §9, and starts by itself within seconds once it is corrected.

After an upgrade, the package SHALL restart whichever of the two services are running (`systemctl try-restart surma-helper.service surma-agent.service`), and SHALL NOT start one that was stopped. Between the two restarts the programs may be of different versions; §17 (Version) says what then happens.

### Ordering

The helper's unit follows the pattern of the distributions' own `nftables.service`: no default dependencies, started before `network-pre.target`, stopped at shutdown.

* `After=nftables.service`: if the distribution's `nftables.service` is enabled, its `flush ruleset` runs before Surma restores its table, not after. The helper repairs later flushes once it has evidence of them, which a flush normally gives by an event that names the table (§42, with its limits).
* firewalld is not supported alongside Surma. The package declares a conflict with it, and the agent reports its presence. The unit does not use `Conflicts=firewalld.service`, which would silently stop an administrator's firewall when Surma is installed.
* `After=local-fs.target` and `RequiresMountsFor=` are needed because `DefaultDependencies=no` removes the implicit ordering after local filesystems, the helper reads `/etc/surma`, and the Network Agent's restore reads `/var/lib/surma`.
* `surma-agent.service` SHALL NOT be ordered after `surma-helper.service`. At boot the helper is ready only after the Network Agent has restored the ruleset, so each would wait for the other. It is ordered after the socket instead, on which its connection waits until the helper accepts it.
* `After=systemd-modules-load.service`: the modules that the restore needs (§39) are loaded before the helper's startup probe, rather than on demand.
* The Network Agent retries the controller connection until the network is available (ARCHITECTURE.md §8.4).

### Risks at boot

Only `network-pre.target` waits for the helper; the rest of the boot does not. What can go wrong, and what the host then does ("tested" means with the real programs on systemd 249 and 255: ADR 0005, Virtual machine results so far, sixth run):

* **The socket cannot be created,** for example because the user `surma-agent` is missing. systemd then does not run the helper, and the boot goes on at once without Surma's rules. It tries both again about every 5 seconds, and the rules come back by themselves once the fault is gone. On a running host the rules stay in the kernel meanwhile, without repair. The socket unit is then in the state `failed`, which `systemctl --failed` lists, and `journalctl -u surma-helper.socket` shows the reason; `journalctl -u surma-helper` shows the failed starts, with "Got no socket."; on systemd 255 single tries may lack that line and show only "Failed with result 'protocol'". Tested at a boot and on a running system, with a socket user that does not exist.
* **`/etc/surma` or `/var` on a network file system** is not supported. The mount waits for the network, the network for the helper, and the helper for the mount: for `/etc/surma` through its own `RequiresMountsFor=`; for `/var` through `PrivateTmp=yes`, which requires the mount of `/var/tmp`, and through `surma-host-id.service`, which needs `/var/lib/surma` and runs before the helper. systemd breaks such a circle by dropping one of the jobs, and it may be the helper's. That the circle arises follows from systemd's manuals and source (ADR 0005, Sources); how systemd breaks it is from the architect's knowledge. Nothing was tried.
* **The file system that holds `/var/tmp` cannot be mounted,** also a local one. Because of `PrivateTmp=yes`, the helper and the Network Agent then do not start, although the helper's unit names only `/etc/surma`. The start then fails because of another unit, so systemd probably does not try again by itself (Restart policy, above). For `/tmp` there is only a weaker dependency in systemd 249, by its source. `PrivateTmp=yes` also orders all three services after `systemd-tmpfiles-setup.service`; the architect knows of no circle from that. Not tried.
* **`surma.conf` is missing or wrong,** or another fault in `/etc/surma` ends the helper (§9). The boot goes on at once without Surma's rules, and systemd tries again every 5 seconds. Tested with a mistake in `surma.conf`; the rules came back by themselves once it was corrected. While systemd waits for the next try, `systemctl status` shows only the exit status and none of the helper's log lines (seen on systemd 255); `journalctl -u surma-helper` shows the reason.
* **The Network Agent does not run.** The network waits for the boot wait limit, then starts (Startup timeout, above). Tested with the default limit: it waited 30 seconds.
* **The helper hangs before it is ready.** The network waits 45 seconds, or up to 15 seconds after a longer boot wait limit. Only tried with stand-in programs, and the end of a longer wait was not seen (ADR 0005, Not tested).
* **The random generator is not seeded** on the start that creates the host ID: up to 30 seconds more.
* **`surma-host-id` fails,** or `/etc/surma/identity` is missing. The helper starts and refuses every ruleset (§9). With wrong permissions of `/etc/surma` or `identity/` it does not start either. That it starts, or does not, was tested on a running system, not at a boot.
* **`nftables.service` is enabled.** It runs first, so its flush does not hit Surma's table. A later reload does, and the helper repairs that (Ordering, above). Both tested.
* **The network starts without waiting for `network-pre.target`,** for example on a host that boots from the network, and perhaps with some cloud images. Traffic then flows before Surma's rules are in place. No unit of Surma's can prevent it. Not checked for any image.

### Stopping

Stopping either service, including at shutdown, SHALL NOT change firewall state (§43); the rules stay in the kernel. While the helper is stopped, nothing repairs them. `systemctl stop surma-helper` stops the helper until an administrator starts it or the host boots again; `systemctl stop surma.target` stops both services. To remove Surma's rules, an administrator stops `surma.target` and then deletes `table inet surma`.

`AmbientCapabilities=` is specifically intended for executing a program as a non-privileged user while retaining selected capabilities (§5).

---

# 5. Why AmbientCapabilities Is Used

This section concerns `surma-helper.service`. The Network Agent is started without any capability, and its unit sets `AmbientCapabilities=` to empty.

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

No executable of Surma's SHALL have file capabilities such as:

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

Every service unit of Surma's SHALL use:

```
NoNewPrivileges=yes
```

This sets Linux `no_new_privs`, which prevents `execve()` from granting privileges that the process could not otherwise obtain. In particular, file capabilities and set-user-ID transitions cannot be used to acquire additional privileges after the flag is set.

This is particularly valuable because the architecture does not need to use `execve()` to acquire additional privileges.

The helper's process already possesses the only required capability when it starts. Each long-running process SHALL check at start-up that `no_new_privs` is set.

---

# 8. Process Topology

systemd starts both processes, each from its own executable and as its own user, and creates the socket between them:

```
                         systemd
                            │
        ┌───────────────────┼────────────────────┐
        ▼                   ▼                    ▼
surma-agent.service   surma-helper.socket   surma-helper.service
Network Agent         /run/surma/           Firewall Helper
UID surma-agent       helper.sock           UID surma-helper
CAP = 0                                     CAP_NET_ADMIN
        │                                        ▲
        └──────── connect() ──── accept() ───────┘
```

Neither process starts another. No program of Surma's calls `fork()` or `execve()`.

There is no long-running root process. `surma-host-id` runs as root only on a host that has no ID yet, and has ended before the helper starts (§9). That is usually the first boot. If the bootstrap token arrives later, it is the next start of the helper, when the network may be up and the Network Agent may be running.

---

# 9. Bootstrap Responsibilities

Each service has its own bootstrap phase, which SHALL be intentionally small. It runs in the service's process before its loop and is responsible for:

1. validating the startup environment, including Landlock availability (§31); the kernel features in §1 are checked by the helper's startup probe (§25 Kernel features), and a probe the kernel refuses stops the helper;
2. verifying the user and the capability state (§10);
3. in the helper, checking the listening socket (§16);
4. reading the process's own local inputs (below);
5. establishing the process's security state;
6. closing unused file descriptors (§15);
7. transferring control to the process's loop.

ADR 0005, D7 gives the order for each service. The bootstrap SHALL NOT process untrusted network data, and the helper SHALL NOT accept a connection before its security state is established.

### Files

```
Path                             Owner:group                Mode  Read by
/etc/surma/                      root:surma                 0750  both
/etc/surma/surma.conf            root:surma                 0640  both
/etc/surma/identity/             root:surma                 0750  both
/etc/surma/identity/host-id      root:surma                 0640  both
/etc/surma/agent.conf            root:surma-agent           0640  agent
/etc/surma/helper.conf           root:surma-helper          0640  helper (optional)
/etc/surma/failsafe.conf         root:surma-helper          0640  helper
/etc/surma/ruleset-keys/         root:surma-helper          0750  helper
/etc/surma/ruleset-keys/*.pub    root:surma-helper          0640  helper
/etc/surma/ca.pem                root:surma-agent           0640  agent
/etc/surma/bootstrap-token       root:surma-agent           0640  agent
/var/lib/surma/                  surma-agent:surma-agent    0700  agent
  enroll-key.pem, credentials.pem,
  credentials.new.pem, continuity,
  ruleset.bin, ruleset.bin.new,
  and <name>.tmp of each         surma-agent:surma-agent    0600  agent
/run/surma/                      root:root                  0755  everyone
/run/surma/helper.sock           surma-agent:surma-agent    0600  agent connects
/usr/lib/surma/ and programs     root:root                  0755  everyone
```

Neither service can write anything in `/etc/surma`. The helper writes no file at all. The user confirmed that all of the agent's configuration is under `/etc/surma` and the controller's under `/etc/surma-controller`; the answer does not mention the places of the socket and the state, which had been proposed with them (ADR 0005, U9). The directory `/etc/surma/identity/` is the architect's choice.

### Owner, group and mode

A program SHALL check each path in `/etc/surma` that it reads against the table above, before it opens it and again on the opened file:

* the owner is exactly root, and the group exactly that of the table;
* the mode has no bit that the table does not have, setuid, setgid and sticky included;
* the mode lets the group in: read for a file, search for a directory, and for `ruleset-keys/` both.

A stricter mode that lets the group in, such as 0440, is accepted. 0644, 0755, `root:root 0600` and another group are refused. ACLs are not looked at; with one, the group bits of the mode show the ACL's mask.

If the check fails, the program SHALL log the path, the owner, group and mode it found and those it expects. If access is denied for another reason, a service SHALL log which file or directory that concerns, and the errno; `surma-host-id` SHALL log at least the errno. In both cases the program SHALL end (`surma-helper` and `surma-agent` with exit code 11, `surma-host-id` with 14). The user decided that Surma ends with an error if owner, group or permissions are wrong, with one exception, `agent.conf` (Configuration files, below; ADR 0005, U17). The exact rule is the architect's (ADR 0005, A27).

* `identity/` and `host-id`: wrong permissions stop the helper, unlike a missing or malformed `host-id` (Helper inputs, below). The Network Agent does not read them before issue #37.
* `ca.pem` and `bootstrap-token`: no program reads them yet. The code that reads them brings their check, and what a fault does (issue #37).
* `/var/lib/surma` is not under this rule. The Network Agent checks that it and `ruleset.bin` have the right owner and that neither group nor others can write them. If not, it logs that, restores nothing and keeps running, because it could otherwise never receive a new ruleset.

The files are read only when a program starts (from issue #37 on, the Network Agent reads `host-id` more often, below), so a wrong `chmod` shows at the next restart, upgrade or boot. On a running host the rules then stay in the kernel, but nobody repairs them. **After a boot the host has none of Surma's rules until the permissions are corrected, and its network starts**, without waiting for the boot wait limit. systemd repeats the start every 5 seconds, so that Surma then starts by itself. All this is about a fault that ends a program. With one in `agent.conf` the rules are restored, and after the correction the administrator restarts `surma-agent.service` (Configuration files, below).

The package SHALL create `/etc/surma`, `identity/` and `ruleset-keys/` once, when it is installed, each only if it is missing, with the owner, group and mode above. It SHALL NOT change an existing one (ADR 0005, U17; the script is issue #55). A configuration management tool may fill them after the installation, or create them before it, together with the three groups. Installing the package SHALL NOT start Surma. ADR 0005, D2 has both orders.

### Configuration files

There are three. `surma.conf` holds only the settings that both services use. `agent.conf` holds the Network Agent's own, and `helper.conf` the helper's own. The user decided on the three files and on that rule (ADR 0005, U13). ADR 0004 had one file, `agent.conf`.

ADR 0005, D2 lists the keys and their defaults, and ARCHITECTURE.md §25.1 shows an example of each file. `surma.conf` and `agent.conf` are required, `helper.conf` is optional. A service SHALL check each of its files as a whole and reject it as a whole if any line is malformed or names an unknown section or key, a key of another file included. It SHALL NOT open the other service's file.

A missing or faulty file has these effects. Wrong permissions (above) are a fault like any other here:

* **`/etc/surma` or `surma.conf`:** neither service starts.
* **`helper.conf`:** if it is missing, the helper uses the defaults and logs that. *Missing* means only that the name does not exist. With any other fault, a dangling symlink or an unreadable file included, the helper SHALL NOT start, and SHALL NOT use the defaults. The Network Agent is not affected.
* **`agent.conf`:** the helper is not affected. The Network Agent SHALL start all the same and restore the saved ruleset, because nothing else offers it to the helper at a boot (§42). A mistake in one of its settings must not leave the host without rules. It SHALL use nothing from the file, treat `landlock_required` as `true` (§31), log the error, and SHALL NOT contact the controller or enter the failsafe until the file is corrected and the service restarted. A missing `agent.conf` is treated in the same way. The controller sees the host as disconnected.

For a mistake in `agent.conf`, the user decided that the Network Agent ignores the file, uses the strict Landlock setting, restores the saved rules, logs the error, and does not contact the controller until the file is corrected and the service restarted. On 2026-12-27 the user approved keeping `agent.conf` as an exception that logs the error and still restores the rules, when wrong permissions became a reason to end (ADR 0005, U17). That it then does not enter the failsafe either follows from ignoring the file, which holds `failsafe_timeout`, and is the architect's choice. Before deciding, the user was told that the failsafe is off when the file is missing, and only afterwards, on 2026-12-23, that the same holds for any mistake in it. Asked on 2026-12-24 whether it is acceptable that any mistake in `agent.conf` also turns off a configured `failsafe_timeout`, the user accepted it. That a missing file is treated like a faulty one is the architect's reading of the user's answers (ADR 0005, U13, A22). ADR 0005, D7 has the details and the log lines.

### Helper inputs

The Firewall Helper needs a few values that must come neither from the controller nor through the Network Agent. It reads them itself at start-up:

```
From /etc/surma (root-owned):
    controller addresses, stream and enrollment ports   self-preservation rules
    HTTP proxy address and port, if configured          self-preservation rules
    failsafe prefixes, if configured                    failsafe policy
    ruleset verification public keys                    §19
    host ID                                             §19
    boot wait limit, if configured                      §4

From the owner of /run/surma/helper.sock (§16):
    the Network Agent's UID                             self-preservation rules
```

The parser SHALL be small and hand-written for exactly these keys, not a general configuration library (§49).

The grammar of the files is in ADR 0004, D4: `surma.conf` (`[controller]` with `addresses`, `stream_port` and `enrollment_port`, all required), `helper.conf` (`[timers] boot_wait_limit`, §4, and `[security] landlock_required`, §31), `failsafe.conf`, `ruleset-keys/<id>.pub` and `identity/host-id`. Each is checked for type, owner, group and mode before it is read (Owner, group and mode, above), and read with a size limit. Any error in `surma.conf`, `helper.conf`, `failsafe.conf` or `ruleset-keys/` stops the helper; that `helper.conf` or `failsafe.conf` does not exist is not an error.

`surma.conf` SHALL also accept two optional keys in `[controller]`, `proxy_address` (one address, with the rules of `addresses`) and `proxy_port` (with those of a port). One without the other is a fault in the file. They name an HTTP proxy through which the Network Agent reaches the controller (ADR 0007, D8). The code does not know these keys yet and rejects a file that has them.

A missing or malformed host ID does not stop it, nor does another fault of `host-id` or `identity/` that does not concern permissions, such as a wrong file type or size. The helper then has the all-zero host ID, which no ruleset may carry (§20), so every ruleset is rejected with `bad_host_id` until the file is repaired and the helper restarted. The helper logs this at error level. A host has no ID before its enrollment, and the helper still repairs a failsafe table and reports its state, which a helper that did not start could not.

Wrong permissions of `host-id` or `identity/`, or access denied to them, do stop the helper. Until 2026-12-27 they did not, for the reason just given. That reason is given up for them: the user decided that wrong permissions end the program (ADR 0005, U17), they are never normal, unlike a missing ID, and only root can cause or repair them. The cost is that a failsafe table is then not repaired and the helper's state cannot be asked. No ruleset is lost by it, because without a usable host ID the helper refuses every one (ADR 0005, D8).

Whether a failsafe policy is configured is one value, read once. The IPC state machine's check (§19, `UNSUPPORTED`) and the nftables backend's (§25) SHALL both be derived from it: the helper sets the state machine's `failsafe_configured` from the backend's parsed host configuration (`Host::has_failsafe`, ADR 0002), never from a second reading. If they disagreed anyway, the backend refuses rather than exits (§19 Startup and failsafe).

The Network Agent reads everything else: `surma.conf`, for the addresses and ports of the controller and of a proxy, `agent.conf`, for its own settings, the pinned CA certificate, the bootstrap token, the host ID, its certificate and private key, the continuity value, and the saved ruleset.

### Host ID

The host ID names this installation. The controller signs each ruleset for one host ID, and the helper accepts only rulesets for its own (§19).

`surma-host-id.service` (§4) creates it. systemd runs the program only if all of these hold, and evaluates them itself:

1. `/etc/surma/identity/host-id` does not exist;
2. `/etc/surma/bootstrap-token` exists, so the host is about to be enrolled;
3. `/var/lib/surma` is empty or missing, so the host has not been enrolled. The Network Agent SHALL therefore write nothing there before it has read a host ID.

The program first looks whether the name `host-id` exists, and if so ends without changing anything. Otherwise it checks `/etc/surma` and `/etc/surma/identity`: each SHALL be a directory, not a symlink, with the owner, group and mode above. It takes its own group ID as that of `surma`, which its unit sets, and SHALL NOT start with group ID 0. It draws the ID with blocking `getrandom()`, takes an exclusive lock on `/etc/surma/identity`, and looks for the name again. Then it removes a leftover temporary file, creates a new one in `/etc/surma/identity` (`O_EXCL`), writes and syncs it, gives it its final name with a hard link, which fails if the name exists, and removes the temporary name. A crash therefore leaves no `host-id` or a complete one, and an existing one is never replaced, not even one that is malformed or has wrong permissions. The leftover SHALL NOT be opened for writing: after a crash between the last two steps it is the same file as `host-id`.

The lock keeps two instances apart, for example one that systemd started and one started by hand. The program SHALL NOT wait for it: if another process holds the lock, it fails. If a directory fails its check, nothing is written. If the hard link fails because the name exists by then, the program removes its temporary file and ends as if the name had existed from the start. If any other step fails, it ends with an error. ADR 0005, D8 has the exact order and the reasons.

`/etc/surma` and everything in it may be put in place before the first start, for example by a configuration management tool. The program then only adds `host-id`. `/etc/surma/identity` must exist with the owner, group and mode above: the program does not create it, and creates no ID if it is missing or fails the check. If it is missing, systemd cannot prepare the unit's view of the file system, because `ReadWritePaths=` names the directory. The unit then fails with status 226 (`NAMESPACE`) before the program runs, so exit code 14 and the program's own log lines do not appear; the helper's log names the missing directory (ADR 0005, D7; tested on systemd 249 and 255). The package creates the directory if it is missing (Owner, group and mode, above). A `host-id` supplied in advance is used as it is, needs the same owner, group and mode as one that the program creates, and SHALL be a different one on every host.

The program is the only one of Surma's that runs with UID 0. It has no capability, and its unit makes the whole file system read-only except `/etc/surma/identity`: it can neither change `surma.conf`, `agent.conf`, `helper.conf`, `failsafe.conf` and `ruleset-keys/` nor create one that does not exist. Without a capability, UID 0 could still ask systemd or D-Bus to act for it, or signal other root processes. The unit therefore denies it every socket and the system calls that send signals. It also denies io_uring (`@aio`), through which a process can create and connect sockets without the denied calls.

The helper reads the host ID once, at its start. The Network Agent SHALL read it again before every connection to the helper and before every attempt to enroll, because it can keep running while an administrator repairs the file. Without a usable host ID it SHALL NOT try to enroll.

At enrollment, the Network Agent sends the host ID to the controller, which binds it to the host's inventory record, and then checks that the certificate it receives carries the same ID (ADR 0005, D8). The rest of the enrollment is under Credentials, below.

If `host-id` is missing on an enrolled host, Surma SHALL NOT create a new one (ADR 0005, U4). The Network Agent can still reach the controller, because it uses its certificate. But once the helper has restarted, it refuses every ruleset; it leaves the table in the kernel and no longer repairs it, and after a reboot the host has none of Surma's rules. Both services log the missing file at error level, and the Network Agent reports it. The administrator restores the file from the controller's record and restarts the helper, or resets the host (ARCHITECTURE.md §10.5, Full reset).

An image or template SHALL contain no `host-id`, no bootstrap token and nothing in `/var/lib/surma`.

### Credentials

The Network Agent's private key, certificate and CA chain are its *credentials*. They are kept in one file, so that they always belong together (ADR 0006, D6 and D15). To save one of the files below means to write `<name>.tmp`, sync it, rename it and sync the directory. A leftover temporary file is deleted.

```
enroll-key.pem        the private key, from before the first request until the
                      host has a certificate
credentials.pem       key, certificate and chain in use
credentials.new.pem   the same after a renewal, until the controller has
                      accepted them
```

*Enrollment.*

* The Network Agent SHALL save its key before the first request, after it has read the host ID, and use the same key for every attempt until it has a certificate. If the controller's answer is lost, it asks again with the same token and key and gets the same certificate (ARCHITECTURE.md §10.2).
* It reads the token file again before every attempt. The token is 64 lower-case hexadecimal digits, with at most one line feed after them; anything else is an unusable token.
* It SHALL check that the answer carries its host ID and public key and chains to the pinned root. Then, in this order, it deletes a `continuity` file left from before and syncs the directory, saves `credentials.pem`, deletes `enroll-key.pem`, and connects. After an enrollment the controller refuses an old continuity value.
* If it starts with credentials and `enroll-key.pem` still exists, it SHALL delete that file and sync the directory. Otherwise a later enrollment, for example because the key was stolen, would use the old key again.
* While it has credentials, it SHALL NOT enroll, whatever the token file says. Expired ones count: it goes on connecting with them, so that the controller can raise an alert, and logs an error that says that the host needs a new certificate (ARCHITECTURE.md §10.5). A `credentials.pem` that is malformed, or whose key and certificate do not belong together, counts as missing, and is logged as an error.

*Renewal.*

* It saves the renewed credentials as `credentials.new.pem`, closes its stream, and connects with them.
* When `ContinuityQuery` arrives on that stream, it renames the file to `credentials.pem` and syncs the directory. It SHALL NOT do so earlier: the end of its own TLS handshake does not prove that the controller has accepted the certificate.
* If `credentials.new.pem` exists, it is tried first. The old credentials are tried only after a refusal (below) that came before `ContinuityQuery`, and then each in turn; never after a failed handshake, `RETRY_LATER` or a connection that ended in any other way. If the controller answers with `ContinuityQuery` on the old ones, it does not know the new ones: they are deleted, and the certificate is renewed again.
* The Network Agent renews with 10 days left. It reckons from the expiry the controller sends with the certificate, but never later than 30 days after it received the certificate, and saves this time with the credentials (ADR 0007, D4).
* A `CertRenewalResponse` without a certificate means "not now". The Network Agent keeps the stream and asks again after `retry_after_seconds`, but not before 60 seconds and not later than a day. It does not ask while its last `ContinuityResult` had `stored` false.

*Refusal.* Only the message `REFUSED` from the controller (ADR 0007, D4), at enrollment or on the stream, is a refusal. The controller also refuses revoked and unknown certificates in this way; an expired one already fails the TLS handshake (ADR 0006, D3). The message `RETRY_LATER` and every other end of the connection mean "try again later", with the usual backoff. A failed TLS handshake is a network fault, whatever alert came with it, and so is a refusal by an HTTP proxy. After a refusal the Network Agent SHALL leave the rules, the saved ruleset and the failsafe as they are, and SHALL try again about every 60 seconds. It logs the change of state once, with the controller's reference number, and, if it had shown a continuity value, with the SHA-256 of that value, by which an administrator can recognise it (ADR 0006, D4 and D12).

*The failsafe,* where a timeout is configured. The failsafe timer starts again with each TLS handshake in which the Network Agent has authenticated the controller, that is, verified its certificate and its Finished message. What the controller does then does not matter, also if it rejects the agent's certificate with a TLS alert. The timer does not run while a stream is alive. The Network Agent sends `FAILSAFE_LEAVE` (§19, §42) only once it has received a `ContinuityIssue`: the controller has then accepted this machine. A refusal therefore neither starts nor ends the failsafe.

### Continuity value

On each stream the controller gives the host a new value, which the host shows on the next one. This is how it notices two machines that use one certificate (ADR 0006, Part 2). The Network Agent keeps the last value in `continuity`:

```
offset  size
0       8     "SURMACV1"
8       8     counter, big-endian
16      32    value
48      32    SHA-256 of bytes 0 to 47
```

* After `ContinuityQuery`, it SHALL read the file again, sync the file and the directory, and only then send `ContinuityShow`. Without the sync, it could show a value that a power failure then takes from the disk, and would be refused afterwards. If the sync fails, it logs an error and shows what it has read.
* A missing file is shown as `ABSENT`. A file of another length, with another beginning or a wrong checksum, or one that cannot be read, is shown as `UNUSABLE`.
* After `ContinuityIssue`, at any time, it saves the new value and SHALL report `stored` as true only if all steps of saving succeeded. Otherwise it reports false, logs an error, and keeps the stream. It then tries to save the same value again every 10 minutes, and once that has worked, sends a second `ContinuityResult` on the same stream.
* It checks that the counter is from 1 to 2^62 and the value has 32 bytes, and closes the stream otherwise. It does not compare the counter with earlier ones.
* It has at most one stream to the controller. It SHALL close it before it opens another, and SHALL NOT save a value that came from a stream it has closed.
* It closes the stream if anything other than `ContinuityQuery` arrives first, or nothing within 30 seconds.

### Per-process setup

Every program first turns off core dumps (§35).

Network Agent:

* Verify that it has no capability in any set (§12).
* Start its watchdog thread, between Landlock and seccomp (§4 Watchdog, §33).

Firewall Helper:

* Verify its capabilities, and clear its inheritable and ambient sets (§10).
* Check the listening socket (§16).
* Open its netlink sockets and connect the systemd notification socket (§4, §27).

Each then closes unneeded descriptors (§15) and applies Landlock and seccomp (§31, §28).

---

# 10. Capability State at Start-up

systemd starts each process with the capabilities of its unit. Neither process receives any from the other, and the Network Agent never has one.

Target state:

```
Network Agent:

    UID:            surma-agent
    Permitted:      empty
    Effective:      empty
    Inheritable:    empty
    Ambient:        empty
    Bounding:       empty

Firewall Helper:

    UID:            surma-helper
    Permitted:      CAP_NET_ADMIN
    Effective:      CAP_NET_ADMIN
    Inheritable:    empty
    Ambient:        empty
    Bounding:       CAP_NET_ADMIN
```

The helper never calls `execve()`, so it has no use for the inheritable or ambient sets. It SHALL clear both at start-up. systemd needs `AmbientCapabilities=` only to get the capability across the service's initial `execve()`; after that, keeping it in those sets would only let a later `execve()` pass it on.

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
3. verify that every set of the Network Agent is empty;
4. clear the Firewall Helper's inheritable and ambient sets;
5. verify that the Firewall Helper retains only `CAP_NET_ADMIN`.

A failure to establish the expected capability state SHALL be fatal.

The application must fail closed rather than continuing with an unexpected privilege configuration.

---

# 12. Network Agent Capability Check

The Network Agent has no capability to drop: its unit gives it none (§4). It SHALL verify this rather than assume it, and execute the following logical sequence at start-up:

```
verify:
    user and groups (§3), no_new_privs, PID namespace (§39)
    effective = empty
    permitted = empty
    inheritable = empty
    ambient = empty
    bounding = empty

close unnecessary FDs
establish Landlock
establish seccomp
enter network-agent loop
```

If any set is not empty, the process SHALL exit. It SHALL NOT try to drop the capability and go on: the unit is then not the one Surma ships.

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

and that the inheritable and ambient sets are empty after it has cleared them (see §10). It SHALL also verify its user and groups (§3), `no_new_privs` and its PID namespace (§39).

The capability bounding set inherited from systemd SHALL remain:

```
{ CAP_NET_ADMIN }
```

The helper SHALL NOT attempt to acquire additional capabilities.

---

# 14. Capability Bounding Set

Systemd establishes:

```
surma-helper.service     CapabilityBoundingSet=CAP_NET_ADMIN
surma-agent.service      CapabilityBoundingSet=      (empty)
surma-host-id.service    CapabilityBoundingSet=      (empty)
```

This is a critical defense because the bounding set limits capabilities that can be gained through future `execve()` operations.

Each long-running process SHALL verify the expected bounding-set state during startup (§10).

The architecture should assume that a compromised helper cannot simply execute another binary and acquire an arbitrary capability.

---

# 15. File Descriptor Policy

systemd starts each process with standard input, output and error only. The two processes share no descriptor.

Network Agent:

```
retain:
    IPC socket (one connection at a time)
    required network sockets
    required event/timer descriptors
```

Firewall Helper:

```
retain:
    listening socket, received as standard input (§16)
    IPC socket (one connection at a time)
    nftables/netlink descriptors
    systemd notification socket (§4)
    required event/timer descriptors
```

All other descriptors SHALL be closed.

The helper SHALL NOT inherit:

* configuration-file descriptors;
* writable log descriptors unless explicitly required;
* directory descriptors;
* listening sockets, with one exception: the socket of `surma-helper.socket`, which the helper keeps for its whole life, because it accepts a new connection whenever the previous one has ended (accepted by the user on 2026-12-23, ADR 0005 U8);
* unrelated Unix sockets;
* TTYs;
* descriptors referring to privileged resources.

FD inheritance is considered part of the process's security authority.

How this is ensured and checked:

* No unit SHALL have a setting that passes a program further descriptors (`Sockets=`, `OpenFile=`, `FileDescriptorStoreMax=`). A Tier 1 test forbids them (`agent/crates/surma-helper/tests/units.rs`).
* The programs open every descriptor of their own with close-on-exec, and start no other program (ADR 0005, D1).
* The programs do not look for further descriptors at their start. That would mean reading `/proc` in the privileged program, to guard against something only root can cause (the architect's choice, ADR 0005, A28).
* The run in the virtual machine (ADR 0005, Test plan) SHALL compare `/proc/<pid>/fd` of both running services with the lists above. By the code, the helper then has 8 descriptors: standard input, output and error, a duplicate of the listening socket, the notification socket, two netlink sockets and one connection. The Network Agent has 4: standard input, output and error, and one connection. The run of 2026-12-27 and 2026-12-28 found exactly these numbers on systemd 249 and 255 (ADR 0005, sixth run, V6). It checked that all of the helper's are sockets, but not which descriptor is which.
* `LimitNOFILE=` bounds how many can be open at once (§40).

---

# 16. IPC Transport

The IPC transport SHALL be:

```
AF_UNIX
SOCK_SEQPACKET
/run/surma/helper.sock, created by systemd (surma-helper.socket, §4)
```

The socket provides:

* communication between the two services only, enforced by the owner and mode of the socket file;
* message boundaries;
* reliable ordered delivery;
* no network listener;
* the identity of the peer's user, from the kernel.

Neither process SHALL pass the IPC socket to any additional process.

### The socket file

systemd creates `/run/surma` (root:root, 0755) and the socket in it (surma-agent:surma-agent, 0600). Only root can create, remove or rename anything in `/run/surma`, so no other user can put a socket of its own in this place. Connecting needs write permission on the socket file, so only the Network Agent's user and root can connect.

At start-up, the helper SHALL check that its standard input is a listening `AF_UNIX`, `SOCK_SEQPACKET` socket bound to `/run/surma/helper.sock`; that `/run/surma` is a directory owned by root that neither group nor others can write; and that the socket file gives group and others no permission and is owned by neither root nor the helper's own user. If a check fails, the helper SHALL NOT start. The owner of the socket file is the Network Agent's UID, which the helper uses for the peer check below and for the self-preservation rules (§25).

### Accepting and connecting

The helper has at most one connection at a time. While it has none, it accepts one and checks it in this order:

1. The peer's UID (`SO_PEERCRED`) SHALL be the Network Agent's. Otherwise, root included, the helper closes the connection and logs it.
2. If the peer has already closed the connection, the helper closes it too. The Network Agent gave up on it while the helper was busy.

If either check cannot be made, the helper SHALL close the connection and log it. If the listening socket has been shut down, the helper ends, because only systemd can make another (ADR 0005, D4).

Once a connection has passed, the helper accepts no other connection until this one ends (§41). Others wait in the socket's queue. It leaves at least 100 ms (`ACCEPT_INTERVAL`) between two accepts, so a peer that connects again and again costs little.

`SO_PEERCRED` proves which user opened the connection. It proves neither which program did nor which process holds the descriptor now. The peer check is therefore defence in depth: every message is still untrusted (SO-5).

The Network Agent connects without blocking and SHALL check that the peer's UID is 0. On the connecting side the kernel reports the process that made the socket listen, which is systemd. If it cannot connect or the check fails, it tries again after 1 second (`RECONNECT_INTERVAL`). It sends nothing on a connection whose check failed, logs that as an error, and repeats the log entry while the failure lasts (ADR 0005, D4).

### Exchange model

The protocol is strict request and response. The Network Agent sends requests. The Firewall Helper answers every message it receives with exactly one response, in the order the messages arrived, and sends nothing else: no unsolicited message and never a second response.

The Network Agent SHALL have at most one request outstanding: it sends the next request only after it has received the response to the previous one. The helper does not try to detect a violation; it answers each message in order, and a peer that stops reading its responses is handled under Sending, below.

### Receiving

The helper receives each message with a single `recvmsg()` call, with `MSG_CMSG_CLOEXEC`, into a data buffer of exactly `MAX_IPC_MESSAGE` bytes (§17, §18) and a fixed-size control buffer. It does not use `MSG_PEEK`, and it does not pass `MSG_TRUNC` as an input flag.

* A message longer than the data buffer is cut to the buffer's size: the kernel discards the rest and sets `MSG_TRUNC` in `msg_flags` (recv(2)). This is how an oversized message is detected.
* A return value of 0 is end of file. A zero-length message also returns 0 and cannot be told apart from end of file (recv(2)), so the helper treats both as the channel closing (§43). The Network Agent never sends an empty message.
* `EINTR` is retried, and `EAGAIN` means there was nothing to read. Any other error is a channel failure (§43).
* If ancillary data arrived, the helper closes every file descriptor it carried (`SCM_RIGHTS`) before it does anything else with the message. Descriptors that did not fit in the control buffer have already been closed by the kernel, which then sets `MSG_CTRUNC` (unix(7)). The helper never sets `SO_PASSCRED` or any other option that makes the kernel attach ancillary data by itself, so any ancillary data comes from the peer.

The parser (§24) is given the bytes that were read and three facts about the call: whether `MSG_TRUNC` was set, whether `MSG_CTRUNC` was set, and whether any ancillary data arrived. It decides the response. Reading, closing descriptors and sending belong to the helper's event loop (§53), not to the parser.

### Sending

The helper's IPC socket is non-blocking. Each response is sent with a single `send()` call; `EINTR` is retried. If the send fails for any other reason, including `EAGAIN` because the Network Agent has stopped reading its responses, the helper treats the channel as failed (§43). A Network Agent that follows the exchange model never has more than one response queued.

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

```
Offset  Size  Field
0       1     version       1 (Version, below)
1       1     operation     operation code (Operation codes, below; §19)
2       2     flags         0 (Flags, below)
4       16    session_id    §21
20      8     request_id    §22
28      2     payload_len   number of bytes that follow the header
```

A message is exactly `HEADER_SIZE + payload_len` bytes, where `HEADER_SIZE = 30`. Each operation's payload has one fixed size (§19); there are no optional or variable-length fields.

A maximum message size SHALL be defined at compile time:

```
const MAX_IPC_MESSAGE: usize = 256;
```

The largest request is `SYNC_RULE` (152 bytes) and the largest response is the answer to `GET_STATUS` (115 bytes).

Every response fits in one message and carries the `request_id` of the request it answers. The only exception is the answer to a message too short to contain a `request_id` (Responses, below).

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

§24 fixes the order of these checks and the status each one returns.

### Version

The only defined version is 1. A message with any other version is rejected with `BAD_VERSION`.

The Network Agent and the Firewall Helper are separate executables, installed by one package. While an upgrade is under way, or if someone replaces one of the files by hand, the running processes can be of different versions. The version check and the flags rule make such a disagreement fail closed. The protocol has no negotiation.

From the first release on, every change to this protocol, however small, SHALL raise the version. Otherwise two different versions could misunderstand each other.

The first byte of every message and response is the version, in every version of the protocol. The Network Agent treats a response whose first byte is not its own version, or whose status is `BAD_VERSION`, as a version mismatch, before any other check. It SHALL log this at error level and drop the connection, and it tries again after 60 seconds (`VERSION_RETRY_INTERVAL`). It does not exit. The helper keeps its ruleset and the table. Restarting both services ends the mismatch (§4 Restart policy).

### Flags

No flags are defined. In a request, `flags` SHALL be 0; a request with any bit set is rejected with `BAD_FLAGS`. In a response, the helper always sends 0, and the Network Agent SHALL reject a response with any bit set.

Every flag bit is must-understand. A receiver rejects a message with any bit set that it does not implement, and there is no class of bits a receiver may ignore. A future flag is defined together with its handling on both sides, in the same release. An older receiver rejects the bit, so a message that depends on the flag can never be acted on without it. A change that an older receiver should not even try to parse gets a new version instead.

### Operation codes

Operation codes are one byte. The request codes are listed with their payloads in §19. The response to a request carries the request's code with the high bit set (`code | 0x80`).

```
0x00         never valid, so that a zeroed buffer is never a request
0x01-0x0F    session and diagnostics      assigned: 0x01-0x03
0x10-0x1F    ruleset staging (SYNC_*)     assigned: 0x10-0x15
0x20-0x2F    lifecycle                    assigned: 0x20-0x22
0x30-0x7E    unassigned
0x7F         never assigned (0x7F | 0x80 would be ERROR)
0x80-0xFE    responses: request code | 0x80
0xFF         ERROR: the response to a message whose operation could not
             be identified (Responses, below)
```

An unassigned or reserved code, or a response code sent as a request, is rejected with `BAD_OPERATION`. A new operation gets a new code, and codes are never reused or renumbered. An older helper rejects a code it does not know, so a new operation fails closed.

### Responses

A response is a `Header`, then a `ResponseStatus`, then, only when the status is `OK`, the operation's response body (§19). Its header fields are:

```
version      1
operation    the request's code | 0x80, if the message held at least HEADER_SIZE
             bytes, its version was 1 and its operation a request code;
             otherwise 0xFF (ERROR)
flags        0
session_id   the helper's session ID after handling the message, if the message
             passed the session check (§24 step 8) and a session exists;
             otherwise all zero
request_id   bytes 20-27 of the message, if it held at least HEADER_SIZE bytes;
             otherwise 0
payload_len  4, plus the size of the response body if there is one
```

A message that fails the session check, or any check before it, is answered with a zero `session_id`. The helper therefore never shows the session ID to a sender that did not present it.

```
struct ResponseStatus {
    status:  u8,     // status code (below)
    reason:  u8,     // detail for BAD_MESSAGE, BAD_PAYLOAD and REJECTED; otherwise 0
    detail:  u16,    // errno for APPLY_FAILED; otherwise 0
}
```

Status codes:

```
Value   Status          Meaning                                         reason
0       OK              the request was carried out                     0
1       BAD_MESSAGE     the message could not be framed (§24 steps 2-4)  BAD_MESSAGE reason
2       BAD_VERSION     version is not 1                                0
3       BAD_OPERATION   operation is not a request code                 0
4       BAD_FLAGS       a flag bit is set                               0
5       BAD_SESSION     session_id is not the expected one (§21)         0
6       BAD_REQUEST_ID  request_id is not greater than the last (§22)    0
7       BAD_STATE       not allowed in the current state (§19, §23)      0
8       BAD_LENGTH      payload_len is not the operation's size (§19)    0
9       BAD_PAYLOAD     a HELLO or STARTUP_COMPLETE field is invalid    BAD_PAYLOAD reason
10      REJECTED        the ruleset was rejected (§19, §20)              rejection code
11      UNSUPPORTED     not available in this helper's configuration:   0
                        no failsafe policy is configured (§19)
12      APPLY_FAILED    the kernel refused the netlink batch; nothing   0
                        changed (§42)
13-255  reserved; never sent
```

`detail` is 0 except for `APPLY_FAILED`, where it is the positive `errno` the kernel returned, or 0 if there was none or it does not fit in a `u16`.

`BAD_MESSAGE` reasons, in the order they are checked (§24):

```
1  TRUNCATED           MSG_TRUNC was set: the message was longer than MAX_IPC_MESSAGE
2  CONTROL_TRUNCATED   MSG_CTRUNC was set
3  ANCILLARY_DATA      the message carried ancillary data
4  TOO_SHORT           fewer than HEADER_SIZE bytes
5  TOO_LONG            more than MAX_IPC_MESSAGE bytes
6  LENGTH_MISMATCH     the length is not HEADER_SIZE + payload_len
```

`TOO_LONG` cannot occur on the socket, where a longer message arrives `TRUNCATED` (§16). It applies when the parser is given more bytes than a message can hold.

`BAD_PAYLOAD` reasons, in the order they are checked:

```
1  PROTOCOL_VERSION    Hello.protocol_version is not 1
2  SESSION_ID          Hello.session_id is all zero
3  STARTUP_REASON      StartupComplete.reason is not a defined value
```

`REJECTED` reasons are the ruleset rejection codes of §20, numbered for the wire. The names are those used by the shared test vectors (`testdata/ruleset/vectors.txt`); `unexpected_record` occurs only over IPC (§23).

```
1  truncated            11  bad_name            21  bad_direction
2  unsupported_format   12  duplicate_name      22  bad_action
3  unknown_feature      13  undeclared_set      23  bad_protocol
4  bad_host_id          14  element_order       24  bad_label
5  bad_generation       15  bad_prefix          25  bad_match
6  bad_mode             16  family_mismatch     26  bad_ports
7  limit_exceeded       17  element_overlap     27  bad_icmp_types
8  bad_length           18  bad_rule_index      28  unknown_key
9  bad_set_id           19  bad_layer           29  bad_signature
10 bad_family           20  layer_order         30  unexpected_record
```

A new rejection code gets the next free number, and numbers are never reused. `truncated` cannot occur over IPC, because every record arrives in a payload of exactly its size; it keeps its number so that the table covers every code.

### Response checks in the Network Agent

The Network Agent SHALL accept a response only if it is the next message after its request; its length is at least `HEADER_SIZE + 4` and equals `HEADER_SIZE + payload_len`; `version` is 1 and `flags` is 0; `operation` is its request's code `| 0x80`, or `0xFF`; `request_id` is its request's; `session_id` is its session ID when the status is `OK`, and its session ID or all zero otherwise; `status` is a defined value; and, when the status is `OK`, the body has exactly the size given in §19 and every field in it is in range. A version mismatch is recognised before these checks (Version, above). Any other response that fails them means that the helper or the agent's own encoder is broken; the agent logs it at error level and treats the channel as failed (§43): it drops the connection and starts again with a new session.

`REJECTED`, `UNSUPPORTED` and `APPLY_FAILED` can be caused by input from the controller, by configuration, or by the kernel. The Network Agent reports them and SHALL NOT exit because of them (§35).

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

### Allocation

* The parser reads every field at a fixed offset. No field sizes an allocation, a copy or a loop. `payload_len` only has to equal the operation's fixed payload size (§19, §24); the payload is then read as a fixed-size record.
* Everything the helper uses to stage and keep rulesets is allocated once, at initialization, from the compile-time limits `MAX_SETS`, `MAX_SET_ELEMENTS` and `MAX_RULES` (§20): two record buffers, each with room for that many decoded `SetDecl`, `SetElement` and `RuleRecord` records. One holds the committed ruleset, which the helper re-applies from memory while it is the reconciliation target (§42) and which `FAILSAFE_LEAVE` re-applies; the other is staged into. A successful `SYNC_COMMIT` swaps their roles. The committed ruleset is therefore intact for the whole time a new one is staged, whether the new one is then committed, aborted or rejected.
* `SYNC_BEGIN` creates the record validator's working state (`Validator` in `surma-ruleset`). Its size is fixed by the same limits, not by the header being validated, and it is released when staging ends. Handling a message allocates nothing else.
* A header that announces more records than the limits is rejected (`limit_exceeded`), and a record beyond the announced count is rejected (`unexpected_record`, §23). The records staged therefore never exceed the limits, and the buffers never grow. `MAX_ICMP_TYPES` (§20) sizes no record buffer: the validator only counts towards it.

### Pending operations and rate

At most one request is outstanding (§16), so the helper never queues work.

The helper does not rate-limit IPC requests. Its only peer is the Network Agent, and each request does a bounded amount of work. The costliest are the duplicate-name check of `SYNC_SET` (at most `MAX_SETS` comparisons), signature verification at `SYNC_COMMIT`, and the netlink batches of `SYNC_COMMIT`, `FAILSAFE_ENTER` and `FAILSAFE_LEAVE`. A Network Agent that sends requests as fast as it can only keeps the helper busy, and it can already deny service by withholding rulesets (§56). Self-heal passes still take their turn (§53). New connections are limited by `ACCEPT_INTERVAL` (§16). The unit's CPU limits (§40) bound the cost to the host. Re-applies after changes by other tools are rate-limited separately (§42).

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

### Operation codes and payloads

```
Operation         Code  Request payload   Size   Response body (OK)   Size
HELLO             0x01  Hello               18   none                    0
PING              0x02  none                 0   none                    0
GET_STATUS        0x03  none                 0   Status                 81
SYNC_BEGIN        0x10  RulesetHeader       46   none                    0
SYNC_SET          0x11  SetDecl             35   none                    0
SYNC_ELEMENT      0x12  SetElement          20   none                    0
SYNC_RULE         0x13  RuleRecord         122   none                    0
SYNC_COMMIT       0x14  Signature           64   CommitResult           40
SYNC_ABORT        0x15  none                 0   none                    0
STARTUP_COMPLETE  0x20  StartupComplete      1   none                    0
FAILSAFE_ENTER    0x21  none                 0   none                    0
FAILSAFE_LEAVE    0x22  none                 0   none                    0
```

A request's `payload_len` SHALL equal the size shown; any other value is rejected with `BAD_LENGTH` (§24). The response to `PING` is called `PONG` (code 0x82). Every response payload starts with the 4-byte `ResponseStatus` (§17), so its `payload_len` is 4 plus the body size shown, and a response whose status is not `OK` has no body.

```
struct Hello {                      // 18 bytes
    protocol_version:  u16,         // 1, the same as the header version
    session_id:        [u8; 16],    // not all zero (§21)
}

struct Signature {                  // 64 bytes
    signature:         [u8; 64],    // Ed25519 (below)
}

struct CommitResult {               // 40 bytes
    generation:        u64,         // the generation now active
    digest:            [u8; 32],    // the SHA-256 value the signature was verified over
}

struct StartupComplete {            // 1 byte
    reason:            u8,          // NO_RULESET = 1, RULESET_INVALID = 2
}
```

`NO_RULESET` means that nothing was saved: the host has not enrolled yet, or the file is missing. `RULESET_INVALID` means that the saved ruleset could not be read or that the helper rejected it. The helper handles both in the same way; the reason is logged and reported.

`PING` carries no nonce: the `request_id` already pairs it with its `PONG`.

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
* `generation` is not greater than the active generation. Exceptions: the table is absent (restore at boot); the generation is equal and the table's marker shows an older helper schema (§42); or the marker shows the current helper schema, this helper process holds no ruleset, and the ruleset is the one the marker records, with the same generation and the same digest (reload after a service restart, §42). None of the exceptions applies once this helper process has committed a ruleset: every later ruleset must have a greater generation than that one, whatever the table's state. The exact rule is under Order of checks, below;
* `n_sets`, `n_elements` or `n_rules` exceed `MAX_SETS`, `MAX_SET_ELEMENTS` or `MAX_RULES`. The staging buffers are allocated once, at these sizes, during initialization;
* the ICMP types in lists, counted as in §20 (Limits), exceed `MAX_ICMP_TYPES`. The header does not announce this number, so the ruleset is rejected at the `SYNC_RULE` whose record passes the limit;
* records arrive out of order. The order is all `SetDecl`, then all `SetElement`, then all `RuleRecord`, with rule indices consecutive from 0 and rules grouped by layer in layer order (PLATFORM, TENANT, TEAM);
* a set ID or set name repeats, an element names an undeclared set or has the wrong family, or an element overlaps or duplicates an element already staged in the same set. The kernel rejects overlapping intervals in one set; `nft` merges them in userspace, which the helper does not use. The controller therefore merges prefixes before signing (ARCHITECTURE.md §11.2);
* any record fails the checks in §20;
* at `SYNC_COMMIT`, fewer records were staged than announced, or the signature does not verify.

The commit is one nftables netlink batch that replaces `table inet surma` (§42). The helper SHALL NOT touch any other table.

### Order of checks

Over IPC, the checks above are made in this order. The first that fails decides the rejection code (§17), and the staged ruleset is discarded (§23).

```
SYNC_BEGIN     the §20 header checks, in their shared order: format version,
               required features, host ID not zero, generation not zero,
               enforcement mode, limits
               host_id equal to the host ID read at bootstrap    bad_host_id
               the generation rule (below)                       bad_generation
SYNC_SET       first the staging order (§23): a record before the records it
SYNC_ELEMENT   must follow, or beyond the announced count, is
SYNC_RULE      unexpected_record; then the §20 checks on the record, in their
               shared order
SYNC_COMMIT    every announced record staged                     bad_length
               the generation rule again, against the table
               as it is at this moment, now with the digest      bad_generation
               a key with signing_key_id was read at bootstrap   unknown_key
               the signature verifies                            bad_signature
```

Only then is the batch built and committed. If the kernel refuses it, nothing changed (§42): the helper answers `APPLY_FAILED`, discards the staged ruleset and keeps the ruleset it had committed before, if any. If the kernel accepts it, the committed ruleset becomes the new one (§18), and the response carries its generation and digest (`CommitResult`), so that the Network Agent can confirm what was applied.

The generation rule. A ruleset with generation `G` and digest `D` (the SHA-256 value its signature is verified over, above) passes it if and only if both hold:

```
1. this helper process has committed no ruleset, or G is greater than the
   generation of the ruleset it committed last; and
2. one of:
   a. the table is absent;
   b. the table's schema is outdated, and G >= the generation in its marker;
   c. the table is present with the current schema, and G > the generation
      in its marker;
   d. the table is present with the current schema, this helper process has
      committed no ruleset, G equals the generation in its marker, and D
      equals the digest in its marker.
```

The table's state and marker are the helper's current view (§42) at the moment of the check. Condition 1 closes a window that the table-based exceptions would otherwise open: between another tool deleting the table and the helper restoring it from memory (restores are rate-limited, §42), the table is absent, and without condition 1 an older ruleset signed for this host could be restored in its place. Until this helper process has committed a ruleset, condition 1 does not apply: while the table is absent, or its marker records generation 0 (a table whose marker is unreadable, §42 Table marker, or a failsafe table built over an absent table or over one with an unreadable marker, §42 Failsafe batch), any correctly signed ruleset for this host passes, an older one included. This window is accepted (§56).

`D` is known only once every announced record has been staged. At `SYNC_BEGIN` the rule is therefore evaluated without the last condition of case d, so a header whose generation equals the marker's is accepted tentatively. At `SYNC_COMMIT` the whole rule is evaluated again, with `D`, after the record count and before the signing key and the signature (the table above). Every refusal under the rule, including an equal generation with a different digest, is `bad_generation`; there is no separate code.

Case d is the reload after a service restart (§42). The rules survived in the kernel, but the new helper process holds no ruleset, so it could neither restore the table after another tool changed it nor re-apply it with `FAILSAFE_LEAVE`. `G` is part of the signed bytes and `D` is the hash of all of them, so a ruleset that passes case d and then the signature check is exactly the ruleset the marker records: applying it changes no policy and cannot roll anything back. An equal generation with a different digest is refused, because the controller never reuses a generation (§42) and two rulesets with one generation are a fault the helper does not try to resolve. Case d succeeds at most once per process: afterwards a ruleset is committed, and condition 1 refuses an equal generation. A reload that passes is an ordinary commit: the table is replaced in one batch (§42), the helper holds the ruleset from then on, and the response is `OK` with `CommitResult`.

### Enforcement mode

In AUDIT mode (ARCHITECTURE.md §4.4), the helper builds Layer 3 as log-and-accept instead of log-and-drop. Explicit rules in every layer, the preamble and the self-preservation rules are unchanged.

The failsafe table is the exception: its default deny is always built as in ENFORCE, whatever the enforcement mode of the committed ruleset or of the table it replaces (§42 Failsafe batch). A successful `SYNC_COMMIT` or `FAILSAFE_LEAVE` builds the default deny in the mode of the ruleset it applies, taken from that ruleset's signed header.

### Startup and failsafe

`STARTUP_COMPLETE` (reason `NO_RULESET` or `RULESET_INVALID`) is accepted once, before the first commit, and only while the table is absent or its schema is outdated. The helper then reports readiness (§4); `protected` is 0 in `GET_STATUS`, because the table is absent or its schema is outdated (Status, below).

Exactly: in IDLE (§23), `STARTUP_COMPLETE` is allowed only if no `STARTUP_COMPLETE` has been accepted yet, this helper process has committed no ruleset, and the helper's current view of the table (§42) is absent or schema-outdated; otherwise it is rejected with `BAD_STATE`. A `STARTUP_COMPLETE` rejected for any reason does not count as the one accepted.

`FAILSAFE_ENTER` is not one of these conditions, but it changes the view they read. A successful `FAILSAFE_ENTER` on an absent or schema-outdated table leaves the table present with the current schema (§42 Failsafe batch), so a `STARTUP_COMPLETE` sent after it is rejected with `BAD_STATE` and the helper does not report readiness for it (§4). The Network Agent therefore sends no `FAILSAFE_ENTER` until its startup sequence has ended (§42 Startup, Failsafe at startup). If a `FAILSAFE_ENTER` comes first anyway, for example from a compromised Network Agent, the helper reports readiness only after a later successful `SYNC_COMMIT` (§4, case 2) or, without one, at the boot wait limit (§4, case 4). A Network Agent that withholds the restore and `STARTUP_COMPLETE` already delays readiness at least as long, so this adds no capability.

`FAILSAFE_ENTER` replaces the layer chains with the local failsafe policy read at bootstrap (§9), in one batch that rebuilds the whole table (§42 Failsafe batch); `FAILSAFE_LEAVE` re-applies the committed ruleset. Neither changes the active generation; the table marker records whether the failsafe is active. While the failsafe is active, the helper restores the failsafe table, never the committed ruleset, if another tool changes or deletes the table (§42 Changes by other tools). A compromised Network Agent can enter the failsafe, but it could already withhold rulesets, so this adds no capability, with two exceptions, both of which cut the host down to the traffic the failsafe policy allows (§56): where the table is absent, `FAILSAFE_ENTER` creates the failsafe table on a host that had none of Surma's rules; and on a host in AUDIT mode, the failsafe's default deny drops instead of logging and accepting (Enforcement mode, above).

Exactly:

* If no failsafe policy is configured (§9), both are rejected with `UNSUPPORTED`. The backend does not rely on that check: asked for `FAILSAFE_ENTER` without a failsafe policy, it refuses with `APPLY_FAILED`, detail `EOPNOTSUPP` (95), without touching the kernel, and the helper keeps running. A request from the Network Agent is never a reason to exit (§35), so no disagreement between the two checks can let the Network Agent hold the helper in a restart loop.
* `FAILSAFE_ENTER` is allowed in IDLE whether or not the failsafe is already active; if it is, the policy is applied again.
* `FAILSAFE_LEAVE` is allowed in IDLE only while the failsafe is active and this helper process holds a committed ruleset in memory; otherwise it is rejected with `BAD_STATE`.
* A successful `SYNC_COMMIT` installs the new ruleset's layer chains and so ends the failsafe; the marker records it as inactive. This includes a reload after a service restart (case d of the generation rule, §42), which is also what gives a restarted helper the committed ruleset that `FAILSAFE_LEAVE` needs.
* Whether the failsafe is active is read from the helper's current view of the table (§42). The view reflects every batch the kernel has accepted: after a successful `SYNC_COMMIT` or `FAILSAFE_LEAVE` it shows the failsafe inactive, and after a successful `FAILSAFE_ENTER` it shows it active, until the next of these succeeds. In the view, the failsafe flag follows the helper's reconciliation target (§42 Changes by other tools), the record of the last batch it applied, not the marker now in the kernel, so a change or deletion of the table by another tool does not change it.
* A helper process that has applied no batch, after a service restart, has no reconciliation target. Until it has one, the view shows the failsafe flag recorded in the marker, and the failsafe as inactive if the table is absent or its marker cannot be read in full. Such a helper neither ends nor restores the failsafe by itself: the reload (§42 Startup) or another successful `SYNC_COMMIT` ends it, and a successful `FAILSAFE_ENTER` makes the failsafe table its target.
* If the kernel refuses either batch, the response is `APPLY_FAILED` and nothing changed, neither the table nor the reconciliation target.

### Status

```
struct Status {                                // 81 bytes; offset in bytes
    active_generation:     u64,        //  0   0 if no ruleset is active
    enforcement_mode:      u8,         //  8   0 = none, ENFORCE = 1, AUDIT = 2
    table_state:           u8,         //  9   PRESENT = 1 | ABSENT = 2 | SCHEMA_OUTDATED = 3
    protected:             u8,         // 10   table present, current schema, flags 0 (below)
    failsafe_active:       u8,         // 11
    restore_count:         u32,        // 12   re-applies from memory (§42)
    drift_detected:        u8,         // 16
    foreign_base_chains:   u16,        // 17   other tables' base chains on Surma's hooks
    kernel_generation:     u32,        // 19   last nftables ruleset generation seen
    ruleset_digest:        [u8; 32],   // 23   all zero if no ruleset is active
    helper_schema:         u16,        // 55
    format_version:        u16,        // 57
    supported_features:    u64,        // 59
    max_sets:              u16,        // 67
    max_set_elements:      u32,        // 69
    max_rules:             u32,        // 73
    max_icmp_types:        u32,        // 77
}
```

The fields are in this order, little-endian, with no padding. `protected`, `failsafe_active` and `drift_detected` are 0 or 1. The `table_state` values are those of `TableState` in `proto/surma/agent/v1/agent.proto`, until `docs/agent-protocol.md` replaces that file (ADR 0007, step 1). A ruleset is active, for `active_generation` and `ruleset_digest`, only while this helper process holds it committed: a helper that holds none reports 0 and an all-zero digest, whatever the table's marker records, so after a service restart both stay 0 until the reload or another commit succeeds. The controller relies on this to resend its ruleset (§42 Startup, Resend). `enforcement_mode` follows the same rule: it is the mode of the ruleset this helper process holds committed, and 0 (none) while it holds none and the failsafe is inactive, whatever the marker records. While the failsafe is active, `enforcement_mode` is ENFORCE, the mode the failsafe table's default deny is built in and its marker records (§42 Failsafe batch), whether or not a ruleset is committed. `protected` describes the table now, not the history of the process: it is 1 exactly while the helper's current view of the table (§42) shows it present with the current schema and the observation that set the view, an accepted batch or a consistent read (§25 Reading the table), found its table flags 0. It is therefore 0 while the table is absent, schema-outdated (including after `STARTUP_COMPLETE`, which is accepted only then) or dormant, and it becomes 1 again as soon as a batch succeeds or a read finds the table in place; a re-apply that the kernel keeps refusing leaves it 0. A read that stays inconsistent leaves it as it was, but once reads have stayed inconsistent for 10 seconds it becomes 0 until the next accepted batch or consistent read (§42, Inconclusive reads), because the helper then no longer knows that the table is in place. `protected` 0 beside `table_state` PRESENT therefore means a dormant table or one that could not be read. `protected` does not include `drift_detected`, which reports separately whether the helper has evidence that the table differs from the target (§42). `max_sets`, `max_set_elements`, `max_rules` and `max_icmp_types` are the helper's limits (§20); the Network Agent reports all four to the controller (in `AGENT_STATUS`, ADR 0007, D4; for `max_icmp_types`, the user's decision of 2026-12-14, ADR 0002, U4). Any value of their types is in range. The helper fills in the fields from its own state; the IPC layer encodes them as given. A `GET_STATUS` response with a value out of range fails the Network Agent's response checks (§17).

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

The compiled-in limits for one ruleset, decided by the user on 2026-12-13 (ADR 0002, T3):

```
MAX_SETS          1024
MAX_SET_ELEMENTS  16384
MAX_RULES         4096
MAX_ICMP_TYPES    4096     ICMP types in lists
```

`MAX_ICMP_TYPES` bounds the sum, over all `RuleRecord`s, of the number of types set in `icmp_types`, where a record counts only if it has two or more types. A record with no type or one type adds nothing, because it needs no set in the kernel (§25). Each record counts once, also when its action is `LOG_DROP`, and it counts in full even if another record has the same list. The sum is checked as the last check of each `RuleRecord`: the first record that brings it above the limit is rejected with `limit_exceeded`. The other three limits are checked against the counts in the header, also with `limit_exceeded`.

Both implementations compile in the same values. The controller SHALL decode every ruleset it has encoded, with these limits, before it signs it, so a policy that does not fit fails in the controller and is never sent. Every limit is checked again by the helper.

The limits are not part of the encoding: no byte of the format depends on them, so the format version stays 1. A change of the limits changes what an implementation accepts, never what accepted bytes mean.

A release SHALL NOT ship before the worst case at these limits has been measured through the helper (§40, §44) and compared with the heartbeat timeout (§41). A first measurement exists, on arm64 with Linux 6.8 (§40). On Linux 5.15, also arm64, only the memory has been measured, not the times (§40). The condition is met only when x86_64 and a baseline kernel (§1) have been measured too, as the user decided on 2026-12-15 (ADR 0002, V1).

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

### Rules

* A session belongs to one connection (§16). Every connection starts without a session (NO_SESSION, §23), and its session ends with it (§41). The Network Agent SHALL use a new random session ID for each connection. Until a session exists, the expected session ID is all zero; afterwards it is the stored one. "Unknown" means different from the expected session ID, and is rejected with `BAD_SESSION`. So before `HELLO`, a request with a non-zero `session_id` is rejected; after it, a request with an all-zero or any other `session_id` is rejected.
* `HELLO` carries an all-zero `session_id` in its header and the new session ID in its payload (§19). The helper accepts it if it passes every check of §24 and its payload is valid: `protocol_version` is 1, and the session ID is not all zero (`BAD_PAYLOAD` otherwise). It then stores the session ID and enters IDLE. The response to `HELLO` carries the new session ID in its header.
* A `HELLO` rejected for any reason does not establish a session. The helper stays in NO_SESSION and accepts a later valid `HELLO`, which needs a greater request ID (§22).
* `HELLO` is accepted once per connection. A second `HELLO` carries an all-zero `session_id`, which is no longer the expected one, so it is rejected with `BAD_SESSION`; if it carries the current session ID instead, it is rejected with `BAD_STATE` (§23). No message ends or replaces a session; only the end of the connection does.
* The helper compares session IDs in constant time: it combines all 16 bytes before deciding, with no early exit and no branch on the data.
* A response to a message that failed the session check, or any earlier check, carries an all-zero `session_id` (§17).

The session ID is defence in depth, not the main authentication. The socket already gives the helper exactly one peer for the whole of a connection (§16), and that peer chose the session ID. The session ID guards against that assumption failing, for example through a descriptor passed on or inherited by mistake. The constant-time comparison keeps a timing difference from revealing the ID to such a sender; with the intended single peer there is no one it could reveal it to, and it costs nothing.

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

### Rules

* The helper keeps the last consumed request ID, which is 0 when a connection starts. An ID used in an earlier connection may be used again: a message of one connection cannot arrive on another, and the session ID differs. A message passes the request-ID check (§24 step 9) only if its `request_id` is strictly greater than the last consumed one. 0 is therefore never valid.
* A message that passes the check consumes its ID: the last consumed ID becomes its `request_id`, whatever the later checks decide and whether or not the operation succeeds. A message rejected by an earlier check (§24 steps 2-8) consumes nothing.
* A duplicate or older ID is rejected with `BAD_REQUEST_ID` and consumes nothing.
* Gaps are allowed. The Network Agent SHOULD start at 1 and add 1 for each request, but the helper requires only that each ID is greater than the last consumed one. In particular, the first request after `HELLO` needs only an ID greater than the one `HELLO` consumed.
* There is no wraparound. `u64::MAX` (18446744073709551615) is a valid ID. Once it has been consumed, no message can pass the check: every one is rejected with `BAD_REQUEST_ID`, none restarts the heartbeat timer (§41), and the connection ends. Wrapping to 0 or 1 would let an ID be used twice in one session. At one request per microsecond, counting from 1 to `u64::MAX` takes more than 500,000 years, so only a peer that jumps there on purpose reaches it, and that peer could close the connection anyway.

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

`HELLO` is accepted once per connection. A new connection needs a new `HELLO` (§21).

Authorization SHALL be implemented inside the helper rather than relying on the Network Agent to enforce policy.

The rest of this section makes the table above exact.

### States

```
NO_SESSION   initial; no session exists
IDLE         a session exists; nothing is staged
STAGING      a ruleset header was accepted; records are being staged
```

There is no terminal state. When the connection ends, from whatever state, the machine returns to NO_SESSION and waits for the next one:

```
Reset      session ID (all zero), last consumed request ID (0), the staged
           ruleset (discarded)
Kept       the committed ruleset, and that a STARTUP_COMPLETE was accepted
```

"This helper process has committed" in the generation rule, and "once" for `STARTUP_COMPLETE` (§19), therefore count for the life of the helper's process, over all its connections. A new connection never gives a peer more than the previous one had.

### State check

The state check is step 10 of §24. It runs only for a message that passed steps 1-9: well framed, with version 1, a request code, no flags, the expected session ID and a fresh request ID. The `—` cells of the table above are `BAD_STATE`:

```
Operation          NO_SESSION   IDLE                                STAGING
HELLO              allowed      BAD_STATE                           BAD_STATE
PING               BAD_STATE    allowed                             allowed
GET_STATUS         BAD_STATE    allowed                             allowed
SYNC_BEGIN         BAD_STATE    allowed                             BAD_STATE
SYNC_SET           BAD_STATE    BAD_STATE                           allowed (order: below)
SYNC_ELEMENT       BAD_STATE    BAD_STATE                           allowed (order: below)
SYNC_RULE          BAD_STATE    BAD_STATE                           allowed (order: below)
SYNC_COMMIT        BAD_STATE    BAD_STATE                           allowed (count: below)
SYNC_ABORT         BAD_STATE    BAD_STATE                           allowed
STARTUP_COMPLETE   BAD_STATE    allowed if the §19 conditions hold  BAD_STATE
FAILSAFE_ENTER     BAD_STATE    UNSUPPORTED if no failsafe policy   BAD_STATE
                                is configured; otherwise allowed
FAILSAFE_LEAVE     BAD_STATE    UNSUPPORTED if no failsafe policy   BAD_STATE
                                is configured; otherwise allowed if
                                the §19 conditions hold
```

In IDLE, a failed `STARTUP_COMPLETE` or `FAILSAFE_LEAVE` condition is `BAD_STATE`. For `FAILSAFE_*`, the state column is checked first, then configuration (`UNSUPPORTED`), then the conditions. A `HELLO` in IDLE or STAGING normally carries an all-zero `session_id` and is therefore stopped earlier, at the session check, with `BAD_SESSION` (§21); it reaches the state check only if it carries the current session ID.

### Transitions

For a message that passed the state check:

```
State       Request            Outcome                                      Next state
NO_SESSION  HELLO              OK                                           IDLE
NO_SESSION  HELLO              BAD_LENGTH, BAD_PAYLOAD                      NO_SESSION
IDLE        PING               OK (PONG)                                    IDLE
IDLE        GET_STATUS         OK, with Status                              IDLE
IDLE        SYNC_BEGIN         OK                                           STAGING
IDLE        SYNC_BEGIN         BAD_LENGTH, REJECTED                         IDLE
IDLE        STARTUP_COMPLETE   OK, BAD_LENGTH, BAD_PAYLOAD                  IDLE
IDLE        FAILSAFE_ENTER     OK, BAD_LENGTH, APPLY_FAILED                 IDLE
IDLE        FAILSAFE_LEAVE     OK, BAD_LENGTH, APPLY_FAILED                 IDLE
STAGING     PING               OK (PONG)                                    STAGING
STAGING     GET_STATUS         OK, with Status                              STAGING
STAGING     SYNC_SET           OK                                           STAGING
STAGING     SYNC_ELEMENT       OK                                           STAGING
STAGING     SYNC_RULE          OK                                           STAGING
STAGING     SYNC_COMMIT        OK, with CommitResult                        IDLE; the staged ruleset is committed
STAGING     SYNC_ABORT         OK                                           IDLE; the staged ruleset is discarded
```

Every other response in STAGING — any status other than `OK`, for any message, whatever check failed — discards the staged ruleset and returns to IDLE. This includes a message too short to have a header, one with a wrong session ID or a stale request ID, a `PING` with a wrong `payload_len`, a record rejected by §20, and a `SYNC_COMMIT` that the kernel refused. The committed ruleset and the kernel are unchanged, and the Network Agent must start again with `SYNC_BEGIN`.

In NO_SESSION and IDLE, a rejected message changes no state, except that it consumes its request ID if it passed step 9 (§22).

### Staging order

The conditions in the STAGING column of the first table ("while staging sets", "after sets, before rules", "after elements", "all announced records staged") are checked by the record validator in step 13 (§24), not by the state check. A violation is a ruleset rejection (`REJECTED`):

```
SYNC_SET       after n_sets sets, or after any element or rule    unexpected_record
SYNC_ELEMENT   before n_sets sets, after n_elements elements,
               or after any rule                                  unexpected_record
SYNC_RULE      before n_sets sets, before n_elements elements,
               or after n_rules rules                             unexpected_record
SYNC_COMMIT    before every announced record was staged           bad_length
```

The staging order is checked before the §20 checks on the record (§19, Order of checks), so a record out of order is `unexpected_record` whatever its contents. Like every rejection in STAGING, it discards the staged ruleset.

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
9. validate request ID (strictly increasing);
10. check that the operation is allowed in the current state (§23);
11. validate exact payload length;
12. decode fixed-format structures;
13. perform semantic validation (§19, §20);
14. execute the operation only after validation.

The parser SHALL contain no shell parsing and no generic expression language.

### Checks and statuses

The checks run in the order above. The first that fails decides the response, and no later check runs. Every message gets exactly one response (§16), built as described in §17.

```
Step  Check                                                   Status on failure
2     MSG_TRUNC set                                           BAD_MESSAGE, TRUNCATED
      MSG_CTRUNC set                                          BAD_MESSAGE, CONTROL_TRUNCATED
3     ancillary data present (descriptors already closed)     BAD_MESSAGE, ANCILLARY_DATA
4     length >= HEADER_SIZE                                   BAD_MESSAGE, TOO_SHORT
      length <= MAX_IPC_MESSAGE                               BAD_MESSAGE, TOO_LONG
      length == HEADER_SIZE + payload_len                     BAD_MESSAGE, LENGTH_MISMATCH
5     version == 1                                            BAD_VERSION
6     operation is a request code (§19)                       BAD_OPERATION
7     flags == 0                                              BAD_FLAGS
8     session_id == the expected session ID (§21)             BAD_SESSION
9     request_id > the last consumed request ID (§22)         BAD_REQUEST_ID
10    allowed in the current state (§23), including the       BAD_STATE, or
      §19 conditions and configuration                        UNSUPPORTED
11    payload_len == the operation's payload size (§19)       BAD_LENGTH
12    decode the payload as its fixed-size structure          (cannot fail after 11)
13    Hello and StartupComplete fields (§19, §21)             BAD_PAYLOAD
      ruleset checks, in the order of §19                     REJECTED
14    kernel accepts the batch (SYNC_COMMIT, FAILSAFE_*)      APPLY_FAILED
```

Steps 9 and 10 are in this order so that every message that is in the session and carries a fresh request ID consumes that ID, whatever the later checks decide (§22). A message rejected at the state check can therefore never have its request ID accepted a second time.

Nothing is read outside the received bytes. After step 4, the payload is exactly the bytes that follow the header.

A message that passes steps 1-9 shows that the Network Agent is alive, and, once a session exists, that it is in the session. Once the helper has sent the response to such a message, whatever its status, it restarts its heartbeat timer (§41) if a session exists at that point: for every such message after `HELLO`, and for the `HELLO` that establishes the session. Before a session exists, a message that passes steps 1-9 without establishing one (a `HELLO` rejected at step 11 or 13, or any other operation, which is `BAD_STATE`) consumes its request ID (§22) but does not restart the timer. No other message restarts it.

### Implementation

```
agent/crates/surma-ipc/               Rust: parser and state machine (ADR 0001)
```

The crate performs no I/O. It takes one received message and the three facts from `recvmsg()` (§16), writes the response into a fixed buffer, and performs netlink operations and status queries only through an interface that the helper implements. Its public interface is defined in `docs/adr/0001-ipc-wire-format.md`. The helper's event loop (§53) does the `recvmsg()`, closes descriptors, sends the response and runs the timers.

### Worked examples

These examples are normative: an implementation SHALL produce exactly these responses. Each message is written one field per line, in hex, in wire order; concatenate the lines to get the bytes. `00×n` means `n` zero bytes.

Common setup:

```
Host ID            00112233445566778899aabbccddeeff
Verification keys  key 1 = the "key 1" line of testdata/ruleset/vectors.txt
Limits             MAX_SETS = 1024, MAX_SET_ELEMENTS = 16384, MAX_RULES = 4096,
                   MAX_ICMP_TYPES = 4096
Failsafe policy    none configured
Table              absent, failsafe inactive; the kernel accepts every batch
                   unless an example says otherwise
Session ID         S = a0a1a2a3a4a5a6a7a8a9aaabacadaeaf
```

The ruleset is the vector `minimal` in `testdata/ruleset/vectors.txt` (223 bytes: header 46, one SetDecl 35, one SetElement 20, one RuleRecord 122). The payloads of E3-E7 below are its bytes, and the signature in E7 is that vector's `signature` line. The Status in E8 is an example of values the helper might supply; the IPC layer encodes whatever the helper supplies.

**E1. HELLO** (request 48 bytes, response 34 bytes). NO_SESSION → IDLE.

```
Request                                   Response
01          version 1                     01          version 1
01          HELLO                         81          HELLO | 0x80
0000        flags                         0000        flags
00×16       session_id (zero in HELLO)    S           session_id (the new session)
0100000000000000  request_id 1            0100000000000000  request_id 1
1200        payload_len 18                0400        payload_len 4
0100        protocol_version 1            00          status OK
S           session_id                    00          reason
                                          0000        detail
```

**E2. PING / PONG** (30 and 34 bytes). IDLE → IDLE.

```
Request                                   Response
01 02 0000 S                              01 82 0000 S
0200000000000000  request_id 2            0200000000000000  request_id 2
0000        payload_len 0                 0400 00 00 0000
```

**E3-E7. A complete SYNC sequence.** Each response is `01`, the request code `| 0x80`, `0000`, `S`, the request's `request_id`, then `0400 00 00 0000` (OK, no body), except for E7.

E3. `SYNC_BEGIN`, request_id 3 (76 bytes). IDLE → STAGING. Response operation `90`.

```
01 10 0000 S 0300000000000000 2e00
0100                               format_version 1
0000000000000000                   required_features
00112233445566778899aabbccddeeff   host_id
2a00000000000000                   generation 42
01                                 enforcement_mode ENFORCE
01                                 signing_key_id 1
0100                               n_sets 1
01000000                           n_elements 1
01000000                           n_rules 1
```

E4. `SYNC_SET`, request_id 4 (65 bytes). STAGING → STAGING. Response operation `91`.

```
01 11 0000 S 0400000000000000 2300
0000                               set_id 0
04                                 family IPV4
705f6d676d745f686f7374735f7634     name "p_mgmt_hosts_v4"
00×17                              name padding
```

E5. `SYNC_ELEMENT`, request_id 5 (50 bytes). STAGING → STAGING. Response operation `92`.

```
01 12 0000 S 0500000000000000 1400
0000                               set_id 0
04                                 family IPV4
18                                 prefix_length 24
0a2e0a00                           address 10.46.10.0
00×12                              rest of address
```

E6. `SYNC_RULE`, request_id 6 (152 bytes). STAGING → STAGING. Response operation `93`.

```
01 13 0000 S 0600000000000000 7a00
00000000                           index 0
6f1c2a9e0b7d4e11                   rule_id
6d676d742d737368                   label "mgmt-ssh"
00×16                              label padding
01 01 01 06                        PLATFORM, INBOUND, ACCEPT, TCP
02 0000 00×18                      src: SET 0
00×21                              dst: ANY
0000 ffff                          src_ports 0-65535
1600 1600                          dst_ports 22-22
00×32                              icmp_types
```

E7. `SYNC_COMMIT`, request_id 7 (94 bytes). STAGING → IDLE; the ruleset is committed. Response 74 bytes.

```
Request
01 14 0000 S 0700000000000000 4000
c2e76ddaa21bddca1fbda334973b495ace152b6e247c2fc0cdad08e13c2ae8374ab5f72b44458828ac5a19c89c52453999d06c544e0b174798ee440f373b1c05

Response
01 94 0000 S 0700000000000000 2c00
00 00 0000                         OK
2a00000000000000                   generation 42
f213bfa74b808a28be96fefc87dd51ace2dbb05a39226ce74e79f9faa482a050   digest
```

**E8. GET_STATUS**, request_id 8 (30 bytes, response 115 bytes). IDLE → IDLE. The helper supplies: generation 42, ENFORCE, table present, protected, failsafe inactive, 3 restores, drift detected, 2 foreign base chains, kernel generation 0x1234, the digest from E7, helper schema 1, format version 1, no features, the limits above.

```
Request
01 03 0000 S 0800000000000000 0000

Response
01 83 0000 S 0800000000000000 5500
00 00 0000                         OK
2a00000000000000                   active_generation 42
01                                 enforcement_mode ENFORCE
01                                 table_state PRESENT
01                                 protected
00                                 failsafe_active
03000000                           restore_count 3
01                                 drift_detected
0200                               foreign_base_chains 2
34120000                           kernel_generation 0x1234
f213bfa74b808a28be96fefc87dd51ace2dbb05a39226ce74e79f9faa482a050   ruleset_digest
0100                               helper_schema 1
0100                               format_version 1
0000000000000000                   supported_features
0004                               max_sets 1024
00400000                           max_set_elements 16384
00100000                           max_rules 4096
00100000                           max_icmp_types 4096
```

**E9. Reload after a service restart** (§19 generation rule, case d; §42). The common setup, except that the helper's view of the table is present with the current schema, marker generation 42 and marker digest `f213bfa74b808a28be96fefc87dd51ace2dbb05a39226ce74e79f9faa482a050` (the digest from E7), failsafe inactive. This is a fresh process, so nothing is committed. E1-E7 are sent unchanged, and every response is byte for byte the one shown for E1-E7. E3 is accepted at `SYNC_BEGIN` because its generation equals the marker's and nothing is committed; E7 is accepted because the digest of the staged records equals the marker's and the signature verifies. The commit is carried out: the backend applies the ruleset (the table is replaced by the identical ruleset), and afterwards the helper holds generation 42 with that digest. E3's request sent again with request_id 8 is then rejected, as in X15:

```
Request                                   Response
01 10 0000 S 0800000000000000 2e00        01 90 0000 S 0800000000000000
<E3 payload>                              0400 0a 05 0000
```

**Rejected messages.** Unless stated otherwise, each example starts independently from the state after E1-E8: IDLE, session S, last consumed request ID 8, generation 42 committed, and the helper's view of the table present with the current schema, marker generation 42 and the digest from E7. An example that starts "from the state after E1-En" is instead a fresh run of those examples under the common setup, so the table is absent and nothing is committed. "Consumed" says whether the message consumed its request ID (§22) and whether it restarts the heartbeat timer (§41); a session exists in every example below, so the two coincide. Where it is not stated, it is "yes" if the response carries `S` and "no" otherwise.

```
X1   BAD_MESSAGE, TOO_SHORT. Consumed: no.
     Request (2 bytes):   01 02
     Response:            01 ff 0000 00×16 0000000000000000 0400 01 04 0000

X2   BAD_MESSAGE, TRUNCATED. The 30 bytes of a PING with request_id 9,
     received with MSG_TRUNC set. Consumed: no.
     Request:             01 02 0000 S 0900000000000000 0000
     Response:            01 82 0000 00×16 0900000000000000 0400 01 01 0000

X3   BAD_MESSAGE, CONTROL_TRUNCATED. As X2, with MSG_CTRUNC set instead.
     Response:            01 82 0000 00×16 0900000000000000 0400 01 02 0000

X4   BAD_MESSAGE, ANCILLARY_DATA. As X2, with ancillary data instead.
     Response:            01 82 0000 00×16 0900000000000000 0400 01 03 0000

X5   BAD_MESSAGE, TOO_LONG. 257 bytes given to the parser directly.
     Request:             01 02 0000 S 0900000000000000 e300 00×227
     Response:            01 82 0000 00×16 0900000000000000 0400 01 05 0000

X6   BAD_MESSAGE, LENGTH_MISMATCH. payload_len 1, no payload.
     Request (30 bytes):  01 02 0000 S 0900000000000000 0100
     Response:            01 82 0000 00×16 0900000000000000 0400 01 06 0000

X7   BAD_VERSION.
     Request:             02 02 0000 S 0900000000000000 0000
     Response:            01 ff 0000 00×16 0900000000000000 0400 02 00 0000

X8   BAD_OPERATION. Operation 0x7f; 0x00 and 0x82 give the same response.
     Request:             01 7f 0000 S 0900000000000000 0000
     Response:            01 ff 0000 00×16 0900000000000000 0400 03 00 0000

X9   BAD_FLAGS.
     Request:             01 02 0100 S 0900000000000000 0000
     Response:            01 82 0000 00×16 0900000000000000 0400 04 00 0000

X10  BAD_SESSION. A PING with an all-zero session_id. Consumed: no.
     Request:             01 02 0000 00×16 0900000000000000 0000
     Response:            01 82 0000 00×16 0900000000000000 0400 05 00 0000
     A second HELLO (E1's request with request_id 9) gets:
                          01 81 0000 00×16 0900000000000000 0400 05 00 0000

X11  BAD_REQUEST_ID. request_id 8 again. Consumed: no.
     Request:             01 02 0000 S 0800000000000000 0000
     Response:            01 82 0000 S 0800000000000000 0400 06 00 0000

X12  BAD_STATE. SYNC_ABORT in IDLE. Consumed: yes.
     Request:             01 15 0000 S 0900000000000000 0000
     Response:            01 95 0000 S 0900000000000000 0400 07 00 0000

X13  BAD_LENGTH. A PING with a 1-byte payload (31 bytes). Consumed: yes.
     Request:             01 02 0000 S 0900000000000000 0100 00
     Response:            01 82 0000 S 0900000000000000 0400 08 00 0000

X14  BAD_PAYLOAD, STARTUP_REASON. From the state after E1 only: IDLE, last
     consumed request ID 1, table absent, nothing committed. Consumed: yes.
     Request:             01 20 0000 S 0200000000000000 0100 03
     Response:            01 a0 0000 S 0200000000000000 0400 09 03 0000
     STARTUP_COMPLETE is still allowed afterwards. With reason 01 and
     request_id 3, the response is
                          01 a0 0000 S 0300000000000000 0400 00 00 0000

X15  REJECTED, bad_generation. E3's payload again: generation 42 is not
     greater than the committed 42 (condition 1). Case d does not apply,
     although the marker shows generation 42 and the digest from E7,
     because a ruleset is committed. Stays IDLE. Consumed: yes.
     Request:             01 10 0000 S 0900000000000000 2e00 <E3 payload>
     Response:            01 90 0000 S 0900000000000000 0400 0a 05 0000

X16  REJECTED, unexpected_record. From the state after E1-E3 (STAGING, last
     consumed request ID 3): E6's rule before any set. STAGING → IDLE; a
     following SYNC_SET is BAD_STATE. Consumed: yes.
     Request:             01 13 0000 S 0400000000000000 7a00 <E6 payload>
     Response:            01 93 0000 S 0400000000000000 0400 0a 1e 0000

X17  REJECTED, bad_length. From the state after E1-E5 (the rule not staged):
     SYNC_COMMIT with request_id 6 and E7's signature. STAGING → IDLE.
     Response:            01 94 0000 S 0600000000000000 0400 0a 08 0000

X18  REJECTED, bad_signature. From the state after E1-E6: E7 with the first
     signature byte c3 instead of c2. STAGING → IDLE; nothing committed.
     Response:            01 94 0000 S 0700000000000000 0400 0a 1d 0000

X19  UNSUPPORTED. FAILSAFE_ENTER with no failsafe policy configured.
     Request:             01 21 0000 S 0900000000000000 0000
     Response:            01 a1 0000 S 0900000000000000 0400 0b 00 0000

X20  APPLY_FAILED. From the state after E1-E6, E7 is sent and the kernel
     refuses the batch with ENOBUFS (105). STAGING → IDLE; nothing
     committed.
     Response:            01 94 0000 S 0700000000000000 0400 0c 00 6900

X21  REJECTED, bad_generation at SYNC_COMMIT: equal generation, different
     digest. A fresh run under the E9 setup, except that the marker digest
     is E7's digest with its last byte 51 instead of 50. E1 and E3-E6 are
     answered as shown (E3 is accepted tentatively). E7 then gets the
     response below. STAGING → IDLE; nothing committed; the backend is not
     asked to apply anything. The response is the same when E7's first
     signature byte is c3 instead of c2: the digest is compared before the
     signature is verified.
     Response:            01 94 0000 S 0700000000000000 0400 0a 05 0000

X22  REJECTED, bad_generation: equal generation with the table absent while
     a ruleset is committed. The state after E1-E8, except that the helper's
     view of the table is absent (another tool deleted it and the restore
     from memory has not run yet). E3's payload again (condition 1).
     Request:             01 10 0000 S 0900000000000000 2e00 <E3 payload>
     Response:            01 90 0000 S 0900000000000000 0400 0a 05 0000

X23  REJECTED, bad_generation at SYNC_BEGIN: the ruleset is older than the
     table. A fresh run under the E9 setup, except that the marker
     generation is 43. After E1, E3 gets the response below and the machine
     stays IDLE with nothing committed. STARTUP_COMPLETE is not allowed
     while the table is present, so a following STARTUP_COMPLETE with
     reason 01 and request_id 4 is BAD_STATE.
     Request:             01 10 0000 S 0300000000000000 2e00 <E3 payload>
     Response:            01 90 0000 S 0300000000000000 0400 0a 05 0000
     STARTUP_COMPLETE:    01 20 0000 S 0400000000000000 0100 01
     Response:            01 a0 0000 S 0400000000000000 0400 07 00 0000

X24  REJECTED, bad_generation at SYNC_COMMIT: the table changed while
     staging. A fresh run under the E9 setup. E1 and E3-E6 are answered as
     shown; then the helper's view of the table changes to present with the
     current schema and marker generation 43. E7 gets the response below.
     STAGING → IDLE; nothing committed. If the view changes to absent
     instead, E7 is accepted with E7's response (case a).
     Response:            01 94 0000 S 0700000000000000 0400 0a 05 0000
```

A message rejected in STAGING returns the machine to IDLE whatever the reason. For example, X10's request sent after E3 gets X10's response and discards the staged ruleset.

---

# 25. Firewall Helper nftables Interface

The helper SHALL communicate with nftables only through nf_tables netlink messages that it builds itself from typed data, on its own `NETLINK_NETFILTER` sockets (§27). No nftables script text exists in the helper: it SHALL NOT generate, parse or pass nft syntax, through a program or through a library. It SHALL NOT invoke:

```
/bin/sh -c ...
nft ...
system(...)
Command::new("sh") ...
```

and SHALL NOT link `libnftables`, whose interface takes script text. Decided in `docs/adr/0002-nftables-backend.md` (ADR 0002), which also gives the netlink encoding, the crates' public interface and the reasons. The sockets are opened with `rustix` (§49; ADR 0002 D1, accepted by the user on 2026-12-13).

### Crates

```
surma-nft      translation, marker, netlink codec and the backend that
               implements surma_ipc::Backend. no_std, no unsafe, no I/O, no
               clock; builds and is tested on every operating system
surma-nlsock   the helper's two netlink sockets (Linux only), through rustix
```

The backend reaches the kernel through a typed `Kernel` interface, implemented by the netlink codec over a byte-level `Socket` (ADR 0002). `surma-ipc` is unchanged.

### Translation

Helper schema 1. The table is `inet surma` with flags 0. It has exactly these chains, created in this order:

```
surma_meta     marker (below); nothing jumps to it
platform_in    platform_out    Layer 0
tenant_in      tenant_out      Layer 1
team_in        team_out        Layer 2
input          type filter, hook input,  priority 0
output         type filter, hook output, priority 0
```

The layer chains exist even when empty. Each rule below is a list of expressions in the order given; ARCHITECTURE.md §13.1 shows the result in nft syntax.

`input`, policy drop in ENFORCE and accept in AUDIT:

```
 1  ct state invalid                                           drop
 2  meta iif 1 (loopback)                                      accept
 3  for each controller address A, then each port P:
    meta nfproto <A's family>, meta l4proto tcp,
    ct state established, <ip|ip6> saddr A, tcp sport P        accept
 4  meta nfproto ipv6, meta l4proto icmpv6,
    icmpv6 type {133, 134, 135, 136}, ip6 hoplimit 255         accept
 5  meta nfproto ipv6, meta l4proto icmpv6,
    icmpv6 type {130, 131, 132, 143}, ip6 saddr fe80::/10      accept
 6  meta nfproto ipv4, meta l4proto udp, udp sport 67,
    udp dport 68                                               accept
 7  meta nfproto ipv6, meta l4proto udp, ip6 saddr fe80::/10,
    udp sport 547, udp dport 546                               accept
 8  jump platform_in
 9  ct state established,related                               accept
10  jump tenant_in
11  jump team_in
12  meta nfproto ipv4, meta l4proto icmp,
    icmp type {3, 8, 11, 12}                                   accept
13  meta nfproto ipv6, meta l4proto icmpv6,
    icmpv6 type {1, 2, 3, 4, 128}                              accept
14  ENFORCE: limit 5/minute, log "SURMA-DENIED ",              drop
    AUDIT:   limit 5/minute, log "SURMA-WOULD-DROP "           (no verdict)
```

`output`, policy accept:

```
 1  meta oif 1 (loopback)                                      accept
 2  for each controller address A, then each port P:
    meta nfproto <A's family>, meta l4proto tcp,
    meta skuid <agent uid>, <ip|ip6> daddr A, tcp dport P      accept
 3  jump platform_out
 4  ct state established,related                               accept
 5  jump tenant_out
 6  jump team_out
```

`<agent uid>` is the UID of the Network Agent, `surma-agent`, which the helper takes from the owner of the socket file (§16). It is not the helper's own UID.

If an HTTP proxy is configured (§9), rule 3 of `input` and rule 2 of `output` are built once, for the proxy's address and port, instead of for the controller's (ADR 0007, D8). The agent then never connects to the controller directly. This is never more rules than without a proxy, so the bound of a batch (below) holds. The code does not do this yet.

Controller addresses are ordered IPv4 before IPv6 and ascending, ports (stream, enrollment) ascending, both without duplicates. At most 16 addresses and 64 failsafe prefixes are accepted at bootstrap, counted as configured, before duplicates are removed. A failsafe prefix of length 0 is refused at bootstrap, like one with host bits set: SSH from every address is not a failsafe policy. A configured but empty failsafe list is accepted; its failsafe table admits no SSH at all.

A `RuleRecord` becomes rules in the chain of its layer and direction, in index order, with these expressions in this order, each only when it applies:

```
meta nfproto F       F is the family of src, dst, or the protocol (ICMP: ipv4,
                     ICMPV6: ipv6); omitted when none has one
meta l4proto P       protocol not ANY
src address          PREFIX: <ip|ip6> saddr equal to the prefix (omitted for
                     length 0); SET: lookup in the named set
dst address          the same with daddr
src ports            not 0..=65535: th sport equal to first, or in first..last
dst ports            the same with dport
icmp types           one type: equal to it; two or more: lookup in the shared
                     ICMP set of that list (below)
counter
action               ACCEPT: accept; DROP: drop; REJECT: reject with tcp reset
                     for TCP, otherwise reject with icmpx port-unreachable
```

A `LOG_DROP` record becomes two rules with the same matches: first `limit 5/minute, log "SURMA-<LAYER>-<rule_id> "` with no verdict, then `counter, drop`. A single rule would fail open: a `limit` that is exceeded ends the rule and evaluation continues with the next one.

Every `limit 5/minute` in this section has a burst of 5 packets. The helper sends the burst explicitly, and `nft` 1.0.9 lists it as `limit rate 5/minute burst 5 packets`.

Each set becomes a named set of its `SetDecl.name`, keyed by the address type of its family, with the interval flag. Its elements are the prefixes in order; adjacent prefixes are merged into one interval.

Shared ICMP sets. Every distinct list of two or more ICMP types in the ruleset's records becomes one named set, used by every rule built from a record with that list, both rules of a `LOG_DROP` pair included. Two lists are the same if they have the same protocol (ICMP or ICMPv6) and the same types, whatever the layer, direction or action. The sets are named `ICMP_1`, `ICMP_2`, ... (decimal, no leading zeros) in the order in which the lists first appear in the rules as they are sent (below). No set of a ruleset can have such a name, because a `SetDecl.name` has no upper-case letter (§20). An ICMP set has the constant flag and no interval flag, so the kernel refuses to change its elements once a rule uses it. It counts neither against `MAX_SETS` nor against `MAX_SET_ELEMENTS`; `MAX_ICMP_TYPES` bounds the sets and their elements. At the limits of §20 there are at most 2048.

The four lists in the fixed rules of `input` stay anonymous constant sets, each created immediately before its rule, even if a record has the same list. Anonymous sets occur nowhere else.

The failsafe table (§42 Failsafe batch) has the same fixed parts, its default deny always built as in ENFORCE, and in `platform_in` one rule per failsafe prefix S, in the address order above: `meta nfproto, meta l4proto tcp, <ip|ip6> saddr S, tcp dport 22, counter, accept`, comment `failsafe-ssh`. Its other layer chains are empty, and it has no named sets.

### Comments, log prefixes and the marker

A comment is rule userdata holding exactly one attribute of type 0 (`NFTNL_UDATA_RULE_COMMENT`, the form `nft` uses): the text and a terminating NUL. A rule built from a record has the comment `<label> <rule_id>`, or `<rule_id>` when the label is empty; `rule_id` is written as 16 lowercase hex digits. `<LAYER>` in a log prefix is `PLATFORM`, `TENANT` or `TEAM`.

The marker (§42) is the comment of the only rule in `surma_meta`, a rule whose one expression is a counter:

```
surma1 g=<G> s=<S> m=<M> f=<F> d=<D>
```

`G` is the generation and `S` the helper schema, in decimal without leading zeros (`0` is written `0`; `S` is at least 1); `M` is `e` (ENFORCE) or `a` (AUDIT); `F` is `0` or `1`; `D` is the 32-byte digest as 64 lowercase hex digits. Fields are separated by one space. Every byte of a marker, appended fields included, is printable ASCII (0x20 to 0x7E); any other byte makes it unreadable. A later schema may append fields, each a space and further text; a marker whose `S` is the current schema SHALL have nothing appended. Anything else, including a `surma_meta` chain that is missing or does not hold exactly one rule, a rule without such a comment, or a comment that is not NUL-terminated, makes the marker unreadable. The marker is at most 112 characters in every schema, appended fields included; the limit binds reading as well as writing, so a longer comment is unreadable. (A current-schema marker cannot be longer: its longest form, with the largest generation and schema, is exactly 112 characters.)

### The batch

Every commit, failsafe batch and re-apply (§42) is one batch, sent with one `sendmsg()`:

```
BATCH_BEGIN
NEWTABLE inet surma        (does nothing if the table exists)
DELTABLE inet surma
NEWTABLE inet surma
for each SetDecl, in set order: NEWSET, then NEWSETELEM messages of at
    most 256 intervals each
for each shared ICMP set, in number order: NEWSET, then one NEWSETELEM
NEWCHAIN for each chain, in the order of the table above
NEWRULE for each rule: the marker rule, then the rules of each chain in
    the order of the table above; each anonymous set's NEWSET and NEWSETELEM
    immediately before its rule
BATCH_END
```

Only the last `NEWRULE` asks for an acknowledgement (`NLM_F_ACK`). The send buffer is forced at initialization to the largest batch the limits allow; a larger batch is refused with `EMSGSIZE` before it is sent. At the limits of §20 and the largest host configuration (16 controller addresses, 64 failsafe prefixes) that bound is 14,630,532 bytes (about 14.6 MB; the formula is in ADR 0002, U2); §40 records what follows from it. The length of the batch is not its main cost: the kernel's memory and time grow with the number of objects in it (§40).

The helper does not listen to nf_tables events while it sends a batch, because the kernel would otherwise build an event for every object in it (§40). Every batch that can commit, that is every commit, failsafe batch and re-apply, is sent in these steps:

```
1. encode the batch; if that fails, it is refused and steps 2 to 4 are skipped
2. the event socket leaves the nf_tables group (§27)
3. send the batch and read every reply (Outcome of a batch, below)
4. the event socket joins the group again, whatever the outcome of 3
5. if the batch was accepted or refused, the whole table is read on the next
   self-heal pass (§42 Changes by other tools); after a broken invariant (an
   ambiguous outcome of 3, or a failed 4) nothing is read (§35)
```

If step 2 fails, nothing is sent, step 4 follows, and the batch is refused with the errno of step 2. If step 4 fails, the helper can no longer see changes: that is a broken invariant (§35), whatever the outcome of the batch, and it exits like after an ambiguous outcome. The startup probe (Kernel features, below) never commits and raises no event, so it is sent without these steps.

The backend SHALL NOT pass a plan that does not hold the whole table to the kernel interface. A plan whose capacity was exceeded while it was built (more rules, or more expressions in a rule, than it was sized for) is refused with `EMSGSIZE` (90) before anything is encoded or sent: `APPLY_FAILED` for a commit, `FAILSAFE_ENTER` or `FAILSAFE_LEAVE`, a refused re-apply (retried with backoff, §42) for a re-apply, and a startup error for the probe (Kernel features, below). It is a refusal, not a broken invariant: nothing reached the kernel, and the ruleset comes from outside the helper (§35).

### Outcome of a batch

The kernel processes the whole batch within `sendmsg()`, aborts the transaction on any error or on a failed commit, and then delivers the errors and the requested acknowledgement. The helper reads every reply without blocking until none is left, and decides:

```
sendmsg() fails with errno E                      refused: APPLY_FAILED, detail E
any reply is an error with a negative value -E    refused: APPLY_FAILED, detail E
                                                  (the first such reply)
exactly one acknowledgement of 0, for the last    applied
    NEWRULE, and nothing else, nothing lost
anything else: a lost reply (ENOBUFS), another    ambiguous
    receive error, a malformed or unexpected
    reply, no acknowledgement
```

A reply is an `NLMSG_ERROR` message: its own header, a signed 32-bit error, and a copy of the header of the request it answers (followed, for a negative error, by the rest of that request). The acknowledgement is the reply whose error is 0, whose own `nlmsg_seq` is the sequence number of the last `NEWRULE`, and whose copied header carries the same sequence number. The helper does not check `nlmsg_pid` in any message it receives: the kernel puts the port ID of the receiving socket there, which is the non-zero ID it assigned at `bind()` (§27), not 0. Nor does it check the reply's `nlmsg_flags`: the kernel sets `NLM_F_CAPPED` on an acknowledgement. That a datagram comes from the kernel is established by its source address instead: the socket layer SHALL pass on only datagrams whose sender's port ID is 0, the kernel's, and SHALL discard every other datagram unread (§27).

A refusal means that nothing changed (§42). An ambiguous outcome means the helper cannot know whether the kernel committed: it is a broken invariant (§35). The helper exits non-zero without sending the response, leaving the kernel's rules as they are, and systemd restarts `surma-helper.service` (§4). The new helper reads the table as it is (§42 Startup), and the Network Agent, which keeps running, connects to it.

### Reading the table

The helper reads `table inet surma` with a get of the table, a dump of the chains of family `inet`, dumps of the rules and the sets of family `inet` whose requests name the table (`NFTA_RULE_TABLE`, `NFTA_SET_TABLE` = `surma`), and a dump of the elements of each of the table's named sets. The kernel filters rule and set dumps by the named table, so another tool's large table costs the helper nothing to read; it does not filter chain dumps by table (Linux 5.14 and 5.15, ADR 0002 Sources), so the chain dump lists every `inet` chain. A request carries only attributes whose effect on the baseline kernels is established; the chain dump request names no table. The helper still filters every dumped object to family `inet` and table `surma` itself and does not rely on the kernel's filter for correctness, only for cost.

Names. A name that the kernel reports is kept exactly as the kernel's bytes, without the terminating NUL, when those bytes are valid UTF-8 and contain no NUL; it is never shortened or rewritten into another valid name. Any other name is recorded as the single character U+FFFD, which no name the helper creates contains. A read sends a request that names an object only with a name it holds exactly, so it asks for the elements of a named set only if that set's recorded name contains no U+FFFD; the element count of any other named set is recorded as 0. Such an object is another tool's (the helper's names are ASCII), so its name alone already differs from the target.

For each chain it records its name, hook, priority, policy and number of rules; for each set its name, whether it is anonymous and, for named sets, its number of intervals (elements without the interval-end flag; for a shared ICMP set this is its number of types); and the comments of the rules in `surma_meta`. If the nftables generation changed during the read, or the kernel marked a dump as interrupted, the read is repeated, at most three more times, and is then inconclusive: it shows neither that the table differs nor that it does not, it does not change the helper's view of the table, and a self-heal pass that made one is followed by another read (§42, Inconclusive reads). Every message of a dump's reply, `NLMSG_DONE` included, carries the dump request's sequence number; one that does not is a failed read. As for batch replies, `nlmsg_pid` is not checked. An error reply to any request of a read (for example `ENOENT` for a set, or for the table named in the set dump, that another tool deleted after the table was got) makes the read inconsistent, and so repeated, if the nftables generation changed during the read; with an unchanged generation it is a failed read. There are two exceptions. An error reply `ENOENT` to the get of the table is not a failed read: it means that the table is absent, as at first boot. The helper then asks for none of the table's objects; if the generation changed during the read, this read too is inconsistent, and so repeated. An error reply to either of the two requests for the generation, with which a read begins and ends, is always a failed read, whatever the other one returned. Any other failure to read is a broken invariant, like an ambiguous outcome.

A read keeps at most 64 chains, as many sets as `MAX_SETS + min(MAX_ICMP_TYPES / 2, MAX_RULES) + 68` (the second term is the most shared ICMP sets a ruleset can need), and the comments of at most 4 rules of `surma_meta`; further objects of the table are not recorded, and nothing marks that they were left out. Each bound is above what the helper itself builds, so a table that reaches one already differs from every target (more than nine chains, more sets than any ruleset gives, more than the one marker rule).

The helper counts foreign base chains (§42) from a dump of all chains: base chains on the input or output hook, in families `ip`, `ip6` and `inet`, of tables other than `inet surma`.

### Kernel features

At initialization, before the IPC loop, the helper proves the nf_tables features it needs by sending a validation-only batch: the full ENFORCE batch for an embedded probe ruleset, without `BATCH_END`. The kernel validates every message and aborts the transaction, so nothing changes and no event is raised. If the kernel refuses any message, the helper does not start. No nftables userspace program is needed at runtime.

The probe SHALL cover everything the helper can ask the kernel for: its batch SHALL contain every kind of plan expression (ADR 0002, Netlink encoding), in each form that selects different kernel expressions or attribute values: an address match of full length and a shorter one, a lookup in a named set of each family, a port equal to one value and a port range, one ICMP type, a list of several in an anonymous set and one in a shared ICMP set, `reject` with a TCP reset and `reject` with ICMPx port-unreachable. The probe ruleset is the shared `reference` vector with two records appended in the TEAM layer (ADR 0002 R4, U2): a TCP `REJECT` and an ICMP `ACCEPT` with two types, because `reference` alone has no TCP reset and no list of ICMP types. A probe ruleset that no longer covers all of this is a defect the Tier 1 tests catch.

---

# 26. Network Agent Networking

The Network Agent does not need `CAP_NET_ADMIN` to make outbound TCP/TLS connections. It needs these socket types:

```
AF_UNIX
AF_INET, AF_INET6
AF_NETLINK with NETLINK_ROUTE
```

`NETLINK_ROUTE` is needed because the agent watches link and route changes so that it can reconnect promptly (ARCHITECTURE.md §8.4). It is no longer needed for resolving names, which the agent does not do (below). Without `CAP_NET_ADMIN`, the agent can only read through this socket.

### Per-process enforcement

Each service has its own unit, so systemd's `RestrictAddressFamilies=` gives each process only the families it needs:

```
surma-agent.service     RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
surma-helper.service    RestrictAddressFamilies=AF_UNIX AF_NETLINK
```

The setting restricts `socket()`, not sockets a process receives, such as the helper's listening socket. Each process then narrows it in its own seccomp policy (§30):

```
Network Agent:    socket(domain ∈ {AF_UNIX, AF_INET, AF_INET6})
                  socket(AF_NETLINK, protocol = NETLINK_ROUTE)
Firewall Helper:  no socket() or socketpair() after initialization (§27)
```

For the Network Agent, a `socket()` call outside this list SHALL fail with `EAFNOSUPPORT` (`SECCOMP_RET_ERRNO`) instead of killing the process, so that libraries which probe optional families degrade gracefully.

The Network Agent SHALL NOT resolve names. It connects to the configured `addresses`, or to the configured proxy, and checks the certificate against the name in `endpoint`, or, for enrollment, against the one in `enrollment_endpoint` if that is set (ADR 0007, D7 and D8). So it needs no resolver and none of the resolver's files, some of which are in `/run`, which the Network Agent does not see (§4).

A seccomp filter cannot see the address of a `connect()`. Which Unix sockets the Network Agent can reach is therefore limited by its own `/run` (§4), not by this list.

---

# 27. Firewall Helper Networking

The helper does not communicate with the external management service. During initialization it opens:

```
NETLINK_NETFILTER socket   nftables batches and queries: blocking, with a
                           2-second receive timeout; send buffer forced
                           (SO_SNDBUFFORCE) to the largest batch the limits
                           allow (§25 The batch)
NETLINK_NETFILTER socket   joined to NFNLGRP_NFTABLES at bind() (§42);
                           non-blocking
AF_UNIX datagram socket    systemd notifications (§4)
```

in addition to the listening socket it receives from systemd (§16). Both netlink sockets are opened with close-on-exec and bound with port ID 0, so the kernel assigns one. The send buffer is set with `SO_SNDBUFFORCE` (with `SO_SNDBUF` only where the forced option is refused with `EPERM`, as in a test harness without `CAP_NET_ADMIN` in the initial user namespace) and read back; if it cannot carry the largest batch, initialization fails (ADR 0002 N4). Both SHALL receive with the sender's address and SHALL pass on only datagrams whose sender's port ID is 0, the kernel; a datagram from any other sender SHALL be discarded unread, at most 64 per receive call, after which the call returns as if nothing were queued (ADR 0002 N5). The bound is a number of datagrams, not a time. (A process with `CAP_NET_ADMIN` may send to another process's netlink socket and to the nf_tables multicast group; the sender's port ID, which the kernel fills in, is what it cannot forge.) A received datagram without a netlink sender address is a receive error.

The event socket leaves the nf_tables group before each batch that can commit and joins it again afterwards (§25 The batch). Both are a second `bind()` on the same socket, with the port ID the kernel gave it and an empty group mask, or the group's mask. The socket is never closed or reopened, keeps its port ID, and keeps the events already queued, which the next self-heal pass reads. The helper's seccomp policy (§30) therefore allows `bind()` after initialization, and SHALL allow it only for the event socket's descriptor. For the connections of the Network Agent, the policy allows `accept4()` after initialization, and SHALL allow it only for the listening socket's descriptor. An accepted socket is `AF_UNIX`, so this gives access to no other family. No other socket operation is added; `connect()` and `listen()` stay denied.

After initialization its seccomp policy denies `socket()` and `socketpair()` entirely. This is stricter than an address-family list: the helper cannot open `NETLINK_ROUTE` or any other netlink protocol, so `CAP_NET_ADMIN` cannot be used to change routes or interfaces. The helper builds its own netlink messages (§25), so no library opens sockets on its behalf.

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
* connections to the controller over IPv4 and IPv6, directly and through an HTTP proxy, under the final policies;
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

The Network Agent will require networking-related syscalls. It also needs `socket(AF_UNIX)` and `connect()` for its whole life, because it connects to the helper again whenever a connection has ended (§41). Its filter SHALL be installed after its watchdog thread has started (§4) and for all its threads. Creating further threads SHALL be denied afterwards, unless its networking code is shown to need them.

systemd's `SystemCallFilter=` can now differ between the two units, but it always permits `execve()` and cannot check arguments or be tightened after start-up. The rules of §27 and §48 therefore need a filter of the process's own.

Both policies SHALL deny io_uring (`io_uring_setup`, `io_uring_enter`, `io_uring_register`). A seccomp filter sees the system call but not the operations in a ring, and those include creating, connecting and accepting sockets. A process that can use a ring could get around the socket rules of §26 and §27, whether a filter of its own or systemd's `RestrictAddressFamilies=` enforces them. systemd's `@system-service` set allows io_uring, so it does not suffice alone.

The Firewall Helper will require a much narrower set, but the exact list depends heavily on:

* Rust standard library;
* allocator;
* the crate that opens the netlink sockets (§49);
* libc usage;
* threading model;
* logging implementation;
* event mechanism.

The helper's final allowlist should therefore be derived empirically.

---

# 31. Landlock Strategy

Landlock SHALL be used as an additional restriction for both processes. If the kernel does not support Landlock, each service SHALL refuse to start unless `landlock_required = false` is set in the `[security]` section of its own file: `helper.conf` for the helper, `agent.conf` for the Network Agent (§9). They are two settings, and one can be relaxed without the other. A missing key means `true`, and so does a missing `helper.conf`. A value other than `true` or `false` is an error in the file. In `helper.conf` it stops the helper. In `agent.conf`, as with every error in that file and when the file is missing, the Network Agent treats the setting as `true` (§9). On a kernel without Landlock it then does not start, and nothing restores the saved ruleset at a boot.

The Network Agent's policy allows read-only access to `/etc/surma`, read-write access to `/var/lib/surma`, and read access to whatever its TLS stack needs. It resolves no names (§26), so it needs no resolver files. Like the seccomp policy, the exact list is derived from the real implementation.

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
enter the loop and accept the first connection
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

The Firewall Helper SHALL be single-threaded.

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

The Network Agent has a second thread, its watchdog (§4). It inherits the Landlock rules, because it is started after them, and has no capability, because the process has none.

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

A broken internal invariant results in controlled termination of the process in which it occurs, and systemd restarts that service (§4). The other service keeps running (§41). A failed channel is not a broken invariant of either process: it ends the connection (§43).

From the moment the Firewall Helper's nftables backend has recorded a broken invariant, whatever its cause, it makes no further nf_tables call until the process exits: it sends no batch, reads no table and receives no event. For a batch already being sent, steps 3 and 4 of §25 (The batch), up to and including the attempt to rejoin the event group, are completed before its outcome is recorded; step 5, the read, does not follow.

Release builds SHALL use `panic = "abort"`, so that a panic terminates the process immediately instead of unwinding through partially updated state.

### Core dumps

A panic and both watchdogs (§4) end a process with SIGABRT, which by default writes its memory to disk. The Network Agent's memory holds its private key and the enrollment token. All three programs, `surma-host-id` included, SHALL therefore make themselves non-dumpable (`PR_SET_DUMPABLE` 0) before they read any file, and SHALL NOT start if that fails. Their units SHALL also set `LimitCORE=0` (§39). The limit alone is not enough: the kernel does not apply it where `core_pattern` names a program such as apport or systemd-coredump. For a non-dumpable process it does not start such a program at all.

No other process, even of the same user, can trace a non-dumpable process or read its memory without `CAP_SYS_PTRACE`. Its files in `/proc/<pid>` belong to root; those that everyone may read, such as `status` (§45), stay readable. ADR 0005, D7 has the details.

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

Private keys, the bootstrap token and the continuity value (§9) SHALL NOT appear in a log line, an error message, an `AgentError` or the debug output of a type that holds them. The SHA-256 of a continuity value is not a secret.

---

# 37. Environment

Each service SHOULD use a minimal environment. Of the variables systemd sets, the helper reads only `NOTIFY_SOCKET` (§4), and the other programs read none.

They should not rely on:

```
PATH
LD_PRELOAD
LD_LIBRARY_PATH
shell aliases
user-specific configuration
```

The systemd units should define a predictable environment.

Where practical:

```
Environment=
UnsetEnvironment=...
```

should be used to avoid accidental influence from the service manager environment.

---

# 38. Executable and Library Integrity

The executables and required libraries should be installed in root-owned, non-writable locations.

Neither `surma-agent` nor `surma-helper` SHALL be able to modify:

```
/usr/lib/surma/surma-agent
/usr/lib/surma/surma-helper
/usr/lib/surma/surma-host-id
required shared libraries
systemd unit files
configuration directories
```

If statically linking the Rust application is practical, it should be evaluated because it can reduce runtime library dependencies.

However, static linking does not remove the need for kernel-level restrictions.

---

# 39. systemd Sandboxing

`surma-helper.service`, `surma-agent.service` and `surma-host-id.service` SHALL each add to the settings of §4:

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

The unit files have this list, in this order, in all three services. That it is part of issue #30, and that trying further options stays in issue #34, is the user's decision of 2026-12-25 (ADR 0005, U17). `PrivateTmp=yes` also makes a service depend on the mount of `/var/tmp` (§4, Risks at boot).

`surma-agent.service` SHALL also have:

```
IPAddressAllow=<controller addresses>, or <proxy address> if one is configured
```

It needs neither `localhost` nor DNS resolvers, because the Network Agent resolves no names (§26). With a proxy, the list no longer confines a compromised Network Agent to the controller: it reaches whatever the proxy lets it reach (§56).

Every service unit sets `IPAddressDeny=any` (§4). `IPAddressDeny=` and `IPAddressAllow=` are enforced by the kernel for the whole unit's cgroup. They limit where a compromised Network Agent can connect, independently of seccomp, and they leave the helper no address at all. systemd ignores them on a system that does not support them, so they SHALL NOT be the only restriction relied on. The package generates the allow list from `surma.conf` as a drop-in (issue #55). It SHALL provide one command that writes the list, makes systemd read it and starts or restarts `surma.target`. The command SHALL be used for the first start, once `surma.conf` is in place, and after every change of `addresses`, `proxy_address` or `proxy_port`: starting or restarting the services alone does not write the list, and without it the Network Agent cannot reach the controller (ADR 0007, D8 and O5). The list SHALL survive a reboot. There is none yet, and none is needed until the Network Agent contacts the controller (issue #41).

`surma-helper.service` and `surma-agent.service` SHALL NOT use `PrivateUsers=`, `PrivateNetwork=` or any other option that creates a user or network namespace. In a namespace of its own, the helper's `CAP_NET_ADMIN` would apply to that namespace instead of the host, and the helper would configure a firewall that no traffic passes through; the Network Agent would not reach the controller. `surma-host-id.service` needs no network and uses `PrivateNetwork=yes`.

The two services SHALL NOT be given a PID namespace of their own either (`PrivatePIDs=`). Each checks the credentials of the other end of the socket (§16), and the kernel reports PID 0 for a process that is not visible in the reader's PID namespace, a value that rustix's type for the credentials cannot hold. Each service SHALL verify at start-up that its parent process is visible, and SHALL NOT start otherwise (ADR 0005, D3 and D7).

`ProtectKernelModules=` does not prevent nf_tables modules from being loaded on demand, because the kernel loads them itself. The package still ships a `modules-load.d` file, and the helper's unit is ordered after `systemd-modules-load.service` (§4), so that the early-boot restore does not depend on on-demand loading. The file lists the modules that the expressions and chain types of the helper's startup probe (§25 Kernel features) need on the baseline kernels:

```
Probe contents                                   Module
meta, cmp, payload, bitwise, lookup, immediate,  nf_tables (built into it)
  range; chain type filter; set backends
netlink transport                                nfnetlink
counter                                          nft_counter up to Linux 5.16
                                                   and on RHEL 9; part of
                                                   nf_tables from 5.17
ct                                               nft_ct
limit                                            nft_limit
log                                              nft_log, and nf_log_syslog
reject (inet table)                              nft_reject_inet
```

The file is therefore `nfnetlink`, `nf_tables`, `nft_counter`, `nft_ct`, `nft_limit`, `nft_log`, `nf_log_syslog` and `nft_reject_inet`, one per line. Where a listed name is not a module, as `nft_counter` is not on Linux 5.17 and later, systemd-modules-load logs that it cannot find it and carries on. A Tier 1 test fails when the probe's contents and the file disagree (§44; ADR 0004, D13).

These options must be tested against the nftables backend, because some generic systemd restrictions can interfere with legitimate kernel interfaces. With the list above, the helper applied, replaced and repaired rulesets on systemd 249 with Linux 5.15 and on systemd 255 with Linux 6.8 (ADR 0005, sixth run). Other systems, and further options, are still to be tested (§57, step 10).

The principle is:

> Start restrictive, then explicitly permit only what the application actually requires.

---

# 40. Resource Limits

The units of the two services set these limits. On 2026-12-25 the user approved the values of `LimitNOFILE=` and `TasksMax=`, no CPU limit, and no memory limit until it is measured (ADR 0005, U17). That `LimitNPROC=` is not set, and all reasons, are the architect's:

```
                surma-helper    surma-agent    most in use, by the code
LimitNOFILE=    64              64             18 and 14
TasksMax=       4               8              1 thread and 2
CPUQuota=       not set         not set
LimitNPROC=     not set         not set
MemoryMax=      not set: the helper's unit is measured (below), and the
                value is still to be decided by the user
```

* `CPUQuota=` would stretch a large commit, during which the helper answers no heartbeat and feeds no watchdog.
* `LimitNPROC=` counts all threads of the user, not those of the unit. `TasksMax=` counts the unit's.
* `MemoryMax=` of `surma-agent.service` also waits for the connection to the controller (issue #41), which changes what the Network Agent needs. Its descriptors and threads SHALL then be counted again.
* `surma-host-id.service` has none of these limits. It runs once, for at most 30 seconds.

ADR 0005, D3 has the count in detail and what happens if a limit is too low. On systemd 249 and 255 the running services had 8 and 4 descriptors and 1 and 2 tasks. Both also started and restored a small ruleset with limits of 16 open files each and of 1 and 2 tasks (ADR 0005, sixth run, V6 and V14).

The values should be derived from measured application requirements rather than arbitrary small numbers. They are not what keeps the Network Agent from flooding systemd's notify socket; that is its own `/run` (§4).

The largest single demand of the Firewall Helper's own memory is its netlink batch. At the limits of §20 and the largest host configuration, the bound of §25 (The batch) is 14,630,532 bytes, about 14.6 MB. About 86% of it is the assumption that every record is a `LOG_DROP`, which gives each record two kernel rules, each at its longest; ordinary rulesets are far smaller. The helper reserves a send buffer of that capacity at initialization, which it touches only as far as a batch fills it, and the command socket's send buffer is forced to the same size (§27); the kernel copies each batch into one buffer of the batch's length when it is sent. `MemoryMax=` of `surma-helper.service` SHALL NOT be set below what the resource test of §44 (maximum ruleset size) measures for that unit at the configured limits, the kernel's copy of the batch included where the kernel charges it to the unit. That measurement exists since 2026-12-28 (next paragraphs). Until the user has decided the value, no `MemoryMax=` is set. (The measurement of 2026-12-14, further below, is of the host's memory, not of the unit's.) The same test measures the worst-case commit time that `HEARTBEAT_TIMEOUT` must exceed (§41).

The unit is measured in the test virtual machine, with the unit file and the program as shipped, at the limits of §20 and the largest host configuration, with and without another listener. One Helper process takes a first commit from the Network Agent, then a ruleset of the next generation that replaces it, and then repairs a change to its table. The replacement is sent by a test client that runs as `surma-agent`, because the Network Agent does not yet replace a ruleset that the helper holds; that comes with its connection to the controller. The helper accepts the client because it checks the peer's UID, not its program (§16). Any process that runs as `surma-agent` can therefore cause a replacement, if it has a correctly signed ruleset of a higher generation for this host (§19), and `MemoryMax=` SHALL leave room for one. The replacement SHALL be measured again with the Network Agent itself once it can make one.

Measured on 2026-12-27 and 2026-12-28 in two virtual machines (arm64, 4 CPUs, 6 GiB), twice in each: before and after the helper's unit got `Wants=` on its socket (§4), which made no difference that can be seen. Each time there were three runs without and three with another listener. Figures in MiB; where the two measurements differ, "first / second":

```
                                      Linux 6.8       Linux 5.15
                                      memory.peak     highest sample of
                                                      memory.current
before the first commit               2.6 to 2.7      2.4
first commit                          27.5            at least 15.1
replacement, sent by the test client  41.2 to 41.3    at least 16.7
repair after it                       at most 0.1     at least 16.7
                                        more
highest of all                        41.3 / 41.4     at least 16.7
host, largest drop of MemAvailable
  no other listener                   34 / 44         51 / 48
  another listener                    487 / 480       478 / 494
```

The highest peak was 41.4 MiB. It is the figure to build `MemoryMax=` on; the value is the user's decision (ADR 0005, O10). Another listener made no difference to the unit. Linux 5.15 has no `memory.peak`, and a sample every 20 to 24 ms or so can miss a short peak, so its figures are lower bounds. ADR 0005 (Virtual machine results so far, sixth run) has the details. Not measured: x86_64 and a host with little memory.

What the unit is charged for depends on the kernel. After the replacement it held 13.4 MiB of kernel memory on 6.8 and 0.6 MiB (slab) on 5.15, with the same 14.7 MiB of the program's own. The reason was not examined. By its source, Linux 6.8 charges the tables, chains and rules of a batch to the unit of the process that sends it, and Linux 5.15 does not charge the rules (ADR 0005, Sources; what holds for sets and elements was not read). The figures from 5.15 alone would have been too low for 6.8.

The kernel's own cost of a batch can be far larger than the batch. On 2026-12-13 the worst-case batch at the first limits (65536 set elements, no limit on ICMP types) ran for about three minutes inside `sendmsg()` on Linux 6.8 and then exhausted the memory of a 6 GiB virtual machine. Two costs are known from the kernel source and were measured separately on Linux 6.8 (ADR 0002, T2 and T4):

* **Memory.** When a batch commits and any process on the host listens to nf_tables events, the kernel allocates one message buffer for every rule, set and chain the batch creates or deletes and for every set element it creates, and frees none until all are allocated. According to the source of 5.15 and 6.8, a listener in any network namespace counts, so one in a container does too. An interval counts as up to two elements, and each ICMP type in a list as one. Measured: 50,000 intervals took about 850 MiB with a listener and 66 MiB without, so about 8 KiB for each object.
* **Time.** Each rule with an anonymous set makes the kernel walk all the changes queued so far in the batch, so the time grows with the number of such rules times the number of objects. Measured: 2000, 4000 and 8000 such rules took 0.18, 0.80 and 3.8 s, and 4000 of them beside 50,000 intervals 9.5 s; with one shared named set instead, none took more than 0.07 s.

Calculated from these figures, not measured: that worst case had about 2.2 million objects and would have needed about 17 GiB for the buffers alone. According to its source, Linux 5.15 also allocates one buffer for each object and makes the same walk. The size of one buffer on 5.15 is not verified. This worst case was not tried on it; what the largest ruleset within today's limits needs there is in the table above.

According to the kernel source these buffers are not charged to the unit's memory cgroup, and a limit of 4 GiB did not contain the worst-case batch. `MemoryMax=` therefore cannot be relied on to protect the host: when memory runs out, the kernel may kill any process on it. While the batch runs, the helper answers no heartbeat, and other programs' nftables changes have to wait. Three measures bound the cost, decided by the user on 2026-12-13 (ADR 0002, T3):

* the helper's own event socket does not listen while the helper sends a batch (§25 The batch), so on a host without another listener the buffers are not built;
* lists of ICMP types are shared named sets (§25 Translation), so only the four fixed rules bind an anonymous set;
* the limits of §20 bound the number of kernel objects in a batch, whoever listens.

Measured on 2026-12-14 with these three measures in place, at the limits of §20 and the largest host configuration (ADR 0002, V1):

```
                                        no other listener   another listener
first commit                            394 and 404 ms      488 ms
commit that replaces such a table       397 ms              453 ms
pass with the complete read after it    172 ms              172 ms
largest drop of the host's MemAvailable about 60 MiB        about 530 MiB
```

The kernel reported no memory shortage and no lockup. The conditions: Ubuntu 24.04 in a virtual machine, arm64, 4 CPUs, 6 GiB, Linux 6.8; a debug build of the test program, which drives the helper's backend and sockets and is included in the memory figures; memory sampled every 50 ms; one run of each test. Not measured then: x86_64, Linux 5.14 and 5.15, a host with little memory, and the helper in its own unit. The last was measured on 2026-12-27 and 2026-12-28, on Linux 5.15 too, but without the times (above). §20 says which of these a release waits for.

The memory needed with another listener is the kernel's. Surma can neither prevent it nor limit it beyond the limits of §20, and the helper does not look for other listeners. A process can be such a listener without any privilege on the host, where the host lets it create a network namespace of its own, so the higher figure is the one to plan for. It is needed for a moment at every batch of that size, re-applies (§42) included; a smaller ruleset needs less, roughly in proportion to its objects. On a host that cannot spare it, the kernel may kill any process. The installation documentation SHALL therefore tell the operator:

* how much memory the largest ruleset was measured to need for a moment, with and without another listener, and on which system;
* that programs which listen to nf_tables events, for example `nft monitor`, cause the higher figure, also from inside a container, and should not be left running on a host with little memory;
* that a host which does not need unprivileged user namespaces should not allow them, because they let any local user become such a listener.

The Firewall Helper should additionally enforce protocol-level limits such as:

```
maximum IPC message size
maximum pending operations
maximum operation rate
maximum firewall transaction size
```

---

# 41. Restart Semantics

Each service lives on its own: **if one of them ends or hangs, the other keeps running, and only the connection between them ends** (the user's decision of 2026-12-23, ADR 0005 U5). It replaces the shared fate of earlier versions of this document, under which both processes exited together. systemd restarts each service by itself (§4).

* When the Network Agent goes away, the helper keeps its committed ruleset, keeps repairing the table (§42), and waits for the next connection.
* When the helper goes away, the Network Agent keeps running. It closes its stream to the controller and opens a new one, on which it reports that the helper is missing (`docs/controller-recovery-design.md`, The helper is missing), and it connects to the helper again as soon as it can.

The end of a connection is detected in two ways:

* **Death.** If one process exits, its end of the connection closes, and the other sees EOF or `ECONNRESET` immediately.
* **Hang of either process.** The Network Agent sends `PING` every `HEARTBEAT_INTERVAL` (e.g. 1 s), and the helper answers `PONG`. If either side hears nothing from the other for `HEARTBEAT_TIMEOUT` (e.g. 5 s), measured on the monotonic clock, it treats the peer as dead and closes the connection. Any valid message resets the timer, not just `PING` and `PONG`. Exactly:
  * The helper's timer exists only while a connection does. It starts when the helper has accepted the connection (§16). It restarts each time the helper has sent the response to a message that passed checks 1-9 of §24 (framing, version, operation, flags, session and a fresh request ID), whatever the rest of the checks decided, provided that a session exists once the message has been handled. Before a session exists, therefore, only the `HELLO` that establishes it restarts the timer; any other message that passes checks 1-9 before then consumes its request ID (§22) but does not restart the timer. Nothing else restarts it: a peer that sends only malformed messages, or does not establish a session within `HEARTBEAT_TIMEOUT` of being accepted, is treated as dead. The Network Agent sends `HELLO` as its first request (§42 Startup). Because the timer restarts after the response has been sent, the time the helper spends carrying out a request, such as a commit, does not count against the peer.
  * The Network Agent sends `PING` whenever it has sent no request for `HEARTBEAT_INTERVAL`. It treats the helper as dead if its outstanding request has not been answered within `HEARTBEAT_TIMEOUT`. Any response that passes its response checks (§17) counts, whatever its status.

A process that hangs is ended by its own watchdog, systemd's for the helper and a thread of its own for the Network Agent (§4), not by the other process. systemd then restarts it.

### When a connection ends

The helper closes the descriptor, discards a staged ruleset, and returns to NO_SESSION (§23 States). It SHALL keep everything that describes the table rather than the conversation: the committed ruleset, the reconciliation target and the failsafe state (§42), its view of the table, `restore_count`, the drift flag and readiness. It SHALL NOT change firewall state because a connection ended. A message that had arrived before the peer closed the connection is still handled. A commit can therefore succeed although its response cannot be delivered.

The Network Agent closes its descriptor and connects again after `RECONNECT_INTERVAL` (§16), with a new session ID.

If a process exits for a reason of its own (§35), it SHALL do so with a non-zero status and SHALL NOT change firewall state while exiting. Its unit uses `Restart=always`, `StartLimitIntervalSec=0` and `KillMode=control-group` (§4).

### Heartbeat and long operations

A long nftables commit or self-heal pass must not trip the heartbeat on either side. Below, a *pass* is one self-heal pass at its longest (four reads of the table and one batch), at the configured limits. `HEARTBEAT_TIMEOUT` SHALL be larger than both of these:

* For the Network Agent's wait for an answer: the worst-case measured commit time plus one pass, which can come before the commit (§53).
* For the helper's timer: `HEARTBEAT_INTERVAL` plus one pass. The timer restarts when the helper sends a response; the Network Agent sends its next request, at the latest a `PING`, within `HEARTBEAT_INTERVAL` of that; and the helper may be in a pass when it arrives. The helper handles that request before it judges its timer (§53), so the pass does not count against the Network Agent. The margin for it is required anyway, so that a configuration can be checked without relying on the order of work inside the loop.

With the example values, 5 s is larger than both: about 1.7 s and about 2.2 s, calculated from §40 and §53. At the first limits the worst case ran for three minutes without finishing (§40), far beyond the example timeout of 5 s; at the present ones the longest commit measured took 0.49 s, on one machine (§40, which also says what has not been measured). It follows from the rules above, but has not been tested, that a commit which outlasts the timeout makes the Network Agent drop the connection, that the helper nevertheless completes the commit and keeps the ruleset, and that the Network Agent learns this from `GET_STATUS` when it has connected again.

The Network Agent must never assume that an operation was applied merely because it was sent.

---

# 42. Firewall State Reconciliation

The system distinguishes the **desired state**, held by the controller, from the **observed state** in the kernel. The Network Agent keeps a copy of the last committed ruleset on disk only to restore it at boot; the copy is never the source of truth.

### Table marker

Kernel rules outlive the processes. In the same atomic batch as the rules, the helper records a marker in `table inet surma`:

```
generation, ruleset digest, enforcement mode, failsafe flag, helper schema version
```

The marker is stored as the comment (userdata) of a rule in a chain that nothing jumps to. Rule comments work on every supported kernel. Table comments need Linux 5.10 or later and are not used. Its exact encoding, and what makes it unreadable, are in §25 (Comments, log prefixes and the marker).

The ruleset digest in the marker is the full 32-byte value the signature was verified over (`CommitResult.digest`, §19), not a shortened form, because the generation rule compares it (§19, case d). The helper reports the table as present with the current schema only if it has read the whole marker, digest included.

The helper schema version identifies the fixed parts that the helper builds itself: preamble, self-preservation rules and default deny. When an agent upgrade changes them, the marker's schema no longer matches, and the table is rebuilt from the saved ruleset even though the generation has not changed. A marker of a later schema, written by a newer helper before an agent downgrade, is treated in exactly the same way, deliberately: the helper cannot know what the later fixed parts do, so it reports the table as schema-outdated with the marker's generation and digest, does not report readiness for it at startup (§4), and rebuilds it with its own fixed parts from the saved ruleset, which passes the generation rule (§19, case b). It neither distinguishes a later schema from an earlier one nor refuses to start (ADR 0004, D11).

A schema change changes the fixed parts, never the marker's encoding. Every helper schema encodes the generation, the full digest, the enforcement mode, the failsafe flag and the schema version in the same way; a later schema may add fields after them but never changes theirs. A helper can therefore read the generation and the digest from a marker that an earlier helper wrote, and does so for the failsafe batch (below). A marker that does not have this form, or that cannot be read in full, for example one damaged by another tool, is unreadable. A table whose marker is unreadable is reported as schema-outdated with generation 0, never as present with the current schema (above). The helper therefore does not report readiness for it at startup (§4), the Network Agent restores its saved ruleset over it or sends `STARTUP_COMPLETE` (§19), and any correctly signed ruleset for this host passes the generation rule for it (case b), an older one included. Only a process with `CAP_NET_ADMIN` can damage a marker, and such a process could as well delete the table, which opens the same window (case a, §56).

### Startup

```
Helper starts and reads the marker
    ├─ table present, schema matches  → READY=1 (service restart; rules survived),
    │     unless the table's flags are not 0 (dormant): then no READY=1
    │     until a SYNC_COMMIT succeeds; a failsafe batch or a re-apply
    │     does not count, and STARTUP_COMPLETE is refused for a table
    │     present with the current schema (§4, §19, §42 Milestone 1a
    │     comparison)
    └─ table absent or schema outdated → wait for the Network Agent; READY=1
          at the boot wait limit in any case (§4, case 4)
Network Agent connects (at boot, or again at any later time): HELLO
Network Agent: GET_STATUS
    ├─ active_generation is not 0: the helper already holds a ruleset
    │     → nothing is sent (New connection, below)
    │  otherwise, if a newer ruleset is pending (Reboots, below):
    │     → it is sent first, once per connection; if it is refused or no
    │       attempt is left, one of these follows:
    ├─ restore needed and saved ruleset present
    │     → SYNC_BEGIN ... SYNC_COMMIT → helper sends READY=1 on success
    ├─ nothing restorable, or the restore was rejected
    │     → STARTUP_COMPLETE → READY=1, host reported unprotected
    └─ table present, schema matches, and saved ruleset present
          → SYNC_BEGIN ... SYNC_COMMIT (reload, below); if it is rejected,
            nothing changes and no STARTUP_COMPLETE is sent
Network Agent connects to the controller and reports the active
    generation and supported features
Controller sends a newer signed ruleset if its desired generation is higher
```

Reading the saved ruleset. The Network Agent SHALL read the saved ruleset from disk anew before every connection, after any repair that is due (Reboots, below), and SHALL NOT offer a copy it read earlier. It can outlive many helper processes. With an old copy it would offer a restarted helper an outdated ruleset, which the helper accepts where the table is absent (§19, generation rule case a), and the host would return to an older policy.

New connection. A Network Agent that connects to a helper which already holds a ruleset, for example after a restart of `surma-agent.service` alone, SHALL send neither its saved ruleset nor `STARTUP_COMPLETE`. The helper would refuse both: the generation is not greater than the one it holds, and it has committed. If the failsafe is active, it stays active until the controller has accepted the host, that is, until the Network Agent has received a `ContinuityIssue` (§9, Credentials). The Network Agent then sends `FAILSAFE_LEAVE`, or a newer ruleset's `SYNC_COMMIT` ends the failsafe.

Reload. After a service restart the rules are still in the kernel, but the new helper process holds no ruleset in memory. Until it holds one, it cannot restore the ruleset after another tool changes the table (Changes by other tools, below) and cannot perform `FAILSAFE_LEAVE` (§19); unless a `FAILSAFE_ENTER` has succeeded in the meantime, it can only detect and report the change. The Network Agent therefore sends its saved ruleset even though the table is present. If that ruleset is the one the marker records, with the same generation and digest, the helper accepts it (§19, generation rule case d), replaces the table with it in one batch, and holds it from then on. The replacement changes no policy. Like every commit it re-creates the table, so the rules' counters start again from zero, and it ends the failsafe if the failsafe was active (§19). If the saved ruleset is not the one the marker records, for example because `ruleset.bin.new` could not be written before the commit (Reboots, below), the helper rejects it with `bad_generation`, the table stays as it is, and the helper holds no ruleset until the controller's ruleset is committed (Resend, below).

Failsafe at startup. The Network Agent sends `FAILSAFE_ENTER` only after the branch it took above has ended: after a successful `SYNC_COMMIT`, after an accepted `STARTUP_COMPLETE`, or, on the branch for a present table, after the reload has been answered, whatever its status. The helper does not enforce this order. A `FAILSAFE_ENTER` accepted while the helper is still waiting for the Network Agent (table absent or schema outdated, nothing committed, no `STARTUP_COMPLETE` accepted) builds the failsafe table (Failsafe batch, below). The table is then present with the current schema, so `STARTUP_COMPLETE` is rejected with `BAD_STATE`, and readiness waits for a successful `SYNC_COMMIT` or, failing that, for the boot wait limit (§4, case 4).

Resend. A helper that holds no committed ruleset reports `active_generation` 0, whatever the marker records (§19 Status), and the Network Agent reports that value to the controller unchanged. The controller SHALL send its desired ruleset whenever the reported active generation is lower than its desired generation, so it also sends it to a helper that holds nothing: after a service restart whose reload was refused or could not be sent, including while the failsafe is active. The one exception is a ruleset that it has sent several times in a row without learning the outcome, for example because it makes the helper fail: it then stops and alerts an operator (`docs/controller-recovery-design.md`, Sends without an outcome; added 2026-12-23, confirmed by the user, ADR 0005, U12). The rest of the controller's procedure (what it does with the outcome: outcome attribution, streams, resend limits, recompile, alert, recovery and controller state) was moved to `docs/controller-recovery-design.md` on 2026-10-05.

### Generations

The helper SHALL reject a ruleset whose generation is not greater than the active one, except when restoring: the table is absent; its schema is outdated and the generation is equal; or, in the reload after a service restart, the table is present with the current schema and the ruleset is the one its marker records, with the same generation and digest. None of these exceptions applies once the helper process has committed a ruleset; the exact rule is in §19. This stops a stale ruleset, from a delayed message or a race between controller instances, from replacing a newer one. The controller never reuses a generation; a rollback recompiles the old content under a new generation (ARCHITECTURE.md §16.5).

### Reboots

Kernel rules do not survive a reboot. So that fail-static also holds when a host reboots while the controller is unreachable:

* The Network Agent keeps the canonical ruleset and its signature in `/var/lib/surma/ruleset.bin`. Before it sends a new ruleset to the helper, it saves it as `ruleset.bin.new`. After a successful `SYNC_COMMIT` it renames that file to `ruleset.bin` and syncs the directory. To save a file means to write `ruleset.bin.tmp`, sync it, rename it and sync the directory, so that a failure never damages the file that is there. The Network Agent SHALL sync the directory after every renaming, and for `ruleset.bin.new` before it sends `SYNC_BEGIN`; otherwise a power failure just after the commit could lose the file.
* Otherwise the file stays, and the ruleset in it is *pending*: either the answer to `SYNC_COMMIT` was lost, so that the Network Agent does not know whether the ruleset was committed, or the ruleset was refused. A refusal SHALL NOT delete it, because the cause may lie elsewhere and pass, for example a kernel without memory, a missing host ID or a key that is not installed yet. It is deleted only if it is malformed, or if `ruleset.bin` is valid and its generation is not smaller. That the helper holds a newer ruleset is not enough: until that one is saved, the pending ruleset is the newest on the disk. Otherwise the Network Agent decides after every `GET_STATUS`:
  * The helper holds a ruleset (`active_generation` is not 0). If its digest (`ruleset_digest`) is that of the pending file, the file is renamed, otherwise it is kept. Without the renaming, a helper that committed the ruleset and kept running would report its generation, the controller would send nothing, and the next boot would restore the older ruleset.
  * The helper holds none: the Network Agent SHALL send the pending ruleset first, once per connection, through the normal `SYNC_*` sequence. It may be the ruleset in force and the only copy on the host. After `OK` it is renamed. After `REJECTED` or `APPLY_FAILED` it is kept, and the Network Agent goes on with `ruleset.bin` as in Startup. After two connections lost while this ruleset was being sent, it is kept but not sent again before the Network Agent restarts, so that it cannot prevent the restore of the older one.
* **An older policy can still return** if the pending ruleset is not accepted at such a start and the table is absent, as after a reboot, or its marker records generation 0. The helper then accepts `ruleset.bin` (§19, generation rule cases a, b and c), although the pending ruleset may have been in force before. The older policy stays until the controller is reachable or the pending ruleset is accepted at a later start. The alternative would be a host with none of Surma's rules. The Network Agent SHALL report it. A pending ruleset is also lost if a newer one replaces it in `ruleset.bin.new` and is refused as well. And if the newest ruleset was committed but could not be saved, for example because the disk was full, and the host goes down before a repair succeeds, the newest one that was saved returns (ADR 0005, D9).
* If `ruleset.bin.new` cannot be written, the Network Agent reports the error and sends the ruleset anyway.
* As long as the helper holds a ruleset whose digest is not that of `ruleset.bin`, the saved copy is stale. The Network Agent SHALL repair it at every `GET_STATUS` poll and before it overwrites `ruleset.bin.new`, and SHALL report the stale copy to the controller. For this it keeps the ruleset last answered with `OK` in memory, separately from one it is sending. It SHALL save a ruleset as `ruleset.bin` only if its digest equals the `ruleset_digest` that `GET_STATUS` reports, so that one that was refused never takes the place of the one in force. If the repair fails and `ruleset.bin.new` holds the ruleset in force, a new ruleset SHALL NOT overwrite that file; it is committed without having been saved, and saved afterwards. After a restart of its own the Network Agent may no longer have the ruleset, and can then only report.
* At boot, the Network Agent reads the file and sends it through the normal `SYNC_*` sequence. The helper verifies the signature, host ID and format as it would for any ruleset, so a tampered file is rejected.
* The helper never reads the file; it has no filesystem access (§32).

If the saved ruleset is missing or rejected, the agent sends `STARTUP_COMPLETE`, and the host runs without Surma's rules until the controller is reachable. This is logged prominently and reported.

### Changed addresses

The marker records the helper's schema, but not the addresses, the ports and the proxy for which the self-preservation rules were built. After a change of them in `surma.conf` and a restart, a table with the old rules therefore still counts as current. Normally the reload (Startup, above) replaces it at once. If the reload is refused or there is no saved ruleset, the old rules stay. If the policy also drops the Network Agent's outbound traffic to the new address, the host cannot reach the controller, and no new ruleset can reach the host.

* While the table is present, the helper holds no ruleset and the reload was refused or could not be sent, the Network Agent SHALL log an error at every failed connection to the controller or proxy, at most once a minute, which says that the rules in the kernel may be older than `surma.conf` and may block this connection. It cannot report this to the controller, which shows the host as disconnected.
* Recovery, as root: either enter the former address again, if it still works, until the host has a new ruleset, or stop `surma.target`, delete the table (`nft delete table inet surma`) and start the target again. After a deletion the host has none of Surma's rules until the saved ruleset is restored, which may then be an older one (§19, generation rule case a), or until the controller has sent one.

A remedy in the helper, a marker that records the addresses, is an open item (ADR 0007, O6).

### Changes by other tools

Any process with `CAP_NET_ADMIN` can change or delete `table inet surma`. The most common cause is the distribution's `nftables.service`, whose configuration usually starts with `flush ruleset`. Restoring the table SHALL NOT depend on the controller:

* The helper restores the table whether or not a Network Agent is connected (§41).
* The helper keeps the committed ruleset in its preallocated staging buffers. After a service restart it has one only from the reload (Startup, above) or a newer commit onwards.
* It keeps a **reconciliation target**: the table that the last batch it applied built. After a successful `SYNC_COMMIT` (the reload included) or `FAILSAFE_LEAVE`, the target is the committed ruleset; after a successful `FAILSAFE_ENTER`, it is the failsafe table (Failsafe batch, below), which needs no committed ruleset. The target changes in the same step in which the kernel accepts the batch, before the helper handles another event. A batch the kernel refuses leaves the target unchanged, and so does a re-apply. A helper process that has applied no batch has no target: after a service restart, until the reload, another commit or a `FAILSAFE_ENTER` succeeds.
* It subscribes to the `NFNLGRP_NFTABLES` netlink group before it first reads the table at startup, and receives an event after every ruleset change in its network namespace, except while it sends a batch of its own (§25 The batch).
* **Read after a batch.** Because changes made during the helper's own batch raise no event, the first self-heal pass after every batch that was handed to the kernel interface, accepted or refused, makes a complete read, whether or not an event is queued: the nftables generation, the count of foreign base chains and the table, which it then checks as below. The read starts after the socket has joined the group again, so a change to `table inet surma` is either in the kernel when the read starts, where a consistent read sees it, or raises an event that names the table. A read that stays inconsistent sees nothing for certain, and is therefore made again (Inconclusive reads, below). The pass is due at once: after a batch that an IPC message caused, the helper's loop SHALL run it before it handles the next message. After a re-apply, which a pass sends, the loop handles one waiting message first, if there is one (§53); a `GET_STATUS` answered at that point reports the outcome of the re-apply, which the read has not confirmed yet. A complete read that fails is a broken invariant, like any failed read. Until the pass has run, the view, `protected`, `drift_detected` and readiness are what the batch's outcome made them; an accepted batch therefore makes the host protected and clears the drift flag as before, and the read corrects both if another process changed the table meanwhile.
* After the events of a change that touched `table inet surma`, and after the event socket overflowed (`ENOBUFS`, which means events were lost), it reads the table (§25 Reading the table) and checks it against its target. Events name the table they concern; events about other tables only lead to a recount of foreign base chains, and only when they create or delete a chain or a table. If the table differs from the target (Milestone 1a comparison, below), the helper re-applies the target from memory at once, increments `restore_count` when the re-apply succeeds, and logs the event. A re-apply the kernel refuses is logged and retried with backoff, from 1 second doubling to 64 seconds, while the difference lasts. While the target is the failsafe table, the helper therefore restores the failsafe table, never the committed ruleset; only a successful `SYNC_COMMIT` or `FAILSAFE_LEAVE` ends the failsafe (§19). A re-apply is itself a batch, so a complete read follows it too; it finds the table equal to the target unless another process has changed it again, and the rate limit below applies to what follows.
* **Inconclusive reads.** A read that is still inconsistent after its repeats (§25 Reading the table) is inconclusive: it does not show whether the table changed. Every commit in the network namespace can cause this, whatever table it changes, and the event of a commit to another table causes no read of Surma's. After each inconclusive read in a self-heal pass, whatever caused the read and whether or not the helper has a target, the helper SHALL therefore read the table again in the first pass at least 1 second after the start of the pass that made it, and go on until a read is consistent. This repeat reads only the table. It neither delays nor replaces a read that a batch, an event or a waiting re-apply causes; such a read takes the repeat's place, and if it is inconclusive too, the second starts again from its pass.
* An inconclusive read is not evidence that the table differs, so it causes no re-apply by itself: otherwise a tool that only changes its own tables could make the helper replace an intact table again and again. The helper has **evidence of a difference** from the moment a consistent read finds one, or an event names `table inet surma`, until a consistent read finds none or a batch is accepted. Lost events are no evidence, because other tables' changes cause them too. `drift_detected` is exactly this evidence (always 0 while there is nothing to compare with, Milestone 1a comparison, below). With a target and evidence, the helper re-applies as described above, at once and within the rate limit and the backoff, even if the read of that pass is inconclusive. Without evidence it only reads again. The repeat does not shorten the backoff.
* What can stay unrepaired for how long: a change that raised an event is repaired as promptly as if reads were consistent. A change without one, made during the helper's own batch or among lost events, is repaired in the pass whose read is the first consistent one, within the rate limit and the backoff. That has no fixed limit while another tool keeps committing. Reading a missing table takes only three short requests, so a deleted table needs only a short pause between the other tool's commits to be found; an altered one needs a pause as long as a whole read.
* While reads are inconclusive, the view, and so `table_state`, and `drift_detected` stay as they were, except that an event that names the table sets `drift_detected`. `protected` stays as it was at first. An inconclusive read whose pass starts 10 seconds or more after the pass of the first inconclusive read since the last accepted batch or consistent read sets `protected` to 0; the next accepted batch or consistent read sets it as usual (§19 Status). A refused batch does not restart the 10 seconds. Readiness is not affected.
* A helper without a target re-applies nothing. It detects and reports the change (`table_state`, `drift_detected`, the logs) and leaves the table as it is. In particular, a restarted helper whose table's marker records the failsafe as active neither restores the failsafe table nor ends the failsafe until it has a target (§19).
* Re-applies are rate-limited to at most one per second, counted from the start of the pass that sent the last one, so the helper and another tool cannot fight at full speed. (Where a pass itself takes longer than a second, the limit has no effect; what then keeps the helper answering is the order of work in §53.) The count and the logs make such a conflict visible.
* To remove Surma's rules deliberately, stop `surma.target` first (§4 Stopping).

The helper's current view of the table, which §19 uses, is the table's state and marker as the helper last saw them: updated by every batch the kernel accepts and by every event the helper handles. Events are handled between messages, never while a message is being handled. The one exception is the failsafe flag, which follows the target while there is one (§19 Startup and failsafe). While there is no target, the failsafe flag is part of the view like the rest: it is the flag of the marker the helper last read, and false for an absent table or an unreadable marker. An inconclusive read (above) leaves the view as it was.

Before it handles anything else, each self-heal pass checks that, while the target is a committed ruleset, the ruleset the helper's state machine holds committed is that ruleset, with the same generation and digest. A mismatch, or no committed ruleset, is a broken invariant (§35) whether or not the pass would re-apply anything, and the helper makes no further kernel call.

The helper also counts base chains from other tables on Surma's hooks, because their drops affect Surma's policy (ARCHITECTURE.md §4.2). The helper's single-threaded loop waits on the IPC socket or, while it has no connection, the listening socket, on the event socket and on its timers with `poll()` (§53).

Milestone 1a compares with the target: the table's presence and its flags (which must be 0; a dormant table enforces nothing), the marker exactly, each base chain's hook, priority and policy, and the object counts: the set of chain names, the number of rules in each chain, the named sets, the shared ICMP sets (§25) included, and the number of intervals in each, and the number of anonymous sets. A helper that has no target compares with the table as it read it at startup, and reports a difference in `drift_detected` without re-applying anything. A helper that has no target and found no table at startup has nothing to compare with and makes no comparison: `drift_detected` stays 0 until it has a target, whatever table appears and whatever that table's flags are. `table_state` and `protected` report such a table. Wherever a comparison is made, the table flags are compared with 0, never with the reference's flags, so a table found with non-zero flags at startup is reported as drift from initialization on, the host is reported unprotected while the flags are not 0 (§19 Status), and the table does not make the helper ready (§4). Readiness, once reached, is never withdrawn; it is reached at startup (table present, current schema, flags 0), by the first successful `SYNC_COMMIT` (the reload included), by an accepted `STARTUP_COMPLETE` (possible only while the view is absent or schema-outdated, §19), or at the boot wait limit in any state (§4, case 4), and never by a failsafe batch or a re-apply alone. `drift_detected` is set by a check that finds a difference, and by an event that names the table if the read it causes is inconclusive, and stays set until a batch succeeds or a later consistent read finds no difference. Milestone 1b adds a rule-by-rule comparison: the helper re-encodes each of the target's rules' netlink attributes and compares them with the kernel's dump, instead of decoding the kernel's rules.

### Commit batch

```
NEWTABLE inet surma       (does nothing if the table exists)
DELTABLE inet surma
NEWTABLE inet surma
named sets and their elements, all chains, then the rules (§25 The batch)
```

Deleting a table that does not exist would fail the whole batch, so the batch always creates the table first. This is the same idiom `nft -f` uses. The kernel applies the batch atomically: either the complete new ruleset is in place, or the old one is untouched. How the helper tells which happened is in §25 (Outcome of a batch).

### Failsafe batch

```
NEWTABLE inet surma       (does nothing if the table exists)
DELTABLE inet surma
NEWTABLE inet surma
all chains, then the rules: marker, failsafe layer rules, base chains
(§25 Translation, The batch)
```

`FAILSAFE_ENTER` (§19) and every re-apply of the failsafe table (Changes by other tools, above) use this batch. It has the shape of the commit batch, so it is atomic and applies in the same way whether the table is present, schema-outdated or absent. Its layer chains are the failsafe policy read at bootstrap (§9, ARCHITECTURE.md §25.3), which uses no sets; nothing of the committed ruleset is part of it. The preamble, self-preservation rules and default deny are the helper's own, the same as a commit builds, except that the default deny is always built as in ENFORCE, whatever the enforcement mode of the committed ruleset or of the table the batch replaces (§19 Enforcement mode).

The marker records the failsafe as active, the current helper schema, and the enforcement mode ENFORCE, the mode its default deny is built in. Its generation and digest are taken from the first of these that applies:

1. the ruleset this helper process holds committed;
2. the failsafe table that is already the reconciliation target, whose marker is then written again unchanged;
3. the helper's current view of the table: the generation the view reports for it, and the digest from its marker if the marker is readable, that is, for a table present with the current schema and for a schema-outdated table whose marker an earlier helper wrote (Table marker, above); for an absent table, or a table whose marker is unreadable (which the view reports as schema-outdated with generation 0, Table marker, above), generation 0 and an all-zero digest.

The failsafe batch therefore keeps the generation that the helper knows the table to have, and it never makes the §19 generation rule accept a ruleset that the rule would refuse for the table the batch replaces. With a committed ruleset, condition 1 decides, whatever the marker shows. Without one, for a table present with the current schema, the marker keeps its generation and digest. For a schema-outdated table, the table now has the current schema, so cases c and d take the place of case b: case c accepts a greater generation, as case b did, and case d accepts an equal generation only for the ruleset the old marker records, with the same digest, where case b accepted any ruleset with that generation. For an absent table, case c with generation 0 accepts exactly the rulesets that case a accepted, and for a table whose marker is unreadable, exactly the rulesets that case b with generation 0 accepted; case d cannot apply to either, because no ruleset's digest is all zero (short of a SHA-256 preimage), and none is needed, since case c already accepts every generation above 0. Without a committed ruleset, the marker's generation is therefore always the one the view reported for the table the first failsafe batch replaced, so no ruleset with a smaller generation becomes acceptable, and an equal generation is accepted only with the digest that table's marker recorded. Restoring the failsafe table needs neither the committed ruleset nor the table itself: the helper holds the failsafe policy from bootstrap and knows the marker its last failsafe batch wrote.

After a service restart the failsafe table is still in the kernel (§4 Stopping), and the new helper ends the failsafe only with a successful `SYNC_COMMIT` (§19). The failsafe marker lets the reload (Startup, above) pass whenever the saved ruleset is the one the helper knew the table to have: the committed ruleset (source 1), the ruleset the old marker records (source 3, by case d), or, for an absent table or one whose marker was unreadable, any correctly signed ruleset for this host (case c with generation 0), without the controller. If the reload is refused or cannot be sent, the controller's ruleset ends the failsafe (Startup, Resend). What the controller does if that ruleset is refused was moved to `docs/controller-recovery-design.md` on 2026-10-05.

The failsafe marker's mode is never carried forward. The next successful `SYNC_COMMIT` (the reload included) or `FAILSAFE_LEAVE` builds the default deny in the mode of the ruleset it applies, from that ruleset's signed header, and writes that mode to the marker; no batch takes its enforcement mode from a failsafe marker.

---

# 43. IPC Failure Semantics

If the IPC channel closes or the heartbeat times out, each process SHALL:

```
stop processing requests of that connection
close the descriptor and forget the session
leave the kernel firewall state untouched
keep running (§41)
```

The helper then waits for the next connection, and the Network Agent connects again. Neither process exits because of it.

The channel counts as closed when `recvmsg()` returns 0 or fails with an error other than `EINTR` or `EAGAIN`, or when a response cannot be sent (§16). For the Network Agent, a response that fails its response checks (§17) also counts as a channel failure.

If the helper's *listening* socket fails, no connection is possible any more, and only systemd can create another socket. The helper then exits with a non-zero status, and systemd restarts it with a new one. A lack of descriptors or memory while accepting is not such a failure: the helper logs it and tries again.

The exact fail-safe policy for firewall rules while the controller is unreachable must be a product requirement. See ARCHITECTURE.md.

---

# 44. Security Testing

The implementation SHALL include the following tests.

### Capability tests

```
Network Agent:
    no effective, permitted, inheritable or ambient capabilities
    bounding set empty

Firewall Helper:
    exactly CAP_NET_ADMIN in effective and permitted
    inheritable and ambient empty

Either service with any other capability state, as UID 0, or without
    no_new_privs: does not start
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
equal generation: accepted only as the reload of §42 (nothing committed,
    table present with the current schema, same generation and digest
    as its marker)
invalid or missing signature; unknown signing key
fewer records than announced at SYNC_COMMIT
```

### Resource tests

```
IPC flood
maximum packet rate
maximum ruleset size at MAX_SETS, MAX_SET_ELEMENTS, MAX_RULES, MAX_ICMP_TYPES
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

Verify that the Network Agent connects to the controller over IPv4 and IPv6, directly and through an HTTP proxy, under its final seccomp and Landlock policies, and that it sends no DNS query (§26).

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
failsafe entered → no re-apply follows from the read after the batch;
    table then deleted or altered by another tool → the failsafe table
    is restored, the committed ruleset is not applied, and the
    failsafe stays active until FAILSAFE_LEAVE or a commit
service restart with the table present → reload of the saved ruleset;
    table then deleted by another tool → restored from memory
service restart while the failsafe is active, before the reload →
    failsafe reported active from the marker, nothing re-applied if the
    table changes; after FAILSAFE_ENTER, table deleted → failsafe table
    restored with the marker's generation and digest
FAILSAFE_ENTER with the table absent or schema-outdated → failsafe
    table built with the marker of §42 Failsafe batch
FAILSAFE_ENTER on a host in AUDIT mode → the failsafe's default deny
    drops and the marker records ENFORCE; FAILSAFE_LEAVE, or a commit of
    an AUDIT ruleset, → the default deny logs and accepts again and the
    marker records AUDIT
schema-outdated table, nothing committed, FAILSAFE_ENTER → the failsafe
    marker keeps the old marker's generation and digest; service
    restart → the reload of the saved ruleset at that generation passes
    (case d) and ends the failsafe; the same generation with another
    digest, or a smaller generation, is refused
table whose marker is unreadable (damaged by another tool) → reported
    schema-outdated with generation 0; no READY=1 at startup; the saved
    ruleset is restored over it (case b)
FAILSAFE_ENTER on a table whose marker is unreadable, nothing committed,
    no failsafe target → failsafe marker
    with generation 0 and an all-zero digest; service restart → the
    reload of the saved ruleset passes case c without the controller and
    ends the failsafe
marker written by each earlier helper schema → the current helper reads
    its generation, digest, mode, failsafe flag and schema in full
service restart with the table present and the reload refused or not
    sent → GET_STATUS reports active_generation 0, an all-zero
    ruleset_digest and enforcement_mode 0 (ENFORCE if the failsafe is
    active) until a commit succeeds
helper schema upgrade → table rebuilt from the saved ruleset
controller address or proxy changed, service restart → after the reload
    the self-preservation rules name the new one; with the reload refused
    and a DROP that covers the new address → old rules stay, the Network
    Agent logs the error of §42 Changed addresses; target stopped, table
    deleted, target started → the self-preservation rules name the new
    address, the host connects
marker written by a later helper schema (agent downgrade) → viewed as
    schema-outdated with the marker's generation and digest, no readiness
    at startup; the saved ruleset at that generation is committed (case b)
    and the helper reports readiness
FAILSAFE_ENTER at startup before STARTUP_COMPLETE, table absent, failsafe
    configured → OK, no readiness; STARTUP_COMPLETE → BAD_STATE, still no
    readiness; a SYNC_COMMIT → OK, readiness, failsafe inactive (Tier 1,
    the state machine with the backend over a fake kernel)
FAILSAFE_ENTER with a committed ruleset after another tool deleted the
    table and the re-apply was refused → the failsafe batch's marker
    carries the committed generation and digest, not generation 0 (Tier 1)
probe batch's expressions and chain types → map to exactly the modules of
    the modules-load.d file (§39; Tier 1)
batch refused by the kernel, in any state (no table, no target, a committed
    or a failsafe table) → APPLY_FAILED with its errno, nothing changed
batch refused by the kernel over a committed table → in addition, the read
    after it finds no difference and no re-apply follows
no table at startup and no target, then another tool creates the table
    with non-zero flags → drift_detected 0, protected 0, nothing applied
startup probe refused → the helper does not start (Tier 1, fake kernel)
startup probe → its batch holds every plan expression in every form
    (§25 Kernel features; Tier 1)
another tool's table with many rules and sets → the helper's rule and set
    dumps carry none of them (requests name inet surma)
a set in inet surma whose name is not valid UTF-8 → the table is read,
    no request names the set, the set counts as a difference
table deleted, or made dormant, and the re-apply refused → GET_STATUS
    reports protected 0 until a batch succeeds or a read finds the table
    in place
worst-case batch at the limits of §20, over an empty host and replacing
    another one → accepted; commit time, the unit's memory and the host's
    kernel memory measured through the helper, without and with another
    listener to nf_tables events (§40, §41)
ICMP types in lists: exactly MAX_ICMP_TYPES accepted, one more rejected with
    limit_exceeded; records with one type or none not counted (both
    implementations)
two records with the same ICMP type list, and both rules of a LOG_DROP →
    one shared set; the same types for ICMP and ICMPv6 → two sets
the helper's own batch → no event of it reaches the helper
table changed by another process during the helper's own batch, accepted or
    refused → found by the read after the batch, without any event, and the
    target re-applied
reads that stay inconsistent because another tool keeps changing other
    tables, with and without a target, after a batch and after an event →
    the table is read again every second, without an event, until a read is
    consistent; that read finds a table deleted meanwhile, and with a target
    it is re-applied in the same pass; events about other tables cause no
    read; protected 0 once 10 s have passed without a consistent read or an
    accepted batch (Tier 1, fake kernel)
the same with a target → no re-apply without evidence of a difference; one
    as promptly as ever after an event that names the table, or while a
    difference found by a consistent read is not repaired (Tier 1)
a pass due at once after every pass (each one re-applies) → a waiting IPC
    message is handled after each pass (helper loop, §53)
event socket cannot leave the group → nothing sent, batch refused; cannot
    join it again → the helper exits (Tier 1, fake sockets)
send buffer that cannot carry the largest batch → initialization fails;
    a datagram of exactly the requested size is accepted (§27)
table made dormant, or a base chain's policy changed, by another tool →
    drift detected and the target re-applied
event socket overflow → the table is read and compared
reference ruleset applied → nft list table inet surma equals the expected
    listing (Test harness, below)
startup probe → ruleset and nftables generation unchanged, no event
commit → a read is due at once; after it no drift, no re-apply and no
    pending deadline
datagram from a netlink port other than 0, to either socket or to the
    nf_tables group → never passed on
set membership at the first and last address of a merged interval, of a
    prefix ending at the family's last address, and just outside them
    (Tier 2 through the kernel's set; Tier 3 with packets)
every packet above a LOG_DROP rule's log rate is dropped (Tier 3)
```

### Agent process tests (ADR 0004, ADR 0005)

These entries describe the two services. ADR 0005, Test plan, says in which crate and with which privileges each is tested. Entries about code that does not exist yet (Implementation status, above) apply from the issue that adds it.

```
surma.conf, agent.conf, helper.conf, failsafe.conf, key files and host-id →
    every grammar rule of ADR 0004 D4 accepted and rejected at its boundary;
    a key in each file it does not belong to → rejected (Tier 1)
surma.conf, helper.conf, failsafe.conf, ruleset-keys/ or a key file, or
    /etc/surma itself, that is a symlink, not of its type, of the wrong
    owner, group or mode, or one byte over its limit → the helper does not
    start (Tier 2)
owner, group and mode of every path in /etc/surma: each bit beyond the mode
    of §9, setuid, setgid and sticky included, and each missing bit that the
    group needs → refused; a stricter mode that lets the group in → accepted;
    the log names the path, what was found and what is expected (Tier 2)
/etc/surma or surma.conf of the wrong owner, group or mode → the Network
    Agent does not start (Tier 2)
a service with no group besides its own, or with two → does not start
    (Tier 1 and 2)
surma.conf missing → neither service starts; helper.conf missing → the
    helper starts with the defaults and logs it; a dangling symlink or an
    unreadable file in its place → the helper does not start (Tier 2)
agent.conf missing, or faulty in any of these ways → the helper is not
    affected; the Network Agent logs it, restores the saved ruleset, does
    not exit and opens no connection to the controller (Tier 2)
host-id or identity/ of the wrong owner, group or mode, or access denied to
    them → the helper does not start (Tier 2)
host-id or identity/ a symlink or not of its type, host-id a FIFO or over its
    limit → the helper starts with no host ID, logged; the start is not held
    up (Tier 2)
ruleset.bin or /var/lib/surma a symlink, not of its type, of the wrong owner
    or group- or world-writable, ruleset.bin a FIFO or over its limit → the
    Network Agent sends STARTUP_COMPLETE RULESET_INVALID, logged; the start is
    not held up (Tier 2)
host-id missing or malformed → the helper starts; every ruleset, the
    saved one included, is rejected with bad_host_id
saved ruleset missing → STARTUP_COMPLETE NO_RULESET; shorter or longer than
    its header announces, or its header invalid → STARTUP_COMPLETE
    RULESET_INVALID and none of it sent
table absent or schema outdated, saved ruleset valid → restored; READY=1
    only after the SYNC_COMMIT; CommitResult checked against the file's
    generation and digest
saved ruleset rejected or refused by the kernel → STARTUP_COMPLETE
    RULESET_INVALID → READY=1
table present with the current schema → READY=1 before the reload; reload
    rejected → no STARTUP_COMPLETE
message with SCM_RIGHTS → every descriptor closed before the response,
    BAD_MESSAGE ANCILLARY_DATA (Tier 2, /proc/self/fd)
message longer than MAX_IPC_MESSAGE → BAD_MESSAGE TRUNCATED (Tier 2)
peer closed, or a response the peer does not read (EAGAIN) → the helper
    drops the connection, keeps running and accepts the next (Tier 2)
no HELLO within HEARTBEAT_TIMEOUT of the accept, or silence after it → the
    helper drops the connection; WATCHDOG=1 every 10 s throughout, also
    with no connection
a response missing for HEARTBEAT_TIMEOUT, or failing a check of §17 → the
    Network Agent drops the connection and connects again
connection ended in each state of §23 → session ID, request ID and staged
    ruleset reset; committed ruleset, target, failsafe, restore_count and
    readiness kept; HELLO with request ID 1 accepted on the next connection
commit, connection ended, table deleted by another tool → restored with no
    connection; on the next connection an equal or smaller generation is
    refused, also while the table is absent
commit received, peer gone before the response → committed; the next
    GET_STATUS shows it
Network Agent connects to a helper with active_generation not 0 → sends
    neither the saved ruleset nor STARTUP_COMPLETE; an active failsafe
    stays
connection from another UID, root included → closed, the next one accepted;
    from a peer that has already hung up → closed; a second connection
    while one is open → not accepted until the first ends (Tier 2)
listening socket of another type, name, owner or mode → the helper does
    not start (Tier 2)
peer of the Network Agent's connection not UID 0 → connection dropped
    (Tier 2)
response with another version, or BAD_VERSION → logged as a version
    mismatch; retried after 60 s; no exit
nothing restored → READY=1 at the boot wait limit, not before; a commit
    waiting at that moment is handled first
boot_wait_limit missing → 30 s; 10 and 300 → accepted; 9, 301, 0, a sign, a
    unit, a leading zero, empty → helper.conf is rejected
boot_wait_limit above 30 → EXTEND_TIMEOUT_USEC= is sent once with the time
    left until 15 s after the limit; EAGAIN → repeated every 100 ms, no exit;
    30 or less, or already ready → not sent
commit G2, restart the helper while the Network Agent keeps running → the
    reload sends G2, not the ruleset read earlier
ruleset.bin.new left behind, helper holds a ruleset → renamed if it has the
    file's digest; otherwise kept until ruleset.bin is valid with a
    generation that is not smaller, also while the helper holds a newer one
    that could not be saved
every renaming of a saved ruleset → followed by a sync of the directory, for
    ruleset.bin.new before SYNC_BEGIN is sent
ruleset.bin.new left behind, helper holds none → tried before ruleset.bin
    if it is newer or ruleset.bin is unusable: accepted (table absent, or
    its marker) → renamed; refused for any reason → kept, ruleset.bin
    follows, tried again on the next connection to a helper that holds
    none; two connections lost → kept, ruleset.bin follows, no third
    attempt before the Network Agent restarts. Not newer → deleted
write or renaming of the saved ruleset fails → repeated until the file has
    the digest the helper reports; the stale copy is reported; a newer
    ruleset that arrives and is refused meanwhile is never saved as
    ruleset.bin
host-id replaced while the Network Agent runs → used from its next
    connection and its next attempt to enroll
crash or power loss after each file operation of an enrollment, a renewal and
    the saving of a continuity value (§9) → on restart the files are in one of
    the states the controller accepts; the key of an earlier attempt is used
    again (a simulated disk that forgets what was not synced)
continuity: read and synced after the query and before the show; missing →
    ABSENT; each kind of damage → UNUSABLE; disk full or read-only → stored
    false, stream kept, old value shown next time; space again → saved, and a
    second result with stored true
continuity left from an earlier enrollment → deleted before the new
    credentials are saved
credentials.new.pem → renamed when ContinuityQuery arrives, not before; old
    credentials tried after REFUSED before the query, not after a failed
    handshake, RETRY_LATER or a refusal after the query
renewal declined → stream kept, asks again after the time given, within limits
credentials.pem with a key that does not match, or cut short → counts as
    missing; valid or expired → no attempt to enroll although a token is
    there, and a connection is attempted; expired → an error is logged
enroll-key.pem left behind by a crash after credentials.pem was saved →
    deleted at the next start; credentials deleted and a new token placed
    then → the request has another public key
refused by the controller, at enrollment, before the query and after the show
    → rules, saved ruleset and failsafe unchanged, retry about every 60 s, one
    log line, in the last case with the SHA-256 of the value
failsafe timer → starts again after a handshake with the real controller,
    whatever it answers, also a TLS alert for an expired client
    certificate; not after one with a wrong server certificate;
    failsafe left at ContinuityIssue, not before
first message on a stream other than ContinuityQuery, or a malformed
    ContinuityIssue → the stream is closed
key, token and continuity value → in no log line, error or debug output
WATCHDOG=1 fails with EAGAIN → repeated every 100 ms, no exit
Network Agent's loop stands still for 30 looks of its watchdog → the process
    ends; for fewer → it does not
unprotected → the status text begins with UNPROTECTED, also with no host ID
backend broken invariant while handling a message → exit, no response
NOTIFY_SOCKET unset → no notification; a path or an abstract name →
    exactly the datagrams READY=1, WATCHDOG=1, EXTEND_TIMEOUT_USEC= (§4,
    Startup timeout) and the fixed STATUS= texts; empty, relative, vsock: or too long → the helper does not start; the
    Network Agent ignores the variable and sends nothing
surma-host-id → a complete host-id, mode 0640; an existing one unchanged;
    interrupted at any step → no host-id or a complete one; a leftover
    temporary name of the same file as host-id → host-id unchanged; two at
    once → one ID; a faulty directory, one of the wrong owner, group or mode
    included, or group ID 0 → nothing written, and the reason logged (Tier 2)
core dumps turned off → PR_GET_DUMPABLE is 0, also after the capability sets
    were cleared and in every thread; the parent of the process, with the
    same user and without CAP_SYS_PTRACE, can open its /proc/<pid>/mem
    before the call and no longer after it (Tier 2)
surma-helper's dependencies → only those of a fixed list (Tier 1)
unit files, sysusers.d and tmpfiles.d → exactly the settings of ADR 0005, D2
    and D3; none that §4, §15 or §39 forbids (Tier 1)
```

### Boot and service tests (in virtual machines)

```
reboot with the controller unreachable: ruleset restored and READY=1
    sent before network-pre.target
no saved ruleset, or a corrupted one: STARTUP_COMPLETE; boot continues
Network Agent disabled or not restoring: READY=1 at the boot wait limit (10,
    30 and 60 s), boot continues, the helper is not restarted and reports the
    host as unprotected
helper hangs before it is ready: boot continues after TimeoutStartSec, or
    15 s after a boot wait limit above 30 s if it hangs in its loop
helper hangs: its watchdog restarts it; the Network Agent keeps running
Network Agent's loop hangs: its own watchdog ends it, systemd restarts it;
    the helper keeps running
Network Agent starts at boot, and also when the helper has never started; it
    connects again after the helper, and with it the socket, was restarted
repeated crashes of either: it keeps restarting, and the socket stays usable
systemctl stop surma-helper: stays stopped while the Network Agent tries to
    connect and is restarted; start and restart work; the same commands
    for surma-agent and surma.target (ADR 0005, D3)
package upgrade: both running services restarted, a stopped one not started
owner and mode of /run/surma and the socket; neither service user can
    replace the socket; other users cannot connect
surma-host-id: runs only with a token, without a host-id and with an empty
    /var/lib/surma; cannot change or create any other file in /etc/surma,
    open a socket, set up io_uring, or signal another process; read-only
    /etc → reported
either service ended with SIGABRT, on a system with apport and on one with
    systemd-coredump → no core dump anywhere
hostile program in place of surma-agent → finds no socket in /run but
    /run/surma/helper.sock; cannot connect to systemd's notify and private
    sockets, the journal's sockets, /dev/log, D-Bus or udev; systemctl keeps
    answering
systemd's notify socket flooded by a program outside Surma → the kernel's
    rules stay; what happens to the helper is recorded
helper's socket cannot be created at boot → boot continues; the helper is
    tried again until it runs (§4, Risks at boot)
/etc/surma/identity missing → surma-host-id.service fails with status 226; the
    helper starts without a host ID
limits and open descriptors of both running services → as in §40 and §15
host-id deleted on an enrolled host → not created again
enrolled virtual machine cloned → the first to connect is served, the other is
    refused and keeps its rules; set back by a snapshot after it had connected
    again → refused, and served once accepted at the controller
every module of the modules-load.d file loaded before the helper starts (§39)
SIGTERM: the process ends at once, the table stays unchanged (§43, §54)
nftables.service enabled at boot: Surma's table is present afterwards
service restart while the failsafe is active, reload refused → the
    controller resends its ruleset (active generation 0), whose commit
    ends the failsafe
```

ADR 0005 (Virtual machine results so far) has first results: with stand-in programs on one system, and since 2026-12-28 with the real programs on two, systemd 249 and 255, by hand. The second kind covers a part of this list; ADR 0005 says what is not tested. They do not replace these tests, which are to be automated (issue #57).

The controller-side test entries (recompile, alert, attribution, resend limits, streams, controller state) were moved to `docs/controller-recovery-design.md` on 2026-10-05.

### Test harness

* The nftables backend is tested in three tiers (ADR 0002). Tier 1 runs everywhere with `cargo test`, without privileges: the translation (§25) checked against expected plans written from this spec for the shared ruleset vectors, the marker grammar, the classification of batch replies and events on hand-built netlink messages, and the backend's state (target, failsafe marker, status, readiness, drift, rate limit, fatal outcomes) against a fake kernel. Tier 2 needs Linux and runs the real sockets and kernel; its tests that need a capability, a network namespace or root are marked ignored so that a plain `cargo test` skips them. A test that needs only Linux is an ordinary test (ADR 0005, Test plan; some older ones are still marked). Tier 3 (packet paths across two namespaces, and the boot tests below on the baseline kernels) belongs to later units.
* Tier 2 runs in a private network namespace with its own nf_tables state. `sudo unshare -n` creates the namespace, and the tests run in it as a non-root user whose only capability is an ambient `CAP_NET_ADMIN` in the initial user namespace, given by `setpriv` (ADR 0002 N1, option b, chosen by the user on 2026-12-13; it replaces `unshare -Urn`). This is the helper's own privilege state (§13) as far as these tests need it, so `SO_SNDBUFFORCE` works as in production. The command and its preconditions are in `docs/development.md` (Tier 2 tests). The same command runs in CI and in a virtual machine on a developer's machine. Every Tier 2 test first checks that `lo` is the only network interface it sees and otherwise refuses to run, because the tests flush the nftables ruleset.
* The whole-program tests start a built service with its own user and exactly the capability sets of §10 and §13, and also with wrong ones, which it must refuse. Two of them start `surma-host-id` as root without any capability. They are the only tests that run as root, because only root can change to those users and create `/etc/surma`, `/run/surma` and the socket. They run in a private network namespace, in a virtual machine and in CI. That CI runs them, in a step of their own as root, is the user's decision of 2026-12-24 (ADR 0005, U14; ADR 0002, D2), and the user approved the two for `surma-host-id` on 2026-12-25 (U16); the rest is not.
* Golden tests compare `nft list table inet surma`, printed by the `nft` of the Ubuntu `nftables` package that CI installs at an exact version for tests only, with the expected listing in `testdata/nftables/` for each reference ruleset (ADR 0002 D3, accepted by the user on 2026-12-13). The user approved these versions on 2026-12-13: `nftables` and `libnftables1` 1.0.9-1ubuntu0.2, `libnftnl11` 1.2.6-2build1. The expected listing is written from this spec. If it and the helper's output disagree, the disagreement is resolved in the spec; neither side is edited to match the other. The first run (2026-12-13) found one such disagreement, the burst of a `limit`, and §25 (Translation) now settles it: the rules were right and the expected listing was wrong (ADR 0002, T1).
* libFuzzer targets in `agent/fuzz/` (ADR 0003) cover the IPC parser and state machine; the ruleset decoder, record validator and signature verification; the nftables backend's decoders of kernel replies: batch acknowledgements, change notifications, the table marker and the reads of §25; and the parsers of the agent's bootstrap inputs and saved ruleset (ADR 0004). CI runs each for a fixed time on every change and replays every committed regression input. The Network Agent's handling of controller messages gets targets of its own when it is implemented.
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

For both services all four values of `Uid` are the service's UID and all four of `Gid` its GID, and `Groups` holds nothing but that GID and the group `surma` (§3).

The expected Network Agent state is:

```
CapEff = 0
CapPrm = 0
CapInh = 0
CapAmb = 0
CapBnd = 0               (§46)
```

---

# 46. Important Capability-Dropping Detail

An empty effective set alone would not be enough for the Network Agent: a capability could still be present in another set.

The security requirement is therefore:

```
Effective = 0
Permitted = 0
Ambient = 0
Inheritable = 0
Bounding = 0
```

This ensures the Network Agent cannot gain `CAP_NET_ADMIN` through its capability state.

### Bounding set

systemd empties the Network Agent's bounding set before it starts the program (`CapabilityBoundingSet=`, §4). The Network Agent could not do so itself: `prctl(PR_CAPBSET_DROP)` requires `CAP_SETPCAP`, which it never has. While both parts were started from one unit, the Network Agent's bounding set still held `CAP_NET_ADMIN`; that is no longer so.

Tests SHALL therefore expect `CapBnd = 0` for the Network Agent.

Linux explicitly prevents a process from adding a capability to its permitted set if it does not already possess it, while the capability bounding set constrains capabilities that can be acquired through `execve()`.

---

# 47. Firewall Helper Capability Lockdown

The helper SHALL retain only `CAP_NET_ADMIN` and SHALL clear its inheritable and ambient sets at start-up (§10).

It SHALL NOT attempt to set securebits. `prctl(PR_SET_SECUREBITS)` requires `CAP_SETPCAP`, which the helper can never have, because its bounding set holds only `CAP_NET_ADMIN`, so bits such as `SECBIT_NO_CAP_AMBIENT_RAISE` cannot be set.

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

**Decided by the user on 2026-12-13 (ADR 0002, D1, option A).** This replaces the choice of `nftnl-rs` (over libnftnl and libmnl) recorded here before ADR 0002.

The helper encodes nf_tables messages itself, in `surma-nft`, which has no dependency outside the workspace (§25). The standard library cannot open an `AF_NETLINK` socket and the workspace forbids `unsafe` code, so the socket layer (`surma-nlsock`) uses:

```
rustix         =1.1.6   default-features = false, features = ["net"];
                        Linux-only dependency of surma-nlsock
bitflags       2.13.2   transitive, through rustix
linux-raw-sys  0.12.1   transitive, through rustix
```

Each is pinned to that exact version with its checksum in `Cargo.lock`; ADR 0002 records the checksums. `Cargo.lock` also holds `errno` 0.3.15, `windows-sys` 0.61.2 and `windows-link` 0.2.1, because Cargo locks the dependencies of every platform; the user approved these entries on 2026-12-13 (ADR 0002 N2). They are not built for the two targets Surma ships (x86_64 and aarch64 Linux). Any other crate, version or feature for this purpose needs a new decision by the user.

The services themselves use further features of the same version of rustix: `event`, `process` and `rand` (accepted by the user on 2026-12-22, ADR 0004 U2), and `std` and `thread` (accepted on 2026-12-23, ADR 0005 D11). They add no package.

`cargo-deny` checks only those two targets, so it does not check these three entries. A build for another target, under Miri, or with `--cfg=rustix_use_libc` would compile `errno` unchecked. Surma SHALL NOT ship such a build, and a change that introduces one, for tests included, SHALL first extend the targets or the check in `agent/deny.toml`.

Options rejected (ADR 0002 gives the details): `nftnl` 0.9.4 over the C libraries libnftnl and libmnl (C code in the privileged process, pinned only by the distribution, and not buildable on a host without them); `nix` 0.31.4 (the same role as rustix through libc, with more crates); `libc` alone (our own `unsafe` FFI, needing an exception to `unsafe_code = "forbid"`).

---

# 50. Recommended Rust Architecture

There are three executables, each built from its own crate in `agent/crates/` (ADR 0005, D11):

```
surma-helper       the Firewall Helper
surma-agent        the Network Agent
surma-host-id      creates the host ID (§9)
```

They share libraries:

```
surma-agent-core   parsers, the helper's loop, the Network Agent's IPC client;
                   no I/O
surma-agent-io     Linux I/O that the programs share: channel, file checks,
                   clock, logging, capability queries, random bytes
surma-ipc          IPC parser and state machine (§24)
surma-ruleset      ruleset format (§20)
surma-nft          nftables translation, codec and backend (§25)
surma-nlsock       the helper's netlink sockets (§25)
```

Only `surma-helper` uses `surma-nlsock`. Only `surma-helper` contains the code that sends notifications to systemd (§4), so that the Network Agent does not have it (ADR 0005, D11 and U11).

`surma-helper` SHALL NOT depend on:

```
the controller protocol (ADR 0007)
TLS
any crate only the Network Agent needs
large configuration parser
```

This keeps the privileged codebase small. A test SHALL compare its dependencies with a fixed list, and each executable SHALL be built by itself, so that a feature one of them enables in a shared dependency is not enabled in another.

---

# 51. Recommended Main Flow

Conceptually:

```
// surma-helper
fn main() -> Result<()> {
    security::disable_core_dumps()?;                 // §35
    security::verify_helper_state()?;                // §10, §13
    security::clear_inheritable_and_ambient()?;      // §10
    let listener = ipc::listener_from_stdin()?;      // §16
    let agent_uid = ipc::socket_owner()?;            // §16
    let inputs = bootstrap::read_helper_inputs()?;   // §9
    let backend = firewall::init(inputs, agent_uid)?; // §25, §27
    sandbox::install_helper_landlock()?;             // §32
    sandbox::install_helper_seccomp()?;              // §30
    firewall::run(listener, backend)                 // §53
}

// surma-agent
fn main() -> Result<()> {
    security::disable_core_dumps()?;                 // §35
    security::verify_no_capabilities()?;             // §12
    let config = bootstrap::read_agent_inputs()?;    // §9
    sandbox::install_agent_landlock()?;              // §31
    watchdog::start()?;                              // §4, §33
    sandbox::install_agent_seccomp()?;               // §30, all threads
    network::run(config)      // connects to the helper, again and again (§41)
}
```

This is intentionally pseudocode. ADR 0005, D7 gives the exact order. The final implementation must carefully account for Rust runtime initialization, allocator behaviour, threads, signal handling, and async runtimes. Neither program needs `unsafe`.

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

The Network Agent needs no asynchronous runtime either: it has one connection to the helper and one to the controller, in one loop over non-blocking sockets (ADR 0007, D7).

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

The loop waits with `poll()` on the IPC socket or, while there is no connection, on the listening socket (§16); on the nftables event socket (§42); and on a timer for the heartbeat, the watchdog and the readiness limit (§4, §41). It remains single-threaded. Without a connection it does everything below except receive messages and judge the heartbeat, and between two passes it accepts at most one connection. It SHALL poll the listening socket only while it may accept: with a connection open, or in the pause after an accept (§16), a waiting connection would otherwise end every `poll()` at once. Messages and self-heal passes take turns:

* After every request it has answered, and before it receives the next one, the loop runs the self-heal pass if one is due. One is due at once after every batch (§42 Read after a batch), so a Network Agent that sends requests without pause cannot delay it.
* After every pass, whatever its reason and whatever it did, and before the next pass, the loop SHALL look at the IPC socket and handle one message if one is waiting. This holds also when the next pass is due at once, as it is after a re-apply.
* The loop SHALL judge its heartbeat timer (§41) only after it has looked at the IPC socket and handled a message that was waiting. A message that arrived while a pass ran is therefore heard before the timer is judged, and the time the helper spends in its own passes does not count against the Network Agent.
* The loop SHALL judge the readiness limit (§4, case 4) in the same place, after the waiting message, so that a commit that has just arrived still counts.

The Network Agent has at most one request outstanding (§16), so a request waits for at most one pass before it is handled. A pass makes at most four reads of the table and sends at most one batch. With the figures of §40 (172 ms for a read, 488 ms for the longest batch) that is about 1.2 s for the pass, and about 1.7 s until the answer if the request is itself a commit at the limits. These are calculated from one measurement on one machine, not measured and not guaranteed: a slower host takes longer, and the time to wait for another program's nftables transaction, to read queued events and to repeat an interrupted count of foreign base chains is not included. §41 requires `HEARTBEAT_TIMEOUT` to allow for it.

---

# 54. Signal Handling

The helper should have a minimal signal surface.

SIGTERM, SIGINT and SIGHUP keep their default disposition in both services: the process ends at once, and neither installs a signal handler. No handler is needed to stop safely. Every change to the kernel ruleset is one atomic batch (§42), so no operation can be left half done; the kernel closes the IPC socket; and systemd counts an exit by SIGTERM, SIGINT, SIGHUP or SIGPIPE as clean. Stopping does not change firewall state (§4 Stopping, §43). SIGPIPE is ignored by the Rust runtime, and every send uses `MSG_NOSIGNAL` (ADR 0004, D9).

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
│ own service, user   │
│ Rust memory safety  │
│ CAP = none          │
│ seccomp             │
│ resource limits     │
└──────────┬──────────┘
           │
           │ untrusted structured IPC,
           │ over a socket systemd owns
           ▼
┌─────────────────────┐
│ Firewall Helper     │
│                     │
│ own service, user   │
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
the ability to install a ruleset signed for another host
the ability to signal, trace or limit the Firewall Helper
a known means to restart the Firewall Helper
access to systemd's, D-Bus's or udev's sockets in /run
```

Within `table inet surma`, the attacker can:

* withhold updates, leaving the current ruleset in place;
* enter the local failsafe policy, which the helper then restores against other tools' changes until a successful `SYNC_COMMIT` or `FAILSAFE_LEAVE` (§42); where the table is absent, this creates the failsafe table, cutting a host that had none of Surma's rules down to what the failsafe policy allows, and on a host in AUDIT mode it does the same, because the failsafe's default deny always drops (§19). The failsafe table also stays in the kernel across service restarts, until a `SYNC_COMMIT` of an acceptable ruleset (the reload at startup, or the controller's ruleset, §42 Startup) or, where its conditions hold, a `FAILSAFE_LEAVE`;
* report false status to the controller, including a false `active_generation` and false refusals. The controller therefore bases no limit on these reports (`docs/controller-recovery-design.md`, moved there on 2026-10-05);
* while this helper process has committed no ruleset and the table is absent or its marker records generation 0, restore an older ruleset signed for this host (§19, generation rule cases a, b and c): at boot; after a restart of the helper if another tool deleted the table, or damaged its marker, before the reload (an unreadable marker counts as generation 0, §42 Table marker); or after a `FAILSAFE_ENTER` on such a table, whose failsafe marker records generation 0 (§42 Failsafe batch). Once the helper has committed a ruleset, the attacker can open this window again only by causing a restart of the helper, for which no way is known; a new connection does not count as a new process (§23). After a start of the helper, the attacker can keep the window open by sending no ruleset;
* connect to the helper again and again, and hold the one connection there is (§16). Each connection has only the rights listed here.

Every ruleset the attacker can install was signed by the controller for this host. The host ID is a root-owned file that the Network Agent can read but not write (§9). While the Network Agent's user could write it, an attacker could make the helper accept rulesets signed for a different host; this is no longer possible. At enrollment, the attacker could send the controller another host ID; the helper then refuses the rulesets signed for it, which equals withholding updates. An attacker that holds an unused enrollment token could enroll under another host's name, and the controller then signs that host's policy for this one. The controller prevents this by checking the connection's source address or, where it cannot, by accepting only a token that names its host (ADR 0005, U7).

The attacker can read the host's credentials and continuity value, and give them to someone else. If that other machine connects, one of the two is refused at its next connection (§9, Continuity value). An attacker who stays on the host and passes on every new value is not noticed, but could act from the host just as well.

The attacker can keep the Network Agent's own watchdog quiet (§4), and can write to the journal through standard error. The attacker can also connect to Unix sockets outside `/run` and to abstract ones, if their owners let any user connect, and use whatever the Network Agent itself can do: outbound connections allowed by `IPAddressAllow=`, and files in `/var/lib/surma`. If an HTTP proxy is configured, these connections include everything the proxy allows. `IPAddressAllow=` knows no ports, so they also include other services on the proxy's machine, or on the controller's without a proxy, unless the host's policy forbids it. The proxy's administrator should therefore allow Surma's hosts only the controller's names and ports, and no other port of the proxy's machine (ADR 0007, D8).

### A copy of the machine

A copy of an enrolled virtual machine can connect as the host. Nothing on the host can prevent this. The controller notices it once both have connected (§9, Continuity value; ADR 0006, Threats). It serves the one that connected first after the copy was made and refuses the other, which can be the original. A refused host is still protected by its rules, also after a reboot, but gets no updates, urgent ones included, until an administrator acts.

### Compromise of the Firewall Helper

Does not provide UID 0.

The attacker remains constrained by:

```
CAP_NET_ADMIN
seccomp (no new sockets except accepted Unix connections, no execve)
Landlock
resource limits
FD restrictions
no-new-privileges
```

`CAP_NET_ADMIN` remains a significant privilege. With the socket restrictions, the helper can use it only through its `NETLINK_NETFILTER` sockets, but those still allow changes to any nftables table on the host.

The attacker also has the helper's connection to systemd's notify socket, and can flood it.

### A flood of systemd's notify socket

systemd has one notify socket for all services, and every local program can send to it. In a test, a program doing so without pause stopped systemd from answering for the whole host until the machine was shut down: no service could be started, stopped or restarted (ADR 0005, F1). The weakness is systemd's and existed before the separation into two services. Surma closes it for the Network Agent (§4), which is its process most exposed to the network. It remains for the helper, which needs the socket, and for every program outside Surma. The kernel's rules stay in place during such a flood. A helper whose `WATCHDOG=1` fails for the whole of `WatchdogSec=`, or its `READY=1` for 5 seconds, can be restarted, and the new process then holds no ruleset. In a test with a flood of 50 seconds, the helper's retry every 100 ms (§4 Watchdog) prevented this: without it the helper was restarted at the end of the flood, with it not (ADR 0005, G5). Longer floods have not been tested with it.

### A fault in the host-ID program

`surma-host-id` runs as root, until the host has an ID, and ends before the helper starts (§9). Usually that is at the first boot, before the network is configured. If the token arrives later, the network can be up and the Network Agent, a compromised one included, can be running at the same time. The program reads no file's content, and the Network Agent can write nothing in the directory it uses. The Network Agent can influence only whether an ID is created, in two ways. Through the contents of `/var/lib/surma` it can influence whether the program is started: by writing a file there it can prevent the creation of an ID, and by emptying the directory it can cause a new one, but only on a host whose `host-id` an administrator has deleted and whose token is still in place. Such an ID fits no ruleset the controller has signed, so the helper refuses them all, as it does without an ID. And by holding the lock on `/etc/surma/identity` (§9), which the helper could do too, the Network Agent can make the creation fail. If the program or its unit were faulty, the fault would act with UID 0, limited by the unit's settings: no capability, one writable directory, no socket, and no signal to other processes.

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
3. nftables backend (typed operations to netlink batches), tested in the namespace harness (§25, §44; ADR 0002).
4. Single-process agent: bootstrap inputs, helper loop, restore, readiness notification (ADR 0004). Its binary ran the Network Agent's code in the helper's process with `CAP_NET_ADMIN`. Step 5 has replaced it.
5. Separation into two services (ADR 0005, issue #29): the executables `surma-helper`, `surma-agent` and `surma-host-id`, the listening socket, connections that end and begin again, and capability verification. This step ended the shared fate and removed the combined loop. It is complete. None of the three executables SHALL be shipped or run on a production host before the steps below are done.
6. The systemd units, users and groups (§3, §4), file ownership (§9), FD hygiene and resource limits (issue #30). The code of step 5 can be tested without them, by passing it a socket the test created, but is not separated in production until they are in place. The unit files exist and already carry the list of §39 (step 10). The real programs have run under them on systemd 249 and 255, and the memory of the helper's unit is measured (§40). The value of `MemoryMax=` is missing: the user decides it.
7. Landlock for both processes.
8. seccomp in logging mode; allowlists derived from real workloads (§29).
9. seccomp enforcement.
10. systemd sandboxing (§39): each option tried with the real programs on every supported systemd, and further options (issue #34). The list as a whole has been tried on systemd 249 and 255.
11. Adversarial integration tests; boot and service tests in virtual machines.
12. Verify the final process state from `/proc`.
13. Document the tested kernel and systemd versions.

Milestone 1a ships only after all of these steps. It ships with seccomp enforcing and Landlock enabled (subject to `landlock_required`, §31).

---

# 58. Acceptance Criteria

The implementation is considered security-architecture compliant only if all of the following are true.

```
[ ] No long-running application process has UID 0. The only program that runs with UID 0 is surma-host-id, once, without capabilities, sockets or write access outside /etc/surma/identity.

[ ] The Network Agent and the Firewall Helper run as different users, and only the Network Agent's user (and root) can connect to the helper's socket.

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

[ ] Death or heartbeat loss of either process ends only their connection. The other process keeps running, systemd restarts the one that ended, and they connect again.

[ ] The helper keeps its committed ruleset and repairs its table while no Network Agent is connected.

[ ] A stopped helper is not started again by the Network Agent.

[ ] Kernel firewall state survives a service restart and is reconciled by generation.

[ ] After a reboot, the saved ruleset is applied before the network comes up.

[ ] The helper reports ready only once the host's starting state is settled (§4): the table was present at startup with the current schema and table flags 0, the first `SYNC_COMMIT` succeeded, or the agent reported that nothing can be restored. The one accepted exception is that it reports ready at the boot wait limit (30 seconds unless configured) in any case, and then says that the host is unprotected if it is.

[ ] A missing host ID on an enrolled host is reported and never replaced by a new one.

[ ] A crash or power failure at any moment of an enrollment, a renewal or the saving of a continuity value leaves files with which the host is accepted again.

[ ] A host that the controller refuses keeps its rules, and restores them at boot.

[ ] Private keys, the bootstrap token and the continuity value appear in no log.

[ ] The helper rejects rulesets with an invalid signature, another host's ID, an older generation, or unknown required features. The one accepted exception for an older generation is the window of §56: nothing committed yet by this helper process, and the table absent or its marker at generation 0.

[ ] If another tool deletes or changes table inet surma and the helper has evidence of it (an event that names the table, or a consistent read; §42), the helper restores it from memory without the controller: the committed ruleset, or the failsafe table while the failsafe is active. While reads stay inconclusive and nothing names the table, it does not restore the table, and it reports `protected` 0 after 10 seconds (§42 Inconclusive reads).

[ ] A hung helper is restarted by its systemd watchdog. A Network Agent whose loop hangs ends itself, and systemd restarts it.

[ ] The Network Agent cannot reach any of systemd's sockets.

[ ] No program of Surma's leaves a core dump.

[ ] Each process's seccomp policy restricts socket() to its own address families.

[ ] IPC session state prevents stale requests.

[ ] Fuzz testing covers the IPC parser.

[ ] Capability state is verified automatically in integration tests.

[ ] The final seccomp policy is generated from the actual implementation rather than a generic template.
```

---

# 59. Key Design Decision

The fundamental design decision is:

> **Neither long-running service needs root. Systemd starts two services under separate dedicated non-root accounts: the Network Agent without any capability, and the Firewall Helper with only `CAP_NET_ADMIN`. They share nothing but a socket that systemd creates and protects. Each is restricted with its own kernel-level sandboxing and resource controls, and each lives and restarts on its own.**

The one program that runs as root creates the host ID once and ends (§9). It has root's UID because the file must belong to root, so that the Network Agent cannot change it.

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
only surma-host-id, once; no capabilities
```

The resulting architecture minimizes the amount of code that needs meaningful kernel privilege while avoiding the complexity and security risks of a root-based bootstrap of the services.

