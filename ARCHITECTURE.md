# Surma

## Centralized Microsegmentation and Distributed Firewall Platform

## Architecture Document

    Status:         DRAFT
    Author:         [TBD]
    Date:           2026-09-28
    Repository:     [TBD]
    Revision:       1.2

    Revision 1.2 applies the findings of an architecture review
    and six follow-up decisions. Section 0 summarizes the
    decisions and the changes in each revision.


━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━


## Table of Contents

     0.  Decisions and Changes
     1.  Introduction
     2.  Goals and Non-Goals
     3.  Terminology
     4.  Policy Hierarchy
     5.  Object Model
     6.  Enforcement Points and Path Enforcement
     7.  System Components
     8.  Agent Specification
     9.  Agent-Controller Protocol
    10.  Controller Certificate Authority
    11.  Policy Compiler
    12.  Network Device Deployment
    13.  nftables Reference Implementation
    14.  JunOS Reference Implementation
    15.  TCAM and Hardware Resource Constraints
    16.  Deployment Safety and Ordering
    17.  Topology Service (External Dependency)
    18.  Virtual Machine Considerations
    19.  Netbox Integration
    20.  Data Model
    21.  API Specification
    22.  Security Considerations
    23.  Milestones and Implementation Plan
    24.  File System Layout
    25.  Configuration Reference
    26.  Future / Optional Features
    27.  Open Questions
    28.  References


━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━


## 0. Decisions and Changes

### 0.1 Decisions

    Area                    Decision
    ─────────────────────────────────────────────────────────
    Controller language     Go (confirmed by the user
                            2026-12-28, ADR 0008).
    Agent language          Rust (Linux). Windows agent is a
                            later phase; design TBD
                            (Section 26.2).
    Supported platforms     Linux 5.15+ (or distribution
                            kernels with the required
                            backports, e.g. RHEL 9) and
                            systemd 249+.
    Agent privileges        Two systemd services with separate
                            users, neither of them root:
                            Network Agent (surma-agent, no
                            capabilities) and Firewall Helper
                            (surma-helper, CAP_NET_ADMIN
                            only). They talk over a Unix
                            socket that systemd creates
                            (ADR 0005, decided by the user
                            2026-12-23). A third, tiny program
                            runs as root once to create the
                            host ID.
    Agent services          The network waits for the Firewall
                            Helper (Type=notify), which is
                            ready once the host's starting
                            state is settled, and after 30
                            seconds in any case
                            (configurable, spec §4).
                            Watchdogs. Never stop restarting.
                            The Network Agent has no access to
                            systemd (ADR 0005, U11).
    Connection model        Agents initiate the connection;
                            the controller streams updates
                            and commands over it.
    Protocol                Own small protocol with fixed
                            message formats over mTLS (TLS
                            1.3), through an HTTP proxy if one
                            is configured (ADR 0007, decided
                            by the user 2026-12-28; replaces
                            gRPC + Protocol Buffers).
                            Enrollment on a separate port.
    Host ruleset delivery   Canonical fixed-format records
                            with a generation number, signed
                            by the controller and verified by
                            the Firewall Helper. Never
                            nftables text.
    Forward compatibility   Rulesets carry required feature
                            bits. Agents reject what they
                            cannot apply exactly.
    Host nftables layout    One table (inet surma), one base
                            chain per hook, one regular chain
                            per layer reached by jump. The
                            Platform layer is evaluated
                            before established connections
                            are accepted.
    New hosts               Start in audit mode: the default
                            deny logs instead of dropping for
                            a configurable period.
    Helper netlink access   The helper encodes nf_tables
                            netlink messages itself, from
                            typed data; never script text.
                            Sockets opened with rustix
                            =1.1.6 (ADR 0002, D1, decided
                            by the user 2026-12-13; replaces
                            the earlier nftnl-rs choice).
    Agent enrollment        Key pair generated on the host;
                            CSR sent to the controller.
                            Private keys never leave the host.
                            If the answer is lost, the same
                            key may fetch the same certificate
                            again until its first use (ADR
                            0006).
    Agent certificates      30-day lifetime, renewed
                            automatically; the previous
                            certificate is revoked.
    Copies of a host        Noticed by a random value that
                            changes at every connection. The
                            machine with the old value is
                            refused until an administrator
                            decides (Section 10.8, ADR 0006).
    Failure behaviour       Fail-static: keep enforcing the
                            last committed ruleset, including
                            across reboots. The helper also
                            restores its table from memory once
                            it knows another tool deleted it
                            (spec §42). Failsafe timer off by
                            default.
    Helper/agent failure    Independent: if one service dies or
                            hangs, the other keeps running,
                            and systemd restarts the failed
                            one. They connect again by
                            themselves (spec §41, ADR 0005).
                            Replaces the earlier shared fate.
    IP versions             Dual-stack from Milestone 1a.
    Switch enforcement      Physical hosts only. VMs deferred
                            (Section 18).
    Controller fan-out      PostgreSQL LISTEN/NOTIFY as a
                            wake-up only; the work itself is
                            kept in tables (Section 7.7).
    CLI access              Through the REST API from
                            Milestone 1a; never directly to
                            the database.

The Linux agent's security requirements are specified in
docs/linux-agent-security-spec.md. Where this document and the
spec overlap, the spec governs the agent implementation.

### 0.2 Changes from Revision 1.0

    1. Layer evaluation (Sections 4, 13). Revision 1.0 put
       each layer in its own nftables table. In nftables an
       accept verdict only ends the base chain it occurs in;
       later base chains on the same hook still see the
       packet, and only drop is final. The default-deny table
       therefore dropped everything the upper layers
       accepted, and a team drop could override a platform
       accept. Layers are now regular chains jumped to from a
       single base chain, where accept is final.
    2. Agent (Section 8). Runs non-root as two processes and
       applies typed rulesets through netlink, instead of
       running as root and applying nftables script text
       with nft -f.
    3. Enrollment (Section 10). CSR-based; the controller no
       longer generates or transmits private keys. Shorter
       certificate lifetime; renewal reconnects instead of
       hot-swapping. Host identity is checked against the
       inventory, not taken from the agent.
    4. Reboots (Section 8.4). The last snapshot is saved
       locally and restored before the network comes up, so
       fail-static also holds across reboots.
    5. Stateless enforcement points (Section 6.7). Router and
       switch filters cannot track connections. The compiler
       generates explicit reverse rules, and the document no
       longer claims they enforce the same policy as the
       host.
    6. Selective enforcement (Section 15.2). Layers can only
       be excluded bottom-up, and a device with excluded
       layers ends in pass instead of the per-host default
       deny. Previously it would block traffic the host
       allows.
    7. Switch filters (Section 14.1). Use family
       ethernet-switching, omit the host's own address so
       filters can be shared, and use IP Source Guard for
       anti-spoofing. Physical hosts only.
    8. Container coexistence (Section 13.4). Surma no longer
       manages the forward hook by default, and the failsafe
       no longer flushes the whole ruleset.
    9. Drift detection (Section 8.4). Uses the nftables
       ruleset generation ID and a semantic comparison
       instead of hashing nft list output.
   10. Controller compromise gets its own threat model
       (Section 22.4).
   11. Milestone 1 split into 1a and 1b (Section 23).
   12. HTTPS long-polling fallback and message bus removed.

### 0.3 Changes in Revision 1.2

    1. Rulesets are signed by the controller and verified by
       the Firewall Helper before commit (Sections 9.3, 10.6).
    2. Rulesets are canonical fixed-format records instead of
       protobuf messages, and carry required feature bits.
       Older agents reject rules they cannot apply exactly,
       instead of silently dropping unknown match conditions
       (Section 9.3).
    3. The Platform layer is evaluated before established
       connections are accepted, so emergency blocks cut
       existing connections. Replies from the controller are
       exempt (Sections 4.2, 8.3).
    4. Audit mode for newly enrolled hosts (Section 4.4).
    5. The agent's systemd unit reports ready only once the
       host's starting state is settled (Type=notify), has a
       watchdog, and never stops restarting (spec §4).
    6. The helper restores its table from memory once it knows
       that another tool deleted or changed it, without the
       controller (Sections 8.4, 13.4; spec §42).
    7. The table marker is a rule comment that includes a
       helper schema version, not a table comment
       (Section 13.1).
    8. Enrollment runs on its own port, certificate key usages
       are mandatory, renewal revokes the previous
       certificate, and re-enrollment is defined (Section 10).
    9. Generations only increase; a rollback uses a new
       generation (Sections 8.4, 11.2, 16.5).
   10. The fixed preamble admits MLD and DHCPv4 client replies
       (Section 4.2).
   11. Kernel sets and rules carry names, labels and counters
       (Section 13.1).
   12. Controller fan-out is a wake-up signal plus job tables
       (Section 7.7).
   13. Milestone 1a gains a minimal authenticated API, a test
       harness and packaging. arm64 and rule-by-rule drift
       comparison move to 1b (Section 23).

### 0.4 Changes of 2026-12-23

    ADR 0005 replaces the agent's single unit by two independent
    services with separate users. Item 5 of Section 0.3 now holds
    for the Firewall Helper only, with a limit of 30 seconds
    that can be configured (Section 25.1). Changed with it:

    1. The host ID is created on the host by a small program that
       runs as root once, and is sent to the controller at
       enrollment (Sections 8.4, 9.3, 10.2, 20.1).
    2. A bootstrap token names its host where the controller does
       not check the connection's source address, and always if
       the host was enrolled before (ADR 0006, D2; Section 10.2).
    3. The controller sees whether a host's helper is running
       (Section 9.3).
    4. Users, packages, files and configuration (Sections 24, 25).
       The agent's configuration is in /etc/surma, the
       controller's in /etc/surma-controller (ADR 0005, U9).

    ADR 0006, of the same day, adds (its U1 to U8 are the user's
    decisions, the rest is proposed):

    5. A lost answer at enrollment no longer needs a new token
       (Section 10.2).
    6. Two machines that use one certificate are noticed (Sections
       9.2, 9.3, 10.8, 18.5).
    7. Renewal, revocation, re-enrollment and a restored controller
       database are defined more strictly (Sections 10.3 to 10.5,
       10.9, 20.1).
    8. The audit period begins when the host first reports a
       ruleset. A host that only gets a new certificate keeps its
       mode (Section 4.4).
    9. Whether a host's certificate is revoked or known is checked
       when its stream opens, and no longer in the TLS handshake,
       which still checks the CA and the validity (Section 10.4).
       A host is shown as compliant only if the digest of its ruleset
       matches too (Section 9.3).

### 0.5 Changes of 2026-12-28

    The user decided to drop gRPC for an own small protocol that can
    pass through HTTP proxies, under five security conditions, and to
    keep Go for the controller (ADR 0007, U1 to U4; ADR 0008). The
    details are proposed. Changed with it:

    1. Transport, message types and versions (Sections 9.1 to 9.3).
       Item 12 of Section 0.2 and item 2 of Section 0.3
       describe the time before.
    2. A dead connection is noticed after 45 seconds (Section 8.4).
    3. An optional HTTP proxy, and what it does to the
       self-preservation rules and to the check of source addresses
       (Sections 8.3, 9.1, 10.2, 25.1).
    4. The agent resolves no names: it connects to the configured
       addresses, or to the proxy.

    Open: the agent's TLS library, and with it Ed25519 instead of
    ECDSA P-256 for the agent's key (ADR 0007, D11).

    The repository still contains the .proto files of the former
    contract, the Go code generated from them and the tools for it.
    Nothing uses them to connect. ADR 0007, step 2, removes them.


━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━


## 1. Introduction

Surma is a centralized microsegmentation and distributed firewall
platform. It manages per-host firewall policies across Linux
servers — physical and virtual — and enforces those policies not
only on the hosts themselves but also on network infrastructure
devices in the forwarding path: routers and switches.

The name comes from Finnish mythology. Surma is the guardian beast
at the gates of Tuonela, the realm of the dead. Its purpose is to
guard the boundary and prevent unauthorized crossing.

The host policy is the authoritative source. Network device rules
are derived from it. This provides defense-in-depth: if the host
agent is compromised, the switch still blocks; if the switch is
bypassed, the router still blocks; if both fail, the host agent
still blocks.

The platform supports a three-tier policy hierarchy — platform,
tenant, and team — enabling safe delegation of firewall
management without loss of administrative control.

### 1.1 Key Design Principles

    1. HOST-CENTRIC POLICY
       Policy is always defined from the host's perspective.
       Network device rules are compiled from host policy,
       never authored independently.

    2. DEFENSE-IN-DEPTH
       The same logical policy is enforced at multiple
       independent points in the forwarding path. No single
       compromised component defeats enforcement. Network
       devices are stateless, so they enforce an
       approximation of the host policy (Section 6.7); the
       host remains the most precise enforcement point.

    3. ZERO AGENT ATTACK SURFACE
       Agents never listen on any port. All connections are
       initiated outbound from the agent to the controller.
       A managed host exposes zero additional attack surface
       from the Surma agent.

    4. SAFE DELEGATION
       Teams manage their own firewall rules without the
       ability to override or interfere with platform or
       tenant policies. Higher layers cannot be weakened
       by lower layers.

    5. INCREMENTAL VALUE
       Each implementation milestone delivers independent
       operational value. Host-only enforcement is useful
       on day one. Network enforcement adds layers over
       time.


## 2. Goals and Non-Goals

### 2.1 Goals

    G1  Centrally manage per-host firewall policies across all
        managed Linux servers, with a single source of truth
        for policy state.

    G2  Enforce host policies at multiple points in the
        forwarding path: the host itself, the upstream router,
        and the access switch.

    G3  Support a three-tier policy hierarchy: Platform, Tenant,
        Team.

    G4  Allow safe delegation: teams manage their own rules
        without being able to override or interfere with
        platform or tenant policies.

    G5  Integrate with Netbox for host inventory, tenant/team
        membership, and IP addressing.

    G6  Integrate with a topology service for live physical
        topology resolution, including VM mobility tracking.

    G7  Provide reusable, centrally-managed address and service
        objects that flow downstream from higher privilege
        layers to lower ones.

    G8  Maintain a full audit trail for all policy changes.

    G9  Apply every host ruleset change atomically, with no
        disruption to unchanged layers during updates.

    G10 Enable drift detection and compliance reporting.

    G11 Prevent IP spoofing at the switch level as a built-in,
        non-optional security control for physical hosts.

    G12 Provide zero additional attack surface on managed hosts.

### 2.2 Non-Goals

    NG1 Hypervisor-level enforcement (Proxmox firewall, VMware
        NSX). Out of scope for initial implementation. May be
        added as an optional backend in the future.

    NG2 Windows host support. Future phase.

    NG3 Layer 7 / application-aware filtering.

    NG4 IDS/IPS functionality.

    NG5 East-west traffic flow visualization (future phase).

    NG6 Managing standalone perimeter firewalls that are not in
        the forwarding path of managed hosts.

    NG7 Switch-level (EP2) enforcement for virtual machines.
        Deferred; see Section 18.


## 3. Terminology

    Term                Definition
    ────────────────────────────────────────────────────────
    Host                A managed endpoint: physical Linux
                        server or Linux VM. Receives and
                        enforces policy via the Surma agent.

    Enforcement Point   A device in the forwarding path where
    (EP)                policy is enforced. EP0 = host,
                        EP1 = router, EP2 = switch.

    Enforcement Chain   The ordered list of enforcement points
                        from a host outward to the network.

    Policy              An ordered list of firewall rules,
                        scoped to a layer and a target set
                        of hosts.

    Layer               One tier in the policy hierarchy:
                        L0 = platform, L1 = tenant, L2 = team,
                        L3 = default deny.

    Object              A reusable named entity referenced in
                        rules: address object, address group,
                        service object, or service group.

    Downstream Object   An object defined at a higher layer
                        (platform or tenant) that lower layers
                        can reference but not modify.

    Compilation         The process of translating abstract
                        policy into device-specific output
                        (signed host rulesets, JunOS filters).

    Drift               A state where the running configuration
                        on a device differs from the compiled
                        policy.

    TCAM                Ternary Content-Addressable Memory.
                        Hardware in switches and routers used
                        to store and evaluate ACL entries at
                        line rate.

    Topology Service    An external service that maintains a
                        live view of which host is connected
                        to which switch port, including VM
                        mobility tracking.


## 4. Policy Hierarchy

### 4.1 Layer Model

    ┌──────────────────────────────────────────────────────┐
    │  Layer 0: Platform Policy         evaluated 1st      │
    │  Owner: Platform Administrators                      │
    │  Scope: All managed hosts                            │
    │                                                      │
    │  Examples:                                           │
    │    - SSH access from management networks             │
    │    - SSH access from Ansible runners                 │
    │    - Zabbix/monitoring agent ports                   │
    │    - Emergency block rules                           │
    │    - Baseline hardening (bogon deny)                 │
    ├──────────────────────────────────────────────────────┤
    │  Layer 1: Tenant Policy           evaluated 2nd      │
    │  Owner: Tenant Administrators                        │
    │  Scope: All hosts within a tenant                    │
    │                                                      │
    │  Examples:                                           │
    │    - Tenant-wide NFS/CIFS access                     │
    │    - Shared database tier rules                      │
    │    - Inter-tenant isolation rules                    │
    │    - Tenant-mandated logging policies                │
    ├──────────────────────────────────────────────────────┤
    │  Layer 2: Team Policy             evaluated 3rd      │
    │  Owner: Team members                                 │
    │  Scope: Hosts assigned to the team                   │
    │                                                      │
    │  Examples:                                           │
    │    - Open 8443/tcp to load balancers                 │
    │    - Allow API gateway access on 443/tcp             │
    │    - Prometheus scrape port 9090/tcp                 │
    │    - Application-specific ports                      │
    ├──────────────────────────────────────────────────────┤
    │  Layer 3: Default Deny            evaluated last     │
    │  Owner: System (immutable)                           │
    │  Scope: All managed hosts                            │
    │                                                      │
    │  Rules (fixed in the agent, not sent by controller): │
    │    - icmp/icmpv6 essential types accept              │
    │    - log (rate limited) and drop                     │
    └──────────────────────────────────────────────────────┘

### 4.2 Evaluation Order

All Surma rules on a host live in one nftables table, inet
surma. Each hook (input, output) has one base chain. The layers
are regular chains that the base chain jumps to in order:

    Packet arrives at host (input hook)
        │
        ▼
    Preamble, part 1 (fixed in the Firewall Helper)
        │ ct state invalid → drop
        │ loopback → accept
        │ replies from the controller to the agent → accept
        │ ICMPv6 neighbour discovery and MLD → accept
        │ DHCPv4 and DHCPv6 client replies → accept
        ▼
    jump platform_in (Layer 0)
        │ match → accept / reject / drop (final)
        │ no match → return
        ▼
    Preamble, part 2
        │ ct state established,related → accept
        ▼
    jump tenant_in (Layer 1)
        │ match → accept / reject / drop (final)
        │ no match → return
        ▼
    jump team_in (Layer 2)
        │ match → accept / reject / drop (final)
        │ no match → return
        ▼
    Default deny (Layer 3, fixed in the Firewall Helper)
        │ essential icmp → accept
        │ everything else → log (rate limited), drop

The output hook has the same structure. Its first part holds the
agent's self-preservation rule (Section 8.3), and its Layer 3
default is accept (see Open Question 1).

Why one base chain: nftables runs every base chain registered on
a hook, in priority order. An accept verdict ends only the base
chain it occurs in; the packet then continues into the next base
chain on the same hook. Only drop (and reject) is final across
base chains. With one table per layer, the default-deny chain
would drop everything the upper layers accepted, and a lower
layer's drop would override a higher layer's accept.

Within a single base chain, an accept or drop inside a chain
reached by jump ends evaluation for the whole base chain, and a
chain with no matching rule returns to the next rule of the
caller. That gives the intended top-down, first-match layers.

Why the Platform layer comes before established connections:
Layer 0 carries emergency blocks, which must also cut
connections that already exist. Tenant and Team rules come after
the established-connection accept, so they apply to new
connections only; existing connections continue until they
close. The helper MAY delete the matching conntrack entries when
a ruleset removes Tenant or Team access.

Consequences:

    - A higher layer's verdict can never be overridden by a
      lower layer (principle 4).
    - Every packet, including established traffic, is checked
      against the Platform layer. Platform rules use sets, so
      this costs a few lookups per packet.
    - A Platform drop also drops replies to connections the
      host itself opened towards the blocked addresses. That is
      what an emergency block should do, but authors of broad
      Platform drop rules must be aware of it.
    - The fixed preamble keeps IPv6 and DHCP working, and the
      controller connection alive, whatever Layer 0 contains.
    - Other tables on the host (Docker, Kubernetes, libvirt,
      firewalld) have their own base chains. Their drops still
      apply to traffic Surma accepts, and Surma's accepts
      cannot override them. Surma can be made more
      restrictive by another table, never bypassed by one.
      See Section 13.4.

### 4.3 Rule Actions

Each layer supports four rule actions:

    ACCEPT    — Explicitly allow matching traffic. Terminal.
    DROP      — Silently discard. Terminal.
    REJECT    — Discard and answer with ICMP unreachable or a
                TCP reset. Terminal. Clients fail fast instead
                of timing out; preferred for internal traffic.
    LOG+DROP  — Log (rate limited) and discard. Used for
                audit/alerting.

Rules within a layer are evaluated top-to-bottom and the first
match wins. If no rule in a layer matches, evaluation returns to
the base chain and continues with the next layer. Only Layer 3
ends in an unconditional drop.

### 4.4 Enforcement Modes

    ENFORCE   Rules apply as written.

    AUDIT     The Layer 3 default deny logs
              "SURMA-WOULD-DROP" (rate limited) and accepts,
              instead of dropping. Explicit rules in every
              layer, the preamble and the self-preservation
              rules apply as usual.

Every new installation starts in AUDIT for audit_period
(default 24 hours) and then switches to ENFORCE automatically,
with a new generation. The period begins when the host first
reports as active an AUDIT ruleset compiled after this enrollment,
not at enrollment: until then nothing is logged that could show a
gap in the policy (ADR 0006, D20). Platform admins can end or
extend the period for a host, and can put an enforcing host back
into AUDIT; every change is audit-logged. Putting a host into AUDIT
by hand starts a new period in the same way: audit_until is cleared,
and set with the first reported AUDIT ruleset compiled after this
change and after the last enrollment, whichever is later.

A new installation is an enrollment with a host ID other than the
one the controller has for the host, the first enrollment included.
A host that enrolls again with the same host ID only gets a new
certificate: it keeps its mode, and an audit period that is under way
goes on unchanged. That it has no new trial period is the user's
decision (ADR 0006, U6); that the host ID decides is a proposal
(D20). An enrollment that moves a host from ENFORCE to AUDIT raises
an alert.

Why: without it, the first ruleset on a new host is an instant
default deny. If the platform policy does not yet cover the
host's real management path (a different jump host, an
out-of-band network, an admin's workstation), enrollment locks
the administrators out. The audit logs show which traffic would
have been dropped, so policy can be fixed before enforcement.

Only the implicit default deny changes. Explicit DROP and REJECT
rules are enforced in both modes, so emergency blocks work on
hosts that are still in audit mode.

The mode is part of the signed ruleset header (Section 9.3), so
the agent cannot change it. A host in AUDIT is effectively
accept-all with logging, except in the failsafe; a compromised
controller could achieve the same with an accept-all rule, so the
mode adds no capability.

The failsafe (Section 8.5) overrides AUDIT: its default deny is
always built as in ENFORCE and drops. AUDIT therefore does not
protect against a lock-out while the failsafe is active. On a
host in AUDIT, the failsafe policy (allow_ssh_from, Section 25.3)
must cover the real management path, and the trade of
availability for containment described in Section 8.5 applies to
AUDIT hosts too.

## 5. Object Model

### 5.1 Core Entities

    Platform
        The top-level organizational scope.
        Owns Layer 0 policies and platform-scoped objects.

    Tenant
        An organizational unit (faculty, department, project).
        Maps to Netbox Tenant.
        Owns Layer 1 policies and tenant-scoped objects.

    Team
        A group of users within a tenant who manage hosts.
        Maps to Netbox TenantGroup or a custom field.
        Owns Layer 2 policies.

    Host
        A managed endpoint (physical Linux server or VM).
        Belongs to exactly one Tenant and one Team.
        Maps to a Netbox Device or VirtualMachine.
        Receives compiled policies from all layers.

    HostGroup
        A logical grouping of hosts, used as a rule target.
        Examples: "web-servers", "database-tier", "ceph-osds".
        Can be statically defined or dynamically populated
        via Netbox tags, roles, or custom fields.

### 5.2 Policy Objects

    AddressObject
        A named IPv4 or IPv6 address or prefix.
        Examples:
            mgmt_net          = 10.46.10.0/24
            zabbix_primary    = 10.46.10.50/32

    AddressGroup
        A named set of AddressObjects or other AddressGroups.
        Examples:
            zabbix_servers    = { zabbix_primary, zabbix_secondary }
            load_balancers    = { 10.46.20.10, 10.46.20.11 }
            api_gateways      = { 10.46.30.0/28 }

    ServiceObject
        A named protocol/port or port range.
        Examples:
            ssh               = tcp/22
            zabbix_agent      = tcp/10050
            https             = tcp/443
            high_ports        = tcp/8000-8999

    ServiceGroup
        A named set of ServiceObjects.
        Examples:
            web_services      = { http, https }
            monitoring_ports  = { zabbix_agent, prometheus_scrape }

    Policy
        An ordered list of rules, scoped to a layer and a
        target (all hosts, a tenant's hosts, a team's hosts,
        a specific host, or a host group).

    Rule
        A single policy entry:
            - Source:      AddressObject | AddressGroup | HostGroup
            - Destination: AddressObject | AddressGroup | HostGroup
            - Service:     ServiceObject | ServiceGroup
            - Action:      accept | drop | reject | log+drop
            - Direction:   inbound | outbound
            - Comment:     Human-readable description
            - Enabled:     Boolean

### 5.3 Object Ownership and Delegation

Objects are scoped to the layer that creates them:

    Platform objects  — Visible and referenceable by all layers.
    Tenant objects    — Visible to the owning tenant's teams.
    Team objects      — Visible only to the owning team.

Teams can REFERENCE platform and tenant objects in their rules
but CANNOT modify or delete them. This is the downstream model:

    Platform Admin creates:
        AddressGroup "load_balancers" = { 10.46.20.10, 10.46.20.11 }
        AddressGroup "api_gateways"  = { 10.46.30.1, 10.46.30.2 }

    Team references in their rule:
        ACCEPT  src=@load_balancers  dst=self  svc=tcp/8443

When the platform admin updates the load balancer addresses,
all team rules referencing that object automatically receive
the updated addresses on next compilation.


## 6. Enforcement Points and Path Enforcement

### 6.1 Enforcement Chain

For any managed host, the system identifies a chain of
enforcement points from the host outward:

    ┌────────────┐     ┌────────────┐     ┌────────────┐
    │    HOST    │────►│   SWITCH   │────►│   ROUTER   │──► network
    │  (agent)   │     │ (port ACL) │     │  (filter)  │
    │  nftables  │     │            │     │            │
    └────────────┘     └────────────┘     └────────────┘
      Enforcement       Enforcement       Enforcement
      Point 0           Point 2           Point 1

    EP0: Host agent (nftables)      — Milestone 1
    EP1: Router interface filter    — Milestone 3
    EP2: Switch port ACL            — Milestone 4

The policy is ALWAYS expressed from the perspective of the host.
The compiler translates direction and addressing relative to
each enforcement point.

### 6.2 Direction Translation

    Host perspective       Switch port         Router interface
    ─────────────────────────────────────────────────────────────
    INBOUND (to host)      egress filter       egress filter
                           (out toward host)   (out toward subnet)
    OUTBOUND (from host)   ingress filter      ingress filter
                           (in from host)      (in from subnet)

### 6.3 Rule Filtering Per Enforcement Point

**Router (EP1):**

    - The router interface faces an entire subnet, not a
      single host. Multiple managed hosts may share it.
    - The router enforces the UNION of all host policies on
      that subnet, aggregated and deduplicated.
    - Intra-subnet rules are excluded (that traffic does not
      traverse the router).
    - The router focuses on inter-subnet and external traffic.
    - Router enforcement is UNAFFECTED by VM migration —
      VMs keep their IP and subnet when they move.
    - Router filters are stateless (Section 6.7).

**Switch (EP2):**

    - Physical hosts only. Virtual machines are not enforced
      at the switch (Section 18).
    - Enforces the inbound rules for the host on that access
      port.
    - The port faces a single host, so the filter does not
      match the host's own address as destination. Omitting
      it lets hosts with identical policies share one filter
      (Section 15.2).
    - Rules referencing hosts on the SAME switch are
      meaningful (intra-switch traffic crosses the port ACL).
    - Switch ACLs have TCAM limits. The compiler MUST track
      ACL entry count and refuse deployments over budget.
    - Switch filters are stateless (Section 6.7).

### 6.4 Aggregation at the Router

    Given router interface facing subnet 10.46.40.0/24:
        app-01  (10.46.40.10) — allows tcp/8443 from @load_balancers
        app-02  (10.46.40.11) — allows tcp/8443 from @load_balancers
        db-01   (10.46.40.20) — allows tcp/5432 from app-*

    Aggregated egress filter (toward subnet):
        permit tcp src @load_balancers dst .10 port 8443
        permit tcp src @load_balancers dst .11 port 8443
        deny ip any 10.46.40.10/32   (managed host)
        deny ip any 10.46.40.11/32   (managed host)
        deny ip any 10.46.40.20/32   (managed host)
        permit ip any any            (unmanaged hosts pass)

### 6.5 Mixed Subnets (Managed and Unmanaged Hosts)

    CRITICAL RULE: Surma generates per-host /32 deny rules,
    NEVER a blanket subnet deny, unless ALL hosts on the
    subnet are managed and explicitly opted in.

    Subnet 10.46.40.0/24:
        10.46.40.10  managed (app-01)    → deny rule generated
        10.46.40.11  managed (app-02)    → deny rule generated
        10.46.40.50  UNMANAGED           → NO deny rule
        10.46.40.51  UNMANAGED           → NO deny rule

    This ensures Surma never accidentally blocks devices it
    does not manage.

### 6.6 Anti-Spoofing

Switch enforcement (EP2) provides per-host anti-spoofing that
host-only enforcement cannot: a compromised host can disable its
own nftables, but not its switch port.

The preferred mechanism is the switch's native source address
validation rather than filter terms. On Juniper EX this is IP
Source Guard, with static IP-MAC bindings that Surma generates
from Netbox (or DHCP snooping bindings where hosts use DHCP). It
is enforced in hardware, does not add a per-host term to every
filter, and keeps port filters shareable. Support varies by
model and for IPv6; device profiles record it (Section 15.3).
Where it is unsupported, the compiler falls back to a per-port
ingress filter that permits only the host's addresses.

    The host's addresses always come from Netbox/IPAM, never
    from anything the agent reports (Section 10.2).

Anti-spoofing is a Layer 0 concern, always generated for managed
physical hosts at the switch level, and cannot be disabled by
tenant or team admins.

The router (EP1) performs a weaker, subnet-level check: packets
arriving from a subnet must carry a source address inside that
subnet, with an exception for DHCP (Section 14.2). This stops a
host from spoofing addresses outside its subnet but not its
neighbours' addresses. Per-host anti-spoofing requires switch
enforcement (Milestone 4).

Where the router supports it, unicast reverse-path forwarding
(uRPF) performs this check natively from the routing table and
is preferred over a filter term. It also handles interfaces
with several subnets or downstream routers.

### 6.7 Stateless Enforcement Points

The host tracks connections (conntrack). Router and switch
filters do not: they judge every packet on its own. The compiler
must handle three consequences:

    1. REPLIES TO HOST-INITIATED CONNECTIONS
       The host accepts replies because the connection is
       established. A stateless filter toward the host sees an
       unsolicited packet, for example a DNS reply from
       resolver:53 to host:ephemeral. Without an explicit rule
       it hits the per-host deny, and DNS, NTP and every other
       outbound UDP flow break the moment EP1 or EP2 is
       deployed. For outbound rules the compiler generates
       reverse rules on network devices:

           host outbound   udp dport 53 to @resolvers
           reverse rule    udp sport 53 from @resolvers
                           to host dport 1024-65535

       ICMP errors (unreachable, packet-too-big,
       time-exceeded) toward managed hosts are always
       permitted so path MTU discovery keeps working.

    2. TCP REPLIES
       TCP replies are matched with tcp-established, which
       checks the ACK/RST flags, not a real connection. Anyone
       can craft packets that pass it. The host still drops
       them (conntrack), so this is weaker enforcement, not a
       hole.

    3. PERMISSIVE OUTBOUND DEFAULT
       Host outbound traffic is allowed by default (Layer 3
       output accept). Reverse rules for "anything outbound"
       would mean "anything back", which defeats inbound
       filtering. Without explicit outbound policy, the
       compiler generates reverse rules only for TCP
       (tcp-established) and a platform-defined list of UDP
       services (DNS, NTP by default). Outbound UDP to other
       services does not work through network enforcement
       points and must be listed explicitly. See Open
       Question 1.

Network enforcement points therefore enforce a stateless
approximation of the host policy. They are equivalent to the
host for new inbound connections, more permissive for reply
traffic, and restricted for outbound UDP. The host remains the
authoritative and most precise enforcement point.

## 7. System Components

### 7.1 Overview

    ┌──────────────────────────────────────────────────────────┐
    │                     Control Plane                         │
    │                                                          │
    │  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐   │
    │  │   REST API   │  │   Policy     │  │   Netbox     │   │
    │  │   Server     │  │   Compiler   │  │   Sync       │   │
    │  │              │  │              │  │   Service    │   │
    │  └──────┬───────┘  └──────┬───────┘  └──────┬───────┘   │
    │         │                 │                  │            │
    │  ┌──────▼─────────────────▼──────────────────▼───────┐   │
    │  │              PostgreSQL Database                   │   │
    │  │  (policies, objects, hosts, audit log)             │   │
    │  └──────┬────────────────────────────────────────────┘   │
    │         │                                                │
    │  ┌──────▼───────────────────────────────────┐            │
    │  │   Fan-out: Postgres LISTEN/NOTIFY        │            │
    │  │   - policy change events                 │            │
    │  │   - agent state updates                  │            │
    │  │   - topology change events (from ext.)   │            │
    │  └──────┬───────────────────────────────────┘            │
    └─────────┼────────────────────────────────────────────────┘
              │
              │  own protocol / mTLS      NETCONF / SSH
              │  (agent-initiated)        (controller-initiated)
              │
    ┌─────────▼──────────────────┐    ┌───────────────────────┐
    │       Data Plane           │    │  Network Devices      │
    │                            │    │                       │
    │  ┌────────┐ ┌────────┐    │    │  ┌────────┐           │
    │  │ Agent  │ │ Agent  │ .. │    │  │ Switch │           │
    │  │host-01 │ │host-02 │    │    │  └────────┘           │
    │  └────────┘ └────────┘    │    │  ┌────────┐           │
    │                            │    │  │ Router │           │
    │  Agents connect OUT to     │    │  └────────┘           │
    │  controller. Never accept  │    │                       │
    │  inbound connections.      │    │  Controller connects  │
    │                            │    │  TO devices via       │
    └────────────────────────────┘    │  NETCONF/SSH.         │
                                      └───────────────────────┘

    External Dependencies:
    ┌────────────────────┐  ┌────────────────────┐
    │  Topology Service  │  │  Netbox            │
    │  (separate project)│  │  (DCIM / IPAM)     │
    └────────────────────┘  └────────────────────┘

### 7.2 API Server

    Language:       Go
    Contract:       fixed message formats, with test messages
                    shared with the Rust agents (Section 9)
    Auth:           OIDC / LDAP group mapping for UI/API users
    Agent auth:     mTLS client certificates (controller CA)
    RBAC:           Platform Admin, Tenant Admin, Team Member,
                    Auditor
    Transport:      HTTPS (REST for humans/UI)
                    own protocol over mTLS (for agents,
                    agent-initiated)

### 7.3 Policy Compiler

    See Section 11.

### 7.4 Agent

    See Sections 8 and 9, and docs/linux-agent-security-spec.md.

### 7.5 Network Device Deployer

    See Section 12.

### 7.6 Netbox Sync Service

    See Section 19.

### 7.7 Controller Fan-out and Scaling

    - PostgreSQL LISTEN/NOTIFY is only a wake-up signal.
      Notifications are not durable (a listener that is
      reconnecting misses them), payloads are limited to
      8000 bytes, and one slow listener fills the queue for
      all. The work itself is recorded in tables, and every
      instance also runs a periodic reconciler:
        * hosts whose desired_generation differs from
          applied_generation;
        * compile_jobs, claimed with SELECT ... FOR UPDATE
          SKIP LOCKED, so each job runs once, on one
          instance;
        * enrolled hosts, not decommissioned, with neither an
          open compile job nor a ruleset of their desired
          generation for their present host ID. A job is
          created for them;
        * every 10 seconds, the streams the instance holds: it
          closes those that are no longer the host's
          (hosts.stream_id, Section 10.3).
    - Only the instance that holds a host's stream pushes to
      that host. It reads the ruleset in a query that also
      checks that the stream is still the host's, and that the
      ruleset was signed for the host's present host ID.
    - In maintenance mode (Section 10.9), no instance opens an
      agent port, claims a compile job or deploys anything.
      Every instance checks the mode in the database, in the
      same transaction or query, whenever it enrolls, renews,
      records a first use, handles a continuity check, claims a
      job, stores a compiled ruleset or reads one for sending,
      and before it deploys to a network device. It also checks
      every 10 seconds, with its streams, and then closes its
      agent ports and streams, or opens the ports again once the
      mode has ended (ADR 0006, D17).
    - Heartbeats are kept in memory and written to the
      database in batches every few seconds. They never go
      through NOTIFY.
    - Stream keepalive and message size limits: Section 9.1.
    - High availability: Open Question 15.

## 8. Agent Specification

### 8.1 Overview

    Language:       Rust
    Platforms:      linux/amd64 (Milestone 1a),
                    linux/arm64 (Milestone 1b)
    Privileges:     Two services, two users, never root:
                      Network Agent   — user surma-agent, no
                                        capabilities; talks to
                                        the controller
                      Firewall Helper — user surma-helper,
                                        CAP_NET_ADMIN only;
                                        talks to nftables
                    Once per host, before the helper:
                      surma-host-id   — root, no capabilities,
                                        no network; creates the
                                        host ID and ends
    Services:       surma-agent.service, surma-helper.service,
                    grouped by surma.target. Each has a
                    watchdog, is always restarted, and is
                    independent of the other. Only the helper
                    can notify systemd (spec §4)
    Between them:   /run/surma/helper.sock, created by systemd
    Network:        Outbound connections ONLY.
                    Never listens on any port.
    Specification:  docs/linux-agent-security-spec.md

The Network Agent handles all controller traffic. The Firewall
Helper treats everything from the Network Agent as untrusted: it
accepts only fixed-format, bounded IPC messages, verifies the
controller's signature on every ruleset, applies rulesets through
netlink, never executes programs, and touches no nftables table
other than inet surma. The spec defines the capability, seccomp,
Landlock and systemd requirements.

This describes the target. The code on main has the two services and
surma-host-id as programs, and their systemd units as files that no
package installs yet. They have run together by hand in two virtual
machines, with systemd 249 and 255 (ADR 0005, Virtual machine
results so far). Landlock and the services' seccomp filters are
missing. The programs must not be shipped before the steps of spec
§57 are done.

### 8.2 Responsibilities

    Network Agent:
    - Enroll with the controller using a bootstrap token and a
      locally generated key (Section 10.2).
    - Maintain a persistent outbound mTLS connection, the
      stream (Section 9).
    - Receive signed rulesets, check them, and pass their
      records to the helper unchanged.
    - Save the last committed ruleset for restore at boot.
    - Save the continuity value of each connection and show it
      at the next one (Section 10.8).
    - Connect to the helper, and connect again whenever the
      connection has ended.
    - Poll the helper's status and report the applied
      generation, errors, drift and restores, and whether the
      helper is there at all.
    - Renew its certificate before expiry.

    Firewall Helper:
    - Validate every IPC message independently.
    - Verify each ruleset's signature, host ID, generation and
      required features before committing it.
    - Apply each ruleset as one atomic netlink batch that
      replaces table inet surma.
    - Build the fixed preamble, self-preservation rules and
      default deny (Sections 4.2, 8.3).
    - Tell systemd it is ready once the host's starting state is
      settled, and after 30 seconds (configurable) in any case;
      it then reports an unprotected host as such (spec §4).
    - Keep the committed ruleset, and keep repairing the table,
      whether or not the Network Agent is running (spec §41).
    - Watch nftables change events and restore its table from
      memory once it knows that another tool deleted or
      changed it (spec §42).

### 8.3 Agent Self-Preservation

The agent must always be able to reach the controller. The helper
builds the rules that guarantee this into the fixed first part of
both base chains, before any layer is evaluated, including the
Platform layer:

    chain output {
        ...
        oif lo accept
        meta skuid "surma-agent" ip daddr { 10.46.10.5, 10.46.10.6 } tcp dport { 9443, 9444 } accept
        meta skuid "surma-agent" ip6 daddr { 2001:db8:46:10::5 } tcp dport { 9443, 9444 } accept
        jump platform_out
        ...
    }

    chain input {
        ...
        ct state established ip saddr { 10.46.10.5, 10.46.10.6 } tcp sport { 9443, 9444 } accept
        ct state established ip6 saddr { 2001:db8:46:10::5 } tcp sport { 9443, 9444 } accept
        jump platform_in
        ...
    }

The helper builds these as one rule per controller address and
port, without sets (Section 13.1, spec §25).

Properties:

    - No policy can override these rules, because they come
      before every layer in the same base chains. (A drop in
      another table on the host still can; Section 4.2.)
    - The output rules match only the Network Agent's own user,
      which the helper takes from the owner of the socket
      between the two services (spec §25), so they do not open the controller to other processes on the
      host. The input rules match only replies on connections
      the host opened.
    - Controller addresses and ports come from the local
      configuration, which the helper reads itself at its start
      (spec §9), never from the controller stream or the
      Network Agent. A compromised controller cannot redirect
      the exemption.
    - The same addresses feed the IPAddressAllow= list of
      surma-agent.service (spec §39).

If an HTTP proxy is configured (Section 25.1), the rules name the
proxy's address and port instead of the controller's, and the
IPAddressAllow= list, which knows no ports, the proxy's address. The
agent then never connects to the controller directly. A hijacked
Network Agent can reach through the proxy whatever the proxy allows,
and other services on the proxy's machine unless the host's policy
forbids it. The proxy should therefore allow Surma's hosts only the
controller's names and ports, and its machine should offer them no
other port (ADR 0007, D8).

### 8.4 Lifecycle

    1. ENROLLMENT (first start)
       Before the helper starts, surma-host-id creates the
       host's ID in /etc/surma/identity/host-id. It does so only
       if a token is in place, there is no ID yet and the host
       has not been enrolled (spec §9). The token is therefore
       placed before surma.target starts, or surma.target is
       restarted afterwards.
       The agent reads the bootstrap token from
       /etc/surma/bootstrap-token (provisioned by Ansible or
       placed manually, readable only by the Network Agent's
       user).
       If it has credentials, even expired ones, it does not
       enroll, whatever the token file says.
       Generates an ECDSA P-256 key pair (perhaps Ed25519
       instead; open, ADR 0007, D11) in /var/lib/surma/,
       once it has read the host ID, and saves it before the
       first request. Every further attempt uses the same key.
       The private key never leaves the host.
       Reads host-id and the token again before every attempt.
       Connects to the controller's enrollment port (TLS, no
       client certificate yet; the server certificate is
       validated against the pinned CA).
       Sends an EnrollRequest: token, CSR, host ID, hostname,
       reported addresses, OS, kernel and nftables versions.
       The controller:
           - validates the token (for one key, time-limited,
             optionally restricted to a source range). If its
             answer is lost, the agent asks again with the same
             token and key and gets the same certificate
             (Section 10.2);
           - checks that the token names this host. A token that
             names no host is accepted only if the controller
             checks the source address (below) and the host has
             never enrolled (Section 10.2);
           - checks the host ID: 16 bytes, not all zero, and not
             one that another host has or has had;
           - matches the host against the inventory (Netbox,
             or a record pre-created with surma-cli): the
             hostname must exist, the token's tenant and team
             must match the inventory record, and, by default,
             the connection's source address must be one of
             the host's addresses (disable where NAT sits
             between hosts and the controller; tokens must
             then name their host. For a host behind an HTTP
             proxy there is a token of its own kind, Section
             10.2);
           - records the host ID with the inventory record;
           - issues a certificate for the CSR (Section 10);
           - marks the token used, and revokes other unused
             tokens for this host;
           - sets a new installation to AUDIT mode; a host that
             only gets a new certificate keeps its mode. A
             change from ENFORCE to AUDIT raises an alert
             (Section 4.4);
           - resets the applied generation and digest, raises the
             desired generation to at least the present time in
             seconds since 1970, and creates the job that compiles
             its first ruleset (Section 10.2).
       The agent checks that the response and the certificate
       carry the host ID it sent, and saves key, certificate and
       chain as one file before it connects.
       Agent-reported addresses are informational only. Policy
       compilation, anti-spoofing and "self" always use
       inventory addresses.
       Re-enrolling an existing host (for example after a
       re-install) is allowed with a valid token that names
       the host. It replaces
       the host ID, revokes all earlier certificates of the host,
       ends its stream, resets its applied generation and digest,
       raises its desired generation as above, and is
       audit-logged (Section 10.5, which also says what to do on
       the host).
       If host-id is deleted on an enrolled host, no new one is
       created. The administrator restores it from the
       controller's record or enrolls the host again
       (spec §9).

    2. STARTUP (every start)
       The two services start independently. The Network Agent
       connects to the helper, asks for its status and, if the
       helper holds no ruleset yet, sends the saved one from
       /var/lib/surma/ruleset.bin, if there is one; the helper
       verifies it as it would any ruleset. It does the same,
       reading the file again, whenever it has connected to a
       restarted helper. A helper that already holds a ruleset
       is sent nothing.
       A mistake in the Network Agent's own file, agent.conf,
       does not prevent this: the agent then restores the rules
       but does not contact the controller until the file is
       corrected and the agent restarted (Section 25.1).
       If table inet surma is missing (the host rebooted) or was built by an older
       helper version, this restores it. If the table survived
       a service restart, the helper accepts only the ruleset
       its marker records, with the same generation and
       digest, and replaces the table with it unchanged; from
       then on it holds the ruleset in memory again, so it can
       restore the table after another tool deletes it and
       leave the failsafe (spec §19, §42). If that ruleset is
       rejected, the table stays as it is.
       The helper tells systemd it is ready once the host's
       starting state is settled: the table was already
       present, the restore committed, or the agent reported
       that there is nothing to restore. After 30 seconds
       (boot_wait_limit, Section 25.1) it does so in any case,
       logs that the host may be unprotected and reports it.
       surma-helper.service is ordered before
       network-pre.target, so network configuration waits for
       this (spec §4). It waits longer only if the helper hangs
       (45 seconds, or 15 seconds past a limit set above 30) or
       on the start that creates the host ID (up to 30 seconds
       more); the user accepted both (ADR 0005, U10).

    3. CONNECT
       Agent opens the mTLS stream (the agent is the TCP
       client), through the proxy if one is configured, and
       never directly instead. The controller validates the certificate
       against its CA and its validity in the handshake, and
       against its certificate table when the stream opens
       (Section 10.4).
       The continuity check follows (Sections 9.2, 10.8). A host
       that does not pass it is refused: it keeps its rules, gets
       no updates, and tries again about every 60 seconds.
       Agent sends AgentStatus with the active generation, the
       record format version and the supported feature bits.
       If the controller's desired generation is higher, it
       streams a ruleset. The active generation is 0 while the
       helper holds no committed ruleset, for example after a
       service restart whose reload was refused, so the
       controller then streams its ruleset too; committing it
       also ends a failsafe that survived the restart. What
       the controller does with the outcome (attribution,
       resend limits, recompile, alert, recovery) is specified
       in docs/controller-recovery-design.md.
       The agent connects to the controller also while the
       helper is missing, and reports that. The controller then
       sends no ruleset and shows the host's protection as
       unknown, until the helper is back. When the agent loses
       a helper it has reported as connected, it closes its
       stream and opens a new one.

    4. APPLY
       Agent receives a PolicySnapshot: the canonical ruleset
       and its signature (Section 9.3). The agent checks the
       header (host ID, generation greater than the active
       one, format version, required features), writes the
       ruleset and signature to
       /var/lib/surma/ruleset.bin.new, and passes the
       records to the helper without re-encoding them. The
       helper verifies everything again, including the
       signature, and commits the ruleset as one netlink
       batch (spec §19, §42).
       On success: the agent renames the file to ruleset.bin
       and reports the applied generation.
       On rejection: the agent reports the error; the previous
       ruleset stays active. The agent keeps the file until a
       ruleset at least as new is saved as ruleset.bin, because
       the cause may lie elsewhere and pass.
       If the connection to the helper ends before the answer,
       the agent finds out from the helper's next status
       whether the ruleset was committed; if the helper has
       restarted and holds none, the agent offers it the newer
       of the two files first. If that one is not accepted
       after a reboot, the older one is restored, and reported
       as such (spec §42, Reboots).
       Invalid input never makes the agent exit.

    5. HEARTBEAT
       The agent sends a keepalive every 15 seconds, which the
       controller answers. A side that has received nothing for
       45 seconds closes the connection (ADR 0007, D6, has the
       reasons for this figure).
       Every 60 seconds (configurable) the agent sends a
       Heartbeat with its active generation. The controller
       shows a host without a connection as disconnected at
       once, and marks it unreachable after 3 missed
       heartbeats.

    6. DRIFT AND SELF-HEALING
       The helper subscribes to nftables change events and
       receives one after every ruleset change in its network
       namespace. It does not listen while it applies a batch
       of its own; it reads the whole table right after each
       one instead. When an event or a clear read shows that
       table inet surma has been deleted or changed, for
       example by a restart of the distribution's
       nftables.service (which flushes the whole ruleset), the
       helper re-applies from memory, without waiting for the
       controller, the table its last batch built: the
       committed ruleset, or the failsafe table while the
       failsafe is active. While other tools keep committing,
       a read may not be clear; the helper then re-applies
       nothing without evidence and reports the host as not
       protected after a while (spec §42). It does all this
       whether or not the Network Agent is running. After a
       restart of its own it re-applies nothing until the reload, a
       commit or a FAILSAFE_ENTER has given it that target;
       until then it only detects and reports the change.
       The agent polls the helper's status every 30 seconds
       and reports drift, restores and base chains of other
       tables on Surma's hooks to the controller.
       Milestone 1a compares table presence and flags, the
       marker, the base chains' hooks, priorities and
       policies, and object counts. Milestone 1b adds a
       rule-by-rule comparison (spec §42).
       Hashing the text of nft list ruleset is not used: its
       output varies between nft versions and includes
       counters, handles and dynamic set elements.

    7. RECONNECTION
       Before each attempt the agent waits a random time between
       0 and a limit. The limit starts at 2 seconds and doubles
       up to 60 seconds (ADR 0007, D6). It starts again at 2
       seconds once a connection has lasted 60 seconds, and when
       the agent sees a link or route change, so an agent that
       started before the network was up connects promptly once
       it is. One that started before the clock was synchronized
       may refuse the controller's certificate until then, and
       connects at the latest about a minute after. During
       disconnection the
       last committed ruleset stays in effect. The agent closes a
       stream before it opens another. After a refusal it waits
       about 60 seconds (ADR 0006, D4).

    8. CERTIFICATE RENEWAL
       Certificates are valid for 30 days. With 10 days left,
       the agent generates a new key pair, sends a CSR on the
       authenticated stream, receives the new certificate, saves
       it with its key as one file, and reconnects with it. (TLS
       cannot replace a client certificate on an open
       connection.) Once the first stream with the new
       certificate has passed the continuity check, the
       controller revokes the previous one (Section 10.3).
       If a certificate expires anyway (host offline for
       weeks), or was revoked because the machine was restored
       from before its last renewal, the host needs a new
       certificate (Section 10.5; see also Open Question 16).
       The agent logs an error if its certificate has expired by
       its own clock; the controller raises an alert when it is
       presented (Section 10.4).

### 8.5 Failsafe

    - Default: fail-static. If the controller is unreachable,
      the host keeps enforcing the last committed ruleset
      indefinitely. The rules stay in the kernel even if the
      agent stops, and are restored from the saved ruleset
      after a reboot.

    - Optional: after failsafe_timeout without controller
      contact (default 0 = disabled), the agent asks the
      helper to enter the failsafe (FAILSAFE_ENTER, spec §19).
      Not if agent.conf, which holds this setting, is missing
      or faulty: the failsafe is then off (Section 25.1).
      The helper rebuilds table inet surma in one atomic
      batch (spec §42), with the layer chains replaced by a
      minimal policy:
        * preamble and self-preservation, rebuilt identically
          (as the current helper version's if an older one
          built the table)
        * allow SSH from the management network
        * default deny, always built as in ENFORCE: in AUDIT
          mode too, it drops instead of logging and accepting
      The timer starts again with every TLS handshake in which
      the agent has authenticated the controller, whatever the
      controller then answers, and also if it then rejects the
      agent's certificate. It does not run while a stream is
      alive. A host that the controller refuses (Section 10.8)
      therefore does not enter the failsafe.
      The agent leaves the failsafe when the controller has
      accepted it, that is, when it receives a ContinuityIssue:
      the helper then re-applies the committed ruleset
      (FAILSAFE_LEAVE). A refusal does not end it (ADR 0006,
      D12).

    - The failsafe policy comes from local configuration
      installed with the agent (Section 25.3), which only the
      helper reads, at its start. Neither the controller nor
      the Network Agent can change it.

    - The failsafe touches only table inet surma. It never
      flushes the host's whole ruleset, which would delete
      Docker, Kubernetes and libvirt rules.

    - Enabling it trades availability for containment: anyone
      who can block the host's path to the controller for
      failsafe_timeout can force the host into the failsafe
      policy and cut its application traffic. Leave it
      disabled unless that trade is wanted.

### 8.6 Observability

    - The agent has no listener, so there is nothing to
      scrape. Its metrics are pushed in AgentStatus: applied
      generation, restores from memory, drift, rejected
      rulesets, IPC and stream errors, whether the helper is
      connected, and connection-tracking table usage.
    - On the host, systemctl status surma-helper shows a short
      text: whether the host is protected and whether the
      Network Agent is connected (spec §4). The Network Agent
      has no such text; its log is in the journal. There are
      no status files.
    - The controller exports Prometheus metrics: connected
      agents, hosts pending a generation, compile latency,
      heartbeat lag.
    - Denied packets are logged to the kernel log with the
      prefixes SURMA-DENIED, SURMA-WOULD-DROP and
      SURMA-<layer>-<rule id>. In Milestone 1a, collecting them
      is left to the host's own log pipeline (journald).
    - Every managed host now tracks connections. If the
      connection-tracking table fills up (nf_conntrack_max),
      new connections are dropped. The agent reports its
      usage, and deployment guidance sets nf_conntrack_max
      for busy hosts.


## 9. Agent-Controller Protocol

### 9.1 Transport

    Protocol:   own framed messages over TLS 1.3 (ADR 0007)
    Direction:  Agent initiates ALL connections outbound.
                Controller NEVER connects to agents.
    Ports:      9443  agent stream, mTLS required
                9444  enrollment, TLS without client
                      certificate
    Contract:   docs/agent-protocol.md (to be written: ADR
                0007, step 1), with test messages shared by
                the Go controller and the Rust agents.
    Versions:   agreed by ALPN: surma-stream/1 and
                surma-enroll/1. Both sides close the
                connection if no expected name was agreed.
    Proxy:      optional HTTP proxy, reached with CONNECT,
                without login (below).

The user decided on this protocol instead of gRPC, with fixed
message formats, under five conditions (ADR 0007, U1 to U3):
certificates before anything else, fixed limits checked before
memory is reserved, a test for each published gRPC or HTTP/2 fault
that could apply, continuous fuzzing and shared test messages, and an
audit before the release that answers whether it is at least as secure
as gRPC. None of it is written yet.

Every message has a header of 8 bytes: its type, three zero bytes and
the length of its payload. The receiver checks the type and the length
against fixed limits before it reserves memory. Anything unexpected
closes the connection.

Enrollment has its own listener because Go's TLS client
authentication setting applies to a whole listener. On a shared
port, the listener would have to accept connections without a
client certificate, and the code for the stream would have to check
for a verified certificate itself, which is an easy check to forget.
A separate port can also be rate-limited and firewalled
independently, for example opened only to provisioning networks.

Stream settings:

    - Keepalive every 15 seconds; a side that has received
      nothing for 45 seconds closes the connection.
    - The stream port requires TLS 1.3 and issues no session
      tickets, so every connection presents its certificate. It
      refuses clients without a certificate that is signed by
      the controller's CA and within its validity (Go's
      RequireAndVerifyClientCert); what only the database knows
      is checked when the stream opens (Section 10.4).
    - A TLS handshake that is not complete 10 seconds after the
      connection was accepted ends it. One connection is one
      stream: this document says "stream" for a connection to the
      stream port.
    - Every message type has a maximum size. The largest is a
      ruleset, 863,350 bytes with its signature; all others are at
      most 16 KiB. Time limits and the numbers of handshakes and
      connections are in ADR 0007, D5 and D6.
    - Load balancers in front of the controller work at layer
      4 only, because TLS must end at the controller, which
      checks the agent's certificate (Open Question 15).

HTTP proxies. In a closed network, an HTTP proxy can be the only way
out. If one is configured (Section 25.1), the agent asks it with
CONNECT for a tunnel to the controller, and TLS runs through the
tunnel with the same checks as without a proxy (ADR 0007, D8, D9):

    - The proxy is given as an address and a port. Login at the
      proxy is not supported (the user's decision, ADR 0007, U4).
    - The agent never falls back to a direct connection.
    - A proxy that opens TLS cannot work: the agent refuses its
      certificate. The controller's names must be exempt there.
    - Many proxies allow port 443 only. Both ports can then be 443,
      with a second name and address of the controller for
      enrollment (enrollment_endpoint, Section 25.1).
    - The controller sees the proxy's address instead of the
      host's (Section 10.2).

There is no HTTPS long-polling fallback. It would double the
protocol surface to secure and test.

### 9.2 Connection Model

    Agent (TCP client)                Controller (TCP server)
        │                                        │
        │   TLS handshake ─────────────────────► │
        │   (agent presents client certificate;  │
        │    controller checks CA and validity)  │
        │   (agent validates controller cert     │
        │    against pinned CA)                  │
        │                                        │
        │   (both check the agreed version;      │
        │    controller checks its certificate   │
        │    table)                              │
        │                                        │
        │◄────────────────────── ContinuityQuery │
        │   ContinuityShow (value 7) ──────────► │
        │◄──────────── ContinuityIssue (value 8) │
        │   (agent saves value 8)                │
        │   ContinuityResult (8, stored) ──────► │
        │                                        │
        │   AgentStatus (active gen 41) ───────► │
        │◄────────────── PolicySnapshot (gen 42) │
        │   AgentStatus (applied gen 42) ──────► │
        │                                        │
        │   ... stream held open ...             │
        │                                        │
        │   (policy change triggers push)        │
        │◄────────────── PolicySnapshot (gen 43) │
        │   AgentStatus (applied gen 43) ──────► │
        │                                        │
        │   Keepalive (every 15 s) ───────────►  │
        │◄───────────────────── KeepaliveAck     │
        │   Heartbeat (every 60 s) ───────────►  │
        │                                        │

    The agent NEVER listens on any port.
    The controller CANNOT reach the agent except by
    responding on the agent-initiated stream.

The first four messages are the continuity check (Section 10.8).
Until it has ended, neither side sends anything else.

Rulesets are complete: every ruleset carries all layers for the
host. A lost or reordered message can never leave a host with a
mix of old and new layers, and the agent needs no merge logic.
Rulesets are small (typically kilobytes); delta encoding can be
added later if measurements justify it.

### 9.3 Message Types

The content of each message. The exact bytes will be in
docs/agent-protocol.md; ADR 0007, D4 has the maximum sizes.

    Enrollment (one request and one answer on the enrollment port):

    EnrollRequest (agent → controller):
        bootstrap_token     string
        csr                 bytes (PKCS#10, DER)
        hostname            string
        fqdn                string
        reported_addresses  []bytes (informational only)
        os_info             string
        kernel_version      string
        nftables_version    string
        agent_version       string
        host_id             bytes (16; created on the host)

    EnrollResponse (controller → agent):
        host_id             bytes (16; the one from the request)
        certificate         bytes (DER)
        ca_chain            []bytes (DER)
        expires_at          timestamp of the certificate (new,
                            the architect's proposal: ADR 0007, D4)

    Errors, on both ports (ADR 0006, D4; ADR 0007, D4), after which
    the controller closes the connection:

    RetryLater (controller → agent):
        (no fields; "try again later")

    Refused (controller → agent; every refusal):
        reference           8 bytes, under which the audit log has
                            the reason

    Stream (messages in both directions on the stream port, mTLS):

    ContinuityQuery (controller → agent; first on every stream):
        (no fields)

    ContinuityShow (agent → controller):
        state               HELD | ABSENT | UNUSABLE
        counter             uint64
        value               bytes (32; secret)

    ContinuityIssue (controller → agent):
        counter             uint64
        value               bytes (32; secret)

    ContinuityResult (agent → controller):
        counter             uint64
        stored              bool

    PolicySnapshot (controller → agent):
        ruleset             bytes   canonical ruleset (below)
        signature           bytes   Ed25519, 64 bytes
        compiled_at         timestamp

    AgentStatus (agent → controller):
        active_generation   uint64
        table_state         PRESENT | ABSENT | SCHEMA_OUTDATED
        host_protected      bool
        enforcement_mode    ENFORCE | AUDIT
        failsafe_active     bool
        restore_count       uint32
        drift               bool, with a bounded summary
        foreign_base_chains uint32
        format_version      uint32
        supported_features  uint64
        limits              max sets, set elements, rules, ICMP types in lists
        errors              []Error (bounded)
        conntrack_usage     entries, maximum
        agent_version       string
        nftables_version    string
        kernel_version      string
        uptime              uint64
        helper_state        CONNECTED | NOT_CONNECTED |
                            VERSION_MISMATCH
        active_ruleset_digest bytes (32, or empty)

    What a status says about the helper is current only while
    helper_state is CONNECTED. Otherwise the controller treats the
    host's protection as unknown and sends no ruleset. The field
    always has one of the three values; a status with any other is
    malformed and closes the connection.

    A host is compliant only if both the active generation and the
    digest are those of the desired ruleset. A higher generation
    than the desired one, or the same with another digest, raises
    an alert: the controller's database was set back (Section
    10.9), or the report is false.

    Heartbeat (agent → controller):
        timestamp           int64
        active_generation   uint64

    Keepalive (agent → controller), KeepaliveAck (controller →
    agent):
        (no fields)

    Ping (controller → agent), Pong (agent → controller), to ask at
    a chosen moment whether the host is reachable (Section 16.2):
        nonce               uint64
        active_generation   uint64 (Pong only)

    CertRenewalRequest (agent → controller):
        csr                 bytes (PKCS#10, DER)

    CertRenewalResponse (controller → agent):
        certificate         bytes (DER); empty: declined for now
        ca_chain            []bytes (DER)
        expires_at          timestamp of the certificate (new, as
                            above)
        retry_after_seconds uint32 (if declined)

The canonical ruleset. The ruleset has a format of its own, which
does not depend on the version of the protocol that carries it.
It is the exact byte sequence the helper verifies and applies,
defined in spec §19 and §20:

    RulesetHeader   format version, required feature bits,
                    host ID, generation, enforcement mode,
                    signing key ID, record counts
    SetDecl*        address sets, with names
    SetElement*     one prefix each
    RuleRecord*     ordered rules, with layer, direction,
                    action, protocol, matches, ports, ICMP
                    types, rule ID and label

This is deliberate:

    - The controller signs exactly the bytes the helper
      verifies. Nothing is re-encoded between them.
    - Many formats let a decoder skip fields it does not know.
      For firewall rules that is dangerous: a new match
      condition (for example an interface) dropped by an older
      agent turns a narrow rule into a broad one. Fixed-format
      records skip nothing. New match conditions come
      with a new format version or a required feature bit, and
      an agent that does not implement it rejects the whole
      ruleset and reports it (fail closed).
    - The saved copy on disk uses the same bytes and signature.

The controller never sends a ruleset that needs features the
agent has not reported; it marks the host pending instead.
Feature bits and record space are reserved for interface-scoped
matches, TCP flags and conntrack marks (Open Question 17).

The other messages have fixed formats too. A change of any of them,
also a new type or field, is a new version of the protocol with a new
ALPN name, and nothing unknown is ever skipped. The controller is
updated first and speaks every version that a host still uses, so old
agents keep running (ADR 0007, D3). Anything that changes enforcement
goes in the ruleset.

Stream messages carry no host_id. The controller takes the host's
identity from the client certificate, never from message content.

The preamble, the self-preservation rules and the default deny
(Layer 3) are not part of the ruleset. They are fixed in the
helper, so a compromised controller cannot remove them.


## 10. Controller Certificate Authority

### 10.1 Architecture

    ┌──────────────────────────────────────────────┐
    │              Controller CA                    │
    │                                              │
    │  Root CA (offline or HSM-backed, signs       │
    │  the issuing CA only; pinned by agents)      │
    │      │                                       │
    │      └── Issuing CA (online, in controller)  │
    │              │                               │
    │              ├── Controller server cert       │
    │              │   CN: surma.example.com        │
    │              │   SAN: DNS + IP               │
    │              │   EKU: serverAuth only        │
    │              │                               │
    │              └── Agent client certs           │
    │                  Key: generated on the host  │
    │                  CN: <host UUID>             │
    │                  SAN: urn:uuid:<host UUID>   │
    │                  No DNS or IP SAN            │
    │                  EKU: clientAuth only        │
    │                  Lifetime: 30 days           │
    │                  Renewed at 10 days left     │
    │                                              │
    └──────────────────────────────────────────────┘

Rules:

    - Extended key usages are mandatory. One issuing CA signs
      both server and agent certificates, and some TLS
      libraries accept a certificate without an EKU for either
      purpose. An agent certificate must never be usable as a
      server certificate.
    - The host UUID in an agent certificate is the host ID that
      was created on the host (hosts.agent_host_id, Section
      20.1), the same as in the ruleset header. It is not the
      key of the inventory record, hosts.id.
    - Agent certificates carry no DNS name. The hostname is
      kept in the database only. (X.509 also limits the CN to
      64 characters, which long FQDNs exceed.)
    - Serial numbers are 128-bit random values; the
      certificate table is keyed on them.
    - The validity of a certificate begins 5 minutes before it
      is issued, for hosts whose clock is slightly slow.
    - Agents verify the controller's hostname against the
      server certificate's DNS SAN. The CN is ignored.

### 10.2 Enrollment Flow

    1. An admin creates a bootstrap token:
       surma-cli token create --tenant research --team genomics \
           --host web01.example.com
       → 256 random bits, written as 64 lower-case hexadecimal
         digits; valid for 24 hours unless given otherwise, at
         most 7 days; only its hash is stored.
       The token names its host. --host may be omitted only
       where the controller checks the source address (step 4);
       otherwise the controller refuses to create the token. A
       token without a host works only for a host that has never
       enrolled. For a host that was enrolled before, the answer
       shows its mode and the end of its audit period (Section
       10.5).

    2. The token is provisioned to the host out of band
       (Ansible or manual placement) in
       /etc/surma/bootstrap-token, before surma.target starts.

    3. surma-host-id creates the host ID (spec §9). The agent
       reads it, generates its key pair locally, saves the key
       in /var/lib/surma/enroll-key.pem, syncs the file and the
       directory, and only then connects to the enrollment port
       (TLS only; the agent has no certificate yet). While it has
       a key but no certificate, it uses that key for every
       attempt.

    4. The controller validates:
       - The token is known, unexpired, not revoked, and unused
         (or used by this very key; see below).
       - The host is not decommissioned (Section 10.4).
       - The token names this host. If it names none, the
         source address must have been checked (below), and, if
         the token is unused, the host must never have enrolled
         (hosts.agent_host_id is NULL, checked on the locked
         row).
       - The host ID in the request is 16 bytes, not all zero,
         and has never belonged to another host.
       - The hostname exists in the inventory (Netbox, or a
         record pre-created with surma-cli before Netbox sync
         exists).
       - The token's tenant and team match the inventory
         record. Otherwise enrollment is rejected.
       - By default, the connection's source address is one
         of the host's inventory addresses.
       - (Optional) The source address is within an expected
         range.
       Behind an HTTP proxy the controller sees the proxy's
       address. For such a host the token is created with
       --via-proxy, which requires --host. It is accepted only
       from an address in the controller's list of proxies (empty
       by default), and there without the check of the source
       address. From a listed address no other token is accepted,
       also where that check is switched off. A proxy that is not
       listed looks like any other address (ADR 0007, D9).

    5. The controller signs the agent's CSR with the issuing
       CA (Section 10.1). Only the public key in the CSR is
       used; the controller never sees the private key.

    6. In one database transaction, the controller stores the
       host ID, the certificate and its CA chain, marks the
       token used, revokes the host's other unused tokens and
       earlier certificates, clears its continuity value
       (Section 10.8), sets a new installation to AUDIT mode,
       with an alert if the host was in ENFORCE (Section 4.4),
       resets the applied generation and digest,
       raises the desired generation to at least the present time
       in seconds since 1970 (ADR 0006, D21) and creates the
       compile job for its first ruleset. It locks the host's
       row and then the token's, as every transaction does, so
       that simultaneous requests are handled one after the
       other. Then it returns the host ID, the certificate and
       the CA chain.

    7. The agent checks that the certificate carries its host
       ID and its public key, deletes a continuity value left
       from before, stores key, certificate and chain together as
       /var/lib/surma/credentials.pem, syncs the file and the
       directory, deletes enroll-key.pem, and connects to the
       stream port with mTLS.

    8. At the start of the first authenticated stream, after the
       TLS handshake, the controller records the first use of
       the certificate (first_used_at). From then on the token
       is closed.

A token gives one certificate to one key. If a request does not
reach the controller, or its answer is lost, the agent tries again
with the same token and key, with the usual backoff. The controller
then repeats its answer, byte for byte, if (ADR 0006, D1)

    - the token is neither expired nor revoked, and was used for
      this host;
    - the host is not decommissioned, and the host ID is the one
      in the certificate and the host's present one;
    - the public key in the CSR is the certificate's;
    - the checks of step 4 pass again;
    - the certificate is neither revoked nor expired, and has
      never been used.

It refuses every other request with a used token. Nothing makes a
used token unused, and no second key is ever accepted. A used token
that arrives with another key or host ID, or more than 2 minutes after
the certificate's first use, raises an alert: somebody else may have
the token, or a copy of the machine. A host whose token has expired in
the meantime needs a new one, and nothing else (Section 10.5).

Every first issue, every repeat, and every refusal of a token the
controller knows is audited. The agent is told only "try again
later" or "refused", with a reference number (ADR 0006, D4, D5).
Operators can list the hosts whose certificate was issued more than
10 minutes ago and never used.

Whatever placed the token, as root, removes it once the host is
connected or /var/lib/surma/credentials.pem exists, and not earlier.
The agent cannot: /etc/surma belongs to root.

The drawback: a virtual machine copied after its key exists and
before the first use can fetch the certificate as well. It is
noticed when it connects (Section 10.8), or when it asks after the
first use.

Because of the checks in step 4, a leaked token alone does not let an
attacker enroll as an arbitrary host: the identity must match the
inventory, and the addresses used for policy and anti-spoofing come
from the inventory, not from the agent. A token created with
--via-proxy can be used by anyone behind a listed proxy, but only for
the host it names.

Why the token must name its host where the source address is not
checked (the user's decision of 2026-12-23, ADR 0005 U7): the
hostname in the request is only a claim. An attacker with an unused
token of the same tenant and team could otherwise enroll under
another host's name and receive that host's policy, signed for the
attacker's own host ID.

Why it must always name a host that was enrolled before (ADR 0006, D2):
an enrollment revokes the other tokens that name the host, but cannot
revoke those that name none. A hijacked Network Agent with two of them
could enroll with a made-up host ID and then with the real one, and
so put its host into AUDIT without an administrator.

### 10.3 Renewal

    1. With 10 days of validity left, the agent generates a
       new key pair.
    2. It sends a CertRenewalRequest with the CSR on the
       existing mTLS stream.
    3. The controller locks the host's row and checks that
       - this stream is still the host's (hosts.stream_id), its
         certificate is neither revoked nor expired and carries
         the host's present host ID, and the host is not
         decommissioned. Otherwise it closes the stream;
       - its continuity value is confirmed (Section 10.8), and
         the host got no other certificate in the last 10
         minutes. Otherwise it declines: the stream stays open,
         and the answer says when the agent may ask again.
       It then issues a new certificate (new serial, new
       expiry), and revokes an earlier renewed one that was
       never used.
    4. The agent writes key, certificate and chain to one file,
       credentials.new.pem, syncs it and the directory, and
       reconnects with them. TLS cannot swap a client
       certificate on an open connection; a reconnect is
       cheap.
    5. When the new stream has passed the continuity check, the
       controller revokes the previous certificate.
    6. When the ContinuityQuery arrives on the new stream, the
       agent renames the file to credentials.pem, which replaces
       the old key and certificate in one step. Only this message
       proves that the controller has accepted the certificate:
       not the end of the agent's own TLS handshake, not Refused
       and not RetryLater. Until then it keeps the old ones, and
       uses them if the controller answers the new certificate
       with Refused (ADR 0006, D15).

A host has one stream. Every action on it that changes something
for the host, or gives it something, checks in the same transaction
or query that it is still the host's stream (ADR 0006, D15, D16).

### 10.4 Revocation

    1. An admin decommissions a host:
       surma-cli host decommission <host_id>
    2. The controller locks the host's row, records the time
       (decommissioned_at), marks the host's certificates
       revoked in agent_certificates, and revokes its unused
       tokens.
    3. In the same transaction it clears the host's stream_id.
       The active stream can do nothing from then on, whichever
       controller instance holds it, and is closed within 10
       seconds at the latest.
    4. When a stream opens, before it reads any message, the
       controller looks up the certificate serial in
       agent_certificates. It refuses unknown and revoked
       certificates, those with an earlier host ID, and those of
       decommissioned hosts. If the database does not answer, the
       stream ends with "try again later".
       This is not done in the TLS handshake, because only
       afterwards has the client proved that it has the key. The
       handshake checks the key, the CA, the usage and the
       validity (ADR 0006, D3).
       An expired certificate thus fails the handshake. It can be
       that of the original, whose copy has renewed. If it was
       signed by the issuing CA and is the same, byte for byte,
       as one in agent_certificates, the controller raises one
       alert for its host, marked as unproven. It opens no case,
       and the connection is closed in any event. If more come
       than are looked up (ten per second), an alert says so.
       The controller is the only party that verifies agent
       certificates, so no CRL or OCSP responder needs to be
       published.
    5. The 30-day lifetime limits how long a stolen
       certificate stays usable if the lookup is ever
       misconfigured or bypassed. The expiry is checked from the
       certificate itself, without the database.

A decommissioned host cannot enroll, and no token is created for it.
A platform administrator can reactivate it, which is audited:

    surma-cli host reactivate <host_id>

This changes nothing else. The host then needs a token that names it.

### 10.5 Re-enrollment

A host that is re-installed, or has lost its key, enrolls again
with a new bootstrap token, which must name the host (Section 10.2).
The controller matches it to the
existing host record, replaces its host ID, revokes all of the
host's earlier certificates and other tokens, ends its stream on
whichever controller instance holds it, clears its continuity value,
resets its applied generation and digest, raises its desired generation
to at least the present time in seconds since 1970, creates the job that
compiles its ruleset for the present host ID, and writes an audit log
entry. A ruleset signed for an earlier host ID is never sent again. The
host keeps its inventory key (hosts.id) and everything that refers to
it. A re-installed host creates a new host ID; the old one is never
given to another host.

The host ID also decides the mode (Section 4.4; ADR 0006, D20). With a
new one, the host is a new installation and goes to AUDIT with a new
audit period; if it was in ENFORCE, this raises an alert. With the one
the controller has for it, it keeps its mode and its audit period. A re-installed host that was given its old host ID
therefore enforces at once; put it into AUDIT before it enrolls if it
needs a trial. The same holds if a copy had the host's place during the
audit period: the period has run, and the original may never have had a
trial. The controller therefore shows the mode when a token is created
for the host and when a case is resolved. If somebody else has enrolled
in the host's place with a new host ID, the genuine host counts as a new
installation afterwards; find out why, and end its audit period by hand
if it was enforcing.

What to do on the host depends on the case (ADR 0006, D18):

    NEW TOKEN: it never got its certificate
        Replace /etc/surma/bootstrap-token. No restart. The
        agent keeps its host ID and key.

    NEW CERTIFICATE: its certificate is expired, revoked or
    unknown to the controller, or its key may be in someone
    else's hands, and it is still the same installation. For
    example: offline for weeks, or restored from before its last
    renewal
        1. Place a new token.
        2. Stop surma-agent.
        3. Delete credentials.pem, credentials.new.pem and
           enroll-key.pem in /var/lib/surma, as far as they
           exist. The agent then makes a new key.
        4. Start surma-agent.
        The host ID, the saved ruleset and the mode stay. The
        helper keeps running and the rules stay in force.

    FULL RESET: a copy that becomes a host of its own (never the
    original), or a host whose host ID cannot be restored
        1. Stop surma.target.
        2. Delete /etc/surma/identity/host-id and the contents
           of /var/lib/surma.
        3. Place a new token.
        4. Reboot, or delete table inet surma and start
           surma.target. The old table's marker would otherwise
           make the helper refuse a lower generation.
        The host has none of Surma's rules until it has
        enrolled, and then starts in AUDIT. Do this for a copy
        while it has no network.

An agent with credentials never enrolls, even if they have expired, so
placing a token is not enough in the second case.

### 10.6 Ruleset Signing Key

    - An Ed25519 key pair held by the controller, in a KMS or
      HSM where available, otherwise encrypted at rest. The
      controller signs every host ruleset (spec §19).
    - Public keys are installed on every host in
      /etc/surma/ruleset-keys/ at provisioning time (root-owned,
      readable by the Firewall Helper only). The key ID in the ruleset header
      selects the key; up to two keys are active during a
      rotation.
    - Rotation: install the new public key on the fleet (for
      example with Ansible), switch signing to it, then remove
      the old key.
    - It protects against a compromised Network Agent, tampering
      with the saved ruleset on disk, and corruption in transit.
      It does not protect against a compromised controller,
      which holds the key (Section 22.4, Open Question 14).

### 10.7 Implementation Options

    Built-in:   Go crypto/x509. The controller IS the CA.
                Simplest for a self-contained system.
                Recommended for the initial implementation.

    step-ca:    Smallstep CA. Lightweight, production-grade,
                ACME support. Good if the CA needs to serve
                other systems beyond Surma.

    Vault PKI:  HashiCorp Vault PKI secrets engine. If Vault
                is already deployed in the environment.

### 10.8 Detecting Copies of a Host

A copy of an enrolled virtual machine has its key, certificate and
host ID. ADR 0006, D7 to D14, defines how the controller notices it.
In short:

    - On every stream the controller gives the host a new
      continuity value: a counter and 32 random bytes. The host
      saves it and shows it on its next stream. The controller
      keeps only a hash of the current value, and of the new one
      until the host has confirmed that it is saved.
    - A machine and its copy have the same value at first. The
      first to connect gets a new one. The other shows the old
      one, and is refused.
    - A single host is never refused because of a crash or a lost
      message: until it confirms the new value, both are
      accepted. A disk or a database that loses what it reported
      as saved is the exception.
    - A refused machine keeps its rules, and restores them at
      boot. It gets no updates, urgent ones included, and no
      renewal. It cannot disturb the stream of the other one.
    - A machine that comes with a revoked or unknown certificate
      of the host is refused and recorded in the same way. This
      is how a copy that has renewed is noticed. If the
      certificate has expired, there is only an alert (Section
      10.4).
    - There is one open case per host. While it is open, the
      controller shows the host's protection as unknown. A case
      with evidence of two machines has an alert of its own; all
      others share one.
    - A platform administrator decides first which machine is the
      original, and then: accepts what the refused machine showed
      (it was restored, or it is the original), closes the case
      as a copy, or gives the genuine machine a new certificate
      (Section 10.5). Accepting takes effect at once and
      disconnects the other machine, but does not lock it out: if
      it has kept the accepted value, it can take the place
      again. Accept only if the other machine is known to be off;
      otherwise the genuine one needs a new certificate. The
      protection is shown as unknown until the accepted machine
      has reported. The case shows the host's mode: the other
      machine may have used up the audit period, so the host may
      have to be put into AUDIT first (Section 10.5).
    - Closing a case as a copy settles its revoked certificates:
      they open no more cases. The original may have the same
      one, so a settled certificate that is refused more than an
      hour later raises an alert, and settling can be undone.
    - Many cases after one event can be accepted together, given
      the time when it was over. The controller leaves out those
      with evidence of two machines, and those for which any
      machine was accepted or heard since that time.
    - A host whose saved value is lost is refused as well, until
      it is accepted. A host that cannot save a new value, for
      example with a full disk, is served but gets no new
      certificate, with an alert.

What it does not do:

    - It does not prevent a copy. It notices one once both have
      connected.
    - It cannot tell which machine is the original. If the copy
      connects first, the copy is served and the original is
      refused, until an administrator acts.
    - It does not notice a copy that never connects, one whose
      original never comes back, or someone who controls the
      hypervisor and keeps copying the value.

### 10.9 Restoring the Controller's Database

A restored database is older than the hosts. The policy lacks the
latest changes, emergency blocks among them. Used tokens are unused
again, revoked certificates are valid, newer ones are unknown,
generations are too low, and hosts show newer continuity values than
the controller expects. The procedure is in ADR 0006, D17:

    1. Stop every controller instance, and only then restore the
       database. Start one instance in maintenance mode, and the
       others after it: the agent ports stay closed, and nothing
       is compiled or deployed, on hosts or network devices.
       Starting the mode (not an ordinary restart, or an instance
       that finds it in the database) deletes the
       confirmation of step 4 and the record of step 5 that the
       backup may hold from an earlier restore.
    2. Revoke every token.
    3. Apply again, from the controller's own log, what happened
       to hosts, certificates, continuity values and generations
       since the backup. By hand, a host whose certificate has
       changed since is decommissioned and reactivated, which
       revokes its certificates, and gets a new one in step 8.
    4. Make the policy changes since the backup again, or review
       the whole policy. A platform administrator confirms that
       the policy is the intended one. The controller does not go
       on without this.
    5. Raise every host's generation to the highest of its own,
       the highest in the log, and the present time in seconds
       since 1970. This creates a compile job for every host.
    6. End maintenance mode, which lets the jobs run and opens
       the ports, and wait 15 minutes.
    7. Accept the hosts that show a newer value, together, with
       the time of step 6 (Section 10.8). Decide those that are
       left out one by one.
    8. Give a new certificate (Section 10.5) to the hosts whose
       certificate is unknown.

An instance left running between the restore and the start of the
maintenance mode works with the old data: it accepts old tokens and
revoked certificates, issues certificates, and compiles, signs and sends
the old policy. If this has happened, stop every instance, restore the
same backup again and begin with step 1. While the mode is on, every
instance finds it in the database at each action and within 10 seconds
at the latest (Section 7.7).

The commands that read the log back in (step 3) and accept many hosts
at once (step 7) are built after Milestone 1a, but are required before a
large rollout (Section 23.1). Until then these steps are done by hand,
host by host.

The hosts keep enforcing their rules throughout. The controller SHALL
write its own log outside the database, without secrets: every change
to policy, objects, modes and audit periods with its content; every
certificate with its first use and revocation; every enrollment,
decommissioning, reactivation and revoked token; the generation and
digest of every host ruleset; and the hash of every confirmed or
accepted continuity value.

A failover to a replica that has lost commits is a small restore. An
automatic failover SHALL be made only to a synchronous replica (Open
Question 15); after any other, the procedure applies.


## 11. Policy Compiler

### 11.1 Architecture

    ┌─────────────────────────────────────────────────┐
    │              Policy Compiler                     │
    │                                                  │
    │  ┌──────────────────────────────────────────┐    │
    │  │        Frontend (shared)                 │    │
    │  │  - Resolve objects to IPs/ports          │    │
    │  │  - Resolve host groups to IP sets        │    │
    │  │  - Merge layers into unified rule list   │    │
    │  │  - Resolve enforcement chain (topology)  │    │
    │  └──────────────┬───────────────────────────┘    │
    │                 │                                 │
    │       ┌─────────┼──────────┐                     │
    │       ▼         ▼          ▼                     │
    │  ┌────────┐ ┌────────┐ ┌────────┐               │
    │  │nftables│ │ JunOS  │ │ JunOS  │               │
    │  │backend │ │switch  │ │router  │               │
    │  │(host)  │ │backend │ │backend │               │
    │  └────────┘ └────────┘ └────────┘               │
    │                                                  │
    │  Future backends:                                │
    │  WFP (Windows), EOS (Arista), IOS-XR (Cisco)    │
    │                                                  │
    └─────────────────────────────────────────────────┘

### 11.2 Compilation Flow

    Input: host_id (hosts.id, the inventory key). The ruleset
    header carries hosts.agent_host_id instead (spec §19). A host
    that has not enrolled has none, and no ruleset is signed for
    it.

    Step 1: Resolve host identity
        → tenant, team, IP addresses (from Netbox via the
          Surma DB; never from what the agent reports)

    Step 2: Gather policies
        → L0 (platform-wide)
        → L1 (filtered to this host's tenant)
        → L2 (filtered to this host's team)

    Step 3: Resolve all referenced objects
        → AddressObjects/Groups → concrete IPs and prefixes
        → ServiceObjects/Groups → concrete protocols and ports
        → HostGroups → sets of IPs

    Step 4: Resolve enforcement chain
        → Query topology service for host's physical path
        → Determine available enforcement points

    Step 5: Compile for EP0 (host)
        → host backend
        → Merge overlapping and adjacent prefixes in each
          address set (the kernel rejects overlapping
          intervals in one set)
        → Output: canonical ruleset (address sets and ordered
          rules for L0-L2; Section 9.3), signed, with a new
          generation. L3 is fixed in the agent and not
          compiled.

    Step 6: Compile for EP1 (router) — if available
        → Gather ALL managed hosts behind this router interface
        → Aggregate and deduplicate rules per host
        → Exclude intra-subnet rules
        → Generate reverse rules for stateless filtering
          (Section 6.7)
        → Identify router vendor/model (Netbox or config)
        → Select backend (junos_router, future: ios_xr)
        → Output: interface filter configuration
        → Track TCAM/ACL entry count

    Step 7: Compile for EP2 (switch) — if available
        → Identify switch vendor/model
        → Select backend (junos_switch, future: eos)
        → Translate rules with direction inversion
        → Resolve "self" to host's IP(s)
        → Generate reverse rules (Section 6.7)
        → Add anti-spoofing (IP Source Guard bindings, or
          ingress terms where unsupported)
        → Output: port filter (shared by policy hash) and
          port binding
        → Physical hosts only (Section 18)

    Step 8: Allocate the host's next generation in the same
            transaction (UPDATE hosts SET desired_generation =
            desired_generation + 1 ... RETURNING), sign the
            host ruleset, hash all outputs, and store them in
            compiled_policies. Generations are never reused.

### 11.3 Compilation Dependency Graph

    Object change
        │
        ▼
    Affected policies (by reference)
        │
        ▼
    Affected hosts (by policy target)
        │
        ├──► EP0: per-host nftables          (1:1)
        ├──► EP1: per-router-interface filter (N:1, aggregated)
        └──► EP2: per-switch-port ACL        (1:1)

The N:1 relationship at the router means a change to ANY host
on a subnet triggers recompilation of the ENTIRE router
interface filter for that subnet. The compiler tracks this:

    router_interface_hosts
        router_device_id    UUID
        interface_name      VARCHAR
        host_id             UUID
        PRIMARY KEY (router_device_id, interface_name, host_id)

### 11.4 Incremental Compilation

When a host's team policy (L2) changes:

    1. Recompile EP0 for that host (new ruleset
       generation; the agent replaces its table atomically).
    2. Recompile EP1 for the router interface (must
       re-aggregate ALL hosts on that subnet).
    3. Recompile EP2 for the switch port (full port ACL
       replacement).
    4. Deduplicate router recompilations (many hosts may
       share the same router interface).

When a platform object changes (e.g. @load_balancers updated):

    1. Find all policies referencing the object.
    2. Find all hosts affected by those policies.
    3. Find all enforcement chains for those hosts.
    4. Recompile EP0, EP1, EP2 for each affected host.
    5. Deduplicate shared router interface recompilations.


## 12. Network Device Deployment

### 12.1 Architecture

Network devices do not run agents. The controller pushes
configuration directly via NETCONF or SSH.

    ┌──────────────┐
    │  Controller  │
    │              │
    │  ┌────────┐  │      NETCONF (TCP 830)     ┌──────────┐
    │  │Network │  │───────────────────────────► │  Switch  │
    │  │Device  │  │                             └──────────┘
    │  │Deployer│  │      NETCONF (TCP 830)     ┌──────────┐
    │  │        │  │───────────────────────────► │  Router  │
    │  └────────┘  │                             └──────────┘
    └──────────────┘

### 12.2 Credential Management

    - Device credentials stored in HashiCorp Vault or a
      similar secrets manager. NOT in the Surma database.
    - Controller retrieves credentials at deployment time.
    - SSH keys preferred over passwords.
    - NETCONF sessions use SSH transport (TCP 830).
    - Every deployment session is logged in the audit_log
      with full command input and output.

### 12.3 Device State Tracking

    network_device_state
        device_id           UUID NOT NULL
        interface_name      VARCHAR NOT NULL
        filter_type         ENUM('port_acl','interface_filter')
        applied_config      TEXT
        applied_hash        VARCHAR(64)
        applied_at          TIMESTAMP
        commit_confirmed    BOOLEAN
        confirmed_at        TIMESTAMP
        PRIMARY KEY (device_id, interface_name, filter_type)


## 13. nftables Reference Implementation

This section shows the ruleset the Firewall Helper builds in the
kernel from a PolicySnapshot. The controller never sends this
text, and the helper never produces it: the helper encodes the
equivalent nf_tables objects as netlink messages itself (spec
§25, ADR 0002). It is written in nft syntax for readability;
the exact listing nft prints for it is pinned in
testdata/nftables/ (ADR 0002 D3). Spec §25 is the normative
translation.

### 13.1 Complete Per-Host Ruleset

The ruleset is the shared test vector "reference"
(testdata/ruleset/vectors.txt), generation 42, ENFORCE mode,
on a host whose agent configuration lists the controller
addresses 10.46.10.5, 10.46.10.6 and 2001:db8:46:10::5, ports
9443 and 9444, and whose surma-agent user has UID 64999
(a number chosen so that no account on a CI host has it, which
would make nft print a name instead).
nft prints a rule without the "meta nfproto" and "meta
l4proto" matches the helper puts in front of address, port and
ICMP matches when the rest of the rule implies them; they are
in the kernel all the same.

    table inet surma {

        # ========================================================
        # Marker (spec §25, §42). Nothing jumps to this chain.
        # ========================================================
        chain surma_meta {
            counter comment "surma1 g=42 s=1 m=e f=0 d=6a12cb3bd8343d9a759983969b3971a44ba03006fbcc0307600c82e47bca542f"
        }

        # ========================================================
        # Sets (from the ruleset). Objects owned by higher layers
        # are copied into the ruleset as sets; lower layers can
        # reference but not change them.
        # ========================================================
        set p_mgmt_hosts_v4 {
            type ipv4_addr; flags interval
            elements = { 10.46.10.0/24 }
        }
        set p_mgmt_hosts_v6 {
            type ipv6_addr; flags interval
            elements = { 2001:db8:46:10::/64 }
        }
        set p_zabbix_servers_v4 {
            type ipv4_addr; flags interval
            elements = { 10.46.10.50-10.46.10.51 }
        }
        set t_rc_nfs_servers_v4 {
            type ipv4_addr; flags interval
            elements = { 10.46.40.10-10.46.40.11 }
        }
        set m_load_balancers_v4 {
            type ipv4_addr; flags interval
            elements = { 10.46.20.10-10.46.20.11 }
        }

        # ========================================================
        # Layer 0: Platform policy
        # ========================================================
        chain platform_in {
            ip saddr @p_mgmt_hosts_v4 tcp dport 22 counter accept comment "mgmt-ssh 6f1c2a9e0b7d4e11"
            ip6 saddr @p_mgmt_hosts_v6 tcp dport 22 counter accept comment "mgmt-ssh 6f1c2a9e0b7d4e11"
            ip saddr @p_zabbix_servers_v4 tcp dport 10050 counter accept comment "zabbix-agent 90b4e2d15c3a7f08"
            ip saddr 192.0.2.66 counter drop comment "emergency-block e1d2c3b4a5968778"
        }
        chain platform_out {
            ip daddr @p_zabbix_servers_v4 tcp dport 10051 counter accept comment "zabbix-active 4c8d0f1e2a6b9357"
        }

        # ========================================================
        # Layer 1: Tenant policy
        # ========================================================
        chain tenant_in {
            ip saddr @t_rc_nfs_servers_v4 tcp dport 2049 counter accept comment "nfs-tcp b2e5a8c1f0d34967"
            ip saddr @t_rc_nfs_servers_v4 udp dport 2049 counter accept comment "nfs-udp b2e5a8c1f0d34968"
        }
        chain tenant_out {
        }

        # ========================================================
        # Layer 2: Team policy
        # A LOG+DROP record is two rules: the first logs at the
        # limited rate, the second drops every packet (spec §25).
        # ========================================================
        chain team_in {
            ip saddr @m_load_balancers_v4 tcp dport 8443 counter accept comment "app-https-lb 0d9e3b7a61c24f85"
            udp dport 60000-61000 counter accept comment "mosh 5a4b3c2d1e0f9a8b"
            ip6 saddr 2001:db8:46::/48 icmpv6 type echo-request counter accept comment "ping6 7e21c4f9a0b3d6e8"
            tcp dport 23 limit rate 5/minute burst 5 packets log prefix "SURMA-TEAM-3b6f8d2e1c0a9475 " comment "telnet 3b6f8d2e1c0a9475"
            tcp dport 23 counter drop comment "telnet 3b6f8d2e1c0a9475"
        }
        chain team_out {
            ip daddr 198.51.100.0/24 sctp sport 1024-65535 sctp dport 25 counter reject with icmpx port-unreachable comment "sctp-reject c5a1e9d7b3f20864"
        }

        # ========================================================
        # Base chains: preamble, layer jumps, default deny.
        # Fixed in the Firewall Helper; not part of the ruleset.
        # ========================================================
        chain input {
            type filter hook input priority filter; policy drop;

            # Preamble, part 1
            ct state invalid drop
            iif "lo" accept
            ct state established ip saddr 10.46.10.5 tcp sport 9443 accept
            ct state established ip saddr 10.46.10.5 tcp sport 9444 accept
            ct state established ip saddr 10.46.10.6 tcp sport 9443 accept
            ct state established ip saddr 10.46.10.6 tcp sport 9444 accept
            ct state established ip6 saddr 2001:db8:46:10::5 tcp sport 9443 accept
            ct state established ip6 saddr 2001:db8:46:10::5 tcp sport 9444 accept
            icmpv6 type { nd-router-solicit, nd-router-advert,
                          nd-neighbor-solicit, nd-neighbor-advert } ip6 hoplimit 255 accept
            icmpv6 type { mld-listener-query, mld-listener-report,
                          mld-listener-done, mld2-listener-report } ip6 saddr fe80::/10 accept
            meta nfproto ipv4 udp sport 67 udp dport 68 accept       # DHCPv4 client
            ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept   # DHCPv6 client

            # Layer 0, before established connections (Section 4.2)
            jump platform_in

            # Preamble, part 2
            ct state established,related accept

            jump tenant_in
            jump team_in

            # Layer 3: default deny
            icmp type { destination-unreachable, echo-request,
                        time-exceeded, parameter-problem } accept
            icmpv6 type { destination-unreachable, packet-too-big,
                          time-exceeded, parameter-problem,
                          echo-request } accept
            limit rate 5/minute burst 5 packets log prefix "SURMA-DENIED " drop
            # anything not logged is dropped by the chain policy
        }

        chain output {
            type filter hook output priority filter; policy accept;

            oif "lo" accept

            # Self-preservation (Section 8.3), one rule per
            # controller address and port
            meta skuid 64999 ip daddr 10.46.10.5 tcp dport 9443 accept
            meta skuid 64999 ip daddr 10.46.10.5 tcp dport 9444 accept
            meta skuid 64999 ip daddr 10.46.10.6 tcp dport 9443 accept
            meta skuid 64999 ip daddr 10.46.10.6 tcp dport 9444 accept
            meta skuid 64999 ip6 daddr 2001:db8:46:10::5 tcp dport 9443 accept
            meta skuid 64999 ip6 daddr 2001:db8:46:10::5 tcp dport 9444 accept

            jump platform_out
            ct state established,related accept
            jump tenant_out
            jump team_out

            # Layer 3: outbound permissive by default.
            # Upper layers can add explicit output denies.
        }

        # No forward chain: see Section 13.4.
    }

Notes:

    - Set names come from the ruleset. Each rule built from a
      record carries a comment with its label and rule ID, and
      a counter, so nft list table inet surma shows which rule
      matched what. Adjacent prefixes in a set are stored as
      one interval, which nft prints as a range.
    - A LOG+DROP rule logs with the prefix
      "SURMA-<LAYER>-<rule id> ", so every log line identifies
      its rule.
    - In AUDIT mode (Section 4.4), the input chain's policy is
      accept and its last rule only logs "SURMA-WOULD-DROP ".
    - The marker is a rule comment rather than a table comment:
      rule comments work on every supported kernel, while
      table comments need Linux 5.10 or later. Its fields are
      the generation (g), the helper schema (s), the mode (m),
      the failsafe flag (f) and the full ruleset digest (d).
      The schema identifies the version of the fixed parts, so
      an agent upgrade that changes them rebuilds the table.
    - The fixed parts use no named sets, so no set name chosen
      by the controller can collide with them.
    - A rule that matches several ICMP types looks them up in a
      set that every rule with the same list shares. The helper
      names these sets ICMP_1, ICMP_2 and so on; the names of a
      ruleset's own sets have no upper-case letters.

### 13.2 Atomic Update

The helper applies each ruleset as a single netlink batch:

    add table inet surma          (does nothing if it exists)
    delete table inet surma
    add table inet surma
    add the sets and their elements
    add all chains
    add the rules: marker, layer chains, base chains

Deleting a table that does not exist fails the whole batch, so
the batch always creates the table first; this is the same idiom
nft -f uses. Spec §25 gives the exact order, and how the helper
tells a refused batch from an applied one. nftables commits a batch as one transaction: either
the complete new ruleset is in place or the old one is untouched.
No packet sees a partial ruleset, and there is no moment without
the table. Rule counters restart at each update.

The whole table is replaced even if only one layer changed. A
typical ruleset has hundreds of rules, so this is cheap, and it
keeps the helper simple. If profiling later shows a need, the
helper can instead flush and refill only the changed layer's
chains and sets, in the same kind of batch.

Restores from memory (Section 8.4) use the same batch.

### 13.3 Ownership Summary

    Object                      Managed By
    ──────────────────────────────────────────────────────────
    table inet surma            Firewall Helper (the only table
                                Surma touches)
      input / output chains     Helper (fixed preamble,
                                self-preservation, jumps,
                                default deny)
      surma_meta chain          Helper (marker)
      platform_* chains         Signed ruleset, Layer 0
      tenant_* chains           Signed ruleset, Layer 1
      team_* chains             Signed ruleset, Layer 2
      sets                      Signed ruleset (names chosen by
                                the controller)
    all other tables            Not touched by Surma

### 13.4 Coexistence with Other Firewall Users

Container runtimes (Docker, Podman, Kubernetes network plugins),
libvirt, firewalld and the distribution's nftables.service create
or manage their own tables.

    - Surma touches only table inet surma. Other tables are
      never modified, flushed or deleted, including by the
      failsafe.
    - The distribution's nftables.service (Debian, Ubuntu,
      RHEL) loads /etc/nftables.conf, which normally begins
      with flush ruleset, and it flushes the ruleset again when
      stopped. surma-helper.service is ordered after it,
      so the flush at boot happens before Surma restores its
      table. Any later flush (systemctl restart nftables, a
      configuration-management run) deletes table inet surma;
      the helper normally sees the change event and re-applies
      its ruleset from memory (Section 8.4; spec §42 has the
      limits). Hosts should still move
      their own rules out of /etc/nftables.conf and into Surma
      policy.
    - firewalld is not supported alongside Surma: running both
      gives two independent default-deny policies. The package
      declares a conflict, and the agent reports firewalld's
      presence.
    - Surma installs no forward chain by default. Container and
      VM networking depend on forwarding, and a Surma forward
      policy drop would break it. Hosts that do not route have
      forwarding disabled in the kernel anyway. Opt-in forward
      filtering per host can be added later.
    - Traffic must be accepted by every table on a hook.
      Surma's accept cannot override another table's drop,
      and another table's accept cannot override Surma's
      drop.
    - Published container ports are a known gap. Docker
      translates their destination address in prerouting, so
      the traffic takes the forward path, not input, and
      Surma's input policy does not apply to it (Open
      Question 2).

## 14. JunOS Reference Implementation

### 14.1 Switch Port ACL (EX/QFX Series)

For physical host app-01 (10.46.40.10) on access port ge-0/0/12.

    - The filter is applied to a Layer 2 access port, so it
      uses family ethernet-switching. family inet filters
      apply only to routed interfaces.
    - The port faces a single host, so the terms do not match
      the host's own address. Every host with the same
      compiled policy shares the filter, which is named after
      the policy hash.
    - There is no ingress filter while host outbound policy is
      permissive. Source validation is done by IP Source
      Guard (Section 6.6).
    - Match-condition names differ between Juniper platforms
      and software generations. The syntax below is
      illustrative, and the compiler must validate it against
      each device profile (Section 16.3). Devices that lack
      the needed egress match conditions are not eligible for
      EP2.
    - The filter ends in pass-other, so IPv6 passes unless the
      compiler generates IPv6 terms. If a device profile lacks
      IPv6 filtering support, the compiler refuses EP2 for
      dual-stack hosts on that device instead of producing an
      IPv4-only filter.

    /* ============================================
     * Surma EP2: shared port filter
     * Policy hash: a1b2c3d4 (hosts: app-01, app-02)
     * Generated: 2026-09-27T09:30:00Z
     * DO NOT EDIT MANUALLY
     * ============================================ */

    firewall {
        family ethernet-switching {

            /* Egress: traffic TO the host (host inbound) */
            filter surma-a1b2c3d4-out {

                /* Non-IP traffic the host needs */
                term arp {
                    from { ether-type arp; }
                    then accept;
                }

                /* L0: Management SSH */
                term platform-mgmt-ssh {
                    from {
                        ip-source-address { 10.46.10.0/24; }
                        ip-protocol tcp;
                        destination-port 22;
                    }
                    then accept;
                }

                /* L0: Zabbix agent */
                term platform-zabbix {
                    from {
                        ip-source-address {
                            10.46.10.50/32;
                            10.46.10.51/32;
                        }
                        ip-protocol tcp;
                        destination-port 10050;
                    }
                    then accept;
                }

                /* L2: App HTTPS from load balancers */
                term team-https-lb {
                    from {
                        ip-source-address {
                            10.46.20.10/32;
                            10.46.20.11/32;
                        }
                        ip-protocol tcp;
                        destination-port 8443;
                    }
                    then accept;
                }

                /* Reverse rules for host-initiated UDP
                 * (Section 6.7) */
                term dns-replies {
                    from {
                        ip-source-address { 10.46.10.53/32; }
                        ip-protocol udp;
                        source-port 53;
                    }
                    then accept;
                }

                /* Established TCP return traffic (flag-based;
                 * Section 6.7) */
                term established-return {
                    from {
                        ip-protocol tcp;
                        tcp-established;
                    }
                    then accept;
                }

                /* ICMP */
                term icmp-allow {
                    from {
                        ip-protocol icmp;
                        icmp-type [ echo-request echo-reply
                                    unreachable time-exceeded ];
                    }
                    then accept;
                }

                /* Default deny for IP traffic to this host.
                 * IPv6 terms (including neighbour discovery)
                 * follow the same pattern and are omitted. */
                term deny-ip {
                    from { ether-type ipv4; }
                    then {
                        discard;
                        count surma-denied-a1b2c3d4;
                    }
                }

                term pass-other {
                    then accept;
                }
            }
        }
    }

    interfaces {
        ge-0/0/12 {
            unit 0 {
                family ethernet-switching {
                    filter {
                        output surma-a1b2c3d4-out;
                    }
                }
            }
        }
    }

    /* Anti-spoofing: IP Source Guard with a static binding
     * 10.46.40.10 / <app-01 MAC> on ge-0/0/12, configured under
     * the VLAN's DHCP security settings (not shown). */

### 14.2 Router Interface Filter (MX/SRX Series)

For router interface ae0.40 facing subnet 10.46.40.0/24 with
managed hosts app-01, app-02, db-01 and unmanaged hosts present.
IPv6 uses a separate family inet6 filter with the same structure
(not shown).

    /* ============================================
     * Surma EP1: Subnet filter
     * Subnet: 10.46.40.0/24
     * Interface: ae0.40
     * Managed hosts: app-01, app-02, db-01
     * Unmanaged hosts on subnet: YES
     * Generated: 2026-09-27T09:30:00Z
     * Hash: f3e4d5c6...
     * DO NOT EDIT MANUALLY
     * ============================================ */

    policy-options {
        prefix-list pl-surma-managed-40 {
            10.46.40.10/32;  /* app-01 */
            10.46.40.11/32;  /* app-02 */
            10.46.40.20/32;  /* db-01  */
        }
        prefix-list pl-load-balancers {
            10.46.20.10/32;
            10.46.20.11/32;
        }
        prefix-list pl-zabbix-servers {
            10.46.10.50/32;
            10.46.10.51/32;
        }
        prefix-list pl-mgmt-hosts {
            10.46.10.0/24;
        }
        prefix-list pl-resolvers {
            10.46.10.53/32;
        }
    }

    firewall {
        family inet {

            /* Ingress: traffic FROM subnet */
            filter surma-ae0.40-in {

                term managed-hosts {
                    from {
                        source-prefix-list {
                            pl-surma-managed-40;
                        }
                    }
                    then accept;
                }

                term unmanaged-pass {
                    from {
                        source-address { 10.46.40.0/24; }
                    }
                    then accept;
                }

                /* DHCP clients send from 0.0.0.0 before they
                 * have an address; the relay must see them. */
                term dhcp-relay {
                    from {
                        source-address { 0.0.0.0/32; }
                        protocol udp;
                        source-port 68;
                        destination-port 67;
                    }
                    then accept;
                }

                /* Subnet-level source validation (Section 6.6) */
                term anti-spoof {
                    then {
                        discard;
                        count surma-antispoof-ae0.40;
                    }
                }
            }

            /* Egress: traffic TO subnet */
            filter surma-ae0.40-out {

                /* --- app-01 (10.46.40.10) --- */

                term app-01-mgmt-ssh {
                    from {
                        source-prefix-list { pl-mgmt-hosts; }
                        destination-address { 10.46.40.10/32; }
                        protocol tcp;
                        destination-port 22;
                    }
                    then accept;
                }

                term app-01-zabbix {
                    from {
                        source-prefix-list {
                            pl-zabbix-servers;
                        }
                        destination-address { 10.46.40.10/32; }
                        protocol tcp;
                        destination-port 10050;
                    }
                    then accept;
                }

                term app-01-https-lb {
                    from {
                        source-prefix-list {
                            pl-load-balancers;
                        }
                        destination-address { 10.46.40.10/32; }
                        protocol tcp;
                        destination-port 8443;
                    }
                    then accept;
                }

                term app-01-established {
                    from {
                        destination-address { 10.46.40.10/32; }
                        protocol tcp;
                        tcp-established;
                    }
                    then accept;
                }

                /* Reverse rule for host-initiated DNS
                 * (stateless; Section 6.7) */
                term app-01-dns-replies {
                    from {
                        source-prefix-list { pl-resolvers; }
                        destination-address { 10.46.40.10/32; }
                        protocol udp;
                        source-port 53;
                    }
                    then accept;
                }

                term app-01-icmp {
                    from {
                        destination-address { 10.46.40.10/32; }
                        protocol icmp;
                    }
                    then accept;
                }

                term app-01-deny {
                    from {
                        destination-address { 10.46.40.10/32; }
                    }
                    then {
                        discard;
                        count surma-denied-app-01;
                    }
                }

                /* --- app-02 (10.46.40.11) --- */
                /* (same structure as app-01, omitted) */

                /* --- db-01 (10.46.40.20) --- */

                term db-01-mgmt-ssh {
                    from {
                        source-prefix-list { pl-mgmt-hosts; }
                        destination-address { 10.46.40.20/32; }
                        protocol tcp;
                        destination-port 22;
                    }
                    then accept;
                }

                term db-01-zabbix {
                    from {
                        source-prefix-list {
                            pl-zabbix-servers;
                        }
                        destination-address { 10.46.40.20/32; }
                        protocol tcp;
                        destination-port 10050;
                    }
                    then accept;
                }

                term db-01-established {
                    from {
                        destination-address { 10.46.40.20/32; }
                        protocol tcp;
                        tcp-established;
                    }
                    then accept;
                }

                term db-01-icmp {
                    from {
                        destination-address { 10.46.40.20/32; }
                        protocol icmp;
                    }
                    then accept;
                }

                term db-01-deny {
                    from {
                        destination-address { 10.46.40.20/32; }
                    }
                    then {
                        discard;
                        count surma-denied-db-01;
                    }
                }

                /* Pass traffic to unmanaged hosts */
                term unmanaged-pass {
                    then accept;
                }
            }
        }
    }

    interfaces {
        ae0 {
            unit 40 {
                family inet {
                    filter {
                        input surma-ae0.40-in;
                        output surma-ae0.40-out;
                    }
                }
            }
        }
    }


## 15. TCAM and Hardware Resource Constraints

### 15.1 Typical TCAM Sizes

    Device Family         Typical Entries (per direction)
    ─────────────────────────────────────────────────────
    Juniper EX2300        512 ingress / 256 egress
    Juniper EX4300        2,048
    Juniper EX4400        4,096
    Juniper QFX5110       4,096
    Juniper QFX5120       6,144
    Juniper MX204         ~128,000 (shared with routes)
    Juniper MX480         ~512,000

    Figures are approximate and vary by software version and
    filter type. Switch entries are shared by all ports on the
    device (or ASIC); they are not available per port.

### 15.2 Mitigation Strategies

    1. SHARED PREFIX LISTS
       Common objects (@mgmt_hosts, @zabbix_servers) are
       defined once as prefix-lists, referenced from all
       filters. JunOS prefix-lists are stored separately
       and do not consume one TCAM entry per member.

    2. FILTER SHARING
       Hosts with identical policies share one filter
       applied to multiple ports. The compiler detects
       this by comparing compiled filter hashes before
       generating per-port configs. Sharing works only
       because port filters do not match the host's own
       address (Section 6.3) and anti-spoofing uses IP Source
       Guard instead of per-host terms (Section 6.6).
       Counters of a shared filter are totals across its
       ports; per-port counters need interface-specific
       filters, which cost TCAM on every port.

    3. RULE AGGREGATION
       The compiler optionally aggregates rules with
       common attributes across hosts on the same router
       interface, reducing entry count.

    4. SELECTIVE ENFORCEMENT
       Per-layer configuration:
           enforce_on_host:    true (default, always)
           enforce_on_router:  true | false
           enforce_on_switch:  true | false

       A device must never apply the per-host default deny
       while leaving out some layer's permits: it would then
       block traffic the host allows. Example: the team
       permits 8443 from the load balancers, the team layer
       is excluded from the router, and the router's per-host
       deny drops the load balancer traffic.

       Rules:
         - Layers can only be excluded bottom-up (team, then
           tenant). Excluding a layer excludes every layer
           below it, so no excluded layer can come before an
           included one.
         - A device with any layer excluded runs the included
           layers in order, followed by pass instead of the
           per-host default deny.

       Every verdict the device gives then matches the
       host's, and traffic the included layers do not decide
       is left to the host. Excluding the team layer saves
       the most TCAM (it holds most permits), at the cost of
       network-level default deny for those hosts.
       Anti-spoofing on switches is unaffected.

    5. TCAM BUDGET TRACKING
       The compiler tracks estimated TCAM usage per device:

       device_tcam_usage
           device_id       UUID
           direction       ENUM('ingress','egress')
           entries_used    INTEGER
           entries_max     INTEGER
           utilization_pct DECIMAL
           last_compiled   TIMESTAMP

       Alert thresholds:
           Warning:  70% utilization
           Error:    90% utilization
           Refuse:   95% utilization (block deployment)

### 15.3 Device Capability Profiles

    device_profiles
        model                VARCHAR PRIMARY KEY
        vendor               VARCHAR NOT NULL
        tcam_ingress         INTEGER
        tcam_egress          INTEGER
        supports_prefix_list BOOLEAN
        supports_ipv6_acl    BOOLEAN
        supports_ip_source_guard BOOLEAN
        config_syntax        ENUM('junos','eos','iosxr','nxos')
        max_filters_per_port INTEGER
        notes                TEXT

    Populated from a static configuration file, updated as
    new device models are added to the environment.


## 16. Deployment Safety and Ordering

### 16.1 Deployment Order

When making policies MORE RESTRICTIVE (adding deny rules or
removing allow rules), deploy outside-in:

    1. Router filter first    (EP1)
    2. Switch port ACL second (EP2)
    3. Host nftables last     (EP0)

When making policies MORE PERMISSIVE (adding allow rules or
removing deny rules), deploy inside-out:

    1. Host nftables first    (EP0)
    2. Switch port ACL second (EP2)
    3. Router filter last     (EP1)

Rationale: no window of unintended access in either direction.

A single change can be both. A router filter aggregates many
hosts, so one recompilation can add permits for one host and
remove them for another, and one host's change can add and remove
rules at once. The deployer therefore splits every change into two
phases:

    1. Permissive phase, inside-out: every enforcement point
       moves to the union of old and new permits.
    2. Restrictive phase, outside-in: every enforcement point
       moves to the new policy.

The intermediate state allows only traffic that the old or the new
policy allows.

Offline hosts cannot confirm a change. Restrictive changes do not
wait for them; the host catches up when it reconnects. Permissive
changes move past an offline host after a timeout; the network
enforcement points then allow traffic that the host still drops
until it reconnects, which fails closed.

### 16.2 Commit Confirmed (Juniper)

    a. Controller: configure exclusive
    b. Controller: NETCONF <edit-config> with
       operation="replace" on Surma's filter elements
    c. Controller: commit confirmed 2 (2-minute timer)
    d. Controller: verify connectivity to affected hosts
       (an explicit check on each affected agent's stream;
       the 60-second heartbeat is too slow)
    e. Controller: commit (confirm, cancels auto-rollback)
    On failure at step (d):
    f. Device auto-reverts after 2 minutes.

### 16.3 Pre-Deployment Validation

Before pushing to any network device:

    a. Validate syntax against device model and version.
    b. Check TCAM/ACL entry count against known limits.
    c. Verify no deny rules would block the controller's
       own management access to the device (self-lockout
       prevention).
    d. Verify no deny rules would block routing protocol
       adjacencies (OSPF, BGP, IS-IS).
    e. Verify no deny rules would block Surma agent-to-
       controller connectivity for hosts behind this
       device.

### 16.4 Transactional Deployment

    deployment_transactions
        id              UUID PRIMARY KEY
        triggered_by    VARCHAR
        status          ENUM('pending','in_progress',
                             'committed','partial_failure',
                             'rolled_back')
        started_at      TIMESTAMP
        completed_at    TIMESTAMP
        created_by      VARCHAR

    deployment_steps
        id              UUID PRIMARY KEY
        transaction_id  UUID REFERENCES
                        deployment_transactions(id)
        order_index     INTEGER
        target_type     ENUM('host','switch','router')
        target_id       UUID
        interface_name  VARCHAR
        old_hash        VARCHAR(64)
        new_hash        VARCHAR(64)
        status          ENUM('pending','applied','confirmed',
                             'failed','rolled_back')
        applied_at      TIMESTAMP
        error_message   TEXT

On partial failure (e.g. router deployment fails after switch
succeeded): log the failure, alert platform admin. Do NOT
auto-rollback. Partial enforcement is better than no
enforcement. Platform admin can trigger manual rollback of
the entire transaction.

### 16.5 Canary Deployments

    - Host changes: deploy to one host first, verify, then
      roll out to the rest of the host group.
    - Router filter changes: test switch ACL for one host
      first (lower blast radius), then deploy router filter.
    - Dry-run mode: compile and validate without pushing.
    - Check mode: diff new ruleset against current, report
      changes without applying.
    - Rollback: controller stores the last N compiled
      rulesets per host and filters per device. A rollback
      recompiles the stored content under a new generation;
      generations are never reused, because agents reject
      rulesets that are not newer than the active one.
    - Maximum rule count per layer (configurable safety
      limit to prevent accidental policy explosion).


## 17. Topology Service (External Dependency)

### 17.1 Overview

The topology service is a separate project that maintains a
live view of the physical network topology. Surma consumes it
for enforcement chain resolution. Other projects may also
consume it (monitoring, incident response, DCIM reconciliation).

The topology service is NOT part of the Surma codebase. It has
its own repository, its own API, its own deployment lifecycle.
Surma treats it as an external dependency.

### 17.2 What Surma Needs From the Topology Service

    Query: Given a host (by ID, hostname, IP, or MAC),
           return the physical forwarding path:

        {
            "host": "app-server-07",
            "host_ip": "10.46.40.10",
            "host_mac": "aa:bb:cc:dd:ee:ff",
            "host_type": "virtual",
            "hypervisor": "esxi-04",
            "path": [
                {
                    "device": "switch-a",
                    "interface": "ge-0/0/15",
                    "device_type": "switch",
                    "device_model": "EX4300-48T"
                },
                {
                    "device": "router-a",
                    "interface": "ae0.40",
                    "device_type": "router",
                    "device_model": "MX204"
                }
            ],
            "timestamp": "2026-09-27T09:30:00Z",
            "confidence": "confirmed"
        }

    Event: When a topology change is detected (e.g. VM
           migration, cable change), emit an event:

        {
            "event": "path_changed",
            "host": "app-server-07",
            "old_path": [ ... ],
            "new_path": [ ... ],
            "reason": "vm_migration",
            "timestamp": "2026-09-27T09:31:15Z"
        }

### 17.3 Topology Service Data Sources

    Source                  Provides
    ──────────────────────────────────────────────────────
    Netbox cables           Physical host → switch port
                            Switch uplink → router port
                            Static, intended topology.

    Switch MAC tables       Which MAC is on which port.
    (SNMP polling)          Live confirmation. Detects
                            VM migration at L2.

    Switch LLDP tables      Switch-to-switch links.
    (SNMP polling)          Hypervisor-to-switch links
                            (ESXi runs LLDP by default).

    vCenter API             VM → ESXi host mapping.
    (event subscription)    Real-time vMotion detection.

    Proxmox API             VM → Proxmox node mapping.
    (event subscription)    Real-time migration detection.

### 17.4 Resolution Chain for a VM

    1. Hypervisor API: app-server-07 → esxi-04
    2. LLDP table:     esxi-04 vmnic0 → switch-a ge-0/0/15
    3. Netbox cables:  switch-a uplink → router-a ae0
    4. MAC table:      VM MAC on switch-a ge-0/0/15 (confirm)

After vMotion to esxi-06:

    1. vCenter event → app-server-07 now on esxi-06
       (or: MAC table poll detects MAC on new port)
    2. Topology service updates mapping.
    3. Topology service emits path_changed event.
    4. Surma receives event, recompiles switch ACLs,
       pushes to new port, cleans old port.

### 17.5 Surma Behaviour When Topology Service Is Unavailable

    - EP0 (host agent): unaffected. Agent does not depend
      on topology.
    - EP1 (router): unaffected. Router filters are per-
      subnet, topology-independent.
    - EP2 (switch): cannot resolve host-to-port mapping.
      Surma logs a warning and skips switch enforcement
      for affected hosts. Existing switch ACLs remain in
      place. Once the topology service recovers, Surma
      reconciles.

### 17.6 Surma Behaviour When Topology Is Unknown

    If the topology service has no data for a host (e.g.
    no cable record in Netbox, no MAC seen on any switch):

    - EP0 (host agent): enforced normally.
    - EP1 (router): enforced if the host's subnet can be
      mapped to a router interface (via IPAM data).
    - EP2 (switch): NOT enforced. Warning logged. The
      host is flagged as "topology incomplete" in Surma.

    This is a safe default: Surma never guesses which
    switch port to configure.


## 18. Virtual Machine Considerations

### 18.1 Enforcement Model for VMs

VMs are treated as regular hosts for policy purposes. They have
the same layer model, the same objects, the same rules. The
difference is which enforcement points apply:

    Physical server:
        EP0: nftables agent        — always present
        EP1: router filter         — per-subnet, stable
        EP2: switch port filter    — per-port, stable
                                     (Milestone 4)

    Virtual machine:
        EP0: nftables agent        — runs inside the VM and
                                     follows it on migration
        EP1: router filter         — per-subnet, unaffected by
                                     migration (VM keeps its IP)
        EP2: not enforced          — deferred (Section 18.2)

### 18.2 Why Switch Enforcement Is Deferred for VMs

    - The switch port is the hypervisor's uplink, shared by
      every VM on that hypervisor. The port filter becomes an
      aggregate of many VMs' policies: the router aggregation
      problem, on devices with far less TCAM.
    - Traffic between VMs on the same hypervisor and network is
      switched inside the hypervisor and never reaches the
      physical switch. EP2 cannot see it at all, not only
      during migration.
    - With multiple uplinks (LAG or vSwitch load balancing), a
      VM's MAC can appear on any of them, so the filter must be
      on all of them.
    - After a migration there is a gap until the new port is
      programmed, and pre-pushing to every port in the cluster
      multiplies TCAM usage.

For VMs, network enforcement beyond the router belongs in the
hypervisor (Section 26.1), which sees VM-to-VM traffic and follows
migrations natively. See Open Question 13.

### 18.3 Migration Handling If EP2 Is Extended to VMs

If VM switch enforcement is added later, migrations would be
handled as follows:

    1. The topology service detects the migration:
       - vCenter/Proxmox event subscription (fast, seconds)
       - MAC table polling (fallback, 30-60 second delay)
    2. The topology service emits a path_changed event.
    3. Surma identifies the old and new switch ports, pushes
       the filter to the new port, and removes it from the old
       port unless another managed VM still uses it.

    Gap: between the migration completing and the new filter
    being applied, the VM's traffic reaches the new port
    without it. EP0 and EP1 stay active throughout.

### 18.4 What the Agent Sees

From the agent's perspective inside the VM, a migration is
invisible. The agent:
    - Does not know it migrated.
    - Does not need to know.
    - Keeps its stream (the TCP connection survives
      vMotion).
    - Keeps enforcing the same ruleset and sending heartbeats.

All migration-related enforcement changes happen at the network
layer, managed by the controller using topology data.

### 18.5 Snapshots, Restores, Copies and Templates

Surma notices when an enrolled VM has been set back or copied
(Section 10.8). What an administrator sees (ADR 0006, D14):

    Live migration, suspend and resume
        Nothing.
    Rollback or restore; the VM has not connected since the
    snapshot was taken
        Nothing.
    Rollback or restore; the VM has connected since
        The VM is refused until it is accepted at the
        controller. Nothing to do on the VM.
    Rollback or restore to before its last certificate renewal
        The VM is refused and needs a new certificate
        (Section 10.5). If that old certificate has expired, the
        VM cannot connect, and there is an alert.
    A copy of an enrolled VM beside the original
        The first to connect is served, and the other refused.
        That may be the original.

    - A copy that should be a host of its own needs a full reset
      (Section 10.5) before it is on the network.
    - Templates and images SHALL hold no bootstrap token, no
      /etc/surma/identity/host-id and nothing in /var/lib/surma.
      Make them from a VM that has never been enrolled, or after
      a full reset.
    - Whoever administers the hypervisor can read a VM's key and
      can hide a copy. Surma does not protect a VM against them.


## 19. Netbox Integration

### 19.1 Sync Direction

    Netbox → Surma:    Primary. Hosts, tenants, teams, IPs.
    Surma → Netbox:    Secondary. Compliance status, tags.

Netbox provides host identity and organizational data. It
does NOT provide live topology for VMs — that comes from the
topology service (Section 17).

### 19.2 Sync Triggers

    - Netbox webhooks on Device/VM/IP/Tenant changes.
    - Periodic full reconciliation (every 15 minutes).

### 19.3 Data Pulled from Netbox

    Devices and VirtualMachines:
        → hostname, FQDN
        → primary_ip4, primary_ip6
        → tenant assignment
        → team assignment (custom field or tag)
        → role (maps to host groups: "web-server",
          "database", "ceph-osd")
        → tags (maps to dynamic host groups)
        → status (active / staged / decommissioning)
        → platform (OS type — used for compiler backend
          selection in the future)

    IP Addresses and Prefixes:
        → Populate address objects and groups
        → Identify subnet-to-router-interface mapping
          for EP1 compilation

    Tenants and TenantGroups:
        → Tenant and team hierarchy

### 19.4 Data Pushed to Netbox

    Custom field: surma_policy_status
        Values: compliant | drifted | unreachable | unmanaged |
                unknown (the host has an open continuity case, or
                was accepted and has not reported since,
                Section 10.8)

    Custom field: surma_last_sync
        Value: ISO 8601 timestamp

    Custom field: surma_enforcement_points
        Value: comma-separated list of active EPs
        Example: "host,router" or "host,router,switch"

    Tags:
        surma-managed
        surma-drifted

### 19.5 Netbox for Physical Topology

Netbox cable and interface data is consumed by the TOPOLOGY
SERVICE, not directly by Surma. Surma queries the topology
service API, which in turn uses Netbox as one of its data
sources.

This separation means Surma does not need to understand
Netbox's cable model, LLDP data, or hypervisor APIs. It
only needs to ask: "What is the forwarding path for this
host?"

### 19.6 Netbox as a Security Dependency

Netbox decides which tenant and team own a host, and which
addresses count as the host's own. Anyone who can edit those
fields can move a host under a different team's policy or change
what anti-spoofing permits, so write access to them is effectively
firewall-administrator access.

    - Restrict write permissions on tenant, team, IP address
      and MAC fields of managed hosts in Netbox.
    - Surma records every ownership or address change it
      receives from Netbox in its audit log.
    - Consider requiring approval in Surma before a host moves
      between tenants (Open Question 3).


## 20. Data Model

### 20.1 Schema

    hosts
        id              UUID PRIMARY KEY
                        (inventory key; never changes)
        agent_host_id   UUID UNIQUE
                        (the host ID created on the host, spec
                         §9; NULL until enrolled; replaced at
                         re-enrollment. In the ruleset header
                         and the certificate)
        hostname        VARCHAR NOT NULL
        fqdn            VARCHAR NOT NULL UNIQUE
        primary_ip4     INET
        primary_ip6     INET
        host_type       ENUM('physical','virtual')
        tenant_id       UUID REFERENCES tenants(id)
        team_id         UUID REFERENCES teams(id)
        netbox_id       INTEGER
        agent_status    ENUM('registered','connected',
                             'unreachable')
        helper_state    ENUM('unknown','connected',
                             'not_connected',
                             'version_mismatch')
        helper_state_since TIMESTAMP
        policy_status   ENUM('compliant','drifted','pending',
                             'error','unknown')
                        ('unknown' while the host has an open
                         continuity case, and after an acceptance
                         until the first AgentStatus on a stream
                         opened afterwards, Section 10.8)
        last_seen       TIMESTAMP
        cert_serial     VARCHAR
        cert_expires    TIMESTAMP
        enrolled_at     TIMESTAMP       (last enrollment)
        decommissioned_at TIMESTAMP     (NULL: active; cleared
                                         only by reactivation)
        stream_id       UUID
                        (the host's one stream; NULL if none.
                         Checked by every action on a stream,
                         Section 10.3)
        stream_instance VARCHAR
        stream_opened_at TIMESTAMP
                        (when a stream last passed the
                         continuity check; kept when it ends)
        stream_seen_at  TIMESTAMP       (its last message)
        continuity_issued BIGINT NOT NULL DEFAULT 0
                        (highest counter issued, Section 10.8.
                         The next is one higher; never taken
                         from what a host shows)
        continuity_current_hash    BYTEA
                        (SHA-256 of the value, never the value.
                         NULL means "no value", which is what the
                         host must then show: after an
                         enrollment, or if accepted)
        continuity_pending_counter BIGINT
        continuity_pending_hash    BYTEA
        continuity_confirmed_at TIMESTAMP
        continuity_unsaved_since TIMESTAMP
                        (the host reports that it cannot save)
        continuity_overtaken INTEGER NOT NULL DEFAULT 0
        continuity_overtaken_since TIMESTAMP
                        (overtaken shows of another value within
                         an hour)
                        (An enrollment clears all continuity
                         columns except continuity_issued)
        desired_generation BIGINT
                        (an enrollment raises it to at least the
                         present time in seconds since 1970)
        applied_generation BIGINT
        applied_digest  BYTEA
                        (both as last reported in AgentStatus;
                         NULL after an enrollment and after an
                         acceptance, Section 10.8)
        enforcement_mode ENUM('enforce','audit')
        audit_since     TIMESTAMP
                        (when the host was last put into AUDIT, by
                         an enrollment or by hand)
        audit_until     TIMESTAMP
                        (it and the mode change at an enrollment
                         only if the host ID is a new one: AUDIT,
                         and NULL. Also NULL when a host is put
                         into AUDIT by hand. Set when the host
                         first reports as active an AUDIT ruleset
                         compiled after both enrolled_at and
                         audit_since, Section 4.4)
        agent_features  BIGINT
        created_at      TIMESTAMP
        updated_at      TIMESTAMP

    tenants
        id              UUID PRIMARY KEY
        name            VARCHAR NOT NULL UNIQUE
        netbox_id       INTEGER
        created_at      TIMESTAMP

    teams
        id              UUID PRIMARY KEY
        name            VARCHAR NOT NULL
        tenant_id       UUID REFERENCES tenants(id)
        netbox_id       INTEGER
        created_at      TIMESTAMP
        UNIQUE(name, tenant_id)

    host_groups
        id              UUID PRIMARY KEY
        name            VARCHAR NOT NULL
        scope           ENUM('platform','tenant','team')
        scope_id        UUID
        match_type      ENUM('static','dynamic_tag',
                             'dynamic_role')
        match_value     VARCHAR
        created_at      TIMESTAMP

    host_group_members
        host_group_id   UUID REFERENCES host_groups(id)
        host_id         UUID REFERENCES hosts(id)
        PRIMARY KEY (host_group_id, host_id)

    address_objects
        id              UUID PRIMARY KEY
        name            VARCHAR NOT NULL
        scope           ENUM('platform','tenant','team')
        scope_id        UUID
        value           CIDR NOT NULL
        created_at      TIMESTAMP

    address_groups
        id              UUID PRIMARY KEY
        name            VARCHAR NOT NULL
        scope           ENUM('platform','tenant','team')
        scope_id        UUID
        created_at      TIMESTAMP

    address_group_members
        address_group_id UUID REFERENCES address_groups(id)
        member_type      ENUM('address_object',
                              'address_group',
                              'host_group')
        member_id        UUID
        PRIMARY KEY (address_group_id,
                     member_type, member_id)

    service_objects
        id              UUID PRIMARY KEY
        name            VARCHAR NOT NULL
        protocol        ENUM('tcp','udp','sctp',
                             'icmp','icmpv6')
        port            INTEGER
        port_end        INTEGER
        icmp_type       INTEGER
        scope           ENUM('platform','tenant','team')
        scope_id        UUID
        created_at      TIMESTAMP

    service_groups
        id              UUID PRIMARY KEY
        name            VARCHAR NOT NULL
        scope           ENUM('platform','tenant','team')
        scope_id        UUID
        created_at      TIMESTAMP

    service_group_members
        service_group_id UUID REFERENCES service_groups(id)
        service_id       UUID REFERENCES service_objects(id)
        PRIMARY KEY (service_group_id, service_id)

    policies
        id              UUID PRIMARY KEY
        name            VARCHAR NOT NULL
        layer           ENUM('platform','tenant','team')
        scope_id        UUID
        target_type     ENUM('all','tenant','team','host',
                             'host_group')
        target_id       UUID
        enabled         BOOLEAN DEFAULT TRUE
        created_at      TIMESTAMP
        updated_at      TIMESTAMP
        created_by      VARCHAR

    rules
        id              UUID PRIMARY KEY
        policy_id       UUID REFERENCES policies(id)
                        ON DELETE CASCADE
        order_index     INTEGER NOT NULL
        direction       ENUM('inbound','outbound')
        src_type        ENUM('address_object',
                             'address_group',
                             'host_group','any')
        src_id          UUID
        dst_type        ENUM('address_object',
                             'address_group',
                             'host_group','any','self')
        dst_id          UUID
        service_type    ENUM('service_object',
                             'service_group','any')
        service_id      UUID
        action          ENUM('accept','drop','reject',
                             'log_drop')
        enabled         BOOLEAN DEFAULT TRUE
        comment         VARCHAR
        created_at      TIMESTAMP
        updated_at      TIMESTAMP
        created_by      VARCHAR

    compiled_policies
        id              UUID PRIMARY KEY
        host_id         UUID REFERENCES hosts(id)
        enforcement_point ENUM('host','router','switch')
        device_id       UUID
        interface_name  VARCHAR
        filter_type     ENUM('host_ruleset','port_acl',
                             'interface_filter')
        generation      BIGINT
        agent_host_id   UUID            (hosts only: the host ID
                                         the ruleset is signed
                                         for. Sent only while it
                                         is the present one)
        ruleset_content BYTEA NOT NULL
                        (canonical ruleset for hosts,
                         configuration text for devices)
        signature       BYTEA           (hosts only)
        signing_key_id  SMALLINT        (hosts only)
        ruleset_hash    VARCHAR(64) NOT NULL
                        (hexadecimal. For hosts, the ruleset
                         digest of spec §19, which the signature
                         covers and with which
                         active_ruleset_digest is compared; for
                         devices, SHA-256 of the content)
        compiled_at     TIMESTAMP
        applied_at      TIMESTAMP
        applied_hash    VARCHAR(64)

    router_interface_hosts
        router_device_id UUID NOT NULL
        interface_name   VARCHAR NOT NULL
        host_id          UUID NOT NULL
        PRIMARY KEY (router_device_id,
                     interface_name, host_id)

    network_device_state
        device_id       UUID NOT NULL
        interface_name  VARCHAR NOT NULL
        filter_type     ENUM('port_acl','interface_filter')
        applied_config  TEXT
        applied_hash    VARCHAR(64)
        applied_at      TIMESTAMP
        commit_confirmed BOOLEAN
        confirmed_at    TIMESTAMP
        PRIMARY KEY (device_id, interface_name,
                     filter_type)

    device_profiles
        model           VARCHAR PRIMARY KEY
        vendor          VARCHAR NOT NULL
        tcam_ingress    INTEGER
        tcam_egress     INTEGER
        supports_prefix_list BOOLEAN
        supports_ipv6_acl    BOOLEAN
        supports_ip_source_guard BOOLEAN
        config_syntax   ENUM('junos','eos','iosxr','nxos')
        max_filters_per_port INTEGER
        notes           TEXT

    device_tcam_usage
        device_id       UUID
        direction       ENUM('ingress','egress')
        entries_used    INTEGER
        entries_max     INTEGER
        utilization_pct DECIMAL
        last_compiled   TIMESTAMP
        PRIMARY KEY (device_id, direction)

    deployment_transactions
        id              UUID PRIMARY KEY
        triggered_by    VARCHAR
        status          ENUM('pending','in_progress',
                             'committed',
                             'partial_failure',
                             'rolled_back')
        started_at      TIMESTAMP
        completed_at    TIMESTAMP
        created_by      VARCHAR

    deployment_steps
        id              UUID PRIMARY KEY
        transaction_id  UUID REFERENCES
                        deployment_transactions(id)
        order_index     INTEGER
        target_type     ENUM('host','switch','router')
        target_id       UUID
        interface_name  VARCHAR
        old_hash        VARCHAR(64)
        new_hash        VARCHAR(64)
        status          ENUM('pending','applied',
                             'confirmed','failed',
                             'rolled_back')
        applied_at      TIMESTAMP
        error_message   TEXT

    bootstrap_tokens
        id              UUID PRIMARY KEY
        token_hash      VARCHAR(64) NOT NULL UNIQUE
                        (SHA-256 of the token's 32 bytes)
        tenant_id       UUID REFERENCES tenants(id)
        team_id         UUID REFERENCES teams(id)
        host_id         UUID REFERENCES hosts(id)
                        (the host the token is for. NULL only
                         where the controller checks the
                         connection's source address; checked
                         again when the token is used, which then
                         works only for a host whose agent_host_id
                         is NULL, Section 10.2)
        via_proxy       BOOLEAN NOT NULL DEFAULT FALSE
                        (accepted only from a listed proxy, Section
                         10.2; only with a host_id, enforced by a
                         CHECK)
        created_by      VARCHAR NOT NULL
        created_at      TIMESTAMP NOT NULL
        expires_at      TIMESTAMP NOT NULL
                        (24 hours after created_at by default,
                         at most 7 days; enforced by a CHECK)
        used_at         TIMESTAMP
        used_by_host    UUID REFERENCES hosts(id)
        certificate_id  UUID REFERENCES agent_certificates(id)
                        (the certificate issued for it, repeated
                         until its first use, Section 10.2)
        revoked         BOOLEAN DEFAULT FALSE

    agent_certificates
        id              UUID PRIMARY KEY
        host_id         UUID REFERENCES hosts(id)
                        (NULL only for a certificate of our CA
                         found after a restore whose host ID no
                         host has, Section 10.9)
        agent_host_id   UUID NOT NULL
                        (the host ID in this certificate. An
                         agent_host_id that appears here for one
                         host is refused for every other, so
                         rows are kept after revocation)
        serial_number   VARCHAR NOT NULL UNIQUE
        certificate     BYTEA NOT NULL          (DER)
        ca_chain        BYTEA[] NOT NULL
                        (DER, exactly as sent with it; empty for
                         an unknown certificate, below)
        public_key_hash BYTEA NOT NULL
                        (SHA-256 of the SubjectPublicKeyInfo)
        issued_at       TIMESTAMP NOT NULL
        expires_at      TIMESTAMP NOT NULL
        first_used_at   TIMESTAMP
                        (start of the first authenticated stream
                         with it, not the TLS handshake)
        revoked_at      TIMESTAMP
        revoke_reason   VARCHAR
                        ('unknown': of our CA but not in the
                         database; added when it was shown)
        settled_at      TIMESTAMP
                        (an administrator closed a case about it
                         as a copy: refusals open no case, but
                         raise an alert from one hour after that
                         on. Cleared by an audited undo. Never
                         set by an enrollment)
        refusals        BIGINT NOT NULL DEFAULT 0
        last_refused_at TIMESTAMP
        last_refused_ip INET
        is_active       BOOLEAN DEFAULT TRUE

    continuity_cases    (Section 10.8; at most one open per host,
                         by a unique index on host_id where
                         resolved_at is NULL. There is evidence
                         of two machines if entries show more than
                         one different value, or if the host's
                         stream_opened_at or stream_seen_at is
                         later than opened_at)
        id              UUID PRIMARY KEY
        host_id         UUID NOT NULL REFERENCES hosts(id)
        opened_at       TIMESTAMP NOT NULL
        last_seen_at    TIMESTAMP NOT NULL
        refusals        BIGINT NOT NULL
        other_values    BIGINT NOT NULL DEFAULT 0
                        (refusals of values beyond the entries)
        resolved_at     TIMESTAMP
        resolution      ENUM('accepted','copy','re_enrolled',
                             'decommissioned')
        resolved_by     VARCHAR

    continuity_case_entries
                        (what refused machines showed; at most 8
                         per case)
        id              UUID PRIMARY KEY
        case_id         UUID NOT NULL
                        REFERENCES continuity_cases(id)
        kind            ENUM('behind','ahead','missing',
                             'certificate')
        counter         BIGINT
        value_hash      BYTEA
        certificate_serial VARCHAR NOT NULL
        source_ips      INET[]          (at most 8)
        first_seen_at   TIMESTAMP NOT NULL
        last_seen_at    TIMESTAMP NOT NULL
        refusals        BIGINT NOT NULL

    alerts              (at most one open per kind, host and
                         token)
        id              UUID PRIMARY KEY
        kind            ENUM('token_misuse','two_machines',
                             'refused_hosts','unknown_hosts',
                             'continuity_unsaved',
                             'continuity_unfinished',
                             'expired_certificate',
                             'expired_unchecked',
                             'settled_certificate',
                             'enforce_to_audit',
                             'ruleset_mismatch',
                             'rulesets_waiting',
                             'needs_attention')
                        ('expired_certificate' is unproven,
                         Section 10.4; 'expired_unchecked' (more of
                         these than are looked up) is one for the
                         controller; 'enforce_to_audit' is raised
                         by an enrollment, Section 4.4;
                         'refused_hosts', 'unknown_hosts' and
                         'rulesets_waiting' stand for all hosts
                         together;
                         'rulesets_waiting' and
                         'needs_attention' are those of
                         docs/controller-recovery-design.md)
        host_id         UUID REFERENCES hosts(id)
        token_id        UUID REFERENCES bootstrap_tokens(id)
        opened_at       TIMESTAMP NOT NULL
        last_seen_at    TIMESTAMP NOT NULL
        occurrences     BIGINT NOT NULL
        details         JSONB           (bounded; no secrets)
        closed_at       TIMESTAMP
        closed_by       VARCHAR
                        ('two_machines' and 'refused_hosts' close
                         with their cases; all others are closed
                         by an operator)

    controller_state    (one row)
        maintenance_since TIMESTAMP     (Section 10.9)
        maintenance_by  VARCHAR
        policy_confirmed_at TIMESTAMP
        policy_confirmed_by VARCHAR
        generations_raised_at TIMESTAMP
                        (every operator start in maintenance mode
                         sets maintenance_since to the present
                         time and the last three to NULL, in one
                         transaction, before anything else)

    ruleset_signing_keys
        key_id          SMALLINT PRIMARY KEY
        public_key      BYTEA NOT NULL
        private_key_ref VARCHAR NOT NULL
                        (KMS/HSM reference; the private key is
                         never stored in the database)
        created_at      TIMESTAMP NOT NULL
        retired_at      TIMESTAMP

    compile_jobs
        id              BIGSERIAL PRIMARY KEY
        host_id         UUID REFERENCES hosts(id)
        reason          VARCHAR NOT NULL
        created_at      TIMESTAMP NOT NULL
        claimed_by      VARCHAR
        claimed_at      TIMESTAMP
        (claimed with SELECT ... FOR UPDATE SKIP LOCKED;
         Section 7.7)

    audit_log
        id              BIGSERIAL PRIMARY KEY
        timestamp       TIMESTAMP NOT NULL DEFAULT NOW()
        actor           VARCHAR NOT NULL
        action          VARCHAR NOT NULL
        entity_type     VARCHAR NOT NULL
        entity_id       UUID
        layer           ENUM('platform','tenant','team')
        details         JSONB
        source_ip       INET


## 21. API Specification

### 21.1 Authentication and Authorization

    Human users:
        Authentication: OIDC (Keycloak, Entra ID, or similar)
        Authorization:  Role-based, from OIDC group claims

    Agents:
        Authentication: mTLS client certificates
                        (issued by controller CA)
        Authorization:  Host found by the certificate's serial
                        number (Section 10.4); the host ID in
                        its SAN must be the one recorded for
                        that certificate and for the host.
                        Each stream must then pass the
                        continuity check (Section 10.8)

    Roles:
        platform_admin  Full access to all layers, objects,
                        hosts, network devices, audit log.
        tenant_admin    Manage Layer 1 policies and tenant-
                        scoped objects. Read-only Layer 0.
                        Scoped to own tenant.
        team_member     Manage Layer 2 policies and team-
                        scoped objects. Read-only Layers 0
                        and 1. Scoped to own team.
        auditor         Read-only access to all policies,
                        objects, hosts, and audit log.

    Milestone 1a:
        The same REST API with a subset of endpoints (hosts,
        tokens, platform policy and objects, compile and
        deploy, continuity cases without accepting many at once,
        alerts, maintenance mode without reading the log back in,
        audit log), authenticated with static admin
        tokens stored hashed in the database. surma-cli uses
        only this API and never connects to the database.
        OIDC and RBAC replace admin tokens in Milestone 1b.

### 21.2 REST Endpoints

    Hosts:
        GET     /api/v1/hosts
        GET     /api/v1/hosts/{id}
        GET     /api/v1/hosts/{id}/policy
        GET     /api/v1/hosts/{id}/enforcement-chain
        GET     /api/v1/hosts/{id}/status
        POST    /api/v1/hosts/{id}/sync
        POST    /api/v1/hosts/{id}/decommission
        POST    /api/v1/hosts/{id}/reactivate
                (both platform_admin; Section 10.4)
        POST    /api/v1/hosts/{id}/continuity/accept
                (platform_admin; the SHA-256 of the value, or
                 "missing". A confirmation is needed if there is
                 evidence of two machines or the value is in no
                 entry of the case; Section 10.8)
        POST    /api/v1/hosts/{id}/continuity/unsettle
                (platform_admin; the serial number of a settled
                 certificate, which then opens cases again)

    Host Groups:
        GET     /api/v1/host-groups
        POST    /api/v1/host-groups
        GET     /api/v1/host-groups/{id}
        PUT     /api/v1/host-groups/{id}
        DELETE  /api/v1/host-groups/{id}
        GET     /api/v1/host-groups/{id}/members

    Address Objects:
        GET     /api/v1/address-objects
        POST    /api/v1/address-objects
        PUT     /api/v1/address-objects/{id}
        DELETE  /api/v1/address-objects/{id}

    Address Groups:
        GET     /api/v1/address-groups
        POST    /api/v1/address-groups
        PUT     /api/v1/address-groups/{id}
        DELETE  /api/v1/address-groups/{id}

    Service Objects and Groups:
        (same CRUD pattern as address objects/groups)

    Policies:
        GET     /api/v1/policies
        POST    /api/v1/policies
        GET     /api/v1/policies/{id}
        PUT     /api/v1/policies/{id}
        DELETE  /api/v1/policies/{id}
        GET     /api/v1/policies/{id}/rules
        POST    /api/v1/policies/{id}/rules
        PUT     /api/v1/policies/{id}/rules/{rule_id}
        DELETE  /api/v1/policies/{id}/rules/{rule_id}
        POST    /api/v1/policies/{id}/rules/reorder

    Compilation and Deployment:
        POST    /api/v1/compile
        POST    /api/v1/compile/host/{id}
        POST    /api/v1/deploy/host/{id}
        POST    /api/v1/deploy/tenant/{id}
        POST    /api/v1/deploy/all
        GET     /api/v1/deploy/transactions
        GET     /api/v1/deploy/transactions/{id}
        POST    /api/v1/deploy/transactions/{id}/rollback

    Network Devices:
        GET     /api/v1/network-devices
        GET     /api/v1/network-devices/{id}
        GET     /api/v1/network-devices/{id}/interfaces
        GET     /api/v1/network-devices/{id}/interfaces/
                {name}/filter
        GET     /api/v1/network-devices/{id}/tcam-usage

    Bootstrap Tokens:
        POST    /api/v1/tokens
                (without a host only where source addresses are
                 checked, and then only for hosts that have never
                 enrolled. For a host that was enrolled before,
                 the answer has its mode and audit_until)
        GET     /api/v1/tokens
        DELETE  /api/v1/tokens/{id}

    Continuity Cases (Section 10.8; changes by platform_admin
    only):
        GET     /api/v1/continuity-cases
        GET     /api/v1/continuity-cases/{id}
                (with the host's mode and audit_until, as in the
                 answer to accepting)
        POST    /api/v1/continuity-cases/{id}/close
                (closed as a copy. A confirmation is needed if
                 this settles a certificate)
        POST    /api/v1/continuity-cases/accept
                (after Milestone 1a, Section 23.1.
                 Many: a list of case IDs, and the time since
                 which no machine may have been accepted or heard
                 for the host, required. The controller checks
                 each case itself and returns those it left out,
                 with the reason)
        GET     /api/v1/continuity-cases/unknown-certificates
                (certificates whose host ID no host has)

    Alerts:
        GET     /api/v1/alerts
        POST    /api/v1/alerts/{id}/close

    Maintenance mode (platform_admin; Section 10.9):
        GET     /api/v1/maintenance
        POST    /api/v1/maintenance/confirm-policy
        POST    /api/v1/maintenance/raise-generations
                (refused unless policy_confirmed_at is set. An
                 optional lower limit: the highest generation in
                 the controller's log)
        POST    /api/v1/maintenance/end
                (refused unless policy_confirmed_at and
                 generations_raised_at are both set)

    Audit:
        GET     /api/v1/audit-log
        GET     /api/v1/audit-log?entity_type=X&entity_id=Y

    Agent (own protocol, agent-initiated; not part of the REST
    API; Section 9):
        surma-enroll/1            (enrollment port, TLS without
                                   client certificate)
        surma-stream/1            (stream port, mTLS)


## 22. Security Considerations

### 22.1 Agent Security

    - Neither service runs as root, and each has its own user.
      The Network Agent has no capabilities; the Firewall
      Helper holds only CAP_NET_ADMIN and is confined by
      seccomp, Landlock and systemd sandboxing
      (docs/linux-agent-security-spec.md).
    - One program does run as root: surma-host-id creates the
      host ID once and ends. It has no capabilities and no
      network, and can write only /etc/surma/identity (spec §9;
      accepted by the user, ADR 0005 U3).
    - The two services talk over a Unix socket in a directory
      that only root can write. Only the Network Agent's user
      can connect to it (spec §16).
    - NEVER listens on any port. All connections are initiated
      outbound to the controller.
    - Accepts instructions only over the mTLS stream, from a
      controller whose certificate chains to the pinned CA.
    - The helper accepts only typed, bounded records, verifies
      the controller's signature on every ruleset, and touches
      only table inet surma. Nothing the controller sends is
      interpreted as nftables syntax or as a command.
    - The preamble, self-preservation rules and default deny
      are fixed in the helper; the controller cannot remove
      them.
    - Private keys are generated on the host and never leave
      it, except in a copy of the whole machine (Section 10.8).
      Bootstrap tokens give one certificate to one key, are
      time-limited and, by Section 10.2, bound to a host.
    - Binaries are distributed as signed packages, installed
      root-owned and not writable by either service's user.

### 22.2 Controller Security

    - OIDC authentication for human users (static admin
      tokens in Milestone 1a).
    - mTLS for the agent stream; enrollment on a separate
      listener. Host identity is taken from the client
      certificate only.
    - Tokens, private keys and continuity values are never
      logged. The database holds only hashes of tokens and
      continuity values.
    - All policy changes logged in audit_log with actor,
      timestamp, and full change details, and in the
      controller's own log outside the database (Section 10.9).
    - Policy compilation happens server-side. Agents receive
      only validated, signed rulesets.
    - Changes to Layer 0 policies and platform objects require
      approval by a second platform admin.
    - Rate limiting on API endpoints.
    - The enrollment port has 256 places for connections, each
      for one request, and handles 16 requests at a time. If the
      places are taken, a newcomer takes one of the source
      address that holds the most; connections older than a
      second give way before all others. A host can pass 10
      continuity checks per minute from one address (ADR 0007,
      D6). Enrollment can be restricted by source address.

### 22.3 Network Device Security

    - Credentials in Vault, not in Surma database.
    - NETCONF over SSH only (TCP 830).
    - Commit confirmed with automatic rollback.
    - Self-lockout prevention: compiler verifies it will
      not block its own management access.
    - Routing protocol protection: compiler verifies it
      will not block OSPF/BGP/IS-IS adjacencies.
    - Agent connectivity protection: compiler verifies
      it will not block agent-to-controller traffic for
      hosts behind the device. For a host that uses an HTTP
      proxy this is the traffic to the proxy; how the
      compiler learns of it is open (ADR 0007, O4).

### 22.4 Controller Compromise

The controller is the most valuable target in the system. An
attacker who controls it can push any policy to every host and,
holding the NETCONF credentials, to every router and switch.
"Agents keep the last known good policy" does not help; the
attacker simply sends a new policy. Ruleset signatures do not
help either, because the controller holds the signing key.

What limits the damage:

    - Hosts: a malicious ruleset can open or close ports
      within table inet surma. It cannot remove the preamble,
      the self-preservation rules or the default deny, cannot
      touch other tables, and cannot execute anything on the
      host.
    - Network devices: commit confirmed limits accidental
      damage, not deliberate damage.

What makes compromise harder:

    - Minimal exposure: only the agent ports and the API are
      reachable; admin access requires OIDC with MFA.
    - Two-person approval for Layer 0 changes (Section 22.2).
    - Device credentials in Vault with short-lived leases,
      scoped to the filter configuration where the device
      supports it.
    - The issuing CA key and the ruleset signing key in an HSM
      or KMS where available.

A stronger option is to move ruleset signing to an approval
service separate from the controller (Open Question 14).

### 22.5 Defense-in-Depth Summary

    Threat                        Mitigation
    ──────────────────────────────────────────────────────
    Compromised host agent        Router filter enforces
                                  (stateless; Section 6.7).
                                  Switch filter enforces for
                                  physical hosts (Milestone 4).

    Compromised Network Agent     Can install only rulesets
    (process only)                the controller signed for
                                  the host. Cannot change the
                                  host ID, or signal or trace
                                  the helper (spec §56).

    Network Agent crashes         The helper keeps repairing
    or is stopped                 the table without it (spec
                                  §41).

    Compromised host root         Router + switch enforce.
    (agent disabled)              Agent has zero listening
                                  ports so is not an entry
                                  vector.

    IP spoofing from host         Switch IP Source Guard for
                                  physical hosts (Milestone 4).
                                  Router subnet-level check or
                                  uRPF (Milestone 3).

    Controller compromise         See Section 22.4.

    Controller unreachable        Fail-static. Optional
                                  failsafe after timeout.

    Host reboot while controller  Last ruleset restored from
    unreachable                   local state before the
                                  network comes up.

    Another tool flushes the      Helper restores its table
    host's ruleset                from memory once it knows
                                  (spec §42).

    Bad ACL pushed to router      Commit confirmed with
                                  automatic rollback.

    Bad ACL pushed to switch      Commit confirmed. Worst
                                  case affects the ports
                                  sharing that filter.

    TCAM exhaustion               Budget tracking with
                                  hard limit at 95%.

    Stale topology data           Periodic reconciliation
                                  via topology service.
                                  Unknown topology = skip
                                  switch enforcement, not
                                  guess.

    Rogue agent enrollment        Time-limited tokens, each for
                                  one key; identity, tenant and
                                  team matched against the
                                  inventory; source address
                                  checked, or a token that
                                  names its host, as it always
                                  must for a host enrolled
                                  before.

    Agent cert compromise         30-day lifetime. Revocation
                                  checked on every stream.

    Copy of an enrolled VM        Noticed once both machines have
                                  connected; one is refused and
                                  an alert is raised. Not
                                  prevented (Section 10.8).

    Lockout at enrollment         New hosts start in audit
                                  mode (Section 4.4).


## 23. Milestones and Implementation Plan

### 23.1 Milestone 1a: Enrollment and Host Enforcement

    Target:     First milestone. A thin, complete slice.

    Deliverables:
        - The agent protocol (enrollment and agent stream; ADR
          0007) and the canonical ruleset format, both with
          test vectors shared by Go and Rust
        - Controller (Go):
            * PostgreSQL schema: hosts, tokens, certificates,
              policies, rules, objects, compile jobs, signing
              keys, audit log
            * Built-in CA with CSR enrollment, renewal and
              revocation; separate enrollment listener
            * Ruleset compilation, signing and generation
              allocation
            * Agent stream; fan-out with LISTEN/NOTIFY as
              wake-up plus reconciler
            * Detection of copied hosts: the continuity check,
              cases and alerts (Section 10.8; ADR 0006, U4)
            * The controller's own log outside the database, and
              the maintenance mode for a restored database
              (Section 10.9; ADR 0006, U8)
            * Minimal REST API with static admin tokens
        - Policy model with the Platform layer and the fixed
          default deny; dual-stack; AUDIT and ENFORCE modes
        - Agent (Rust, linux/amd64):
            * Network Agent and Firewall Helper as two services
              with separate users (ADR 0005), with seccomp
              enforcing and Landlock enabled; surma-host-id
            * Enrollment, stream with the continuity check,
              reconnection, renewal; an optional HTTP proxy
              (ADR 0007, D8)
            * Typed IPC, signature verification, atomic
              netlink apply (spec §25, ADR 0002)
            * Saved ruleset and restore at boot; the helper's
              Type=notify readiness; a watchdog for each service
            * Self-healing from nftables change events; drift
              by presence, flags, marker, base chains and
              counts
            * Self-preservation rules
        - surma-cli: tokens, hosts (pre-registered until
          Netbox sync exists), platform policy, continuity
          cases (one at a time), alerts, maintenance mode; uses
          the API
        - Packaging: systemd units, sysusers.d, tmpfiles.d,
          modules-load.d, CA and ruleset public keys
        - Test harness: namespace-based nftables tests, golden
          rulesets, fuzzing, boot tests in virtual machines
          (spec §44)
        - Audit logging

    Later, but required before a large rollout (the user's
    decision, ADR 0006, U8; no number of hosts was decided):
        - A command that reads the controller's log back in after
          a database restore
        - Accepting many hosts at once (Section 10.8)

    Value:
        Every enrolled host gets a centrally managed, audited,
        signed default-deny policy, introduced safely through
        audit mode.

### 23.2 Milestone 1b: Hierarchy, Delegation and Inventory

    Deliverables:
        - Tenant and Team layers; host groups
        - Object model with downstream delegation
        - OIDC authentication and RBAC, replacing admin tokens
        - Two-person approval for Layer 0 changes
        - Netbox sync (hosts, tenants, teams, IPs, MACs)
        - Rule-by-rule drift comparison (spec §42)
        - Agent for linux/arm64
        - Optional failsafe

    Value:
        Platform admins enforce management access and
        monitoring. Tenant admins template their tier. Teams
        manage their own application ports.

### 23.3 Milestone 2: Topology Service

    NOTE: This is a SEPARATE PROJECT, not part of Surma.

    Deliverables:
        - Topology service with its own repository, API, and
          deployment
        - Data sources: Netbox cables and interfaces, switch
          MAC and LLDP tables (SNMP), vCenter and Proxmox
          VM-to-host mapping
        - REST API:
            * GET /topology/host/{id}/path
            * GET /topology/switch/{id}/connected-hosts
            * GET /topology/subnet/{prefix}/devices
        - path_changed events
        - Periodic full reconciliation; confidence scoring

    With switch enforcement limited to physical hosts, Surma
    needs only static topology (Netbox cables, IPAM
    subnet-to-interface mapping) for Milestones 3 and 4. The
    topology service can be built in parallel rather than
    blocking them; live VM tracking matters only if VM switch
    enforcement is added (Open Question 13).

    Value:
        Live topology is independently useful for monitoring,
        troubleshooting, incident response and DCIM
        reconciliation.

### 23.4 Milestone 3: Router Enforcement

    Deliverables:
        - Policy compiler: JunOS router backend
        - Aggregation engine (merge all host policies behind a
          router interface)
        - Reverse rule generation for stateless filtering
          (Section 6.7)
        - Mixed subnet handling (managed + unmanaged)
        - Intra-subnet rule exclusion
        - Subnet-level source validation (uRPF where
          supported, otherwise a filter term with a DHCP
          exception)
        - Network device deployer:
            * NETCONF push for Juniper MX/SRX
            * Commit confirmed safety mechanism
        - Pre-deployment validation:
            * Syntax validation
            * Self-lockout prevention
            * Routing protocol protection
            * Agent connectivity protection
        - Deployment transactions and ordering
          (Section 16)
        - Device state tracking
        - TCAM budget tracking

    Value:
        Inter-subnet traffic is filtered at the router even if
        a host agent is compromised. Covers all traffic
        entering or leaving a subnet and is unaffected by VM
        migration.

### 23.5 Milestone 4: Switch Enforcement (Physical Hosts)

    Deliverables:
        - Policy compiler: JunOS switch backend
          (family ethernet-switching)
        - Shared port filters keyed by policy hash
        - Anti-spoofing via IP Source Guard (fallback: ingress
          filter), non-optional
        - Selective layer enforcement (Section 15.2)
        - TCAM budget tracking with hard limits
        - Device capability profiles, with a lab test per
          switch model
        - Canary deployment support
        - Dry-run and diff modes

    Value:
        Anti-spoofing prevents IP forgery from compromised
        physical hosts. Intra-subnet traffic to physical hosts
        is filtered at the switch even when it does not cross
        the router.

### 23.6 Summary

    Milestone  Enforcement Points          VMs
    ─────────────────────────────────────────────────────
    1a, 1b     EP0 (host)                  Agent runs in VM.

    2          EP0 + topology service      Not yet consumed.
               (separate project)

    3          EP0 + EP1 (router)          Router unaffected
                                           by migration.

    4          EP0 + EP1 + EP2 (switch)    EP2 for physical
                                           hosts only.


## 24. File System Layout

### 24.1 Agent (Linux)

All of the agent's configuration is in /etc/surma, as the user
decided. The other places were proposed with it, and the user's
answer does not mention them (ADR 0005, U9). Spec §9 has the same
table and is normative. Users: surma-agent and surma-helper, each with a group
of the same name. Group surma has both as members and is only an
extra group.

    Path                       Owner:group          Mode
    ─────────────────────────────────────────────────────────
    /etc/surma/                root:surma           0750
      surma.conf               root:surma           0640
        Settings that both services use
      identity/                root:surma           0750
        host-id                root:surma           0640
        Host UUID, created once by surma-host-id
      agent.conf               root:surma-agent     0640
        Settings of the Network Agent
      ca.pem                   root:surma-agent     0640
        Pinned controller root CA
      bootstrap-token          root:surma-agent     0640
        Enrollment token; removed by root once the host has
        enrolled (Section 10.2)
      helper.conf              root:surma-helper    0640
        Settings of the Firewall Helper (optional)
      ruleset-keys/            root:surma-helper    0750
        <id>.pub               root:surma-helper    0640
        Ruleset signature public keys
      failsafe.conf            root:surma-helper    0640
        Optional failsafe policy

    /var/lib/surma/            surma-agent:         0700
                               surma-agent
      Each file                surma-agent:         0600
                               surma-agent
        enroll-key.pem   Private key (generated locally), until
                         the host has a certificate
        credentials.pem  Private key, client certificate and CA
                         chain, in one file
        credentials.new.pem
                         The same after a renewal, until the
                         controller has accepted it (Section 10.3)
        continuity       Continuity value of the last stream
                         (Section 10.8)
        Each of these is written as <name>.tmp first.
        ruleset.bin      Last committed canonical ruleset and its
                         signature (restored at boot)
        ruleset.bin.new  The same for a ruleset whose commit is
                         not confirmed (spec §42)
        ruleset.bin.tmp  Either of them while it is written

    /run/surma/                root:root            0755
      helper.sock              surma-agent:         0600
                               surma-agent
        Created by systemd; the Network Agent connects to it

    Package files (root:root):
        /usr/lib/surma/surma-agent
        /usr/lib/surma/surma-helper
        /usr/lib/surma/surma-host-id
        /usr/lib/systemd/system/
            surma.target        starts and stops both services
            surma-helper.socket
            surma-helper.service
            surma-agent.service
            surma-host-id.service
            surma-agent.service.d/
                ip-allow.conf   IPAddressAllow= generated from
                                surma.conf (spec §39)
        /usr/lib/sysusers.d/surma.conf        users and groups
        /usr/lib/tmpfiles.d/surma.conf        /run/surma (spec §4)
        /usr/lib/modules-load.d/surma.conf    modules the helper's
                                              probe needs (spec §39)

No status files are written: systemctl status surma-helper shows the
host's state, and so does the controller. If a service does not
start, journalctl -u surma-helper or journalctl -u surma-agent shows
why; systemctl status may show only the exit status.

In /etc/surma, owner, group and mode must be those above. A stricter
mode is accepted if the group keeps what it needs: read (r) for a
file, search (x) for /etc/surma and identity/, and both for
ruleset-keys/. So 0440 is accepted for a file and 0710 for
/etc/surma, but not 0740 for /etc/surma; 0644, 0755 or another group
is never accepted. A program that finds something
else in a path it reads logs the path, what it found and what it
expects, and ends. The one exception is agent.conf (Section 25.1).
No program reads ca.pem and bootstrap-token yet; their check comes
with issue #37. Spec §9 has the exact rule (ADR 0005, U17).

The package creates /etc/surma, identity/ and ruleset-keys/ when it
is installed, each only if it is missing, and never changes one that
exists (issue #55). A configuration management tool may put
/etc/surma and everything in it in place before the first start:

    - after the package was installed: fill the directories, then
      start Surma (below). Installing does not start it;
    - before it is installed: create the groups surma, surma-agent
      and surma-helper first, then the directories and files as
      above, install the package, and start Surma.

The first start is done with a command of the package that writes the
IPAddressAllow= list of surma-agent.service from surma.conf, has
systemd read it, and starts surma.target (issue #55; ADR 0007, D8).
Starting surma.target alone does not write the list, and without it
the Network Agent cannot reach the controller. The list stays over a
reboot. The command does not exist yet, and until issue #41 nothing
needs it.

surma-host-id then only adds identity/host-id. It does not create
identity/, and creates no ID if that directory is missing or fails
the check. A host-id supplied in advance is kept and must be a
different one on every host (spec §9).

This describes the target. The code on main has all three programs.
surma-host-id creates identity/host-id, through a temporary file
beside it, and writes nothing else. The helper reads surma.conf,
helper.conf, failsafe.conf, ruleset-keys/ and identity/host-id. The
Network Agent reads only surma.conf, agent.conf and ruleset.bin so
far, and writes none of the files above; it will read host-id with
issue #37. The systemd units and the files for the users and groups,
/run/surma and the kernel modules exist in agent/packaging/. Still
missing is the package that installs them (issue #55), and with it
ip-allow.conf. Until then nothing starts the programs on a host, so
no host gets a host-id.

/etc/surma and /var must not be on a network file system: the
network waits for the helper at boot, and the helper would wait for
the network (spec §4, Risks at boot).

There are no nftables ruleset files: the helper builds rules
through netlink from memory, and restores come from ruleset.bin.
Ruleset history is kept by the controller (Section 16.5), not the
host. Logs go to stderr and journald; there is no /var/log/surma.

The Firewall Helper reads the files it needs (surma.conf,
helper.conf, failsafe policy, public keys, host ID) itself, at its
start. After that it has no filesystem access (spec §9, §32). A
change to them takes effect when surma-helper.service is
restarted. The Network Agent reads host-id again at every
connection to the helper.

### 24.2 Controller

    /etc/surma-controller/      configuration of the controller

It is separate from /etc/surma, so that a machine can be a
controller and a managed host at the same time without either's
users reading the other's files. The user decided on this
directory (ADR 0005, U9). Its files, owners and modes are defined
with the controller.


## 25. Configuration Reference

### 25.1 Agent Configuration

There are three files (ADR 0005, U13). surma.conf holds only the
settings that both services use:

    # /etc/surma/surma.conf

    [controller]
    stream_port      = 9443
    enrollment_port  = 9444
    # The controller's addresses. The agent connects to these and
    # resolves no names. Also for the self-preservation rules and
    # the IPAddressAllow= list of surma-agent.service.
    addresses        = 10.46.10.5, 10.46.10.6, 2001:db8:46:10::5
    # Optional HTTP proxy, both keys or neither. The agent then
    # connects only through it, to the endpoint in agent.conf, and
    # the rules and the list name the proxy instead (ADR 0007, D8).
    # proxy_address  = 10.0.0.8
    # proxy_port     = 3128

agent.conf holds the settings of the Network Agent. Only endpoint
is required; the other values shown are the defaults:

    # /etc/surma/agent.conf

    [controller]
    # The name in the controller's certificate, and the one a
    # proxy is asked for.
    endpoint              = surma.example.com
    # Only for a proxy that allows a single port: another name of
    # the controller for enrollment. Default: endpoint.
    # enrollment_endpoint = surma-enroll.example.com
    ca_cert               = /etc/surma/ca.pem

    [bootstrap]
    token_file            = /etc/surma/bootstrap-token

    [security]
    landlock_required     = true    # refuse to start without Landlock

    [timers]
    heartbeat_interval    = 60      # seconds
    status_poll_interval  = 30      # seconds (helper status, drift)
    failsafe_timeout      = 0       # seconds, 0 = disabled
    reconnect_max_backoff = 60      # seconds

    [logging]
    level                 = info    # debug, info, warn, error

helper.conf holds the settings of the Firewall Helper. The file is
optional, and the values shown are the defaults:

    # /etc/surma/helper.conf (optional)

    [timers]
    # How long the network waits at boot for the rules to be
    # restored. Less: it may start earlier without rules. More:
    # a host that cannot restore them is unreachable for longer.
    boot_wait_limit   = 30      # seconds, 10 to 300

    [security]
    landlock_required = true    # refuse to start without Landlock

Certificate, key and state paths are fixed under /var/lib/surma
and are not configurable.

Each service reads surma.conf and its own file, checks each as a
whole, and rejects it as a whole if any line is malformed or names
an unknown section or key. A key in the wrong file is unknown
there. The log names the file, the line and the kind of error, not
the right file:

    Key                                      Belongs in
    ─────────────────────────────────────────────────────────
    addresses, stream_port,                  surma.conf
    enrollment_port, proxy_address,
    proxy_port
    endpoint, enrollment_endpoint,           agent.conf
    ca_cert, token_file,
    heartbeat_interval, level,
    status_poll_interval, failsafe_timeout,
    reconnect_max_backoff
    boot_wait_limit                          helper.conf
    landlock_required                        agent.conf and
                                             helper.conf, each for
                                             its own service

What a mistake does (spec §9). A wrong owner, group or mode of the
file is a mistake too (Section 24.1):

    surma.conf    Neither service starts. A missing file is a
                  mistake too.
    helper.conf   The helper does not start. If the file is
                  missing, the defaults apply, which is logged.
    agent.conf    The helper is not affected. The agent restores
                  the saved rules, but uses nothing from the file
                  and does not contact the controller, which sees
                  the host as disconnected. A failsafe_timeout set
                  in the file is then off too, so the agent does
                  not enter the failsafe. A missing file is a
                  mistake too. Without Landlock in the kernel, the
                  agent does not start and restores nothing.

The code on main does this too, except for what needs code that is
still missing. There is no Landlock yet (issue #31), so
landlock_required has no effect and is accepted with any value.
Nothing contacts the controller or enters the failsafe yet, with
or without a usable agent.conf (issue #41). The keys proxy_address,
proxy_port and enrollment_endpoint are planned only: today they are
unknown keys, so a file that contains one is rejected.

After a change, also of an owner, a group or permissions, restart
the services that read the file: a mistake then shows at once, and
the rules stay in the kernel, although nobody repairs them until
the helper runs again. Otherwise it shows at the next boot, where a
helper that does not start leaves the host without Surma's rules
until the mistake is corrected, and the network does not wait for it
(spec §4). systemd repeats the start every 5 seconds.

After a change of addresses, proxy_address or proxy_port a restart is
not enough: the IPAddressAllow= list of surma-agent.service must be
written anew too, or systemd keeps the agent from the new address. The
command for the first start (Section 24.1) will do both. It does not
exist yet, and neither does the list. If the host then does not
connect, see spec §42, Changed addresses.

A host with another token_file needs a drop-in for
surma-host-id.service, whose condition names the default path
(ADR 0005, A10).

### 25.2 Enforcement Scoping (Controller-Side, Per Layer)

Part of the controller's configuration, in /etc/surma-controller/
(Section 24.2).

    [layer.platform]
    enforce_on_host     = true      # always true, not optional
    enforce_on_router   = true
    enforce_on_switch   = true

    [layer.tenant]
    enforce_on_host     = true
    enforce_on_router   = true
    enforce_on_switch   = true

    [layer.team]
    enforce_on_host     = true
    enforce_on_router   = true      # false saves TCAM, but see
    enforce_on_switch   = true      # Section 15.2

Layers can only be excluded bottom-up: excluding a layer from a
device type also excludes every layer below it. A device type with
any layer excluded runs the included layers followed by pass,
without the per-host default deny (Section 15.2).

### 25.3 Failsafe Policy

    # /etc/surma/failsafe.conf
    #
    # Applied only if failsafe_timeout > 0 and the controller
    # has been unreachable for longer than that. Installed
    # with the agent; NOT managed by the controller.

    [failsafe]
    allow_ssh_from = 10.46.10.0/24, 2001:db8:46:10::/64

When triggered, the helper rebuilds table inet surma in one
atomic batch (spec §42, Failsafe batch), with these layer
chains:

    chain platform_in {
        tcp dport 22 ip saddr 10.46.10.0/24 accept
        tcp dport 22 ip6 saddr 2001:db8:46:10::/64 accept
    }
    chain tenant_in { }
    chain team_in { }

The preamble and self-preservation rule are rebuilt identically,
or as the current helper version's if an older one built the
table. The default deny is always built as in ENFORCE, also on a
host in AUDIT mode. No other table is touched.


## 26. Future / Optional Features

These features are out of scope for the four core milestones
but are anticipated as possible future work.

### 26.1 Hypervisor-Level Enforcement

    Proxmox Firewall Backend:
        - Compile Surma policies → Proxmox firewall rules.
        - Push via Proxmox REST API.
        - Rules follow VMs on migration automatically.
        - Proxmox has a hierarchical model (datacenter,
          node, VM) that maps to Surma layers.
        - Low priority: the Proxmox environment is small.

    VMware NSX DFW Backend:
        - Requires full NSX deployment and licensing
          (NSX Advanced or VCF with vDefend add-on).
        - Not currently deployed.
        - If NSX becomes available in the future, Surma
          could push DFW rules via the NSX Policy API.
        - Rules follow VMs on vMotion automatically.

    Without hypervisor enforcement, VMs rely on:
        - EP0 (host agent) — always present.
        - EP1 (router) — unaffected by migration.
        - EP2 (switch) — topology service tracks migration
          and triggers ACL re-push. Brief gap possible.

### 26.2 Windows Host Support

    - Likely Rust, to share the protocol and Network Agent
      code with the Linux agent.
    - Uses Windows Filtering Platform (WFP) API.
    - WFP has the same trap as separate nftables tables.
      Every sublayer evaluates a packet, and a block from any
      sublayer overrides a permit from another unless the
      permit is a "hard permit". Mapping each Surma layer to
      its own sublayer would let a team block override a
      platform permit, and the default-deny block would
      override every permit.
    - Instead, use one Surma sublayer and express layer order
      through filter weights inside it (Layer 0 highest,
      default deny lowest). The highest-weight matching filter
      decides, giving the same first-match semantics as the
      nftables layout (Section 4.2).
    - Privilege separation needs its own design on Windows
      (service accounts and WFP access rights instead of
      Linux capabilities).
    - New compiler backend: wfp.
    - Same agent-controller protocol (Section 9).

### 26.3 Additional Network Vendor Backends

    Arista EOS:
        - EOS ACL syntax for switch port enforcement.
        - eAPI (JSON-RPC) or NETCONF for deployment.

    Cisco IOS-XR / NX-OS:
        - ACL syntax for router/switch enforcement.
        - NETCONF or gNMI for deployment.

### 26.4 Advanced Features

    Flow Logging and Visibility:
        - Collect nftables log output and switch ACL
          counters.
        - Build east-west traffic maps.
        - Visualize communication patterns per host,
          per tenant, per team.

    Policy Impact Analysis (What-If):
        - Before deploying a rule change, simulate the
          effect: "What traffic would this new deny rule
          block?"
        - Requires traffic flow data.

    Automatic Rule Suggestion:
        - Analyze traffic logs and suggest rules to
          allow observed legitimate traffic.
        - "Host X regularly communicates with host Y on
          port 5432. Create a rule?"

    Time-Based Rules:
        - nftables supports meta hour and meta day.
        - "Allow port 8080 from dev network during
          business hours only."
        - Adds complexity to the policy model.

    Vulnerability Scanner Integration:
        - Cross-reference open ports with vulnerability
          scan results.
        - "Port 8080 is allowed but has a known CVE.
          Alert or auto-block?"

    Web UI:
        - Visual policy editor.
        - Host and enforcement chain status dashboard.
        - Audit log viewer.
        - TCAM utilization dashboard.


## 27. Open Questions

     1. Should outbound (egress) filtering be enforced by
        default, or opt-in per tenant/team? Egress filtering
        is valuable for data exfiltration prevention but adds
        operational complexity and rule count.

     2. How should container hosts (Docker, Podman, Kubernetes
        nodes) be handled? Container runtimes manipulate
        nftables directly. The Surma agent must coexist
        without breaking container networking.
        Partially addressed in Section 13.4: Surma claims only
        table inet surma, leaves every other table to its
        owner, and does not manage forwarding. Still open:
        published container ports (translated to the forward
        path) are not covered by Surma's input policy, and the
        contract with container runtimes needs documenting.

     3. What happens when a host changes tenant or team?
        Options:
        a. Immediately recompile and push new L1 + L2.
        b. Grace period with old policies, then switch.
        c. Strip L1 + L2 to empty, require explicit
           re-policy assignment.

     4. How should LAG/MLAG/MC-LAG topologies be handled?
        A dual-homed host needs the port ACL applied to
        both member interfaces on both switches. The
        enforcement chain may have two EP2 entries.

     5. Should the system handle VxLAN/EVPN fabrics where
        the L3 gateway is distributed? In EVPN, the "router"
        function may be on the leaf itself (asymmetric IRB)
        or on spine/border (symmetric). The EP1/EP2
        distinction blurs.

     6. How should trunk ports be handled? Ports carrying
        multiple VLANs (e.g. to hypervisors with multiple
        VM networks) need VLAN-aware ACLs. JunOS family
        ethernet-switching filters differ from routed port
        filters.

     7. Should router filters include intra-subnet rules
        for defense against switch bypass, miscabling, or
        asymmetric routing? Increases TCAM usage but adds
        a safety net.

     8. What happens when the topology service has no data
        for a host? Current answer: enforce on host and
        router only, skip switch, log warning. Is this
        sufficient?

     9. Should the system verify enforcement by active
        probing? After deploying a deny rule, attempt a
        test connection to verify it is blocked. Adds
        complexity but provides true verification.

    10. How should the migration gap be handled for high-
        security VMs when switch enforcement is active?
        Options:
        a. Accept the gap (seconds). Host agent and
           router still protect.
        b. Pre-push ACLs to all hypervisor cluster ports.
           Accept TCAM cost.
        c. Mark high-security VMs with a flag that
           triggers option (b) selectively.
        Deferred together with Question 13.

    11. Should the agent support a local emergency override
        that bypasses the controller? Use case: team needs
        to open a port urgently at 3 AM and cannot reach
        the platform admin. Risk: drift and shadow rules.
        Alternative: give tenant admins broader emergency
        permissions via the API.

    12. IPv6. Resolved: dual-stack from Milestone 1a. Host
        rulesets carry separate IPv4 and IPv6 sets in one
        inet table. Still open: JunOS requires separate family
        inet6 filters, roughly doubling network TCAM usage.

    13. Should switch enforcement (EP2) be extended to VMs, or
        should VM network enforcement move to the hypervisor
        instead (Sections 18, 26.1)?

    14. Partly resolved: rulesets are signed by the
        controller and verified by the helper (Section 10.6).
        Still open: should signing move to an approval
        service independent of the controller, so that a
        compromised controller cannot push unapproved policy
        (Section 22.4)?

    15. Controller high availability. Proposed: N stateless
        controller instances behind a layer-4 load balancer,
        PostgreSQL as the only state, and each agent stream
        owned by one instance (Section 7.7). Adding a
        controller address requires updating every host's
        surma.conf, because of the self-preservation rules.
        An automatic database failover must not lose committed
        transactions, so it needs a synchronous replica.
        Otherwise revocations and policy changes would be undone
        and generations used twice (Section 10.9; ADR 0006, D17).

    16. Hosts offline for longer than the certificate
        lifetime. Proposed: "grace re-enrollment", where the
        expired certificate of a known, non-revoked host plus
        a fresh bootstrap token re-enrolls it without manual
        inventory work. Partly answered: such a host needs a new
        token and its credentials deleted, and no inventory work
        (Section 10.5, New certificate). Still open: whether it
        could do so without the step on the host.

    17. Interface-scoped matches (iif/oif) for multi-homed
        hosts. Feature bits and record space are reserved
        (Section 9.3); the design is open.


## 28. References

    nftables wiki
        https://wiki.nftables.org/

    nftables chain priorities
        https://wiki.nftables.org/wiki-nftables/index.php/
        Configuring_chains

    dog (distributed firewall manager)
        https://github.com/relaypro-open/dog

    NetBox Security plugin
        https://pypi.org/project/netbox-security/

    Google Cloud hierarchical firewall policies
        https://docs.cloud.google.com/firewall/docs/
        firewall-policies

    Windows Filtering Platform
        https://learn.microsoft.com/en-us/windows/
        win32/fwp/

    Juniper NETCONF
        https://www.juniper.net/documentation/us/en/
        software/junos/netconf/

    Juniper EX firewall filters
        https://www.juniper.net/documentation/us/en/
        software/junos/routing-policy/topics/concept/
        firewall-filter-overview.html

    Juniper MX firewall filters
        https://www.juniper.net/documentation/us/en/
        software/junos/routing-policy/topics/concept/
        firewall-filter-stateless-overview.html

    NSX-T Data Center REST API
        https://developer.broadcom.com/xapis/
        nsx-t-data-center-rest-api/latest

    Proxmox VE Firewall
        https://pve.proxmox.com/wiki/Firewall

    TLS 1.3 (RFC 8446), ALPN (RFC 7301), HTTP CONNECT (RFC 9110)
        https://www.rfc-editor.org/rfc/rfc8446.html
        https://www.rfc-editor.org/rfc/rfc7301.html
        https://www.rfc-editor.org/rfc/rfc9110.html

    Smallstep step-ca
        https://smallstep.com/docs/step-ca/
