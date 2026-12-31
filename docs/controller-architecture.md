# Controller architecture

**Status** — Proposed design for implementation and review.

## 1. Purpose and scope

The controller answers three questions for every policy change.

1. Who may make this change, and what authority may they pass on?
2. Which connections will gain or lose access, and which rules explain the difference?
3. Which enforcement points have actually activated the change?

A published revision records intent. A deployment records the attempt to enforce it. An observation records what a particular endpoint reports. These records have different lifetimes and must remain distinguishable during outages, partial deployments and recovery.

This design extends sections 4, 5, 11, 16, 20, 21 and 23 of the [system architecture](../ARCHITECTURE.md). It generalizes the authoring model while preserving the existing signed format and host evaluation order. It does not change the agent contract. Features requiring a new contract remain unavailable until both ends support them.

## 2. Component boundaries

Start with one deployable controller and a transactional relational store. Keep the following modules independently testable. Only the publication service may advance the published configuration. Only the signing service may authorize an artifact for delivery.

| Module | Responsibility |
| --- | --- |
| Administrative interface | Authenticate principals, authorize commands and filter readable fields |
| Inventory and object catalog | Reconcile external records, track ownership and resolve typed references |
| Workspace service | Store proposed changes against a base revision and detect conflicts |
| Policy engine | Evaluate ordered rules, boundaries and exceptions against a snapshot |
| Analyzer and simulator | Explain decisions, compare effective access and identify affected targets |
| Publication service | Check approvals, commit immutable revisions and record durable work |
| Compiler | Translate effective policy into bounded, target-specific artifacts |
| Enrollment and signing | Bind inventory identities to enrolled endpoints, manage credentials and sign validated generations |
| Deployment manager | Plan waves, reconcile desired and observed state and coordinate recovery |
| Audit service | Record changes, approvals, deployments and administrative actions |

Every interface uses the same commands and authorization checks. An early interface may expose only a subset. Clients must preserve unfamiliar fields when editing a supported subset or refuse the edit. The server rejects unsupported semantics before publication.

## 3. Ownership and authorization

### 3.1 Independent relationships

The administrative tree has one platform root, isolated tenant roots and arbitrary nesting within a tenant. The platform may own shared infrastructure directly. A host has one owning scope and any number of logical group memberships. A team is a scope, not a required level of nesting.

Policy calls form a separate directed acyclic graph. A scope may own several rulesets. Several callers may reference the same ruleset under different boundaries. Group membership forms another acyclic graph. Network paths may contain cycles and belong to the topology model.

Moving a scope changes inherited permissions. Moving a host changes its applicable policy. Preview both effects, including lost access and newly visible objects, before approving a move. Publish ownership and policy changes together. Never infer rule order from the organizational tree.

### 3.2 Role bindings

A binding associates a principal or principal group with a role, a scope or individual resource, and an inheritance flag. Start with roles for platform and scope administration, policy editing, approval, object maintenance, inventory, deployment, auditing and viewing.

Separate reading, referencing, changing, sharing, delegating, approving, publishing, deploying and assigning roles. Check authority at submission and again at execution. Assignment and redelegation cannot exceed the grantor's assignable authority. Where independent review is required, the author cannot approve their own change.

A user permitted to edit a ruleset still needs authority for every traffic decision it can produce. Treat edits to labels, membership, selectors, shared definitions and external mappings as potential changes to that authority. A subordinate must not control the membership of its own authority boundary. Require an independently controlled input or an approved, revision-pinned export.

### 3.3 Visibility

Objects may be private, inherited by descendants, shared with named scopes or global. A share grants reference permission independently of membership inspection. An opaque share exposes a stable handle and only authorized diagnostics. Filter simulations, diffs, audit views and errors as well as ordinary reads. Opaque sharing cannot conceal addresses from an operator who can inspect the resolved enforcement configuration.

## 4. Inventory and policy objects

Every configurable object has a stable identifier, kind, owning scope, name, revision, visibility, labels, annotations and lifecycle state. Names are unique within scope and kind. References use identifiers. Renames preserve references. Retain historical definitions and reject deletion while active dependencies remain.

| Object | Meaning |
| --- | --- |
| Host | Managed, unmanaged or external endpoint, independent of enrollment |
| Interface | Host attachment with routing domain, zone and address assignments |
| Address, range and network | Individual address, inclusive range or prefix within a family and routing domain |
| Site and zone | Physical location and logical security classification |
| Network device and enforcement point | Device inventory and the locations where it can enforce policy |
| Domain name | Future address source requiring a versioned resolution and freshness policy |
| Service | Union of protocol-specific definitions, including port intervals or message types and codes |
| Group | Typed set of compatible objects or resolved values |
| Schedule | Time interval or recurring condition with explicit time basis and expiry semantics |

A host reference selects all eligible addresses by default. Allow restrictions by interface, zone, family and routing domain. Keep floating, shared and unassigned addresses independent of a permanent host binding. Never combine overlapping address spaces from different routing domains without an explicit mapping. Reject targets that cannot distinguish the required domains.

A service definition binds its protocol to its own fields. For example, stream ports 80 and 443 plus datagram port 443 must never produce datagram port 80. Connection state belongs to the rule context.

Groups support explicit members, typed selectors, unions, intersections and differences. Resolve inclusions before exclusions. A host group contains hosts. An address group can project eligible addresses from hosts, networks and other address groups. A service group accepts only compatible services and groups.

Maintain forward and reverse references, including the attributes read by selectors. A newly matching host may have no previous membership edge. Reconsider selectors on creation, deletion and changes to relevant attributes. Record resolved memberships in the compilation snapshot.

Keep heartbeats, observed addresses, connection status and applied generations separate from desired configuration. Promote an observation to an authoritative input only through an explicit reconciliation policy.

## 5. Policy evaluation

### 5.1 Matches and order

A ruleset has an owner, revision, enforcement targets, ordered rules and an explicit default. Inline and named rulesets use the same representation. Each rule has a stable identifier, position, predicate, action, optional effects, validity interval and enabled state.

Source and destination describe the connection. Applied targets identify where to enforce the decision. Direction is relative to that enforcement point. Match fields may also constrain zones, family, routing domain, service, state and time.

Combine alternatives within a field by union and distinct fields by intersection. Subtract exclusions within a defined universe. Negation requires an explicit family and routing domain for addresses. An empty positive group matches nothing. Excluding an empty group removes nothing, so a group becoming empty can expand access. Review that change as a potential grant. An omitted required field, inaccessible reference or failed resolution is an error. Require an explicit wildcard for a universe-wide positive match.

| Action | Result |
| --- | --- |
| ACCEPT, DROP, REJECT | End evaluation with an authorized verdict |
| CONTINUE | Apply authorized effects and advance |
| RETURN | Resume the caller through its configured fallback |
| INCLUDE | Evaluate reusable logic under the caller's authority |
| DELEGATE | Evaluate a child under an additional authority boundary |

Logging and accounting are effects. A log-only rule continues. Skip disabled rules. A disabled callee produces no decision and follows the call site's fallback. Reject cycles, unbounded expansion, duplicate positions and a return from the root.

Place mandatory decisions before delegation and overridable defaults after it. The first terminal decision wins. An inclusion resumes at the next rule on return. A delegation normally resumes there too. An exclusive delegation instead applies an explicit parent-owned drop or reject on return. Validate that fallback against the parent's authority. Defaults consume the same authority as explicit verdicts.

### 5.2 Authority boundaries

A boundary statement specifies an effect, operations, traffic predicate, targets and conditions. Evaluate statements independently of order for each operation. Separate permission to accept, drop, reject, log, include and delegate. Restrict redelegation by scope and depth. Check exception management separately through administrative permissions.

For an operation and a particular call path, compute the following sets.

    boundary = union(allowed traffic) minus union(denied traffic)
    authority = intersection of every inherited boundary for the operation
    scope = intersection of call predicates and applicable targets
    permitted = requested traffic intersected with scope and authority

The platform starts with full authority within its managed universe. Each delegation requires an explicit boundary. No matching allow means no authority. A boundary neither opens traffic nor drops packets. It limits the decisions a child can make. An ordinary parent verdict already reached remains final.

Validate the requested operation within its call scope against every inherited limit. Reject publication if any in-scope portion exceeds authority. Report a counterexample where disclosure is permitted. Independently intersect during compilation and fail on an unexpected discrepancy. Never silently remove an unauthorized drop and continue to a broader allow. Cache results by snapshot, call context and target, never solely by ruleset identifier.

Only the authority controlling a restriction can approve an exception to it. Bind the exception to the restriction revision, exact operation, traffic subset, justification, approver and validity interval. Modify only that restriction for the stated interval. All other inherited limits remain. A hard deadline requires reliable local expiry even across disconnection and restart. Reject such a grant on targets without that capability.

### 5.3 Worked example

The platform first drops blocked sources, then accepts management access to managed hosts, then delegates web ingress to the application team. Remaining ingress defaults to drop. The boundary permits the team to accept stream ports 80 and 443 and to drop traffic to its own web hosts. The team drops suspended clients, accepts port 443 and returns.

| New connection to a web host | Decision | Explanation |
| --- | --- | --- |
| Blocked management source to port 22 | Drop | First platform rule wins |
| Other management source to port 22 | Accept | Mandatory rule precedes delegation |
| Suspended public client to port 443 | Drop | First team rule wins |
| Ordinary public client to port 443 | Accept | Team grant is within its boundary |
| Ordinary public client to port 80 | Drop | Team returns and platform default applies |

A proposed team grant for port 22 fails publication. Removing port 443 from the boundary also requires addressing the existing grant in the same candidate. The impact report identifies every affected call site.

For bilateral authorization, evaluate source egress and destination ingress independently. Require an explicit authorized grant at both ends when the selected profile demands it. A permissive egress default cannot stand in for consent. Report an unknown endpoint or missing enforcement coverage separately from a verified path decision.

## 6. Evaluation, compilation and explanation

Freeze the configuration revision, inventory versions, resolved sets, topology, evaluation time, target capabilities and compiler version in a manifest. Build a typed decision graph with source references. The simulator and compiler consume this graph. Preserve verdicts, fallthrough, side effects and provenance when simplifying it.

Use normalized intervals for ports and ranges, prefix indexes for networks, compact membership sets for hosts and reverse indexes for dependencies. Preserve shared sets instead of enumerating all source, destination and service combinations. Bound nesting, expansion, memory, compilation time and artifact size. Exceeding a limit produces a diagnostic and blocks publication for the affected plan.

### Host compatibility

The current host contract fixes the following order for each direction.

1. The helper applies fixed protections, including its control connection safeguards.
2. Platform rules run before the established and related connection check.
3. Established and related traffic is accepted.
4. Tenant rules run before team rules.
5. The helper applies fixed final behavior, including essential control traffic, the inbound default and the outbound default.

Preserve each direction's exact fixed behavior as specified in the system architecture, section 4. In audit mode the implicit inbound denial logs and accepts. Explicit denies still apply. The current outbound default is accept. A tenant denial cannot terminate a session already accepted by the state check.

Lower additional scopes into existing stages only when equivalent. A platform fallback intended to run after a child cannot simply be appended to the platform stage. Prove an equivalent placement or reject it. Never move a delegated verdict ahead of the state check to make it fit. A changed wire format or different fixed behavior requires a separately reviewed contract revision.

### Analysis and simulation

Report cycles, unsupported features, unresolved inputs and authority violations as errors. Flag shadowed rules, empty sets, duplicates, unreachable calls and unused objects. Analyze changes to permits, explicit denials and effects. If analysis is incomplete, report the uncertainty and prohibit automatic low-risk approval.

A simulation identifies the snapshot, time, direction, state, target and mode. Return the matched rule, call path, applicable limits, final verdict and relevant fixed behavior. Distinguish intended policy, last reported installation and actual path reachability. An unobserved device or stale host makes reachability uncertain.

## 7. Configuration transactions

### 7.1 Workspaces and review

Each workspace records a base revision and an ordered change set. Administrators may save invalid drafts. Validation resolves the candidate against a consistent inventory snapshot and compares it with the published baseline.

1. Check permissions, types, ownership, references, cycles and ordering.
2. Recompute affected selectors and the transitive dependency closure.
3. Evaluate all affected call paths, including shared objects and inherited boundaries.
4. Preview newly permitted and prohibited traffic, changed effects, affected scopes and targets. Check backend feasibility and resource limits.
5. Bind approvals to the exact candidate, baseline, authoritative inputs, effective diff and applicable review policy.

For example, one workspace may add a host to a group while another grants that group access to a database. The edits touch different records but together grant a new connection. Recompute the combined impact before accepting a merge. Require renewed approval when the reviewed inputs or meaning change.

### 7.2 Atomic publication

Use optimistic concurrency. Compare the expected head and authoritative input versions in the publication transaction. If either changed, rebase or report a conflict, then validate again. Never resolve competing edits to rule order by silently selecting the last writer.

Commit the new immutable revision, dependency manifest, approval references, audit event and durable work record together. A failed transaction exposes none of them. Use a request identifier to make retries safe. Workers recover pending work from storage after restart. Notifications only accelerate discovery.

Publication makes a revision available for deployment. A separate authorized command or recorded automatic policy selects targets and a deployment window. An undeployed publication must not advance any host's desired generation.

### 7.3 External changes

Stage external inputs with source identity, source revision, freshness and field ownership. A failed import is not an authoritative empty inventory. Quarantine conflicting ownership or incomplete imports and alert on stale dependencies.

Apply the same impact analysis as for manual edits. A trusted source may automatically publish only explicitly approved low-risk changes. Require review for newly permitted access, protected infrastructure or uncertain impact. If a necessary restriction cannot be published, report the still-active exposure and offer an independently authorized emergency restriction.

## 8. Deployment and recovery

### 8.1 Durable deployment plan

Record the revision, target set, prior state per target, dependencies, rollout waves, health gates, deadlines and recovery policy. Compare against the actual deployment baseline, which may be older than the preceding publication. Recheck approval if skipping a revision changes the reviewed impact.

Keep separate records for the configuration revision, deployment attempt, per-host generation and observed active generation. Bind signed artifacts to the enrolled identity. Allocate generations durably and monotonically. Retry an identical artifact safely. Never reuse a generation for different content. After database recovery, observe the existing maintenance and generation recovery procedure before signing resumes.

A host activates a complete generation atomically. Fleet activation is asynchronous. Delivery alone does not establish activation. Reconcile reported identity, generation and mode against the intended state. Track pending, active, failed, unreachable and superseded targets independently. A later plan must prevent stale workers from replacing newer desired state.

### 8.2 Staged rollout

Start with representative canaries, then expand in configurable waves. Gate progress on active generation reports, connectivity, service health and error thresholds. Record the evidence for automatic or manual continuation. Stop expansion on failed gates. Mark offline targets pending and reconcile on reconnect.

For paths with multiple enforcement points, respect section 16 of the system architecture. Introduce permissions from the host outward and remove permissions from the network inward. For mixed changes, validate the intermediate policy and the complete path across waves. Reject a plan that would violate a mandatory boundary or cannot fit the target. An offline host can retain old access until reconciliation. Surface that exposure explicitly.

### 8.3 Confirmed changes

A confirmed deployment records a deadline and a recovery plan before activation. Confirmation must name the exact deployment and satisfy its health checks. Serialize confirmation and timeout so only one outcome wins. Recover outstanding timers after controller restart.

On timeout the controller starts the approved recovery plan. Disconnected endpoints cannot receive that action. Offer guaranteed local recovery only where the endpoint can durably stage an authorized fallback, enforce expiry across restart and preserve generation ordering. The current host contract must be extended and tested before offering that guarantee. Leave ordinary deployments available without a confirmation guarantee.

### 8.4 Full and selective rollback

A full rollback proposes the content of a historical revision. A selective rollback reverses a change against the current head while retaining unrelated work. Detect intervening edits and changed dependencies. Revalidate both forms against current authority, inventory and mandatory restrictions. Never restore revoked privileges or expired exceptions implicitly.

Publish the result as a new revision and compile fresh generations. Preserve the original history. If a preapproved recovery plan has become invalid, halt automatic recovery, identify affected targets and escalate. Record partial recovery separately from success.

## 9. Delivery sequence and acceptance criteria

| Stage | Exposed capabilities | Required evidence |
| --- | --- | --- |
| Initial host enforcement | Platform policy, typed objects, fixed defaults, enrollment, signing and reconciliation | Deterministic compilation, dual address families, audit and enforcement behavior, restart recovery |
| Hierarchy and inventory | Tenant and team scopes, scoped roles, reusable rulesets, bounded delegation and inventory changes | Isolation, per-call authority, selector changes and impact review |
| Extended administration | Deeper scopes, sharing, independent review, simulations, staged and selective recovery | Conflict tests, filtered explanations and recovery under interruption |
| Additional enforcement points | Topology-aware plans and device-specific compilation | Path validation, capacity checks and intermediate-state tests |

These stages describe interface exposure. Stable identifiers, explicit ownership, immutable revisions, typed predicates and independent deployment state belong in the first implementation. No interface may accept an option that a downstream component silently ignores.

Use the worked decisions in section 5 as executable fixtures. Add cases for the same child under two different boundaries, an empty group under negation, overlapping routing domains, a disabled exclusive delegation, a changed selector after approval, an established connection crossing a tenant deny, and an audit-mode default. Compare the reference evaluator with the installed behavior of each supported backend.

Exercise concurrent publication, a crash between commit and notification, duplicate delivery, loss of connectivity during confirmation, a stale acknowledgement after rollback and restart during partial recovery. A successful test must establish both the decision and the recorded explanation.

## 10. Implementation decisions still required

Before enabling each dependent feature, specify quantitative resource limits, inventory freshness thresholds, approval rules for protected targets, rollout health gates and the endpoint protocol for durable expiry and local recovery. These are deployment settings or protocol decisions. They must not be inferred from interface defaults.
