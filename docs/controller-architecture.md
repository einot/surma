# Controller architecture

**Status** — Proposed architecture. This document records design decisions and acceptance criteria. A feature described here becomes available only when its entire path from authoring to enforcement has passed the applicable tests.

<details>
<summary>Contents</summary>

- [1. Abstract and executive summary](#1-abstract-and-executive-summary)
- [2. Goals and non-goals](#2-goals-and-non-goals)
- [3. Architectural principles](#3-architectural-principles)
- [4. Terminology](#4-terminology)
- [5. Architectural decision register](#5-architectural-decision-register)
- [6. Controller component architecture](#6-controller-component-architecture)
- [7. Administrative hierarchy](#7-administrative-hierarchy)
- [8. Object model and revision identity](#8-object-model-and-revision-identity)
- [9. Inventory and network representation](#9-inventory-and-network-representation)
- [10. Groups, selectors and set algebra](#10-groups-selectors-and-set-algebra)
- [11. Services and protocol definitions](#11-services-and-protocol-definitions)
- [12. Ownership, visibility and sharing](#12-ownership-visibility-and-sharing)
- [13. Authentication and role-based access control](#13-authentication-and-role-based-access-control)
- [14. Policy language and rulesets](#14-policy-language-and-rulesets)
- [15. Formal policy evaluation semantics](#15-formal-policy-evaluation-semantics)
- [16. Delegation and authority boundaries](#16-delegation-and-authority-boundaries)
- [17. Policy exceptions and schedules](#17-policy-exceptions-and-schedules)
- [18. Cross-tenant authorization](#18-cross-tenant-authorization)
- [19. Policy compiler architecture](#19-policy-compiler-architecture)
- [20. Canonical intermediate representation](#20-canonical-intermediate-representation)
- [21. Data structures and algorithms](#21-data-structures-and-algorithms)
- [22. Dependency tracking and invalidation](#22-dependency-tracking-and-invalidation)
- [23. Policy simulation](#23-policy-simulation)
- [24. Static policy analysis](#24-static-policy-analysis)
- [25. Configuration transactions and versioning](#25-configuration-transactions-and-versioning)
- [26. Concurrent editing and conflict resolution](#26-concurrent-editing-and-conflict-resolution)
- [27. Approval workflows and external inventory](#27-approval-workflows-and-external-inventory)
- [28. Deployment orchestration](#28-deployment-orchestration)
- [29. Confirmed changes and recovery](#29-confirmed-changes-and-recovery)
- [30. Auditability and observability](#30-auditability-and-observability)
- [31. Architectural invariants](#31-architectural-invariants)
- [32. Scalability and resource constraints](#32-scalability-and-resource-constraints)
- [33. Compatibility with the existing agent](#33-compatibility-with-the-existing-agent)
- [34. Implementation roadmap](#34-implementation-roadmap)
- [35. Acceptance criteria and testing strategy](#35-acceptance-criteria-and-testing-strategy)
- [36. Assumptions and outstanding decisions](#36-assumptions-and-outstanding-decisions)
- [37. Summary](#37-summary)

</details>

## 1. Abstract and executive summary

A platform operator can require management access to every server while allowing an application team to publish its own web policy. The team can open a permitted port, restrict selected clients and delegate a smaller part of its responsibility. The platform operator retains control of which hosts the team manages and which decisions it may make. Granting the team permission to open a port leaves the port closed until an actual rule opens it.

The controller answers three questions for every policy change.

1. Who may make this change, and what authority may they pass on?
2. Which connections will gain or lose access, and which rules explain the difference?
3. Which enforcement points have actually activated the change?

A published revision records intent. A deployment records the attempt to enforce it. An observation records what a particular endpoint reports. These records have different lifetimes and must remain distinguishable during outages, partial deployments and recovery.

This design extends sections 4, 5, 11, 16, 20, 21 and 23 of the [system architecture](../ARCHITECTURE.md). It generalizes the authoring model while preserving the existing signed format and host evaluation order. It does not change the agent contract. Features requiring a new contract remain unavailable until both ends support them.

A useful reading path starts with the decision register in section 5. Sections 6–13 describe the controller and its data. Sections 14–18 define what a policy means. Sections 19–24 describe how to compute and explain it. Sections 25–30 follow a change into operation. Sections 31–37 give implementation constraints, delivery stages and acceptance tests.

## 2. Goals and non-goals

The first deliverable is a working path from an authorized platform change to a verified host activation. Design the data model so later releases can expose complex delegation without changing the meaning of a previously published rule.

| Goal | Evidence |
| --- | --- |
| Delegate administration safely | A team cannot expand its own authority by editing a group, importing a policy or changing a label |
| Give predictable answers | The same snapshot, target and evaluation context produce the same decision and explanation |
| Make large changes reviewable | A membership edit identifies affected policies and newly reachable services before publication |
| Support mixed infrastructure | Each target receives only decisions it can enforce faithfully |
| Recover from interruption | Restarting the controller resumes recorded work without replacing a newer installation |
| Keep the host small | The agent consumes resolved signed records and needs no directory of users, tenants or groups |

The controller cannot guarantee delivery through an unknown path, instantaneous revocation on a disconnected machine or simultaneous activation across the fleet. It does not infer a process identity from an address, discover authoritative ownership from a heartbeat or replace an external inventory authority. Application content inspection and automatic creation of grants from observed traffic are outside this design.

## 3. Architectural principles

**Separate who, what and where.** A principal may edit a ruleset. A boundary limits which decisions the ruleset may produce. An enforcement target determines where those decisions apply. Each check has a distinct failure reason.

**Keep the internal model ahead of the interface.** An initial form may offer one owner and a short list of services. It writes the same typed references and ordered predicates used by a later advanced editor. Never serialize a simplified view back over fields that the client cannot preserve.

**Publish meaning with its inputs.** A list of rule identifiers cannot reproduce a decision once group membership changes. Record the inventory, selector results, inherited restrictions, compiler capabilities and time assumptions that gave the list meaning.

**Reject unrepresentable policy.** Ignoring one clause of a source selector can open traffic. Ignoring one logging effect can breach an audit obligation. Report the exact unsupported operation and affected targets before publication.

**Design for partial failure.** Disconnecting a controller must leave the last valid installation usable under the host contract. Failure to publish a restriction leaves a real exposure. Track it until enforcement is observed.

## 4. Terminology

| Term | Definition |
| --- | --- |
| Principal | A human, group or service identity that receives administrative permissions |
| Scope | Administrative container with one owner path to the root |
| Tenant | Isolation boundary directly beneath the platform |
| Subject host | Inventory endpoint selected for a policy decision |
| Enforcement point | Particular host hook or device attachment that can apply a decision |
| Flow | A directed packet or connection description in a specified evaluation context |
| Grant | A traffic permission produced by an authorized accept decision |
| Boundary | Maximum permitted operations over a set of flows and targets |
| Invocation | One inclusion or delegation at a particular position in a caller |
| Candidate | Proposed configuration over an immutable base revision |
| Snapshot | Complete, consistent collection of inputs to one evaluation |
| Publication | Atomic creation of a new authoritative configuration revision |
| Generation | Monotonically allocated version of a signed host installation |
| Activation | Successful installation of a complete artifact at one enforcement point |
| Observation | Evidence reported by a target, with identity, time and freshness |

## 5. Architectural decision register

The first thirty identifiers preserve the original decisions. D31–D37 assign identifiers to the subsequent transaction and recovery decisions. The references lead to the operational consequences of each choice.

| ID | Decision and rationale | Section |
| --- | --- | --- |
| D01 | Keep a platform root, isolated tenants and arbitrary nesting below each tenant so organizational depth is configurable | 7 |
| D02 | Separate ownership from evaluation order so reorganizing a department cannot reorder rules | 7 |
| D03 | Permit multiple rulesets per scope so unrelated services can have independent owners of change | 14 |
| D04 | Delegate explicitly at an ordered rule with an authority boundary | 16 |
| D05 | Make return or exclusive denial a property of the call site | 15 |
| D06 | Place mandatory decisions before children and overridable defaults after them | 15 |
| D07 | Authorize allowing, denying and delegating separately to limit both exposure and disruption | 16 |
| D08 | Support bilateral consent when a connection crosses administrative boundaries | 18 |
| D09 | Share named or opaque objects without transferring ownership | 12 |
| D10 | Retain immutable policy revisions with configurable review requirements | 25–27 |
| D11 | Bind granular roles at scopes or individual resources | 13 |
| D12 | Resolve administrative objects and compile per target centrally | 19 |
| D13 | Keep administrative semantics out of the enforcing agent | 33 |
| D14 | Expose features incrementally without accepting unsupported semantics | 34 |
| D15 | Select all eligible host addresses by default and allow explicit projection | 9 |
| D16 | Use a common group implementation with typed membership | 10 |
| D17 | Represent managed, unmanaged and external endpoints independently of enrollment | 9 |
| D18 | Reserve domain name objects for a separately enabled resolution policy | 9 |
| D19 | Preserve each service's protocol and field combinations | 11 |
| D20 | Represent security zones explicitly and distinguish them from routing domains | 9 |
| D21 | Version every policy-affecting object, including membership inputs | 8 |
| D22 | Include indirect changes in dependency analysis and publication | 22 |
| D23 | Separate authoritative intent from observations | 8 |
| D24 | Use one representation for inline and named rulesets | 14 |
| D25 | Distinguish reuse from transfer of bounded authority | 16 |
| D26 | Express pre-rules and post-rules through ordered calls | 15 |
| D27 | Condition each authority operation on traffic, targets and context | 16 |
| D28 | Require explicit approval and reliable expiry for temporary exceptions | 17 |
| D29 | Define the universe of every complement | 10 |
| D30 | Share policy semantics between simulator and compiler | 23 |
| D31 | Allow invalid private drafts but validate the complete candidate before publication | 25 |
| D32 | Support concurrent workspaces with semantic conflict checks | 26 |
| D33 | Permit confirmed changes where the advertised recovery guarantee is achievable | 29 |
| D34 | Publish independently of deployment to allow scheduled maintenance | 28 |
| D35 | Roll out in waves with recorded health gates | 28 |
| D36 | Review external changes according to effective risk | 27 |
| D37 | Support full and selective rollback through new revisions | 29 |

## 6. Controller component architecture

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

```mermaid
flowchart TD
    Client[Administrative clients] --> Gate[Authorization]
    Feed[Inventory adapters] --> Stage[Staged inputs]
    Gate --> Work[Candidate workspace]
    Stage --> Work
    Work --> Engine[Resolve and evaluate]
    Engine --> Review[Impact and approval]
    Review --> Publish[Publish revision]
    Publish --> Store[(Revision and work records)]
    Store --> Plan[Deployment planner]
    Plan --> Build[Target compiler]
    Build --> Sign[Enrollment and signing]
    Sign --> Deliver[Delivery and reconciliation]
    Deliver --> Host[Enforcement point]
    Host --> Observe[Observed state]
    Observe --> Plan
```

### Internal contracts

Use explicit input and result types at each boundary. The following names describe logical calls. They do not prescribe transport endpoints or a particular storage schema.

| Call | Required input | Result |
| --- | --- | --- |
| Resolve | Candidate, inventory cut, reference permissions | Typed objects, normalized sets and dependencies |
| Evaluate | Snapshot, entry point, flow and evaluation time | Verdict, ordered effects and provenance |
| Analyze | Base snapshot, proposed snapshot, target capabilities | Effective differences, uncertainty and diagnostics |
| Publish | Expected head, reviewed manifest, approvals and request identifier | Revision or a specific conflict |
| Plan | Published revision, observed baseline, target selection and window | Ordered actions, gates and recovery plan |
| Compile | Frozen manifest, target and capability version | Validated content, resource counts and source map |
| Issue | Authorized deployment, enrollment binding and content digest | Persisted signed generation or refusal |
| Reconcile | Desired generation and latest authenticated evidence | Retry, wait, escalate or mark active |

Keep evaluation free of live network lookups. A worker receives a manifest and immutable inputs. It cannot change a reference by looking up today's version of a group midway through a job. Workers may scale independently while the publication and generation transactions remain authoritative.

Enrollment has its own authentication path. An enrolled endpoint may report state and receive its assigned artifact. It acquires no administrative permissions over the inventory record. Separate the ability to approve a configuration from the ability to submit bytes for signing. The signing service verifies a persisted authorized plan and target binding before release.

## 7. Administrative hierarchy

The administrative tree has one platform root, isolated tenant roots and arbitrary nesting within a tenant. The platform may own shared infrastructure directly. A host has one owning scope and any number of logical group memberships. A team is a scope, not a required level of nesting.

Policy calls form a separate directed acyclic graph. A scope may own several rulesets. Several callers may reference the same ruleset under different boundaries. Group membership forms another acyclic graph. Network paths may contain cycles and belong to the topology model.

Moving a scope changes inherited permissions. Moving a host changes its applicable policy. Preview both effects, including lost access and newly visible objects, before approving a move. Publish ownership and policy changes together. Never infer rule order from the organizational tree.

```mermaid
flowchart TD
    Root[Platform] --> Shared[Shared infrastructure]
    Root --> A[Tenant A]
    Root --> B[Tenant B]
    A --> Prod[Production]
    A --> Dev[Development]
    Prod --> Web[Web team]
    Prod --> Data[Database team]
    B --> Research[Research]
```

In this example, the web team owns application policy and the database team owns storage policy. A central operations group has a binding on both. Production can read a platform-managed monitoring group. Development has no implied right to read a production-only group. Shared infrastructure remains platform-owned and cannot become a second path between tenants.

Store a parent identifier and enforce a single root, acyclicity and one tenant ancestor for every tenant descendant. Compute inherited access from the validated path. A cached ancestry index is derived data. When changing a parent, invalidate descendants and affected bindings in the same publication.

A host move can require coordinated action from two owners. Resolve the proposed destination policy before changing ownership. Revoke the old owner's edit access at publication. Track old enforcement until the replacement activates. An offline host must remain visibly pending, and a sensitive handover may require isolation or deferral. Ownership changes do not silently issue a new enrolled identity.

## 8. Object model and revision identity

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

### Common record

    ObjectRevision
        object_id             immutable identifier
        revision              increasing within this object
        kind                  immutable type
        name, description     human-facing text
        owner_scope_id        administrative owner
        visibility            private, inherited, shared or global
        labels                typed selector inputs
        annotations           descriptive metadata
        lifecycle             active, retired or tombstone
        created_by, created_at
        modified_by, modified_at
        external_references   source, stable source key and version
        definition            payload validated by kind

A configuration revision maps object identifiers to exact object revisions. A draft can follow the latest version of a shared definition until validation freezes it. Published configurations always retain the resolved reference. A pinned export advances only when an authorized change updates the pin.

A retired definition remains readable for history. A tombstone prevents accidental reuse of the identifier. A replacement with the same display name receives a different identity. Keep object labels used in selectors separate from annotations. If an annotation later becomes a policy input, migrate it into an explicitly authorized label.

| Authoritative configuration | Observed or derived state |
| --- | --- |
| Inventory host and current enrollment binding | Last contact, session status and reported address |
| Interface assignments and zone policy | Observed interfaces and drift |
| Selector expression and inventory revision | Resolved members for that snapshot |
| Published host policy and desired generation | Last reported active generation and mode |
| Approved deployment targets | Per-target progress and health evidence |

Keep heartbeats, observed addresses, connection status and applied generations separate from desired configuration. Promote an observation to an authoritative input only through an explicit reconciliation policy.

The logical store needs separate histories for configuration revisions, authorization decisions and operational events. A system that writes a new policy revision for every heartbeat would make a quiet policy appear to change continuously. A history containing only policy text would miss the inventory edit that changed its effective meaning.

## 9. Inventory and network representation

```mermaid
erDiagram
    SCOPE ||--o{ HOST : owns
    HOST ||--o{ INTERFACE : has
    HOST ||--o{ ENROLLMENT : records
    INTERFACE ||--o{ ASSIGNMENT : carries
    ADDRESS ||--o{ ASSIGNMENT : participates
    DOMAIN ||--o{ ADDRESS : distinguishes
    DOMAIN ||--o{ NETWORK : contains
    ZONE o|--o{ INTERFACE : classifies
    DEVICE ||--o{ ATTACHMENT : exposes
```

| Record | Essential fields and constraints |
| --- | --- |
| Host | Inventory identifier, owner, names, site, physical or virtual type, management mode, labels |
| Enrollment | Host reference, endpoint identity, credential reference, validity and lifecycle. At most one current binding per host |
| Interface | Host reference, local name, optional link address, routing domain, zone and labels |
| Address | Family, numeric value, routing domain and optional allocation reference |
| Assignment | Interface and address references, prefix length, allocation kind, primary flag and policy eligibility |
| Network | Family, canonical prefix, routing domain and optional zone classification |
| Site | Location identifier and associated infrastructure |
| Device attachment | Device, interface or hook, direction, supported features and capacity snapshot |

A managed host can receive policy after enrollment. An unmanaged host belongs to local inventory but receives no agent configuration. An external endpoint describes a peer outside local management. All three may appear in matches. Selecting an unmanaged host as a required local enforcement point is an error.

A host reference selects all eligible addresses by default. Allow restrictions by interface, zone, family and routing domain. Keep floating, shared and unassigned addresses independent of a permanent host binding. Never combine overlapping address spaces from different routing domains without an explicit mapping. Reject targets that cannot distinguish the required domains.

Model static, dynamic, virtual, floating and anycast assignments explicitly. A floating address can change its attachment without changing the address object's identity. A shared address may have multiple assignments. A primary flag helps display and explicit primary-only projections. It does not imply eligibility.

### Address projection example

| Interface on database-01 | Zone | Address | Eligible |
| --- | --- | --- | --- |
| admin | management | 192.0.2.20 | Yes |
| service | production | 198.51.100.20 | Yes |
| storage | storage | 203.0.113.20 | No |
| service | production | 2001:db8:1::20 | Yes |

The unqualified host selects three addresses. Restricting it to the production zone selects two. Adding the four-byte family constraint selects only 198.51.100.20. Asking for the storage interface returns an empty selection. A filter cannot re-enable an ineligible assignment.

A routing domain distinguishes two uses of the same address. A security zone describes a trust classification. A site describes location. None implies another. For an interface with multiple candidate zone assignments, require a deterministic authoritative resolution or fail validation. A zone mapped to addresses may be compiled as an address set only when membership uniquely captures the intended classification. A requirement to match the actual arrival interface needs target support.

### Domain names and time-dependent inventory

Reserve a domain name kind with an explicit resolver context, family filter, source of trust, observation time, refresh deadline and stale-data policy. Freeze the answer set for each evaluation. An empty authoritative response, failed lookup and expired result are different outcomes. A lookup failure must never rewrite a deny group to empty. Disable this kind until freshness, address reuse and disconnection behavior are specified for each supported use.

## 10. Groups, selectors and set algebra

Groups support explicit members, typed selectors, unions, intersections and differences. Resolve inclusions before exclusions. A host group contains hosts. An address group can project eligible addresses from hosts, networks and other address groups. A service group accepts only compatible services and groups.

| Membership mode | Input | Typical use |
| --- | --- | --- |
| Static | Stable references | A reviewed list of management sources |
| Dynamic | Predicate over visible, eligible records | Every production web host at selected sites |
| Composite | Typed set expression | Production servers minus maintenance hosts |
| Hybrid | Selectors plus explicit inclusions and exclusions | A dynamic fleet with legacy exceptions |

A network group preserves prefixes and routing domains. Converting a host set into an address set is an explicit projection. A service group cannot appear in an address expression. Perform type checking before resolution so an empty result cannot conceal an invalid conversion.

### Proposed expression grammar

The stored representation is a typed tree. This grammar illustrates a possible authoring syntax. Parentheses and named operations eliminate precedence ambiguity.

    set       = reference | members | select | project | combine
    members   = "members(" kind [ "," id-list ] ")"
    select    = "select(" kind "," predicate ")"
    project   = "addresses(" set [ "," filter ] ")"
    combine   = operation "(" set "," set ")"
    operation = "union" | "intersection" | "difference"
    predicate = comparison | "exists(" field ")"
              | "all(" predicate-list ")" | "any(" predicate-list ")"
              | "not(" predicate ")"
    comparison = field "=" literal | field "in" literal-list

Identifiers resolve through authorized catalog lookup. Fields come from a typed allowlist. Reject arbitrary executable expressions. An absent optional field produces unknown for comparison. Negation preserves unknown. For conjunction, false dominates and otherwise an unknown operand leaves the result unknown. For disjunction, true dominates and otherwise an unknown operand leaves the result unknown. Only true selects a member. An explicit existence test distinguishes missing values. A failed inventory read aborts resolution.

    production_web =
        difference(
            union(
                select(host, all(environment = "production",
                                 role = "web",
                                 site in ["north", "west"])),
                members(host, legacy_web)),
            union(maintenance_hosts, decommissioned_hosts))

Resolve the allowed inventory universe before applying the expression. Intersect the caller's permitted selection scope with the selector's declared scope. For a shared group, use its owner's authorized resolution snapshot and export only the permitted projection. Never recompute another owner's selector with the consumer's potentially broader view.

A complement means universe minus operand. For addresses, bind the family, routing domain and eligible range. For hosts, bind the authorized inventory snapshot. With a universe of four hosts and an exclusion of one, the result has three members. Deleting the exclusion can expand it to four. Report the expansion even if the group definition itself did not change.

## 11. Services and protocol definitions

A service definition binds its protocol to its own fields. For example, stream ports 80 and 443 plus datagram port 443 must never produce datagram port 80. Connection state belongs to the rule context.

    Service
        definitions[]          one or more alternatives

    Definition
        protocol               required
        source_ports           inclusive intervals or explicit any
        destination_ports      inclusive intervals or explicit any
        message_types          applicable control-message types
        message_codes          optional code restrictions per type

Combine alternatives by union. Within an alternative, combine fields by intersection. Reject port constraints on protocols without ports and control-message types on transport protocols. Validate family-specific types. Normalize intervals within a single equivalent alternative. Merging both source and destination ranges independently can create combinations absent from the source.

| Example | Alternatives |
| --- | --- |
| Name resolution | TCP destination 53 or UDP destination 53 |
| Web | TCP destinations 80 and 443 or UDP destination 443 |
| Echo request | IPv4 control type 8 or IPv6 control type 128 |
| Internal service range | TCP destinations 50000 through 51000 inclusive |
| Protocol-only service | Numeric protocol with no port fields, where the target supports it |

Validate intervals against 0 through 65535 and reject inverted bounds. Represent an empty service selection separately from an unrestricted protocol. A request to match one particular control-message code cannot be translated into permission for every code of its type.

## 12. Ownership, visibility and sharing

Objects may be private, inherited by descendants, shared with named scopes or global. A share grants reference permission independently of membership inspection. An opaque share exposes a stable handle and only authorized diagnostics. Filter simulations, diffs, audit views and errors as well as ordinary reads. Opaque sharing cannot conceal addresses from an operator who can inspect the resolved enforcement configuration.

| Visibility | Who may discover and reference the definition, subject to role checks |
| --- | --- |
| Private | Authorized principals in the owning scope |
| Inherited | Authorized principals in that scope and descendants |
| Shared | Consumers named in an explicit export |
| Global | Authorized consumers throughout the installation |

An export records provider, consumer, permitted kind of reference, visibility of contents, revision policy and withdrawal conditions. An opaque export may authorize matching an address set while withholding individual members. It never gives the consumer a role assignment or the ability to re-export the object.

For example, one tenant publishes a service endpoint group. Another references it in outbound policy. The consumer sees the handle and whether the reference is usable. The provider reviews changes that could grant access through a consumer rule. Restrict counts, packet examples and difference reports where they would disclose protected membership.

Withdrawal must identify affected consumers before changing a live reference. Coordinate replacement or removal in the same publication, or use an authorized independent restriction for an urgent block. Turning an unavailable export into an empty set could remove a protective denial.

## 13. Authentication and role-based access control

A binding associates a principal or principal group with a role, a scope or individual resource, and an inheritance flag. Start with roles for platform and scope administration, policy editing, approval, object maintenance, inventory, deployment, auditing and viewing.

Separate reading, referencing, changing, sharing, delegating, approving, publishing, deploying and assigning roles. Check authority at submission and again at execution. Assignment and redelegation cannot exceed the grantor's assignable authority. Where independent review is required, the author cannot approve their own change.

A user permitted to edit a ruleset still needs authority for every traffic decision it can produce. Treat edits to labels, membership, selectors, shared definitions and external mappings as potential changes to that authority. A subordinate must not control the membership of its own authority boundary. Require an independently controlled input or an approved, revision-pinned export.

Authenticate each administrative request against a configured identity source. Map stable subject identifiers to principals. Treat identity display names as descriptive. Record the effective group and role versions for each approval. A disabled principal, revoked credential or expired binding cannot authorize a later execution. A scheduled operation runs under an explicit service binding and rechecks the approved authority.

### Proposed initial role matrix

Each row describes a starting grant. Permissions are absent unless granted. A grant does not bypass change review, object visibility, a traffic boundary or tenant isolation.

| Role | Normal grants | Separate authority required |
| --- | --- | --- |
| Platform administrator | Govern root scopes, shared baselines, role definitions and emergency restrictions | Independent approval where required |
| Scope administrator | Manage children and assign a bounded set of roles | Parent restrictions and peer resources |
| Policy administrator | Manage rulesets, call sites and boundaries within delegated authority | Expanding an inherited boundary |
| Policy editor | Read permitted objects, create drafts, edit and submit rules | Approval, publication and deployment |
| Policy approver | Inspect impact and approve a specific reviewed candidate | Editing the approved content |
| Object administrator | Maintain typed catalog definitions and exports subject to sharing rights | Granting access through affected policy |
| Inventory administrator | Stage host assignments and reconcile authoritative mappings | Approving policy expansions |
| Deployment operator | Schedule, pause, confirm and recover approved plans | Changing approved traffic predicates |
| Auditor | Read authorized revision, decision and deployment history | Mutation and unrestricted membership disclosure |
| Viewer | Read explicitly visible resources | All changes |

### Permission vocabulary

    policy.read          policy.create       policy.update
    policy.delete        policy.submit       policy.approve
    policy.publish       policy.include      policy.delegate
    boundary.read        boundary.manage     boundary.assign
    object.read          object.reference    object.members.read
    object.create        object.update       object.delete
    object.share         host.assign         host.move
    host.enroll          role.assign         role.manage
    exception.request    exception.approve   exception.revoke
    deployment.execute   deployment.pause    deployment.confirm
    deployment.rollback  audit.read          simulation.run

Resolve the principal's applicable bindings for the exact operation and resource. Require a positive grant, check the inheritance flag and evaluate all mandatory restrictions. A direct binding on one ruleset does not confer write access to its referenced groups. A binding on a tenant cannot reach a sibling through a shared object.

For a contractor, bind the editor role to the application ruleset and grant reference access to two reviewed services. The contractor can propose changes within the call boundary. Editing the parent call, changing group membership or approving the resulting candidate requires distinct authority.

## 14. Policy language and rulesets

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

    RuleSet
        id, revision, owner_scope_id
        name, description, enabled
        applied_to, applicability
        ordered_rules[], default_action

    Rule
        id, position, name, description, enabled
        source, destination, services
        source_zone, destination_zone, routing_domain
        direction, state, schedule, expiration
        action, effects[], invocation, metadata

    Invocation
        callee_id, callee_revision
        boundary_id, boundary_revision       for delegation
        on_no_decision                       resume, drop or reject
        allow_redelegation, remaining_depth

Call fields belong only to call actions. An inline ruleset has an internal identifier and a single enclosing call. Promoting it to a named reusable ruleset preserves its rules and order. Moving an inline child to another owner triggers the same authorization analysis as changing a named delegation.

Keep stable rule identity separate from display position. An editor may insert a rule between two existing rules by naming its neighbors. The publication service resolves the request into an unambiguous total order. A rule move changes meaning even if its own text is unchanged.

| Context | Typical default | Constraint |
| --- | --- | --- |
| Root ingress | Fixed host default | Preserve control traffic and audit behavior |
| Root egress | Fixed accept on current hosts | Stricter policy requires representable explicit rules |
| Tenant, team or application | RETURN | Parent determines subsequent behavior |
| Reusable logic | RETURN | Caller resumes after inclusion |
| Exclusive delegation | Parent DROP or REJECT on return | Parent must hold the operation |
| Explicit child default | ACCEPT, DROP or REJECT | Validate the entire residual set |

## 15. Formal policy evaluation semantics

Place mandatory decisions before delegation and overridable defaults after it. The first terminal decision wins. An inclusion resumes at the next rule on return. A delegation normally resumes there too. An exclusive delegation instead applies an explicit parent-owned drop or reject on return. Validate that fallback against the parent's authority. Defaults consume the same authority as explicit verdicts.

### Flow and context

Evaluate a concrete flow at one enforcement point. Its packet fields are family, addresses, protocol and applicable ports or control-message fields. Its context supplies routing domain, attachment, zones, direction, connection state, time, enforcement mode and inventory snapshot. A path simulation may require distinct packet views at different attachments. Where transformation details are unavailable, report the unanswered portion.

For a rule with match set M and incoming flow set I, the matching part is I intersect M. The remainder is I minus M. Only the matching part enters a child. A terminal verdict removes its portion from further evaluation. A returning child contributes its undecided portion back to the caller. A continuing effect leaves the matching traffic available for subsequent rules.

### Reference evaluator

The following pseudocode describes a single concrete flow after static validation. A failure result aborts evaluation. It can never become a return or an implicit permit. The ordered effect list is shared across nested calls.

    evaluate(ruleset, flow, context, effects):
        check_depth_and_work_budget(context)
        if disabled(ruleset) or outside_applicability(ruleset, flow):
            return NO_DECISION
        for rule in ruleset.ordered_rules:
            if disabled(rule) or outside_validity(rule, context.time):
                continue
            if not matches(rule, flow, context):
                continue
            require_authorized_effects(rule, flow, context)
            append_effects_in_order(effects, rule)
            if rule.action == CONTINUE:
                continue
            if rule.action == RETURN:
                return NO_DECISION
            if terminal(rule.action):
                return authorized_verdict(rule.action, flow, context)
            require_call_authority(rule, flow, context)
            child = derive_context(rule, context)
            result = evaluate(rule.callee, flow, child, effects)
            if result == ERROR:
                return ERROR
            if result != NO_DECISION:
                return result
            if exclusive(rule):
                return authorized_verdict(rule.fallback, flow, context)
        return checked_default(ruleset, flow, context)

The root driver applies the fixed stages in section 33. A no-decision result at a stage boundary resumes the driver. The final root outcome cannot remain undecided. The driver distinguishes an implicit default from an explicit drop because audit mode treats them differently. Record any diagnostic before stopping evaluation.

### Call and return example

    Platform
        10   blocked sources                    DROP
        20   management to managed hosts        ACCEPT
        30   tenant destinations                DELEGATE tenant
        40   approved shared service            ACCEPT
        end  fixed default

    Tenant
        10   storage clients to storage         ACCEPT
        20   application destinations           DELEGATE application
        end  RETURN

    Application
        10   suspended clients                  DROP
        20   public clients to web service      ACCEPT
        end  RETURN

A new connection matching only both calls and the shared service resumes first at the tenant default and then at platform rule 40. Changing the application call to exclusive denial prevents that fallback. Rule 40 is a logical post-rule. Only emit it where its position after the child and relative to established traffic can be preserved.

## 16. Delegation and authority boundaries

A boundary statement specifies an effect, operations, traffic predicate, targets and conditions. Evaluate statements independently of order for each operation. Separate permission to accept, drop, reject, log, include and delegate. Restrict redelegation by scope and depth. Check exception management separately through administrative permissions.

For an operation and a particular call path, compute the following sets.

    boundary = union(allowed traffic) minus union(denied traffic)
    authority = intersection of every applicable boundary for the operation
    scope = intersection of call predicates and applicable targets
    permitted = requested traffic intersected with scope and authority

The platform starts with full authority within its managed universe. Each delegation requires an explicit boundary. No matching allow means no authority. A boundary neither opens traffic nor drops packets. It limits the decisions a child can make. An ordinary parent verdict already reached remains final.

Validate the requested operation within its call scope against every inherited limit. Reject publication if any in-scope portion exceeds authority. Report a counterexample where disclosure is permitted. Independently intersect during compilation and fail on an unexpected discrepancy. Never silently remove an unauthorized drop and continue to a broader allow. Cache results by snapshot, call context and target, never solely by ruleset identifier.

### Deriving an invocation

An inclusion shares the caller's authority and narrows the active flow set by the match and targets. Require permission to reference the included definition and check every resulting operation. Inclusion of a privileged baseline by a restricted team cannot import the baseline owner's privileges.

A delegation additionally checks permission to delegate those flows to that target scope. A child receives the intersection of inherited operation sets and the new boundary. Every ancestor must allow any further delegation. Decrement the remaining depth at each delegation, cap it by the child's declared limit and enforce a separate global call depth including inclusions. Zero remaining depth permits leaf decisions only.

A boundary statement has an identifier, allow or deny effect, operation list, flow selector, target selector and optional conditions. The owner of a parent boundary controls its revision. Child administrators may propose a narrower local boundary. A change to the parent can invalidate existing child rules even when their text is unchanged.

| Effect | Operation | Sources | Destinations | Service or condition |
| --- | --- | --- | --- | --- |
| Allow | Accept | Public clients | Owned web hosts | TCP 80 and 443 |
| Allow | Accept | Internal clients | Owned web hosts | TCP 1024 through 65535 |
| Deny | Accept | Any | Owned web hosts | TCP 8443 reserved for operations |
| Allow | Drop and reject | Any | Owned web hosts | Any service |
| Allow | Delegate | Public clients | Owned web hosts | TCP 443, one level |
| Deny | Delegate | Any | Management hosts | Any service |

The specific denial removes 8443 even though it falls inside the internal range. An internal grant for 8000 through 9000 fails as submitted. The editor can explicitly split the request around the reserved port. A permission to delegate 443 cannot authorize a child to accept it unless the inherited accept operation also covers the flow.

For ordinary rules, validate the declared predicate within the invocation scope even when an earlier terminal rule currently hides it. Otherwise a reorder could activate a latent unauthorized grant. For an implicit residual default, compute the exact remaining region, including returns. If the analyzer cannot prove containment, refuse publication. Recheck all invocations of a shared ruleset independently.

### Worked decisions

In this separate example, the platform first drops blocked sources, then accepts management access to managed hosts, then delegates web ingress to the application team. Remaining ingress defaults to drop. The boundary permits the team to accept stream ports 80 and 443 and to drop traffic to its own web hosts. The team drops suspended clients, accepts port 443 and returns.

| New connection to a web host | Decision | Explanation |
| --- | --- | --- |
| Blocked management source to port 22 | Drop | First platform rule wins |
| Other management source to port 22 | Accept | Mandatory rule precedes delegation |
| Suspended public client to port 443 | Drop | First team rule wins |
| Ordinary public client to port 443 | Accept | Team grant is within its boundary |
| Ordinary public client to port 80 | Drop | Team returns and platform default applies |

A proposed team grant for port 22 fails publication. Removing port 443 from the boundary also requires addressing the existing grant in the same candidate. The impact report identifies every affected call site.

This example assumes enforcement mode, public clients outside management, and a suspended list that excludes the ordinary clients. Repeating the port 80 case in audit mode produces a logged implicit denial and an effective accept. An explicit suspended-client drop remains effective.

## 17. Policy exceptions and schedules

Only the authority controlling a restriction can approve an exception to it. Bind the exception to the restriction revision, exact operation, traffic subset, justification, approver and validity interval. Modify only that restriction for the stated interval. All other inherited limits remain. A hard deadline requires reliable local expiry even across disconnection and restart. Reject such a grant on targets without that capability.

A request contains a stable identifier, controlling scope, restriction and revision, permitted operation, selected traffic and targets, reason, requester, start, end and review record. Make the time interval start-inclusive and end-exclusive. Store instants on a common time basis. A recurring schedule also needs a named time zone and an explicit policy for repeated or skipped local times.

| State | Entry condition | Effective behavior |
| --- | --- | --- |
| Requested | Candidate submitted | Restriction unchanged |
| Approved | Controller verifies independent authority and reviewed scope | Eligible for scheduling |
| Scheduled | Validated plan exists for all required targets | Remains inactive before start |
| Active | Valid interval and necessary activation evidence | Only the approved restriction changes |
| Expired or revoked | Deadline or authorized withdrawal | Revert to normal rules and reconcile evidence |
| Invalidated | Controlling restriction or authority changed | Require fresh review before reuse |

For example, permit a maintenance source to request one reserved service for thirty minutes. Approval removes only the named restriction for that source, service and target. The team still needs an applicable allow rule. An independent platform block remains in force. If another ancestor also forbids the operation, approval by one owner is insufficient.

Check whether the requested deadline applies to new connections only or to existing sessions as well. A post-state-check rule cannot promise immediate termination of an established session. A future local expiry mechanism must specify clock uncertainty, restart handling and behavior when time cannot be trusted. Show overdue removal separately from administrative revocation until enforcement is verified.

## 18. Cross-tenant authorization

For bilateral authorization, evaluate source egress and destination ingress independently. Require an explicit authorized grant at both ends when the selected profile demands it. A permissive egress default cannot stand in for consent. Report an unknown endpoint or missing enforcement coverage separately from a verified path decision.

| Profile | Required evidence |
| --- | --- |
| Destination controlled | Destination grant and no applicable source or path prohibition |
| Bilateral | Positive source and destination grants for the same normalized flow and no path prohibition |
| External peer | Explicitly selected local policy for unmanaged peers and a statement of unverified coverage |

Suppose an application in tenant A connects to a database in tenant B on TCP 5432. The database team exports a destination group. The application team exports a client group. Each side can reference the other's group without editing it.

| Source decision | Destination decision | Bilateral result |
| --- | --- | --- |
| Explicit accept | Explicit accept | Consented, subject to path enforcement |
| Default accept | Explicit accept | Missing source consent |
| Explicit accept | No grant | Missing destination consent |
| Explicit drop | Explicit accept | Prohibited |
| Unknown binding | Explicit accept | Indeterminate, withhold bilateral grant |

Bind both approvals to compatible endpoint revisions and service sets. Compute the intersection before generating either side. Suppress unconsented grants and provide a representable enforcement plan for the residual traffic. If a permissive default still admits that traffic, require an authorized explicit restriction or reject the plan. A simulator warning alone cannot enforce bilateral consent.

For revocation, identify the enforcement point that can close access first. Preserve the denying side while the other endpoint catches up. Do not equate return traffic on an established connection with consent to open a new connection in the opposite direction.

## 19. Policy compiler architecture

Freeze the configuration revision, inventory versions, resolved sets, topology, evaluation time, target capabilities and compiler version in a manifest. Build a typed decision graph with source references. The simulator and compiler consume this graph. Preserve verdicts, fallthrough, side effects and provenance when simplifying it.

```mermaid
flowchart TD
    Snap[Frozen inputs] --> Resolve[Typed objects and targets]
    Resolve --> Check[Validate every call path]
    Check --> Graph[Ordered decision graph]
    Graph --> Explain[Simulation and analysis]
    Graph --> Lower[Target-specific translation]
    Lower --> Verify[Capacity and equivalence checks]
    Verify --> Encode[Canonical content and source map]
```

First resolve a target through the inventory identifier. For an enrolled host, bind the emitted content to the current endpoint identity. An unenrolled host may have a preview but cannot receive a signed installation. Never substitute addresses reported by an agent for the authoritative inventory.

Select all relevant entry points, including defaults and shared definitions. Resolve selectors once at the snapshot. Reject unauthorized calls and unavailable exports before simplifying the graph. Partition rules by target and direction. Identify fixed evaluation stages, then translate each stage without changing order across a fixed barrier.

For a network attachment, gather every endpoint affected by replacing its shared filter. A one-host edit can change the aggregate. Exclude flows known to bypass that attachment. If a target lacks connection tracking, require an approved representation of replies and reject translations that would authorize additional initiating traffic. A capacity failure on a required shared target blocks the plan.

The preview compiler produces unsigned content and counts. Deployment verifies the reviewed content digest against the exact compiler version and capability set. Assign the generation and sign only after validating the authorized plan. Persist the artifact before delivery. A mismatch leads to a new preview and review, never a silent substitution.

## 20. Canonical intermediate representation

Use an ordered decision graph whose edges describe control flow. Preserve references to normalized sets and to authorization evidence. The graph is internal and has its own version. It need not match the host wire representation.

| Node | Payload | Successors |
| --- | --- | --- |
| Test | Typed predicate and originating rule | Match and miss |
| Effect | Authorized logging or accounting operation | Next node |
| Call | Callee, authority context and continuation | Entry and return destination |
| Fixed stage | Target-defined behavior and capability version | Terminal result or continuation |
| Verdict | Action, reason and source references | None |
| Return | Current invocation | Caller continuation |

The intermediate form distinguishes a matched explicit drop, an exclusive caller fallback and an implicit default. Even if all three drop the same new connection in enforcement mode, audit behavior and provenance can differ.

For an inclusion, bind the return continuation to the caller's next rule. For an exclusive delegation, bind it to a caller-owned verdict. Share normalized sets across calls. Share decision nodes only when the continuation, authority, effects and context are equivalent. Two identical rules with different audit counters may require distinct records.

### Canonicalization and traceability

Normalize family and domain before sorting ranges. Merge equivalent overlapping and adjacent intervals, remove duplicates and assign stable target-local identifiers in deterministic order. Preserve rule order even if set order changes. Keep user-facing names outside ordering decisions where possible. Record compiler version, canonicalization version and capability profile alongside the content digest.

For each emitted record retain the full rule identity and revision, invocation chain, resolved object revisions, fixed stage and expansion index. The host carries only a short rule identifier. Use target, generation and record index to disambiguate diagnostics. If a log contains insufficient information, return the possible sources rather than claiming certainty.

Example expansion of a service with TCP 80, TCP 443 and UDP 443 gives three distinct alternatives. The same address set can back all three. No generated record may combine UDP with port 80. The source map links all three alternatives to one authoring rule.

## 21. Data structures and algorithms

Use normalized intervals for ports and ranges, prefix indexes for networks, compact membership sets for hosts and reverse indexes for dependencies. Preserve shared sets instead of enumerating all source, destination and service combinations. Bound nesting, expansion, memory, compilation time and artifact size. Exceeding a limit produces a diagnostic and blocks publication for the affected plan.

| Task | Proposed structure | Cost or tradeoff |
| --- | --- | --- |
| Prefix lookup | Compressed radix tree per family and routing domain | Traversal bounded by address width, plus returned matches |
| Interval normalization | Sorted, nonoverlapping ranges | Sorting n ranges costs O(n log n), then a linear merge |
| Set operations | Ordered interval lists | Union and intersection scan both lists in O(n + m) |
| Protocol comparison | Fixed-width bitset | Cheap membership, with separate protocol-specific fields |
| Host membership | Snapshot-local integer index and compressed bitmap | Efficient bulk operations, density affects memory |
| Reference checks | Forward and reverse adjacency lists | Cycle check visits vertices and edges in O(V + E) |
| Rule evaluation | Ordered decision graph | Work bounded by visited nodes and predicate costs |
| Historical reads | Immutable manifests referencing shared revisions | Unchanged definitions can be reused across snapshots |

A prefix index accelerates membership. Longest-prefix selection cannot replace first-match policy order. A wider earlier rule may deliberately win. Likewise, a local bitmap index is meaningful only with its snapshot's host dictionary. Persist stable identities in history and rebuild compact indexes as needed.

For 10,000 sources, 1,000 destinations and 20 service alternatives, a naive expansion yields 200 million combinations. Preserve the two address sets and expand only the alternatives required by the target. Where hardware counts each combination separately, estimate that actual cost before constructing the output. Use checked arithmetic and stop when a bound is exceeded.

Exact differences of compound predicates can grow much faster than their input. Partition lazily by the fields used in the affected rules. A failed containment proof, an empty region and an exhausted work budget are three distinct results. Only a proven empty violation set establishes containment.

## 22. Dependency tracking and invalidation

Maintain forward and reverse references, including the attributes read by selectors. A newly matching host may have no previous membership edge. Reconsider selectors on creation, deletion and changes to relevant attributes. Record resolved memberships in the compilation snapshot.

```mermaid
flowchart TD
    Change[Address or label change] --> Host[Host projection]
    Host --> Group[Dynamic group]
    Group --> Permit[Ordinary grant]
    Group --> Limit[Authority boundary]
    Group --> Exclude[Exclusion in a deny rule]
    Limit --> Calls[All affected delegations]
    Permit --> Targets[Target and path changes]
    Calls --> Targets
    Exclude --> Targets
    Targets --> Diff[Effective access comparison]
```

Record edge kinds such as reads-label, member-of, projects-address, references-service, constrained-by, calls, applies-to and shares-attachment. Include dependencies from ownership and authorization changes even when no packet predicate changes. Distinguish invalidating an approval from regenerating a host artifact.

    affected(change, before, after):
        seeds = changed_identifiers(change)
        seeds += selectors_reading_changed_attributes(change)
        seeds += selectors_affected_by_scope_or_inventory_changes(change)
        work = seeds
        while work is not empty:
            item = remove_next(work)
            if already_visited(item):
                continue
            mark_visited(item)
            work += reverse_edges(before, item)
            work += reverse_edges(after, item)
        return old_and_new_targets(visited), affected_reviews(visited)

Using both snapshots catches removals. When a host leaves a group, the new graph alone may no longer point to the old target that needs a replacement policy. If dependency completeness is uncertain, fall back to a full evaluation of the affected administrative and enforcement domains.

Compare regenerated normalized content before scheduling a new installation. A description-only edit may need a revision and audit event without changing the host. A changed enrollment binding requires evaluation even when the address sets are identical.

## 23. Policy simulation

A simulation identifies the snapshot, time, direction, state, target and mode. Return the matched rule, call path, applicable limits, final verdict and relevant fixed behavior. Distinguish intended policy, last reported installation and actual path reachability. An unobserved device or stale host makes reachability uncertain.

Offer three queries. A single-flow query explains one decision. A comparison runs the same flow against two snapshots. A path query follows known enforcement points and reports where the first verified prohibition occurs. Require a specific address or return partitioned results when a host name resolves to several non-equivalent flows.

### Example trace

    Input
        client            192.0.2.41
        destination       198.51.100.20
        service           TCP destination 443
        connection        new
        direction         inbound
        snapshot          1043
        mode              enforce

    Trace
        fixed controls                    continue
        platform blocked sources          miss
        platform management               miss
        platform web delegation           match
        established traffic check         miss
        inherited accept boundary         permitted
        team suspended clients            miss
        team web grant                    accept

    Outcome
        desired ingress                   accept
        last reported installation        revision 1042
        installed ingress at last report  drop
        end-to-end availability           unknown

The trace combines logical delegation with its physical stage mapping. A boundary line explains why the rule is legal. It is not a packet verdict. Provide a separate target trace for exact emitted record order. If the user lacks visibility into a shared group, give an authorized explanation such as “matched shared service” and omit the protected members.

To compare snapshots, retain the input flow and time unless the user explicitly varies them. Show whether the first difference came from membership, a rule move, a changed boundary, fixed behavior or target mode. An active session and a proposed new connection may have different outcomes on the same hosts.

## 24. Static policy analysis

Report cycles, unsupported features, unresolved inputs and authority violations as errors. Flag shadowed rules, empty sets, duplicates, unreachable calls and unused objects. Analyze changes to permits, explicit denials and effects. If analysis is incomplete, report the uncertainty and prohibit automatic low-risk approval.

| Finding | Default severity | Required response |
| --- | --- | --- |
| Circular call or group reference | Error | Report the cycle and block publication |
| Unauthorized reference or boundary violation | Error | Identify the failing operation and safe evidence |
| Missing input or ambiguous routing domain | Error | Repair resolution |
| Unsupported effect or capacity overflow | Error | Change the policy or target plan |
| Unproven mandatory restriction | Error | Obtain a sound proof or reject |
| Fully or partly shadowed rule | Warning | Identify the covering region and prior verdicts |
| Duplicate predicate or unreachable callee | Warning | Check effects and call context before removal |
| Empty group, expired exception or broad wildcard | Warning | Show impact and affected targets |
| Unused object or provably redundant rule | Information | Offer cleanup subject to review |

For shadow analysis, subtract only regions already decided by terminal actions. An earlier log-only match does not shadow a later grant. Neither does a child that returns the region. Classify a rule as redundant only if removal preserves required effects and decisions. A diagnostic may carry an authorized example flow and a proposed remedy. It must not reveal hidden membership.

For each target and direction, compute gained access as candidate permits minus baseline permits. Compute lost access in reverse. Compare reject versus drop, logging, accounting and explicit consent independently. A change to a default can alter an entire residual region even if no explicit rule changes.

    Example report
        baseline                   1042
        candidate                  1043
        newly permitted            public clients to web-01 TCP 443
        newly prohibited           development to data-01 TCP 5432
        changed enforcement points 14
        affected delegations       3
        unproven regions           none
        boundary violations        none
        required review            application and data owners

The report summarizes sets. Retain the exact normalized regions and authorized source map for inspection. A statistical sample of flows is useful for explanation but cannot prove that no additional access was granted.

## 25. Configuration transactions and versioning

Each workspace records a base revision and an ordered change set. Administrators may save invalid drafts. Validation resolves the candidate against a consistent inventory snapshot and compares it with the published baseline.

1. Check permissions, types, ownership, references, cycles and ordering.
2. Recompute affected selectors and the transitive dependency closure.
3. Evaluate all affected call paths, including shared objects and inherited boundaries.
4. Preview newly permitted and prohibited traffic, changed effects, affected scopes and targets. Check backend feasibility and resource limits.
5. Bind approvals to the exact candidate, baseline, authoritative inputs, effective diff and applicable review policy.

```mermaid
flowchart TD
    Draft[Draft] --> Validate[Validate candidate]
    Validate -->|Errors| Draft
    Validate -->|Complete| Review[Review impact]
    Review -->|Changes requested| Draft
    Review -->|Requirements satisfied| Approve[Approved manifest]
    Approve --> Compare{Head and inputs current?}
    Compare -->|No| Rebase[Merge and re-evaluate]
    Rebase --> Draft
    Compare -->|Yes| Commit[Publish immutable revision]
    Commit --> Schedule[Eligible for scheduling]
```

Use optimistic concurrency. Compare the expected head and authoritative input versions in the publication transaction. If either changed, rebase or report a conflict, then validate again. Never resolve competing edits to rule order by silently selecting the last writer.

Commit the new immutable revision, dependency manifest, approval references, audit event and durable work record together. A failed transaction exposes none of them. Use a request identifier to make retries safe. Workers recover pending work from storage after restart. Notifications only accelerate discovery.

Publication makes a revision available for deployment. A separate authorized command or recorded automatic policy selects targets and a deployment window. An undeployed publication must not advance any host's desired generation.

### Revision contents and retention

Each revision records its predecessor, author, publication time, request identifier, rationale, changed object versions, resolved manifest, impact report, approval evidence and any reverted revision. The published head forms a linear history. Private workspaces may branch from any retained base. A rebase records the original base for audit.

Associate each durable work item with the revision and operation it serves. An identical retried command returns its recorded outcome. Reusing the request identifier with a different payload yields a conflict. A crash before commit leaves no visible revision. A crash after commit but before the reply must be recoverable by looking up the original command.

Retain definitions needed by active installations, pending workspaces, audit obligations and recovery plans. A historical reference to an inventory cut must remain reproducible while the corresponding revision is advertised as reproducible. If a data retention rule removes evidence, record the resulting limitation and refuse exact replay claims.

## 26. Concurrent editing and conflict resolution

For example, one workspace may add a host to a group while another grants that group access to a database. The edits touch different records but together grant a new connection. Recompute the combined impact before accepting a merge. Require renewed approval when the reviewed inputs or meaning change.

Use a three-way comparison between the workspace base, current head and proposed changes. Compare stable identifiers first. Detect changes to meaning through dependency analysis after constructing the proposed merge.

| Concurrent changes | Merge behavior |
| --- | --- |
| Descriptions on different objects | Combine and validate |
| Different edits to the same service interval | Require explicit resolution |
| Delete a group while adding a reference | Reject the combined candidate |
| Insert two terminal rules at the same position | Require an explicit order |
| Narrow a boundary while expanding a child rule | Recalculate containment and reject violations |
| Change membership while granting a service | Review any newly permitted combinations |
| Revoke an approver's role | Re-evaluate the approval requirement |

Suppose revision 100 contains an empty reporting group. Workspace A adds a host and publishes revision 101. Workspace B, still based on 100, grants the group access to a reporting service. The original preview for B showed no new connection. Rebasing B onto 101 produces a newly permitted connection. Display that difference and invalidate the original approval before publishing 102.

Hold a short transaction around the head comparison and write. Do expensive compilation outside that transaction with immutable inputs. Bound automated retries under sustained contention and return the conflicting revisions to the editor. A slow workspace cannot hold a global editing lock.

## 27. Approval workflows and external inventory

An approval policy selects reviewers from affected scopes, change class and protected targets. A small installation may authorize routine changes without a separate human reviewer. Record the policy decision even when it automatically satisfies the review requirement. A mandatory independent review cannot be disabled by the author of the reviewed change.

| Change | Suggested minimum routing |
| --- | --- |
| Descriptive edit with identical effective meaning | Authorized editor and automatic checks |
| Trusted inventory update with proven low impact | Recorded automatic decision under an explicit policy |
| Newly permitted traffic | Relevant traffic owner and any required parent reviewer |
| Shared boundary or protected infrastructure | Controlling authority and affected owners |
| Cross-tenant bilateral grant | Authorized reviewers on both sides |
| Emergency restriction | Designated platform authority and a recorded follow-up review |

These are proposed defaults. Where multiple requirements apply, satisfy all of them. A reviewer must be able to inspect enough evidence to authorize the affected portion. If confidentiality prevents that, split review by ownership and bind each decision to the same manifest.

Stage external inputs with source identity, source revision, freshness and field ownership. A failed import is not an authoritative empty inventory. Quarantine conflicting ownership or incomplete imports and alert on stale dependencies.

Apply the same impact analysis as for manual edits. A trusted source may automatically publish only explicitly approved low-risk changes. Require review for newly permitted access, protected infrastructure or uncertain impact. If a necessary restriction cannot be published, report the still-active exposure and offer an independently authorized emergency restriction.

For a feed that supplies host addresses and roles, track completeness per source and expected scope. Compare the incoming source version to the last accepted version. Quarantine an unexpected replay or a partial deletion. Stage proposed group differences, identify any new permission and record who accepted the authoritative change. If a later import arrives during review, preserve the original candidate and evaluate whether the new input makes it stale.

## 28. Deployment orchestration

Record the revision, target set, prior state per target, dependencies, rollout waves, health gates, deadlines and recovery policy. Compare against the actual deployment baseline, which may be older than the preceding publication. Recheck approval if skipping a revision changes the reviewed impact.

Keep separate records for the configuration revision, deployment attempt, per-host generation and observed active generation. Bind signed artifacts to the enrolled identity. Allocate generations durably and monotonically. Retry an identical artifact safely. Never reuse a generation for different content. After database recovery, observe the existing maintenance and generation recovery procedure before signing resumes.

A host activates a complete generation atomically. Fleet activation is asynchronous. Delivery alone does not establish activation. Reconcile reported identity, generation and mode against the intended state. Track pending, active, failed, unreachable and superseded targets independently. A later plan must prevent stale workers from replacing newer desired state.

```mermaid
flowchart TD
    Scheduled[Scheduled plan] --> Verify[Check baseline and approvals]
    Verify -->|Current| Wave[Activate next wave]
    Verify -->|Changed| Hold[Hold for review]
    Wave --> Check{Health gates satisfied?}
    Check -->|No| Pause[Pause and record partial state]
    Pause -->|Authorized retry| Verify
    Pause -->|Recovery required| Recovery[Start recovery plan]
    Check -->|More targets| Wave
    Check -->|All required targets active| Complete[Deployment verified]
```

### Waves and path ordering

Start with representative canaries, then expand in configurable waves. Gate progress on active generation reports, connectivity, service health and error thresholds. Record the evidence for automatic or manual continuation. Stop expansion on failed gates. Mark offline targets pending and reconcile on reconnect.

For paths with multiple enforcement points, respect section 16 of the system architecture. Introduce permissions from the host outward and remove permissions from the network inward. For mixed changes, validate the intermediate policy and the complete path across waves. Reject a plan that would violate a mandatory boundary or cannot fit the target. An offline host can retain old access until reconciliation. Surface that exposure explicitly.

For example, start with two representative hosts, then five percent of the remaining eligible fleet, then twenty-five percent and finally the balance. Round nonempty waves up to at least one target and avoid duplicate assignments. Freeze the actual membership of each wave. A new endpoint added during rollout follows a separately reconciled plan.

A shared upstream filter can affect machines outside the selected canary set. Include that blast radius in review. Split a mixed transition into a permissive intermediate policy followed by restriction only where the intermediate state is authorized. Verify the union of old and proposed permits against mandatory constraints at every affected attachment. Cross-check combinations of old and new states across the path. Defer a change if a safe intermediate state cannot be demonstrated.

| Target state | Evidence | Next action |
| --- | --- | --- |
| Pending | Desired artifact recorded | Deliver when eligible |
| Sent | Delivery attempt persisted | Await authenticated observation |
| Active | Expected identity, generation and mode observed | Evaluate health gates |
| Unreachable | Fresh evidence unavailable | Retry within policy and expose uncertainty |
| Failed | Rejection or gate failure recorded | Pause, diagnose or recover |
| Superseded | Newer desired state recorded | Prevent further delivery by this job |
| Recovered | Replacement generation verified | Preserve original failure and recovery links |

A worker compares its plan version with current desired state immediately before delivery. A late observation for an earlier generation may explain history but cannot complete the current plan. If the reported generation exceeds authoritative knowledge, suspend ordinary issuance for that identity and enter the established recovery procedure.

## 29. Confirmed changes and recovery

A confirmed deployment records a deadline and a recovery plan before activation. Confirmation must name the exact deployment and satisfy its health checks. Serialize confirmation and timeout so only one outcome wins. Recover outstanding timers after controller restart.

On timeout the controller starts the approved recovery plan. Disconnected endpoints cannot receive that action. Offer guaranteed local recovery only where the endpoint can durably stage an authorized fallback, enforce expiry across restart and preserve generation ordering. The current host contract must be extended and tested before offering that guarantee. Leave ordinary deployments available without a confirmation guarantee.

A controller-managed deadline commits the controller to attempt recovery. A device-local deadline commits a capable device to act without further communication. Advertise the level separately for every affected target. For a plan requiring local recovery across all targets, any unsupported participant makes the plan ineligible.

Before activating a ten-minute confirmed change, persist the exact scope, previous state, deadline, required checks and authorized recovery action. Verify a fresh management path and service checks after activation. A stale heartbeat cannot confirm the deployment. If the controller restarts after the deadline, process the expired record before accepting a late confirmation.

### Full and selective reversal

A full rollback proposes the content of a historical revision. A selective rollback reverses a change against the current head while retaining unrelated work. Detect intervening edits and changed dependencies. Revalidate both forms against current authority, inventory and mandatory restrictions. Never restore revoked privileges or expired exceptions implicitly.

Publish the result as a new revision and compile fresh generations. Preserve the original history. If a preapproved recovery plan has become invalid, halt automatic recovery, identify affected targets and escalate. Record partial recovery separately from success.

Consider three successive edits. Revision 201 adds a temporary service. Revision 202 changes the monitoring group. Revision 203 adds a rule referencing the temporary service. Selectively reversing 201 must preserve the monitoring change and surface the reference from 203. Require an explicit replacement or removal of that dependency. A full rollback to 200 also proposes reversing the monitoring change, which must appear in the impact report.

An ordinary partial rollout failure pauses the affected steps and alerts the operator. Do not automatically remove a successfully installed restriction merely because another device failed. Automatic recovery requires the explicit plan and guarantees described above.

## 30. Auditability and observability

Record a durable event for each material administrative decision and deployment transition. Include actor and effective service identity, request identifier, resource, action, previous and proposed revisions, decision, reason, timestamp and correlation identifiers. Store approval evidence and the policy that required it. Preserve rejected attempts without recording credentials or unnecessary packet contents.

An operator should be able to start with a host generation, find the deployment and publication, identify the precise rules and membership versions that generated it, and locate the responsible approvals. In the reverse direction, a change reviewer should be able to find every affected installation and its last known status. Keep audit evidence subject to the same disclosure controls as the underlying inventory.

| Operational question | Signal |
| --- | --- |
| Is the controller keeping up? | Age of oldest pending job, compile duration and backlog by stage |
| Which restrictions are incomplete? | Overdue restrictive deployments by scope, age and reachability |
| Can this input still be trusted? | Inventory age, failed imports and unresolved dependencies |
| Are targets near capacity? | Peak and remaining rule, set and memory budgets |
| Which changes require action? | Stale approvals, failed gates and overdue confirmations |
| Can recovery complete? | Unverified fallback activations and outstanding generations |

Alert on transitions and sustained conditions. Avoid turning every packet or heartbeat into a configuration event. Keep operational metrics bounded in cardinality. Use an authorized detail view for individual host and rule diagnostics.

## 31. Architectural invariants

1. **Determinism.** Identical authoritative inputs and evaluation context produce identical decisions. Allocation of a fresh generation is a separate operation.
2. **Monotonic delegation.** No call can expand inherited authority. A narrower boundary cannot increase a child's permitted operations.
3. **Explicit grants.** A boundary alone never permits a connection.
4. **No implicit widening.** Failed resolution, absent references and unsupported features cannot silently become unrestricted matches.
5. **Immutable publication.** Published object and configuration revisions never change in place.
6. **Snapshot consistency.** All decisions in a compilation use the same frozen inputs.
7. **Traceability.** Every emitted decision maps to its originating definitions or a documented fixed behavior.
8. **Backend fidelity.** Every required verdict and effect must have an equivalent target implementation.
9. **Bounded evaluation.** Every traversal terminates within declared limits or yields an explicit error.
10. **Privilege isolation.** Reuse, references and object sharing do not transfer administrative authority.
11. **Independent validation.** The server validates every change regardless of client behavior.
12. **Atomic host activation.** A host exposes only complete installed generations.

## 32. Scalability and resource constraints

Budget work by administrative scope as well as globally. Limit active workspaces, selector nodes, group depth, forward references, nested calls, distinct call contexts, normalized regions, target expansion, compile memory, elapsed time and queued work. Check depth and total work independently. A shallow graph can still fan out to thousands of invocations.

Perform a cheap bound before allocating large collections. Charge a second time against actual normalized results, including intermediate and recovery artifacts. Return the target, limiting resource, permitted maximum, calculated usage and contributing definitions. Never truncate a set or omit a rule to satisfy a limit.

Use bounded worker concurrency and queue backpressure. Reserve enough capacity for recovery and high-priority restrictions. Combine equivalent pending evaluations only when their inputs and required evidence match. Do not lose intermediate audit records when superseding unnecessary delivery tasks.

Benchmark a small tenant, a large shared group, rapid inventory churn, overlapping networks, deeply nested calls and a shared change affecting the entire fleet. Measure both full recompilation and incremental recomputation. Compare their outputs for equality and record peak memory and tail latency before setting production budgets.

## 33. Compatibility with the existing agent

The current host contract fixes the following order for each direction.

1. The helper applies fixed protections, including its control connection safeguards.
2. Platform rules run before the established and related connection check.
3. Established and related traffic is accepted.
4. Tenant rules run before team rules.
5. The helper applies fixed final behavior, including essential control traffic, the inbound default and the outbound default.

Preserve each direction's exact fixed behavior as specified in the system architecture, section 4. In audit mode the implicit inbound denial logs and accepts. Explicit denies still apply. The current outbound default is accept. A tenant denial cannot terminate a session already accepted by the state check.

Lower additional scopes into existing stages only when equivalent. A platform fallback intended to run after a child cannot simply be appended to the platform stage. Prove an equivalent placement or reject it. Never move a delegated verdict ahead of the state check to make it fit. A changed wire format or different fixed behavior requires a separately reviewed contract revision.

### Current representation

The agent specification, sections 19–20 and 25, governs the signed header, records and activation procedure. The controller must target the negotiated, reviewed format. Administrative layers and wire layer values are different namespaces. Map by meaning and encode the specified numeric values.

| Capability | Current translation or restriction |
| --- | --- |
| Identity | Sign for the enrolled host identifier. Keep the stable inventory key in controller records |
| Direction and layer | Inbound or outbound, within platform, tenant or team. The final default belongs to the helper |
| Actions | ACCEPT, DROP, REJECT and LOG_DROP. Logging plus drop is one supported combination |
| Protocol | ANY, TCP, UDP, SCTP, ICMP and ICMPv6. Reject unsupported numeric protocols |
| Address | Any, one canonical prefix or a family-specific set. Reject nonzero host bits in prefix input |
| Ports | One inclusive source interval and one destination interval per record. Split alternatives as needed |
| Control messages | Type bitmap. A zero bitmap means any type, so an empty result must emit no matching record |
| Additional effects | No general log-and-continue or arbitrary code match in current records |
| Local time | No per-rule hard expiry in current records |
| Identity of rules | Keep the full identifier centrally and encode only the specified short identifier and label |

A ruleset can contain at most 1,024 sets, 16,384 set elements and 4,096 rule records. The additional control-message type budget is 4,096. A record selecting zero or one type contributes zero to that budget. A record selecting two or more contributes its full selected count, including repeated lists across records. Count expanded records before signing.

For example, 2,049 applicable rules each requiring two separate records yield 4,098 records. Report an excess of two. An operator can then reduce the definitions or change the target plan. The compiler cannot emit a partial installation.

Canonicalize set identifiers and rule indices from zero, order elements within each set by first address, remove overlap and preserve the required layer grouping. Validate the final serialized bytes with the existing contract checks. Content equivalence does not waive generation checks. Service restart and restoration exceptions belong to the helper's existing state machine and give the controller no permission to reuse a generation.

### Compatibility test cases

A terminal platform emergency drop can affect established connections after the fixed initial protections. A delegated application drop after the state check applies to qualifying new traffic. They cannot be exchanged. A logical platform fallback after delegation may sometimes fit in a later stage, but only when the ordering, targets, counters, state treatment and other effects remain equivalent. Otherwise report the precise unsupported ordering.

A rollout that changes audit mode must account for implicit denials becoming effective. Compare the resulting connection sets even if the list of explicit records is unchanged. Preserve existing enrollment and audit-period rules. A policy edit must not reset an endpoint's trial period.

## 34. Implementation roadmap

| Stage | Exposed capabilities | Required evidence |
| --- | --- | --- |
| Initial host enforcement | Platform policy, typed objects, fixed defaults, enrollment, signing and reconciliation | Deterministic compilation, dual address families, audit and enforcement behavior, restart recovery |
| Hierarchy and inventory | Tenant and team scopes, scoped roles, reusable rulesets, bounded delegation and inventory changes | Isolation, per-call authority, selector changes and impact review |
| Extended administration | Deeper scopes, sharing, independent review, simulations, staged and selective recovery | Conflict tests, filtered explanations and recovery under interruption |
| Additional enforcement points | Topology-aware plans and device-specific compilation | Path validation, capacity checks and intermediate-state tests |

These stages describe interface exposure. Stable identifiers, explicit ownership, immutable revisions, typed predicates and independent deployment state belong in the first implementation. No interface may accept an option that a downstream component silently ignores.

| Capability | Earliest proposed exposure | Internal dependency required earlier |
| --- | --- | --- |
| Static groups and services | Initial host enforcement | Typed definitions and deterministic references |
| Candidate preview and history | Initial host enforcement | Immutable snapshots and independent generation tracking |
| Basic simulated decisions | Initial host enforcement | Shared evaluator and source maps |
| Tenant, team and scoped editing | Hierarchy | Generic ownership tree and authorization checks |
| Nested delegations and inclusion | Hierarchy | Ordered calls, operation boundaries and capability validation |
| Dynamic inventory groups | Hierarchy | Typed selectors and dependency indexes |
| Custom roles and independent approvals | Extended administration | Distinct operations and review evidence |
| Opaque exports and bilateral consent | Extended administration | Visibility filtering and path-specific authority |
| Hard expiry and disconnected recovery | After endpoint support | Capability negotiation and explicit lifecycle records |
| Additional enforcement locations | Topology-aware deployment | Target identity separate from connection endpoints |

Preserve the milestone order in section 23 of the system architecture. Completing the initial controller does not require exposing the entire authoring language. Exercise richer semantics in internal tests before enabling administrative writes. Migration of an existing platform-only policy must preserve fixed behavior without introducing an implicit delegation.

## 35. Acceptance criteria and testing strategy

Use the worked decisions in section 16 as executable fixtures. Add cases for the same child under two different boundaries, an empty group under negation, overlapping routing domains, a disabled exclusive delegation, a changed selector after approval, an established connection crossing a tenant deny, and an audit-mode default. Compare the reference evaluator with the installed behavior of each supported backend.

Exercise concurrent publication, a crash between commit and notification, duplicate delivery, loss of connectivity during confirmation, a stale acknowledgement after rollback and restart during partial recovery. A successful test must establish both the decision and the recorded explanation.

### Minimum regression matrix

| Fixture | Expected result |
| --- | --- |
| Empty service or address group | No matching traffic, no wildcard emitted |
| Empty exclusion after membership removal | Expanded access appears in the review |
| Absent label under negation | Unknown remains unselected |
| Same address in two routing domains | No cross-domain merge |
| TCP 80 and 443 with UDP 443 | UDP 80 is never introduced |
| Reused baseline under a narrower caller | Excess authority blocks publication |
| Child returns after an effect | Effect is retained and parent continues |
| Exclusive disabled child | Parent fallback is checked and applied |
| Remaining delegation depth zero | Leaf decisions permitted, additional delegation rejected |
| Independent restriction survives exception | Connection remains forbidden |
| Default egress under bilateral consent | No affirmative source grant |
| Newly matched host on a selector | Prior nonmember is included in invalidation |
| Workspace approval predates a conflicting group edit | Rebase shows new connection and requires review |
| Identical publication request repeated | Original revision returned once |
| Stale observation after recovery | Newer desired state remains outstanding |
| Unsupported deadline on disconnected host | Plan refused before activation |
| Target at and one record over capacity | Exact limit accepted when otherwise valid, excess rejected |

Add property tests for deterministic ordering, group normalization, boundary monotonicity and equivalence between incremental and full compilation. Generate small finite flow universes and enumerate them independently to check symbolic differences and shadow analysis. Compare actual target behavior with the reference evaluator, including return paths, effects and mode changes. Sharing an evaluator improves consistency but can also reproduce a common mistake. Independent expected results remain essential.

For deployment tests, inject interruption before and after each durable transition. Recover from the recorded state and verify that no stale job can sign or activate a superseded plan. Keep representative examples as versioned inputs with expected decisions, ordered effects, diagnostics and resource counts.

## 36. Assumptions and outstanding decisions

### Assumptions to verify

- Administrative ownership can be expressed with one tenant ancestry per tenant-owned resource. Cross-tenant use is represented by explicit grants and exports.
- The authoritative inventory can provide versioned cuts or the controller can stage a consistent local copy.
- The controller can authenticate deployment evidence and distinguish enrollment identities across replacement.
- The underlying store supports atomic publication, conditional updates and durable work recovery.
- Topology and capability claims carry versions and freshness information. Unknown coverage is allowed in a diagnostic preview but cannot satisfy a required enforcement guarantee.

### Decisions before activation

Before enabling each dependent feature, specify quantitative resource limits, inventory freshness thresholds, approval rules for protected targets, rollout health gates and the endpoint protocol for durable expiry and local recovery. These are deployment settings or protocol decisions. They must not be inferred from interface defaults.

| Outstanding question | Decision required before |
| --- | --- |
| Which deployments opt into restrictive outbound defaults? | Publishing an egress profile beyond current fixed behavior |
| Which authority owns each label, zone and routing-domain assignment? | Enabling dynamic grants based on those fields |
| How are overlapping assignments and translated addresses represented along a path? | Claiming complete path simulation |
| What inventory age and lookup failures are tolerable for each policy class? | Enabling time-dependent address sources |
| What information may opaque consumers learn through simulations and reports? | Enabling cross-tenant opaque exports |
| How are precise clock bounds and session expiry enforced? | Offering time-limited exceptions with hard guarantees |
| Which health checks, deadlines and fallback identities are mandatory? | Enabling confirmed deployment for a target class |
| Which controller workloads and limits are supported? | Advertising installation size or latency guarantees |
| How long are snapshots, exported versions and audit events retained? | Enabling history deletion or replay guarantees |

The logical record shapes, grammar, role matrix and wave percentages in this document guide implementation. They do not freeze a public schema, wire protocol or operational default. A future change to a numbered decision should record its replacement, compatibility impact and migration tests.

## 37. Summary

The unit of review is the change in effective access. The unit of publication is a consistent immutable configuration. The unit of host activation is a complete signed generation. Keeping these units distinct allows a reviewer to explain why an application may receive a connection, an operator to determine whether that permission reached a host, and a maintainer to reverse the change without rewriting history.

The first release can expose a small platform policy editor while preserving the identities, authority checks, revision history and target constraints needed for later delegation. The acceptance criterion for each new feature is the same throughout the system. The controller must be able to authorize it, explain it, represent it faithfully and report whether it took effect.
