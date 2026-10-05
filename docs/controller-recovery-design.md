# Controller recovery design: resends, outcome attribution, recompile and alert

- Status: Draft, normative from the controller milestone
- Date: 2026-10-05
- Owner: architect
- Origin: moved out of `docs/linux-agent-security-spec.md` §42, §44 and
  §56, `docs/adr/0001-ipc-wire-format.md` (assumptions 58, 61, 63-67 and
  parts of the amendments of 2026-10-04 and 2026-10-05) and
  ARCHITECTURE.md §8.4 step 3, on 2026-10-05 (ADR 0001, Amendment of
  2026-10-05, third round). The move changed no rule.

## Why this is a separate document

This text began as a low senior-audit finding on a spec gap in the
helper's §42 self-heal, which was routed to the architect as a wording
fix for the Linux agent security spec and ADR 0001. Fixing that gap
needed the controller to resend its ruleset to a helper that holds none,
and the rounds that followed grew a full controller procedure: outcome
attribution, streams, resend limits, an automatic recompile, an operator
alert, recovery steps and persisted controller state. None of it is
visible to the Firewall Helper or the `surma-ipc` machine, and none of it
touches signing; it is controller behaviour. On 2026-10-05 the architect
recommended moving it here, and the user gave the go-ahead ("Go with your
recommendation if that is what the architect suggests"). It becomes
normative with the controller milestone. Naming this note as a
prerequisite in ARCHITECTURE.md §23 is a later edit that needs the user's
approval; it has not been made.

## Conventions

- Unqualified section references (`§19`, `§42` and so on) are to
  `docs/linux-agent-security-spec.md`. "Case a" to "case d" are the cases
  of the §19 generation rule.
- The sections "Resend (controller part)", "Outcome attribution",
  "Streams", "Recompile", "Recovery from the alert" and "Controller
  state" below were paragraphs of spec §42 Startup until 2026-10-05. In
  the history and assumptions copied below, a reference to "§42 Startup,
  Recompile" (and likewise for the others) means the section of that name
  in this note.
- Assumption numbers 58, 61 and 63-67 are those of ADR 0001; the ADR
  keeps a stub for each moved assumption that points here.

## Interface facts this procedure relies on (normative in the spec)

- A helper that holds no committed ruleset reports `active_generation` 0,
  an all-zero `ruleset_digest` and `enforcement_mode` 0, or ENFORCE while
  the failsafe is active (§19 Status).
- The Network Agent reports that value to the controller unchanged, and
  the controller SHALL send its desired ruleset whenever the reported
  active generation is lower than its desired generation (§42 Startup,
  Resend).
- `AgentError.code` in `proto/surma/agent/v1/agent.proto` is a string;
  no proto change is made for this procedure.
- The Network Agent can report false status, including a false
  `active_generation` and false refusals; the controller bases no limit
  on these reports (§56).

## User decisions carried here (verbatim from ADR 0001)

From "Amendment of 2026-10-05", "User decisions of 2026-10-05". On
2026-10-05 the user approved the recommendations of the session, the
architect and the auditor ("I approve your recommendations").

- **D1, the recompile bound** (assumption 58).
  - The controller's automatic recompile under a greater generation stays.
  - Its bound is enforced by the controller itself and depends on nothing
    the agent reports: at most one recompile per host per window.
  - An operator-visible "needs attention" alert is raised on a second
    refusal or a second recompile within the window.
  - No recompile is made while the alert is open.
  - The window's default (24 hours, a controller setting), that only an
    operator closes the alert, and the rule for the rollback history (a
    recompile is not a new rollback point) are the architect's judgement
    calls within D1.
- **D3, attribution** (assumption 61).
  - There is no proto change.
  - The controller attributes a refusal to its own ruleset inside the
    existing wire contract.
  - The "needs attention" alert is the terminal state after the single
    recompile is refused.
  - The attribution rule itself is the architect's judgement call. The
    architect found that no proto field is needed.

## Defaults (the architect's judgement calls)

These are the architect's choices, not the user's; all are controller
settings.

- Recompile window: 24 hours (assumption 58, within D1).
- Outcome timeout: 5 minutes (assumption 63).
- Resend interval: 60 seconds (assumption 64).

## Procedure (moved from spec §42 Startup)

### Resend (controller part)

Against a marker that a helper wrote for a ruleset this controller signed, that ruleset passes case c or d of the generation rule, and committing it ends the failsafe (§19). It is refused with `bad_generation` only if another tool wrote the marker, or if the controller's desired generation is not above the marker's, for example after the controller's state was restored from an older backup. A helper that reports the desired generation as active is not sent it again: condition 1 would refuse it, and such a helper restores its table from memory and can perform `FAILSAFE_LEAVE` itself. The controller resends a given snapshot to a host at most once per stream for each active generation the host reports, and at most once per resend interval, a controller setting whose default is 60 seconds. It measures the interval itself and does not rely on the Network Agent's reconnection backoff (ARCHITECTURE.md §8.4).

### Outcome attribution

Outcome attribution. The controller has at most one ruleset outstanding per host. Once it has sent a `PolicySnapshot`, it sends no other to that host until it has the outcome, the stream has ended, or the outcome timeout has passed. The outcome timeout is measured by the controller from the send; it is a controller setting whose default is 5 minutes, well above the worst-case commit time that §41 bounds. The Network Agent handles snapshots one at a time. After each, it sends an `AgentStatus` that reports the outcome: the snapshot's generation as `active_generation` if it was committed, and otherwise a new entry in `errors` whose code is one of these outcome codes:

```
ruleset.<rejection code>  refused for a §17 rejection code, for example
                          ruleset.bad_generation: by the helper (REJECTED),
                          or by the Network Agent's own checks before it
                          sent anything to the helper (ARCHITECTURE.md §8.4
                          step 4), which use the same codes: bad_host_id,
                          bad_generation, unsupported_format,
                          unknown_feature, truncated for a ruleset that
                          cannot be split into records, bad_signature for a
                          signature that is not 64 bytes
ruleset.apply_failed      the helper answered APPLY_FAILED: the kernel
                          refused the batch
ruleset.ipc_error         the helper answered any other non-OK status
                          during the SYNC_* sequence
```

The codes are strings in `AgentError.code` (`proto/surma/agent/v1/agent.proto`), and no other code is an outcome. A channel failure during the sequence ends both processes (§41, §43), so the stream ends instead. The controller recognizes the outcome only positively, from an `AgentStatus` received on the same stream after the send. If `active_generation` equals the snapshot's generation, the snapshot was committed. If the status carries an outcome code that was not in the last `AgentStatus` received before the send (compared by code, time and message), the snapshot was refused with that code. Any other `AgentStatus` is not an outcome. That covers a status already in flight when the snapshot was sent, and the refusal of the startup reload, which happens before the Network Agent connects and is therefore already in the stream's first `AgentStatus`, before the controller sends anything. If the stream ends, or the outcome timeout passes, before an outcome arrives, the outcome is unattributed. The controller then counts it as nothing: it does not recompile and raises no alert, and it resends the same snapshot after the next connection, within the resend limits above.

### Streams

Streams. A host has at most one stream. When a host opens a new stream, the controller closes the host's existing one, and any snapshot outstanding on the old stream is unattributed. The host's identity is that of its client certificate (ARCHITECTURE.md §9), so this includes the reconnection after a certificate renewal. "The same stream" and "the next connection" above refer to this single stream.

### Recompile

Recompile. On an attributed `ruleset.bad_generation` refusal of a snapshot that is not itself a recompile, the controller compiles the same policy again under a new, greater generation (ARCHITECTURE.md §16.5) and sends it. It makes at most one such recompile per host per recompile window, a controller setting whose default is 24 hours. The window is anchored at the time of the last recompile, and nothing else resets it, closing an alert included. The controller keeps this bound from its own record of the recompiles it has made, never from anything the Network Agent reports: a compromised Network Agent can report any active generation and any refusal, true or false (§56).

The controller raises a "needs attention" alert on the host, visible to operators, in two cases. The first is an attributed refusal of a recompiled snapshot, with any outcome code, whenever it arrives: the window limits recompiles, not this check. The second is an attributed `ruleset.bad_generation` refusal that would call for a recompile within the window. While the alert is open, the controller makes no recompile for that host. Further attributed refusals are absorbed into the open alert: they increment one counter on it and raise no new event or audit record. Only an operator closes the alert, after the recovery below, and the alert is the terminal state of this procedure. The guarantee is therefore this: per host, at most one recompile per window, and every attributed refusal of a recompile ends in the alert. A Network Agent that never reports the outcome of a recompiled snapshot leaves every send of it unattributed. It raises no alert, but it gets no further recompile either, because a recompile needs an attributed refusal of a snapshot that is not a recompile. The controller sees such a host only as one that does not reach its desired generation.

A recompile is not a new rollback point: the controller records it against the stored ruleset it repeats, which keeps its place among the last N rulesets kept per host for rollback (ARCHITECTURE.md §16.5) and gains the new generation, so recompiles never displace earlier policies from the rollback history.

### Recovery from the alert

Recovery from the alert. The operator finds the cause from the host's reported `table_state` and drift and from the controller's own generation history, and then:

* if another tool wrote the marker, with a generation the controller's ruleset does not exceed or a digest that does not match: stop the unit on the host, delete `table inet surma`, and start the unit again (§4 Stopping; §42 Changes by other tools). The table is then absent, so the saved ruleset is restored under case a, or the controller's next resend passes case a;
* if the controller's generations went backwards, for example after it was restored from an older backup: advance the controller's generation counter above the highest generation it has ever issued and any host has reported, so that the next ruleset passes case c. Re-enrolling the host does not help. Re-enrolment resets the generation the controller records for the host, but the marker in the kernel is unchanged.

The operator then closes the alert. Closing it does not reset the recompile window, so it cannot give an attacker another recompile within the window.

### Controller state

Controller state. The controller persists these records, so that they survive its restart: the per-host recompile record (the time and generation of the last recompile, and which snapshot is a recompile), the open alert with its counter, and the outstanding snapshot (its generation and send time). A controller restart therefore re-arms no recompile and loses no alert. A snapshot that was outstanding when the controller restarted is unattributed, because its stream has ended, and it stays marked as a recompile if it was one.

### Moved clauses from other spec sections

- From §42 Failsafe batch, the paragraph on leaving the failsafe after a
  service restart, after "the controller's ruleset ends the failsafe
  (Startup, Resend)": "it passes case c or d, and only if another tool
  wrote the marker or the controller's generations went backwards is it
  refused, which leads to the controller's single recompile and, failing
  that, to its "needs attention" alert."
- From §56, the bullet "report false status to the controller ...",
  after "The controller therefore bases no limit on these reports": "Its
  recompile under a greater generation is bounded by its own per-host
  window, and any attributed refusal of a recompile raises a "needs
  attention" alert (§42 Startup, Recompile), so false reports gain the
  attacker at most one extra generation of a policy the controller signed
  per window. An agent that withholds outcomes gets no further recompile,
  but raises no alert either; the controller sees only a host that does
  not reach its desired generation;"
- From ARCHITECTURE.md §8.4 step 3 (CONNECT), after "committing it also
  ends a failsafe that survived the restart.": "The controller has one
  ruleset outstanding per host, for at most an outcome timeout (a
  controller setting, default 5 minutes). It takes as the outcome only a
  later AgentStatus on the host's single stream that shows the generation
  active or carries a new ruleset.* outcome code; a new stream from a host
  replaces its old one. It resends a ruleset at most once per stream per
  reported generation, and at most once per resend interval (default 60
  seconds). If the outcome is a refusal for its generation, it sends the
  same policy under a new, greater generation, at most once per host per
  recompile window (default 24 hours, anchored at the recompile) and never
  while the host's "needs attention" alert is open. Any attributed refusal
  of the recompiled ruleset, however late, raises that alert, as does a
  second refusal within the window. Only an operator closes the alert, and
  closing it does not reset the window. The controller keeps and persists
  these limits itself; the agent's reports can be false, so the limits
  never depend on them. A recompile is recorded against the stored ruleset
  it repeats, not as a new rollback point (Section 16.5; spec §42)."

## Tests (moved from spec §44, Boot and service tests)

```
controller's ruleset refused with bad_generation (a marker written by
    another tool) → the controller sends the same policy once under a
    greater generation; that one refused too → "needs attention" alert,
    no further recompile until an operator closes it
recompile window: an agent that reports bad_generation for every
    ruleset, whatever its true state → at most one recompile per host
    per window, then the alert; reporting an active generation does not
    re-arm a recompile within the window or close the alert
delayed report: the refusal of a recompiled ruleset reported after the
    window has passed → the alert is still raised, and no second
    recompile is made
outcome timeout: no outcome within the timeout → unattributed, no
    recompile, no alert; the ruleset is resent after the next connection
resend limits: an agent that reconnects as fast as it can, or keeps
    reporting a lower generation → at most one resend per stream per
    reported generation, and none more often than the resend interval
open alert: further attributed refusals → one counter on the alert
    increases; no new event or audit record
alert closed by an operator within the window → no recompile until the
    window, anchored at the last recompile, has passed
controller restart with a recompile record, an open alert and an
    outstanding ruleset → all three survive; the outstanding ruleset is
    unattributed and keeps its recompile mark
a recompile → the rollback history keeps the same last N distinct
    rulesets; the recompiled entry carries the new generation
outcome attribution: the startup reload's bad_generation, present in the
    first AgentStatus, → no recompile; an AgentStatus in flight when a
    ruleset is sent, without that ruleset's generation or a new outcome
    code, → not taken as its outcome; the stream ends before an outcome
    → no recompile, the ruleset is resent after the next connection
outcome codes: the agent's own header check refuses a ruleset, the
    kernel refuses the batch, or the helper answers another non-OK
    status → ruleset.<rejection code>, ruleset.apply_failed or
    ruleset.ipc_error respectively, and the ruleset is no longer
    outstanding
second stream from the same host → the controller closes the first; a
    ruleset outstanding on it is unattributed
```

The end-to-end entry "service restart while the failsafe is active,
reload refused → the controller resends its ruleset (active generation
0), whose commit ends the failsafe" stays in spec §44.

## Assumptions (moved from ADR 0001)

### Assumption 58, the parts that moved

The resend bullet of assumption 58 stays in ADR 0001. These parts moved:

- **Recompile.** *Keeping the automatic recompile, with a bound that
  the controller enforces itself and that depends on nothing the
  agent reports, an alert on a second refusal or recompile in the
  window, and no recompile while the alert is open, was decided by the
  user on 2026-10-05 (D1).* The rule:
  - on an attributed `bad_generation` refusal (assumption 61), the
    controller recompiles the same policy under a new, greater
    generation (ARCHITECTURE.md §16.5);
  - at most one such recompile per host per recompile window, kept
    from the controller's own record;
  - another attributed refusal within the window raises a "needs
    attention" alert;
  - no recompile while the alert is open, and only an operator closes
    it.
  - As first written, the alert was raised only on a refusal "within
    the window ... the refusal of the recompiled ruleset included".
    That overstated it: an agent that delayed its report past the
    window could get one recompile per window and never trigger the
    alert. Since the second round of 2026-10-05, any attributed
    refusal of a recompiled snapshot raises the alert, whenever it
    arrives (assumption 63). The outstanding snapshot has an outcome
    timeout (assumption 63), and the window is anchored at the
    recompile and not reset by closing an alert (assumption 67).
- **The agent's reports can be false (§56).** So no part of the bound
  relies on `active_generation` or on reported refusals. As first
  written on 2026-10-04, this assumption bounded the recompile by
  exactly those reports ("again only after the agent has reported an
  active generation other than 0", "one each time the helper has
  committed something"). That was wrong: a compromised agent could
  re-arm it at will by reporting a non-zero generation. With the
  controller's own bound, false reports gain at most one extra
  generation of a policy the controller signed per window. An
  attributed refusal of that recompile raises the alert. An agent
  that withholds outcomes raises no alert, but gets no further
  recompile either (assumption 63).
- **Architect's judgement calls within D1:**
  - the default window of 24 hours, a controller setting. It is long
    enough that a host repeatedly refusing new generations reaches the
    alert in one day, and short enough that a genuine second incident
    on another day is repaired without an operator;
  - that only an operator closes the alert;
  - the rollback history. A recompile is not stored as a separate
    rollback point. The controller records it against the stored
    ruleset it repeats, which keeps its place among the last N
    rulesets per host (ARCHITECTURE.md §16.5) and gains the new
    generation, so recompiles never displace earlier policies from the
    rollback history. The alternative, storing each recompile as its
    own entry, would let a host that keeps refusing push real rollback
    points out of the last N.

### Assumption 61

61. **Outcome attribution inside the existing wire contract** (§42 Startup,
    Outcome attribution; ARCHITECTURE.md §8.4 step 3). *The user decided
    on 2026-10-05 (D3) that there is no proto change, that attribution
    happens within the current contract, and that the "needs attention"
    alert is the terminal state after the single recompile is refused.
    The rule below is the architect's judgement call.*
    - The controller has one `PolicySnapshot` outstanding per host.
    - The Network Agent reports the outcome of each snapshot in an
      `AgentStatus`.
    - The controller takes as the outcome only an `AgentStatus` received
      on the same stream after the send that either shows the snapshot's
      generation as `active_generation`, or carries a `ruleset.` error
      absent from the last `AgentStatus` before the send (compared by
      code, `occurred_at_unix_millis` and message).
    - Anything else is not an outcome. That includes the startup reload's
      refusal, which happens before the agent connects and so is already
      in the stream's first `AgentStatus`, and a status already in flight
      when the snapshot was sent.
    - If the stream ends first, the outcome is unattributed: no recompile,
      and the snapshot is resent after the next connection.

    Why no proto field is needed:
    - `agent.proto` has no snapshot identifier: `PolicySnapshot` carries
      only the ruleset, the signature and an informational
      `compiled_at_unix_millis`, and `AgentError` has no generation.
    - One stream delivers each direction's messages in order, and one
      outstanding snapshot makes "the first new ruleset error after the
      send" unambiguous for an honest agent.
    - A dishonest agent can mis-attribute anything it likes, which is why
      the bound of assumption 58 does not depend on attribution.

### Assumptions 63-67

Assumptions 63-67 were added by the second round of 2026-10-05. They
clarify D1 and D3 (§42 Startup: Resend, Outcome attribution, Streams,
Recompile, Recovery from the alert, Controller state; ARCHITECTURE.md
§8.4 step 3). Each is the *architect's judgement call, approved in the
session plan by the user on 2026-10-05*, except where it says that it
only restates D1 or D3.

63. **The alert follows the refusal of a recompiled snapshot whenever
    it is attributed, and the outstanding snapshot has an outcome
    timeout** (finding G1).
    - Any attributed refusal of a recompiled snapshot, with any outcome
      code, raises the alert with no time limit. The window limits
      recompiles, not this check.
    - A recompile needs an attributed `ruleset.bad_generation` refusal of
      a snapshot that is not itself a recompile.
    - The outcome timeout is measured by the controller from the send. It
      is a controller setting whose default is 5 minutes, chosen to be
      well above the worst-case commit time that §41 bounds. After it, the
      outcome is unattributed: no recompile, no alert, and a resend after
      the next connection.
    - The resulting guarantee, stated in §42 and §56 without overstating
      it: at most one recompile per host per window, and every attributed
      refusal of a recompile ends in the alert. An agent that withholds
      outcomes raises no alert, but it gets no further recompile.
    - That the alert is the terminal state, and that the bound does not
      depend on agent reports, only restates D1 and D3.
64. **Resend limits, and an open alert absorbs refusals** (finding G2).
    - The controller resends a given snapshot to a host at most once per
      stream for each active generation the host reports, and at most
      once per resend interval. The interval is a controller setting with
      a default of 60 seconds, measured by the controller and not
      dependent on the agent's reconnection backoff.
    - While an alert is open, further attributed refusals increment one
      counter on it and raise no new event or audit record.
65. **Outcome codes** (finding G3). The outcome codes are strings in the
    existing `AgentError.code`; no proto field is needed:
    - `ruleset.<rejection code>`, for refusals by the helper and for the
      Network Agent's own header checks, which reuse the §17 rejection
      names (`bad_host_id`, `bad_generation`, `unsupported_format`,
      `unknown_feature`, `truncated`, `bad_signature`);
    - `ruleset.apply_failed`, for APPLY_FAILED;
    - `ruleset.ipc_error`, for any other non-OK status during the SYNC_*
      sequence.

    A channel failure mid-sequence ends both processes, so the stream
    ends and the outcome is unattributed. Reusing the rejection names adds
    no vocabulary; only the two codes for non-REJECTED outcomes are new.
66. **A host has one stream; a new stream from the host replaces the
    old one** (finding G3).
    - The controller closes the older stream, and a snapshot outstanding
      on it is unattributed.
    - The rule is stated per host, the identity taken from the client
      certificate, rather than per certificate. That way it also covers
      the reconnection with a renewed certificate (ARCHITECTURE.md §8.4
      step 8), which is the same host on a new certificate.
    - A stolen certificate could therefore displace the real agent's
      stream. Holding the certificate already allows impersonating the
      host until revocation (ARCHITECTURE.md §10.4), so this adds nothing
      worse.
67. **Recovery steps, window anchoring and persistence** (finding G4).
    - **Recovery for a foreign marker:** stop the unit, delete
      `table inet surma` and start the unit; case a then admits the saved
      or the controller's ruleset.
    - **Recovery when the controller's generations went backwards:**
      advance the controller's generation counter above the highest
      generation it has issued and any host has reported. Re-enrolment
      does not help, because the kernel's marker is unchanged.
    - **Window anchoring:** the window is anchored at the time of the last
      recompile, and nothing else resets it, closing an alert included, so
      an operator's close gives an attacker no extra recompile.
    - **Persistence:** the per-host recompile record, the open alert with
      its counter, and the outstanding snapshot are persisted and survive
      a controller restart, which re-arms nothing. A snapshot outstanding
      at the restart is unattributed and keeps its recompile mark.

## History (moved from ADR 0001)

### From "Amendment of 2026-10-04", "Why it stays fail-closed"

The third bullet of that section, after "The controller only sends
rulesets that it signed itself.": "As written on 2026-10-04, this bullet
said the recompile was "bounded to one each time the helper has
committed something". That bound rested on the agent's reports, which
can be false (§56), so it was no bound. Since D1 of 2026-10-05, the
controller enforces the bound itself: one recompile per host per window,
then a "needs attention" alert (assumption 58)."

### From "Amendment of 2026-10-05", "Why it stays fail-closed"

- D1 removes a dependence on untrusted input: no bound relies on what the
  agent reports. The worst a compromised agent can obtain is one extra
  generation of a policy the controller signed, per host per window,
  after which the alert stops the procedure until an operator acts.
- D3 changes no wire format. An agent that mis-attributes can affect only
  whether the bounded recompile happens.

### "Amendment of 2026-10-05, second round: clarifications of D1 and D3"

A `supervisor` finding and three audit findings on the first round of
2026-10-05 were relayed by the session; the architect did not read the
original reports. The user approved the session plan for this round on
2026-10-05 ("I approve your recommendations"). Each resolution is the
architect's judgement call approved in that plan, except where an
assumption says it only restates D1 or D3.

- **G1, low (the alert was not reliably terminal).** Any attributed
  refusal of a recompiled snapshot now raises the alert with no time
  limit, and the outstanding snapshot has a controller-measured outcome
  timeout (default 5 minutes). The overstated guarantees are corrected in
  §42 Recompile, §56, §44, assumption 58 and ARCHITECTURE.md §8.4 step 3
  (assumption 63).
- **G2, low (resend loop).** Resends are limited to once per stream per
  reported generation and once per resend interval (default 60 seconds),
  and an open alert absorbs further refusals into one counter
  (assumption 64).
- **G3, low (outcome codes and streams).** The outcome codes are now
  named (`ruleset.<rejection code>`, `ruleset.apply_failed`,
  `ruleset.ipc_error`) within the existing `AgentError.code` string, and
  a new stream from a host replaces its old one (assumptions 65, 66). No
  proto field is needed.
- **G4, low (alert semantics).** The operator recovery steps for each
  cause are stated. The window is anchored at the recompile and not reset
  by closing an alert, and the controller persists its recompile record,
  the open alert and the outstanding snapshot (assumption 67).

Public API change: none. No signature, status, rejection code, wire byte,
proto message, worked example or machine behaviour changes, and the
`lib.rs` doc-comment text is unchanged from the first round of
2026-10-05.

## Starting checklist (open, not fixed)

Open findings on the procedure above, as relayed by the session on
2026-10-05; the architect did not read the original reports. None is
fixed in this note.

Supervisor (low):

- [ ] The per-host stream rule (assumption 66) is credited to the user
      without saying that it differs from the plan wording ("a second
      mTLS stream from the same certificate").
- [ ] Two ADR passages (now carried here) still overstate that the alert
      follows the recompile.
- [ ] There are no recovery steps for alert causes other than
      `bad_generation`.

Senior security audit (low):

- [ ] S1: a lying agent still gets one silent recompile per window
      whenever the operator changes policy, so "gets no further
      recompile" (Recompile; assumption 63; spec §56 as it stood) is
      overstated.
- [ ] S2: the per-stream-per-reported-generation resend limit leaves an
      honest host with no retry after a transient `apply_failed` or
      `ipc_error` on a live stream, and "once" is ambiguous.
- [ ] S3: the "delayed report" test and assumption 63's "no time limit"
      contradict the 5-minute outcome timeout unless the late refusal is
      attributed to a resend on a later stream.
- [ ] S4: ARCHITECTURE.md §8.4 step 3 (as it stood) said "a second
      refusal within the window" raises the alert, while the Recompile
      section says only an attributed `ruleset.bad_generation` that would
      call for a recompile.
- [ ] S5: the recovery step for "generations went backwards" refers to a
      value the controller does not hold: the marker's generation is
      carried by neither the §19 Status struct nor `AgentStatus`.
- [ ] S6: absorbing every refusal of any code into one counter loses the
      record of a distinct later fault.

Backlog items from ADR 0001 "Open items for Milestone 1b" (2026-10-05).
Items 1, 4 and 5 concern the helper as well and stay listed in the ADR;
items 2, 3 and 6 moved here:

- [ ] 1. The proto comments on `AgentStatus.active_generation`,
      `Heartbeat.active_generation`, `Pong.active_generation` and
      `AgentError.code` do not yet state the meaning of 0 or the outcome
      codes. This needs a proto comment change and regeneration (§19
      Status; Outcome attribution).
- [ ] 2. ARCHITECTURE.md §16.5 (Rollback) does not yet say that a
      recompile is not a new rollback point (Recompile).
- [ ] 3. The controller settings (recompile window, outcome timeout,
      resend interval) appear in no configuration reference, and the
      "needs attention" host state appears in neither the data model nor
      the API (ARCHITECTURE.md §20, §21).
- [ ] 4. A marker written by a later helper schema (an agent downgrade)
      is not distinguished from an outdated one (§42 Table marker).
- [ ] 5. No §44 test covers FAILSAFE_ENTER before STARTUP_COMPLETE at
      startup (§19 Startup and failsafe, §42 Failsafe at startup; ADR
      assumption 53).
- [ ] 6. §44 has no section of its own for controller-side tests; the
      recompile, alert and attribution entries now sit in this note.
- [ ] Naming this note as a prerequisite of the controller milestone in
      ARCHITECTURE.md §23 (needs the user's approval).
