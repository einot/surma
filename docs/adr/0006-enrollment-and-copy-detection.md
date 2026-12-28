# ADR 0006: Enrollment retry, renewal, and detecting copies of a host

- Status: Proposed, with the user's decisions made ("User decisions"). No
  question is open. Q1 to Q5 were answered on 2026-12-23 and are now U4 to U8.
- Date: 2026-12-23. Revised the same day after a model check (D10) and reviews.
- Amended 2026-12-28 for ADR 0007, which replaces gRPC by a protocol of Surma's
  own: the two answers are messages (D3, D4), failed handshakes are seen directly
  (D3), unfinished checks are counted in memory (D11), the interface, the limits for
  connections and passed checks, what a copy behind the same proxy or at many
  addresses achieves (Threats), the tests, O4. No decision of
  the user's in this ADR changed, and the check of D9 and D10 is the same.
- Builds on: ADR 0005 (two services). Answers its Q4 and O3.
- Supersedes: ADR 0005 D8 where it says that a token works exactly once, the
  names of the certificate and key files in its D2, and the time at which its
  D5 leaves the failsafe
- Changes: ARCHITECTURE.md §0, §4.4, §7.7, §8, §9, §10, §18.5, §19.4, §20,
  §21, §22, §23, §24, §27; docs/linux-agent-security-spec.md §9, §36, §42, §44, §56,
  §58; docs/controller-recovery-design.md; README.md; proto/surma/agent/v1/

None of this exists as code. Neither does enrollment, renewal or the
controller's stream.

## Context

Three problems belong together, because each touches the same rows in the
controller's database and the same files on the host.

1. **A lost answer at enrollment.** The controller uses up the token and sends
   the certificate. If that answer is lost, the host has nothing, and an
   administrator must supply a new token (ADR 0005, Q4).
2. **Copies.** A copy of an enrolled virtual machine has the original's key,
   certificate and host ID. The controller cannot tell them apart (ADR 0005,
   O3).
3. **Gaps in the older text** on renewal, revocation, restored virtual
   machines and a restored controller database (D19).

Allowing the retry makes the second problem slightly larger: a machine copied
during its enrollment gives both copies the means to fetch the certificate.

## User decisions

All of 2026-12-23. The user's words are in quotation marks. What the session said
is given in substance, as it was passed on to me.

- **U1.** On the retry, first: "This must be investigated more thoroughly".
  It was investigated. The session then recommended allowing it, and named the
  drawback of a virtual machine copied during enrollment.
- **U2.** "The risk is really small, but can we add into the protocol some
  kind of signature trail, a bit like a blockchain, that would show those two
  hosts diverging and that way the controller would notice it?"
- **U3.** The session answered that it is possible, and told the user this:
  1. The controller gives a fresh random value at each connection. The agent
     saves it and shows it at the next one.
  2. Signatures alone cannot tell two holders of one key apart.
  3. Only the latest values are needed, not a history.
  4. It detects and does not prevent.
  5. It cannot tell which machine is the original.
  6. A restored machine looks the same as a copy.
  7. A lost reply must not cause a false alarm, so the previous value is
     accepted until the new one has been used.
  8. Restoring the controller's database needs a procedure of its own.
  9. Someone who controls the hypervisor can hide by copying the value
     continually.
  10. Suggested: an alert, and refusing the machine with the old value until an
      administrator decides. That one keeps its current rules, gets no updates,
      and may be the original.

  Asked whether the architect may write the retry, this detection and the fixes
  for the older gaps, the user said: "yes, have architect write all three on a
  separate branch".

Later on 2026-12-23 the session put five questions to the user (Q1 to Q5 of the
draft), each with the recommendation "yes" and with the costs given below. The
user answered: "yes to all five, commit, push and open the PR".

- **U4. Copy detection in the first release** (Q1), Milestone 1a.
- **U5. If a copy shows up, only the machine with the old value is refused** (Q2),
  not both. The cost named: a thief's copy that connects first gets the rules, and
  the real machine gets no updates, until an administrator acts.
- **U6. No new trial period for a host that only gets a new certificate** (Q3). The
  cost named: a restored machine whose needs have changed has no trial.
- **U7. A host that cannot save the new value keeps getting rules, with an
  immediate alert** (Q4). The cost named: a copy is not detected meanwhile, and a
  full disk can be faked to read the current rules once.
- **U8. The external log and the maintenance mode right away; the restore command
  and accepting many hosts at once later, but before a large rollout** (Q5). The
  cost named: until then, a restore needs work on the host itself for about 100
  hosts per day of the backup's age, with 2,000 hosts. No number was decided for
  "large".

Everything else in this ADR, its values, limits and mechanisms included, is a
proposal by the session or by me and not the user's decision.

**Where the design differs from what the user was told:**

| Told | Design | Why |
|---|---|---|
| 7: until the new one has been used | until the agent has confirmed that it saved the new one (or shown it) | a copy can use the old value for a shorter time. A lost reply still causes no alarm (D10) |
| 6: a restored machine looks the same | only if it has connected since the snapshot. Otherwise nothing is noticed. Restored from before a renewal, it shows a revoked certificate | follows from the mechanism (D14) |
| 5: cannot tell which is the original | true. It can often tell that there *are* two machines | the administrator needs that hint (D12) |

## Terms

- **Credentials**: a private key, its certificate and the CA chain.
- **Continuity value**: a counter and 32 random bytes that the controller
  gives a host on each stream. The host shows it on the next one.
- **Current value**: the one the controller expects. It can also be "no value".
  **Pending value**: one it has issued but not yet seen confirmed.
- **Check**: the exchange of these values at the start of a stream.
- **Holder**: the machine that has the current value.
- **Case**: the record of a machine that was refused after it had proved that it
  has a key of this host. A host has at most one open case.

## Part 1: the retry

### D1. Which request gets the certificate again

A token goes through these states:

| State | A request with it |
|---|---|
| unused | is checked in full. If it passes, a certificate is issued and the token is used |
| used, certificate not yet used | gets the same certificate again, if every condition below holds |
| used, certificate in use | is refused |

The end of its lifetime, or its revocation, ends each state. Nothing makes a
used token unused, and nothing makes it accept a second key.

The controller repeats its answer only if all of these hold:

1. The token is neither expired nor revoked.
2. It was used for the same host, and that host is not decommissioned.
3. The host ID in the request is the one in the certificate and the host's
   present one.
4. The CSR's signature is valid, and its public key is the certificate's. The
   key is compared, not the CSR: a second CSR for one key has other bytes,
   because an ECDSA signature usually differs each time. (If Ed25519 is chosen
   instead, ADR 0007, D11, the signature is always the same. The key is compared
   all the same, because the rule is about the key.)
5. The checks of hostname, tenant, team, host ID and source address pass
   again (ARCHITECTURE.md §10.2, step 4).
6. The certificate is neither revoked nor expired.
7. Its first use is not recorded (D3).

The repeated answer is the stored certificate, byte for byte, with the CA
chain stored with it. The host record, the certificate's lifetime, the
enforcement mode and the generation stay as they are.

### D2. The transaction

1. Check the form of the token and the CSR (size, ECDSA P-256 or, if ADR 0007, D11
   is decided so, Ed25519 instead; signature).
2. Look up the token by its hash, without a lock, and from it the host. For a
   token that names no host, the hostname in the request leads to the host.
3. Begin a transaction at the isolation level READ COMMITTED. Lock the host's
   row, then the token's. The lock timeout is 2 s.
4. Check everything again on the locked rows, **including that the host is not
   decommissioned**, and issue or repeat.
5. Commit synchronously, then answer. If the outcome of the commit is not
   known, the answer is "try again later". The next attempt then finds the
   token either unused or used by this key, and both are handled.

**A token that names no host works only for a host that has never enrolled.** On
the locked row, `agent_host_id` must be empty. Every later enrollment needs a token
that names the host: a re-installation, a new certificate, a full reset, after a
reactivation, and also if only the answer of the first enrollment was lost and the
token has expired. The rule applies when a token is used for the first time. A
repeat (D1) is not a new enrollment and works as before. A refused token stays
unused, and the audit entry gives the reason.

*Why:* the first enrollment cannot revoke a token that names no host, because
nobody knows for which host it is meant. Someone holding two of them could
otherwise enroll a host twice, first with a made-up host ID and then with the real
one, and so put it into AUDIT without an administrator (D20).

*The cost:* the tokens for new hosts can still be made in advance without names,
where the controller checks the source address. For a host that was enrolled before,
the administrator has to name it. A script that re-installs many hosts creates one
token per host with its name; one token per host was needed anyway.

**Lock order, everywhere:** the host, then its tokens in the order of their IDs,
then its certificates, then its case. A lock timeout, a deadlock, a
serialization failure and any internal error are answered "try again later".

A first issue does all of this in the one transaction:

- stores the host ID, the certificate, its key's hash and its CA chain, links
  the certificate to the token, and records the time (`enrolled_at`);
- marks the token used, and **revokes every other unused token that names this
  host**;
- revokes all earlier certificates of the host;
- sets the current continuity value to "no value", removes the pending one
  (D9), and ends the host's stream (D16);
- closes an open case of the host as "re-enrolled" (D13);
- for a **new installation** only: sets AUDIT mode, clears `audit_until`, and
  **raises an alert if the host was in ENFORCE**. A host that only gets a new
  certificate keeps both (D20);
- resets the applied generation and digest, **raises the desired generation to at
  least the present time in seconds since 1970,** and stores the compile job for
  the first ruleset (D21).

### D3. Where the certificate is checked, and its first use

**TLS checks what the certificate itself shows, with Go's own check. The stream
handler checks what only the database knows.**

| Where | What | If it fails |
|---|---|---|
| TLS handshake (`RequireAndVerifyClientCert`) | the client has the key; the certificate is signed by our CA, for client authentication, and is within its validity | the handshake fails. An expired certificate raises an alert (below) |
| Stream handler, before it reads any message | the serial number is known; the certificate is not revoked, and has not expired meanwhile; its host ID is the host's present one; the host is not decommissioned | refused (D4), and normally a case (D12) |

Then, still before it sends anything, the handler records the first use in
`agent_certificates.first_used_at` with a synchronous commit.

Reasons for asking the database in the handler and not in the handshake, as the
older text did:

- Whoever reaches the handler has proved that it has the key. In a handshake
  callback this is not yet so: in Go 1.27.5 the server calls
  `VerifyConnection` before it checks the client's signature [G1]. A certificate
  alone, which is no secret, could then open cases or close the retry.
- The agent gets these refusals as a message from a controller it has
  authenticated. It never has to interpret a TLS alert, which can be forged
  early in a handshake. **To the agent, a failed handshake is a network fault.**
- A database outage gives "try again later" and cannot look like a refusal.

The price: someone with a revoked certificate completes the handshake. The
controller then answers `REFUSED` without having read a message from that client
(ADR 0007, D5), so nothing of ours is exposed to it but the lookup.

**Expired certificates.** A machine that comes back after its certificate has
expired never reaches the handler, and it can be the original, whose copy has
renewed. So that it leaves a trace, the controller looks at the error of the
failed handshake. It contains the certificate [G2], and our own code does the
handshake and sees the error directly (ADR 0007). If
the reason is "expired", the controller first checks the certificate's signature
with the key of its issuing CA. Go has not done so: it checks the dates before it
looks for a CA [G3], and a certificate somebody made himself gives the same error.
One that fails is dropped and does not count towards the limit below. One that
passes is looked up by its serial number. **Only if the stored one is the same,
byte for byte,** the controller raises an alert: "an expired certificate of host X
was presented".

**This check never lets anyone in.** The handshake has already failed, and the
connection is closed whatever the check says. Its result is used only for the alert.
*Its cost:* one signature verification per failed handshake, without the database.
In TLS 1.3 the server has by then done a key exchange and a signature of its own
[T3], so a flood of made-up certificates costs somewhat more per connection than
one without them. That has not been measured.

The session, not I, tried with a small program what a failed handshake returns (Go
1.27.5, `crypto/tls`, TLS 1.3, `RequireAndVerifyClientCert`). With an expired
certificate signed by the CA, the server's handshake fails with
`*tls.CertificateVerificationError`, which carries that certificate, and
`VerifyConnection` does not run. With a valid certificate and the wrong key it fails
too, but `VerifyConnection` has run by then. In both cases the client's `Handshake`
returned without an error. The signature check above was not part of the test.

- There is one such alert per host, with a count and up to eight source
  addresses. It says whether the host has a stream at present: then there are
  probably two machines. A decommissioned host raises none.
- It is marked **unproven**: the certificate was shown before the client proved
  that it has the key. It therefore opens no case and does not change the host's
  status.
- An instance looks up at most ten expired certificates per second and only counts
  the others. A machine comes again within about a minute. **If the limit is
  exceeded, an alert says so,** one for the whole controller, with the count. Only
  certificates of our CA can use the limit up, but an expired one is no secret, and
  somebody can show it again and again to hide another one.
- *How the original is found and recovered:* by this alert, and by its own log,
  where the agent reports an expired certificate by its own clock (D6). The
  administrator decides which machine is the original and gives it a **new
  certificate** (D13, D18). That revokes the certificate of the copy.

*Why not our own check.* The version before this one let expired certificates
through to the handler, with `RequireAnyClientCert` and a chain check of our own.
That gave a proof and a case for them too. But a mistake in that code would let
anyone in, and the built-in check has no such risk. What is lost: for an expired
certificate there is no case, and the host can look compliant while its original
cannot connect. Only the alert says so.

The port requires TLS 1.3 and issues no session tickets.

### D4. Answers when something is wrong

There are two kinds, on both ports:

| Kind | Message (ADR 0007, D4) | The agent |
|---|---|---|
| Try again later: lock timeout, database not available, maintenance mode (D17), overload, an overtaken attempt (D10), any internal error | `RETRY_LATER` | uses its normal backoff. It treats every end of a connection without `REFUSED` like this |
| Refused: everything else | `REFUSED`, with a reference | tries again about every 60 s |

The reference is 8 bytes, drawn at random, stored with the audit entry and shown
as 16 lower-case hexadecimal digits. The refusal does not say why; the audit entry
does. The agent logs the reference. The controller sends no text that it could log.

A renewal that is declined is not a refusal: the stream stays open (D16).

### D5. Audit, alerts and the operator's view

- Audited: every first issue, every repeat, and every refusal of a token the
  controller knows. Each entry has the token's ID (never the token), the host,
  the host ID, the key's hash, the serial number, the source address, the
  result and the reason.
- A token the controller does not know is counted per source address and not
  audited one by one, or anyone could fill the log.
- An alert is raised when a used token arrives:
  - with another key or host ID: somebody else has the token, or used it first;
  - with the right key more than 2 minutes after the certificate's first use: a
    copy of the machine is trying to enroll (or the machine was set back).
    Within the 2 minutes it is only audited, because it can be a request of the
    host itself that arrived late. A copy comes again every 60 s.
- There is one open alert **per token**, with a counter and up to eight of the
  keys seen. The proposal was one per token and key; someone with the token
  could then raise any number of alerts by making new keys.
- Operators see the hosts whose certificate was issued more than 10 minutes ago
  and never used. The remedy is a new token.

**All alerts of this ADR** are rows of one table (`alerts`), with a list and a
"close" command. While one is open, repetitions only raise its counter.

### D6. The agent's side

- It creates its key once it has read the host ID, and saves it as
  `enroll-key.pem` (written to a temporary file, synced, renamed, directory
  synced) before the first request. It uses this key for every attempt until
  it has a certificate.
- If there is no certificate and that file is missing, it creates a new key and
  logs that it did. This is an ordinary line and not an error, because the first
  start of every host looks the same. If the file is there but invalid, it does
  the same and logs an error. If a token has already been used with the
  lost key, the controller refuses the new one and raises an alert (D5), and
  the host needs a new token.
- It reads the token and the host ID again before every attempt. A refusal does
  not end the attempts, and a changed token file is used at the next one. It
  logs a line when its state changes, not at every attempt.
- It checks the answer: the host ID it sent, its own public key, and a chain to
  the pinned root. Then, in this order, it **deletes an old `continuity` file
  and syncs the directory**, saves the credentials as one file (D15), deletes
  `enroll-key.pem`, and connects.
- If it starts with credentials and `enroll-key.pem` is still there, because it
  crashed in between, it deletes that file and syncs the directory. Otherwise a
  later "new certificate" (D18) would use the old key again, which may be the
  stolen one.
- **While it has credentials it never tries to enroll,** whatever the token file
  says. Expired ones count: it goes on connecting with them, so that the
  controller hears of it (D3), and logs an error that names the remedy. A
  `credentials.pem` that is incomplete, or whose key and certificate do not match,
  counts as none.

**The token file** is removed by whatever placed it, as root, once the host is
connected at the controller or `credentials.pem` exists, and **not earlier**:
until then the retry needs it. The Network Agent cannot remove it, because
`/etc/surma` belongs to root. A token left behind is harmless once the
certificate is in use.

**Form of the token:** 256 random bits, written as 64 lower-case hexadecimal
digits, in the file with at most one line feed after them. No other spelling
is accepted. The controller stores the SHA-256 of the 32 bytes, and the column
is unique. The lifetime is 24 hours by default and 7 days at most. A token for a
decommissioned host is not created.

## Part 2: detecting copies

### D7. The idea

At each stream the controller gives the host a new random value. The host
saves it and shows it on the next stream. A machine and its copy both have the
same value at first. The first of them to connect gets a new one. The other
still has the old one, and that is noticed when it connects.

**What this takes from the user's idea of a blockchain:** the link. Each value
is given only to whoever shows the one before it, so there is one line of
connections, and a second line cannot go on unseen. It leaves out the history,
the hashes over earlier entries, and signatures. A blockchain needs these
because no single party is trusted to remember the latest state. Here the
controller is that party, and it needs only the latest state to see that a
machine is not on the line. Signatures alone would show nothing: both machines
sign with the same key. The audit log keeps the history for people to read.

### D8. The value and where it is kept

| | |
|---|---|
| Value | 32 bytes from the controller's cryptographic random generator |
| Counter | the highest one the controller has issued to this host, plus one. **Never taken from what a host shows.** Not reset at enrollment |
| Agent | one value with its counter, in `/var/lib/surma/continuity` |
| Controller | SHA-256 of the current value, or "no value"; counter and SHA-256 of the pending one; the highest counter issued; all in the host's row |

- The controller keeps only hashes. A leaked database or backup therefore holds
  no value anyone could show. A plain hash is enough for 256 random bits, and
  the hash itself may be shown to operators and logged.
- **The counter never lets anyone in.** Only the whole value does. The counter
  names the value in the confirmation, shows attempts that have been overtaken
  (D10), and tells an administrator what kind of difference it is (D12).
- The value belongs to the **enrollment**, not to the certificate. It continues
  across renewals and starts anew at every enrollment. If it began again with
  each certificate, a renewal would hide a copy.
- The value is a secret. Neither side logs it or puts it in an error message.

The file has 80 bytes: the 8 bytes `SURMACV1`, the counter (big-endian), the
32 bytes, and SHA-256 over the 48 bytes before it. The checksum tells a damaged
file from an old value. It does not protect against anyone.

### D9. The exchange

```
Agent                                 Controller
  │  TLS handshake, stream opened        │
  │                                      │ certificate checked, first use
  │                                      │ recorded (D3); highest counter
  │                                      │ read: S
  │ ◄──────────────── ContinuityQuery    │
  │ file read and synced                 │
  │    ContinuityShow ─────────────────► │
  │                                      │ TRANSACTION 1: the check (below)
  │ ◄──────────────── ContinuityIssue    │
  │ new value saved and synced           │
  │    ContinuityResult ───────────────► │
  │                                      │ TRANSACTION 2: pending → current
  │    AgentStatus ────────────────────► │
  │                 rulesets, renewal    │
```

- **Until transaction 2 has been committed, the controller sends nothing else.**
  A copy that takes a ruleset must therefore first confirm the new value, and
  that exposes one of the two. The one exception is a host that cannot save
  (D11).
- For the agent, the check ends when it has sent the result; it may send its
  status at once. The controller handles nothing that arrives after the result
  until the commit. This is waiting, not an error.
- The controller speaks first, and `ContinuityQuery` tells the agent that its
  certificate was accepted (D15).
- An agent that receives anything else first, or nothing within 30 s, closes the
  stream. The controller waits 10 s for the show and 30 s for the result. If one
  does not come, it closes the stream with "try again later".

**Transaction 1, the check.** It locks the host's row and commits
synchronously. The first line that applies decides:

```
the stream's certificate would no longer pass D3  → refused
highest counter is no longer S                    → try again later; nothing
                                                    changed (but see D10)
the pending value was shown                       → it becomes the current one;
                                                    passes
the current value was shown                       → passes
anything else                                     → recorded in the host's case;
                                                    refused
```

**"No value" is treated like a value.** After an enrollment it is the current
one. A host shows it by `ABSENT` or `UNUSABLE`. Whoever shows an old value then
is refused.

If the show passes, the same transaction also:

- raises the highest counter by one and stores the hash of a new value as the
  pending one, replacing a pending one that is there;
- makes this stream the host's stream (D16), with the time;
- revokes the certificates of the host that were issued before this one;
- writes an audit entry with the counters, the certificate's serial number and
  the source address, never the value.

The new value is sent only after the commit. If its outcome is unknown, the
controller closes the stream and sends nothing.

**Transaction 2, the confirmation.** The pending value becomes the current one,
if the host's stream is still this one and the counter is that of the pending
value. Otherwise the stream is closed and nothing changes. From this commit on,
the old value is dead.

**A refused machine changes nothing for the host** except the case and the
`first_used_at` of its certificate. In particular, the host's present stream
stays open. Before this ADR, every new stream closed the old one, whoever
opened it. Someone with an old copy could have kept the real host
disconnected.

### D10. No single honest host is refused

"Honest" means here: one machine, whose disk keeps what was synced, and whose
state was never set back. The controller's database keeps what was committed.

*Rules for the agent* on which this depends:

1. It has one stream at a time. It closes a stream before it opens another,
   and never saves a value from a stream it has closed.
2. After `ContinuityQuery` it reads the file anew, and **syncs the file and the
   directory before it shows the value**. Otherwise this could happen: the
   agent crashes after renaming the file but before syncing the directory,
   starts again, reads the new value from memory, and shows it. The controller
   drops the old value. Then the power fails, and the disk still has the old
   one.
3. It saves by writing `continuity.tmp`, syncing it, renaming it and syncing the
   directory. It reports `stored` only after all four. A leftover temporary file
   is deleted.

*Every point at which it can stop.* The host has value 5 on its disk, and the
controller has 5 as the current one. "Disk" is what a restart may find. Right
after an enrollment, read "no value" and "no file" for 5.

| | Stopped or lost here | Controller: current / pending | Disk | Next show |
|---|---|---|---|---|
| 1 | connection, or `ContinuityQuery` | 5 / – | 5 | 5 is current |
| 2 | agent, before or after its show; or the show is lost | 5 / – | 5 | current |
| 3 | controller before commit 1 | 5 / – | 5 | current |
| 4 | outcome of commit 1 unknown; nothing is sent | 5 / – or 5 / 6 | 5 | current |
| 5 | controller after commit 1; or the issue is lost | 5 / 6 | 5 | current; 7 replaces 6 |
| 6 | agent before the rename (leftover temporary file) | 5 / 6 | 5 | current |
| 7 | agent process, between rename and directory sync | 5 / 6 | 6 after rule 2 | 6 is pending |
| 8 | power, between rename and directory sync | 5 / 6 | 5 or 6 | either is accepted |
| 9 | writing or a sync fails; the agent reports `stored` false | 5 / 6 | 5 or 6 | either is accepted (D11) |
| 10 | agent after the directory sync; or the result is lost | 5 / 6 | 6 | pending |
| 11 | controller before commit 2 | 5 / 6 | 6 | pending |
| 12 | outcome of commit 2 unknown; the stream is closed | 5 / 6 or 6 / – | 6 | pending or current |
| 13 | after commit 2 | 6 / – | 6 | current |
| 14 | the host shows 6 while it is pending; outcome of that commit unknown | 5 / 6 or 6 / 7 | 6 | pending or current |

*Why it holds in general.* The disk can only ever hold the current or the
pending value:

- The pending value is replaced only when the host has shown the current one,
  which it had synced. So the replaced value is not on its disk. It will not
  get there either, because the stream that carried it is closed (rule 1).
- The current value is dropped only when the host has shown or confirmed the
  pending one, again after syncing it.

*Overlapping attempts.* An agent gives up a slow stream and opens another,
perhaps to another controller instance. The first instance may handle the show
only after the second has moved on. Without protection the old show would look
like a copy, or it would replace the pending value that the host has just saved.
The highest counter prevents both. The controller read it (S) **before** it
asked, and every passed check raises it. If it has changed by the time of the
check, another stream was accepted in between, and this attempt has been
**overtaken**: "try again later". The order is certain because the agent shows a
value only after the query, and opens another stream only after closing this
one. The row lock puts simultaneous checks in sequence. S is read from the
primary database, not a replica.

*A copy could use this to hide.* If the holder opens stream after stream, every
show of the other machine is overtaken, and nobody hears of it. Therefore the
controller counts, per host, overtaken shows of a value that is neither current
nor pending. **From the fifth within an hour on, it judges them all the same:**
refused, and recorded in the case. An administrator's acceptance (D13) cannot be
held off in this way, because it takes effect at once. The reverse does not
work at all: a refused show does not raise the counter, so an old copy cannot
make the host's attempts overtaken. Frequent *accepted* streams are not counted here
(more than ten a minute from one address raise an alert, Load and limits).
A host with a bad line has them too, so an alert would mean little, and they hide
a second machine only by overtaking it, which is counted.

*How long an old value stays usable.* From the issue to commit 2: one message
each way and one save. If the stream ends in between, until the host's next
connection.

*Two copies after one enrollment* (D1) both show "no value", and both pass only
while neither has confirmed. The first confirmation makes the other one's show
wrong.

*What can still raise a false case:*

- a disk that loses data after reporting it as synced. A hypervisor with an
  unsafe disk cache does this when it loses power. The machine then really has
  been set back, by seconds;
- a controller database that loses committed transactions (D17);
- a damaged or deleted file (D11);
- two agent processes on one host. systemd runs only one;
- a controller so slow that five shows of streams the host has given up arrive
  late within an hour. The host is not refused then, but has a case.

**The model check.** The session checked D9 and D10 with a small Python program
that searches every order of events. I have its results, not the program. The
second run has "no value" as a value, the repeated result (D11), and the judging
of an overtaken wrong show, which it allows at any time and not only from the
fifth on:

| | Result |
|---|---|
| One honest host: enrolled, up to 5 streams (5.7 million states); fresh, up to 4 (0.29 million) | its present stream is never refused |
| A restored machine that an administrator has accepted, up to 5 streams (0.47 million) | not refused afterwards |
| One copy made at any moment, enrolled and fresh: 3 streams with everything included (0.83 million each), 4 streams if saving always works (5.3 million each) | never do both machines get through a check confirmed with `stored` true, on streams opened after the copy was made, without a refusal |
| Rule 2, the test of the highest counter, or saving before reporting removed | a counterexample each time, so the model does find faults |

It covers overlapping streams, process crashes, power failures, page cache
against disk, unknown commit outcomes, `stored` false and lost messages. It does
**not** cover the count of five and its hour, limits, timing, certificates,
renewal, settling, accepting many at once, a copy with 4 streams when saving
fails, nor more streams than stated. It does not replace the test in the later
code.

### D11. When the agent's file is lost, damaged or cannot be written

| | What the agent does | What the controller does |
|---|---|---|
| File missing | shows `ABSENT` | passes only if "no value" is the current one. Otherwise: a case, refused |
| File damaged, or of an unknown version | shows `UNUSABLE` | the same |
| File readable, new value cannot be saved (disk full, read-only) | shows the value it has; reports `stored` false; tries to save the same value again every 10 minutes, and sends the result again once that has worked | the old value stays current. The host gets its rulesets but no certificate. An alert is raised at once |
| Syncing before the show fails | shows what it has read, and logs an error | as usual |

- **A lost file is not excused.** Someone with an old copy can always say that
  the file is lost. An automatic exception, even after days, would be open to
  them as well. The host keeps its rules and waits for an administrator, who
  accepts it with one command and changes nothing on the host (D13).
- **A full disk does not cut a host off** (U7). That would turn an ordinary fault
  into a loss of policy updates. The price: until the host can save, a copy with
  the same value is not noticed by the value. This is why the alert comes at
  once, and why it stays until an operator closes it even if the host recovers:
  someone with a copy could report `stored` false on purpose, take a ruleset
  and leave. The alert text SHALL name both explanations.
- Three streams in a row without a show or without a result raise an alert too. A
  malformed show or result closes the connection (ADR 0007, D2) and counts as none,
  and so does a check that had to give way to a newer one. **Each instance counts this
  in memory,** and a finished check on it sets the count back. So with *n* instances the
  alert can come as late as after 2*n* + 1 in a row, and a restart of an instance loses
  its count. While someone keeps on, the alert still comes. Only the alert is
  written, at most once in 10 minutes per host and not in the host's row. Otherwise
  someone with a copied certificate could cause so many writes to that row that the
  original's check runs into its lock timeout.
- If a sync before the show fails, the host is in the state that rule 2 wants to
  avoid. It can be refused wrongly only if the disk then also goes back to the
  older file. Not connecting would be the certain loss, so it connects.

### D12. What happens at a divergence

**The machine that shows the wrong value is refused; the holder goes on** (U5).

| | Refused machine | Holder |
|---|---|---|
| Rules in the kernel, repairs, the restore at boot, AUDIT or ENFORCE | stay | stay |
| New rulesets | none, urgent ones included | as usual |
| Certificate renewal | none; it has no stream | as usual |
| Tries again | about every 60 s | – |
| Failsafe | neither entered nor left | as usual |

- **It may be the original that is refused.** The controller sees only which
  machine is not on the line. Whoever connects first after the copy was made
  stays on it.
- *Renewal is not blocked for the holder.* If it were, someone with an old copy
  could open a case and, if nobody acts, make the real host's certificate
  expire. The cost: if the holder is the copy, it can renew for as long as
  nobody acts.
- *The host's status.* While a case is open the controller SHALL NOT show the
  host as compliant. The machine that reports the right generation may not be
  the one that matters. It shows the protection as unknown, and since when the
  refused machine has had no updates.
- When a refused show comes in, the agent logs the SHA-256 of the value it
  showed. An administrator at the machine can so recognise it in the case.

**Two events for the failsafe,** where it is enabled:

| | Event |
|---|---|
| The failsafe timer starts again | the agent has authenticated the controller in a TLS handshake, that is, verified its certificate and its Finished message; or an open stream is alive. It does not matter what the controller then answers: a refusal, "try again later" and a TLS alert count too |
| The failsafe is left | the agent has received a `ContinuityIssue`: the controller has accepted this machine |

The user was told that a refused machine keeps its rules. If a refusal did not
count as contact, a copy could push the original into its failsafe policy. The
same holds for an original whose certificate has expired: in TLS 1.3 the client
has the server's Finished message before it sends its own certificate [T3], so
the timer starts again although the handshake then fails.

**When a certificate opens a case.** A refusal by the handler of D3 opens a case:
of the host in the certificate's row, also if the certificate carries an earlier
host ID of that host; for a certificate that is not in the database, of the host
that has or had its host ID. These exceptions are only counted, or have an alert
of their own:

- the host is decommissioned;
- the certificate is not in the database, and its host ID belongs to no host
  (D17);
- it has expired since the handshake (the alert of D3);
- it is **settled** (D13);
- it was revoked less than 2 minutes ago. After a renewal, a request of the host
  itself on a stream it has given up can arrive late, still with the old
  certificate. A copy comes again.

**One case per host.** It has at most eight entries, each with the certificate's
serial number, the first and last time, a count, and up to eight source
addresses:

| Kind | Meaning | Usual cause |
|---|---|---|
| `behind` | a value with a counter not above the highest issued | a copy, or a machine set back |
| `ahead` | a value with a counter above it | the controller's database was set back (D17), or a made-up value |
| `missing` | `ABSENT` or `UNUSABLE` | a lost file |
| `certificate` | the certificate is revoked or unknown, or has an earlier host ID | a machine set back to before a renewal; a copy whose twin has renewed |

Each different value has an entry, with its hash and counter. A ninth is only
counted. Someone could fill the case with made-up values, so the entries are not
needed for a decision: an administrator can also accept a value by the hash in
the machine's own log (D13).

**Evidence of two machines** means: more than one different value was shown
("no value" counts as one), or a check was passed or a message came on the
host's stream after the first refusal. It is a hint, not a proof, and does not
say which one is the original. One machine that is set back twice also shows two
values. If only one machine is seen, a restore is more likely than a copy, but a
second one may be switched off.

**Alerts.** A restore can produce hundreds of cases, among which one real copy
must stand out:

- a case with evidence of two machines has an alert of its own;
- all other open cases share one alert with their number per kind. It is
  announced again when cases are added, at most every 10 minutes.

The first refusal opens the case with a synchronous commit. Repetitions are
counted in memory and written in batches, like heartbeats.

### D13. How an administrator resolves a case

**First: which machine is the original?** The controller does not know. The case
shows the hints: whether there is evidence of two machines, the source addresses
and times of both, and the hash that each machine has in its log. The hypervisor
knows when each was created. Only then:

| What happened | At the controller | On which machine, what |
|---|---|---|
| **There is only one machine.** It was set back or restored, or lost its file | **accept** what it showed | nothing |
| The same, but its certificate is revoked, expired (the alert of D3) or unknown | create a token | this machine: **new certificate** (D18) |
| **The refused one is the copy** | close as "copy" | the copy: switch it off *before*. If it should be a host of its own: **full reset** (D18) on the copy, before it is on the network again |
| **The refused one is the original;** the copy has its place | **only if the copy is known to be off:** accept what the original showed. If it is not, or if the original's certificate no longer works because the copy has renewed: create a token instead | the copy: switch it off *before*, if you can. The original: nothing, or **new certificate**. **Never a full reset** |
| **The key may be in someone else's hands** | create a token. The enrollment makes the stolen key worthless | the genuine machine: **new certificate**. It makes a new key and keeps the rules and the mode (but see D20 if somebody has enrolled in its place). If the machine itself was broken into, install it anew |

**Accepting takes effect at once,** in one transaction with the host's row
locked. The accepted value, or "no value", becomes the current one. The pending
one is removed, the highest counter is raised by one (which makes attempts under
way overtaken), the host's stream is ended, and the case is closed. The applied
generation and digest are reset, because the other machine reported them: the
host's protection is shown as unknown until the first status on a stream opened
afterwards. So there is no time in which two values are accepted, nothing that
can be used up or withdrawn, and a lost answer does no harm.

**Accepting does not lock the other machine out.** It had the accepted value once,
and somebody may have kept it. If it shows it first, it has the place again, and
the machine that was meant is refused, with a new case. Accepting is therefore
safe only once the other machine is known to be off. Otherwise the right machine
needs a new certificate, which makes everything a copy has worthless.

- The value is one of the case's entries, or a hash from the machine's log. A
  hash that is in no entry needs an extra confirmation.
- `missing` can be accepted only if it was shown in the last 15 minutes, so that
  the machine is there to use it. A copy that says it has no value could be
  faster; the host then opens a new case.
- If there is evidence of two machines, the command SHALL say so and ask for a
  confirmation. It SHALL say that the other one is disconnected but not locked
  out, that it must be off, and that a new certificate is the safe way if this is
  not known.
- A `certificate` entry, or a value shown with a certificate that no longer
  works, cannot be accepted. The answer is "needs a new certificate".
- **Undo:** the audit entry has the hash that was replaced. Accepting that one,
  which is possible without an open case, brings the former state back. If the
  former holder still exists, it opens a new case by itself, so a wrong decision
  shows.
- Only a platform administrator may accept or close. Every decision is audited.
- **The mode is shown.** The view of a case, the answer to accepting, and the answer
  to creating a token for a host that was enrolled before SHALL show the host's mode
  and when its audit period ends or ended. They SHALL say that the other machine may
  have used up the period, and that the host may have to be put into AUDIT *before*
  it is accepted or enrolls (D20).

**Settled certificates.** A certificate that is known not to work must not open
cases for ever. When an administrator closes a case as "copy", the certificates
of its `certificate` entries are settled. A settled one is refused and opens no
case. A copy with a *valid* certificate opens a new case after "copy": it has not
been switched off. If that cannot be done, the host needs a new certificate.

The original may have the same certificate: if the verdict was wrong, or if it is
later set back to before its renewal. It must not be refused in silence, while the
host looks compliant. Therefore:

- If "copy" would settle a certificate, the command SHALL name it, say this, and
  ask for a confirmation.
- If a settled certificate is refused more than one hour after the case was
  closed, **an alert is raised for the host.** There is one per host, and it stays
  until an operator closes it. A refusal more than an hour after that raises it
  again, for as long as the certificate is settled. Once the certificate has
  expired, the alert of D3 takes its place. A copy that cannot be switched off
  thus keeps one alert open.
- A platform administrator can **undo the settling** of a certificate, which is
  audited. The next refusal then opens a case.

**An enrollment closes the case but settles nothing.** If it did, someone who
enrolls with a stolen token would silence the real host, whose certificate the
enrollment has just revoked. The cost: a copy that is still running after the
host got a new certificate opens one more case, which is then closed as "copy".

**Many at once** (built later, U8), for example after a storage failure that set
back a whole cluster. The request has the cases and **a time: when the event was
over**. The controller decides for each case by itself, in the transaction, and
accepts only if

- it has exactly one entry, which could be accepted singly without a
  confirmation;
- since the given time, no check was passed for the host and no message came on
  its stream.

It returns the others, each with the reason.

### D14. What virtual machine operations look like

| Operation | Seen as |
|---|---|
| Live migration | nothing. The stream survives or is opened again with the current value |
| Suspend and resume, long power-off | nothing, unless the certificate has expired meanwhile (the alert of D3; new certificate) |
| Rollback or restore, no connection since the snapshot | nothing: the value is still the current one |
| Rollback or restore, connected since | `behind` |
| Rollback or restore to before the last renewal | `certificate`; the alert of D3 if that certificate has expired too |
| Rollback or restore to before the enrollment ended | the used token is refused, with an alert (D5). New token |
| Copy or template of an enrolled machine | the first to connect is the holder; every other one is refused, all in one case |
| Failover to a synchronous storage copy | nothing |
| Failover to an asynchronous storage copy | nothing, or `behind` if the host connected within the lag |

A rollback nobody notices is not a danger in itself: there is still one
machine, and the controller sends it the current ruleset if its own is older.

A template SHALL be made from a machine that has never been enrolled, or after
a full reset. An image holds no token, no `/etc/surma/identity/host-id` and
nothing in `/var/lib/surma`.

## Part 3: renewal, streams, restores and the older gaps

### D15. Credentials change by one rename

Key, certificate and chain are in **one file**, so they can never be of
different ages:

| File in `/var/lib/surma` | Content |
|---|---|
| `enroll-key.pem` | the key, until enrollment has succeeded |
| `credentials.pem` | key, certificate and CA chain in use |
| `credentials.new.pem` | the same after a renewal, until the controller has accepted it |
| `continuity` | D8 |

Each is written to a temporary file, synced, renamed, and the directory synced.

Renewal:

1. With 10 days left, the agent creates a new key in memory and sends a CSR.
2. It checks the answer as at enrollment and saves `credentials.new.pem`. If it
   crashes before that, it asks again with another key.
3. It closes the stream and connects with the new credentials.
4. **When it receives `ContinuityQuery` on that stream,** it renames
   `credentials.new.pem` to `credentials.pem` and syncs the directory. The end
   of its own TLS handshake proves nothing about its certificate.
5. The controller revokes the old certificate when the new stream passes the
   check (D9).

If `credentials.new.pem` exists at a start, the agent tries it first. Only a
refusal (`REFUSED`) that comes *before* `ContinuityQuery` makes it try
`credentials.pem` next, and then each in turn. It deletes `credentials.new.pem`
only when the controller has answered with `ContinuityQuery` on the old
credentials: the controller then does not know the new ones, for example after
its database was set back. The agent renews again.

### D16. Which requests a stream may make

A host has one stream, recorded in its row (`stream_id`). On **every** action
that changes something for the host or gives it something, the controller checks
in the same transaction or query that this stream is still the host's.

**A ruleset** is read for sending only if it was signed for the host's present
host ID (`compiled_policies.agent_host_id`). Otherwise a re-installed host would
be sent the ruleset of its earlier installation, which it refuses.

**Renewal** (the gap: a revoked holder could renew). With the host's row
locked, the controller requires that:

1. the stream is still the host's, and its certificate would still pass D3.
   Otherwise the stream is closed;
2. its value is confirmed, not merely reported as "cannot be saved", and no
   certificate was issued to the host within the last 10 minutes. Otherwise the
   renewal is **declined**: the stream stays open, and `CertRenewalResponse`
   carries no certificate but the number of seconds after which the agent may
   ask again.

The agent does not ask while its last result was `stored` false. The controller
revokes an earlier renewed certificate that was never used, so there is at most
one.

**Enrollment, re-enrollment and decommissioning** lock the host's row and clear
its `stream_id`. This takes effect at once, on every instance, because every
action checks it. The open connection is closed when the instance that holds it
hears of the change: through NOTIFY, or at the latest by its own check of all
its streams every 10 s. An instance without a database can send nothing either,
because it reads each ruleset in the query that checks the stream.

**Decommissioning** also revokes the host's certificates and its unused tokens,
closes its case, and records the time (`decommissioned_at`). A decommissioned
host cannot enroll, and no token is created for it. Only one thing brings it
back: a platform administrator **reactivates** it, which is audited, clears the
time and nothing else. The host then needs a token like a new one.

**Is the host really on the desired ruleset?** `AgentStatus` gets the digest of
the active ruleset, which the helper already reports to the agent. The
controller shows a host as compliant only if generation **and** digest are those
of the desired ruleset. A generation above the desired one, or the same with
another digest, raises an alert: the controller's database has been set back
(D17), or the agent reports something false.

### D17. Restoring the controller's database

After a restore from a backup, the database is wrong in six ways:

| Wrong | Consequence |
|---|---|
| **Policy, objects, enforcement modes and audit periods are old** | an emergency block added since is gone. Compiled and sent, the old policy would look like the right one on every host |
| Tokens used since are unused again | anyone with an old token can enroll |
| Certificates revoked since are valid again | a stolen or decommissioned one works |
| Certificates issued since are unknown | those hosts are refused |
| Generations are too low | hosts refuse new rulesets as old, or look compliant with another ruleset of the same number |
| Continuity values are older than the hosts' | hosts that connected since show `ahead` |

So that this can be repaired, the controller SHALL also write **its own log,
outside the database,** an entry as each of these is committed. It contains no
secrets. Keeping it somewhere else than the database is the operator's task.

- every change to policy, objects, groups, modes and audit periods, with its full
  content, as in `audit_log`;
- every certificate issued, whole, and its first use and revocation;
- every enrollment with the host ID and the inventory host, every
  decommissioning and reactivation, every token revoked;
- every ruleset compiled for a host: generation and digest;
- every confirmed or accepted continuity value: counter and hash.

**Maintenance mode.** The controller can be started so that both agent ports
stay closed and nothing is compiled or deployed, network devices included. The
mode is recorded in the database and holds for every instance until a platform
administrator ends it. The operator has to start it: the controller cannot tell
by itself that its database was restored.

**Every instance looks at the mode in the database, not only at its start:**

- in the same transaction or query in which it enrolls, renews, records a first use,
  handles a check (D9), claims a compile job, stores a compiled ruleset, or reads a
  ruleset for sending; and before it deploys to a network device. If the mode is on,
  it does none of these, and an agent is told "try again later";
- every 10 s, with the check of its streams (D16). If the mode is on, it closes both
  ports and all its streams. It opens the ports again when the mode has ended.

**All instances must be stopped before the database is restored.** The mode begins
only when an instance is started in it. An instance that is left running between the
restore and that moment works with the old data and can do all that the mode is there
to prevent: issue certificates for old tokens, let in revoked certificates and
decommissioned hosts, compile and sign the old policy, send it, and deploy it to
network devices. A host accepts such a ruleset if its generation is above the one it
has. A transaction that read the mode just before it began can also still finish.
*If this has happened:* stop every instance, restore the same backup again, and begin
with step 1. The certificates issued in between are then unknown and refused, also
those of genuine hosts, which need a new one (step 8). The generations used are
passed in step 5. A host that has taken an old ruleset keeps it until step 6.

**Every start in maintenance mode begins from nothing.** Before anything else, in
one transaction, it records the present time as the beginning, and deletes the
confirmation of the policy and the record that generations were raised. A backup
made after an earlier restore holds both, and they would otherwise count for this
one. Generations can be raised only after a confirmation, and the mode can be
ended only after both. One instance is started this way. The others find the mode
in the database, and an ordinary restart changes nothing.

**What is built when** (U8). In Milestone 1a: the log and the maintenance mode, with
the confirmation and the raising of generations. Later, but **required before a
large rollout**: the command that reads the log back in (step 3) and the one that
accepts many hosts at once (step 7). Until then both steps are done by hand.

Procedure:

1. **Stop every controller instance,** and make sure that none starts by itself.
   Restore the database. Start one instance in maintenance mode, and the others only
   after that. The hosts keep enforcing their rules. Hosts with a failsafe timeout
   enter the failsafe if this takes longer than that.
2. Revoke **every** token.
3. Apply from the log what happened after the backup to hosts, certificates,
   continuity values and generations. As long as there is no command that reads
   the log (U8), this is done by hand with the ordinary commands, host by host:

   | In the log | By hand |
   |---|---|
   | host decommissioned | decommission it again |
   | certificate issued or revoked, by a renewal or an enrollment | **decommission the host and reactivate it.** This revokes every certificate the restored database has of it. The newer certificate cannot be entered by hand, so the host needs a new one (step 8) |
   | continuity value confirmed, certificate unchanged | accept the last hash in the log (D13), or wait for step 7 |
   | ruleset compiled | the highest generation in the log is given as the lower limit in step 5 |

   Without a log, decommission and reactivate every host about which there is
   doubt.
4. **Bring the policy up to date.** Go through the changes that the log has since
   the backup and make them again; without a log, review the whole policy. Then a
   platform administrator **confirms explicitly that the policy is the intended
   one**. The confirmation is audited. Without it, the controller does not go on.
5. Raise every host's generation to the highest of: its own, the highest in the
   log, and **the present time in seconds since 1970**. This also stores a compile
   job for every host; the new rulesets get higher generations still. The time
   cannot repeat at a second restore, even of the same backup, as long as no host
   gets more than one ruleset per second on average. The administrator checks the
   clock first, because a generation can never go back. **Every enrollment raises
   the host's generation by the same rule** (D21): a host that is entered or
   enrolled only later would otherwise start below the number its kernel has.
6. End maintenance mode and note the time. The jobs now run. No ruleset from the
   backup can be sent, because its generation is not the desired one. Wait at
   least 15 minutes, so that every host has tried several times.
7. Look through the cases. If the log was read in completely, there are few. Accept
   the others in one command, with the time from step 6 (D13), or one by one until
   that command exists. If a host has a copy, and both try during the wait, **it
   shows now**: the two have different values, or one has passed.
8. Hosts with a `certificate` case need a new certificate (D18). If the log cannot
   be read in by a command, or there is none, these are all that renewed or
   enrolled since the backup: with 2,000 hosts that renew every 20 days, about 100
   per day of its age. They keep their mode. Only a host whose present host ID the
   restored database does not have counts as a new installation and starts in AUDIT;
   the administrator ends that period by hand if it was enforcing (D20). Create
   these tokens with the name of the host. The database may take a host that enrolled
   since the backup for one that never did, and would accept a token without a name.

*Certificates of hosts nobody knows.* A host enrolled since the backup has a
certificate of our CA, but its host ID may be in no row. The controller keeps
such certificates in a list, with one alert for all, and finds the host by the
log or by the source address.

There is deliberately no switch that turns the check off for a while. It would
let in a copy that happens to connect first, without anyone seeing it.

*What remains.* A copy made at about the time of the backup may have the very
value and certificate that a database restored without a log expects, and gets
in. The real host is then refused, and the command for many leaves it out because
a check has been passed for it. So it is noticed, but not prevented.

**A failover to a replica that has lost commits is a small restore** and has all
six effects for the lost seconds. An automatic failover SHALL therefore be made
only to a synchronous replica (ARCHITECTURE.md, Open Question 15). After any
other one, the procedure above applies. The alert of D16 on generation and
digest is the safety net.

### D18. Three procedures on a host

The older texts gave different instructions in different places. There are
exactly three, from small to large. The new token names the host in all three (D2),
except in a full reset of a copy that becomes a host never enrolled before:

| | When | Steps | Kept |
|---|---|---|---|
| **New token** | the host never got its certificate: lost answer and expired token, refused token | replace the token file | everything. No restart |
| **New certificate** | the certificate is expired, revoked or unknown, or its key may be known to others, on a machine that is still the same installation | place a new token; stop `surma-agent`; delete `credentials.pem`, `credentials.new.pem` and `enroll-key.pem`, as far as they exist; start `surma-agent` | host ID, saved ruleset, all rules (the helper keeps running), and the mode, AUDIT or ENFORCE (D20) |
| **Full reset** | a copy that becomes its own host; a host ID that is unusable and cannot be restored | stop `surma.target`; delete `identity/host-id` and the contents of `/var/lib/surma`; place a new token; **reboot** | nothing. The host starts in AUDIT |

- The agent does not go from a refused certificate to enrollment by itself, even
  if a new token is there. It would save one command where an administrator is
  at work on the host anyway, and it would need rules for what to do after a
  crash half-way.
- The reboot at a full reset removes `table inet surma`. Its marker holds the
  old host's generation, and the helper would refuse the first ruleset of the new
  host if its generation is lower. Instead of a reboot, the administrator can
  delete the table after stopping the target. Either way the host has none of
  Surma's rules until it has enrolled.
- For a copy, do this while it has no network. It would otherwise become the
  holder as soon as it connects.

### D19. The older gaps

I checked each reported gap against the text before this ADR.

| | Gap | Found? | Now |
|---|---|---|---|
| a | A revoked holder could renew on an open stream | yes. §10.3 checked only that "the host is active", a state the schema did not have; §10.5 closed no stream | D16 |
| b | Renewal did not replace key and certificate together or sync them | yes, §10.3 step 4 | D15 |
| c | A machine restored to before its last renewal is locked out | yes, by inference from §10.3, §10.4 and the rule that only a host without a certificate enrolls | D13, D14, D18. The old certificate stays refused |
| d | A restored database | yes. Only the generations were covered, in the recovery design | D17 |
| e | "First successful handshake" | yes, in §8.4 and §10.3. A field `first_used_at` did not exist | D3, D9 |
| f | Other unused tokens stay valid | yes | D2, D16 |
| g | Refusals undefined | yes | D4, D5 |
| h | Who removes the token | yes | D6 |
| i | Conflicting reset instructions | partly. §10.5 did separate a lost certificate from a reset, but expired, revoked and restored cases had no steps | D18 |
| j | The start of the audit period | yes, §4.4 | D20 |
| k | The first compile job could be lost | yes. No text put it in the transaction | D21 |
| l | Schema | yes | D22 |
| m | Start of validity; images | yes for the start of validity. For images, only the token was covered (ADR 0005, D8) | D14, D22 |

### D20. The audit period

**Only a new installation starts in AUDIT with a new audit period** (U6). The
controller tells it by the host ID, on the locked row, in the transaction of the
enrollment (D2):

| The host ID in the request | It is | Mode and `audit_until` |
|---|---|---|
| the host has none yet, or another one | a **new installation**: the first enrollment, a re-installation, a full reset | AUDIT; `audit_until` cleared |
| is the host's present one | a **new certificate** for the same installation | both stay |

A host that is still in AUDIT when it gets a new certificate thus stays in AUDIT.
Its period goes on and is not extended; if it has not begun, it begins as below.
If it ended meanwhile, the host goes to ENFORCE as usual. The audit entry of the
enrollment says which of the two it was.

**An alert is raised whenever an enrollment moves a host from ENFORCE to AUDIT,** in
the same transaction. There is one per host, and it stays until an operator closes
it. An ordinary re-installation of an enforcing host raises it too.

*Is this safe?* The host ID in the request is only a claim. But a ruleset is signed
for one host ID, and the helper compares it with a file that only root can write.

- Someone with a token who claims a **new** ID gets an AUDIT ruleset, but only for
  that ID. The real host's helper refuses it, and its own rules stay in force. A
  hijacked Network Agent with one token can therefore not switch off the blocking
  on its host. Under the older rule it could, by enrolling again with the same ID.
- Someone who claims the **present** ID gets the mode the host has.
- Either way the thief has the host's place and receives its rules, as before, and
  the real host is refused, with a case.
- *What remains:* after an enrollment with a new ID, the record has the thief's. The
  real host then counts as a new installation when it gets its next certificate, and
  its helper accepts the AUDIT ruleset, because it is for the real ID. A hijacked
  Network Agent could bring this about on purpose, but only with a second token that
  an administrator creates **after** the first enrollment: that one has revoked every
  other token that names the host, and a token that names none no longer works for it
  (D2). By then the alert above has been raised. The administrator SHALL first look
  for the reason why another ID was enrolled, and then end the period by hand if the
  host was enforcing (ARCHITECTURE.md §4.4).

*A re-installed host that was given its old host ID in advance* counts as the same
installation and enforces at once. If it needs a trial, the administrator puts it
into AUDIT before it enrolls.

*A copy can use up the original's only trial.* While it has the host's place, it
reports the AUDIT ruleset and the period runs. When the original is accepted or gets
a new certificate, it may then enforce at once, without ever having had a trial. The
controller cannot tell whose reports they were. It shows the mode when the case is
resolved, and the administrator decides whether AUDIT has to be set first (D13).

**When the period begins.** `audit_until` is set when the host **first
reports as active an AUDIT ruleset that was compiled after this enrollment**, not
at its first connection, which was the proposal. The period exists so that the
logs show what the default deny would block (ARCHITECTURE.md §4.4). A host whose
helper is missing on the first day would log nothing, and then go straight to
ENFORCE. That is the lock-out the period is there to prevent.

**Putting an enforcing host into AUDIT by hand clears `audit_until` too.** The old
time has long passed, and the host would otherwise go back to ENFORCE at once. The
controller records when a host was last put into AUDIT, by an enrollment or by hand
(`audit_since`). The period begins with the first reported AUDIT ruleset that was
compiled after that time and after the last enrollment, whichever is later.

The report comes from the agent, and a hijacked agent could withhold it. It
gains nothing: it can withhold the ENFORCE ruleset just as well. The controller
shows a host that has not reported yet as pending.

### D21. The first ruleset

The same transaction raises the host's desired generation to the highest of its
own and the present time in seconds since 1970, and stores the compile job. The
job takes the next number, as always. So a host whose row in the database is newer
than the rules in its kernel accepts its first ruleset. Until the job has run,
there is no ruleset with the desired generation, and nothing is sent.

A periodic reconciler also creates a job for every enrolled host, not
decommissioned, that has neither an open job nor a ruleset of its desired
generation for its present host ID.

### D22. Schema and certificates

In ARCHITECTURE.md §20.1. In short:

- `hosts`: `enrolled_at`, `decommissioned_at`, `audit_since`; `stream_id`,
  `stream_instance`, `stream_opened_at`, `stream_seen_at`; the continuity hashes, counters and times;
  the count of overtaken shows; the applied digest; the
  value `unknown` for `policy_status`, also in Netbox.
- `bootstrap_tokens`: `token_hash` unique; `certificate_id`; `expires_at` at
  most 7 days after `created_at`.
- `agent_certificates`: the certificate, its CA chain as it was sent,
  `public_key_hash`, `first_used_at`, `settled_at`, and when and from where it was
  last refused. An unknown certificate of our CA is added as a revoked one, so
  that it can be settled; `host_id` is empty if no host has its host ID.
- `compiled_policies`: `agent_host_id`, the ID the ruleset was signed for. Its
  `ruleset_hash` is, for hosts, the digest that the agent reports (D16).
- `continuity_cases`, `continuity_case_entries`, `alerts`, and
  `controller_state` with the maintenance mode, the confirmation of the policy and
  the time at which generations were raised.
- A certificate's validity begins 5 minutes before it is issued, so that a host
  whose clock is slightly slow accepts it.

## Interface

ADR 0007, D4 lists all messages with their sizes, and `docs/agent-protocol.md` will
have the bytes. The fields this ADR needs (`proto/` still has them too, until ADR
0007's step 2 removes it):

| Message | Direction | Fields |
|---|---|---|
| `ContinuityQuery` | controller → agent | none |
| `ContinuityShow` | agent → controller | `state`, `counter`, `value` |
| `ContinuityIssue` | controller → agent | `counter`, `value` |
| `ContinuityResult` | agent → controller | `counter`, `stored` |
| `CertRenewalResponse` | controller → agent | also `retry_after_seconds`: set if the renewal is declined |
| `AgentStatus` | agent → controller | also `active_ruleset_digest`: 32 bytes, or none |

- `value` has exactly 32 bytes; they are zero if `state` is not `HELD`. `counter` is
  from 1 to 2^62, and 0 if `state` is not `HELD`. A show that breaks this, or has an
  unknown state, is a malformed message: the controller closes the connection (ADR
  0007, D2; before, it was treated as `UNUSABLE`). An agent closes the
  stream on a malformed issue. It checks the counter's range and nothing else,
  because after a restore the controller may issue lower ones than before.
- `stored` is 0 or 1, and anything else is malformed, so nothing is confirmed by
  mistake. A host without a digest is not shown as compliant.
- `retry_after_seconds` counts only if there is no certificate. The agent
  waits at least 60 s and at most a day, whatever it says.
- *Older software.* An agent without these messages never answers the query and
  is not served. A controller without them never asks, and the agent closes the
  stream. Both fail closed. Nothing has been released, so nobody is affected.
- `EnrollRequest` and `EnrollResponse` keep their fields; ADR 0007 proposes to add the
  certificate's expiry to the answer and to `CertRenewalResponse`. The ruleset format
  and the helper's IPC do not change.

No dependency is needed for this design. Its code will need a TLS library for the
agent and a PostgreSQL driver for the controller. ADR 0007, D11 says how the agent
builds its CSR and checks the certificate (D6) without a further X.509 library. The two
are undecided, as they were before, and are the user's decision when the code is
planned.

## Load and limits

Each accepted connection costs, beyond the certificate lookup, one read and two
synchronous commits on the host's row; the first use of a certificate costs one
more. If all of 2,000 hosts reconnect after a controller restart, that is about
4,000 small commits, spread by the agents' backoff over some seconds to a
minute. I expect PostgreSQL to handle this without difficulty; it has not been
measured.

- **Connections:** a connection is a stream (ADR 0007). Its handshake must be
  complete 10 s after it was accepted, and the show must follow the query within
  10 s (D9). Without such rules, someone with a certificate could finish the TLS
  handshake and then hold connections for ever, under no limit. After a refusal
  the controller closes the connection once the answer is sent, at the latest after
  another 10 s. ADR 0007, D6 has the limits on their number.
- **An instance runs at most 64 transactions of D9 at a time, and at most one per
  host.** No place is taken while it waits for an agent, so a machine that opens
  streams and says nothing blocks nobody.
- **Unfinished checks:** at most four per certificate and source address (IPv6: the
  /64, here and below). A fifth ends the oldest with "try again later", so the newest
  attempt is never the one that suffers. This rule never ends one from another
  address. Only a copy that takes all places of an instance can do that. It needs about
  1,000 addresses and as many new checks in the time the original needs for one (ADR
  0007, D6).
  Someone with the certificate behind the same address, which is the usual case if
  both use one proxy, could push out the host's attempts by opening streams without
  pause; three unfinished in a row on one instance raise an alert (D11).
- **Passed checks:** at most ten a minute per host *and source address* (ADR 0007, D6),
  because a hijacked agent that connects again and again costs two commits and an audit
  entry each time. Above that a right value is answered "try again later", nothing is
  written, and one alert is raised. With its backoff an honest host hardly ever uses up
  its ten, and then connects a minute or two later. A copy with the current value uses
  up its own ten, and the original's only behind the same address (Threats).
- **Refused shows:** above ten per minute for a certificate, an instance judges
  the next ones by a plain read, without lock or write. The answer is the same.
  **A right value that is shown passes,** however often others have failed with the
  same certificate or from the same address (the limit on passed checks aside).
  Failed shows can therefore not use up the host's attempts. What a copy with an old
  value behind the same address can do is to push them out before the show (above).

## Threats

**Someone with a copy of the machine:**

| The copy | What it achieves |
|---|---|
| has an old value | it is refused and opens a case. It cannot disconnect the host or block its renewal. **Behind the same address as the original,** for example the same proxy, it can keep an original that is not connected from connecting, by opening streams without pause. From other addresses that takes about 1,000 of them and a very fast flood (Load and limits). The alert after three unfinished checks in a row on one instance shows it, later with several instances or after a restart (D11); a new certificate for the original ends it |
| has the current value and connects | **it takes the host's place.** The original is disconnected, comes back within seconds if it can reach the controller, is refused, and opens a case. Until an administrator acts, the copy receives the host's rulesets, can report false status and can renew. The original gets no updates |
| the same, and opens stream after stream | delays the case until the original's fifth attempt within an hour (D10) |
| the same, and renews; the original comes back after its certificate has expired | the original cannot connect. There is no case, and the host can look compliant; only the alert of D3 and the original's own log say so |
| keeps a value, and the administrator accepts that value for the original | can show it first and has the place again. The original opens a new case. Accept only if the copy is off (D13) |
| says it has no value, just after the administrator accepted `missing` for the original | the same: whoever comes first has the place |
| has the current value and does not confirm the new one | receives nothing. The original is disconnected. Normally it connects again with the value it has and confirms a new one, and the copy's value is then old. If the original had just saved a new value and not yet confirmed it, that value is replaced: the original is refused, with a case |
| the same, again and again | from another address the copy passes ten checks a minute, and each disconnects the original until that has confirmed once. The original's own ten are not touched. **Behind the same address** the copy uses them up, and **from about 30 addresses** it can overtake nearly every attempt of the original (D10). The 30 are an estimate: an attempt can be overtaken for about 0.2 s, between the query and the check, so it takes about five passed checks a second, and each address has ten a minute. With a slow line of the original, or several controller instances, which count separately, fewer are enough. In both cases the original stays without a connection for as long as this goes on, mostly without a case. Three streams in a row without a result on one instance raise the alert, later with several instances or after a restart (D11), and behind one address the limit does too. This gains the copy less than taking the host's place (above). Remedy: a new certificate for the original |
| has the current value and says it cannot save | the same, but it receives the present ruleset first, and an alert is raised at once |
| says its file is lost | is refused, with a case |
| makes up values | fills the entries of the case. The original can still be accepted (D13) |
| has a revoked certificate | is refused and opens a case. Once that is closed as "copy", it has an alert instead if it still comes after an hour |
| has an expired certificate | cannot connect. An alert is raised, also if it has only the certificate and not the key |
| was used to enroll again with a stolen token | takes the host's place. The original's certificate is revoked, so it is refused and opens a case (D13). Its rules stay in force and in their mode (D20) |
| was made during enrollment, before the first use | can fetch the certificate too. See below |
| connects only while the original is off | works until the original returns, which is then refused |

**The drawback of the retry** (a copy made after the key exists and before the
certificate is used) no longer goes unnoticed:

- both fetch the certificate: the second to connect is refused, with a case;
- one has connected before the other fetches it: the other's attempt is refused,
  and the used token raises an alert (D5).

**Not detected:**

- A copy that never connects. It can read what is on the disk.
- A copy whose original never connects again.
- Someone who controls the hypervisor and copies the present value between the
  machines at every change, for example by using the copy only while the original
  is stopped. That person can also change the original directly.
- A copy that acts while the host cannot save values, beyond the alert.
- A hijacked Network Agent that gives the credentials *and* each new value to
  someone else. It could as well act itself.

**A copy cannot be prevented by any of this.** It is noticed when both have
connected. The controller does not know which one is the original.

## Stricter and looser than before

| Rule | Before | Now | Cost |
|---|---|---|---|
| **Looser:** token | works exactly once | the same key may fetch the same certificate again until its first use | a copy made in that time can fetch it as well. Noticed later, not prevented |
| **Looser:** refusal of a revoked or unknown certificate | in the TLS handshake | after it, before any message is read | its holder completes the handshake, and is refused before a message of its is read |
| Expired certificate | refused in the TLS handshake, unnoticed | the same, with an alert | the alert is unproven, and there is no case |
| **Looser:** database down | handshake refused | handshake passes, then "try again later". Nothing is served | the same |
| **Looser:** contact for the failsafe timer | not defined | a refusal counts, and so does a handshake that fails after the controller has been authenticated | a refused host never enters its failsafe, for as long as it can reach the controller. Someone on the network path who lets handshakes through and blocks the rest can also keep a host out of it |
| **Looser:** start of the audit period | at enrollment | when the host reports a new AUDIT ruleset | a host that never reports one stays in AUDIT, shown as pending |
| Mode of a host that gets a new certificate | AUDIT, for a new period | stays as it is; only a new installation starts in AUDIT (U6) | a restored machine whose needs have changed has no trial period |
| Mode of a re-installed host that was given its old host ID | AUDIT, for a new period | counts as the same installation: **an enforcing host enforces at once** (D20) | administrators can be locked out if its needs have changed, unless it is put into AUDIT before |
| Token that names no host | for any host whose source address is checked | only for a host that has never enrolled (D2) | every later enrollment needs a token made for that host |
| Enrollment that moves a host from ENFORCE to AUDIT | audited | an alert too | one alert for each ordinary re-installation of an enforcing host |
| AUDIT set by hand | `audit_until` not defined | cleared; a new period begins with the first report (D20) | none |
| Maintenance mode | there was none | every instance checks it at each action; all are stopped before a restore (D17) | the agent ports are closed on every instance during a restore |
| Leaving the failsafe | "has reached the controller" | the controller has accepted this machine | a refused host stays in its failsafe until accepted |
| Two machines with one certificate | not noticed | the one with the old value is refused | a restored machine may need an administrator; an original may be the one refused, and miss an urgent policy change |
| Lost state file | there was none | the host is refused until accepted | an administrator must act |
| New stream | closes the old one at once | only after its value has been checked | none |
| Before the first ruleset | AgentStatus | four messages and two commits more | milliseconds, estimated |
| Renewal | host is active | the stream, its certificate, its host ID and its value are checked | none |
| Compliant | the generation matches | the digest too | none |
| Generation at an enrollment | goes on from the one in the row | at least the present time | needs a controller clock that is not far ahead (A15) |
| Decommissioned host | could enroll again with a token | only after it has been reactivated | one more command |
| Database restore | generations only | a procedure with a confirmed policy and a waiting time | hosts get no updates until it is done |
| Database failover | any | automatic only to a synchronous replica | slower commits |

## Alternatives

- **Keep the token strictly single-use.** Simpler, and a copy made during
  enrollment gets nothing. But every lost answer needs an administrator. The
  session recommended the retry, and the user had this written.
- **Refuse both machines at a divergence,** as refresh token rotation does [R1]
  and Teleport's bound keypair joining does with a lock [T1]. It stops a copy at
  once. But then anyone with *any* old copy can cut the real host off from
  updates at any time, and every restore would stop at the administrator as
  well. Those systems protect access; here the refused party is a host that
  needs its updates. The user decided against it (U5).
- **An acceptance that waits for the machine to come,** for up to 24 hours. It
  needs rules for what happens if the other machine comes first, for withdrawing
  it, and for a lost answer. Accepting at once needs none.
- **Keeping the hashes of the last few values issued,** to tell an old value from
  a made-up one. The hash in the machine's own log serves the same purpose, and
  the holder could push old ones out of such a list by reconnecting.
- **Accepting every value issued since the last confirmation,** so that a copy
  that does not confirm cannot make the host's saved value useless. The case that
  arises is a true one: there is a copy. And the proof in D10 would have to be
  made anew.
- **A hash chain with history:** shows nothing more, because the controller is
  trusted to know the latest state. It would help only if the controller were
  not trusted, and then the agent would have to check it.
- **A signature counter, as in WebAuthn** [W1]: the host counts, and a counter
  that does not rise suggests a copy. Two copies can count alike, and the holder
  of a copy can choose a high number. A random value cannot be guessed.
- **Teleport's join state document** [T1] is close to this design: a signed
  document with a sequence number, renewed at each join. Here the state is a
  random value whose hash the controller stores, so no signature is needed. After
  a restore of its cluster, Teleport suggests switching the check off for the
  first join [T2]. D17 does not.
- **A value the controller can recognise as its own** (with a message
  authentication code in it). After a restore the controller could accept `ahead`
  by itself. The log does the same without another secret.
- **A new value from time to time on an open stream,** not only at each
  connection. A stream can stay open for weeks, and a copy made in that time,
  such as last night's backup, has the current value and takes over. With a new
  value every hour, the old backup would be refused and the original would carry
  on. But every real restore would then need an administrator, where now many
  pass unnoticed. Not proposed. An agent SHALL handle a `ContinuityIssue` at any
  time, so the controller could start doing this without an agent update.
- **A virtual TPM:** a key that a copy of the disk does not contain. A full copy
  of a virtual machine usually includes the state of its virtual TPM, or can, so
  it prevents copies of the disk only. It needs support in every hypervisor and a
  library in the agent. Worth looking at again for physical hosts.
- **The VM Generation ID:** the hypervisor changes it when it starts a machine
  from a snapshot or template [Q1]. It would tell a rollback from a migration.
  Linux 5.15, our baseline, has no driver for it [L1], and a hostile hypervisor
  chooses it. At most a hint later.
- **`/etc/machine-id`, MAC addresses, serial numbers:** the machine reports them
  itself, and a copy can repeat them.
- **Judging by behaviour at the controller** (changing source addresses, streams
  that replace each other): needs no protocol, but a machine behind the same
  address or one that is active at another time is not seen, and an ordinary
  failover raises alarms. The case shows the source addresses as a hint.

## Assumptions

Each is my judgement, unless the entry says that it was proposed to me.

- **A1.** Numbers. Proposed to me: token lifetime 24 h and 7 days, 256 bits, the
  operator's view after 10 minutes, retries about every 60 s. Mine: lock timeout
  2 s; waits of 30, 10 and 30 s; 64 transactions at a time; four unfinished
  checks; ten refused shows per minute; ten passed checks per host, address and minute;
  the fifth overtaken show within an hour; eight entries and addresses per case and eight keys per alert; 2 minutes after
  a first use without an alert, and after a revocation without a case; 15 minutes
  for accepting `missing`; 10 minutes between tries to save, between certificates,
  and between announcements; 10 s for the check of streams, and for a connection
  without a stream; ten lookups of expired certificates per second; one hour
  before a settled certificate raises an alert; 15 minutes after a restore;
  validity 5 minutes back; three unfinished streams before an alert.
- **A2.** The names: continuity value, the messages, the files, the kinds of
  entry, and the form of the reference.
- **A3.** A copy made while a host has the current value wins the place if it
  connects first. I see no protection against it without hardware.
- **A4.** The value is not tied to the certificate (D8).
- **A5.** Refusals are uniform, so an attacker learns only that it was refused.
  The administrator needs the reference number to find the reason.
- **A6.** What counts as contact, and what ends the failsafe (D12).
- **A7.** Accepting is limited to platform administrators, because a wrong
  acceptance hands the host's place to a copy.
- **A8.** `docs/controller-recovery-design.md` counts a send whose stream ended
  as unattributed. A stream ended by a second machine counts too. After three,
  its alert comes in addition to the case.
- **A9.** The agent opens one stream per connection and closes the connection
  with it.
- **A10.** The audit period begins with a report from the agent (D20). The
  proposal was the first connection.
- **A11.** One alert per token (D5). The proposal was one per token and key.
- **A12.** The user decided that a host which only gets a new certificate has no new
  trial period (U6). That the host ID tells the two apart is my choice (D20).
- **A13.** The hash of a continuity value, a certificate and a ruleset digest are
  not secrets and may be in logs.
- **A14.** A person, not a program, makes the policy changes since a backup
  again (D17). Replaying them blindly could repeat a mistake that led to the
  restore.
- **A15.** When generations are raised, at a restore or an enrollment, the
  controller's clock is not behind the time of the last restore, and not far ahead
  of the true time (D17, D21).
- **A16.** Proposed to me: that a token without a host works only for a host never
  enrolled, and the alert at a change from ENFORCE to AUDIT (D2, D20); that every
  instance checks the maintenance mode (D17); the check of an expired certificate's
  signature, and the alert at the limit (D3). Mine: that "never enrolled" means an
  empty `agent_host_id`, the field `audit_since`, and restoring a second time if an
  instance was left running.

## Questions for the user

None. Q1 to Q5 are answered (U4 to U8).

## Tests the code will need

*Controller, enrollment:* each condition of D1 broken alone → refused, nothing
changed; repeat → identical bytes, one certificate row; CSR with other bytes and
the same key → repeated; another key → refused, one alert for many keys; two
simultaneous first requests with one key and with two; commit outcome unknown,
both ways; repeat racing with the first use; the right key within and after 2
minutes of the first use → no alert, alert; lock timeout, deadlock and internal
error → `RETRY_LATER`; enrollment and decommissioning of one host at once, with
several tokens → no deadlock; decommissioned host → no token, no enrollment, also
with a token that names no host; reactivated → enrolls with a new token; other
tokens of the host revoked; compile job in the same transaction; first enrollment,
and one with another host ID than the present → AUDIT, `audit_until` cleared, and
set only by a ruleset compiled after the enrollment; the present host ID, host in
ENFORCE → stays in ENFORCE, its next ruleset too; the same, host in AUDIT before,
during and after its period → the period begins, goes on unchanged, has ended; the
same after decommissioning and reactivation → mode kept; an AUDIT ruleset obtained
with a new host ID, given to the real host's helper → `bad_host_id`; **two tokens
that name no host, an enforcing host with ID R: enroll as X, then as R → both
refused, mode, ID and certificate unchanged**; the same with a host never enrolled →
the first works, the second is refused, also if both come at once; such a token
repeated with the same key before the first use → the same certificate; such a token
after a decommissioning and reactivation → refused, one that names the host → works;
its first answer lost and the token expired → a new one must name the host; a token
that names the host, with another ID, host in ENFORCE → AUDIT and one alert, and
every other token that names it is revoked; host in AUDIT → no alert; enforcing host
put into AUDIT by hand, with an `audit_until` in the past → cleared, does not go back
to ENFORCE, period begins with the first report of a ruleset compiled after the
change; a report of an older AUDIT ruleset → does not begin it; by hand and then
enrolled with the same ID → only a ruleset compiled after the enrollment begins it; a
token created for an enrolled host → the answer shows the mode; a new row for a
host whose kernel has a generation from after a restore → its first ruleset is
accepted; a desired generation above the present time → kept; token of 63 or
65 digits, upper case, not hexadecimal; lifetime over 7 days; all refusals look
the same but for the reference; no token in any log.

*Controller, TLS and certificates:* certificate of another CA, self-signed, for
server authentication, or without its key → handshake fails, nothing recorded;
expired → handshake fails, one alert for the host however often, no case, status
unchanged; expired and self-made, with the serial number and host ID of a real one
→ no alert; the same with our CA named as the issuer → no alert, and not counted;
a hundred of these a second and one real expired one → the alert for the real one;
expired, of a decommissioned host → no alert; more than ten real ones a second → no
more lookups, one alert about the limit; every one of these, whatever the check says
→ connection closed, no handler runs; revoked, unknown, with an old host ID →
handshake passes, refused before any message is read, case of the right host; TLS
finished and then nothing → closed 10 s after the query; a message after a refusal →
not read; a refused agent still gets the answer, also if it has sent something;
a certificate revoked between handshake and stream → refused; a late stream or show
with the old certificate within 2 minutes of the renewal → refused, no case; later
→ case; session resumption refused; database down → `RETRY_LATER`; unknown host ID
→ list and one alert.

*Controller, continuity:*

- every row of the table in D10, with the controller stopped at each point and
  both outcomes of each unknown commit;
- a model test: one honest host, messages delayed, lost and handled in any order
  by two instances, crashes and power losses of the host (a simulated disk that
  forgets what was not synced) → its present stream is never refused, and there is
  no case with fewer than five overtaken shows within an hour (D10). Then a second
  machine copied at a random moment → a case at the latest when both have connected
  and one has confirmed;
- an old show handled after a newer stream was accepted → no change, no case;
  the fifth within an hour → a case; a holder that reconnects without pause → the
  other machine has a case after its fifth attempt;
- after an enrollment: `ABSENT` passes, an old value is refused; two copies in
  both orders;
- a late result of a replaced stream → ignored; a second result with `stored`
  true → confirmed;
- an old copy that connects without pause → the host's stream stays open, its
  renewal works, one case; the host's right value passes at once in between, also
  from the same address;
- 100 streams of one certificate that never show anything → other hosts are
  served; alert after three; the same with malformed shows, and with malformed results;
- eleven passed checks of one host from one address within a minute → the eleventh "try
  again later", nothing written, one alert; a minute later it passes;
- a copy with the current value passes ten at once and never confirms → in the same
  minute the original at another address passes and confirms, and the copy is refused;
  the same behind one address, and from 30 addresses spread over the minute → the alert
  (D11);
- 10,000 checks dropped after the query → no write to the host's row, one alert, and the
  original at another address passes meanwhile;
- nothing but the query and the issue is sent before the confirmation; a status
  sent right after the result is handled after the commit;
- `stored` false: served, renewal declined with the stream left open, alert stays
  after recovery;
- no value in logs, audit entries, errors or debug output.

*Controller, cases:* accept a value, `missing`, a hash from no entry; the holder's
show and result under way at that moment → no case for the accepted machine, the
other one refused; lost answer afterwards; undo; `missing` shown longer ago than
15 minutes → not accepted; an old copy right after `missing` was accepted →
refused; certificate entries → never accepted, singly or in bulk; a shown counter
of 2^62 accepted → the next counter is an ordinary one; nine made-up values, then
the original → accepted by its hash; a copy that kept the accepted value and shows
it first → it is served, the original has a new case, and a new certificate then
locks the copy out; after accepting → status unknown and not compliant until the
first status on a new stream, whatever the old one still sends; a case of a host whose
audit period the copy has used up → the view and the answer show ENFORCE and the
notice; "copy" that would settle a certificate → only with a confirmation; its certificate refused within an
hour → no case, no alert; after an hour, and again after months → one alert, which
stays; closed, refused again an hour later → a new one; settling undone → the next
refusal opens a case; after an enrollment, with or without an open case → the old
certificate opens a new one; bulk: each reason for leaving a case out, and a
holder that passes a check while the command runs; 1,000 cases of which one has
two machines → one shared alert and one of its own.

*Controller, streams:* re-enrollment, decommissioning and a new stream on another
instance → the old stream can neither renew nor receive a ruleset at once, and is
closed within 10 s, also when the notification is lost; renewal with a revoked
certificate, another host ID, an unconfirmed value; a ruleset signed for an
earlier host ID → never sent; same generation and other digest, no digest, higher
generation → not compliant, alert.

*Controller, restore:* a database set back by hand → D17 step by step, with and
without the log, with single hosts, a host with a copy, and a copy that matches
the backup; an emergency block added after the backup → nothing is compiled
before the confirmation; the same backup restored twice → every generation is
higher than all before; a backup taken after an earlier recovery, with its
confirmation and raised generations in it → both are gone after the start in
maintenance mode, and it can be neither raised nor ended without a new
confirmation; step 3 by hand → an old certificate of a host that has renewed is
refused; maintenance mode survives an ordinary restart, with its records, and holds
for a second instance; a second instance that is already running, with open streams,
when the mode begins → from then on it enrolls, renews, checks, compiles, sends and
deploys nothing, and within 10 s its ports and streams are closed; the mode ended →
it opens them again; an instance left running on the restored database, then the same
backup restored again → what it issued is refused, and every generation is higher
than those it used.

*Agent:* a crash after each file operation of D6, D10 and D15 → one valid state;
an old `continuity` file is gone before new credentials are saved; the file is
synced before it is shown; disk full and read-only, and space again later →
result sent again; each kind of damage to `continuity`; key and certificate that
do not match; expired credentials → still connects, does not enroll, logs an error;
a crash between saving the credentials and deleting `enroll-key.pem`, then "new
certificate" → the new certificate has another public key; renewed
credentials refused before the query → old ones tried; refused after it,
`RETRY_LATER`, or a TLS failure → not; `credentials.new.pem` renamed at the query
and not before; renewal declined → waits, stream stays open; refused: no change of
rules, failsafe neither entered nor left, a retry about every 60 s; failsafe left
at `ContinuityIssue` and not before; the failsafe timer starts again after a
handshake with the real controller, also if that then rejects the agent's expired
certificate, and not after one with a wrong certificate; a first message other than
the query; a malformed issue.

*Fuzzing:* the parser of `continuity`, and that of the controller's messages.

*In virtual machines:* clone, snapshot rollback with and without memory, and
restore before and after a renewal, on at least one hypervisor.

## Open items

- **O1.** The command that reads the controller's log back in, and the one that
  accepts many hosts at once (D13, D17). They are required before a large rollout
  (U8). What counts as large is not decided.
- **O2.** How the controller's own log leaves the machine, and how it is
  protected against changes (D17).
- **O3.** The replication of a highly available database (ARCHITECTURE.md, Open
  Question 15).
- **O4.** The libraries for TLS and PostgreSQL. The agent's certificate request and
  its check of the certificate need no further one (ADR 0007, D11).
- **O5.** The form of the administrator's commands. ARCHITECTURE.md §21.2 lists
  the endpoints.

## Not verified

1. I have run nothing. The session's model check covers D9 and D10, with the
   limits given in D10. The rest was worked out by hand.
2. The session tried that the error of a failed handshake carries an expired
   certificate (D3), with `crypto/tls` alone. Not tried: a forged expired
   certificate that names our CA (the test client did not send the self-signed
   ones), the check of its signature, and closing connections as "Load and limits"
   says. For these I read the sources only.
3. The times and loads ("within seconds", "milliseconds", 4,000 commits).
4. What each hypervisor copies along with a virtual TPM.
5. That a snapshot with memory, resumed twice, behaves as D14 says. I expect both
   machines to lose the stream and to open a new one.

## Sources

Read by me through a tool that answers questions about a page, so I saw excerpts
and not whole documents.

- [G1] Go 1.27.5, `src/crypto/tls/handshake_server_tls13.go`,
  https://raw.githubusercontent.com/golang/go/go1.27.5/src/crypto/tls/handshake_server_tls13.go:
  `readClientCertificate` calls `processCertsFromClient`, then
  `VerifyConnection`, then checks the client's signature.
- [G2] Go 1.27.5, `src/crypto/tls/handshake_server.go`,
  https://raw.githubusercontent.com/golang/go/go1.27.5/src/crypto/tls/handshake_server.go:
  `processCertsFromClient` verifies the chain against `ClientCAs` with the usage
  client authentication, answers an expired certificate with an alert, and returns
  a `CertificateVerificationError` with the certificates in
  `UnverifiedCertificates` and the cause in `Err`.
- [G3] Go 1.27.5, `src/crypto/x509/verify.go`,
  https://raw.githubusercontent.com/golang/go/go1.27.5/src/crypto/x509/verify.go:
  `Verify` calls `isValid` for the certificate, which returns `Expired`, before
  `buildChains`.
- [T3] RFC 8446, section 2, https://www.rfc-editor.org/rfc/rfc8446.txt, Figure 1:
  the server's Finished message comes before the client's certificate.
- PostgreSQL, https://www.postgresql.org/docs/current/wal-async-commit.html and
  https://www.postgresql.org/docs/current/explicit-locking.html: a synchronous
  commit is on permanent storage before it is reported; `FOR UPDATE` waits and
  then returns the updated row; locks should always be taken in one order.
- [R1] RFC 9700, section 4.14.2, https://www.rfc-editor.org/rfc/rfc9700.txt: with
  refresh token rotation, a second user shows an invalidated token. The server
  "cannot determine which party submitted the invalid refresh token" and revokes
  the active one.
- [W1] Web Authentication Level 3, section 6.1.1,
  https://www.w3.org/TR/webauthn-3/: a counter that does not rise may mean a
  cloned authenticator, a malfunction, or requests handled out of order, and does
  not say which of the two was the clone.
- [T1] Teleport, Bound Keypair Joining, Concepts,
  https://goteleport.com/docs/reference/machine-workload-identity/bound-keypair/concepts.md:
  the join state document, its sequence number, and the lock on an outdated one,
  which stops both the original and the copy.
- [T2] Teleport, Bound Keypair Joining, Admin Guide,
  https://goteleport.com/docs/reference/machine-workload-identity/bound-keypair/admin-guide.md:
  removing a lock, and the advice to set tokens to `insecure` for the first join
  after a cluster restore.
- [Q1] QEMU, Virtual Machine Generation ID,
  https://www.qemu.org/docs/master/specs/vmgenid.html.
- [L1] Linux v5.15, `drivers/virt/Kconfig`: has no option for it.
