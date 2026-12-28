# ADR 0007: The connection between agent and controller

- Status: Proposed. The user decided the direction ("User decisions"). The
  design is mine and for the user's review. The TLS library is open (D11).
- Date: 2026-12-28
- Builds on: ADR 0004 (D4, configuration grammar), ADR 0005 (two services), ADR
  0006 (enrollment, continuity check)
- Replaces: gRPC, Protocol Buffers and HTTP/2 wherever an earlier text names
  them for this connection
- Goes with: ADR 0008 (languages)

None of this exists as code. `proto/`, `gen/` and `buf` are still in the
repository and in CI, and nothing uses them to connect. Step 2 removes them.

## Context

The agent opens one long connection to the controller, over which rulesets,
status and certificates pass, and one short connection to enroll. gRPC was
planned for both. It brings remote calls, many streams per connection, header
compression and name-based routing. Surma needs about sixteen message types,
one stream and no routing. The user asked whether gRPC is needed, had a simpler
connection studied, and chose it.

## User decisions

All of 2026-12-28. The user's words are in quotation marks.

- **U1. Own protocol instead of gRPC.** Asked: "Do you approve dropping gRPC for
  our own small protocol, with HTTP proxy support and the five security
  conditions, and keeping Go for the controller?" Answer: "yes to both, drop
  gRPC and keep Go" (the other question was about a systemd unit). The request
  for approval named fixed message formats and TLS 1.3.
- **U2. At least as secure as gRPC.** Before that: "Let's look into gRPC once
  more. How secure it is? I mean, if we are to build our own protocol we have to
  make sure it is at least as secure as gRPC implementations."
- **U3. Five conditions,** as the session put them to the user:
  1. Certificates first: on the main port nothing is read before TLS has verified
     the host; only the small enrollment port accepts unknown hosts.
  2. Fixed limits on size, time, memory and connections, checked before memory is
     reserved.
  3. Each published gRPC or HTTP/2 fault that could apply to us becomes a test
     case.
  4. Continuous fuzzing on both sides, and shared test messages for both
     languages.
  5. A security audit before the release, with the comparison to gRPC as an
     explicit question.
- **U4. Proxies.** "I would like the protocol to be able to pass through HTTP
  proxies." And: "We don't need to support login with proxies. Just the
  possibility that some closed network has a restricted outside access only
  through a proxy."

Not decided: the TLS library, Ed25519 instead of ECDSA P-256 for agent keys, the
ISC licence in `agent/deny.toml`, every dependency, and whether the user's
proxies allow only port 443. **No dependency is approved by this ADR.**

## Decisions

Everything from here on is my proposal, unless it cites a U.

### D1. Framed messages over TLS 1.3 over TCP

One TCP connection carries one TLS 1.3 connection, which carries our messages one
after the other. There is no HTTP inside. Before TLS there may be one HTTP
`CONNECT` exchange with a proxy (D8).

- TLS 1.3 only, on both ports. No session tickets, no resumption, no early data,
  no certificate compression, no Encrypted Client Hello.
- The agent trusts only the pinned CA, never the system's or a library's store,
  and checks the DNS name in the server's certificate: that of `endpoint` for the
  stream, and that of `enrollment_endpoint`, if set (D8), for enrollment.
- Two ports, as before: 9443 (stream, client certificate required) and 9444
  (enrollment). Each has its own listener and its own TLS configuration.

### D2. The header

Every message begins with 8 bytes:

```
offset  size
0       1     type
1       3     zero
4       4     length of the payload, unsigned, little-endian
8       ...   payload
```

The receiver reads the 8 bytes into a fixed buffer and checks, in this order,
that bytes 1 to 3 are zero, that this type may come from this side, on this port,
at this point (D5), and that the length is within the type's limits (D4). Only
then does it reserve memory. An agent has one receive buffer for the largest
message, reserved at its start.

**Any fault closes the connection:** a failed check above, a payload that does
not have exactly its layout, or a time limit. No message explains it to the other
side; the one exception is a time limit during the check, which is answered
`RETRY_LATER` (D5). The log says which check failed, with the type and length as
numbers, never the payload. Nothing after a fault is processed, also not a valid
message that arrived with it.

To the agent every end of the connection other than `REFUSED` means "try again
later". An incomplete message is never processed, however the connection ended.

### D3. Versions

The version of the protocol is agreed by ALPN, in the TLS handshake [R7301]:

| Port | Name |
|---|---|
| stream | `surma-stream/1` |
| enrollment | `surma-enroll/1` |

- **Both sides check the result after the handshake** and close the connection if
  it is empty or not a name they offered for this port. Go's server fails the
  handshake if both sides name protocols and none is common, but accepts a client
  that names none [G1]. The check in our code is therefore necessary.
- The names of the two ports differ, so a connection to the wrong port, for
  example through a wrong forwarding rule, ends before a message is read.
- TLS authenticates the choice with the rest of the handshake, so nobody on the
  path can force an older version.
- ALPN names travel readable at the beginning of the handshake. An observer can
  see that this is Surma. I accept that: port and server name show it too.

**How a message is changed later.** The layouts of a version never change. Every
change, also a new type or a longer field, is a new version with a new name:

1. The controller is updated first and offers the old and the new version.
2. Agents offer every version they implement; the controller picks the newest
   common one.
3. The controller shows the version each host uses. It drops an old one only
   when no host uses it.

An agent whose version was dropped cannot connect. It keeps its rules and logs
the reason, and the controller shows it as disconnected. There are no optional
fields that a receiver may ignore, so nothing is lost in silence. Changes to what
is enforced still go into the ruleset with its required feature bits, which are
independent of this version.

### D4. The messages

Fixed layouts: little-endian integers at fixed places, then the variable parts,
each with its length and limit. Every value outside its range and every unused
byte that is not zero is a fault, so each message has exactly one encoding.
Booleans are 0 or 1. Text is printable ASCII with a maximum length; the sender
cuts and replaces what does not fit.

**The byte-exact layouts come in the next round,** in a new
`docs/agent-protocol.md`, with shared messages in `testdata/protocol/vectors.txt`
that both languages must read and write identically, like the ruleset's.

Enrollment port:

| Message | From | Payload at most (bytes) | Content |
|---|---|---|---|
| `ENROLL_REQUEST` | agent | 8,192 | token (32 bytes), host ID, CSR, hostname, FQDN, reported addresses, OS, kernel, nftables and agent version |
| `ENROLL_RESPONSE` | controller | 16,384 | host ID, certificate, its expiry, CA chain (at most 3) |

Both ports:

| Message | From | Payload | Content |
|---|---|---|---|
| `REFUSED` | controller | exactly 8 | the reference number of ADR 0006, D4, shown as 16 lower-case hexadecimal digits |
| `RETRY_LATER` | controller | 0 | none |

Stream port:

| Message | From | Payload at most (bytes) | Content |
|---|---|---|---|
| `CONTINUITY_QUERY` | controller | 0 | none |
| `CONTINUITY_SHOW` | agent | 48 | state, counter, value |
| `CONTINUITY_ISSUE` | controller | 40 | counter, value |
| `CONTINUITY_RESULT` | agent | 16 | counter, stored |
| `POLICY_SNAPSHOT` | controller | 863,350 | compile time (8), signature (64), ruleset (at most 863,278, ADR 0002) |
| `AGENT_STATUS` | agent | 16,384 | as `AgentStatus` in ARCHITECTURE.md §9.3; errors and drift summary bounded |
| `HEARTBEAT` | agent | 16 | time, active generation |
| `CERT_RENEWAL_REQUEST` | agent | 4,096 | CSR |
| `CERT_RENEWAL_RESPONSE` | controller | 16,384 | certificate, its expiry and chain, or "declined" with the waiting time |
| `KEEPALIVE`, `KEEPALIVE_ACK` | agent, controller | 0 | none (D6) |
| `PING`, `PONG` | controller, agent | 16 | nonce; `PONG` also the active generation |

- `REFUSED` and `RETRY_LATER` replace the two gRPC status codes of ADR 0006, D4.
  Their meaning is unchanged. The agent parses no text from the controller.
- **The certificate's expiry is a new field, my proposal,** because the library that
  checks certificates does not give it (D11), and the agent must know when to renew.
  Too late a value would be serious: the certificate expires, and the host is locked
  out until an administrator acts. The agent therefore uses the earlier of the field
  and 30 days (the fixed lifetime, ARCHITECTURE.md §10.1) after it received the
  certificate. A repeated enrollment answer can be up to 7 days old, so with a wrong
  field at least 3 of the 10 days for renewal remain. Too early a value costs renewals, which the controller declines if
  they come within 10 minutes (ADR 0006, D16). The value is saved with the
  credentials.
- `PING` keeps its old purpose: the controller asks at a chosen moment whether a
  host is reachable, for example while a network device's change waits for its
  confirmation (ARCHITECTURE.md §16.2). It is not the keepalive.
- The controller's `Heartbeat` to the agent is gone; `KEEPALIVE_ACK` replaces it.

### D5. Who may send what, and when

**Stream port.** The controller speaks first. ADR 0006, D9 is unchanged.

| Step | Allowed | Limit |
|---|---|---|
| 1. TLS handshake, then the ALPN check | nothing of ours is read before it is complete | 10 s from accepting the connection |
| 2. Certificate looked up in the database | controller: `CONTINUITY_QUERY` or `REFUSED`. Agent: nothing | agent waits 30 s |
| 3. | agent: `CONTINUITY_SHOW` | 10 s |
| 4. | controller: `CONTINUITY_ISSUE` or `REFUSED` | agent waits 30 s |
| 5. | agent: `CONTINUITY_RESULT`, then freely | 30 s |
| 6. The result has been handled | both: everything but `CONTINUITY_SHOW`, `CONTINUITY_QUERY` and `REFUSED`; the controller may send `CONTINUITY_ISSUE` again | D6 |

- **`RETRY_LATER` is allowed at every step from 2 on.** The controller sends it if a
  show or result does not come in time, if a check has to give way to a newer one
  (D6), and before it ends a stream itself, unless it is in the middle of another
  message. It need not arrive: without it the agent does the same (D2). After any
  other fault the controller closes without a message.
- **On this port `REFUSED` comes only at steps 2 and 4.** If a host is revoked,
  decommissioned or enrolled again while its stream is open, or another machine takes
  its place, the controller ends the stream as above. The agent connects again with its
  usual backoff and is judged anew at steps 2 and 4. A refusal there has the reference
  number for its log. So there is one way to be refused, and it always follows a check.
  In between the machine gets nothing, because every action checks the stream (ADR 0006,
  D16). At any other step the agent treats `REFUSED` as a fault and closes.
- *Step 6 begins* when transaction 2 of ADR 0006, D9 is committed. If the agent
  reports `stored` false, there is no such transaction: step 6 begins once the alert
  of ADR 0006, D11 is recorded, the host gets rulesets but no certificate (ADR 0006,
  U7), and the agent may send a second `CONTINUITY_RESULT` later. A result that
  answers no open issue is a fault.
- A malformed show or result counts as one that did not come, for the alert after
  three in a row (ADR 0006, D11).

In TLS 1.3 the client finishes its side before the server has judged the client's
certificate. For the agent only `CONTINUITY_QUERY` shows that it was accepted
(spec §9). After its result the agent may send at once, and the controller leaves it
unread until step 6. Keepalives begin after step 5.

**Enrollment port.** After the handshake the agent, which has then verified the
controller, sends one `ENROLL_REQUEST` within 10 s. The controller answers with
one message within 30 s and closes. There is no second request.

**The last answer must arrive.** If a server closes a connection while bytes from
the client lie unread, TCP can discard what the server sent last. After `REFUSED` or
`ENROLL_RESPONSE`, the controller therefore ends only its sending side, discards at
most 16,384 further bytes for at most 10 s, and then closes. After `RETRY_LATER`, which
need not arrive, it closes at once.

### D6. Limits, keepalive and slow peers

**Dead connections are noticed after 45 seconds, on both sides.** The older text
said "within seconds". The agent sends `KEEPALIVE` every 15 s; the controller
answers with `KEEPALIVE_ACK`. A side that has received nothing for 45 s closes.
Every byte of ours counts, because a large ruleset can hold up an answer, but only
once TLS has decrypted and authenticated it. Bytes of an incomplete TLS record do
not count: a proxy could send them one by one to keep a dead stream alive.

*Why 45 s:* three lost keepalives in a row, not one, end a connection. A false
alarm costs a reconnection with four messages and two commits. A shorter time
gains little, because the host keeps its rules either way; what is delayed is an
urgent change, which cannot reach a dead connection however soon it is noticed.
15 s also keeps connections open through proxies and load balancers that drop
idle ones after 30 s or more. With 2,000 hosts it is about 133 small messages per
second each way. `HEARTBEAT` stays at 60 s and reports the active generation.
A host without a connection is **disconnected** at once in the controller's view,
and **unreachable** after 3 missed heartbeats (180 s), which is what raises an
alarm. So a short interruption raises none.

| Limit | Stream port | Enrollment port |
|---|---|---|
| Places for handshakes, per instance | 1,024 | 256, for a connection's whole life, the discarding after the answer included |
| Places for unfinished checks (until step 6, or until a refused connection is closed), per instance | 1,000 | does not apply |
| the same, per certificate and address | 4 (ADR 0006) | does not apply |
| Connections in all, per instance | 5,000 | 256, as above |
| Checks one host can pass from one address | 10 per minute | does not apply |
| Requests handled at the same time | 64 transactions (ADR 0006) | 16 |
| A begun message must be complete after | 30 s; `POLICY_SNAPSHOT` 120 s | 10 s |
| A write must be finished after | 30 s; `POLICY_SNAPSHOT` 120 s | 10 s |
| Messages, per connection | 600 per minute | 1 |
| Places for sending rulesets, per instance | 64 fast, 64 slow | does not apply |

"Address" means the source address, and for IPv6 its /64. Each instance counts for
itself, in memory.

**Who gives way when the places for handshakes, checks or enrollment are taken.** A
newcomer gets a place, and another connection is closed at once for it, also while its
bytes are being discarded (D5).

- *Handshakes and enrollment:* the address that holds the most loses its oldest one.
  Equal: the oldest of theirs. As long as any connection is older than a second, only
  those older ones are counted and give way. An enrollment request that is among the
  sixteen being handled does not give way.
- *Checks:* the certificate that holds the most, and of its addresses the one that
  holds the most, loses its oldest check. Equal: the oldest. A fifth check of one
  certificate from one address ends the oldest *of that address*. A check in its
  transaction does not give way.
- **A stream that has reached step 6 never gives way.** It ends for the reasons in D5
  and D6, or because a new stream of the same host has passed the check. If there are
  5,000 connections, a new one is closed at once, before TLS. A flood cannot bring this
  about: handshakes and checks have 2,024 places, and all others are streams, one per
  host. It takes more than 2,976 hosts on one instance.

*What this achieves.* The rate is that of all new connections of an instance together.

| New connections a second | Stream port | Enrollment port |
|---|---|---|
| Nobody gives way, because the places are never all taken | up to 100 | up to 4 |
| Nobody younger than a second gives way, wherever the connections come from | below 1,024 | below 240 (256 less the sixteen) |
| Also a single host with a slower handshake is safe from a flood from other addresses, if these are few | up to 900 a second, from fewer than 100 addresses | up to 200, from fewer than 30 |

Normally an honest handshake takes well under a second, so the second row covers it,
also for hosts that share an address because of NAT, a proxy, a load balancer that hides
addresses or a shared /64. With a lost packet or a slow line it can take longer.

*What it does not achieve.*

- **A handshake slower than a second** can fail once the places are taken: if its address
  holds the most of the older connections, which many hosts or an attacker behind the
  same address can bring about; if the flood comes from more addresses than in the third
  row; and, whatever the addresses, above the rates of that row, because it may then be
  one of few older than a second, or the only one. The host tries again and gets through when the
  flood is over, or with a faster attempt.
- **Above the rates of the second row,** a fast handshake too can fail if its address
  holds the most places: through many hosts or an attacker behind the same address, or
  through a flood from about as many addresses as there are places, fewer if more than
  one connection comes from the honest address. With IPv6 that is not hard: a /48 has
  65,536 /64s. A few addresses cannot do this to a single host elsewhere.

This is a flood for the network to stop. Hosts already connected keep their connections.

*Why this rule and this many places.* The session compared three rules in a simplified
model, not in code: 256 places, silent floods at a constant rate, honest hosts with
backoff. With "the most loses its oldest" alone, about 10 % of 500 hosts behind one
address got through; with "the oldest first", a single slow host failed against one
address with 100 connections a second. The rule above did well in both, but failed for a
slow host at 500 a second from 8 addresses. Four times the places move that limit to
about 1,000 a second. They cost memory only while they are taken: 1,280 places at
perhaps 50 KB are about 64 MB, my estimate. The model was not run with this number.

*Checks.* A copied certificate pushes out the original's checks from another address
only if it comes from about 1,000 addresses and opens about 1,000 checks in the time
the original needs for one.

**Rulesets: fast and slow places.**

- A send starts in a fast place. After 5 s it moves to a slow place and goes on there,
  for at most 120 s in all. If no slow place is free, or a host waits for one, the
  controller cuts the send short: it closes the connection, and the host waits for a
  slow place.
- A host whose last send did not finish within 5 s starts in a slow place, until one of
  its sends finishes within 5 s. The largest ruleset needs about 1.4 Mbit/s for that.
- Slow places are given in the order of waiting. A host keeps its turn while it is
  disconnected; until it is back, the next one goes first. In a slow place nobody is
  cut short, and whoever has had a turn waits behind all others.
- **A send that the controller cut short does not count** as one without an outcome
  (`docs/controller-recovery-design.md`). One that fails in a slow place does. So a
  host that never reads has three turns for a ruleset, and then the controller stops
  and alerts.

*What this achieves.* 64 hosts, or a proxy, that stop reading delay an urgent ruleset
for the others by about 5 s; *n* times 64 of them by up to *n* times 5 s. After that
they are in the slow places and delay fast hosts no more. To do it again, each must
first read a ruleset quickly, or meet an instance that does not know it yet, for example
after a restart.

*The price.* A slow honest host waits at most 120 s for every 64 other slow hosts, begun
ones included, then has its own 120 s: with 200 hosts that do not read, up to about 8
minutes, and with 2,000 about an hour. If it is not connected when its turn comes, it
gets the first place that is free once it is back. Until then it keeps its old rules, so
the controller SHALL show which hosts wait for a slow place, and since when. **After 15
minutes it raises an alert,** one for all such hosts with their number. That is longer
than about 8 minutes, so 200 stalled hosts alone do not raise it for the others, and
short enough for an operator to act while an urgent rule is still urgent.

- **Rates.** A passed check costs two commits and an audit entry. Above ten a minute
  for one host and address the controller answers a right show with `RETRY_LATER`,
  writes nothing and raises one alert for the host. The address is part of the count so
  that a copy at another address uses up only its own ten (F22). With the current value
  and about 30 addresses, by my estimate, a copy can still keep the original out in
  another way (ADR 0006, Threats). Refused shows above ten a minute cost one read (ADR
  0006).
- *No rate for new connections,* because it would hit hosts behind one address. Each
  costs a handshake, and with a valid certificate the reads before the query. A check
  that ends without a show writes nothing, except once the certificate's first use, and
  the alert after three in a row (ADR 0006, D3 and D11). One that ends without a result
  has passed and is under the limit of ten. An enrollment request costs one transaction.
  Sixteen at a time is my limit, so that clients without a certificate cannot occupy the
  database; further requests wait, and can give way.
- The 600 messages count per connection, so a host that reconnects as often as it may
  can send ten times as many from one address.
- One connection has at most one message being written and one `KEEPALIVE_ACK`
  waiting. If keepalives arrive faster, there is still one answer.
- **A new ruleset does not queue.** While one is being sent, the controller
  remembers only that there is a newer one and reads it from the database when
  it can be sent. A waiting host costs no memory for a ruleset. 128 of the largest
  are about 110 MB.
- After a write that hit its time limit the connection is closed: the state of
  Go's TLS connection is then not usable [G1].
- 863,350 bytes in 120 s need about 58 kbit/s. A slower host gets no ruleset of
  the largest size, and the controller shows a failed delivery.
- **A panic in the code for one connection** ends that connection, is logged and
  raises an alert. Go stops the whole program unless the panic is recovered in the
  goroutine where it happens. Every goroutine started for a connection SHALL therefore
  begin with a recover, and every lock taken there SHALL be released by `defer`. What
  remains cannot be recovered in Go and stops the controller: two goroutines writing
  one map, memory exhausted. Against these stand the race tests and the limits above.
- An error while accepting a connection never ends the accepting loop.

**2,000 hosts at once,** after a controller restart. An agent waits a random time
between 0 and *B* before each attempt; *B* starts at 2 s, doubles to at most
`reconnect_max_backoff` (60 s), and starts again at 2 s once a connection has
lasted 60 s, or when a link or route changes, so that a host whose network has just
come up connects soon. A host whose clock was wrong, so that it refused the
controller's certificate, connects at the latest about a minute after the clock has
been set. After a refusal it waits about 60 s (ADR 0006, D4). Some
connections give way to others, and these come again. I expect all to be back within
about two minutes. This is an estimate and must be measured.

### D7. The agent's side

- One thread, non-blocking sockets in the loop that already serves the helper, so
  no asynchronous runtime is needed. Connecting must not block, or the loop would
  miss the helper's heartbeat (spec §41). The agent gives up after 10 s for the TCP
  connection, 20 s for the proxy's answer and 10 s for the TLS handshake.
- **The agent resolves no names.** Without a proxy it connects to the literal
  `addresses` of `surma.conf`, starting at a random one and taking the next after
  each failure. `endpoint` is only the name in the certificate. This settles ADR
  0005, O7 as D6 there recommended.
- `endpoint` is a DNS name: 1 to 253 characters, labels of 1 to 63 characters
  from `a-z`, `0-9` and `-`, no hyphen at either end of a label, no dot at the
  end, and the last label not only digits. Anything else is a fault in
  `agent.conf`. The rule is strict because the name goes into the request to a
  proxy.

### D8. HTTP proxies

**The setting.** Two optional keys in `surma.conf`, section `[controller]`:

```
proxy_address = 10.0.0.8
proxy_port    = 3128
```

- Without them there is no proxy, which is the default. With only one of them the
  file is faulty, and neither service starts, as with any fault in it.
- `proxy_address` is one address with the rules of `addresses` in ADR 0004, D4,
  and `proxy_port` has those of a port. Environment variables such as
  `https_proxy` are ignored.
- They are in `surma.conf` because both services need them: the agent to connect,
  the helper for its rules (below).
- *One proxy only.* A proxy that must not fail needs one address for the pair.
- *An address, not a name.* A name would need DNS in the agent: a resolver, access
  to files in `/run`, more system calls, and the DNS servers in
  `IPAddressAllow=`. Above all the helper could not use it: it has no network and
  starts before the network does, so it could not build its rule.

**What is sent.** The agent connects to the proxy and sends exactly this, with
the name from `endpoint` and the port it wants:

```
CONNECT surma.example.com:9443 HTTP/1.1\r\n
Host: surma.example.com:9443\r\n
\r\n
```

The proxy resolves the name, and its administrator can allow just that name.
`addresses` stays required but is not used while a proxy is set.

**What is accepted.** The answer is untrusted input that arrives before TLS. The
parser is our own and small:

1. At most 8,192 bytes, at most 20 s, read into a fixed buffer.
2. The first line is `HTTP/1.0` or `HTTP/1.1`, one space, three digits, then
   either the end of the line or a space and any text.
3. Lines end with CR LF. A CR or LF by itself, and every other control character
   except TAB, is a fault. Header lines are not interpreted.
4. The first empty line ends the answer. Nothing may follow it: the controller
   does not speak before the agent does.
5. A status from 200 to 299 is success [R9110]. Everything else is a failure, 1xx
   included: the request asks for no interim answer, and waiting for a second one
   would complicate the parser. No redirect is followed, and no body is read.

For 407 the log says that the proxy wants a login, which Surma does not support
(U4). Otherwise it gives the number. No text from the proxy is logged. Then TLS
runs through the tunnel exactly as without a proxy, with the same checks of the
certificate. **The proxy is therefore no more trusted than the network:** it can
delay, count and cut, and it sees the controller's name and the amount of data.

**No fallback.** If the proxy fails, the agent tries it again with the usual
backoff. It never connects directly instead. In a closed network that would fail
anyway; elsewhere it would hide a fault and use a way that the administrator did
not allow. The same holds the other way round.

**The helper's rules.** With a proxy, the self-preservation rules (spec §25) name
the proxy's address and port **instead of** the controller's: one rule in `output`
for the Network Agent's user and one in `input` for the replies. That is fewer
rules than before, so the bound of a batch (ADR 0002, U2) still holds. The
drop-in with `IPAddressAllow=` names the proxy's address too (#55).

**The drop-in must be written before the first start, and again after every change** of
the proxy or an address. Without it `IPAddressDeny=any` keeps the agent from the
controller. Starting or restarting the services renews the helper's rules and the
agent's configuration, but not the drop-in. #55 SHALL therefore provide one command that
writes the drop-in from `surma.conf`, has systemd read it, and starts or restarts
`surma.target`. It is the documented way for the first start too, also where the files
were in place before the package. The drop-in stays over a reboot. If `surma.conf` is
faulty, the command changes nothing and says so (O5).

*A gap in the helper.* The table's marker does not record the addresses (spec §42).
After a restart the old self-preservation rules stay until the saved ruleset has been
loaded again. If that is refused, and the policy drops the agent's traffic to the new
address, the host stays cut off, and no new ruleset can reach it. The agent SHALL log
this case (spec §42, Changed addresses, which also has the recovery). A real remedy
changes the helper (O6).

**What this opens.** A hijacked Network Agent can then reach through the proxy
whatever the proxy allows, and `IPAddressAllow=` no longer confines it to the
controller. That setting knows addresses but no ports, so it can also reach other
services on the proxy's machine, unless the host's policy forbids it. Surma cannot
prevent this. The documentation SHALL tell the proxy's administrator to allow Surma's
hosts only the controller's names and ports, and to leave no other port of the proxy's
machine open to them.

**Proxies that open TLS cannot work.** Such a proxy shows a certificate of its
own, which does not come from the pinned CA, and it could not pass on the agent's
certificate. The agent refuses the connection. The administrator has to exempt
the controller's names.

**Proxies that allow only port 443.** RFC 9110 advises proxies to limit `CONNECT`
to known ports [R9110], and Squid's suggested configuration allows only 443 [SQ].
So this will be common. It works without a change to the protocol:

- `stream_port` and `enrollment_port` are both set to 443, which the grammar
  already allows;
- the controller has a second address and name for enrollment, also on 443;
- a new optional key in `agent.conf`, `[controller] enrollment_endpoint`, names
  it. It has the rules of `endpoint`, which is its default, and is used for
  enrollment only: in the request to the proxy and as the name in the
  certificate.

The two listeners stay separate, so condition 1 holds as before. The cost is one
key, one more address and one more name in the controller's certificate. The key
serves hosts with a proxy; without one, both ports still use `addresses`, and with
equal ports one of the two connections then fails at the ALPN check (D3).

*Rejected:* one listener for both, told apart by the ALPN name. A mistake in that
choice would let a client without a certificate reach the stream's code, which is
why there are two ports (ARCHITECTURE.md §9.1).

### D9. Source addresses behind a proxy

The controller sees the proxy's address, and nothing reliable tells it the host's.
What relies on the address:

| What | Behind a proxy |
|---|---|
| Enrollment: the source address is one of the host's (ARCHITECTURE.md §10.2, step 4) | cannot be checked. **The exception belongs to the token, not to the proxy:** a token created with `--via-proxy`, which must name its host, is accepted only from an address in the controller's list of **proxy source addresses** (empty by default), and there without the check. **From a listed address no other token is accepted,** also where the check of addresses is switched off (ARCHITECTURE.md §8.4). An *unlisted* proxy looks like any other address: with the check, only a token for the proxy's own machine works through it; without the check, one that names its host works, as behind NAT. The proxy's machine itself, if it is a host of Surma's, needs a `--via-proxy` token too |
| Optional source range of a token | must contain the proxy. It can limit the token to one of several proxies |
| Who gives way (D6) | hosts behind one proxy count as one address. That matters only while the places are taken. Then their handshakes that take longer than a second are the first to give way, and from 1,024 new connections a second in all (enrollment port: 240) fast ones too. A client there, or many other addresses together, can bring this about, but not in this way end the connections they have. The proxy itself can always cut every connection |
| Counting unknown tokens per address (ADR 0006, D5) | counts the proxy as one |
| Unfinished checks per certificate and address (ADR 0006) | a copy behind the *same* proxy as the original shares its four places. By opening connections without pause it can push out the original's checks and so keep it from connecting. With an old value it cannot end a stream the original has. The alert after three unfinished checks in a row shows it. Each instance counts for itself and in memory, so with several instances it comes later, and a restart begins the count again (ADR 0006, D11). Remedy: a new certificate, which makes the copy's worthless |
| Passed checks per host and address (D6) | a copy with the *current* value behind the same proxy can use up the original's ten a minute, with an alert. It could also take the host's place outright (ADR 0006, Threats) |
| Audit entries, alerts and cases | show the proxy. An administrator can then not tell a host from its copy by the address, if both use one proxy |
| Host identity, and which value is right | do not use the address |

The list of proxies thus makes a leaked token of a host that connects directly worth no
more than before. A leaked `--via-proxy` token can be used by anyone behind a listed
proxy, for the one host it names, until it is used or expires. This is the price for
hosts whose address cannot be seen, as with NAT (ADR 0005, U7).

The compiler's check that a network device does not block agents (ARCHITECTURE.md
§22.3) must know a host's proxy; this is open for Milestone 3 (O4).

### D10. The five conditions as requirements

| | Requirement | Proof | When |
|---|---|---|---|
| 1 | The stream port's code gets a connection only after a complete handshake with Go's own `RequireAndVerifyClientCert`, and after the ALPN check. The enrollment port has its own listener and code for one message. **One exception:** our code looks at the certificate of a *failed* handshake, to raise the alert for expired ones (ADR 0006, D3). It gets the certificate only, never the connection, which is closed whatever it finds | tests with no, a foreign, an expired, a malformed, a very large and a server certificate, and bytes sent early: our decoder is never called. `reviewer` checks that there is one place where connections are handed over, and that the exception cannot reach it | with the listeners (step 5) |
| 2 | D4 and D6 are constants in one place in each language, checked before memory is reserved | one test per limit, at it and one above; memory measured under each flood of D12 | steps 3 to 5 |
| 3 | Every row of D12 has a test with its number in the name. D12 is not complete yet: **before step 3** the whole published lists of gRPC core, gRPC-Go, Go's HTTP/2, `h2` and `tonic` are read, and every fault is either in D12 or left out with a reason | the list of all faults with row or reason; the numbers compared with the tests. Repeated before each release | before step 3; steps 3 to 5; release |
| 4 | Fuzz targets for every decoder, for the proxy's answer, for the check of a received certificate (D11) and for the state machine of D5, in Rust and in Go. Both languages pass the same `vectors.txt` | CI: at every pull request, and every night on `main`. Today's nightly job covers the Rust targets only and must be extended to Go | step 3; the state machines with steps 4 and 5 |
| 5 | `senior-security-auditor` audits both sides, and answers for each row of the next table whether Surma is at least as secure | the audit's written answer | before the first release |

**Comparison with gRPC.** "Today's view" is mine and unproven until the audit.

| Attack | gRPC | Surma | Today's view |
|---|---|---|---|
| Without a certificate, on the stream port | TLS stands in front | the same TLS | equal |
| Without a certificate, on the enrollment port | HTTP/2, header compression, routing and protobuf are reached | an 8-byte header and one message of at most 8 KiB | better |
| Exhausting memory with sizes and fragments | limits exist, faults in them are found again and again (D12) | one message at a time, its size checked first | better, if D6 is right |
| Many streams, resets, pings, settings | a class of faults since 2019 | no streams, no settings, one pending answer. Opening and dropping whole connections remains (F1), and each costs the attacker a handshake too | better, if D6 is right |
| On the path to the proxy, before TLS | a proxy's answer is read by an HTTP library that many use | our own parser of at most 8 KiB | **weaker** until fuzzed and audited |
| A hostile peer with a valid certificate | HTTP/2, header compression and protobuf are open to it | sixteen fixed messages, each only at its time | better, if D6 is right |
| A hostile server towards the agent (its certificate must come from our CA) | an HTTP/2 client with header compression, and protobuf | the same fixed messages, one buffer | better |
| Getting around authorization by a name or header | happened in 2026 | no names. Rights follow from port and certificate | better |
| Changed or unknown fields | skipped in silence | the connection is closed | better |
| Secrets in logs | happened in 2024 | no payload is logged | equal; depends on our care |
| Slow or silent peers | configurable; some defaults unlimited | fixed limits | equal |
| A later change made wrongly | tools check compatibility | our own rule (D3) and the vectors | **weaker** |
| Unknown faults in the code | many users, researchers and fuzzers for years | new code that only we look at | **weaker** |
| Someone fixes a fault | maintainers publish advisories and releases | only we can, and nobody warns us | **weaker** |
| TLS itself | the same libraries to choose from | the same | equal; depends on D11 |

*What makes up for the weaker rows:* little code and few states; memory-safe
languages; conditions 3 to 5; and the ruleset's signature, which the helper
checks. **On the host, even a complete failure of this protocol installs no ruleset
that the controller did not sign for this host.** The limits of this promise:

- It does not cover a takeover of the controller itself through a fault in its side of
  the protocol. The controller holds the signing key (ARCHITECTURE.md §22.4).
- An *older* ruleset signed for this host can return in the windows of spec §56.

What such a failure can cost: updates; the host's rules, which can be read; a
bootstrap token; the host's identity towards the controller; a false
`CONTINUITY_ISSUE`, after which the real controller refuses the host until an
administrator accepts it; influence on the failsafe, where it is enabled, because a
false controller counts as contact and can also end it; the controller's availability.

One more weakness: messages wait for each other. A renewal waits while a large
ruleset is being sent, for at most 120 s. Renewal has 10 days.

### D11. Open: the agent's TLS library

The controller uses Go's `crypto/tls`. The agent would use `rustls`, which leaves
sockets to us and so fits D7, and `rustls` needs an implementation of the
cryptography. The user decides, **before the code of #37 and #41 begins** (step
4). Steps 1 to 3 do not depend on it.

Packages of the whole agent, counted by the session by resolving versions, nothing
built: today 28; with gRPC 116, or 88 without the libraries for certificate
requests and X.509.

| | Packages | For | Against | Post-quantum key exchange |
|---|---|---|---|---|
| **A1.** Own layer over pure Rust packages (`curve25519-dalek` 5.1.0, `ed25519-dalek` and `sha2`, which the agent has already; `hmac` and `chacha20poly1305`, which are new) | 39 | no C code. Three of the five packages are used already. One suite only | our own code in the place where a mistake is worst (below). `chacha20poly1305` was audited in 2020, in an older version | needs an ML-KEM package; none selected |
| **A2.** `ring` | 35 | widely used with `rustls` | compiles C and assembly with `cc`, so **the user's rule that no C code reaches the shipped agent would need an exception.** Its author calls it an experiment | none in `rustls`'s version for it |
| **A3.** `aws-lc-rs` | 39 | the default of `rustls`, maintained by a company | much more C than `ring`, also `cmake`: the same exception, and larger. Five advisories, all in 2026 | included |
| **A4.** `graviola` | 33 | no C; assembly partly proven | needs a processor feature (ADX) that no built-in Proxmox CPU type offers: **it would stop on such hosts** | included |

All of them need the ISC licence in `agent/deny.toml`, for `rustls-webpki` and
`untrusted` (A2 also for parts of `ring`). That is a decision of the user's too.

*Two views on A1, both reported here as asked:*

- **The session advises against our own layer** unless an audit supports it.
  Joining cryptographic parts is where experts make mistakes too, tests do not
  show them, and nobody else would look at this code.
- **I recommend it.** The layer computes nothing itself. It passes data between
  `rustls` and existing packages, a few hundred lines by my estimate. It is the
  only one of the four that keeps the user's rule and runs on every host. I agree
  that it must not ship without an audit of exactly this code.

*What a mistake in the layer would cost.* Someone on the network path, a proxy
included, could read or change the connection or pretend to be the controller:
take a bootstrap token and enroll in the host's place, read the host's rules,
withhold updates. That person could not install a ruleset, because its signature
is checked in the helper by other code. One example shows that it can happen:
`rustls`'s published sample of such a layer leaves out the check for an all-zero
shared secret, which RFC 8446, section 7.4.2 requires [T1].

*Keys.* ADR 0006 has ECDSA P-256 for agent keys. A1 would use **Ed25519** instead
for the agent's key and the certificates, to save one more package. Go's X.509
code supports it. ADR 0006, D1 and D2 and ARCHITECTURE.md §8.4 would then change:
an Ed25519 signature of one CSR is always the same, but the key is still what is
compared. With A2 to A4 both kinds are possible.

*Certificates in the agent.* It has to build a certificate request, and to check the
answer: the chain to the pinned CA, its host ID and its public key (ADR 0006, D6). No
further package is needed, so the counts above include this:

| | How | Holds for |
|---|---|---|
| Chain, purpose, validity now | `rustls-webpki`, with the signature check of the chosen option [W2] | A1 to A4; it comes with `rustls` |
| Host ID, public key | `rustls-webpki` gives the names of the kind URI and the key. Exactly one URI name, compared as text with `urn:uuid:` and the host ID in lower case; the key compared byte for byte | A1 to A4 |
| Expiry | cannot be read this way. Hence the field in D4 | A1 to A4 |
| Certificate request, Ed25519 | own code: every part has a fixed length, so it is a fixed pattern with the key and the signature put in | A1 to A4 |
| Certificate request, P-256 | own code: a small encoder, because the signature's length varies | A2 to A4. A1 would need one more package, not counted |

This own code falls under conditions 3 to 5: Go's `x509.ParseCertificateRequest` must
accept the requests in the shared vectors; the check of the answer has a fuzz target
and the tests of F15; the audit covers both.

*Post-quantum.* Go offers a hybrid key exchange (X25519 with ML-KEM-768) by
default since 1.24. With A3 or A4 the agent could use it at once; with A1 after
adding a package; with A2 not. It is a backlog item, not a requirement of this
ADR. D3 does not stand in its way, because TLS agrees on it by itself.

### D12. Published faults that could apply, each with its test

Read on 2026-12-28. "None" means that the feature is missing; the test then
checks what is closest to it in our protocol.

| | Published fault | Could apply as | Test |
|---|---|---|---|
| F1 | Rapid Reset, CVE-2023-44487 [A1]; a way around its fix, 2026 [A2]; MadeYouReset, CVE-2025-8671 [A3]: work is started and abandoned faster than the limits count it | connections opened and dropped | 10,000 connections for each step of D5, dropped there: before and after the handshake, after the query, after the show, and after a passed check. Never more than 64 transactions at a time and one per host, never more than 10 passed checks per host, address and minute, one alert; the 10,000 dropped after the query cause no write but the alert, and the original at another address passes meanwhile at its first attempt; memory and goroutines return to the start |
| F2 | Very small or empty frames without end: CVE-2026-84304 [A4], RUSTSEC-2026-0258 in `h2` [A5], CVE-2019-9511, -9518 [A6] | small TLS records | the largest message, one byte per record, and a flood of empty records: constant memory, closed at the time limit |
| F3 | Headers without end: CONTINUATION flood, CVE-2023-45288 [A7], RUSTSEC-2024-0332 [A5]; CVE-2019-9516 [A6] | the proxy's answer; our length field | an endless answer from a proxy: ended at 8,192 bytes. A length of 2^32-1 and one above each limit: closed, nothing reserved |
| F4 | Floods that force answers: CVE-2019-9512, -9514, -9515 [A6] | keepalives, pings | 10,000 keepalives without reading: one answer waiting; closed by the limit per minute |
| F5 | Large answers that nobody reads: CVE-2019-9517 [A6] | a host that does not read its ruleset | write limit closes; other hosts are served; no second ruleset in memory |
| F6 | Memory kept after a refusal, for a time the client chooses: GHSA-c8wq-grc8-qgrw [A8] | refused connections | 10,000 refused connections and enrollments: timers, goroutines and memory return to the start. No message lets an agent set a time in the controller |
| F7 | Authorization avoided by an unusual path, CVE-2026-33186 [A9]; unsupported rules ignored [A2]; upper-case names, GHSA-qc2q-p7wx-3px3 [A10] | types on the wrong port or at the wrong time; two encodings of one message | every type at every step of D5, from both sides, on both ports: only the allowed ones reach a handler. Every non-canonical form of every message: closed. A fault followed by a valid message in the same TLS record: the second is not processed |
| F8 | One request stops the server: CVE-2026-84445 [A11]; panic in the authorization code [A2]; CVE-2026-149818 in gRPC Python [A16], where a method name that is not valid UTF-8 causes a use after free, possibly remote code execution, and a server that takes no more calls until it is restarted, before the application authenticates anyone | one malformed message stops the controller from serving others | every message cut at every byte, and with every byte value in its text fields, the enrollment request in particular; a panic caused on purpose in each goroutine of a connection, while it holds a lock: other hosts are served and new ones accepted, one alert |
| F9 | A failed accept ends the server: RUSTSEC-2024-0376 in `tonic` [A12] | the accepting loop | each kind of error from accept and from the handshake, no free descriptors included: the next client is served |
| F10 | Secrets in logs: GHSA-xr7q-jx4m-x55m [A10]; RUSTSEC-2026-0346 in `rustls` [A13] | tokens, keys, continuity values | known values searched for in all logs, errors and debug output of a full run |
| F11 | Several key updates in one record block the connection: GO-2026-4870 [G2] | TLS on the controller | exactly this, before and after the check: closed at the time limit at the latest |
| F12 | A resumed session skips a changed configuration: GO-2026-4337 [G3] | TLS on both sides | no ticket is issued; an attempt to resume gives a full handshake with the certificate |
| F13 | Compressed certificates of 1 GiB before authentication, downgrade of the key exchange, endless loop: RUSTSEC-2026-0348, -0349, RUSTSEC-2024-0336 [A13] | TLS in the agent | the features are off; a hostile server that sends each of these: the agent closes in time and still answers the helper |
| F14 | A library's own list of CAs trusted a compromised one: gRPC for several languages, 2026 [A14] | the agent's trust | a server certificate from a CA in the system's store: refused |
| F15 | Certificate names compared loosely, GHSA-789x-2j29-32jg [A14]; faults in `rustls-webpki` [A15] | the host's identity; the controller's name | the host ID in another case or form, a second name, a wrong name, a wrong purpose, a long chain: refused |
| F16 | Proxy faults in curl: mostly credentials sent to the wrong side, and memory faults after a refusal [C1] | no login exists, and no connection is used twice | every status from 100 to 599 outside 200 to 299, bytes after the empty line, single CR and LF: failure, no text from the proxy in the log |
| F17 | none; found in the review of this ADR | silent handshakes take all places of the stream port | each flood once silent, once with a valid first TLS message and then silent. "fast" is a host with a handshake of 0.3 s, "slow" one of 4 s. At the first attempt connect: (1) at 90 connections a second from 300 addresses, a slow host at another address and one at an address of the flood; (2) at 800 a second from 300 addresses, a fast host at another address and one at an address of the flood; (3) at 800 a second from 8 addresses, a slow host at another address; (4) at 2,000 a second from 8 addresses, a fast host at another address. (5) After a restart of the controller, 500 fast hosts behind one address start together, while 512 other addresses keep two connections each and open 400 new ones a second: all are connected within two minutes. (6) Nothing is promised, and the result is recorded: a slow host at 2,000 a second from 8 addresses; 500 slow hosts behind one address at 800 a second; fast hosts at 2,000 a second from 2,000 addresses. Hosts already connected stay in every case |
| F18 | the same | one address without a token takes all enrollment places: silent, after an unknown token, or while its bytes are discarded | the same flood in each of the three phases, hosts as in F17. At the first attempt enroll: at 500 connections a second a fast host at another address; at 150 a second also a slow one at another address, and a fast one at the same address |
| F19 | the same | 64 hosts, or the hosts behind a hostile proxy, stop reading and take all places for rulesets | 64 and 200 hosts that do not read the largest ruleset: an urgent one reaches 100 others within about 5 s and 20 s, and the next ruleset reaches them without delay. A host that needs 70 s for the ruleset and starts last gets it within 5 and 10 minutes, without an alert. Those that do not read: three turns in a slow place, then an alert for each and no fourth. With 600 of them: the waiting hosts are shown, and after 15 minutes there is one alert with their number |
| F20 | the same | an incomplete TLS record sent byte by byte keeps a dead stream alive | both sides close after 45 s |
| F21 | the same | a copied certificate pushes out the original's checks | unfinished checks from 300 addresses with the original's certificate: the original, at another address, passes; behind the same address, the alert is raised |
| F22 | the same | a copy with the current value uses up the original's passed checks | the copy passes ten checks at once and never confirms. Then, in the same minute, the original at another address connects: it is not answered `RETRY_LATER`, passes and confirms at its first attempt, and the copy's next show is refused, with a case. The same with the copy behind the original's address: `RETRY_LATER` and the alerts |

Not included: faults in features Surma does not have (xDS, channelz, priorities,
settings). The table is based on lists of which I read some by title or summary only
(Sources). D10, condition 3 says what is still to be read, and when.

## Alternatives

Studied before the decision:

- **gRPC** (as planned): tested by many and with tools for changes. Two to three
  times the packages in the agent, an asynchronous runtime, and six
  advisories in 2026 for gRPC-Go alone [A10]. Not chosen (U1).
- **Protobuf in our own frames:** saves writing layouts, and has rules for
  changes. Keeps the code generators and skips unknown fields in silence. In the
  session's count it adds 6 packages to A1 and A2.
- **HTTP/1.1 with long requests, or WebSocket:** pass more proxies. They bring
  HTTP parsing, the source of many faults, to both ports. `CONNECT` gives the
  passage through proxies without that.
- **HTTP/2 or QUIC without gRPC:** keep most of the faults of D12; QUIC does not
  pass through HTTP proxies in general use.
- **SSH as the carrier:** a second system of keys beside our certificates.

## Consequences

- ADR 0006 becomes simpler: our code sees a failed handshake itself, so the layer
  around gRPC's credentials falls away; and the 10-second rule for connections
  without a stream becomes the time limit of D5.
- Two decoders of every message must be written, tested and kept. This is the
  price of U1 and of having two languages (ADR 0008).
- With `buf` and the two generators, 87 of 93 modules of the build tools go,
  according to the session's count.

## Implementation steps

The issues exist; I know their subjects, not their full text. Briefs follow per
step.

1. **Layouts** (architect): `docs/agent-protocol.md`, byte-exact, and the format of
   `testdata/protocol/vectors.txt`. It SHALL also state what `proto/` leaves open or
   says only there: the meaning of generation 0, the outcome codes
   (`docs/controller-recovery-design.md`), and the values of the enumerations.
2. **Removal** (coder and session): `proto/`, `gen/`, `buf.yaml`, `buf.gen.yaml`,
   `buf` and both generators in `tools/`, the gRPC and protobuf modules, their CI
   steps, and what names them in `README.md`, `docs/development.md`,
   `docs/controller-recovery-design.md` and `CLAUDE.md`. The entries in
   `.claude/settings.json` and in the agent definitions change only if the user orders
   it. After step 1, so that the message contents are written down elsewhere first. It
   changes dependencies and CI, so `senior-security-auditor` audits it before it merges.
3. **Codecs** in Rust and Go (coder), vectors, fuzz targets, nightly fuzzing of the
   Go targets. No new dependency. First the lists of condition 3 are read. The change to
   CI is audited before it merges, like that of step 2.
4. **Decisions on dependencies** by the user: the TLS library (D11), and the PostgreSQL
   driver of the controller, which the listeners need for every check. Each is then
   audited as a new dependency before it merges.
5. **Connection:** the configuration keys and the helper's rules for a proxy;
   enrollment (#37); the agent's connection and the proxy (#41); the controller's
   listeners (#43); the drop-in (#55). The seccomp and Landlock rules (#31, #32)
   follow from what #41 uses.
6. **Load test** with 2,000 simulated hosts, and the audit of condition 5, before
   the release.

## Test plan

- The vectors: every message, smallest and largest, in both languages; the encoded
  bytes identical.
- D12, D5's table as a state machine test, and each limit of D6.
- Version: no common version, no ALPN, the other port's name → closed. A
  controller with two versions serves both kinds of agent.
- Proxy, against a small test proxy: success; each failure of D8; answer in single
  bytes; silence; tunnel cut at each step of D5; TLS opened by the proxy → refused.
  With a proxy configured, no packet goes to the controller directly, and none to
  the proxy without one.
- Helper: rules with a proxy, IPv4 and IPv6, compared with the kernel's listing; one
  proxy key without the other → exit code 11.
- Enrollment, each with the check of addresses on and off. With a `--via-proxy` token:
  through a listed proxy → works; through an unlisted one, or directly → refused. With
  any other token through a listed proxy, also one that names its host → refused; through
  an unlisted one → refused with the check on, works with it off if the token names the
  host. `--via-proxy` without `--host` → no token.
- 5,000 connections: a new one is closed before TLS, and no stream ends. A stream whose
  host is decommissioned, whose certificate is revoked, or whose place another machine
  takes → it ends, and the next connection is refused with a reference number.
- The check: no show, no result, a malformed one of each → `RETRY_LATER` or closed as D5
  says, and an alert after three in a row; `stored` false → rulesets, no certificate, a
  second result accepted; `RETRY_LATER` at every step → the agent keeps its credentials.
- Expiry: a value in the past, one 10 years ahead → the agent renews at the latest 20
  days after it received the certificate.
- With the command of #55, the drop-in, the helper's rules and the agent agree, and the
  host connects: at the first start, with the package installed before the files and
  after them; after a changed proxy and a changed address on a running host; and after a
  reboot. With a faulty `surma.conf` → nothing is changed.
- At least one real proxy program by hand in a virtual machine. Which one, and its
  installation, is a tool for the user to approve.

## Assumptions

My judgement, not a requirement from anywhere:

- **A1.** All numbers in D4 to D8, except those taken from ADR 0002 and
  0006. None is measured. The limits of `AGENT_STATUS` and the certificate messages
  are to be confirmed when the layouts are written.
- **A2.** The names: messages, ALPN names, configuration keys, `docs/agent-protocol.md`.
- **A3.** Little-endian numbers, as in the ruleset and the IPC messages.
- **A4.** Proxies speak plain HTTP to the agent. A proxy that itself expects TLS
  is not supported.
- **A5.** The user's "login" (U4) covers every form of it, client certificates and
  addresses in a URL included.
- **A6.** One proxy for both ports, and for all controllers of a host.
- **A7.** The proxy comes with the first connection code (#41), because it changes the
  configuration and the helper's rules. The user named no milestone.
- **A8.** Controllers are updated before agents (D3).
- **A9.** The controller's list of proxy source addresses and the token's `--via-proxy`.
  The first version had the list only, and would have let every leaked token be used
  through a listed proxy. Switching the check off for everyone would be weaker still.
- **A10.** That any 2xx status counts as success, and a missing reason text is accepted.
- **A11.** `addresses` stays required with a proxy, so that the grammar has no
  condition and the setting is there when the proxy is removed.
- **A12.** The rule who gives way and the fast and slow places (D6), instead of a limit
  per address. That an honest handshake, through a proxy too, takes well under a second,
  also when all 1,024 places are busy, is to be measured, and so is the memory of a
  place. How often a handshake takes longer than a second, through a lost packet or a
  slow line, is not known; D6 says what such a host loses.
- **A13.** That agent certificates always live 30 days. If that becomes a setting, the
  bound on the expiry (D4) needs another source.

## Open items

- **O1.** The TLS library, Ed25519 and the ISC licence (D11).
- **O2.** Whether the user's proxies allow only port 443. D8 works either way; the
  answer decides whether a second name and address are needed from the start.
- **O3.** The byte-exact layouts (step 1).
- **O4.** How the compiler learns a host's proxy (D9), for Milestone 3.
- **O5.** The command that writes the `IPAddressAllow=` drop-in before the first start
  and after every change (D8), for #55. Its name, whether a systemd generator does the
  writing, and where the drop-in lies are decided there.
- **O6.** Whether the helper's marker should also record the addresses, ports and proxy
  its rules were built for (D8, A gap in the helper). The helper could then treat a table
  with other ones as outdated, and accept the saved ruleset again. This changes the
  marker and the helper, and does not help if the saved ruleset is refused for another
  reason. To be designed before #41, or the gap accepted by the user.

## Not verified

1. Nothing was built or run by me. Package counts are the session's.
2. That proxies pass TLS with an unknown ALPN name. One that inspects the start of
   the handshake might not.
3. Idle limits of common proxies and load balancers (D6). I found no general figure.
4. That Go's and rustls's own limits on empty records and key updates are enough
   (F2, F11). The tests will show it.
5. The time for 2,000 hosts to return, and what a handshake costs in memory and time.
6. How the agent reads its PEM files (ADR 0006, D6 and D15) without a further package. To be
   settled with #37.

## Sources

Read by me through a tool that answers questions about a page, so I saw excerpts
and not whole documents.

- [R7301] RFC 7301 (ALPN), https://www.rfc-editor.org/rfc/rfc7301.txt: a server that
  supports none of the client's names ends the handshake with the alert
  `no_application_protocol`. Names are meant to be registered with IANA. Ours are
  not, because they are used only between Surma's own programs (my choice). That TLS
  1.3 protects the choice of the name against changes is general knowledge of its
  design (RFC 8446), not read again for this ADR.
- [R9110] RFC 9110, section 9.3.6, https://www.rfc-editor.org/rfc/rfc9110.html:
  `CONNECT` names host and port, "There is no default port"; any 2xx opens the
  tunnel; proxies "SHOULD restrict its use to a limited set of known ports". RFC
  9112, sections 3.2.3 and 4, https://www.rfc-editor.org/rfc/rfc9112.html: the
  forms of the request and of the status line.
- [SQ] Squid, `src/cf.data.pre`,
  https://raw.githubusercontent.com/squid-cache/squid/master/src/cf.data.pre:
  `acl SSL_ports port 443`, `http_access deny CONNECT !SSL_ports`.
- [T1] RFC 8446, section 7.4.2, https://www.rfc-editor.org/rfc/rfc8446.txt, and
  the custom provider example of `rustls`.
- [G1] Go, `crypto/tls`, https://pkg.go.dev/crypto/tls@go1.27.5: `NextProtos`,
  `NegotiatedProtocol`, `SetWriteDeadline`.
- [G2] https://vuln.go.dev/ID/GO-2026-4870.json: fixed in Go 1.25.9 and 1.26.2.
- [G3] https://vuln.go.dev/ID/GO-2026-4337.json: fixed in Go 1.24.13 and 1.25.7.
- [A1] https://github.com/grpc/grpc-go/security/advisories/GHSA-m425-mq94-257g
- [A2] https://github.com/grpc/grpc-go/security/advisories/GHSA-hrxh-6v49-42gf
  (three faults: rules ignored, the way around Rapid Reset's fix, a panic).
- [A3] https://kb.cert.org/vuls/id/767506
- [A4] https://github.com/grpc/grpc-go/security/advisories/GHSA-vp52-pcj8-j9qc
- [A5] https://rustsec.org/packages/h2.html and
  https://rustsec.org/advisories/RUSTSEC-2026-0258.html
- [A6] https://github.com/Netflix/security-bulletins/blob/master/advisories/third-party/2019-002.md
- [A7] https://pkg.go.dev/vuln/GO-2024-2687
- [A8] https://github.com/grpc/grpc-go/security/advisories/GHSA-c8wq-grc8-qgrw
- [A9] https://github.com/grpc/grpc-go/security/advisories/GHSA-p77j-4mvh-x3m3
- [A10] https://github.com/grpc/grpc-go/security/advisories (list; for
  GHSA-qc2q-p7wx-3px3 and GHSA-xr7q-jx4m-x55m only the summary).
- [A11] https://github.com/grpc/grpc-go/security/advisories/GHSA-2v4p-qf9q-27wj
  (only servers with xDS).
- [A12] https://rustsec.org/advisories/RUSTSEC-2024-0376.html
- [A13] https://rustsec.org/packages/rustls.html
- [A14] https://github.com/grpc/grpc/security/advisories (first page; titles only).
- [A15] https://rustsec.org/packages/rustls-webpki.html
- [A16] https://github.com/grpc/grpc/security/advisories/GHSA-7cp4-9h55-9589: only the
  AsyncIO server; not synchronous servers or clients. Read by the session and by me.
- [W2] https://docs.rs/rustls-webpki/0.103.17/webpki/struct.EndEntityCert.html:
  `verify_for_usage`, `valid_uri_names`, `subject_public_key_info`; no method for the
  validity period is listed.
- [C1] https://curl.se/docs/security.html (titles only).
- Cryptography packages: https://github.com/briansmith/ring,
  https://github.com/aws/aws-lc-rs, https://github.com/ctz/graviola,
  https://github.com/rustls/rustls, and their pages on https://rustsec.org.
