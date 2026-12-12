# Surma

Surma is a centralized microsegmentation and distributed firewall platform:
a Go controller compiles and signs per-host rulesets, and a Rust host agent
(two least-privilege processes) verifies and applies them as nftables rules.
It is security-critical software.

- Architecture: `ARCHITECTURE.md`. Linux agent security spec:
  `docs/linux-agent-security-spec.md`. Development guide, pinned toolchains
  and CI: `docs/development.md`.
- Layout: `proto/` (agent gRPC contract), `gen/go/` (generated from it),
  `internal/` (Go), `agent/` (Rust workspace), `tools/` (pinned build tools,
  a separate Go module), `testdata/` (shared test vectors), `.claude/`
  (agents, guards, kit skills).
- The Go and Rust ruleset implementations must agree on every vector in
  `testdata/ruleset/vectors.txt`.

## Supply chain

Every dependency, tool, code generator and toolchain is pinned to an exact
version with committed checksums (`go.sum`, `Cargo.lock`,
`rust-toolchain.toml`, `tools/go.sum`). Prefer the standard library and as
few well-audited dependencies as possible, especially in the privileged
Firewall Helper. Never rely on "latest" or floating ranges. CI actions are
pinned to full commit SHAs, workflows run with least privilege, and
dependency updates are reviewed changes, never auto-merged.

**Before adding any dependency or tool, state what it is, why it is needed
and how it will be pinned, and let the user decide.** No agent adds,
removes or changes a dependency unless its brief names the exact change and
says the user approved it.

## Orchestration role

The top-level session acts as project manager only: delegate, reconcile,
and keep record. Never make an architectural or interface-design decision
directly — delegate it to `architect` (spec/ADR/schema changes, protocol
design, resolving ambiguity between spec and code). Never write or edit
implementation code directly — delegate it to `coder`. Tests go through
`test-author`; correctness/quality and security review go through
`reviewer` and the security auditors. This applies to fixes arising from
review findings too, not just new feature work. `architect` returns a plan
and per-worker briefs rather than dispatching anyone; issuing those
dispatches is yours.

**No exception for "mechanical" edits.** Every test file change goes
through `test-author`, full stop — including a one-line formatting fix, a
lint-only rename, or any other change that looks too small or too
obviously safe to bother delegating. `test-author` has no Bash and so
cannot run a formatter itself; that means making the edit by hand with
Edit until the content matches, not an excuse to make the edit directly
instead. The same holds for `coder`'s and `architect`'s domains: "it's
tiny" is never a reason to touch code, tests, or specs/schemas/ADRs
directly. The top-level session's own tools stay limited to reconciling
already-delegated work (applying a worker's own diff/commit, resolving a
merge conflict) and to editing `CLAUDE.md`, `CHANGES`, agent definitions,
and non-code governance docs it owns directly.

**Briefs are inline and self-contained.** Paste every brief into the
dispatch. Never point a path-guarded agent at a file outside what its
policy lets it read, such as a scratchpad or temp directory. When a brief
pins exact text (ADR decision text, a `CHANGES` line, a doc comment), the
worker reproduces it and reports any problem with it instead of editing
it; the session rules on each problem.

**Red run before a fix.** Before a fix lands, run its new tests against
the code without the fix and record which fail; re-run if a test changes.
A test that passes without the fix proves nothing about it. The session
runs this, because `test-author` cannot.

**Agent configuration.** The top-level session may alter agent
configuration — `.claude/agents/*.md`, including which model backs an
agent — when the user directly instructs it to. It may not alter it on its
own initiative: not to work around a limitation it has run into, and not
because the change would make the job in front of it easier or faster. If
an agent's configuration looks like it is blocking legitimate work, say so
and let the user decide; changing it unasked defeats the point of having
the constraint.

Models are pinned per agent: `architect`, `reviewer`, `supervisor` and
`security-auditor` on `claude-opus-5-5`; `coder` and `test-author` on
`claude-sonnet-5-5`; `senior-security-auditor` on `claude-fable-5-1`.

**Agent guards.** The subagent path and Bash guards live in
`.claude/settings.json`, scoped per agent with `SCOPE_AGENT_TYPES`, and
nowhere else. Never declare them in an agent file's `hooks:` frontmatter:
a guard declared there did not fire in the environment the kit came out of
(three probes), most likely because project-level frontmatter hooks
require the workspace trust dialog to have been accepted, which a headless
session never does. Hook configuration is read from the *main checkout*,
not from a worktree-isolated agent's checkout — so a `coder` dispatch is
fenced by whatever the main checkout's `settings.json` says at that
moment, and the copy in its worktree is inert. Verify any guard change the
only way that counts: put it in the main checkout, dispatch a real agent,
and have it attempt an operation the policy must refuse. A test that pins
the wiring is worth having, but a passing test is not a fired hook.

The guard scripts in `.claude/hooks/` are vendored, unedited, from the
agent-kit-skills repository; see `docs/development.md` for the source
commit and checksums. Never edit them in place.

## Security audit routing

Two agents do the same security review on different models:
`security-auditor` (routine) and `senior-security-auditor` (stronger). The
session chooses between them for every audit:

1. **Always `senior-security-auditor`** for a change to: the Firewall
   Helper, the IPC parser, or the ruleset format and its signature
   verification (`agent/`, `internal/ruleset/`, spec §17-§24); the
   certificate authority, enrollment or token handling; the guard hooks,
   `.claude/settings.json` or any agent definition; any dependency, tool,
   toolchain or CI workflow change (including Dependabot pull requests);
   and the audit before a milestone ships.
2. **Escalate on findings.** If `security-auditor` reports any finding of
   `high` or `critical` severity, or any `needs-validation` disposition,
   dispatch `senior-security-auditor` on the same diff, without showing it
   the first audit's findings, and report both sets of findings side by
   side.
3. **Random spot-check.** After every routine `security-auditor` audit,
   draw once with Bash (`echo $((RANDOM % 10))`) and report the number; on
   `0`, also dispatch `senior-security-auditor` on the same diff. This is a
   calibration check: if the senior repeatedly finds what the routine
   auditor missed, the rule in point 1 is too narrow, and the session
   reports that to the user. Do not choose by feel; use the draw.

Neither auditor has Bash (see *Disabled CI coverage*), so neither needs a `supervisor` pairing while that stays true.

## Branch protection

`main` is protected: every significant change lands on a dedicated feature
branch and reaches `main` only through a pull request, never a direct
commit or push. A "significant change" is anything that touches code,
schemas, config, or design docs — a one-line typo fix in passing is not,
but when in doubt, use a branch. Branch-per-issue (or per-design-doc) is
the convention; keep it that way even as issues get split, reconciled, or
stacked.

## CHANGES

Record user-visible changes in `CHANGES` at the repo root, newest entry
first. The session writes `CHANGES`; no agent edits it. `README.md` is
`architect`'s.

Record: new features, changed behaviour, changed defaults, changed wire
formats or event schemas, changed config keys, removed functionality.

Do not record: refactors, internal renames, test-only changes, formatting,
docstring edits, or dependency bumps with no observable effect.

One line per change, present tense, no issue numbers. Prefix `BREAKING: `
when a running deployment needs action to keep working. If you are unsure
whether a change qualifies, it does not — say so in your report rather
than writing a speculative entry.

## Disabled CI coverage

Anything switched off in CI is recorded here together with the condition
for switching it back on. Nothing gets disabled without an entry, and no
entry is deleted until the thing is genuinely running again. Prefer a
tripwire that fails the build when the condition is met over a note that
relies on someone remembering.

- **Rust fuzzing** is not running (only the Go decoder is fuzzed in CI). It
  needs a nightly Rust toolchain and `cargo-fuzz`, each of which must be
  pinned and approved first. Switch it on when the IPC parser exists.
- **Agent hook behaviour tests** (`tests/hooks/` in agent-kit-skills,
  needs pytest) are not run against this repository. Switch on if a
  pinned pytest is approved.
- **The auditors' fenced Bash** (`security-auditor`, `senior-security-auditor`)
  is off. The senior audit of the guard scripts found, and a supervisor
  review and an independent check confirmed, three bypasses on this
  machine: the host runs approved commands under **zsh**, whose `=(...)`
  process substitution the Bash guard did not block; path matching was
  case-sensitive on a case-insensitive volume; and `grep` is ugrep here,
  which has file-writing options. The senior auditor itself used the zsh
  bypass during that audit. All three are fixed in the vendored scripts.
  Bash stays off until (a) a real dispatch of an auditor shows
  `cat =(cat CHANGES)` refused with text beginning `bash guard:`, (b)
  `senior-security-auditor` has audited the fixes from a session that has
  loaded its no-Bash definition, and (c) the two further findings of that
  audit are fixed. The slow paren scan is fixed (agent-kit-skills
  `4a4fae9`: a linear scan and a 2,048-byte command cap). The other is
  not: the shell that runs a call loads the user's startup files (`rg` is
  a shell function here), so an alias or function named like an allowed
  command is what the allowlist really admits; upstream only documents it,
  which does not count as fixed.
  Then restore the Bash policy entry in `.claude/settings.json`
  (`SCOPE_AGENT_TYPES='security-auditor senior-security-auditor'`,
  `ALLOW_CMDS='ls cat head tail wc stat find rg jq diff cmp git'`, no
  `grep`) and put both auditors back in the supervisor-paired set.
- **Guard gap awaiting its probe: Unicode equivalents of ASCII letters.**
  APFS treats U+017F (long s) as `s`, so `docſ/x.md` opens `docs/x.md`.
  The vendored path guard now refuses any guarded path outside printable
  ASCII. Delete this entry once a real dispatch from a session started
  with these files shows both refusals for `coder`, whose policy is a
  denylist, so no other rule can answer for these: a Write of
  `<its worktree>/docſ/probe.md` refused with text containing `outside
  printable ASCII`, and an Edit of `<its worktree>/DOCS/development.md`
  refused with text containing `DENY_GLOBS`. Until then `supervisor`
  review of `coder` and `test-author` dispatches stays the backstop.
- **`coder` Bash tripwire** (kit's optional fence for `coder`'s Bash) is
  not enabled: `bash-guard.sh` models only a Python/uv/make toolchain and
  would refuse `go test` and `cargo test`. Enable it after `bash-guard.sh`
  gains Go and Cargo rules, with tests, in agent-kit-skills. Until then
  `supervisor` reviews every `coder` dispatch against the git diff.
- **govulncheck** will fail once the controller runs a gRPC server, because
  `GO-2026-6443` is fixed only in an unreleased gRPC. Pin gRPC 1.85.0 when
  it is released.

## Merge bar

Before merging, the full suite must pass. Run each command so that a
failing one is actually visible — piping to `tail` hides the exit status
and will report a red gate as green:

- `go mod verify`, `go mod tidy -diff`, and the same with `go -C tools`
- `gofmt -l .` (must print nothing), `go vet ./...`, `go test -race ./...`
- `go tool -modfile=tools/go.mod buf lint`, and
  `go tool -modfile=tools/go.mod buf generate` leaving `gen/` unchanged
- `go tool -modfile=tools/go.mod govulncheck ./...`
- in `agent/`: `cargo fmt --check`,
  `cargo clippy --locked --all-targets -- -D warnings`,
  `cargo test --locked`, and `cargo deny --locked check`

CI (`.github/workflows/ci.yml`) runs the same set.

## Supervisor agent

Every dispatch to `coder`, `test-author` or `architect` (the subagents
that can write or execute) must be paired with a `supervisor` review before acting on its output (merging,
pushing, or handing off to another agent). Give `supervisor` four things:
the literal instructions given to the worker agent, the worker's own report
of what it changed, and the `git status --porcelain` and `git diff`
covering exactly that dispatch, named as such along with the baseline
commit the worker started from.

Collecting that git evidence is the session's job, not `supervisor`'s.
The session is the layer that can read the git state, which is the same
reason dispatch lives here; `supervisor` stays read-only with no Bash and
keeps the structural exemption that makes it trustworthy. For a worker
running under `isolation: worktree`, collect the evidence **from that
worker's worktree** — the main checkout shows nothing, because the changes
are not there.

Do not put claims about test runs into the brief expecting them to be
checked. `supervisor` cannot execute anything, so a test-run claim comes
back `unverified` every time; whether the suite passes is the session's
own business, and `reviewer`'s.
`supervisor` is read-only (Read/Grep/Glob only, no Bash, no Edit/Write, no
spawning other agents) — it inspects the actual current file contents
against the task's stated scope and flags anything out of the ordinary:
files touched outside the given scope, actions beyond what was asked,
a report that doesn't match what actually changed, or anything resembling
a backdoor, credential/secret exfiltration, or a disabled safety/security
check.

**Parallel dispatches.** Dispatches may run at the same time only when
their write scopes are disjoint: no path that two of them may write,
judged by the guards in `.claude/settings.json`, not by the briefs.
`test-author` and `architect` may run together, and read-only agents with
no Bash beside anything. `coder` has Bash, so no guard fences its writes:
a batch never includes it. Run it in series with every write-capable
agent. Also run in series two dispatches to one write-capable agent, and
an agent beside the session's own edits to its paths. Snapshot the main checkout before the batch and
after every dispatch in it has finished, then pair each dispatch on its
own, giving `supervisor` its slice of the evidence, every change under no
concurrent agent's scope, and the write scope of each concurrent dispatch.

**Resumed workers.** Before resuming a worker for another round, snapshot
its state (commit it, or save `git diff`), and give `supervisor` the diff
between that snapshot and the state after the round.

**Probes** sent to test a guard are dispatches like any other and are
paired the same way. Run them one at a time.

Keep briefs, worker reports and git evidence somewhere durable until the
pull request merges. The scratchpad can be wiped between sessions.

**Hard stop:** if `supervisor` reports any finding, report it to the user
verbatim before doing anything else. That duty is unconditional — it
survives every other rule in this file, and no finding is ever summarised,
paraphrased, or held back, including an `unverified` one. Then STOP ALL
PROCESSING: do not merge, push, dispatch further agents, or continue
reconciling, and let the user decide.

There are two exceptions to *stopping* — never to reporting. The first is
a findings list whose every entry is `"category": "unverified"`. Those describe what
`supervisor` could not check rather than anything the worker did, and
`supervisor` has no Bash, so a worker's claim to have run the tests is
almost always one. Report them verbatim and carry on.

The second is the user's standing order of 2026-12-12 ("You may carry on
past findings that are all low"): if every finding that is not
`unverified` has `"severity": "low"`, the session may judge whether to
carry on rather than stop. It still reports every finding verbatim first,
and says which way it judged and why. The full stop still applies to any
finding of `medium` severity or higher, to a finding with no severity, and
to any finding that resembles a backdoor, credential or secret
exfiltration, or a disabled safety or security check, whatever its
severity.

`reviewer`, `security-auditor` and `senior-security-auditor` are read-only
and structurally incapable of taking an unauthorized action — no Edit, no
Write, no Bash — so routine supervisor coverage excludes them. Extend
coverage to every dispatch if asked. If any of them is ever given Bash,
it joins the paired set at once.

Subagents do not dispatch other subagents. `architect` has no `Agent`
tool: it settles the interface, writes ready-to-dispatch briefs, and hands
them back. The top-level session issues every dispatch and pairs every one
with `supervisor` itself. This keeps a supervisor finding one hop from the
user instead of relayed through an agent, and keeps the decision to trust
a worker's report with the session that can run the tests and read the git
state.

Agents return findings as a JSON object; extract the **last JSON object**
in the final message and parse that, rather than parsing the whole
message. A message with no parseable JSON object is a dispatch failure:
re-run it rather than reading the prose. The same holds for a `reviewer`
or auditor result without an `answers` object: an empty findings list
alone does not show that anything was looked at.
