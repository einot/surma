# The lock-file check of ADR 0003, D8. The fuzzing job in
# .github/workflows/ci.yml runs it, and so do developers
# (docs/development.md, Fuzzing the Rust agent, The lock file). In
# agent/fuzz/:
#
#   awk -f lock-check.awk ../Cargo.lock Cargo.lock
#
# The first file is agent/Cargo.lock, the second the fuzz workspace's.
# Exit status 0: the check passes. 1: it fails; a line beginning
# "lock check: " gives each reason. Any other status is an error of awk.
function fail(msg) { print "lock check: " msg; bad = 1 }
function flush() {
  if (blk != "") {
    if (which == "agent") { agent[blk] = 1; agentname[nm] = 1 }
    else { nb++; fb[nb] = blk; pname[nb] = nm; pver[nb] = vr }
  }
  blk = ""; nm = ""; vr = ""
}
# An entry that is not in agent/Cargo.lock may hold only the lines
# Cargo writes, each key once. A path package (path = 1) has no
# source or checksum and exactly the dependencies in deps. A
# registry package comes from crates.io, has a checksum and
# depends only on approved crates.
function entry(i, path, deps,    L, k, j, s, d, c, got, D, nd) {
  k = split(fb[i], L, "[|]")
  got = ""
  for (j = 2; j <= k; j++) {
    s = L[j]
    if (s ~ /^name = "[a-z0-9_-]+"$/) c["name"]++
    else if (s ~ /^version = "[0-9A-Za-z.+-]+"$/) c["version"]++
    else if (s == "source = \"registry+https://github.com/rust-lang/crates.io-index\"") c["source"]++
    else if (s ~ /^checksum = "[0-9a-f]+"$/ && length(s) == 77) c["checksum"]++
    else if (s == "dependencies = [") c["open"]++
    else if (s == "]") c["close"]++
    else if (s ~ /^ "[a-z0-9_-]+( [0-9][0-9A-Za-z.+-]*)?",$/) {
      d = s; sub(/^ "/, "", d); sub(/[ "].*$/, "", d)
      got = got (got == "" ? "" : " ") d
    }
    else fail(pname[i] " " pver[i] ": unexpected line: " s)
  }
  if (c["name"] != 1 || c["version"] != 1) fail(pname[i] " " pver[i] ": needs exactly one name and one version")
  if (c["open"] > 1 || c["open"] != c["close"]) fail(pname[i] " " pver[i] ": malformed dependencies")
  if (path) {
    if (c["source"] > 0 || c["checksum"] > 0) fail(pname[i] ": must be a path package, without source or checksum")
    if (got != deps) fail(pname[i] ": dependencies are [" got "], expected [" deps "]")
  } else {
    if (c["source"] != 1 || c["checksum"] != 1) fail(pname[i] " " pver[i] ": needs one crates.io source and one checksum")
    nd = split(got, D, " ")
    for (j = 1; j <= nd; j++) if (!(D[j] in approvedname)) fail(pname[i] " " pver[i] ": depends on " D[j] ", which is not approved for fuzzing")
  }
}
FNR == 1 { flush(); which = (FILENAME == ARGV[1]) ? "agent" : "fuzz"; inpre = 1 }
/[|]/ { fail(FILENAME ":" FNR ": contains |"); next }
/^\[/ && $0 != "[[package]]" { fail(FILENAME ":" FNR ": unexpected section " $0); next }
$0 == "[[package]]" { flush(); inpre = 0; blk = $0; next }
inpre { pre[which] = pre[which] $0 "\n"; next }
$0 == "" { flush(); next }
blk == "" { fail(FILENAME ":" FNR ": not inside a [[package]] entry: " $0); next }
{
  blk = blk "|" $0
  if ($0 ~ /^name = "/) { nm = $0; sub(/^name = "/, "", nm); sub(/"$/, "", nm) }
  if ($0 ~ /^version = "/) { vr = $0; sub(/^version = "/, "", vr); sub(/"$/, "", vr) }
}
END {
  flush()
  split("arbitrary 1.5.0,cc 1.12.0,find-msvc-tools 0.1.16,jobserver 0.1.32,libc 0.2.189,libfuzzer-sys 0.4.13,shlex 2.0.1", A, ",")
  for (j in A) { approved[A[j]] = 1; split(A[j], P, " "); approvedname[P[1]] = 1 }
  if (pre["agent"] != pre["fuzz"]) fail("the header before the first [[package]] differs from agent/Cargo.lock")
  for (i = 1; i <= nb; i++) {
    id = pname[i] " " pver[i]
    if (seen[pname[i]]++) fail("more than one entry named " pname[i])
    if (pname[i] in agentname) {
      if (fb[i] in agent) shared++
      else fail(id ": differs from every entry of agent/Cargo.lock, which also has " pname[i])
    }
    else if (id == "surma-fuzz 0.1.0") { own++; entry(i, 1, "libfuzzer-sys surma-fuzz-harness") }
    else if (id == "surma-fuzz-harness 0.1.0") { own++; entry(i, 1, "surma-agent-core surma-ipc surma-nft surma-ruleset") }
    else if (id in approved) { print "approved for fuzzing: " id; entry(i, 0, "") }
    else fail(id ": not in agent/Cargo.lock and not approved for fuzzing")
  }
  if (own != 2) fail("needs exactly one surma-fuzz 0.1.0 and one surma-fuzz-harness 0.1.0")
  if (!bad) print "lock check: pass, " shared " entries identical to agent/Cargo.lock"
  exit bad
}
