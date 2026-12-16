package ruleset

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
)

// The shared test vectors pin the format for both implementations. The Rust
// crate reads the same file and must reach the same results.
const vectorsPath = "../../testdata/ruleset/vectors.txt"

var update = flag.Bool("update", false, "rewrite testdata/ruleset/vectors.txt")

type vector struct {
	name      string
	ruleset   []byte
	signature []byte
	decode    string // "ok" or a Code
	verify    string // "ok", "bad_signature" or "unknown_key"
}

// buildVectors returns every vector. Invalid vectors each break exactly one
// rule, so the expected code does not depend on check order across records.
func buildVectors(t testing.TB) []vector {
	key := testKey()
	var vs []vector
	add := func(name string, b []byte, decode string) {
		vs = append(vs, vector{name: name, ruleset: b, signature: Sign(b, key), decode: decode, verify: "ok"})
	}
	enc := func(r *Ruleset) []byte { return mustEncode(t, r) }
	mod := func(base func() *Ruleset, f func(r *Ruleset)) []byte {
		r := base()
		f(r)
		return enc(r)
	}
	patch := func(b []byte, off int, v ...byte) []byte {
		b = bytes.Clone(b)
		copy(b[off:], v)
		return b
	}
	le16 := func(v uint16) []byte { return binary.LittleEndian.AppendUint16(nil, v) }
	le32 := func(v uint32) []byte { return binary.LittleEndian.AppendUint32(nil, v) }
	le64 := func(v uint64) []byte { return binary.LittleEndian.AppendUint64(nil, v) }
	minimal := enc(minimalRuleset())
	// Offsets in the minimal ruleset.
	const (
		setOff  = HeaderSize
		elemOff = setOff + SetDeclSize
		ruleOff = elemOff + SetElementSize
	)

	// Valid rulesets.
	add("minimal", minimal, "ok")
	add("reference", enc(referenceRuleset()), "ok")
	add("audit_mode", mod(minimalRuleset, func(r *Ruleset) { r.Header.Mode = ModeAudit; r.Header.Generation = 43 }), "ok")
	add("empty", mod(minimalRuleset, func(r *Ruleset) { r.Sets, r.Elements, r.Rules = nil, nil, nil }), "ok")
	add("adjacent_elements", mod(minimalRuleset, func(r *Ruleset) {
		r.Elements = []SetElement{{Prefix: pfx("10.46.10.0/24")}, {Prefix: pfx("10.46.11.0/24")}}
	}), "ok")
	add("max_length_names", mod(minimalRuleset, func(r *Ruleset) {
		r.Sets[0].Name = "a" + strings.Repeat("z", 30)
		r.Rules[0].Label = strings.Repeat("A", 23)
	}), "ok")

	// Header.
	add("truncated_header", minimal[:HeaderSize-1], string(CodeTruncated))
	vs[len(vs)-1].verify = string(CodeTruncated) // the key ID is in the missing bytes
	add("unsupported_format", patch(minimal, 0, le16(2)...), string(CodeUnsupportedFormat))
	add("unknown_feature", patch(minimal, 2, le64(1)...), string(CodeUnknownFeature))
	add("zero_host_id", patch(minimal, 10, make([]byte, 16)...), string(CodeBadHostID))
	add("zero_generation", patch(minimal, 26, le64(0)...), string(CodeBadGeneration))
	add("zero_mode", patch(minimal, 34, 0), string(CodeBadMode))
	add("unknown_mode", patch(minimal, 34, 3), string(CodeBadMode))
	add("too_many_rules", patch(minimal, 42, le32(DefaultLimits.MaxRules+1)...), string(CodeLimitExceeded))
	add("too_many_sets", patch(minimal, 36, le16(uint16(DefaultLimits.MaxSets+1))...), string(CodeLimitExceeded))
	add("truncated_record", minimal[:len(minimal)-1], string(CodeBadLength))
	add("trailing_byte", append(bytes.Clone(minimal), 0), string(CodeBadLength))

	// SetDecl.
	add("set_id_not_sequential", patch(minimal, setOff, le16(1)...), string(CodeBadSetID))
	add("set_family_invalid", patch(minimal, setOff+2, 5), string(CodeBadFamily))
	add("set_name_uppercase", mod(minimalRuleset, func(r *Ruleset) { r.Sets[0].Name = "P_mgmt" }), string(CodeBadName))
	add("set_name_empty", mod(minimalRuleset, func(r *Ruleset) { r.Sets[0].Name = "" }), string(CodeBadName))
	add("set_name_leading_digit", mod(minimalRuleset, func(r *Ruleset) { r.Sets[0].Name = "1mgmt" }), string(CodeBadName))
	add("set_name_no_nul", mod(minimalRuleset, func(r *Ruleset) { r.Sets[0].Name = strings.Repeat("a", 32) }), string(CodeBadName))
	add("set_name_bytes_after_nul", patch(minimal, setOff+3+20, 'x'), string(CodeBadName))
	add("set_name_duplicate", mod(minimalRuleset, func(r *Ruleset) {
		r.Sets = append(r.Sets, SetDecl{ID: 1, Family: FamilyIPv6, Name: r.Sets[0].Name})
	}), string(CodeDuplicateName))

	// SetElement.
	add("element_undeclared_set", patch(minimal, elemOff, le16(1)...), string(CodeUndeclaredSet))
	add("element_set_order", mod(minimalRuleset, func(r *Ruleset) {
		r.Sets = append(r.Sets, SetDecl{ID: 1, Family: FamilyIPv4, Name: "second"})
		r.Elements = []SetElement{{SetID: 1, Prefix: pfx("10.0.0.0/8")}, {SetID: 0, Prefix: pfx("10.46.10.0/24")}}
	}), string(CodeElementOrder))
	add("element_host_bits", mod(minimalRuleset, func(r *Ruleset) { r.Elements[0].Prefix = pfx("10.46.10.1/24") }), string(CodeBadPrefix))
	add("element_ipv4_length", patch(minimal, elemOff+3, 33), string(CodeBadPrefix))
	add("element_ipv4_high_bytes", patch(minimal, elemOff+2+2+4, 1), string(CodeBadPrefix))
	add("element_family_zero", patch(minimal, elemOff+2, 0), string(CodeBadPrefix))
	add("element_family_mismatch", mod(minimalRuleset, func(r *Ruleset) { r.Elements[0].Prefix = pfx("2001:db8::/32") }), string(CodeFamilyMismatch))
	add("element_descending", mod(minimalRuleset, func(r *Ruleset) {
		r.Elements = []SetElement{{Prefix: pfx("10.46.11.0/24")}, {Prefix: pfx("10.46.10.0/24")}}
	}), string(CodeElementOrder))
	add("element_overlap", mod(minimalRuleset, func(r *Ruleset) {
		r.Elements = []SetElement{{Prefix: pfx("10.0.0.0/8")}, {Prefix: pfx("10.46.0.0/16")}}
	}), string(CodeElementOverlap))
	add("element_same_start", mod(minimalRuleset, func(r *Ruleset) {
		r.Elements = []SetElement{{Prefix: pfx("10.46.0.0/16")}, {Prefix: pfx("10.46.0.0/24")}}
	}), string(CodeElementOverlap))
	add("element_duplicate", mod(minimalRuleset, func(r *Ruleset) {
		r.Elements = append(r.Elements, r.Elements[0])
	}), string(CodeElementOverlap))

	// RuleRecord.
	ruleMod := func(f func(rl *Rule)) []byte {
		return mod(minimalRuleset, func(r *Ruleset) { f(&r.Rules[0]) })
	}
	add("rule_index_not_sequential", ruleMod(func(rl *Rule) { rl.Index = 1 }), string(CodeBadRuleIndex))
	add("rule_layer_zero", ruleMod(func(rl *Rule) { rl.Layer = 0 }), string(CodeBadLayer))
	add("rule_layer_unknown", ruleMod(func(rl *Rule) { rl.Layer = 4 }), string(CodeBadLayer))
	add("rule_layer_order", mod(referenceRuleset, func(r *Ruleset) {
		r.Rules[len(r.Rules)-1].Layer = LayerPlatform
	}), string(CodeLayerOrder))
	add("rule_direction_unknown", ruleMod(func(rl *Rule) { rl.Direction = 3 }), string(CodeBadDirection))
	add("rule_action_unknown", ruleMod(func(rl *Rule) { rl.Action = 5 }), string(CodeBadAction))
	add("rule_protocol_unknown", ruleMod(func(rl *Rule) { rl.Protocol = 2 }), string(CodeBadProtocol))
	add("rule_label_bad_char", ruleMod(func(rl *Rule) { rl.Label = "mgmt ssh" }), string(CodeBadLabel))
	add("rule_label_no_nul", ruleMod(func(rl *Rule) { rl.Label = strings.Repeat("a", 24) }), string(CodeBadLabel))
	add("rule_match_kind_unknown", ruleMod(func(rl *Rule) { rl.Src.Kind = 3 }), string(CodeBadMatch))
	add("rule_match_any_with_set_id", ruleMod(func(rl *Rule) { rl.Dst.SetID = 1 }), string(CodeBadMatch))
	add("rule_match_any_with_prefix", ruleMod(func(rl *Rule) { rl.Dst.Prefix = pfx("10.0.0.0/8") }), string(CodeBadMatch))
	add("rule_match_set_with_prefix", ruleMod(func(rl *Rule) { rl.Src.Prefix = pfx("10.0.0.0/8") }), string(CodeBadMatch))
	add("rule_match_prefix_with_set_id", ruleMod(func(rl *Rule) { rl.Src = prefixMatch("10.0.0.0/8"); rl.Src.SetID = 1 }), string(CodeBadMatch))
	add("rule_match_bad_prefix", ruleMod(func(rl *Rule) { rl.Src = prefixMatch("10.0.0.1/8") }), string(CodeBadPrefix))
	add("rule_match_undeclared_set", ruleMod(func(rl *Rule) { rl.Src = setMatch(1) }), string(CodeUndeclaredSet))
	add("rule_family_mismatch", ruleMod(func(rl *Rule) { rl.Dst = prefixMatch("2001:db8::/32") }), string(CodeFamilyMismatch))
	add("rule_icmp_on_ipv6", ruleMod(func(rl *Rule) {
		rl.Protocol, rl.Src, rl.DstPorts = ProtocolICMP, prefixMatch("2001:db8::/32"), AnyPort
	}), string(CodeFamilyMismatch))
	add("rule_icmpv6_on_ipv4", ruleMod(func(rl *Rule) { rl.Protocol, rl.DstPorts = ProtocolICMPv6, AnyPort }), string(CodeFamilyMismatch))
	add("rule_ports_reversed", ruleMod(func(rl *Rule) { rl.DstPorts = ports(23, 22) }), string(CodeBadPorts))
	add("rule_ports_on_icmp", ruleMod(func(rl *Rule) { rl.Protocol = ProtocolICMP }), string(CodeBadPorts))
	add("rule_ports_on_any", ruleMod(func(rl *Rule) { rl.Protocol = ProtocolAny }), string(CodeBadPorts))
	add("rule_icmp_types_on_tcp", ruleMod(func(rl *Rule) { rl.ICMPTypes = icmpTypes(8) }), string(CodeBadICMPTypes))
	_ = ruleOff

	// Limits (§20). The ICMP type limit is a sum over records, checked last
	// for each record.
	add("too_many_elements", patch(minimal, 38, le32(DefaultLimits.MaxSetElements+1)...), string(CodeLimitExceeded))
	var all, all254 [32]byte
	for i := range all {
		all[i] = 0xff
	}
	all254 = all
	all254[0] = 0xfc // types 0 and 1 cleared
	lists := func(l ...[32]byte) []byte { return enc(icmpListsRuleset(l...)) }
	full16 := make([][32]byte, 16)
	for i := range full16 {
		full16[i] = all
	}
	add("icmp_types_at_limit", lists(full16...), "ok")
	single := icmpListsRuleset(append(full16[:16:16], icmpTypes(8), [32]byte{})...)
	tcp := minimalRuleset().Rules[0]
	tcp.Index = uint32(len(single.Rules))
	single.Rules = append(single.Rules, tcp)
	add("icmp_types_single_not_counted", enc(single), "ok")
	over := make([][32]byte, 0, 17)
	for i := 0; i < 15; i++ {
		over = append(over, all)
	}
	over = append(over, all254, icmpTypes(1, 2, 3))
	add("too_many_icmp_types", lists(over...), string(CodeLimitExceeded))

	// Signatures. These rulesets decode; only the signature check fails.
	withSig := func(name string, b, sig []byte, verify string) {
		vs = append(vs, vector{name: name, ruleset: b, signature: sig, decode: "ok", verify: verify})
	}
	good := Sign(minimal, key)
	flipped := bytes.Clone(good)
	flipped[0] ^= 1
	withSig("signature_flipped_bit", minimal, flipped, string(CodeBadSignature))
	withSig("signature_truncated", minimal, good[:SignatureSize-1], string(CodeBadSignature))
	tampered := mod(minimalRuleset, func(r *Ruleset) { r.Rules[0].DstPorts = ports(22, 23) })
	withSig("signature_tampered_ruleset", tampered, good, string(CodeBadSignature))
	otherKey := mod(minimalRuleset, func(r *Ruleset) { r.Header.SigningKeyID = 9 })
	withSig("signature_unknown_key", otherKey, Sign(otherKey, key), string(CodeUnknownKey))

	return vs
}

func formatVectors(vs []vector, pub ed25519.PublicKey) []byte {
	var b bytes.Buffer
	b.WriteString(`# Surma ruleset test vectors, format version 1.
# Specification: docs/linux-agent-security-spec.md §19-§20.
# Generated by: go test ./internal/ruleset -run TestVectors -update
# Do not edit by hand. The Go and Rust implementations must both pass these.
#
# limits <max_sets> <max_set_elements> <max_rules> <max_icmp_types>   limits used for decode
# key <id> <ed25519 public key>                      keys used for verify
#
# Each vector:
#   vector <name>
#   ruleset <canonical encoding, hex>
#   signature <hex>
#   digest <SHA-256("surma-ruleset-v1" || ruleset), hex>
#   decode <"ok" or rejection code>
#   verify <"ok", "truncated", "bad_signature" or "unknown_key">
#   end
#
# The key is a test key derived from a public seed. Never trust it.

`)
	fmt.Fprintf(&b, "limits %d %d %d %d\n", DefaultLimits.MaxSets, DefaultLimits.MaxSetElements, DefaultLimits.MaxRules, DefaultLimits.MaxICMPTypes)
	fmt.Fprintf(&b, "key %d %x\n", testKeyID, []byte(pub))
	for _, v := range vs {
		d := Digest(v.ruleset)
		fmt.Fprintf(&b, "\nvector %s\nruleset %x\nsignature %x\ndigest %x\ndecode %s\nverify %s\nend\n",
			v.name, v.ruleset, v.signature, d, v.decode, v.verify)
	}
	return b.Bytes()
}

// TestVectors keeps the vectors file in sync with buildVectors, then checks
// every vector in the file, as the Rust implementation does.
func TestVectors(t *testing.T) {
	pub := testKey().Public().(ed25519.PublicKey)
	generated := formatVectors(buildVectors(t), pub)
	if *update {
		if err := os.WriteFile(vectorsPath, generated, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	onDisk, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(onDisk, generated) {
		t.Fatalf("%s is out of date; run go test ./internal/ruleset -run TestVectors -update", vectorsPath)
	}

	lim, keys, vs := parseVectors(t, onDisk)
	if lim != DefaultLimits {
		t.Fatalf("vectors use limits %+v", lim)
	}
	seen := map[string]bool{}
	for _, v := range vs {
		if seen[v.name] {
			t.Fatalf("duplicate vector %s", v.name)
		}
		seen[v.name] = true
		_, err := Decode(v.ruleset, lim)
		if got := resultCode(err); got != v.decode {
			t.Errorf("%s: decode = %s, want %s", v.name, got, v.decode)
		}
		if got := resultCode(Verify(v.ruleset, v.signature, keys)); got != v.verify {
			t.Errorf("%s: verify = %s, want %s", v.name, got, v.verify)
		}
	}
}

func resultCode(err error) string {
	if err == nil {
		return "ok"
	}
	var e *Error
	if errors.As(err, &e) {
		return string(e.Code)
	}
	return "untyped: " + err.Error()
}

func parseVectors(t *testing.T, data []byte) (Limits, map[uint8]ed25519.PublicKey, []vector) {
	var lim Limits
	keys := map[uint8]ed25519.PublicKey{}
	var vs []vector
	var cur *vector
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(nil, 1<<20)
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		fail := func() { t.Fatalf("vectors line %d: %q", n, line) }
		num := func(s string) uint64 {
			v, err := strconv.ParseUint(s, 10, 32)
			if err != nil {
				fail()
			}
			return v
		}
		hx := func(s string) []byte {
			v, err := hex.DecodeString(s)
			if err != nil {
				fail()
			}
			return v
		}
		switch {
		case f[0] == "limits" && len(f) == 5:
			lim = Limits{MaxSets: uint32(num(f[1])), MaxSetElements: uint32(num(f[2])), MaxRules: uint32(num(f[3])), MaxICMPTypes: uint32(num(f[4]))}
		case f[0] == "key" && len(f) == 3:
			keys[uint8(num(f[1]))] = hx(f[2])
		case f[0] == "vector" && len(f) == 2 && cur == nil:
			cur = &vector{name: f[1]}
		case cur != nil && len(f) == 2 && f[0] == "ruleset":
			cur.ruleset = hx(f[1])
		case cur != nil && len(f) == 2 && f[0] == "signature":
			cur.signature = hx(f[1])
		case cur != nil && len(f) == 2 && f[0] == "digest":
			if d := Digest(cur.ruleset); !bytes.Equal(d[:], hx(f[1])) {
				t.Fatalf("vector %s: digest mismatch", cur.name)
			}
		case cur != nil && len(f) == 2 && f[0] == "decode":
			cur.decode = f[1]
		case cur != nil && len(f) == 2 && f[0] == "verify":
			cur.verify = f[1]
		case cur != nil && len(f) == 1 && f[0] == "end":
			vs = append(vs, *cur)
			cur = nil
		default:
			fail()
		}
	}
	if err := sc.Err(); err != nil || cur != nil {
		t.Fatalf("vectors file incomplete: %v", err)
	}
	return lim, keys, vs
}
