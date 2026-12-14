package ruleset

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/netip"
	"strings"
	"testing"
)

// testKey is a fixed signing key used only for test vectors.
func testKey() ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("surma ruleset test key 1"))
	return ed25519.NewKeyFromSeed(seed[:])
}

const testKeyID = 1

var testHostID = [16]byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}

// pfx builds a Prefix without masking host bits, so tests can build invalid
// prefixes too.
func pfx(s string) Prefix {
	p := netip.MustParsePrefix(s)
	out := Prefix{Len: uint8(p.Bits())}
	if p.Addr().Is4() {
		out.Family = FamilyIPv4
		a := p.Addr().As4()
		copy(out.Addr[:], a[:])
	} else {
		out.Family = FamilyIPv6
		out.Addr = p.Addr().As16()
	}
	return out
}

func ports(first, last uint16) PortRange { return PortRange{First: first, Last: last} }

func setMatch(id uint16) Match     { return Match{Kind: MatchSet, SetID: id} }
func prefixMatch(s string) Match   { return Match{Kind: MatchPrefix, Prefix: pfx(s)} }
func ruleID(s string) (id [8]byte) { hex.Decode(id[:], []byte(s)); return id }

func icmpTypes(types ...uint8) (b [32]byte) {
	for _, t := range types {
		b[t/8] |= 1 << (t % 8)
	}
	return b
}

func minimalRuleset() *Ruleset {
	return &Ruleset{
		Header: Header{
			FormatVersion: FormatVersion,
			HostID:        testHostID,
			Generation:    42,
			Mode:          ModeEnforce,
			SigningKeyID:  testKeyID,
		},
		Sets:     []SetDecl{{ID: 0, Family: FamilyIPv4, Name: "p_mgmt_hosts_v4"}},
		Elements: []SetElement{{SetID: 0, Prefix: pfx("10.46.10.0/24")}},
		Rules: []Rule{{
			Index:     0,
			RuleID:    ruleID("6f1c2a9e0b7d4e11"),
			Label:     "mgmt-ssh",
			Layer:     LayerPlatform,
			Direction: DirectionInbound,
			Action:    ActionAccept,
			Protocol:  ProtocolTCP,
			Src:       setMatch(0),
			SrcPorts:  AnyPort,
			DstPorts:  ports(22, 22),
		}},
	}
}

// referenceRuleset follows the example in ARCHITECTURE.md §13.1 and uses
// every record type, family, action and match kind.
func referenceRuleset() *Ruleset {
	r := &Ruleset{
		Header: Header{
			FormatVersion: FormatVersion,
			HostID:        testHostID,
			Generation:    42,
			Mode:          ModeEnforce,
			SigningKeyID:  testKeyID,
		},
		Sets: []SetDecl{
			{ID: 0, Family: FamilyIPv4, Name: "p_mgmt_hosts_v4"},
			{ID: 1, Family: FamilyIPv6, Name: "p_mgmt_hosts_v6"},
			{ID: 2, Family: FamilyIPv4, Name: "p_zabbix_servers_v4"},
			{ID: 3, Family: FamilyIPv4, Name: "t_rc_nfs_servers_v4"},
			{ID: 4, Family: FamilyIPv4, Name: "m_load_balancers_v4"},
		},
		Elements: []SetElement{
			{SetID: 0, Prefix: pfx("10.46.10.0/24")},
			{SetID: 1, Prefix: pfx("2001:db8:46:10::/64")},
			{SetID: 2, Prefix: pfx("10.46.10.50/32")},
			{SetID: 2, Prefix: pfx("10.46.10.51/32")},
			{SetID: 3, Prefix: pfx("10.46.40.10/32")},
			{SetID: 3, Prefix: pfx("10.46.40.11/32")},
			{SetID: 4, Prefix: pfx("10.46.20.10/32")},
			{SetID: 4, Prefix: pfx("10.46.20.11/32")},
		},
	}
	add := func(id, label string, l Layer, d Direction, a Action, p Protocol, src, dst Match, sp, dp PortRange, icmp [32]byte) {
		r.Rules = append(r.Rules, Rule{
			Index: uint32(len(r.Rules)), RuleID: ruleID(id), Label: label,
			Layer: l, Direction: d, Action: a, Protocol: p,
			Src: src, Dst: dst, SrcPorts: sp, DstPorts: dp, ICMPTypes: icmp,
		})
	}
	var none [32]byte
	in, out := DirectionInbound, DirectionOutbound
	any := Match{}
	add("6f1c2a9e0b7d4e11", "mgmt-ssh", LayerPlatform, in, ActionAccept, ProtocolTCP, setMatch(0), any, AnyPort, ports(22, 22), none)
	add("6f1c2a9e0b7d4e11", "mgmt-ssh", LayerPlatform, in, ActionAccept, ProtocolTCP, setMatch(1), any, AnyPort, ports(22, 22), none)
	add("90b4e2d15c3a7f08", "zabbix-agent", LayerPlatform, in, ActionAccept, ProtocolTCP, setMatch(2), any, AnyPort, ports(10050, 10050), none)
	add("4c8d0f1e2a6b9357", "zabbix-active", LayerPlatform, out, ActionAccept, ProtocolTCP, any, setMatch(2), AnyPort, ports(10051, 10051), none)
	add("e1d2c3b4a5968778", "emergency-block", LayerPlatform, in, ActionDrop, ProtocolAny, prefixMatch("192.0.2.66/32"), any, AnyPort, AnyPort, none)
	add("b2e5a8c1f0d34967", "nfs-tcp", LayerTenant, in, ActionAccept, ProtocolTCP, setMatch(3), any, AnyPort, ports(2049, 2049), none)
	add("b2e5a8c1f0d34968", "nfs-udp", LayerTenant, in, ActionAccept, ProtocolUDP, setMatch(3), any, AnyPort, ports(2049, 2049), none)
	add("0d9e3b7a61c24f85", "app-https-lb", LayerTeam, in, ActionAccept, ProtocolTCP, setMatch(4), any, AnyPort, ports(8443, 8443), none)
	add("5a4b3c2d1e0f9a8b", "mosh", LayerTeam, in, ActionAccept, ProtocolUDP, any, any, AnyPort, ports(60000, 61000), none)
	add("7e21c4f9a0b3d6e8", "ping6", LayerTeam, in, ActionAccept, ProtocolICMPv6, prefixMatch("2001:db8:46::/48"), any, AnyPort, AnyPort, icmpTypes(128))
	add("3b6f8d2e1c0a9475", "telnet", LayerTeam, in, ActionLogDrop, ProtocolTCP, any, any, AnyPort, ports(23, 23), none)
	add("c5a1e9d7b3f20864", "sctp-reject", LayerTeam, out, ActionReject, ProtocolSCTP, any, prefixMatch("198.51.100.0/24"), ports(1024, 65535), ports(25, 25), none)
	return r
}

func mustEncode(t testing.TB, r *Ruleset) []byte {
	t.Helper()
	b, err := Encode(r)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestMinimalLayout checks the encoder against a byte layout written out by
// hand from the specification, field by field.
func TestMinimalLayout(t *testing.T) {
	want := strings.Join([]string{
		// RulesetHeader
		"0100",                             // format_version 1
		"0000000000000000",                 // required_features
		"00112233445566778899aabbccddeeff", // host_id
		"2a00000000000000",                 // generation 42
		"01",                               // enforcement_mode ENFORCE
		"01",                               // signing_key_id 1
		"0100",                             // n_sets
		"01000000",                         // n_elements
		"01000000",                         // n_rules
		// SetDecl
		"0000", // set_id 0
		"04",   // family IPv4
		"705f6d676d745f686f7374735f7634" + zero(17), // "p_mgmt_hosts_v4"
		// SetElement
		"0000",                         // set_id 0
		"0418" + "0a2e0a00" + zero(12), // 10.46.10.0/24
		// RuleRecord
		"00000000",                    // index 0
		"6f1c2a9e0b7d4e11",            // rule_id
		"6d676d742d737368" + zero(16), // label "mgmt-ssh"
		"01", "01", "01", "06",        // PLATFORM, INBOUND, ACCEPT, TCP
		"02" + "0000" + zero(18), // src: SET 0
		"00" + "0000" + zero(18), // dst: ANY
		"0000ffff",               // src_ports 0-65535
		"16001600",               // dst_ports 22-22
		zero(32),                 // icmp_types
	}, "")
	got := hex.EncodeToString(mustEncode(t, minimalRuleset()))
	if got != want {
		t.Fatalf("encoding differs from specification\n got %s\nwant %s", got, want)
	}
	if n := len(got) / 2; n != HeaderSize+SetDeclSize+SetElementSize+RuleRecordSize {
		t.Fatalf("minimal ruleset is %d bytes", n)
	}
}

func zero(n int) string { return strings.Repeat("00", n) }

func TestRoundTrip(t *testing.T) {
	for name, r := range map[string]*Ruleset{"minimal": minimalRuleset(), "reference": referenceRuleset()} {
		b := mustEncode(t, r)
		got, err := Decode(b, DefaultLimits)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		again := mustEncode(t, got)
		if !bytes.Equal(b, again) {
			t.Fatalf("%s: re-encoding differs", name)
		}
	}
}

func TestSignVerify(t *testing.T) {
	key := testKey()
	keys := map[uint8]ed25519.PublicKey{testKeyID: key.Public().(ed25519.PublicKey)}
	b := mustEncode(t, minimalRuleset())
	sig := Sign(b, key)
	if err := Verify(b, sig, keys); err != nil {
		t.Fatal(err)
	}
	b[len(b)-1] ^= 1
	var e *Error
	if err := Verify(b, sig, keys); !errors.As(err, &e) || e.Code != CodeBadSignature {
		t.Fatalf("tampered ruleset: %v", err)
	}
}

// icmpListsRuleset is the minimal ruleset with its rules replaced by one
// canonical ICMP ACCEPT record per list, in order.
func icmpListsRuleset(lists ...[32]byte) *Ruleset {
	r := minimalRuleset()
	r.Rules = nil
	for i, l := range lists {
		r.Rules = append(r.Rules, Rule{
			Index:     uint32(i),
			RuleID:    ruleID("6f1c2a9e0b7d4e11"),
			Label:     "icmp",
			Layer:     LayerPlatform,
			Direction: DirectionInbound,
			Action:    ActionAccept,
			Protocol:  ProtocolICMP,
			SrcPorts:  AnyPort,
			DstPorts:  AnyPort,
			ICMPTypes: l,
		})
	}
	return r
}

func decodeCode(t *testing.T, r *Ruleset, lim Limits) string {
	t.Helper()
	_, err := Decode(mustEncode(t, r), lim)
	return resultCode(err)
}

func icmpLimit(n uint32) Limits {
	lim := DefaultLimits
	lim.MaxICMPTypes = n
	return lim
}

// TestICMPTypeLimit covers the MAX_ICMP_TYPES sum (§20, Limits).
func TestICMPTypeLimit(t *testing.T) {
	three := icmpTypes(1, 2, 3)
	lim := string(CodeLimitExceeded)

	if DefaultLimits.MaxICMPTypes != 4096 || DefaultLimits.MaxSets != 1024 ||
		DefaultLimits.MaxSetElements != 16384 || DefaultLimits.MaxRules != 4096 {
		t.Fatalf("DefaultLimits = %+v", DefaultLimits)
	}

	t.Run("at the limit", func(t *testing.T) {
		r := icmpListsRuleset(three, icmpTypes(4, 5, 6))
		if got := decodeCode(t, r, icmpLimit(6)); got != "ok" {
			t.Fatalf("at limit: %s", got)
		}
		if got := decodeCode(t, r, icmpLimit(5)); got != lim {
			t.Fatalf("one over: %s", got)
		}
	})
	t.Run("repeated list counts each time", func(t *testing.T) {
		r := icmpListsRuleset(three, three)
		if got := decodeCode(t, r, icmpLimit(6)); got != "ok" {
			t.Fatalf("limit 6: %s", got)
		}
		if got := decodeCode(t, r, icmpLimit(5)); got != lim {
			t.Fatalf("limit 5: %s", got)
		}
	})
	t.Run("log drop counts once", func(t *testing.T) {
		r := icmpListsRuleset(three)
		r.Rules[0].Action = ActionLogDrop
		if got := decodeCode(t, r, icmpLimit(3)); got != "ok" {
			t.Fatalf("limit 3: %s", got)
		}
		if got := decodeCode(t, r, icmpLimit(2)); got != lim {
			t.Fatalf("limit 2: %s", got)
		}
	})
	t.Run("one type and no type count nothing", func(t *testing.T) {
		r := icmpListsRuleset(icmpTypes(8), [32]byte{}, icmpTypes(0), icmpTypes(255), [32]byte{}, icmpTypes(8))
		r.Rules[2].Protocol = ProtocolICMPv6
		for _, n := range []uint32{0, 1} {
			if got := decodeCode(t, r, icmpLimit(n)); got != "ok" {
				t.Fatalf("limit %d: %s", n, got)
			}
		}
		two := icmpListsRuleset(icmpTypes(8, 9))
		if got := decodeCode(t, two, icmpLimit(0)); got != lim {
			t.Fatalf("two types, limit 0: %s", got)
		}
		if got := decodeCode(t, two, icmpLimit(2)); got != "ok" {
			t.Fatalf("two types, limit 2: %s", got)
		}
	})
	t.Run("first record over the limit wins", func(t *testing.T) {
		r := icmpListsRuleset(three, three, three)
		r.Rules[2].Layer = 0 // bad_layer, in a later record
		if got := decodeCode(t, r, icmpLimit(5)); got != lim {
			t.Fatalf("got %s", got)
		}
		if got := decodeCode(t, r, icmpLimit(100)); got != string(CodeBadLayer) {
			t.Fatalf("control: %s", got)
		}
	})
	t.Run("bad icmp types is checked before the limit", func(t *testing.T) {
		r := minimalRuleset() // TCP record
		r.Rules[0].ICMPTypes = three
		for _, n := range []uint32{0, 2, 100} {
			if got := decodeCode(t, r, icmpLimit(n)); got != string(CodeBadICMPTypes) {
				t.Fatalf("limit %d: %s", n, got)
			}
		}
	})
}

// TestICMPLimitCheckedBeforeSigning pins the controller's pre-signing check
// (§20, Limits): an encoded ruleset over MAX_ICMP_TYPES fails Decode with
// DefaultLimits.
func TestICMPLimitCheckedBeforeSigning(t *testing.T) {
	var all [32]byte
	for i := range all {
		all[i] = 0xff
	}
	lists := make([][32]byte, 16)
	for i := range lists {
		lists[i] = all
	}
	if got := decodeCode(t, icmpListsRuleset(lists...), DefaultLimits); got != "ok" {
		t.Fatalf("4096 types: %s", got)
	}
	lists = append(lists, icmpTypes(1, 2))
	if got := decodeCode(t, icmpListsRuleset(lists...), DefaultLimits); got != string(CodeLimitExceeded) {
		t.Fatalf("4098 types: %s", got)
	}
}

func FuzzDecode(f *testing.F) {
	for _, v := range buildVectors(f) {
		f.Add(v.ruleset)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := Decode(b, DefaultLimits)
		if err != nil {
			var e *Error
			if !errors.As(err, &e) {
				t.Fatalf("untyped error: %v", err)
			}
			return
		}
		// Every accepted ruleset has exactly one encoding.
		again, err := Encode(r)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(b, again) {
			t.Fatalf("accepted input is not canonical")
		}
	})
}
