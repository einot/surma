package ruleset

// The largest ruleset that the limits of spec §20 allow (issue #30).
//
// With -saved-ruleset-dir the test also writes the files that a later run in a
// virtual machine needs. They are signed with testKey, whose private half
// anyone can derive from this repository. They are for a test machine only and
// must NEVER be installed on a real host: a host that trusts 1.pub accepts any
// ruleset anyone cares to sign.
//
//	go test ./internal/ruleset -run '^TestLargestRuleset$' -saved-ruleset-dir /absolute/dir
//
// A relative directory is relative to internal/ruleset, not to the caller.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

var savedRulesetDir = flag.String("saved-ruleset-dir", "",
	"existing directory to write TestLargestRuleset's files into (test machines only)")

const (
	largestSets           = 1024 // MAX_SETS
	largestElementsPerSet = 16   // 1024 * 16 = MAX_SET_ELEMENTS
	largestRules          = 4096 // MAX_RULES
	largestTwoTypeRules   = 2048 // 2048 * 2 = MAX_ICMP_TYPES

	// Record sizes of §19 (RulesetHeader) and §20:
	// 46 + 1024*35 + 16384*20 + 4096*122
	// = 46 + 35840 + 327680 + 499712 = 863278.
	largestLen = 863278
	// The ruleset followed by its 64-byte signature.
	largestFileLen = 863342
)

// largestRuleset is at every limit of §20 at once. It is in AUDIT mode (§19,
// Enforcement mode), so that loading it into a virtual machine does not cut the
// connection to the machine.
func largestRuleset(generation uint64) *Ruleset {
	r := &Ruleset{
		Header: Header{
			FormatVersion: FormatVersion,
			HostID:        testHostID,
			Generation:    generation,
			Mode:          ModeAudit,
			SigningKeyID:  testKeyID,
		},
		Sets:     make([]SetDecl, 0, largestSets),
		Elements: make([]SetElement, 0, largestSets*largestElementsPerSet),
		Rules:    make([]Rule, 0, largestRules),
	}
	for s := 0; s < largestSets; s++ {
		// 31 characters: "s" and 30 digits.
		r.Sets = append(r.Sets, SetDecl{ID: uint16(s), Family: FamilyIPv6, Name: fmt.Sprintf("s%030d", s)})
		for e := 0; e < largestElementsPerSet; e++ {
			// 2001:db8:<set>::<2e>/128. The gaps keep the elements from being
			// adjacent.
			p := Prefix{Family: FamilyIPv6, Len: 128}
			p.Addr[0], p.Addr[1], p.Addr[2], p.Addr[3] = 0x20, 0x01, 0x0d, 0xb8
			binary.BigEndian.PutUint16(p.Addr[4:6], uint16(s))
			p.Addr[15] = byte(2 * e)
			r.Elements = append(r.Elements, SetElement{SetID: uint16(s), Prefix: p})
		}
	}
	for n := 0; n < largestRules; n++ {
		types := icmpTypes(128)
		if n < largestTwoTypeRules {
			types = icmpTypes(uint8(n/128), uint8(128+n%128))
		}
		var id [8]byte
		binary.BigEndian.PutUint64(id[:], uint64(n)+1)
		r.Rules = append(r.Rules, Rule{
			Index:     uint32(n),
			RuleID:    id,
			Label:     fmt.Sprintf("largest-ruleset-%07d", n), // 23 characters
			Layer:     LayerPlatform,
			Direction: DirectionInbound,
			Action:    ActionLogDrop,
			Protocol:  ProtocolICMPv6,
			Src:       setMatch(uint16(n % largestSets)),
			Dst:       setMatch(uint16((n + 1) % largestSets)),
			SrcPorts:  AnyPort,
			DstPorts:  AnyPort,
			ICMPTypes: types,
		})
	}
	return r
}

// TestLargestRuleset checks that a ruleset at every limit of §20 encodes,
// decodes and verifies (§19, Canonical encoding and signature), and that one
// more ICMP type in a list is refused.
func TestLargestRuleset(t *testing.T) {
	key := testKey()
	pub := key.Public().(ed25519.PublicKey)
	keys := map[uint8]ed25519.PublicKey{testKeyID: pub}

	type file struct {
		name string
		data []byte
	}
	var files []file
	var digests bytes.Buffer

	// signed checks a valid ruleset and records its file and digest line.
	signed := func(name string, generation uint64, b []byte) []byte {
		t.Helper()
		if _, err := Decode(b, DefaultLimits); err != nil {
			t.Fatalf("%s: Decode: %v", name, err)
		}
		sig := Sign(b, key)
		if err := Verify(b, sig, keys); err != nil {
			t.Fatalf("%s: Verify: %v", name, err)
		}
		data := append(bytes.Clone(b), sig[:]...)
		files = append(files, file{name, data})
		d := Digest(b)
		fmt.Fprintf(&digests, "%s %d %s\n", name, generation, hex.EncodeToString(d[:]))
		return data
	}

	var largest [][]byte
	for i, generation := range []uint64{7, 8} {
		name := fmt.Sprintf("ruleset-%d.bin", i+1)
		b := mustEncode(t, largestRuleset(generation))
		if len(b) != largestLen {
			t.Fatalf("%s: ruleset is %d bytes, want %d", name, len(b), largestLen)
		}
		if data := signed(name, generation, b); len(data) != largestFileLen {
			t.Fatalf("%s: file is %d bytes, want %d", name, len(data), largestFileLen)
		}
		largest = append(largest, b)
	}
	first, second := Digest(largest[0]), Digest(largest[1])
	if bytes.Equal(first[:], second[:]) {
		t.Fatal("generations 7 and 8 have the same digest")
	}

	// The lists above hold exactly MAX_ICMP_TYPES types. A third type in one
	// of the two-type lists is one too many (§20, Limits).
	over := largestRuleset(7)
	over.Rules[0].ICMPTypes = icmpTypes(0, 64, 128)
	_, err := Decode(mustEncode(t, over), DefaultLimits)
	var e *Error
	if !errors.As(err, &e) || e.Code != CodeLimitExceeded {
		t.Fatalf("one ICMP type over the limit: Decode: %v, want %s", err, CodeLimitExceeded)
	}

	// A small ruleset in AUDIT mode, with a generation below the other two.
	audit := minimalRuleset()
	audit.Header.Mode = ModeAudit
	audit.Header.Generation = 6
	signed("audit.bin", 6, mustEncode(t, audit))

	hostID := fmt.Sprintf("%x-%x-%x-%x-%x",
		testHostID[0:4], testHostID[4:6], testHostID[6:8], testHostID[8:10], testHostID[10:16])
	if want := "00112233-4455-6677-8899-aabbccddeeff"; hostID != want {
		t.Fatalf("host ID is %s, want %s", hostID, want)
	}

	if *savedRulesetDir == "" {
		return
	}
	files = append(files,
		file{"1.pub", []byte(hex.EncodeToString(pub) + "\n")},
		file{"host-id", []byte(hostID + "\n")},
		file{"digests", digests.Bytes()},
	)

	dir := *savedRulesetDir
	if info, err := os.Stat(dir); err != nil {
		t.Fatalf("-saved-ruleset-dir: %v", err)
	} else if !info.IsDir() {
		t.Fatalf("-saved-ruleset-dir: %s is not a directory", dir)
	}
	// Look for all of them first, so that a refusal writes nothing.
	for _, f := range files {
		path := filepath.Join(dir, f.name)
		if _, err := os.Lstat(path); err == nil {
			t.Fatalf("%s exists already", path)
		} else if !errors.Is(err, fs.ErrNotExist) {
			t.Fatal(err)
		}
	}
	for _, f := range files {
		out, err := os.OpenFile(filepath.Join(dir, f.name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		_, err = out.Write(f.data)
		if err := errors.Join(err, out.Close()); err != nil {
			t.Fatal(err)
		}
	}
}
