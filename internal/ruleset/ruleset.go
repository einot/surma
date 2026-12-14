// Package ruleset implements the canonical Surma host ruleset encoding
// (docs/linux-agent-security-spec.md §19-§20): the exact bytes the controller
// signs and the Firewall Helper verifies and applies.
//
// The encoding is fixed-format and little-endian, with no padding and no
// optional fields:
//
//	RulesetHeader || SetDecl* || SetElement* || RuleRecord*
//
// This package depends only on the Go standard library. Its behaviour is
// pinned by the shared test vectors in testdata/ruleset, which the Rust
// implementation must also pass.
package ruleset

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
)

const (
	// FormatVersion is the only record format this package reads and writes.
	FormatVersion uint16 = 1
	// SupportedFeatures lists the required_features bits this implementation
	// can apply exactly. No features are defined yet, so any set bit is
	// rejected.
	SupportedFeatures uint64 = 0

	HeaderSize     = 46
	PrefixSize     = 18
	SetDeclSize    = 35
	SetElementSize = 20
	MatchSize      = 21
	RuleRecordSize = 122

	SetNameSize = 32
	LabelSize   = 24

	// SignatureDomain is prepended to the ruleset before hashing, so a
	// signature over a ruleset can never be valid for any other kind of
	// message signed with the same key.
	SignatureDomain = "surma-ruleset-v1"
	SignatureSize   = ed25519.SignatureSize
)

// Header field offsets, used by Verify to find the signing key ID without
// decoding the whole ruleset.
const offsetSigningKeyID = 35

type Family uint8

const (
	FamilyIPv4 Family = 4
	FamilyIPv6 Family = 6
)

type Mode uint8

const (
	ModeEnforce Mode = 1
	ModeAudit   Mode = 2
)

type Layer uint8

const (
	LayerPlatform Layer = 1
	LayerTenant   Layer = 2
	LayerTeam     Layer = 3
)

type Direction uint8

const (
	DirectionInbound  Direction = 1
	DirectionOutbound Direction = 2
)

type Action uint8

const (
	ActionAccept  Action = 1
	ActionDrop    Action = 2
	ActionReject  Action = 3
	ActionLogDrop Action = 4
)

// Protocol values are IANA protocol numbers, with 0 meaning any protocol.
type Protocol uint8

const (
	ProtocolAny    Protocol = 0
	ProtocolICMP   Protocol = 1
	ProtocolTCP    Protocol = 6
	ProtocolUDP    Protocol = 17
	ProtocolICMPv6 Protocol = 58
	ProtocolSCTP   Protocol = 132
)

type MatchKind uint8

const (
	MatchAny    MatchKind = 0
	MatchPrefix MatchKind = 1
	MatchSet    MatchKind = 2
)

// Prefix is an IPv4 or IPv6 prefix. IPv4 uses the first 4 bytes of Addr.
type Prefix struct {
	Family Family
	Len    uint8
	Addr   [16]byte
}

// Header is the RulesetHeader without its record counts, which are derived
// from the record slices.
type Header struct {
	FormatVersion    uint16
	RequiredFeatures uint64
	HostID           [16]byte
	Generation       uint64
	Mode             Mode
	SigningKeyID     uint8
}

type SetDecl struct {
	ID     uint16
	Family Family
	Name   string
}

type SetElement struct {
	SetID  uint16
	Prefix Prefix
}

type Match struct {
	Kind   MatchKind
	SetID  uint16
	Prefix Prefix
}

// PortRange is inclusive. 0-65535 means any port.
type PortRange struct {
	First, Last uint16
}

// AnyPort matches every port. It is also the required value for protocols
// without ports.
var AnyPort = PortRange{First: 0, Last: 65535}

type Rule struct {
	Index     uint32
	RuleID    [8]byte
	Label     string
	Layer     Layer
	Direction Direction
	Action    Action
	Protocol  Protocol
	Src, Dst  Match
	SrcPorts  PortRange
	DstPorts  PortRange
	// ICMPTypes is a bitmap: type t is bit t%8 (least significant first) of
	// byte t/8. All zero means any type.
	ICMPTypes [32]byte
}

// Ruleset is a complete host ruleset in wire order. Elements must be grouped
// by set and rules by layer; Decode enforces this.
type Ruleset struct {
	Header   Header
	Sets     []SetDecl
	Elements []SetElement
	Rules    []Rule
}

// Limits bound what a ruleset may contain. The Firewall Helper allocates its
// staging buffers from these values once, at startup.
type Limits struct {
	MaxSets        uint32
	MaxSetElements uint32
	MaxRules       uint32
	// MaxICMPTypes bounds the number of ICMP types in lists: the sum, over
	// all rule records with two or more types, of the number of types set. A
	// record counts in full even if another record has the same list (spec
	// §20; ADR 0002, U3).
	MaxICMPTypes uint32
}

// DefaultLimits are the helper's compiled-in limits.
var DefaultLimits = Limits{MaxSets: 1024, MaxSetElements: 16384, MaxRules: 4096, MaxICMPTypes: 4096}

// Encode writes r in canonical form. It does not validate r; the controller
// calls Decode on the result before signing it. Encode fails only if a value
// cannot be represented in its fixed-size field.
//
// The caller must pass the result through Decode with the same limits
// before signing it. That is where a ruleset over a limit fails, including
// MaxICMPTypes, which only Decode can check (spec §20, Limits).
func Encode(r *Ruleset) ([]byte, error) {
	if len(r.Sets) > 0xFFFF || len(r.Elements) > 0xFFFFFFFF || len(r.Rules) > 0xFFFFFFFF {
		return nil, fmt.Errorf("ruleset: too many records")
	}
	size := HeaderSize + len(r.Sets)*SetDeclSize + len(r.Elements)*SetElementSize + len(r.Rules)*RuleRecordSize
	b := make([]byte, 0, size)

	h := &r.Header
	b = binary.LittleEndian.AppendUint16(b, h.FormatVersion)
	b = binary.LittleEndian.AppendUint64(b, h.RequiredFeatures)
	b = append(b, h.HostID[:]...)
	b = binary.LittleEndian.AppendUint64(b, h.Generation)
	b = append(b, byte(h.Mode), h.SigningKeyID)
	b = binary.LittleEndian.AppendUint16(b, uint16(len(r.Sets)))
	b = binary.LittleEndian.AppendUint32(b, uint32(len(r.Elements)))
	b = binary.LittleEndian.AppendUint32(b, uint32(len(r.Rules)))

	var err error
	for _, s := range r.Sets {
		b = binary.LittleEndian.AppendUint16(b, s.ID)
		b = append(b, byte(s.Family))
		if b, err = appendPadded(b, s.Name, SetNameSize); err != nil {
			return nil, fmt.Errorf("ruleset: set %d name: %w", s.ID, err)
		}
	}
	for _, e := range r.Elements {
		b = binary.LittleEndian.AppendUint16(b, e.SetID)
		b = appendPrefix(b, e.Prefix)
	}
	for _, rl := range r.Rules {
		b = binary.LittleEndian.AppendUint32(b, rl.Index)
		b = append(b, rl.RuleID[:]...)
		if b, err = appendPadded(b, rl.Label, LabelSize); err != nil {
			return nil, fmt.Errorf("ruleset: rule %d label: %w", rl.Index, err)
		}
		b = append(b, byte(rl.Layer), byte(rl.Direction), byte(rl.Action), byte(rl.Protocol))
		b = appendMatch(b, rl.Src)
		b = appendMatch(b, rl.Dst)
		b = appendPorts(b, rl.SrcPorts)
		b = appendPorts(b, rl.DstPorts)
		b = append(b, rl.ICMPTypes[:]...)
	}
	return b, nil
}

func appendPadded(b []byte, s string, size int) ([]byte, error) {
	if len(s) > size {
		return nil, fmt.Errorf("%d bytes does not fit in %d", len(s), size)
	}
	b = append(b, s...)
	for i := len(s); i < size; i++ {
		b = append(b, 0)
	}
	return b, nil
}

func appendPrefix(b []byte, p Prefix) []byte {
	b = append(b, byte(p.Family), p.Len)
	return append(b, p.Addr[:]...)
}

func appendMatch(b []byte, m Match) []byte {
	b = append(b, byte(m.Kind))
	b = binary.LittleEndian.AppendUint16(b, m.SetID)
	return appendPrefix(b, m.Prefix)
}

func appendPorts(b []byte, p PortRange) []byte {
	b = binary.LittleEndian.AppendUint16(b, p.First)
	return binary.LittleEndian.AppendUint16(b, p.Last)
}

// Digest returns SHA-256(SignatureDomain || ruleset), the value that is
// signed.
func Digest(ruleset []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(SignatureDomain))
	h.Write(ruleset)
	var d [32]byte
	h.Sum(d[:0])
	return d
}

// Sign signs a canonical ruleset. Callers must Decode the ruleset first; Sign
// does not validate it.
func Sign(ruleset []byte, key ed25519.PrivateKey) []byte {
	d := Digest(ruleset)
	return ed25519.Sign(key, d[:])
}

// Verify checks the signature on a canonical ruleset, using the public key
// selected by the header's signing key ID. It does not validate the ruleset;
// callers use Decode for that.
func Verify(ruleset, signature []byte, keys map[uint8]ed25519.PublicKey) error {
	if len(ruleset) < HeaderSize {
		return errorf(CodeTruncated, "ruleset is %d bytes", len(ruleset))
	}
	id := ruleset[offsetSigningKeyID]
	pub, ok := keys[id]
	if !ok {
		return errorf(CodeUnknownKey, "signing key %d", id)
	}
	if len(signature) != SignatureSize {
		return errorf(CodeBadSignature, "signature is %d bytes", len(signature))
	}
	d := Digest(ruleset)
	if !ed25519.Verify(pub, d[:], signature) {
		return errorf(CodeBadSignature, "signature does not verify")
	}
	return nil
}
