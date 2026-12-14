package ruleset

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/bits"
)

// Code identifies why a ruleset was rejected. The codes and the order in
// which checks are made are part of the format: the Rust implementation
// must report the same code for every test vector.
type Code string

const (
	CodeTruncated         Code = "truncated"
	CodeUnsupportedFormat Code = "unsupported_format"
	CodeUnknownFeature    Code = "unknown_feature"
	CodeBadHostID         Code = "bad_host_id"
	CodeBadGeneration     Code = "bad_generation"
	CodeBadMode           Code = "bad_mode"
	CodeLimitExceeded     Code = "limit_exceeded"
	CodeBadLength         Code = "bad_length"
	CodeBadSetID          Code = "bad_set_id"
	CodeBadFamily         Code = "bad_family"
	CodeBadName           Code = "bad_name"
	CodeDuplicateName     Code = "duplicate_name"
	CodeUndeclaredSet     Code = "undeclared_set"
	CodeElementOrder      Code = "element_order"
	CodeBadPrefix         Code = "bad_prefix"
	CodeFamilyMismatch    Code = "family_mismatch"
	CodeElementOverlap    Code = "element_overlap"
	CodeBadRuleIndex      Code = "bad_rule_index"
	CodeBadLayer          Code = "bad_layer"
	CodeLayerOrder        Code = "layer_order"
	CodeBadDirection      Code = "bad_direction"
	CodeBadAction         Code = "bad_action"
	CodeBadProtocol       Code = "bad_protocol"
	CodeBadLabel          Code = "bad_label"
	CodeBadMatch          Code = "bad_match"
	CodeBadPorts          Code = "bad_ports"
	CodeBadICMPTypes      Code = "bad_icmp_types"
	CodeUnknownKey        Code = "unknown_key"
	CodeBadSignature      Code = "bad_signature"
)

// Error is a rejection with a stable code and a human-readable detail.
type Error struct {
	Code   Code
	Detail string
}

func (e *Error) Error() string { return "ruleset: " + string(e.Code) + ": " + e.Detail }

func errorf(c Code, format string, args ...any) *Error {
	return &Error{Code: c, Detail: fmt.Sprintf(format, args...)}
}

// Decode parses and fully validates a canonical ruleset. It checks, in
// order: the header, each SetDecl, each SetElement, and each RuleRecord, and
// returns the first violation.
func Decode(b []byte, lim Limits) (*Ruleset, error) {
	if len(b) < HeaderSize {
		return nil, errorf(CodeTruncated, "ruleset is %d bytes, header needs %d", len(b), HeaderSize)
	}
	d := decoder{b: b}
	r := &Ruleset{}
	h := &r.Header
	h.FormatVersion = d.u16()
	h.RequiredFeatures = d.u64()
	copy(h.HostID[:], d.bytes(16))
	h.Generation = d.u64()
	h.Mode = Mode(d.u8())
	h.SigningKeyID = d.u8()
	nSets := uint64(d.u16())
	nElements := uint64(d.u32())
	nRules := uint64(d.u32())

	if h.FormatVersion != FormatVersion {
		return nil, errorf(CodeUnsupportedFormat, "format version %d", h.FormatVersion)
	}
	if unknown := h.RequiredFeatures &^ SupportedFeatures; unknown != 0 {
		return nil, errorf(CodeUnknownFeature, "required features %#x", unknown)
	}
	if h.HostID == [16]byte{} {
		return nil, errorf(CodeBadHostID, "host ID is zero")
	}
	if h.Generation == 0 {
		return nil, errorf(CodeBadGeneration, "generation is zero")
	}
	if h.Mode != ModeEnforce && h.Mode != ModeAudit {
		return nil, errorf(CodeBadMode, "enforcement mode %d", h.Mode)
	}
	if nSets > uint64(lim.MaxSets) || nElements > uint64(lim.MaxSetElements) || nRules > uint64(lim.MaxRules) {
		return nil, errorf(CodeLimitExceeded, "%d sets, %d elements, %d rules", nSets, nElements, nRules)
	}
	want := HeaderSize + nSets*SetDeclSize + nElements*SetElementSize + nRules*RuleRecordSize
	if uint64(len(b)) != want {
		return nil, errorf(CodeBadLength, "ruleset is %d bytes, counts require %d", len(b), want)
	}

	r.Sets = make([]SetDecl, 0, nSets)
	names := make(map[string]struct{}, nSets)
	for i := uint64(0); i < nSets; i++ {
		s := SetDecl{ID: d.u16(), Family: Family(d.u8())}
		name := d.bytes(SetNameSize)
		if uint64(s.ID) != i {
			return nil, errorf(CodeBadSetID, "set %d has ID %d", i, s.ID)
		}
		if s.Family != FamilyIPv4 && s.Family != FamilyIPv6 {
			return nil, errorf(CodeBadFamily, "set %d family %d", i, s.Family)
		}
		n, ok := setName(name)
		if !ok {
			return nil, errorf(CodeBadName, "set %d name %q", i, name)
		}
		if _, dup := names[n]; dup {
			return nil, errorf(CodeDuplicateName, "set %d name %q", i, n)
		}
		names[n] = struct{}{}
		s.Name = n
		r.Sets = append(r.Sets, s)
	}

	r.Elements = make([]SetElement, 0, nElements)
	var prev SetElement
	for i := uint64(0); i < nElements; i++ {
		e := SetElement{SetID: d.u16(), Prefix: d.prefix()}
		if uint64(e.SetID) >= nSets {
			return nil, errorf(CodeUndeclaredSet, "element %d references set %d", i, e.SetID)
		}
		if i > 0 && e.SetID < prev.SetID {
			return nil, errorf(CodeElementOrder, "element %d: set %d after set %d", i, e.SetID, prev.SetID)
		}
		if !validPrefix(e.Prefix) {
			return nil, errorf(CodeBadPrefix, "element %d", i)
		}
		if e.Prefix.Family != r.Sets[e.SetID].Family {
			return nil, errorf(CodeFamilyMismatch, "element %d family %d in set %d", i, e.Prefix.Family, e.SetID)
		}
		if i > 0 && e.SetID == prev.SetID {
			first, _ := bounds(e.Prefix)
			prevFirst, prevLast := bounds(prev.Prefix)
			if bytes.Compare(first[:], prevFirst[:]) < 0 {
				return nil, errorf(CodeElementOrder, "element %d is below element %d", i, i-1)
			}
			if bytes.Compare(first[:], prevLast[:]) <= 0 {
				return nil, errorf(CodeElementOverlap, "element %d overlaps element %d", i, i-1)
			}
		}
		r.Elements = append(r.Elements, e)
		prev = e
	}

	r.Rules = make([]Rule, 0, nRules)
	var prevLayer Layer
	var icmpTotal uint64 // types in lists of two or more; at most 256 per record, nRules < 2^32, so it cannot wrap
	for i := uint64(0); i < nRules; i++ {
		rl := Rule{Index: d.u32()}
		copy(rl.RuleID[:], d.bytes(8))
		label := d.bytes(LabelSize)
		rl.Layer = Layer(d.u8())
		rl.Direction = Direction(d.u8())
		rl.Action = Action(d.u8())
		rl.Protocol = Protocol(d.u8())
		rl.Src = d.match()
		rl.Dst = d.match()
		rl.SrcPorts = d.ports()
		rl.DstPorts = d.ports()
		copy(rl.ICMPTypes[:], d.bytes(32))

		if uint64(rl.Index) != i {
			return nil, errorf(CodeBadRuleIndex, "rule %d has index %d", i, rl.Index)
		}
		if rl.Layer < LayerPlatform || rl.Layer > LayerTeam {
			return nil, errorf(CodeBadLayer, "rule %d layer %d", i, rl.Layer)
		}
		if rl.Layer < prevLayer {
			return nil, errorf(CodeLayerOrder, "rule %d layer %d after layer %d", i, rl.Layer, prevLayer)
		}
		prevLayer = rl.Layer
		if rl.Direction != DirectionInbound && rl.Direction != DirectionOutbound {
			return nil, errorf(CodeBadDirection, "rule %d direction %d", i, rl.Direction)
		}
		if rl.Action < ActionAccept || rl.Action > ActionLogDrop {
			return nil, errorf(CodeBadAction, "rule %d action %d", i, rl.Action)
		}
		switch rl.Protocol {
		case ProtocolAny, ProtocolICMP, ProtocolTCP, ProtocolUDP, ProtocolICMPv6, ProtocolSCTP:
		default:
			return nil, errorf(CodeBadProtocol, "rule %d protocol %d", i, rl.Protocol)
		}
		l, ok := ruleLabel(label)
		if !ok {
			return nil, errorf(CodeBadLabel, "rule %d label %q", i, label)
		}
		rl.Label = l
		srcFamily, err := checkMatch(rl.Src, r.Sets, i, "source")
		if err != nil {
			return nil, err
		}
		dstFamily, err := checkMatch(rl.Dst, r.Sets, i, "destination")
		if err != nil {
			return nil, err
		}
		if srcFamily != 0 && dstFamily != 0 && srcFamily != dstFamily {
			return nil, errorf(CodeFamilyMismatch, "rule %d source family %d, destination %d", i, srcFamily, dstFamily)
		}
		family := max(srcFamily, dstFamily)
		if (rl.Protocol == ProtocolICMP && family == FamilyIPv6) || (rl.Protocol == ProtocolICMPv6 && family == FamilyIPv4) {
			return nil, errorf(CodeFamilyMismatch, "rule %d protocol %d with family %d", i, rl.Protocol, family)
		}
		if hasPorts(rl.Protocol) {
			if rl.SrcPorts.First > rl.SrcPorts.Last || rl.DstPorts.First > rl.DstPorts.Last {
				return nil, errorf(CodeBadPorts, "rule %d port range reversed", i)
			}
		} else if rl.SrcPorts != AnyPort || rl.DstPorts != AnyPort {
			return nil, errorf(CodeBadPorts, "rule %d protocol %d has no ports", i, rl.Protocol)
		}
		if rl.Protocol != ProtocolICMP && rl.Protocol != ProtocolICMPv6 && rl.ICMPTypes != [32]byte{} {
			return nil, errorf(CodeBadICMPTypes, "rule %d protocol %d has ICMP types", i, rl.Protocol)
		}
		// The last check of a record (spec §20, Limits): a list of two or
		// more types counts in full, also when another record has the same.
		var nTypes uint64
		for _, c := range rl.ICMPTypes {
			nTypes += uint64(bits.OnesCount8(c))
		}
		if nTypes >= 2 {
			icmpTotal += nTypes
			if icmpTotal > uint64(lim.MaxICMPTypes) {
				return nil, errorf(CodeLimitExceeded, "rule %d: %d ICMP types in lists, limit %d", i, icmpTotal, lim.MaxICMPTypes)
			}
		}
		r.Rules = append(r.Rules, rl)
	}
	return r, nil
}

func hasPorts(p Protocol) bool {
	return p == ProtocolTCP || p == ProtocolUDP || p == ProtocolSCTP
}

// checkMatch validates a match and returns the address family it implies,
// or 0 for ANY.
func checkMatch(m Match, sets []SetDecl, rule uint64, which string) (Family, error) {
	switch m.Kind {
	case MatchAny:
		if m.SetID != 0 || m.Prefix != (Prefix{}) {
			return 0, errorf(CodeBadMatch, "rule %d %s: ANY with data", rule, which)
		}
		return 0, nil
	case MatchPrefix:
		if m.SetID != 0 {
			return 0, errorf(CodeBadMatch, "rule %d %s: PREFIX with set ID", rule, which)
		}
		if !validPrefix(m.Prefix) {
			return 0, errorf(CodeBadPrefix, "rule %d %s", rule, which)
		}
		return m.Prefix.Family, nil
	case MatchSet:
		if m.Prefix != (Prefix{}) {
			return 0, errorf(CodeBadMatch, "rule %d %s: SET with prefix", rule, which)
		}
		if int(m.SetID) >= len(sets) {
			return 0, errorf(CodeUndeclaredSet, "rule %d %s: set %d", rule, which, m.SetID)
		}
		return sets[m.SetID].Family, nil
	default:
		return 0, errorf(CodeBadMatch, "rule %d %s: kind %d", rule, which, m.Kind)
	}
}

func validPrefix(p Prefix) bool {
	var n int
	switch p.Family {
	case FamilyIPv4:
		n = 4
	case FamilyIPv6:
		n = 16
	default:
		return false
	}
	if int(p.Len) > n*8 {
		return false
	}
	for _, c := range p.Addr[n:] {
		if c != 0 {
			return false
		}
	}
	for bit := int(p.Len); bit < n*8; bit++ {
		if p.Addr[bit/8]&(0x80>>(bit%8)) != 0 {
			return false
		}
	}
	return true
}

// bounds returns the first and last address covered by a valid prefix.
func bounds(p Prefix) (first, last [16]byte) {
	first = p.Addr
	last = p.Addr
	n := 4
	if p.Family == FamilyIPv6 {
		n = 16
	}
	for bit := int(p.Len); bit < n*8; bit++ {
		last[bit/8] |= 0x80 >> (bit % 8)
	}
	return first, last
}

// setName checks a SetDecl name: 1-31 characters, [a-z][a-z0-9_]*,
// NUL-padded.
func setName(f []byte) (string, bool) {
	n := bytes.IndexByte(f, 0)
	if n <= 0 || !allZero(f[n:]) {
		return "", false
	}
	if f[0] < 'a' || f[0] > 'z' {
		return "", false
	}
	for _, c := range f[1:n] {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_') {
			return "", false
		}
	}
	return string(f[:n]), true
}

// ruleLabel checks a RuleRecord label: 0-23 characters, [A-Za-z0-9_.-],
// NUL-padded.
func ruleLabel(f []byte) (string, bool) {
	n := bytes.IndexByte(f, 0)
	if n < 0 || !allZero(f[n:]) {
		return "", false
	}
	for _, c := range f[:n] {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == '-') {
			return "", false
		}
	}
	return string(f[:n]), true
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// decoder reads fixed-size fields. Decode checks the total length before
// reading records, so reads never run past the end.
type decoder struct {
	b   []byte
	off int
}

func (d *decoder) bytes(n int) []byte {
	v := d.b[d.off : d.off+n]
	d.off += n
	return v
}

func (d *decoder) u8() uint8   { return d.bytes(1)[0] }
func (d *decoder) u16() uint16 { return binary.LittleEndian.Uint16(d.bytes(2)) }
func (d *decoder) u32() uint32 { return binary.LittleEndian.Uint32(d.bytes(4)) }
func (d *decoder) u64() uint64 { return binary.LittleEndian.Uint64(d.bytes(8)) }

func (d *decoder) prefix() Prefix {
	p := Prefix{Family: Family(d.u8()), Len: d.u8()}
	copy(p.Addr[:], d.bytes(16))
	return p
}

func (d *decoder) match() Match {
	return Match{Kind: MatchKind(d.u8()), SetID: d.u16(), Prefix: d.prefix()}
}

func (d *decoder) ports() PortRange {
	return PortRange{First: d.u16(), Last: d.u16()}
}
