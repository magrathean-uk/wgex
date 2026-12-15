// SPDX-License-Identifier: MIT
// Ported from Packages/WGEXCore/Sources/WGEXCore/Values/TunnelExclusions.swift and PortExclusion.swift (DEC-087, DEC-126).

package profile

import (
	"strconv"
	"strings"
)

const (
	MaximumExclusionEntries = 64
	MaximumHostNameLength   = 253
	MaximumAddressesPerHost = 8
	MaximumPortEntries      = 16
	MaximumPortRangeSize    = 1024
	EphemeralPortStart      = 49152
	// ExclusionKey is the whole-line comment key carrying exclusions in [Interface].
	ExclusionKey = "WGEX-Exclude"
)

// PortTransport is tcp, udp or, when empty, both.
type PortTransport string

const (
	TransportBoth PortTransport = ""
	TransportTCP  PortTransport = "tcp"
	TransportUDP  PortTransport = "udp"
)

// PortExclusion is a local port or range passed on the physical interface (Mac only).
type PortExclusion struct {
	Lower, Upper uint16
	Transport    PortTransport
}

// NewPortExclusion validates 1 to 65535, lower <= upper and at most 1024 ports.
func NewPortExclusion(lower, upper uint16, transport PortTransport) (PortExclusion, error) {
	if lower == 0 || lower > upper || int(upper)-int(lower) >= MaximumPortRangeSize || (transport != TransportBoth && transport != TransportTCP && transport != TransportUDP) {
		return PortExclusion{}, ErrInvalidPort
	}
	return PortExclusion{lower, upper, transport}, nil
}

// ParsePortExclusion parses 1911, 1911/tcp or 6881-6889/udp.
func ParsePortExclusion(text string) (PortExclusion, error) {
	parts := strings.Split(strings.ToLower(trimWhitespace(text)), "/")
	if len(parts) > 2 {
		return PortExclusion{}, ErrInvalidPort
	}
	transport := TransportBoth
	if len(parts) == 2 {
		switch PortTransport(parts[1]) {
		case TransportTCP, TransportUDP:
			transport = PortTransport(parts[1])
		default:
			return PortExclusion{}, ErrInvalidPort
		}
	}
	bounds := strings.Split(parts[0], "-")
	if len(bounds) > 2 {
		return PortExclusion{}, ErrInvalidPort
	}
	lower, ok := portNumber(bounds[0])
	upper := lower
	if ok && len(bounds) == 2 {
		upper, ok = portNumber(bounds[1])
	}
	if !ok {
		return PortExclusion{}, ErrInvalidPort
	}
	return NewPortExclusion(lower, upper, transport)
}

func portNumber(s string) (uint16, bool) {
	if len(s) > 5 || !isDigits(s) {
		return 0, false
	}
	n, err := strconv.ParseUint(s, 10, 16)
	return uint16(n), err == nil
}

// looksLikePort: starts with an ASCII digit and holds no dot or colon.
func looksLikePort(text string) bool {
	t := trimWhitespace(text)
	return t != "" && t[0] >= '0' && t[0] <= '9' && !strings.ContainsAny(t, ".:")
}

func (p PortExclusion) Text() string {
	s := strconv.Itoa(int(p.Lower))
	if p.Lower != p.Upper {
		s += "-" + strconv.Itoa(int(p.Upper))
	}
	if p.Transport != TransportBoth {
		s += "/" + string(p.Transport)
	}
	return s
}

func (p PortExclusion) TouchesEphemeralRange() bool { return p.Upper >= EphemeralPortStart }
func (p PortExclusion) Contains(port uint16) bool   { return p.Lower <= port && port <= p.Upper }

// EntryKind discriminates an exclusion entry.
type EntryKind uint8

const (
	EntryRange EntryKind = iota + 1
	EntryHostName
	EntryPort
)

// Entry is one user-entered exclusion.
type Entry struct {
	Kind     EntryKind
	Range    IPRange
	HostName string
	Port     PortExclusion
}

func (e Entry) Text() string {
	switch e.Kind {
	case EntryRange:
		return e.Range.EntryText()
	case EntryHostName:
		return e.HostName
	default:
		return e.Port.Text()
	}
}

// ParseEntry parses an address, CIDR range (host bits cleared), host name or local port.
func ParseEntry(text string) (Entry, error) {
	t := trimWhitespace(text)
	if r, err := ParseIPRange(t); err == nil {
		return Entry{Kind: EntryRange, Range: r.Network()}, nil
	}
	if looksLikePort(t) {
		p, err := ParsePortExclusion(t)
		if err != nil {
			return Entry{}, err
		}
		return Entry{Kind: EntryPort, Port: p}, nil
	}
	if strings.ContainsAny(t, "/:") || len(t) > MaximumHostNameLength || !isSearchDomain(t) {
		return Entry{}, ErrInvalidCIDR
	}
	return Entry{Kind: EntryHostName, HostName: strings.TrimSuffix(strings.ToLower(t), ".")}, nil
}

// Exclusions are destinations whose traffic leaves outside the tunnel.
type Exclusions struct {
	Ranges    []IPRange
	HostNames []string
	Ports     []PortExclusion
}

// NewExclusions builds the value from entry texts, keeping the first of any duplicates.
func NewExclusions(texts ...string) (Exclusions, error) {
	var x Exclusions
	for _, t := range texts {
		e, err := ParseEntry(t)
		if err != nil {
			return Exclusions{}, err
		}
		x.Append(e)
	}
	return x, nil
}

func (x Exclusions) IsEmpty() bool { return len(x.Ranges)+len(x.HostNames)+len(x.Ports) == 0 }

// Count is the address and host-name count; ports have their own limit.
func (x Exclusions) Count() int { return len(x.Ranges) + len(x.HostNames) }

// Entries lists ranges, then host names, then ports, in stored order.
func (x Exclusions) Entries() []Entry {
	var out []Entry
	for _, r := range x.Ranges {
		out = append(out, Entry{Kind: EntryRange, Range: r})
	}
	for _, h := range x.HostNames {
		out = append(out, Entry{Kind: EntryHostName, HostName: h})
	}
	for _, p := range x.Ports {
		out = append(out, Entry{Kind: EntryPort, Port: p})
	}
	return out
}

// Append adds an entry unless an equal one is present.
func (x *Exclusions) Append(e Entry) {
	switch e.Kind {
	case EntryRange:
		for _, r := range x.Ranges {
			if r == e.Range {
				return
			}
		}
		x.Ranges = append(x.Ranges, e.Range)
	case EntryHostName:
		for _, h := range x.HostNames {
			if h == e.HostName {
				return
			}
		}
		x.HostNames = append(x.HostNames, e.HostName)
	case EntryPort:
		for _, p := range x.Ports {
			if p == e.Port {
				return
			}
		}
		x.Ports = append(x.Ports, e.Port)
	}
}

func (x Exclusions) clone() Exclusions {
	return Exclusions{append([]IPRange(nil), x.Ranges...), append([]string(nil), x.HostNames...), append([]PortExclusion(nil), x.Ports...)}
}

// EffectiveRanges returns literal plus resolved ranges, canonical, deduplicated, sorted, never a default route.
func (x Exclusions) EffectiveRanges(resolved []IPRange) []IPRange {
	seen := map[IPRange]bool{}
	var out []IPRange
	for _, r := range append(append([]IPRange(nil), x.Ranges...), resolved...) {
		if r.Bits == 0 {
			continue
		}
		n := r.Network()
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	sortRanges(out)
	return out
}

// Carve returns the tunnel routes left after removing exclusions. A family without exclusions keeps its
// routes exactly; a carved family is canonical, and a default route stays split into halves.
func Carve(routes, excluded []IPRange) []IPRange {
	var result []IPRange
	for _, v6 := range []bool{false, true} {
		var family, removed []IPRange
		for _, r := range routes {
			if r.IsIPv6() == v6 {
				family = append(family, r)
			}
		}
		for _, r := range excluded {
			if r.IsIPv6() == v6 && r.Bits > 0 {
				removed = append(removed, r)
			}
		}
		if len(removed) == 0 || len(family) == 0 {
			result = append(result, family...)
			continue
		}
		for _, r := range SubtractRanges(family, removed) {
			if lower, upper, ok := r.Halves(); r.Bits == 0 && ok {
				result = append(result, lower, upper)
			} else {
				result = append(result, r)
			}
		}
	}
	return result
}
