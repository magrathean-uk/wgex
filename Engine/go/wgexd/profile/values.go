// SPDX-License-Identifier: MIT
// Ported from Packages/WGEXCore/Sources/WGEXCore/Values (IPAddressRange, Endpoint, DNSServer, PublicKey).

package profile

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"net/netip"
	"strconv"
	"strings"
	"unicode"
)

// ConfigError is a value construction failure. It never carries input text or secret material.
type ConfigError string

const (
	ErrInvalidCIDR            ConfigError = "invalidCIDR"
	ErrInvalidEndpoint        ConfigError = "invalidEndpoint"
	ErrInvalidPort            ConfigError = "invalidPort"
	ErrInvalidLimits          ConfigError = "invalidLimits"
	ErrInvalidSecretReference ConfigError = "invalidSecretReference"
	ErrInvalidDNS             ConfigError = "invalidDNS"
	ErrInvalidKey             ConfigError = "invalidKey"
	ErrUnresolvedEndpoint     ConfigError = "unresolvedEndpoint"
	ErrInvalidProfile         ConfigError = "invalidProfile"
	ErrReleased               ConfigError = "secretsReleased"
)

func (e ConfigError) Error() string { return "profile: " + string(e) }

// PublicKey is a Curve25519 public key; public material may be displayed and encoded.
type PublicKey [32]byte

// Base64 returns standard padded base64.
func (k PublicKey) Base64() string { return base64.StdEncoding.EncodeToString(k[:]) }

// Hex returns lower-case hexadecimal, the UAPI form.
func (k PublicKey) Hex() string { return hex.EncodeToString(k[:]) }

// ParsePublicKey parses canonical standard base64 (44 bytes, canonical padding bits).
func ParsePublicKey(text []byte) (PublicKey, error) {
	var k PublicKey
	if !decodeKey(text, k[:]) {
		return PublicKey{}, ErrInvalidKey
	}
	return k, nil
}

// decodeKey decodes exactly one canonical base64 32-byte key into dst without
// intermediate buffers. On failure dst is wiped. It is the port of ByteCodec.decode.
func decodeKey(src []byte, dst []byte) bool {
	ok := len(src) == 44 && len(dst) == 32
	if ok {
		for offset := 0; offset < 44; offset += 4 {
			out := offset / 4 * 3
			remaining := 32 - out
			a, okA := sextet(src[offset])
			b, okB := sextet(src[offset+1])
			c, okC := byte(0), true
			d, okD := byte(0), true
			if remaining > 1 {
				c, okC = sextet(src[offset+2])
			}
			if remaining > 2 {
				d, okD = sextet(src[offset+3])
			}
			if !(okA && okB && okC && okD) {
				ok = false
				break
			}
			if remaining == 2 && (src[offset+3] != '=' || c&3 != 0) {
				ok = false
				break
			}
			dst[out] = a<<2 | b>>4
			if remaining > 1 {
				dst[out+1] = b<<4 | c>>2
			}
			if remaining > 2 {
				dst[out+2] = c<<6 | d
			}
		}
	}
	if !ok {
		clear(dst)
	}
	return ok
}

func sextet(c byte) (byte, bool) {
	switch {
	case c >= 'A' && c <= 'Z':
		return c - 'A', true
	case c >= 'a' && c <= 'z':
		return c - 71, true
	case c >= '0' && c <= '9':
		return c + 4, true
	case c == '+':
		return 62, true
	case c == '/':
		return 63, true
	}
	return 0, false
}

// IPRange is a literal address and prefix; interface host bits are retained.
type IPRange struct {
	Addr netip.Addr
	Bits int
}

var (
	AllIPv4 = IPRange{netip.IPv4Unspecified(), 0}
	AllIPv6 = IPRange{netip.IPv6Unspecified(), 0}
	// PrivateIPv4 holds the RFC 1918 and IPv4 link-local prefixes.
	PrivateIPv4 = []IPRange{
		{netip.AddrFrom4([4]byte{10, 0, 0, 0}), 8},
		{netip.AddrFrom4([4]byte{172, 16, 0, 0}), 12},
		{netip.AddrFrom4([4]byte{192, 168, 0, 0}), 16},
		{netip.AddrFrom4([4]byte{169, 254, 0, 0}), 16},
	}
)

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// isStrictIPv4 rejects historical shorthand, octal and leading-zero forms.
func isStrictIPv4(text string) bool {
	parts := strings.Split(text, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if !isDigits(p) || (len(p) > 1 && p[0] == '0') {
			return false
		}
		if n, err := strconv.Atoi(p); err != nil || n > 255 {
			return false
		}
	}
	return true
}

// isStrictLiteral is IPAddressRange.isStrictLiteral: a strict IPv4 or an IPv6 literal whose dotted tail is strict.
func isStrictLiteral(text string) bool {
	_, ok := parseLiteral(text)
	return ok
}

func parseLiteral(text string) (netip.Addr, bool) {
	if strings.Contains(text, "%") {
		return netip.Addr{}, false
	}
	if strings.Contains(text, ":") {
		a, err := netip.ParseAddr(text)
		if err != nil || !a.Is6() {
			return netip.Addr{}, false
		}
		if strings.Contains(text, ".") && !isStrictIPv4(text[strings.LastIndex(text, ":")+1:]) {
			return netip.Addr{}, false
		}
		return a, true
	}
	if !isStrictIPv4(text) {
		return netip.Addr{}, false
	}
	a, err := netip.ParseAddr(text)
	return a, err == nil && a.Is4()
}

// ParseIPRange parses a literal with an optional decimal prefix; a bare address uses its full-width prefix.
func ParseIPRange(text string) (IPRange, error) {
	parts := strings.Split(text, "/")
	if len(parts) > 2 || strings.Contains(parts[0], "%") {
		return IPRange{}, ErrInvalidCIDR
	}
	addr, ok := parseLiteral(parts[0])
	if !ok {
		return IPRange{}, ErrInvalidCIDR
	}
	width := addr.BitLen()
	bits := width
	if len(parts) == 2 {
		if !isDigits(parts[1]) {
			return IPRange{}, ErrInvalidCIDR
		}
		n, err := strconv.Atoi(parts[1])
		if err != nil || n < 0 || n > width {
			return IPRange{}, ErrInvalidCIDR
		}
		bits = n
	}
	return IPRange{addr, bits}, nil
}

// RangeFromBytes is IPAddressRange(validatingBytes:prefixLength:).
func RangeFromBytes(b []byte, prefix int) (IPRange, error) {
	if (len(b) != 4 && len(b) != 16) || prefix < 0 || prefix > len(b)*8 {
		return IPRange{}, ErrInvalidCIDR
	}
	a, _ := netip.AddrFromSlice(b)
	return IPRange{a, prefix}, nil
}

func (r IPRange) IsIPv6() bool { return r.Addr.Is6() }

// String is the canonical literal and prefix, retaining host bits.
func (r IPRange) String() string { return r.Addr.String() + "/" + strconv.Itoa(r.Bits) }

// EntryText is the exclusion spelling: a bare address for a host prefix.
func (r IPRange) EntryText() string {
	if r.Bits == r.Addr.BitLen() {
		return r.Addr.String()
	}
	return r.String()
}

// Network returns the same prefix with host bits cleared.
func (r IPRange) Network() IPRange {
	p, _ := r.Addr.Prefix(r.Bits)
	return IPRange{p.Addr(), r.Bits}
}

func (r IPRange) HasHostBits() bool { return r.Network() != r }

// Contains reports whether other lies entirely inside this prefix.
func (r IPRange) Contains(other IPRange) bool {
	if r.Addr.Is6() != other.Addr.Is6() || r.Bits > other.Bits {
		return false
	}
	a, b := r.Addr.As16(), other.Addr.As16()
	offset := 0
	if !r.Addr.Is6() {
		offset = 12
	}
	for bit := 0; bit < r.Bits; bit++ {
		mask := byte(1) << (7 - bit%8)
		if a[offset+bit/8]&mask != b[offset+bit/8]&mask {
			return false
		}
	}
	return true
}

func (r IPRange) Overlaps(other IPRange) bool { return r.Contains(other) || other.Contains(r) }

func (r IPRange) bytes() []byte { return r.Addr.AsSlice() }

// ipv4Bounds returns the inclusive bounds of an IPv4 prefix.
func (r IPRange) ipv4Bounds() (uint64, uint64, bool) {
	if r.Addr.Is6() {
		return 0, 0, false
	}
	b := r.Addr.As4()
	v := uint64(b[0])<<24 | uint64(b[1])<<16 | uint64(b[2])<<8 | uint64(b[3])
	host := uint64(1)<<(32-r.Bits) - 1
	return v &^ host, v | host, true
}

// Halves splits the canonical network into equal halves; host prefixes cannot split.
func (r IPRange) Halves() (IPRange, IPRange, bool) {
	if r.Bits >= r.Addr.BitLen() {
		return IPRange{}, IPRange{}, false
	}
	lower := IPRange{r.Network().Addr, r.Bits + 1}
	upper := lower.bytes()
	upper[r.Bits/8] |= 0x80 >> (r.Bits % 8)
	a, _ := netip.AddrFromSlice(upper)
	return lower, IPRange{a, r.Bits + 1}, true
}

// Less orders IPv4 before IPv6, then octets, then prefix width.
func (r IPRange) Less(o IPRange) bool {
	a, b := r.bytes(), o.bytes()
	if len(a) != len(b) {
		return len(a) < len(b)
	}
	if c := bytes.Compare(a, b); c != 0 {
		return c < 0
	}
	return r.Bits < o.Bits
}

func (r IPRange) subtracting(excluded IPRange) []IPRange {
	if excluded.Contains(r) {
		return nil
	}
	lower, upper, ok := r.Halves()
	if !r.Contains(excluded) || !ok {
		return []IPRange{r.Network()}
	}
	return append(lower.subtracting(excluded), upper.subtracting(excluded)...)
}

// SubtractRanges removes all exclusions and returns the smallest sorted set of prefixes.
func SubtractRanges(ranges, excluded []IPRange) []IPRange {
	remaining := MergeRanges(ranges)
	for _, exclusion := range MergeRanges(excluded) {
		var next []IPRange
		for _, r := range remaining {
			next = append(next, r.subtracting(exclusion)...)
		}
		remaining = next
	}
	return MergeRanges(remaining)
}

// MergeRanges canonicalises, removes contained prefixes and recursively joins adjacent siblings.
func MergeRanges(ranges []IPRange) []IPRange {
	seen := map[IPRange]bool{}
	var sorted []IPRange
	for _, r := range ranges {
		n := r.Network()
		if !seen[n] {
			seen[n] = true
			sorted = append(sorted, n)
		}
	}
	sortRanges(sorted)
	var result []IPRange
	for _, r := range sorted {
		if len(result) > 0 && result[len(result)-1].Contains(r) {
			continue
		}
		candidate := r
		for len(result) > 0 {
			last := result[len(result)-1]
			if last.IsIPv6() != candidate.IsIPv6() || last.Bits != candidate.Bits || candidate.Bits == 0 {
				break
			}
			parent := IPRange{candidate.Addr, candidate.Bits - 1}.Network()
			if !parent.Contains(last) {
				break
			}
			result = result[:len(result)-1]
			candidate = parent
		}
		result = append(result, candidate)
	}
	return result
}

func sortRanges(r []IPRange) {
	// Insertion sort keeps this dependency-free and stable; slices.SortFunc would do equally.
	for i := 1; i < len(r); i++ {
		for j := i; j > 0 && r[j].Less(r[j-1]); j-- {
			r[j], r[j-1] = r[j-1], r[j]
		}
	}
}

// Endpoint is a host name or literal address plus port.
type Endpoint struct {
	Host string
	Port uint16
}

// ParseEndpoint parses host:port or [IPv6]:port without resolving a host name.
func ParseEndpoint(text string) (Endpoint, error) {
	var host, port string
	if strings.HasPrefix(text, "[") {
		closeAt := strings.IndexByte(text, ']')
		if closeAt < 0 || closeAt+1 >= len(text) || text[closeAt+1] != ':' {
			return Endpoint{}, ErrInvalidEndpoint
		}
		host = text[1:closeAt]
		// Like IPv6Address, a zone parses here; Validate rejects it after the port check.
		if a, err := netip.ParseAddr(host); err != nil || !a.Is6() {
			return Endpoint{}, ErrInvalidEndpoint
		}
		port = text[closeAt+2:]
	} else {
		parts := strings.Split(text, ":")
		if len(parts) != 2 {
			return Endpoint{}, ErrInvalidEndpoint
		}
		host, port = parts[0], parts[1]
	}
	if !isDigits(port) {
		return Endpoint{}, ErrInvalidPort
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return Endpoint{}, ErrInvalidPort
	}
	e := Endpoint{host, uint16(n)}
	if err := e.Validate(); err != nil {
		return Endpoint{}, err
	}
	return e, nil
}

// Validate is Endpoint.validate(): a strict literal or a conservative DNS host name.
func (e Endpoint) Validate() error {
	if e.Port == 0 {
		return ErrInvalidPort
	}
	host := e.Host
	if strings.Contains(host, "%") || host == "" {
		return ErrInvalidEndpoint
	}
	if isStrictLiteral(host) {
		return nil
	}
	if len(host) > 253 || strings.Contains(host, ":") {
		return ErrInvalidEndpoint
	}
	numeric := true
	for i := 0; i < len(host); i++ {
		if !(host[i] >= '0' && host[i] <= '9' || host[i] == '.') {
			numeric = false
			break
		}
	}
	if numeric {
		return ErrInvalidEndpoint
	}
	labels := strings.Split(strings.TrimSuffix(host, "."), ".")
	last := labels[len(labels)-1]
	if isDigits(last) || strings.HasPrefix(strings.ToLower(last), "0x") {
		return ErrInvalidEndpoint
	}
	for _, label := range labels {
		if len(label) < 1 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return ErrInvalidEndpoint
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return ErrInvalidEndpoint
			}
		}
	}
	return nil
}

func (e Endpoint) String() string {
	if strings.Contains(e.Host, ":") {
		return "[" + e.Host + "]:" + strconv.Itoa(int(e.Port))
	}
	return e.Host + ":" + strconv.Itoa(int(e.Port))
}

// DNSServer is a numeric resolver address. Search domains are kept separately.
type DNSServer struct{ Address IPRange }

func ParseDNSServer(text string) (DNSServer, error) {
	if strings.Contains(text, "/") {
		return DNSServer{}, ErrInvalidDNS
	}
	r, err := ParseIPRange(text)
	if err != nil {
		return DNSServer{}, ErrInvalidDNS
	}
	return DNSServer{r}, nil
}

func (d DNSServer) String() string { return d.Address.Addr.String() }

// isSearchDomain is PublicFieldSafety.isSearchDomain.
func isSearchDomain(value string) bool {
	if _, err := ParseIPRange(value); err == nil {
		return false
	}
	return Endpoint{value, 1}.Validate() == nil
}

// hasControl reports Unicode Cc or Cf scalars (CharacterSet.controlCharacters).
func hasControl(text string) bool {
	for _, r := range text {
		if unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) {
			return true
		}
	}
	return false
}

// isSwiftWhitespace is CharacterSet.whitespaces: tab and Unicode Zs.
func isSwiftWhitespace(r rune) bool { return r == '\t' || unicode.Is(unicode.Zs, r) }

func trimWhitespace(s string) string { return strings.TrimFunc(s, isSwiftWhitespace) }
