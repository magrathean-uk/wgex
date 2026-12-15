// SPDX-License-Identifier: MIT
// Ports ValueTests.swift, PrefixArithmeticTests.swift, the entry cases of TunnelExclusionsTests.swift and
// PortExclusionTests.swift, and the value cases of M114HardeningTests.swift and VerificationRegressionTests.swift.

package profile

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
)

func TestIPFormsRoundTripAndPreserveHostBits(t *testing.T) {
	for _, text := range []string{"192.0.2.1", "0.0.0.0/0", "192.0.2.7/32", "2001:db8::7/128", "::/0", "::1", "::ffff:192.0.2.1/128", "2001:0db8:0:0:0:0:0:1/64"} {
		v := mustRange(t, text)
		if again := mustRange(t, v.String()); again != v {
			t.Fatalf("%s: %v != %v", text, again, v)
		}
	}
	if r := mustRange(t, "192.0.2.5/24"); r.String() != "192.0.2.5/24" {
		t.Fatal("host bits lost")
	}
}

func TestInvalidIPFormsThrow(t *testing.T) {
	for _, text := range []string{"192.0.2.1/33", "::/129", "fe80::1%en0/64", "fe80::1%4", "256.1.1.1", "1.2.3", "1.2.3.4/-1", "::/", "::/64/1", "example.test/24", "::/+1"} {
		if _, err := ParseIPRange(text); err != ErrInvalidCIDR {
			t.Errorf("%s: %v", text, err)
		}
	}
}

func TestPrefixContainmentComparesBits(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"192.0.2.7/24", "192.0.2.255", true}, {"192.0.2.7/24", "192.0.3.1", false},
		{"2001:db8::/33", "2001:db8:7fff::1", true}, {"2001:db8::/33", "2001:db8:8000::1", false},
		{"::/0", "192.0.2.1", false}, {"192.0.2.0/24", "192.0.0.0/16", false},
	}
	for _, c := range cases {
		if mustRange(t, c.a).Contains(mustRange(t, c.b)) != c.want {
			t.Errorf("%s contains %s", c.a, c.b)
		}
	}
}

func TestEndpointsAcceptLiteralsAndNames(t *testing.T) {
	for _, text := range []string{"192.0.2.1:51820", "[2001:db8::1]:443", "[::1]:65535", "peer.example.test:1", "localhost:53", "peer.example.test.:80", "example.test:51820", "192.0.2.1:1", "[2001:db8::1]:65535"} {
		e, err := ParseEndpoint(text)
		if err != nil {
			t.Fatalf("%s: %v", text, err)
		}
		if again, err := ParseEndpoint(e.String()); err != nil || again != e {
			t.Fatalf("%s round trip", text)
		}
	}
}

func TestInvalidEndpointsThrow(t *testing.T) {
	for _, text := range []string{"host:0", "host:65536", "host:-1", "host:", "::1:80", "[::1]80", "[::1]:80:2", "[fe80::1%en0]:80", "bad name:80", "-host.test:80", ".test:80", "256.0.0.1:80", "[host]:80", "host: 80", "1.2.3:5", "2001:db8::1:4", "host..test:4"} {
		if _, err := ParseEndpoint(text); err == nil {
			t.Errorf("accepted %s", text)
		}
	}
	for _, text := range []string{"0x7f000001:80", "host.123:80", "host.0Xff:80", "host.123.:80"} {
		if _, err := ParseEndpoint(text); err != ErrInvalidEndpoint {
			t.Errorf("numeric host %s: %v", text, err)
		}
	}
	if err := (Endpoint{"peer.test", 0}).Validate(); err != ErrInvalidPort {
		t.Fatal("port zero validated")
	}
}

func TestDNSServers(t *testing.T) {
	for _, text := range []string{"192.0.2.53", "2001:db8::53"} {
		if _, err := ParseDNSServer(text); err != nil {
			t.Fatal(text)
		}
	}
	for _, text := range []string{"dns.example.test", "192.0.2.53/24", "fe80::1%en0"} {
		if _, err := ParseDNSServer(text); err != ErrInvalidDNS {
			t.Fatal(text)
		}
	}
}

func TestHistoricalIPv4FormsAreRejectedEverywhere(t *testing.T) {
	for _, host := range []string{"127.1", "010.0.0.1", "::ffff:010.0.0.1", "::ffff:127.1"} {
		endpoint, suffix := host+":1", "/32"
		if strings.Contains(host, ":") {
			endpoint, suffix = "["+host+"]:1", "/128"
		}
		if _, err := ParseEndpoint(endpoint); err == nil {
			t.Errorf("endpoint %s", host)
		}
		if _, err := ParseIPRange(host + suffix); err == nil {
			t.Errorf("range %s", host)
		}
		if (Endpoint{host, 1}).Validate() == nil {
			t.Errorf("legacy %s", host)
		}
	}
	for _, host := range []string{"127.0.0.1", "0.0.0.0", "::ffff:192.0.2.1", "::1", "vpn.example"} {
		e := Endpoint{host, 1}
		if e.Validate() != nil {
			t.Fatal(host)
		}
		if again, err := ParseEndpoint(e.String()); err != nil || again != e {
			t.Fatal(host)
		}
	}
}

func TestPublicKeysRejectNoncanonicalPadding(t *testing.T) {
	alphabet := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	b := []byte(fixtureKey(t, "server.pub"))
	last := strings.IndexByte(alphabet, b[42])
	b[42] = alphabet[last|1]
	if _, err := ParsePublicKey(b); err == nil {
		t.Fatal("noncanonical padding accepted")
	}
}

func TestRangeFromBytesRejectsInvalidLengthsAndPrefixes(t *testing.T) {
	for _, n := range []int{0, 3, 5, 15, 17} {
		if _, err := RangeFromBytes(make([]byte, n), 0); err != ErrInvalidCIDR {
			t.Fatal(n)
		}
	}
	for _, p := range []int{-1, 33} {
		if _, err := RangeFromBytes([]byte{192, 0, 2, 7}, p); err != ErrInvalidCIDR {
			t.Fatal(p)
		}
	}
	if r, err := RangeFromBytes([]byte{192, 0, 2, 7}, 24); err != nil || r != mustRange(t, "192.0.2.7/24") {
		t.Fatal("valid bytes refused")
	}
}

func TestSharedKeyShapesRecogniseAllEncodings(t *testing.T) {
	key := fixtureKey(t, "server.pub")
	raw, _ := base64.StdEncoding.DecodeString(key)
	unpadded := strings.TrimSuffix(key, "=")
	url := strings.NewReplacer("+", "-", "/", "_").Replace(unpadded)
	for _, token := range []string{key, unpadded, url, url + "=", hex.EncodeToString(raw)} {
		b := []byte("x=" + token)
		if !ContainsKeyShape(b) {
			t.Fatal("shape missed")
		}
		m := KeyShapeMatches(b, true)
		if len(m) != 1 || m[0].Start != 2 || m[0].End != len(b) {
			t.Fatalf("spans %+v", m)
		}
	}
}

func TestHalvesPartitionAndMergeToParent(t *testing.T) {
	for _, text := range []string{"0.0.0.0/0", "10.1.2.3/24", "::/0", "2001:db8::1234/64", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe/127"} {
		r := mustRange(t, text)
		lower, upper, ok := r.Halves()
		if !ok || !r.Contains(lower) || !r.Contains(upper) || lower.Overlaps(upper) {
			t.Fatal(text)
		}
		if m := MergeRanges([]IPRange{upper, lower, lower}); len(m) != 1 || m[0] != r.Network() {
			t.Fatalf("%s: %v", text, m)
		}
	}
	for _, text := range []string{"192.0.2.1/32", "2001:db8::1/128"} {
		if _, _, ok := mustRange(t, text).Halves(); ok {
			t.Fatal(text)
		}
	}
}

func TestMergeRemovesOverlapsAndJoinsSiblings(t *testing.T) {
	in := ranges(t, "10.0.0.1/26", "10.0.0.64/26", "10.0.0.128/25", "10.0.0.4/32", "::/1", "8000::/1")
	if got := fmt.Sprint(rangeStrings(MergeRanges(in))); got != "[10.0.0.0/24 ::/0]" {
		t.Fatal(got)
	}
	if len(MergeRanges(nil)) != 0 {
		t.Fatal("empty merge")
	}
}

func TestSubtractionHandlesDuplicateOverlappingAbsentAndCovering(t *testing.T) {
	r := ranges(t, "192.0.2.1/24", "192.0.2.0/25", "2001:db8::/126")
	x := ranges(t, "192.0.2.64/26", "192.0.2.64/27", "192.0.2.64/26", "203.0.113.0/24", "2001:db8::1/128")
	if got := fmt.Sprint(rangeStrings(SubtractRanges(r, x))); got != "[192.0.2.0/26 192.0.2.128/25 2001:db8::/128 2001:db8::2/127]" {
		t.Fatal(got)
	}
	if len(SubtractRanges(r, []IPRange{AllIPv4, AllIPv6})) != 0 {
		t.Fatal("covering exclusion left ranges")
	}
	if fmt.Sprint(SubtractRanges(r, nil)) != fmt.Sprint(MergeRanges(r)) {
		t.Fatal("empty exclusion changed ranges")
	}
}

func TestPrivateExclusionHasExactSize(t *testing.T) {
	result := SubtractRanges([]IPRange{AllIPv4, AllIPv4}, PrivateIPv4)
	var size uint64
	for _, r := range result {
		size += 1 << (32 - r.Bits)
	}
	if size != 1<<32-1<<24-1<<20-1<<16-1<<16 {
		t.Fatal(size)
	}
	host := mustRange(t, "192.0.2.1")
	found := false
	for i, r := range result {
		for _, p := range PrivateIPv4 {
			if r.Overlaps(p) {
				t.Fatal("private overlap")
			}
		}
		if i > 0 && result[i-1].Overlaps(r) {
			t.Fatal("adjacent overlap")
		}
		found = found || r.Contains(host)
	}
	if !found {
		t.Fatal("public host dropped")
	}
}

func TestExclusionEntriesParseToCanonicalForm(t *testing.T) {
	cases := map[string]Entry{
		"192.0.2.7":       {Kind: EntryRange, Range: mustRange(t, "192.0.2.7/32")},
		" 192.0.2.77/24 ": {Kind: EntryRange, Range: mustRange(t, "192.0.2.0/24")},
		"2001:DB8::1/48":  {Kind: EntryRange, Range: mustRange(t, "2001:db8::/48")},
		"Example.COM.":    {Kind: EntryHostName, HostName: "example.com"},
		"1vault.example":  {Kind: EntryHostName, HostName: "1vault.example"},
	}
	for in, want := range cases {
		if got, err := ParseEntry(in); err != nil || got != want {
			t.Errorf("%q: %+v %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "192.0.2.300", "10.0.0.0/33", "fe80::1%en0", "-bad.example", "a..b", "1.2.3", "host/24", strings.Repeat("a", 254)} {
		if _, err := ParseEntry(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	x := mustExclusions(t, "192.0.2.1", "192.0.2.1/32", "example.com", "EXAMPLE.com")
	if x.Count() != 2 || entryTexts(x) != "[192.0.2.1 example.com]" {
		t.Fatal(entryTexts(x))
	}
}

func entryTexts(x Exclusions) string {
	var out []string
	for _, e := range x.Entries() {
		out = append(out, e.Text())
	}
	return fmt.Sprint(out)
}

func TestPortEntriesParseToCanonicalForm(t *testing.T) {
	for in, want := range map[string]PortExclusion{
		"1911": {1911, 1911, TransportBoth}, " 1911/TCP ": {1911, 1911, TransportTCP}, "6881-6889/udp": {6881, 6889, TransportUDP},
	} {
		if e, err := ParseEntry(in); err != nil || e.Kind != EntryPort || e.Port != want {
			t.Errorf("%q: %+v %v", in, e, err)
		}
	}
	for in, want := range map[string]string{"1-1024": "1-1024", "65535/udp": "65535/udp", "80-80": "80"} {
		if e, err := ParseEntry(in); err != nil || e.Text() != want {
			t.Errorf("%q: %v", in, err)
		}
	}
	for _, bad := range []string{"0", "65536", "1911/icmp", "1911/", "10-9", "1-1025", "1911-", "1-2-3", "1911/tcp/udp", "99999999", "500-2000", "12/sctp"} {
		if _, err := ParseEntry(bad); err != ErrInvalidPort {
			t.Errorf("%q: %v", bad, err)
		}
	}
	x := mustExclusions(t, "1911", "1911", "6881-6889/udp", "example.com")
	if len(x.Ports) != 2 || x.Count() != 1 || entryTexts(x) != "[example.com 1911 6881-6889/udp]" {
		t.Fatal(entryTexts(x))
	}
	if _, err := NewPortExclusion(1, 2000, TransportBoth); err != ErrInvalidPort {
		t.Fatal("oversized range")
	}
	if _, err := NewPortExclusion(0, 0, TransportBoth); err != ErrInvalidPort {
		t.Fatal("port zero")
	}
}

func TestCarvingKeepsUntouchedFamilyAndNeverYieldsDefaultRoute(t *testing.T) {
	full := ranges(t, "0.0.0.0/0", "::/0")
	carved := Carve(full, ranges(t, "192.0.2.0/24"))
	var v4, v6 []IPRange
	for _, r := range carved {
		if r.IsIPv6() {
			v6 = append(v6, r)
		} else {
			v4 = append(v4, r)
		}
	}
	if len(v6) != 1 || v6[0] != full[1] || len(v4) != 24 {
		t.Fatalf("%d %d", len(v6), len(v4))
	}
	hole, kept := mustRange(t, "192.0.2.0/24"), mustRange(t, "192.0.3.1/32")
	found := false
	for _, r := range v4 {
		if r.Bits == 0 || r.Overlaps(hole) {
			t.Fatal("default route or hole kept")
		}
		found = found || r.Contains(kept)
	}
	if !found {
		t.Fatal("neighbour dropped")
	}
	halves := ranges(t, "0.0.0.0/1", "128.0.0.0/1")
	if fmt.Sprint(Carve(halves, ranges(t, "2001:db8::/32"))) != fmt.Sprint(halves) || fmt.Sprint(Carve(halves, nil)) != fmt.Sprint(halves) {
		t.Fatal("untouched halves changed")
	}
	for _, r := range Carve(halves, ranges(t, "10.0.0.0/8")) {
		if r.Bits == 0 {
			t.Fatal("default route")
		}
	}
}
