// SPDX-License-Identifier: MIT
// Ports WgQuickParserTests.swift, WgQuickLimitsTests.swift, IgnoredDirectiveTests.swift and the parser cases of
// M114HardeningTests.swift and VerificationRegressionTests.swift.

package profile

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"
)

type parserVector struct {
	field, value string
	code         Code // empty: accepted
}

func parserVectors() []parserVector {
	var v []parserVector
	valid := []string{"10.0.0.1", "10.0.0.0/8", "0.0.0.0/0", "::/0", "fd00::1/128", "2001:db8::/32", "192.0.2.1/32", "::1", "::ffff:192.0.2.1", "2001:db8::1/64"}
	invalid := []string{"10.1", "10.0.0.1/", "10.0.0.1/33", "fd00::/129", "fe80::1%en0", "host", "10.0.0.1/+8", "1.2.3.4/08x", "10.0.0.256/32", "10.0.0.1/-1", "::/", "::/256", "01.2.3.4/32", "1.2.3.4/32/1", ""}
	for _, f := range []string{"Address", "AllowedIPs"} {
		for _, x := range valid {
			v = append(v, parserVector{f, x, ""})
		}
		for _, x := range invalid {
			v = append(v, parserVector{f, x, CodeInvalidCIDR})
		}
	}
	for _, x := range []string{"0", "1", "575", "576", "1279", "1280", "1420", "9000", "9001", "65535", "65536", "-1", "+576", "5x", ""} {
		c := CodeInvalidMTU
		if x == "1280" || x == "1420" {
			c = ""
		}
		v = append(v, parserVector{"MTU", x, c})
	}
	ports := []string{"0", "1", "51820", "65535", "65536", "-1", "+1", "1.0", "off", ""}
	for _, x := range ports {
		c := CodeInvalidPort
		if x == "1" || x == "51820" || x == "65535" {
			c = ""
		}
		v = append(v, parserVector{"ListenPort", x, c})
	}
	for _, x := range ports {
		c := CodeInvalidKeepalive
		if x == "off" || x == "0" || x == "1" || x == "51820" || x == "65535" {
			c = ""
		}
		v = append(v, parserVector{"PersistentKeepalive", x, c})
	}
	for _, x := range []string{"host", "2001:db8::1:51820", "[2001:db8::1]51820", "bad_host:1", "-x.com:1", "1.2.3.999:1", "[fe80::1%en0]:1", "", "[::1]:80", "vpn.example.test:51820", "192.0.2.1:1"} {
		c := CodeInvalidEndpoint
		if strings.Contains(x, ":80") || x == "vpn.example.test:51820" || x == "192.0.2.1:1" {
			c = ""
		}
		v = append(v, parserVector{"Endpoint", x, c})
	}
	for _, x := range []string{"host:0", "host:65536", "host:-1"} {
		v = append(v, parserVector{"Endpoint", x, CodeInvalidPort})
	}
	for _, f := range []string{"PreUp", "PostUp", "PreDown", "PostDown"} {
		v = append(v, parserVector{f, "echo fixture", ""})
	}
	for _, f := range []string{"Table", "FwMark", "SaveConfig"} {
		v = append(v, parserVector{f, "1", ""})
	}
	v = append(v, parserVector{"Bogus", "1", CodeUnknownKey})
	for _, f := range []string{"Jc", "Jmin", "Jmax", "S1", "S2", "H1", "H2", "H3", "H4"} {
		v = append(v, parserVector{f, "1", CodeAmneziaField})
	}
	var scalars []rune
	for c := rune(0); c <= 31; c++ {
		if c != 9 && c != 10 && c != 13 {
			scalars = append(scalars, c)
		}
	}
	scalars = append(scalars, 127, 128, 133, 144, 159, 0x200B, 0x202E, 0x2066, 0xFEFF)
	for _, c := range scalars {
		v = append(v, parserVector{"Address", "10.0.0.1/32" + string(c), CodeControlCharacter})
	}
	for _, f := range []string{"PrivateKey", "PublicKey", "PresharedKey"} {
		for _, x := range []string{"", "nope", strings.Repeat("A", 44), strings.Repeat("é", 22), strings.Repeat("A", 43), strings.Repeat("A", 45)} {
			v = append(v, parserVector{f, x, CodeInvalidKey})
		}
	}
	v = append(v,
		parserVector{"DNS", "10.77.0.1, corp.example", ""},
		parserVector{"DNS", "fd77:77::1, CORP.EXAMPLE", ""},
		parserVector{"DNS", "10.0.0.1/24", CodeInvalidDNS},
		parserVector{"DNS", "bad_domain", CodeInvalidDNS},
		parserVector{"DNS", "192.0.2.999", CodeInvalidDNS},
		parserVector{"DNS", "", CodeInvalidDNS},
	)
	return v
}

// RT-09 byte parser table.
func TestParserVectorTable(t *testing.T) {
	vectors := parserVectors()
	if len(vectors) < 120 {
		t.Fatalf("vector table has %d rows, floor is 120", len(vectors))
	}
	interfaceFields := map[string]bool{"Address": true, "PrivateKey": true, "MTU": true, "DNS": true, "ListenPort": true, "PreUp": true, "PostUp": true, "PreDown": true, "PostDown": true, "Table": true, "FwMark": true, "SaveConfig": true, "Bogus": true, "Jc": true, "Jmin": true, "Jmax": true, "S1": true, "S2": true, "H1": true, "H2": true, "H3": true, "H4": true}
	for i, vec := range vectors {
		t.Run(fmt.Sprintf("%03d-%s", i, vec.field), func(t *testing.T) {
			text := minimal(t, "", "")
			original := map[string]string{
				"Address": "Address = 10.77.0.2/32", "AllowedIPs": "AllowedIPs = 10.77.0.0/24",
				"PrivateKey": "PrivateKey = " + fixtureKey(t, "client1.key"), "PublicKey": "PublicKey = " + fixtureKey(t, "server.pub"),
			}[vec.field]
			line := vec.field + " = " + vec.value
			switch {
			case original != "":
				text = strings.Replace(text, original, line, 1)
			case interfaceFields[vec.field]:
				text = minimal(t, line, "")
			default:
				text = minimal(t, "", line)
			}
			input := []byte(text)
			c, err := ParseWiping(input, nil)
			if vec.code != "" {
				if err == nil {
					t.Fatal("expected rejection")
				}
				pe := parseError(t, err)
				found := false
				for _, d := range pe.Diagnostics {
					found = found || (d.Code == vec.code && d.Line > 0)
				}
				if !found {
					t.Fatalf("want %s with a line, got %+v", vec.code, pe.Diagnostics)
				}
			} else if err != nil {
				t.Fatalf("rejected: %v", err)
			} else {
				c.Release()
			}
			if !zeroed(input) {
				t.Fatal("input not wiped")
			}
		})
	}
}

func TestAcceptedFixturesPreserveBytesAndDerivedIdentity(t *testing.T) {
	for _, name := range []string{"single-peer-full-tunnel", "multi-peer-split", "ipv6-dual-stack", "crlf-bom", "comments-and-whitespace", "server-two-peers"} {
		t.Run(name, func(t *testing.T) {
			input := conf(t, name)
			want := sha256.Sum256(input)
			c, err := ParseWiping(input, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Release()
			if !zeroed(input) {
				t.Fatal("input not wiped")
			}
			if string(c.Original.SHA256OfOriginal) != string(want[:]) || c.Profile.Original == nil || c.Profile.Original.Text != c.Original.Text {
				t.Fatal("original hash or retained original differs")
			}
			if !strings.Contains(c.Original.Text, "$WGEX_SECRET:") {
				t.Fatal("no placeholder in original")
			}
			key := "client1.pub"
			if name == "ipv6-dual-stack" {
				key = "client2.pub"
			} else if name == "server-two-peers" {
				key = "server.pub"
			}
			if c.Profile.Interface.PublicKey.Base64() != fixtureKey(t, key) {
				t.Fatal("derived public key differs")
			}
		})
	}
}

func TestRejectedFixturesHaveNamedDiagnostics(t *testing.T) {
	input := conf(t, "amnezia-fields-rejected")
	_, err := ParseWiping(input, nil)
	if !hasCode(parseError(t, err).Diagnostics, CodeAmneziaField) || !zeroed(input) {
		t.Fatal("amnezia fixture not rejected by name or not wiped")
	}
}

func TestDuplicateKeysAreRejected(t *testing.T) {
	for _, key := range []string{"PrivateKey", "ListenPort", "MTU", "PublicKey", "PresharedKey", "Endpoint", "PersistentKeepalive"} {
		t.Run(key, func(t *testing.T) {
			value := "1420"
			switch key {
			case "PrivateKey", "PresharedKey":
				value = fixtureKey(t, "client1.key")
			case "PublicKey":
				value = fixtureKey(t, "server.pub")
			case "Endpoint":
				value = "192.0.2.1:51820"
			}
			pair := key + "=" + value + "\n" + strings.ToLower(key) + "=" + value
			inPeer := key == "PublicKey" || key == "PresharedKey" || key == "Endpoint" || key == "PersistentKeepalive"
			text := minimal(t, pair, "")
			if inPeer {
				text = minimal(t, "", pair)
			}
			_, err := ParseWiping([]byte(text), nil)
			if parseError(t, err).First().Code != CodeDuplicateKey {
				t.Fatalf("got %+v", parseError(t, err).Diagnostics)
			}
		})
	}
}

func TestMalformedSectionsAndLinesFail(t *testing.T) {
	for _, text := range []string{"", "[Bogus]", "[Device]", "not a pair", "[Interface]\n[Interface]", "[Peer]"} {
		if _, err := ParseWiping([]byte(text), nil); err == nil {
			t.Errorf("accepted %q", text)
		} else {
			parseError(t, err)
		}
	}
}

func TestDuplicatePeersReportSecondKeyLine(t *testing.T) {
	text := minimal(t, "", "") + "[Peer]\nPublicKey=" + fixtureKey(t, "server.pub") + "\n"
	_, err := ParseWiping([]byte(text), nil)
	ds := parseError(t, err).Diagnostics
	found := false
	for _, d := range ds {
		found = found || (d.Code == CodeDuplicatePeer && d.Line == 10)
	}
	if !found {
		t.Fatalf("got %+v", ds)
	}
}

func TestInvalidUTF8IsNeverRepaired(t *testing.T) {
	for _, b := range [][]byte{{0xFF}, {0xC0, 0x80}, {0xED, 0xA0, 0x80}, {0xF4, 0x90, 0x80, 0x80}, {0xE2, 0x82}, {0x80}} {
		input := append([]byte(nil), b...)
		_, err := ParseWiping(input, nil)
		if !parseError(t, err).InvalidUTF8 || !zeroed(input) {
			t.Fatalf("% x: %v", b, err)
		}
	}
}

func TestBOMAndCRLFCombinationsAreAccepted(t *testing.T) {
	for _, bom := range []bool{false, true} {
		for _, crlf := range []bool{false, true} {
			text := minimal(t, "", "")
			if crlf {
				text = strings.ReplaceAll(text, "\n", "\r\n")
			}
			if bom {
				text = "\uFEFF" + text
			}
			mustParse(t, text).Release()
		}
	}
}

func TestIPv6EnforcesMinimumMTU(t *testing.T) {
	for _, mtu := range []int{1279, 1280, 1500, 1501} {
		text := strings.Replace(minimal(t, fmt.Sprintf("MTU=%d", mtu), ""), "10.77.0.2/32", "fd77::2/128", 1)
		c, err := Parse([]byte(text), nil)
		if mtu >= 1280 && mtu <= 1500 {
			if err != nil {
				t.Fatalf("%d: %v", mtu, err)
			}
			c.Release()
		} else if parseError(t, err).First().Code != CodeInvalidMTU {
			t.Fatalf("%d: %v", mtu, err)
		}
	}
}

func TestParseTimingAt256KiB(t *testing.T) {
	b := []byte(minimal(t, "", ""))
	b = append(b, '#')
	for len(b) < 256*1024 {
		b = append(b, 'x')
	}
	start := time.Now()
	c, err := Parse(b, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.Release()
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("took %v", elapsed)
	}
}

// WgQuickLimitsTests.swift

func checkLimit(t *testing.T, input []byte, rejected bool) {
	t.Helper()
	c, err := ParseWiping(input, nil)
	if rejected {
		if err == nil || parseError(t, err).First().Code != CodeLimitExceeded {
			t.Fatalf("want limitExceeded, got %v", err)
		}
	} else if err != nil {
		t.Fatalf("rejected: %v", err)
	} else {
		c.Release()
	}
	if !zeroed(input) {
		t.Fatal("input not wiped")
	}
}

func TestByteCapBoundary(t *testing.T) {
	for _, n := range []int{262144, 262145} {
		b := append([]byte(minimal(t, "", "")), '#')
		for len(b) < n {
			b = append(b, 'x')
		}
		checkLimit(t, b, n > 262144)
	}
}

func TestPhysicalLineCapBoundary(t *testing.T) {
	for _, n := range []int{4096, 4097} {
		text := minimal(t, "", "")
		existing := strings.Count(text, "\n")
		checkLimit(t, []byte(text+strings.Repeat("#\n", n-existing)), n > 4096)
	}
}

func distinctPeerKey(n int) string {
	var b [32]byte
	b[0], b[1] = byte(n), byte(n>>8)
	return base64.StdEncoding.EncodeToString(b[:])
}

func TestPeerCapBoundary(t *testing.T) {
	for _, n := range []int{1024, 1025} {
		var s strings.Builder
		s.WriteString("[Interface]\nPrivateKey=" + fixtureKey(t, "client1.key") + "\n")
		for i := 0; i < n; i++ {
			s.WriteString("[Peer]\nPublicKey=" + distinctPeerKey(i) + "\n")
		}
		checkLimit(t, []byte(s.String()), n > 1024)
	}
}

func TestAllowedIPsCapCountsAllPeers(t *testing.T) {
	for _, n := range []int{4096, 4097} {
		list := strings.Repeat("10.77.0.0/24,", n-2) + "10.77.0.0/24"
		text := minimal(t, "", "") + "[Peer]\nPublicKey=" + fixtureKey(t, "client2.pub") + "\nAllowedIPs=" + list + "\n"
		checkLimit(t, []byte(text), n > 4096)
	}
}

func TestDNSCapIncludesSearchDomains(t *testing.T) {
	for _, n := range []int{64, 65} {
		list := strings.Repeat(",corp.example", n-1)
		checkLimit(t, []byte(minimal(t, "DNS=10.77.0.1"+list, "")), n > 64)
	}
}

func TestProfileNameCap(t *testing.T) {
	for _, n := range []int{1, 128, 129} {
		input := []byte(minimal(t, "", ""))
		c, err := ParseNamedWiping(input, strings.Repeat("é", n), nil)
		if n <= 128 {
			if err != nil || len([]rune(c.Profile.Name)) != n {
				t.Fatalf("%d: %v", n, err)
			}
			c.Release()
		} else if parseError(t, err).First().Code != CodeLimitExceeded {
			t.Fatalf("%d: %v", n, err)
		}
		if !zeroed(input) {
			t.Fatal("input not wiped")
		}
	}
}

func TestEveryTightenedLimitIsHonoured(t *testing.T) {
	limits, err := NewLimits(1024, 16, 1, 1, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	cases := []string{
		minimal(t, "", "") + "#" + strings.Repeat("x", 1024),
		minimal(t, "", "") + strings.Repeat("\n", 16),
		minimal(t, "", "") + "[Peer]\nPublicKey=" + fixtureKey(t, "client2.pub"),
		strings.Replace(minimal(t, "", ""), "AllowedIPs = 10.77.0.0/24", "AllowedIPs = 10.77.0.0/24, ::/0", 1),
		minimal(t, "DNS=10.77.0.1,corp.example", ""),
	}
	for i, text := range cases {
		_, err := ParseWiping([]byte(text), &limits)
		if err == nil || parseError(t, err).First().Code != CodeLimitExceeded {
			t.Fatalf("case %d: %v", i, err)
		}
	}
	if _, err := ParseNamedWiping([]byte(minimal(t, "", "")), "XX", &limits); err == nil {
		t.Fatal("two-character name accepted under a one-character limit")
	}
}

func TestCapturedSecretsAreWipedWhenLaterParsingFails(t *testing.T) {
	var reports []bool
	wipeObserver = func(b []byte) { reports = append(reports, zeroed(b)) }
	defer func() { wipeObserver = nil }()
	input := []byte(minimal(t, "", "Endpoint=bad endpoint"))
	if _, err := ParseWiping(input, nil); err == nil {
		t.Fatal("bad endpoint accepted")
	}
	if !zeroed(input) || len(reports) < 2 {
		t.Fatalf("wipes observed: %d", len(reports))
	}
	for _, ok := range reports {
		if !ok {
			t.Fatal("a wipe left non-zero bytes")
		}
	}
}

func TestBorrowedInputRemainsOwnedByCaller(t *testing.T) {
	input := []byte(minimal(t, "", ""))
	mustParse(t, string(input)).Release()
	c, err := Parse(input, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.Release()
	if input[0] != '[' {
		t.Fatal("borrowed input was modified")
	}
}

func TestDefaultAndTighterLimits(t *testing.T) {
	if DefaultLimits != (Limits{262144, 4096, 1024, 4096, 64, 128}) {
		t.Fatal("default limits differ")
	}
	if _, err := NewLimits(262145, 4096, 1024, 4096, 64, 128); err != ErrInvalidLimits {
		t.Fatal("raised byte cap accepted")
	}
	if l, err := NewLimits(1024, 32, 2, 4, 1, 32); err != nil || l.MaximumBytes != 1024 {
		t.Fatal("tighter limits refused")
	}
}

// IgnoredDirectiveTests.swift

func TestHookTextIsKeptVerbatimAndRoundTrips(t *testing.T) {
	for _, key := range []string{"PreUp", "PostUp", "PreDown", "PostDown"} {
		t.Run(key, func(t *testing.T) {
			command := "fixture-command --option fixture-value"
			c := mustParse(t, minimal(t, key+" = "+command+" # trailing note", ""))
			defer c.Release()
			if len(c.Profile.Hooks) != 1 || c.Profile.Hooks[0].Text != command || !c.Profile.Hooks[0].Retained {
				t.Fatalf("%+v", c.Profile.Hooks)
			}
			if !strings.Contains(c.Original.Text, command) {
				t.Fatal("original lost the hook")
			}
			exported, err := ExportOriginal(c.Original, c.Secrets)
			if err != nil {
				t.Fatal(err)
			}
			defer exported.Release()
			again, err := Parse(exported.Bytes(), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer again.Release()
			if !sameProfileValues(again.Profile, c.Profile) || fmt.Sprint(again.Profile.Hooks) != fmt.Sprint(c.Profile.Hooks) {
				t.Fatal("reparse differs")
			}
		})
	}
}

func TestKeyShapedHookTextIsNotStored(t *testing.T) {
	secret := fixtureKey(t, "client2.key")
	for _, key := range []string{"PreUp", "PostUp", "PreDown", "PostDown"} {
		c := mustParse(t, minimal(t, key+" = fixture --token "+secret, ""))
		h := c.Profile.Hooks[0]
		if h.Retained || h.Text != "" || strings.Contains(c.Original.Text, secret) || !c.Original.WasRedacted() ||
			strings.Contains(fmt.Sprintf("%#v", c.Profile), secret) || c.Profile.HooksConsentHash() != "" {
			t.Fatal(key)
		}
		c.Release()
	}
}

func TestFwMarkAndSaveConfigWarnWithExplanation(t *testing.T) {
	for _, line := range []string{"FwMark = 0xca6c", "SaveConfig = true"} {
		c := mustParse(t, minimal(t, line, ""))
		found := false
		for _, d := range c.Diagnostics {
			if d.Code == CodeUnsupportedSetting && d.Severity == SeverityWarning && d.Line > 0 &&
				strings.Contains(d.Message, "ignored") && d.Message != DiagnosticMessage(CodeUnsupportedSetting) && !strings.Contains(d.Message, "Apple") {
				found = true
			}
		}
		if !found || len(c.Profile.Hooks) != 0 || c.Profile.Interface.InstallsNoRoutes {
			t.Fatal(line)
		}
		c.Release()
	}
}

func TestIgnoredHooksHaveDistinctWarning(t *testing.T) {
	for _, key := range []string{"PreUp", "PostUp", "PreDown", "PostDown"} {
		c := mustParse(t, minimal(t, key+"=fixture", ""))
		hook := false
		for _, d := range c.Diagnostics {
			hook = hook || (d.Code == CodeIgnoredHook && d.Severity == SeverityWarning)
		}
		if !hook || hasCode(c.Diagnostics, CodeUnsupportedSetting) {
			t.Fatalf("%s: %+v", key, c.Diagnostics)
		}
		c.Release()
	}
}

// M114HardeningTests.swift (parser cases)

func TestRepeatedListsAccumulate(t *testing.T) {
	c := mustParse(t, minimal(t, "Address=fd77::2/128\nDNS=10.77.0.1\nDNS=corp.example", "AllowedIPs=fd77::/64"))
	defer c.Release()
	i := c.Profile.Interface
	if len(i.Addresses) != 2 || len(i.DNS) != 1 || fmt.Sprint(i.SearchDomains) != "[corp.example]" || len(c.Profile.Peers[0].AllowedIPs) != 2 {
		t.Fatalf("%+v", i)
	}
}

func TestUnsupportedSettingsWarn(t *testing.T) {
	for _, key := range []string{"Table", "FwMark", "SaveConfig", "PreUp", "PostUp", "PreDown", "PostDown"} {
		c := mustParse(t, minimal(t, key+"=fixture", ""))
		ok := false
		for _, d := range c.Diagnostics {
			ok = ok || (d.Severity == SeverityWarning && (d.Code == CodeUnsupportedSetting || d.Code == CodeIgnoredHook) && d.Line > 0 && d.Message != "")
		}
		if !ok {
			t.Fatal(key)
		}
		c.Release()
	}
}

func TestAllowedCapPrecedesInvalidCIDR(t *testing.T) {
	limits, _ := NewLimits(262144, 4096, 1024, 1, 64, 128)
	text := strings.Replace(minimal(t, "", ""), "10.77.0.0/24", "invalid,invalid", 1)
	_, err := Parse([]byte(text), &limits)
	if parseError(t, err).First().Code != CodeLimitExceeded {
		t.Fatal(err)
	}
}

func TestInteropFixturesImport(t *testing.T) {
	for _, name := range []string{"interop-repeated-address", "interop-repeated-dns", "interop-repeated-allowedips", "interop-ignored-table", "interop-ignored-fwmark", "interop-ignored-saveconfig", "interop-ignored-preup", "interop-ignored-postup", "interop-ignored-predown", "interop-ignored-postdown"} {
		c, err := Parse(conf(t, name), nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, d := range c.Diagnostics {
			if d.Severity == SeverityError {
				t.Fatalf("%s: %+v", name, d)
			}
		}
		c.Release()
	}
}

func TestAppleMTUBounds(t *testing.T) {
	for _, mtu := range []int{1279, 1280, 1500, 1501} {
		c, err := Parse([]byte(minimal(t, fmt.Sprintf("MTU=%d", mtu), "")), nil)
		if (err == nil) != (mtu >= 1280 && mtu <= 1500) {
			t.Fatal(mtu)
		}
		if err == nil {
			c.Release()
		}
	}
}

// VerificationRegressionTests.swift (parser cases)

func keyShapes() []string {
	var b [32]byte
	for i := range b {
		b[i] = 0xFB
	}
	padded := base64.StdEncoding.EncodeToString(b[:])
	unpadded := strings.TrimSuffix(padded, "=")
	return []string{padded, unpadded, strings.NewReplacer("+", "-", "/", "_").Replace(unpadded), strings.Repeat("a7", 32)}
}

func TestKeyMaterialInEveryPublicParserField(t *testing.T) {
	for _, field := range []string{"name", "Endpoint", "DNS", "Address", "AllowedIPs", "ListenPort", "MTU", "PersistentKeepalive", "Bogus"} {
		for _, key := range keyShapes() {
			value := key
			if field == "Endpoint" {
				value = key + ":51820"
			}
			peerField := field == "Endpoint" || field == "AllowedIPs" || field == "PersistentKeepalive"
			iface, peer, name := "", "", "Tunnel"
			switch {
			case field == "name":
				name = key
			case peerField:
				peer = field + "=" + value
			default:
				iface = field + "=" + value
			}
			input := []byte(minimal(t, iface, peer))
			_, err := ParseNamedWiping(input, name, nil)
			d := parseError(t, err).First()
			if d.Code != CodeInvalidKey || d.Message != MsgSecretInPublicField || !zeroed(input) {
				t.Fatalf("%s: %+v", field, d)
			}
		}
	}
}

func TestSearchDomainValidationAgreesWithImport(t *testing.T) {
	base := mustParse(t, minimal(t, "", ""))
	defer base.Release()
	for _, domain := range []string{"", "bad_domain", "-bad.example", "a..example", "192.0.2.999", "x\n.example"} {
		p := base.Profile
		p.Interface.SearchDomains = []string{domain}
		if !hasCode(p.Validate(false, nil), CodeInvalidDNS) {
			t.Fatalf("%q valid", domain)
		}
		if !strings.Contains(domain, "\n") {
			if _, err := Parse([]byte(minimal(t, "DNS="+domain, "")), nil); err == nil {
				t.Fatalf("%q imported", domain)
			}
		}
	}
	for _, address := range []string{"127.0.0.1", "::1"} {
		p := base.Profile
		p.Interface.SearchDomains = []string{address}
		if !hasCode(p.Validate(false, nil), CodeInvalidDNS) {
			t.Fatalf("%s accepted as a search domain", address)
		}
	}
}

func TestCombinedDNSCapAgreesBetweenEditorAndParser(t *testing.T) {
	for _, n := range []int{63, 64, 65} {
		base := mustParse(t, minimal(t, "", ""))
		p := base.Profile
		server, _ := ParseDNSServer("10.77.0.1")
		p.Interface.DNS = []DNSServer{server}
		p.Interface.SearchDomains = nil
		for i := 0; i < n-1; i++ {
			p.Interface.SearchDomains = append(p.Interface.SearchDomains, "corp.example")
		}
		if hasCode(p.Validate(false, nil), CodeLimitExceeded) != (n > 64) {
			t.Fatal(n)
		}
		text, err := Serialise(p, base.Secrets)
		if err != nil {
			t.Fatal(err)
		}
		again, err := Parse(text.Bytes(), nil)
		text.Release()
		if n > 64 {
			if err == nil {
				t.Fatal("over-cap round trip parsed")
			}
		} else if err != nil || !reflect.DeepEqual(again.Profile.Interface, p.Interface) {
			t.Fatalf("%d: %v", n, err)
		} else {
			again.Release()
		}
		base.Release()
	}
}

func TestMaxInputWith1024PresharedPeers(t *testing.T) {
	psk := fixtureKey(t, "psk1.key")
	var s strings.Builder
	s.WriteString("[Interface]\nPrivateKey=" + fixtureKey(t, "client1.key") + "\nAddress=10.77.0.2/32\n")
	for i := 0; i < 1024; i++ {
		s.WriteString("[Peer]\nPublicKey=" + distinctPeerKey(i) + "\nPresharedKey=" + psk + "\n")
	}
	b := append([]byte(s.String()), '#', '$')
	for len(b) < 262144 {
		b = append(b, '.')
	}
	start := time.Now()
	c, err := Parse(b, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Release()
	if len(c.Profile.Peers) != 1024 || len(c.Secrets.References()) != 1025 {
		t.Fatal("counts differ")
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("took %v", elapsed)
	}
}

func TestAdaptedWombatFullConfiguration(t *testing.T) {
	text := minimal(t, "DNS=10.77.0.1,fd77::1,CORP.EXAMPLE\nMTU=1420", "PresharedKey="+fixtureKey(t, "psk1.key")+"\nEndpoint=vpn.example.test:51820\nPersistentKeepalive=25")
	text = strings.Replace(text, "10.77.0.2/32", "10.77.0.2/32,fd77::2/128", 1)
	text = strings.Replace(text, "AllowedIPs = 10.77.0.0/24", "AllowedIPs = 0.0.0.0/0, ::/0", 1)
	c := mustParse(t, text)
	defer c.Release()
	p := c.Profile
	if p.Interface.PublicKey.Base64() != fixtureKey(t, "client1.pub") || len(p.Interface.Addresses) != 2 || len(p.Interface.DNS) != 2 ||
		fmt.Sprint(p.Interface.SearchDomains) != "[corp.example]" || *p.Interface.MTU != 1420 || !p.Peers[0].HasPresharedKey ||
		len(p.Peers[0].AllowedIPs) != 2 || p.Peers[0].Endpoint.Host != "vpn.example.test" || *p.Peers[0].PersistentKeepalive != 25 || len(c.Diagnostics) != 0 {
		t.Fatalf("%+v %+v", p, c.Diagnostics)
	}
}

func TestConstructedLimitsAreChecked(t *testing.T) {
	for i := range 6 {
		for _, value := range []int{-1, 0, math.MaxInt} {
			l := DefaultLimits
			reflect.ValueOf(&l).Elem().Field(i).SetInt(int64(value))
			if _, err := Parse(nil, &l); err != ErrInvalidLimits {
				t.Fatal(i, value, err)
			}
			if _, err := ParseNamed(nil, "name", &l); err != ErrInvalidLimits {
				t.Fatal("named", i, value, err)
			}
			for _, parse := range []func([]byte) error{
				func(b []byte) error { _, err := ParseWiping(b, &l); return err },
				func(b []byte) error { _, err := ParseNamedWiping(b, "name", &l); return err },
			} {
				data := []byte("fixture")
				if err := parse(data); err != ErrInvalidLimits || !zeroed(data) {
					t.Fatal("wiping", i, value, err)
				}
			}
		}
	}
}
