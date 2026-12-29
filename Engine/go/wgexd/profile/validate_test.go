// SPDX-License-Identifier: MIT
// Ports ProfileTests.swift (ProfileTests, PolicyTests), the validation cases of TunnelExclusionsTests.swift,
// PortExclusionTests.swift, OnDemandProfileTests.swift, OnDemandIOSPolicyTests.swift and VerificationRegressionTests.swift.

package profile

import (
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/magrathean-uk/wgex/engine/wgexd/policy"
)

func keyOf(b byte) PublicKey {
	var k PublicKey
	for i := range k {
		k[i] = b
	}
	return k
}

func fixtureProfile(t *testing.T) Profile {
	p := NewProfile("Test tunnel")
	dns, _ := ParseDNSServer("192.0.2.53")
	p.Interface = Interface{Addresses: ranges(t, "192.0.2.7/24"), MTU: u16(1420), DNS: []DNSServer{dns}, PublicKey: keyOf(1)}
	p.Peers = []Peer{{PublicKey: keyOf(2), AllowedIPs: ranges(t, "192.0.2.0/24")}}
	p.Secrets.PrivateKey = KeychainRef([]byte{1, 2, 3})
	p.Protection = NewProtection(IPv6BlockOutside)
	p.Transport = UDPTransport(TransportID(NewUUID()))
	return p
}

func TestLegacySkeletonIsUsableButIncomplete(t *testing.T) {
	ds := NewProfile("Legacy").Validate(false, nil)
	if !hasCode(ds, CodeNoPeers) || !hasCode(ds, CodeNoAddresses) {
		t.Fatalf("%+v", ds)
	}
}

func TestValidSplitProfileProducesNoDiagnostics(t *testing.T) {
	if ds := fixtureProfile(t).Validate(false, nil); len(ds) != 0 {
		t.Fatalf("%+v", ds)
	}
}

func TestEachCrossFieldInvariantHasItsNamedDiagnostic(t *testing.T) {
	warnings := map[Code]bool{CodeDNSOutsideAllowedIPs: true, CodeKeyInUseElsewhere: true, CodeKeepaliveClampedByCarrier: true}
	for _, code := range []Code{CodeNoAddresses, CodeNoPeers, CodeDuplicatePeer, CodeDNSOutsideAllowedIPs, CodeIPv6PolicyRequired, CodeCarrierRequiresSinglePeer, CodeKeepaliveClampedByCarrier, CodeKeyInUseElsewhere, CodeInvalidKey, CodeInvalidPort, CodeInvalidEndpoint, CodeControlCharacter, CodeInvalidMTU} {
		t.Run(string(code), func(t *testing.T) {
			p := fixtureProfile(t)
			switch code {
			case CodeNoAddresses:
				p.Interface.Addresses = nil
			case CodeNoPeers:
				p.Peers = nil
			case CodeDuplicatePeer, CodeCarrierRequiresSinglePeer:
				p.Peers = append(p.Peers, p.Peers[0])
			case CodeDNSOutsideAllowedIPs:
				d, _ := ParseDNSServer("198.51.100.53")
				p.Interface.DNS = []DNSServer{d}
			case CodeIPv6PolicyRequired:
				p.Peers[0].AllowedIPs = ranges(t, "0.0.0.0/0")
				p.Protection.IPv6Policy = IPv6Tunnel
			case CodeKeepaliveClampedByCarrier:
				p.Peers[0].PersistentKeepalive = u16(26)
			case CodeInvalidKey:
				p.Peers[0].HasPresharedKey = true
			case CodeInvalidPort:
				p.Peers[0].Endpoint = &Endpoint{"peer.test", 0}
			case CodeInvalidEndpoint:
				p.Peers[0].Endpoint = &Endpoint{"bad host", 80}
			case CodeControlCharacter:
				p.Name = "Bad\nname"
			case CodeInvalidMTU:
				p.Interface.MTU = u16(575)
			}
			var inUse map[PublicKey]bool
			if code == CodeKeyInUseElsewhere {
				inUse = map[PublicKey]bool{p.Interface.PublicKey: true}
			}
			ds := p.Validate(code == CodeCarrierRequiresSinglePeer || code == CodeKeepaliveClampedByCarrier, inUse)
			var d *Diagnostic
			for i := range ds {
				if ds[i].Code == code {
					d = &ds[i]
					break
				}
			}
			want := SeverityError
			if warnings[code] {
				want = SeverityWarning
			}
			if d == nil || d.Severity != want || d.Line != 0 || d.Message != DiagnosticMessage(code) {
				t.Fatalf("%+v", ds)
			}
		})
	}
}

func TestNameLengthAndControlCharacters(t *testing.T) {
	for _, n := range []int{0, 1, 128, 129} {
		p := fixtureProfile(t)
		p.Name = strings.Repeat("é", n)
		if hasCode(p.Validate(false, nil), CodeLimitExceeded) != (n < 1 || n > 128) {
			t.Fatal(n)
		}
	}
	for _, c := range []string{"\x00", "\n", "\r", "\t", "\x7F", "\u0085"} {
		p := fixtureProfile(t)
		p.Name += c
		if !hasCode(p.Validate(false, nil), CodeControlCharacter) {
			t.Fatalf("%q", c)
		}
	}
}

func TestMTUBoundariesWithAndWithoutIPv6(t *testing.T) {
	for _, mtu := range []uint16{575, 576, 1279, 1280, 1500, 1501} {
		p := fixtureProfile(t)
		p.Interface.MTU = u16(mtu)
		bad := mtu < 1280 || mtu > 1500
		if hasCode(p.Validate(false, nil), CodeInvalidMTU) != bad {
			t.Fatal(mtu)
		}
		p.Interface.Addresses = append(p.Interface.Addresses, mustRange(t, "2001:db8::1/64"))
		if hasCode(p.Validate(false, nil), CodeInvalidMTU) != bad {
			t.Fatal(mtu)
		}
	}
}

func TestCountCaps(t *testing.T) {
	d, _ := ParseDNSServer("192.0.2.53")
	for _, n := range []int{64, 65} {
		p := fixtureProfile(t)
		p.Interface.DNS = make([]DNSServer, n)
		for i := range p.Interface.DNS {
			p.Interface.DNS[i] = d
		}
		if hasCode(p.Validate(false, nil), CodeLimitExceeded) != (n > 64) {
			t.Fatal("dns", n)
		}
	}
	for _, n := range []int{4096, 4097} {
		p := fixtureProfile(t)
		p.Peers[0].AllowedIPs = make([]IPRange, n)
		for i := range p.Peers[0].AllowedIPs {
			p.Peers[0].AllowedIPs[i] = mustRange(t, "192.0.2.0/24")
		}
		if hasCode(p.Validate(false, nil), CodeLimitExceeded) != (n > 4096) {
			t.Fatal("allowed", n)
		}
	}
	for _, n := range []int{1024, 1025} {
		p := fixtureProfile(t)
		peer := p.Peers[0]
		p.Peers = make([]Peer, n)
		for i := range p.Peers {
			p.Peers[i] = peer
		}
		if hasCode(p.Validate(false, nil), CodeLimitExceeded) != (n > 1024) {
			t.Fatal("peers", n)
		}
	}
}

func TestPlatformFlagsAndFailoverDefaults(t *testing.T) {
	if DefaultIOSProtection != (IOSProtection{false, true, true, true, true}) || DefaultTVProtection != (TVProtection{true, true}) {
		t.Fatal("protection defaults")
	}
	f := DefaultFailover(nil)
	if f.UnhealthyWindows != 2 || f.RecoveryWindow.Seconds() != 30 || f.FailedEpisodeBackoff.Seconds() != 600 || f.AutomaticFailback {
		t.Fatal("failover defaults")
	}
	if NewProfile("x").OnDemand.Kind != policy.Off {
		t.Fatal("macOS on-demand default is off")
	}
}

func TestV4FullTunnelRequiresIPv6Choice(t *testing.T) {
	for _, pol := range []IPv6Policy{IPv6Tunnel, IPv6BlockOutside, IPv6AllowOutside} {
		p := fixtureProfile(t)
		p.Protection.IPv6Policy = pol
		p.Peers[0].AllowedIPs = ranges(t, "0.0.0.0/1", "128.0.0.0/1")
		if hasCode(p.Validate(false, nil), CodeIPv6PolicyRequired) != (pol == IPv6Tunnel) {
			t.Fatal(pol)
		}
		p.Interface.Addresses = append(p.Interface.Addresses, mustRange(t, "2001:db8::1/64"))
		if hasCode(p.Validate(false, nil), CodeIPv6PolicyRequired) {
			t.Fatal(pol)
		}
	}
}

func TestBlockOutsideRequiresIPv6CapableMTU(t *testing.T) {
	p := fixtureProfile(t)
	p.Interface.MTU = u16(1279)
	p.Peers[0].AllowedIPs = ranges(t, "0.0.0.0/0")
	if !hasCode(p.Validate(false, nil), CodeInvalidMTU) {
		t.Fatal("blockOutside")
	}
	p.Protection.IPv6Policy = IPv6AllowOutside
	if !hasCode(p.Validate(false, nil), CodeInvalidMTU) {
		t.Fatal("allowOutside")
	}
}

func TestSystemDNSWarnsAndSplitDNSRejectsEmptyDomains(t *testing.T) {
	p := fixtureProfile(t)
	p.Protection.DNSPolicy = DNSPolicy{Kind: DNSSystemDefault}
	ds := p.Validate(false, nil)
	ok := false
	for _, d := range ds {
		ok = ok || (d.Severity == SeverityWarning && d.Message == MsgSystemDNSWarning)
	}
	if !ok {
		t.Fatal("system DNS warning")
	}
	p.Protection.DNSPolicy = DNSPolicy{Kind: DNSSplit}
	if !hasCode(p.Validate(false, nil), CodeInvalidDNS) {
		t.Fatal("empty split")
	}
	p.Protection.DNSPolicy = DNSPolicy{Kind: DNSSplit, Domains: []string{"bad\ndomain"}}
	if !hasCode(p.Validate(false, nil), CodeControlCharacter) {
		t.Fatal("control split")
	}
}

func TestTransportSelectionChecks(t *testing.T) {
	p := fixtureProfile(t)
	id := p.Transport.Candidates[0].ID
	p.Transport.Selection = TransportSelection{Manual: &id}
	if ds := p.Validate(false, nil); len(ds) != 0 {
		t.Fatalf("%+v", ds)
	}
	other := TransportID(NewUUID())
	p.Transport.Selection = TransportSelection{Manual: &other}
	if !hasMessage(p.Validate(false, nil), MsgInvalidTransport) {
		t.Fatal("missing candidate accepted")
	}
	f := DefaultFailover([]TransportID{id})
	mutations := []func(*FailoverPolicy){
		func(f *FailoverPolicy) { f.AutomaticFailback = true },
		func(f *FailoverPolicy) { f.UnhealthyWindows = 0 },
		func(f *FailoverPolicy) { f.RecoveryWindow = 0 },
		func(f *FailoverPolicy) { f.FailedEpisodeBackoff = -1 },
		func(f *FailoverPolicy) { f.Order = append(f.Order, id) },
		func(f *FailoverPolicy) { f.Order = []TransportID{other} },
	}
	for i, m := range mutations {
		g := f
		g.Order = append([]TransportID(nil), f.Order...)
		m(&g)
		p.Transport.Selection = TransportSelection{Automatic: &g}
		if !hasMessage(p.Validate(false, nil), MsgInvalidTransport) {
			t.Fatal("mutation", i)
		}
	}
}

func TestStorageCheckOmitsOnlyMissingAddressAndPeer(t *testing.T) {
	p := fixtureProfile(t)
	if !p.IsComplete() || !reflect.DeepEqual(p.StorageDiagnostics(false, nil), p.Validate(false, nil)) {
		t.Fatal("complete profile")
	}
	p.Interface.Addresses, p.Peers = nil, nil
	if p.IsComplete() || !hasCode(p.Validate(false, nil), CodeNoAddresses) || !hasCode(p.Validate(false, nil), CodeNoPeers) {
		t.Fatal("incomplete profile")
	}
	for _, d := range p.StorageDiagnostics(false, nil) {
		if d.Severity == SeverityError {
			t.Fatalf("%+v", d)
		}
	}
	p.Name = ""
	if !hasCode(p.StorageDiagnostics(false, nil), CodeLimitExceeded) {
		t.Fatal("blank name")
	}
	p.Name = "Blank"
	p.Peers = []Peer{{PublicKey: keyOf(2)}}
	if p.IsComplete() {
		t.Fatal("server without an address is still incomplete")
	}
}

func TestEditorValidationRejectsKeyMaterialInPublicStrings(t *testing.T) {
	base := mustParse(t, minimal(t, "", ""))
	defer base.Release()
	for _, field := range []string{"name", "endpoint", "searchDomain", "splitDNS", "alwaysSSID", "wifiSSID", "macSSID", "iosSSID", "exclusionHost"} {
		for _, key := range keyShapes() {
			p := base.Profile
			switch field {
			case "name":
				p.Name = key
			case "endpoint":
				p.Peers = []Peer{p.Peers[0]}
				p.Peers[0].Endpoint = &Endpoint{key, 1}
			case "searchDomain":
				p.Interface.SearchDomains = []string{key}
			case "splitDNS":
				p.Protection.DNSPolicy = DNSPolicy{Kind: DNSSplit, Domains: []string{key}}
			case "alwaysSSID":
				p.OnDemand = policy.OnDemandPolicy{Kind: policy.Always, SSIDs: []string{key}}
			case "wifiSSID":
				p.OnDemand = policy.OnDemandPolicy{Kind: policy.WiFiOnly, SSIDs: []string{key}}
			case "macSSID":
				p.OnDemand = policy.OnDemandPolicy{Kind: policy.MacInterfaces, Interfaces: policy.WiFiOrEthernet, SSIDMode: policy.ExceptSSIDs, SSIDs: []string{key}}
			case "iosSSID":
				p.OnDemand = policy.OnDemandPolicy{Kind: policy.IOSInterfaces, Interfaces: policy.WiFiOrCellular, SSIDMode: policy.OnlySSIDs, SSIDs: []string{key}}
			default:
				p.Exclusions = Exclusions{HostNames: []string{key}}
			}
			ok := false
			for _, d := range p.Validate(false, nil) {
				ok = ok || (d.Code == CodeInvalidKey && d.Message == MsgSecretInPublicField && d.Severity == SeverityError)
			}
			if !ok {
				t.Fatalf("%s accepted key material", field)
			}
		}
	}
}

func onDemandCodes(t *testing.T, o policy.OnDemandPolicy) map[Code]bool {
	c := mustParse(t, minimal(t, "", ""))
	defer c.Release()
	p := c.Profile
	p.OnDemand = o
	out := map[Code]bool{}
	for _, d := range p.Validate(false, nil) {
		if d.Severity == SeverityError {
			out[d.Code] = true
		}
	}
	return out
}

func macPolicy(set policy.InterfaceSet, mode policy.SSIDMode, ssids ...string) policy.OnDemandPolicy {
	return policy.OnDemandPolicy{Kind: policy.MacInterfaces, Interfaces: set, SSIDMode: mode, SSIDs: ssids}
}

func TestOnDemandSSIDLists(t *testing.T) {
	var many64, many65 []string
	for i := 1; i <= 65; i++ {
		many65 = append(many65, "n"+strconv.Itoa(i))
	}
	many64 = many65[:64]
	valid := []policy.OnDemandPolicy{
		macPolicy(policy.EthernetOnly, ""), macPolicy(policy.WiFiOrEthernet, policy.AnySSID),
		macPolicy(policy.WiFiSet, policy.OnlySSIDs, strings.Repeat("x", 32)), macPolicy(policy.WiFiSet, policy.ExceptSSIDs, many64...),
	}
	for i, o := range valid {
		if c := onDemandCodes(t, o); len(c) != 0 {
			t.Fatalf("valid %d: %v", i, c)
		}
	}
	cases := []struct {
		o    policy.OnDemandPolicy
		code Code
		want bool
	}{
		{macPolicy(policy.WiFiSet, policy.OnlySSIDs), CodeLimitExceeded, true},
		{macPolicy(policy.WiFiSet, policy.OnlySSIDs, many65...), CodeLimitExceeded, true},
		{macPolicy(policy.WiFiSet, policy.ExceptSSIDs, ""), CodeLimitExceeded, true},
		{macPolicy(policy.WiFiOrEthernet, policy.OnlySSIDs, strings.Repeat("€", 11)), CodeLimitExceeded, true},
		{macPolicy(policy.WiFiOrEthernet, policy.ExceptSSIDs, "a\nb"), CodeControlCharacter, true},
		{macPolicy(policy.WiFiSet, policy.OnlySSIDs, "Home", "Home"), CodeDuplicateKey, true},
		{macPolicy(policy.WiFiSet, policy.OnlySSIDs, "Home", "home"), CodeDuplicateKey, false},
	}
	for i, c := range cases {
		if onDemandCodes(t, c.o)[c.code] != c.want {
			t.Fatalf("case %d", i)
		}
	}
	ios := policy.OnDemandPolicy{Kind: policy.IOSInterfaces, Interfaces: policy.CellularSet}
	if len(namedSSIDs(ios)) != 0 {
		t.Fatal("cellular only names no SSIDs")
	}
}

// TunnelExclusionsTests.swift and PortExclusionTests.swift (validation and wg-quick cases)

func parsedProfile(t *testing.T, iface, peer string) (*Configuration, Profile) {
	c := mustParse(t, minimal(t, iface, peer))
	return c, c.Profile
}

func TestImportedCopyKeepsExclusions(t *testing.T) {
	c, p := parsedProfile(t, "# WGEX-Exclude = 198.51.100.0/24, example.com", "")
	defer c.Release()
	if p.Exclusions.Count() != 2 {
		t.Fatal(p.Exclusions)
	}
	id := NewUUID()
	copy := p.ImportedCopy(id, MacOptions{StartBeforeLogin: true})
	if copy.ID != id || !copy.MacOptions.StartBeforeLogin || copy.Original != nil || !reflect.DeepEqual(copy.Exclusions, p.Exclusions) ||
		!reflect.DeepEqual(copy.Interface, p.Interface) || !reflect.DeepEqual(copy.Peers, p.Peers) || !reflect.DeepEqual(copy.Secrets, p.Secrets) {
		t.Fatal("copy differs")
	}
}

func TestValidationAcceptsOrdinaryExclusions(t *testing.T) {
	c, p := parsedProfile(t, "", "Endpoint = 203.0.113.9:51820")
	defer c.Release()
	p.Exclusions = mustExclusions(t, "10.77.0.128/25", "198.51.100.0/24", "2001:db8::/32", "example.com")
	if m := errorMessages(p); len(m) != 0 {
		t.Fatal(m)
	}
}

func TestForceAllTrafficWithExclusionsWarns(t *testing.T) {
	c, p := parsedProfile(t, "", "Endpoint = 203.0.113.9:51820")
	defer c.Release()
	p.Protection.IOS.IncludeAllNetworks = true
	p.Exclusions = mustExclusions(t, "198.51.100.0/24", "example.com")
	if m := errorMessages(p); len(m) != 0 {
		t.Fatal(m)
	}
	ok := false
	for _, d := range p.Validate(false, nil) {
		ok = ok || (d.Severity == SeverityWarning && d.Code == CodeUnsupportedSetting && d.Message == MsgExclusionsForceAll)
	}
	if !ok {
		t.Fatal("no warning")
	}
	p.Exclusions = mustExclusions(t, "1911")
	if hasMessage(p.Validate(false, nil), MsgExclusionsForceAll) {
		t.Fatal("ports alone warned")
	}
	p.Exclusions = mustExclusions(t, "198.51.100.0/24")
	p.Protection.IOS.IncludeAllNetworks = false
	if hasMessage(p.Validate(false, nil), MsgExclusionsForceAll) {
		t.Fatal("warned without force all")
	}
}

func TestValidationRefusesExclusionsCoveringEverythingOrTheTunnel(t *testing.T) {
	cases := map[string]string{
		"0.0.0.0/0": MsgExclusionDefaultRoute, "::/0": MsgExclusionDefaultRoute, "10.77.0.2": MsgExclusionOverlapsTunnel,
		"10.77.0.0/16": MsgExclusionOverlapsTunnel, "203.0.113.0/24": MsgExclusionOverlapsTunnel,
		"vpn.example.net": MsgExclusionOverlapsTunnel, "10.9.9.9": MsgExclusionOverlapsTunnel,
	}
	for entry, msg := range cases {
		c, p := parsedProfile(t, "DNS = 10.9.9.9", "Endpoint = 203.0.113.9:51820")
		if strings.Contains(entry, ".net") {
			e, _ := ParseEndpoint("vpn.example.net:51820")
			p.Peers[0].Endpoint = &e
		}
		p.Exclusions = mustExclusions(t, entry)
		if !contains(errorMessages(p), msg) {
			t.Errorf("%s: %v", entry, errorMessages(p))
		}
		c.Release()
	}
}

func TestValidationRefusesTooManyInvalidNamesAndDuplicates(t *testing.T) {
	c, p := parsedProfile(t, "", "")
	defer c.Release()
	for i := 0; i < 65; i++ {
		p.Exclusions.Ranges = append(p.Exclusions.Ranges, mustRange(t, "198.51.100."+strconv.Itoa(i)))
	}
	if !contains(errorMessages(p), MsgExclusionLimit) {
		t.Fatal("limit")
	}
	p.Exclusions = Exclusions{HostNames: []string{"bad name"}}
	if !contains(errorMessages(p), MsgExclusionHostName) {
		t.Fatal("host name")
	}
	p.Exclusions = Exclusions{HostNames: []string{"example.com", "example.com"}}
	if !hasCode(p.Validate(false, nil), CodeDuplicateKey) {
		t.Fatal("duplicate")
	}
}

func TestRouteLimitCountsBlockOutsideIPv6Routes(t *testing.T) {
	c, p := parsedProfile(t, "", "")
	defer c.Release()
	p.Peers[0].AllowedIPs = ranges(t, "0.0.0.0/0")
	for i := 0; i < 64; i++ {
		h := strings.TrimLeft(hexWord(0x2000+i*0x40), "0")
		p.Exclusions.Ranges = append(p.Exclusions.Ranges, mustRange(t, h+"::1"))
	}
	p.Protection.IPv6Policy = IPv6AllowOutside
	if contains(errorMessages(p), MsgExclusionLimit) {
		t.Fatal("allowOutside over limit")
	}
	p.Protection.IPv6Policy = IPv6BlockOutside
	if !contains(errorMessages(p), MsgExclusionLimit) {
		t.Fatal("blockOutside under limit")
	}
	p.Interface.InstallsNoRoutes = true
	if contains(errorMessages(p), MsgExclusionLimit) {
		t.Fatal("routes counted with Table = off")
	}
}

func hexWord(v int) string {
	const digits = "0123456789abcdef"
	return string([]byte{digits[v>>12&15], digits[v>>8&15], digits[v>>4&15], digits[v&15]})
}

func TestWgQuickExclusionExtensionRoundTrips(t *testing.T) {
	c := mustParse(t, minimal(t, "# WGEX-Exclude = 198.51.100.0/24, example.com\n#wgex-exclude=2001:db8::1", ""))
	defer c.Release()
	if entryTexts(c.Profile.Exclusions) != "[198.51.100.0/24 2001:db8::1 example.com]" {
		t.Fatal(entryTexts(c.Profile.Exclusions))
	}
	if !strings.Contains(SerialisePublic(c.Profile), "# WGEX-Exclude = 198.51.100.0/24, 2001:db8::1, example.com\n") {
		t.Fatal("export line")
	}
	normalised, err := Serialise(c.Profile, c.Secrets)
	if err != nil {
		t.Fatal(err)
	}
	again, err := ParseWiping(append([]byte(nil), normalised.Bytes()...), nil)
	normalised.Release()
	if err != nil || !reflect.DeepEqual(again.Profile.Exclusions, c.Profile.Exclusions) {
		t.Fatal("round trip")
	}
	again.Release()
	if !strings.Contains(c.Original.Text, "# WGEX-Exclude = 198.51.100.0/24, example.com") {
		t.Fatal("original comment")
	}
}

func TestExclusionExtensionOnlyInInterface(t *testing.T) {
	c := mustParse(t, minimal(t, "# a note = not an exclusion", "# WGEX-Exclude = 198.51.100.0/24"))
	if !c.Profile.Exclusions.IsEmpty() || strings.Contains(SerialisePublic(c.Profile), "WGEX-Exclude") {
		t.Fatal("peer comment read")
	}
	c.Release()
	var many []string
	for i := 0; i < 65; i++ {
		many = append(many, "198.51.100."+strconv.Itoa(i))
	}
	for _, v := range []string{"10.0.0.0/33", strings.Join(many, ", "), fixtureKey(t, "client2.key")} {
		if _, err := Parse([]byte(minimal(t, "# WGEX-Exclude = "+v, "")), nil); err == nil {
			t.Fatalf("accepted %q", v[:8])
		}
	}
}

func TestPortValidation(t *testing.T) {
	c, p := parsedProfile(t, "", "")
	defer c.Release()
	p.Interface.ListenPort = u16(51820)
	p.Exclusions = mustExclusions(t, "1911", "6881-6889/udp")
	if m := errorMessages(p); len(m) != 0 {
		t.Fatal(m)
	}
	p.Exclusions.Ports = nil
	for i := 1; i <= 17; i++ {
		port, _ := NewPortExclusion(uint16(2000+i), uint16(2000+i), TransportBoth)
		p.Exclusions.Ports = append(p.Exclusions.Ports, port)
	}
	if !contains(errorMessages(p), MsgExclusionPortLimit) {
		t.Fatal("limit")
	}
	p.Exclusions.Ports = []PortExclusion{{1911, 1911, ""}, {1911, 1911, ""}}
	if !hasCode(p.Validate(false, nil), CodeDuplicateKey) {
		t.Fatal("duplicate")
	}
	p.Exclusions.Ports = []PortExclusion{{51000, 52000, TransportUDP}}
	if !contains(errorMessages(p), MsgExclusionPortListen) {
		t.Fatal("listen range")
	}
	p.Exclusions.Ports = []PortExclusion{{51820, 51820, TransportTCP}}
	if !contains(errorMessages(p), MsgExclusionPortListen) {
		t.Fatal("listen port")
	}
}

func TestWgQuickPortsRoundTrip(t *testing.T) {
	c := mustParse(t, minimal(t, "# WGEX-Exclude = 1911, example.com\n# WGEX-Exclude = 6881-6889/UDP, 192.0.2.0/24", ""))
	defer c.Release()
	if entryTexts(Exclusions{Ports: c.Profile.Exclusions.Ports}) != "[1911 6881-6889/udp]" {
		t.Fatal("ports")
	}
	if !strings.Contains(SerialisePublic(c.Profile), "# WGEX-Exclude = 192.0.2.0/24, example.com, 1911, 6881-6889/udp\n") {
		t.Fatal("export")
	}
	normalised, _ := Serialise(c.Profile, c.Secrets)
	again, err := Parse(normalised.Bytes(), nil)
	normalised.Release()
	if err != nil || !reflect.DeepEqual(again.Profile.Exclusions, c.Profile.Exclusions) {
		t.Fatal("round trip")
	}
	again.Release()
	var many []string
	for i := 1; i <= 17; i++ {
		many = append(many, strconv.Itoa(3000+i))
	}
	for _, v := range []string{"70000", strings.Join(many, ", ")} {
		if _, err := Parse([]byte(minimal(t, "# WGEX-Exclude = "+v, "")), nil); err == nil {
			t.Fatal(v)
		}
	}
}

func TestEphemeralPortsAreRefusedEverywhere(t *testing.T) {
	c, p := parsedProfile(t, "", "")
	defer c.Release()
	for _, bad := range []string{"51413", "49000-49200", "49152", "65535/udp", "60000-60010/tcp"} {
		p.Exclusions = mustExclusions(t, bad)
		n := 0
		for _, d := range p.Validate(false, nil) {
			if d.Code == CodeExclusionPortEphemeral {
				n++
				if d.Severity != SeverityError || d.Message != MsgExclusionPortEphemeral {
					t.Fatal(bad)
				}
			}
		}
		_, err := Parse([]byte(minimal(t, "# WGEX-Exclude = "+bad, "")), nil)
		if n != 1 || err == nil || parseError(t, err).First().Code != CodeExclusionPortEphemeral {
			t.Fatalf("%s: %d %v", bad, n, err)
		}
	}
	for _, good := range []string{"1911", "6881-6889/udp", "49151", "49000-49151/tcp"} {
		p.Exclusions = mustExclusions(t, good)
		if hasCode(p.Validate(false, nil), CodeExclusionPortEphemeral) {
			t.Fatal(good)
		}
		g := mustParse(t, minimal(t, "# WGEX-Exclude = "+good, ""))
		if len(g.Profile.Exclusions.Ports) != 1 {
			t.Fatal(good)
		}
		g.Release()
	}
	if !strings.Contains(MsgExclusionPortEphemeral, "below 49152") {
		t.Fatal("copy")
	}
}

func TestRequiresSSIDOnlyForNonEmptyLists(t *testing.T) {
	cases := []struct {
		o    policy.OnDemandPolicy
		want bool
	}{
		{macPolicy(policy.EthernetOnly, ""), false},
		{macPolicy(policy.WiFiSet, policy.AnySSID), false},
		{macPolicy(policy.WiFiSet, policy.OnlySSIDs, "A"), true},
		{policy.OnDemandPolicy{Kind: policy.Always, SSIDs: []string{"A"}}, true},
		{policy.OnDemandPolicy{Kind: policy.Always}, false},
		{policy.OnDemandPolicy{Kind: policy.IOSInterfaces, Interfaces: policy.WiFiOrCellular, SSIDMode: policy.OnlySSIDs, SSIDs: []string{"A"}}, false},
	}
	for i, c := range cases {
		if RequiresSSID(c.o) != c.want {
			t.Fatal(i)
		}
	}
}

func TestExclusionOverlapIgnoresAFinalDot(t *testing.T) {
	for _, tc := range []struct {
		host, entry string
		overlap     bool
	}{
		{"vpn.example.test.", "vpn.example.test.", true},
		{"VPN.Example.Test.", "vpn.example.test", true},
		{"vpn.example.test", "vpn.example.test.", true},
		{"vpn.example.test.", "other.example.test.", false},
	} {
		c, p := parsedProfile(t, "", "Endpoint = "+tc.host+":51820")
		p.Exclusions = mustExclusions(t, tc.entry)
		if contains(errorMessages(p), MsgExclusionOverlapsTunnel) != tc.overlap || p.Peers[0].Endpoint.Host != tc.host {
			t.Errorf("%s against %s: %v", tc.entry, tc.host, errorMessages(p))
		}
		c.Release()
	}
}
