// SPDX-License-Identifier: MIT
package policy

import (
	"net/netip"
	"reflect"
	"testing"
	"time"
)

func TestHealthEpisodes(t *testing.T) {
	s := time.Second
	h := NewHealthEvaluator(0, StandardHealthThresholds())
	if r := h.Evaluate(60 * s); r.Level != Idle || r.ForceHandshake {
		t.Fatal(r)
	}
	if r := h.TxWithoutRx(60*s, 45*s); r.Level != Degraded || !r.ForceHandshake {
		t.Fatal(r)
	}
	if r := h.TxWithoutRx(61*s, 46*s); r.ForceHandshake || *r.TxWithoutRxSince != 45*s {
		t.Fatal(r)
	}
	if r := h.Evaluate(74 * s); r.Level != Degraded {
		t.Fatal(r)
	}
	if r := h.Evaluate(75 * s); r.Level != Unresponsive {
		t.Fatal(r)
	}
	if r := h.Receive(76 * s); r.Reason != "recovering" {
		t.Fatal(r)
	}
	if r := h.Receive(90 * s); r.Reason != "recovering" {
		t.Fatal(r)
	}
	if r := h.Evaluate(91 * s); r.Level != Healthy {
		t.Fatal(r)
	}
	h.TxWithoutRx(92*s, 90*s)
	h.SetPath(93*s, false)
	if r := h.SetPath(193*s, true); !r.ForceHandshake || r.Level != Degraded {
		t.Fatal(r)
	}
	if r := h.Evaluate(203 * s); r.Level != Unresponsive {
		t.Fatal(r)
	}
	when := time.Unix(123, 0)
	if r := h.Handshake(204*s, when); r.Level != Healthy || !r.LastHandshake.Equal(when) {
		t.Fatal(r)
	}
	if r := h.SetCarrier(205*s, false); r.Reason != "carrierUnavailable" {
		t.Fatal(r)
	}
	if r := h.SetPath(205*s, false); r.Level != Offline {
		t.Fatal(r)
	}
}
func TestProtectionQualification(t *testing.T) {
	yes, no := true, false
	route := ProtectionStatus{Protection: Protected, SystemDNSRoute: DNSTunnel}
	cases := []struct {
		name  string
		q     DNSQualification
		valid bool
	}{
		{"applied", DNSQualification{ProfileID: "a", IntendedProfileID: "a", Generation: 1, CurrentGeneration: 1, ConfiguredDNS: &yes, AppliedDNS: true}, true},
		{"dns free", DNSQualification{ProfileID: "a", IntendedProfileID: "a", Generation: 1, CurrentGeneration: 1, ConfiguredDNS: &no}, true},
		{"edited", DNSQualification{ProfileID: "a", IntendedProfileID: "a", Generation: 1, CurrentGeneration: 1, ConfiguredDNS: &yes}, false},
		{"stale generation", DNSQualification{ProfileID: "a", IntendedProfileID: "a", Generation: 1, CurrentGeneration: 2, ConfiguredDNS: &no}, false},
		{"different profile", DNSQualification{ProfileID: "a", IntendedProfileID: "b", Generation: 1, CurrentGeneration: 1, ConfiguredDNS: &no}, false},
		{"missing", DNSQualification{}, false},
	}
	if len(cases) == 0 {
		t.Fatal("empty fixtures")
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := QualifyProtection(route, c.q)
			if c.valid {
				if r.Status != route || len(r.Reasons) != 0 {
					t.Fatal(r)
				}
			} else if r.Status.Protection != ProtectionUnknown || r.Status.SystemDNSRoute != "" || !reflect.DeepEqual(r.Reasons, []string{"dnsUnverified"}) {
				t.Fatal(r)
			}
		})
	}
	if !UsesSystemDNS(true, nil) || UsesSystemDNS(false, nil) || UsesSystemDNS(true, []netip.Addr{netip.MustParseAddr("192.0.2.53")}) {
		t.Fatal("DNS-free detection")
	}
}
func TestSystemResolverRoute(t *testing.T) {
	physical := map[string]bool{"en0": true}
	cases := []struct {
		servers  []string
		selected map[string]string
		want     DNSRoute
	}{
		{[]string{"192.0.2.53"}, map[string]string{"192.0.2.53": "utun9"}, DNSTunnel},
		{[]string{"192.0.2.53", "192.0.2.54"}, map[string]string{"192.0.2.53": "utun9", "192.0.2.54": "en0"}, DNSOutside},
		{[]string{"fe80::1%en0"}, nil, DNSOutside}, {[]string{"169.254.1.1"}, nil, DNSOutside},
		{[]string{"bad%en0"}, nil, ""}, {[]string{"%en0"}, nil, ""},
		{[]string{"192.0.2.53", "bad%en0"}, map[string]string{"192.0.2.53": "utun9"}, ""}, {[]string{"2001:db8::53%en0"}, nil, DNSOutside},
		{[]string{"fe80::1%utun9"}, nil, ""}, {[]string{"bad"}, nil, ""}, {[]string{"192.0.2.53"}, nil, ""}, {nil, nil, ""},
	}
	if len(cases) == 0 {
		t.Fatal("empty fixtures")
	}
	for _, c := range cases {
		if got := SystemResolverRoute(c.servers, "utun9", physical, c.selected); got != c.want {
			t.Fatalf("%v: got %s want %s", c.servers, got, c.want)
		}
	}
}
func TestOnDemandMatrix(t *testing.T) {
	a, b := "A", "B"
	contexts := []NetworkContext{{Ethernet, nil}, {WiFiNetwork, &a}, {WiFiNetwork, &b}, {WiFiNetwork, nil}, {NoNetwork, nil}}
	rows := []struct {
		set  InterfaceSet
		mode SSIDMode
		want []Decision
	}{
		{EthernetOnly, AnySSID, []Decision{DecisionConnect, DecisionDisconnect, DecisionDisconnect, DecisionDisconnect, HoldNoNetwork}},
		{WiFiSet, AnySSID, []Decision{DecisionDisconnect, DecisionConnect, DecisionConnect, DecisionConnect, HoldNoNetwork}},
		{WiFiSet, OnlySSIDs, []Decision{DecisionDisconnect, DecisionConnect, DecisionDisconnect, HoldSSIDUnavailable, HoldNoNetwork}},
		{WiFiSet, ExceptSSIDs, []Decision{DecisionDisconnect, DecisionDisconnect, DecisionConnect, DecisionConnect, HoldNoNetwork}},
		{WiFiOrEthernet, AnySSID, []Decision{DecisionConnect, DecisionConnect, DecisionConnect, DecisionConnect, HoldNoNetwork}},
		{WiFiOrEthernet, OnlySSIDs, []Decision{DecisionConnect, DecisionConnect, DecisionDisconnect, HoldSSIDUnavailable, HoldNoNetwork}},
		{WiFiOrEthernet, ExceptSSIDs, []Decision{DecisionConnect, DecisionDisconnect, DecisionConnect, DecisionConnect, HoldNoNetwork}},
	}
	if len(rows) == 0 || len(contexts) == 0 {
		t.Fatal("empty fixtures")
	}
	for _, row := range rows {
		c := Compile(OnDemandPolicy{Kind: MacInterfaces, Interfaces: row.set, SSIDMode: row.mode, SSIDs: []string{"Z", "A", "Z"}}, MacOS)
		if len(c.Rules) == 0 || c.Rules[len(c.Rules)-1].Interface != Any {
			t.Fatal(c)
		}
		for i, ctx := range contexts {
			if got := EvaluateOnDemand(c.Rules, ctx); got != row.want[i] {
				t.Fatalf("%v %v %v got %v want %v", row.set, row.mode, ctx, got, row.want[i])
			}
		}
	}
}
func TestOnDemandPlatforms(t *testing.T) {
	cases := []struct {
		p           OnDemandPolicy
		platform    Platform
		rules       []Rule
		diagnostics []string
	}{
		{OnDemandPolicy{Kind: IOSInterfaces, Interfaces: WiFiSet, SSIDMode: ExceptSSIDs}, IOS, []Rule{rule(WiFi, Connect, nil), rule(Any, Disconnect, nil)}, nil},
		{OnDemandPolicy{Kind: CellularOnly}, IOS, []Rule{rule(Cellular, Connect, nil), rule(Any, Disconnect, nil)}, nil},
		{OnDemandPolicy{Kind: CellularOnly}, MacOS, nil, []string{"cellularRequiresIOS"}},
		{OnDemandPolicy{Kind: Always}, TVOS, []Rule{rule(Any, Connect, nil)}, []string{"tvOSUsesAnyInterface"}},
		{OnDemandPolicy{Kind: MacInterfaces}, IOS, nil, []string{"interfacesRequiresMacOS"}},
		{OnDemandPolicy{Kind: IOSInterfaces}, MacOS, nil, []string{"iosInterfacesRequiresIOS"}},
	}
	if len(cases) == 0 {
		t.Fatal("empty fixtures")
	}
	for _, c := range cases {
		got := Compile(c.p, c.platform)
		if !reflect.DeepEqual(got.Rules, c.rules) || !reflect.DeepEqual(got.Diagnostics, c.diagnostics) {
			t.Fatalf("%+v: %+v", c, got)
		}
	}
}
