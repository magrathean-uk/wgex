// SPDX-License-Identifier: MIT

package profile

import (
	"bytes"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// HookClassifierTests.swift: the same vectors, so the two classifiers stay in step.
func TestHookClassifierVectors(t *testing.T) {
	dns := func(v ...string) Proposal { return Proposal{ProposalDNSServers, v} }
	route := func(v string) Proposal { return Proposal{ProposalRoute, []string{v}} }
	vectors := []struct {
		text      string
		category  HookCategory
		proposals []Proposal
		tool      string
	}{
		{"resolvectl dns %i 10.77.0.1 10.77.0.53", HookConvertible, []Proposal{dns("10.77.0.1", "10.77.0.53")}, ""},
		{"resolvectl domain %i corp.example", HookConvertible, []Proposal{{ProposalSearchDomains, []string{"corp.example"}}}, ""},
		{`echo "nameserver 10.77.0.1" | resolvconf -a %i -m 0 -x`, HookConvertible, []Proposal{dns("10.77.0.1")}, ""},
		{"networksetup -setdnsservers Wi-Fi 10.77.0.1", HookConvertible, []Proposal{dns("10.77.0.1")}, ""},
		{"ip route add 10.88.0.0/16 dev %i", HookConvertible, []Proposal{route("10.88.0.0/16")}, ""},
		{"ip -6 route add fd77:88::/48 dev %i", HookConvertible, []Proposal{route("fd77:88::/48")}, ""},
		{"route add -net 10.88.0.0/16 -interface %i", HookConvertible, []Proposal{route("10.88.0.0/16")}, ""},
		{"resolvectl dns %i 10.77.0.1; ip route add 10.88.0.0/16 dev %i", HookConvertible, []Proposal{dns("10.77.0.1"), route("10.88.0.0/16")}, ""},
		{"resolvconf -d %i", HookConvertible, nil, ""},
		{"ip route del 10.88.0.0/16 dev %i", HookConvertible, nil, ""},
		{"iptables -A FORWARD -i %i -j ACCEPT", HookLinuxOnly, nil, "iptables"},
		{"ip6tables -t nat -A POSTROUTING -j MASQUERADE", HookLinuxOnly, nil, "ip6tables"},
		{"nft add rule inet filter forward accept", HookLinuxOnly, nil, "nft"},
		{"sysctl -w net.ipv4.ip_forward=1", HookLinuxOnly, nil, "sysctl"},
		{"wg set %i peer abc allowed-ips 10.0.0.0/8", HookLinuxOnly, nil, "wg set"},
		{"sudo /usr/sbin/iptables -A INPUT -j DROP", HookLinuxOnly, nil, "iptables"},
		{"ip rule add fwmark 51820 table 51820", HookLinuxOnly, nil, "ip"},
		{"iptables -A FORWARD -j ACCEPT; resolvectl dns %i 10.77.0.1", HookLinuxOnly, nil, "iptables"},
		{"ip route add 10.88.0.0/16 via 192.0.2.1", HookLinuxOnly, nil, "ip"},
		{"echo started > /tmp/wgex-fixture.log", HookNotConvertible, nil, ""},
		{"curl -fsS https://example.test/up", HookNotConvertible, nil, ""},
		{"/usr/local/bin/notify-admin --tunnel %i", HookNotConvertible, nil, ""},
		{"resolvectl dns %i $(cat /tmp/dns)", HookLinuxOnly, nil, "resolvectl"},
		{"networksetup -setwebproxy Wi-Fi 192.0.2.1 8080", HookNotConvertible, nil, ""},
		{"networksetup -setdnsservers Wi-Fi not-an-address", HookNotConvertible, nil, ""},
	}
	for _, v := range vectors {
		got := ClassifyHook(v.text)
		if got.Category != v.category || got.Tool != v.tool || !reflect.DeepEqual(append([]Proposal{}, got.Proposals...), append([]Proposal{}, v.proposals...)) {
			t.Errorf("%q: %+v", v.text, got)
		}
	}
}

func TestHookDiagnosticsCarryClassificationAndAdvice(t *testing.T) {
	c := mustParse(t, minimal(t, "PostUp = resolvectl dns %i 10.77.0.1\nPostUp = iptables -A FORWARD -j ACCEPT\nPostUp = notify-admin", ""))
	defer c.Release()
	var hooks []Diagnostic
	for _, d := range c.Diagnostics {
		if d.Code == CodeIgnoredHook {
			hooks = append(hooks, d)
		}
	}
	if len(hooks) != 3 || hooks[0].Hook.Category != HookConvertible || hooks[1].Hook.Category != HookLinuxOnly || hooks[2].Hook.Category != HookNotConvertible {
		t.Fatalf("%+v", hooks)
	}
	if !strings.Contains(hooks[0].Message, "10.77.0.1") || !strings.Contains(hooks[1].Message, "iptables") || strings.Contains(hooks[1].Message, "macOS") || strings.Contains(hooks[1].Message, "Linux") ||
		strings.Contains(hooks[2].Message, "notify-admin") || strings.Contains(hooks[2].Message, "Apple") {
		t.Fatalf("%+v", hooks)
	}
}

func TestHooksConsentHashIsStableAndSensitive(t *testing.T) {
	hash := func(iface string) string {
		c := mustParse(t, minimal(t, iface, ""))
		defer c.Release()
		return c.Profile.HooksConsentHash()
	}
	a, b, c, none := hash("PostUp = one\nPreDown = two"), hash("PreDown = two\nPostUp = one"), hash("PostUp = one\nPreDown = twp"), hash("")
	if len(a) != 64 || a != b || a == c || none != "" {
		t.Fatal(a, b, c, none)
	}
}

func TestAmneziaKeysAreRefusedWithVariant(t *testing.T) {
	for _, key := range []string{"Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4", "I1", "I2", "I3", "I4", "I5", "J1", "ITime", "jc"} {
		_, err := Parse([]byte(minimal(t, key+" = <b 0xf6ab3267fa>", "")), nil)
		pe, ok := err.(*ParseError)
		if !ok || pe.UnsupportedVariant() != VariantAmneziaWG {
			t.Fatal(key, err)
		}
		d := pe.First()
		if d.Code != CodeAmneziaField || d.Severity != SeverityError || !strings.Contains(d.Message, "AmneziaWG") || !strings.Contains(d.Message, strings.ToUpper(key[:1])+key[1:]) || d.Line != 4 {
			t.Fatal(key, d)
		}
	}
	if _, err := Parse([]byte("[Device]\nName = x\n"), nil); err == nil || err.(*ParseError).UnsupportedVariant() != VariantAmneziaWG {
		t.Fatal("device section")
	}
}

func TestMissingDNSWarns(t *testing.T) {
	c := mustParse(t, string(conf(t, "no-dns")))
	defer c.Release()
	found := false
	for _, d := range c.Diagnostics {
		found = found || (d.Code == CodeMissingDNS && d.Severity == SeverityWarning &&
			strings.Contains(d.Message, "DNS queries will use the network's resolver and can leak outside the tunnel"))
	}
	with := mustParse(t, string(conf(t, "single-peer-full-tunnel")))
	defer with.Release()
	for _, d := range with.Diagnostics {
		if d.Code == CodeMissingDNS {
			t.Fatal("warned despite a DNS line")
		}
	}
	if !found {
		t.Fatal("no missing DNS warning")
	}
}

func TestTableOffIsNoRoutesSetting(t *testing.T) {
	off := mustParse(t, string(conf(t, "table-off")))
	defer off.Release()
	auto := mustParse(t, string(conf(t, "interop-ignored-table")))
	defer auto.Release()
	numbered := mustParse(t, minimal(t, "Table = 1234", ""))
	defer numbered.Release()
	warned := func(c *Configuration) bool {
		for _, d := range c.Diagnostics {
			if d.Code == CodeUnsupportedSetting {
				return true
			}
		}
		return false
	}
	if !off.Profile.Interface.InstallsNoRoutes || auto.Profile.Interface.InstallsNoRoutes || numbered.Profile.Interface.InstallsNoRoutes ||
		warned(off) || warned(auto) || !warned(numbered) || !strings.Contains(SerialisePublic(off.Profile), "Table = off") {
		t.Fatal("table handling")
	}
}

func TestOriginalExportThenReimportIsIdenticalForAllFixtures(t *testing.T) {
	for _, name := range []string{
		"single-peer-full-tunnel", "multi-peer-split", "ipv6-dual-stack", "with-hooks-rejected", "crlf-bom",
		"comments-and-whitespace", "server-two-peers", "interop-repeated-address", "interop-repeated-allowedips",
		"interop-repeated-dns", "interop-ignored-fwmark", "interop-ignored-postdown", "interop-ignored-postup",
		"interop-ignored-predown", "interop-ignored-preup", "interop-ignored-saveconfig", "interop-ignored-table",
		"hooks-classified", "table-off", "no-dns",
	} {
		t.Run(name, func(t *testing.T) {
			original := conf(t, name)
			first, err := Parse(original, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer first.Release()
			if first.Original.WasRedacted() {
				t.Fatal("fixture needed irreversible redaction")
			}
			exported, err := ExportOriginal(first.Original, first.Secrets)
			if err != nil {
				t.Fatal(err)
			}
			defer exported.Release()
			if !bytes.Equal(exported.Bytes(), original) {
				t.Fatal("export is not byte identical")
			}
			again, err := Parse(exported.Bytes(), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer again.Release()
			if !sameProfileValues(first.Profile, again.Profile) || fmt.Sprint(first.Profile.Hooks) != fmt.Sprint(again.Profile.Hooks) ||
				first.Profile.Interface.InstallsNoRoutes != again.Profile.Interface.InstallsNoRoutes ||
				len(first.Diagnostics) != len(again.Diagnostics) {
				t.Fatal("re-import differs")
			}
		})
	}
}

func TestAmneziaFixturesNameTheVariant(t *testing.T) {
	for _, name := range []string{"amnezia-fields-rejected", "amnezia-i-fields-rejected"} {
		_, err := Parse(conf(t, name), nil)
		pe, ok := err.(*ParseError)
		if !ok || pe.UnsupportedVariant() != VariantAmneziaWG {
			t.Fatal(name, err)
		}
	}
}

func TestHookDiagnosticsSayWhetherTheTextWasStored(t *testing.T) {
	outcome := func(iface string) Diagnostic {
		c := mustParse(t, minimal(t, iface, ""))
		defer c.Release()
		for _, d := range c.Diagnostics {
			if d.Code == CodeIgnoredHook {
				return d
			}
		}
		t.Fatal("no hook diagnostic for", iface)
		return Diagnostic{}
	}
	kept := outcome("PostUp = echo up")
	if kept.HookOutcome != HookRetained || !kept.HookRetained() {
		t.Fatalf("%+v", kept)
	}
	empty := outcome("PostUp =")
	if empty.HookOutcome != HookRemovedEmpty || empty.HookRetained() || !strings.Contains(empty.Message, "empty") {
		t.Fatalf("%+v", empty)
	}
	secret := outcome("PostUp = fixture --token " + strings.Repeat("A", 43) + "=")
	if secret.HookOutcome != HookRemovedKeyMaterial || secret.HookRetained() ||
		!strings.Contains(secret.Message, "removed because it contained key material") || strings.Contains(secret.Message, "AAAA") {
		t.Fatalf("%+v", secret)
	}
}
