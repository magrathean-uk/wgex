// SPDX-License-Identifier: MIT
package profile

import (
	"bytes"
	"math"
	"strings"
	"testing"
)

func TestReviewRedactsAdjacentKeyFragments(t *testing.T) {
	key := strings.TrimSuffix(fixtureKey(t, "psk1.key"), "=")
	for _, wrap := range [][2]string{{"abcdefghijklmnop", ""}, {"", "abcdefghi"}, {"abc", "def"}, {"-", "+more"}} {
		c := mustParse(t, minimal(t, "", "")+"\n# "+wrap[0]+key+wrap[1]+"\n")
		for i := 0; i+8 <= len(key); i++ {
			if strings.Contains(c.Original.Text, key[i:i+8]) {
				t.Errorf("key fragment survived for adjacency %q", wrap)
				break
			}
		}
		c.Release()
	}
}

func TestReviewInvalidTypedCIDRs(t *testing.T) {
	for _, r := range []IPRange{{}, {Addr: AllIPv4.Addr, Bits: -1}, {Addr: AllIPv4.Addr, Bits: 33}} {
		t.Run(r.String(), func(t *testing.T) {
			defer func() {
				if recover() != nil {
					t.Error("validation panicked")
				}
			}()
			p := fixtureProfile(t)
			p.Peers[0].AllowedIPs = []IPRange{r}
			if !hasCode(p.Validate(false, nil), CodeInvalidCIDR) {
				t.Error("invalid CIDR accepted")
			}
		})
	}
}

func TestReviewHookIsOneReadableLine(t *testing.T) {
	for text, safe := range map[string]bool{
		"echo one\nPostDown = echo two": false, "echo one\rtwo": false, "echo one\u2028two": false, "echo one\u2029two": false,
		"echo \u202Eone": false, "echo\x00one": false, "echo\tone \u00e9": true,
	} {
		p := fixtureProfile(t)
		p.Hooks = []HookLine{{Phase: HookPostUp, Text: text, Retained: true}}
		if hasCode(p.Validate(false, nil), CodeControlCharacter) == safe {
			t.Errorf("hook %q: safe should be %v", text, safe)
		}
	}
}

func TestReviewTypedPortExclusionBounds(t *testing.T) {
	for _, port := range []PortExclusion{{1, 1025, TransportTCP}, {0, 1, TransportUDP}, {2, 1, TransportBoth}, {1, 1, "bogus"}} {
		p := fixtureProfile(t)
		p.Exclusions.Ports = []PortExclusion{port}
		if !hasCode(p.Validate(false, nil), CodeInvalidPort) {
			t.Errorf("invalid port accepted: %+v", port)
		}
	}
}

func TestReviewUnknownIPv6Policy(t *testing.T) {
	for _, value := range []IPv6Policy{"", "unknown"} {
		p := fixtureProfile(t)
		p.Peers[0].AllowedIPs = []IPRange{AllIPv4}
		p.Protection.IPv6Policy = value
		if !hasCode(p.Validate(false, nil), CodeIPv6PolicyRequired) {
			t.Errorf("policy %q accepted", value)
		}
	}
}

func TestReviewImportedCopyIsIndependent(t *testing.T) {
	p := fixtureProfile(t)
	p.Secrets.PresharedKeys[p.Peers[0].PublicKey] = DaemonStoreRef(NewUUID())
	p.Secrets.CarrierCredentials = map[TransportID]SecretRef{{1}: DaemonStoreRef(NewUUID())}
	p.Transport.Selection.Automatic.Order = []TransportID{{2}}
	p.Protection.DNSPolicy.Domains = []string{"one"}
	p.OnDemand.SSIDs = []string{"one"}
	p.Peers[0].Endpoint = &Endpoint{Host: "example.com", Port: 1}
	p.Peers[0].PersistentKeepalive = u16(10)
	copy := p.ImportedCopy(NewUUID(), MacOptions{})
	copy.Peers[0].AllowedIPs[0] = AllIPv4
	copy.Peers[0].Endpoint.Host = "changed"
	*copy.Peers[0].PersistentKeepalive = 20
	copy.Interface.Addresses[0] = AllIPv4
	copy.Interface.DNS[0] = DNSServer{}
	*copy.Interface.MTU = 1300
	copy.Secrets.PresharedKeys[p.Peers[0].PublicKey] = SecretRef{}
	copy.Secrets.CarrierCredentials[TransportID{1}] = SecretRef{}
	copy.Transport.Candidates[0].Name = "changed"
	copy.Transport.Selection.Automatic.Order[0] = TransportID{}
	copy.Protection.DNSPolicy.Domains[0] = "changed"
	copy.OnDemand.SSIDs[0] = "changed"
	if p.Peers[0].AllowedIPs[0] == AllIPv4 || p.Peers[0].Endpoint.Host == "changed" || *p.Peers[0].PersistentKeepalive != 10 || p.Interface.Addresses[0] == AllIPv4 || p.Interface.DNS[0] == (DNSServer{}) || *p.Interface.MTU != 1420 || p.Secrets.PresharedKeys[p.Peers[0].PublicKey] == (SecretRef{}) || p.Secrets.CarrierCredentials[TransportID{1}] == (SecretRef{}) || p.Transport.Candidates[0].Name == "changed" || p.Transport.Selection.Automatic.Order[0] == (TransportID{}) || p.Protection.DNSPolicy.Domains[0] == "changed" || p.OnDemand.SSIDs[0] == "changed" {
		t.Error("copy shares mutable state")
	}
}

func TestReviewRejectedSecretOffsetsWipe(t *testing.T) {
	for _, offset := range []int{-1, 1, math.MaxInt} {
		b := bytes.Repeat([]byte{0x5a}, keySize)
		_, err := NewSecrets(b, map[SecretRef]int{DaemonStoreRef(NewUUID()): offset})
		if err == nil || !zeroed(b) {
			t.Errorf("offset %d accepted or buffer not wiped", offset)
		}
	}
}

func TestImportedCopyOwnsHookSuggestions(t *testing.T) {
	c := mustParse(t, minimal(t, "PostUp = resolvectl dns %i 10.77.0.1", ""))
	defer c.Release()
	source := c.Profile.Hooks[0].Classification.Proposals
	copy := c.Profile.ImportedCopy(NewUUID(), MacOptions{})
	copy.Hooks[0].Classification.Proposals[0].Values[0] = "changed"
	if source[0].Values[0] != "10.77.0.1" {
		t.Fatal("values shared")
	}
	copy.Hooks[0].Classification.Proposals[0] = Proposal{Kind: ProposalRoute}
	if source[0].Kind != ProposalDNSServers {
		t.Fatal("proposals shared")
	}
}
