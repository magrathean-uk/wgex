// SPDX-License-Identifier: MIT
// Ports UAPIEncoderTests in UAPICodecTests.swift. The stats decoder is not part of profile parsing.

package profile

import (
	"bytes"
	"strings"
	"testing"
)

func TestFullDocumentsMatchGoldenBytes(t *testing.T) {
	for _, name := range []string{"single-peer-full-tunnel", "multi-peer-split", "ipv6-dual-stack"} {
		t.Run(name, func(t *testing.T) {
			c, err := Parse(conf(t, name), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Release()
			overrides := map[PublicKey]Endpoint{}
			if name == "multi-peer-split" {
				overrides[c.Profile.Peers[0].PublicKey], _ = ParseEndpoint("192.0.2.1:51820")
			}
			doc, err := FullUAPI(c.Profile, c.Secrets, overrides)
			if err != nil {
				t.Fatal(err)
			}
			defer doc.Release()
			if !bytes.Equal(doc.Bytes(), golden(t, name)) {
				t.Fatal("UAPI differs from golden")
			}
		})
	}
}

func TestEndpointUpdateMatchesGolden(t *testing.T) {
	c, err := Parse(conf(t, "single-peer-full-tunnel"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Release()
	e, _ := ParseEndpoint("[2001:db8::2]:51821")
	b, err := EndpointUpdates(map[PublicKey]Endpoint{c.Profile.Peers[0].PublicKey: e})
	if err != nil || !bytes.Equal(b, golden(t, "endpoint-update")) {
		t.Fatal("endpoint golden mismatch")
	}
}

func TestZeroPeerFullReplacementClearsPeers(t *testing.T) {
	c, _ := Parse(conf(t, "single-peer-full-tunnel"), nil)
	defer c.Release()
	p := c.Profile
	p.Peers = nil
	doc, err := FullUAPI(p, c.Secrets, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer doc.Release()
	text := string(doc.Bytes()) // throwaway fixture key only
	if !strings.Contains(text, "replace_peers=true\n") || strings.Contains(text, "public_key=") || strings.Contains(text, "fwmark") {
		t.Fatal("zero-peer document")
	}
}

func TestHostnameEndpointsRequireUnderlayResolution(t *testing.T) {
	c, _ := Parse(conf(t, "multi-peer-split"), nil)
	defer c.Release()
	if _, err := FullUAPI(c.Profile, c.Secrets, nil); err != ErrUnresolvedEndpoint {
		t.Fatal(err)
	}
	host, _ := ParseEndpoint("vpn.example.test:51820")
	if _, err := EndpointUpdates(map[PublicKey]Endpoint{c.Profile.Peers[0].PublicKey: host}); err != ErrUnresolvedEndpoint {
		t.Fatal(err)
	}
	if _, err := EndpointUpdates(map[PublicKey]Endpoint{c.Profile.Peers[0].PublicKey: {"192.0.2.1", 0}}); err != ErrInvalidPort {
		t.Fatal(err)
	}
}

func TestEndpointUpdatesHaveDeterministicOrder(t *testing.T) {
	c, _ := Parse(conf(t, "multi-peer-split"), nil)
	defer c.Release()
	a1, _ := ParseEndpoint("192.0.2.1:1")
	a2, _ := ParseEndpoint("[2001:db8::2]:2")
	first, second := c.Profile.Peers[0].PublicKey, c.Profile.Peers[1].PublicKey
	x, _ := EndpointUpdates(map[PublicKey]Endpoint{first: a1, second: a2})
	for i := 0; i < 20; i++ {
		y, _ := EndpointUpdates(map[PublicKey]Endpoint{second: a2, first: a1})
		if !bytes.Equal(x, y) {
			t.Fatal("order differs")
		}
	}
}

func TestFullUAPIRefusesInconsistentProfilesAndWipesPartialOutput(t *testing.T) {
	c, _ := Parse(conf(t, "multi-peer-split"), nil)
	defer c.Release()
	p := c.Profile
	p.Peers = append([]Peer(nil), p.Peers...)
	p.Peers[0].Endpoint = nil
	p.Peers[1].HasPresharedKey = true
	if _, err := FullUAPI(p, c.Secrets, nil); err != ErrInvalidProfile {
		t.Fatal(err)
	}
	p.Peers[1] = c.Profile.Peers[1]
	doc, err := FullUAPI(p, c.Secrets, nil)
	if err != nil {
		t.Fatal("corrected peers refused", err)
	}
	doc.Release()
	p.Peers = append(p.Peers, p.Peers[0])
	if _, err := FullUAPI(p, c.Secrets, nil); err != ErrInvalidProfile {
		t.Fatal(err)
	}
	var wiped []bool
	wipeObserver = func(b []byte) { wiped = append(wiped, zeroed(b)) }
	defer func() { wipeObserver = nil }()
	empty, _ := NewSecrets(nil, nil)
	q := c.Profile
	q.Peers = nil
	if doc, err := FullUAPI(q, empty, nil); err != ErrInvalidSecretReference || doc.Bytes() != nil || len(wiped) != 1 || !wiped[0] {
		t.Fatalf("missing key: %v %v", err, wiped)
	}
}
