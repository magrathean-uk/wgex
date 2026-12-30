// SPDX-License-Identifier: MIT

package engine

import (
	"fmt"
	"testing"
	"time"

	"github.com/magrathean-uk/wgex/engine/internal/testnet"
)

func TestPairTrafficAndHealthEvents(t *testing.T) {
	p := newPair(t, fastOptions(), "")
	mustGet(t, p.a, p.b)
	mustGet(t, p.b, p.a)

	st := p.a.stats(t)
	if len(st.Peers) != 1 || st.Peers[0].LastHandshakeTime == "" || st.Peers[0].RxBytes == 0 || st.Peers[0].TxBytes == 0 {
		t.Fatalf("stats after traffic: %+v", st)
	}
	if st.Peers[0].Endpoint != loopback(p.b.port) {
		t.Fatalf("endpoint %q, want %q", st.Peers[0].Endpoint, loopback(p.b.port))
	}
	waitFor(t, 3*time.Second, "handshakeCompleted and rx events", func() bool {
		return len(p.a.rec.eventsOf(EventHandshakeCompleted)) > 0 && len(p.a.rec.eventsOf(EventRx)) > 0
	})
	hs := p.a.rec.eventsOf(EventHandshakeCompleted)[0]
	if hs["kind"] != "handshakeCompleted" || hs["peer"] != st.Peers[0].PublicKey || hs["at"] == "" {
		t.Fatalf("handshake event %v", hs)
	}
	if n := len(p.a.rec.eventsOf(EventTxWithoutRx)); n != 0 {
		t.Fatalf("%d txWithoutRx events on a healthy pair", n)
	}
}

func TestUpdateEndpointsKeepsSession(t *testing.T) {
	p := newPair(t, fastOptions(), "")
	mustGet(t, p.a, p.b)
	sent, recv := p.a.rec.count(logSentInit)+p.b.rec.count(logSentInit), p.a.rec.count(logRecvInit)+p.b.rec.count(logRecvInit)
	hs := p.a.stats(t).Peers[0].LastHandshakeTime

	doc := fmt.Appendf(nil, "public_key=%s\nupdate_only=true\nendpoint=%s\n", hexKey(p.b.key.pub), loopback(p.b.port))
	if err := p.a.e.UpdateEndpoints(doc); err != nil {
		t.Fatal(err)
	}
	mustGet(t, p.a, p.b)
	mustGet(t, p.b, p.a)
	if s, r := p.a.rec.count(logSentInit)+p.b.rec.count(logSentInit), p.a.rec.count(logRecvInit)+p.b.rec.count(logRecvInit); s != sent || r != recv {
		t.Fatalf("handshakes after update_endpoints: sent %d->%d, received %d->%d", sent, s, recv, r)
	}
	st := p.a.stats(t)
	if st.Peers[0].LastHandshakeTime != hs {
		t.Fatalf("last handshake changed: %s -> %s", hs, st.Peers[0].LastHandshakeTime)
	}

	// An unknown peer is ignored, not created.
	stranger := newKeyPair(t)
	doc = fmt.Appendf(nil, "public_key=%s\nupdate_only=true\nendpoint=127.0.0.1:9\n", hexKey(stranger.pub))
	if err := p.a.e.UpdateEndpoints(doc); err != nil {
		t.Fatal(err)
	}
	if n := len(p.a.stats(t).Peers); n != 1 {
		t.Fatalf("%d peers after update for an unknown key", n)
	}
	for _, bad := range []string{
		fmt.Sprintf("public_key=%s\nendpoint=127.0.0.1:9\n", hexKey(p.b.key.pub)),
		fmt.Sprintf("public_key=%s\nupdate_only=true\nallowed_ip=0.0.0.0/0\n", hexKey(p.b.key.pub)),
		fmt.Sprintf("public_key=%s\nupdate_only=true\nendpoint=example.com:9\n", hexKey(p.b.key.pub)),
		"replace_peers=true\n",
	} {
		if err := p.a.e.UpdateEndpoints([]byte(bad)); CodeOf(err) != EINVAL {
			t.Errorf("update_endpoints(%q) = %v, want EINVAL", bad, err)
		}
	}
}

func TestForceHandshakeKeepsRoamedEndpoint(t *testing.T) {
	// B is configured with a wrong endpoint for A and learns A's real one by
	// roaming when A initiates.
	p := newPair(t, fastOptions(), "127.0.0.1:9")
	mustGet(t, p.a, p.b)
	roamed := loopback(p.a.port)
	waitFor(t, 2*time.Second, "B to roam to A's endpoint", func() bool {
		return p.b.stats(t).Peers[0].Endpoint == roamed
	})
	before := p.b.stats(t).Peers[0]
	sentB, recvA := p.b.rec.count(logSentInit), p.a.rec.count(logRecvInit)
	time.Sleep(10 * time.Millisecond) // handshake timestamps have wall-clock resolution

	if err := p.b.e.ForceHandshake(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, "a new handshake initiated by B", func() bool {
		st := p.b.stats(t).Peers[0]
		return p.b.rec.count(logSentInit) > sentB && p.a.rec.count(logRecvInit) > recvA &&
			laterHandshake(st.LastHandshakeTime, before.LastHandshakeTime)
	})
	after := p.b.stats(t)
	if len(after.Peers) != 1 || after.Peers[0].Endpoint != roamed {
		t.Fatalf("after force_handshake: %+v, want one peer at %s", after.Peers, roamed)
	}
	if after.Peers[0].RxBytes < before.RxBytes {
		t.Fatalf("peer counters reset (rx %d -> %d): the peer was replaced", before.RxBytes, after.Peers[0].RxBytes)
	}
	mustGet(t, p.b, p.a)
}

// One silent peer must not cost the others their sessions: only the peer asked
// for gets a new handshake.
func TestForceHandshakePeerKeepsOtherSessions(t *testing.T) {
	p := newPair(t, fastOptions(), "")
	silent, unknown := newKeyPair(t), newKeyPair(t)
	extra := fmt.Sprintf("public_key=%s\nallowed_ip=10.98.0.0/24\nendpoint=127.0.0.1:9\n", hexKey(silent.pub))
	if err := p.a.e.SetConfig(p.a.doc(p.b, p.a.port, loopback(p.b.port), extra)); err != nil {
		t.Fatal(err)
	}
	mustGet(t, p.a, p.b)
	sent, received := p.a.rec.count(logSentInit), p.b.rec.count(logRecvInit)

	if err := p.a.e.ForceHandshakePeer(silent.pub[:]); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, "an initiation to the silent peer", func() bool { return p.a.rec.count(logSentInit) > sent })
	mustGet(t, p.a, p.b)
	if got := p.b.rec.count(logRecvInit); got != received {
		t.Fatalf("the healthy peer saw %d new initiations", got-received)
	}

	time.Sleep(50 * time.Millisecond) // a peer drops initiations less than 20 ms apart
	if err := p.a.e.ForceHandshakePeer(p.b.key.pub[:]); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, "a new handshake with the peer asked for", func() bool { return p.b.rec.count(logRecvInit) > received })
	mustGet(t, p.a, p.b)

	if err := p.a.e.ForceHandshakePeer(unknown.pub[:]); err != nil {
		t.Fatalf("an unknown peer = %v, want it ignored", err)
	}
	if err := p.a.e.ForceHandshakePeer([]byte("short")); CodeOf(err) != EINVAL {
		t.Fatalf("a short key = %v, want EINVAL", err)
	}
}

func TestSetTransportUDPKeepsSession(t *testing.T) {
	p := newPair(t, fastOptions(), "")
	mustGet(t, p.a, p.b)
	sent := p.a.rec.count(logSentInit) + p.b.rec.count(logSentInit)

	if err := p.a.e.SetTransport([]byte(`{"kind":"udp"}`)); err != nil {
		t.Fatal(err)
	}
	if port := p.a.stats(t).ListenPort; port != p.a.port {
		t.Fatalf("listen port %d after rebind, want %d", port, p.a.port)
	}
	mustGet(t, p.a, p.b)
	mustGet(t, p.b, p.a)
	if s := p.a.rec.count(logSentInit) + p.b.rec.count(logSentInit); s != sent {
		t.Fatalf("handshake initiations %d -> %d after udp->udp", sent, s)
	}
	waitFor(t, time.Second, "transportChanged event", func() bool {
		for _, ev := range p.a.rec.eventsOf(EventEngine) {
			if ev["event"] == "transportChanged" {
				return true
			}
		}
		return false
	})
	for _, bad := range []string{`{"kind":"vless"}`, `{"kind":"udp","x":1}`, `not json`, `{"kind":"udp"} {}`} {
		if err := p.a.e.SetTransport([]byte(bad)); CodeOf(err) != EINVAL {
			t.Errorf("set_transport(%s) = %v, want EINVAL", bad, err)
		}
	}
}

// RT-03 (Go side): a rejected document restores the previous configuration
// and the device keeps running.
func TestSetConfigErrorRestoresPrevious(t *testing.T) {
	p := newPair(t, fastOptions(), "")
	mustGet(t, p.a, p.b)
	good := p.a.stats(t)

	cases := map[string][]byte{
		"invalid allowed_ip": p.a.doc(p.b, p.a.port, loopback(p.b.port), "allowed_ip=10.0.0.0/99\n"),
		"port in use":        p.a.doc(p.b, p.b.port, loopback(p.b.port), ""),
		"invalid keepalive":  p.a.doc(p.b, p.a.port, loopback(p.b.port), "persistent_keepalive_interval=70000\n"),
	}
	for name, doc := range cases {
		err := p.a.e.SetConfig(doc)
		if CodeOf(err) != ECONFIG {
			t.Fatalf("%s: set_config = %v, want ECONFIG", name, err)
		}
		st := p.a.stats(t)
		if st.ListenPort != good.ListenPort || len(st.Peers) != 1 || st.Peers[0].PublicKey != good.Peers[0].PublicKey ||
			st.Peers[0].Endpoint != good.Peers[0].Endpoint {
			t.Fatalf("%s: state after restore %+v, want %+v", name, st, good)
		}
		mustGet(t, p.a, p.b)
		mustGet(t, p.b, p.a)
	}
	waitFor(t, time.Second, "configRestored events", func() bool {
		restored := 0
		for _, ev := range p.a.rec.eventsOf(EventEngine) {
			if ev["event"] == "configRestored" {
				restored++
			}
		}
		return restored == len(cases)
	})

	// Shape errors are rejected before wireguard-go sees the document.
	// Complete but for the one fault, so that no other rule can refuse it.
	device := "private_key=" + hexKey(p.a.key.priv) + "\nlisten_port=0\n"
	complete := device + "replace_peers=true\n"
	if err := ValidateFullConfig([]byte(complete)); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{
		[]byte(device), // no replace_peers
		[]byte(complete + "update_only=true\n"),
		[]byte(complete + "private_key\n"),
		[]byte(device + "replace_peers=false\nreplace_peers=true\n"),
		[]byte(complete + "\nlisten_port=1\n"),
		[]byte(complete + "public_key=zz\n"),
		{},
	} {
		if err := p.a.e.SetConfig(bad); CodeOf(err) != EINVAL {
			t.Errorf("set_config(%q) = %v, want EINVAL", bad, err)
		}
	}
	mustGet(t, p.a, p.b)
}

func TestBumpSocketsRebindsToLoopback(t *testing.T) {
	p := newPair(t, fastOptions(), "")
	mustGet(t, p.a, p.b)
	lo, err := testnet.Loopback4()
	if err != nil {
		t.Skip(err)
	}
	if err := p.a.e.BumpSockets(uint32(lo.Index), uint32(lo.Index)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 3*time.Second, "socketsBumped ok", func() bool {
		for _, ev := range p.a.rec.eventsOf(EventEngine) {
			if ev["event"] == "socketsBumped" && ev["ok"] == true {
				return true
			}
		}
		return false
	})
	if v4, v6 := p.a.e.udp.Interfaces(); v4 != uint32(lo.Index) || v6 != uint32(lo.Index) {
		t.Fatalf("interfaces %d/%d, want %d", v4, v6, lo.Index)
	}
	if port := p.a.stats(t).ListenPort; port != p.a.port {
		t.Fatalf("listen port %d, want %d", port, p.a.port)
	}
	mustGet(t, p.a, p.b)
	mustGet(t, p.b, p.a)
}

// A handshake forced while the sockets are being rebound waits for them: sent
// at once it would be lost, and the next one would leave RekeyTimeout later.
func TestForceHandshakeWaitsForBump(t *testing.T) {
	p := newPair(t, fastOptions(), "")
	mustGet(t, p.a, p.b)
	time.Sleep(50 * time.Millisecond) // a peer drops initiations less than 20 ms apart
	sent, received := p.a.rec.count(logSentInit), p.b.rec.count(logRecvInit)
	// No interface has this index, so the first attempt fails.
	if err := p.a.e.BumpSockets(999999, 999999); err != nil {
		t.Fatal(err)
	}
	if err := p.a.e.ForceHandshake(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, "a failed attempt", func() bool { return p.a.rec.count("bump_sockets attempt 1") > 0 })
	if got := p.a.rec.count(logSentInit); got != sent {
		t.Fatalf("%d initiations left before the sockets were open", got-sent)
	}
	p.a.e.udp.SetInterfaces(0, 0) // the next attempt succeeds
	waitFor(t, 2*time.Second, "the initiation to arrive after the rebind", func() bool {
		return p.b.rec.count(logRecvInit) > received
	})
	if got := p.a.rec.count(logSentInit); got != sent+1 {
		t.Fatalf("%d initiations after the rebind, want 1", got-sent)
	}
	mustGet(t, p.a, p.b)

	// With no rebind under way the handshake leaves at once.
	time.Sleep(50 * time.Millisecond)
	received = p.b.rec.count(logRecvInit)
	if err := p.a.e.ForceHandshake(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, "an initiation without a rebind", func() bool { return p.b.rec.count(logRecvInit) > received })
}

// A newer bump takes over the handshake that waited for the one it replaces,
// and a bump that gives up drops it.
func TestDeferredHandshakeFollowsTheNewestBump(t *testing.T) {
	o := fastOptions()
	o.bumpInterval = 20 * time.Millisecond
	p := newPair(t, o, "")
	mustGet(t, p.a, p.b)
	time.Sleep(50 * time.Millisecond)
	received := p.b.rec.count(logRecvInit)
	if err := p.a.e.BumpSockets(999999, 999999); err != nil {
		t.Fatal(err)
	}
	if err := p.a.e.ForceHandshake(); err != nil {
		t.Fatal(err)
	}
	if err := p.a.e.BumpSockets(0, 0); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, "the waiting initiation after the newer bump", func() bool {
		return p.b.rec.count(logRecvInit) > received
	})

	if err := p.a.e.BumpSockets(999999, 999999); err != nil {
		t.Fatal(err)
	}
	if err := p.a.e.ForceHandshake(); err != nil {
		t.Fatal(err)
	}
	// Give-up runs every BumpAttempts rebind. Under -race those rebinds can
	// outlast two seconds when the rest of the engine suite is running.
	waitFor(t, 8*time.Second, "the bump to give up", func() bool {
		for _, ev := range p.a.rec.eventsOf(EventEngine) {
			if ev["event"] == "socketsBumped" && ev["ok"] == false {
				return true
			}
		}
		return false
	})
	p.a.e.bumpMu.Lock()
	defer p.a.e.bumpMu.Unlock()
	if p.a.e.bumping || p.a.e.handshakeDue {
		t.Fatal("a bump that gave up still holds a handshake back")
	}
}

func TestTxWithoutRxWhenPeerVanishes(t *testing.T) {
	o := fastOptions()
	o.txWindow = 600 * time.Millisecond
	p := newPair(t, o, "")
	mustGet(t, p.a, p.b)
	// The initial exchange is still settling when get returns (TCP teardown,
	// keepalives), and under race instrumentation it can even outlast the short
	// window. A receive that lands after the peer is stopped legitimately ends
	// the running series (see healthTracker.observe), so let a's counters go
	// quiet for several samples before stopping b.
	waitQuiet(t, p.a, 10*o.healthInterval)
	before := len(p.a.rec.eventsOf(EventTxWithoutRx))
	p.b.e.Close()
	// Traffic towards the vanished peer: tx grows, rx does not.
	go func() { _ = get(p.a, p.b, 3*time.Second) }()
	waitFor(t, 5*time.Second, "two txWithoutRx windows after the peer vanished", func() bool {
		return len(p.a.rec.eventsOf(EventTxWithoutRx)) >= before+2
	})
	// Only events after the quiet point count: a series left pending by the
	// initial exchange may already have reported its first window.
	evs := p.a.rec.eventsOf(EventTxWithoutRx)[before:]
	w0, w1 := evs[0]["window"].(float64), evs[1]["window"].(float64)
	if (before == 0 && w0 != 1) || w1 != w0+1 || evs[0]["since"] != evs[1]["since"] || evs[0]["since"] == "" {
		t.Fatalf("txWithoutRx events %v (%d earlier)", evs, before)
	}
}

// waitQuiet returns once a's byte counters have not changed for quiet.
func waitQuiet(t *testing.T, s *side, quiet time.Duration) {
	t.Helper()
	counters := func() (tx, rx uint64) {
		for _, pe := range s.stats(t).Peers {
			tx, rx = tx+pe.TxBytes, rx+pe.RxBytes
		}
		return
	}
	tx, rx := counters()
	since := time.Now()
	waitFor(t, 30*time.Second, "quiet byte counters", func() bool {
		if ntx, nrx := counters(); ntx != tx || nrx != rx {
			tx, rx, since = ntx, nrx, time.Now()
		}
		return time.Since(since) >= quiet
	})
}

// laterHandshake compares instants: RFC3339Nano trims trailing zeroes, so the
// strings do not sort by time.
func laterHandshake(a, b string) bool {
	at, errA := time.Parse(time.RFC3339Nano, a)
	bt, errB := time.Parse(time.RFC3339Nano, b)
	return errA == nil && errB == nil && at.After(bt)
}

func TestLaterHandshake(t *testing.T) {
	const tenth, later = "2026-01-01T00:00:00.1Z", "2026-01-01T00:00:00.12Z"
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{later, tenth, true}, {tenth, later, false}, {tenth, tenth, false},
		{"2026-01-01T00:00:00.1Z", "2026-01-01T00:00:00Z", true},
		{"", tenth, false}, {tenth, "", false},
	} {
		if laterHandshake(tc.a, tc.b) != tc.want {
			t.Errorf("laterHandshake(%q, %q) != %v", tc.a, tc.b, tc.want)
		}
	}
}
