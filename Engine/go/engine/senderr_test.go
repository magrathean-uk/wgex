// SPDX-License-Identifier: MIT

package engine

import (
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/magrathean-uk/wgex/engine/transport"
)

// failingInner is the real UDP transport whose sends fail the way a firewall
// or a dead interface makes them fail: the error returns, tx_bytes never grows.
type failingInner struct{ transport.Inner }

func (failingInner) Send([]byte, netip.AddrPort) error { return syscall.EPERM }

// With every send failing, wireguard-go's tx_bytes stays flat; the engine must
// still report txWithoutRx (P2: the tunnel stayed "Protected" for 97 s).
func TestTxWithoutRxWhenSendsFail(t *testing.T) {
	o := fastOptions()
	o.txWindow = 600 * time.Millisecond
	p := newPair(t, o, "")
	mustGet(t, p.a, p.b)
	waitQuiet(t, p.a, 10*o.healthInterval)
	before := len(p.a.rec.eventsOf(EventTxWithoutRx))
	if err := p.a.e.bind.Swap(failingInner{p.a.e.udp}); err != nil {
		t.Fatal(err)
	}
	go func() { _ = get(p.a, p.b, 3*time.Second) }()
	waitFor(t, 5*time.Second, "txWithoutRx while every send fails", func() bool {
		return len(p.a.rec.eventsOf(EventTxWithoutRx)) > before
	})
}

// sendRig drives the real health tracker with counters taken from a real
// SwitchBind (attachSendStats, as runHealth does), so endpoint keys are used.
type sendRig struct {
	t      *testing.T
	bind   *transport.SwitchBind
	inner  *errInner
	h      *healthTracker
	t0     time.Time
	pk     [32]byte
	tx, rx uint64
	got    []EventKind
	win    []txWithoutRxEvent
}

type errInner struct {
	mu  sync.Mutex
	err error
}

func (*errInner) Kind() string                                     { return "udp" }
func (*errInner) Open(uint16, *transport.Receiver) (uint16, error) { return 1, nil }
func (*errInner) Close() error                                     { return nil }
func (i *errInner) Send([]byte, netip.AddrPort) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.err
}
func (i *errInner) set(err error) { i.mu.Lock(); i.err = err; i.mu.Unlock() }

func newSendRig(t *testing.T) *sendRig {
	in := &errInner{}
	b := transport.New(in)
	if _, _, err := b.Open(0); err != nil {
		t.Fatal(err)
	}
	// time.Now carries a monotonic reading, as in production.
	t0 := time.Now()
	r := &sendRig{t: t, bind: b, inner: in, t0: t0, pk: [32]byte{7}}
	r.h = newHealthTracker(15*time.Second, 5*time.Second, t0.Add(-time.Second))
	return r
}

// send hands n datagrams for endpoint to the bind; ok=false makes them fail.
func (r *sendRig) send(endpoint string, n int, ok bool) {
	if ok {
		r.inner.set(nil)
	} else {
		r.inner.set(syscall.EHOSTUNREACH)
	}
	ep, err := r.bind.ParseEndpoint(endpoint)
	if err != nil {
		r.t.Fatal(err)
	}
	for range n {
		_ = r.bind.Send([][]byte{{1}}, ep)
		if ok {
			r.tx += 32 // wireguard-go counts tx_bytes only for sends that succeeded
		}
	}
}

func (r *sendRig) sample(sec int, endpoint string) {
	st := uapiState{Peers: []uapiPeer{{PublicKey: r.pk, Endpoint: endpoint, TxBytes: r.tx, RxBytes: r.rx}}}
	attachSendStats(&st, r.bind)
	r.h.observe(r.t0.Add(time.Duration(sec)*time.Second), st, func(k EventKind, v any) {
		r.got = append(r.got, k)
		if w, ok := v.(txWithoutRxEvent); ok {
			r.win = append(r.win, w)
		}
	})
}

func (r *sendRig) take() []EventKind { g := r.got; r.got = nil; return g }

// A peer endpoint change (rotateCandidates, a refresh, a roam) with real
// per-endpoint counters: endpointChanged is emitted, the change is not rx or
// recovery, and the pending window keeps its start.
func TestEndpointChangeKeepsWindowAndEmitsEvent(t *testing.T) {
	r := newSendRig(t)
	const a, b = "192.0.2.1:51820", "192.0.2.2:51820"
	r.rx = 100 // the peer answered once, earlier
	r.sample(0, a)
	r.take()
	r.send(a, 40, true) // traffic, replies have stopped
	r.sample(1, a)
	r.send(b, 3, true) // the endpoint moves
	r.sample(5, b)
	if g := r.take(); len(g) != 1 || g[0] != EventEndpointChanged {
		t.Fatalf("endpoint change emitted %v, want only endpointChanged", g)
	}
	r.send(b, 1, true)
	r.sample(15, b)
	if g := r.take(); len(g) != 0 {
		t.Fatalf("before the window: %v", g)
	}
	r.sample(16, b)
	if len(r.win) != 1 || r.win[0].Window != 1 || r.win[0].Since != rfc3339(r.t0.Add(time.Second)) {
		t.Fatalf("window lost its start across the endpoint change: %+v", r.win)
	}
}

// Roaming back to an endpoint used earlier must not turn its old lifetime
// counters (or an old failure streak) into fresh intent.
func TestRoamBackToEarlierEndpointIsNotIntent(t *testing.T) {
	r := newSendRig(t)
	const a, b = "192.0.2.1:51820", "192.0.2.2:51820"
	r.send(a, 30, false) // a once failed heavily
	r.rx = 100
	r.sample(0, a)
	r.take()
	r.win = nil
	r.send(b, 2, false) // failed sends: attempts move, tx_bytes does not
	r.sample(1, b)
	r.send(b, 1, false)
	r.take()
	r.sample(2, a) // back to a: its counters are 30 attempts old
	if g := r.take(); len(g) != 1 || g[0] != EventEndpointChanged {
		t.Fatalf("roam back emitted %v", g)
	}
	for sec := 3; sec <= 60; sec++ {
		r.sample(sec, a)
	}
	if g := r.take(); len(g) != 0 || len(r.win) != 0 {
		t.Fatalf("stale counters of the old endpoint raised %v %+v", g, r.win)
	}
}

// A peer that replaces another one at the same destination does not take over
// its send attempts; its own first send, although it fails, is intent.
func TestReplacementPeerDoesNotInheritTheDestinationsAttempts(t *testing.T) {
	r := newSendRig(t)
	const a = "192.0.2.1:51820"
	r.send(a, 3, true)
	r.rx = 100
	r.sample(0, a)
	r.sample(1, a) // the last attempt is now older than the previous sample
	r.take()
	r.pk, r.tx, r.rx = [32]byte{8}, 0, 0
	for sec := 2; sec <= 40; sec++ {
		r.sample(sec, a)
	}
	if len(r.win) != 0 {
		t.Fatalf("an idle new peer raised %+v", r.win)
	}
}

func TestNewPeersFailedFirstSendStartsAWindow(t *testing.T) {
	r := newSendRig(t)
	const a = "192.0.2.1:51820"
	r.sample(0, a)
	r.take()
	r.pk = [32]byte{8}
	r.send(a, 1, false)
	r.sample(1, a)
	r.sample(15, a)
	if len(r.win) != 0 {
		t.Fatalf("before the window: %+v", r.win)
	}
	r.sample(16, a)
	if len(r.win) != 1 || r.win[0].Since != rfc3339(r.t0.Add(time.Second)) {
		t.Fatalf("want one window from the first sample of the peer, got %+v", r.win)
	}
}

// Two peers may name one destination: what reaches it for one is not intent of
// the other.
func TestSharedDestinationSendsOfOnePeerAreNotAnothersIntent(t *testing.T) {
	r := newSendRig(t)
	const a = "192.0.2.1:51820"
	busy, idle := [32]byte{7}, [32]byte{8}
	rx := uint64(0)
	for sec := 0; sec <= 40; sec++ {
		r.send(a, 1, true)
		rx += 32 // the busy peer is answered
		st := uapiState{Peers: []uapiPeer{
			{PublicKey: busy, Endpoint: a, TxBytes: r.tx, RxBytes: rx},
			{PublicKey: idle, Endpoint: a},
		}}
		attachSendStats(&st, r.bind)
		r.h.observe(r.t0.Add(time.Duration(sec)*time.Second), st, func(_ EventKind, v any) {
			if w, ok := v.(txWithoutRxEvent); ok {
				r.win = append(r.win, w)
			}
		})
	}
	if len(r.win) != 0 {
		t.Fatalf("the idle peer raised %+v", r.win)
	}
}

// Failing sends are outbound intent, but never shorten the window: a few
// seconds of EHOSTUNREACH (wake, roam, a pf reload) must not raise it early.
func TestFailingSendsCountAsIntentButNeverRaiseTheWindowEarly(t *testing.T) {
	r := newSendRig(t)
	const a = "192.0.2.1:51820"
	r.sample(0, a)
	for sec := 1; sec <= 8; sec++ { // eight seconds of failures, one datagram each
		r.send(a, 1, false)
		r.sample(sec, a)
	}
	for sec := 9; sec <= 14; sec++ { // then the path is back, but the peer has not replied yet
		r.send(a, 1, true)
		r.sample(sec, a)
	}
	if len(r.win) != 0 {
		t.Fatalf("window raised before %v: %+v", TxWithoutRxWindow, r.win)
	}
	r.sample(16, a)
	if len(r.win) != 1 || r.win[0].Since != rfc3339(r.t0.Add(time.Second)) {
		t.Fatalf("window 1 should start at the first failed send: %+v", r.win)
	}
	// Intent is the same for a keepalive-only tunnel whose peer never replies.
	r = newSendRig(t)
	r.sample(0, a)
	r.send(a, 1, false)
	r.sample(1, a)
	r.send(a, 1, false)
	r.sample(26, a)
	if len(r.win) != 1 {
		t.Fatalf("keepalive-only tunnel: %+v", r.win)
	}
}

// Replies end every episode, including one that has failing sends.
func TestReplyEndsFailingSendEpisode(t *testing.T) {
	r := newSendRig(t)
	const a = "192.0.2.1:51820"
	r.sample(0, a)
	r.send(a, 3, false)
	r.sample(1, a)
	r.rx = 50
	r.sample(10, a)
	r.take()
	r.sample(40, a)
	if len(r.win) != 0 {
		t.Fatalf("window after a reply: %+v", r.win)
	}
}

func TestSendWarningNeedsASendToEnd(t *testing.T) {
	var lines []string
	w := sendWarnings{}
	key := [32]byte{1}
	sample := func(endpoint string, attempts, failures, streak uint64) int {
		before := len(lines)
		w.observe([]uapiPeer{{PublicKey: key, Endpoint: endpoint, SendAttempts: attempts, SendFailures: failures, SendFailStreak: streak}},
			func(f string, _ ...any) { lines = append(lines, f) })
		return len(lines) - before
	}
	const a, b = "192.0.2.1:1", "192.0.2.2:1"
	if sample(a, 5, 5, 5) != 1 || sample(a, 9, 9, 9) != 0 {
		t.Fatal("not warned once", lines)
	}
	if sample(a, 9, 9, 0) != 0 || len(w) != 0 {
		t.Fatal("a reset counted as a success", lines)
	}
	if sample(a, 14, 14, 5) != 1 || sample(a, 15, 14, 0) != 1 || !strings.Contains(lines[len(lines)-1], "succeeding") {
		t.Fatal("success not reported", lines)
	}
	if sample(a, 20, 19, 5) != 1 || sample(b, 0, 0, 0) != 0 || len(w) != 0 {
		t.Fatal("endpoint change", lines)
	}
	sample(a, 25, 24, 5)
	w.observe(nil, func(string, ...any) {})
	if len(w) != 0 || sample(a, 25, 24, 5) != 1 {
		t.Fatal("removed peer kept", lines)
	}
}
