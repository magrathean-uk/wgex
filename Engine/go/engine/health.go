// SPDX-License-Identifier: MIT

package engine

import (
	"context"
	"net/netip"
	"time"

	"github.com/magrathean-uk/wgex/engine/transport"
)

// Health timing (02-architecture §4.1). wireguard-go offers no hooks for
// handshakes or traffic, so the engine samples the counters IpcGetOperation
// exposes (tx_bytes, rx_bytes, last_handshake_time_*, endpoint) once per
// HealthPollInterval and derives the events from their deltas.
const (
	// HealthPollInterval is the sampling period.
	HealthPollInterval = time.Second
	// TxWithoutRxWindow is KeepaliveTimeout + RekeyTimeout: a peer that
	// received anything replies within KeepaliveTimeout, and an initiator
	// without a reply retries after RekeyTimeout.
	TxWithoutRxWindow = 15 * time.Second
	// RxEventInterval rate-limits rx events.
	RxEventInterval = 5 * time.Second
	// SendFailLogStreak: this many consecutive failed sends are logged once
	// per streak. Diagnostic only: failing sends never raise a window early,
	// because a short outage (wake, roam, a pf reload) must not flip the
	// status.
	SendFailLogStreak = 5
)

type peerHealth struct {
	tx, rx   uint64
	hs       time.Time
	endpoint string
	txSince  time.Time // first sample with tx growth or send attempts and no rx since; zero if none pending
	att      uint64    // send attempts at the previous sample
	windows  int       // txWithoutRx windows already reported for txSince
}

type healthTracker struct {
	window  time.Duration
	rxEvery time.Duration
	peers   map[[32]byte]*peerHealth
	lastRx  time.Time
	// lastSeen is the previous sample's time (tracker start before the first).
	lastSeen time.Time
}

func newHealthTracker(window, rxEvery time.Duration, start time.Time) *healthTracker {
	return &healthTracker{window: window, rxEvery: rxEvery, peers: make(map[[32]byte]*peerHealth), lastSeen: start}
}

type txWithoutRxEvent struct {
	Kind   string `json:"kind"`
	Peer   string `json:"peer"`
	Since  string `json:"since"`
	Window int    `json:"window"`
}

type handshakeEvent struct {
	Kind string `json:"kind"`
	Peer string `json:"peer"`
	At   string `json:"at"`
}

type rxEvent struct {
	Kind string `json:"kind"`
	At   string `json:"at"`
}

type endpointEvent struct {
	Kind     string `json:"kind"`
	Peer     string `json:"peer"`
	Endpoint string `json:"endpoint"`
}

func rfc3339(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

// Detection bound (protection semantics). "Sent" means outbound intent: bytes
// counted by wireguard-go (tx_bytes) or datagrams handed to the bind
// (SendAttempts), so sends that fail (EPERM, EHOSTUNREACH, ENETUNREACH from a
// firewall, pf or a dead interface) count too. A failing send never shortens
// the window: robustness against a false "not protected" (wake, roam, a pf
// reload, a few seconds of EHOSTUNREACH) matters more than a faster verdict.
//
// With traffic or failing sends the first txWithoutRx is raised
// TxWithoutRxWindow (15 s) after the last reply; the controller then forces a
// handshake and declares the peer lost one grace later (RekeyTimeout + 2 s = 7 s,
// scheduled at its due time) unless a handshake completes, so 22 s
// in total, about 22 to 23 s with HealthPollInterval sampling. An idle tunnel
// with PersistentKeepalive k has intent only when a keepalive goes out, so
// about k + 22 s. An idle tunnel without keepalive has no intent and is
// detected at the next traffic.
//
// observe consumes one sample and reports events through emit.
//
//   - handshakeCompleted when a peer's last handshake time advances;
//   - txWithoutRx when tx_bytes or SendAttempts grew (data, keepalive or
//     handshake initiation, whether or not the send succeeded) and rx_bytes
//     has not grown for window since the first such
//     sample, then again after every further window while it persists
//     (window 1, 2, ...), so the policy can count consecutive windows;
//   - rx when any peer's rx_bytes grew, at most once per rxEvery;
//   - endpointChanged when a peer's endpoint changes to a new non-empty value.
//
// SendAttempts is counted per destination endpoint, so when a peer's
// endpoint changes only the attempt baseline is rebased to the new endpoint's
// counter: endpointChanged is emitted, and the change is neither rx, recovery
// nor a new peer (txSince and the window count stay). Where tx_bytes of a peer
// grew, sends to its destination succeeded, and the attempts there say nothing
// about another peer that shares it. A peer seen for the first time, or whose
// tx_bytes or rx_bytes went backwards (it was replaced by a full
// configuration), starts a new baseline. Its own counters all accrued since the
// previous sample, so a handshake newer than that sample is reported, rx > 0
// counts as rx, and tx > 0 with rx == 0 starts a txWithoutRx window. The
// attempts are the destination's, not the peer's: they count only if the latest
// one is newer than the previous sample.
func (h *healthTracker) observe(now time.Time, st uapiState, emit func(EventKind, any)) {
	seen := make(map[[32]byte]bool, len(st.Peers))
	anyRx := false
	delivered := h.deliveredEndpoints(st)
	for _, p := range st.Peers {
		seen[p.PublicKey] = true
		hs := p.lastHandshake()
		ph, ok := h.peers[p.PublicKey]
		// Encoded only for a peer that has an event: idle samples have none.
		key := p.publicKeyBase64
		if !ok || p.TxBytes < ph.tx || p.RxBytes < ph.rx {
			nph := &peerHealth{tx: p.TxBytes, rx: p.RxBytes, att: p.SendAttempts, hs: hs, endpoint: p.Endpoint}
			h.peers[p.PublicKey] = nph
			if !hs.IsZero() && hs.After(h.lastSeen) {
				emit(EventHandshakeCompleted, handshakeEvent{Kind: "handshakeCompleted", Peer: key(), At: rfc3339(hs)})
			}
			switch {
			case p.RxBytes > 0:
				anyRx = true
			case p.TxBytes > 0 || (p.SendAttempts > 0 && p.SendLast.After(h.lastSeen) && !delivered[p.Endpoint]):
				nph.txSince = now
			}
			continue
		}
		if hs.After(ph.hs) {
			emit(EventHandshakeCompleted, handshakeEvent{Kind: "handshakeCompleted", Peer: key(), At: rfc3339(hs)})
		}
		ph.hs = hs
		// Attempts are per endpoint: a new endpoint's counter says nothing
		// about the old one's, so rebase without counting it as intent. A
		// counter below the baseline (its table entry was evicted and
		// restarted) counts as intent if it is above zero.
		attGrew := p.SendAttempts > ph.att || (p.SendAttempts < ph.att && p.SendAttempts > 0)
		attGrew = attGrew && !delivered[p.Endpoint]
		if p.Endpoint != "" && p.Endpoint != ph.endpoint {
			emit(EventEndpointChanged, endpointEvent{Kind: "endpointChanged", Peer: key(), Endpoint: p.Endpoint})
			attGrew = false
		}
		ph.endpoint = p.Endpoint

		rxGrew, txGrew := p.RxBytes > ph.rx, p.TxBytes > ph.tx || attGrew
		ph.rx, ph.tx, ph.att = p.RxBytes, p.TxBytes, p.SendAttempts
		switch {
		case rxGrew:
			anyRx = true
			ph.txSince, ph.windows = time.Time{}, 0
		case txGrew && ph.txSince.IsZero():
			ph.txSince = now
		}
		if !ph.txSince.IsZero() && (now.Sub(ph.txSince) >= time.Duration(ph.windows+1)*h.window) {
			ph.windows++
			emit(EventTxWithoutRx, txWithoutRxEvent{Kind: "txWithoutRx", Peer: key(), Since: rfc3339(ph.txSince), Window: ph.windows})
		}
	}
	for k := range h.peers {
		if !seen[k] {
			delete(h.peers, k)
		}
	}
	if anyRx && (h.lastRx.IsZero() || now.Sub(h.lastRx) >= h.rxEvery) {
		h.lastRx = now
		emit(EventRx, rxEvent{Kind: "rx", At: rfc3339(now)})
	}
	h.lastSeen = now
}

// deliveredEndpoints is the destinations some peer's tx_bytes grew for since
// the previous sample.
func (h *healthTracker) deliveredEndpoints(st uapiState) map[string]bool {
	delivered := make(map[string]bool)
	for _, p := range st.Peers {
		ph, ok := h.peers[p.PublicKey]
		if p.Endpoint != "" && ((!ok && p.TxBytes > 0) || (ok && p.TxBytes > ph.tx)) {
			delivered[p.Endpoint] = true
		}
	}
	return delivered
}

// attachSendStats copies the bind's per-endpoint send counters onto each peer
// (matched by its endpoint).
func attachSendStats(st *uapiState, b *transport.SwitchBind) {
	for i := range st.Peers {
		if ap, err := netip.ParseAddrPort(st.Peers[i].Endpoint); err == nil {
			ss := b.SendStatsFor(ap)
			st.Peers[i].SendAttempts, st.Peers[i].SendFailStreak = ss.Attempts, ss.FailStreak
			st.Peers[i].SendLast = ss.Last
			st.Peers[i].SendFailures = ss.Failures
		}
	}
}

// sendWarning is a logged streak of failing sends: the destination it was seen
// on, and how many sends to it had succeeded by then.
type sendWarning struct {
	endpoint  string
	succeeded uint64
}

// sendWarnings holds the peers whose failing-send streak was logged.
type sendWarnings map[[32]byte]sendWarning

// observe logs each streak once, and its end only when a send has succeeded
// since. A streak that a socket bump reset, or that belongs to another
// endpoint or a removed peer, is forgotten without a line.
func (w sendWarnings) observe(peers []uapiPeer, logf func(string, ...any)) {
	seen := make(map[[32]byte]bool, len(w))
	for _, p := range peers {
		succeeded := p.SendAttempts - p.SendFailures
		if old, ok := w[p.PublicKey]; ok {
			switch {
			case old.endpoint != p.Endpoint:
				delete(w, p.PublicKey)
			case p.SendFailStreak == 0:
				if succeeded > old.succeeded {
					logf("sends succeeding again for a peer")
				}
				delete(w, p.PublicKey)
			case succeeded > old.succeeded:
				delete(w, p.PublicKey) // it ended between two samples
			}
		}
		if _, ok := w[p.PublicKey]; !ok && p.SendFailStreak >= SendFailLogStreak {
			w[p.PublicKey] = sendWarning{p.Endpoint, succeeded}
			logf("sends failing: %d in a row for a peer", p.SendFailStreak)
		}
		if _, ok := w[p.PublicKey]; ok {
			seen[p.PublicKey] = true
		}
	}
	for k := range w {
		if !seen[k] {
			delete(w, k)
		}
	}
}

// runHealth samples the device until ctx ends.
func (e *Engine) runHealth(ctx context.Context, interval time.Duration, h *healthTracker) {
	defer e.bg.Done()
	t := time.NewTicker(interval)
	defer t.Stop()
	warned := sendWarnings{}
	logf := func(format string, args ...any) { e.logf(LogInfo, format, args...) }
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			st, err := e.sample()
			if err != nil {
				continue
			}
			// Wall clock, comparable with wireguard-go's handshake times.
			attachSendStats(&st, e.bind)
			warned.observe(st.Peers, logf)
			h.observe(time.Now(), st, e.disp.event)
		}
	}
}
