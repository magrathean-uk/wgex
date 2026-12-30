// SPDX-License-Identifier: MIT
// Package engineport adapts the Go WireGuard engine to the daemon engine port.
package engineport

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/magrathean-uk/wgex/engine/engine"
	"github.com/magrathean-uk/wgex/engine/wgexd/contract"
	"github.com/magrathean-uk/wgex/engine/wgexd/ports"
)

// DeviceFactory supplies a platform-owned TUN and its interface index. The
// engine takes ownership of Params.TUN, including on engine.New failure.
// Configuration contains secret bytes and must not be retained by the factory.
type DeviceFactory func(context.Context, ports.Fence, ports.TunnelConfig) (engine.Params, uint64, error)

// Event is a deliberately restricted subset of engine callbacks. Events are
// bound to the exact resource and contain no arbitrary engine text or logs.
type Event struct {
	Resource ports.Resource
	Kind     engine.EventKind
	Name     string
	Peer     string
	Endpoint string
	At       time.Time
	Since    time.Time
	Window   int
	Reason   int32
	OK       bool
	Attempts int
}

// Stats is the engine's public-only statistics DTO; it contains no private or
// preshared keys. Peer public keys and observed endpoints are public metadata.
type Stats = engine.PublicStats

type Adapter struct {
	mu      sync.Mutex
	factory DeviceFactory
	current *instance
	events  chan Event
	dropped atomic.Uint64

	// sendMu serialises producers only; it is never held across Adapter.mu, so
	// an engine callback cannot stall Start/Stop. With one producer at a time
	// the consumer is the only other party removing from the queue.
	sendMu       sync.Mutex
	lastTerminal ports.Resource
	haveTerminal bool
}
type instance struct {
	engine     *engine.Engine
	info       ports.TunnelInfo
	configHash [32]byte
	closing    bool
}

// New creates a single-tunnel adapter. Events is a bounded, non-blocking queue.
func New(factory DeviceFactory) *Adapter {
	return &Adapter{factory: factory, events: make(chan Event, 256)}
}
func (a *Adapter) Events() <-chan Event  { return a.events }
func (a *Adapter) DroppedEvents() uint64 { return a.dropped.Load() }

var _ ports.Engine = (*Adapter)(nil)

func fail(code contract.FailureCode) error { return contract.Failure{Code: code} }
func contextError(ctx context.Context) error {
	if ctx.Err() == context.DeadlineExceeded {
		return fail(contract.PortTimedOut)
	}
	if ctx.Err() != nil {
		return fail(contract.Cancelled)
	}
	return nil
}
func configDigest(c ports.TunnelConfig) [32]byte {
	h := sha256.New()
	// Explicit JSON delimiters avoid ambiguity between addresses, MTU and UAPI.
	_ = json.NewEncoder(h).Encode(struct {
		Addresses []netip.Prefix
		MTU       int
	}{c.Addresses, c.MTU})
	_, _ = h.Write(c.Configuration)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}
func (a *Adapter) Start(ctx context.Context, fence ports.Fence, cfg ports.TunnelConfig) (ports.TunnelInfo, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := contextError(ctx); err != nil {
		return ports.TunnelInfo{}, err
	}
	if fence.Owner == "" || fence.ProfileID == "" || fence.Generation == 0 || a.factory == nil {
		return ports.TunnelInfo{}, fail(contract.PortSystem)
	}
	hash := configDigest(cfg)
	if a.current != nil {
		if !a.current.closing && a.current.info.Resource.Fence == fence && a.current.configHash == hash {
			// The device may have failed since; the instance stays for Stop.
			if !a.aliveLocked() {
				return ports.TunnelInfo{}, fail(contract.Disconnected)
			}
			return a.current.info, nil
		}
		return ports.TunnelInfo{}, fail(contract.Busy)
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return ports.TunnelInfo{}, fail(contract.PortSystem)
	}
	res := ports.Resource{Fence: fence, ID: hex.EncodeToString(id[:]), Identity: hex.EncodeToString(id[:])}
	p, index, err := a.factory(ctx, fence, cfg)
	if err != nil {
		return ports.TunnelInfo{}, fail(contract.PortSystem)
	}
	// The adapter owns callbacks; do not forward arbitrary log or event text.
	p.Log = nil
	p.LogLevel = engine.LogLevelOff
	p.Event = func(kind engine.EventKind, data []byte) { a.emit(res, kind, data) }
	e, err := engine.New(p)
	if err != nil {
		return ports.TunnelInfo{}, fail(contract.PortSystem)
	}
	if err = contextError(ctx); err == nil {
		if e.SetConfig(cfg.Configuration) != nil {
			err = fail(contract.PortSystem)
		}
	}
	if err == nil {
		err = contextError(ctx)
	}
	if err == nil {
		if e.Up() != nil {
			err = fail(contract.PortSystem)
		}
	}
	if err == nil {
		err = contextError(ctx)
	}
	if err != nil {
		e.Close()
		return ports.TunnelInfo{}, err
	}
	info := ports.TunnelInfo{Resource: res, Name: e.TunName(), Index: index}
	a.current = &instance{engine: e, info: info, configHash: hash}
	return info, nil
}

func (a *Adapter) match(r ports.Resource) bool {
	return a.current != nil && a.current.info.Resource == r
}

// aliveLocked reports that the current instance still has a working device.
func (a *Adapter) aliveLocked() bool {
	if a.current.closing {
		return false
	}
	_, err := a.current.engine.PublicStatsJSON()
	return err == nil
}
func (a *Adapter) Stop(ctx context.Context, r ports.Resource) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := contextError(ctx); err != nil {
		return err
	}
	if a.current == nil {
		return nil
	}
	if !a.match(r) {
		return fail(contract.PortNotOwned)
	}
	a.current.closing = true
	a.current.engine.CloseAsync()
	select {
	case <-a.current.engine.Done():
		a.current = nil
		return nil
	case <-ctx.Done():
		return contextError(ctx)
	}
}
func (a *Adapter) Observe(ctx context.Context, r ports.Resource) (ports.TunnelInfo, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := contextError(ctx); err != nil {
		return ports.TunnelInfo{}, err
	}
	if !a.match(r) {
		return ports.TunnelInfo{}, fail(contract.PortNotOwned)
	}
	if !a.aliveLocked() {
		return ports.TunnelInfo{}, fail(contract.Disconnected)
	}
	return a.current.info, nil
}
func (a *Adapter) Statistics(ctx context.Context, r ports.Resource) (Stats, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := contextError(ctx); err != nil {
		return Stats{}, err
	}
	if !a.match(r) {
		return Stats{}, fail(contract.PortNotOwned)
	}
	if a.current.closing {
		return Stats{}, fail(contract.Disconnected)
	}
	b, err := a.current.engine.PublicStatsJSON()
	if err != nil {
		return Stats{}, fail(contract.Disconnected)
	}
	var s Stats
	if json.Unmarshal(b, &s) != nil {
		return Stats{}, fail(contract.PortSystem)
	}
	return s, nil
}

func (a *Adapter) emit(r ports.Resource, kind engine.EventKind, data []byte) {
	var raw struct {
		Kind     string `json:"kind"`
		Event    string `json:"event"`
		Peer     string `json:"peer"`
		Endpoint string `json:"endpoint"`
		At       string `json:"at"`
		Since    string `json:"since"`
		Window   int    `json:"window"`
		Reason   int32  `json:"reason"`
		OK       bool   `json:"ok"`
		Attempts int    `json:"attempts"`
	}
	if json.Unmarshal(data, &raw) != nil {
		return
	}
	ev := Event{Resource: r, Kind: kind}
	switch kind {
	case engine.EventEngine:
		if raw.Kind != "engine" {
			return
		}
		switch raw.Event {
		case "deviceClosed", "configRestored", "socketsBumped", "transportChanged":
			ev.Name = raw.Event
			if raw.Event == "deviceClosed" {
				if raw.Reason != engine.DeviceClosedTUN && raw.Reason != engine.DeviceClosedConfiguration {
					return
				}
				ev.Reason = raw.Reason
			}
			if raw.Event == "socketsBumped" {
				if raw.Attempts < 1 || raw.Attempts > engine.BumpAttempts {
					return
				}
				ev.OK, ev.Attempts = raw.OK, raw.Attempts
			}
		default:
			return
		}
	case engine.EventHandshakeCompleted, engine.EventTxWithoutRx, engine.EventEndpointChanged:
		expected := map[engine.EventKind]string{engine.EventHandshakeCompleted: "handshakeCompleted", engine.EventTxWithoutRx: "txWithoutRx", engine.EventEndpointChanged: "endpointChanged"}[kind]
		if raw.Kind != expected {
			return
		}
		key, err := base64.StdEncoding.DecodeString(raw.Peer)
		if err != nil || len(key) != 32 {
			return
		}
		ev.Peer = base64.StdEncoding.EncodeToString(key)
		if kind == engine.EventEndpointChanged {
			ep, err := netip.ParseAddrPort(raw.Endpoint)
			if err != nil {
				return
			}
			ev.Endpoint = ep.String()
		}
		if kind == engine.EventTxWithoutRx {
			if raw.Window < 1 {
				return
			}
			ev.Window = raw.Window
			ev.Since, err = time.Parse(time.RFC3339Nano, raw.Since)
			if err != nil {
				return
			}
		}
		if kind == engine.EventHandshakeCompleted {
			ev.At, err = time.Parse(time.RFC3339Nano, raw.At)
			if err != nil {
				return
			}
		}
	case engine.EventRx:
		if raw.Kind != "rx" {
			return
		}
		var err error
		ev.At, err = time.Parse(time.RFC3339Nano, raw.At)
		if err != nil {
			return
		}
	default:
		return
	}
	a.deliver(ev)
}

// deliver enqueues ev without ever blocking. Ordinary events are dropped (and
// counted) when the queue is full. A terminal deviceClosed event is state, not
// telemetry: it is delivered at most once per resource, and when the queue is
// full the oldest queued event is evicted to make room, so the consumer always
// observes closure for the right resource while memory stays bounded.
func (a *Adapter) deliver(ev Event) {
	a.sendMu.Lock()
	defer a.sendMu.Unlock()
	terminal := ev.Kind == engine.EventEngine && ev.Name == "deviceClosed"
	if terminal {
		if a.haveTerminal && a.lastTerminal == ev.Resource {
			return
		}
		a.lastTerminal, a.haveTerminal = ev.Resource, true
	}
	for {
		select {
		case a.events <- ev:
			return
		default:
		}
		if !terminal {
			a.dropped.Add(1)
			return
		}
		select {
		case <-a.events:
			a.dropped.Add(1)
		default:
		}
	}
}
