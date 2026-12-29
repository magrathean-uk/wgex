// SPDX-License-Identifier: MIT
package engineport

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/magrathean-uk/wgex/engine/engine"
	"github.com/magrathean-uk/wgex/engine/wgexd/contract"
	"github.com/magrathean-uk/wgex/engine/wgexd/ports"
	wgtun "golang.zx2c4.com/wireguard/tun"
)

type fakeTUN struct {
	done   chan struct{}
	events chan wgtun.Event
	once   sync.Once
}

func newTUN() *fakeTUN                                          { return &fakeTUN{done: make(chan struct{}), events: make(chan wgtun.Event)} }
func (d *fakeTUN) File() *os.File                               { return nil }
func (d *fakeTUN) Read(_ [][]byte, _ []int, _ int) (int, error) { <-d.done; return 0, os.ErrClosed }
func (d *fakeTUN) Write(b [][]byte, _ int) (int, error)         { return len(b), nil }
func (d *fakeTUN) MTU() (int, error)                            { return 1420, nil }
func (d *fakeTUN) Name() (string, error)                        { return "synthetic0", nil }
func (d *fakeTUN) Events() <-chan wgtun.Event                   { return d.events }
func (d *fakeTUN) BatchSize() int                               { return 1 }
func (d *fakeTUN) Close() error                                 { d.once.Do(func() { close(d.done); close(d.events) }); return nil }

func fixture() (ports.Fence, ports.TunnelConfig) {
	return ports.Fence{Owner: "owner", ProfileID: "profile", Generation: 7}, ports.TunnelConfig{MTU: 1420, Configuration: []byte("private_key=" + strings.Repeat("1", 64) + "\nlisten_port=0\nreplace_peers=true\npublic_key=" + strings.Repeat("2", 64) + "\nreplace_allowed_ips=true\nallowed_ip=10.0.0.2/32\n")}
}
func adapter() *Adapter {
	return New(func(context.Context, ports.Fence, ports.TunnelConfig) (engine.Params, uint64, error) {
		return engine.Params{TUN: newTUN()}, 42, nil
	})
}
func failure(t *testing.T, err error, code contract.FailureCode) {
	t.Helper()
	var f contract.Failure
	if !errors.As(err, &f) || f.Code != code {
		t.Fatalf("failure = %v, want %v", err, code)
	}
}

func TestLifecycleAndPublicStatistics(t *testing.T) {
	ctx := context.Background()
	a := adapter()
	fence, cfg := fixture()
	if len(cfg.Configuration) == 0 {
		t.Fatal("empty fixture")
	}
	info, err := a.Start(ctx, fence, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Stop(ctx, info.Resource)
	if info.Name != "synthetic0" || info.Index != 42 || info.Resource.ID == "" {
		t.Fatalf("bad info: %+v", info)
	}
	again, err := a.Start(ctx, fence, cfg)
	if err != nil || again != info {
		t.Fatalf("idempotent start: %+v %v", again, err)
	}
	other := info.Resource
	other.Fence.Generation++
	_, err = a.Observe(ctx, other)
	failure(t, err, contract.PortNotOwned)
	failure(t, a.Stop(ctx, other), contract.PortNotOwned)
	_, err = a.Observe(ctx, info.Resource)
	if err != nil {
		t.Fatal(err)
	}
	stats, err := a.Statistics(ctx, info.Resource)
	if err != nil {
		t.Fatal(err)
	}
	if len(stats.Peers) != 1 || stats.Peers[0].PublicKey == "" {
		t.Fatalf("missing peer: %+v", stats)
	}
	b, err := json.Marshal(stats)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), strings.Repeat("1", 64)) || strings.Contains(string(b), "private_key") || strings.Contains(string(b), "preshared_key") {
		t.Fatal("secret in statistics")
	}
	changed := cfg
	changed.MTU++
	_, err = a.Start(ctx, fence, changed)
	failure(t, err, contract.Busy)
	if err = a.Stop(ctx, info.Resource); err != nil {
		t.Fatal(err)
	}
	if err = a.Stop(ctx, info.Resource); err != nil {
		t.Fatal(err)
	}
	_, err = a.Observe(ctx, info.Resource)
	failure(t, err, contract.PortNotOwned)
}

func TestSafeEventsAndBounds(t *testing.T) {
	a := adapter()
	r := ports.Resource{Fence: ports.Fence{Owner: "owner", ProfileID: "profile", Generation: 7}, ID: "fixture", Identity: "fixture"}
	key := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("p", 32)))
	data := []byte(`{"kind":"handshakeCompleted","peer":"` + key + `","at":"2026-12-03T10:00:00Z","private_key":"secret"}`)
	if len(data) == 0 {
		t.Fatal("empty fixture")
	}
	a.emit(r, engine.EventHandshakeCompleted, data)
	e := <-a.Events()
	if e.Resource != r || e.Peer != key || e.At.IsZero() {
		t.Fatalf("bad event %+v", e)
	}
	b, _ := json.Marshal(e)
	if strings.Contains(string(b), "secret") || strings.Contains(string(b), "private_key") {
		t.Fatal("secret in event")
	}
	a.emit(r, engine.EventEngine, []byte(`{"kind":"engine","event":"secret"}`))
	a.emit(r, engine.EventHandshakeCompleted, []byte(`{"kind":"handshakeCompleted","peer":"secret"}`))
	if len(a.events) != 0 {
		t.Fatal("accepted unsafe event")
	}
	for i := 0; i < 257; i++ {
		a.emit(r, engine.EventRx, []byte(`{"kind":"rx","at":"2026-12-03T10:00:00Z"}`))
	}
	if len(a.events) != 256 || a.DroppedEvents() != 1 {
		t.Fatal("queue not bounded")
	}
}
func TestCancellationAndFactoryFailure(t *testing.T) {
	fence, cfg := fixture()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := adapter().Start(ctx, fence, cfg)
	failure(t, err, contract.Cancelled)
	a := New(func(context.Context, ports.Fence, ports.TunnelConfig) (engine.Params, uint64, error) {
		return engine.Params{}, 0, errors.New("secret")
	})
	_, err = a.Start(context.Background(), fence, cfg)
	failure(t, err, contract.PortSystem)
	if strings.Contains(err.Error(), "secret") {
		t.Fatal("leaked error")
	}
	deadline, cancelDeadline := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancelDeadline()
	_, err = a.Start(deadline, fence, cfg)
	failure(t, err, contract.PortTimedOut)
}

func TestDeviceFailureEventAndConcurrentObservation(t *testing.T) {
	device := newTUN()
	builds := 0
	a := New(func(context.Context, ports.Fence, ports.TunnelConfig) (engine.Params, uint64, error) {
		builds++
		return engine.Params{TUN: device}, 42, nil
	})
	fence, cfg := fixture()
	info, err := a.Start(context.Background(), fence, cfg)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = a.Statistics(context.Background(), info.Resource)
			_, _ = a.Observe(context.Background(), info.Resource)
		}()
	}
	wg.Wait()
	_ = device.Close()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	for {
		select {
		case ev := <-a.Events():
			if ev.Name == "deviceClosed" {
				if ev.Resource != info.Resource || ev.Reason != engine.DeviceClosedTUN {
					t.Fatalf("wrong event: %+v", ev)
				}
				_, err = a.Observe(context.Background(), info.Resource)
				failure(t, err, contract.Disconnected)
				_, err = a.Start(context.Background(), fence, cfg)
				failure(t, err, contract.Disconnected)
				if builds != 1 {
					t.Fatal("built a second device", builds)
				}
				if err := a.Stop(context.Background(), info.Resource); err != nil {
					t.Fatal(err)
				}
				return
			}
		case <-timer.C:
			t.Fatal("missing real engine deviceClosed event")
		}
	}
}

const rxJSON = `{"kind":"rx","at":"2026-12-03T10:00:00Z"}`

func closedJSON(reason int32) []byte {
	b, _ := json.Marshal(map[string]any{"kind": "engine", "event": "deviceClosed", "reason": reason})
	return b
}
func res(gen contract.Generation, id string) ports.Resource {
	return ports.Resource{Fence: ports.Fence{Owner: "owner", ProfileID: "profile", Generation: gen}, ID: id, Identity: id}
}
func drain(a *Adapter) (closed []ports.Resource) {
	for {
		select {
		case ev := <-a.Events():
			if ev.Name == "deviceClosed" {
				closed = append(closed, ev.Resource)
			}
		default:
			return
		}
	}
}

func TestTerminalSurvivesFullQueue(t *testing.T) {
	a := adapter()
	r := res(7, "one")
	for i := 0; i < 300; i++ {
		a.emit(r, engine.EventRx, []byte(rxJSON))
	}
	a.emit(r, engine.EventEngine, closedJSON(engine.DeviceClosedTUN))
	a.emit(r, engine.EventEngine, closedJSON(engine.DeviceClosedTUN)) // duplicate
	a.emit(r, engine.EventRx, []byte(rxJSON))                         // later ordinary event dropped
	if len(a.events) != 256 {
		t.Fatalf("unbounded or short: %d", len(a.events))
	}
	got := drain(a)
	if len(got) != 1 || got[0] != r {
		t.Fatalf("terminal = %v", got)
	}
}

func TestTerminalNotAttributedToReplacement(t *testing.T) {
	a := adapter()
	for i := 0; i < 5; i++ {
		old, next := res(contract.Generation(i+1), "old"), res(contract.Generation(i+2), "new")
		for j := 0; j < 256; j++ {
			a.emit(old, engine.EventRx, []byte(rxJSON))
		}
		a.emit(old, engine.EventEngine, closedJSON(engine.DeviceClosedConfiguration))
		a.emit(next, engine.EventRx, []byte(rxJSON)) // replacement running; queue full
		got := drain(a)
		if len(got) != 1 || got[0] != old {
			t.Fatalf("round %d: %v", i, got)
		}
	}
}

func TestSlowConsumerAndConcurrentShutdown(t *testing.T) {
	a := adapter()
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			r := res(contract.Generation(g+1), "r")
			for i := 0; i < 2000; i++ {
				a.emit(r, engine.EventRx, []byte(rxJSON))
			}
			a.emit(r, engine.EventEngine, closedJSON(engine.DeviceClosedTUN))
		}(g)
	}
	seen := map[contract.Generation]int{}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	finished := false
	timeout := time.After(10 * time.Second)
	for !finished || len(a.events) > 0 {
		select {
		case ev := <-a.Events():
			if ev.Name == "deviceClosed" {
				seen[ev.Resource.Fence.Generation]++
			}
			time.Sleep(time.Microsecond) // slow consumer
		case <-done:
			finished = true
			done = nil
		case <-timeout:
			t.Fatal("stalled")
		}
	}
	for g := contract.Generation(1); g <= 8; g++ {
		if seen[g] != 1 {
			t.Fatalf("generation %d closed %d times", g, seen[g])
		}
	}
}

func TestDeviceClosedWithFullQueueThroughEngine(t *testing.T) {
	device := newTUN()
	a := New(func(context.Context, ports.Fence, ports.TunnelConfig) (engine.Params, uint64, error) {
		return engine.Params{TUN: device}, 42, nil
	})
	fence, cfg := fixture()
	info, err := a.Start(context.Background(), fence, cfg)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 300; i++ {
		a.emit(info.Resource, engine.EventRx, []byte(rxJSON))
	}
	_ = device.Close()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	for {
		select {
		case ev := <-a.Events():
			if ev.Name == "deviceClosed" {
				if ev.Resource != info.Resource {
					t.Fatal("wrong resource")
				}
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				if err := a.Stop(ctx, info.Resource); err != nil {
					t.Fatal(err)
				}
				return
			}
		case <-timer.C:
			t.Fatal("terminal event lost")
		}
	}
}

func TestRepeatedReconnects(t *testing.T) {
	ctx := context.Background()
	fence, cfg := fixture()
	for i := 0; i < 5; i++ {
		device := newTUN()
		a := New(func(context.Context, ports.Fence, ports.TunnelConfig) (engine.Params, uint64, error) {
			return engine.Params{TUN: device}, 42, nil
		})
		fence.Generation = contract.Generation(i + 1)
		info, err := a.Start(ctx, fence, cfg)
		if err != nil {
			t.Fatal(err)
		}
		_ = device.Close()
		deadline := time.After(5 * time.Second)
		for ok := false; !ok; {
			select {
			case ev := <-a.Events():
				if ev.Name == "deviceClosed" {
					if ev.Resource != info.Resource {
						t.Fatal("wrong generation")
					}
					ok = true
				}
			case <-deadline:
				t.Fatal("no terminal event")
			}
		}
		if err := a.Stop(ctx, info.Resource); err != nil {
			t.Fatal(err)
		}
	}
}
