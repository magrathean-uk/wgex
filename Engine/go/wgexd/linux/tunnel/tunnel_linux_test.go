// SPDX-License-Identifier: MIT
package tunnel

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/magrathean-uk/wgex/engine/engine"
	"github.com/magrathean-uk/wgex/engine/wgexd/contract"
	"github.com/magrathean-uk/wgex/engine/wgexd/ports"
	"golang.zx2c4.com/wireguard/tun"
)

type fakeDevice struct {
	closed bool
	events chan tun.Event
}

func TestRealTUNIdleAndEngine(t *testing.T) {
	if os.Getenv("WGEX_TEST_TUN") != "1" {
		t.Skip("set WGEX_TEST_TUN=1 in privileged isolated container")
	}
	t.Run("idle read blocks", func(t *testing.T) {
		r, c := fixture()
		m := New()
		_, dev, err := m.Create(context.Background(), r, c)
		if err != nil {
			t.Fatal(err)
		}
		result := make(chan error, 1)
		go func() {
			bufs, sizes := [][]byte{make([]byte, 65536)}, make([]int, 1)
			for {
				if _, err := dev.Read(bufs, sizes, 0); err != nil {
					result <- err
					return
				}
			}
		}()
		returned := false
		select {
		case err := <-result:
			returned = true
			t.Errorf("idle read returned: %v", err)
		case <-time.After(time.Second):
		}
		if err := m.Remove(context.Background(), r); err != nil {
			t.Fatal(err)
		}
		if !returned {
			select {
			case <-result:
			case <-time.After(3 * time.Second):
				t.Fatal("read did not unblock on close")
			}
		}
	})
	t.Run("engine remains up", func(t *testing.T) {
		r, c := fixture()
		m := New()
		_, dev, err := m.Create(context.Background(), r, c)
		if err != nil {
			t.Fatal(err)
		}
		defer m.Remove(context.Background(), r)
		closed := make(chan struct{}, 1)
		e, err := engine.New(engine.Params{TUN: dev, Event: func(_ engine.EventKind, data []byte) {
			var event struct {
				Event string `json:"event"`
			}
			if json.Unmarshal(data, &event) == nil && event.Event == "deviceClosed" {
				select {
				case closed <- struct{}{}:
				default:
				}
			}
		}})
		if err != nil {
			t.Fatal(err)
		}
		defer e.Close()
		if err := e.Up(); err != nil {
			t.Fatal(err)
		}
		select {
		case <-closed:
			t.Fatal("engine reported deviceClosed")
		case <-e.Done():
			t.Fatal("engine stopped unexpectedly")
		case <-time.After(3 * time.Second):
		}
		if err := e.Up(); err != nil {
			t.Fatalf("engine no longer up: %v", err)
		}
	})
}

func (*fakeDevice) File() *os.File                         { return nil }
func (*fakeDevice) Read([][]byte, []int, int) (int, error) { return 0, nil }
func (*fakeDevice) Write([][]byte, int) (int, error)       { return 0, nil }
func (*fakeDevice) MTU() (int, error)                      { return 1420, nil }
func (*fakeDevice) Name() (string, error)                  { return "fake", nil }
func (d *fakeDevice) Events() <-chan tun.Event             { return d.events }
func (d *fakeDevice) Close() error                         { d.closed = true; return nil }
func (*fakeDevice) BatchSize() int                         { return 1 }

type fakeBackend struct {
	dev     *fakeDevice
	snap    Snapshot
	fail    error
	creates int
}

func (b *fakeBackend) Create(name string, mtu int) (tun.Device, int, error) {
	b.creates++
	b.dev = &fakeDevice{}
	b.snap = Snapshot{Info: ports.TunnelInfo{Name: name, Index: 42}, MTU: mtu, Up: true}
	return b.dev, 42, nil
}
func (b *fakeBackend) Configure(_ int, _ int, a []netip.Prefix) error {
	b.snap.Addresses = append([]netip.Prefix(nil), a...)
	return b.fail
}
func (b *fakeBackend) Observe(_ string) (Snapshot, error) { return b.snap, nil }
func fixture() (ports.Resource, ports.TunnelConfig) {
	return ports.Resource{ID: "link-1", Identity: "owned-1", Fence: ports.Fence{Owner: contract.OwnerID("user"), ProfileID: contract.ProfileID("profile"), Generation: 3}}, ports.TunnelConfig{MTU: 1420, Addresses: []netip.Prefix{netip.MustParsePrefix("192.0.2.7/24"), netip.MustParsePrefix("2001:db8::7/64")}}
}
func TestOwnershipReadbackAndIdempotence(t *testing.T) {
	r, c := fixture()
	if len(c.Addresses) == 0 {
		t.Fatal("empty fixtures")
	}
	b := &fakeBackend{}
	m := NewWithBackend(b)
	info, d, err := m.Create(context.Background(), r, c)
	if err != nil {
		t.Fatal(err)
	}
	if info.Index != 42 || d == nil {
		t.Fatal(info)
	}
	_, _, err = m.Create(context.Background(), r, c)
	if err != nil || b.creates != 1 {
		t.Fatalf("repeat: %v %d", err, b.creates)
	}
	s, err := m.Observe(context.Background(), r)
	if err != nil || !sameAddresses(s.Addresses, c.Addresses) {
		t.Fatalf("readback: %+v %v", s, err)
	}
	other := r
	other.Fence.Generation++
	if !errors.Is(m.Remove(context.Background(), other), ErrNotOwned) {
		t.Fatal("foreign fence accepted")
	}
	b.snap.Info.Index++
	if _, err = m.Observe(context.Background(), r); !errors.Is(err, ErrNotOwned) {
		t.Fatal("identity mismatch accepted")
	}
	if err = m.Remove(context.Background(), r); err != nil || !b.dev.closed {
		t.Fatalf("remove: %v", err)
	}
	if err = m.Remove(context.Background(), r); err != nil {
		t.Fatalf("repeat remove: %v", err)
	}
}
func TestFailureClosesDevice(t *testing.T) {
	r, c := fixture()
	b := &fakeBackend{fail: errors.New("injected")}
	m := NewWithBackend(b)
	if _, _, err := m.Create(context.Background(), r, c); err == nil || !b.dev.closed {
		t.Fatal("failed configuration retained device")
	}
	if err := m.Remove(context.Background(), r); !errors.Is(err, ErrNotOwned) {
		t.Fatal(err)
	}
}
func TestRealTUN(t *testing.T) {
	if os.Getenv("WGEX_TEST_TUN") != "1" {
		t.Skip("set WGEX_TEST_TUN=1 in privileged isolated container")
	}
	r, c := fixture()
	m := New()
	info, _, err := m.Create(context.Background(), r, c)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Remove(context.Background(), r)
	s, err := m.Observe(context.Background(), r)
	if err != nil || s.MTU != c.MTU {
		t.Fatalf("readback %+v: %v", s, err)
	}
	for _, want := range c.Addresses {
		found := false
		for _, got := range s.Addresses {
			if got == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("missing address %s in %v", want, s.Addresses)
		}
	}
	if err = m.Remove(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat("/sys/class/net/" + info.Name); !os.IsNotExist(err) {
		t.Fatalf("link remains: %v", err)
	}
}
