// SPDX-License-Identifier: MIT
// Package tunnel owns ephemeral Linux TUN devices. It does not configure the
// WireGuard engine, routes, DNS or filtering.
package tunnel

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"

	"github.com/magrathean-uk/wgex/engine/wgexd/ports"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"
)

var ErrNotOwned = errors.New("tunnel resource is not owned")
var ErrConflict = errors.New("tunnel resource conflicts with existing configuration")

// Snapshot contains kernel readback, including automatically assigned addresses.
type Snapshot struct {
	Info      ports.TunnelInfo
	MTU       int
	Addresses []netip.Prefix
	Up        bool
}

// Backend is the seam for testing kernel operations. A successful Create must
// return an exclusively created, non-persistent device and its actual index.
type Backend interface {
	Create(string, int) (tun.Device, int, error)
	Configure(int, int, []netip.Prefix) error
	Observe(string) (Snapshot, error)
}
type entry struct {
	resource  ports.Resource
	name      string
	index     int
	device    tun.Device
	mtu       int
	addresses []netip.Prefix
}

// Manager owns only devices created during its lifetime. After restart callers
// must reconcile separately; names or indices alone never establish ownership.
type Manager struct {
	mu      sync.Mutex
	backend Backend
	entries map[string]*entry
	removed map[ports.Resource]bool
}

func New() *Manager { return NewWithBackend(systemBackend{}) }
func NewWithBackend(b Backend) *Manager {
	return &Manager{backend: b, entries: make(map[string]*entry), removed: make(map[ports.Resource]bool)}
}

// Create returns the device to feed directly to the engine. Configuration bytes
// belong to the engine and are deliberately neither inspected nor retained here.
func (m *Manager) Create(ctx context.Context, resource ports.Resource, config ports.TunnelConfig) (ports.TunnelInfo, tun.Device, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return ports.TunnelInfo{}, nil, err
	}
	if resource.ID == "" || resource.Identity == "" || resource.Fence.Owner == "" || resource.Fence.ProfileID == "" || resource.Fence.Generation == 0 {
		return ports.TunnelInfo{}, nil, fmt.Errorf("invalid resource fence")
	}
	if config.MTU < 576 || config.MTU > 65535 {
		return ports.TunnelInfo{}, nil, fmt.Errorf("invalid MTU")
	}
	seen := map[netip.Prefix]bool{}
	for _, p := range config.Addresses {
		if !p.IsValid() || p.Addr().Is4In6() || p.Addr().Zone() != "" || seen[p] {
			return ports.TunnelInfo{}, nil, fmt.Errorf("invalid or duplicate address")
		}
		seen[p] = true
	}
	if old := m.entries[resource.ID]; old != nil {
		if old.resource != resource || old.mtu != config.MTU || !sameAddresses(old.addresses, config.Addresses) {
			return ports.TunnelInfo{}, nil, ErrConflict
		}
		s, err := m.observe(old)
		if err != nil {
			return ports.TunnelInfo{}, nil, err
		}
		return s.Info, old.device, nil
	}
	var token [6]byte
	if _, err := rand.Read(token[:]); err != nil {
		return ports.TunnelInfo{}, nil, err
	}
	name := "wgx" + hex.EncodeToString(token[:])
	dev, index, err := m.backend.Create(name, config.MTU)
	if err != nil {
		return ports.TunnelInfo{}, nil, fmt.Errorf("create TUN: %w", err)
	}
	e := &entry{resource: resource, name: name, index: index, device: dev, mtu: config.MTU, addresses: append([]netip.Prefix(nil), config.Addresses...)}
	if err = m.backend.Configure(index, config.MTU, config.Addresses); err != nil {
		closeErr := dev.Close()
		return ports.TunnelInfo{}, nil, errors.Join(fmt.Errorf("configure TUN: %w", err), closeErr)
	}
	if err = ctx.Err(); err != nil {
		return ports.TunnelInfo{}, nil, errors.Join(err, dev.Close())
	}
	if _, err = m.observe(e); err != nil {
		return ports.TunnelInfo{}, nil, errors.Join(err, dev.Close())
	}
	m.entries[resource.ID] = e
	delete(m.removed, resource)
	return ports.TunnelInfo{Resource: resource, Name: name, Index: uint64(index)}, dev, nil
}
func sameAddresses(a, b []netip.Prefix) bool {
	if len(a) != len(b) {
		return false
	}
	for _, x := range a {
		found := false
		for _, y := range b {
			if x == y {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
func (m *Manager) observe(e *entry) (Snapshot, error) {
	s, err := m.backend.Observe(e.name)
	if err != nil {
		return Snapshot{}, err
	}
	if s.Info.Name != e.name || s.Info.Index != uint64(e.index) {
		return Snapshot{}, ErrNotOwned
	}
	s.Info.Resource = e.resource
	if s.MTU != e.mtu || !s.Up {
		return Snapshot{}, fmt.Errorf("tunnel link readback differs")
	}
	for _, want := range e.addresses {
		found := false
		for _, got := range s.Addresses {
			if want == got {
				found = true
				break
			}
		}
		if !found {
			return Snapshot{}, fmt.Errorf("tunnel address readback differs")
		}
	}
	return s, nil
}
func (m *Manager) Observe(ctx context.Context, r ports.Resource) (Snapshot, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return Snapshot{}, err
	}
	e := m.entries[r.ID]
	if e == nil || e.resource != r {
		return Snapshot{}, ErrNotOwned
	}
	return m.observe(e)
}

// Remove closes only the held descriptor, never a link selected by name/index.
func (m *Manager) Remove(ctx context.Context, r ports.Resource) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	e := m.entries[r.ID]
	if e == nil {
		if m.removed[r] {
			return nil
		}
		return ErrNotOwned
	}
	if e.resource != r {
		return ErrNotOwned
	}
	if err := e.device.Close(); err != nil {
		return err
	}
	delete(m.entries, r.ID)
	m.removed[r] = true
	return nil
}

type systemBackend struct{}

func (systemBackend) Create(name string, mtu int) (tun.Device, int, error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, 0, err
	}
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		_ = unix.Close(fd)
		return nil, 0, err
	}
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI | unix.IFF_VNET_HDR | unix.IFF_TUN_EXCL)
	if err = unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		_ = unix.Close(fd)
		return nil, 0, err
	}
	// TUNSETIFF must precede registration with the runtime poller.
	file := os.NewFile(uintptr(fd), "/dev/net/tun")
	dev, err := tun.CreateTUNFromFile(file, mtu)
	if err != nil {
		_ = file.Close()
		return nil, 0, err
	}
	iface, err := net.InterfaceByName(name)
	if err != nil {
		dev.Close()
		return nil, 0, err
	}
	return dev, iface.Index, nil
}
func (systemBackend) Observe(name string) (Snapshot, error) {
	i, err := net.InterfaceByName(name)
	if err != nil {
		return Snapshot{}, err
	}
	addrs, err := i.Addrs()
	if err != nil {
		return Snapshot{}, err
	}
	s := Snapshot{Info: ports.TunnelInfo{Name: i.Name, Index: uint64(i.Index)}, MTU: i.MTU, Up: i.Flags&net.FlagUp != 0}
	for _, a := range addrs {
		p, err := netip.ParsePrefix(a.String())
		if err != nil {
			return Snapshot{}, err
		}
		s.Addresses = append(s.Addresses, p)
	}
	return s, nil
}
