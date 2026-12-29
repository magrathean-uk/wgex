//go:build linux

// SPDX-License-Identifier: MIT
// Package resolver contains the systemd-resolved per-link adapter.
package resolver

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"strconv"
	"strings"
	"sync"

	"github.com/magrathean-uk/wgex/engine/wgexd/contract"
	"github.com/magrathean-uk/wgex/engine/wgexd/ports"
)

// Domain corresponds to the (sb) element in resolved's Domains property.
// Routing domains are written with a leading ~ in ResolverIntent.
type Domain struct {
	Name        string
	RoutingOnly bool
}

// LinkState is the per-link readback from resolved, not a cached request.
type LinkState struct {
	Servers      []netip.Addr
	Domains      []Domain
	DefaultRoute bool
}

// ResolvedPeer is the D-Bus transport boundary. SetLinkDNS, SetLinkDomains,
// SetLinkDefaultRoute and RevertLink map to org.freedesktop.resolve1.Manager;
// ReadLink must read the corresponding link properties from resolved. No D-Bus
// implementation is vendored: a real transport must be supplied by the caller.
type ResolvedPeer interface {
	SetLinkDNS(context.Context, int32, []netip.Addr) error
	SetLinkDomains(context.Context, int32, []Domain) error
	SetLinkDefaultRoute(context.Context, int32, bool) error
	ReadLink(context.Context, int32) (LinkState, error)
	RevertLink(context.Context, int32) error
}

// Ownership verifies the entire resource fence and the current link identity,
// including after restart. It must be backed by the daemon's durable ledger and
// live interface identity; an interface index alone is not proof of ownership.
type Ownership func(context.Context, ports.Resource, int32) (bool, error)

type Resolved struct {
	peer ResolvedPeer
	owns Ownership
	mu   sync.Mutex
}

var _ ports.Resolver = (*Resolved)(nil)

func NewResolved(peer ResolvedPeer, owns Ownership) *Resolved {
	return &Resolved{peer: peer, owns: owns}
}

func failure(err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return contract.Failure{Code: contract.PortTimedOut}
	}
	if errors.Is(err, context.Canceled) {
		return contract.Failure{Code: contract.Cancelled}
	}
	return contract.Failure{Code: contract.PortSystem}
}
func (r *Resolved) link(ctx context.Context, resource ports.Resource) (int32, error) {
	if r.peer == nil || r.owns == nil {
		return 0, contract.Failure{Code: contract.HostUnsupportedPlatform}
	}
	n, err := strconv.ParseInt(resource.ID, 10, 32)
	if err != nil || n <= 0 || resource.Identity == "" || resource.Fence.Owner == "" || resource.Fence.ProfileID == "" || resource.Fence.Generation == 0 {
		return 0, contract.Failure{Code: contract.PortNotOwned}
	}
	ok, err := r.owns(ctx, resource, int32(n))
	if err != nil {
		return 0, failure(err)
	}
	if !ok {
		return 0, contract.Failure{Code: contract.PortNotOwned}
	}
	return int32(n), nil
}
func stateFor(intent ports.ResolverIntent) (LinkState, error) {
	s := LinkState{DefaultRoute: intent.DefaultRoute}
	for _, a := range intent.Servers {
		if !a.IsValid() || a.Zone() != "" || a.Is4In6() {
			return s, contract.Failure{Code: contract.PortSystem}
		}
		s.Servers = append(s.Servers, a)
	}
	for _, d := range intent.Domains {
		routing := strings.HasPrefix(d, "~")
		name := strings.TrimPrefix(d, "~")
		if name == "" {
			return s, contract.Failure{Code: contract.PortSystem}
		}
		s.Domains = append(s.Domains, Domain{Name: name, RoutingOnly: routing})
	}
	if intent.DefaultRoute {
		root := Domain{Name: ".", RoutingOnly: true}
		found := false
		for _, domain := range s.Domains {
			if domain == root {
				found = true
				break
			}
		}
		if !found {
			s.Domains = append(s.Domains, root)
		}
	}
	return s, nil
}
func same(a, b LinkState) bool {
	return a.DefaultRoute == b.DefaultRoute && reflect.DeepEqual(append([]netip.Addr{}, a.Servers...), append([]netip.Addr{}, b.Servers...)) && reflect.DeepEqual(append([]Domain{}, a.Domains...), append([]Domain{}, b.Domains...))
}
func (r *Resolved) Apply(ctx context.Context, intent ports.ResolverIntent) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	index, err := r.link(ctx, intent.Resource)
	if err != nil {
		return err
	}
	wanted, err := stateFor(intent)
	if err != nil {
		return err
	}
	observed, err := r.peer.ReadLink(ctx, index)
	if err != nil {
		return failure(err)
	}
	if same(observed, wanted) {
		return nil
	}
	// Establish routing policy before adding servers, so a partial apply does
	// not expose servers to resolved's automatic default-route selection.
	if err = r.peer.SetLinkDefaultRoute(ctx, index, wanted.DefaultRoute); err != nil {
		return failure(err)
	}
	if err = r.peer.SetLinkDomains(ctx, index, wanted.Domains); err != nil {
		return failure(err)
	}
	if err = r.peer.SetLinkDNS(ctx, index, wanted.Servers); err != nil {
		return failure(err)
	}
	observed, err = r.peer.ReadLink(ctx, index)
	if err != nil {
		return failure(err)
	}
	if !same(observed, wanted) {
		return contract.Failure{Code: contract.ProtectionUnknown}
	}
	return nil
}
func (r *Resolved) Observe(ctx context.Context, resource ports.Resource) (ports.ResolverIntent, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	index, err := r.link(ctx, resource)
	if err != nil {
		return ports.ResolverIntent{}, err
	}
	s, err := r.peer.ReadLink(ctx, index)
	if err != nil {
		return ports.ResolverIntent{}, failure(err)
	}
	out := ports.ResolverIntent{Resource: resource, Servers: append([]netip.Addr(nil), s.Servers...)}
	for _, d := range s.Domains {
		if d.RoutingOnly {
			out.Domains = append(out.Domains, "~"+d.Name)
		} else {
			out.Domains = append(out.Domains, d.Name)
		}
		out.DefaultRoute = out.DefaultRoute || (s.DefaultRoute && d == Domain{Name: ".", RoutingOnly: true})
	}
	// A default route without the root domain is neither policy: the link takes part in default lookups, but does not get every
	// name. No intent says that, so nothing is verified. The resource says that the link is still ours, for a recovery.
	if s.DefaultRoute && !out.DefaultRoute {
		return ports.ResolverIntent{Resource: resource}, contract.Failure{Code: contract.ProtectionUnknown}
	}
	return out, nil
}
func (r *Resolved) Remove(ctx context.Context, resource ports.Resource) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	index, err := r.link(ctx, resource)
	if err != nil {
		return err
	}
	if err = r.peer.RevertLink(ctx, index); err != nil {
		return failure(err)
	}
	return nil
}

// Endpoint lookup must use an independently selected underlay, not resolved's
// unscoped default path. This adapter does not claim that capability.
func (r *Resolved) ResolveUnderlay(context.Context, string) ([]netip.Addr, error) {
	return nil, contract.Failure{Code: contract.HostUnsupportedPlatform}
}
