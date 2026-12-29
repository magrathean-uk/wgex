//go:build linux

// SPDX-License-Identifier: MIT
package resolver

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"testing"

	"github.com/magrathean-uk/wgex/engine/wgexd/contract"
	"github.com/magrathean-uk/wgex/engine/wgexd/ports"
)

type fakePeer struct {
	links    map[int32]LinkState
	calls    []string
	fail     string
	mismatch bool
}

func (f *fakePeer) step(name string) error {
	f.calls = append(f.calls, name)
	if f.fail == name {
		return errors.New("private bus detail")
	}
	return nil
}
func (f *fakePeer) SetLinkDNS(_ context.Context, i int32, dns []netip.Addr) error {
	if err := f.step("dns"); err != nil {
		return err
	}
	s := f.links[i]
	s.Servers = append([]netip.Addr(nil), dns...)
	f.links[i] = s
	return nil
}
func (f *fakePeer) SetLinkDomains(_ context.Context, i int32, domains []Domain) error {
	if err := f.step("domains"); err != nil {
		return err
	}
	s := f.links[i]
	s.Domains = append([]Domain(nil), domains...)
	f.links[i] = s
	return nil
}
func (f *fakePeer) SetLinkDefaultRoute(_ context.Context, i int32, b bool) error {
	if err := f.step("default"); err != nil {
		return err
	}
	s := f.links[i]
	s.DefaultRoute = b
	f.links[i] = s
	return nil
}
func (f *fakePeer) ReadLink(_ context.Context, i int32) (LinkState, error) {
	if err := f.step("read"); err != nil {
		return LinkState{}, err
	}
	s := f.links[i]
	if f.mismatch {
		s.DefaultRoute = !s.DefaultRoute
	}
	return s, nil
}
func (f *fakePeer) RevertLink(_ context.Context, i int32) error {
	if err := f.step("revert"); err != nil {
		return err
	}
	delete(f.links, i)
	return nil
}
func resource(id, identity string) ports.Resource {
	return ports.Resource{ID: id, Identity: identity, Fence: ports.Fence{Owner: "owner", ProfileID: "profile", Generation: 1}}
}
func code(t *testing.T, err error, want contract.FailureCode) {
	t.Helper()
	var f contract.Failure
	if !errors.As(err, &f) || f.Code != want {
		t.Fatalf("got %v, want code %d", err, want)
	}
}
func TestResolvedPerLink(t *testing.T) {
	ctx := context.Background()
	a, b := resource("7", "link-a"), resource("8", "link-b")
	peer := &fakePeer{links: map[int32]LinkState{8: {Servers: []netip.Addr{netip.MustParseAddr("192.0.2.8")}}}}
	owned := map[ports.Resource]bool{a: true, b: true}
	r := NewResolved(peer, func(_ context.Context, res ports.Resource, _ int32) (bool, error) { return owned[res], nil })
	intent := ports.ResolverIntent{Resource: a, Servers: []netip.Addr{netip.MustParseAddr("192.0.2.53"), netip.MustParseAddr("2001:db8::53")}, Domains: []string{"example.test", "~internal.test", "~."}, DefaultRoute: true}
	if err := r.Apply(ctx, intent); err != nil {
		t.Fatal(err)
	}
	got, err := r.Observe(ctx, a)
	if err != nil || !reflect.DeepEqual(got, intent) {
		t.Fatalf("observe: %#v %v", got, err)
	}
	if !reflect.DeepEqual(peer.links[7].Domains, []Domain{{"example.test", false}, {"internal.test", true}, {".", true}}) {
		t.Fatal("domain encoding")
	}
	peer.calls = nil
	if err := r.Apply(ctx, intent); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(peer.calls, []string{"read"}) {
		t.Fatalf("not idempotent: %v", peer.calls)
	}
	if err := r.Remove(ctx, a); err != nil {
		t.Fatal(err)
	}
	if _, ok := peer.links[7]; ok {
		t.Fatal("link not reverted")
	}
	if peer.links[8].Servers[0].String() != "192.0.2.8" {
		t.Fatal("another link changed")
	}
	stale := a
	stale.Fence.Generation++
	peer.calls = nil
	code(t, r.Remove(ctx, stale), contract.PortNotOwned)
	if len(peer.calls) != 0 {
		t.Fatal("stale owner reached bus")
	}
}
func TestResolvedFailures(t *testing.T) {
	ctx := context.Background()
	a := resource("7", "link-a")
	intent := ports.ResolverIntent{Resource: a, Servers: []netip.Addr{netip.MustParseAddr("192.0.2.53")}, DefaultRoute: true}
	for _, step := range []string{"read", "dns", "domains", "default"} {
		t.Run(step, func(t *testing.T) {
			p := &fakePeer{links: map[int32]LinkState{}, fail: step}
			r := NewResolved(p, func(context.Context, ports.Resource, int32) (bool, error) { return true, nil })
			code(t, r.Apply(ctx, intent), contract.PortSystem)
		})
	}
	p := &fakePeer{links: map[int32]LinkState{}, mismatch: true}
	r := NewResolved(p, func(context.Context, ports.Resource, int32) (bool, error) { return true, nil })
	code(t, r.Apply(ctx, intent), contract.ProtectionUnknown)
	p.fail = "revert"
	code(t, r.Remove(ctx, a), contract.PortSystem)
	code(t, NewResolved(nil, nil).Apply(ctx, intent), contract.HostUnsupportedPlatform)
	_, err := r.ResolveUnderlay(ctx, "example.test")
	code(t, err, contract.HostUnsupportedPlatform)
	bad := intent
	bad.Domains = []string{"~"}
	p.calls = nil
	code(t, r.Apply(ctx, bad), contract.PortSystem)
	if len(p.calls) != 0 {
		t.Fatal("invalid intent reached bus")
	}
}

func TestFullTunnelAddsRoutingRootBeforeDNS(t *testing.T) {
	ctx := context.Background()
	res := resource("7", "link")
	for _, domains := range [][]string{nil, {"~."}} {
		peer := &fakePeer{links: map[int32]LinkState{}}
		r := NewResolved(peer, func(context.Context, ports.Resource, int32) (bool, error) { return true, nil })
		intent := ports.ResolverIntent{Resource: res, Servers: []netip.Addr{netip.MustParseAddr("192.0.2.53")}, Domains: domains, DefaultRoute: true}
		if err := r.Apply(ctx, intent); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(peer.calls, []string{"read", "default", "domains", "dns", "read"}) {
			t.Fatalf("order: %v", peer.calls)
		}
		if !reflect.DeepEqual(peer.links[7].Domains, []Domain{{".", true}}) {
			t.Fatalf("domains: %v", peer.links[7].Domains)
		}
		got, err := r.Observe(ctx, res)
		if err != nil || !reflect.DeepEqual(got.Domains, []string{"~."}) {
			t.Fatalf("observe: %+v %v", got, err)
		}
		// Without the root domain the link no longer takes every name.
		peer.links[7] = LinkState{Servers: intent.Servers, DefaultRoute: true}
		_, err = r.Observe(ctx, res)
		code(t, err, contract.ProtectionUnknown)
	}
	for _, step := range []string{"default", "domains"} {
		peer := &fakePeer{links: map[int32]LinkState{}, fail: step}
		r := NewResolved(peer, func(context.Context, ports.Resource, int32) (bool, error) { return true, nil })
		_ = r.Apply(ctx, ports.ResolverIntent{Resource: res, Servers: []netip.Addr{netip.MustParseAddr("192.0.2.53")}})
		if len(peer.links[7].Servers) != 0 {
			t.Fatalf("servers installed after %s failure", step)
		}
	}
}

func TestSplitLinkThatGainsTheDefaultRouteIsNotVerified(t *testing.T) {
	ctx := context.Background()
	res := resource("7", "link")
	peer := &fakePeer{links: map[int32]LinkState{}}
	r := NewResolved(peer, func(context.Context, ports.Resource, int32) (bool, error) { return true, nil })
	split := ports.ResolverIntent{Resource: res, Servers: []netip.Addr{netip.MustParseAddr("192.0.2.53")}, Domains: []string{"~corp.test"}}
	if err := r.Apply(ctx, split); err != nil {
		t.Fatal(err)
	}
	if got, err := r.Observe(ctx, res); err != nil || !reflect.DeepEqual(got, split) {
		t.Fatalf("unchanged split link: %+v %v", got, err)
	}
	// Another program lets the link take part in default lookups; servers and domains stay as they were.
	link := peer.links[7]
	link.DefaultRoute = true
	peer.links[7] = link
	got, err := r.Observe(ctx, res)
	code(t, err, contract.ProtectionUnknown)
	if got.Resource != res {
		t.Fatalf("a recovery cannot tell that the link is ours: %+v", got)
	}
	// The next apply sees the difference and puts it right.
	if err := r.Apply(ctx, split); err != nil {
		t.Fatal(err)
	}
	if got, err := r.Observe(ctx, res); err != nil || !reflect.DeepEqual(got, split) {
		t.Fatalf("repaired split link: %+v %v", got, err)
	}
}
