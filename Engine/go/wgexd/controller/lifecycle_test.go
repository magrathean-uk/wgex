// SPDX-License-Identifier: MIT
package controller

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/magrathean-uk/wgex/engine/wgexd/contract"
	"github.com/magrathean-uk/wgex/engine/wgexd/journal"
	"github.com/magrathean-uk/wgex/engine/wgexd/ports"
)

type lifecycleFake struct {
	mu       sync.Mutex
	calls    []string
	fail     string
	noEngine bool
	badRoute bool
	block    string
	started  chan struct{}
	resume   chan struct{}
	filter   ports.FilterIntent
	routes   ports.RouteIntent
	resolver ports.ResolverIntent
	engine   ports.TunnelInfo
	// resolverErr is returned with resolver by its Observe.
	resolverErr error
}

func (f *lifecycleFake) call(s string) error {
	f.mu.Lock()
	f.calls = append(f.calls, s)
	fail := f.fail == s
	block := f.block == s
	f.mu.Unlock()
	if block {
		close(f.started)
		<-f.resume
	}
	if fail {
		return errors.New("injected " + s)
	}
	return nil
}
func (f *lifecycleFake) Save(_ context.Context, r LifecycleRecord) error {
	return f.call("journal:" + r.Attempted)
}
func (f *lifecycleFake) Start(_ context.Context, fence ports.Fence, _ ports.TunnelConfig) (ports.TunnelInfo, error) {
	e := f.call("engine:start")
	if f.noEngine {
		return ports.TunnelInfo{}, errors.New("engine ownership unknown")
	}
	f.engine = ports.TunnelInfo{Resource: ports.Resource{Fence: fence, ID: "engine", Identity: "engine"}, Name: "tun0", Index: 1}
	return f.engine, e
}
func (f *lifecycleFake) Stop(context.Context, ports.Resource) error { return f.call("engine:stop") }
func (f *lifecycleFake) Observe(_ context.Context, _ ports.Resource) (ports.TunnelInfo, error) {
	return f.engine, f.call("engine:observe")
}

type fakeRoutes struct{ *lifecycleFake }

func (f fakeRoutes) Apply(_ context.Context, v ports.RouteIntent) error {
	f.routes = v
	return f.call("routes:apply")
}
func (f fakeRoutes) Observe(context.Context, ports.Resource) (ports.RouteIntent, error) {
	r := f.routes
	if f.badRoute {
		r.Resource.Identity = "wrong"
	}
	return r, f.call("routes:observe")
}
func (f fakeRoutes) Remove(context.Context, ports.Resource) error { return f.call("routes:remove") }

type fakeResolver struct{ *lifecycleFake }

func (f fakeResolver) Apply(_ context.Context, v ports.ResolverIntent) error {
	f.resolver = v
	return f.call("resolver:apply")
}
func (f fakeResolver) Observe(context.Context, ports.Resource) (ports.ResolverIntent, error) {
	return f.resolver, errors.Join(f.resolverErr, f.call("resolver:observe"))
}
func (f fakeResolver) Remove(context.Context, ports.Resource) error                  { return f.call("resolver:remove") }
func (f fakeResolver) ResolveUnderlay(context.Context, string) ([]netip.Addr, error) { panic("unused") }

type fakeFilter struct{ *lifecycleFake }

func (f fakeFilter) Apply(_ context.Context, v ports.FilterIntent) error {
	f.filter = v
	if v.TunnelInterface == "" {
		return f.call("filter:block")
	}
	return f.call("filter:apply")
}
func (f fakeFilter) Observe(context.Context, ports.Resource) (ports.FilterIntent, error) {
	if f.filter.TunnelInterface != "" {
		return f.filter, f.call("filter:observe-connected")
	}
	return f.filter, f.call("filter:observe")
}
func (f fakeFilter) Remove(context.Context, ports.Resource) error { return f.call("filter:remove") }
func fixtureLifecycle(t *testing.T) (*Lifecycle, *Loop, *lifecycleFake, StartRequest) {
	t.Helper()
	l := NewLoop(4)
	f := &lifecycleFake{}
	c, e := NewLifecycle(l, LifecyclePorts{Engine: f, Routes: fakeRoutes{f}, Resolver: fakeResolver{f}, Filter: fakeFilter{f}, Journal: f})
	if e != nil {
		t.Fatal(e)
	}
	fence := ports.Fence{Owner: "u", ProfileID: "p", Generation: 4}
	r := ports.Resource{Fence: fence, ID: "owned", Identity: "owned"}
	return c, l, f, StartRequest{Fence: fence, Resource: r, Routes: ports.RouteIntent{Resource: r}, Resolver: ports.ResolverIntent{Resource: r}, Filter: ports.FilterIntent{Resource: r, Block: true}}
}
func calls(f *lifecycleFake) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}
func containsOrder(got, want []string) bool {
	i := 0
	for _, s := range got {
		if i < len(want) && s == want[i] {
			i++
		}
	}
	return i == len(want)
}
func TestLifecycleStartStopOrder(t *testing.T) {
	c, l, f, q := fixtureLifecycle(t)
	defer l.Close()
	if e := c.Start(context.Background(), q); e != nil {
		t.Fatal(e)
	}
	if !c.Protected() {
		t.Fatal("not protected")
	}
	if f.resolver.Resource.ID != "1" || f.resolver.Resource.Identity != "engine" || f.resolver.Resource.Fence != q.Fence {
		t.Fatal("resolver did not use engine identity", f.resolver.Resource)
	}
	want := []string{"journal:intent", "journal:block", "filter:block", "filter:observe", "journal:engine", "engine:start", "journal:routes", "routes:apply", "journal:resolver", "resolver:apply", "journal:filter", "filter:apply", "journal:verify", "engine:observe", "routes:observe", "resolver:observe", "filter:observe-connected"}
	if !containsOrder(calls(f), want) {
		t.Fatal(calls(f))
	}
	if e := c.Stop(context.Background()); e != nil {
		t.Fatal(e)
	}
	if c.Protected() {
		t.Fatal("protected after stop")
	}
	if !containsOrder(calls(f), []string{"journal:rollback", "filter:block", "filter:observe", "resolver:remove", "routes:remove", "engine:stop", "journal:removeFilter", "filter:remove", "journal:stopped"}) {
		t.Fatal(calls(f))
	}
}
func TestLifecycleFailures(t *testing.T) {
	for _, step := range []string{"journal:intent", "journal:block", "filter:block", "filter:observe", "journal:engine", "engine:start", "journal:routes", "routes:apply", "journal:resolver", "resolver:apply", "journal:filter", "filter:apply", "journal:verify", "engine:observe", "routes:observe", "resolver:observe", "filter:observe-connected"} {
		t.Run(step, func(t *testing.T) {
			c, l, f, q := fixtureLifecycle(t)
			defer l.Close()
			f.fail = step
			if e := c.Start(context.Background(), q); e == nil {
				t.Fatal("missing failure")
			}
			if c.Protected() {
				t.Fatal("failure marked protected")
			}
			got := calls(f)
			if step != "journal:intent" && !containsOrder(got, []string{"journal:rollback"}) {
				t.Fatal(got)
			}
			if (step == "filter:block" || step == "filter:observe") && containsOrder(got, []string{"filter:remove"}) {
				t.Fatal("removed uncertain block", got)
			}
		})
	}
}
func TestLifecycleStopFailureRetainsBlock(t *testing.T) {
	for _, step := range []string{"journal:rollback", "filter:block", "filter:observe", "resolver:remove", "routes:remove", "engine:stop", "journal:removeFilter", "filter:remove", "journal:stopped"} {
		t.Run(step, func(t *testing.T) {
			c, l, f, q := fixtureLifecycle(t)
			defer l.Close()
			if e := c.Start(context.Background(), q); e != nil {
				t.Fatal(e)
			}
			f.fail = step
			if e := c.Stop(context.Background()); e == nil {
				t.Fatal("missing error")
			}
			if c.Protected() {
				t.Fatal("protected")
			}
			if step == "filter:remove" && !containsOrder(calls(f), []string{"filter:remove", "filter:block", "filter:observe"}) {
				t.Fatal("uncertain filter removal not restored", calls(f))
			}
			if step != "filter:remove" && step != "journal:stopped" {
				got := calls(f)
				if got[len(got)-1] == "filter:remove" {
					t.Fatal(got)
				}
			}
			f.fail = ""
			if e := c.Stop(context.Background()); e != nil {
				t.Fatal(e)
			}
		})
	}
}
func TestLifecycleLateResultAndCancellation(t *testing.T) {
	for _, how := range []string{"advance", "cancel", "close"} {
		t.Run(how, func(t *testing.T) {
			c, l, f, q := fixtureLifecycle(t)
			defer l.Close()
			f.block = "engine:start"
			f.started = make(chan struct{})
			f.resume = make(chan struct{})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			result := make(chan error, 1)
			go func() { result <- c.Start(ctx, q) }()
			<-f.started
			switch how {
			case "advance":
				if e := l.Do(context.Background(), func(s *Lane) { _, _ = s.Advance() }); e != nil {
					t.Fatal(e)
				}
			case "cancel":
				cancel()
			case "close":
				l.Close()
			}
			close(f.resume)
			select {
			case e := <-result:
				if e == nil {
					t.Fatal("late start succeeded")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("no completion")
			}
			if c.Protected() {
				t.Fatal("late result protected")
			}
			if containsOrder(calls(f), []string{"routes:apply"}) {
				t.Fatal("stale start applied routes", calls(f))
			}
			if !containsOrder(calls(f), []string{"engine:start", "journal:rollback", "engine:stop"}) {
				t.Fatal(calls(f))
			}
		})
	}
}
func TestLifecycleReadbackMismatch(t *testing.T) {
	c, l, f, q := fixtureLifecycle(t)
	defer l.Close()
	f.badRoute = true
	if !errors.Is(c.Start(context.Background(), q), ErrVerification) {
		t.Fatal("expected verification error")
	}
	if !containsOrder(calls(f), []string{"routes:observe"}) {
		t.Fatal("routes not read back", calls(f))
	}
}

func TestLifecycleCancelBetweenEffects(t *testing.T) {
	for _, step := range []string{"routes:apply", "resolver:apply", "filter:apply"} {
		t.Run(step, func(t *testing.T) {
			c, l, f, q := fixtureLifecycle(t)
			defer l.Close()
			f.block = step
			f.started = make(chan struct{})
			f.resume = make(chan struct{})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			result := make(chan error, 1)
			go func() { result <- c.Start(ctx, q) }()
			<-f.started
			cancel()
			close(f.resume)
			select {
			case e := <-result:
				if e == nil {
					t.Fatal("cancelled start succeeded")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("start did not stop")
			}
			got := calls(f)
			if c.Protected() {
				t.Fatal("cancelled start protected")
			}
			next := map[string]string{"routes:apply": "resolver:apply", "resolver:apply": "filter:apply", "filter:apply": "engine:observe"}[step]
			if containsOrder(got, []string{next}) {
				t.Fatalf("ran %s after cancellation: %v", next, got)
			}
			if !containsOrder(got, []string{"journal:rollback", "engine:stop"}) {
				t.Fatal(got)
			}
		})
	}
}

func TestLifecycleUnknownEngineRetainsHold(t *testing.T) {
	c, l, f, q := fixtureLifecycle(t)
	defer l.Close()
	f.noEngine = true
	if err := c.Start(context.Background(), q); err == nil {
		t.Fatal("missing error")
	}
	if c.Protected() || containsOrder(calls(f), []string{"filter:remove"}) {
		t.Fatal("uncertain engine lost hold", calls(f))
	}
	if err := c.Stop(context.Background()); err == nil {
		t.Fatal("uncertain ownership was cleared")
	}
}

type lifecycleState struct{ data map[string][]byte }

func (s *lifecycleState) Read(_ context.Context, k string) ([]byte, error) {
	return append([]byte(nil), s.data[k]...), nil
}
func (s *lifecycleState) Write(_ context.Context, k string, b []byte) error {
	s.data[k] = append([]byte(nil), b...)
	return nil
}
func (s *lifecycleState) Delete(context.Context, string) error { return nil }
func (s *lifecycleState) GetSecret(context.Context, contract.OwnerID, string) ([]byte, error) {
	panic("unused")
}
func (s *lifecycleState) PutSecret(context.Context, contract.OwnerID, string, []byte) error {
	panic("unused")
}
func (s *lifecycleState) DeleteSecret(context.Context, contract.OwnerID, string) error {
	panic("unused")
}
func TestLifecycleJournalStore(t *testing.T) {
	state := &lifecycleState{data: map[string][]byte{}}
	var d journal.Document
	if err := json.Unmarshal([]byte(`{"schemaVersion":2,"generation":4,"entries":[],"resources":[],"pendingSecretDeletions":[],"settings":{},"pfPolicy":{},"lastGoodAddresses":{}}`), &d); err != nil {
		t.Fatal(err)
	}
	j, err := journal.Open(context.Background(), state, d)
	if err != nil {
		t.Fatal(err)
	}
	_, l, _, q := fixtureLifecycle(t)
	defer l.Close()
	record := LifecycleRecord{Fence: q.Fence, Resource: q.Resource, Filter: q.Filter, Attempted: "block", BlockAttempted: true}
	store := JournalLifecycleStore{Journal: j}
	if err = store.Save(context.Background(), record); err != nil {
		t.Fatal(err)
	}
	reopened, err := journal.Open(context.Background(), state, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got LifecycleRecord
	if err = json.Unmarshal(reopened.Snapshot().Document["portableLifecycle"], &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(record, got) {
		t.Fatalf("record changed: %+v", got)
	}
	if strings.Contains(string(state.data["journal.log"]), "private_key") {
		t.Fatal("secret in journal")
	}
	record.Fence.Generation++
	if !errors.Is(store.Save(context.Background(), record), journal.ErrStaleGeneration) {
		t.Fatal("stale record accepted")
	}
}

// rootReadback reads back the root routing domain, as the resolved adapter does.
type rootReadback struct{ fakeResolver }

func (f rootReadback) Observe(ctx context.Context, r ports.Resource) (ports.ResolverIntent, error) {
	v, err := f.fakeResolver.Observe(ctx, r)
	if v.DefaultRoute {
		v.Domains = append(slices.Clone(v.Domains), "~.")
	}
	return v, err
}

func TestLifecycleAcceptsImpliedRootDomain(t *testing.T) {
	c, l, f, q := fixtureLifecycle(t)
	defer l.Close()
	c.ports.Resolver = rootReadback{fakeResolver{f}}
	q.Resolver.Domains = []string{"example.test"}
	q.Resolver.DefaultRoute = true
	if err := c.Start(context.Background(), q); err != nil || !c.Protected() {
		t.Fatal(err)
	}
	a := ports.ResolverIntent{DefaultRoute: true, Domains: []string{"example.test", "~."}}
	if b := (ports.ResolverIntent{DefaultRoute: true, Domains: []string{"other.test"}}); sameResolver(a, b) {
		t.Fatal("different domains accepted")
	}
	if b := (ports.ResolverIntent{Domains: []string{"example.test"}}); sameResolver(a, b) {
		t.Fatal("missing default route accepted")
	}
}

// linkResolver can remove DNS only while the engine's link exists.
type linkResolver struct {
	fakeResolver
	link *linkEngine
}

func (r linkResolver) Remove(ctx context.Context, res ports.Resource) error {
	if r.link.gone {
		return errors.New("link not owned")
	}
	return r.fakeResolver.Remove(ctx, res)
}

type linkEngine struct {
	*lifecycleFake
	gone bool
}

func (e *linkEngine) Stop(ctx context.Context, r ports.Resource) error {
	err := e.lifecycleFake.Stop(ctx, r)
	e.gone = err == nil
	return err
}

func TestStopRetryAfterDNSWasRemoved(t *testing.T) {
	for _, step := range []string{"journal:removeFilter", "resolver:remove"} {
		t.Run(step, func(t *testing.T) {
			c, l, f, q := fixtureLifecycle(t)
			defer l.Close()
			engine := &linkEngine{lifecycleFake: f}
			c.ports.Engine = engine
			c.ports.Resolver = linkResolver{fakeResolver{f}, engine}
			if err := c.Start(context.Background(), q); err != nil {
				t.Fatal(err)
			}
			f.fail = step
			if step == "resolver:remove" {
				c.ports.Engine = f // the link survives, so the retry can prove ownership
			}
			if err := c.Stop(context.Background()); err == nil || containsOrder(calls(f), []string{"filter:remove"}) {
				t.Fatal("hold not kept", err, calls(f))
			}
			f.fail = ""
			before := len(calls(f))
			if err := c.Stop(context.Background()); err != nil {
				t.Fatal(err)
			}
			again := containsOrder(calls(f)[before:], []string{"resolver:remove"})
			if again != (step == "resolver:remove") {
				t.Fatal("DNS removal on retry", again, calls(f)[before:])
			}
			engine.gone = false
			if err := c.Start(context.Background(), q); err != nil {
				t.Fatal("later start refused", err)
			}
		})
	}
}
