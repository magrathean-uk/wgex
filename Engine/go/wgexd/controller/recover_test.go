// SPDX-License-Identifier: MIT
package controller

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/magrathean-uk/wgex/engine/wgexd/journal"
	"github.com/magrathean-uk/wgex/engine/wgexd/ports"
)

func recoveryFixture(t *testing.T) (*Lifecycle, *Loop, *lifecycleFake, LifecycleRecord, journal.Checkpoint) {
	t.Helper()
	c, l, f, q := fixtureLifecycle(t)
	e := ports.TunnelInfo{Resource: ports.Resource{Fence: q.Fence, ID: "engine", Identity: "engine"}, Name: "tun0", Index: 1}
	dns := ports.ResolverIntent{Resource: ports.Resource{Fence: q.Fence, ID: "1", Identity: "engine"}}
	filter := q.Filter
	filter.TunnelInterface = e.Name
	r := LifecycleRecord{Fence: q.Fence, Resource: q.Resource, Engine: e, Routes: q.Routes, Resolver: dns, Filter: filter, Attempted: "verify", BlockAttempted: true, RoutesAttempted: true, ResolverAttempted: true}
	f.engine = e
	f.routes = r.Routes
	f.resolver = dns
	f.filter = filter
	return c, l, f, r, recoverySnapshot(t, r)
}
func recoverySnapshot(t *testing.T, r LifecycleRecord) journal.Checkpoint {
	t.Helper()
	b, e := json.Marshal(r)
	if e != nil {
		t.Fatal(e)
	}
	return journal.Checkpoint{Document: journal.Document{"generation": json.RawMessage(`4`), "portableLifecycle": b}}
}
func TestRecoverOwnedResources(t *testing.T) {
	c, l, f, _, snap := recoveryFixture(t)
	defer l.Close()
	if err := c.Recover(context.Background(), snap); err != nil {
		t.Fatal(err)
	}
	want := []string{"journal:rollback", "filter:block", "filter:observe", "resolver:observe", "routes:observe", "engine:observe", "resolver:remove", "routes:remove", "engine:stop", "journal:removeFilter", "filter:remove", "journal:stopped"}
	if !containsOrder(calls(f), want) {
		t.Fatal(calls(f))
	}
	if c.Protected() {
		t.Fatal("recovered tunnel marked protected")
	}
}
func TestRecoverRefusesUnprovedOwnership(t *testing.T) {
	for _, which := range []string{"resolver", "routes", "engine", "uncertain", "generation", "journal"} {
		t.Run(which, func(t *testing.T) {
			c, l, f, r, s := recoveryFixture(t)
			defer l.Close()
			switch which {
			case "resolver":
				f.resolver.Resource.Identity = "other"
			case "routes":
				f.badRoute = true
			case "engine":
				f.engine.Resource.Identity = "other"
			case "uncertain":
				r.EngineUncertain = true
				s = recoverySnapshot(t, r)
			case "generation":
				s.Document["generation"] = json.RawMessage(`5`)
			case "journal":
				f.fail = "journal:rollback"
			}
			if err := c.Recover(context.Background(), s); err == nil {
				t.Fatal("expected failure")
			}
			for _, op := range []string{"resolver:remove", "routes:remove", "engine:stop", "filter:remove"} {
				if containsOrder(calls(f), []string{op}) {
					t.Fatalf("removed without proof: %v", calls(f))
				}
			}
		})
	}
}
func TestRecoverInterruptedEngineAndStopped(t *testing.T) {
	c, l, f, r, _ := recoveryFixture(t)
	defer l.Close()
	r.Attempted = "engine"
	r.Engine = ports.TunnelInfo{}
	r.RoutesAttempted = false
	r.ResolverAttempted = false
	if !errors.Is(c.Recover(context.Background(), recoverySnapshot(t, r)), ErrRecoveryOwnership) {
		t.Fatal("engine gap was accepted")
	}
	if containsOrder(calls(f), []string{"filter:remove"}) {
		t.Fatal(calls(f))
	}
	r.Attempted = "stopped"
	before := len(calls(f))
	if err := c.Recover(context.Background(), recoverySnapshot(t, r)); err != nil {
		t.Fatal(err)
	}
	if len(calls(f)) != before {
		t.Fatal("stopped record changed resources")
	}
}
func TestRecoverRemovalFailureRetainsBlock(t *testing.T) {
	for _, op := range []string{"resolver:remove", "routes:remove", "engine:stop", "journal:removeFilter"} {
		t.Run(op, func(t *testing.T) {
			c, l, f, _, snap := recoveryFixture(t)
			defer l.Close()
			f.fail = op
			if c.Recover(context.Background(), snap) == nil {
				t.Fatal("expected failure")
			}
			if containsOrder(calls(f), []string{"filter:remove"}) {
				t.Fatal(calls(f))
			}
		})
	}
}
