// SPDX-License-Identifier: MIT
package controller

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/magrathean-uk/wgex/engine/wgexd/contract"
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
func TestRecoverRemovesAnOwnedResolverInAnUnclearState(t *testing.T) {
	c, l, f, r, snap := recoveryFixture(t)
	defer l.Close()
	f.resolver = ports.ResolverIntent{Resource: r.Resolver.Resource}
	f.resolverErr = contract.Failure{Code: contract.ProtectionUnknown}
	if err := c.Recover(context.Background(), snap); err != nil {
		t.Fatal(err)
	}
	if !containsOrder(calls(f), []string{"resolver:remove", "filter:remove", "journal:stopped"}) {
		t.Fatal(calls(f))
	}
	// The same answer without the resource proves nothing.
	c, other, f, _, snap := recoveryFixture(t)
	defer other.Close()
	f.resolver = ports.ResolverIntent{}
	f.resolverErr = contract.Failure{Code: contract.ProtectionUnknown}
	if !errors.Is(c.Recover(context.Background(), snap), ErrRecoveryOwnership) || containsOrder(calls(f), []string{"resolver:remove"}) {
		t.Fatal("removed without proof", calls(f))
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
func TestRecoverAcceptsStoppedRecordOfEarlierGeneration(t *testing.T) {
	c, l, f, r, _ := recoveryFixture(t)
	defer l.Close()
	if err := l.Do(context.Background(), func(s *Lane) { _, _ = s.Advance() }); err != nil {
		t.Fatal(err)
	}
	snapshot := func(attempted string) journal.Checkpoint {
		r.Attempted = attempted
		s := recoverySnapshot(t, r)
		s.Document["generation"] = json.RawMessage(`5`) // reserved, but its intent was never written
		return s
	}
	if err := c.Recover(context.Background(), snapshot("stopped")); err != nil {
		t.Fatal(err)
	}
	if err := c.Recover(context.Background(), snapshot("verify")); !errors.Is(err, ErrRecoveryOwnership) {
		t.Fatalf("unfinished earlier generation: %v", err)
	}
	if len(calls(f)) != 0 {
		t.Fatal(calls(f))
	}
}
func TestRecoverAfterEveryMaintenanceStep(t *testing.T) {
	_, l, f, m, q := maintenanceFixture(t)
	defer l.Close()
	if err := m.Rebind(context.Background(), q, time.Now()); err != nil {
		t.Fatal(err)
	}
	steps := 0
	for _, call := range calls(f) {
		step, ok := strings.CutPrefix(call, "journal:")
		if !ok || !strings.HasPrefix(step, "maintenance-") {
			continue
		}
		steps++
		c, loop, fake, r, _ := recoveryFixture(t)
		r.Attempted = step
		err := c.Recover(context.Background(), recoverySnapshot(t, r))
		loop.Close()
		if err != nil || !containsOrder(calls(fake), []string{"engine:stop", "filter:remove", "journal:stopped"}) {
			t.Fatalf("%s: %v %v", step, err, calls(fake))
		}
	}
	if steps != 6 {
		t.Fatalf("maintenance steps: %d", steps)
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

// stopJournal keeps what reached the disk and acts on the stopped write.
type stopJournal struct {
	kept   LifecycleRecord
	cancel context.CancelFunc
	err    error // returned by the first stopped write although it is kept
}

func (j *stopJournal) Save(_ context.Context, r LifecycleRecord) error {
	j.kept = r
	if r.Attempted != "stopped" {
		return nil
	}
	j.cancel()
	err := j.err
	j.err = nil
	return err
}
func TestRecoverCommittedStopOutlivesCancellation(t *testing.T) {
	c, l, f, _, snap := recoveryFixture(t)
	defer l.Close()
	ctx, cancel := context.WithCancel(context.Background())
	j := &stopJournal{cancel: cancel}
	c.ports.Journal = j
	if err := c.Recover(ctx, snap); err != nil {
		t.Fatal(err)
	}
	if got := calls(f); got[len(got)-1] != "filter:remove" || j.kept.Attempted != "stopped" {
		t.Fatal("finished teardown left a block", got, j.kept.Attempted)
	}
}
func TestRecoverUncertainStopRemainsRecoverable(t *testing.T) {
	c, l, f, _, snap := recoveryFixture(t)
	defer l.Close()
	j := &stopJournal{cancel: func() {}, err: errors.New("not durable")}
	c.ports.Journal = j
	if err := c.Recover(context.Background(), snap); err == nil {
		t.Fatal("expected failure")
	}
	if got := calls(f); got[len(got)-1] != "filter:block" || j.kept.Attempted == "stopped" {
		t.Fatal("hold not recorded", got, j.kept.Attempted)
	}
	before := len(calls(f))
	if err := c.Recover(context.Background(), recoverySnapshot(t, j.kept)); err != nil {
		t.Fatal(err)
	}
	if !containsOrder(calls(f)[before:], []string{"filter:remove"}) || j.kept.Attempted != "stopped" {
		t.Fatal("replay left the block", calls(f)[before:])
	}
}
