// SPDX-License-Identifier: MIT
package controller

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/magrathean-uk/wgex/engine/wgexd/ports"
)

type maintenanceRebinder struct{ f *lifecycleFake }

func (b maintenanceRebinder) Rebind(_ context.Context, _ ports.Resource, _, _ uint32) error {
	return b.f.call("engine:rebind")
}
func maintenanceFixture(t *testing.T) (*Lifecycle, *Loop, *lifecycleFake, *Maintenance, MaintenanceRequest) {
	t.Helper()
	c, l, f, start := fixtureLifecycle(t)
	if err := c.Start(context.Background(), start); err != nil {
		t.Fatal(err)
	}
	m, err := NewMaintenance(c, maintenanceRebinder{f})
	if err != nil {
		t.Fatal(err)
	}
	r := *c.active
	return c, l, f, m, MaintenanceRequest{Fence: r.Fence, Satisfied: true, InterfaceV4: 1, Routes: r.Routes, Resolver: r.Resolver, Filter: r.Filter}
}
func TestMaintenanceRebindAndReadback(t *testing.T) {
	c, l, f, m, q := maintenanceFixture(t)
	defer l.Close()
	if err := m.Rebind(context.Background(), q, time.Now()); err != nil {
		t.Fatal(err)
	}
	if !c.Protected() {
		t.Fatal("not protected")
	}
	p, due := m.Status()
	if p != MaintenanceProtected || !due.IsZero() {
		t.Fatal(p, due)
	}
	if !containsOrder(calls(f), []string{"journal:maintenance-block", "filter:block", "filter:observe", "journal:maintenance-rebind", "engine:rebind", "journal:maintenance-routes", "routes:apply", "journal:maintenance-resolver", "resolver:apply", "journal:maintenance-filter", "filter:apply", "journal:maintenance-verify", "engine:observe", "routes:observe", "resolver:observe", "filter:observe-connected"}) {
		t.Fatal(calls(f))
	}
}
func TestMaintenanceFailureRetryAndClassification(t *testing.T) {
	for _, step := range []string{"engine:rebind", "routes:apply", "resolver:apply", "filter:apply", "engine:observe", "routes:observe", "resolver:observe", "filter:observe-connected"} {
		t.Run(step, func(t *testing.T) {
			c, l, f, m, q := maintenanceFixture(t)
			defer l.Close()
			f.fail = step
			now := time.Unix(100, 0)
			if err := m.Rebind(context.Background(), q, now); err == nil {
				t.Fatal("missing error")
			}
			p, due := m.Status()
			if c.Protected() || p != MaintenanceBlocked || !due.Equal(now.Add(5*time.Second)) {
				t.Fatal(p, due)
			}
			if ran, err := m.Retry(context.Background(), now); ran || err != nil {
				t.Fatal(ran, err)
			}
			f.fail = ""
			if ran, err := m.Retry(context.Background(), due); !ran || err != nil {
				t.Fatal(ran, err)
			}
			if !c.Protected() {
				t.Fatal("retry did not restore protection")
			}
		})
	}
}
func TestMaintenanceUnknownAndBackoff(t *testing.T) {
	c, l, f, m, q := maintenanceFixture(t)
	defer l.Close()
	f.fail = "filter:observe"
	now := time.Unix(100, 0)
	for _, delay := range []time.Duration{5, 15, 60, 60} {
		if err := m.Rebind(context.Background(), q, now); err == nil {
			t.Fatal("missing error")
		}
		p, d := m.Status()
		if p != MaintenanceUnknown || c.Protected() || !d.Equal(now.Add(delay*time.Second)) {
			t.Fatal(p, d)
		}
		now = d
	}
}
func TestMaintenanceVerdictEndsWithTheTunnel(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(100, 0)
	t.Run("protected", func(t *testing.T) {
		c, l, _, m, q := maintenanceFixture(t)
		defer l.Close()
		if err := m.Rebind(ctx, q, now); err != nil {
			t.Fatal(err)
		}
		if err := c.Stop(ctx); err != nil {
			t.Fatal(err)
		}
		if p, due := m.Status(); p != MaintenanceUnknown || !due.IsZero() {
			t.Fatal(p, due)
		}
	})
	for _, stop := range []string{"", "engine:stop"} {
		t.Run("blocked"+stop, func(t *testing.T) {
			c, l, f, m, q := maintenanceFixture(t)
			defer l.Close()
			q.Satisfied = false
			if err := m.Rebind(ctx, q, now); err == nil {
				t.Fatal("missing error")
			}
			if p, due := m.Status(); p != MaintenanceBlocked || due.IsZero() {
				t.Fatal(p, due)
			}
			f.fail = stop
			if err := c.Stop(ctx); (err != nil) != (stop != "") {
				t.Fatal(err)
			}
			if ran, err := m.Retry(ctx, now.Add(time.Hour)); ran || err != nil {
				t.Fatal(ran, err)
			}
			if p, due := m.Status(); p != MaintenanceUnknown || !due.IsZero() {
				t.Fatal(p, due)
			}
		})
	}
}
func TestMaintenanceRetrySurvivesACancelledStop(t *testing.T) {
	c, l, f, m, q := maintenanceFixture(t)
	defer l.Close()
	now := time.Unix(100, 0)
	f.fail = "routes:apply"
	if err := m.Rebind(context.Background(), q, now); err == nil {
		t.Fatal("missing error")
	}
	f.fail = ""
	before := len(calls(f))
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	if err := c.Stop(gone); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if got := calls(f); len(got) != before {
		t.Fatal("teardown began", got[before:])
	}
	p, due := m.Status()
	if p != MaintenanceBlocked || !due.Equal(now.Add(5*time.Second)) {
		t.Fatal(p, due)
	}
	if ran, err := m.Retry(context.Background(), due); !ran || err != nil {
		t.Fatal(ran, err)
	}
	if !c.Protected() {
		t.Fatal("retry did not restore protection")
	}
	if err := c.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
}
func TestMaintenanceUnavailableAndStale(t *testing.T) {
	c, l, _, m, q := maintenanceFixture(t)
	defer l.Close()
	q.Satisfied = false
	if err := m.Rebind(context.Background(), q, time.Now()); !errors.Is(err, ErrUnderlayUnavailable) {
		t.Fatal(err)
	}
	if c.Protected() {
		t.Fatal("protected on lost path")
	}
	q.Fence.Generation++
	if err := m.Rebind(context.Background(), q, time.Now()); !errors.Is(err, ErrLifecycleStale) {
		t.Fatal(err)
	}
}
func TestMaintenanceCancelledEffect(t *testing.T) {
	c, l, f, m, q := maintenanceFixture(t)
	defer l.Close()
	f.block = "engine:rebind"
	f.started = make(chan struct{})
	f.resume = make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() { result <- m.Rebind(ctx, q, time.Now()) }()
	<-f.started
	cancel()
	close(f.resume)
	if err := <-result; err == nil {
		t.Fatal("cancelled rebind succeeded")
	}
	if c.Protected() {
		t.Fatal("cancelled rebind protected")
	}
	if containsOrder(calls(f), []string{"journal:maintenance-routes"}) {
		t.Fatal("continued after cancellation")
	}
}

func TestMaintenanceGenerationAdvance(t *testing.T) {
	c, l, f, m, q := maintenanceFixture(t)
	defer l.Close()
	f.block = "engine:rebind"
	f.started = make(chan struct{})
	f.resume = make(chan struct{})
	result := make(chan error, 1)
	go func() { result <- m.Rebind(context.Background(), q, time.Now()) }()
	<-f.started
	if err := l.Do(context.Background(), func(s *Lane) { _, _ = s.Advance() }); err != nil {
		t.Fatal(err)
	}
	close(f.resume)
	if err := <-result; !errors.Is(err, ErrLifecycleStale) {
		t.Fatal(err)
	}
	p, due := m.Status()
	if c.Protected() || p != MaintenanceUnknown || !due.IsZero() {
		t.Fatal(p, due)
	}
	if containsOrder(calls(f), []string{"journal:maintenance-routes"}) {
		t.Fatal("stale operation continued")
	}
}

func TestGenerationAdvanceDropsCompletedReadings(t *testing.T) {
	for _, step := range []string{"", "engine:rebind"} {
		t.Run(step, func(t *testing.T) {
			c, l, f, m, q := maintenanceFixture(t)
			defer l.Close()
			f.fail = step
			now := time.Unix(100, 0)
			if err := m.Rebind(context.Background(), q, now); (err == nil) != (step == "") {
				t.Fatal(err)
			}
			before, due := m.Status()
			if before == MaintenanceUnknown || c.Protected() != (step == "") {
				t.Fatal("no reading to drop", before)
			}
			if err := l.Do(context.Background(), func(*Lane) {}); err != nil {
				t.Fatal(err)
			}
			if same, _ := m.Status(); same != before {
				t.Fatal("unchanged generation dropped the reading", same)
			}
			if err := l.Do(context.Background(), func(s *Lane) { _, _ = s.Advance() }); err != nil {
				t.Fatal(err)
			}
			if p, next := m.Status(); c.Protected() || p != MaintenanceUnknown || !next.IsZero() {
				t.Fatal(p, next)
			}
			count := len(calls(f))
			if ran, err := m.Retry(context.Background(), due.Add(time.Hour)); ran || err != nil || len(calls(f)) != count {
				t.Fatal("retried a superseded request", ran, err)
			}
		})
	}
}
