// SPDX-License-Identifier: MIT
package controller

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"sync"
	"testing"
	"time"

	"github.com/magrathean-uk/wgex/engine/wgexd/contract"
)

func TestStatusStartupOrderingAndOwnership(t *testing.T) {
	id := contract.ProfileID("synthetic")
	calls := 0
	c, err := NewStatusCoordinator(func() (StatusSample, error) {
		calls++
		return StatusSample{Owner: "alice", Status: contract.StatusMeasurement{InstanceID: "run", ActiveProfileID: &id, Generation: 7, MeasuredAt: time.Unix(100, 0)}}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	alice, err := c.Subscribe("alice", false)
	if err != nil {
		t.Fatal(err)
	}
	bob, err := c.Subscribe("bob", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.PublishStatus(); err != nil || calls != 0 {
		t.Fatalf("premature measurement: %d %v", calls, err)
	}
	for _, op := range []contract.Operation{contract.Hello, contract.SubscribeEvents, contract.ProfileRevision, contract.SecureInstallStatus} {
		if err := c.WaitAdmission(context.Background(), op); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := c.WaitAdmission(ctx, contract.Status); !errors.Is(err, context.Canceled) {
		t.Fatalf("fence: %v", err)
	}
	if err := c.Open(); err != nil {
		t.Fatal(err)
	}
	var first contract.StatusMeasurement
	select {
	case e := <-alice.Events():
		if err := json.Unmarshal(e.Body, &first); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatal("first event missing")
	}
	if first.Sequence != 1 || first.Generation != 7 || *first.ActiveProfileID != id {
		t.Fatalf("first: %+v", first)
	}
	select {
	case e := <-bob.Events():
		t.Fatalf("foreign event: %+v", e)
	default:
	}
	if _, ok := c.Startup("bob"); ok {
		t.Fatal("foreign startup record")
	}
	startup, ok := c.Startup("alice")
	if !ok || startup.Status.Sequence != 1 {
		t.Fatal("missing startup")
	}
	*startup.Status.ActiveProfileID = "changed"
	startup, _ = c.Startup("alice")
	if *startup.Status.ActiveProfileID != id {
		t.Fatal("startup record aliased")
	}
	current, err := c.Measure(context.Background(), "alice")
	if err != nil || current.Status.Sequence != 2 {
		t.Fatalf("current: %+v %v", current, err)
	}
	if _, err := c.Measure(context.Background(), "bob"); err == nil {
		t.Fatal("foreign measurement admitted")
	}
	if err := c.Open(); err != nil || calls != 3 {
		t.Fatalf("open not idempotent: %d %v", calls, err)
	}
}

func TestStatusFailureRetryAndClose(t *testing.T) {
	failing := true
	c, _ := NewStatusCoordinator(func() (StatusSample, error) {
		if failing {
			return StatusSample{}, errors.New("snapshot")
		}
		return StatusSample{}, nil
	})
	if err := c.Open(); err == nil {
		t.Fatal("failed snapshot opened startup")
	}
	if _, ok := c.Startup("alice"); ok {
		t.Fatal("failed snapshot retained")
	}
	failing = false
	if err := c.Open(); err != nil {
		t.Fatal(err)
	}
	s, ok := c.Startup("alice")
	if !ok || s.Status.Sequence != 1 {
		t.Fatal("failure consumed sequence")
	}
	c.sequence = math.MaxUint64
	if _, err := c.Measure(context.Background(), "alice"); !errors.Is(err, ErrStatusSequenceExhausted) {
		t.Fatalf("overflow: %v", err)
	}
	c.Close()
	if err := c.WaitAdmission(context.Background(), contract.Hello); !errors.Is(err, ErrStatusClosed) {
		t.Fatal(err)
	}
	d, _ := NewStatusCoordinator(func() (StatusSample, error) { return StatusSample{}, nil })
	done := make(chan error, 1)
	go func() { done <- d.WaitAdmission(context.Background(), contract.Status) }()
	d.Close()
	if err := <-done; !errors.Is(err, ErrStatusClosed) {
		t.Fatal(err)
	}
}

func TestStatusSubscriptionAdmissionAndBackpressure(t *testing.T) {
	c, _ := NewStatusCoordinator(func() (StatusSample, error) { return StatusSample{}, nil })
	defer c.Close()
	subs := make([]*StatusSubscription, 0, contract.MaxSubscriptionsPerOwner)
	for i := 0; i < contract.MaxSubscriptionsPerOwner; i++ {
		s, err := c.Subscribe("alice", i == 0)
		if err != nil {
			t.Fatal(err)
		}
		subs = append(subs, s)
	}
	if _, err := c.Subscribe("alice", false); err == nil {
		t.Fatal("limit not enforced")
	}
	bob, err := c.Subscribe("bob", false)
	if err != nil {
		t.Fatal(err)
	}
	subs[1].Close()
	if _, err := c.Subscribe("alice", false); err != nil {
		t.Fatal(err)
	}
	if err := c.Open(); err != nil {
		t.Fatal(err)
	}
	for _, s := range subs {
		if s != subs[1] {
			<-s.Events()
		}
	}
	<-bob.Events()
	if err := c.Publish("alice", contract.Event{Kind: contract.EventLog, Body: []byte("fixture")}); err != nil {
		t.Fatal(err)
	}
	if e := <-subs[0].Events(); string(e.Body) != "fixture" {
		t.Fatal(e)
	}
	select {
	case e := <-subs[2].Events():
		t.Fatalf("unexpected log: %+v", e)
	default:
	}
	select {
	case e := <-bob.Events():
		t.Fatalf("foreign log: %+v", e)
	default:
	}
	for i := 0; i <= contract.MaxQueuedEvents; i++ {
		if err := c.Publish("alice", contract.Event{Kind: contract.EventStatistics}); err != nil {
			t.Fatal(err)
		}
	}
	for range subs[0].Events() {
	} // Overflow closes the queue after buffered events drain.
	if _, err := c.Subscribe("alice", false); err != nil {
		t.Fatal("overflow did not release slot", err)
	}
}

func TestStatusConcurrentPublication(t *testing.T) {
	c, _ := NewStatusCoordinator(func() (StatusSample, error) { return StatusSample{}, nil })
	defer c.Close()
	if err := c.Open(); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 30; j++ {
				s, err := c.Measure(context.Background(), "alice")
				if err != nil || s.Status.Sequence < 2 {
					t.Errorf("measure: %+v %v", s, err)
					return
				}
			}
		}()
	}
	wg.Wait()
	if c.sequence != 241 {
		t.Fatalf("sequence = %d", c.sequence)
	}
}
