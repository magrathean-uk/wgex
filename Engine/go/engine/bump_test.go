// SPDX-License-Identifier: MIT

package engine

import (
	"errors"
	"slices"
	"sync"
	"testing"
	"time"
)

// fakeRebind stands in for the reopening of the sockets: it records the
// interface index each call would open with, holds every call until the test
// lets it go, and reports calls that overlap.
type fakeRebind struct {
	mu      sync.Mutex
	indexes []uint32
	running int
	overlap bool
	entered chan struct{}
	results chan error
}

func newFakeRebind() *fakeRebind {
	return &fakeRebind{entered: make(chan struct{}, 64), results: make(chan error)}
}

func (f *fakeRebind) rebind(e *Engine) error {
	v4, _ := e.udp.Interfaces()
	f.mu.Lock()
	f.indexes = append(f.indexes, v4)
	f.running++
	f.overlap = f.overlap || f.running > 1
	f.mu.Unlock()
	f.entered <- struct{}{}
	err := <-f.results
	f.mu.Lock()
	f.running--
	f.mu.Unlock()
	return err
}

func (f *fakeRebind) seen() (indexes []uint32, overlap bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.indexes), f.overlap
}

func (f *fakeRebind) awaitCall(t *testing.T) {
	t.Helper()
	select {
	case <-f.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("no rebind was attempted")
	}
}

func bumpOutcomes(rec *recorder) []map[string]any {
	var found []map[string]any
	for _, ev := range rec.eventsOf(EventEngine) {
		if ev["event"] == "socketsBumped" {
			found = append(found, ev)
		}
	}
	return found
}

func bump(t *testing.T, e *Engine, index uint32) {
	t.Helper()
	if err := e.BumpSockets(index, index); err != nil {
		t.Fatal(err)
	}
}

func (e *Engine) heldHandshake() (bumping, due bool) {
	e.bumpMu.Lock()
	defer e.bumpMu.Unlock()
	return e.bumping, e.handshakeDue
}

// A rebind that is still running when two newer ones are asked for: the one in
// the middle must not let the last one past it, and only the last one reports.
func TestNewestBumpFollowsEveryEarlierOne(t *testing.T) {
	for name, order := range map[string][3]uint32{"three interfaces": {1, 2, 3}, "back to the first": {1, 2, 1}} {
		t.Run(name, func(t *testing.T) {
			f, o, rec := newFakeRebind(), fastOptions(), newRecorder()
			o.rebind = f.rebind
			e := newFakeEngine(t, o, rec)
			defer e.Close()
			defer close(f.results) // a failed test leaves no call held for Close to wait on

			bump(t, e, order[0])
			f.awaitCall(t)
			if err := e.ForceHandshake(); err != nil {
				t.Fatal(err)
			}
			bump(t, e, order[1])
			bump(t, e, order[2])
			time.Sleep(50 * time.Millisecond) // the time a bump that does not wait needs to start
			if indexes, _ := f.seen(); len(indexes) != 1 {
				t.Fatalf("a newer bump reopened the sockets beside the older one: %v", indexes)
			}
			f.results <- nil // the older rebind succeeds, too late to count
			f.awaitCall(t)
			if got := bumpOutcomes(rec); len(got) != 0 {
				t.Fatalf("a replaced bump reported %v", got)
			}
			if bumping, due := e.heldHandshake(); !bumping || !due {
				t.Fatalf("bumping %v, handshake due %v: the replaced bump ended the newest one", bumping, due)
			}
			f.results <- nil
			waitFor(t, 2*time.Second, "the newest bump to report", func() bool { return len(bumpOutcomes(rec)) > 0 })
			if indexes, overlap := f.seen(); overlap || !slices.Equal(indexes, []uint32{order[0], order[2]}) {
				t.Fatalf("reopened with %v (overlapping: %v), want %v and %v", indexes, overlap, order[0], order[2])
			}
			if v4, v6 := e.udp.Interfaces(); v4 != order[2] || v6 != order[2] {
				t.Fatalf("the sockets are left on interface %d/%d, want %d", v4, v6, order[2])
			}
			if got := bumpOutcomes(rec); len(got) != 1 || got[0]["ok"] != true {
				t.Fatalf("outcomes %v, want one success", got)
			}
			if bumping, due := e.heldHandshake(); bumping || due {
				t.Fatalf("bumping %v, handshake due %v after the newest bump", bumping, due)
			}
		})
	}
}

// The keepalives and the cleared failure streaks belong to the sockets the
// newest bump opens, so a replaced one that still succeeds sends and clears none.
func TestReplacedBumpSendsNoKeepalives(t *testing.T) {
	const logKeepalive = "Sending keepalive packet"
	f, o := newFakeRebind(), fastOptions()
	o.rebind = f.rebind
	p := newPair(t, o, "")
	defer close(f.results)
	mustGet(t, p.a, p.b)

	bump(t, p.a.e, 0)
	f.awaitCall(t)
	time.Sleep(50 * time.Millisecond) // keepalives of the exchange above
	sent := p.a.rec.count(logKeepalive)
	bump(t, p.a.e, 0)
	f.results <- nil
	f.awaitCall(t)                    // the replaced bump has ended, and the newest one has begun
	time.Sleep(50 * time.Millisecond) // log lines arrive from another goroutine
	if got := p.a.rec.count(logKeepalive); got != sent {
		t.Fatalf("a replaced bump sent %d keepalives", got-sent)
	}
	f.results <- nil
	waitFor(t, 2*time.Second, "the newest bump's keepalive", func() bool { return p.a.rec.count(logKeepalive) > sent })
	waitFor(t, 2*time.Second, "its report", func() bool { return len(bumpOutcomes(p.a.rec)) == 1 })
}

// The last attempt of a bump fails after a newer one was asked for: the caller
// would retire the engine for it.
func TestReplacedBumpNeverReportsItsFailure(t *testing.T) {
	f, o, rec := newFakeRebind(), fastOptions(), newRecorder()
	o.rebind, o.bumpInterval = f.rebind, time.Millisecond
	e := newFakeEngine(t, o, rec)
	defer e.Close()
	defer close(f.results)
	failure := errors.New("no such interface")

	bump(t, e, 1)
	for attempt := 1; ; attempt++ {
		f.awaitCall(t)
		if attempt == BumpAttempts {
			break
		}
		f.results <- failure
	}
	bump(t, e, 2)
	f.results <- failure
	f.awaitCall(t)
	f.results <- nil
	waitFor(t, 2*time.Second, "the newest bump to report", func() bool { return len(bumpOutcomes(rec)) > 0 })
	if got := bumpOutcomes(rec); len(got) != 1 || got[0]["ok"] != true {
		t.Fatalf("outcomes %v, want one success", got)
	}
}

func TestLastFailedAttemptReportsWithoutAnotherWait(t *testing.T) {
	o, rec, attempts := fastOptions(), newRecorder(), 0
	o.bumpInterval = time.Millisecond
	o.rebind = func(e *Engine) error {
		if attempts++; attempts == BumpAttempts {
			e.opts.bumpInterval = time.Hour // read by this goroutine only
		}
		return errors.New("no such interface")
	}
	e := newFakeEngine(t, o, rec)
	defer e.Close()
	bump(t, e, 1)
	if err := e.ForceHandshake(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, "the failure", func() bool { return len(bumpOutcomes(rec)) > 0 })
	if got := bumpOutcomes(rec)[0]; got["ok"] != false || got["attempts"] != float64(BumpAttempts) {
		t.Fatalf("outcome %v", got)
	}
	if bumping, due := e.heldHandshake(); bumping || due {
		t.Fatalf("bumping %v, handshake due %v after the bump gave up", bumping, due)
	}
}

func TestCloseEndsWaitingBumpsPromptly(t *testing.T) {
	o, rec, called := fastOptions(), newRecorder(), make(chan struct{}, 8)
	o.bumpInterval = time.Hour
	o.rebind = func(*Engine) error {
		called <- struct{}{}
		return errors.New("no such interface")
	}
	e := newFakeEngine(t, o, rec)
	bump(t, e, 1)
	<-called
	bump(t, e, 2)
	<-called // the first one stopped waiting for its next attempt
	closed := make(chan struct{})
	go func() { e.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close waited for the next attempt")
	}
	if got := bumpOutcomes(rec); len(got) != 0 {
		t.Fatalf("a cancelled bump reported %v", got)
	}
}
