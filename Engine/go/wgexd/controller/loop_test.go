// SPDX-License-Identifier: MIT
package controller

import (
	"context"
	"errors"
	"math"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/magrathean-uk/wgex/engine/wgexd/contract"
)

func TestLoopOrderedMutations(t *testing.T) {
	l := NewLoop(7)
	defer l.Close()
	fixtures := []string{"persist-intent", "apply-block", "verify"}
	if len(fixtures) == 0 {
		t.Fatal("empty fixtures")
	}
	var got []string
	for _, item := range fixtures {
		item := item
		if err := l.Do(context.Background(), func(s *Lane) {
			if s.Generation() != 7 {
				t.Error("wrong generation")
			}
			got = append(got, item)
		}); err != nil {
			t.Fatal(err)
		}
	}
	if !reflect.DeepEqual(got, fixtures) {
		t.Fatalf("order: %v", got)
	}
}

func TestLoopEffectGenerationFence(t *testing.T) {
	l := NewLoop(3)
	defer l.Close()
	started, release, cancelled := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var completed bool
	if err := l.Do(context.Background(), func(s *Lane) {
		if err := s.Effect(context.Background(), func(ctx context.Context) (any, error) {
			close(started)
			<-ctx.Done()
			close(cancelled)
			<-release
			return "stale", nil
		}, func(*Lane, any, error) { completed = true }, func(any, error) {}); err != nil {
			t.Error(err)
		}
	}); err != nil {
		t.Fatal(err)
	}
	<-started
	if err := l.Do(context.Background(), func(s *Lane) {
		if g, err := s.Advance(); err != nil || g != 4 {
			t.Errorf("advance: %v %v", g, err)
		}
	}); err != nil {
		t.Fatal(err)
	}
	<-cancelled
	close(release)
	// A current effect returning after the stale one proves the lane remains live.
	done := make(chan string, 1)
	if err := l.Do(context.Background(), func(s *Lane) {
		_ = s.Effect(context.Background(), func(context.Context) (any, error) { return "current", nil }, func(_ *Lane, v any, err error) {
			if err != nil {
				t.Error(err)
			}
			done <- v.(string)
		}, func(any, error) { t.Error("current effect abandoned") })
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case v := <-done:
		if v != "current" {
			t.Fatal(v)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("effect did not complete")
	}
	if err := l.Do(context.Background(), func(*Lane) {
		if completed {
			t.Error("stale completion delivered")
		}
	}); err != nil {
		t.Fatal(err)
	}
}

func TestLoopCancellationAndClose(t *testing.T) {
	l := NewLoop(0)
	ctx, cancel := context.WithCancel(context.Background())
	started, release, returned := make(chan struct{}), make(chan struct{}), make(chan struct{})
	if err := l.Do(context.Background(), func(s *Lane) {
		_ = s.Effect(ctx, func(context.Context) (any, error) {
			close(started)
			<-release
			close(returned)
			return "cancelled", nil
		}, func(*Lane, any, error) { t.Error("cancelled completion delivered") }, func(any, error) {})
	}); err != nil {
		t.Fatal(err)
	}
	<-started
	cancel()
	close(release)
	<-returned
	if err := l.Do(context.Background(), func(*Lane) {}); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _ = l.Do(context.Background(), func(*Lane) {}) }()
	}
	l.Close()
	wg.Wait()
	l.Close()
	if err := l.Do(context.Background(), func(*Lane) {}); !errors.Is(err, ErrClosed) {
		t.Fatalf("closed: %v", err)
	}
}

func TestLoopAbandonedResults(t *testing.T) {
	for _, reason := range []string{"advance", "cancel", "close"} {
		t.Run(reason, func(t *testing.T) {
			l := NewLoop(3)
			defer l.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			started, release := make(chan struct{}), make(chan struct{})
			abandoned := make(chan any, 2)
			if err := l.Do(context.Background(), func(s *Lane) {
				err := s.Effect(ctx, func(context.Context) (any, error) {
					close(started)
					<-release
					return "owned-resource", nil
				}, func(*Lane, any, error) { t.Error("abandoned effect completed") }, func(v any, err error) {
					if err != nil {
						t.Errorf("unexpected error: %v", err)
					}
					abandoned <- v
				})
				if err != nil {
					t.Error(err)
				}
			}); err != nil {
				t.Fatal(err)
			}
			<-started
			switch reason {
			case "advance":
				if err := l.Do(context.Background(), func(s *Lane) { _, _ = s.Advance() }); err != nil {
					t.Fatal(err)
				}
			case "cancel":
				cancel()
			case "close":
				l.Close()
			}
			close(release)
			select {
			case v := <-abandoned:
				if v != "owned-resource" {
					t.Fatalf("result: %v", v)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("result was discarded")
			}
			select {
			case <-abandoned:
				t.Fatal("compensated twice")
			default:
			}
		})
	}
}

func TestLoopGenerationExhaustion(t *testing.T) {
	l := NewLoop(contract.Generation(math.MaxUint64))
	defer l.Close()
	if err := l.Do(context.Background(), func(s *Lane) {
		g, err := s.Advance()
		if !errors.Is(err, ErrGenerationExhausted) || uint64(g) != math.MaxUint64 {
			t.Errorf("advance %v %v", g, err)
		}
	}); err != nil {
		t.Fatal(err)
	}
}

func TestLoopReportsEveryAdmittedMutationDuringClose(t *testing.T) {
	for range 200 {
		l := NewLoop(1)
		var wg sync.WaitGroup
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				ran := false
				err := l.Do(context.Background(), func(*Lane) { ran = true; go l.Close() })
				if ran != (err == nil) || (!ran && !errors.Is(err, ErrClosed)) {
					t.Errorf("ran %v, returned %v", ran, err)
				}
			}()
		}
		wg.Wait()
		l.Close()
	}
}
