// SPDX-License-Identifier: MIT
//go:build linux

package service

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"syscall"
	"testing"
	"time"
)

type fakeRuntime struct {
	start func(context.Context) error
	stop  func(context.Context) error
}

func (f fakeRuntime) Start(ctx context.Context) error { return f.start(ctx) }
func (f fakeRuntime) Stop(ctx context.Context) error  { return f.stop(ctx) }

func listener(t *testing.T, path string) *net.UnixConn {
	t.Helper()
	c, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}
func receive(t *testing.T, c *net.UnixConn) string {
	t.Helper()
	if err := c.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 256)
	n, _, err := c.ReadFromUnix(b)
	if err != nil {
		t.Fatal(err)
	}
	return string(b[:n])
}
func TestReadinessAndTermination(t *testing.T) {
	c := listener(t, filepath.Join(t.TempDir(), "notify"))
	t.Setenv("NOTIFY_SOCKET", c.LocalAddr().String())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	entered, ready := make(chan struct{}), make(chan struct{})
	var mu sync.Mutex
	var calls []string
	f := fakeRuntime{start: func(ctx context.Context) error {
		mu.Lock()
		calls = append(calls, "reconcile")
		mu.Unlock()
		close(entered)
		<-ready
		mu.Lock()
		calls = append(calls, "status")
		mu.Unlock()
		return nil
	}, stop: func(ctx context.Context) error {
		if ctx.Err() != nil {
			t.Error("stop context already cancelled")
		}
		mu.Lock()
		calls = append(calls, "stop")
		mu.Unlock()
		return nil
	}}
	done := make(chan error, 1)
	go func() { done <- Run(ctx, f, time.Second) }()
	<-entered
	c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	b := make([]byte, 100)
	if _, _, err := c.ReadFromUnix(b); err == nil {
		t.Fatal("notification before reconciliation and status")
	} else if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
		t.Fatal(err)
	}
	close(ready)
	if got := receive(t, c); got != "READY=1" {
		t.Fatal(got)
	}
	cancel()
	if got := receive(t, c); got != "STOPPING=1" {
		t.Fatal(got)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if !reflect.DeepEqual(calls, []string{"reconcile", "status", "stop"}) {
		t.Fatal(calls)
	}
}
func TestStartupFailureCleansUpWithoutReady(t *testing.T) {
	c := listener(t, filepath.Join(t.TempDir(), "notify"))
	t.Setenv("NOTIFY_SOCKET", c.LocalAddr().String())
	startErr := errors.New("reconcile failed")
	stopped := false
	err := Run(context.Background(), fakeRuntime{start: func(context.Context) error { return startErr }, stop: func(context.Context) error { stopped = true; return nil }}, time.Second)
	if !errors.Is(err, startErr) || !stopped {
		t.Fatalf("err=%v stopped=%v", err, stopped)
	}
	if got := receive(t, c); got != "STOPPING=1" {
		t.Fatal(got)
	}
}
func TestNotifyAbstractAndInvalidSocket(t *testing.T) {
	path := "\x00wgex-test-" + filepath.Base(t.TempDir())
	c := listener(t, path)
	t.Setenv("NOTIFY_SOCKET", "@"+path[1:])
	if err := Notify("READY=1"); err != nil {
		t.Fatal(err)
	}
	if got := receive(t, c); got != "READY=1" {
		t.Fatal(got)
	}
	t.Setenv("NOTIFY_SOCKET", "relative")
	if Notify("READY=1") == nil {
		t.Fatal("invalid socket accepted")
	}
}
func TestSignalTerminatesForeground(t *testing.T) {
	t.Setenv("NOTIFY_SOCKET", "")
	started := make(chan struct{})
	stopped := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- RunUntilSignal(context.Background(), fakeRuntime{start: func(context.Context) error { close(started); return nil }, stop: func(context.Context) error { close(stopped); return nil }}, time.Second)
	}()
	<-started
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("signal not handled")
	}
	select {
	case <-stopped:
	default:
		t.Fatal("runtime not stopped")
	}
}
