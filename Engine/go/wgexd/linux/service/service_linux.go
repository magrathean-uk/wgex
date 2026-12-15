// SPDX-License-Identifier: MIT
//go:build linux

// Package service provides the foreground systemd lifecycle for wgexd.
package service

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

// Runtime is supplied by the daemon composition. Start must reconcile all
// owned resources and establish the first observable status before returning.
// Stop must retain any protective block when teardown is uncertain. Stop is
// called even when Start fails, so it must tolerate partial initialisation.
type Runtime interface {
	Start(context.Context) error
	Stop(context.Context) error
}

// Notify sends one systemd notification, or does nothing outside systemd.
// Both filesystem and Linux abstract namespace sockets are supported.
func Notify(message string) error {
	address := os.Getenv("NOTIFY_SOCKET")
	if address == "" {
		return nil
	}
	if address[0] == '@' {
		address = "\x00" + address[1:]
	} else if !strings.HasPrefix(address, "/") {
		return errors.New("invalid NOTIFY_SOCKET")
	}
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: address, Net: "unixgram"})
	if err != nil {
		return fmt.Errorf("connect notification socket: %w", err)
	}
	defer conn.Close()
	if _, err = conn.Write([]byte(message)); err != nil {
		return fmt.Errorf("send notification: %w", err)
	}
	return nil
}

// Run runs in the foreground until ctx is cancelled. Notification failures are
// returned: a Type=notify service must not silently claim successful startup.
// A fresh, bounded context gives cleanup time after cancellation.
func Run(ctx context.Context, runtime Runtime, stopTimeout time.Duration) error {
	if runtime == nil || stopTimeout <= 0 {
		return errors.New("runtime and positive stop timeout required")
	}
	var result error
	started := runtime.Start(ctx)
	if started != nil {
		result = fmt.Errorf("start: %w", started)
	} else if ctx.Err() == nil {
		if err := Notify("READY=1"); err != nil {
			result = err
		} else {
			<-ctx.Done()
		}
	}
	// Even a partially started runtime needs an orderly teardown.
	if err := Notify("STOPPING=1"); err != nil {
		result = errors.Join(result, err)
	}
	stopCtx, cancel := context.WithTimeout(context.Background(), stopTimeout)
	defer cancel()
	if err := runtime.Stop(stopCtx); err != nil {
		result = errors.Join(result, fmt.Errorf("stop: %w", err))
	}
	return result
}

// RunUntilSignal handles service-manager SIGTERM and interactive SIGINT.
func RunUntilSignal(ctx context.Context, runtime Runtime, stopTimeout time.Duration) error {
	ctx, stop := signal.NotifyContext(ctx, syscall.SIGTERM, os.Interrupt)
	defer stop()
	return Run(ctx, runtime, stopTimeout)
}
