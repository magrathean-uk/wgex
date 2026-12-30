// SPDX-License-Identifier: MIT

package engine

import (
	"testing"
	"time"
)

func TestStopBoundsTheLogDrain(t *testing.T) {
	// Which ready channel wins is random, so one run proves little.
	for range 40 {
		blocked, release := make(chan struct{}), make(chan struct{})
		logs, events := 0, 0
		d := newDispatcher(func(int32, []byte) {
			if logs == 0 {
				close(blocked)
				<-release
			}
			logs++
		}, func(EventKind, []byte) { events++ })
		d.log(LogInfo, nil)
		<-blocked
		for range 3 * drainLogs {
			d.log(LogInfo, nil)
		}
		d.event(EventRx, rxEvent{Kind: "rx"})
		d.deviceFailure(rxEvent{Kind: "engine"})
		stopped := make(chan struct{})
		go func() { d.stop(); close(stopped) }()
		<-d.quit
		close(release)
		select {
		case <-stopped:
		case <-time.After(5 * time.Second):
			t.Fatal("stop did not return")
		}
		if logs != 1+drainLogs || events != 2 {
			t.Fatalf("%d log lines and %d events", logs, events)
		}
	}
}
