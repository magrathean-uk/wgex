// SPDX-License-Identifier: MIT

package engine

import (
	"errors"
	"runtime/debug"
)

// Queue profiles (wgex_process_params.queue_profile).
const (
	QueueProfileDefault     int32 = 0
	QueueProfileConstrained int32 = 1
)

// The constrained profile (02-architecture §6.3).
const (
	// ConstrainedQueueSize is the depth of wireguard-go's outbound, inbound
	// and handshake queues.
	ConstrainedQueueSize = 256
	// ConstrainedStagedSize is how many packets one peer without a session
	// holds back until its handshake completes. All peers draw on one pool of
	// buffers and wait when it is empty, so the peers that do not answer must
	// never hold all of it: with an empty pool nothing is sent or received
	// for the peer that does answer, and the sockets cannot be closed.
	ConstrainedStagedSize = 32
	// ConstrainedPoolSize caps that pool: 1024 buffers of 1700 bytes, which
	// are allocated only when used. It is upstream's own value for iOS.
	ConstrainedPoolSize = 1024
	// ConstrainedSilentPeers is how many peers may be silent at once before
	// their waiting packets could reach the size of the pool, less one queue
	// of packets on their way.
	ConstrainedSilentPeers = (ConstrainedPoolSize - ConstrainedQueueSize) / ConstrainedStagedSize
)

// ProcessParams mirrors wgex_process_params.
type ProcessParams struct {
	// MemoryLimitBytes sets debug.SetMemoryLimit; 0 leaves the runtime default.
	MemoryLimitBytes int64
	// GCPercent sets debug.SetGCPercent; 0 leaves the default, -1 disables GC.
	GCPercent int32
	// QueueProfile is QueueProfileDefault or QueueProfileConstrained. It
	// changes wireguard-go's queue variables under GOOS=ios only; on macOS
	// they are constants.
	QueueProfile int32
}

// Validate checks the ranges.
func (p ProcessParams) Validate() error {
	if p.MemoryLimitBytes < 0 {
		return errors.New("memory_limit_bytes is negative")
	}
	if p.GCPercent < -1 {
		return errors.New("gc_percent below -1")
	}
	if p.QueueProfile != QueueProfileDefault && p.QueueProfile != QueueProfileConstrained {
		return errors.New("unknown queue_profile")
	}
	return nil
}

// ApplyProcessParams applies p. The caller (the registry) guarantees it runs
// at most once and before any device exists, because the iOS queue variables
// are read when a device is created.
func ApplyProcessParams(p ProcessParams) {
	if p.MemoryLimitBytes > 0 {
		debug.SetMemoryLimit(p.MemoryLimitBytes)
	}
	if p.GCPercent != 0 {
		debug.SetGCPercent(int(p.GCPercent))
	}
	applyQueueProfile(p.QueueProfile)
}

// FreeOSMemory returns as much memory to the OS as possible (memory-pressure
// handler).
func FreeOSMemory() { debug.FreeOSMemory() }
