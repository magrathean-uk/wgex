// SPDX-License-Identifier: MIT
// Package policy contains side-effect-free daemon policy and state machines.
package policy

import "time"

type HealthLevel string

const (
	Healthy      HealthLevel = "healthy"
	Idle         HealthLevel = "idle"
	Degraded     HealthLevel = "degraded"
	Offline      HealthLevel = "offline"
	Unresponsive HealthLevel = "unresponsive"
)

type HealthThresholds struct {
	TxWithoutRxWindow, IdleAfter, ProbeGrace, RecoveryWindow time.Duration
	UnresponsiveWindows                                      int
}

func StandardHealthThresholds() HealthThresholds {
	return HealthThresholds{15 * time.Second, 60 * time.Second, 10 * time.Second, 15 * time.Second, 2}
}

type HealthResult struct {
	Level            HealthLevel
	Reason           string
	LastHandshake    *time.Time
	TxWithoutRxSince *time.Duration
	ForceHandshake   bool
}
type HealthEvaluator struct {
	thresholds                         HealthThresholds
	path, carrier                      bool
	activity                           time.Duration
	observed, since, probe, recovering *time.Duration
	handshake                          *time.Time
}

func NewHealthEvaluator(now time.Duration, thresholds HealthThresholds) *HealthEvaluator {
	return &HealthEvaluator{thresholds: thresholds, path: true, carrier: true, activity: now}
}
func durationPtr(v time.Duration) *time.Duration { return &v }
func (h *HealthEvaluator) clear()                { h.observed = nil; h.since = nil; h.probe = nil; h.recovering = nil }
func (h *HealthEvaluator) TxWithoutRx(now, since time.Duration) HealthResult {
	h.activity = now
	if h.observed == nil {
		h.observed = durationPtr(now)
		if since > now {
			since = now
		}
		h.since = durationPtr(since)
		h.recovering = nil
	}
	return h.Evaluate(now)
}
func (h *HealthEvaluator) Handshake(now time.Duration, at time.Time) HealthResult {
	h.handshake = &at
	h.clear()
	h.activity = now
	return h.Evaluate(now)
}
func (h *HealthEvaluator) Receive(now time.Duration) HealthResult {
	h.activity = now
	if h.observed != nil {
		h.clear()
		h.recovering = durationPtr(now)
	}
	return h.Evaluate(now)
}
func (h *HealthEvaluator) Transmit(now time.Duration) HealthResult {
	h.activity = now
	return h.Evaluate(now)
}
func (h *HealthEvaluator) SetPath(now time.Duration, satisfied bool) HealthResult {
	if !satisfied {
		h.probe = nil
	}
	h.path = satisfied
	return h.Evaluate(now)
}
func (h *HealthEvaluator) SetCarrier(now time.Duration, connected bool) HealthResult {
	h.carrier = connected
	return h.Evaluate(now)
}
func (h *HealthEvaluator) Evaluate(now time.Duration) HealthResult {
	r := HealthResult{LastHandshake: h.handshake, TxWithoutRxSince: h.since}
	if !h.path {
		r.Level = Offline
		return r
	}
	if !h.carrier {
		r.Level = Degraded
		r.Reason = "carrierUnavailable"
		return r
	}
	if h.observed != nil {
		r.Level = Degraded
		r.Reason = "txWithoutRx"
		if h.probe == nil {
			h.probe = durationPtr(now)
			r.ForceHandshake = true
			return r
		}
		window := h.thresholds.TxWithoutRxWindow
		if window < 1 {
			window = 1
		}
		additional := h.thresholds.UnresponsiveWindows - 1
		if additional < 0 {
			additional = 0
		}
		elapsed := now - *h.observed
		if elapsed < 0 {
			elapsed = 0
		} // Division avoids overflow on unusual threshold values.
		enough := additional == 0 || elapsed/window >= time.Duration(additional)
		if enough && now-*h.probe >= h.thresholds.ProbeGrace {
			r.Level = Unresponsive
			r.Reason = ""
		}
		return r
	}
	if h.recovering != nil {
		if now-*h.recovering < h.thresholds.RecoveryWindow {
			r.Level = Degraded
			r.Reason = "recovering"
			return r
		}
		h.recovering = nil
	}
	r.Level = Healthy
	if now-h.activity >= h.thresholds.IdleAfter {
		r.Level = Idle
	}
	return r
}
