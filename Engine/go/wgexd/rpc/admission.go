// SPDX-License-Identifier: MIT
package rpc

import (
	"sync"
	"time"

	"github.com/magrathean-uk/wgex/engine/wgexd/contract"
	"github.com/magrathean-uk/wgex/engine/wgexd/ports"
)

// Authorise uses only transport-derived identity and owner from trusted state.
// Portable clients have no verified app identity; Wi-Fi reports are denied.
// Unknown operations fail closed. Administrators do not bypass owner isolation.
// Pass the principal the connection reports for this request, not an earlier one.
func Authorise(p ports.Principal, op contract.Operation, owner contract.OwnerID) error {
	if p.Owner == "" {
		return ErrDenied
	}
	switch op {
	case contract.Hello, contract.SecureInstallStatus:
		return nil
	case contract.PerformSecureInstall, contract.PrepareForUpdate, contract.Uninstall, contract.SetGlobalSettings:
		if !p.Administrator {
			return ErrDenied
		}
		return nil
	case contract.ReportWiFiNetwork:
		// Portable transports cannot establish the signed app identity Swift requires.
		return ErrDenied
	case contract.StartIntent, contract.SelectTransport, contract.StartCutover, contract.ConfirmCutover, contract.QuiesceForUnregister, contract.OpenCaptiveWindow, contract.ExtendCaptiveWindow, contract.CloseCaptiveWindow, contract.SetStartBeforeLoginIntent, contract.ArmOnDemand:
		if !p.ConsoleEligible || (owner != "" && owner != p.Owner) {
			return ErrDenied
		}
		return nil
	case contract.InstallProfile, contract.InstallProfileCAS, contract.ProfileRevision, contract.RemoveProfile, contract.Stop, contract.StopCurrent, contract.AbortCutover, contract.SubscribeEvents, contract.DisarmOnDemand, contract.Status, contract.StatusTelemetry, contract.ProtectionReasons, contract.Statistics, contract.Logs, contract.Diagnostics:
		if owner != "" && owner != p.Owner {
			return ErrDenied
		}
		return nil
	default:
		return ErrDenied
	}
}

// SecretAdmissions belongs to one authenticated connection and must never be
// shared between connections. Grants are one-shot and expire at the deadline.
const MaxPendingSecretGrants = 4

type SecretAdmissions struct {
	mu      sync.Mutex
	pending map[contract.RequestID]time.Time
}

func (a *SecretAdmissions) Grant(p ports.Principal, q contract.Request, owner contract.OwnerID, deadline time.Time) error {
	if q.ProtocolVersion != contract.ProtocolVersion || (q.RequestID == "" || len(q.RequestID) > MaxRequestIDLength) || !deadline.After(time.Now()) {
		return ErrDenied
	}
	// Only requests with a defined need for secret material may grant a frame.
	if q.Operation != contract.InstallProfile && q.Operation != contract.InstallProfileCAS && q.Operation != contract.StartIntent {
		return ErrDenied
	}
	if err := Authorise(p, q.Operation, owner); err != nil {
		return err
	}
	return a.grant(q.RequestID, deadline)
}

// GrantSecretRequest admits a response only for the authenticated eligible
// console session and the owner obtained from trusted profile state. Pass the
// principal the connection reports now, not one read for an earlier request. Grant
// before sending the request; clear it on send failure or connection close.
func (a *SecretAdmissions) GrantSecretRequest(p ports.Principal, q contract.SecretRequest, owner contract.OwnerID) error {
	if !p.ConsoleEligible || p.Owner == "" || owner == "" || p.Owner != owner || (q.RequestID == "" || len(q.RequestID) > MaxRequestIDLength) || q.ProfileID == "" || !q.Deadline.After(time.Now()) {
		return ErrDenied
	}
	return a.grant(q.RequestID, q.Deadline)
}

func (a *SecretAdmissions) grant(id contract.RequestID, deadline time.Time) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	for key, expiry := range a.pending {
		if !expiry.After(now) {
			delete(a.pending, key)
		}
	}
	if !deadline.After(now) {
		return ErrDenied
	}
	if _, exists := a.pending[id]; exists {
		return ErrDenied
	}
	if len(a.pending) >= MaxPendingSecretGrants {
		return contract.Failure{Code: contract.Busy}
	}
	if a.pending == nil {
		a.pending = make(map[contract.RequestID]time.Time)
	}
	a.pending[id] = deadline
	return nil
}

// Revoke removes one grant when its request fails or is cancelled.
func (a *SecretAdmissions) Revoke(id contract.RequestID) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.pending, id)
}

func (a *SecretAdmissions) Consume(id contract.RequestID) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	d, ok := a.pending[id]
	delete(a.pending, id)
	return ok && time.Now().Before(d)
}
func (a *SecretAdmissions) Clear() { a.mu.Lock(); defer a.mu.Unlock(); clear(a.pending) }
