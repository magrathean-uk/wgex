// SPDX-License-Identifier: MIT
package controller

import (
	"errors"
	"math"
	"reflect"
	"slices"
	"time"

	"github.com/magrathean-uk/wgex/engine/wgexd/contract"
	"github.com/magrathean-uk/wgex/engine/wgexd/policy"
)

// OnDemand is lane-owned: all its methods and the final ticket check must run
// on the same mutation lane as lifecycle admission. It performs no I/O. The
// caller publishes only committed registry selections and reserves a lifecycle
// operation immediately after validating a ticket, without yielding the lane.
type OnDemand struct {
	armed             *OnDemandSelection
	version           uint64
	loaded            bool
	epoch             uint64
	pending           int
	network           policy.Network
	primary           string
	ssid              *string
	invalidated       time.Duration
	accepted          time.Duration
	hasAccepted       bool
	ask               bool
	startup           bool
	settling          bool
	deadline          time.Duration
	settleEpoch       uint64
	asked             bool
	sleptAt           *time.Duration
	awaitingHandshake bool
}

type OnDemandSelection struct {
	ProfileID        contract.ProfileID
	Owner            contract.OwnerID
	Rules            []policy.Rule
	StartBeforeLogin bool
}

type OnDemandContext struct {
	Generation       contract.Generation
	Operation        uint64
	OperationPending bool
	Intended         contract.ProfileID
	PendingTeardown  bool
	Captive          bool
	Recovery         bool
	Cutover          bool
	Accepting        bool
	ConsoleOwner     contract.OwnerID
	ConsoleKnown     bool
}

type OnDemandTicket struct {
	epoch      uint64
	generation contract.Generation
	operation  uint64
	profile    contract.ProfileID
	action     policy.Decision
}

type OnDemandDecision struct {
	Decision policy.Decision
	Reason   string
	Ticket   *OnDemandTicket
}

var ErrOnDemandEpochExhausted = errors.New("on-demand epoch exhausted")

func (o *OnDemand) advance() error {
	if o.epoch == math.MaxUint64 {
		return ErrOnDemandEpochExhausted
	}
	o.epoch++
	return nil
}
func cloneSelection(s *OnDemandSelection) *OnDemandSelection {
	if s == nil {
		return nil
	}
	c := *s
	c.Rules = slices.Clone(s.Rules)
	for i := range c.Rules {
		c.Rules[i].SSIDs = slices.Clone(c.Rules[i].SSIDs)
	}
	return &c
}
func (o *OnDemand) requiresSSID() bool {
	if o.armed == nil {
		return false
	}
	for _, r := range o.armed.Rules {
		if len(r.SSIDs) != 0 {
			return true
		}
	}
	return false
}

// Selection accepts only a committed, monotonically versioned registry read.
// A nil selection disarms. The caller owns durable release and secret retention.
func (o *OnDemand) Selection(version uint64, s *OnDemandSelection, now time.Duration, daemonStart bool) error {
	if o.loaded && version < o.version {
		return nil
	}
	if o.loaded && version == o.version {
		if reflect.DeepEqual(o.armed, s) {
			return nil
		}
		return errors.New("conflicting selection version")
	}
	if s != nil && (s.ProfileID == "" || s.Owner == "" || len(s.Rules) == 0) {
		return errors.New("invalid on-demand selection")
	}
	if err := o.advance(); err != nil {
		return err
	}
	o.loaded, o.version, o.armed = true, version, cloneSelection(s)
	o.invalidate(now, daemonStart)
	return nil
}
func (o *OnDemand) invalidate(now time.Duration, startup bool) {
	o.ssid = nil
	o.invalidated = now
	o.hasAccepted = false
	o.settling = false
	o.ask = o.requiresSSID() && o.network == policy.WiFiNetwork && o.primary != ""
	o.startup = startup
}

// BeginInput fences a decision before an asynchronous event or manual command.
// EndInput must be called on the lane when that input has been applied.
func (o *OnDemand) BeginInput() error {
	if err := o.advance(); err != nil {
		return err
	}
	o.pending++
	return nil
}
func (o *OnDemand) EndInput() error {
	if o.pending == 0 {
		return errors.New("unbalanced on-demand input")
	}
	o.pending--
	return nil
}

// Link records an applied underlay observation. A Wi-Fi update or a primary
// interface change invalidates SSID knowledge, as does an actual wake.
func (o *OnDemand) Link(network policy.Network, primary string, now time.Duration) error {
	if network != policy.NoNetwork && network != policy.Ethernet && network != policy.WiFiNetwork {
		return errors.New("invalid network")
	}
	if network == policy.NoNetwork {
		primary = ""
	} else if primary == "" {
		return errors.New("missing primary interface")
	}
	if err := o.advance(); err != nil {
		return err
	}
	changed := primary != o.primary
	o.network, o.primary = network, primary
	if network == policy.WiFiNetwork || changed {
		o.invalidate(now, false)
	}
	return nil
}

// Invalidate covers console/reporter changes and entry to or exit from recovery.
func (o *OnDemand) Invalidate(now time.Duration, recovering bool) error {
	if err := o.advance(); err != nil {
		return err
	}
	o.invalidate(now, false)
	if recovering {
		o.ask = false
	}
	return nil
}

// Reporters supplies the current count after an invalidation. The returned
// bool requests a fresh report from eligible console-user subscribers. The
// caller delivers it without exposing the SSID in status or logs.
func (o *OnDemand) AskEpoch() (uint64, bool) { return o.epoch, o.ask }

func (o *OnDemand) Reporters(epoch uint64, now time.Duration, count int, ownerIsConsole bool) (bool, error) {
	if count < 0 {
		return false, errors.New("negative reporter count")
	}
	if !o.ask || epoch != o.epoch {
		return false, nil
	}
	o.ask = false
	startup := o.startup && ownerIsConsole
	if count == 0 && !startup {
		return false, nil
	}
	duration := 3 * time.Second
	if startup {
		duration = 10 * time.Second
	}
	o.settling, o.asked, o.deadline, o.settleEpoch = true, count > 0, now+duration, o.epoch
	return count > 0, nil
}

// Report accepts only current authorised observations from the console user.
// nil reading means unavailable. Observations use the same continuous clock as
// invalidations; an equal or older previously accepted report is rejected.
func (o *OnDemand) Report(primary string, observed time.Duration, reading *string, eligible, console bool) (bool, error) {
	if !eligible || !console || !o.loaded || o.network != policy.WiFiNetwork || primary != o.primary || observed < o.invalidated || (o.hasAccepted && observed <= o.accepted) {
		return false, nil
	}
	if err := o.advance(); err != nil {
		return false, err
	}
	o.ssid = nil
	if reading != nil {
		v := *reading
		o.ssid = &v
	}
	o.accepted, o.hasAccepted = observed, true
	o.ask, o.settling = false, false
	return true, nil
}

// Settle ends only the current timer. An early or stale callback is harmless.
func (o *OnDemand) SettleToken() (uint64, bool) { return o.settleEpoch, o.settling }

func (o *OnDemand) Settle(epoch uint64, now time.Duration) bool {
	if epoch != o.settleEpoch || !o.settling || now < o.deadline {
		return false
	}
	o.settling = false
	return true
}

// Decide returns a ticket only for an actionable decision. No secret or SSID
// is returned. Admission must call Current immediately before reservation.
func (o *OnDemand) Decide(c OnDemandContext) OnDemandDecision {
	if o.armed == nil {
		return OnDemandDecision{Reason: "disarmed"}
	}
	// Nothing is known about the network until the first Link.
	if o.network == "" || o.pending != 0 || o.ask || o.settling || c.OperationPending {
		return OnDemandDecision{Reason: "pending"}
	}
	if c.Recovery {
		return OnDemandDecision{Reason: "recovering"}
	}
	if c.Cutover || !c.Accepting {
		return OnDemandDecision{Reason: "admission"}
	}
	if !o.armed.StartBeforeLogin && (!c.ConsoleKnown || c.ConsoleOwner != o.armed.Owner) {
		return OnDemandDecision{Reason: "ownerNotConsoleUser"}
	}
	d := policy.EvaluateOnDemand(o.armed.Rules, policy.NetworkContext{Network: o.network, SSID: o.ssid})
	result := OnDemandDecision{Decision: d}
	if d == policy.DecisionConnect {
		if c.Intended != "" && c.Intended != o.armed.ProfileID {
			result.Reason = "anotherTunnelActive"
			return result
		}
		if c.Intended != "" || c.PendingTeardown || c.Captive {
			return result
		}
	} else if d == policy.DecisionDisconnect {
		if c.Intended != o.armed.ProfileID {
			return result
		}
	} else {
		return result
	}
	result.Ticket = &OnDemandTicket{epoch: o.epoch, generation: c.Generation, operation: c.Operation, profile: o.armed.ProfileID, action: d}
	return result
}
func (o *OnDemand) Current(t *OnDemandTicket, c OnDemandContext) bool {
	if t == nil || o.armed == nil || t.epoch != o.epoch || t.generation != c.Generation || t.operation != c.Operation || t.profile != o.armed.ProfileID {
		return false
	}
	d := o.Decide(c)
	return d.Ticket != nil && d.Decision == t.action
}

type OnDemandWake struct{ BumpSockets, ForceHandshake, AwaitingHandshake bool }

func (o *OnDemand) Sleep(now time.Duration) { o.sleptAt = &now }

// Wake must be called only for the current power observation. Its effects are
// performed by the maintenance adapter, retaining block until verification.
func (o *OnDemand) Wake(now time.Duration, wall time.Time, handshake *time.Time) (OnDemandWake, error) {
	if err := o.advance(); err != nil {
		return OnDemandWake{}, err
	}
	force := o.sleptAt == nil || now-*o.sleptAt > 5*time.Second || handshake == nil || wall.Sub(*handshake) > 110*time.Second
	o.sleptAt = nil
	o.awaitingHandshake = force
	o.invalidate(now, false)
	return OnDemandWake{true, force, force}, nil
}
func (o *OnDemand) HandshakeCompleted()     { o.awaitingHandshake = false }
func (o *OnDemand) AwaitingHandshake() bool { return o.awaitingHandshake }
