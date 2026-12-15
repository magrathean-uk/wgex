// SPDX-License-Identifier: MIT
package contract

// Capability identifies an independently qualified effect, not an OS promise.
type Capability string

const (
	CapabilityTunnel             Capability = "tunnel"
	CapabilityRoutes             Capability = "routes"
	CapabilityEndpointPin        Capability = "endpointPin"
	CapabilityDNS                Capability = "dns"
	CapabilitySplitDNS           Capability = "splitDNS"
	CapabilityUnderlayResolution Capability = "underlayResolution"
	CapabilityFilter             Capability = "filter"
	CapabilityPersistentBlock    Capability = "persistentBlock"
	CapabilityStorage            Capability = "state"
	CapabilitySecrets            Capability = "secrets"
	CapabilityLocalIPC           Capability = "localIPC"
)

type CapabilityState string

const (
	Available   CapabilityState = "available"
	Unsupported CapabilityState = "unsupported"
	Degraded    CapabilityState = "degraded"
)

// CapabilityResult reports observed support. Unsupported maps to
// HostUnsupportedPlatform, degraded to ProtectionUnknown when protection
// cannot be qualified; system, ownership and deadline failures map to the
// corresponding PortSystem, PortNotOwned and PortTimedOut codes. Missing
// resolver answers map to PortNoAnswer. No capability implies protection.
type CapabilityResult struct {
	Capability Capability      `json:"capability"`
	State      CapabilityState `json:"state"`
	Failure    *Failure        `json:"failure,omitempty"`
}
