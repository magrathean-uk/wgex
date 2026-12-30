// SPDX-License-Identifier: MIT
// Ported from TunnelProfile.swift, InterfaceConfiguration.swift, SecretReferences.swift, TransportPolicy.swift
// and ProtectionPolicy.swift. The model holds public values and secret references only, never key bytes.

package profile

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"slices"
	"strings"
	"time"

	"github.com/magrathean-uk/wgex/engine/wgexd/policy"
)

const CurrentSchemaVersion = 1

// UUID is an RFC 9562 identifier.
type UUID [16]byte

// ReservedID is the Max UUID no profile may carry (M08-T19e).
var ReservedID = UUID{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}

// NewUUID returns a random version 4 identifier.
func NewUUID() UUID {
	var u UUID
	if _, err := rand.Read(u[:]); err != nil {
		panic("profile: no randomness")
	}
	u[6] = u[6]&0x0F | 0x40
	u[8] = u[8]&0x3F | 0x80
	return u
}

// String is the upper-case canonical form, like Foundation's uuidString.
func (u UUID) String() string {
	h := strings.ToUpper(hex.EncodeToString(u[:]))
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// SecretKind discriminates SecretRef.
type SecretKind uint8

const (
	SecretDaemonStore SecretKind = iota + 1
	SecretKeychain
)

// SecretRef points at key material held elsewhere. It is public.
type SecretRef struct {
	Kind SecretKind
	ID   UUID
	// PersistentRef holds the keychain persistent reference bytes; it is public.
	PersistentRef string
}

func DaemonStoreRef(id UUID) SecretRef { return SecretRef{Kind: SecretDaemonStore, ID: id} }
func KeychainRef(persistent []byte) SecretRef {
	return SecretRef{Kind: SecretKeychain, PersistentRef: string(persistent)}
}

// Placeholder is the public marker used in redacted configuration text.
func (r SecretRef) Placeholder() string {
	id := r.ID.String()
	if r.Kind == SecretKeychain {
		id = base64.StdEncoding.EncodeToString([]byte(r.PersistentRef))
	}
	return "$WGEX_SECRET:" + id + "$"
}

// TransportID identifies a transport candidate.
type TransportID UUID

type SecretReferences struct {
	PrivateKey         SecretRef
	PresharedKeys      map[PublicKey]SecretRef
	CarrierCredentials map[TransportID]SecretRef
}

type Interface struct {
	Addresses     []IPRange
	ListenPort    *uint16
	MTU           *uint16
	DNS           []DNSServer
	SearchDomains []string
	// PublicKey is derived at import; display never needs the secret.
	PublicKey PublicKey
	// InstallsNoRoutes is wg-quick "Table = off": install no routes for this tunnel.
	InstallsNoRoutes bool
}

type Peer struct {
	PublicKey           PublicKey
	HasPresharedKey     bool
	AllowedIPs          []IPRange
	Endpoint            *Endpoint
	PersistentKeepalive *uint16
}

// TransportSpec is the inner transport; only UDP exists before carrier transports.
type TransportSpec string

const TransportSpecUDP TransportSpec = "udp"

type TransportCandidate struct {
	ID   TransportID
	Name string
	Spec TransportSpec
}

type FailoverPolicy struct {
	UnhealthyWindows     int
	RecoveryWindow       time.Duration
	FailedEpisodeBackoff time.Duration
	Order                []TransportID
	AutomaticFailback    bool
}

func DefaultFailover(order []TransportID) FailoverPolicy {
	return FailoverPolicy{2, 30 * time.Second, 600 * time.Second, order, false}
}

// TransportSelection is manual (Manual set) or automatic (Automatic set).
type TransportSelection struct {
	Manual    *TransportID
	Automatic *FailoverPolicy
}

type TransportPolicy struct {
	Candidates []TransportCandidate
	Selection  TransportSelection
}

// UDPTransport is one UDP candidate, automatic failover armed, no automatic failback.
func UDPTransport(id TransportID) TransportPolicy {
	f := DefaultFailover([]TransportID{id})
	return TransportPolicy{[]TransportCandidate{{id, "UDP", TransportSpecUDP}}, TransportSelection{Automatic: &f}}
}

type IOSProtection struct {
	IncludeAllNetworks, ExcludeLocalNetworks, ExcludeCellularServices, ExcludeAPNs, ExcludeDeviceCommunication bool
}

var DefaultIOSProtection = IOSProtection{false, true, true, true, true}

type TVProtection struct{ EnforceRoutes, AllowLAN bool }

var DefaultTVProtection = TVProtection{true, true}

type DNSPolicyKind string

const (
	DNSTunnelAll     DNSPolicyKind = "tunnelAll"
	DNSSplit         DNSPolicyKind = "split"
	DNSSystemDefault DNSPolicyKind = "systemDefault"
)

type DNSPolicy struct {
	Kind    DNSPolicyKind
	Domains []string // split only
}

type IPv6Policy string

const (
	IPv6Tunnel       IPv6Policy = "tunnel"
	IPv6BlockOutside IPv6Policy = "blockOutside"
	IPv6AllowOutside IPv6Policy = "allowOutside"
)

type Protection struct {
	IOS        IOSProtection
	TV         TVProtection
	DNSPolicy  DNSPolicy
	IPv6Policy IPv6Policy
}

func NewProtection(ipv6 IPv6Policy) Protection {
	return Protection{DefaultIOSProtection, DefaultTVProtection, DNSPolicy{Kind: DNSTunnelAll}, ipv6}
}

type MacOptions struct{ StartBeforeLogin, AutoConnectAtLogin bool }

// OriginalText is the retained import with secret placeholders and irreversible redactions.
type OriginalText struct {
	Text             string
	SHA256OfOriginal []byte
	// SHA256OfRedactedOriginal is set only when irreversible redaction happened.
	SHA256OfRedactedOriginal []byte
}

// WasRedacted reports that original export cannot reproduce the import byte for byte.
func (o OriginalText) WasRedacted() bool { return o.SHA256OfRedactedOriginal != nil }

// Profile is a versioned public profile; secret material is stored separately.
type Profile struct {
	ID            UUID
	SchemaVersion int
	Name          string
	Interface     Interface
	Peers         []Peer
	Secrets       SecretReferences
	Transport     TransportPolicy
	Protection    Protection
	OnDemand      policy.OnDemandPolicy
	MacOptions    MacOptions
	Exclusions    Exclusions
	Original      *OriginalText
	// Hooks are wg-quick PreUp/PostUp/PreDown/PostDown lines kept verbatim for a later explicit "run anyway" feature.
	// They are never executed by import, the store or the daemon.
	Hooks     []HookLine
	CreatedAt time.Time
	UpdatedAt time.Time
}

// NewProfile is the skeleton TunnelProfile(name:). On-demand starts off, as on macOS (ADR-030).
func NewProfile(name string) Profile {
	id := NewUUID()
	now := time.Now()
	return Profile{
		ID: id, SchemaVersion: CurrentSchemaVersion, Name: name,
		Secrets:    SecretReferences{PrivateKey: DaemonStoreRef(id), PresharedKeys: map[PublicKey]SecretRef{}, CarrierCredentials: map[TransportID]SecretRef{}},
		Transport:  UDPTransport(TransportID(id)),
		Protection: NewProtection(IPv6Tunnel),
		OnDemand:   policy.OnDemandPolicy{Kind: policy.Off},
		CreatedAt:  now, UpdatedAt: now,
	}
}

// IsComplete reports at least one address and one peer.
func (p Profile) IsComplete() bool { return len(p.Interface.Addresses) > 0 && len(p.Peers) > 0 }

// ImportedCopy is the saved import: every tunnel setting under a new id, new timestamps and no original.
func (p Profile) ImportedCopy(id UUID, mac MacOptions) Profile {
	now := time.Now()
	c := p
	c.ID, c.SchemaVersion, c.MacOptions, c.Original, c.CreatedAt, c.UpdatedAt = id, CurrentSchemaVersion, mac, nil, now, now
	c.Interface.Addresses = append([]IPRange(nil), p.Interface.Addresses...)
	c.Interface.DNS = append([]DNSServer(nil), p.Interface.DNS...)
	c.Interface.SearchDomains = append([]string(nil), p.Interface.SearchDomains...)
	c.Interface.ListenPort = clonePtr(p.Interface.ListenPort)
	c.Interface.MTU = clonePtr(p.Interface.MTU)
	c.Hooks = append([]HookLine(nil), p.Hooks...)
	for i := range c.Hooks {
		proposals := slices.Clone(c.Hooks[i].Classification.Proposals)
		for j := range proposals {
			proposals[j].Values = slices.Clone(proposals[j].Values)
		}
		c.Hooks[i].Classification.Proposals = proposals
	}
	c.Peers = append([]Peer(nil), p.Peers...)
	for i := range c.Peers {
		c.Peers[i].AllowedIPs = append([]IPRange(nil), p.Peers[i].AllowedIPs...)
		c.Peers[i].Endpoint = clonePtr(p.Peers[i].Endpoint)
		c.Peers[i].PersistentKeepalive = clonePtr(p.Peers[i].PersistentKeepalive)
	}
	if p.Secrets.PresharedKeys != nil {
		c.Secrets.PresharedKeys = make(map[PublicKey]SecretRef, len(p.Secrets.PresharedKeys))
		for k, v := range p.Secrets.PresharedKeys {
			c.Secrets.PresharedKeys[k] = v
		}
	}
	if p.Secrets.CarrierCredentials != nil {
		c.Secrets.CarrierCredentials = make(map[TransportID]SecretRef, len(p.Secrets.CarrierCredentials))
		for k, v := range p.Secrets.CarrierCredentials {
			c.Secrets.CarrierCredentials[k] = v
		}
	}
	c.Transport.Candidates = append([]TransportCandidate(nil), p.Transport.Candidates...)
	c.Transport.Selection.Manual = clonePtr(p.Transport.Selection.Manual)
	c.Transport.Selection.Automatic = clonePtr(p.Transport.Selection.Automatic)
	if c.Transport.Selection.Automatic != nil {
		c.Transport.Selection.Automatic.Order = append([]TransportID(nil), p.Transport.Selection.Automatic.Order...)
	}
	c.Protection.DNSPolicy.Domains = append([]string(nil), p.Protection.DNSPolicy.Domains...)
	c.OnDemand.SSIDs = append([]string(nil), p.OnDemand.SSIDs...)
	c.Exclusions = p.Exclusions.clone()
	return c
}

func clonePtr[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

// namedSSIDs lists every SSID a policy names, for public-field checks.
func namedSSIDs(p policy.OnDemandPolicy) []string {
	switch p.Kind {
	case policy.Always, policy.WiFiOnly:
		return p.SSIDs
	case policy.MacInterfaces, policy.IOSInterfaces:
		if mode, ssids, ok := ssidMatch(p); ok && mode != policy.AnySSID {
			return ssids
		}
	}
	return nil
}

// ssidMatch is OnDemandInterfaces.ssidMatch / OnDemandIOSInterfaces.ssidMatch: absent for Ethernet or Cellular only.
func ssidMatch(p policy.OnDemandPolicy) (policy.SSIDMode, []string, bool) {
	if p.Interfaces == policy.EthernetOnly || p.Interfaces == policy.CellularSet {
		return "", nil, false
	}
	switch p.SSIDMode {
	case policy.OnlySSIDs, policy.ExceptSSIDs:
		return p.SSIDMode, p.SSIDs, true
	}
	return policy.AnySSID, nil, true
}

// RequiresSSID reports that macOS evaluation needs the current SSID (an include or exclude list). macOS emits
// no rules for the iOS option set, so that case never needs it.
func RequiresSSID(p policy.OnDemandPolicy) bool {
	switch p.Kind {
	case policy.Always, policy.WiFiOnly:
		return len(p.SSIDs) > 0
	case policy.MacInterfaces:
		mode, ssids, ok := ssidMatch(p)
		return ok && mode != policy.AnySSID && len(ssids) > 0
	}
	return false
}
