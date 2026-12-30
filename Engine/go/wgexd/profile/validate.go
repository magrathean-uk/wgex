// SPDX-License-Identifier: MIT
// Ported from Packages/WGEXCore/Sources/WGEXCore/Configuration/ProfileValidation.swift, check for check and in order.

package profile

import (
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/magrathean-uk/wgex/engine/wgexd/policy"
)

// Validate runs the pure cross-field checks. carrierActive comes from the transport owner after it selects
// a carrier; publicKeysInUse comes from the profile registry.
func (p Profile) Validate(carrierActive bool, publicKeysInUse map[PublicKey]bool) []Diagnostic {
	v := validator{p: p, carrier: carrierActive, inUse: publicKeysInUse}
	// Structured callers can bypass the parsers; reject invalid ranges before any
	// route arithmetic or canonicalisation uses them.
	valid := func(r IPRange) bool {
		return r.Addr.IsValid() && r.Addr.Zone() == "" && r.Bits >= 0 && r.Bits <= r.Addr.BitLen()
	}
	invalid := false
	for _, r := range p.Interface.Addresses {
		invalid = invalid || !valid(r)
	}
	for _, d := range p.Interface.DNS {
		invalid = invalid || !valid(d.Address)
	}
	for _, peer := range p.Peers {
		for _, r := range peer.AllowedIPs {
			invalid = invalid || !valid(r)
		}
	}
	for _, r := range p.Exclusions.Ranges {
		invalid = invalid || !valid(r)
	}
	if invalid {
		v.err(CodeInvalidCIDR)
		return v.out
	}
	for _, peer := range p.Peers {
		v.routes = append(v.routes, peer.AllowedIPs...)
	}
	v.checkPublicFields()
	v.checkLimits()
	v.checkInterface()
	v.checkPeers()
	v.checkDNS()
	v.checkTransport()
	v.checkOnDemand()
	v.checkExclusions()
	return v.out
}

// StorageDiagnostics are the checks a saved document must pass where it may still lack an address or a
// peer (DEC-088): Validate without noAddresses and noPeers.
func (p Profile) StorageDiagnostics(carrierActive bool, publicKeysInUse map[PublicKey]bool) []Diagnostic {
	var out []Diagnostic
	for _, d := range p.Validate(carrierActive, publicKeysInUse) {
		if d.Code != CodeNoAddresses && d.Code != CodeNoPeers {
			out = append(out, d)
		}
	}
	return out
}

type validator struct {
	p       Profile
	carrier bool
	inUse   map[PublicKey]bool
	routes  []IPRange
	out     []Diagnostic
}

func (v *validator) issue(c Code, s Severity, message string) {
	v.out = append(v.out, newDiagnostic(s, c, 0, message))
}

func (v *validator) err(c Code) { v.issue(c, SeverityError, "") }

func (v *validator) checkPublicFields() {
	p := v.p
	fields := append([]string{p.Name}, p.Interface.SearchDomains...)
	for _, d := range p.Interface.DNS {
		fields = append(fields, d.String())
	}
	for _, peer := range p.Peers {
		if peer.Endpoint != nil {
			fields = append(fields, peer.Endpoint.Host)
		}
	}
	if p.Protection.DNSPolicy.Kind == DNSSplit {
		fields = append(fields, p.Protection.DNSPolicy.Domains...)
	}
	fields = append(fields, namedSSIDs(p.OnDemand)...)
	fields = append(fields, p.Exclusions.HostNames...)
	for _, f := range fields {
		if ContainsKeyShape([]byte(f)) {
			v.issue(CodeInvalidKey, SeverityError, MsgSecretInPublicField)
			return
		}
	}
}

func (v *validator) checkLimits() {
	p := v.p
	// Swift counts grapheme clusters; Go counts scalars, which differs only for combining sequences.
	if n := utf8.RuneCountInString(p.Name); n < 1 || n > 128 {
		v.err(CodeLimitExceeded)
	}
	if hasControl(p.Name) {
		v.err(CodeControlCharacter)
	}
	for _, h := range p.Hooks {
		if h.hasUnsafeCharacters() {
			v.err(CodeControlCharacter)
			break
		}
	}
	if p.SchemaVersion != CurrentSchemaVersion {
		v.issue(CodeUnknownKey, SeverityError, MsgUnsupportedSchema)
	}
	if len(p.Interface.Addresses) == 0 {
		v.err(CodeNoAddresses)
	}
	if len(p.Peers) == 0 {
		v.err(CodeNoPeers)
	}
	if len(p.Peers) > 1024 || len(p.Interface.DNS)+len(p.Interface.SearchDomains) > 64 || len(v.routes) > 4096 {
		v.err(CodeLimitExceeded)
	}
}

func (v *validator) checkInterface() {
	i := v.p.Interface
	if i.ListenPort != nil && *i.ListenPort == 0 {
		v.err(CodeInvalidPort)
	}
	hasIPv6 := false
	for _, a := range i.Addresses {
		hasIPv6 = hasIPv6 || a.IsIPv6()
	}
	if i.MTU != nil && (*i.MTU < 1280 || *i.MTU > 1500) {
		v.err(CodeInvalidMTU)
	}
	if (v.p.Protection.IPv6Policy != IPv6Tunnel && v.p.Protection.IPv6Policy != IPv6BlockOutside && v.p.Protection.IPv6Policy != IPv6AllowOutside) || (coversIPv4Default(v.routes) && !hasIPv6 && v.p.Protection.IPv6Policy == IPv6Tunnel) {
		v.err(CodeIPv6PolicyRequired)
	}
	if v.inUse[i.PublicKey] {
		v.issue(CodeKeyInUseElsewhere, SeverityWarning, "")
	}
}

func (v *validator) checkPeers() {
	p := v.p
	seen := map[PublicKey]bool{}
	for _, peer := range p.Peers {
		seen[peer.PublicKey] = true
	}
	if len(seen) != len(p.Peers) {
		v.err(CodeDuplicatePeer)
	}
	if v.carrier && len(p.Peers) != 1 {
		v.err(CodeCarrierRequiresSinglePeer)
	}
	if v.carrier {
		for _, peer := range p.Peers {
			if peer.PersistentKeepalive != nil && *peer.PersistentKeepalive > 25 {
				v.issue(CodeKeepaliveClampedByCarrier, SeverityWarning, "")
				break
			}
		}
	}
	for _, peer := range p.Peers {
		if peer.Endpoint != nil {
			if err := peer.Endpoint.Validate(); err == ErrInvalidPort {
				v.err(CodeInvalidPort)
			} else if err != nil {
				v.err(CodeInvalidEndpoint)
			}
		}
		if _, has := p.Secrets.PresharedKeys[peer.PublicKey]; has != peer.HasPresharedKey {
			v.err(CodeInvalidKey)
		}
	}
}

func (v *validator) checkDNS() {
	p := v.p
	for _, server := range p.Interface.DNS {
		inside := false
		for _, r := range v.routes {
			if r.Contains(server.Address) {
				inside = true
				break
			}
		}
		if !inside {
			v.issue(CodeDNSOutsideAllowedIPs, SeverityWarning, "")
			break
		}
	}
	if p.Protection.DNSPolicy.Kind == DNSSystemDefault {
		v.issue(CodeDNSOutsideAllowedIPs, SeverityWarning, MsgSystemDNSWarning)
	}
	if anyString(p.Interface.SearchDomains, func(s string) bool { return !isSearchDomain(s) }) {
		v.err(CodeInvalidDNS)
	}
	if anyString(p.Interface.SearchDomains, hasControl) {
		v.err(CodeControlCharacter)
	}
	if p.Protection.DNSPolicy.Kind == DNSSplit {
		domains := p.Protection.DNSPolicy.Domains
		if len(domains) == 0 || anyString(domains, func(s string) bool { return !isSearchDomain(s) }) {
			v.err(CodeInvalidDNS)
		}
		if anyString(domains, hasControl) {
			v.err(CodeControlCharacter)
		}
	}
}

func anyString(values []string, f func(string) bool) bool {
	for _, s := range values {
		if f(s) {
			return true
		}
	}
	return false
}

func (v *validator) checkTransport() {
	t := v.p.Transport
	ids := map[TransportID]bool{}
	for _, c := range t.Candidates {
		ids[c.ID] = true
	}
	invalid := len(t.Candidates) == 0 || len(ids) != len(t.Candidates)
	switch {
	case t.Selection.Manual != nil:
		invalid = invalid || !ids[*t.Selection.Manual]
	case t.Selection.Automatic != nil:
		f := t.Selection.Automatic
		order := map[TransportID]bool{}
		for _, id := range f.Order {
			order[id] = true
		}
		same := len(order) == len(ids)
		for id := range order {
			same = same && ids[id]
		}
		invalid = invalid || f.UnhealthyWindows < 1 || f.RecoveryWindow <= 0 || f.FailedEpisodeBackoff < 0 ||
			f.AutomaticFailback || len(order) != len(f.Order) || !same
	default:
		invalid = true
	}
	if invalid {
		v.issue(CodeInvalidEndpoint, SeverityError, MsgInvalidTransport)
	}
}

// checkOnDemand is ADR-030: a macOS include or exclude list holds 1 to 64 distinct SSIDs of 1 to 32 UTF-8
// bytes without control characters. Like Swift, it inspects only the macOS interfaces case.
func (v *validator) checkOnDemand() {
	o := v.p.OnDemand
	if o.Kind != policy.MacInterfaces {
		return
	}
	mode, ssids, ok := ssidMatch(o)
	if !ok || mode == policy.AnySSID {
		return
	}
	if len(ssids) < 1 || len(ssids) > 64 || anyString(ssids, func(s string) bool { return len(s) < 1 || len(s) > 32 }) {
		v.err(CodeLimitExceeded)
	}
	if anyString(ssids, hasControl) {
		v.err(CodeControlCharacter)
	}
	seen := map[string]bool{}
	for _, s := range ssids {
		seen[s] = true
	}
	if len(seen) != len(ssids) {
		v.err(CodeDuplicateKey)
	}
}

// checkExclusions is DEC-087: at most 64 entries, no default route, valid host names, nothing that carries
// the tunnel's own addresses, DNS servers or endpoints outside it, and a carved plan within 4096 routes.
func (v *validator) checkExclusions() {
	p := v.p
	x := p.Exclusions
	if x.IsEmpty() {
		return
	}
	if x.Count() > MaximumExclusionEntries {
		v.issue(CodeLimitExceeded, SeverityError, MsgExclusionLimit)
	}
	networks := map[IPRange]bool{}
	for _, r := range x.Ranges {
		networks[r.Network()] = true
	}
	hosts := map[string]bool{}
	for _, h := range x.HostNames {
		hosts[h] = true
	}
	ports := map[PortExclusion]bool{}
	for _, port := range x.Ports {
		ports[port] = true
	}
	if len(networks) != len(x.Ranges) || len(hosts) != len(x.HostNames) || len(ports) != len(x.Ports) {
		v.err(CodeDuplicateKey)
	}
	v.checkExclusionPorts(x.Ports)
	// NetworkExtension ignores excluded routes under includeAllNetworks: a warning, never an error.
	if p.Protection.IOS.IncludeAllNetworks && (len(x.Ranges) > 0 || len(x.HostNames) > 0) {
		v.issue(CodeUnsupportedSetting, SeverityWarning, MsgExclusionsForceAll)
	}
	var ranges []IPRange
	defaultRoute := false
	for _, r := range x.Ranges {
		if r.Bits == 0 {
			defaultRoute = true
		} else {
			ranges = append(ranges, r)
		}
	}
	if defaultRoute {
		v.issue(CodeInvalidCIDR, SeverityError, MsgExclusionDefaultRoute)
	}
	if anyString(x.HostNames, func(name string) bool {
		e, err := ParseEntry(name)
		return len(name) > MaximumHostNameLength || hasControl(name) || err != nil || e.Kind != EntryHostName || e.HostName != name
	}) {
		v.issue(CodeInvalidEndpoint, SeverityError, MsgExclusionHostName)
	}
	var own []IPRange
	for _, a := range p.Interface.Addresses {
		own = append(own, a.Network())
	}
	for _, d := range p.Interface.DNS {
		own = append(own, d.Address)
	}
	endpointNames := map[string]bool{}
	for _, peer := range p.Peers {
		if peer.Endpoint == nil {
			continue
		}
		if r, err := ParseIPRange(peer.Endpoint.Host); err == nil {
			own = append(own, r)
		}
		// The stored exclusion names carry no final dot.
		endpointNames[strings.TrimSuffix(strings.ToLower(peer.Endpoint.Host), ".")] = true
	}
	overlap := anyString(x.HostNames, func(h string) bool { return endpointNames[h] })
	for _, address := range own {
		for _, r := range ranges {
			overlap = overlap || r.Overlaps(address)
		}
	}
	if overlap {
		v.issue(CodeInvalidCIDR, SeverityError, MsgExclusionOverlapsTunnel)
	}
	// With Table = off no route is installed, so there is no route plan to bound.
	if p.Interface.InstallsNoRoutes {
		return
	}
	// The Mac plan also carries ::/0 for blockOutside without IPv6 routes.
	planned := v.routes
	if p.Protection.IPv6Policy == IPv6BlockOutside {
		hasV6 := false
		for _, r := range v.routes {
			hasV6 = hasV6 || r.IsIPv6()
		}
		if !hasV6 {
			planned = append(append([]IPRange(nil), v.routes...), AllIPv6)
		}
	}
	if len(Carve(planned, ranges)) > 4096 {
		v.issue(CodeLimitExceeded, SeverityError, MsgExclusionLimit)
	}
}

// checkExclusionPorts is DEC-126: at most 16 entries, none in the ephemeral range, never the listen port.
func (v *validator) checkExclusionPorts(ports []PortExclusion) {
	if len(ports) > MaximumPortEntries {
		v.issue(CodeLimitExceeded, SeverityError, MsgExclusionPortLimit)
	}
	for _, port := range ports {
		if _, err := NewPortExclusion(port.Lower, port.Upper, port.Transport); err != nil {
			v.err(CodeInvalidPort)
			break
		}
	}
	for _, port := range ports {
		if port.TouchesEphemeralRange() {
			v.issue(CodeExclusionPortEphemeral, SeverityError, MsgExclusionPortEphemeral)
			break
		}
	}
	if listen := v.p.Interface.ListenPort; listen != nil {
		for _, port := range ports {
			if port.Contains(*listen) {
				v.issue(CodeInvalidPort, SeverityError, MsgExclusionPortListen)
				break
			}
		}
	}
}

func coversIPv4Default(ranges []IPRange) bool {
	type interval struct{ lo, hi uint64 }
	var intervals []interval
	for _, r := range ranges {
		if lo, hi, ok := r.ipv4Bounds(); ok {
			intervals = append(intervals, interval{lo, hi})
		}
	}
	sort.SliceStable(intervals, func(i, j int) bool { return intervals[i].lo < intervals[j].lo })
	var next uint64
	for _, i := range intervals {
		if i.lo > next {
			return false
		}
		next = max(next, i.hi+1)
		if next == 1<<32 {
			return true
		}
	}
	return false
}
