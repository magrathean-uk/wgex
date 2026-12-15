// SPDX-License-Identifier: MIT
package policy

import (
	"github.com/magrathean-uk/wgex/engine/wgexd/contract"
	"net/netip"
	"strings"
)

type Protection string

const (
	Protected         Protection = "protected"
	ProtectionUnknown Protection = "unknown"
)

type DNSRoute string

const (
	DNSTunnel  DNSRoute = "tunnel"
	DNSOutside DNSRoute = "outsideTunnel"
)

type ProtectionStatus struct {
	Protection     Protection
	Note           string
	SystemDNSRoute DNSRoute
}
type DNSQualification struct {
	ProfileID, IntendedProfileID  contract.ProfileID
	Generation, CurrentGeneration contract.Generation
	ConfiguredDNS                 *bool
	AppliedDNS                    bool
}
type QualifiedStatus struct {
	Status  ProtectionStatus
	Reasons []string
}

// QualifyProtection withdraws claims when the profile or generation no longer
// proves that the registered DNS configuration is the one applied.
func QualifyProtection(s ProtectionStatus, q DNSQualification) QualifiedStatus {
	if q.ProfileID == "" && s.Protection != Protected {
		return QualifiedStatus{Status: s}
	}
	invalid := q.ProfileID == "" || q.Generation != q.CurrentGeneration || q.ConfiguredDNS == nil
	if !invalid && s.Protection == Protected {
		invalid = q.ProfileID != q.IntendedProfileID || *q.ConfiguredDNS != q.AppliedDNS
	}
	if !invalid {
		return QualifiedStatus{Status: s}
	}
	s.SystemDNSRoute = ""
	if s.Note == "" || q.ProfileID == "" {
		s.Note = "dnsUnverified"
	}
	if s.Protection == Protected {
		s.Protection = ProtectionUnknown
	}
	return QualifiedStatus{Status: s, Reasons: []string{"dnsUnverified"}}
}

// UsesSystemDNS treats a search-domain-only profile as DNS-free.
func UsesSystemDNS(profilePresent bool, servers []netip.Addr) bool {
	return profilePresent && len(servers) == 0
}

// SystemResolverRoute uses observed kernel selections, never planned routes.
// Empty means that the evidence cannot support a route claim.
func SystemResolverRoute(resolvers []string, tunnel string, physical map[string]bool, selected map[string]string) DNSRoute {
	if len(resolvers) == 0 {
		return ""
	}
	outside := false
	for _, text := range resolvers {
		if i := strings.IndexByte(text, '%'); i >= 0 {
			scope := text[i+1:]
			if scope == "" || !physical[scope] {
				return ""
			}
			outside = true
			continue
		}
		addr, err := netip.ParseAddr(text)
		if err != nil {
			return ""
		}
		if addr.IsLinkLocalUnicast() {
			outside = true
			continue
		}
		name := selected[text]
		if name == tunnel && tunnel != "" {
			continue
		}
		if physical[name] && name != "" {
			outside = true
			continue
		}
		return ""
	}
	if outside {
		return DNSOutside
	}
	return DNSTunnel
}
