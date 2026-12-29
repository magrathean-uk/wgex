// SPDX-License-Identifier: MIT
// Ported from ConfigDiagnostic.swift, ConfigurationError.swift and the diagnostic copy in UserStrings.swift.

package profile

import "strconv"

type Severity string

const (
	SeverityError   Severity = "error"
	SeverityWarning Severity = "warning"
)

// Code matches ConfigDiagnostic.Code raw values.
type Code string

const (
	CodeUnsupportedSetting        Code = "unsupportedSetting"
	CodeInvalidDNS                Code = "invalidDNS"
	CodeInvalidKeepalive          Code = "invalidKeepalive"
	CodeUnknownKey                Code = "unknownKey"
	CodeIgnoredHook               Code = "ignoredHook"
	CodeAmneziaField              Code = "amneziaField"
	CodeDuplicateKey              Code = "duplicateKey"
	CodeDuplicatePeer             Code = "duplicatePeer"
	CodeInvalidCIDR               Code = "invalidCIDR"
	CodeInvalidKey                Code = "invalidKey"
	CodeInvalidEndpoint           Code = "invalidEndpoint"
	CodeInvalidPort               Code = "invalidPort"
	CodeInvalidMTU                Code = "invalidMTU"
	CodeLimitExceeded             Code = "limitExceeded"
	CodeControlCharacter          Code = "controlCharacter"
	CodeDNSOutsideAllowedIPs      Code = "dnsOutsideAllowedIPs"
	CodeNoAddresses               Code = "noAddresses"
	CodeNoPeers                   Code = "noPeers"
	CodeIPv6PolicyRequired        Code = "ipv6PolicyRequired"
	CodeKeyInUseElsewhere         Code = "keyInUseElsewhere"
	CodeCarrierRequiresSinglePeer Code = "carrierRequiresSinglePeer"
	CodeKeepaliveClampedByCarrier Code = "keepaliveClampedByCarrier"
	CodeExclusionPortEphemeral    Code = "exclusionPortEphemeral"
	CodeMissingDNS                Code = "missingDNS"
)

// Fixed English copy; messages never include input text.
const (
	MsgSecretInPublicField     = "A public field contains key material. Remove it before saving or importing."
	MsgSystemDNSWarning        = "DNS queries may leave the tunnel when the system resolver is used."
	MsgUnsupportedSchema       = "This profile uses an unsupported schema version. Update WGEX before importing it."
	MsgInvalidTransport        = "The transport selection is invalid. Choose an available candidate and disable automatic failback."
	MsgExclusionLimit          = "A tunnel supports up to 64 exclusions. Remove some or combine addresses into a range."
	MsgExclusionDefaultRoute   = "An exclusion cannot cover every address. Use a smaller range."
	MsgExclusionHostName       = "An exclusion host name is invalid. Use a name such as example.com, an address or a range."
	MsgExclusionOverlapsTunnel = "An exclusion covers the tunnel's own address, DNS server or endpoint. Remove it or use a smaller range."
	MsgExclusionPortLimit      = "A tunnel supports up to 16 port exclusions. Combine ports into a range."
	MsgExclusionPortListen     = "A port exclusion covers the tunnel's own listen port. Remove it or choose another port."
	MsgExclusionPortEphemeral  = "A port exclusion cannot cover 49152 to 65535, the range apps use for ordinary connections. Choose a port below 49152 (for example, move Transmission's 51413)."
	MsgExclusionsForceAll      = "On iPhone and iPad, exclusions are not applied while Force all traffic is on."
)

var diagnosticCatalogue = map[Code]string{
	CodeUnsupportedSetting:        "This setting is not used by WGEX and was ignored. Nothing else is needed for the tunnel to work.",
	CodeInvalidDNS:                "DNS must contain literal resolver addresses or valid search domains.",
	CodeInvalidKeepalive:          "PersistentKeepalive must be off or a whole number from 0 to 65535.",
	CodeUnknownKey:                "This setting is not recognised and cannot be applied.",
	CodeIgnoredHook:               "This hook line was not run. WGEX never runs PreUp, PostUp, PreDown or PostDown commands on import. Use WGEX's own DNS, AllowedIPs and exclusion settings instead.",
	CodeAmneziaField:              "This is an AmneziaWG configuration. WGEX imports standard WireGuard .conf files only. Export a standard WireGuard configuration instead.",
	CodeMissingDNS:                "No DNS is set. DNS queries will use the network's resolver and can leak outside the tunnel. Add a DNS line with your VPN's resolver.",
	CodeDuplicateKey:              "This setting appears more than once. Keep one value before importing.",
	CodeDuplicatePeer:             "Peers must have unique public keys. Remove the duplicate peer.",
	CodeInvalidCIDR:               "The address or prefix is invalid. IPv4 prefixes must be 0 to 32 and IPv6 prefixes 0 to 128.",
	CodeInvalidKey:                "A key or its secret reference is invalid. Supply a valid 32-byte key and matching reference.",
	CodeInvalidEndpoint:           "The endpoint is invalid. Use a hostname or IP address with a port; bracket IPv6 addresses.",
	CodeExclusionPortEphemeral:    MsgExclusionPortEphemeral,
	CodeInvalidPort:               "The port must be between 1 and 65535.",
	CodeInvalidMTU:                "The MTU must be 1280 to 1500 to support IPv6 and fit the tunnel interface.",
	CodeLimitExceeded:             "This configuration exceeds a supported limit. Reduce its size before importing.",
	CodeControlCharacter:          "Control characters are not allowed in configuration fields. Remove them before importing.",
	CodeDNSOutsideAllowedIPs:      "DNS traffic to a configured resolver may leave outside the tunnel because its address is outside AllowedIPs.",
	CodeNoAddresses:               "The interface needs at least one address before it can connect.",
	CodeNoPeers:                   "The profile needs at least one peer before it can connect.",
	CodeIPv6PolicyRequired:        "IPv6 traffic may leave outside this IPv4 tunnel. Choose how WGEX should handle IPv6 before connecting.",
	CodeKeyInUseElsewhere:         "This public key is already installed elsewhere. Connecting both devices may interrupt either connection.",
	CodeCarrierRequiresSinglePeer: "Relay transports support one peer. Remove additional peers before using a relay.",
	CodeKeepaliveClampedByCarrier: "The relay uses a keepalive interval of at most 25 seconds, increasing background traffic.",
}

// DiagnosticMessage is UserStrings.diagnostic(_:).
func DiagnosticMessage(c Code) string {
	if m, ok := diagnosticCatalogue[c]; ok {
		return m
	}
	return "The configuration cannot be applied."
}

// Diagnostic is a structured finding. Line is 0 when the finding has no source line.
type Diagnostic struct {
	Severity Severity
	Code     Code
	Line     int
	Message  string
	// Hook is set for CodeIgnoredHook diagnostics: how the line was classified and what could replace it.
	Hook *HookClassification
	// HookOutcome is set for CodeIgnoredHook diagnostics: whether the line's text was stored.
	HookOutcome HookOutcome
	// Variant is set when the file is refused because it belongs to a non-standard variant ("AmneziaWG").
	Variant Variant
}

// HookOutcome says what happened to a hook line's text on import.
type HookOutcome string

const (
	// HookRetained: stored verbatim in Profile.Hooks; never run.
	HookRetained HookOutcome = "retained"
	// HookRemovedKeyMaterial: not stored because the value contained key-shaped material.
	HookRemovedKeyMaterial HookOutcome = "removedKeyMaterial"
	// HookRemovedEmpty: not stored because the directive had no command.
	HookRemovedEmpty HookOutcome = "removedEmpty"
)

// HookRetained reports whether a hook diagnostic's text was stored. An unset outcome reads as retained.
func (d Diagnostic) HookRetained() bool {
	return d.HookOutcome == "" || d.HookOutcome == HookRetained
}

// Variant names a non-standard WireGuard variant that is refused.
type Variant string

const VariantAmneziaWG Variant = "amneziaWG"

// DisplayName is the variant's user-facing name.
func (v Variant) DisplayName() string {
	if v == VariantAmneziaWG {
		return "AmneziaWG"
	}
	return string(v)
}

func newDiagnostic(s Severity, c Code, line int, message string) Diagnostic {
	if message == "" {
		message = DiagnosticMessage(c)
	}
	return Diagnostic{Severity: s, Code: c, Line: line, Message: message}
}

// UnsupportedVariant is ConfigParseError.unsupportedVariant: the refused variant, or "".
func (e *ParseError) UnsupportedVariant() Variant {
	for _, d := range e.Diagnostics {
		if d.Variant != "" {
			return d.Variant
		}
	}
	return ""
}

// ParseError is ConfigParseError: either invalid UTF-8 or diagnostics. It carries codes, lines and fixed copy only.
type ParseError struct {
	InvalidUTF8 bool
	Diagnostics []Diagnostic
}

func (e *ParseError) Error() string {
	if e.InvalidUTF8 {
		return "profile: invalid UTF-8"
	}
	for _, d := range e.Diagnostics {
		if d.Severity == SeverityError {
			s := "profile: " + string(d.Code)
			if d.Line > 0 {
				s += " at line " + strconv.Itoa(d.Line)
			}
			return s
		}
	}
	return "profile: invalid configuration"
}

// First returns the first diagnostic, or the zero value.
func (e *ParseError) First() Diagnostic {
	if len(e.Diagnostics) == 0 {
		return Diagnostic{}
	}
	return e.Diagnostics[0]
}

func failure(c Code, line int) *ParseError {
	return &ParseError{Diagnostics: []Diagnostic{newDiagnostic(SeverityError, c, line, "")}}
}

func publicFieldFailure(line int) *ParseError {
	return &ParseError{Diagnostics: []Diagnostic{newDiagnostic(SeverityError, CodeInvalidKey, line, MsgSecretInPublicField)}}
}

// Limits are the parser resource bounds; callers may tighten, never raise, the canonical caps.
type Limits struct {
	MaximumBytes, MaximumLines, MaximumPeers, MaximumAllowedIPs, MaximumDNS, MaximumNameCharacters int
}

// DefaultLimits are the canonical caps.
var DefaultLimits = Limits{256 * 1024, 4096, 1024, 4096, 64, 128}

// NewLimits validates tightened limits.
func NewLimits(bytes, lines, peers, allowedIPs, dns, nameCharacters int) (Limits, error) {
	l := Limits{bytes, lines, peers, allowedIPs, dns, nameCharacters}
	if !l.valid() {
		return Limits{}, ErrInvalidLimits
	}
	return l, nil
}

// valid reports that every limit is at least one and within its canonical cap.
func (l Limits) valid() bool {
	in := func(v, hi int) bool { return v >= 1 && v <= hi }
	return in(l.MaximumBytes, 256*1024) && in(l.MaximumLines, 4096) && in(l.MaximumPeers, 1024) &&
		in(l.MaximumAllowedIPs, 4096) && in(l.MaximumDNS, 64) && in(l.MaximumNameCharacters, 128)
}
