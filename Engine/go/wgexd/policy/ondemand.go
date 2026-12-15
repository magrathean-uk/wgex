// SPDX-License-Identifier: MIT
package policy

import "sort"

type Platform string

const (
	MacOS Platform = "macOS"
	IOS   Platform = "iOS"
	TVOS  Platform = "tvOS"
)

type PolicyKind string

const (
	Off           PolicyKind = "off"
	Always        PolicyKind = "always"
	WiFiOnly      PolicyKind = "wifiOnly"
	CellularOnly  PolicyKind = "cellularOnly"
	MacInterfaces PolicyKind = "interfaces"
	IOSInterfaces PolicyKind = "iosInterfaces"
)

type InterfaceSet string

const (
	EthernetOnly   InterfaceSet = "ethernetOnly"
	WiFiSet        InterfaceSet = "wifiOnly"
	WiFiOrEthernet InterfaceSet = "wifiOrEthernet"
	CellularSet    InterfaceSet = "cellularOnly"
	WiFiOrCellular InterfaceSet = "wifiOrCellular"
)

type SSIDMode string

const (
	AnySSID     SSIDMode = "any"
	OnlySSIDs   SSIDMode = "only"
	ExceptSSIDs SSIDMode = "except"
)

type OnDemandPolicy struct {
	Kind       PolicyKind
	Interfaces InterfaceSet
	SSIDMode   SSIDMode
	SSIDs      []string
}
type Interface string

const (
	Any      Interface = "any"
	WiFi     Interface = "wifi"
	Cellular Interface = "cellular"
)

type Action string

const (
	Connect    Action = "connect"
	Disconnect Action = "disconnect"
)

type Rule struct {
	Interface Interface
	SSIDs     []string
	Action    Action
}
type Compilation struct {
	Rules       []Rule
	Diagnostics []string
}

func normalise(ssids []string) []string {
	s := append([]string(nil), ssids...)
	sort.Strings(s)
	out := s[:0]
	for _, x := range s {
		if len(out) == 0 || out[len(out)-1] != x {
			out = append(out, x)
		}
	}
	return out
}
func rule(i Interface, a Action, ssids []string) Rule {
	return Rule{Interface: i, Action: a, SSIDs: normalise(ssids)}
}
func Compile(p OnDemandPolicy, platform Platform) Compilation {
	if p.Kind == Off {
		return Compilation{}
	}
	if p.Kind == IOSInterfaces && platform != IOS {
		return Compilation{Diagnostics: []string{"iosInterfacesRequiresIOS"}}
	}
	if p.Kind == MacInterfaces && platform != MacOS {
		return Compilation{Diagnostics: []string{"interfacesRequiresMacOS"}}
	}
	if p.Kind == CellularOnly && platform != IOS {
		return Compilation{Diagnostics: []string{"cellularRequiresIOS"}}
	}
	if platform == TVOS {
		return Compilation{Rules: []Rule{rule(Any, Connect, nil)}, Diagnostics: []string{"tvOSUsesAnyInterface"}}
	}
	set, mode := p.Interfaces, p.SSIDMode
	switch p.Kind {
	case Always:
		if platform == MacOS {
			set = WiFiOrEthernet
		} else {
			set = WiFiOrCellular
		}
		mode = AnySSID
		if len(p.SSIDs) > 0 {
			mode = ExceptSSIDs
		}
	case WiFiOnly:
		set = WiFiSet
		mode = AnySSID
		if len(p.SSIDs) > 0 {
			mode = ExceptSSIDs
		}
	case CellularOnly:
		set = CellularSet
	case MacInterfaces, IOSInterfaces:
	default:
		return Compilation{}
	}
	if p.Kind == IOSInterfaces && len(p.SSIDs) == 0 {
		mode = AnySSID
	}
	ca, da, cw, dw := rule(Any, Connect, nil), rule(Any, Disconnect, nil), rule(WiFi, Connect, nil), rule(WiFi, Disconnect, nil)
	if set == EthernetOnly {
		return Compilation{Rules: []Rule{dw, ca}}
	}
	if set == CellularSet {
		return Compilation{Rules: []Rule{rule(Cellular, Connect, nil), da}}
	}
	if set != WiFiSet && set != WiFiOrEthernet && set != WiFiOrCellular {
		return Compilation{}
	}
	both := set != WiFiSet
	switch mode {
	case "", AnySSID:
		if both {
			return Compilation{Rules: []Rule{ca}}
		}
		return Compilation{Rules: []Rule{cw, da}}
	case OnlySSIDs:
		if both {
			return Compilation{Rules: []Rule{rule(WiFi, Connect, p.SSIDs), dw, ca}}
		}
		return Compilation{Rules: []Rule{rule(WiFi, Connect, p.SSIDs), da}}
	case ExceptSSIDs:
		if both {
			return Compilation{Rules: []Rule{rule(WiFi, Disconnect, p.SSIDs), ca}}
		}
		return Compilation{Rules: []Rule{rule(WiFi, Disconnect, p.SSIDs), cw, da}}
	}
	return Compilation{}
}

type Network string

const (
	NoNetwork   Network = "none"
	Ethernet    Network = "ethernet"
	WiFiNetwork Network = "wifi"
)

type NetworkContext struct {
	Network Network
	SSID    *string
}
type Decision string

const (
	DecisionConnect     Decision = "connect"
	DecisionDisconnect  Decision = "disconnect"
	HoldNoNetwork       Decision = "hold:noNetwork"
	HoldSSIDUnavailable Decision = "hold:ssidUnavailable"
	HoldNoRule          Decision = "hold:noRule"
)

func EvaluateOnDemand(rules []Rule, ctx NetworkContext) Decision {
	if ctx.Network == NoNetwork {
		return HoldNoNetwork
	}
	for _, r := range rules {
		if r.Interface == Cellular || (r.Interface == WiFi && ctx.Network != WiFiNetwork) {
			continue
		}
		if r.Interface != Any && r.Interface != WiFi {
			continue
		}
		if len(r.SSIDs) > 0 {
			if ctx.SSID == nil {
				if r.Action == Connect {
					return HoldSSIDUnavailable
				}
				continue
			}
			found := false
			for _, s := range r.SSIDs {
				if s == *ctx.SSID {
					found = true
					break
				}
			}
			if !found {
				continue
			}
		}
		if r.Action == Connect {
			return DecisionConnect
		}
		if r.Action == Disconnect {
			return DecisionDisconnect
		}
	}
	return HoldNoRule
}
