// SPDX-License-Identifier: MIT
// Ported from Packages/WGEXCore/Sources/WGEXCore/Configuration/HookLine.swift. Hook lines are classified, never executed.

package profile

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
	"unicode"
)

// HookPhase is the wg-quick hook directive a line came from.
type HookPhase string

const (
	HookPreUp    HookPhase = "preUp"
	HookPostUp   HookPhase = "postUp"
	HookPreDown  HookPhase = "preDown"
	HookPostDown HookPhase = "postDown"
)

func hookDirective(p HookPhase) string {
	switch p {
	case HookPreUp:
		return "PreUp"
	case HookPostUp:
		return "PostUp"
	case HookPreDown:
		return "PreDown"
	}
	return "PostDown"
}

var hookPhaseOrder = []HookPhase{HookPreUp, HookPostUp, HookPreDown, HookPostDown}

func hookPhaseForKey(key string) (HookPhase, bool) {
	switch strings.ToLower(key) {
	case "preup":
		return HookPreUp, true
	case "postup":
		return HookPostUp, true
	case "predown":
		return HookPreDown, true
	case "postdown":
		return HookPostDown, true
	}
	return "", false
}

// HookCategory says what WGEX can do with a hook line.
type HookCategory string

const (
	HookConvertible    HookCategory = "convertible"
	HookNotConvertible HookCategory = "notConvertible"
	HookLinuxOnly      HookCategory = "linuxOnly"
)

// ProposalKind selects the native setting that replaces a hook line.
type ProposalKind string

const (
	ProposalDNSServers    ProposalKind = "dnsServers"
	ProposalSearchDomains ProposalKind = "searchDomains"
	ProposalRoute         ProposalKind = "route"
)

// Proposal is a validated native setting; Values are canonical addresses, domains or one CIDR, never raw hook text.
type Proposal struct {
	Kind   ProposalKind
	Values []string
}

func (p Proposal) summary() string {
	switch p.Kind {
	case ProposalDNSServers:
		return "set DNS to " + strings.Join(p.Values, ", ")
	case ProposalSearchDomains:
		return "add search domains " + strings.Join(p.Values, ", ")
	}
	return "add " + strings.Join(p.Values, ", ") + " to AllowedIPs"
}

// HookClassification is the result of classifying one hook line.
type HookClassification struct {
	Category  HookCategory
	Proposals []Proposal
	Tool      string // the Linux-only tool recognised, for HookLinuxOnly
}

// HookLine is one retained hook line, kept verbatim for a later explicit "run anyway" feature. It is never executed here.
type HookLine struct {
	Phase          HookPhase
	Text           string // empty when Retained is false
	Retained       bool   // false when the text held key-shaped material
	Line           int
	Classification HookClassification
}

// hasUnsafeCharacters is HookLine.hasUnsafeCharacters: a hook is one line that a
// person must be able to read in full, so no control character but a tab, no format
// character and no Unicode line or paragraph separator.
func (h HookLine) hasUnsafeCharacters() bool {
	return strings.ContainsFunc(h.Text, func(r rune) bool {
		return (unicode.Is(unicode.Cc, r) && r != '\t') || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)
	})
}

func hookFrame(phase HookPhase, text string) []byte {
	return []byte(string(phase) + ":" + strconv.Itoa(len(text)) + ":" + text + "\n")
}

// TextHash is the lowercase hex SHA-256 of the phase and text (HookLine.textHash).
func (h HookLine) TextHash() string {
	sum := sha256.Sum256(hookFrame(h.Phase, h.Text))
	return hex.EncodeToString(sum[:])
}

// HooksConsentHash is TunnelProfile.hooksConsentHash: a SHA-256 over every retained hook in phase order. Empty when none.
func (p Profile) HooksConsentHash() string {
	h := sha256.New()
	n := 0
	for _, phase := range hookPhaseOrder {
		for _, hook := range p.Hooks {
			if hook.Phase == phase && hook.Retained {
				h.Write(hookFrame(hook.Phase, hook.Text))
				n++
			}
		}
	}
	if n == 0 {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

var linuxTools = map[string]bool{
	"iptables": true, "ip6tables": true, "iptables-restore": true, "ip6tables-restore": true, "iptables-save": true,
	"nft": true, "ipset": true, "ebtables": true, "ip": true, "resolvconf": true, "resolvectl": true,
	"systemd-resolve": true, "sysctl": true, "tc": true, "conntrack": true, "modprobe": true, "systemctl": true,
	"ufw": true, "firewall-cmd": true, "brctl": true, "wg-quick": true,
}
var wgLinuxSubcommands = map[string]bool{"set": true, "setconf": true, "addconf": true, "syncconf": true}

// ClassifyHook classifies one hook line without running it.
func ClassifyHook(text string) HookClassification {
	if groups, ok := hookParse(text); ok && len(groups) > 0 {
		var proposals []Proposal
		all := true
		for _, g := range groups {
			found, ok := hookConvert(g)
			if !ok {
				all = false
				break
			}
			proposals = append(proposals, found...)
		}
		if all {
			return HookClassification{Category: HookConvertible, Proposals: proposals}
		}
	}
	if tool := hookLinuxTool(text); tool != "" {
		return HookClassification{Category: HookLinuxOnly, Tool: tool}
	}
	return HookClassification{Category: HookNotConvertible}
}

func blank(s string) bool { return strings.TrimSpace(strings.Trim(s, "\t")) == "" }

// hookParse splits into groups separated by ';' or '&&'; each group is a pipeline of pieces. It refuses any shell feature
// that cannot be translated.
func hookParse(text string) ([][]string, bool) {
	groups := [][]string{{}}
	var piece []rune
	var quote rune
	chars := []rune(text)
	endPiece := func() {
		groups[len(groups)-1] = append(groups[len(groups)-1], string(piece))
		piece = nil
	}
	next := func(i int) rune {
		if i+1 < len(chars) {
			return chars[i+1]
		}
		return 0
	}
	for i := 0; i < len(chars); i++ {
		c := chars[i]
		if quote != 0 {
			if quote == '"' && (c == '$' || c == '`' || (c == '\\' && next(i) != 'n')) {
				return nil, false
			}
			if c == quote {
				quote = 0
			}
			piece = append(piece, c)
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
			piece = append(piece, c)
		case '\\', '`', '$', '>', '<', '(', ')', '{', '}', '*', '?', '!':
			return nil, false
		case ';':
			endPiece()
			groups = append(groups, []string{})
		case '&':
			if next(i) != '&' {
				return nil, false
			}
			i++
			endPiece()
			groups = append(groups, []string{})
		case '|':
			if next(i) == '|' {
				return nil, false
			}
			endPiece()
		default:
			piece = append(piece, c)
		}
	}
	if quote != 0 {
		return nil, false
	}
	endPiece()
	var result [][]string
	for _, g := range groups {
		allBlank := true
		for _, p := range g {
			if !blank(p) {
				allBlank = false
			}
		}
		if allBlank {
			continue
		}
		for _, p := range g {
			if blank(p) {
				return nil, false
			}
		}
		result = append(result, g)
	}
	return result, true
}

func hookWords(piece string) ([]string, bool) {
	var result []string
	var cur []rune
	started := false
	var quote rune
	for _, c := range piece {
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			} else {
				cur = append(cur, c)
			}
		case c == '\'' || c == '"':
			quote = c
			started = true
		case c == ' ' || c == '\t':
			if started || len(cur) > 0 {
				result = append(result, string(cur))
			}
			cur, started = nil, false
		default:
			cur = append(cur, c)
		}
	}
	if quote != 0 {
		return nil, false
	}
	if started || len(cur) > 0 {
		result = append(result, string(cur))
	}
	return result, true
}

func baseName(s string) string {
	if i := strings.LastIndex(s, "/"); i >= 0 && i+1 < len(s) {
		return s[i+1:]
	}
	return s
}

func hookCommand(piece string) (string, []string, bool) {
	parts, ok := hookWords(piece)
	if !ok {
		return "", nil, false
	}
	for len(parts) > 0 && (parts[0] == "sudo" || parts[0] == "env") {
		parts = parts[1:]
	}
	if len(parts) == 0 {
		return "", nil, false
	}
	return baseName(parts[0]), parts[1:], true
}

func hookConvert(pipeline []string) ([]Proposal, bool) {
	if len(pipeline) == 2 {
		return convertEchoToResolvconf(pipeline[0], pipeline[1])
	}
	if len(pipeline) != 1 {
		return nil, false
	}
	tool, args, ok := hookCommand(pipeline[0])
	if !ok {
		return nil, false
	}
	switch tool {
	case "resolvectl", "systemd-resolve":
		return convertResolvectl(args)
	case "resolvconf":
		if len(args) > 0 && args[0] == "-d" {
			return []Proposal{}, true
		}
	case "networksetup":
		return convertNetworksetup(args)
	case "ip":
		return convertIPRoute(args)
	case "route":
		return convertRoute(args)
	}
	return nil, false
}

func dnsProposal(values []string) (Proposal, bool) {
	if len(values) == 0 {
		return Proposal{}, false
	}
	var out []string
	for _, v := range values {
		s, err := ParseDNSServer(v)
		if err != nil {
			return Proposal{}, false
		}
		out = append(out, s.String())
	}
	return Proposal{ProposalDNSServers, out}, true
}

func domainProposal(values []string) (Proposal, bool) {
	var out []string
	for _, v := range values {
		if strings.HasPrefix(v, "~") {
			continue
		}
		if !isSearchDomain(v) {
			return Proposal{}, false
		}
		out = append(out, strings.ToLower(v))
	}
	if len(out) == 0 {
		return Proposal{}, false
	}
	return Proposal{ProposalSearchDomains, out}, true
}

func one(p Proposal, ok bool) ([]Proposal, bool) {
	if !ok {
		return nil, false
	}
	return []Proposal{p}, true
}

func convertEchoToResolvconf(left, right string) ([]Proposal, bool) {
	tool, args, ok := hookCommand(left)
	if !ok || (tool != "echo" && tool != "printf") {
		return nil, false
	}
	sink, sargs, ok := hookCommand(right)
	if !ok || sink != "resolvconf" || len(sargs) == 0 || sargs[0] != "-a" {
		return nil, false
	}
	var kept []string
	for _, a := range args {
		if a != "-e" && a != "-n" {
			kept = append(kept, a)
		}
	}
	body := strings.ReplaceAll(strings.Join(kept, " "), `\n`, "\n")
	var servers, domains []string
	for _, l := range strings.Split(body, "\n") {
		if l == "" {
			continue
		}
		parts := strings.Fields(l)
		switch {
		case len(parts) == 2 && parts[0] == "nameserver":
			servers = append(servers, parts[1])
		case len(parts) > 1 && parts[0] == "search":
			domains = append(domains, parts[1:]...)
		default:
			return nil, false
		}
	}
	var result []Proposal
	if len(servers) > 0 {
		p, ok := dnsProposal(servers)
		if !ok {
			return nil, false
		}
		result = append(result, p)
	}
	if len(domains) > 0 {
		p, ok := domainProposal(domains)
		if !ok {
			return nil, false
		}
		result = append(result, p)
	}
	return result, len(result) > 0
}

func convertResolvectl(args []string) ([]Proposal, bool) {
	if len(args) == 0 {
		return nil, false
	}
	switch {
	case args[0] == "revert":
		return []Proposal{}, true
	case args[0] == "dns" && len(args) >= 3:
		return one(dnsProposal(args[2:]))
	case args[0] == "domain" && len(args) >= 3:
		return one(domainProposal(args[2:]))
	}
	return nil, false
}

func convertNetworksetup(args []string) ([]Proposal, bool) {
	if len(args) < 3 {
		return nil, false
	}
	values := args[2:]
	if len(values) == 1 && strings.EqualFold(values[0], "empty") && (args[0] == "-setdnsservers" || args[0] == "-setsearchdomains") {
		return []Proposal{}, true
	}
	switch args[0] {
	case "-setdnsservers":
		return one(dnsProposal(values))
	case "-setsearchdomains":
		return one(domainProposal(values))
	}
	return nil, false
}

func routeTarget(value string, ipv6 bool) (string, bool) {
	if value == "default" {
		if ipv6 {
			return "::/0", true
		}
		return "0.0.0.0/0", true
	}
	r, err := ParseIPRange(value)
	if err != nil {
		return "", false
	}
	return r.String(), true
}

func isUint32(s string) bool {
	_, err := strconv.ParseUint(s, 10, 32)
	return err == nil
}

func convertIPRoute(args []string) ([]Proposal, bool) {
	ipv6 := false
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		switch args[0] {
		case "-6":
			ipv6 = true
		case "-4", "-d", "-detail":
		default:
			return nil, false
		}
		args = args[1:]
	}
	if len(args) < 2 || (args[0] != "route" && args[0] != "r") {
		return nil, false
	}
	verb := args[1]
	rest := args[2:]
	if verb == "del" || verb == "delete" {
		return []Proposal{}, true
	}
	if (verb != "add" && verb != "replace" && verb != "append") || len(rest) == 0 {
		return nil, false
	}
	cidr, ok := routeTarget(rest[0], ipv6)
	if !ok {
		return nil, false
	}
	tail := rest[1:]
	okTail := len(tail) == 2 && tail[0] == "dev" && tail[1] == "%i"
	okTail = okTail || (len(tail) == 4 && tail[0] == "dev" && tail[1] == "%i" && tail[2] == "metric" && isUint32(tail[3]))
	if !okTail {
		return nil, false
	}
	return []Proposal{{ProposalRoute, []string{cidr}}}, true
}

func convertRoute(args []string) ([]Proposal, bool) {
	for len(args) > 0 && (args[0] == "-n" || args[0] == "-q") {
		args = args[1:]
	}
	if len(args) == 0 {
		return nil, false
	}
	verb := args[0]
	rest := args[1:]
	if verb == "delete" || verb == "del" {
		return []Proposal{}, true
	}
	if verb != "add" {
		return nil, false
	}
	ipv6 := false
	for len(rest) > 0 && (rest[0] == "-net" || rest[0] == "-inet" || rest[0] == "-inet6") {
		if rest[0] == "-inet6" {
			ipv6 = true
		}
		rest = rest[1:]
	}
	if len(rest) == 0 {
		return nil, false
	}
	cidr, ok := routeTarget(rest[0], ipv6)
	if !ok {
		return nil, false
	}
	tail := rest[1:]
	if len(tail) == 2 && tail[1] == "%i" && (tail[0] == "-interface" || tail[0] == "dev") {
		return []Proposal{{ProposalRoute, []string{cidr}}}, true
	}
	return nil, false
}

// hookLinuxTool looks at the first word of every command-like chunk, however the line is built.
func hookLinuxTool(text string) string {
	chunks := strings.FieldsFunc(text, func(r rune) bool {
		switch r {
		case ';', '&', '|', '(', ')', '`', '{', '}', '\n':
			return true
		}
		return false
	})
	for _, chunk := range chunks {
		parts, ok := hookWords(strings.ReplaceAll(chunk, "$(", " "))
		if !ok {
			continue
		}
		for len(parts) > 0 && (parts[0] == "sudo" || parts[0] == "env" || parts[0] == "exec" || parts[0] == "nohup") {
			parts = parts[1:]
		}
		if len(parts) == 0 {
			continue
		}
		tool := baseName(parts[0])
		if linuxTools[tool] {
			return tool
		}
		if tool == "wg" && len(parts) > 1 && wgLinuxSubcommands[parts[1]] {
			return "wg set"
		}
	}
	return ""
}

// Hook and import messages mirror ImportMessages.swift, except that they name no
// platform: this code serves Linux, where the tools exist. They never include input text.
func hookMessage(c HookClassification) string {
	switch c.Category {
	case HookConvertible:
		if len(c.Proposals) == 0 {
			return "This hook line only undoes DNS or route changes, so WGEX did not run it. WGEX removes its own settings when the tunnel disconnects; nothing else is needed."
		}
		var actions []string
		for _, p := range c.Proposals {
			actions = append(actions, p.summary())
		}
		return "This hook line only changes DNS or routes, so WGEX did not run it. Use the native setting instead: " + strings.Join(actions, "; ") + "."
	case HookLinuxOnly:
		tool := c.Tool
		if tool == "" {
			tool = "a Linux tool"
		}
		return "WGEX did not run this hook line, which uses " + tool + ". Use DNS, AllowedIPs or exclusions for the same effect, or run the command yourself."
	}
	return "WGEX has no native setting for this hook line and did not run it. If the tunnel needs it, do that step yourself before connecting."
}

const (
	MsgFwMark        = "FwMark marks packets for Linux policy routing. WGEX does not use it, so it was ignored. If you relied on it to keep some traffic outside the tunnel, add those destinations as exclusions."
	MsgSaveConfig    = "SaveConfig tells wg-quick to rewrite the file when the tunnel stops. WGEX never rewrites your imported file, so it was ignored. Edit the profile in WGEX instead."
	MsgTableValue    = "Table selects a Linux routing table, which WGEX does not use. Routes follow AllowedIPs instead. Use Table = off if you want no routes at all."
	MsgEmptyHook     = "This hook directive was removed because it is empty. There is nothing to run."
	MsgHookNotKept   = "This hook line was removed because it contained key material. It was not saved with the profile and was not run."
	MsgVariantFormat = "This is a %s configuration (found %s). WGEX imports standard WireGuard .conf files only. Export a standard WireGuard configuration instead."
)
