// SPDX-License-Identifier: MIT
// Ported from Packages/WGEXCore/Sources/WGEXCore/Configuration/WgQuickParser.swift and ConfigurationUTF8.swift.
//
// The parser works on borrowed bytes. It converts to string only key names, section headers and public
// field values that have passed the key-shape check; private and preshared keys are decoded straight from
// the input bytes into the Secrets store, and comments reach a string only through the redacted original.

package profile

import (
	"crypto/ecdh"
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Configuration is a parsed profile, its diagnostics, its owned keys and its redacted original.
type Configuration struct {
	Profile     Profile
	Diagnostics []Diagnostic
	Secrets     Secrets
	Original    OriginalText
}

// Release wipes the keys.
func (c *Configuration) Release() { c.Secrets.Release() }

// Parse parses borrowed wg-quick bytes under the default name "Tunnel". limits may be nil.
func Parse(data []byte, limits *Limits) (*Configuration, error) {
	l, err := limitsOrDefault(limits)
	if err != nil {
		return nil, err
	}
	name := "Tunnel"
	if r := []rune(name); len(r) > l.MaximumNameCharacters {
		name = string(r[:l.MaximumNameCharacters])
	}
	return parse(data, name, l)
}

// ParseNamed parses borrowed bytes under a profile name.
func ParseNamed(data []byte, name string, limits *Limits) (*Configuration, error) {
	l, err := limitsOrDefault(limits)
	if err != nil {
		return nil, err
	}
	return parse(data, name, l)
}

// ParseWiping parses and then wipes data on success and failure. Give it uniquely owned storage.
func ParseWiping(data []byte, limits *Limits) (*Configuration, error) {
	defer wipe(data)
	return Parse(data, limits)
}

// ParseNamedWiping is ParseNamed followed by wiping data.
func ParseNamedWiping(data []byte, name string, limits *Limits) (*Configuration, error) {
	defer wipe(data)
	return ParseNamed(data, name, limits)
}

// limitsOrDefault checks a caller's limits as NewLimits does: the struct can be built without it.
func limitsOrDefault(l *Limits) (Limits, error) {
	if l == nil {
		return DefaultLimits, nil
	}
	if !l.valid() {
		return Limits{}, ErrInvalidLimits
	}
	return *l, nil
}

type pfield struct {
	lo, hi int
	line   int
}

type psection struct {
	fields map[string]pfield
	lists  map[string][]pfield
	line   int
}

func newPSection(line int) *psection {
	return &psection{map[string]pfield{}, map[string][]pfield{}, line}
}

type parser struct {
	raw             []byte
	limits          Limits
	iface           *psection
	peers           []*psection
	current         int // -1 outside, 0 interface, 1 peer
	diagnostics     []Diagnostic
	replacements    []replacement
	publicKeySpans  []span
	hookFields      []hookField
	tableOff        bool
	sawDNS          bool
	references      map[SecretRef]int
	secretCount     int
	allowedCount    int
	literalMarkers  map[string]bool
	exclusionFields []pfield
	storage         []byte
}

type hookField struct {
	phase HookPhase
	field pfield
}

func parse(raw []byte, name string, limits Limits) (_ *Configuration, err error) {
	p := &parser{raw: raw, limits: limits, current: -1, references: map[SecretRef]int{}}
	defer func() {
		if err != nil && p.storage != nil {
			wipe(p.storage)
		}
	}()
	return p.run(name)
}

func (p *parser) run(name string) (*Configuration, error) {
	n := utf8.RuneCountInString(name)
	if len(p.raw) > p.limits.MaximumBytes || name == "" || n > p.limits.MaximumNameCharacters {
		return nil, failure(CodeLimitExceeded, 0)
	}
	for _, r := range name {
		if unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) {
			return nil, failure(CodeControlCharacter, 0)
		}
	}
	if ContainsKeyShape([]byte(name)) {
		return nil, publicFieldFailure(0)
	}
	if err := validateUTF8(p.raw); err != nil {
		return nil, err
	}
	p.literalMarkers = placeholderCandidates(p.raw)
	if err := p.scan(); err != nil {
		return nil, err
	}
	if p.iface == nil {
		return nil, failure(CodeInvalidKey, 0)
	}
	profile := NewProfile(name)
	p.storage = make([]byte, (len(p.peers)+1)*keySize)
	privateField, ok := p.iface.fields["privatekey"]
	if !ok {
		return nil, failure(CodeInvalidKey, p.iface.line)
	}
	privateRef := p.uniqueReference()
	profile.Secrets.PrivateKey = privateRef
	if err := p.capture(privateField, privateRef); err != nil {
		return nil, err
	}
	public, err := derivePublicKey(p.storage[:keySize])
	if err != nil {
		return nil, failure(CodeInvalidKey, privateField.line)
	}
	profile.Interface.PublicKey = public
	if err := p.readInterface(&profile); err != nil {
		return nil, err
	}
	profile.Interface.InstallsNoRoutes = p.tableOff
	p.readHooks(&profile)
	if err := p.readExclusions(&profile); err != nil {
		return nil, err
	}
	seen := map[PublicKey]bool{}
	for _, s := range p.peers {
		peer, err := p.readPeer(s, &profile)
		if err != nil {
			return nil, err
		}
		if seen[peer.PublicKey] {
			p.diagnostics = append(p.diagnostics, newDiagnostic(SeverityError, CodeDuplicatePeer, s.fields["publickey"].line, ""))
		}
		seen[peer.PublicKey] = true
		profile.Peers = append(profile.Peers, peer)
	}
	if m := profile.Interface.MTU; m != nil && (*m < 1280 || *m > 1500) {
		p.diagnostics = append(p.diagnostics, newDiagnostic(SeverityError, CodeInvalidMTU, p.iface.fields["mtu"].line, ""))
	}
	for _, d := range p.diagnostics {
		if d.Severity == SeverityError {
			return nil, &ParseError{Diagnostics: p.diagnostics}
		}
	}
	if !p.sawDNS {
		p.diagnostics = append(p.diagnostics, newDiagnostic(SeverityWarning, CodeMissingDNS, p.iface.line, ""))
	}
	original := redactOriginal(p.raw, p.replacements, p.publicKeySpans, nil)
	profile.Original = &original
	review := profile.Validate(false, nil)
	secrets, err := NewSecrets(p.storage, p.references)
	if err != nil {
		return nil, failure(CodeInvalidKey, 0)
	}
	return &Configuration{Profile: profile, Diagnostics: append(p.diagnostics, review...), Secrets: secrets, Original: original}, nil
}

// derivePublicKey computes the X25519 public key. crypto/ecdh keeps an unexported copy of the scalar
// that Go cannot wipe; this is the one known gap in the secret boundary.
func derivePublicKey(private []byte) (PublicKey, error) {
	key, err := ecdh.X25519().NewPrivateKey(private)
	if err != nil {
		return PublicKey{}, err
	}
	var out PublicKey
	copy(out[:], key.PublicKey().Bytes())
	return out, nil
}

// validateUTF8 is ConfigurationUTF8.validate: strict UTF-8, no controls except tab, LF and CR, BOM only first.
func validateUTF8(raw []byte) error {
	line := 1
	for i := 0; i < len(raw); {
		c := raw[i]
		if c < 0x80 {
			if c == '\n' {
				line++
			}
			if (c < 32 && c != '\t' && c != '\n' && c != '\r') || c == 127 {
				return failure(CodeControlCharacter, line)
			}
			i++
			continue
		}
		r, size := utf8.DecodeRune(raw[i:])
		if r == utf8.RuneError && size <= 1 {
			return &ParseError{InvalidUTF8: true}
		}
		if !(i == 0 && r == 0xFEFF) && (unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r)) {
			return failure(CodeControlCharacter, line)
		}
		i += size
	}
	return nil
}

func (p *parser) trim(lo, hi int) (int, int) {
	for lo < hi && (p.raw[lo] == ' ' || p.raw[lo] == '\t') {
		lo++
	}
	for hi > lo && (p.raw[hi-1] == ' ' || p.raw[hi-1] == '\t') {
		hi--
	}
	return lo, hi
}

func (p *parser) text(lo, hi int) string { return string(p.raw[lo:hi]) }

func (p *parser) index(c byte, lo, hi int) int {
	for i := lo; i < hi; i++ {
		if p.raw[i] == c {
			return i
		}
	}
	return -1
}

func (p *parser) scan() error {
	start := 0
	if len(p.raw) >= 3 && p.raw[0] == 0xEF && p.raw[1] == 0xBB && p.raw[2] == 0xBF {
		start = 3
	}
	line := 1
	for start < len(p.raw) {
		if line > p.limits.MaximumLines {
			return failure(CodeLimitExceeded, line)
		}
		end := p.index('\n', start, len(p.raw))
		if end < 0 {
			end = len(p.raw)
		}
		contentEnd := end
		if contentEnd > start && p.raw[contentEnd-1] == '\r' {
			if end >= len(p.raw) {
				return failure(CodeControlCharacter, line)
			}
			contentEnd--
		}
		if p.index('\r', start, contentEnd) >= 0 {
			return failure(CodeControlCharacter, line)
		}
		comment := p.index('#', start, contentEnd)
		if comment < 0 {
			comment = contentEnd
		}
		lo, hi := p.trim(start, comment)
		if lo < hi {
			if err := p.scanLine(lo, hi, contentEnd, line); err != nil {
				return err
			}
		} else if comment < contentEnd {
			if err := p.scanDirective(comment+1, contentEnd, line); err != nil {
				return err
			}
		}
		start = end + 1
		line++
	}
	return nil
}

var ignoredInterfaceKeys = map[string]bool{"table": true, "fwmark": true, "saveconfig": true, "preup": true, "postup": true, "predown": true, "postdown": true}

// amneziaKeys maps lower-case AmneziaWG keys (including S3/S4, I1-I5, J1-J3, ITime) to their canonical spelling.
var amneziaKeys = func() map[string]string {
	m := map[string]string{}
	for _, k := range []string{"Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4", "I1", "I2", "I3", "I4", "I5", "J1", "J2", "J3", "ITime"} {
		m[strings.ToLower(k)] = k
	}
	return m
}()

func refuseVariant(v Variant, key string, line int) *ParseError {
	d := newDiagnostic(SeverityError, CodeAmneziaField, line, fmt.Sprintf(MsgVariantFormat, v.DisplayName(), key))
	d.Variant = v
	return &ParseError{Diagnostics: []Diagnostic{d}}
}

func (p *parser) scanIgnorable(key string, f pfield) {
	if phase, ok := hookPhaseForKey(key); ok {
		p.hookFields = append(p.hookFields, hookField{phase, f})
		return
	}
	warn := func(msg string) {
		p.diagnostics = append(p.diagnostics, newDiagnostic(SeverityWarning, CodeUnsupportedSetting, f.line, msg))
	}
	switch key {
	case "table":
		switch strings.ToLower(p.text(f.lo, f.hi)) {
		case "off":
			p.tableOff = true
		case "auto":
			p.tableOff = false
		default:
			warn(MsgTableValue)
		}
	case "fwmark":
		warn(MsgFwMark)
	default:
		warn(MsgSaveConfig)
	}
}

func (p *parser) readHooks(profile *Profile) {
	none := HookClassification{Category: HookNotConvertible}
	add := func(f pfield, msg string, c HookClassification, o HookOutcome) {
		cc := c
		d := newDiagnostic(SeverityWarning, CodeIgnoredHook, f.line, msg)
		d.Hook = &cc
		d.HookOutcome = o
		p.diagnostics = append(p.diagnostics, d)
	}
	for _, h := range p.hookFields {
		f := h.field
		if f.hi <= f.lo {
			add(f, MsgEmptyHook, none, HookRemovedEmpty)
			continue
		}
		if ContainsKeyShape(p.raw[f.lo:f.hi]) {
			profile.Hooks = append(profile.Hooks, HookLine{Phase: h.phase, Line: f.line, Classification: none})
			add(f, MsgHookNotKept, none, HookRemovedKeyMaterial)
			continue
		}
		value := p.text(f.lo, f.hi)
		c := ClassifyHook(value)
		profile.Hooks = append(profile.Hooks, HookLine{Phase: h.phase, Text: value, Retained: true, Line: f.line, Classification: c})
		add(f, hookMessage(c), c, HookRetained)
	}
}

var interfaceKeys = map[string]bool{"privatekey": true, "listenport": true, "address": true, "dns": true, "mtu": true}
var peerKeys = map[string]bool{"publickey": true, "presharedkey": true, "allowedips": true, "endpoint": true, "persistentkeepalive": true}

func (p *parser) scanLine(lo, hi, contentEnd, line int) error {
	if p.raw[lo] == '[' {
		return p.beginSection(lo, hi, line)
	}
	equals := p.index('=', lo, hi)
	if equals < 0 {
		return failure(CodeUnknownKey, line)
	}
	klo, khi := p.trim(lo, equals)
	if khi-klo > 19 {
		return failure(CodeUnknownKey, line)
	}
	key := strings.ToLower(p.text(klo, khi))
	vlo, vhi := p.trim(equals+1, hi)
	if canonical, ok := amneziaKeys[key]; ok {
		return refuseVariant(VariantAmneziaWG, canonical, line)
	}
	if p.current == 0 && ignoredInterfaceKeys[key] {
		p.scanIgnorable(key, pfield{vlo, vhi, line})
		return nil
	}
	if key != "privatekey" && key != "presharedkey" && key != "publickey" && ContainsKeyShape(p.raw[vlo:vhi]) {
		return publicFieldFailure(line)
	}
	valid := peerKeys
	if p.current == 0 {
		valid = interfaceKeys
	}
	if p.current < 0 || !valid[key] {
		return failure(CodeUnknownKey, line)
	}
	return p.store(pfield{vlo, vhi, line}, key)
}

func (p *parser) store(f pfield, key string) error {
	if key == "allowedips" {
		count := 1
		for _, c := range p.raw[f.lo:f.hi] {
			if c == ',' {
				count++
			}
		}
		if count > p.limits.MaximumAllowedIPs-p.allowedCount {
			return failure(CodeLimitExceeded, f.line)
		}
		p.allowedCount += count
	}
	s := p.iface
	if p.current == 1 {
		s = p.peers[len(p.peers)-1]
	}
	if p.current == 0 && key == "dns" {
		p.sawDNS = true
	}
	if (p.current == 0 && (key == "address" || key == "dns")) || (p.current == 1 && key == "allowedips") {
		s.lists[key] = append(s.lists[key], f)
		return nil
	}
	if _, ok := s.fields[key]; ok {
		return failure(CodeDuplicateKey, f.line)
	}
	s.fields[key] = f
	return nil
}

func (p *parser) beginSection(lo, hi, line int) error {
	if hi-lo > 11 {
		return failure(CodeUnknownKey, line)
	}
	switch strings.ToLower(p.text(lo, hi)) {
	case "[interface]":
		if p.iface != nil || len(p.peers) > 0 {
			return failure(CodeDuplicateKey, line)
		}
		p.iface = newPSection(line)
		p.current = 0
	case "[peer]":
		if p.iface == nil {
			return failure(CodeUnknownKey, line)
		}
		if len(p.peers) >= p.limits.MaximumPeers {
			return failure(CodeLimitExceeded, line)
		}
		p.peers = append(p.peers, newPSection(line))
		p.current = 1
	case "[device]":
		return refuseVariant(VariantAmneziaWG, "[Device]", line)
	default:
		return failure(CodeUnknownKey, line)
	}
	return nil
}

// scanDirective reads a whole-line "# WGEX-Exclude = ..." comment in [Interface] (DEC-087).
func (p *parser) scanDirective(lo, hi, line int) error {
	lo, hi = p.trim(lo, hi)
	equals := p.index('=', lo, hi)
	if p.current != 0 || equals < 0 {
		return nil
	}
	klo, khi := p.trim(lo, equals)
	// Compare bytes before making a string so arbitrary comment text never becomes one.
	if khi-klo != len(ExclusionKey) {
		return nil
	}
	for i := 0; i < len(ExclusionKey); i++ {
		if lowerASCII(p.raw[klo+i]) != lowerASCII(ExclusionKey[i]) {
			return nil
		}
	}
	vlo, vhi := p.trim(equals+1, hi)
	if ContainsKeyShape(p.raw[vlo:vhi]) {
		return publicFieldFailure(line)
	}
	p.exclusionFields = append(p.exclusionFields, pfield{vlo, vhi, line})
	return nil
}

func lowerASCII(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + 32
	}
	return c
}

func (p *parser) items(f pfield) []string {
	parts := strings.Split(p.text(f.lo, f.hi), ",")
	for i := range parts {
		parts[i] = trimWhitespace(parts[i])
	}
	return parts
}

func (p *parser) number(f pfield, code Code, allowZero bool) (uint16, error) {
	text := p.text(f.lo, f.hi)
	if !isDigits(text) {
		return 0, failure(code, f.line)
	}
	v, err := strconv.ParseUint(text, 10, 16)
	if err != nil || (!allowZero && v == 0) {
		return 0, failure(code, f.line)
	}
	return uint16(v), nil
}

func (p *parser) ranges(f pfield) ([]IPRange, error) {
	var out []IPRange
	for _, item := range p.items(f) {
		r, err := ParseIPRange(item)
		if err != nil {
			return nil, failure(CodeInvalidCIDR, f.line)
		}
		out = append(out, r)
	}
	return out, nil
}

func (p *parser) readInterface(profile *Profile) error {
	s := p.iface
	for _, f := range s.lists["address"] {
		r, err := p.ranges(f)
		if err != nil {
			return err
		}
		profile.Interface.Addresses = append(profile.Interface.Addresses, r...)
	}
	if f, ok := s.fields["listenport"]; ok {
		v, err := p.number(f, CodeInvalidPort, false)
		if err != nil {
			return err
		}
		profile.Interface.ListenPort = &v
	}
	if f, ok := s.fields["mtu"]; ok {
		v, err := p.number(f, CodeInvalidMTU, false)
		if err != nil {
			return err
		}
		profile.Interface.MTU = &v
	}
	for _, f := range s.lists["dns"] {
		values := p.items(f)
		if len(values) > p.limits.MaximumDNS-len(profile.Interface.DNS)-len(profile.Interface.SearchDomains) {
			return failure(CodeLimitExceeded, f.line)
		}
		for _, v := range values {
			if server, err := ParseDNSServer(v); err == nil {
				profile.Interface.DNS = append(profile.Interface.DNS, server)
			} else if isSearchDomain(v) {
				profile.Interface.SearchDomains = append(profile.Interface.SearchDomains, strings.ToLower(v))
			} else {
				return failure(CodeInvalidDNS, f.line)
			}
		}
	}
	return nil
}

func (p *parser) readExclusions(profile *Profile) error {
	for _, f := range p.exclusionFields {
		for _, item := range p.items(f) {
			if item == "" {
				continue
			}
			e, err := ParseEntry(item)
			if err != nil {
				if err == ErrInvalidPort {
					return failure(CodeInvalidPort, f.line)
				}
				return failure(CodeInvalidCIDR, f.line)
			}
			if e.Kind == EntryPort && e.Port.TouchesEphemeralRange() {
				return failure(CodeExclusionPortEphemeral, f.line)
			}
			profile.Exclusions.Append(e)
			if profile.Exclusions.Count() > MaximumExclusionEntries || len(profile.Exclusions.Ports) > MaximumPortEntries {
				return failure(CodeLimitExceeded, f.line)
			}
		}
	}
	return nil
}

func (p *parser) readPeer(s *psection, profile *Profile) (Peer, error) {
	f, ok := s.fields["publickey"]
	if !ok {
		return Peer{}, failure(CodeInvalidKey, s.line)
	}
	public, err := ParsePublicKey(p.raw[f.lo:f.hi])
	if err != nil {
		return Peer{}, failure(CodeInvalidKey, f.line)
	}
	p.publicKeySpans = append(p.publicKeySpans, span{f.lo, f.hi})
	peer := Peer{PublicKey: public}
	if f, ok := s.fields["presharedkey"]; ok {
		ref := p.uniqueReference()
		if err := p.capture(f, ref); err != nil {
			return Peer{}, err
		}
		profile.Secrets.PresharedKeys[public] = ref
		peer.HasPresharedKey = true
	}
	for _, f := range s.lists["allowedips"] {
		r, err := p.ranges(f)
		if err != nil {
			return Peer{}, err
		}
		peer.AllowedIPs = append(peer.AllowedIPs, r...)
	}
	if f, ok := s.fields["endpoint"]; ok {
		e, err := ParseEndpoint(p.text(f.lo, f.hi))
		if err != nil {
			if err == ErrInvalidPort {
				return Peer{}, failure(CodeInvalidPort, f.line)
			}
			return Peer{}, failure(CodeInvalidEndpoint, f.line)
		}
		peer.Endpoint = &e
	}
	if f, ok := s.fields["persistentkeepalive"]; ok && strings.ToLower(p.text(f.lo, f.hi)) != "off" {
		v, err := p.number(f, CodeInvalidKeepalive, true)
		if err != nil {
			return Peer{}, err
		}
		if v != 0 {
			peer.PersistentKeepalive = &v
		}
	}
	return peer, nil
}

// uniqueReference avoids mistaking an existing marker in a comment for an inserted placeholder.
func (p *parser) uniqueReference() SecretRef {
	for {
		r := DaemonStoreRef(NewUUID())
		if _, used := p.references[r]; !used && !p.literalMarkers[r.Placeholder()] {
			return r
		}
	}
}

// capture decodes a key field straight into the next 32-byte slot of the owned store.
func (p *parser) capture(f pfield, ref SecretRef) error {
	slot := p.storage[p.secretCount*keySize : (p.secretCount+1)*keySize]
	if !decodeKey(p.raw[f.lo:f.hi], slot) {
		return failure(CodeInvalidKey, f.line)
	}
	p.references[ref] = p.secretCount * keySize
	p.secretCount++
	p.replacements = append(p.replacements, replacement{span{f.lo, f.hi}, ref.Placeholder()})
	return nil
}
