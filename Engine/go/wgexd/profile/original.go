// SPDX-License-Identifier: MIT
// Ported from KeyShape.swift, OriginalText.swift, SecretPlaceholder.swift and WgQuickSerialiser.swift.

package profile

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"sort"
	"strconv"
	"strings"
)

const redactedMarker = "$WGEX_REDACTED$"

func isB64(c byte, url bool) bool {
	if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' {
		return true
	}
	if url {
		return c == '-' || c == '_'
	}
	return c == '+' || c == '/'
}

func isHexByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// ContainsKeyShape recognises 32-byte key shapes (standard or URL base64, padded or not, or hex) without copying.
func ContainsKeyShape(b []byte) bool {
	standard, url, hexRun := 0, 0, 0
	for _, c := range b {
		standard = inc(isB64(c, false), standard)
		url = inc(isB64(c, true), url)
		hexRun = inc(isHexByte(c), hexRun)
		if standard >= 43 || url >= 43 || hexRun >= 64 {
			return true
		}
	}
	return false
}

func inc(ok bool, n int) int {
	if ok {
		return n + 1
	}
	return 0
}

// keyTokenLength is KeyShape.tokenLength: 64 for hex, 43 or 44 for base64, else 0.
func keyTokenLength(b []byte, start, end int) int {
	if start < 0 || end > len(b) || start >= end {
		return 0
	}
	if end-start >= 64 && all(b[start:start+64], isHexByte) {
		return 64
	}
	if end-start < 43 {
		return 0
	}
	prefix := b[start : start+43]
	if !all(prefix, func(c byte) bool { return isB64(c, false) }) && !all(prefix, func(c byte) bool { return isB64(c, true) }) {
		return 0
	}
	if end-start >= 44 && b[start+43] == '=' {
		return 44
	}
	return 43
}

func all(b []byte, f func(byte) bool) bool {
	for _, c := range b {
		if !f(c) {
			return false
		}
	}
	return true
}

// KeyShapeMatch is a recognised token's byte range; values are never retained.
type KeyShapeMatch struct {
	Start, End int
	Hex        bool
}

// KeyShapeMatches is KeyShape.matches(in:includeFragments:false, wholeTokens:).
func KeyShapeMatches(b []byte, wholeTokens bool) []KeyShapeMatch {
	var out []KeyShapeMatch
	for start := 0; start < len(b); {
		length := keyTokenLength(b, start, len(b))
		h := length == 64
		adjacent := func(c byte) bool {
			if h {
				return isHexByte(c)
			}
			return isB64(c, false) || isB64(c, true)
		}
		before := start > 0 && adjacent(b[start-1])
		after := start+length < len(b) && adjacent(b[start+length])
		if length > 0 && (!wholeTokens || (!before && !after)) {
			out = append(out, KeyShapeMatch{start, start + length, h})
		}
		start += max(length, 1)
	}
	return out
}

type span struct{ lo, hi int }

type replacement struct {
	span
	with string
}

// redactionRanges scans the gaps between protected spans; commented-out keys are redacted too.
func redactionRanges(raw []byte, protected []span) []span {
	var out []span
	cursor := 0
	for _, p := range append(append([]span(nil), protected...), span{len(raw), len(raw)}) {
		// Redact the entire token run when any part has a key shape. This
		// coalesces overlapping matches and cannot leave a useful suffix.
		token := func(c byte) bool { return isB64(c, false) || isB64(c, true) || c == '=' }
		for cursor < p.lo {
			if !token(raw[cursor]) {
				cursor++
				continue
			}
			start := cursor
			for cursor < p.lo && token(raw[cursor]) {
				cursor++
			}
			if ContainsKeyShape(raw[start:cursor]) {
				out = append(out, span{start, cursor})
			}
		}
		cursor = p.hi
	}
	return out
}

func hashReplacing(raw []byte, reps []replacement) []byte {
	h := sha256.New()
	cursor := 0
	for _, r := range reps {
		h.Write(raw[cursor:r.lo])
		h.Write([]byte(r.with))
		cursor = r.hi
	}
	h.Write(raw[cursor:])
	return h.Sum(nil)
}

func sortReplacements(r []replacement) {
	sort.SliceStable(r, func(i, j int) bool { return r[i].lo < r[j].lo })
}

// redactOriginal is OriginalText(redacting:secrets:publicKeys:ignoredValues:).
func redactOriginal(raw []byte, secrets []replacement, publicKeys, ignored []span) OriginalText {
	var protected []span
	for _, s := range secrets {
		protected = append(protected, s.span)
	}
	protected = append(append(protected, publicKeys...), ignored...)
	sort.SliceStable(protected, func(i, j int) bool { return protected[i].lo < protected[j].lo })
	var irreversible []replacement
	for _, s := range redactionRanges(raw, protected) {
		irreversible = append(irreversible, replacement{s, redactedMarker})
	}
	for _, s := range ignored {
		irreversible = append(irreversible, replacement{s, "<removed>"})
	}
	sortReplacements(irreversible)
	all := append(append([]replacement(nil), secrets...), irreversible...)
	sortReplacements(all)
	size := len(raw)
	for _, r := range all {
		size += len(r.with) - (r.hi - r.lo)
	}
	public := make([]byte, 0, size)
	cursor := 0
	for _, r := range all {
		public = append(public, raw[cursor:r.lo]...)
		public = append(public, r.with...)
		cursor = r.hi
	}
	public = append(public, raw[cursor:]...)
	o := OriginalText{Text: string(public), SHA256OfOriginal: hashReplacing(raw, nil)}
	wipe(public[:cap(public)])
	if len(irreversible) > 0 {
		o.SHA256OfRedactedOriginal = hashReplacing(raw, irreversible)
	}
	return o
}

// placeholderRanges is SecretPlaceholder.ranges: each adjacent '$' pair is inspected once.
func placeholderRanges(raw []byte, uuidOnly bool) []span {
	const prefix = "WGEX_SECRET:"
	var out []span
	previous := -1
	for i, c := range raw {
		if c != '$' {
			continue
		}
		start := previous
		previous = i
		if start < 0 || i-start <= len(prefix) || string(raw[start+1:start+1+len(prefix)]) != prefix {
			continue
		}
		id := raw[start+1+len(prefix) : i]
		if isUUIDText(id) || (!uuidOnly && isPaddedBase64(id)) {
			out = append(out, span{start, i + 1})
		}
	}
	return out
}

func placeholderCandidates(raw []byte) map[string]bool {
	out := map[string]bool{}
	for _, s := range placeholderRanges(raw, true) {
		out[string(raw[s.lo:s.hi])] = true
	}
	return out
}

func isUUIDText(b []byte) bool {
	if len(b) != 36 {
		return false
	}
	for i, c := range b {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
		} else if !isHexByte(c) {
			return false
		}
	}
	return true
}

func isPaddedBase64(b []byte) bool {
	if len(b) == 0 || len(b)%4 != 0 {
		return false
	}
	padding := 0
	for _, c := range b {
		if c == '=' {
			padding++
			if padding > 2 {
				return false
			}
		} else if padding > 0 || !isB64(c, false) {
			return false
		}
	}
	return true
}

// restoreText replaces known placeholders with base64 keys in one owned buffer.
func restoreText(text string, s Secrets, preserveLiteral bool) (SecretBuffer, error) {
	markers := map[string]SecretRef{}
	for _, r := range s.References() {
		markers[r.Placeholder()] = r
	}
	raw := []byte(text)
	var b documentBuilder
	cursor := 0
	for _, r := range placeholderRanges(raw, false) {
		if r.lo < cursor {
			continue // two candidates can share a delimiter; the first complete marker owns it
		}
		ref, ok := markers[string(raw[r.lo:r.hi])]
		if !ok {
			if preserveLiteral {
				continue
			}
			return SecretBuffer{}, ErrInvalidSecretReference
		}
		b.text(string(raw[cursor:r.lo]))
		b.key(ref, encodeBase64)
		cursor = r.hi
	}
	b.text(string(raw[cursor:]))
	return b.finish(s)
}

// ExportOriginal restores the retained import bytes, including BOM, comments, spacing and line endings.
// Use it only while the profile is unedited. Redacted tokens and ignored values stay redacted.
func ExportOriginal(o OriginalText, s Secrets) (SecretBuffer, error) {
	out, err := restoreText(o.Text, s, true)
	if err != nil {
		return SecretBuffer{}, err
	}
	sum := sha256.Sum256(out.Bytes())
	want := o.SHA256OfOriginal
	if o.SHA256OfRedactedOriginal != nil {
		want = o.SHA256OfRedactedOriginal
	}
	if !bytes.Equal(sum[:], want) {
		out.Release()
		return SecretBuffer{}, ErrInvalidSecretReference
	}
	return out, nil
}

// SerialisePublic is the normalised public export; secret references stay as placeholders.
// Blank lines, then the optional spaces, are left out when the text with its keys restored
// would not import again.
func SerialisePublic(p Profile) string {
	var out string
	for _, layout := range []exportLayout{{"\n", " = ", ", "}, {"", " = ", ", "}, {"", "=", ","}} {
		out = layout.serialise(p)
		if fitsImport(out, restoredGrowth(p)) {
			break
		}
	}
	return out
}

// exportLayout holds the optional characters of the normalised export.
type exportLayout struct{ gap, equals, comma string }

// restoredGrowth is how many bytes longer the export is once its keys replace the placeholders.
func restoredGrowth(p Profile) int {
	encoded := base64.StdEncoding.EncodedLen(keySize)
	growth := encoded - len(p.Secrets.PrivateKey.Placeholder())
	for _, peer := range p.Peers {
		if r, ok := p.Secrets.PresharedKeys[peer.PublicKey]; ok {
			growth += encoded - len(r.Placeholder())
		}
	}
	return growth
}

// fitsImport reports that text, after growing by growth bytes, is within the import limits.
func fitsImport(text string, growth int) bool {
	return len(text)+growth <= DefaultLimits.MaximumBytes && strings.Count(text, "\n") <= DefaultLimits.MaximumLines
}

func (l exportLayout) serialise(p Profile) string {
	var o strings.Builder
	line := func(key, value string) { o.WriteString(key + l.equals + value + "\n") }
	o.WriteString("[Interface]\n")
	line("PrivateKey", p.Secrets.PrivateKey.Placeholder())
	if len(p.Interface.Addresses) > 0 {
		line("Address", l.join(p.Interface.Addresses))
	}
	var dns []string
	for _, d := range p.Interface.DNS {
		dns = append(dns, d.String())
	}
	dns = append(dns, p.Interface.SearchDomains...)
	if len(dns) > 0 {
		line("DNS", strings.Join(dns, l.comma))
	}
	if p.Interface.ListenPort != nil {
		line("ListenPort", strconv.Itoa(int(*p.Interface.ListenPort)))
	}
	if p.Interface.MTU != nil {
		line("MTU", strconv.Itoa(int(*p.Interface.MTU)))
	}
	if p.Interface.InstallsNoRoutes {
		line("Table", "off")
	}
	for _, phase := range hookPhaseOrder {
		for _, h := range p.Hooks {
			if h.Phase == phase && h.Retained && h.Text != "" {
				line(hookDirective(phase), h.Text)
			}
		}
	}
	if !p.Exclusions.IsEmpty() {
		var e []string
		for _, x := range p.Exclusions.Entries() {
			e = append(e, x.Text())
		}
		line("# "+ExclusionKey, strings.Join(e, l.comma))
	}
	for _, peer := range p.Peers {
		o.WriteString(l.gap + "[Peer]\n")
		line("PublicKey", peer.PublicKey.Base64())
		if r, ok := p.Secrets.PresharedKeys[peer.PublicKey]; ok {
			line("PresharedKey", r.Placeholder())
		}
		if len(peer.AllowedIPs) > 0 {
			line("AllowedIPs", l.join(peer.AllowedIPs))
		}
		if peer.Endpoint != nil {
			line("Endpoint", peer.Endpoint.String())
		}
		if peer.PersistentKeepalive != nil {
			line("PersistentKeepalive", strconv.Itoa(int(*peer.PersistentKeepalive)))
		}
	}
	return o.String()
}

// Serialise is the normalised export with keys restored; a missing key fails and no partial output escapes.
// It also fails when even the compact layout is beyond the import limits.
func Serialise(p Profile, s Secrets) (SecretBuffer, error) {
	out, err := restoreText(SerialisePublic(p), s, false)
	if err != nil {
		return SecretBuffer{}, err
	}
	if data := out.Bytes(); len(data) > DefaultLimits.MaximumBytes || bytes.Count(data, []byte("\n")) > DefaultLimits.MaximumLines {
		out.Release()
		return SecretBuffer{}, failure(CodeLimitExceeded, 0)
	}
	return out, nil
}

func (l exportLayout) join(r []IPRange) string {
	s := make([]string, len(r))
	for i, x := range r {
		s[i] = x.String()
	}
	return strings.Join(s, l.comma)
}
