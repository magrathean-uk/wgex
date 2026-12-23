// SPDX-License-Identifier: MIT
// Package diagnostics provides bounded, redacted logs and diagnostic archives.
// Callers must filter data by owner before supplying it to this package.
package diagnostics

import (
	"archive/zip"
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const MaximumBytes = 10 * 1024 * 1024

var ErrSizeLimit = errors.New("diagnostics size limit")
var ErrSectionUnavailable = errors.New("diagnostics section unavailable")
var ErrEncoding = errors.New("diagnostics encoding failed")

type span struct {
	start, end int
	token      string
	exact      bool
}
type rule struct {
	re      *regexp.Regexp
	group   int
	address bool
}

var rules = []rule{
	{regexp.MustCompile(`(?im)^\s*(?:search\s+domain(?:\[\d+\])?|domain)\s*:\s*(\S+)`), 1, false},
	{regexp.MustCompile(`(?i)\b(?:PrivateKey|PresharedKey)\s*=\s*([^\r\n]+)`), 1, false},
	{regexp.MustCompile(`(?i)["']?\b(?:path|sni|host)["']?\s*[:=]\s*["']([^"'\r\n]+)["']`), 1, false},
	{regexp.MustCompile(`(?i)\b(?:path|sni|host)\s*[:=]\s*([^\s,"'}]+)`), 1, false},
	{regexp.MustCompile(`(?i)\b[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\b`), 0, false},
	{regexp.MustCompile(`(?i)(?:[a-f0-9]{1,4}:){7}[a-f0-9]{1,4}|(?:[a-f0-9]{1,4}(?::[a-f0-9]{1,4})*)?::(?:(?:[a-f0-9]{1,4}:)*(?:(?:\d{1,3}\.){3}\d{1,3}|[a-f0-9]{1,4}))?(?:%[a-z0-9_.-]+)?(?:/\d{1,3})?`), 0, true},
	{regexp.MustCompile(`(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?|\d{1,3}(?:\.\d{1,3}){0,2}/\d{1,2}`), 0, true},
}

// keyShapes takes the whole run of key characters: letters, digits or slashes that
// stand directly before a key start the match, and the key's own end must not stay.
var keyShapes = regexp.MustCompile(`(?:[a-zA-Z0-9+/]{42}|[a-zA-Z0-9_-]{42})[a-zA-Z0-9+/_-]*=?`)

// Redactor retains keyed fingerprints, never the registered values themselves.
// Use one instance for an export to keep replacement labels consistent.
type Redactor struct {
	mu               sync.Mutex
	key              [32]byte
	tokens           map[[32]byte]string
	matches          map[int]map[[32]byte]string
	includeEndpoints bool
}

func NewRedactor(includeEndpoints bool) (*Redactor, error) {
	r := &Redactor{tokens: make(map[[32]byte]string), matches: make(map[int]map[[32]byte]string), includeEndpoints: includeEndpoints}
	if _, err := rand.Read(r.key[:]); err != nil {
		return nil, errors.New("redactor initialisation failed")
	}
	return r, nil
}
func (r *Redactor) fingerprint(b []byte) [32]byte {
	h := hmac.New(sha256.New, r.key[:])
	h.Write(b)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}
func (r *Redactor) token(b []byte) string {
	h := r.fingerprint(b)
	if t, ok := r.tokens[h]; ok {
		return t
	}
	t := fmt.Sprintf("<secret:%d>", len(r.tokens)+1)
	r.tokens[h] = t
	return t
}

// Register adds private metadata or borrowed secret bytes, including 12-byte fragments.
func (r *Redactor) Register(value []byte) {
	if len(value) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	token := r.token(value)
	add := func(b []byte) {
		if r.matches[len(b)] == nil {
			r.matches[len(b)] = make(map[[32]byte]string)
		}
		r.matches[len(b)][r.fingerprint(b)] = token
	}
	add(value)
	if len(value) >= 12 {
		for i := 0; i+12 <= len(value); i++ {
			if utf8.RuneStart(value[i]) && (i+12 == len(value) || utf8.RuneStart(value[i+12])) {
				add(value[i : i+12])
			}
		}
	}
	// Swift also registers twelve-character windows of private metadata.
	if utf8.Valid(value) {
		var boundaries []int
		for i := range string(value) {
			boundaries = append(boundaries, i)
		}
		boundaries = append(boundaries, len(value))
		for i := 0; i+12 < len(boundaries); i++ {
			add(value[boundaries[i]:boundaries[i+12]])
		}
	}
}
func (r *Redactor) Redact(text string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	b := []byte(text)
	compact := make([]byte, 0, len(b))
	pos := make([]int, 0, len(b))
	for i, c := range b {
		if c != '\n' && c != '\r' {
			compact = append(compact, c)
			pos = append(pos, i)
		}
	}
	spans := []span{}
	for i := range compact {
		for n, candidates := range r.matches {
			if i+n <= len(compact) {
				if t, ok := candidates[r.fingerprint(compact[i:i+n])]; ok {
					spans = append(spans, span{pos[i], pos[i+n-1] + 1, t, true})
				}
			}
		}
	}
	for _, m := range keyShapes.FindAllIndex(compact, -1) {
		spans = append(spans, span{pos[m[0]], pos[m[1]-1] + 1, r.token(compact[m[0]:m[1]]), false})
	}
	for _, rule := range rules {
		if rule.address && r.includeEndpoints {
			continue
		}
		for _, m := range rule.re.FindAllStringSubmatchIndex(text, -1) {
			a, z := m[rule.group*2], m[rule.group*2+1]
			if a >= 0 && z > a {
				if r.includeEndpoints && rule.group == 1 {
					if _, err := netip.ParseAddr(text[a:z]); err == nil {
						continue
					}
					if _, err := netip.ParsePrefix(text[a:z]); err == nil {
						continue
					}
				}
				spans = append(spans, span{a, z, r.token(b[a:z]), false})
			}
		}
	}
	sort.SliceStable(spans, func(i, j int) bool { return spans[i].start < spans[j].start })
	merged := []span{}
	for _, s := range spans {
		if len(merged) > 0 && s.start <= merged[len(merged)-1].end {
			last := &merged[len(merged)-1]
			if s.end > last.end {
				last.end = s.end
			}
			if s.exact && !last.exact {
				last.token = s.token
				last.exact = true
			}
		} else {
			merged = append(merged, s)
		}
	}
	var out strings.Builder
	start := 0
	for _, s := range merged {
		out.WriteString(text[start:s.start])
		out.WriteString(s.token)
		start = s.end
	}
	out.WriteString(text[start:])
	return out.String()
}

// Register private values before appending them to a ring.
// Line contains only already-redacted data. Category must be a fixed, non-private label.
type Line struct {
	Date     time.Time `json:"date"`
	Category string    `json:"category"`
	Message  string    `json:"message"`
}

// MarshalJSON uses the Swift export's milliseconds-since-epoch representation.
func (l Line) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Date     int64  `json:"date"`
		Category string `json:"category"`
		Message  string `json:"message"`
	}{l.Date.UnixMilli(), l.Category, l.Message})
}

type Ring struct {
	mu       sync.Mutex
	redactor *Redactor
	lines    []Line
	bytes    int
	capacity int
}

func NewRing(redactor *Redactor, capacity int) *Ring {
	if redactor == nil || capacity <= 0 {
		panic("diagnostics: invalid ring configuration")
	}
	return &Ring{redactor: redactor, capacity: capacity}
}
func (r *Ring) Append(category, message string, date time.Time) {
	category = r.redactor.Redact(category)
	message = r.redactor.Redact(message)
	size := len(category) + len(message) + 1
	r.mu.Lock()
	defer r.mu.Unlock()
	if size > r.capacity {
		return
	}
	for len(r.lines) > 0 && r.bytes+size > r.capacity {
		r.bytes -= len(r.lines[0].Category) + len(r.lines[0].Message) + 1
		r.lines[0] = Line{}
		r.lines = r.lines[1:]
	}
	r.lines = append(r.lines, Line{date, category, message})
	r.bytes += size
}
func (r *Ring) Lines() []Line { r.mu.Lock(); defer r.mu.Unlock(); return append([]Line{}, r.lines...) }

type Kind string

const (
	SystemInfo       Kind = "systemInfo"
	ProfileSummaries Kind = "profileSummaries"
	PF               Kind = "pf"
	Routes           Kind = "routes"
	DNS              Kind = "dns"
	Provider         Kind = "provider"
)

type Section struct {
	Kind Kind
	Text string
}
type SectionSource interface{ DiagnosticsSections() ([]Section, error) }
type Archive struct {
	CreatedAt time.Time
	Archive   []byte
	Filename  string
}
type manifestEntry struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
}
type manifest struct {
	Version int             `json:"version"`
	Entries []manifestEntry `json:"entries"`
}

// Build filters neither ownership nor permissions; the daemon must do so before calling it.
func Build(redactor *Redactor, rings []*Ring, sources []SectionSource, at time.Time) (Archive, error) {
	if redactor == nil {
		return Archive{}, ErrEncoding
	}
	entries := map[string][]byte{}
	total := 0
	add := func(name string, data []byte) error {
		if len(data) > MaximumBytes-total {
			return ErrSizeLimit
		}
		total += len(data)
		entries[name] = data
		return nil
	}
	for i, r := range rings {
		if r == nil {
			return Archive{}, ErrEncoding
		}
		lines := r.Lines()
		for j := range lines {
			lines[j].Message = redactor.Redact(lines[j].Message)
			lines[j].Category = redactor.Redact(lines[j].Category)
		}
		data, err := json.Marshal(lines)
		if err != nil {
			return Archive{}, ErrEncoding
		}
		if err = add(fmt.Sprintf("logs/process-%d.json", i), data); err != nil {
			return Archive{}, err
		}
	}
	for i, source := range sources {
		if source == nil {
			return Archive{}, ErrSectionUnavailable
		}
		sections, err := source.DiagnosticsSections()
		if err != nil {
			return Archive{}, ErrSectionUnavailable
		}
		for j, s := range sections {
			switch s.Kind {
			case SystemInfo, ProfileSummaries, PF, Routes, DNS, Provider:
			default:
				return Archive{}, ErrEncoding
			}
			if err = add(fmt.Sprintf("sections/%d-%s-%d.txt", i, s.Kind, j), []byte(redactor.Redact(s.Text))); err != nil {
				return Archive{}, err
			}
		}
	}
	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	sort.Strings(names)
	m := manifest{Version: 1, Entries: []manifestEntry{}}
	for _, name := range names {
		sum := sha256.Sum256(entries[name])
		m.Entries = append(m.Entries, manifestEntry{name, hex.EncodeToString(sum[:])})
	}
	data, err := json.Marshal(m)
	if err != nil {
		return Archive{}, ErrEncoding
	}
	if err = add("manifest.json", data); err != nil {
		return Archive{}, err
	}
	names = append(names, "manifest.json")
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, name := range names {
		h := &zip.FileHeader{Name: name, Method: zip.Store, Modified: time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)}
		w, e := zw.CreateHeader(h)
		if e != nil {
			return Archive{}, ErrEncoding
		}
		if _, e = w.Write(entries[name]); e != nil {
			return Archive{}, ErrEncoding
		}
	}
	if zw.Close() != nil {
		return Archive{}, ErrEncoding
	}
	if buf.Len() > MaximumBytes {
		return Archive{}, ErrSizeLimit
	}
	return Archive{at, buf.Bytes(), "wgex-diagnostics-" + at.UTC().Format("2006-01-02") + ".zip"}, nil
}
