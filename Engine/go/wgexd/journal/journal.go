// SPDX-License-Identifier: MIT
// Package journal implements the Swift daemon's checkpoint and delta wire format.
// The state adapter is responsible for atomic, durable replacement of each file.
package journal

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"sync"

	"github.com/magrathean-uk/wgex/engine/wgexd/contract"
	"github.com/magrathean-uk/wgex/engine/wgexd/ports"
)

var ErrInvalid = errors.New("invalid journal")
var ErrStaleGeneration = errors.New("stale generation")
var ErrUncertain = errors.New("journal state uncertain after failed write; recovery required")
var ErrExhausted = errors.New("journal counter exhausted")

const maxBody = 8*1024*1024 - 36

type Object map[string]json.RawMessage
type Document = Object

type Checkpoint struct {
	Document Document
	Sequence uint64
}
type State struct {
	Checkpoint
	LogBytes int
}

func clone(o Object) Object {
	n := Object{}
	for k, v := range o {
		n[k] = bytes.Clone(v)
	}
	return n
}
func parse(data []byte, out any) error {
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	return nil
}
func uintField(o Object, key string) (uint64, error) {
	var v uint64
	b, ok := o[key]
	if !ok || parse(b, &v) != nil {
		return 0, ErrInvalid
	}
	return v, nil
}
func validate(d Document) error {
	v, e := uintField(d, "schemaVersion")
	if e != nil || (v != 1 && v != 2) {
		return ErrInvalid
	}
	if _, e = uintField(d, "generation"); e != nil {
		return e
	}
	for _, k := range []string{"entries", "resources", "pendingSecretDeletions"} {
		var a []json.RawMessage
		if b, ok := d[k]; !ok || parse(b, &a) != nil || a == nil {
			return ErrInvalid
		}
	}
	for _, k := range []string{"settings", "pfPolicy", "lastGoodAddresses"} {
		var x Object
		if b, ok := d[k]; !ok || parse(b, &x) != nil || x == nil {
			return ErrInvalid
		}
	}
	return nil
}
func DecodeCheckpoint(data []byte) (Checkpoint, error) {
	var d Object
	if err := parse(data, &d); err != nil || d == nil {
		return Checkpoint{}, ErrInvalid
	}
	var seq uint64
	if b, ok := d["journalSequence"]; ok {
		if err := parse(b, &seq); err != nil {
			return Checkpoint{}, err
		}
	}
	delete(d, "journalSequence")
	if err := validate(d); err != nil {
		return Checkpoint{}, err
	}
	return Checkpoint{d, seq}, nil
}
func EncodeCheckpoint(c Checkpoint) ([]byte, error) {
	if err := validate(c.Document); err != nil {
		return nil, err
	}
	d := clone(c.Document)
	d["journalSequence"], _ = json.Marshal(c.Sequence)
	return json.Marshal(d)
}

type delta struct {
	Sequence       uint64            `json:"sequence"`
	Durable        *bool             `json:"durable,omitempty"`
	Entries        []json.RawMessage `json:"entries,omitempty"`
	ReplaceEntries bool              `json:"replaceEntries,omitempty"`
	Set            Object            `json:"set,omitempty"`
	Removed        []string          `json:"removed,omitempty"`
	Resources      *[]resourceEdit   `json:"resources,omitempty"`
}
type resourceEdit struct {
	Generation uint64   `json:"generation"`
	Set        Object   `json:"set"`
	Removed    []string `json:"removed"`
}

func object(raw json.RawMessage) (Object, error) {
	var o Object
	if parse(raw, &o) != nil || o == nil {
		return nil, ErrInvalid
	}
	return o, nil
}
func array(raw json.RawMessage) ([]json.RawMessage, error) {
	var a []json.RawMessage
	if parse(raw, &a) != nil || a == nil {
		return nil, ErrInvalid
	}
	return a, nil
}
func changes(old, next Object) (Object, []string) {
	set := Object{}
	var removed []string
	for k, v := range next {
		if !jsonEqual(v, old[k]) {
			set[k] = v
		}
	}
	for k := range old {
		if _, ok := next[k]; !ok {
			removed = append(removed, k)
		}
	}
	return set, removed
}
func jsonEqual(a, b []byte) bool {
	if len(a) == 0 || len(b) == 0 {
		return len(a) == len(b)
	}
	var x, y any
	dx := json.NewDecoder(bytes.NewReader(a))
	dx.UseNumber()
	dy := json.NewDecoder(bytes.NewReader(b))
	dy.UseNumber()
	return dx.Decode(&x) == nil && dy.Decode(&y) == nil && reflect.DeepEqual(x, y)
}
func resourceDefaults(g uint64) Object {
	b, _ := json.Marshal(g)
	return Object{"generation": b, "attemptedSteps": json.RawMessage(`[]`), "addresses": json.RawMessage(`[]`), "routeFlags": json.RawMessage(`16384`), "routes": json.RawMessage(`[]`)}
}
func resources(raw json.RawMessage) ([]Object, error) {
	a, e := array(raw)
	if e != nil {
		return nil, e
	}
	out := make([]Object, 0, len(a))
	for _, v := range a {
		o, e := object(v)
		if e != nil {
			return nil, e
		}
		if _, e = uintField(o, "generation"); e != nil {
			return nil, e
		}
		out = append(out, o)
	}
	return out, nil
}
func EncodeRecord(previous, next Document, sequence uint64, durable bool) ([]byte, error) {
	if err := validate(previous); err != nil {
		return nil, err
	}
	if err := validate(next); err != nil {
		return nil, err
	}
	if sequence == 0 {
		return nil, ErrInvalid
	}
	old, newd := clone(previous), clone(next)
	r := delta{Sequence: sequence, Durable: &durable}
	a, e := array(old["entries"])
	if e != nil {
		return nil, e
	}
	b, e := array(newd["entries"])
	if e != nil {
		return nil, e
	}
	if !jsonEqual(old["entries"], newd["entries"]) {
		prefix := len(a) <= len(b)
		if prefix {
			for i := range a {
				if !jsonEqual(a[i], b[i]) {
					prefix = false
					break
				}
			}
		}
		if prefix {
			r.Entries = b[len(a):]
		} else {
			r.Entries = b
			r.ReplaceEntries = true
		}
		if r.Entries == nil {
			r.Entries = []json.RawMessage{}
		}
	}
	delete(old, "entries")
	delete(newd, "entries")
	if !jsonEqual(old["resources"], newd["resources"]) {
		before, e := resources(old["resources"])
		if e != nil {
			return nil, e
		}
		after, e := resources(newd["resources"])
		if e != nil {
			return nil, e
		}
		edits := []resourceEdit{}
		for _, n := range after {
			g, _ := uintField(n, "generation")
			prev := Object{}
			for _, p := range before {
				pg, _ := uintField(p, "generation")
				if pg == g {
					prev = p
					break
				}
			}
			set, removed := changes(prev, n)
			if removed == nil {
				removed = []string{}
			}
			edits = append(edits, resourceEdit{g, set, removed})
		}
		r.Resources = &edits
	}
	delete(old, "resources")
	delete(newd, "resources")
	r.Set, r.Removed = changes(old, newd)
	body, e := json.Marshal(r)
	if e != nil {
		return nil, e
	}
	if len(body) > maxBody {
		return nil, ErrInvalid
	}
	frame := make([]byte, 4, 4+len(body)+32)
	length := uint32(len(body))
	if !durable {
		length |= 1 << 31
	}
	binary.LittleEndian.PutUint32(frame, length)
	frame = append(frame, body...)
	sum := sha256.Sum256(body)
	return append(frame, sum[:]...), nil
}
func apply(d Document, r delta) (Document, error) {
	n := clone(d)
	for _, k := range r.Removed {
		delete(n, k)
	}
	for k, v := range r.Set {
		n[k] = v
	}
	entries, e := array(d["entries"])
	if e != nil {
		return nil, e
	}
	if r.ReplaceEntries {
		entries = []json.RawMessage{}
	}
	entries = append(entries, r.Entries...)
	n["entries"], _ = json.Marshal(entries)
	if r.Resources != nil {
		old, e := resources(n["resources"])
		if e != nil {
			return nil, e
		}
		out := []Object{}
		for _, edit := range *r.Resources {
			if edit.Set == nil {
				return nil, ErrInvalid
			}
			o := resourceDefaults(edit.Generation)
			for _, p := range old {
				g, _ := uintField(p, "generation")
				if g == edit.Generation {
					o = clone(p)
					break
				}
			}
			for _, k := range edit.Removed {
				delete(o, k)
			}
			for k, v := range edit.Set {
				o[k] = v
			}
			if _, e := uintField(o, "generation"); e != nil {
				return nil, e
			}
			out = append(out, o)
		}
		n["resources"], _ = json.Marshal(out)
	}
	if e := validate(n); e != nil {
		return nil, e
	}
	return compact(n)
}
func compact(d Document) (Document, error) {
	g, e := uintField(d, "generation")
	if e != nil {
		return nil, e
	}
	entries, e := array(d["entries"])
	if e != nil {
		return nil, e
	}
	seen := map[string]bool{}
	keep := make([]json.RawMessage, 0, len(entries))
	for i := len(entries) - 1; i >= 0; i-- {
		o, e := object(entries[i])
		if e != nil {
			return nil, e
		}
		eg, e := uintField(o, "generation")
		if e != nil {
			return nil, e
		}
		if eg != g && (g == 0 || eg != g-1) {
			continue
		}
		canonical, e := json.Marshal(o)
		if e != nil {
			return nil, e
		}
		if !seen[string(canonical)] {
			seen[string(canonical)] = true
			keep = append(keep, entries[i])
		}
	}
	for i, j := 0, len(keep)-1; i < j; i, j = i+1, j-1 {
		keep[i], keep[j] = keep[j], keep[i]
	}
	d["entries"], _ = json.Marshal(keep)
	return d, nil
}
func Replay(log []byte, c Checkpoint) (State, error) {
	if e := validate(c.Document); e != nil {
		return State{}, e
	}
	s := State{Checkpoint: Checkpoint{clone(c.Document), c.Sequence}}
	var last uint64
	off := 0
	for off+4 <= len(log) {
		length := binary.LittleEndian.Uint32(log[off:])
		size := int(length & 0x7fffffff)
		bookkeeping := length>>31 != 0
		if size == 0 && len(bytes.Trim(log[off:], "\x00")) == 0 {
			break
		}
		if size == 0 || size > maxBody {
			return State{}, ErrInvalid
		}
		end := off + size + 36
		if end > len(log) {
			break
		}
		body := log[off+4 : off+4+size]
		sum := sha256.Sum256(body)
		if !bytes.Equal(sum[:], log[off+4+size:end]) {
			if end == len(log) && bookkeeping {
				break
			}
			return State{}, ErrInvalid
		}
		var r delta
		if parse(body, &r) != nil || (bookkeeping && r.Durable != nil && *r.Durable) || r.Sequence <= last {
			return State{}, ErrInvalid
		}
		last = r.Sequence
		if r.Sequence > s.Sequence {
			if s.Sequence == math.MaxUint64 || r.Sequence != s.Sequence+1 {
				return State{}, ErrInvalid
			}
			d, e := apply(s.Document, r)
			if e != nil {
				return State{}, e
			}
			s.Document = d
			s.Sequence = r.Sequence
		}
		off = end
	}
	s.LogBytes = off
	return s, nil
}

// Journal serialises transactions. State.Write must replace files atomically and durably;
// a failed write must not expose a partial replacement. One process owns the journal.
type Journal struct {
	mu    sync.Mutex
	fs    ports.State
	state State
	log   []byte
	// uncertain is set after a failed write that may nevertheless have been
	// published. Mutations first re-read and adopt the persisted state, and are
	// refused if that fails, so an acknowledged change is never one replay skips.
	uncertain bool
}

// load reads and replays the persisted checkpoint and log. A nil checkpoint
// yields found=false and the caller-supplied initial document.
func load(ctx context.Context, fs ports.State, initial Document) (s State, log []byte, found bool, e error) {
	cp, e := fs.Read(ctx, "journal.json")
	if e != nil {
		return State{}, nil, false, e
	}
	var c Checkpoint
	if cp == nil {
		c = Checkpoint{clone(initial), 0}
		if e = validate(c.Document); e != nil {
			return State{}, nil, false, e
		}
	} else {
		c, e = DecodeCheckpoint(cp)
		if e != nil {
			return State{}, nil, false, e
		}
	}
	log, e = fs.Read(ctx, "journal.log")
	if e != nil {
		return State{}, nil, false, e
	}
	s, e = Replay(log, c)
	if e != nil {
		return State{}, nil, false, e
	}
	return s, log, cp != nil, nil
}
func Open(ctx context.Context, fs ports.State, initial Document) (*Journal, error) {
	s, log, found, e := load(ctx, fs, initial)
	if e != nil {
		return nil, e
	}
	if s.LogBytes < len(log) {
		log = bytes.Clone(log[:s.LogBytes])
		if e = fs.Write(ctx, "journal.log", log); e != nil {
			return nil, e
		}
	}
	j := &Journal{fs: fs, state: s, log: bytes.Clone(log)}
	v, _ := uintField(s.Document, "schemaVersion")
	if !found || v == 1 {
		j.state.Document["schemaVersion"] = json.RawMessage(`2`)
		if e = j.checkpoint(ctx, j.state.Checkpoint); e != nil {
			return nil, e
		}
	}
	return j, nil
}

// recover re-reads the persisted state and adopts it. It is used after a write
// whose outcome is ambiguous (the replacement may have been published even
// though the call failed), so memory never runs ahead of or behind the files.
// The adopted state is written again before it counts: a caller that repeats the
// same change gets success without a write, so this one must have been synced.
func (j *Journal) recover(ctx context.Context) error {
	s, log, found, e := load(ctx, j.fs, nil)
	if e != nil {
		return e
	}
	if !found {
		return ErrInvalid
	}
	j.state = s
	j.log = bytes.Clone(log[:s.LogBytes])
	if e = j.checkpoint(ctx, s.Checkpoint); e != nil {
		return e
	}
	j.uncertain = false
	return nil
}
func (j *Journal) checkpoint(ctx context.Context, c Checkpoint) error {
	data, e := EncodeCheckpoint(c)
	if e != nil {
		return e
	}
	if e = j.fs.Write(ctx, "journal.json", data); e != nil {
		j.uncertain = true
		return e
	} // A failed log clear is safe: its sequence is covered by the checkpoint.
	if e = j.fs.Write(ctx, "journal.log", []byte{}); e == nil {
		j.log = nil
		j.state.LogBytes = 0
	}
	return nil
}
func (j *Journal) Snapshot() Checkpoint {
	j.mu.Lock()
	defer j.mu.Unlock()
	return Checkpoint{clone(j.state.Document), j.state.Sequence}
}
func (j *Journal) Mutate(ctx context.Context, expected *contract.Generation, fn func(Document) error) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.uncertain {
		if e := j.recover(ctx); e != nil {
			return fmt.Errorf("%w: %v", ErrUncertain, e)
		}
	}
	old := j.state.Document
	g, e := uintField(old, "generation")
	if e != nil {
		return e
	}
	if expected != nil && uint64(*expected) != g {
		return ErrStaleGeneration
	}
	n := clone(old)
	if e = fn(n); e != nil {
		return e
	}
	if e = validate(n); e != nil {
		return e
	}
	v, _ := uintField(n, "schemaVersion")
	if v != 2 {
		return ErrInvalid
	}
	n, e = compact(n)
	if e != nil {
		return e
	}
	if reflect.DeepEqual(old, n) {
		return nil
	}
	if j.state.Sequence == math.MaxUint64 {
		return ErrExhausted
	}
	seq := j.state.Sequence + 1
	ng, _ := uintField(n, "generation")
	if ng != g && (g == math.MaxUint64 || ng != g+1) {
		return ErrStaleGeneration
	}
	checkpoint := ng != g || !jsonEqual(old["cutover"], n["cutover"]) || !jsonEqual(old["uninstall"], n["uninstall"]) || (len(old["cleanShutdownAt"]) == 0 && len(n["cleanShutdownAt"]) != 0)
	next := Checkpoint{n, seq}
	if checkpoint {
		if e = j.checkpoint(ctx, next); e != nil {
			return e
		}
	} else {
		frame, e := EncodeRecord(old, n, seq, true)
		if e != nil {
			return e
		}
		if len(j.log)+len(frame) > 8*1024*1024 {
			if e = j.checkpoint(ctx, j.state.Checkpoint); e != nil {
				return e
			}
			if len(j.log)+len(frame) > 8*1024*1024 {
				return ErrInvalid
			}
		}
		log := append(bytes.Clone(j.log), frame...)
		if e = j.fs.Write(ctx, "journal.log", log); e != nil {
			j.uncertain = true
			return e
		}
		j.log = log
	}
	j.state.Checkpoint = next
	j.state.LogBytes = len(j.log)
	return nil
}
