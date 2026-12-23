// SPDX-License-Identifier: MIT
package journal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/magrathean-uk/wgex/engine/wgexd/contract"
)

// publishThenFail models a rename that landed followed by a failed directory sync.
type publishThenFail struct {
	memory
	postFail map[string]int // writes remaining before a post-publication failure
}

func (p *publishThenFail) Write(ctx context.Context, k string, b []byte) error {
	if n, ok := p.postFail[k]; ok && n > 0 {
		p.postFail[k] = n - 1
		if n == 1 {
			p.data[k] = bytes.Clone(b)
			return errors.New("sync failed after rename")
		}
	}
	return p.memory.Write(ctx, k, b)
}

func newStore(t *testing.T) *publishThenFail {
	return &publishThenFail{memory: memory{data: map[string][]byte{"journal.json": fixture(t, "swift-checkpoint.json")}}, postFail: map[string]int{}}
}
func setKey(k, v string) func(Document) error {
	return func(d Document) error { d[k] = json.RawMessage(v); return nil }
}
func hasKey(j *Journal, k, v string) bool { return string(j.Snapshot().Document[k]) == v }

func TestPostPublicationLogFailureNeverLosesAcknowledgedWrites(t *testing.T) {
	ctx := context.Background()
	fs := newStore(t)
	j, e := Open(ctx, fs, nil)
	if e != nil {
		t.Fatal(e)
	}
	fs.postFail["journal.log"] = 1
	if e = j.Mutate(ctx, nil, setKey("a", `"1"`)); e == nil {
		t.Fatal("expected failure")
	}
	if e = j.Mutate(ctx, nil, setKey("b", `"2"`)); e != nil {
		t.Fatal(e)
	}
	// Disk had A published; the adopted state must include it, and B follows A.
	for _, reopened := range []*Journal{j, mustOpen(t, fs)} {
		if !hasKey(reopened, "b", `"2"`) || !hasKey(reopened, "a", `"1"`) || reopened.Snapshot().Sequence != 7 {
			t.Fatalf("lost write: %v seq %d", reopened.Snapshot().Document, reopened.Snapshot().Sequence)
		}
	}
}
func mustOpen(t *testing.T, fs *publishThenFail) *Journal {
	t.Helper()
	j, e := Open(context.Background(), fs, nil)
	if e != nil {
		t.Fatal(e)
	}
	return j
}

// countingStore counts the writes that reached the disk and were reported as durable.
type countingStore struct {
	*publishThenFail
	durable int
}

func (c *countingStore) Write(ctx context.Context, k string, b []byte) error {
	e := c.publishThenFail.Write(ctx, k, b)
	if e == nil {
		c.durable++
	}
	return e
}

func TestRepeatedChangeAfterFailedSyncIsWrittenAgain(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct{ file, key, value string }{{"journal.log", "a", `"1"`}, {"journal.json", "generation", `4`}} {
		fs := &countingStore{publishThenFail: newStore(t)}
		j, e := Open(ctx, fs, nil)
		if e != nil {
			t.Fatal(e)
		}
		fs.postFail[tc.file] = 1
		if e = j.Mutate(ctx, nil, setKey(tc.key, tc.value)); e == nil {
			t.Fatal("expected failure")
		}
		// A second failed sync must not be acknowledged either.
		fs.durable, fs.postFail["journal.json"] = 0, 1
		if e = j.Mutate(ctx, nil, setKey(tc.key, tc.value)); !errors.Is(e, ErrUncertain) {
			t.Fatalf("%s: acknowledged without a durable write: %v", tc.file, e)
		}
		if e = j.Mutate(ctx, nil, setKey(tc.key, tc.value)); e != nil {
			t.Fatal(e)
		}
		if fs.durable == 0 {
			t.Fatalf("%s: acknowledged without a write", tc.file)
		}
		if r := mustOpen(t, fs.publishThenFail); !hasKey(r, tc.key, tc.value) {
			t.Fatal(r.Snapshot().Document)
		}
	}
}

func TestPostPublicationCheckpointFailure(t *testing.T) {
	ctx := context.Background()
	fs := newStore(t)
	j := mustOpen(t, fs)
	fs.postFail["journal.json"] = 1
	gen := contract.Generation(3)
	if e := j.Mutate(ctx, &gen, setKey("generation", `4`)); e == nil {
		t.Fatal("expected failure")
	}
	// The generation bump was published. A mutation against the old generation is stale.
	if e := j.Mutate(ctx, &gen, setKey("x", `"1"`)); !errors.Is(e, ErrStaleGeneration) {
		t.Fatal(e)
	}
	g4 := contract.Generation(4)
	if e := j.Mutate(ctx, &g4, setKey("x", `"1"`)); e != nil {
		t.Fatal(e)
	}
	r := mustOpen(t, fs)
	if !hasKey(r, "x", `"1"`) || !hasKey(r, "generation", `4`) {
		t.Fatal(r.Snapshot().Document)
	}
}

func TestMutationRefusedWhileRecoveryImpossible(t *testing.T) {
	ctx := context.Background()
	fs := newStore(t)
	j := mustOpen(t, fs)
	fs.postFail["journal.log"] = 1
	_ = j.Mutate(ctx, nil, setKey("a", `"1"`))
	// Corrupt the log so recovery fails: further mutations must be refused, not acknowledged.
	fs.data["journal.log"] = append(fs.data["journal.log"], bytes.Repeat([]byte{1}, 40)...)
	if e := j.Mutate(ctx, nil, setKey("b", `"2"`)); !errors.Is(e, ErrUncertain) {
		t.Fatal(e)
	}
	if e := j.Mutate(ctx, nil, setKey("b", `"2"`)); !errors.Is(e, ErrUncertain) {
		t.Fatal(e)
	}
	// Repair the log (torn tail), and the journal recovers.
	fs.data["journal.log"] = fs.data["journal.log"][:len(fs.data["journal.log"])-40]
	if e := j.Mutate(ctx, nil, setKey("b", `"2"`)); e != nil {
		t.Fatal(e)
	}
	if r := mustOpen(t, fs); !hasKey(r, "a", `"1"`) || !hasKey(r, "b", `"2"`) {
		t.Fatal(r.Snapshot().Document)
	}
}

func TestRepeatedFailuresAndCleanup(t *testing.T) {
	ctx := context.Background()
	fs := newStore(t)
	j := mustOpen(t, fs)
	for i, k := range []string{"a", "b", "c", "d"} {
		if i%2 == 0 {
			fs.postFail["journal.log"] = 1
			if e := j.Mutate(ctx, nil, setKey(k, `"v"`)); e == nil {
				t.Fatal("expected failure")
			}
		} else if e := j.Mutate(ctx, nil, setKey(k, `"v"`)); e != nil {
			t.Fatal(e)
		}
	}
	// Repeated reopen truncates a torn tail only once and never moves the sequence.
	fs.data["journal.log"] = append(fs.data["journal.log"], 9, 9, 9)
	for i := 0; i < 3; i++ {
		r := mustOpen(t, fs)
		if r.Snapshot().Sequence != 9 || !hasKey(r, "c", `"v"`) || !hasKey(r, "a", `"v"`) {
			t.Fatal(r.Snapshot().Sequence, r.Snapshot().Document)
		}
	}
}

func TestStaleLogAfterCheckpointAndLegacyMigrationFailure(t *testing.T) {
	ctx := context.Background()
	fs := newStore(t)
	j := mustOpen(t, fs)
	if e := j.Mutate(ctx, nil, setKey("a", `"1"`)); e != nil {
		t.Fatal(e)
	}
	stale := bytes.Clone(fs.data["journal.log"])
	g := contract.Generation(3)
	if e := j.Mutate(ctx, &g, setKey("generation", `4`)); e != nil {
		t.Fatal(e)
	}
	fs.data["journal.log"] = stale // log clear never landed
	r := mustOpen(t, fs)
	if r.Snapshot().Sequence != 7 || !hasKey(r, "generation", `4`) {
		t.Fatal(r.Snapshot().Sequence)
	}
	g4 := contract.Generation(4)
	if e := r.Mutate(ctx, &g4, setKey("b", `"2"`)); e != nil {
		t.Fatal(e)
	}
	if r2 := mustOpen(t, fs); !hasKey(r2, "b", `"2"`) || !hasKey(r2, "a", `"1"`) {
		t.Fatal(r2.Snapshot().Document)
	}

	// Legacy migration whose checkpoint write is ambiguous: Open reports it, and reopening succeeds.
	var old Object
	_ = json.Unmarshal(fixture(t, "swift-checkpoint.json"), &old)
	delete(old, "journalSequence")
	old["schemaVersion"] = json.RawMessage(`1`)
	raw, _ := json.Marshal(old)
	lf := &publishThenFail{memory: memory{data: map[string][]byte{"journal.json": raw}}, postFail: map[string]int{"journal.json": 1}}
	if _, e := Open(ctx, lf, nil); e == nil {
		t.Fatal("expected failure")
	}
	if v, _ := uintField(mustOpen(t, lf).Snapshot().Document, "schemaVersion"); v != 2 {
		t.Fatal(v)
	}
}

// Go-written, synthetic fixtures for the Swift-side cross-read. Regenerate with
// WGEX_UPDATE_FIXTURES=1.
func TestGoWrittenFixtures(t *testing.T) {
	ctx := context.Background()
	if os.Getenv("WGEX_UPDATE_FIXTURES") == "1" {
		fs := newStore(t)
		j := mustOpen(t, fs)
		g := contract.Generation(3)
		_ = j.Mutate(ctx, &g, setKey("pfToken", `"synthetic"`))
		_ = j.Mutate(ctx, &g, setKey("note", `"synthetic-two"`))
		_ = os.WriteFile("testdata/go-checkpoint.json", append(fs.data["journal.json"], '\n'), 0o644)
		_ = os.WriteFile("testdata/go-journal.bin", fs.data["journal.log"], 0o644)
		final := j.Snapshot()
		enc, _ := EncodeCheckpoint(final)
		_ = os.WriteFile("testdata/go-expected.json", append(enc, '\n'), 0o644)
	}
	cp, e := os.ReadFile("testdata/go-checkpoint.json")
	if e != nil {
		t.Fatal(e)
	}
	log, e := os.ReadFile("testdata/go-journal.bin")
	if e != nil {
		t.Fatal(e)
	}
	want, e := os.ReadFile("testdata/go-expected.json")
	if e != nil {
		t.Fatal(e)
	}
	c, e := DecodeCheckpoint(bytes.TrimSpace(cp))
	if e != nil || c.Sequence != 5 {
		t.Fatal(e, c.Sequence)
	}
	s, e := Replay(log, c)
	if e != nil || s.Sequence != 7 || s.LogBytes != len(log) {
		t.Fatal(e, s.Sequence)
	}
	wc, e := DecodeCheckpoint(bytes.TrimSpace(want))
	if e != nil || wc.Sequence != s.Sequence {
		t.Fatal(e)
	}
	for k, v := range wc.Document {
		if !jsonEqual(v, s.Document[k]) {
			t.Fatalf("field %s differs", k)
		}
	}
	if len(wc.Document) != len(s.Document) {
		t.Fatal("field set differs")
	}
	// Torn tails of the Go-written log recover to the last whole frame.
	for i := 1; i < 36; i++ {
		if ts, e := Replay(log[:len(log)-i], c); e != nil || ts.Sequence != 6 {
			t.Fatalf("torn %d: %v", i, e)
		}
	}
}

// Swift-written, synthetic fixtures (generation bumps, trial and cutover removal, uninstall marker, plain deltas),
// produced by JournalFixtureTests in WGEXDaemonCoreTests with WGEX_UPDATE_FIXTURES=1. They are named swift-written-*
// because swift-checkpoint.json and swift-delta.json are the hand-made inputs of TestMacStateFixtures.
func TestSwiftWrittenFixtures(t *testing.T) {
	read := func(name string) []byte {
		b, e := os.ReadFile("testdata/" + name)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	log := read("swift-written-journal.bin")
	c, e := DecodeCheckpoint(bytes.TrimSpace(read("swift-written-checkpoint.json")))
	if e != nil || len(log) == 0 {
		t.Fatal(e, len(log))
	}
	s, e := Replay(log, c)
	if e != nil || s.LogBytes != len(log) {
		t.Fatal(e, s.LogBytes, len(log))
	}
	wc, e := DecodeCheckpoint(bytes.TrimSpace(read("swift-written-expected.json")))
	if e != nil || wc.Sequence != s.Sequence || s.Sequence <= c.Sequence {
		t.Fatal(e, wc.Sequence, s.Sequence, c.Sequence)
	}
	for k, v := range wc.Document {
		if !jsonEqual(v, s.Document[k]) {
			t.Fatalf("field %s differs: %s vs %s", k, v, s.Document[k])
		}
	}
	if len(wc.Document) != len(s.Document) {
		t.Fatal("field set differs")
	}
	if len(s.Document["uninstall"]) == 0 {
		t.Fatal("uninstall marker lost")
	}
	// The Go journal opens the Swift files and keeps writing on top of them.
	fs := &publishThenFail{memory: memory{data: map[string][]byte{"journal.json": bytes.TrimSpace(read("swift-written-checkpoint.json")), "journal.log": log}}, postFail: map[string]int{}}
	j := mustOpen(t, fs)
	if j.Snapshot().Sequence != wc.Sequence {
		t.Fatal(j.Snapshot().Sequence)
	}
	if e := j.Mutate(context.Background(), nil, setKey("note", `"go"`)); e != nil || !hasKey(j, "note", `"go"`) {
		t.Fatal(e)
	}
	for i := 1; i < 36; i++ {
		if ts, e := Replay(log[:len(log)-i], c); e != nil || ts.Sequence != s.Sequence-1 {
			t.Fatalf("torn %d: %v", i, e)
		}
	}
}
