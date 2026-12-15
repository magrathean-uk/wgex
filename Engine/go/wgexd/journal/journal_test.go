// SPDX-License-Identifier: MIT
package journal

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/magrathean-uk/wgex/engine/wgexd/contract"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, e := os.ReadFile("testdata/" + name)
	if e != nil || len(b) == 0 {
		t.Fatalf("fixture %s: %v", name, e)
	}
	return bytes.TrimSpace(b)
}
func frame(body []byte, bookkeeping bool) []byte {
	out := make([]byte, 4)
	size := uint32(len(body))
	if bookkeeping {
		size |= 1 << 31
	}
	binary.LittleEndian.PutUint32(out, size)
	out = append(out, body...)
	sum := sha256.Sum256(body)
	return append(out, sum[:]...)
}
func TestMacStateFixtures(t *testing.T) {
	c, e := DecodeCheckpoint(fixture(t, "swift-checkpoint.json"))
	if e != nil {
		t.Fatal(e)
	}
	log := frame(fixture(t, "swift-delta.json"), false)
	got, e := Replay(log, c)
	if e != nil {
		t.Fatal(e)
	}
	if got.Sequence != 6 || got.LogBytes != len(log) {
		t.Fatal(got)
	}
	rr, e := resources(got.Document["resources"])
	if e != nil || string(rr[0]["dnsKey"]) != `"synthetic-next"` || len(rr[0]["routes"]) == 0 {
		t.Fatal(rr, e)
	}
	if !jsonEqual(got.Document["pendingTeardown"], c.Document["pendingTeardown"]) {
		t.Fatal("lost teardown")
	}
	generated, e := EncodeRecord(c.Document, got.Document, 6, true)
	if e != nil {
		t.Fatal(e)
	}
	back, e := Replay(generated, c)
	if e != nil || !jsonEqual(back.Document["resources"], got.Document["resources"]) || !jsonEqual(back.Document["entries"], got.Document["entries"]) {
		t.Fatal(back, e)
	}
	checkpoint, e := EncodeCheckpoint(back.Checkpoint)
	if e != nil {
		t.Fatal(e)
	}
	reread, e := DecodeCheckpoint(checkpoint)
	if e != nil || reread.Sequence != 6 || !jsonEqual(reread.Document["pendingTeardown"], c.Document["pendingTeardown"]) {
		t.Fatal(e)
	}
}
func TestTornAndCorrupt(t *testing.T) {
	c, e := DecodeCheckpoint(fixture(t, "swift-checkpoint.json"))
	if e != nil {
		t.Fatal(e)
	}
	f := frame(fixture(t, "swift-delta.json"), false)
	for i := 0; i < len(f); i++ {
		s, e := Replay(f[:i], c)
		if e != nil || s.Sequence != 5 || s.LogBytes != 0 {
			t.Fatalf("torn %d: %v", i, e)
		}
	}
	bad := bytes.Clone(f)
	bad[len(bad)-1] ^= 1
	if _, e = Replay(bad, c); !errors.Is(e, ErrInvalid) {
		t.Fatal(e)
	}
	binary.LittleEndian.PutUint32(bad, binary.LittleEndian.Uint32(bad)|1<<31)
	if s, e := Replay(bad, c); e != nil || s.LogBytes != 0 {
		t.Fatal(e)
	}
	if _, e = Replay(append(bad, 1), c); !errors.Is(e, ErrInvalid) {
		t.Fatal(e)
	}
	if _, e = Replay(append(f, f...), c); !errors.Is(e, ErrInvalid) {
		t.Fatal(e)
	}
}

type memory struct {
	data map[string][]byte
	fail string
}

func (m *memory) Read(_ context.Context, k string) ([]byte, error) {
	return bytes.Clone(m.data[k]), nil
}
func (m *memory) Write(_ context.Context, k string, b []byte) error {
	if m.fail == k {
		return errors.New("injected")
	}
	m.data[k] = bytes.Clone(b)
	return nil
}
func (m *memory) Delete(context.Context, string) error { return nil }
func (m *memory) GetSecret(context.Context, contract.OwnerID, string) ([]byte, error) {
	panic("unused")
}
func (m *memory) PutSecret(context.Context, contract.OwnerID, string, []byte) error { panic("unused") }
func (m *memory) DeleteSecret(context.Context, contract.OwnerID, string) error      { panic("unused") }
func TestTransactionsAndRecovery(t *testing.T) {
	ctx := context.Background()
	fs := &memory{data: map[string][]byte{"journal.json": fixture(t, "swift-checkpoint.json")}}
	j, e := Open(ctx, fs, nil)
	if e != nil {
		t.Fatal(e)
	}
	stale := contract.Generation(2)
	if e = j.Mutate(ctx, &stale, func(Document) error { t.Fatal("stale callback"); return nil }); !errors.Is(e, ErrStaleGeneration) {
		t.Fatal(e)
	}
	gen := contract.Generation(3)
	if e = j.Mutate(ctx, &gen, func(d Document) error { d["pfToken"] = json.RawMessage(`"synthetic"`); return nil }); e != nil {
		t.Fatal(e)
	}
	fs.data["journal.log"] = append(fs.data["journal.log"], 1, 2)
	j, e = Open(ctx, fs, nil)
	if e != nil || j.Snapshot().Sequence != 6 {
		t.Fatal(e)
	}
	fs.fail = "journal.json"
	if e = j.Mutate(ctx, &gen, func(d Document) error { d["generation"] = json.RawMessage(`4`); return nil }); e == nil || j.Snapshot().Sequence != 6 {
		t.Fatal(e)
	}
	fs.fail = "journal.log"
	if e = j.Mutate(ctx, &gen, func(d Document) error { d["generation"] = json.RawMessage(`4`); return nil }); e != nil {
		t.Fatal(e)
	}
	fs.fail = ""
	j, e = Open(ctx, fs, nil)
	if e != nil || j.Snapshot().Sequence != 7 {
		t.Fatal(e)
	}
}

func TestLegacyCheckpointAndSequenceFence(t *testing.T) {
	var old Object
	if e := json.Unmarshal(fixture(t, "swift-checkpoint.json"), &old); e != nil {
		t.Fatal(e)
	}
	delete(old, "journalSequence")
	old["schemaVersion"] = json.RawMessage(`1`)
	raw, e := json.Marshal(old)
	if e != nil {
		t.Fatal(e)
	}
	c, e := DecodeCheckpoint(raw)
	if e != nil || c.Sequence != 0 {
		t.Fatal(e)
	}
	fs := &memory{data: map[string][]byte{"journal.json": raw}}
	j, e := Open(context.Background(), fs, nil)
	if e != nil {
		t.Fatal(e)
	}
	if v, _ := uintField(j.Snapshot().Document, "schemaVersion"); v != 2 {
		t.Fatal(v)
	}
	c, e = DecodeCheckpoint(fixture(t, "swift-checkpoint.json"))
	if e != nil {
		t.Fatal(e)
	}
	body := bytes.Replace(fixture(t, "swift-delta.json"), []byte(`"sequence":6`), []byte(`"sequence":7`), 1)
	if _, e = Replay(frame(body, false), c); !errors.Is(e, ErrInvalid) {
		t.Fatal(e)
	}
	// A checkpoint already covering an old frame may coexist with its untruncated log.
	c.Sequence = 6
	if s, e := Replay(frame(fixture(t, "swift-delta.json"), false), c); e != nil || s.Sequence != 6 {
		t.Fatal(e)
	}
}
