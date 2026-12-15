// SPDX-License-Identifier: MIT
package contract

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRequestPreservesOptionalFences(t *testing.T) {
	g := Generation(0)
	b := false
	in := Request{ProtocolVersion: ProtocolVersion, RequestID: "synthetic", Operation: Stop, ExpectedGeneration: &g, UnlessCutoverArmed: &b}
	data, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out Request
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	if out.ExpectedGeneration == nil || *out.ExpectedGeneration != 0 || out.UnlessCutoverArmed == nil || *out.UnlessCutoverArmed {
		t.Fatalf("lost optional fences: %+v", out)
	}
}
func TestFixtureAndFailure(t *testing.T) {
	data := `{"version":1,"name":"create","domain":"registry","input":{"expectedRevision":null},"expected":{"revision":1}}`
	var f Fixture
	if err := json.Unmarshal([]byte(data), &f); err != nil {
		t.Fatal(err)
	}
	if f.Version != FixtureVersion || !json.Valid(f.Input) || !json.Valid(f.Expected) {
		t.Fatal("invalid fixture")
	}
	failure := Failure{Code: CutoverArmed, Reason: "private text"}
	if strings.Contains(failure.Error(), failure.Reason) {
		t.Fatal("error text leaked")
	}
}
