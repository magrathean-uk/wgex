// SPDX-License-Identifier: MIT
package contract

import "encoding/json"

// Fixture is the common versioned, synthetic parity case. Input and expected
// values are owned by the named domain; secrets and real host data are forbidden.
// A fixture consumer must reject versions it does not understand.
const FixtureVersion = 1

type Fixture struct {
	Version  int             `json:"version"`
	Name     string          `json:"name"`
	Domain   string          `json:"domain"`
	Input    json.RawMessage `json:"input"`
	Expected json.RawMessage `json:"expected"`
}
