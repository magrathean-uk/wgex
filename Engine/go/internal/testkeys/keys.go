// SPDX-License-Identifier: MIT

// Package testkeys loads the repository fixture identities. Where the fixtures
// are absent (a copy of Engine/go alone, or a build box that never receives
// key files) it generates one identity per index at run time and keeps it for
// the life of the process, so callers see the same contract: index i always
// yields the same key and different indexes yield different keys. No network
// is used. It is imported exclusively by tests and wgextest support, never
// production bridge code.
package testkeys

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"sync"
)

var (
	generatedMu sync.Mutex
	generated   = map[int][32]byte{}
)

// generate returns the run-time identity for index, creating it once.
func generate(index int) (priv, pub [32]byte, err error) {
	generatedMu.Lock()
	defer generatedMu.Unlock()
	priv, ok := generated[index]
	if !ok {
		key, genErr := ecdh.X25519().GenerateKey(rand.Reader)
		if genErr != nil {
			return priv, pub, genErr
		}
		copy(priv[:], key.Bytes())
		generated[index] = priv
	}
	key, err := ecdh.X25519().NewPrivateKey(priv[:])
	if err != nil {
		return priv, pub, err
	}
	copy(pub[:], key.PublicKey().Bytes())
	return priv, pub, nil
}

// Load returns one of the dedicated repository fixture identities, or a
// run-time identity when no Tests/Fixtures/keys directory is found within ten
// parent directories. A fixture that exists but does not parse is an error.
func Load(index int) (priv, pub [32]byte, err error) {
	names := []string{"client1.key", "server.key", "client2.key"}
	cwd, err := os.Getwd()
	if err != nil {
		return priv, pub, err
	}
	for range 10 {
		path := filepath.Join(cwd, "Tests", "Fixtures", "keys", names[index%len(names)])
		data, readErr := os.ReadFile(path)
		if readErr == nil {
			defer clear(data)
			for _, line := range bytes.Split(data, []byte{'\n'}) {
				line = bytes.TrimSpace(line)
				if len(line) == 0 || line[0] == '#' {
					continue
				}
				n, decodeErr := base64.StdEncoding.Strict().Decode(priv[:], line)
				if decodeErr != nil || n != 32 {
					return priv, pub, errors.New("invalid fixture key")
				}
				key, keyErr := ecdh.X25519().NewPrivateKey(priv[:])
				if keyErr != nil {
					return priv, pub, errors.New("invalid fixture identity")
				}
				copy(pub[:], key.PublicKey().Bytes())
				return priv, pub, nil
			}
			return priv, pub, errors.New("empty fixture key")
		}
		cwd = filepath.Dir(cwd)
	}
	return generate(index % len(names))
}
