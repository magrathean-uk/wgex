// SPDX-License-Identifier: MIT

package testkeys

import "testing"

func TestGeneratedIdentitiesAreStablePerIndex(t *testing.T) {
	a1, pa, err := generate(100)
	if err != nil {
		t.Fatal(err)
	}
	a2, pa2, _ := generate(100)
	b, pb, _ := generate(101)
	if a1 != a2 || pa != pa2 {
		t.Fatal("index 100 changed between calls")
	}
	if a1 == b || pa == pb {
		t.Fatal("indexes 100 and 101 share a key")
	}
	if a1 == [32]byte{} || pa == [32]byte{} {
		t.Fatal("zero key")
	}
}

func TestLoadFindsAnIdentity(t *testing.T) {
	for i := range 3 {
		if _, pub, err := Load(i); err != nil || pub == [32]byte{} {
			t.Fatalf("Load(%d): %v", i, err)
		}
	}
}
