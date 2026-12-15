// SPDX-License-Identifier: MIT

//go:build linux || windows

package tun

import (
	"errors"
	"strings"
	"testing"
)

func TestCreateKernelTUNValidates(t *testing.T) {
	for _, tc := range []struct {
		name string
		mtu  int
	}{{"", 1420}, {strings.Repeat("w", 16), 1420}, {"wgex0", 0}, {"wgex0", MaxPacketFDMTU + 1}} {
		if _, err := CreateKernelTUN(tc.name, tc.mtu); err == nil {
			t.Errorf("CreateKernelTUN(%q, %d) accepted", tc.name, tc.mtu)
		}
	}
}

func TestUTunKindUnsupported(t *testing.T) {
	if FindUTunFD() != -1 {
		t.Fatal("FindUTunFD must return -1 off Apple platforms")
	}
	if _, err := FromUTunFD(3, 1280); !errors.Is(err, ErrMTUNotAllowed) {
		t.Fatalf("FromUTunFD with mtu = %v", err)
	}
	if _, err := FromUTunFD(3, 0); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("FromUTunFD = %v, want ErrUnsupported", err)
	}
}
