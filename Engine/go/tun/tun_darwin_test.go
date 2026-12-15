// SPDX-License-Identifier: MIT

//go:build !ios

package tun

import (
	"runtime"
	"testing"
)

func TestFindUTunFD(t *testing.T) {
	if runtime.GOOS != "ios" && FindUTunFD() != -1 {
		t.Fatal("FindUTunFD must return -1 on macOS")
	}
	// The scan itself runs on macOS; this process holds no utun descriptor.
	_, _ = socketpair(t)
	if fd := ScanUTunFD(); fd != -1 {
		t.Fatalf("scan found fd %d", fd)
	}
}

func TestCreateUTunValidates(t *testing.T) {
	if _, err := CreateUTun("en0", 1280); err == nil {
		t.Fatal("non-utun name accepted")
	}
	if _, err := CreateUTun("utun", 0); err == nil {
		t.Fatal("mtu 0 accepted")
	}
}
