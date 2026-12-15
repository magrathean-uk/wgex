// SPDX-License-Identifier: MIT

//go:build linux || windows

package tun

import (
	"fmt"

	wgtun "golang.zx2c4.com/wireguard/tun"
)

// maxIfNameLen is IFNAMSIZ minus the terminating NUL on Linux; Wintun adapter
// names are capped at the same length here to keep one rule.
const maxIfNameLen = 15

// CreateKernelTUN creates the tun_kind 2 device of the platform through
// wireguard-go's tun.CreateTUN: a /dev/net/tun interface on Linux (needs
// CAP_NET_ADMIN) or a Wintun adapter on Windows (needs administrator rights
// and wintun.dll beside the executable).
func CreateKernelTUN(name string, mtu int) (wgtun.Device, error) {
	if name == "" || len(name) > maxIfNameLen {
		return nil, fmt.Errorf("interface name %q must be 1...%d bytes", name, maxIfNameLen)
	}
	if mtu <= 0 || mtu > MaxPacketFDMTU {
		return nil, fmt.Errorf("mtu %d out of range", mtu)
	}
	return createKernelTUN(name, mtu)
}
