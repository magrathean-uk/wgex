// SPDX-License-Identifier: MIT

package tun

import (
	"fmt"
	"strings"

	wgtun "golang.zx2c4.com/wireguard/tun"
)

// CreateKernelTUN creates the tun_kind 2 device of the platform: a utun.
func CreateKernelTUN(name string, mtu int) (wgtun.Device, error) { return CreateUTun(name, mtu) }

// CreateUTun creates a utun interface (tun_kind 2). It needs root and is used
// only by the macOS daemon; tests never call it.
func CreateUTun(name string, mtu int) (wgtun.Device, error) {
	if !strings.HasPrefix(name, "utun") {
		return nil, fmt.Errorf("interface name %q must start with utun", name)
	}
	if mtu <= 0 || mtu > MaxPacketFDMTU {
		return nil, fmt.Errorf("mtu %d out of range", mtu)
	}
	return wgtun.CreateTUN(name, mtu)
}
