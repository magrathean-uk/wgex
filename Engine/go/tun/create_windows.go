// SPDX-License-Identifier: MIT

package tun

import wgtun "golang.zx2c4.com/wireguard/tun"

func createKernelTUN(name string, mtu int) (wgtun.Device, error) {
	return wgtun.CreateTUN(name, mtu)
}
