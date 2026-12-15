// SPDX-License-Identifier: MIT

//go:build !darwin

package tun

import wgtun "golang.zx2c4.com/wireguard/tun"

// FindUTunFD returns -1: only iOS and tvOS hand the engine a utun descriptor.
func FindUTunFD() int { return -1 }

// FromUTunFD returns ErrUnsupported (or ErrMTUNotAllowed, as on Apple
// platforms): tun_kind 0 is a NetworkExtension descriptor.
func FromUTunFD(_, mtu int) (wgtun.Device, error) {
	if mtu != 0 {
		return nil, ErrMTUNotAllowed
	}
	return nil, ErrUnsupported
}
