// SPDX-License-Identifier: MIT

package tun

import wgtun "golang.zx2c4.com/wireguard/tun"

// PacketFD is not available on Windows, which has no datagram socketpairs.
type PacketFD struct{ wgtun.Device }

// NewPacketFD returns ErrUnsupported on Windows.
func NewPacketFD(_, _ int) (*PacketFD, error) { return nil, ErrUnsupported }
