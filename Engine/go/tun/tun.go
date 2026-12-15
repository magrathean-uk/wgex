// SPDX-License-Identifier: MIT

// Package tun builds the wireguard-go tun.Device for each wgex_create
// tun_kind (02-architecture §6.1): an NE utun descriptor (kind 0), a packet
// descriptor (kind 1) and a root-created utun (kind 2), plus the iOS/tvOS
// utun descriptor scan behind wgex_find_utun_fd.
//
// Platforms: darwin and ios have every kind. Linux has kind 1 and kind 2
// (tun.CreateTUN, CAP_NET_ADMIN). Windows has kind 2 only (Wintun,
// administrator). A kind a platform lacks returns ErrUnsupported; kind 0 is a
// NetworkExtension descriptor and exists only on Apple platforms.
package tun

import "errors"

// MinPacketFDMTU and MaxPacketFDMTU bound the MTU of a packet-descriptor tun.
const (
	MinPacketFDMTU = 576
	MaxPacketFDMTU = 65535
)

// ErrMTUNotAllowed is returned when an NE utun descriptor is given an MTU:
// NetworkExtension owns the interface MTU (tun_kind 0 requires mtu == 0).
var ErrMTUNotAllowed = errors.New("tun_kind 0 requires mtu 0; NetworkExtension sets the MTU")

// ErrUnsupported is returned for a tun_kind the platform does not have.
var ErrUnsupported = errors.New("tun kind not supported on this platform")
