// SPDX-License-Identifier: MIT

package tun

import (
	"os"

	"golang.org/x/sys/unix"
	wgtun "golang.zx2c4.com/wireguard/tun"
)

func createKernelTUN(name string, mtu int) (wgtun.Device, error) {
	return createLinuxTUN(name, mtu, func() (int, error) {
		return unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	}, func(fd int, name string) error {
		ifr, err := unix.NewIfreq(name)
		if err != nil {
			return err
		}
		ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI | unix.IFF_VNET_HDR)
		if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
			return err
		}
		return nil
	}, wgtun.CreateTUNFromFile)
}

func createLinuxTUN(name string, mtu int, open func() (int, error), configure func(int, string) error, create func(*os.File, int) (wgtun.Device, error)) (device wgtun.Device, err error) {
	fd, err := open()
	if err != nil {
		return nil, err
	}
	if err = configure(fd, name); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	// TUNSETIFF must precede registration with the runtime poller.
	file := os.NewFile(uintptr(fd), "/dev/net/tun")
	defer func() {
		if err != nil {
			_ = file.Close()
		}
	}()
	return create(file, mtu)
}
