// SPDX-License-Identifier: MIT
package tunnel

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func attribute(kind uint16, value []byte) []byte {
	n := 4 + len(value)
	b := make([]byte, (n+3)&^3)
	binary.NativeEndian.PutUint16(b, uint16(n))
	binary.NativeEndian.PutUint16(b[2:], kind)
	copy(b[4:], value)
	return b
}
func netlinkRequest(kind uint16, flags uint16, payload []byte) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err = unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	if err = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: int64((3 * time.Second) / time.Second)}); err != nil {
		return err
	}
	b := make([]byte, 16+len(payload))
	binary.NativeEndian.PutUint32(b, uint32(len(b)))
	binary.NativeEndian.PutUint16(b[4:], kind)
	binary.NativeEndian.PutUint16(b[6:], unix.NLM_F_REQUEST|unix.NLM_F_ACK|flags)
	binary.NativeEndian.PutUint32(b[8:], 1)
	copy(b[16:], payload)
	if err = unix.Sendto(fd, b, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	buf := make([]byte, 8192)
	for {
		n, from, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			return err
		}
		sa, ok := from.(*unix.SockaddrNetlink)
		if !ok || sa.Pid != 0 {
			continue
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return err
		}
		for _, msg := range msgs {
			if msg.Header.Seq != 1 {
				continue
			}
			if msg.Header.Type == unix.NLMSG_ERROR {
				if len(msg.Data) < 4 {
					return fmt.Errorf("short netlink acknowledgement")
				}
				code := int32(binary.NativeEndian.Uint32(msg.Data))
				if code == 0 {
					return nil
				}
				return syscall.Errno(-code)
			}
		}
	}
}
func (systemBackend) Configure(index, mtu int, addresses []netip.Prefix) error {
	link := make([]byte, 16)
	binary.NativeEndian.PutUint32(link[4:], uint32(index))
	binary.NativeEndian.PutUint32(link[8:], unix.IFF_UP)
	binary.NativeEndian.PutUint32(link[12:], unix.IFF_UP)
	v := make([]byte, 4)
	binary.NativeEndian.PutUint32(v, uint32(mtu))
	link = append(link, attribute(unix.IFLA_MTU, v)...)
	if err := netlinkRequest(unix.RTM_NEWLINK, 0, link); err != nil {
		return err
	}
	for _, p := range addresses {
		a := p.Addr()
		family := byte(unix.AF_INET6)
		if a.Is4() {
			family = unix.AF_INET
		}
		data := make([]byte, 8)
		data[0] = family
		data[1] = byte(p.Bits())
		binary.NativeEndian.PutUint32(data[4:], uint32(index))
		data = append(data, attribute(unix.IFA_LOCAL, a.AsSlice())...)
		data = append(data, attribute(unix.IFA_ADDRESS, a.AsSlice())...)
		if err := netlinkRequest(unix.RTM_NEWADDR, unix.NLM_F_CREATE|unix.NLM_F_EXCL, data); err != nil {
			return err
		}
	}
	return nil
}
