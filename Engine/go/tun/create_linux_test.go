// SPDX-License-Identifier: MIT

package tun

import (
	"bytes"
	"errors"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	wgtun "golang.zx2c4.com/wireguard/tun"
)

func TestCreateLinuxTUNClosesOnFailure(t *testing.T) {
	for _, failAt := range []string{"configure", "create"} {
		t.Run(failAt, func(t *testing.T) {
			var fds [2]int
			if err := unix.Pipe2(fds[:], unix.O_NONBLOCK|unix.O_CLOEXEC); err != nil {
				t.Fatal(err)
			}
			defer unix.Close(fds[1])
			failure := errors.New("injected failure")
			_, err := createLinuxTUN("wgex0", 1420, func() (int, error) { return fds[0], nil },
				func(int, string) error {
					if failAt == "configure" {
						return failure
					}
					return nil
				},
				func(*os.File, int) (wgtun.Device, error) { return nil, failure })
			if !errors.Is(err, failure) {
				t.Fatalf("error = %v", err)
			}
			if _, err := unix.FcntlInt(uintptr(fds[0]), unix.F_GETFD, 0); !errors.Is(err, unix.EBADF) {
				t.Fatalf("descriptor remains open: %v", err)
			}
		})
	}
}

// Run in an isolated Linux environment with /dev/net/tun and CAP_NET_ADMIN.
func TestCreateLinuxTUNReadsRealPacket(t *testing.T) {
	if os.Getenv("WGEX_TEST_REAL_TUN") != "1" {
		t.Skip("set WGEX_TEST_REAL_TUN=1 in a privileged isolated Linux environment")
	}
	device, err := CreateKernelTUN("wgexp01test", 1420)
	if err != nil {
		t.Fatal(err)
	}
	defer device.Close()
	for _, args := range [][]string{
		{"link", "set", "dev", "wgexp01test", "addrgenmode", "none"},
		{"addr", "add", "198.18.0.1/30", "dev", "wgexp01test"},
		{"link", "set", "dev", "wgexp01test", "up"},
	} {
		if output, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, output)
		}
	}
	type result struct {
		packet []byte
		err    error
	}
	read := make(chan result, 1)
	go func() {
		bufs := make([][]byte, device.BatchSize())
		for i := range bufs {
			bufs[i] = make([]byte, 2048)
		}
		sizes := make([]int, len(bufs))
		n, err := device.Read(bufs, sizes, 0)
		if err != nil {
			read <- result{err: err}
			return
		}
		if n == 0 {
			read <- result{err: errors.New("read returned no packets")}
			return
		}
		read <- result{packet: bufs[0][:sizes[0]]}
	}()
	select {
	case got := <-read:
		t.Fatalf("empty TUN read returned before a packet: %v", got.err)
	case <-time.After(150 * time.Millisecond):
	}
	payload := []byte("wgex real tun read test")
	conn, err := net.Dial("udp4", "198.18.0.2:47591")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-read:
		if got.err != nil {
			t.Fatal(got.err)
		}
		if !bytes.Contains(got.packet, payload) {
			t.Fatalf("packet does not contain payload: %x", got.packet)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for packet")
	}
}
