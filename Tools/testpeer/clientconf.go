// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const qrencodeTimeout = 10 * time.Second

// clientConf is a generated client: its private key is secret and only ever
// written to a 0600 file or printed with --print-keys.
type clientConf struct {
	Name    string
	Private Key
	Public  Key
	Addrs   []netip.Addr
}

type confParams struct {
	ServerPublic Key
	Endpoint     netip.AddrPort
	DNS          []netip.Addr
	AllowedIPs   []string
	MTU          int
}

func (c clientConf) render(p confParams) string {
	var b strings.Builder
	addrs := make([]string, len(c.Addrs))
	for i, a := range c.Addrs {
		addrs[i] = netip.PrefixFrom(a, a.BitLen()).String()
	}
	dns := make([]string, len(p.DNS))
	for i, a := range p.DNS {
		dns[i] = a.String()
	}
	fmt.Fprintf(&b, "# WGEX test peer client %s - test use only; the peer is not a router.\n", c.Name)
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", c.Private)
	fmt.Fprintf(&b, "Address = %s\n", strings.Join(addrs, ", "))
	fmt.Fprintf(&b, "DNS = %s\n", strings.Join(dns, ", "))
	if p.MTU > 0 {
		fmt.Fprintf(&b, "MTU = %d\n", p.MTU)
	}
	b.WriteString("\n[Peer]\n")
	fmt.Fprintf(&b, "PublicKey = %s\n", p.ServerPublic)
	fmt.Fprintf(&b, "AllowedIPs = %s\n", strings.Join(p.AllowedIPs, ", "))
	fmt.Fprintf(&b, "Endpoint = %s\n", p.Endpoint)
	b.WriteString("PersistentKeepalive = 25\n")
	return b.String()
}

// findQRencode returns the path of the optional qrencode tool, or "" when it is
// not installed.
func findQRencode() string {
	path, err := exec.LookPath("qrencode")
	if err != nil {
		return ""
	}
	return path
}

// runQRencode returns the picture of conf that the tool at path writes to its
// standard output. conf holds a private key, so it goes on standard input only.
// The tool's standard error is discarded because it could echo that input.
func runQRencode(ctx context.Context, path, conf string, format ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, qrencodeTimeout)
	defer cancel()
	args := append([]string{"-l", "M", "-8"}, format...)
	cmd := exec.CommandContext(ctx, path, append(args, "-o", "-")...)
	cmd.Stdin = strings.NewReader(conf)
	var out bytes.Buffer
	cmd.Stdout = &out
	// Do not wait for ever on a child of the tool that keeps the output open.
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("qrencode: %w", err)
	}
	return out.Bytes(), nil
}

// writeClientFiles writes <name>.conf and, when qrencode is not "", <name>.png
// (QR of the .conf), both with mode 0600. It returns their paths; the PNG path
// is "" when no picture was made. Files from an earlier run are removed first, so
// that an old .png never stays beside a newer .conf and an old mode never stays.
func writeClientFiles(ctx context.Context, qrencode, dir, name, conf string) (string, string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", err
	}
	confPath, pngPath := filepath.Join(dir, name+".conf"), filepath.Join(dir, name+".png")
	for _, old := range []string{confPath, pngPath} {
		if err := os.Remove(old); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return "", "", err
		}
	}
	if err := os.WriteFile(confPath, []byte(conf), 0o600); err != nil {
		return "", "", err
	}
	if qrencode == "" {
		return confPath, "", nil
	}
	png, err := runQRencode(ctx, qrencode, conf, "-t", "PNG", "-s", "8")
	if err != nil {
		return "", "", err
	}
	if err := os.WriteFile(pngPath, png, 0o600); err != nil {
		return "", "", err
	}
	return confPath, pngPath, nil
}

// terminalQR renders the .conf as a QR code using half-block characters.
func terminalQR(ctx context.Context, qrencode, conf string) (string, error) {
	out, err := runQRencode(ctx, qrencode, conf, "-t", "UTF8")
	return string(out), err
}
