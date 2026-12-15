// SPDX-License-Identifier: MIT
//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/magrathean-uk/wgex/engine/wgexd/contract"
	"github.com/magrathean-uk/wgex/engine/wgexd/linux/ipc"
	"github.com/magrathean-uk/wgex/engine/wgexd/rpc"
)

func TestRealSocket(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root required for service-owned socket")
	}
	dir := filepath.Join(t.TempDir(), "wgex")
	listener, err := ipc.Listen(dir, "daemon.sock", os.Getegid(), ipc.Policy{uint32(os.Geteuid()): true})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	done := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		f, err := rpc.ReadFrame(conn, nil)
		if err != nil {
			done <- err
			return
		}
		req, err := rpc.DecodeRequest(f)
		if err != nil {
			done <- err
			return
		}
		b, err := json.Marshal(contract.Reply{RequestID: req.RequestID, Kind: contract.ReplyStatus})
		if err != nil {
			done <- err
			return
		}
		done <- rpc.WriteFrame(conn, rpc.Frame{Kind: rpc.Reply, ID: req.RequestID, Payload: b})
	}()
	var out, stderr bytes.Buffer
	code := run([]string{"-socket-dir", dir, "-group", strconv.Itoa(os.Getegid()), "status"}, &out, &stderr, dial)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
}
