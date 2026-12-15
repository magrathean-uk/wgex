// SPDX-License-Identifier: MIT
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/magrathean-uk/wgex/engine/wgexd/contract"
	"github.com/magrathean-uk/wgex/engine/wgexd/rpc"
)

func TestCommands(t *testing.T) {
	for _, tc := range []struct {
		args  []string
		op    contract.Operation
		body  string
		reply contract.ReplyKind
	}{
		{[]string{"status"}, contract.Status, "", contract.ReplyStatus},
		{[]string{"connect", "test-profile"}, contract.StartIntent, `{"profileID":"test-profile"}`, contract.ReplyStarted},
		{[]string{"disconnect"}, contract.StopCurrent, "", contract.ReplyOK},
	} {
		t.Run(tc.args[0], func(t *testing.T) {
			client, server := net.Pipe()
			done := make(chan error, 1)
			go func() {
				defer server.Close()
				frame, err := rpc.ReadFrame(server, nil)
				if err != nil {
					done <- err
					return
				}
				req, err := rpc.DecodeRequest(frame)
				if err != nil {
					done <- err
					return
				}
				if req.Operation != tc.op || string(req.Body) != tc.body {
					done <- fmt.Errorf("unexpected request: %s %s", req.Operation, req.Body)
					return
				}
				b, _ := json.Marshal(contract.Reply{RequestID: req.RequestID, Kind: tc.reply, Body: json.RawMessage(`{"fixture":true}`)})
				done <- rpc.WriteFrame(server, rpc.Frame{Kind: rpc.Reply, ID: req.RequestID, Payload: b})
			}()
			var out, stderr bytes.Buffer
			code := run(tc.args, &out, &stderr, func(dir, name, group string) (net.Conn, error) {
				if dir != "/run/wgex" || name != "daemon.sock" || group != "wgex" {
					t.Errorf("unexpected defaults: %s %s %s", dir, name, group)
				}
				return client, nil
			})
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if code != 0 || !strings.Contains(out.String(), `"fixture":true`) {
				t.Fatalf("code=%d stdout=%s stderr=%s", code, out.String(), stderr.String())
			}
		})
	}
}

func TestRejectBadReply(t *testing.T) {
	for _, mode := range []string{"id", "kind", "failure", "body-id"} {
		t.Run(mode, func(t *testing.T) {
			client, server := net.Pipe()
			done := make(chan error, 1)
			go func() {
				defer server.Close()
				f, err := rpc.ReadFrame(server, nil)
				if err != nil {
					done <- err
					return
				}
				reply := contract.Reply{RequestID: f.ID, Kind: contract.ReplyStatus}
				kind, id := rpc.Reply, f.ID
				switch mode {
				case "id":
					id = "other"
				case "kind":
					kind = rpc.Event
				case "failure":
					reply.Kind = contract.ReplyError
					reply.Failure = &contract.Failure{Code: contract.NotAuthorised}
				case "body-id":
					reply.RequestID = "other"
				}
				b, _ := json.Marshal(reply)
				done <- rpc.WriteFrame(server, rpc.Frame{Kind: kind, ID: id, Payload: b})
			}()
			var out, stderr bytes.Buffer
			code := run([]string{"status"}, &out, &stderr, func(_, _, _ string) (net.Conn, error) { return client, nil })
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if code != 1 || out.Len() != 0 || stderr.Len() == 0 {
				t.Fatalf("code=%d stdout=%s stderr=%s", code, out.String(), stderr.String())
			}
		})
	}
}

func TestInvalidArgumentsDoNotDial(t *testing.T) {
	for _, args := range [][]string{nil, {"connect"}, {"connect", ""}, {"status", "extra"}, {"unknown"}} {
		var out, stderr bytes.Buffer
		code := run(args, &out, &stderr, func(_, _, _ string) (net.Conn, error) { t.Error("unexpected dial"); return nil, nil })
		if code != 2 {
			t.Fatalf("args %q: code %d", args, code)
		}
	}
}
