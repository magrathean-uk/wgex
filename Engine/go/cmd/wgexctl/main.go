// SPDX-License-Identifier: MIT
// wgexctl sends local control requests to the WGEX daemon.
package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"github.com/magrathean-uk/wgex/engine/wgexd/contract"
	"github.com/magrathean-uk/wgex/engine/wgexd/rpc"
)

const timeout = 10 * time.Second

type dialFunc func(dir, name, group string) (net.Conn, error)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, dial)) }

func run(args []string, out, stderr io.Writer, connect dialFunc) int {
	flags := flag.NewFlagSet("wgexctl", flag.ContinueOnError)
	flags.SetOutput(stderr)
	dir := flags.String("socket-dir", "/run/wgex", "trusted service socket directory")
	name := flags.String("socket-name", "daemon.sock", "service socket name")
	group := flags.String("group", "wgex", "service socket group name or numeric GID")
	flags.Usage = func() {
		fmt.Fprintln(stderr, "Usage: wgexctl [options] status | connect PROFILE_ID | disconnect")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		return 2
	}
	var op contract.Operation
	var body json.RawMessage
	switch a := flags.Args(); {
	case len(a) == 1 && a[0] == "status":
		op = contract.Status
	case len(a) == 1 && a[0] == "disconnect":
		op = contract.StopCurrent
	case len(a) == 2 && a[0] == "connect" && strings.TrimSpace(a[1]) != "":
		op = contract.StartIntent
		body, _ = json.Marshal(struct {
			ProfileID contract.ProfileID `json:"profileID"`
		}{contract.ProfileID(a[1])})
	default:
		flags.Usage()
		return 2
	}
	conn, err := connect(*dir, *name, *group)
	if err != nil {
		fmt.Fprintf(stderr, "wgexctl: connect to daemon: %v\n", err)
		return 1
	}
	defer conn.Close()
	if err = conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		fmt.Fprintf(stderr, "wgexctl: set deadline: %v\n", err)
		return 1
	}
	var idBytes [16]byte
	if _, err = rand.Read(idBytes[:]); err != nil {
		fmt.Fprintf(stderr, "wgexctl: request ID: %v\n", err)
		return 1
	}
	id := contract.RequestID(hex.EncodeToString(idBytes[:]))
	request := contract.Request{ProtocolVersion: contract.ProtocolVersion, RequestID: id, Operation: op, Body: body}
	payload, err := json.Marshal(request)
	if err == nil {
		err = rpc.WriteFrame(conn, rpc.Frame{Kind: rpc.Request, ID: id, Payload: payload})
	}
	if err != nil {
		fmt.Fprintf(stderr, "wgexctl: send request: %v\n", err)
		return 1
	}
	frame, err := rpc.ReadFrame(conn, nil)
	if err != nil {
		fmt.Fprintf(stderr, "wgexctl: receive reply: %v\n", err)
		return 1
	}
	var reply contract.Reply
	if frame.Kind != rpc.Reply || frame.ID != id || json.Unmarshal(frame.Payload, &reply) != nil || reply.RequestID != id || reply.Kind == "" {
		fmt.Fprintln(stderr, "wgexctl: invalid daemon reply")
		return 1
	}
	if reply.Kind == contract.ReplyError || reply.Failure != nil {
		if reply.Failure == nil {
			fmt.Fprintln(stderr, "wgexctl: daemon returned an unspecified failure")
		} else {
			fmt.Fprintf(stderr, "wgexctl: %v\n", reply.Failure)
		}
		return 1
	}
	expected := map[contract.Operation][]contract.ReplyKind{contract.Status: {contract.ReplyStatus}, contract.StartIntent: {contract.ReplyStarted, contract.ReplyOK}, contract.StopCurrent: {contract.ReplyOK}}
	valid := false
	for _, kind := range expected[op] {
		if reply.Kind == kind {
			valid = true
		}
	}
	if !valid {
		fmt.Fprintln(stderr, "wgexctl: unexpected daemon reply")
		return 1
	}
	encoded, err := json.Marshal(reply)
	if err == nil {
		_, err = fmt.Fprintln(out, string(encoded))
	}
	if err != nil {
		fmt.Fprintf(stderr, "wgexctl: write output: %v\n", err)
		return 1
	}
	return 0
}
