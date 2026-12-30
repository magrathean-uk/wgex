// SPDX-License-Identifier: MIT
package ipc

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/magrathean-uk/wgex/engine/wgexd/contract"
	"github.com/magrathean-uk/wgex/engine/wgexd/rpc"
	"golang.org/x/sys/unix"
)

func TestSocketpairPeerCredentials(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	f1, f2 := os.NewFile(uintptr(fds[0]), "one"), os.NewFile(uintptr(fds[1]), "two")
	defer f1.Close()
	defer f2.Close()
	c, err := net.FileConn(f1)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	uid := uint32(os.Getuid())
	p, err := Admit(c.(*net.UnixConn), Policy{uid: true})
	if err != nil || string(p.Owner) != strconv.Itoa(int(uid)) || !p.Administrator {
		t.Fatalf("principal: %+v %v", p, err)
	}
	if _, err = Admit(c.(*net.UnixConn), Policy{}); !errors.Is(err, rpc.ErrDenied) {
		t.Fatalf("unexpected admission: %v", err)
	}
}

func TestListenerAndClient(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("socket ownership requires root")
	}
	dir := filepath.Join(t.TempDir(), "runtime")
	gid := os.Getegid()
	uid := uint32(os.Getuid())
	policy := Policy{uid: false}
	l, err := Listen(dir, "daemon.sock", gid, policy)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	policy[uid] = true // Listener owns a snapshot.
	for _, tc := range []struct {
		path string
		mode os.FileMode
	}{{dir, 0750}, {filepath.Join(dir, "daemon.sock"), 0660}} {
		info, err := os.Lstat(tc.path)
		if err != nil || info.Mode().Perm() != tc.mode {
			t.Fatalf("mode %s: %v %v", tc.path, info, err)
		}
	}
	client, err := Dial(dir, "daemon.sock", gid)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	conn, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if conn.Principal().Owner != "0" || conn.Principal().Administrator {
		t.Fatalf("wrong principal: %+v", conn.Principal())
	}
	if _, err := Listen(dir, "daemon.sock", gid, policy); err == nil {
		t.Fatal("replaced live socket")
	}
	if err := os.Chmod(dir, 0770); err != nil {
		t.Fatal(err)
	}
	if _, err := Dial(dir, "daemon.sock", gid); err == nil {
		t.Fatal("trusted writable directory")
	}
}

func TestRejectUnsafeDirectory(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("socket ownership requires root")
	}
	root := t.TempDir()
	dir := filepath.Join(root, "unsafe")
	if err := os.Mkdir(dir, 0770); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0770); err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(dir, "sock", os.Getegid(), nil); err == nil {
		t.Fatal("accepted writable directory")
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(link, "sock", os.Getegid(), nil); err == nil {
		t.Fatal("accepted symlink")
	}
}

func TestSecondUID(t *testing.T) {
	if os.Getenv("WGEX_IPC_CHILD") == "1" {
		c, err := net.Dial("unix", os.Getenv("WGEX_IPC_PATH"))
		if err != nil {
			os.Exit(3)
		}
		c.Close()
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("second UID requires container root")
	}
	// Use an accessible parent, but keep the socket directory root-owned.
	root, err := os.MkdirTemp("/tmp", "wgex-ipc-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(root)
	if err = os.Chmod(root, 0755); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "runtime")
	l, err := Listen(dir, "sock", 65534, Policy{65534: false})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	binary, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	executable := filepath.Join(root, "child")
	if err = os.WriteFile(executable, binary, 0755); err != nil {
		t.Fatal(err)
	}
	// The second UID must be able to run it under any creation mask.
	if err = os.Chmod(executable, 0755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(executable, "-test.run=^TestSecondUID$")
	cmd.Env = append(os.Environ(), "WGEX_IPC_CHILD=1", "WGEX_IPC_PATH="+filepath.Join(dir, "sock"))
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	if err := cmd.Start(); err != nil {
		t.Skipf("container cannot switch UID: %v", err)
	}
	if err = l.listener.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	conn, err := l.Accept()
	if err != nil {
		cmd.Wait()
		t.Fatal(err)
	}
	defer conn.Close()
	if conn.Principal().Owner != "65534" || conn.Principal().Administrator {
		t.Fatalf("wrong second UID: %+v", conn.Principal())
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	l.policy = Policy{}
	denied := exec.Command(executable, "-test.run=^TestSecondUID$")
	denied.Env = append(os.Environ(), "WGEX_IPC_CHILD=1", "WGEX_IPC_PATH="+filepath.Join(dir, "sock"))
	denied.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	if err := denied.Start(); err != nil {
		t.Fatal(err)
	}
	refused, err := l.Accept()
	if refused != nil {
		refused.Close()
	}
	if !errors.Is(err, rpc.ErrDenied) {
		denied.Wait()
		t.Fatalf("unexpected admission: %v", err)
	}
	if err := denied.Wait(); err != nil {
		t.Fatal(err)
	}
}

func TestConsoleEligibilityUsesKernelUIDAndSession(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("socket ownership requires root")
	}
	dir := filepath.Join(t.TempDir(), "runtime")
	uid, gid := uint32(os.Getuid()), os.Getegid()
	l, err := Listen(dir, "sock", gid, Policy{uid: false})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for _, tc := range []struct {
		eligible   bool
		sessionErr error
		fallback   bool
		want       bool
	}{
		{true, nil, false, true}, {false, nil, false, false}, {false, errors.New("unavailable"), false, false}, {false, errors.New("unavailable"), true, true}, {false, nil, true, false},
	} {
		l.groupFallback = tc.fallback
		l.groupMember = func(gotUID, gotGID uint32) bool { return gotUID == uid && gotGID == uint32(gid) }
		l.session = func(gotUID uint32) (bool, error) {
			if gotUID != uid {
				t.Fatalf("untrusted uid %d", gotUID)
			}
			return tc.eligible, tc.sessionErr
		}
		client, err := Dial(dir, "sock", gid)
		if err != nil {
			t.Fatal(err)
		}
		conn, err := l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		if conn.Principal().ConsoleEligible != tc.want {
			t.Fatalf("case %+v: %+v", tc, conn.Principal())
		}
		conn.Close()
		client.Close()
	}
}

func TestConsoleEligibilityFollowsTheSession(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("socket ownership requires root")
	}
	dir := filepath.Join(t.TempDir(), "runtime")
	gid := os.Getegid()
	l, err := Listen(dir, "sock", gid, Policy{uint32(os.Getuid()): false})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	active := false
	l.session = func(uint32) (bool, error) { return active, nil }
	client, err := Dial(dir, "sock", gid)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	conn, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	pull := contract.SecretRequest{ProfileID: "profile", Deadline: time.Now().Add(time.Minute)}
	var grants rpc.SecretAdmissions
	// One open connection: the session starts, then switches to another person.
	for i, console := range []bool{false, true, false} {
		active = console
		if allowed := rpc.Authorise(conn.Principal(), contract.StartIntent, "") == nil; allowed != console {
			t.Fatalf("start with console %v: allowed %v", console, allowed)
		}
		pull.RequestID = contract.RequestID(strconv.Itoa(i))
		if granted := grants.GrantSecretRequest(conn.Principal(), pull, conn.Principal().Owner) == nil; granted != console {
			t.Fatalf("secret with console %v: granted %v", console, granted)
		}
	}
}

func TestLocalSeatSessionFixtures(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("records require root ownership")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "c1")
	for _, tc := range []struct {
		text string
		want bool
	}{
		{"UID=123\nACTIVE=1\nREMOTE=0\nSEAT=seat0\nSTATE=active\n", true},
		{"UID=124\nACTIVE=1\nREMOTE=0\nSEAT=seat0\nSTATE=active\n", false},
		{"UID=123\nACTIVE=1\nREMOTE=1\nSEAT=seat0\nSTATE=active\n", false},
		{"UID=123\nACTIVE=0\nREMOTE=0\nSEAT=seat0\nSTATE=online\n", false},
		{"UID=123\nACTIVE=1\nREMOTE=0\nSTATE=active\n", false},
	} {
		if err := os.WriteFile(path, []byte(tc.text), 0600); err != nil {
			t.Fatal(err)
		}
		got, err := sessionsInDir(dir, 123)
		if err != nil || got != tc.want {
			t.Fatalf("%q: %v %v", tc.text, got, err)
		}
	}
	if _, err := sessionsInDir(filepath.Join(dir, "missing"), 123); err == nil {
		t.Fatal("missing logind state accepted")
	}
}

func TestAccountGroupMemberFailsClosed(t *testing.T) {
	if accountGroupMember(^uint32(0), ^uint32(0)) {
		t.Fatal("unknown account accepted")
	}
	if !accountGroupMember(uint32(os.Getuid()), uint32(os.Getgid())) {
		t.Fatal("primary account group not recognised")
	}
}
