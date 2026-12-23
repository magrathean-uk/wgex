// SPDX-License-Identifier: MIT
// Package ipc provides Linux Unix socket admission for the daemon.
package ipc

import (
	"fmt"
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/magrathean-uk/wgex/engine/wgexd/contract"
	"github.com/magrathean-uk/wgex/engine/wgexd/ports"
	"github.com/magrathean-uk/wgex/engine/wgexd/rpc"
	"golang.org/x/sys/unix"
)

// Policy explicitly lists admitted UIDs and whether each has administrative rights.
// It must be configured by the service, not by a client. Copy it before use.
type Policy map[uint32]bool

type Listener struct {
	listener      *net.UnixListener
	policy        Policy
	consoleGroup  uint32
	groupMember   func(uint32, uint32) bool
	session       func(uint32) (bool, error)
	groupFallback bool
}

// Connection is one admitted client. Its owner is fixed by the kernel, but the
// right of the console session is not: Principal asks for it at every call.
type Connection struct {
	*net.UnixConn
	principal ports.Principal
	eligible  func() bool
}

// Principal returns the peer with the console right it has now. Call it for
// each request and each secret request, and never keep the answer.
func (c *Connection) Principal() ports.Principal {
	p := c.principal
	p.ConsoleEligible = c.eligible != nil && c.eligible()
	return p
}

// Listen creates a socket in a root-owned private runtime directory. The caller
// must supply a trusted, root-controlled parent (normally /run). Existing socket
// paths are never removed: service startup must handle stale sockets separately.
// Console eligibility defaults to an active local logind seat for the peer UID.
type Option func(*Listener)

// WithConsoleGroupFallback explicitly permits configured group members when
// session state is unavailable. It should be used only on trusted systems.
func WithConsoleGroupFallback() Option { return func(l *Listener) { l.groupFallback = true } }

func Listen(dir, name string, group int, policy Policy, options ...Option) (*Listener, error) {
	if !filepath.IsAbs(dir) || name == "" || name == "." || name == ".." || filepath.Base(name) != name || group < 0 {
		return nil, fmt.Errorf("invalid socket path or group")
	}
	if err := os.Mkdir(dir, 0750); err != nil && !os.IsExist(err) {
		return nil, err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || stat.Uid != 0 {
		return nil, fmt.Errorf("untrusted socket directory")
	}
	// Refuse an insecure pre-existing directory, rather than repairing one in
	// which another user may already have placed entries.
	if info.Mode().Perm()&0027 != 0 {
		return nil, fmt.Errorf("insecure socket directory permissions")
	}
	if err = os.Chown(dir, 0, group); err != nil {
		return nil, err
	}
	if err = os.Chmod(dir, 0750); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, name)
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err = os.Chown(path, 0, group); err == nil {
		err = os.Chmod(path, 0660)
	}
	if err != nil {
		l.Close()
		return nil, err
	}
	copied := make(Policy, len(policy))
	for uid, admin := range policy {
		copied[uid] = admin
	}
	result := &Listener{listener: l, policy: copied, consoleGroup: uint32(group), groupMember: accountGroupMember, session: localSeatSession}
	for _, option := range options {
		if option != nil {
			option(result)
		}
	}
	return result, nil
}

// Admit obtains kernel credentials before any request bytes are decoded.
func Admit(conn *net.UnixConn, policy Policy) (ports.Principal, error) {
	var cred *unix.Ucred
	raw, err := conn.SyscallConn()
	if err != nil {
		return ports.Principal{}, err
	}
	var sockErr error
	err = raw.Control(func(fd uintptr) { cred, sockErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) })
	if err != nil {
		return ports.Principal{}, err
	}
	if sockErr != nil {
		return ports.Principal{}, sockErr
	}
	admin, allowed := policy[cred.Uid]
	if !allowed {
		return ports.Principal{}, rpc.ErrDenied
	}
	return ports.Principal{Owner: contract.OwnerID(strconv.FormatUint(uint64(cred.Uid), 10)), Administrator: admin}, nil
}

// accountGroupMember uses the system account database, keyed by the kernel's
// peer UID. Lookup errors and unsupported account backends fail closed.
func accountGroupMember(uid, gid uint32) bool {
	u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if err != nil {
		return false
	}
	groups, err := u.GroupIds()
	if err != nil {
		return false
	}
	want := strconv.FormatUint(uint64(gid), 10)
	for _, group := range groups {
		if group == want {
			return true
		}
	}
	return false
}

// localSeatSession reads logind's root-owned runtime records. Unreadable or
// malformed records make the answer unknown rather than granting access.
func localSeatSession(uid uint32) (bool, error) { return sessionsInDir("/run/systemd/sessions", uid) }

func sessionsInDir(dir string, uid uint32) (bool, error) {
	info, err := os.Lstat(dir)
	if err != nil {
		return false, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || stat.Uid != 0 || info.Mode().Perm()&0022 != 0 {
		return false, fmt.Errorf("untrusted sessions directory")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false, err
	}
	for _, entry := range entries {
		if !entry.Type().IsRegular() {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return false, err
		}
		info, err := f.Stat()
		if err != nil {
			f.Close()
			return false, err
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !info.Mode().IsRegular() || stat.Uid != 0 || info.Mode().Perm()&0022 != 0 || info.Size() > 65536 {
			f.Close()
			return false, fmt.Errorf("untrusted session record")
		}
		data := make([]byte, info.Size())
		_, err = io.ReadFull(f, data)
		f.Close()
		if err != nil {
			return false, err
		}
		fields := map[string]string{}
		for _, line := range strings.Split(string(data), "\n") {
			key, value, ok := strings.Cut(line, "=")
			if ok {
				if _, exists := fields[key]; exists {
					return false, fmt.Errorf("duplicate session field")
				}
				fields[key] = value
			}
		}
		if fields["UID"] == strconv.FormatUint(uint64(uid), 10) && fields["ACTIVE"] == "1" && fields["REMOTE"] == "0" && fields["SEAT"] != "" && fields["STATE"] == "active" {
			return true, nil
		}
	}
	return false, nil
}

// Accept closes refused connections before returning the error to the caller.
func (l *Listener) Accept() (*Connection, error) {
	conn, err := l.listener.AcceptUnix()
	if err != nil {
		return nil, err
	}
	principal, err := Admit(conn, l.policy)
	if err != nil {
		conn.Close()
		return nil, err
	}
	return &Connection{UnixConn: conn, principal: principal, eligible: func() bool { return l.consoleEligible(principal.Owner) }}, nil
}

// consoleEligible reads the login sessions as they are now. An unreadable state
// denies, unless the service configured the group fallback.
func (l *Listener) consoleEligible(owner contract.OwnerID) bool {
	uid, err := strconv.ParseUint(string(owner), 10, 32)
	if err != nil || l.session == nil {
		return false
	}
	eligible, err := l.session(uint32(uid))
	if err != nil {
		return l.groupFallback && l.groupMember != nil && l.groupMember(uint32(uid), l.consoleGroup)
	}
	return eligible
}
func (l *Listener) Close() error { return l.listener.Close() }

// Dial verifies the root-owned socket and its parent, then authenticates the
// connected service using SO_PEERCRED. The parent of dir must be trusted.
func Dial(dir, name string, group int) (*net.UnixConn, error) {
	if !filepath.IsAbs(dir) || name == "" || name == "." || name == ".." || filepath.Base(name) != name || group < 0 {
		return nil, fmt.Errorf("invalid socket path or group")
	}
	for _, item := range []struct {
		path string
		mode os.FileMode
		dir  bool
	}{{dir, 0750, true}, {filepath.Join(dir, name), 0660, false}} {
		info, err := os.Lstat(item.path)
		if err != nil {
			return nil, err
		}
		s, ok := info.Sys().(*syscall.Stat_t)
		if !ok || s.Uid != 0 || s.Gid != uint32(group) || info.Mode().Perm() != item.mode || (item.dir && !info.IsDir()) || (!item.dir && info.Mode()&os.ModeSocket == 0) {
			return nil, fmt.Errorf("untrusted socket path")
		}
	}
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: filepath.Join(dir, name), Net: "unix"})
	if err != nil {
		return nil, err
	}
	if _, err = Admit(conn, Policy{0: false}); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}
