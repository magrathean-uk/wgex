// SPDX-License-Identifier: MIT
// Package state provides the Linux service-owned disk implementation of ports.State.
// Secret bytes must already be encrypted where encryption is required. Callers own
// and wipe their buffers. The local trust boundary is the service identity.
package state

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/magrathean-uk/wgex/engine/wgexd/contract"
	"github.com/magrathean-uk/wgex/engine/wgexd/ports"
	"golang.org/x/sys/unix"
)

var ErrUnsafe = errors.New("unsafe state path or ownership")

// ErrPublishUncertain means the replacement was renamed into place but the
// directory sync failed: the new contents may or may not survive a crash.
var ErrPublishUncertain = errors.New("state published but not durable")
var ErrClosed = errors.New("state store closed")

const temporaryPrefix = ".wgex-tmp-"

// fsync makes the entries of a directory durable; tests replace it to fail.
var fsync = unix.Fsync

type Store struct {
	mu                     sync.Mutex
	root, records, secrets int
	uid                    uint32
	closed                 bool
}

var _ ports.State = (*Store)(nil)

// Open opens or creates the final directory of an absolute path. Every path
// component is opened without following symlinks; parents must already exist.
// Existing service directories and files must have exactly the expected owner
// and permissions. The returned store must be closed by its owner. Only one store
// may be open for a path: opening removes what an interrupted write left behind.
func Open(path string) (*Store, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, ErrUnsafe
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	for i, part := range parts {
		if part == "" || part == "." || part == ".." {
			unix.Close(fd)
			return nil, ErrUnsafe
		}
		if i == len(parts)-1 {
			if err = unix.Mkdirat(fd, part, 0700); err != nil && !errors.Is(err, unix.EEXIST) {
				unix.Close(fd)
				return nil, err
			}
			// Also when it exists: the sync after an earlier mkdir may have failed.
			if err = fsync(fd); err != nil {
				unix.Close(fd)
				return nil, err
			}
		}
		next, e := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		unix.Close(fd)
		if e != nil {
			return nil, e
		}
		fd = next
	}
	s := &Store{root: fd, records: -1, secrets: -1, uid: uint32(os.Geteuid())}
	if err = s.checkDir(fd); err == nil {
		s.records, err = s.subdir("records")
	}
	if err == nil {
		s.secrets, err = s.subdir("secrets")
	}
	for _, dir := range []int{s.records, s.secrets} {
		if err == nil {
			err = s.removeTemporary(dir)
		}
	}
	if err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

// removeTemporary deletes the files of writes that a kill or crash interrupted.
// They can hold secrets, and no other method can name them. The directory is
// synced in any case: a change whose own sync failed before the last stop is
// read back as made, and a caller that repeats it is told so without a write.
func (s *Store) removeTemporary(dir int) error {
	fd, err := unix.Openat(dir, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), ".")
	defer f.Close()
	names, err := f.Readdirnames(-1)
	if err != nil {
		return err
	}
	for _, name := range names {
		if !strings.HasPrefix(name, temporaryPrefix) {
			continue
		}
		var st unix.Stat_t
		if err = unix.Fstatat(dir, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return err
		}
		if st.Mode&unix.S_IFMT != unix.S_IFREG {
			continue
		}
		if err = unix.Unlinkat(dir, name, 0); err != nil {
			return err
		}
	}
	return fsync(dir)
}
func (s *Store) checkDir(fd int) error {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Uid != s.uid || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&07777 != 0700 {
		return ErrUnsafe
	}
	return nil
}
func (s *Store) subdir(name string) (int, error) {
	err := unix.Mkdirat(s.root, name, 0700)
	if err != nil && !errors.Is(err, unix.EEXIST) {
		return -1, err
	}
	if err = fsync(s.root); err != nil {
		return -1, err
	}
	fd, err := unix.Openat(s.root, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	if err = s.checkDir(fd); err != nil {
		unix.Close(fd)
		return -1, err
	}
	return fd, nil
}
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	var err error
	for _, fd := range []int{s.records, s.secrets, s.root} {
		if fd >= 0 {
			err = errors.Join(err, unix.Close(fd))
		}
	}
	return err
}
func validName(name string) bool {
	return name != "" && name != "." && name != ".." && !strings.ContainsAny(name, "/\x00") && !strings.HasPrefix(name, temporaryPrefix)
}

// secretName accepts any name, "bundle/<profile>" among them: only the hash
// becomes a file name.
func secretName(owner contract.OwnerID, name string) (string, error) {
	if owner == "" || name == "" {
		return "", ErrUnsafe
	}
	h := sha256.New()
	fmt.Fprintf(h, "%d:", len(owner))
	h.Write([]byte(owner))
	h.Write([]byte(name))
	return hex.EncodeToString(h.Sum(nil)), nil
}
func (s *Store) checkFile(dir int, name string) (bool, error) {
	var st unix.Stat_t
	err := unix.Fstatat(dir, name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, unix.ENOENT) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if st.Uid != s.uid || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0600 || st.Nlink != 1 {
		return false, ErrUnsafe
	}
	return true, nil
}
func (s *Store) read(ctx context.Context, dir int, name string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.closed {
		return nil, ErrClosed
	}
	if !validName(name) {
		return nil, ErrUnsafe
	}
	ok, err := s.checkFile(dir, name)
	if err != nil || !ok {
		return nil, err
	}
	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var st unix.Stat_t
	if err = unix.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if st.Uid != s.uid || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0600 || st.Nlink != 1 {
		return nil, ErrUnsafe
	}
	return io.ReadAll(f)
}
func (s *Store) write(ctx context.Context, dir int, name string, data []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.closed {
		return ErrClosed
	}
	if !validName(name) {
		return ErrUnsafe
	}
	if _, err := s.checkFile(dir, name); err != nil {
		return err
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	tmp := temporaryPrefix + hex.EncodeToString(nonce[:])
	fd, err := unix.Openat(dir, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), tmp)
	defer unix.Unlinkat(dir, tmp, 0)
	// fchmod neutralises a restrictive process umask, without relaxing an existing file.
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if _, err = s.checkFile(dir, name); err != nil {
		return err
	}
	if err = unix.Renameat(dir, tmp, dir, name); err != nil {
		return err
	}
	if err = fsync(dir); err != nil {
		return fmt.Errorf("%w: %v", ErrPublishUncertain, err)
	}
	return nil
}
func (s *Store) delete(ctx context.Context, dir int, name string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.closed {
		return ErrClosed
	}
	if !validName(name) {
		return ErrUnsafe
	}
	ok, err := s.checkFile(dir, name)
	if err != nil {
		return err
	}
	// An absent file may be one whose removal was not synced yet, so that is
	// done before the caller forgets it.
	if ok {
		if err = unix.Unlinkat(dir, name, 0); err != nil {
			return err
		}
	}
	return fsync(dir)
}
func (s *Store) Read(c context.Context, n string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.read(c, s.records, n)
}
func (s *Store) Write(c context.Context, n string, b []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.write(c, s.records, n, b)
}
func (s *Store) Delete(c context.Context, n string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.delete(c, s.records, n)
}
func (s *Store) GetSecret(c context.Context, o contract.OwnerID, n string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, e := secretName(o, n)
	if e != nil {
		return nil, e
	}
	return s.read(c, s.secrets, k)
}
func (s *Store) PutSecret(c context.Context, o contract.OwnerID, n string, b []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, e := secretName(o, n)
	if e != nil {
		return e
	}
	return s.write(c, s.secrets, k, b)
}
func (s *Store) DeleteSecret(c context.Context, o contract.OwnerID, n string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, e := secretName(o, n)
	if e != nil {
		return e
	}
	return s.delete(c, s.secrets, k)
}
