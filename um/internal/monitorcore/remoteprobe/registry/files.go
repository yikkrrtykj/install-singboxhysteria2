package registry

// Shared filesystem primitives for the frozen registry contract: no-follow
// regular-file opens verified on the OPEN descriptor, bounded reads and the
// authority-gate plumbing. POSIX owner/group/mode mechanics live in the
// platform files.

import (
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"time"
)

const registryLockBudget = 2 * time.Second

// authorityFunc is the frozen POSIX owner/group/mode gate. A registry carries
// the gate it was constructed with; production is always authorityOK.
type authorityFunc = func(os.FileInfo, os.FileMode) error

// authorityCheck is the default gate. Unit tests on a non-root POSIX host may
// swap it for a permissive check; production code never reassigns it.
var authorityCheck authorityFunc = authorityOK

// sha256Bytes returns the SHA-256 of a byte slice as a fixed array.
func sha256Bytes(raw []byte) [32]byte { return sha256.Sum256(raw) }

// openRegular opens a regular, no-follow file and verifies it on the open
// descriptor: same object as before/after the open, regular, single-link and
// (POSIX) the frozen owner/group/mode.
func openRegular(path string, modeBits os.FileMode, authority authorityFunc) (*os.File, os.FileInfo, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, nil, ErrRegistry
	}
	if !before.Mode().IsRegular() {
		return nil, nil, ErrRegistry
	}
	file, err := os.OpenFile(path, os.O_RDONLY|noFollowFlag()|nonblockFlag(), 0)
	if err != nil {
		return nil, nil, ErrRegistry
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, nil, ErrRegistry
	}
	after, afterErr := os.Lstat(path)
	if afterErr != nil || !os.SameFile(before, info) || !os.SameFile(after, info) ||
		!info.Mode().IsRegular() || !singleLink(info) || authority(info, modeBits) != nil {
		_ = file.Close()
		return nil, nil, ErrRegistry
	}
	return file, info, nil
}

// readBounded reads at most limit bytes (the oracle's _read_bounded).
func readBounded(file *os.File, limit int) ([]byte, error) {
	buffer := make([]byte, 0, min(limit, 65536))
	remaining := limit
	for remaining > 0 {
		chunk := make([]byte, min(65536, remaining))
		count, err := file.Read(chunk)
		if count > 0 {
			buffer = append(buffer, chunk[:count]...)
			remaining -= count
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if count == 0 {
			break
		}
	}
	return buffer, nil
}

// readBoundedExact reads up to limit bytes and fails when the file is larger
// (the provisioner's bounded _read: E_P6_CAPACITY).
func readBoundedExact(file *os.File, limit int) ([]byte, error) {
	buffer := make([]byte, 0, min(limit, 65536))
	for len(buffer) <= limit {
		chunk := make([]byte, min(65536, limit+1-len(buffer)))
		count, err := file.Read(chunk)
		if count > 0 {
			buffer = append(buffer, chunk[:count]...)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if count == 0 {
			break
		}
	}
	if len(buffer) > limit {
		return nil, errCapacityClosed
	}
	return buffer, nil
}

// syncFile fsyncs an open file.
func syncFile(file *os.File) error { return file.Sync() }

// errCapacityClosed is the sanitized capacity sentinel used by size-bounded
// reads; provisioning maps it to its closed E_P6_CAPACITY code.
var errCapacityClosed = errors.New("registry: capacity")
