//go:build !windows

package registry

// POSIX implementation of the frozen registry authority: owner/group/mode
// bits, no-follow opens (including openat into the verified key directory),
// directory fsync and flock-based publication fences.

import (
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

const posixHost = true

func noFollowFlag() int { return syscall.O_NOFOLLOW }
func nonblockFlag() int { return syscall.O_NONBLOCK }
func currentEUID() int  { return os.Geteuid() }

func fileOwner(info os.FileInfo) (uint32, uint32, bool) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return stat.Uid, stat.Gid, true
}

func singleLink(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	return stat.Nlink == 1
}

func serviceGID() (int, error) {
	group, err := user.LookupGroup("sboxweb")
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(group.Gid)
}

func authorityOK(info os.FileInfo, modeBits os.FileMode) error {
	gid, err := serviceGID()
	if err != nil {
		return ErrRegistry
	}
	uid, fileGID, ok := fileOwner(info)
	if !ok || uid != 0 || int(fileGID) != gid || info.Mode().Perm() != modeBits {
		return ErrRegistry
	}
	return nil
}

func setFileOwner(file *os.File, uid, gid int) error    { return file.Chown(uid, gid) }
func setFileMode(file *os.File, mode os.FileMode) error { return file.Chmod(mode) }
func setPathOwner(path string, uid, gid int) error      { return os.Chown(path, uid, gid) }
func setPathMode(path string, mode os.FileMode) error   { return os.Chmod(path, mode) }

func syncDirectory(path string) error {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer func() { _ = syscall.Close(fd) }()
	return syscall.Fsync(fd)
}

func flockFile(file *os.File, exclusive bool, budget time.Duration) error {
	operation := syscall.LOCK_SH | syscall.LOCK_NB
	if exclusive {
		operation = syscall.LOCK_EX | syscall.LOCK_NB
	}
	deadline := time.Now().Add(budget)
	for {
		err := syscall.Flock(int(file.Fd()), operation)
		if err == nil {
			return nil
		}
		if err != syscall.EWOULDBLOCK && err != syscall.EAGAIN {
			return err
		}
		if time.Now().After(deadline) {
			return ErrRegistryBusy
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// openKeyInDir opens the key directory as a real directory object, verifies it
// on the open descriptor, then opens the key relative to that descriptor so a
// directory swap cannot redirect the read.
func openKeyInDir(dirPath, name string, modeBits os.FileMode, authority authorityFunc) (*os.File, os.FileInfo, error) {
	before, err := os.Lstat(dirPath)
	if err != nil || !before.IsDir() {
		return nil, nil, ErrRegistry
	}
	if err := authority(before, 0o750); err != nil {
		return nil, nil, err
	}
	dirFD, err := syscall.Open(dirPath, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, nil, ErrRegistry
	}
	directory := os.NewFile(uintptr(dirFD), dirPath)
	opened, err := directory.Stat()
	if err != nil {
		_ = directory.Close()
		return nil, nil, ErrRegistry
	}
	after, afterErr := os.Lstat(dirPath)
	if afterErr != nil || !os.SameFile(before, opened) || !os.SameFile(after, opened) ||
		authority(opened, 0o750) != nil {
		_ = directory.Close()
		return nil, nil, ErrRegistry
	}
	keyPath := filepath.Join(dirPath, name)
	beforeKey, err := os.Lstat(keyPath)
	if err != nil || !beforeKey.Mode().IsRegular() {
		_ = directory.Close()
		return nil, nil, ErrRegistry
	}
	keyFD, err := syscall.Openat(dirFD, name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	_ = directory.Close()
	if err != nil {
		return nil, nil, ErrRegistry
	}
	keyFile := os.NewFile(uintptr(keyFD), keyPath)
	info, err := keyFile.Stat()
	if err != nil {
		_ = keyFile.Close()
		return nil, nil, ErrRegistry
	}
	afterKey, afterKeyErr := os.Lstat(keyPath)
	if afterKeyErr != nil || !os.SameFile(beforeKey, info) || !os.SameFile(afterKey, info) ||
		!info.Mode().IsRegular() || !singleLink(info) || authority(info, modeBits) != nil {
		_ = keyFile.Close()
		return nil, nil, ErrRegistry
	}
	return keyFile, info, nil
}
