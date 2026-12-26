//go:build windows

package registry

// Windows keeps the oracle's non-POSIX shape checks: regular/no-follow paths
// are verified by lstat/open/stat object identity, while uid/gid/mode authority
// and flock fences are POSIX-only. A managed (lock-anchored) registry therefore
// refuses to authenticate on this host, exactly like the oracle's
// "managed registry requires POSIX locking".

import (
	"os"
	"path/filepath"
	"time"
)

const posixHost = false

func noFollowFlag() int { return 0 }
func nonblockFlag() int { return 0 }
func currentEUID() int  { return -1 }

func fileOwner(os.FileInfo) (uint32, uint32, bool) { return 0, 0, false }
func singleLink(os.FileInfo) bool                  { return true }

func serviceGID() (int, error) { return -1, ErrRegistry }

func authorityOK(os.FileInfo, os.FileMode) error { return nil }

func setFileOwner(*os.File, int, int) error             { return nil }
func setFileMode(file *os.File, mode os.FileMode) error { return file.Chmod(mode) }
func setPathOwner(string, int, int) error               { return nil }
func setPathMode(path string, mode os.FileMode) error   { return os.Chmod(path, mode) }

func syncDirectory(string) error { return nil }

// flockFile is a no-op on Windows: a production provisioning worker is refused
// at construction, so only fixture lifecycles reach this path.
func flockFile(*os.File, bool, time.Duration) error { return nil }

// openKeyInDir verifies the key directory is a real directory and then opens
// the key by path (the non-dir_fd branch of the oracle).
func openKeyInDir(dirPath, name string, modeBits os.FileMode, authority authorityFunc) (*os.File, os.FileInfo, error) {
	info, err := os.Lstat(dirPath)
	if err != nil || !info.IsDir() {
		return nil, nil, ErrRegistry
	}
	if err := authority(info, 0o750); err != nil {
		return nil, nil, err
	}
	return openRegular(filepath.Join(dirPath, name), modeBits, authority)
}
