//go:build !windows

package resource

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

// checkPath refuses a path this store must not adopt.
//
// The rules are about what a path IS, not what it says: a symlink is refused
// everywhere (a link cannot redirect the store at a file the operator did not
// choose), a regular file must have exactly one link (a hard link cannot make the
// same bytes two owners), and the owner and mode must be exactly ours -- 0700 for the
// directory, 0600 for the file -- because a world-readable evidence database is a
// privacy defect no later check would catch.
func checkPath(path string, directory bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return errors.New("resource: unsafe host store")
	}
	if directory {
		if !info.IsDir() || info.Mode().Perm() != 0o700 {
			return errors.New("resource: unsafe host store")
		}
	} else {
		if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
			return errors.New("resource: unsafe host store")
		}
	}
	stats, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("resource: unsafe host store")
	}
	if int(stats.Uid) != os.Geteuid() {
		return errors.New("resource: unsafe host ownership")
	}
	if !directory && stats.Nlink != 1 {
		return errors.New("resource: unsafe host store")
	}
	return nil
}

// diskPercentUsed reports the used fraction of the filesystem holding path.
func diskPercentUsed(path string) (*float64, error) {
	var stats syscall.Statfs_t
	if err := syscall.Statfs(filepath.Clean(path), &stats); err != nil {
		return nil, err
	}
	if stats.Blocks == 0 || stats.Bavail > stats.Blocks {
		return nil, errors.New("resource: unusable statvfs")
	}
	percent := 100.0 * (1 - float64(stats.Bavail)/float64(stats.Blocks))
	return &percent, nil
}
