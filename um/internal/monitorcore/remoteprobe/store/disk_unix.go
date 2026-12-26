//go:build !windows

package store

// Free-space accounting via statfs; no path substitution, the store directory
// itself is measured.

import "syscall"

func diskFreeBytes(directory string) (uint64, error) {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(directory, &stat); err != nil {
		return 0, err
	}
	return uint64(stat.Bavail) * uint64(stat.Bsize), nil
}
