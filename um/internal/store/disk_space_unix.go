//go:build linux || darwin

package store

// E2 — the REAL free space of the filesystem holding a path, and a stable identity for it.
//
// Why not `pg_database_size` / a configured volume size
// ----------------------------------------------------
// Both were what the ladder used, and neither answers the question the ladder asks. The database's
// size says nothing about free space (a 40 GiB database on a 4 TiB volume is healthy; the same
// database on a 45 GiB volume is an outage waiting), and a configured total is a number an operator
// typed once — it cannot see a second filesystem, a resized volume, or WAL and backups sharing the
// same disk. The Owner's decision is explicit: measure the actual filesystems that hold the data,
// WAL, ledger, backups and temporary workspace.
//
// Bavail, not Bfree
// -----------------
// `Bfree` counts blocks reserved for root that the Center cannot spend. On the default ext4
// configuration that is 5 % of the volume — the difference between "this fits" and "the disk is
// full and PostgreSQL cannot write WAL". `Bavail` is what an unprivileged writer may actually use,
// so it is the honest headroom.

import (
	"fmt"
	"os"
	"syscall"
)

// volumeSpace reports total and available bytes for the filesystem holding path, plus an identity
// that is stable across paths on the same filesystem.
func volumeSpace(path string) (total, available int64, id string, err error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, 0, "", err
	}
	blockSize := int64(st.Bsize)
	total = int64(st.Blocks) * blockSize
	available = int64(st.Bavail) * blockSize
	info, statErr := os.Stat(path)
	if statErr != nil {
		return 0, 0, "", statErr
	}
	if sys, ok := info.Sys().(*syscall.Stat_t); ok {
		id = fmt.Sprintf("dev:%d", sys.Dev)
	}
	if id == "" {
		// No device number available: fall back to the path itself. Two paths on one volume are
		// then counted twice, which over-reports pressure in the SAFE direction (it can make the
		// Center more careful, never less).
		id = "path:" + path
	}
	return total, available, id, nil
}
