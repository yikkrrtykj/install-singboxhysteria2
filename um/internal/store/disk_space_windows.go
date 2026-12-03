//go:build windows

package store

// E2 — the REAL free space of the volume holding a path, and a stable identity for it.
// See `disk_space_unix.go` for why the measurement is taken from the filesystem rather than from
// `pg_database_size` or a configured total.

import (
	"strings"

	"golang.org/x/sys/windows"
)

// volumeSpace reports total and available bytes for the volume holding path.
//
// `freeBytesAvailableToCaller` is used rather than `totalNumberOfFreeBytes`: the former accounts
// for the caller's disk quota, so it is the headroom the Center can actually spend. The latter
// would over-report on a quota-limited volume and the Center would write until it failed.
func volumeSpace(path string) (total, available int64, id string, err error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, 0, "", err
	}
	var freeToCaller, totalBytes, totalFree uint64
	if err := windows.GetDiskFreeSpaceEx(p, &freeToCaller, &totalBytes, &totalFree); err != nil {
		return 0, 0, "", err
	}
	root, err := volumeRoot(path)
	if err != nil {
		return 0, 0, "", err
	}
	return int64(totalBytes), int64(freeToCaller), "volume:" + strings.ToUpper(root), nil
}

// volumeRoot returns the mount point of the volume containing path, so `C:\pgdata` and
// `C:\backups` are recognised as ONE volume instead of being counted twice.
func volumeRoot(path string) (string, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	buf := make([]uint16, windows.MAX_LONG_PATH)
	if err := windows.GetVolumePathName(p, &buf[0], uint32(len(buf))); err != nil {
		return "", err
	}
	return windows.UTF16ToString(buf), nil
}
