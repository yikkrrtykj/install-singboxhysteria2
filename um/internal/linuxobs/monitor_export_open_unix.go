//go:build unix && !linux

package linuxobs

import (
	"os"
	"path/filepath"
	"syscall"
)

// openAndVerifyMonitorExportFile opens the export read-only without following a
// final symlink (O_NOFOLLOW) and with O_NONBLOCK so a FIFO cannot block before
// fstat rejects it. Full Linux descriptor-relative openat + xattr ACL checks
// live in monitor_export_open_linux.go.
func openAndVerifyMonitorExportFile(
	path string,
	expectedOwnerUID, expectedGroupGID uint32,
	expectedMode uint32,
	_, _ string,
) (*os.File, os.FileInfo, error) {
	if os.Getuid() <= 0 {
		return nil, nil, errMonitorExportNotRegular
	}
	clean := filepath.Clean(path)
	for current := clean; ; current = filepath.Dir(current) {
		component, statErr := os.Lstat(current)
		if statErr != nil {
			return nil, nil, statErr
		}
		if component.Mode()&os.ModeSymlink != 0 {
			return nil, nil, errMonitorExportNotRegular
		}
		if parent := filepath.Dir(current); parent == current {
			break
		}
	}
	fd, err := syscall.Open(clean, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	file := os.NewFile(uintptr(fd), clean)
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		_ = file.Close()
		return nil, nil, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		_ = file.Close()
		return nil, nil, errMonitorExportNotRegular
	}
	if st.Uid == 0 || st.Uid != expectedOwnerUID || st.Gid == 0 || st.Gid != expectedGroupGID {
		_ = file.Close()
		return nil, nil, errMonitorExportNotRegular
	}
	if uint32(st.Mode)&0o7777 != expectedMode {
		_ = file.Close()
		return nil, nil, errMonitorExportNotRegular
	}
	opened, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, nil, err
	}
	return file, opened, nil
}
