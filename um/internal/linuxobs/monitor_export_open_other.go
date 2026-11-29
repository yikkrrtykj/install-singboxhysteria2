//go:build !unix

package linuxobs

import (
	"os"
	"path/filepath"
)

// openAndVerifyMonitorExportFile is the non-Unix fallback used only so package
// compilation and unit tests work on Windows development/CI hosts. Runtime
// monitor_export collection is Linux-only; ValidateMonitorExportAuth has already
// enforced non-zero owner/group and exact 0640 mode before reaching here.
func openAndVerifyMonitorExportFile(
	path string,
	_, _ uint32,
	_ uint32,
	_, _ string,
) (*os.File, os.FileInfo, error) {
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
	file, err := os.Open(clean)
	if err != nil {
		return nil, nil, err
	}
	opened, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, nil, err
	}
	if !opened.Mode().IsRegular() {
		_ = file.Close()
		return nil, nil, errMonitorExportNotRegular
	}
	return file, opened, nil
}
