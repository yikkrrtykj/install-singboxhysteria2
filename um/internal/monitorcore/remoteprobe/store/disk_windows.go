//go:build windows

package store

// Free-space accounting via the Win32 API. golang.org/x/sys/windows is already
// a reviewed direct dependency of this module.

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

func diskFreeBytes(directory string) (uint64, error) {
	path, err := windows.UTF16PtrFromString(directory)
	if err != nil {
		return 0, err
	}
	var available, total, totalFree uint64
	if err := windows.GetDiskFreeSpaceEx(path, &available, &total, &totalFree); err != nil {
		return 0, err
	}
	_ = unsafe.Sizeof(available)
	return available, nil
}
