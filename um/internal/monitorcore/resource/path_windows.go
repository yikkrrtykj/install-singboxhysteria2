//go:build windows

package resource

import (
	"errors"
	"os"
)

// checkPath on Windows checks only what Windows can express: not a link, and the
// right kind of object.
//
// The mode and owner checks are deliberately absent rather than approximated. Windows
// reports synthesized permission bits that mean nothing here, and an ownership model
// that is enforced by the parent directory's ACL. Asserting a POSIX mode would be a
// check that always passes, which is worse than a check that is honestly not made --
// and the oracle skips the same two checks off POSIX.
func checkPath(path string, directory bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return errors.New("resource: unsafe host store")
	}
	if directory {
		if !info.IsDir() {
			return errors.New("resource: unsafe host store")
		}
		return nil
	}
	if !info.Mode().IsRegular() {
		return errors.New("resource: unsafe host store")
	}
	return nil
}

// diskPercentUsed has no Windows equivalent of statvfs, so the disk column stays
// unmeasured rather than invented.
func diskPercentUsed(string) (*float64, error) {
	return nil, errors.New("resource: no statvfs on this platform")
}
