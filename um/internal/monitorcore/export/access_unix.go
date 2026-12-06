//go:build unix

package export

import "golang.org/x/sys/unix"

// checkAccess mirrors the oracle's os.access checks: the parent must be
// writable and executable by the monitor service user, and an existing export
// file must be writable by it. Without this the monitor would start, publish
// nothing, and look healthy.
func checkAccess(path string, isParent bool) error {
	mode := uint32(unix.W_OK)
	if isParent {
		mode |= unix.X_OK
	}
	if err := unix.Access(path, mode); err != nil {
		if isParent {
			return cfgErr("the export file parent directory is not writable by the monitor service user")
		}
		return cfgErr("the existing export file is not writable by the monitor service user")
	}
	return nil
}
