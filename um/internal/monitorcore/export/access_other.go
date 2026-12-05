//go:build !unix

package export

// checkAccess has no portable equivalent outside POSIX. The mode bits that
// matter on those platforms (symlinks, directory-ness, regularity) are already
// checked in ValidateExportPath, so there is nothing to add here.
func checkAccess(path string, isParent bool) error { return nil }
