//go:build !windows

package configtxn

import (
	"os"
	"syscall"
)

// linkCount reports how many hard links point at a regular file.
//
// It matters because a rename moves the NAME, not the bytes: if the candidate is
// hard-linked to a file somebody else can still write, then after the commit the live
// configuration shares its storage with a path outside the transaction. The commit
// would be verified and then quietly mutable. A candidate produced by mktemp has one
// link; a candidate with more was placed there deliberately.
func linkCount(fi os.FileInfo) (uint64, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return uint64(st.Nlink), true
}

// unsafeDirectoryMode reports whether the permission bits let somebody other than the
// owner write into a directory.
//
// It is the one check that no amount of work inside the transaction can compensate for:
// whoever can write to the live config's directory can rename their own file over the
// live path at any moment, including immediately after a verified commit. Committing
// into such a directory would produce a config that was proven correct and then became
// unproven, so the step refuses instead.
func unsafeDirectoryMode(fi os.FileInfo) (unsafe, known bool) {
	return fi.Mode().Perm()&0o022 != 0, true
}
