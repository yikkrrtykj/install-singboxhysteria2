//go:build !windows

package configtxn

import "os"

// syncDir flushes a directory so that a rename inside it survives a power loss.
//
// This is the step that makes "the journal says replace" and "the live bytes are the
// new ones" agree after a crash. Without it the rename lives only in the page cache and
// a power loss can restore the old bytes while the journal already moved on -- the exact
// state the journal exists to rule out.
func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
