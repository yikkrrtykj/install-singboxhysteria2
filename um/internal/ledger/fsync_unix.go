//go:build linux || darwin

package ledger

import (
	"os"
	"syscall"
)

// syncDirSupport reports whether this platform supports fsync on a directory.
func syncDirSupport() bool { return true }

func init() {
	// Directory fsync on Unix is what makes a rename durable; keep the syscall
	// import explicit so a future refactor cannot silently drop it.
	_ = syscall.Fsync
	_ = os.Open
}
