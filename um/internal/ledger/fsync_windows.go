//go:build windows

package ledger

// syncDirSupport reports whether this platform supports fsync on a directory.
// Windows cannot fsync a directory handle; renames are durable by the filesystem
// journal, so the checkpoint publication path degrades to that guarantee.
func syncDirSupport() bool { return false }
