//go:build windows

package configtxn

// syncDir is a documented no-op on Windows, and that is a REAL gap rather than a
// convenience.
//
// Windows has no equivalent of fsync(2) on a directory. The handle can be opened with
// FILE_FLAG_BACKUP_SEMANTICS, but FlushFileBuffers on a directory handle returns
// ERROR_ACCESS_DENIED, and Go's os.Rename uses MoveFileEx without MOVEFILE_WRITE_THROUGH,
// so there is no supported way to ask the filesystem to commit the directory entry
// before we continue. Measured on windows-2022: `sync <dir>: Access is denied.`
//
// The consequence is precise and worth stating plainly: on Windows this package cannot
// promise that a completed replace survives a power loss. It promises that the replace
// is atomic and that the result is verified -- not that it is durable. Production runs
// on Linux under systemd, where syncdir_posix.go provides the full guarantee.
//
// Returning nil instead of an error is deliberate: an error here would make every
// transaction fail on a platform where the product is not deployed, and it would not
// make the rename any more durable. The gap is instead made visible through
// DurableDirectorySync, which callers and tests can assert on.
func syncDir(string) error { return nil }
