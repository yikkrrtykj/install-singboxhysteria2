package monitorservice

// The data-directory admission rule, shared with the Python oracle.
//
// The state directory is the one place the Monitor keeps private data: auth.json,
// access.json, the history database under diagnostics/ and the host-evidence store.
// monitor-v2's ensure_data_dir() (monitor-v2/webapp.py) creates it and narrows it to
// the owner on POSIX at startup. The Go runtime has to do the same:
//
//   - the host-evidence store refuses a data root whose mode is not exactly 0700
//     (resource.checkPath: "a world-readable evidence database is a privacy defect"),
//     so a data dir created 0755 -- e.g. by systemd's default StateDirectory= mode or
//     by an operator's plain mkdir -- silently degrades that plane with no error the
//     operator can see; and
//   - history.Open used to perform this chmod incidentally, because the history
//     database lived in the data dir itself. Since it moved to
//     <data-dir>/diagnostics (the Python layout an upgrade has to share), the data
//     root is no longer narrowed by that call.
//
// Matching the oracle makes an upgraded Python install and a fresh Go install
// converge on the same on-disk permissions, and keeps the requirement explicit
// instead of a side effect of whichever store happens to open first.
//
// A failure here is not fatal: each storage plane degrades on its own (a refused
// history path still leaves the dashboard serving), which is how the oracle treats a
// failed chmod -- it ignores OSError and continues.

import (
	"os"
	"runtime"
)

// ensureDataDir creates the state directory when it is missing and restricts it to
// the owner on POSIX. It is best effort: a path that cannot be created or chmodded
// is left for the individual planes to refuse, exactly as before.
func ensureDataDir(dataDir string) {
	if dataDir == "" {
		return
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return
	}
	if runtime.GOOS == "windows" {
		return
	}
	_ = os.Chmod(dataDir, 0o700)
}
