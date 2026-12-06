// Package p6 ports the P6 client-delivery read paths of the Python Monitor
// (monitor-v2/web/p6_bundle.py, p6_windows_bundle.py, quality_distribution.py and
// the artifact/distribution readers in monitor-v2/p6_artifact.py and
// monitor-v2/p6_distribution.py) without importing an HTTP server, a database or
// the privileged RPC transport.
//
// SECURITY MODEL. Every function here is a read of ROOT-PUBLISHED material that
// is about to be handed to an unprivileged browser session together with that
// device's credentials. The port preserves the oracle's fail-closed rules; none
// of them is "simplified" to make a fixture easier:
//
//   - authority directories: every ancestor from the file to "/" must be a
//     root-owned directory with no group/other write bits (and, for the
//     artifact root and each immutable release directory, the exact 0:0 0755
//     DAC and world-execute bit);
//   - file identity: regular file, owned 0:0, mode 0644 (0640 for the private
//     per-device quality pair), link count 1, opened with O_NOFOLLOW, and the
//     (device, inode) identity must be identical before/at/after open;
//   - bounded reads: every metadata document is read with a limit+1 read and a
//     size comparison, and every payload is digest- and size-checked against
//     the manifest that the publication pointer names;
//   - immutable release: current.json -> 64-hex directory -> release.json whose
//     SHA-256 is the directory name, and whose archive digest is the pointer;
//   - recipient binding: the quality publication is keyed by
//     SHA-256(name NUL device) and the per-device pair must match the requested
//     canonical name/device exactly;
//   - strict JSON: duplicate object keys are refused (the oracle's
//     object_pairs_hook), as are trailing bytes;
//   - no caching: nothing here memoises a verified publication. The oracle
//     re-reads and re-verifies per response because a cached "verified" copy
//     would keep serving bytes after the on-disk publication changed.
//
// PLATFORM. The DAC rules above are POSIX rules. The production reader uses the
// real filesystem only on Linux (the service platform); on every other platform
// the readers refuse closed, exactly like the Python oracle refuses when
// os.name != 'posix'. Tests inject a synthetic fileSystem so every rule can be
// exercised on any development platform; the injection seam is unexported and
// is never reachable from a handler.
//
// The package adds no external dependency. It reuses the already-reviewed
// monitorcore/pyval encoder for the byte-exact json.dumps(sort_keys=True,
// separators=(",", ":"), allow_nan=False) form the manifests depend on.
//
// SCOPE OF THE PORT. This is the Monitor SERVICE's read side. The root-only
// publication/write half of monitor-v2/p6_distribution.py (publish, retire,
// staging, pointer swap, lab->production promotion) is not ported: the Go
// service never publishes a distribution or a quality release, and the reviewed
// root CLI tools (tools/publish-p6-windows.py, tools/publish-quality-windows.py,
// tools/build-*) remain the sole publication authority. The package also does
// not wire HTTP; it returns the attachment header set and closed error codes so
// the monitorweb surface can emit them without re-deriving any rule.
package p6
