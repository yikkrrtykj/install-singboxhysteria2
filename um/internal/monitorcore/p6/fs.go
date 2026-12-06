package p6

import (
	"io"
	"os"
)

// fileMeta is the POSIX stat subset the oracle's DAC rules read. Mode is a Go
// os.FileMode (which keeps the same permission bits and carries the type bits as
// Go's ModeDir/ModeSymlink/...), so the readers work unchanged for the real
// filesystem and for the synthetic one the tests use.
type fileMeta struct {
	Mode    os.FileMode
	UID     uint32
	GID     uint32
	Nlink   uint64
	Dev     uint64
	Ino     uint64
	Size    int64
	MtimeNs int64
	CtimeNs int64
}

func (m fileMeta) perm() os.FileMode { return m.Mode.Perm() }

// fileHandle is one opened file. It is seekable because the distribution
// verifier reads the central directory from the end and the quality package
// re-reads the software after digesting it.
type fileHandle interface {
	io.ReadSeeker
	Stat() (fileMeta, error)
	Close() error
}

// fileSystem is the only filesystem surface the readers use. Production wires
// the real OS implementation; tests inject a synthetic one so the POSIX rules
// can be proven on platforms (Windows) that cannot express them natively. The
// seam is unexported: a handler can never select it.
//
// Abs/Join/Dir are part of the backend because path SYNTAX is a property of the
// filesystem, not of the process: the oracle is a POSIX program, so its abspath
// and its parent walk are slash paths. The real backend delegates to
// path/filepath (identical on the Linux service platform); the synthetic backend
// uses the slash-only path package so the same fixtures run on Windows.
type fileSystem interface {
	// Posix reports whether this backend can prove POSIX ownership/mode rules.
	// A false answer makes every reader refuse closed, the way the Python
	// oracle refuses when os.name != 'posix'.
	Posix() bool
	Lstat(path string) (fileMeta, error)
	OpenNoFollow(path string) (fileHandle, error)
	ReadDir(path string) ([]string, error)
	Abs(path string) (string, error)
	Join(elem ...string) string
	Dir(path string) string
}

// defaultFS is the process-wide backend. It is a variable only so the tests can
// substitute a synthetic backend; production never assigns it.
var defaultFS fileSystem = newRealFS()
