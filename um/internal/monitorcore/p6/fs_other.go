//go:build !linux

package p6

import "path/filepath"

// realFS on a non-Linux platform cannot prove the POSIX ownership, link-count
// and mode rules the oracle enforces (Windows has no uid/gid, no link count and
// synthesises permission bits). It therefore refuses closed: every reader
// reports its unavailable/artifact code, exactly like the Python oracle refusing
// when os.name != 'posix'. The tests prove the rules through the synthetic
// backend; this type is never the synthetic backend.
type realFS struct{}

func newRealFS() fileSystem { return realFS{} }

func (realFS) Posix() bool { return false }

func (realFS) Lstat(string) (fileMeta, error) { return fileMeta{}, errPlatform }

func (realFS) OpenNoFollow(string) (fileHandle, error) { return nil, errPlatform }

func (realFS) ReadDir(string) ([]string, error) { return nil, errPlatform }

func (realFS) Abs(path string) (string, error) { return filepath.Abs(path) }

func (realFS) Join(elem ...string) string { return filepath.Join(elem...) }

func (realFS) Dir(path string) string { return filepath.Dir(path) }
