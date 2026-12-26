//go:build linux

package p6

import (
	"os"
	"path/filepath"
	"syscall"
)

// realFS is the production backend: the real filesystem with the POSIX identity
// and DAC fields the oracle enforces. The service runs on Linux; other platforms
// have no way to prove these rules and use the refusing backend instead.
type realFS struct{}

func newRealFS() fileSystem { return realFS{} }

func (realFS) Posix() bool { return true }

func metaFromInfo(info os.FileInfo) (fileMeta, error) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fileMeta{}, errPlatform
	}
	return fileMeta{
		Mode:    info.Mode(),
		UID:     stat.Uid,
		GID:     stat.Gid,
		Nlink:   uint64(stat.Nlink),
		Dev:     uint64(stat.Dev),
		Ino:     uint64(stat.Ino),
		Size:    info.Size(),
		MtimeNs: stat.Mtim.Nano(),
		CtimeNs: stat.Ctim.Nano(),
	}, nil
}

func (realFS) Lstat(path string) (fileMeta, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return fileMeta{}, err
	}
	return metaFromInfo(info)
}

func (realFS) OpenNoFollow(path string) (fileHandle, error) {
	// O_NOFOLLOW refuses a symlink at the final component; O_NONBLOCK keeps a
	// FIFO from blocking the read the way the oracle's os.open does. A
	// non-regular file is then refused by the fstat check.
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	return &realFile{file: file}, nil
}

func (realFS) ReadDir(path string) ([]string, error) {
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names, nil
}

func (realFS) Abs(path string) (string, error) { return filepath.Abs(path) }

func (realFS) Join(elem ...string) string { return filepath.Join(elem...) }

func (realFS) Dir(path string) string { return filepath.Dir(path) }

type realFile struct {
	file *os.File
}

func (f *realFile) Read(buffer []byte) (int, error) { return f.file.Read(buffer) }

func (f *realFile) Seek(offset int64, whence int) (int64, error) {
	return f.file.Seek(offset, whence)
}

func (f *realFile) Stat() (fileMeta, error) {
	info, err := f.file.Stat()
	if err != nil {
		return fileMeta{}, err
	}
	return metaFromInfo(info)
}

func (f *realFile) Close() error { return f.file.Close() }
