//go:build !windows

package store

// POSIX filesystem security and disk accounting. The same disciplines the
// oracle enforces: 0700/0600 authority, no-follow opens, owner checks.

import (
	"os"
	"syscall"
	"time"
)

func unixNow() int64 { return time.Now().Unix() }

func noFollowFlag() int { return syscall.O_NOFOLLOW }

// ownedByCurrentUser reports whether the file is owned by the effective user.
func ownedByCurrentUser(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	return int(stat.Uid) == os.Geteuid()
}

// CurrentEUID exposes the effective uid for authority gates.
func CurrentEUID() int { return os.Geteuid() }
