//go:build windows

package store

// Windows keeps the oracle's non-POSIX behaviour: shape checks still run, but
// uid/gid/mode authority is not enforced and there is no O_NOFOLLOW.

import (
	"os"
	"time"
)

func unixNow() int64 { return time.Now().Unix() }

func noFollowFlag() int { return 0 }

func ownedByCurrentUser(os.FileInfo) bool { return true }

// CurrentEUID is meaningless on Windows; authority gates are POSIX-only.
func CurrentEUID() int { return -1 }
