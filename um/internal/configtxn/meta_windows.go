//go:build windows

package configtxn

import "os"

// linkCount is unknown on Windows, and that is recorded rather than guessed.
//
// os.FileInfo.Sys() there carries Win32FileAttributeData, which has no link count, and
// the Windows API for one (GetFileInformationByHandle) needs a handle this helper does
// not have. Returning ok=false means "no opinion": the caller skips the check instead of
// pretending the file has one link. Production is Linux, where meta_unix.go answers it.
func linkCount(os.FileInfo) (uint64, bool) { return 0, false }

// unsafeDirectoryMode is unknown on Windows for a different reason than linkCount:
// Go synthesises 0666 for files and 0777 for directories there, so the POSIX write bits
// carry no information about the actual ACL. Reporting known=false skips the check
// instead of failing every commit on a platform where the answer would be fiction.
// Production is Linux, where meta_unix.go answers it from the real mode.
func unsafeDirectoryMode(os.FileInfo) (unsafe, known bool) { return false, false }
