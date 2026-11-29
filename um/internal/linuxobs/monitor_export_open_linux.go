//go:build linux

package linuxobs

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

var (
	errMonitorExportDirInvalid    = errors.New("linuxobs: monitor export directory failed authorization check")
	errMonitorExportACLInvalid    = errors.New("linuxobs: monitor export has disallowed POSIX ACL")
	errMonitorExportGroupMembers  = errors.New("linuxobs: monitor export group has unauthorized members")
	errMonitorExportRootForbidden = errors.New("linuxobs: monitor export reader must not run as root")
)

// openAndVerifyMonitorExportFile opens the monitor export on Linux using
// descriptor-relative traversal (openat with O_DIRECTORY|O_NOFOLLOW at every
// directory component) and O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK for the
// final file so neither a symlink swap nor a FIFO can redirect or block the
// agent. Every owner/group/mode/ACL check runs on the actual open file
// descriptors (fstat + fgetxattr), never on pre-open path metadata.
func openAndVerifyMonitorExportFile(
	path string,
	expectedOwnerUID, expectedGroupGID uint32,
	expectedMode uint32,
	groupFile, passwdFile string,
) (*os.File, os.FileInfo, error) {
	euid, err := readLinuxProcessEffectiveUID()
	if err != nil || euid == 0 {
		return nil, nil, errMonitorExportRootForbidden
	}
	if err := verifyExportGroupMembership(expectedGroupGID, euid, groupFile, passwdFile); err != nil {
		return nil, nil, err
	}
	clean := filepath.Clean(path)
	trimmed := strings.TrimPrefix(clean, "/")
	if trimmed == "" {
		return nil, nil, errMonitorExportPathInvalid
	}
	parts := strings.Split(trimmed, "/")
	if len(parts) < 2 {
		return nil, nil, errMonitorExportDirInvalid
	}

	dirFD, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		if dirFD >= 0 {
			_ = syscall.Close(dirFD)
		}
	}()

	for _, component := range parts[:len(parts)-1] {
		if component == "" || component == "." || component == ".." {
			return nil, nil, errMonitorExportPathInvalid
		}
		nextFD, openErr := syscall.Openat(
			dirFD,
			component,
			syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC,
			0,
		)
		if openErr != nil {
			return nil, nil, openErr
		}
		_ = syscall.Close(dirFD)
		dirFD = nextFD
	}

	// Verify the actual opened parent directory descriptor (2750, owner, group, no ACL).
	var dirStat syscall.Stat_t
	if err := syscall.Fstat(dirFD, &dirStat); err != nil {
		return nil, nil, err
	}
	if dirStat.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		return nil, nil, errMonitorExportDirInvalid
	}
	if dirStat.Uid == 0 || dirStat.Uid != expectedOwnerUID || dirStat.Gid == 0 || dirStat.Gid != expectedGroupGID {
		return nil, nil, errMonitorExportDirInvalid
	}
	if dirStat.Mode&0o7777 != MonitorExportRequiredDirMode {
		return nil, nil, errMonitorExportDirInvalid
	}
	if err := verifyFDHasNoExtendedPOSIXACL(dirFD); err != nil {
		return nil, nil, err
	}

	// Open the final component relative to the verified parent directory fd.
	// O_NONBLOCK ensures a FIFO cannot block the agent indefinitely before fstat.
	baseName := parts[len(parts)-1]
	fileFD, err := syscall.Openat(
		dirFD,
		baseName,
		syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK,
		0,
	)
	if err != nil {
		return nil, nil, err
	}
	file := os.NewFile(uintptr(fileFD), clean)

	var fileStat syscall.Stat_t
	if err := syscall.Fstat(fileFD, &fileStat); err != nil {
		_ = file.Close()
		return nil, nil, err
	}
	if fileStat.Mode&syscall.S_IFMT != syscall.S_IFREG {
		_ = file.Close()
		return nil, nil, errMonitorExportNotRegular
	}
	if fileStat.Uid == 0 || fileStat.Uid != expectedOwnerUID || fileStat.Gid == 0 || fileStat.Gid != expectedGroupGID {
		_ = file.Close()
		return nil, nil, errMonitorExportNotRegular
	}
	if fileStat.Mode&0o7777 != expectedMode {
		_ = file.Close()
		return nil, nil, errMonitorExportNotRegular
	}
	if err := verifyFDHasNoExtendedPOSIXACL(fileFD); err != nil {
		_ = file.Close()
		return nil, nil, err
	}
	opened, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, nil, err
	}
	return file, opened, nil
}

// verifyFDHasNoExtendedPOSIXACL fails closed if the open descriptor carries a
// default POSIX ACL or any extended access ACL entry (ACL_USER, ACL_GROUP,
// ACL_MASK, or malformed xattr). Minimal 3-entry base POSIX ACLs (owner/group/
// other only) are equivalent to mode bits and allowed if synthesized by the FS.
func verifyFDHasNoExtendedPOSIXACL(fd int) error {
	// Any default ACL on directory or file is disallowed by rev-7 §4.1 ("no ACL").
	hasDefault, defBuf, err := fgetxattrRaw(fd, "system.posix_acl_default")
	if err != nil {
		return err
	}
	if hasDefault && len(defBuf) > 0 {
		return errMonitorExportACLInvalid
	}
	hasAccess, accBuf, err := fgetxattrRaw(fd, "system.posix_acl_access")
	if err != nil {
		return err
	}
	if !hasAccess || len(accBuf) == 0 {
		return nil
	}
	if isExtendedPOSIXACL(accBuf) {
		return errMonitorExportACLInvalid
	}
	return nil
}

func fgetxattrRaw(fd int, attr string) (bool, []byte, error) {
	namePtr, err := syscall.BytePtrFromString(attr)
	if err != nil {
		return false, nil, errMonitorExportACLInvalid
	}
	r1, _, errno := syscall.Syscall6(
		syscall.SYS_FGETXATTR,
		uintptr(fd),
		uintptr(unsafe.Pointer(namePtr)),
		0,
		0,
		0,
		0,
	)
	if errno != 0 {
		if errno == syscall.ENODATA || errno == syscall.EOPNOTSUPP || errno == syscall.ENOSYS {
			return false, nil, nil
		}
		return false, nil, errMonitorExportACLInvalid
	}
	size := int(r1)
	if size <= 0 {
		return false, nil, nil
	}
	if size > 65536 {
		return true, nil, errMonitorExportACLInvalid
	}
	buf := make([]byte, size)
	r2, _, errno2 := syscall.Syscall6(
		syscall.SYS_FGETXATTR,
		uintptr(fd),
		uintptr(unsafe.Pointer(namePtr)),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		0,
		0,
	)
	if errno2 != 0 {
		if errno2 == syscall.ENODATA || errno2 == syscall.EOPNOTSUPP || errno2 == syscall.ENOSYS {
			return false, nil, nil
		}
		return false, nil, errMonitorExportACLInvalid
	}
	return true, buf[:int(r2)], nil
}

// isExtendedPOSIXACL parses Linux posix_acl_xattr_header (4 bytes version=2)
// followed by 8-byte posix_acl_xattr_entry structs (little-endian e_tag uint16,
// e_perm uint16, e_id uint32). Only ACL_USER_OBJ (0x01), ACL_GROUP_OBJ (0x04),
// and ACL_OTHER (0x20) are base mode entries; any other tag (ACL_USER 0x02,
// ACL_GROUP 0x08, ACL_MASK 0x10) or malformed payload is treated as extended.
func isExtendedPOSIXACL(raw []byte) bool {
	if len(raw) < 4 || (len(raw)-4)%8 != 0 {
		return true
	}
	version := uint32(raw[0]) | uint32(raw[1])<<8 | uint32(raw[2])<<16 | uint32(raw[3])<<24
	if version != 2 {
		return true
	}
	for off := 4; off < len(raw); off += 8 {
		tag := uint16(raw[off]) | uint16(raw[off+1])<<8
		switch tag {
		case 0x01, 0x04, 0x20:
		default:
			return true
		}
	}
	return false
}

// readLinuxProcessEffectiveUID reads real/effective/saved/fs UIDs from
// /proc/self/status purely read-only. If any UID is 0 (root or setuid-root) or
// /proc/self/status is unreadable, it fails closed.
func readLinuxProcessEffectiveUID() (uint32, error) {
	f, err := os.Open("/proc/self/status")
	if err != nil {
		return 0, errMonitorExportRootForbidden
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "Uid:") {
			continue
		}
		fields := strings.Fields(strings.TrimPrefix(line, "Uid:"))
		if len(fields) < 4 {
			return 0, errMonitorExportRootForbidden
		}
		var euid uint32
		for idx, tok := range fields[:4] {
			v, parseErr := strconv.ParseUint(tok, 10, 32)
			if parseErr != nil || v == 0 {
				return 0, errMonitorExportRootForbidden
			}
			if idx == 1 {
				euid = uint32(v)
			}
		}
		return euid, nil
	}
	return 0, errMonitorExportRootForbidden
}

// verifyExportGroupMembership enforces the rev-7 §4.1 dedicated reader-group
// invariant: the configured export group must exist, contain no supplementary
// member other than the current non-root agent user, and must not be the
// primary group of any other user (including root or the monitor user).
func verifyExportGroupMembership(groupGID, euid uint32, groupFile, passwdFile string) error {
	if groupFile == "" {
		groupFile = "/etc/group"
	}
	if passwdFile == "" {
		passwdFile = "/etc/passwd"
	}
	currentUser, err := checkPasswdForExportGroup(passwdFile, groupGID, euid)
	if err != nil {
		return err
	}
	return checkGroupFileMembers(groupFile, groupGID, currentUser)
}

func checkPasswdForExportGroup(passwdFile string, groupGID, euid uint32) (string, error) {
	f, err := os.Open(passwdFile)
	if err != nil {
		return "", errMonitorExportGroupMembers
	}
	defer f.Close()
	currentUser := ""
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) < 4 {
			continue
		}
		uid, err1 := strconv.ParseUint(fields[2], 10, 32)
		gid, err2 := strconv.ParseUint(fields[3], 10, 32)
		if err1 != nil || err2 != nil {
			continue
		}
		if uint32(uid) == euid {
			currentUser = fields[0]
		}
		if uint32(gid) == groupGID && uint32(uid) != euid {
			return "", fmt.Errorf("%w: another user has export gid as primary group", errMonitorExportGroupMembers)
		}
	}
	if err := scanner.Err(); err != nil || currentUser == "" {
		return "", errMonitorExportGroupMembers
	}
	return currentUser, nil
}

func checkGroupFileMembers(groupFile string, groupGID uint32, allowedUser string) error {
	f, err := os.Open(groupFile)
	if err != nil {
		return errMonitorExportGroupMembers
	}
	defer f.Close()
	found := false
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) < 4 {
			continue
		}
		gid, err := strconv.ParseUint(fields[2], 10, 32)
		if err != nil || uint32(gid) != groupGID {
			continue
		}
		found = true
		membersRaw := strings.TrimSpace(fields[3])
		if membersRaw == "" {
			continue
		}
		for _, member := range strings.Split(membersRaw, ",") {
			m := strings.TrimSpace(member)
			if m == "" {
				continue
			}
			if m != allowedUser {
				return fmt.Errorf("%w: unexpected member in export group", errMonitorExportGroupMembers)
			}
		}
	}
	if err := scanner.Err(); err != nil || !found {
		return errMonitorExportGroupMembers
	}
	return nil
}
