package linuxobs

// Closed-code local diagnosis for the optional rev-7 monitor-v2 traffic export.
//
// This is an operator/lab diagnostic only: it performs the SAME fail-closed
// local source-authorization checks the agent uses at snapshot time (path,
// non-root owner UID, dedicated export group GID, exact 0640 mode, descriptor
// relative open, fstat owner/group/mode, POSIX ACL absence, single-member group,
// non-blocking FIFO rejection, bounded size) and then parses the document.
//
// It NEVER returns or logs file contents, paths, group names or partial payload;
// the only output is a closed status code plus allowlisted aggregate counts.

import (
	"errors"
	"io/fs"
	"os"
)

// Closed diagnosis codes. They are stable tokens, not free text.
const (
	MonitorExportDiagOK            = "ok"
	MonitorExportDiagDisabled      = "disabled"
	MonitorExportDiagPathInvalid   = "path_invalid"
	MonitorExportDiagAuthInvalid   = "auth_config_invalid"
	MonitorExportDiagMissing       = "missing"
	MonitorExportDiagOpenRejected  = "open_rejected"
	MonitorExportDiagNotRegular    = "not_regular"
	MonitorExportDiagDirInvalid    = "dir_invalid"
	MonitorExportDiagACLPresent    = "acl_present"
	MonitorExportDiagGroupInvalid  = "group_invalid"
	MonitorExportDiagRootForbidden = "root_forbidden"
	MonitorExportDiagTooLarge      = "too_large"
	MonitorExportDiagEmpty         = "empty"
	MonitorExportDiagParseInvalid  = "parse_invalid"
)

// MonitorExportDiagnosis is the closed, payload-free diagnosis result.
type MonitorExportDiagnosis struct {
	Code        string `json:"code"`
	Inbounds    int    `json:"inbounds"`
	SourceEpoch string `json:"source_epoch,omitempty"`
	Sequence    int64  `json:"sequence"`
	ObservedAt  int64  `json:"observed_at"`
}

// DiagnoseMonitorExport runs the fail-closed reader pipeline and reports a
// closed code. A zero owner/group/mode is reported as auth_config_invalid, not
// a skip-check success.
func DiagnoseMonitorExport(path string, expectedOwnerUID, expectedGroupGID int, expectedMode uint32) MonitorExportDiagnosis {
	return diagnoseMonitorExportWithIdentity(path, expectedOwnerUID, expectedGroupGID, expectedMode, "", "")
}

// diagnoseMonitorExportWithIdentity is the package-internal variant used by unit
// tests that inject synthetic /etc/group and /etc/passwd fixtures.
func diagnoseMonitorExportWithIdentity(path string, expectedOwnerUID, expectedGroupGID int, expectedMode uint32, groupFile, passwdFile string) MonitorExportDiagnosis {
	if path == "" {
		return MonitorExportDiagnosis{Code: MonitorExportDiagDisabled}
	}
	if err := ValidateMonitorExportPath(path); err != nil {
		return MonitorExportDiagnosis{Code: MonitorExportDiagPathInvalid}
	}
	if err := ValidateMonitorExportAuth(expectedOwnerUID, expectedGroupGID, expectedMode); err != nil {
		return MonitorExportDiagnosis{Code: MonitorExportDiagAuthInvalid}
	}
	raw, err := readMonitorExportFileWithIdentity(path, expectedOwnerUID, expectedGroupGID, expectedMode, groupFile, passwdFile)
	if err != nil {
		switch {
		case errors.Is(err, errMonitorExportPathInvalid):
			return MonitorExportDiagnosis{Code: MonitorExportDiagPathInvalid}
		case errors.Is(err, errMonitorExportAuthInvalid):
			return MonitorExportDiagnosis{Code: MonitorExportDiagAuthInvalid}
		case errors.Is(err, errMonitorExportNotRegular):
			return MonitorExportDiagnosis{Code: MonitorExportDiagNotRegular}
		case errors.Is(err, errMonitorExportDirInvalid):
			return MonitorExportDiagnosis{Code: MonitorExportDiagDirInvalid}
		case errors.Is(err, errMonitorExportACLInvalid):
			return MonitorExportDiagnosis{Code: MonitorExportDiagACLPresent}
		case errors.Is(err, errMonitorExportGroupMembers):
			return MonitorExportDiagnosis{Code: MonitorExportDiagGroupInvalid}
		case errors.Is(err, errMonitorExportRootForbidden):
			return MonitorExportDiagnosis{Code: MonitorExportDiagRootForbidden}
		case errors.Is(err, errMonitorExportTooLarge):
			return MonitorExportDiagnosis{Code: MonitorExportDiagTooLarge}
		case errors.Is(err, errMonitorExportEmpty):
			return MonitorExportDiagnosis{Code: MonitorExportDiagEmpty}
		case errors.Is(err, os.ErrNotExist), errors.Is(err, fs.ErrNotExist):
			return MonitorExportDiagnosis{Code: MonitorExportDiagMissing}
		default:
			return MonitorExportDiagnosis{Code: MonitorExportDiagOpenRejected}
		}
	}
	export, err := parseMonitorExport(raw)
	if err != nil {
		return MonitorExportDiagnosis{Code: MonitorExportDiagParseInvalid}
	}
	return MonitorExportDiagnosis{
		Code:        MonitorExportDiagOK,
		Inbounds:    len(export.Inbounds),
		SourceEpoch: export.SourceEpoch,
		Sequence:    export.Sequence,
		ObservedAt:  export.ObservedAt,
	}
}
