// Package configtxn implements the STEPS of the canonical server-config commit, so the
// Shell orchestration in `lib/client-management.sh::commit_server_config` can delegate
// them without changing its shape.
//
// # WHY THIS IS A LIBRARY OF STEPS AND NOT A COMMIT ENGINE
//
// The obvious design -- a Go `Commit()` that drives the whole transaction -- is not
// available here, and the reason is measured rather than stylistic.
//
// The durable phase journal is written by a hook: `commit_server_config` calls
// `cm_tx_journal_phase <phase>`, which invokes `$CM_TX_JOURNAL_HOOK` as a **shell
// function in the calling process**. The HA-UI sets that variable WITHOUT exporting it
// and its env file ends with `unset BASH_ENV`, so the function exists in exactly one
// process. Measured:
//
//	transaction shell        type -t ha_ui_tx_journal -> function
//	                         CM_TX_JOURNAL_HOOK       -> ha_ui_tx_journal
//	child `bash -c`          CM_TX_JOURNAL_HOOK       -> unset
//	                         type -t ha_ui_tx_journal -> none
//	in-process  phase check  -> rc=0, journal gets "check"
//	child shell phase replace -> rc=0, journal gets NOTHING
//
// That last line is the whole argument: a process that does not host the hook writes no
// journal entry **and reports success**. A Go orchestrator would therefore produce a
// transaction whose journal is empty while every phase claimed to have been recorded --
// a fail-open hole in exactly the property the journal exists to provide.
//
// So the Shell stays the orchestrator: it keeps the lock, the phase ordering, the hook,
// the reload, the health check and the `配置已提交` marker. Go owns the steps that were
// previously jq pipelines and `cp`/`mv`/`chmod`/`cmp` sequences. There is no second
// commit engine, no second lock and no second reload, because there is no second
// orchestrator.
//
// Each step is individually failable and individually testable, which is what makes the
// fault matrix possible: a fault is injected at one primitive and the assertion is what
// the transaction left on disk.
//
// # DURABILITY
//
// The steps fsync the backup file, the backup directory and the live directory, because
// a rename that is only in the page cache can be undone by a power loss while the journal
// already claims the phase happened. That guarantee is POSIX-only: Windows cannot flush a
// directory handle, so DurableDirectorySync is false there and the promise narrows to
// "atomic and verified", not "durable". The product runs on Linux; the difference is
// recorded rather than hidden.
package configtxn

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/configengine"
)

// ErrNotCommittable means the candidate exists but must not be committed. It is
// distinct from an I/O failure: the Shell's commit engine treats "the audit ran and
// found problems" differently from "the audit could not run", and so does this package.
var ErrNotCommittable = errors.New("configtxn: candidate is not committable")

// ErrUnverifiable means a step completed but the result could not be confirmed, which
// the caller must treat as failure. The Shell's commit engine has the same rule: a
// restore that cannot be byte-compared is a failed restore even though `mv` returned 0.
var ErrUnverifiable = errors.New("configtxn: result could not be verified")

// DurableDirectorySync reports whether a completed rename can be made durable on this
// platform. It is false on Windows, where a directory handle cannot be flushed; see
// syncdir_windows.go for what that costs and why it is not papered over.
//
// Callers that promise power-loss durability must gate that promise on this value rather
// than assuming it. The product runs on Linux, so the answer there is true.
const DurableDirectorySync = runtime.GOOS != "windows"

// Ops are the filesystem primitives a transaction step needs.
//
// Every field has a real implementation (DefaultOps). A test replaces the one it wants
// to fail, which is how the fault matrix reaches a fault BETWEEN two steps without
// needing to kill a process: the interesting failures are not "the disk is full" but
// "the rename happened and the verify did not".
type Ops struct {
	ReadFile func(string) ([]byte, error)
	// WriteFile creates or truncates a file with the given mode.
	WriteFile func(string, []byte, os.FileMode) error
	// Rename is rename(2). It must be atomic within a directory.
	Rename func(oldpath, newpath string) error
	Chmod  func(string, os.FileMode) error
	Remove func(string) error
	Stat   func(string) (os.FileInfo, error)
	// Lstat does not follow a symlink, which is what the Shell's
	// `[ -L "$backup" ] || [ ! -f "$backup" ]` guard needs.
	Lstat func(string) (os.FileInfo, error)
	// SyncFile fsyncs a file; SyncDir fsyncs a directory so a rename is durable.
	SyncFile func(string) error
	SyncDir  func(string) error
	// CreateTemp creates a new file in dir, mode 0600, and returns its path.
	CreateTemp func(dir, pattern string) (string, error)
}

// DefaultOps returns the real filesystem implementation.
func DefaultOps() Ops {
	return Ops{
		ReadFile: os.ReadFile,
		WriteFile: func(name string, data []byte, perm os.FileMode) error {
			return os.WriteFile(name, data, perm)
		},
		Rename: os.Rename,
		Chmod:  os.Chmod,
		Remove: os.Remove,
		Stat:   os.Stat,
		Lstat:  os.Lstat,
		SyncFile: func(name string) error {
			f, err := os.OpenFile(name, os.O_RDWR, 0)
			if err != nil {
				return err
			}
			defer f.Close()
			return f.Sync()
		},
		SyncDir: syncDir,
		CreateTemp: func(dir, pattern string) (string, error) {
			f, err := os.CreateTemp(dir, pattern)
			if err != nil {
				return "", err
			}
			name := f.Name()
			if err := f.Chmod(0o600); err != nil {
				f.Close()
				os.Remove(name)
				return "", err
			}
			if err := f.Close(); err != nil {
				os.Remove(name)
				return "", err
			}
			return name, nil
		},
	}
}

// Transaction carries the Ops a step uses. The zero value is not usable: construct it
// with New so a step cannot accidentally run against a half-populated Ops.
type Transaction struct {
	ops Ops
}

// New returns a Transaction bound to ops. Missing primitives fall back to the real
// implementation, so a test only has to supply the ones it wants to fault.
func New(ops Ops) *Transaction {
	def := DefaultOps()
	if ops.ReadFile == nil {
		ops.ReadFile = def.ReadFile
	}
	if ops.WriteFile == nil {
		ops.WriteFile = def.WriteFile
	}
	if ops.Rename == nil {
		ops.Rename = def.Rename
	}
	if ops.Chmod == nil {
		ops.Chmod = def.Chmod
	}
	if ops.Remove == nil {
		ops.Remove = def.Remove
	}
	if ops.Stat == nil {
		ops.Stat = def.Stat
	}
	if ops.Lstat == nil {
		ops.Lstat = def.Lstat
	}
	if ops.SyncFile == nil {
		ops.SyncFile = def.SyncFile
	}
	if ops.SyncDir == nil {
		ops.SyncDir = def.SyncDir
	}
	if ops.CreateTemp == nil {
		ops.CreateTemp = def.CreateTemp
	}
	return &Transaction{ops: ops}
}

// Default returns a Transaction on the real filesystem.
func Default() *Transaction { return New(Ops{}) }

// AuditCandidate is step 2/3 of the commit engine: read the candidate and run the full
// audit that `candidate_problems` performs.
//
// It returns ErrNotCommittable when the audit ran and found problems, and a different
// error when the audit could not run at all. The Shell distinguishes those two and so
// must a caller: the first means "refuse this candidate", the second means "the engine
// is not working", and collapsing them would hide a broken deployment as a bad client
// name.
func (t *Transaction) AuditCandidate(path string) error {
	data, err := t.ops.ReadFile(path)
	if err != nil {
		return fmt.Errorf("configtxn: reading candidate %s: %w", path, err)
	}
	doc, err := configengine.Parse(data)
	if err != nil {
		return fmt.Errorf("%w: the candidate is not valid JSON: %v", ErrNotCommittable, err)
	}
	problems, err := configengine.CandidateProblems(doc)
	if err != nil {
		// A jq runtime error on the Shell side makes the audit FAIL, never "no
		// problems found". Same rule here.
		return fmt.Errorf("configtxn: the candidate audit did not complete: %w", err)
	}
	if len(problems) > 0 {
		return fmt.Errorf("%w: %s", ErrNotCommittable, SummariseProblems(problems))
	}
	return nil
}

// SummariseProblems renders a problem list as a stable, credential-free phrase.
//
// Only the codes, in order: the detail can quote a tag, and this string goes into a log
// line and a Shell warning.
func SummariseProblems(problems []configengine.Problem) string {
	if len(problems) == 0 {
		return "no problems"
	}
	const max = 4
	s := string(problems[0].Code)
	for i := 1; i < len(problems) && i < max; i++ {
		s += "," + string(problems[i].Code)
	}
	if len(problems) > max {
		s += fmt.Sprintf(",+%d more", len(problems)-max)
	}
	return s
}

// Backup is step 7 of the commit engine: copy the live configuration to a new backup,
// tighten it to 0600, and prove the bytes match.
//
// The Shell does `cp -a` then `chmod 0600`. `cp -a` preserves ownership and timestamps,
// which matters for the operator's ability to find the right backup; the copy is
// reproduced byte-for-byte and the mode is set explicitly, so a `cp` that silently
// produced a short file is caught here rather than at restore time.
func (t *Transaction) Backup(live, backup string) error {
	if live == "" || backup == "" {
		return errors.New("configtxn: backup needs both a live path and a backup path")
	}
	src, err := t.ops.ReadFile(live)
	if err != nil {
		return fmt.Errorf("configtxn: reading live config %s: %w", live, err)
	}
	if err := t.ops.WriteFile(backup, src, 0o600); err != nil {
		// A failed write can leave a TRUNCATED file at the backup path. Left there it
		// is worse than no backup: it has the right name, the right mode and the wrong
		// bytes, and the operator would restore it. This is stricter than the Shell,
		// whose `cp -a` failure also leaves a partial file behind but never claims the
		// copy was verified -- here the removal is what makes the verify meaningful.
		t.ops.Remove(backup)
		return fmt.Errorf("configtxn: writing backup %s: %w", backup, err)
	}
	if err := t.ops.Chmod(backup, 0o600); err != nil {
		// A backup readable by anyone else is a credential leak: the file holds every
		// client's uuid and password. Fail, and remove it so it cannot be left behind.
		t.ops.Remove(backup)
		return fmt.Errorf("configtxn: tightening backup to 0600: %w", err)
	}
	got, err := t.ops.ReadFile(backup)
	if err != nil {
		return fmt.Errorf("%w: reading back the backup %s: %v", ErrUnverifiable, backup, err)
	}
	if !bytes.Equal(src, got) {
		t.ops.Remove(backup)
		return fmt.Errorf("%w: backup %s does not match the live config (%d vs %d bytes)",
			ErrUnverifiable, backup, len(src), len(got))
	}
	if err := t.ops.SyncFile(backup); err != nil {
		return fmt.Errorf("configtxn: syncing backup %s: %w", backup, err)
	}
	if err := t.ops.SyncDir(filepath.Dir(backup)); err != nil {
		return fmt.Errorf("configtxn: syncing the backup directory: %w", err)
	}
	return nil
}

// VerifyLive is the post-replace check: the live file must parse and must pass the full
// audit. It is what makes "the bytes moved" different from "the product works".
func (t *Transaction) VerifyLive(live string) error {
	data, err := t.ops.ReadFile(live)
	if err != nil {
		return fmt.Errorf("%w: reading the live config %s: %v", ErrUnverifiable, live, err)
	}
	doc, err := configengine.Parse(data)
	if err != nil {
		return fmt.Errorf("%w: the live config is not valid JSON after the replace: %v",
			ErrUnverifiable, err)
	}
	problems, err := configengine.CandidateProblems(doc)
	if err != nil {
		return fmt.Errorf("%w: the live config audit did not complete: %v", ErrUnverifiable, err)
	}
	if len(problems) > 0 {
		return fmt.Errorf("%w: the live config is inconsistent after the replace: %s",
			ErrUnverifiable, SummariseProblems(problems))
	}
	return nil
}

// Replace is step 10 of the commit engine: the atomic move of the candidate onto the
// live path.
//
// It RE-AUDITS the candidate first. The Shell relies on `commit_server_config` having
// audited it moments earlier, and between those two points the file is a path on disk
// that anything with write access could have changed. Auditing again at the last moment
// before the rename is the difference between "we validated a candidate" and "we
// committed the file we validated".
//
// After the rename it verifies the live file. A verification failure is returned as
// ErrUnverifiable and the caller must roll back: the bytes are in place but the product
// is not known to work, which is precisely the state the rollback path exists for.
func (t *Transaction) Replace(candidate, live string) error {
	if candidate == "" || live == "" {
		return errors.New("configtxn: replace needs both a candidate path and a live path")
	}
	if err := t.AuditCandidate(candidate); err != nil {
		return err
	}
	// The candidate must be a regular file. Renaming a symlink would move the link, not
	// the bytes, and the live path would then point wherever the link pointed.
	if fi, err := t.ops.Lstat(candidate); err != nil {
		return fmt.Errorf("configtxn: candidate %s is not usable: %w", candidate, err)
	} else if !fi.Mode().IsRegular() {
		return fmt.Errorf("configtxn: candidate %s is %s, not a regular file",
			candidate, fi.Mode().Type())
	}
	if err := t.ops.Rename(candidate, live); err != nil {
		return fmt.Errorf("configtxn: atomic replace of %s: %w", live, err)
	}
	// The rename is durable only once the directory entry is synced. Without this a
	// power loss can leave the old bytes in place while the journal says "replace".
	if err := t.ops.SyncDir(filepath.Dir(live)); err != nil {
		return fmt.Errorf("%w: syncing the live directory after the replace: %v",
			ErrUnverifiable, err)
	}
	return t.VerifyLive(live)
}

// Restore is the rollback step: put the backup bytes back at the live path, atomically,
// at the requested mode, and prove the result.
//
// This reproduces `restore_file_atomically`: a temp file in the TARGET directory (so the
// rename cannot cross a filesystem), the mode set on the temp, the rename, then a byte
// comparison. The Shell's version is the one used for config (0600) and for the Phase-D
// binary rollback (0755), so the mode is a parameter rather than a constant.
func (t *Transaction) Restore(backup, live string, mode os.FileMode) error {
	if backup == "" || live == "" {
		return errors.New("configtxn: restore needs both a backup path and a live path")
	}
	switch mode {
	case 0o600, 0o644, 0o755:
	default:
		return fmt.Errorf("configtxn: refusing an unexpected restore mode %#o", mode)
	}
	fi, err := t.ops.Lstat(backup)
	if err != nil {
		return fmt.Errorf("configtxn: backup %s is not usable: %w", backup, err)
	}
	if !fi.Mode().IsRegular() {
		// The Shell refuses a symlink here for the same reason: a link could point at a
		// file the operator did not intend to restore.
		return fmt.Errorf("configtxn: backup %s is %s, not a regular file",
			backup, fi.Mode().Type())
	}
	data, err := t.ops.ReadFile(backup)
	if err != nil {
		return fmt.Errorf("configtxn: reading backup %s: %w", backup, err)
	}
	tmp, err := t.ops.CreateTemp(filepath.Dir(live), filepath.Base(live)+".restore.*")
	if err != nil {
		return fmt.Errorf("configtxn: creating the restore temp next to %s: %w", live, err)
	}
	if err := t.ops.WriteFile(tmp, data, 0o600); err != nil {
		t.ops.Remove(tmp)
		return fmt.Errorf("configtxn: writing the restore temp %s: %w", tmp, err)
	}
	if err := t.ops.Chmod(tmp, mode); err != nil {
		t.ops.Remove(tmp)
		return fmt.Errorf("configtxn: setting %#o on the restore temp: %w", mode, err)
	}
	if err := t.ops.SyncFile(tmp); err != nil {
		t.ops.Remove(tmp)
		return fmt.Errorf("configtxn: syncing the restore temp: %w", err)
	}
	if err := t.ops.Rename(tmp, live); err != nil {
		t.ops.Remove(tmp)
		return fmt.Errorf("configtxn: atomic restore of %s: %w", live, err)
	}
	if err := t.ops.SyncDir(filepath.Dir(live)); err != nil {
		return fmt.Errorf("%w: syncing the live directory after the restore: %v",
			ErrUnverifiable, err)
	}
	got, err := t.ops.ReadFile(live)
	if err != nil {
		return fmt.Errorf("%w: reading back the restored config: %v", ErrUnverifiable, err)
	}
	if !bytes.Equal(got, data) {
		return fmt.Errorf("%w: the restored config does not match the backup (%d vs %d bytes)",
			ErrUnverifiable, len(got), len(data))
	}
	return nil
}

// Cleanup removes the transaction's scratch files. It is best-effort by design: it runs
// on both the success and the failure path, and a failure to remove a temp file must
// never mask the outcome of the transaction itself.
func (t *Transaction) Cleanup(paths ...string) {
	for _, p := range paths {
		if p == "" {
			continue
		}
		_ = t.ops.Remove(p)
	}
}
