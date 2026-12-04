package configtxn

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/configengine"
)

// liveConfig and candidateConfig are the two documents a commit moves between. They are
// deliberately small but structurally complete: the audit is the real one, so a fixture
// that skipped a field would fail every test for the wrong reason.
const liveConfig = `{
  "inbounds": [
    {"type": "vless", "tag": "vless-in", "users": [
      {"name": "legacy", "uuid": "11111111-1111-1111-1111-111111111111", "flow": "xtls-rprx-vision"}
    ]},
    {"type": "hysteria2", "tag": "hy2-in", "users": [
      {"name": "legacy", "password": "oldpass"}
    ]}
  ]
}
`

const candidateConfig = `{
  "inbounds": [
    {"type": "vless", "tag": "vless-in", "users": [
      {"name": "legacy", "uuid": "11111111-1111-1111-1111-111111111111", "flow": "xtls-rprx-vision"},
      {"name": "alice", "uuid": "22222222-2222-2222-2222-222222222222", "flow": "xtls-rprx-vision"}
    ]},
    {"type": "hysteria2", "tag": "hy2-in", "users": [
      {"name": "legacy", "password": "oldpass"},
      {"name": "alice", "password": "newpass"}
    ]}
  ]
}
`

// notCommittable is a candidate whose two inbounds disagree about the client set, which
// is the most common real refusal.
const notCommittable = `{
  "inbounds": [
    {"type": "vless", "tag": "vless-in", "users": [
      {"name": "legacy", "uuid": "11111111-1111-1111-1111-111111111111", "flow": "xtls-rprx-vision"}
    ]},
    {"type": "hysteria2", "tag": "hy2-in", "users": []}
  ]
}
`

// setup writes a live config and a candidate into a fresh directory and returns their
// paths plus the directory.
func setup(t *testing.T, candidate string) (dir, live, cand string) {
	t.Helper()
	dir = t.TempDir()
	live = filepath.Join(dir, "config.json")
	cand = filepath.Join(dir, "config.json.candidate")
	if err := os.WriteFile(live, []byte(liveConfig), 0o600); err != nil {
		t.Fatalf("writing live config: %v", err)
	}
	if err := os.WriteFile(cand, []byte(candidate), 0o600); err != nil {
		t.Fatalf("writing candidate: %v", err)
	}
	return dir, live, cand
}

func readOrFail(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	return b
}

// commitOnce reproduces the Shell's commit sequence for the steps this package owns:
// audit the candidate, take the backup, replace, then verify the live file. The Shell
// inserts its journal phases and the reload between these calls; they are absent here
// because they are the orchestration, not the steps.
func commitOnce(txn *Transaction, live, cand, backup string) error {
	if err := txn.AuditCandidate(cand); err != nil {
		return fmt.Errorf("audit: %w", err)
	}
	if err := txn.Backup(live, backup); err != nil {
		return fmt.Errorf("backup: %w", err)
	}
	if err := txn.Replace(cand, live, ReplaceOptions{}); err != nil {
		return fmt.Errorf("replace: %w", err)
	}
	return nil
}

func TestCommitSequenceMovesTheCandidateOntoTheLivePath(t *testing.T) {
	dir, live, cand := setup(t, candidateConfig)
	backup := filepath.Join(dir, "config.json.bak.1")
	txn := Default()

	if err := commitOnce(txn, live, cand, backup); err != nil {
		t.Fatalf("commit: %v", err)
	}

	if got := readOrFail(t, live); !bytes.Equal(got, []byte(candidateConfig)) {
		t.Fatalf("the live config is not the candidate's bytes:\n%s", got)
	}
	if got := readOrFail(t, backup); !bytes.Equal(got, []byte(liveConfig)) {
		t.Fatalf("the backup is not the previous live bytes:\n%s", got)
	}
	// The candidate is GONE: it was renamed, not copied. A leftover candidate would be
	// a second file the next commit could pick up by accident.
	if _, err := os.Stat(cand); !os.IsNotExist(err) {
		t.Fatalf("the candidate still exists after the replace (stat err=%v)", err)
	}
	// The backup holds every client's credential, so its mode is part of the contract.
	if fi, err := os.Stat(backup); err != nil {
		t.Fatalf("stat backup: %v", err)
	} else if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("backup mode is %#o, want 0600", fi.Mode().Perm())
	}
}

// TestAuditDistinguishesRefusalFromFailure is the distinction the Shell's commit engine
// makes and the one a caller most easily loses: "the audit found problems" is a decision
// about the candidate, "the audit did not run" is a broken engine.
func TestAuditDistinguishesRefusalFromFailure(t *testing.T) {
	_, _, cand := setup(t, notCommittable)
	err := Default().AuditCandidate(cand)
	if err == nil {
		t.Fatal("AuditCandidate accepted a candidate whose inbounds disagree")
	}
	if !errors.Is(err, ErrNotCommittable) {
		t.Fatalf("a refusal must be ErrNotCommittable so a caller can act on it; got %v", err)
	}

	// Unparseable JSON is also a refusal, not a failure: the Shell's `jq` exits non-zero
	// and `candidate_problems` reports the audit as failed, which aborts the commit.
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`{"inbounds":`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Default().AuditCandidate(bad); !errors.Is(err, ErrNotCommittable) {
		t.Fatalf("unparseable candidate: want ErrNotCommittable, got %v", err)
	}

	// A missing file is a FAILURE, not a refusal: there is nothing to have an opinion
	// about, and reporting it as "not committable" would blame the document.
	missing := filepath.Join(dir, "absent.json")
	if err := Default().AuditCandidate(missing); err == nil || errors.Is(err, ErrNotCommittable) {
		t.Fatalf("a missing candidate must be a failure, not a refusal; got %v", err)
	}
}

// TestReplaceReAuditsTheCandidate is the difference between "we validated a candidate"
// and "we committed the file we validated". The candidate is a path on disk; between the
// audit and the rename anything with write access could have replaced it.
func TestReplaceReAuditsTheCandidate(t *testing.T) {
	_, live, cand := setup(t, candidateConfig)
	txn := Default()
	if err := txn.AuditCandidate(cand); err != nil {
		t.Fatalf("the candidate should pass the audit: %v", err)
	}
	// Swap the candidate for a document the audit refuses, AFTER the first audit.
	if err := os.WriteFile(cand, []byte(notCommittable), 0o600); err != nil {
		t.Fatal(err)
	}
	err := txn.Replace(cand, live, ReplaceOptions{})
	if !errors.Is(err, ErrNotCommittable) {
		t.Fatalf("Replace must refuse a candidate that changed after the audit; got %v", err)
	}
	if got := readOrFail(t, live); !bytes.Equal(got, []byte(liveConfig)) {
		t.Fatalf("the live config changed despite the refusal:\n%s", got)
	}
}

func TestReplaceRefusesASymlinkCandidate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation needs a privilege this test does not require")
	}
	dir, live, cand := setup(t, candidateConfig)
	real := filepath.Join(dir, "real-candidate.json")
	if err := os.WriteFile(real, []byte(candidateConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(cand); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, cand); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	err := Default().Replace(cand, live, ReplaceOptions{})
	if err == nil {
		t.Fatal("Replace accepted a symlink candidate; renaming it would move the link, not the bytes")
	}
	if got := readOrFail(t, live); !bytes.Equal(got, []byte(liveConfig)) {
		t.Fatalf("the live config changed despite the refusal:\n%s", got)
	}
}

func TestRestoreRefusesASymlinkBackup(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation needs a privilege this test does not require")
	}
	dir, live, _ := setup(t, candidateConfig)
	target := filepath.Join(dir, "elsewhere.json")
	if err := os.WriteFile(target, []byte(notCommittable), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "backup-link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if err := Default().Restore(link, live, 0o600); err == nil {
		t.Fatal("Restore accepted a symlink backup")
	}
}

// TestRestoreRoundTripsAtBothModes covers the two modes the product actually uses: 0600
// for configuration and 0755 for the Phase-D binary rollback.
func TestRestoreRoundTripsAtBothModes(t *testing.T) {
	for _, mode := range []os.FileMode{0o600, 0o755} {
		mode := mode
		t.Run(fmt.Sprintf("%#o", mode), func(t *testing.T) {
			dir, live, _ := setup(t, candidateConfig)
			backup := filepath.Join(dir, "backup.json")
			if err := os.WriteFile(backup, []byte(liveConfig), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := Default().Restore(backup, live, mode); err != nil {
				t.Fatalf("restore: %v", err)
			}
			if got := readOrFail(t, live); !bytes.Equal(got, []byte(liveConfig)) {
				t.Fatalf("the live config is not the backup's bytes:\n%s", got)
			}
			if fi, err := os.Stat(live); err != nil {
				t.Fatal(err)
			} else if runtime.GOOS != "windows" && fi.Mode().Perm() != mode {
				t.Fatalf("restored mode is %#o, want %#o", fi.Mode().Perm(), mode)
			}
		})
	}
	if err := Default().Restore("/tmp/a", "/tmp/b", 0o666); err == nil {
		t.Fatal("Restore accepted a mode outside {0600,0644,0755}")
	}
}

// TestRestoreKeepsTheBinaryExecutable names the Phase-D contract explicitly. The same
// step restores a 0600 config and a 0755 binary, so a mode that round-trips for the
// config but loses the execute bit would break the rollback of a binary and nothing in
// the config tests would notice.
func TestRestoreKeepsTheBinaryExecutable(t *testing.T) {
	dir, live, _ := setup(t, candidateConfig)
	backup := filepath.Join(dir, "sing-box.prev")
	// A stand-in for the previous binary: the bytes are irrelevant, the mode is not.
	if err := os.WriteFile(backup, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := Default().Restore(backup, live, 0o755); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if runtime.GOOS == "windows" {
		return // the execute bit is synthesised there; nothing to assert
	}
	fi, err := os.Stat(live)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm()&0o111 == 0 {
		t.Fatalf("the restored binary is not executable (mode %#o)", fi.Mode().Perm())
	}
	if fi.Mode().Perm() != 0o755 {
		t.Fatalf("restored mode is %#o, want 0755", fi.Mode().Perm())
	}
}

// TestReplaceRefusesAWorldWritableLiveDirectory pins the one precondition the steps
// cannot compensate for. Whoever can write into the live directory can perform the same
// rename this package performs, with no audit and no journal, so a "verified" commit
// there proves nothing. The refusal must leave the live config and the candidate alone:
// this is an environment fault, not a decision about the candidate.
func TestReplaceRefusesAWorldWritableLiveDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits carry no information on Windows; the check reports unknown")
	}
	dir, live, cand := setup(t, candidateConfig)
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	err := Default().Replace(cand, live, ReplaceOptions{})
	if err == nil {
		t.Fatal("Replace committed into a directory that group and others can write")
	}
	if errors.Is(err, ErrNotCommittable) || errors.Is(err, ErrUnverifiable) {
		t.Fatalf("an unusable directory is neither a decision about the candidate nor an "+
			"unverified result; got %v", err)
	}
	if got := readOrFail(t, live); !bytes.Equal(got, []byte(liveConfig)) {
		t.Fatal("the live config changed even though the replace was refused")
	}
	if _, statErr := os.Stat(cand); statErr != nil {
		t.Fatalf("a refused replace consumed the candidate: %v", statErr)
	}
}

// TestRestoreRefusesAWorldWritableLiveDirectory is the same precondition on the rollback
// path. It matters more there: a restore that writes into a directory somebody else can
// write is a rollback that reports success over bytes an attacker chose.
func TestRestoreRefusesAWorldWritableLiveDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits carry no information on Windows; the check reports unknown")
	}
	dir, live, _ := setup(t, candidateConfig)
	backup := filepath.Join(dir, "backup.json")
	if err := os.WriteFile(backup, []byte(liveConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	if err := Default().Restore(backup, live, 0o600); err == nil {
		t.Fatal("Restore wrote into a directory that group and others can write")
	}
}

// TestReplaceRequiresTheValidatedBytes is the difference between "we validated a
// candidate" and "we committed the file we validated". The substitute below is a
// perfectly CONSISTENT document, so the structural audit accepts it: only the digest
// comparison can notice that it is not the one the caller validated.
func TestReplaceRequiresTheValidatedBytes(t *testing.T) {
	other := strings.Replace(candidateConfig, "newpass", "otherpass", 1)
	if other == candidateConfig {
		t.Fatal("the fixture did not change; the test would prove nothing")
	}
	validated := sha256Hex([]byte(candidateConfig))

	_, live, cand := setup(t, candidateConfig)
	// A consistent document with different bytes: exactly the swap an attacker with
	// write access in the audit->rename window would make.
	if err := os.WriteFile(cand, []byte(other), 0o600); err != nil {
		t.Fatal(err)
	}
	err := Default().Replace(cand, live, ReplaceOptions{ExpectSHA256: validated})
	if !errors.Is(err, ErrNotCommittable) {
		t.Fatalf("Replace committed a candidate that is not the validated one; got %v", err)
	}
	if got := readOrFail(t, live); !bytes.Equal(got, []byte(liveConfig)) {
		t.Fatalf("the live config changed despite the refusal:\n%s", got)
	}
	// Nothing moved, so the candidate is still there and still wrong: the caller must
	// discard it, and it must not have been silently deleted by a failed replace.
	if _, err := os.Stat(cand); err != nil {
		t.Fatalf("the refused candidate was removed: %v", err)
	}
}

// TestReplaceAcceptsTheValidatedBytes is the other half: the same call succeeds when the
// digest matches, so the check above cannot pass by refusing everything.
func TestReplaceAcceptsTheValidatedBytes(t *testing.T) {
	_, live, cand := setup(t, candidateConfig)
	validated := sha256Hex([]byte(candidateConfig))
	if err := Default().Replace(cand, live, ReplaceOptions{ExpectSHA256: validated}); err != nil {
		t.Fatalf("Replace refused the validated candidate: %v", err)
	}
	if got := readOrFail(t, live); !bytes.Equal(got, []byte(candidateConfig)) {
		t.Fatalf("the live config is not the validated bytes:\n%s", got)
	}
}

// TestReplaceRefusesAHardLinkedCandidate: a rename moves the NAME. If the candidate
// shares storage with a path outside the transaction, the verified live config stays
// writable through that other link.
func TestReplaceRefusesAHardLinkedCandidate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("hard links need a privilege this test does not require")
	}
	dir, live, cand := setup(t, candidateConfig)
	other := filepath.Join(dir, "other-link")
	if err := os.Link(cand, other); err != nil {
		t.Skipf("this filesystem cannot create a hard link: %v", err)
	}
	err := Default().Replace(cand, live, ReplaceOptions{})
	if err == nil {
		t.Fatal("Replace committed a hard-linked candidate")
	}
	if got := readOrFail(t, live); !bytes.Equal(got, []byte(liveConfig)) {
		t.Fatalf("the live config changed despite the refusal:\n%s", got)
	}
}

// TestBackupRefusesToOverwriteAnExistingBackup covers the two sides of the mktemp
// placeholder: an empty file is the path `new_backup_path` just created and must be
// usable, while a file that already holds bytes is a backup we would be destroying.
func TestBackupRefusesToOverwriteAnExistingBackup(t *testing.T) {
	dir, live, _ := setup(t, candidateConfig)

	// The placeholder: exactly what mktemp leaves behind.
	placeholder := filepath.Join(dir, "config.json.bak.placeholder")
	if err := os.WriteFile(placeholder, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Default().Backup(live, placeholder); err != nil {
		t.Fatalf("Backup refused the empty mktemp placeholder: %v", err)
	}
	if got := readOrFail(t, placeholder); !bytes.Equal(got, []byte(liveConfig)) {
		t.Fatal("the backup is not the live bytes")
	}

	// An existing backup with content.
	occupied := filepath.Join(dir, "config.json.bak.occupied")
	if err := os.WriteFile(occupied, []byte("an earlier backup"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Default().Backup(live, occupied); err == nil {
		t.Fatal("Backup overwrote an existing backup")
	}
	if got := readOrFail(t, occupied); string(got) != "an earlier backup" {
		t.Fatalf("the existing backup was modified: %q", got)
	}
}

// --- the fault matrix -------------------------------------------------------

// faultCase is one injected failure and the outcome it must produce.
type faultCase struct {
	name string
	// inject replaces one primitive of the real Ops with a failing one.
	inject func(*Ops)
	// wantErrIs is the sentinel the failure must carry, or nil for "any error".
	wantErrIs error
	// wantLiveBytes is the state the live file must be left in.
	wantLiveBytes string
	// wantBackup is whether a backup file must exist afterwards.
	wantBackup bool
}

func TestFaultMatrix(t *testing.T) {
	boom := errors.New("injected fault")

	cases := []faultCase{
		{
			name: "reading the candidate fails",
			inject: func(o *Ops) {
				o.ReadFile = func(string) ([]byte, error) { return nil, boom }
			},
			wantLiveBytes: liveConfig,
		},
		{
			name: "writing the backup fails",
			inject: func(o *Ops) {
				o.WriteFile = func(string, []byte, os.FileMode) error { return boom }
			},
			wantLiveBytes: liveConfig,
		},
		{
			name: "tightening the backup to 0600 fails",
			inject: func(o *Ops) {
				o.Chmod = func(string, os.FileMode) error { return boom }
			},
			wantLiveBytes: liveConfig,
			// The half-made backup must be removed: a world-readable copy of every
			// client's credential is worse than no backup at all.
			wantBackup: false,
		},
		{
			name: "syncing the backup fails",
			inject: func(o *Ops) {
				o.SyncFile = func(string) error { return boom }
			},
			wantLiveBytes: liveConfig,
			// The backup's BYTES and mode are already correct and verified; only its
			// durability is in doubt. Removing it would throw away rollback material
			// the journal may already point at, and the commit is aborting anyway, so
			// the live config cannot have moved. Keep it.
			wantBackup: true,
		},
		{
			name: "syncing the backup directory fails",
			inject: func(o *Ops) {
				o.SyncDir = func(string) error { return boom }
			},
			wantLiveBytes: liveConfig,
			// Same rule as above: the file is correct, the directory entry may not be
			// durable. A commit that cannot be rolled back is not a commit.
			wantBackup: true,
		},
		{
			name: "the atomic replace fails",
			inject: func(o *Ops) {
				o.Rename = func(string, string) error { return boom }
			},
			wantLiveBytes: liveConfig,
			// `commit_server_config` says 已保留备份 on exactly this path and removes
			// only the candidate. The backup is the operator's rollback material, so
			// it survives a failed replace.
			wantBackup: true,
		},
		{
			name: "the directory sync after the replace fails",
			inject: func(o *Ops) {
				n := 0
				o.SyncDir = func(string) error {
					n++
					if n >= 2 { // the backup sync succeeded; this is the replace's
						return boom
					}
					return nil
				}
			},
			wantErrIs: ErrUnverifiable,
			// The bytes ARE in place, so this is the rollback case: the caller must
			// restore the backup. What must never happen is a silent success.
			wantLiveBytes: candidateConfig,
			wantBackup:    true,
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			dir, live, cand := setup(t, candidateConfig)
			backup := filepath.Join(dir, "config.json.bak.1")

			ops := DefaultOps()
			tc.inject(&ops)
			txn := New(ops)

			err := commitOnce(txn, live, cand, backup)
			if err == nil {
				t.Fatalf("the transaction reported success despite an injected fault")
			}
			if tc.wantErrIs != nil && !errors.Is(err, tc.wantErrIs) {
				t.Fatalf("want %v, got %v", tc.wantErrIs, err)
			}

			// THE INVARIANT: the live file is always a COMPLETE config, either the old
			// one or the new one. A partial, empty or unparseable live file is the
			// outcome that would take the service down.
			got := readOrFail(t, live)
			if !bytes.Equal(got, []byte(tc.wantLiveBytes)) {
				t.Fatalf("live config is neither the old nor the new bytes:\ngot:\n%s", got)
			}
			if _, perr := parseConfig(got); perr != nil {
				t.Fatalf("the live config left behind is not a config at all: %v", perr)
			}

			_, statErr := os.Stat(backup)
			haveBackup := statErr == nil
			if haveBackup != tc.wantBackup {
				t.Fatalf("backup present=%v, want %v (stat err=%v)", haveBackup, tc.wantBackup, statErr)
			}
			if haveBackup && runtime.GOOS != "windows" {
				if fi, err := os.Stat(backup); err == nil && fi.Mode().Perm() != 0o600 {
					t.Fatalf("a surviving backup is %#o, must be 0600", fi.Mode().Perm())
				}
			}
		})
	}
}

// TestRollbackAfterAnUnverifiableReplace is the recovery the matrix's last case implies:
// when the replace cannot be verified, restoring the backup must return the live file to
// a byte-identical previous state.
func TestRollbackAfterAnUnverifiableReplace(t *testing.T) {
	dir, live, cand := setup(t, candidateConfig)
	backup := filepath.Join(dir, "config.json.bak.1")

	ops := DefaultOps()
	n := 0
	ops.SyncDir = func(string) error {
		n++
		if n >= 2 {
			return errors.New("injected fault")
		}
		return nil
	}
	txn := New(ops)
	err := commitOnce(txn, live, cand, backup)
	if !errors.Is(err, ErrUnverifiable) {
		t.Fatalf("want ErrUnverifiable, got %v", err)
	}

	// Roll back with the real primitives, as the Shell's rollback path would.
	if err := Default().Restore(backup, live, 0o600); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	if got := readOrFail(t, live); !bytes.Equal(got, []byte(liveConfig)) {
		t.Fatalf("rollback did not restore the previous bytes:\n%s", got)
	}
}

// TestCleanupIsBestEffort: cleanup runs on both paths and must never turn a successful
// transaction into a failure.
func TestCleanupIsBestEffort(t *testing.T) {
	dir, live, cand := setup(t, candidateConfig)
	backup := filepath.Join(dir, "config.json.bak.1")
	txn := Default()
	if err := commitOnce(txn, live, cand, backup); err != nil {
		t.Fatalf("commit: %v", err)
	}
	// The candidate is already gone; removing it again, and a path that never existed,
	// must both be silent.
	txn.Cleanup(cand, filepath.Join(dir, "never-existed"), "")
	if got := readOrFail(t, live); !bytes.Equal(got, []byte(candidateConfig)) {
		t.Fatalf("cleanup disturbed the live config:\n%s", got)
	}
}

// TestDurableDirectorySyncMatchesThePlatform records the one guarantee this package
// cannot make everywhere. It is not a skip and not a relaxation: on Windows the claim
// genuinely narrows, and a test that silently passed would hide the difference from the
// next person who reads a green run and assumes power-loss durability.
func TestDurableDirectorySyncMatchesThePlatform(t *testing.T) {
	want := runtime.GOOS != "windows"
	if DurableDirectorySync != want {
		t.Fatalf("DurableDirectorySync is %v on %s, want %v", DurableDirectorySync, runtime.GOOS, want)
	}
	// The platform whose durability we DO claim is the one the product ships on.
	if runtime.GOOS == "linux" && !DurableDirectorySync {
		t.Fatal("production is Linux; a Linux build must be able to flush a directory")
	}
}

// parseConfig asserts the bytes left on disk are still a document the engine can read.
// It uses the real parser rather than a substring check: the point of the invariant is
// that the file is COMMITTABLE, not that it happens to contain the right word.
func parseConfig(b []byte) (any, error) {
	return configengine.Parse(b)
}
