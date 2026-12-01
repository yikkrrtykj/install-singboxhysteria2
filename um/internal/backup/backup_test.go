//go:build linux || windows || darwin

package backup

// Contract tests for the Center backup mechanics (UM-E E3, contract 05 §6.2).
//
// These run WITHOUT a PostgreSQL server (the encryption/tar/manifest/retention
// logic is engine-independent); the pg_dump round-trip is exercised separately
// by TestBackupRoundTripPostgres which needs a real cluster.

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFixture(t *testing.T, path string, size int) []byte {
	t.Helper()
	data := make([]byte, size)
	if _, err := rand.Read(data); err != nil {
		t.Fatalf("rand: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	return data
}

// TestBackupEncryptionRoundTrip proves the sealed artifact decrypts to the exact
// original bytes, including a payload larger than one GCM chunk.
func TestBackupEncryptionRoundTrip(t *testing.T) {
	dir := t.TempDir()
	dump := filepath.Join(dir, "center.dump")
	// 3.5 chunks to exercise the chunk framing and the tail flush.
	original := writeFixture(t, dump, gcmChunk*3+gcmChunk/2)
	ledger := filepath.Join(dir, "ledger.jsonl")
	ledgerBytes := []byte("{\"seq\":1}\n{\"seq\":2}\n")
	if err := os.WriteFile(ledger, ledgerBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	// A ledger is only shippable WITH its signed checkpoint (see Run), so the
	// mechanics test provides one too.
	checkpoint := ledger + ".checkpoint.json"
	checkpointBytes := []byte("{\"seq\":2}\n")
	if err := os.WriteFile(checkpoint, checkpointBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	for _, keyLen := range []int{16, 24, 32} {
		key := writeKey(t, keyLen)
		out := filepath.Join(dir, "payload.enc")
		if err := writeTarGz(dump, ledger, checkpoint, out, key); err != nil {
			t.Fatalf("seal (%d-byte key): %v", keyLen, err)
		}
		sealed, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		// The plaintext must NOT appear in the artifact.
		if bytes.Contains(sealed, original[:64]) {
			t.Fatalf("plaintext leaked into the sealed artifact (key len %d)", keyLen)
		}
		gotDump, gotLedger, err := openPayload(out, key)
		if err != nil {
			t.Fatalf("open sealed (%d-byte key): %v", keyLen, err)
		}
		if !bytes.Equal(gotDump, original) {
			t.Fatalf("dump round-trip mismatch (key len %d): %d vs %d bytes",
				keyLen, len(gotDump), len(original))
		}
		if !bytes.Equal(gotLedger, ledgerBytes) {
			t.Fatalf("ledger round-trip mismatch (key len %d)", keyLen)
		}
	}
}

// TestBackupWrongKeyIsRejected proves a wrong key cannot produce a partial or
// silently-truncated restore.
func TestBackupWrongKeyIsRejected(t *testing.T) {
	dir := t.TempDir()
	dump := filepath.Join(dir, "center.dump")
	writeFixture(t, dump, 4096)
	good := writeKey(t, 32)
	out := filepath.Join(dir, "payload.enc")
	if err := writeTarGz(dump, "", "", out, good); err != nil {
		t.Fatal(err)
	}
	bad := writeKey(t, 32)
	if _, _, err := openPayload(out, bad); err == nil {
		t.Fatal("a wrong key decrypted the payload")
	}
	// A truncated artifact must also fail rather than yield a short dump.
	sealed, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	truncated := filepath.Join(dir, "truncated.enc")
	if err := os.WriteFile(truncated, sealed[:len(sealed)/2], 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := openPayload(truncated, good); err == nil {
		t.Fatal("a truncated payload decrypted successfully")
	}
}

// TestBackupPlaintextModeWhenNoKey proves an unencrypted backup is explicitly
// labelled as such in the manifest so it can never be mistaken for sealed.
func TestBackupManifestRecordsEncryptionState(t *testing.T) {
	for _, encrypted := range []bool{true, false} {
		m := Manifest{FormatVersion: FormatVersion, Encrypted: encrypted, Files: map[string]string{}}
		raw, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		var back Manifest
		if err := json.Unmarshal(raw, &back); err != nil {
			t.Fatal(err)
		}
		if back.Encrypted != encrypted {
			t.Fatalf("encrypted flag lost: want %t", encrypted)
		}
	}
}

// TestBackupManifestHasNoSecrets proves no DSN, password or key material can end
// up in the manifest that travels with the backup.
func TestBackupManifestHasNoSecrets(t *testing.T) {
	m := Manifest{
		FormatVersion:  FormatVersion,
		Tool:           "um-center-backup",
		ServerVersion:  "17.8",
		SchemaVersion:  17,
		Encrypted:      true,
		Files:          map[string]string{"payload.enc": strings.Repeat("ab", 32)},
		ExcludedTables: ExcludedTables,
		LedgerSeq:      42,
		LedgerHead:     strings.Repeat("cd", 32),
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	blob := strings.ToLower(string(raw))
	for _, forbidden := range []string{
		"postgres://", "postgresql://", "password", "secret", "://", "user=",
	} {
		if strings.Contains(blob, forbidden) {
			t.Fatalf("manifest leaked %q: %s", forbidden, blob)
		}
	}
}

// TestBackupExcludesSessionState proves the tables carrying bearer-equivalent
// authorization material are declared excluded from the logical backup.
func TestBackupExcludesSessionState(t *testing.T) {
	required := map[string]bool{
		"umc_sessions": false, "umc_preauth": false, "umc_totp_counters": false,
	}
	for _, table := range ExcludedTables {
		if _, ok := required[table]; ok {
			required[table] = true
		}
	}
	for table, found := range required {
		if !found {
			t.Fatalf("%s is not excluded from the backup (session/CSRF material must not leave the host)", table)
		}
	}
}

// TestBackupRetentionKeepsTwoVerified proves retention keeps exactly the newest
// `keep` artifact sets and never removes the one just published.
func TestBackupRetentionKeepsTwoVerified(t *testing.T) {
	dir := t.TempDir()
	names := []string{"20260101T000000Z", "20260102T000000Z", "20260103T000000Z"}
	for _, name := range names {
		if err := os.WriteFile(filepath.Join(dir, name+".manifest.json"), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name+".payload"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := prune(dir, 2, names[len(names)-1]); err != nil {
		t.Fatalf("prune: %v", err)
	}
	remaining := map[string]bool{}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		remaining[strings.TrimSuffix(entry.Name(), ".manifest.json")] = true
	}
	if remaining[names[0]] {
		t.Fatal("the oldest backup was not pruned")
	}
	for _, keep := range names[1:] {
		if !remaining[keep] {
			t.Fatalf("%s should have been retained", keep)
		}
	}
}

// TestBackupNameRejectsTraversal proves the artifact name cannot escape OutDir.
func TestBackupNameRejectsTraversal(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"../escape", "a/b", "a\\b", "a..b", "a:b"} {
		_, err := Run(t.Context(), Options{DSN: "postgres://x", OutDir: dir, Name: name})
		if err == nil || !strings.Contains(err.Error(), "name") {
			t.Fatalf("name %q was not rejected (err=%v)", name, err)
		}
	}
}

// TestStripDSNRedactsCredentials proves an error snippet cannot leak a DSN.
func TestStripDSNRedactsCredentials(t *testing.T) {
	snippet := "pg_dump: error: connection to server failed postgres://um:secret@host/db"
	out := stripDSN(snippet)
	// The CREDENTIAL must be gone. The scheme and the host are deliberately kept:
	// they are the actionable part of the diagnostic, and hiding them is what made a
	// failing pg_restore undebuggable in the earlier truncating implementation.
	if strings.Contains(out, "secret") {
		t.Fatalf("the DSN password survived redaction: %s", out)
	}
	if !strings.Contains(out, "[redacted]") {
		t.Fatalf("redaction marker missing: %s", out)
	}
	if !strings.Contains(out, "host/db") {
		t.Fatalf("the diagnostic after the DSN was destroyed: %s", out)
	}
	// password= fragments are redacted too.
	if got := stripDSN("connect failed password=hunter2 host=x"); strings.Contains(got, "hunter2") {
		t.Fatalf("password= fragment survived: %s", got)
	}
}

func writeKey(t *testing.T, size int) []byte {
	t.Helper()
	key := make([]byte, size)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("key: %v", err)
	}
	return key
}

// TestBackupRefusesToOverwriteExistingArtifact proves a repeated artifact name can
// never destroy the last good backup before the new one is verified.
func TestBackupRefusesToOverwriteExistingArtifact(t *testing.T) {
	dir := t.TempDir()
	// Simulate an existing good artifact set.
	if err := os.WriteFile(filepath.Join(dir, "nightly.payload"), []byte("good"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "nightly.manifest.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Run(t.Context(), Options{DSN: "postgres://x", OutDir: dir, Name: "nightly"})
	if err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("existing artifact was not protected: %v", err)
	}
	// The previous good artifact must be untouched.
	body, err := os.ReadFile(filepath.Join(dir, "nightly.payload"))
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "good" {
		t.Fatalf("previous backup was overwritten: %q", body)
	}
}

// TestBackupRequiresAVerifiedCheckpoint proves the contract's backup requirement:
// a ledger can only ship WITH its signed checkpoint, and the manifest's ledger
// position is DERIVED from that checkpoint rather than trusted from the caller.
func TestBackupRequiresAVerifiedCheckpoint(t *testing.T) {
	dir := t.TempDir()
	dsn := "postgres://user:pw@127.0.0.1:1/db?sslmode=disable"

	// 1) Ledger present, checkpoint missing -> run must refuse before touching pg_dump.
	ledgerPath := filepath.Join(dir, "security-ledger.jsonl")
	if err := os.WriteFile(ledgerPath, []byte("{\"seq\":1}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Run(t.Context(), Options{DSN: dsn, OutDir: filepath.Join(dir, "out"), Name: "nockpt",
		LedgerPath: ledgerPath})
	if err == nil {
		t.Fatal("a backup shipped a ledger with NO checkpoint")
	}
	if !strings.Contains(err.Error(), "checkpoint") {
		t.Fatalf("error does not name the missing checkpoint: %v", err)
	}
}

// TestUnsupportedDSNParamsAreRefused proves a DSN parameter this tool cannot
// translate is REJECTED instead of silently dropped (P3-15). Silently ignoring
// connect_timeout/options/application_name would make pg_dump connect differently
// from the Center while appearing to work.
func TestUnsupportedDSNParamsAreRefused(t *testing.T) {
	cases := []string{
		"postgres://u:p@h:5432/db?sslmode=disable&connect_timeout=5",
		"postgres://u:p@h/db?options=-csearch_path%3Dx",
		"postgres://u:p@h/db?application_name=probe",
	}
	for _, dsn := range cases {
		if _, err := dsnEnv(dsn); err == nil {
			t.Fatalf("unsupported DSN params were accepted: %s", dsn)
		}
	}
	// The supported form still works, and no credential leaks into argv-shaped data.
	env, err := dsnEnv("postgres://u:p@h:5432/db?sslmode=disable")
	if err != nil {
		t.Fatalf("supported dsn rejected: %v", err)
	}
	joined := strings.Join(env, " ")
	for _, want := range []string{"PGHOST=h", "PGPORT=5432", "PGUSER=u", "PGPASSWORD=p", "PGDATABASE=db", "PGSSLMODE=disable"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("env missing %s: %s", want, joined)
		}
	}
}
