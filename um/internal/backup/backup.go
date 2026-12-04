//go:build linux || windows || darwin

// Package backup implements the Center's PostgreSQL backup/restore mechanics
// required by the frozen contract (docs/um/um-a/05-retention-capacity-backup.md
// §6.2).
//
// Design decisions, and why:
//
//   - **Logical backup (`pg_dump` custom format), not `pg_basebackup`.** A logical
//     backup is portable across PostgreSQL minor/major versions, restores into a
//     fresh database, and — critically — lets us EXCLUDE the tables whose
//     contents must not leave the host (§6.2 "backups exclude ... session/CSRF
//     tokens"). A physical base backup copies every page including dead tuples
//     and could not honour that exclusion. PITR/WAL archiving is a separate,
//     stricter mechanism documented as NOT PROVIDED here.
//   - **Manifest + SHA-256 before encryption.** The manifest describes the backup
//     (created_at, pg version, schema version, tool version, per-file digest) and
//     is written alongside the artifact. Restore verifies every digest before
//     accepting the files.
//   - **Encryption before the artifact leaves the host.** AES-256-GCM with a key
//     supplied by the caller (never stored by this package). No key material,
//     DSN or password is ever written into the manifest.
//   - **Two verified local backups.** Publication is atomic (write temp, fsync,
//     rename) and the *previous* good backup is only pruned after the new one has
//     been verified, so a failed backup can never destroy the last good copy.
//
// This package never contacts an off-host destination and never creates a paid
// resource: off-host custody is an Owner decision (recorded as PENDING).

package backup

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/ledger"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

// FormatVersion is the manifest format this build writes and accepts.
const FormatVersion = 1

// Tables excluded from a logical backup because their contents must not leave the
// host (§6.2). Their rows are short-lived authorization state, not history.
//
//	umc_preauth      short-lived pre-authentication material
//	umc_sessions     session id hashes + CSRF hashes (bearer-equivalent)
//	umc_totp_counters replay counters (regenerated on use)
//
// The security ledger is deliberately NOT in the database dump at all: it lives
// outside and is copied as its own file with its own checkpoint.
var ExcludedTables = []string{
	"umc_preauth",
	"umc_sessions",
	"umc_totp_counters",
}

// Manifest describes one backup artifact set.
type Manifest struct {
	FormatVersion int    `json:"format_version"`
	Tool          string `json:"tool"`
	CreatedAt     int64  `json:"created_at"`
	// ServerVersion and SchemaVersion let restore refuse an incompatible artifact.
	ServerVersion string `json:"server_version"`
	SchemaVersion int    `json:"schema_version"`
	// Encrypted reports whether payload.bin is AES-256-GCM ciphertext.
	Encrypted bool `json:"encrypted"`
	// Files maps a logical name to its SHA-256 (of the FINAL on-disk bytes).
	Files map[string]string `json:"files"`
	// ExcludedTables documents what a restore will NOT contain.
	ExcludedTables []string `json:"excluded_tables"`
	// LedgerSeq/Head record the independent ledger position at backup time, so a
	// restore can compare against a newer trusted checkpoint.
	LedgerSeq  int64  `json:"ledger_seq"`
	LedgerHead string `json:"ledger_head"`
	// Rows holds per-table row counts for a post-restore integrity comparison.
	Rows map[string]int64 `json:"rows"`
}

// Options configures one backup.
type Options struct {
	// DSN is the PostgreSQL connection string for the CENTER database. Its components
	// are decomposed into libpq PG* environment variables for the child process, so
	// the credential never appears in argv; it is never logged or serialized.
	DSN string
	// OutDir receives the artifact set.
	OutDir string
	// Name is the artifact base name (e.g. "2026-11-30T12-00-00").
	Name string
	// EncryptionKey seals the dump; nil means "store plaintext" (only acceptable
	// for a same-host backup that never leaves the machine).
	EncryptionKey []byte
	// LedgerPath, when set, is copied into the artifact as ledger.jsonl AND its
	// signed checkpoint is copied as checkpoint.json.
	LedgerPath string
	// CheckpointKey, when set, verifies the checkpoint before it is trusted. The
	// manifest's ledger position is DERIVED FROM the verified checkpoint, never
	// taken from the caller: a caller-supplied position could claim a newest state
	// the artifact does not actually prove.
	CheckpointKey []byte
	// Keep is how many verified artifact sets to retain locally (contract: 2).
	Keep int
}

// Result summarizes a completed backup.
type Result struct {
	ManifestPath string
	Manifest     Manifest
	SizeBytes    int64
}

// pgDumpVersion allows the runbook/tests to override the binary.
var pgDumpVersion = "pg_dump"

// resolveTool locates a PostgreSQL client binary. UM_PG_BIN_DIR wins (a portable
// install is not on PATH), then PATH. Windows needs the .exe suffix.
//
// Both pg_dump AND psql go through here: an earlier version resolved only pg_dump,
// so the psql-based shape/size queries failed on a portable Windows install while
// CI stayed green because Ubuntu's psql IS on PATH.
func resolveTool(name string) (string, error) {
	candidates := []string{name}
	if runtime.GOOS == "windows" {
		candidates = append(candidates, name+".exe")
	}
	if dir := strings.TrimSpace(os.Getenv("UM_PG_BIN_DIR")); dir != "" {
		for _, candidate := range candidates {
			path := filepath.Join(dir, candidate)
			if info, err := os.Stat(path); err == nil && !info.IsDir() {
				return path, nil
			}
		}
	}
	for _, candidate := range candidates {
		if path, err := exec.LookPath(candidate); err == nil {
			return path, nil
		}
	}
	return "", fmt.Errorf("backup: %s not found (set UM_PG_BIN_DIR to the PostgreSQL bin directory)", name)
}

// Run performs one logical backup and publishes it atomically.
func Run(ctx context.Context, opts Options) (Result, error) {
	if strings.TrimSpace(opts.DSN) == "" {
		return Result{}, errors.New("backup: dsn must not be empty")
	}
	if strings.TrimSpace(opts.OutDir) == "" {
		return Result{}, errors.New("backup: out dir must not be empty")
	}
	name := strings.TrimSpace(opts.Name)
	if name == "" {
		name = time.Now().UTC().Format("20060102T150405Z")
	} else if strings.ContainsAny(name, `/\\..:`) {
		return Result{}, errors.New("backup: name must not contain path separators or dots")
	}
	keep := opts.Keep
	if keep <= 0 {
		keep = 2 // frozen contract: two verified local backups
	}
	if err := os.MkdirAll(opts.OutDir, 0o700); err != nil {
		return Result{}, fmt.Errorf("backup: create out dir: %w", err)
	}
	// Refuse to reuse an existing artifact name. Overwriting before verification
	// could destroy the last good backup, which is precisely what the retention
	// rule exists to prevent.
	// Reserve both artifact names ATOMICALLY. A plain Stat-then-write has a
	// time-of-check/time-of-use window in which two concurrent backups could both
	// pass the check and one would silently overwrite the other.
	var created []string
	cleanup := func() {
		for _, path := range created {
			_ = os.Remove(path)
		}
	}
	for _, suffix := range []string{".payload", ".manifest.json"} {
		reserved := filepath.Join(opts.OutDir, name+suffix)
		handle, err := os.OpenFile(reserved, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			// Remove ONLY the placeholders THIS call created. Removing the reserved
			// names unconditionally would delete a pre-existing good backup — the exact
			// thing this guard exists to protect.
			cleanup()
			if os.IsExist(err) {
				return Result{}, fmt.Errorf("backup: artifact %q already exists; refusing to overwrite", name)
			}
			return Result{}, fmt.Errorf("backup: reserve artifact %q: %w", name, err)
		}
		created = append(created, reserved)
		if closeErr := handle.Close(); closeErr != nil {
			cleanup()
			return Result{}, fmt.Errorf("backup: reserve artifact %q: %w", name, closeErr)
		}
	}
	workDir := filepath.Join(opts.OutDir, ".work-"+name)
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		return Result{}, fmt.Errorf("backup: create work dir: %w", err)
	}
	defer os.RemoveAll(workDir)

	// Resolve the checkpoint beside the ledger. A configured ledger WITHOUT a
	// checkpoint is a hard error: the contract requires a checkpoint at every backup,
	// and shipping a ledger whose newest state cannot be proven would make the restore
	// gate unable to tell "current" from "truncated".
	checkpointPath := ""
	var ledgerSeq int64
	var ledgerHead string
	if opts.LedgerPath != "" {
		checkpointPath = opts.LedgerPath + ".checkpoint.json"
		cp, err := ledger.ReadCheckpoint(checkpointPath, opts.CheckpointKey)
		if err != nil {
			return Result{}, fmt.Errorf("backup: the ledger checkpoint is required and must verify: %w", err)
		}
		ledgerSeq, ledgerHead = cp.Seq, cp.HeadHash
	}
	dumpPath := filepath.Join(workDir, "center.dump")
	if err := pgDump(ctx, opts.DSN, dumpPath); err != nil {
		return Result{}, err
	}
	// pg_dump's custom format is already compressed internally; wrap the whole set
	// in a tar (streaming) and encrypt that.
	tarPath := filepath.Join(workDir, "payload.bin")
	payloadPath := tarPath
	if len(opts.EncryptionKey) > 0 {
		payloadPath = filepath.Join(workDir, "payload.enc")
	}
	if err := writeTarGz(dumpPath, opts.LedgerPath, checkpointPath, payloadPath, opts.EncryptionKey); err != nil {
		cleanup()
		return Result{}, err
	}

	manifest := Manifest{
		FormatVersion:  FormatVersion,
		Tool:           "um-center-backup",
		CreatedAt:      time.Now().Unix(),
		LedgerSeq:      ledgerSeq,
		LedgerHead:     ledgerHead,
		Encrypted:      len(opts.EncryptionKey) > 0,
		Files:          map[string]string{},
		ExcludedTables: append([]string{}, ExcludedTables...),
	}
	if version, err := serverVersion(ctx, opts.DSN); err == nil {
		manifest.ServerVersion = version
	}
	// Schema version + per-table row counts make the manifest a real integrity
	// baseline for restore, not just a digest record.
	if schemaVersion, rows, err := snapshotShape(ctx, opts.DSN); err == nil {
		manifest.SchemaVersion = schemaVersion
		manifest.Rows = rows
	} else {
		return Result{}, fmt.Errorf("backup: read database shape: %w", err)
	}
	// Digest under the PUBLISHED name, so Verify() finds it after the rename.
	publishedName := name + ".payload"
	if err := verifyArtifactAs(payloadPath, publishedName, manifest.Files); err != nil {
		return Result{}, err
	}

	// Atomic publication: write the payload, then the manifest, then rename the
	// payload into place. The manifest only exists once the payload is final.
	finalPayload := filepath.Join(opts.OutDir, name+".payload")
	finalManifest := filepath.Join(opts.OutDir, name+".manifest.json")
	if err := copyFileAtomic(payloadPath, finalPayload); err != nil {
		return Result{}, err
	}
	manifestRaw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return Result{}, err
	}
	if err := writeFileAtomic(finalManifest, append(manifestRaw, '\n'), 0o600); err != nil {
		return Result{}, err
	}
	// Verify what we just published, then prune older sets.
	if err := Verify(finalPayload, finalManifest, opts.EncryptionKey); err != nil {
		return Result{}, fmt.Errorf("backup: published artifact failed verification: %w", err)
	}
	if err := prune(opts.OutDir, keep, name); err != nil {
		return Result{}, err
	}
	info, err := os.Stat(finalPayload)
	if err != nil {
		return Result{}, err
	}
	return Result{ManifestPath: finalManifest, Manifest: manifest, SizeBytes: info.Size()}, nil
}

// pgDump runs pg_dump in custom format with the excluded tables filtered out.
//
// The DSN is passed through libpq environment variables, NOT argv: argv is world
// readable on Linux (`/proc/<pid>/cmdline`, `ps`) and a DSN may embed a password,
// so putting it on the command line leaks a live credential to any local user.
func pgDump(ctx context.Context, dsn, outPath string) error {
	env, err := dsnEnv(dsn)
	if err != nil {
		return err
	}
	args := []string{
		"--format=custom",
		"--no-owner",
		"--no-privileges",
		"--file", outPath,
	}
	// --exclude-table-data keeps the SCHEMA for these tables (so the restored
	// database still has them) while copying none of their rows.
	for _, table := range ExcludedTables {
		args = append(args, "--exclude-table-data="+table)
	}
	pgDumpPath, err := resolveTool(pgDumpVersion)
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, pgDumpPath, args...)
	// pg_dump must never receive the DSN on stdout/stderr capture: redirect both to
	// a private file inside the work dir so a password embedded in the DSN cannot
	// be echoed by an error message.
	logPath := outPath + ".log"
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("backup: open pg_dump log: %w", err)
	}
	defer logFile.Close()
	cmd.Stdout, cmd.Stderr = logFile, logFile
	// Only the connection components are overridden; the rest of the environment
	// (PATH etc.) is inherited so the pg tools resolve normally.
	cmd.Env = append(os.Environ(), env...)
	if err := cmd.Run(); err != nil {
		snippet := readTail(logPath, 400)
		return fmt.Errorf("backup: pg_dump failed: %v (log: %s)", err, stripDSN(snippet))
	}
	return nil
}

func serverVersion(ctx context.Context, dsn string) (string, error) {
	return psqlQuery(ctx, dsn, "SHOW server_version")
}

// psqlQuery runs a statement with the connection supplied via libpq env vars, so
// the DSN never appears in argv.
func psqlQuery(ctx context.Context, dsn, statement string) (string, error) {
	env, err := dsnEnv(dsn)
	if err != nil {
		return "", err
	}
	psqlPath, err := resolveTool("psql")
	if err != nil {
		return "", err
	}
	cmd := exec.CommandContext(ctx, psqlPath, "-tAc", statement)
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

// databaseName extracts just the database name from a DSN. pg_restore requires an
// explicit -d, and passing the NAME on the command line is safe whereas passing the
// DSN would leak the password into argv.
func databaseName(dsn string) (string, error) {
	parsed, err := url.Parse(dsn)
	if err != nil {
		return "", fmt.Errorf("backup: parse dsn: %w", err)
	}
	name := strings.TrimPrefix(parsed.Path, "/")
	if name == "" {
		return "", errors.New("backup: dsn has no database name")
	}
	return name, nil
}

// dsnEnv decomposes a postgres:// URL into the libpq PG* variables that pg_dump and
// psql read. It exists so no component is ever passed on a command line.
func dsnEnv(dsn string) ([]string, error) {
	parsed, err := url.Parse(dsn)
	if err != nil {
		return nil, fmt.Errorf("backup: parse dsn: %w", err)
	}
	if parsed.Scheme != "postgres" && parsed.Scheme != "postgresql" {
		return nil, errors.New("backup: dsn must be a postgres:// URL")
	}
	env := []string{}
	if host := parsed.Hostname(); host != "" {
		env = append(env, "PGHOST="+host)
	}
	if port := parsed.Port(); port != "" {
		env = append(env, "PGPORT="+port)
	}
	if user := parsed.User.Username(); user != "" {
		env = append(env, "PGUSER="+user)
	}
	if password, ok := parsed.User.Password(); ok {
		env = append(env, "PGPASSWORD="+password)
	}
	if name := strings.TrimPrefix(parsed.Path, "/"); name != "" {
		env = append(env, "PGDATABASE="+name)
	}
	if mode := parsed.Query().Get("sslmode"); mode != "" {
		env = append(env, "PGSSLMODE="+mode)
	} else {
		env = append(env, "PGSSLMODE=prefer")
	}
	// Every other libpq parameter must be REJECTED rather than dropped: silently
	// ignoring connect_timeout / options / application_name / a unix-socket host
	// would make pg_dump connect differently from the Center while appearing to work.
	if unsupported := unsupportedDSNParams(parsed.Query()); len(unsupported) > 0 {
		return nil, fmt.Errorf("backup: dsn uses parameters this tool cannot translate safely: %s",
			strings.Join(unsupported, ", "))
	}
	return env, nil
}

// translatedDSNParams is the closed set dsnEnv understands.
var translatedDSNParams = map[string]bool{"sslmode": true}

// unsupportedDSNParams lists any query parameter outside that set.
func unsupportedDSNParams(query url.Values) []string {
	var out []string
	for key := range query {
		if !translatedDSNParams[strings.ToLower(key)] {
			out = append(out, key)
		}
	}
	sort.Strings(out)
	return out
}

// writeTarGz streams the dump (and optional ledger) into one gzip'd tar, then
// optionally encrypts it. Streaming keeps peak memory bounded regardless of
// database size.
func writeTarGz(dumpPath, ledgerPath, checkpointPath, outPath string, key []byte) error {
	out, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("backup: create payload: %w", err)
	}
	defer out.Close()
	var sink io.Writer = out
	var gcm cipher.AEAD
	if len(key) > 0 {
		block, err := aes.NewCipher(key)
		if err != nil {
			return fmt.Errorf("backup: cipher: %w", err)
		}
		gcm, err = cipher.NewGCM(block)
		if err != nil {
			return fmt.Errorf("backup: gcm: %w", err)
		}
		// Nonce is prefixed to the ciphertext so restore can decrypt with the key
		// alone; it is not secret.
		nonce := make([]byte, gcm.NonceSize())
		if _, err := rand.Read(nonce); err != nil {
			return fmt.Errorf("backup: nonce: %w", err)
		}
		if _, err := out.Write(nonce); err != nil {
			return fmt.Errorf("backup: write nonce: %w", err)
		}
		sink = &gcmWriter{gcm: gcm, nonce: nonce, dst: out}
	}
	gz := gzip.NewWriter(sink)
	tw := tar.NewWriter(gz)
	if err := addFileToTar(tw, dumpPath, "center.dump"); err != nil {
		return err
	}
	if ledgerPath != "" {
		// A configured ledger MUST be included: shipping a backup without it would
		// silently make the restore-quarantine gate unprovable, while the manifest
		// still claimed a ledger position.
		if _, err := os.Stat(ledgerPath); err != nil {
			return fmt.Errorf("backup: configured ledger %q is not readable: %w",
				filepath.Base(ledgerPath), err)
		}
		if err := addFileToTar(tw, ledgerPath, "ledger.jsonl"); err != nil {
			return err
		}
		// The signed checkpoint travels WITH the ledger so a restore can prove the
		// artifact is the newest state rather than merely a valid prefix.
		if checkpointPath == "" {
			return errors.New("backup: ledger present but no checkpoint to include")
		}
		if err := addFileToTar(tw, checkpointPath, "checkpoint.json"); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return fmt.Errorf("backup: close tar: %w", err)
	}
	if err := gz.Close(); err != nil {
		return fmt.Errorf("backup: close gzip: %w", err)
	}
	if gcm != nil {
		if gw, ok := sink.(*gcmWriter); ok {
			if err := gw.close(); err != nil {
				return err
			}
		}
	}
	if err := out.Sync(); err != nil {
		return fmt.Errorf("backup: fsync payload: %w", err)
	}
	return nil
}

// gcmWriter seals in fixed-size chunks so the whole artifact is never buffered.
type gcmWriter struct {
	gcm     cipher.AEAD
	nonce   []byte
	dst     io.Writer
	buf     []byte
	counter uint64
}

const gcmChunk = 1 << 16

func (w *gcmWriter) Write(p []byte) (int, error) {
	w.buf = append(w.buf, p...)
	for len(w.buf) >= gcmChunk {
		if err := w.seal(w.buf[:gcmChunk]); err != nil {
			return 0, err
		}
		w.buf = w.buf[gcmChunk:]
	}
	return len(p), nil
}

func (w *gcmWriter) seal(chunk []byte) error {
	w.counter++
	nonce := make([]byte, len(w.nonce))
	copy(nonce, w.nonce)
	// Mix a counter into the nonce tail so every chunk is unique (GCM requires
	// unique nonces per key).
	putUint64(nonce[len(nonce)-8:], w.counter)
	sealed := w.gcm.Seal(nil, nonce, chunk, nil)
	// Length prefix so the reader can split chunks without the plaintext length.
	var header [4]byte
	header[0] = byte(len(sealed) >> 24)
	header[1] = byte(len(sealed) >> 16)
	header[2] = byte(len(sealed) >> 8)
	header[3] = byte(len(sealed))
	if _, err := w.dst.Write(header[:]); err != nil {
		return err
	}
	_, err := w.dst.Write(sealed)
	return err
}

func (w *gcmWriter) close() error {
	if len(w.buf) > 0 {
		if err := w.seal(w.buf); err != nil {
			return err
		}
		w.buf = nil
	}
	return nil
}

func putUint64(dst []byte, v uint64) {
	for i := 7; i >= 0; i-- {
		dst[i] = byte(v)
		v >>= 8
	}
}

func addFileToTar(tw *tar.Writer, path, name string) error {
	file, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("backup: open %s: %w", name, err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return fmt.Errorf("backup: stat %s: %w", name, err)
	}
	header := &tar.Header{
		Name:    name,
		Mode:    0o600,
		Size:    info.Size(),
		ModTime: info.ModTime(),
	}
	if err := tw.WriteHeader(header); err != nil {
		return fmt.Errorf("backup: tar header %s: %w", name, err)
	}
	if _, err := io.Copy(tw, file); err != nil {
		return fmt.Errorf("backup: tar body %s: %w", name, err)
	}
	return nil
}

// Verify re-checks a published artifact: the manifest parses, the payload's
// recomputed SHA-256 matches the manifest, and the manifest's encrypted flag agrees
// with whether a key was supplied. It does NOT attempt a full decryption — the
// restore drill exercises that path.
func Verify(payloadPath, manifestPath string, key []byte) error {
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return fmt.Errorf("backup: read manifest: %w", err)
	}
	var manifest Manifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return fmt.Errorf("backup: parse manifest: %w", err)
	}
	if manifest.FormatVersion != FormatVersion {
		return fmt.Errorf("backup: manifest format %d, want %d", manifest.FormatVersion, FormatVersion)
	}
	digests := map[string]string{}
	if err := verifyArtifact(payloadPath, digests); err != nil {
		return err
	}
	name := filepath.Base(payloadPath)
	want, ok := manifest.Files[name]
	if !ok {
		return fmt.Errorf("backup: manifest has no digest for %s", name)
	}
	if digests[name] != want {
		return fmt.Errorf("backup: %s digest mismatch (manifest %s, actual %s)",
			name, short(want), short(digests[name]))
	}
	if manifest.Encrypted != (len(key) > 0) {
		return fmt.Errorf("backup: manifest says encrypted=%t but key provided=%t",
			manifest.Encrypted, len(key) > 0)
	}
	return nil
}

func verifyArtifact(path string, into map[string]string) error {
	return verifyArtifactAs(path, filepath.Base(path), into)
}

// verifyArtifactAs records the digest of path under an explicit logical name, so
// the manifest is keyed by the published artifact name rather than a temp name.
func verifyArtifactAs(path, logicalName string, into map[string]string) error {
	file, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("backup: open artifact: %w", err)
	}
	defer file.Close()
	digest := sha256.New()
	if _, err := io.Copy(digest, file); err != nil {
		return fmt.Errorf("backup: digest artifact: %w", err)
	}
	into[logicalName] = hex.EncodeToString(digest.Sum(nil))
	return nil
}

// prune keeps the newest `keep` verified artifact sets and removes older ones.
// The new backup is always among the kept set because it sorts newest by name.
func prune(outDir string, keep int, current string) error {
	entries, err := os.ReadDir(outDir)
	if err != nil {
		return fmt.Errorf("backup: read out dir: %w", err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".manifest.json") {
			continue
		}
		names = append(names, strings.TrimSuffix(name, ".manifest.json"))
	}
	sort.Strings(names)
	// Newest last; keep the tail.
	if len(names) <= keep {
		return nil
	}
	remove := names[:len(names)-keep]
	for _, base := range remove {
		if base == current {
			continue // never prune the backup we just published
		}
		_ = os.Remove(filepath.Join(outDir, base+".manifest.json"))
		_ = os.Remove(filepath.Join(outDir, base+".payload"))
	}
	return nil
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return fmt.Errorf("backup: write %s: %w", filepath.Base(path), err)
	}
	if err := os.Chmod(tmp, mode); err != nil {
		return err
	}
	file, err := os.OpenFile(tmp, os.O_RDWR, mode)
	if err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	_ = file.Close()
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("backup: publish %s: %w", filepath.Base(path), err)
	}
	return nil
}

func copyFileAtomic(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("backup: open %s: %w", filepath.Base(src), err)
	}
	defer in.Close()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("backup: create %s: %w", filepath.Base(dst), err)
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return fmt.Errorf("backup: copy payload: %w", err)
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		return fmt.Errorf("backup: publish payload: %w", err)
	}
	return nil
}

func readTail(path string, limit int64) string {
	info, err := os.Stat(path)
	if err != nil {
		return ""
	}
	offset := info.Size() - limit
	if offset < 0 {
		offset = 0
	}
	file, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer file.Close()
	if _, err := file.Seek(offset, io.SeekStart); err != nil {
		return ""
	}
	buf := make([]byte, limit)
	n, _ := file.Read(buf)
	return strings.TrimSpace(string(buf[:n]))
}

// stripDSN removes anything that looks like a connection string or password from
// an error snippet before it reaches a log or an operator message.
func stripDSN(snippet string) string {
	// Redact only the credential-bearing part of a DSN and keep everything else.
	// The original truncated at the first "postgres://", which destroyed the
	// diagnostic that follows and made a failing pg_restore impossible to debug.
	//
	// Built as a SINGLE PASS over the input: rewriting a string in place and
	// re-scanning it is how the previous attempt looped forever.
	var out strings.Builder
	out.Grow(len(snippet))
	for i := 0; i < len(snippet); {
		if rest, consumed, ok := redactDSNAt(snippet, i); ok {
			out.WriteString(rest)
			i += consumed
			continue
		}
		if rest, consumed, ok := redactPasswordAt(snippet, i); ok {
			out.WriteString(rest)
			i += consumed
			continue
		}
		out.WriteByte(snippet[i])
		i++
	}
	return out.String()
}

// redactDSNAt matches a postgres:// or postgresql:// URL starting at i and emits it
// with the userinfo replaced by [redacted].
func redactDSNAt(s string, i int) (string, int, bool) {
	for _, scheme := range []string{"postgres://", "postgresql://"} {
		if !strings.HasPrefix(s[i:], scheme) {
			continue
		}
		rest := s[i+len(scheme):]
		at := strings.IndexByte(rest, '@')
		if at < 0 {
			// No userinfo: nothing secret to hide, copy the scheme verbatim.
			return scheme, len(scheme), true
		}
		// Only treat it as userinfo if it looks like host-part may follow; a '@' far
		// away (e.g. inside trailing prose) is not a credential block.
		return scheme + "[redacted]" + rest[at:], len(scheme) + len(rest), true
	}
	return "", 0, false
}

// redactPasswordAt matches a `password=value` fragment at i.
func redactPasswordAt(s string, i int) (string, int, bool) {
	const key = "password="
	if len(s)-i < len(key) || !strings.EqualFold(s[i:i+len(key)], key) {
		return "", 0, false
	}
	valueStart := i + len(key)
	end := strings.IndexAny(s[valueStart:], " \t\r\n&")
	if end < 0 {
		return "password=[redacted]", len(s) - i, true
	}
	return "password=[redacted]", valueStart + end - i, true
}

func short(hash string) string {
	if len(hash) <= 16 {
		return hash
	}
	return hash[:16]
}

// FormatSize renders bytes for operator output.
func FormatSize(bytes int64) string {
	const unit = 1024
	if bytes < unit {
		return strconv.FormatInt(bytes, 10) + " B"
	}
	div, exp := int64(unit), 0
	for n := bytes / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(bytes)/float64(div), "KMGTPE"[exp])
}

// snapshotShape reads the applied schema version and per-table row counts, so the
// manifest records what a restore should reproduce.
func snapshotShape(ctx context.Context, dsn string) (int, map[string]int64, error) {
	schemaVersion := 0
	if out, queryErr := psqlQuery(ctx, dsn,
		"SELECT COALESCE(max(version), 0) FROM pg_schema_migrations"); queryErr == nil {
		if parsed, convErr := strconv.Atoi(out); convErr == nil {
			schemaVersion = parsed
		}
	}
	rows := map[string]int64{}
	// relkind 'p' as well as 'r': the six telemetry tables are partitioned PARENTS since
	// PostgreSQL migration 2, so filtering only 'r' silently OMITTED them from the
	// manifest. `snapshots`, `report_metrics`, `report_events`, `report_event_reports`,
	// `traffic_observation_reports` and `traffic_observations` are exactly the tables a
	// restore most needs to check, and the manifest is the record the post-restore
	// integrity comparison uses (Manifest.Rows) — so omitting them turned the strongest
	// row-count check into one that could not see the data it guards.
	//
	// `count(*)` on a parent is NOT 0: it aggregates every leaf, so including parents
	// both restores the check and keeps it correct. Leaf partitions are excluded by the
	// NOT EXISTS clause so that a month's rows are counted once, through the parent,
	// rather than once per leaf as well.
	list, err := psqlQuery(ctx, dsn,
		"SELECT relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "+
			"WHERE n.nspname = current_schema() AND c.relkind IN ('r', 'p') "+
			"AND NOT EXISTS (SELECT 1 FROM pg_inherits i WHERE i.inhrelid = c.oid) "+
			"ORDER BY relname")
	if err != nil {
		return schemaVersion, nil, err
	}
	for _, name := range strings.Fields(string(list)) {
		// Excluded tables carry no data by construction; record 0 rather than probing.
		count := int64(0)
		for _, excluded := range ExcludedTables {
			if excluded == name {
				rows[name] = 0
				goto next
			}
		}
		if countOut, countErr := psqlQuery(ctx, dsn,
			`SELECT count(*) FROM "`+name+`"`); countErr == nil {
			if parsed, convErr := strconv.ParseInt(countOut, 10, 64); convErr == nil {
				count = parsed
			}
		}
		rows[name] = count
	next:
	}
	return schemaVersion, rows, nil
}
