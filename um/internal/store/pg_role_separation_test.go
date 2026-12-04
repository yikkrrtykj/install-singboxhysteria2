//go:build linux || windows || darwin

package store

// E6.1 — THE SPLIT MUST BE PROVEN, NOT CONFIGURED.
//
// An independent review found that nothing on the startup path ever checked the role split:
// `securityDSNFromEnv` logged and returned "" when the credential file could not be read, so
// a mis-mounted systemd credential produced a Center with both pools on the serving role.
// `s.sec()` then fell back to `s.db`, and every authorisation-chain write failed at runtime
// with SQLSTATE 42501 — a product that looks broken rather than a deployment that is wrong.
//
// These two gates cover the two halves of that finding: the credential resolution must
// distinguish "not configured" from "configured but unreadable", and the pool verification
// must reject a split that is one role wearing two connection strings.

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestUnreadableSecurityCredentialRefusesToStart(t *testing.T) {
	dir := t.TempDir()

	// (1) A readable file is used verbatim, minus the trailing newline an operator's editor
	// or `LoadCredential=` leaves behind.
	good := filepath.Join(dir, "umc_security_dsn")
	const want = "postgres://umc_security:secret@127.0.0.1:5432/um?sslmode=disable"
	if err := os.WriteFile(good, []byte(want+"\n"), 0o600); err != nil {
		t.Fatalf("write credential file: %v", err)
	}
	t.Setenv(SecurityDSNEnv+"_FILE", good)
	got, err := securityDSNFromEnv()
	if err != nil {
		t.Fatalf("a readable credential file must resolve: %v", err)
	}
	if got != want {
		t.Fatalf("credential resolved to %q, want %q", got, want)
	}

	// (2) A path that does not exist is an ERROR. This is the mis-mounted credential.
	t.Setenv(SecurityDSNEnv+"_FILE", filepath.Join(dir, "absent"))
	if _, err := securityDSNFromEnv(); err == nil {
		t.Fatal("an unreadable security credential resolved without an error; the Center " +
			"would start with both pools on the serving role")
	} else if !strings.Contains(err.Error(), "cannot be read") {
		t.Fatalf("the error does not say what is wrong: %v", err)
	}

	// (3) A file that exists but is empty is also an error, not "no security pool".
	empty := filepath.Join(dir, "empty")
	if err := os.WriteFile(empty, []byte("  \n\t\n"), 0o600); err != nil {
		t.Fatalf("write empty credential file: %v", err)
	}
	t.Setenv(SecurityDSNEnv+"_FILE", empty)
	if _, err := securityDSNFromEnv(); err == nil {
		t.Fatal("an empty security credential resolved without an error")
	} else if !strings.Contains(err.Error(), "is empty") {
		t.Fatalf("the error does not say the file is empty: %v", err)
	}

	// (4) The error must reach the caller that builds the pool configuration, or the
	// distinction is decorative.
	if _, err := PGConfigFromEnv("postgres://umc_runtime:rt@127.0.0.1:5432/um"); err == nil {
		t.Fatal("PGConfigFromEnv swallowed the credential error")
	}

	// (5) Neither carrier set is the single-role case and must stay error-free: the
	// developer and test paths depend on it.
	t.Setenv(SecurityDSNEnv+"_FILE", "")
	t.Setenv(SecurityDSNEnv, "")
	dsn, err := securityDSNFromEnv()
	if err != nil {
		t.Fatalf("an unconfigured security DSN must not be an error: %v", err)
	}
	if dsn != "" {
		t.Fatalf("an unconfigured security DSN resolved to %q", dsn)
	}
}

func TestSameRoleOnBothPoolsIsRefused(t *testing.T) {
	if TestEngineFromEnv() == TestEngineSQLite {
		t.Skip("postgres-only: the split does not exist on the SQLite compatibility path")
	}
	dsn := testDSNFromEnv()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// The SAME credential on both pools is the defect the split exists to remove: one role
	// that can both serve and authorise itself. It must fail at startup, before the
	// durability check and before any migration runs.
	st, err := OpenPostgres(ctx, PGConfig{DSN: dsn, SecurityDSN: dsn, MaxConns: 4, MinIdle: 1})
	if err == nil {
		_ = st.Close()
		t.Fatal("OpenPostgres accepted the same credential on both pools")
	}
	if !strings.Contains(err.Error(), "on paper only") {
		t.Fatalf("the refusal does not explain that the split is one role: %v", err)
	}
	// And it must fail BEFORE migrating: a refusal that has already applied DDL is not a
	// startup gate.
	if strings.Contains(err.Error(), "migration") {
		t.Fatalf("the role check ran after the migration step: %v", err)
	}
}
