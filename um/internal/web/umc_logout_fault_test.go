package web_test

import (
	"context"
	"database/sql"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/store"
	"net/http"
	"testing"
	"time"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/umcauth"
)

// TestUMCLogoutDatabaseFaultIsNotReportedAsSuccess holds a real SQLite write lock
// to force the atomic revoke+audit transaction to fail. Logout must return a bounded
// 503, keep the session valid, and only report 204 after a real retry succeeds.
func TestUMCLogoutDatabaseFaultIsNotReportedAsSuccess(t *testing.T) {
	if tw := store.TestEngineFromEnv(); tw == store.TestEnginePostgres {
		// This test drives SQLite's single-writer BEGIN IMMEDIATE fault and then
		// asserts recovery through that same handle. PostgreSQL has no such
		// statement; the equivalent PostgreSQL evidence is
		// store.TestPostgresAuthFaultAndRecovery (trigger-based fault, real
		// refusal, verified recovery). Skipping keeps the SQLite oracle assertion
		// intact instead of pretending the two engines fail identically.
		t.Skip("SQLite-specific BEGIN IMMEDIATE fault injection; PostgreSQL fault evidence: store.TestPostgresAuthFaultAndRecovery")
	}

	tw := newTestWeb(t)
	now := time.Now()
	hash, _ := umcauth.HashPassword(tw.password, umcauth.DefaultPasswordParams())
	user, err := tw.store.BootstrapAuthUser(context.Background(), "logout-fault-admin", hash, now.Unix())
	if err != nil {
		t.Fatal(err)
	}
	secret, _ := umcauth.NewTOTPSecret()
	sealed, _ := umcauth.Seal(tw.master, []byte(secret), []byte("umc-totp:"+user.UserID+":v1"))
	if err := tw.store.SetAuthUserTOTP(context.Background(), user.UserID, sealed, 1, now.Unix()); err != nil {
		t.Fatal(err)
	}
	pre := tw.startContext(t)
	status, raw := tw.request(t, http.MethodPost, "/auth/login", pre,
		map[string]any{"username": "logout-fault-admin", "password": tw.password}, tw.jwt)
	if status != http.StatusOK {
		t.Fatalf("login status=%d body=%s", status, raw)
	}
	pending, _ := decodeMap(t, raw)["csrf_token"].(string)
	code, _ := umcauth.TOTPCode(secret, *tw.clock)
	status, raw = tw.request(t, http.MethodPost, "/auth/totp", pending, map[string]any{"code": code}, tw.jwt)
	if status != http.StatusOK {
		t.Fatalf("TOTP status=%d body=%s", status, raw)
	}
	csrf, _ := decodeMap(t, raw)["csrf_token"].(string)

	rawDB := store.RawForTest(t, tw.store)
	defer rawDB.Close()
	rawDB.SetMaxOpenConns(1)
	lockConn, err := rawDB.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// Inject a REAL database fault on the auth state so the fault path really is
	// "the database refuses the mutation", without relying on lock timing.
	//
	// SQLite: BEGIN IMMEDIATE on the same pooled connection (single-writer engine).
	// PostgreSQL: a temporary trigger that raises on any umc_sessions /
	// umc_users mutation. A lock-based injection would starve the test's own
	// pool, and timing-based faults are flaky; a raising trigger is exact.
	var releaseLock func() error
	if tw.store.RuntimeDialect() == "postgres" {
		_ = lockConn.Close()
		_ = rawDB.Close()
		admin, err := sql.Open("pgx", tw.store.TestDSN())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := admin.ExecContext(context.Background(), `
			CREATE OR REPLACE FUNCTION umc_test_fault() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN RAISE EXCEPTION 'injected storage fault'; END;
			$$`); err != nil {
			_ = admin.Close()
			t.Fatal(err)
		}
		for _, tbl := range []string{"umc_sessions", "umc_users"} {
			if _, err := admin.ExecContext(context.Background(),
				`CREATE TRIGGER umc_test_fault_trg BEFORE UPDATE OR DELETE ON `+tbl+
					` FOR EACH ROW EXECUTE FUNCTION umc_test_fault()`); err != nil {
				_ = admin.Close()
				t.Fatal(err)
			}
		}
		releaseLock = func() error {
			for _, tbl := range []string{"umc_sessions", "umc_users"} {
				if _, err := admin.ExecContext(context.Background(),
					`DROP TRIGGER IF EXISTS umc_test_fault_trg ON `+tbl); err != nil {
					return err
				}
			}
			return admin.Close()
		}
	} else {
		if _, err := lockConn.ExecContext(context.Background(), `BEGIN IMMEDIATE`); err != nil {
			t.Fatal(err)
		}
		releaseLock = func() error {
			_, err := lockConn.ExecContext(context.Background(), `ROLLBACK`)
			return err
		}
		defer func() { _ = lockConn.Close() }()
	}
	// Other authenticated mutations must also distinguish an auth-state outage
	// from a false 401.
	status, raw = tw.request(t, http.MethodPost, "/auth/password", csrf,
		map[string]any{"current_password": tw.password, "new_password": "Another-Password-2026!"}, tw.jwt)
	if status != http.StatusServiceUnavailable {
		t.Fatalf("password under DB fault status=%d body=%s, want 503", status, raw)
	}
	status, raw = tw.request(t, http.MethodPost, "/auth/logout", csrf, nil, tw.jwt)
	if status != http.StatusServiceUnavailable {
		t.Fatalf("logout under DB fault status=%d body=%s, want 503", status, raw)
	}
	status, _ = tw.request(t, http.MethodGet, "/auth/me", "", nil, tw.jwt)
	if status != http.StatusServiceUnavailable {
		t.Fatalf("me under DB fault status=%d, want 503", status)
	}
	if err := releaseLock(); err != nil {
		t.Fatal(err)
	}
	if tw.store.RuntimeDialect() == "postgres" {
		// Prove the injected fault is really gone before asserting recovery.
		check, err := sql.Open("pgx", tw.store.TestDSN())
		if err != nil {
			t.Fatal(err)
		}
		var remaining int
		if err := check.QueryRowContext(context.Background(),
			`SELECT count(*) FROM pg_trigger WHERE tgname = 'umc_test_fault_trg'`).Scan(&remaining); err != nil {
			_ = check.Close()
			t.Fatal(err)
		}
		_ = check.Close()
		if remaining != 0 {
			t.Fatalf("fault trigger still installed after release (%d)", remaining)
		}
	}
	status, raw = tw.request(t, http.MethodPost, "/auth/logout", csrf, nil, tw.jwt)
	if status != http.StatusNoContent {
		t.Fatalf("logout retry status=%d body=%s, want 204", status, raw)
	}
	status, _ = tw.request(t, http.MethodGet, "/auth/me", "", nil, tw.jwt)
	if status != http.StatusUnauthorized {
		t.Fatalf("session still valid after successful retry status=%d", status)
	}
}
