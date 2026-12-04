//go:build linux || windows || darwin

package store

// Diagnostic: prove that a PostgreSQL fault injected by a temporary trigger
// fails the mutation and that the same mutation succeeds after the trigger is
// removed. This pins the recovery semantics the web fault test relies on.

import (
	"context"
	"database/sql"
	"testing"
	"time"
)

func TestDebugAuthFaultAndRecovery(t *testing.T) {
	if TestEngineFromEnv() != TestEnginePostgres {
		t.Skip("postgres-only diagnostic")
	}
	st := OpenForTestOnly(t)
	ctx := context.Background()
	now := time.Now().Unix()
	user, err := st.CreateAuthUser(ctx, AuthUserInput{Username: "fault-admin",
		PasswordHash: "$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$aGFzaA", Role: "platform_admin", Now: now})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	session := AuthSession{IDHash: "hash-1", PublicID: "public-1", UserID: user.UserID, State: "authenticated",
		CreatedAt: now, LastSeenAt: now, IdleExpiresAt: now + 3600, AbsoluteExpiresAt: now + 7200}
	if err := st.CreateSession(ctx, session); err != nil {
		t.Fatalf("create session: %v", err)
	}
	admin, err := sql.Open("pgx", st.TestDSN())
	if err != nil {
		t.Fatalf("admin open: %v", err)
	}
	defer admin.Close()
	if _, err := admin.ExecContext(ctx, `CREATE OR REPLACE FUNCTION umc_fault() RETURNS trigger
		LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected'; END; $$`); err != nil {
		t.Fatalf("create fn: %v", err)
	}
	if _, err := admin.ExecContext(ctx,
		`CREATE TRIGGER umc_fault_trg BEFORE UPDATE ON umc_sessions
		 FOR EACH ROW EXECUTE FUNCTION umc_fault()`); err != nil {
		t.Fatalf("create trigger: %v", err)
	}
	if err := st.RevokeSession(ctx, "hash-1", now+1); err == nil {
		t.Fatal("mutation succeeded while the fault trigger was installed")
	} else {
		t.Logf("expected fault: %v", err)
	}
	if _, err := admin.ExecContext(ctx, `DROP TRIGGER IF EXISTS umc_fault_trg ON umc_sessions`); err != nil {
		t.Fatalf("drop trigger: %v", err)
	}
	if err := st.RevokeSession(ctx, "hash-1", now+2); err != nil {
		t.Fatalf("mutation failed after the fault was removed: %v", err)
	}
	if _, err := st.GetSession(ctx, "hash-1"); err != nil {
		t.Fatalf("session read after revoke: %v", err)
	}
	t.Log("fault → refusal → recovery verified")
}
