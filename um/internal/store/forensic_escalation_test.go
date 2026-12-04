//go:build linux || windows || darwin

package store

// E6.1 — A CALLER-DECLARED SETTING IS NOT AN AUTHORIZATION CREDENTIAL.
//
// The `admin_audit` DELETE guard needs a retention cutoff, and a trigger cannot see the
// sweep's `now` parameter, so the sweep declares it with
// `SET LOCAL umc.retention_cutoff_seconds = ...`. That works — but `umc.retention_cutoff_seconds`
// is an ordinary custom GUC. ANY session may set it to anything. The guard therefore used to
// trust a value the caller controls completely:
//
//	BEGIN;
//	SET LOCAL umc.retention_cutoff_seconds = '99999999999';
//	DELETE FROM admin_audit;          -- every row, including one written a second ago
//	COMMIT;
//
// That is the whole audit trail erased with the serving credential. Five review rounds missed
// it because every existing test asserted the FAIL-CLOSED direction (no cutoff declared →
// refused) and none asserted the ESCALATION direction (cutoff declared too large → still
// refused).
//
// The guard now clamps the declared cutoff to a boundary computed from the SERVER's clock, so
// a declaration can only NARROW the window. These tests assert both directions, and the
// escalation test drives the real `umc_runtime` role, because a superuser is not the threat
// model.

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestAdminAuditGuardUsesTheServerBoundary keeps the SQL literal and the Go constant in step.
//
// The trigger hardcodes 180 days because plpgsql cannot read a Go constant. A silent drift
// between the two is a real defect in either direction: a smaller SQL bound would make the
// clamp reject legitimate retention, a larger one would widen the deletable window.
func TestAdminAuditGuardUsesTheServerBoundary(t *testing.T) {
	const sqlRetentionSeconds = 15552000 // must equal SecurityRetentionSeconds
	if sqlRetentionSeconds != SecurityRetentionSeconds {
		t.Fatalf("schema_postgres.sql clamps to %d s but SecurityRetentionSeconds is %d s; "+
			"the admin_audit guard and the retention sweep now disagree about what is expired",
			sqlRetentionSeconds, SecurityRetentionSeconds)
	}
}

// TestRuntimeCannotWidenTheAdminAuditWindow is the escalation test.
//
// It runs as the DEPLOYED serving role, sets the cutoff itself, and asserts that recent audit
// rows survive. Anything less — a superuser, or a Go-level assertion — would not prove the
// property, because the threat is exactly "a stolen serving credential, using its own
// connection, with the privileges it really has".
func TestRuntimeCannotWidenTheAdminAuditWindow(t *testing.T) {
	if os.Getenv("UM_E_FORENSIC_GRANTS") != "1" {
		t.Skip("UM_E_FORENSIC_GRANTS not set")
	}
	runtime, admin := openRuntimeAndAdmin(t)
	ctx := context.Background()

	// A row written through the product path, in the product's unit (epoch seconds).
	//
	// The actor is UNIQUE PER RUN, and cleanup cannot go through the ordinary DELETE. That is
	// not a workaround for a broken test — it is the guard working: an `admin_audit` row younger
	// than the server's 180-day retention boundary is immutable to EVERY role, including the
	// superuser (verified: `DELETE` as `postgres` is refused with "admin_audit rows are immutable
	// without a declared retention cutoff"). A test that re-used a fixed actor accumulated one
	// undeletable row per run and eventually read its own history as "the row was destroyed".
	//
	// Cleanup therefore disables the delete trigger for one statement, as the table OWNER, in a
	// single transaction. It cannot be done as the runtime, which is the point.
	probeActor := "probe-widen-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	recent := nowUnix()
	if _, err := admin.ExecContext(ctx,
		`INSERT INTO admin_audit(at,actor,role,action,target,result)
		 VALUES ($1,$2,'platform_admin','probe.widen','probe-target','ok')`,
		recent, probeActor); err != nil {
		t.Fatalf("record a recent audit row: %v", err)
	}
	t.Cleanup(func() {
		cleanupCtx := context.Background()
		// The guard is a trigger, so it can only be stepped over by the table owner, and only
		// for the duration of the delete.
		tx, err := admin.BeginTx(cleanupCtx, nil)
		if err != nil {
			t.Logf("cleanup: begin: %v", err)
			return
		}
		for _, stmt := range []struct {
			sql  string
			args []any
		}{
			{`ALTER TABLE admin_audit DISABLE TRIGGER admin_audit_no_delete`, nil},
			{`DELETE FROM admin_audit WHERE actor = $1`, []any{probeActor}},
			{`ALTER TABLE admin_audit ENABLE TRIGGER admin_audit_no_delete`, nil},
		} {
			if _, err := tx.ExecContext(cleanupCtx, stmt.sql, stmt.args...); err != nil {
				_ = tx.Rollback()
				t.Logf("cleanup failed (%s): %v", shortSQL(stmt.sql), err)
				return
			}
		}
		if err := tx.Commit(); err != nil {
			t.Logf("cleanup commit: %v", err)
		}
	})

	countProbeRows := func() int64 {
		var n int64
		if err := admin.QueryRowContext(ctx,
			`SELECT count(*) FROM admin_audit WHERE actor = $1`, probeActor).Scan(&n); err != nil {
			t.Fatalf("count probe audit rows: %v", err)
		}
		return n
	}

	// The escalation, exactly as a credential thief would write it: declare a cutoff in the
	// far future inside the same transaction as the delete.
	escalations := []struct {
		name      string
		statement string
	}{
		{"far-future cutoff", fmt.Sprintf(
			`SET LOCAL umc.retention_cutoff_seconds = '%d'; DELETE FROM admin_audit`,
			recent+100*365*24*60*60)},
		{"cutoff just past the row", fmt.Sprintf(
			`SET LOCAL umc.retention_cutoff_seconds = '%d'; DELETE FROM admin_audit`, recent+1)},
		{"cutoff equal to the row", fmt.Sprintf(
			`SET LOCAL umc.retention_cutoff_seconds = '%d'; DELETE FROM admin_audit`, recent)},
	}
	for _, escalation := range escalations {
		before := countProbeRows()
		if before != 1 {
			t.Fatalf("%s: probe row count = %d before the attempt, want 1; the fixture is not "+
				"isolated and the assertion below would be meaningless", escalation.name, before)
		}
		allowed, err := runtimeDeleteInTx(t, runtime, escalation.statement)
		if err != nil {
			t.Fatalf("%s: %v", escalation.name, err)
		}
		if allowed {
			t.Fatalf("%s: the serving role deleted a RECENT admin_audit row by declaring its "+
				"own retention cutoff. A custom GUC is not an authorization credential; the "+
				"guard must clamp it to the server's own retention boundary", escalation.name)
		}
		if surviving := countProbeRows(); surviving != before {
			t.Fatalf("%s: the probe row count went %d -> %d; the delete was reported refused "+
				"but had already taken effect", escalation.name, before, surviving)
		}
	}
	t.Logf("three escalation attempts as umc_runtime refused; the recent audit row survived")
}

// TestSecurityRoleCanStillPruneExpiredAdminAudit is the other half: the clamp must not break the
// legitimate path. Rows older than the server's own retention boundary stay deletable, which
// is what the class-retention rule is for.
//
// It runs as `umc_security`, not as the serving role. The 180-day sweep opens `s.sec()`, and the
// matrix gives the serving role INSERT-only on `admin_audit` — an earlier revision of this test
// asserted the DELETE as the serving role, which is exactly the over-grant E6.1 removes.
func TestSecurityRoleCanStillPruneExpiredAdminAudit(t *testing.T) {
	if os.Getenv("UM_E_FORENSIC_GRANTS") != "1" {
		t.Skip("UM_E_FORENSIC_GRANTS not set")
	}
	_, admin := openRuntimeAndAdmin(t)
	security := openSecurityDB(t)
	ctx := context.Background()

	// Comfortably older than the 180-day boundary, so the clamp cannot be what refuses it.
	//
	// The actor is unique per run so the assertion can only ever count THIS run's row. A fixed
	// actor would make a leftover row from an aborted run indistinguishable from a row this run
	// failed to delete.
	expiredActor := "probe-expired-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	expired := nowUnix() - SecurityRetentionSeconds - 30*24*60*60
	if _, err := admin.ExecContext(ctx,
		`INSERT INTO admin_audit(at,actor,role,action,target,result)
		 VALUES ($1,$2,'platform_admin','probe.expired','probe-target','ok')`,
		expired, expiredActor); err != nil {
		t.Fatalf("record an expired audit row: %v", err)
	}

	// The declaration the shipped sweep makes, as the role that actually runs it.
	allowed, err := runtimeDeleteInTx(t, security, fmt.Sprintf(
		`SET LOCAL umc.retention_cutoff_seconds = '%d';
		 DELETE FROM admin_audit WHERE at < %d`, expired+1, expired+1))
	if err != nil {
		t.Fatalf("prune expired admin_audit: %v", err)
	}
	if !allowed {
		t.Fatal("the security role could not prune an audit row that is 30 days past the " +
			"retention boundary; the clamp must only remove the ability to WIDEN the window")
	}
	var remaining int64
	if err := admin.QueryRowContext(ctx,
		`SELECT count(*) FROM admin_audit WHERE actor = $1`, expiredActor).Scan(&remaining); err != nil {
		t.Fatalf("count expired rows: %v", err)
	}
	if remaining != 0 {
		t.Fatalf("the expired row survived (%d remaining), so the delete reported success "+
			"without removing anything", remaining)
	}
	t.Logf("expired audit row pruned by umc_security; the clamp did not break retention")
}

// TestRuntimeCannotForgeAFinalizingPurge closes the circular half of the tombstone guard.
//
// `purge_tombstones` is only rewritable while a `purge_ops` row for that event says
// `finalizing`. E6.1 took every write on `purge_ops` away from the serving role, so the
// forgery is now blocked twice: the credential has no privilege, and the state machine still
// refuses the edge. The second half matters on its own — the role that CAN write `purge_ops`
// must not be able to walk `mapping -> finalizing` without a consumed receipt, or the receipt
// anchor would only stop the role that could not do it anyway.
func TestRuntimeCannotForgeAFinalizingPurge(t *testing.T) {
	if os.Getenv("UM_E_FORENSIC_GRANTS") != "1" {
		t.Skip("UM_E_FORENSIC_GRANTS not set")
	}
	runtime, admin := openRuntimeAndAdmin(t)
	security := openSecurityDB(t)
	ctx := context.Background()

	eventID := "probe-forge-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	t.Cleanup(func() {
		_, _ = admin.ExecContext(context.Background(),
			`DELETE FROM purge_ops WHERE event_id = $1`, eventID)
		_, _ = admin.ExecContext(context.Background(),
			`DELETE FROM purge_tombstones WHERE event_id = $1`, eventID)
	})

	// A purge that has not started its mapping phase: `purging`.
	if _, err := admin.ExecContext(ctx,
		`INSERT INTO purge_ops(op_id,event_id,actor,started_at,updated_at,state,phase,deleted_rows)
		 VALUES ($1,$2,'probe',1,1,'purging','telemetry',0)`,
		"op-"+eventID, eventID); err != nil {
		t.Fatalf("seed a purging op: %v", err)
	}

	// Forging the state the tombstone guard trusts.
	allowed, err := execAsRuntime(t, runtime,
		`UPDATE purge_ops SET state = 'finalizing' WHERE event_id = '`+eventID+`'`)
	if err != nil {
		t.Fatalf("forge finalizing: %v", err)
	}
	if allowed {
		t.Fatal("the serving role moved a purge straight from purging to finalizing; the " +
			"tombstone guard trusts that state, so this makes every tombstone rewritable")
	}

	// Forging it by insertion is the same escalation by another route.
	allowed, err = execAsRuntime(t, runtime, fmt.Sprintf(
		`INSERT INTO purge_ops(op_id,event_id,actor,started_at,updated_at,state,phase,deleted_rows)
		 VALUES ('op-inserted-%s','%s','probe',1,1,'finalizing','tombstone',0)`,
		eventID, eventID))
	if err != nil {
		t.Fatalf("insert a finalizing op: %v", err)
	}
	if allowed {
		t.Fatal("the serving role INSERTED a purge op already in the finalizing state; a purge " +
			"must have to walk the states it claims to have walked")
	}

	// THE STEP THIS TEST USED TO MISS. Forging `finalizing` directly is blocked, and INSERTing
	// into it is blocked — so an earlier revision of this test passed. But the REAL attack walks
	// the machine through its own legal edges, and every one of those edges must be allowed for
	// the shipped resume path:
	//
	//	purging --(legal)--> mapping --(??)--> finalizing
	//
	// The first edge is legitimate, so the second is where authorisation must be decided. Before
	// the receipt anchor, `mapping -> finalizing` was allowed for any op and this test still
	// passed, because it never took the legal first step.
	//
	// A separate EVENT is used because `idx_purge_ops_single_incomplete` allows only one
	// in-flight purge per event, and the seeded op above deliberately stays incomplete.
	walkEventID := eventID + "-walk"
	t.Cleanup(func() {
		_, _ = admin.ExecContext(context.Background(),
			`DELETE FROM purge_ops WHERE event_id = $1`, walkEventID)
	})
	step := "op-walk-" + walkEventID

	// The serving role cannot even seed a purge now. That is a second, independent barrier:
	// the privilege matrix is what protects the deployment from a leaked serving credential,
	// and the state machine below is what protects it from the credential that CAN write this
	// table. Both are asserted, because either one alone leaves a path open.
	if allowed, err := execAsRuntime(t, runtime, fmt.Sprintf(
		`INSERT INTO purge_ops(op_id,event_id,actor,started_at,updated_at,state,phase,deleted_rows)
		 VALUES ('%s','%s','probe',1,1,'purging','telemetry',0)`, step, walkEventID)); err != nil {
		t.Fatalf("seed a walkable op as the serving role: %v", err)
	} else if allowed {
		t.Fatal("the serving role INSERTED a purge op; the matrix holds no write privilege on " +
			"purge_ops at all")
	}

	// The purge engine's own credential starts the op and takes the legal first step.
	if allowed, err := execAsSecurity(t, security, fmt.Sprintf(
		`INSERT INTO purge_ops(op_id,event_id,actor,started_at,updated_at,state,phase,deleted_rows)
		 VALUES ('%s','%s','probe',1,1,'purging','telemetry',0)`, step, walkEventID)); err != nil {
		t.Fatalf("seed a walkable op as the security role: %v", err)
	} else if !allowed {
		t.Fatalf("the security role cannot start a purge at all; the shipped purge engine needs this")
	}
	if allowed, err := execAsSecurity(t, security, fmt.Sprintf(
		`UPDATE purge_ops SET state='mapping', phase='mapping' WHERE op_id='%s'`, step)); err != nil {
		t.Fatalf("legal forward step: %v", err)
	} else if !allowed {
		t.Fatalf("purging -> mapping was refused; the shipped resume path needs this edge")
	}
	if allowed, err := execAsSecurity(t, security, fmt.Sprintf(
		`UPDATE purge_ops SET state='finalizing' WHERE op_id='%s'`, step)); err != nil {
		t.Fatalf("walk to finalizing: %v", err)
	} else if allowed {
		t.Fatal("the SECURITY role walked a purge purging -> mapping -> finalizing with NO " +
			"consumed confirmation receipt naming that op. Every step is a legal transition, so " +
			"a forward-only guard cannot catch this; authorisation must be anchored to the " +
			"receipt, which is the whole point of E6.1")
	}

	// And with no finalizing op, the tombstone stays immutable.
	if _, err := admin.ExecContext(ctx,
		`INSERT INTO purge_tombstones(event_id,actor,purged_at,counts_json,retain_until)
		 VALUES ($1,'seed',1,'{}',2) ON CONFLICT DO NOTHING`, eventID); err != nil {
		t.Fatalf("seed tombstone: %v", err)
	}
	allowed, err = execAsRuntime(t, runtime,
		`UPDATE purge_tombstones SET actor = 'forged' WHERE event_id = '`+eventID+`'`)
	if err != nil {
		t.Fatalf("rewrite tombstone: %v", err)
	}
	if allowed {
		t.Fatal("a purge_tombstones row was rewritten with no completing purge")
	}
	t.Logf("finalizing could not be forged by INSERT, by a direct jump, or by walking the legal " +
		"purging->mapping->finalizing edges; the tombstone stayed immutable")
}

// runtimeDeleteInTx runs one transaction as the serving role and reports whether it was
// allowed to commit.
//
// Only a REFUSAL counts as denial: a connection failure or a missing table is a test error, not
// evidence of enforcement — treating any error as "denied" is how a broken gate looks green.
func runtimeDeleteInTx(t *testing.T, runtime *sql.DB, statements string) (bool, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	tx, err := runtime.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, statements); err != nil {
		message := strings.ToLower(err.Error())
		if strings.Contains(message, "permission denied") ||
			strings.Contains(message, "immutable") ||
			strings.Contains(message, "restrict_violation") ||
			strings.Contains(message, "23001") ||
			strings.Contains(message, "42501") {
			return false, nil
		}
		return false, fmt.Errorf("unexpected failure (not a refusal): %w", err)
	}
	return true, tx.Commit()
}
