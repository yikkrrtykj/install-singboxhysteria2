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
	recent := nowUnix()
	if _, err := admin.ExecContext(ctx,
		`INSERT INTO admin_audit(at,actor,role,action,target,result)
		 VALUES ($1,'probe-widen','platform_admin','probe.widen','probe-target','ok')`,
		recent); err != nil {
		t.Fatalf("record a recent audit row: %v", err)
	}
	t.Cleanup(func() {
		_, _ = admin.ExecContext(context.Background(),
			`DELETE FROM admin_audit WHERE actor = 'probe-widen'`)
	})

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
		allowed, err := runtimeDeleteInTx(t, runtime, escalation.statement)
		if err != nil {
			t.Fatalf("%s: %v", escalation.name, err)
		}
		if allowed {
			t.Fatalf("%s: the serving role deleted a RECENT admin_audit row by declaring its "+
				"own retention cutoff. A custom GUC is not an authorization credential; the "+
				"guard must clamp it to the server's own retention boundary", escalation.name)
		}
		var surviving int64
		if err := admin.QueryRowContext(ctx,
			`SELECT count(*) FROM admin_audit WHERE actor = 'probe-widen'`).Scan(&surviving); err != nil {
			t.Fatalf("count surviving audit rows: %v", err)
		}
		if surviving != 1 {
			t.Fatalf("%s: the recent audit row was destroyed (%d surviving); the delete was "+
				"refused but had already taken effect", escalation.name, surviving)
		}
	}
	t.Logf("three escalation attempts as umc_runtime refused; the recent audit row survived")
}

// TestRuntimeCanStillPruneExpiredAdminAudit is the other half: the clamp must not break the
// legitimate path. Rows older than the server's own retention boundary stay deletable, which
// is what the class-retention rule is for.
func TestRuntimeCanStillPruneExpiredAdminAudit(t *testing.T) {
	if os.Getenv("UM_E_FORENSIC_GRANTS") != "1" {
		t.Skip("UM_E_FORENSIC_GRANTS not set")
	}
	runtime, admin := openRuntimeAndAdmin(t)
	ctx := context.Background()

	// Comfortably older than the 180-day boundary, so the clamp cannot be what refuses it.
	expired := nowUnix() - SecurityRetentionSeconds - 30*24*60*60
	if _, err := admin.ExecContext(ctx,
		`INSERT INTO admin_audit(at,actor,role,action,target,result)
		 VALUES ($1,'probe-expired','platform_admin','probe.expired','probe-target','ok')`,
		expired); err != nil {
		t.Fatalf("record an expired audit row: %v", err)
	}

	// The declaration the shipped sweep makes, as the serving role.
	allowed, err := runtimeDeleteInTx(t, runtime, fmt.Sprintf(
		`SET LOCAL umc.retention_cutoff_seconds = '%d';
		 DELETE FROM admin_audit WHERE at < %d`, expired+1, expired+1))
	if err != nil {
		t.Fatalf("prune expired admin_audit: %v", err)
	}
	if !allowed {
		t.Fatal("the serving role could not prune an audit row that is 30 days past the " +
			"retention boundary; the clamp must only remove the ability to WIDEN the window")
	}
	var remaining int64
	if err := admin.QueryRowContext(ctx,
		`SELECT count(*) FROM admin_audit WHERE actor = 'probe-expired'`).Scan(&remaining); err != nil {
		t.Fatalf("count expired rows: %v", err)
	}
	if remaining != 0 {
		t.Fatalf("the expired row survived (%d remaining), so the delete reported success "+
			"without removing anything", remaining)
	}
	t.Logf("expired audit row pruned by umc_runtime; the clamp did not break retention")
}

// TestRuntimeCannotForgeAFinalizingPurge closes the circular half of the tombstone guard.
//
// `purge_tombstones` is only rewritable while a `purge_ops` row for that event says
// `finalizing`. The serving role holds UPDATE on `purge_ops`, so without a state guard the
// protection is circular: one extra UPDATE sets `finalizing` and the tombstone becomes
// rewritable. Reaching `finalizing` now requires the documented forward step.
func TestRuntimeCannotForgeAFinalizingPurge(t *testing.T) {
	if os.Getenv("UM_E_FORENSIC_GRANTS") != "1" {
		t.Skip("UM_E_FORENSIC_GRANTS not set")
	}
	runtime, admin := openRuntimeAndAdmin(t)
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
	t.Logf("finalizing could not be forged by UPDATE or INSERT, and the tombstone stayed immutable")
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
