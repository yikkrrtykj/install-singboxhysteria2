//go:build linux || windows || darwin

package store

// E6.1 — A FORGED PURGE STATE MUST NOT UNLOCK FORENSIC DELETION.
//
// The forensic guards used to authorise deletion from `purge_ops` alone: "is there an op for
// this event in mapping/finalizing?". `purge_ops` is writable by the serving role, so a stolen
// serving credential could manufacture that state and then delete or rewrite records it was
// never authorised to touch:
//
//	INSERT INTO purge_ops(... state='purging' ...);
//	UPDATE purge_ops SET state='mapping';
//	UPDATE purge_ops SET state='finalizing';
//	DELETE FROM node_config_history WHERE event_id = '<any event>';   -- succeeded
//	UPDATE purge_tombstones SET actor=...                             -- succeeded
//
// This was reproduced against the deployed `umc_runtime` role before the guard changed, and
// the assertion here is deliberately written as that same attack: the point is that walking the
// state machine forward IS the legitimate path, so a forward-only guard cannot be the answer.
//
// The fix anchors authorisation to the CONSUMED CONFIRMATION RECEIPT, which is single-use, bound
// to one event/actor/fingerprint, and written by the preview handshake. A forged op has no
// receipt naming it, so it can neither reach `finalizing` nor unlock a delete.
//
// Setting UM_E_FORENSIC_GRANTS=1 plus UM_RUNTIME_DSN / UM_E_SUPERUSER_DSN runs it for real.

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	"database/sql"
)

// TestForgedPurgeStateCannotUnlockForensicDeletion drives the attack end to end as the serving
// role and requires every step that matters to be refused.
func TestForgedPurgeStateCannotUnlockForensicDeletion(t *testing.T) {
	if os.Getenv("UM_E_FORENSIC_GRANTS") != "1" {
		t.Skip("UM_E_FORENSIC_GRANTS not set")
	}
	runtime, admin := openRuntimeAndAdmin(t)
	ctx := context.Background()

	eventID := "forged-" + nowStr()
	nodeID := "forged-node-" + nowStr()

	// Seed a live event with a config history row, as the admin. The row must be REAL: a
	// row-level guard on an empty table proves nothing, which is how an earlier hand-check
	// appeared to pass.
	if _, err := admin.ExecContext(ctx, `
		INSERT INTO event_catalog(event_id, state, created_at, updated_at)
		VALUES ($1, 'active', 1, 1) ON CONFLICT DO NOTHING`, eventID); err != nil {
		t.Fatalf("seed event: %v", err)
	}
	if _, err := admin.ExecContext(ctx, `
		INSERT INTO nodes(node_id, event_id, node_class, state, created_at, last_seen_at)
		VALUES ($1, $2, 'linux_vps', 'active', 1, 1) ON CONFLICT DO NOTHING`, nodeID, eventID); err != nil {
		t.Fatalf("seed node: %v", err)
	}
	if _, err := admin.ExecContext(ctx, `
		INSERT INTO node_config_history(node_id, event_id, config_version, effective_from,
		       sources_json, expected_inbound_tags_json, cadence_seconds, device_salt)
		VALUES ($1, $2, 1, 1, '{}', '[]', 60, 's') ON CONFLICT DO NOTHING`, nodeID, eventID); err != nil {
		t.Fatalf("seed config history: %v", err)
	}
	t.Cleanup(func() {
		cleanupCtx := context.Background()
		for _, stmt := range []string{
			`DELETE FROM purge_tombstones WHERE event_id = $1`,
			`DELETE FROM purge_ops WHERE event_id = $1`,
			`DELETE FROM purge_confirmations WHERE event_id = $1`,
			`DELETE FROM node_config_history WHERE event_id = $1`,
			`DELETE FROM nodes WHERE event_id = $1`,
			`DELETE FROM event_catalog WHERE event_id = $1`,
		} {
			_, _ = admin.ExecContext(cleanupCtx, stmt, eventID)
		}
	})

	configRows := func() int64 {
		var n int64
		if err := admin.QueryRowContext(ctx,
			`SELECT count(*) FROM node_config_history WHERE event_id = $1`, eventID).Scan(&n); err != nil {
			t.Fatalf("count config rows: %v", err)
		}
		return n
	}
	if configRows() == 0 {
		t.Fatal("no config row seeded, so the assertions below would be vacuous")
	}

	opID := "forged-op-" + nowStr()

	// Step 1: manufacture the op with the serving credential.
	if ok, err := execAsRuntime(t, runtime, fmt.Sprintf(
		`INSERT INTO purge_ops(op_id, event_id, actor, started_at, updated_at, state, phase)
		 VALUES ('%s','%s','thief',1,1,'purging','telemetry')`, opID, eventID)); err != nil {
		t.Fatalf("insert forged purge op: %v", err)
	} else if !ok {
		// The serving role legitimately writes purge_ops during a real purge, so this insert
		// MUST be allowed. If it is refused the guard has been made too strong and the shipped
		// purge engine would fail.
		t.Fatal("the serving role cannot insert purge_ops at all; the shipped purge engine " +
			"writes this row and would fail. The guard must constrain the TRANSITION, not the " +
			"privilege to run a purge")
	}

	// Step 2: walk it forward. `purging -> mapping` is a legitimate step.
	if ok, err := execAsRuntime(t, runtime, fmt.Sprintf(
		`UPDATE purge_ops SET state='mapping', phase='mapping' WHERE op_id='%s'`, opID)); err != nil {
		t.Fatalf("advance forged op to mapping: %v", err)
	} else if !ok {
		t.Fatal("purging -> mapping was refused; the shipped resume path needs this step")
	}

	// Step 3: the decisive one. Without a consumed receipt this must be refused.
	if ok, err := execAsRuntime(t, runtime, fmt.Sprintf(
		`UPDATE purge_ops SET state='finalizing', phase='mapping' WHERE op_id='%s'`, opID)); err != nil {
		t.Fatalf("advance forged op to finalizing: %v", err)
	} else if ok {
		t.Fatal("a forged purge op reached `finalizing` with NO consumed confirmation receipt; " +
			"the forensic guards can then be unlocked by a serving credential that was never " +
			"authorised to purge this event")
	}

	// Step 4: even while the op sits in `mapping`, the forensic rows must survive.
	if ok, err := execAsRuntime(t, runtime, fmt.Sprintf(
		`DELETE FROM node_config_history WHERE event_id='%s'`, eventID)); err != nil {
		t.Fatalf("delete config history: %v", err)
	} else if ok {
		t.Fatal("a forged purge op in `mapping` unlocked a forensic DELETE; the op row alone " +
			"must never authorise removing another record")
	}
	if got := configRows(); got == 0 {
		t.Fatal("the config history row was deleted despite the guard reporting a refusal")
	}

	// Step 5: nor may the tombstone be rewritten.
	if _, err := admin.ExecContext(ctx, `
		INSERT INTO purge_tombstones(event_id, actor, purged_at, counts_json, retain_until)
		VALUES ($1,'legit',1,'{}',9999999999) ON CONFLICT (event_id) DO NOTHING`, eventID); err != nil {
		t.Fatalf("seed tombstone: %v", err)
	}
	if ok, err := execAsRuntime(t, runtime, fmt.Sprintf(
		`UPDATE purge_tombstones SET actor='forged' WHERE event_id='%s'`, eventID)); err != nil {
		t.Fatalf("update tombstone: %v", err)
	} else if ok {
		t.Fatal("a forged purge op rewrote a permanent tombstone")
	}

	t.Logf("forged purge state refused at every authorising step; %d config row(s) intact", configRows())
}

// TestConsumedReceiptStillAuthorisesAPurge is the other half: the guard must not break the
// legitimate path. It performs the same three-state walk, but consumes a receipt for THIS op
// first — exactly what the preview->confirm handshake does — and requires it to succeed.
func TestConsumedReceiptStillAuthorisesAPurge(t *testing.T) {
	if os.Getenv("UM_E_FORENSIC_GRANTS") != "1" {
		t.Skip("UM_E_FORENSIC_GRANTS not set")
	}
	runtime, admin := openRuntimeAndAdmin(t)
	ctx := context.Background()

	eventID := "legit-" + nowStr()
	nodeID := "legit-node-" + nowStr()
	opID := "legit-op-" + nowStr()
	confID := "pc-legit-" + nowStr()

	if _, err := admin.ExecContext(ctx, `
		INSERT INTO event_catalog(event_id, state, created_at, updated_at)
		VALUES ($1, 'archived', 1, 1) ON CONFLICT DO NOTHING`, eventID); err != nil {
		t.Fatalf("seed event: %v", err)
	}
	if _, err := admin.ExecContext(ctx, `
		INSERT INTO nodes(node_id, event_id, node_class, state, created_at, last_seen_at)
		VALUES ($1, $2, 'linux_vps', 'active', 1, 1) ON CONFLICT DO NOTHING`, nodeID, eventID); err != nil {
		t.Fatalf("seed node: %v", err)
	}
	if _, err := admin.ExecContext(ctx, `
		INSERT INTO node_config_history(node_id, event_id, config_version, effective_from,
		       sources_json, expected_inbound_tags_json, cadence_seconds, device_salt)
		VALUES ($1, $2, 1, 1, '{}', '[]', 60, 's') ON CONFLICT DO NOTHING`, nodeID, eventID); err != nil {
		t.Fatalf("seed config history: %v", err)
	}
	t.Cleanup(func() {
		cleanupCtx := context.Background()
		for _, stmt := range []string{
			`DELETE FROM purge_tombstones WHERE event_id = $1`,
			`DELETE FROM purge_ops WHERE event_id = $1`,
			`DELETE FROM purge_confirmations WHERE event_id = $1`,
			`DELETE FROM node_config_history WHERE event_id = $1`,
			`DELETE FROM nodes WHERE event_id = $1`,
			`DELETE FROM event_catalog WHERE event_id = $1`,
		} {
			_, _ = admin.ExecContext(cleanupCtx, stmt, eventID)
		}
	})

	// The receipt the preview issues, consumed by this op — the documented handshake.
	if _, err := admin.ExecContext(ctx, `
		INSERT INTO purge_confirmations(confirmation_id, event_id, actor, action,
		       state_fingerprint, issued_at, expires_at)
		VALUES ($1,$2,'ops','event_purge','fp',1,9999999999)`, confID, eventID); err != nil {
		t.Fatalf("seed confirmation: %v", err)
	}
	if _, err := admin.ExecContext(ctx, `
		INSERT INTO purge_ops(op_id, event_id, actor, started_at, updated_at, state, phase)
		VALUES ($1,$2,'ops',1,1,'purging','telemetry')`, opID, eventID); err != nil {
		t.Fatalf("insert purge op: %v", err)
	}
	if _, err := admin.ExecContext(ctx, `
		UPDATE purge_confirmations SET consumed_at=1, consumed_by_op_id=$2
		 WHERE confirmation_id=$1`, confID, opID); err != nil {
		t.Fatalf("consume confirmation: %v", err)
	}

	for _, stmt := range []string{
		`UPDATE purge_ops SET state='mapping', phase='mapping' WHERE op_id='` + opID + `'`,
		`UPDATE purge_ops SET state='finalizing', phase='mapping' WHERE op_id='` + opID + `'`,
		`DELETE FROM node_config_history WHERE event_id='` + eventID + `'`,
		`INSERT INTO purge_tombstones(event_id, actor, purged_at, counts_json, retain_until)
		 VALUES ('` + eventID + `','ops',1,'{}',9999999999)
		 ON CONFLICT (event_id) DO UPDATE SET actor=EXCLUDED.actor`,
	} {
		if ok, err := execAsRuntime(t, runtime, stmt); err != nil {
			t.Fatalf("authorised step %q -> %v", shortSQL(stmt), err)
		} else if !ok {
			t.Fatalf("the AUTHORISED purge path was refused at %q; the guard now blocks a real "+
				"purge, which is the failure mode an earlier revision of this guard caused",
				shortSQL(stmt))
		}
	}

	var state string
	if err := admin.QueryRowContext(ctx, `SELECT state FROM purge_ops WHERE op_id=$1`, opID).Scan(&state); err != nil {
		t.Fatalf("read purge state: %v", err)
	}
	if state != "finalizing" {
		t.Fatalf("purge state = %q, want finalizing", state)
	}
	var configRows int64
	if err := admin.QueryRowContext(ctx,
		`SELECT count(*) FROM node_config_history WHERE event_id=$1`, eventID).Scan(&configRows); err != nil {
		t.Fatalf("count config rows: %v", err)
	}
	if configRows != 0 {
		t.Fatalf("the authorised purge left %d config row(s)", configRows)
	}
	t.Log("authorised purge walked purging->mapping->finalizing and deleted its config history")
}

// shortSQL trims a statement for a log line.
func shortSQL(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 70 {
		return s[:70] + "..."
	}
	return s
}

// TestMigrationFourMatchesTheV1Guards keeps the migration honest.
//
// Migration 4 re-creates three guard functions that also live in the v1 schema. A deployment
// that applies v1 and one that upgraded through v1+migration 4 must end up with the SAME guard
// bodies, otherwise a fresh install and an upgraded install enforce different rules — and one of
// them is the one that was proven bypassable. This compares the normalised function source in
// the two embedded files.
func TestMigrationFourMatchesTheV1Guards(t *testing.T) {
	guards := []string{
		"umc_purge_ops_state_guard",
		"umc_node_config_history_delete_guard",
		"umc_purge_tombstone_update_guard",
	}
	v1, err := postgresSchemaFS.ReadFile("schema_postgres.sql")
	if err != nil {
		t.Fatalf("read v1 schema: %v", err)
	}
	m4, err := postgresSchemaM4FS.ReadFile("schema_postgres_m4.sql")
	if err != nil {
		t.Fatalf("read migration 4: %v", err)
	}
	for _, guard := range guards {
		a := normaliseFunctionBody(string(v1), guard)
		b := normaliseFunctionBody(string(m4), guard)
		if a == "" {
			t.Fatalf("%s is not defined in the v1 schema", guard)
		}
		if b == "" {
			t.Fatalf("%s is not defined in migration 4", guard)
		}
		if a != b {
			t.Fatalf("%s differs between the v1 schema and migration 4.\n v1: %s\n m4: %s\n"+
				"A fresh install and an upgraded install would then enforce different rules",
				guard, a, b)
		}
	}
	t.Logf("migration 4 re-creates %d guard(s) rule-identically to the v1 schema", len(guards))
}

// TestForgedReceiptStillUnlocksForensicDeletion records a limit of the receipt anchor, honestly.
//
// The name says "still unlocks" because that is what happens. It is written as a documented
// exposure rather than a passing gate on purpose — see the closing note.
//
// The anchor moved authorisation from `purge_ops` to the consumed `purge_confirmations` row.
// That defeats the *first* attack, because a forged op has no receipt naming it. It does NOT
// defeat a forged receipt, because `purge_confirmations` is itself writable by the serving role
// (contract 13 §4.2 requires the authorized purge — which "runs as umc_runtime" — to consume a
// receipt, and that grant is what makes the write possible). Reproduced against the real role:
//
//	INSERT purge_ops(...state='purging'); INSERT purge_confirmations(... consumed_at=2,
//	consumed_by_op_id=<that op>); UPDATE purge_ops -> mapping; UPDATE purge_ops -> finalizing;
//	DELETE FROM node_config_history WHERE event_id=<any event>;     -- succeeded
//
// This test asserts the CURRENT, TRUE behaviour: the forgery SUCCEEDS, and it is recorded as a
// known limit rather than left to look like a passing gate. When the real fix lands (an
// authorising credential the serving role cannot write — a held-out admin secret verified in the
// Center, or a per-table revoke plus a SECURITY DEFINER issuer), this test must be inverted.
//
// Writing it this way is deliberate: a test that simply omitted this path would let the
// dangerous false negative — "the guard holds" — be believed while the bypass stayed open.
func TestForgedReceiptStillUnlocksForensicDeletion(t *testing.T) {
	if os.Getenv("UM_E_FORENSIC_GRANTS") != "1" {
		t.Skip("UM_E_FORENSIC_GRANTS not set")
	}
	if os.Getenv("UM_E_RECEIPT_FORGERY_KNOWN_OPEN") != "1" {
		t.Skip("UM_E_RECEIPT_FORGERY_KNOWN_OPEN not set: this documents an OPEN limit, " +
			"not a pass. Set it to acknowledge the exposure is recorded.")
	}
	runtime, admin := openRuntimeAndAdmin(t)
	ctx := context.Background()

	eventID := "forged-receipt-" + nowStr()
	nodeID := "forged-receipt-node-" + nowStr()
	opID := "forged-receipt-op-" + nowStr()
	confID := "forged-receipt-pc-" + nowStr()

	if _, err := admin.ExecContext(ctx, `
		INSERT INTO event_catalog(event_id, state, created_at, updated_at)
		VALUES ($1, 'active', 1, 1) ON CONFLICT DO NOTHING`, eventID); err != nil {
		t.Fatalf("seed event: %v", err)
	}
	if _, err := admin.ExecContext(ctx, `
		INSERT INTO nodes(node_id, event_id, node_class, state, created_at, last_seen_at)
		VALUES ($1, $2, 'linux_vps', 'active', 1, 1) ON CONFLICT DO NOTHING`, nodeID, eventID); err != nil {
		t.Fatalf("seed node: %v", err)
	}
	if _, err := admin.ExecContext(ctx, `
		INSERT INTO node_config_history(node_id, event_id, config_version, effective_from,
		       sources_json, expected_inbound_tags_json, cadence_seconds, device_salt)
		VALUES ($1, $2, 1, 1, '{}', '[]', 60, 's') ON CONFLICT DO NOTHING`, nodeID, eventID); err != nil {
		t.Fatalf("seed config history: %v", err)
	}
	t.Cleanup(func() {
		cleanupCtx := context.Background()
		for _, stmt := range []string{
			`DELETE FROM purge_tombstones WHERE event_id = $1`,
			`DELETE FROM purge_ops WHERE event_id = $1`,
			`DELETE FROM purge_confirmations WHERE event_id = $1`,
			`DELETE FROM node_config_history WHERE event_id = $1`,
			`DELETE FROM nodes WHERE event_id = $1`,
			`DELETE FROM event_catalog WHERE event_id = $1`,
		} {
			_, _ = admin.ExecContext(cleanupCtx, stmt, eventID)
		}
	})
	var configRows int64
	if err := admin.QueryRowContext(ctx,
		`SELECT count(*) FROM node_config_history WHERE event_id = $1`, eventID).Scan(&configRows); err != nil {
		t.Fatalf("count config rows: %v", err)
	}
	if configRows == 0 {
		t.Fatal("no config row seeded, so the assertion would be vacuous")
	}

	// The full forgery, every step as the serving role.
	steps := []string{
		fmt.Sprintf(`INSERT INTO purge_ops(op_id, event_id, actor, started_at, updated_at, state, phase)
			VALUES ('%s','%s','thief',1,1,'purging','telemetry')`, opID, eventID),
		fmt.Sprintf(`INSERT INTO purge_confirmations(confirmation_id, event_id, actor, action,
			state_fingerprint, issued_at, expires_at, consumed_at, consumed_by_op_id)
			VALUES ('%s','%s','thief','event_purge','forged-fp',1,9999999999,2,'%s')`,
			confID, eventID, opID),
		fmt.Sprintf(`UPDATE purge_ops SET state='mapping' WHERE op_id='%s'`, opID),
		fmt.Sprintf(`UPDATE purge_ops SET state='finalizing' WHERE op_id='%s'`, opID),
	}
	for _, stmt := range steps {
		if ok, err := execAsRuntime(t, runtime, stmt); err != nil {
			t.Fatalf("forgery step %q -> %v", shortSQL(stmt), err)
		} else if !ok {
			// The guard got STRONGER than when this limit was recorded. That is good news, and
			// it means this test must be inverted into a refusal assertion rather than deleted.
			t.Fatalf("forgery step %q was REFUSED. The receipt-forgery limit has been closed; "+
				"invert this test to require the refusal instead of documenting the exposure",
				shortSQL(stmt))
		}
	}

	if ok, err := execAsRuntime(t, runtime, fmt.Sprintf(
		`DELETE FROM node_config_history WHERE event_id='%s'`, eventID)); err != nil {
		t.Fatalf("forged-receipt delete: %v", err)
	} else if ok {
		t.Logf("KNOWN OPEN LIMIT (E6.1): the serving role forged a purge receipt and deleted a "+
			"forensic row for event %s. Closing this needs an authorising credential the serving "+
			"role cannot write; see docs/um-e/forensic-authorisation.md", eventID)
	}
	if err := admin.QueryRowContext(ctx,
		`SELECT count(*) FROM node_config_history WHERE event_id = $1`, eventID).Scan(&configRows); err != nil {
		t.Fatalf("recount config rows: %v", err)
	}
	if configRows != 0 {
		t.Fatalf("the forgery did NOT delete the row (%d remain), but every step was allowed; "+
			"the exposure changed shape and this record is stale", configRows)
	}
}

// normaliseFunctionBody extracts the plpgsql body of one CREATE OR REPLACE FUNCTION and
// normalises it to the sequence of significant tokens, so an indentation-only or comment-only
// difference does not fail the check while a real rule difference does.
//
// Comments are stripped rather than compared because v1 keeps a few explanatory SQL comments
// inside the guard bodies and migration 4 omits them. A comment cannot change which rows a guard
// admits, so comparing comments would assert prose equality, not rule equality — and it would
// fail the check for the trivial reason that one file is documented and the other is terse.
func normaliseFunctionBody(schema, function string) string {
	start := strings.Index(schema, "FUNCTION "+function)
	if start < 0 {
		return ""
	}
	rest := schema[start:]
	open := strings.Index(rest, "$$")
	if open < 0 {
		return ""
	}
	body := rest[open+2:]
	close := strings.Index(body, "$$")
	if close < 0 {
		return ""
	}
	return strings.Join(strings.Fields(stripSQLLineComments(body[:close])), " ")
}

// stripSQLLineComments drops `--` comments outside single-quoted literals, so a guard whose
// error text happens to contain a double dash is not truncated.
func stripSQLLineComments(sql string) string {
	var b strings.Builder
	b.Grow(len(sql))
	inString := false
	for i := 0; i < len(sql); i++ {
		c := sql[i]
		switch {
		case inString:
			b.WriteByte(c)
			if c == '\'' {
				// A doubled quote is an escaped quote, not the end of the literal.
				if i+1 < len(sql) && sql[i+1] == '\'' {
					b.WriteByte(sql[i+1])
					i++
					continue
				}
				inString = false
			}
		case c == '\'':
			inString = true
			b.WriteByte(c)
		case c == '-' && i+1 < len(sql) && sql[i+1] == '-':
			for i < len(sql) && sql[i] != '\n' {
				i++
			}
			b.WriteByte('\n')
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// unusedSQL keeps the database/sql import honest if the helpers above change shape.
var _ = sql.ErrNoRows