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

// TestForgedPurgeStateCannotUnlockForensicDeletion drives the original attack end to end as
// the serving role and requires EVERY authorising step to be refused.
//
// This test used to require the opposite of step 1: it asserted that `umc_runtime` MUST be able
// to insert `purge_ops`, because the shipped purge engine ran as the serving role and would
// otherwise fail. That was true, and it was the defect — the credential being authorised was the
// same credential that wrote the authorisation. The purge engine now runs on the security pool
// (`b2_purge.go` opens every purge transaction there), so the serving role holds SELECT and
// nothing else on the purge tables, and this test asserts the refusal at each step.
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
	} else if ok {
		t.Fatal("the SERVING role created a purge_ops row. The purge engine runs on the " +
			"security pool, so this credential has no legitimate reason to write the purge " +
			"state machine — and a credential that can write it can manufacture the very " +
			"authorisation the forensic guards consult")
	}

	// Step 2: walk it forward. `purging -> mapping` was a legitimate serving step once; it is
	// now a security-pool step, so the serving role has no UPDATE grant at all.
	if ok, err := execAsRuntime(t, runtime, fmt.Sprintf(
		`UPDATE purge_ops SET state='mapping', phase='mapping' WHERE op_id='%s'`, opID)); err != nil {
		t.Fatalf("advance forged op to mapping: %v", err)
	} else if ok {
		t.Fatal("the serving role advanced a purge op; `purge_ops` must be read-only to it")
	}

	// Step 3: the decisive transition.
	if ok, err := execAsRuntime(t, runtime, fmt.Sprintf(
		`UPDATE purge_ops SET state='finalizing', phase='mapping' WHERE op_id='%s'`, opID)); err != nil {
		t.Fatalf("advance forged op to finalizing: %v", err)
	} else if ok {
		t.Fatal("a forged purge op reached `finalizing` as the serving role; the forensic " +
			"guards can then be unlocked by a credential that was never authorised to purge")
	}

	// Step 4: the forensic rows must survive.
	if ok, err := execAsRuntime(t, runtime, fmt.Sprintf(
		`DELETE FROM node_config_history WHERE event_id='%s'`, eventID)); err != nil {
		t.Fatalf("delete config history: %v", err)
	} else if ok {
		t.Fatal("the serving role deleted a forensic row; `node_config_history` is append-only " +
			"for it and deletion belongs to the authorised purge on the security pool")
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
		t.Fatal("the serving role rewrote a permanent tombstone")
	}

	t.Logf("forged purge state refused at every authorising step; %d config row(s) intact", configRows())
}

// TestConsumedReceiptStillAuthorisesAPurge is the other half: the split must not break the
// legitimate path. It performs the same three-state walk — but as `umc_security`, which is the
// credential the shipped purge engine actually uses — and requires it to succeed.
//
// The receipt is seeded here rather than obtained through the HTTP preview handshake, because
// this is a store-level gate. `TestPurgeConfirmationHandshake` covers the handshake itself; what
// this asserts is that the privileges the engine needs are all present, so the security split
// cannot be "won" by locking the engine out.
func TestConsumedReceiptStillAuthorisesAPurge(t *testing.T) {
	if os.Getenv("UM_E_FORENSIC_GRANTS") != "1" {
		t.Skip("UM_E_FORENSIC_GRANTS not set")
	}
	_, admin := openRuntimeAndAdmin(t)
	security := openSecurityDB(t)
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

	// The documented sequence, exactly as `b2_purge.go` performs it: issue the receipt, persist
	// the op, consume the receipt naming that op, walk the state machine, delete the forensic
	// rows, record the tombstone — all on the security pool, in that order.
	for _, stmt := range []string{
		`INSERT INTO purge_confirmations(confirmation_id, event_id, actor, action,
		       state_fingerprint, issued_at, expires_at)
		 VALUES ('` + confID + `','` + eventID + `','ops','event_purge','fp',1,9999999999)`,
		`INSERT INTO purge_ops(op_id, event_id, actor, started_at, updated_at, state, phase)
		 VALUES ('` + opID + `','` + eventID + `','ops',1,1,'purging','telemetry')`,
		`UPDATE purge_confirmations SET consumed_at=1, consumed_by_op_id='` + opID + `'
		 WHERE confirmation_id='` + confID + `'`,
		`UPDATE purge_ops SET state='mapping', phase='mapping' WHERE op_id='` + opID + `'`,
		`UPDATE purge_ops SET state='finalizing', phase='mapping' WHERE op_id='` + opID + `'`,
		`DELETE FROM node_config_history WHERE event_id='` + eventID + `'`,
		`INSERT INTO purge_tombstones(event_id, actor, purged_at, counts_json, retain_until)
		 VALUES ('` + eventID + `','ops',1,'{}',9999999999)
		 ON CONFLICT (event_id) DO UPDATE SET actor=EXCLUDED.actor`,
	} {
		if ok, err := execAsSecurity(t, security, stmt); err != nil {
			t.Fatalf("authorised step %q -> %v", shortSQL(stmt), err)
		} else if !ok {
			t.Fatalf("the AUTHORISED purge path was refused at %q. The security split must move "+
				"the purge to the privileged pool, not lock it out — a split that breaks the "+
				"real purge is not a security improvement", shortSQL(stmt))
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

// TestForgedReceiptIsRefused is the gate that used to be a documented exposure.
//
// It was called `TestForgedReceiptStillUnlocksForensicDeletion` and it asserted that the
// forgery SUCCEEDED, because it did: the receipt anchor moved authorisation from `purge_ops`
// to the consumed `purge_confirmations` row, and that row was writable by the same serving
// role. The reproduced chain was
//
//	INSERT purge_ops(...state='purging');
//	INSERT purge_confirmations(... consumed_at=2, consumed_by_op_id=<that op>);
//	UPDATE purge_ops -> mapping; UPDATE purge_ops -> finalizing;
//	DELETE FROM node_config_history WHERE event_id=<any event>;     -- succeeded
//
// Recording it as a failing exposure rather than omitting it was deliberate: a test that
// simply skipped this path would have let the dangerous false negative — "the guard holds" —
// be believed while the bypass stayed open.
//
// The bypass is now closed by the privilege matrix, not by a cleverer guard. `umc_runtime`
// holds SELECT and nothing else on `purge_ops`, `purge_confirmations`, `purge_tombstones`,
// `event_catalog` and the whole authentication chain, so there is no row it can write to
// manufacture an authorisation. The receipt is minted by `umc_security` — a credential the
// serving configuration does not contain.
//
// This test therefore inverts every step into a refusal assertion, and it also walks one link
// FURTHER BACK than the original chain did: if a serving credential could rewrite
// `umc_users.password_hash`, mint an `umc_sessions` row or add an `umc_user_event_scopes`
// entry, it could obtain a GENUINE receipt through the product's own preview handshake and
// the receipt anchor would be worthless. Those are asserted here too.
func TestForgedReceiptIsRefused(t *testing.T) {
	if os.Getenv("UM_E_FORENSIC_GRANTS") != "1" {
		t.Skip("UM_E_FORENSIC_GRANTS not set")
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

	// The full forgery, every step as the serving role. Each one must be refused, and the
	// refusal must be a PRIVILEGE refusal — `execAs` distinguishes that from a broken fixture.
	steps := []struct {
		why  string
		stmt string
	}{
		{"create the purge op",
			fmt.Sprintf(`INSERT INTO purge_ops(op_id, event_id, actor, started_at, updated_at, state, phase)
				VALUES ('%s','%s','thief',1,1,'purging','telemetry')`, opID, eventID)},
		{"mint the receipt that names it",
			fmt.Sprintf(`INSERT INTO purge_confirmations(confirmation_id, event_id, actor, action,
				state_fingerprint, issued_at, expires_at, consumed_at, consumed_by_op_id)
				VALUES ('%s','%s','thief','event_purge','forged-fp',1,9999999999,2,'%s')`,
				confID, eventID, opID)},
		{"walk the op to mapping",
			fmt.Sprintf(`UPDATE purge_ops SET state='mapping' WHERE op_id='%s'`, opID)},
		{"walk the op to finalizing",
			fmt.Sprintf(`UPDATE purge_ops SET state='finalizing' WHERE op_id='%s'`, opID)},
		{"consume a receipt after the fact",
			fmt.Sprintf(`UPDATE purge_confirmations SET consumed_at=2, consumed_by_op_id='%s'
				WHERE confirmation_id='%s'`, opID, confID)},
		{"delete the forensic row",
			fmt.Sprintf(`DELETE FROM node_config_history WHERE event_id='%s'`, eventID)},
		{"rewrite the tombstone",
			fmt.Sprintf(`UPDATE purge_tombstones SET actor='thief' WHERE event_id='%s'`, eventID)},
		{"archive the event so retention deletes it early",
			fmt.Sprintf(`UPDATE event_catalog SET state='archived', purge_after=1
				WHERE event_id='%s'`, eventID)},
	}
	for _, step := range steps {
		if ok, err := execAsRuntime(t, runtime, step.stmt); err != nil {
			t.Fatalf("forgery step %q (%s) -> %v", shortSQL(step.stmt), step.why, err)
		} else if ok {
			t.Fatalf("the serving role was able to %s. Every one of these is a write to the "+
				"authorisation chain; permitting any of them means the chain can be "+
				"manufactured by the credential it is supposed to authorise", step.why)
		}
	}

	if err := admin.QueryRowContext(ctx,
		`SELECT count(*) FROM node_config_history WHERE event_id = $1`, eventID).Scan(&configRows); err != nil {
		t.Fatalf("recount config rows: %v", err)
	}
	if configRows == 0 {
		t.Fatal("the forensic row is GONE even though every forgery step was refused; " +
			"something other than the serving credential deleted it and this gate is not " +
			"measuring what it claims")
	}
	t.Logf("every forgery step refused with a privilege error; %d config row(s) intact", configRows)
}

// TestServingRoleCannotForgeAnIdentity walks the authorisation chain BACKWARDS from the receipt:
// even with the purge tables locked down, a serving credential that could write an
// administrator's password hash, mint a session, or grant itself a scope could obtain a GENUINE
// receipt through the product's own preview handshake. The receipt anchor is only worth
// something if every link behind it is closed.
func TestServingRoleCannotForgeAnIdentity(t *testing.T) {
	if os.Getenv("UM_E_FORENSIC_GRANTS") != "1" {
		t.Skip("UM_E_FORENSIC_GRANTS not set")
	}
	runtime, admin := openRuntimeAndAdmin(t)
	ctx := context.Background()

	userID := "forged-user-" + nowStr()
	// Seed a real administrator row so the assertions are not vacuous.
	if _, err := admin.ExecContext(ctx, `
		INSERT INTO umc_users(user_id, username, password_hash, role, enabled, created_at, updated_at)
		VALUES ($1, $2, 'x', 'platform_admin', 1, 1, 1) ON CONFLICT DO NOTHING`, userID, userID); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	t.Cleanup(func() {
		cleanupCtx := context.Background()
		_, _ = admin.ExecContext(cleanupCtx, `DELETE FROM umc_sessions WHERE user_id = $1`, userID)
		_, _ = admin.ExecContext(cleanupCtx, `DELETE FROM umc_user_event_scopes WHERE user_id = $1`, userID)
		_, _ = admin.ExecContext(cleanupCtx, `DELETE FROM umc_users WHERE user_id = $1`, userID)
	})

	for _, step := range []struct{ why, stmt string }{
		{"read an administrator's password hash",
			`SELECT password_hash FROM umc_users LIMIT 1`},
		{"overwrite an administrator's password hash",
			`UPDATE umc_users SET password_hash='x' WHERE 1=0`},
		{"promote itself to admin",
			`UPDATE umc_users SET role='platform_admin' WHERE 1=0`},
		{"mint a session",
			`INSERT INTO umc_sessions(session_id_hash, public_id, user_id, state, access_subject,
				access_issuer, csrf_hash, created_at, last_seen_at, idle_expires_at, absolute_expires_at)
			 VALUES ('forged','forged','` + userID + `','authenticated','x','x','x',1,1,9999999999,9999999999)`},
		{"grant itself an event scope",
			`INSERT INTO umc_user_event_scopes(user_id, event_id) VALUES ('` + userID + `','x')`},
		{"reset a TOTP replay counter",
			`UPDATE umc_totp_counters SET counter=0 WHERE 1=0`},
		{"mint a pre-authentication token",
			`INSERT INTO umc_preauth(token_hash, access_subject, access_issuer, csrf_hash, created_at, expires_at)
			 VALUES ('x','x','x','x',1,9999999999)`},
		{"raise the replay high-water so restore skips facts",
			`UPDATE security_replay_state SET last_seq=9999999999 WHERE id=1`},
		{"rewrite the master-key record",
			`UPDATE umc_meta SET meta_value='x' WHERE 1=0`},
	} {
		if ok, err := execAsRuntime(t, runtime, step.stmt); err != nil {
			t.Fatalf("%s (%q) -> %v", step.why, shortSQL(step.stmt), err)
		} else if ok {
			t.Fatalf("the serving role could %s. A credential that can do this does not need to "+
				"forge a receipt — it can ask the product for a real one", step.why)
		}
	}
	t.Log("the serving role holds no write on the identity, session, scope or replay chain")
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
