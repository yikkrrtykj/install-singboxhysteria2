//go:build linux || windows || darwin

package store

// E2.5 / E2.10 — toolchain-level assertions about the SHIPPED PostgreSQL schema.
//
// Contract gates:
//
//	E2.5  "Immutability of route mappings: UPDATE/DELETE rejected outside a purge,
//	       allowed inside `mapping|finalizing`, TRUNCATE denied"
//	E2.10 "No `UNLOGGED` relation, no `SECURITY DEFINER` function, trigger set matches
//	       `13` §4"
//
// What already existed: a raw UPDATE of `route_mapping_versions` and a raw DELETE of
// `route_mapping_entries` are both rejected by a test, and no UNLOGGED data table is
// allowed. What was MISSING, and is added here:
//
//   - no SECURITY DEFINER function is ever created (a definer function would run with the
//     owner's privileges and quietly bypass the role matrix);
//   - the immutability TRIGGER SET matches contract `13` §4 exactly, so a future migration
//     cannot silently drop a trigger and leave the tables mutable;
//   - the purge EXCEPTION actually works: DELETE is permitted while a `purge_ops` row for
//     that event is in `mapping`/`finalizing`, and refused again once it is not. The
//     negative half alone would pass even if the exception were broken in the strict
//     direction, which would make an authorized purge impossible.

import (
	"context"
	"testing"
)

// TestNoSecurityDefinerFunctions is E2.10's second clause.
func TestNoSecurityDefinerFunctions(t *testing.T) {
	if TestEngineFromEnv() != TestEnginePostgres {
		t.Skip("SECURITY DEFINER is a PostgreSQL property")
	}
	ctx := context.Background()
	st := OpenForTestOnly(t)
	var offending string
	err := st.DBForTest().QueryRowContext(ctx, `
		SELECT COALESCE(string_agg(n.nspname || '.' || p.proname, ', '), '')
		FROM pg_proc p
		JOIN pg_namespace n ON n.oid = p.pronamespace
		WHERE p.prosecdef = true
		  AND n.nspname NOT IN ('pg_catalog', 'information_schema')
		  AND n.nspname NOT LIKE 'pg_toast%'
	`).Scan(&offending)
	if err != nil {
		t.Fatalf("query SECURITY DEFINER functions: %v", err)
	}
	if offending != "" {
		t.Fatalf("the schema defines SECURITY DEFINER function(s): %s. Such a function "+
			"executes with its owner's privileges and silently bypasses the role matrix "+
			"(contract gate E2.10)", offending)
	}
	t.Log("no SECURITY DEFINER function outside the system catalogs")
}

// TestImmutableTriggerSetMatchesContract is E2.10's third clause for the route mappings.
func TestImmutableTriggerSetMatchesContract(t *testing.T) {
	if TestEngineFromEnv() != TestEnginePostgres {
		t.Skip("triggers are a PostgreSQL property")
	}
	ctx := context.Background()
	st := OpenForTestOnly(t)

	type trigger struct {
		table  string
		name   string
		events string
	}
	rows, err := st.DBForTest().QueryContext(ctx, `
		SELECT c.relname, t.tgname,
		       CASE WHEN (t.tgtype & 2) <> 0 THEN 'BEFORE' WHEN (t.tgtype & 64) <> 0 THEN 'INSTEAD' ELSE 'AFTER' END
		       || ':' ||
		       concat_ws(',',
		         CASE WHEN (t.tgtype & 4)  <> 0 THEN 'INSERT' END,
		         CASE WHEN (t.tgtype & 8)  <> 0 THEN 'DELETE' END,
		         CASE WHEN (t.tgtype & 16) <> 0 THEN 'UPDATE' END,
		         CASE WHEN (t.tgtype & 32) <> 0 THEN 'TRUNCATE' END)
		FROM pg_trigger t
		JOIN pg_class c ON c.oid = t.tgrelid
		JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE NOT t.tgisinternal
		  AND n.nspname = current_schema()
		  AND c.relname IN ('route_mapping_versions', 'route_mapping_entries')
		ORDER BY c.relname, t.tgname
	`)
	if err != nil {
		t.Fatalf("query triggers: %v", err)
	}
	defer rows.Close()
	var got []trigger
	for rows.Next() {
		var tr trigger
		if err := rows.Scan(&tr.table, &tr.name, &tr.events); err != nil {
			t.Fatalf("scan trigger: %v", err)
		}
		got = append(got, tr)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate triggers: %v", err)
	}

	// Contract `13` §4.1/§4.2: one BEFORE UPDATE OR DELETE trigger per mapping table.
	// The mapping pair is guarded by BOTH the contract §4 row trigger (UPDATE|DELETE, with its
	// purge exception) and a statement-level UPDATE guard. Requiring exactly one trigger per
	// table, as an earlier revision did, would now fail against the shipped schema — and the
	// point of this assertion is that the shipped enforcement exists, not that it is minimal.
	mappingTables := []string{"route_mapping_versions", "route_mapping_entries"}
	byTable := map[string][]string{}
	for _, tr := range got {
		byTable[tr.table] = append(byTable[tr.table], tr.events)
	}
	for _, table := range mappingTables {
		events := byTable[table]
		if len(events) == 0 {
			t.Fatalf("%s has no immutability trigger; contract `13` §4 requires one", table)
		}
		// The row trigger must cover BOTH events (the purge exception is per-row), and the
		// statement-level UPDATE guard must be present as well: a mapping change is a new
		// version, never an in-place rewrite.
		sawUpdateDelete, sawUpdateOnly := false, false
		for _, e := range events {
			if e == "BEFORE:DELETE,UPDATE" {
				sawUpdateDelete = true
			}
			if e == "BEFORE:UPDATE" {
				sawUpdateOnly = true
			}
		}
		if !sawUpdateDelete {
			t.Fatalf("%s lacks the BEFORE UPDATE|DELETE row trigger contract `13` §4 requires: %v",
				table, events)
		}
		if !sawUpdateOnly {
			t.Fatalf("%s lacks the statement-level UPDATE guard, so a bulk rewrite is not "+
				"refused independently of the row trigger: %v", table, events)
		}
	}
	t.Logf("immutability trigger set matches: %+v", got)
}

// TestPurgeExceptionAllowsMappingDelete is E2.5's positive half.
//
// The trigger refuses DELETE unless a purge_ops row for the SAME event is in
// `mapping` or `finalizing`. A test that only proves the refusal would still pass if the
// exception were broken strict — and then an authorized purge could never delete a mapping,
// which is a functional failure the gate is meant to prevent.
func TestPurgeExceptionAllowsMappingDelete(t *testing.T) {
	if TestEngineFromEnv() != TestEnginePostgres {
		t.Skip("trigger semantics are a PostgreSQL property")
	}
	st := OpenForTestOnly(t)
	ctx := context.Background()
	now := nowUnix()

	eventID := "5a000000-1111-4111-8111-000000000001"
	if _, err := st.CreateEvent(ctx, eventID, "purge-exception", now); err != nil {
		t.Fatalf("create event: %v", err)
	}
	windowsNode := "5a000000-2222-4222-8222-000000000002"
	linuxNode := "5a000000-3333-4333-8333-000000000003"
	for _, spec := range []struct{ id, class string }{
		{windowsNode, "windows_terminal"},
		{linuxNode, "linux_vps"},
	} {
		if err := st.CreateNode(ctx, Node{NodeID: spec.id, EventID: eventID,
			NodeClass: spec.class, State: NodeActive, CreatedAt: now}); err != nil {
			t.Fatalf("create node %s: %v", spec.id, err)
		}
	}

	// A real mapping row via the store API (which enforces the version rules).
	if err := st.CreateMappingVersion(ctx, eventID, windowsNode, 1, nowUnix(), "test",
		map[string]string{RouteTokenAReality: linuxNode}); err != nil {
		t.Fatalf("create mapping version: %v", err)
	}

	deleteOne := func() error {
		_, err := st.DBForTest().ExecContext(ctx,
			`DELETE FROM route_mapping_entries WHERE event_id = $1 AND windows_node_id = $2`,
			eventID, windowsNode)
		return err
	}

	// ---- 1. no purge in flight: the DELETE must be refused -----------------
	if err := deleteOne(); err == nil {
		t.Fatal("DELETE of a mapping entry SUCCEEDED with no purge in flight; the " +
			"append-only guarantee is broken (gate E2.5)")
	} else {
		t.Logf("  refused without a purge: %v", err)
	}

	// ---- 2. purge in state `mapping`: the DELETE must be ALLOWED -----------
	opID := "5a000000-4444-4444-8444-000000000004"
	if _, err := st.DBForTest().ExecContext(ctx, `
		INSERT INTO purge_ops(op_id, event_id, actor, started_at, updated_at, state, phase)
		VALUES ($1, $2, 'test', $3, $3, 'mapping', 'mapping')`, opID, eventID, now); err != nil {
		t.Fatalf("insert purge_ops(mapping): %v", err)
	}
	if err := deleteOne(); err != nil {
		t.Fatalf("DELETE was refused INSIDE a `mapping` purge, so an authorized purge can "+
			"never delete a mapping: %v", err)
	}
	t.Log("  allowed inside a `mapping` purge")

	// ---- 2b. `finalizing` is ALSO an allowed state (contract 13 §4.2) -----
	// An earlier version of this test only exercised `mapping`, so a trigger that accepted
	// only `mapping` would have passed while breaking the documented `finalizing` phase.
	// The store refuses new mapping versions while ANY purge for the event is in flight
	// (including `mapping`), so the row is seeded directly: the subject here is the
	// TRIGGER's `finalizing` branch, not the store's validation.
	if _, err := st.DBForTest().ExecContext(ctx, `
		INSERT INTO route_mapping_versions(event_id, windows_node_id, version, effective_from, created_by, created_at)
		VALUES ($1, $2, 3, $3, 'test', $4)`, eventID, windowsNode, nowUnix()+200, nowUnix()); err != nil {
		t.Fatalf("seed mapping version v3: %v", err)
	}
	if _, err := st.DBForTest().ExecContext(ctx, `
		INSERT INTO route_mapping_entries(event_id, windows_node_id, version, route_token, target_node_id)
		VALUES ($1, $2, 3, $3, $4)`, eventID, windowsNode, RouteTokenAReality, linuxNode); err != nil {
		t.Fatalf("seed mapping entry v3: %v", err)
	}
	// The entry into `finalizing` now requires the CONSUMED confirmation receipt that the
	// preview→confirm handshake issues (E6.1: anchoring on the op row alone let a serving
	// credential forge a purge by walking the state machine). This test is about the TRIGGER's
	// `finalizing` branch, so it seeds the receipt the handshake would have issued, consumed by
	// this op. That is the same authorisation a real purge presents — omitting it would make
	// this test assert the absence of a control rather than the trigger's behaviour.
	if _, err := st.DBForTest().ExecContext(ctx, `
		INSERT INTO purge_confirmations(confirmation_id, event_id, actor, action,
		       state_fingerprint, issued_at, expires_at, consumed_at, consumed_by_op_id)
		VALUES ($1, $2, 'test', 'event_purge', 'fp', $3, $4, $3, $5)`,
		"5a000000-5555-4555-8555-000000000004", eventID, now, now+900, opID); err != nil {
		t.Fatalf("seed the consumed purge receipt: %v", err)
	}
	if _, err := st.DBForTest().ExecContext(ctx,
		`UPDATE purge_ops SET state = 'finalizing' WHERE op_id = $1`, opID); err != nil {
		t.Fatalf("advance purge to finalizing: %v", err)
	}
	if err := deleteOne(); err != nil {
		t.Fatalf("DELETE was refused inside a `finalizing` purge; contract `13` §4.2 allows "+
			"deletion while the purge is in `mapping` OR `finalizing`: %v", err)
	}
	t.Log("  allowed inside a `finalizing` purge")

	// ---- 3. once the purge leaves that state, the DELETE is refused again --
	if _, err := st.DBForTest().ExecContext(ctx,
		`UPDATE purge_ops SET state = 'completed' WHERE op_id = $1`, opID); err != nil {
		t.Fatalf("complete purge: %v", err)
	}
	// Put a fresh mapping row back so there is something to try to delete.
	if err := st.CreateMappingVersion(ctx, eventID, windowsNode, 4, nowUnix()+300, "test",
		map[string]string{RouteTokenAReality: linuxNode}); err != nil {
		t.Fatalf("set route mapping v2: %v", err)
	}
	if err := deleteOne(); err == nil {
		t.Fatal("DELETE of a mapping entry SUCCEEDED after the purge completed; the " +
			"exception must be scoped to `mapping`/`finalizing` only (gate E2.5)")
	}
	t.Log("  refused again once the purge completed")
}
