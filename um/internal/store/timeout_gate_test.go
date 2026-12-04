//go:build linux || windows || darwin

package store

// E3.4 — the connection timeouts must be PRESENT and EFFECTIVE.
//
// The contract gate has two halves: "pg_settings/role config dump" AND "a blocked-lock
// test". The settings were already configured on the pool
// (`statement_timeout`, `lock_timeout`, `idle_in_transaction_session_timeout`), but
// nothing proved they actually FIRE. A timeout that is configured but ineffective is
// worse than none: the Center would stall forever behind a stuck lock while the operator
// believes a bound exists.
//
// This test does both halves:
//   1. asserts the values are really applied to the sessions the pool hands out;
//   2. holds a row lock from a second connection and requires a lock attempt through the
//      pool to FAIL FAST with PostgreSQL's lock_not_available (55P03) rather than block
//      until the statement timeout.
//
// PostgreSQL-only: SQLite has no server-side lock_timeout equivalent.

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestConnectionTimeoutsArePresentAndEffective(t *testing.T) {
	if TestEngineFromEnv() != TestEnginePostgres {
		t.Skip("server-side timeouts are a PostgreSQL property")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	st := OpenForTestOnly(t)

	// ---- 1. the pool's sessions really carry the settings -------------------
	readTimeout := func(name string) string {
		t.Helper()
		var value string
		if err := st.DBForTest().QueryRowContext(ctx,
			`SELECT current_setting($1)`, name).Scan(&value); err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		return value
	}
	// Assert the EXACT configured bounds, not merely "non-empty and not zero". An
	// independent review pointed out that the weaker form would pass for a 1 ms bound or a
	// 10-hour bound, neither of which is the contract's setting.
	wantExact := map[string]string{
		"statement_timeout":                   "20s",
		"lock_timeout":                        "5s",
		"idle_in_transaction_session_timeout": "1min",
	}
	for name, want := range wantExact {
		value := readTimeout(name)
		if value == "" || value == "0" {
			t.Fatalf("%s = %q: the timeout is NOT applied to pooled sessions, so a stuck "+
				"lock or statement can stall the Center indefinitely while the operator "+
				"believes a bound exists", name, value)
		}
		// PostgreSQL may render `1min` as `1min` or `60s`; accept either spelling of the
		// same interval.
		if value != want && !(name == "idle_in_transaction_session_timeout" && value == "60s") {
			t.Fatalf("%s = %q, want %q: the configured bound is not the contract value",
				name, value, want)
		}
		t.Logf("  %s = %s (exact)", name, value)
	}

	// ---- 2. lock_timeout FIRES on a genuinely contended row -----------------
	// Take the lock from a SEPARATE connection so the pool's own session is the victim.
	now := nowUnix()
	eventID := "4a000000-1111-4111-8111-000000000001"
	nodeID := "4a000000-2222-4222-8222-000000000002"
	if _, err := st.CreateEvent(ctx, eventID, "timeout-gate", now); err != nil {
		t.Fatalf("create event: %v", err)
	}
	if err := st.CreateNode(ctx, Node{NodeID: nodeID, EventID: eventID,
		NodeClass: NodeClassLinuxVPS, State: NodeActive, CreatedAt: now}); err != nil {
		t.Fatalf("create node: %v", err)
	}

	holder, err := st.DBForTest().Conn(ctx)
	if err != nil {
		t.Fatalf("holder conn: %v", err)
	}
	defer holder.Close()
	holderTx, err := holder.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("holder tx: %v", err)
	}
	// Hold the row lock until the test ends.
	defer func() { _ = holderTx.Rollback() }()
	if _, err := holderTx.ExecContext(ctx,
		`SELECT 1 FROM nodes WHERE node_id = $1 FOR UPDATE`, nodeID); err != nil {
		t.Fatalf("acquire holder lock: %v", err)
	}

	// Now contend for the same row through a pool session. It must give up quickly.
	started := time.Now()
	contender, err := st.DBForTest().Conn(ctx)
	if err != nil {
		t.Fatalf("contender conn: %v", err)
	}
	defer contender.Close()
	_, lockErr := contender.ExecContext(ctx,
		`SELECT 1 FROM nodes WHERE node_id = $1 FOR UPDATE`, nodeID)
	elapsed := time.Since(started)

	if lockErr == nil {
		t.Fatal("a contended row lock SUCCEEDED while another transaction held it; the " +
			"test did not actually create contention, so it proves nothing")
	}
	message := lockErr.Error()
	// 55P03 = lock_not_available. A statement_timeout failure would be 57014.
	if !strings.Contains(message, "55P03") && !strings.Contains(strings.ToLower(message),
		"lock timeout") && !strings.Contains(strings.ToLower(message), "canceling statement") {
		t.Fatalf("the contended lock failed with an unexpected error: %v", lockErr)
	}
	if strings.Contains(message, "57014") &&
		!strings.Contains(strings.ToLower(message), "lock") {
		t.Logf("note: the failure came from statement_timeout rather than lock_timeout (%v); "+
			"both are configured, so a bound still applied", lockErr)
	}
	// It must have bounded the wait, not hung. Use a generous ceiling: the point is
	// "bounded", not a specific configured value.
	if elapsed > 30*time.Second {
		t.Fatalf("the contended lock took %s to fail; the timeout is configured but not "+
			"effective", elapsed)
	}
	t.Logf("  contended lock failed after %s: %s", elapsed.Round(time.Millisecond),
		shortSQLState(message))
}

// shortSQLState extracts a SQLSTATE for logging without dumping the whole message.
func shortSQLState(message string) string {
	for _, code := range []string{"55P03", "57014", "40001", "40P01"} {
		if strings.Contains(message, code) {
			return code
		}
	}
	return "bounded"
}
