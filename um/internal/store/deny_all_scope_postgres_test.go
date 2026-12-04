//go:build linux || windows || darwin

package store

// Regression for a real PostgreSQL defect found by porting the store suite.
//
// The traffic query helper builds a deny-all scope as the SQL fragment "0" when a
// caller is authorized for NO events. SQLite accepts that (an integer is a valid
// truth value there), but PostgreSQL requires a boolean in an AND expression:
//
//	ERROR: argument of AND must be type boolean, not type integer (SQLSTATE 42804)
//
// The result was that a legitimately empty scope turned into a 503 on the
// production engine instead of an empty result set. Fail-closed, but wrong: the
// frozen contract says an unauthorized/empty scope returns no rows.

import (
	"context"
	"testing"
)

// TestPostgresDenyAllTrafficScopeReturnsEmpty proves an empty event scope yields
// an empty result on PostgreSQL rather than a SQL error, for BOTH traffic query
// surfaces (states and latest points).
func TestPostgresDenyAllTrafficScopeReturnsEmpty(t *testing.T) {
	if TestEngineFromEnv() != TestEnginePostgres {
		t.Skip("PostgreSQL-specific regressions; requires UM_TEST_POSTGRES_DSN")
	}
	st := OpenForTestOnly(t)
	ctx := context.Background()
	// A deny-all scope: AllEvents false and no event ids.
	denyAll := TrafficEventScope{}
	query := TrafficQuery{Limit: 10}

	states, err := st.QueryLatestTrafficStates(ctx, denyAll, query)
	if err != nil {
		t.Fatalf("QueryLatestTrafficStates with a deny-all scope errored: %v", err)
	}
	if len(states) != 0 {
		t.Fatalf("deny-all scope returned %d states, want 0", len(states))
	}
	points, err := st.QueryLatestTraffic(ctx, denyAll, query)
	if err != nil {
		t.Fatalf("QueryLatestTraffic with a deny-all scope errored: %v", err)
	}
	if len(points) != 0 {
		t.Fatalf("deny-all scope returned %d points, want 0", len(points))
	}
	t.Log("deny-all traffic scope returns empty on PostgreSQL (no SQL error)")
}

// TestDenyAllScopeFragmentIsPortable pins the fragment itself so a future edit
// cannot reintroduce a bare integer truth value.
func TestDenyAllScopeFragmentIsPortable(t *testing.T) {
	fragment, args := TrafficEventScope{}.clause("o.event_id")
	if len(args) != 0 {
		t.Fatalf("deny-all clause must not bind arguments, got %v", args)
	}
	if fragment == "0" || fragment == "1" {
		t.Fatalf("deny-all clause is %q: a bare integer is not a valid boolean on PostgreSQL", fragment)
	}
	if fragment != "1=0" {
		t.Fatalf("deny-all clause = %q, want the portable boolean expression \"1=0\"", fragment)
	}
}
