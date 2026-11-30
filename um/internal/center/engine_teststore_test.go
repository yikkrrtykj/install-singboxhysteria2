//go:build linux || windows || darwin

package center_test

// Shared test-store opener for the Center suites.
//
// The Center's behaviour must hold on the PRODUCTION engine, so these suites open
// PostgreSQL when UM_TEST_POSTGRES_DSN is set and SQLite (the oracle) otherwise.
// The per-call SQLite path doubles as the private-schema key on PostgreSQL, so a
// test that opens the same path twice still sees the same database.

import (
	"testing"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/store"
)

func openEngineTestStore(t *testing.T, dbPath string) *store.Store {
	t.Helper()
	if store.TestEngineFromEnv() == store.TestEnginePostgres {
		return store.OpenForTestAt(t, "center:"+dbPath)
	}
	st, err := store.OpenSQLite(dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}
