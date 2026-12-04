//go:build linux || windows || darwin

package store

// E6.1 — THE PRIVILEGE MATRIX MUST COVER THE SCHEMA AND MUST ACTUALLY BE INSTALLED.
//
// Two properties, and they fail in different ways if they are not checked:
//
//  1. COVERAGE. The matrix in `pg_grants.go` classifies every table. If the schema grows a
//     table the matrix does not name, the re-application pass revokes everything from both
//     roles on it — fail-closed, which is the right default, but it means the Center stops
//     serving until someone classifies it. That is a much better failure than the old
//     blanket grant, which silently gave the new table to the serving credential. This test
//     makes the gap visible in CI instead of at a customer's deployment.
//
//  2. REALITY. The matrix is only a comment unless the database matches it. `roles.sql` no
//     longer grants DML at all, so the privileges come from the SQL that
//     `grantMatrixSQL()` emits. This test compares the LIVE catalogue against the Go list, so
//     the two cannot drift, and a deployment that skipped migration 5 is caught rather than
//     assumed.
//
//	UM_E_GRANT_MATRIX=1
//	UM_E_SUPERUSER_DSN=postgres://...   (a role that can read the catalogue)

import (
	"context"
	"database/sql"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"
)

// createTablePattern matches `CREATE TABLE [IF NOT EXISTS] "name"`, with or without the
// optional clause and with the quoting the schema uses for reserved-ish names.
var createTablePattern = regexp.MustCompile(`(?i)CREATE TABLE\s+(?:IF NOT EXISTS\s+)?"?([a-z][a-z_0-9]*)"?`)

// shippedSchemaTables returns every logical table the shipped schema creates.
//
// It reads the COMPILED statements rather than the source text: version 1 is an embedded
// file, versions 3..5 are Go string literals, and parsing Go source with a regex would break
// the moment a statement moved. Partition leaves are deliberately absent — they are created
// by the partition manager at runtime and inherit their parent's privileges, which is the
// property `pg_grants.go` relies on and `TestPartitionLeavesInheritParentPrivileges` proves.
func shippedSchemaTables(t *testing.T) []string {
	t.Helper()
	seen := map[string]bool{}
	add := func(statements []string) {
		for _, stmt := range statements {
			for _, m := range createTablePattern.FindAllStringSubmatch(stmt, -1) {
				seen[strings.ToLower(m[1])] = true
			}
		}
	}
	raw, err := postgresSchemaFS.ReadFile("schema_postgres.sql")
	if err != nil {
		t.Fatalf("read schema_postgres.sql: %v", err)
	}
	add([]string{string(raw)})
	for _, version := range []int{3, 4, 5} {
		statements, err := postgresMigrationStatements(version)
		if err != nil {
			t.Fatalf("migration %d statements: %v", version, err)
		}
		add(statements)
	}
	out := make([]string, 0, len(seen))
	for name := range seen {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// TestGrantMatrixCoversEveryTable fails when the schema creates a table the matrix does not
// classify, and when the matrix names a table the schema does not create.
func TestGrantMatrixCoversEveryTable(t *testing.T) {
	schemaTables := shippedSchemaTables(t)
	if len(schemaTables) == 0 {
		t.Fatal("parsed zero tables from the shipped schema; the pattern is wrong and this " +
			"test would pass vacuously")
	}
	matrix := GrantMatrixTables()

	inSchema := map[string]bool{}
	for _, name := range schemaTables {
		inSchema[name] = true
	}
	inMatrix := map[string]bool{}
	for _, name := range matrix {
		inMatrix[name] = true
	}
	var unclassified, phantom []string
	for _, name := range schemaTables {
		if !inMatrix[name] {
			unclassified = append(unclassified, name)
		}
	}
	for _, name := range matrix {
		if !inSchema[name] {
			phantom = append(phantom, name)
		}
	}
	if len(unclassified) > 0 {
		t.Fatalf("the schema creates %d table(s) the privilege matrix does not classify: %s\n"+
			"Add each one to `grantMatrix` in pg_grants.go with an explicit Runtime/Security "+
			"set. Leaving it out is fail-closed (both roles get nothing, and serving breaks), "+
			"which is the right default but not a shipping state.",
			len(unclassified), strings.Join(unclassified, ", "))
	}
	if len(phantom) > 0 {
		t.Fatalf("the privilege matrix names %d table(s) the schema does not create: %s\n"+
			"Either the table was removed and the entry is stale, or the name is misspelled — "+
			"in which case the real table is UNCLASSIFIED and the grant SQL silently no-ops.",
			len(phantom), strings.Join(phantom, ", "))
	}
	t.Logf("the privilege matrix classifies all %d table(s) the schema creates", len(schemaTables))
}

// TestGrantMatrixRolesAreNotInterchangeable pins the two properties that make the split real
// rather than cosmetic. They are cheap assertions with no fixture, so they run everywhere.
func TestGrantMatrixRolesAreNotInterchangeable(t *testing.T) {
	if len(grantRoles) != 2 {
		t.Fatalf("expected exactly two roles in the matrix, got %d", len(grantRoles))
	}
	if grantRoles[0].Name != "umc_runtime" || grantRoles[1].Name != "umc_security" {
		t.Fatalf("the matrix roles changed identity: %q, %q",
			grantRoles[0].Name, grantRoles[1].Name)
	}
	if SecurityRoleName != "umc_security" {
		t.Fatalf("SecurityRoleName = %q, want umc_security", SecurityRoleName)
	}
	// The security role must be strictly stronger on the authorisation chain, or the split
	// achieves nothing: if both roles had the same privileges, moving code to the security
	// pool would be a rename.
	stronger := 0
	for _, table := range GrantMatrixTables() {
		sec := GrantMatrixPrivileges(SecurityRoleName, table)
		run := GrantMatrixPrivileges("umc_runtime", table)
		if len(sec) > len(run) {
			stronger++
		}
	}
	if stronger == 0 {
		t.Fatal("no table grants the security role more than the serving role; the split is " +
			"not actually a privilege boundary")
	}
	// And the reverse must never happen: a table the SERVING role may write more broadly than
	// the security role would mean the serving credential is the privileged one.
	for _, table := range GrantMatrixTables() {
		sec := map[string]bool{}
		for _, p := range GrantMatrixPrivileges(SecurityRoleName, table) {
			sec[p] = true
		}
		for _, p := range GrantMatrixPrivileges("umc_runtime", table) {
			if !sec[p] {
				t.Fatalf("the serving role holds %s on %s but the security role does not; the "+
					"privileged role must be a superset of the serving role on every table it "+
					"shares, or a legitimate operation would fail after being moved", p, table)
			}
		}
	}
	// The authorisation chain must be entirely unwritable by the serving role.
	for _, table := range []string{
		"umc_users", "umc_sessions", "umc_preauth", "umc_recovery_codes",
		"umc_totp_counters", "umc_user_event_scopes", "umc_meta",
	} {
		if privs := GrantMatrixPrivileges("umc_runtime", table); len(privs) != 0 {
			t.Fatalf("the serving role holds %v on %s; the identity chain must be closed to it",
				privs, table)
		}
	}
}

// TestGrantMatrixIsApplied compares the live catalogue with the matrix.
//
// It runs only when a DSN that can read `pg_catalog` is supplied, because the serving role
// cannot see other roles' privileges — and a test that silently skipped while appearing in the
// pass list is how a deployment ends up believing a grant it never received.
func TestGrantMatrixIsApplied(t *testing.T) {
	if os.Getenv("UM_E_GRANT_MATRIX") != "1" {
		t.Skip("UM_E_GRANT_MATRIX not set")
	}
	dsn := strings.TrimSpace(os.Getenv("UM_E_SUPERUSER_DSN"))
	if dsn == "" {
		t.Skip("needs UM_E_SUPERUSER_DSN (a role that can read pg_catalog)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("open admin: %v", err)
	}
	defer func() { _ = db.Close() }()

	// The roles must exist before any of this means anything.
	var haveRuntime, haveSecurity bool
	if err := db.QueryRowContext(ctx,
		`SELECT to_regrole('umc_runtime') IS NOT NULL, to_regrole('umc_security') IS NOT NULL`).
		Scan(&haveRuntime, &haveSecurity); err != nil {
		t.Fatalf("inspect roles: %v", err)
	}
	if !haveRuntime || !haveSecurity {
		t.Fatalf("the role matrix is not provisioned (umc_runtime=%t umc_security=%t); run "+
			"um/deploy/postgres/roles.sql", haveRuntime, haveSecurity)
	}

	// Neither may be a member of the other, in either direction: membership is `SET ROLE`,
	// and `SET ROLE` collapses the boundary back into a single credential.
	var rtIsSec, secIsRt bool
	if err := db.QueryRowContext(ctx,
		`SELECT pg_has_role('umc_runtime','umc_security','member'),
		        pg_has_role('umc_security','umc_runtime','member')`).
		Scan(&rtIsSec, &secIsRt); err != nil {
		t.Fatalf("inspect role membership: %v", err)
	}
	if rtIsSec || secIsRt {
		t.Fatalf("the two roles are members of each other (runtime->security=%t security->runtime=%t); "+
			"`SET ROLE` then makes the split meaningless", rtIsSec, secIsRt)
	}

	// No superuser, no BYPASSRLS, no CREATEDB/CREATEROLE on either serving role.
	rows, err := db.QueryContext(ctx, `
		SELECT rolname, rolsuper, rolbypassrls, rolcreatedb, rolcreaterole, rolreplication
		  FROM pg_roles WHERE rolname IN ('umc_runtime','umc_security')`)
	if err != nil {
		t.Fatalf("inspect role attributes: %v", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var name string
		var super, bypass, createdb, createrole, repl bool
		if err := rows.Scan(&name, &super, &bypass, &createdb, &createrole, &repl); err != nil {
			t.Fatalf("scan role attributes: %v", err)
		}
		if super || bypass || createdb || createrole || repl {
			t.Fatalf("%s has an administrative attribute (super=%t bypassrls=%t createdb=%t "+
				"createrole=%t replication=%t); neither serving role may hold one",
				name, super, bypass, createdb, createrole, repl)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate role attributes: %v", err)
	}

	// Every privilege on every classified table, exactly as the matrix declares it. This is
	// the check that catches "migration 5 never ran" and "someone re-granted DML by hand".
	for _, table := range GrantMatrixTables() {
		for _, role := range grantRoles {
			allowed := map[string]bool{}
			for _, p := range GrantMatrixPrivileges(role.Name, table) {
				allowed[p] = true
			}
			for _, privilege := range []string{"SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"} {
				var has bool
				if err := db.QueryRowContext(ctx,
					`SELECT has_table_privilege($1, $2, $3)`, role.Name, table, privilege).Scan(&has); err != nil {
					t.Fatalf("has_table_privilege(%s,%s,%s): %v", role.Name, table, privilege, err)
				}
				// TRUNCATE/REFERENCES/TRIGGER are never granted by the matrix, so `allowed` is
				// simply false for them.
				if has != allowed[privilege] {
					t.Fatalf("%s on %s: live=%t matrix=%t. The deployed grants have drifted from "+
						"`pg_grants.go`; re-run the migrations as the migrator to re-apply the "+
						"matrix", role.Name, table, has, allowed[privilege])
				}
			}
		}
	}

	// The one privilege the matrix cannot express as a table grant: TRUNCATE is revoked
	// schema-wide, so a table the matrix does not classify must still not be truncatable.
	var truncatable int
	if err := db.QueryRowContext(ctx, `
		SELECT count(*) FROM pg_class c
		  JOIN pg_namespace n ON n.oid = c.relnamespace
		 WHERE n.nspname = current_schema() AND c.relkind IN ('r','p')
		   AND (has_table_privilege('umc_runtime', c.oid, 'TRUNCATE')
		     OR has_table_privilege('umc_security', c.oid, 'TRUNCATE'))`).Scan(&truncatable); err != nil {
		t.Fatalf("count truncatable relations: %v", err)
	}
	if truncatable != 0 {
		t.Fatalf("%d relation(s) are TRUNCATE-able by a serving role; TRUNCATE erases a forensic "+
			"table without touching a row-level guard", truncatable)
	}

	t.Logf("live catalogue matches the matrix on %d table(s) x 2 roles x 7 privileges",
		len(GrantMatrixTables()))
}

// TestMigratorAppliesTheGrantMatrix provisions the matrix through the REAL migration path, as
// the migrator, on a database whose schema already exists.
//
// It is the CI provisioning step as much as a test: `roles.sql` deliberately grants no table
// privileges, so a deployment is only usable after the migrator has run — and a deployment
// that skipped that step must be caught rather than assumed. Running it here means the gate
// exercises the same code the operator does (`OpenPostgres` -> `applyPostgresMigrations` ->
// `applyGrantMatrix`), not a hand-written copy of the SQL.
//
//	UM_E_APPLY_MATRIX=1
//	UM_E_MIGRATOR_DSN=postgres://umc_migrator:...   (owns the schema)
func TestMigratorAppliesTheGrantMatrix(t *testing.T) {
	if os.Getenv("UM_E_APPLY_MATRIX") != "1" {
		t.Skip("UM_E_APPLY_MATRIX not set")
	}
	dsn := strings.TrimSpace(os.Getenv("UM_E_MIGRATOR_DSN"))
	if dsn == "" {
		t.Skip("needs UM_E_MIGRATOR_DSN (the schema owner)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	st, err := OpenPostgres(ctx, PGConfig{DSN: dsn, MaxConns: 4, MinIdle: 1})
	if err != nil {
		t.Fatalf("open as the migrator: %v", err)
	}
	defer func() { _ = st.Close() }()

	var version int
	if err := st.db.QueryRowContext(ctx,
		`SELECT COALESCE(MAX(version), 0) FROM pg_schema_migrations`).Scan(&version); err != nil {
		t.Fatalf("read schema version: %v", err)
	}
	if version != PostgresSchemaVersion {
		t.Fatalf("schema version = %d, want %d; the migration run did not complete",
			version, PostgresSchemaVersion)
	}

	// The decisive pairs. A single "runtime is denied" assertion would pass on a database with
	// no grants at all, so each denial is paired with the allow that proves the role is real.
	for _, pair := range []struct {
		role, table, privilege string
		want                   bool
		why                    string
	}{
		{"umc_runtime", "purge_ops", "SELECT", true,
			"the forensic guards must be able to read the purge state"},
		{"umc_runtime", "purge_ops", "UPDATE", false,
			"the serving credential must not be able to walk the purge state machine"},
		{"umc_runtime", "umc_users", "SELECT", false,
			"the serving credential must not be able to read password hashes"},
		{"umc_runtime", "node_config_history", "INSERT", true,
			"ingest appends config history"},
		{"umc_runtime", "node_config_history", "DELETE", false,
			"only an authorised purge deletes forensic records"},
		{"umc_runtime", "nodes", "UPDATE", true,
			"the serving path must be able to serve"},
		{"umc_security", "purge_ops", "UPDATE", true,
			"the purge engine runs as the security role"},
		{"umc_security", "umc_users", "UPDATE", true,
			"authentication runs as the security role"},
		{"umc_security", "event_catalog", "UPDATE", true,
			"archive and purge write the lifecycle row"},
	} {
		var got bool
		if err := st.db.QueryRowContext(ctx,
			`SELECT has_table_privilege($1,$2,$3)`, pair.role, pair.table, pair.privilege).Scan(&got); err != nil {
			t.Fatalf("has_table_privilege(%s,%s,%s): %v", pair.role, pair.table, pair.privilege, err)
		}
		if got != pair.want {
			t.Fatalf("%s %s on %s = %t, want %t (%s)", pair.role, pair.privilege, pair.table,
				got, pair.want, pair.why)
		}
	}
	t.Logf("the migrator installed the privilege matrix at schema version %d", version)

	// The guard in migration 5 asks the database whether the roles exist. On a PROVISIONED
	// database that question must answer yes and must still emit the whole matrix — a guard
	// that quietly skipped here would turn migration 5 into a no-op on exactly the databases
	// it exists for.
	body, err := st.postgresMigrationStatementsFor(ctx, 5)
	if err != nil {
		t.Fatalf("migration 5 statements on a provisioned database: %v", err)
	}
	if want := grantMatrixSQL(); len(body) != len(want) {
		t.Fatalf("migration 5 emitted %d statement(s), the matrix has %d: the role guard "+
			"skipped a provisioned database", len(body), len(want))
	}
}
