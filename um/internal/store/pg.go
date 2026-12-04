//go:build linux || windows || darwin

package store

// PostgreSQL Center runtime (UM-E E0).
//
// The Center is moving from SQLite to PostgreSQL as its single production
// database. The frozen wire protocol, signed payloads, dedupe/high-water logic,
// durable-ACK ordering and every security invariant are unchanged: only the
// storage engine underneath them changes.
//
// Design notes (see docs/um/um-127/11-postgresql-architecture-adr.md):
//
//   - The driver is pgx/v5 through its database/sql adapter. The pool is an
//     explicitly bounded database/sql pool (MaxOpen/MaxIdle/ConnMaxLifetime +
//     acquire/statement/lock/transaction timeouts). Using database/sql keeps
//     the transaction logic byte-identical to the audited SQLite implementation
//     instead of rewriting ~1.2k call sites onto pgx native APIs; pgxpool is not
//     used because the store's transaction surface is database/sql-based. This
//     deviation is recorded in the ADR and in the acceptance matrix.
//   - SQLite-flavoured SQL is translated at the driver boundary by a connector
//     wrapper, so no call site can accidentally bypass translation:
//     positional `?` -> `$n`, `INSERT OR IGNORE` -> `ON CONFLICT DO NOTHING`,
//     `json_extract(x,'$.k')` -> `(x::jsonb->>'k')`.
//     Everything else that is genuinely SQLite-only (rowid paging, LastInsertId,
//     typeof() CHECKs) is rewritten explicitly in the few call sites that used it.
//   - Durability is verified, not assumed: fsync, synchronous_commit,
//     full_page_writes and WAL are checked fail-closed at startup.
//   - The SQLite Open() path is retained only for the offline migration tool and
//     the oracle/compatibility tests; the normal Center runtime never opens it.

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"embed"
	"errors"
	"fmt"
	"log"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// PostgresSchemaVersion is the highest PostgreSQL schema migration applied by
// this build. It is an independent namespace from the SQLite v17 version.
//
// 1 = tables/indexes/view generated from SQLite v17, plus the UM-D monitoring
// reads. PostgreSQL never replays SQLite migrations: it materialises the target
// schema directly and records the correspondence in
// docs/um/um-127/14-postgresql-migration-and-acceptance-matrix.md.
// 2 = the six telemetry tables become monthly range partitions (ADR §12.1),
// with the three unenforceable foreign keys downgraded to a transaction plus
// `PartitionIntegrityQuery` (ADR §12.2 consequence 2).
// 3 = `security_replay_state`, the durable high-water of the restore-time security
// fact replay (contract gate E5.7). It is PostgreSQL-only on purpose: replay exists to
// reconcile a RESTORED PRODUCTION database against the independent ledger, and the
// SQLite schema stays frozen at v17 as the offline migration source.
const PostgresSchemaVersion = 5

// expectedCenterTableCount is the number of non-partition base tables the shipped
// PostgreSQL schema creates. It is asserted by the migration tests; naming it here
// lets the "unversioned schema" refusal report how far the database is from a
// complete schema instead of telling the operator to bless whatever happens to be
// there.
//
// Leaf partitions are excluded deliberately: their count grows with the calendar,
// so counting them would turn a schema-completeness check into a clock.
//
// Verify with:
//
//	grep -c '^CREATE TABLE' um/internal/store/schema_postgres.sql
const expectedCenterTableCount = 42

//go:embed schema_postgres.sql
var postgresSchemaFS embed.FS

// schema_postgres_m4.sql holds only the guard redefinitions for migration 4. It is a separate
// file so the upgrade of an ALREADY deployed database is reviewable as its own diff, and so it
// cannot drift from the v1 schema by accident: the two are asserted to define the same guard
// bodies by TestMigrationFourMatchesTheV1Guards.
//
//go:embed schema_postgres_m4.sql
var postgresSchemaM4FS embed.FS

// PGConfig bounds one Center database pool.
type PGConfig struct {
	// DSN is the operator-supplied connection string. Credentials must come from
	// the environment or a protected file, never from a command line or the repo.
	DSN string
	// SecurityDSN is the SECOND pool's connection string, carrying the privileged
	// operations role (`umc_security`). It is empty for a single-role database — a
	// developer cluster, the SQLite compatibility path, or a test schema owned by one
	// superuser — and then the security pool collapses onto DSN.
	//
	// It exists because one credential must not be able to authorise itself. See
	// `pg_grants.go`: the serving role holds no write on the authorisation chain, so the
	// operations that legitimately write it need a different credential. In production the
	// two DSNs must NOT be delivered from the same place; the deployment contract names a
	// systemd credential or a protected file for this one.
	SecurityDSN string
	// MaxConns bounds concurrent database work. Ingest, management, auth,
	// monitoring and maintenance share it, so it is deliberately small.
	MaxConns int
	// MinIdle keeps a few warm connections for ingest latency.
	MinIdle int
	// ConnMaxLifetime recycles connections (credential rotation, failover).
	ConnMaxLifetime time.Duration
	// AcquireTimeout bounds waiting for a pooled connection.
	AcquireTimeout time.Duration
	// StatementTimeout bounds any single statement.
	StatementTimeout time.Duration
	// LockTimeout bounds row lock waits.
	LockTimeout time.Duration
	// TransactionTimeout bounds an idle-in-transaction session.
	TransactionTimeout time.Duration
	// ApplicationName is recorded in pg_stat_activity for operator forensics.
	ApplicationName string
}

// normalized fills defaults without ever making the pool unbounded.
func (c PGConfig) normalized() PGConfig {
	if c.MaxConns <= 0 {
		c.MaxConns = 12
	}
	if c.MinIdle < 0 {
		c.MinIdle = 0
	}
	if c.MinIdle > c.MaxConns {
		c.MinIdle = c.MaxConns
	}
	if c.ConnMaxLifetime <= 0 {
		c.ConnMaxLifetime = 30 * time.Minute
	}
	if c.AcquireTimeout <= 0 {
		c.AcquireTimeout = 5 * time.Second
	}
	if c.StatementTimeout <= 0 {
		c.StatementTimeout = 20 * time.Second
	}
	if c.LockTimeout <= 0 {
		c.LockTimeout = 5 * time.Second
	}
	if c.TransactionTimeout <= 0 {
		c.TransactionTimeout = 60 * time.Second
	}
	if c.ApplicationName == "" {
		c.ApplicationName = "um-center"
	}
	return c
}

// PGDurability is the verified server durability/xid configuration reported by
// self-monitoring. It is evidence, never an assumption.
type PGDurability struct {
	ServerVersionNum  int
	ServerVersion     string
	Fsync             string
	SynchronousCommit string
	FullPageWrites    string
	WalLevel          string
	MaxConnections    int
	DatabaseSize      int64
}

// OpenPostgres opens the Center database on PostgreSQL, verifies durability and
// applies the PostgreSQL schema. It is the only entry point the production
// Center service uses; a failure is fail-closed (the service must not start).
func OpenPostgres(ctx context.Context, cfg PGConfig) (*Store, error) {
	cfg = cfg.normalized()
	if strings.TrimSpace(cfg.DSN) == "" {
		return nil, errors.New("store: postgres dsn must not be empty")
	}
	connConfig, err := pgx.ParseConfig(cfg.DSN)
	if err != nil {
		return nil, fmt.Errorf("store: parse postgres dsn: %w", err)
	}
	connConfig.RuntimeParams["application_name"] = cfg.ApplicationName
	connConfig.RuntimeParams["statement_timeout"] = strconv.FormatInt(cfg.StatementTimeout.Milliseconds(), 10)
	connConfig.RuntimeParams["lock_timeout"] = strconv.FormatInt(cfg.LockTimeout.Milliseconds(), 10)
	connConfig.RuntimeParams["idle_in_transaction_session_timeout"] = strconv.FormatInt(cfg.TransactionTimeout.Milliseconds(), 10)
	connConfig.RuntimeParams["timezone"] = "UTC"
	connConfig.RuntimeParams["default_transaction_isolation"] = "read committed"

	connector := rewriteConnector{base: stdlib.GetConnector(*connConfig)}
	db := sql.OpenDB(connector)
	db.SetMaxOpenConns(cfg.MaxConns)
	db.SetMaxIdleConns(cfg.MaxConns)
	db.SetConnMaxLifetime(cfg.ConnMaxLifetime)
	db.SetConnMaxIdleTime(cfg.ConnMaxLifetime / 2)

	store := &Store{
		db: db, path: "", dialect: dialectPostgres, pgConfig: cfg, pgDSN: cfg.DSN,
	}
	// E6.1: the security pool. When the operator supplies a second credential, the
	// operations that write the authorisation chain run on it; the serving pool keeps only
	// what a serving path needs. When it is absent, `secDB` stays nil and `s.sec()` falls
	// back to the serving pool — which is correct for a single-role database and is
	// precisely the configuration the role-matrix gate proves is NOT in use in production.
	if secDSN := strings.TrimSpace(cfg.SecurityDSN); secDSN != "" {
		secConnConfig, err := pgx.ParseConfig(secDSN)
		if err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("store: parse postgres security dsn: %w", err)
		}
		// Same session policy as the serving pool: the security operations must run with
		// the same statement/lock bounds, or a purge could outlive its own timeout.
		for k, v := range connConfig.RuntimeParams {
			secConnConfig.RuntimeParams[k] = v
		}
		secConnConfig.RuntimeParams["application_name"] = cfg.ApplicationName + "-security"
		secDB := sql.OpenDB(rewriteConnector{base: stdlib.GetConnector(*secConnConfig)})
		// Deliberately SMALL. The security pool carries authentication and purge work, not
		// ingest: a handful of connections is enough, and a small ceiling means a runaway
		// security path cannot starve ingest of connections.
		secMax := cfg.MaxConns / 3
		if secMax < 2 {
			secMax = 2
		}
		secDB.SetMaxOpenConns(secMax)
		secDB.SetMaxIdleConns(secMax)
		secDB.SetConnMaxLifetime(cfg.ConnMaxLifetime)
		secDB.SetConnMaxIdleTime(cfg.ConnMaxLifetime / 2)
		store.secDB = secDB
	}
	// Bound the whole startup (connect + durability check + schema) so a broken
	// database cannot hang the service indefinitely.
	startCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	// database/sql opens lazily; force one connection so a bad DSN or bad
	// credentials fail here rather than on the first ingest.
	pingCtx, cancelPing := context.WithTimeout(startCtx, cfg.AcquireTimeout)
	defer cancelPing()
	if err := db.PingContext(pingCtx); err != nil {
		_ = db.Close()
		if store.secDB != nil {
			_ = store.secDB.Close()
		}
		return nil, fmt.Errorf("store: connect postgres: %w", err)
	}
	if store.secDB != nil {
		// A security DSN that does not connect is a hard startup failure, not a silent
		// fallback to the serving role: falling back would restore exactly the
		// self-authorising configuration this split exists to remove, and it would do so
		// invisibly.
		if err := store.secDB.PingContext(pingCtx); err != nil {
			_ = db.Close()
			_ = store.secDB.Close()
			return nil, fmt.Errorf("store: connect postgres security pool (%s): %w", SecurityDSNEnv, err)
		}
	}
	// E6.1: prove the split exists rather than assuming the configuration implies it.
	if err := store.verifyRoleSeparation(startCtx); err != nil {
		_ = db.Close()
		if store.secDB != nil {
			_ = store.secDB.Close()
		}
		return nil, err
	}
	durability, err := store.verifyPostgresDurability(startCtx)
	if err != nil {
		_ = db.Close()
		if store.secDB != nil {
			_ = store.secDB.Close()
		}
		return nil, err
	}
	store.pgDurability = durability
	if err := store.applyPostgresMigrations(startCtx); err != nil {
		_ = db.Close()
		if store.secDB != nil {
			_ = store.secDB.Close()
		}
		return nil, err
	}
	return store, nil
}

// verifyRoleSeparation proves the two-role boundary is real, at startup, on the live
// connections.
//
// The configuration is not the boundary. `PGConfig.SecurityDSN` being non-empty says an
// operator set a variable; it does not say the second pool authenticates as a different
// role. Three states are possible and only two are acceptable:
//
//	serving=umc_runtime, security absent   REFUSED. The matrix took write access to the
//	                                       authorisation chain away from this role, so every
//	                                       login, session, TOTP and purge confirmation would
//	                                       fail at runtime with SQLSTATE 42501. Failing here
//	                                       names the file to mount; failing later looks like a
//	                                       broken product.
//	serving=X, security=X                  REFUSED. The same role on both pools is the
//	                                       self-authorising configuration E6.1 removes, wearing
//	                                       the split's clothes.
//	serving=X, security=Y (X != Y)         accepted. On a single-role database X is a
//	                                       superuser/migrator and Y is absent, which is the
//	                                       developer and test path.
//
// It is deliberately a hard failure with no override flag: the only way to run a
// single-role database is to connect as a role that is not the serving role, and that is
// exactly what the test harness and the migration tool already do.
func (s *Store) verifyRoleSeparation(ctx context.Context) error {
	var serving string
	if err := s.db.QueryRowContext(ctx, `SELECT current_user`).Scan(&serving); err != nil {
		return fmt.Errorf("store: resolve the serving role: %w", err)
	}
	if s.secDB == nil {
		if serving == ServingRoleName {
			return fmt.Errorf("store: the serving pool authenticates as %q but %s is not set; "+
				"this database is provisioned with the privilege matrix, so the operations that "+
				"write the authorisation chain need the %q credential. Mount it (systemd "+
				"`LoadCredential=` plus %s_FILE, or a protected file) and restart",
				serving, SecurityDSNEnv, SecurityRoleName, SecurityDSNEnv)
		}
		log.Printf("store: postgres single-role database (serving role %q holds the schema); "+
			"no security pool is configured — this is the developer/test configuration, not a "+
			"production one", serving)
		return nil
	}
	var security string
	if err := s.secDB.QueryRowContext(ctx, `SELECT current_user`).Scan(&security); err != nil {
		return fmt.Errorf("store: resolve the security role: %w", err)
	}
	if security == serving {
		return fmt.Errorf("store: both pools authenticate as %q, so %s is not a separate "+
			"credential and the split is on paper only; point it at %q (um/deploy/postgres/"+
			"roles.sql creates it)", security, SecurityDSNEnv, SecurityRoleName)
	}
	if security != SecurityRoleName {
		// Not fatal: a deployment may grant umc_security to a differently-named login role.
		// It is worth saying out loud, because the grant matrix targets umc_security by name
		// and an operator debugging a 42501 will want to know which role is in play.
		log.Printf("store: postgres security pool authenticates as %q, not %q; the privilege "+
			"matrix grants to %q, so this role must be a member of it",
			security, SecurityRoleName, SecurityRoleName)
	}
	log.Printf("store: postgres role separation verified: serving=%q security=%q split=%t",
		serving, security, s.SecurityPoolIsSplit())
	return nil
}

// verifyPostgresDurability fails closed unless the server really is durable:
// an unsafe cluster (fsync off, synchronous_commit off, full_page_writes off)
// would silently break the "ACK only after a durable commit" contract.
func (s *Store) verifyPostgresDurability(ctx context.Context) (PGDurability, error) {
	var d PGDurability
	rows := []struct {
		dst    *string
		query  string
		field  string
		accept func(string) bool
	}{
		{&d.ServerVersion, "SHOW server_version", "server_version", func(string) bool { return true }},
		{&d.Fsync, "SHOW fsync", "fsync", func(v string) bool { return isOn(v) }},
		{&d.SynchronousCommit, "SHOW synchronous_commit", "synchronous_commit", func(v string) bool {
			switch strings.ToLower(strings.TrimSpace(v)) {
			case "on", "remote_apply", "remote_write", "local":
				return true
			}
			return false
		}},
		{&d.FullPageWrites, "SHOW full_page_writes", "full_page_writes", func(v string) bool { return isOn(v) }},
		{&d.WalLevel, "SHOW wal_level", "wal_level", func(v string) bool {
			switch strings.ToLower(strings.TrimSpace(v)) {
			case "replica", "logical":
				// NOT "minimal": a minimal-level cluster cannot archive WAL or feed a
				// standby, so it breaks the documented backup/PITR requirement. The
				// deployment contract requires wal_level >= replica.
				return true
			}
			return false
		}},
	}
	for _, row := range rows {
		if err := s.db.QueryRowContext(ctx, row.query).Scan(row.dst); err != nil {
			return d, fmt.Errorf("store: verify postgres %s: %w", row.field, err)
		}
		if !row.accept(*row.dst) {
			return d, fmt.Errorf("store: postgres %s=%q violates the durability contract (fsync/synchronous_commit/full_page_writes must stay enabled)", row.field, *row.dst)
		}
	}
	var versionNum string
	if err := s.db.QueryRowContext(ctx, "SHOW server_version_num").Scan(&versionNum); err != nil {
		return d, fmt.Errorf("store: verify postgres server_version_num: %w", err)
	}
	d.ServerVersionNum, _ = strconv.Atoi(strings.TrimSpace(versionNum))
	var maxConns string
	if err := s.db.QueryRowContext(ctx, "SHOW max_connections").Scan(&maxConns); err == nil {
		d.MaxConnections, _ = strconv.Atoi(strings.TrimSpace(maxConns))
	}
	if d.ServerVersionNum/10000 < 17 {
		return d, fmt.Errorf("store: postgres server %s is older than the supported major 17", d.ServerVersion)
	}
	return d, nil
}

func isOn(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "on", "true", "yes", "1":
		return true
	}
	return false
}

// applyPostgresMigrations creates the PostgreSQL bookkeeping table and applies
// every embedded schema version newer than the recorded one. Each version runs
// in its own transaction; a failure rolls back and leaves the database at the
// previous version (no partially applied schema).
// applyPostgresMigrations brings the schema to PostgresSchemaVersion.
//
// IMPORTANT (contract `11` §10.1 / gate E6.1): the SERVING role (`umc_runtime`) must not
// hold DDL privilege, while `umc_migrator` owns the schema. That means the Center, started
// as the runtime role, must NOT issue DDL on an already-migrated database — otherwise it
// cannot start at all as the documented service account.
//
// So the version is READ FIRST. DDL is attempted ONLY when the schema is absent, and if the
// role lacks the privilege the error tells the operator exactly what to do.
// readPostgresSchemaVersion reads the applied version, or returns an undefined-table
// error when the migrations table does not exist yet.
func (s *Store) readPostgresSchemaVersion(ctx context.Context) (int, error) {
	// Check EXISTENCE with to_regclass first. Querying a missing table raises a real
	// server-side ERROR, which would write an error into the PostgreSQL log on every
	// startup of an unmigrated database — exactly the noise an operator should not see.
	// to_regclass returns NULL instead of raising, so the normal path is quiet.
	var present *string
	if err := s.db.QueryRowContext(ctx,
		`SELECT to_regclass('pg_schema_migrations')::text`).Scan(&present); err != nil {
		return 0, err
	}
	if present == nil {
		return 0, undefinedTableError{}
	}
	var current int
	var rows int
	// Distinguish "no version recorded" from "version 0": an EMPTY bookkeeping table on a
	// database that already has the Center tables means the schema was applied without
	// recording a version, and re-running migrations would collide with the existing tables.
	if err := s.db.QueryRowContext(ctx,
		`SELECT COALESCE(MAX(version), 0), count(*) FROM pg_schema_migrations`).Scan(&current, &rows); err != nil {
		return 0, err
	}
	if rows == 0 {
		return 0, unversionedSchemaError{}
	}
	return current, nil
}

// unversionedSchemaError means the bookkeeping table exists but records no version.
type unversionedSchemaError struct{}

func (unversionedSchemaError) Error() string {
	return "pg_schema_migrations exists but records no version"
}

// undefinedTableError marks "the migrations table does not exist yet" without fabricating a
// fake SQLSTATE string.
type undefinedTableError struct{}

func (undefinedTableError) Error() string { return "pg_schema_migrations does not exist" }

// isUndefinedTable reports PostgreSQL SQLSTATE 42P01 (undefined_table), which is how a
// missing migrations table surfaces before any DDL has run.
func isUndefinedTable(err error) bool {
	if err == nil {
		return false
	}
	if _, ok := err.(undefinedTableError); ok {
		return true
	}
	message := err.Error()
	return strings.Contains(message, "42P01") ||
		strings.Contains(strings.ToLower(message), "does not exist") && strings.Contains(strings.ToLower(message), "pg_schema_migrations")
}

// centerSchemaPresent reports whether the real Center tables already exist, which
// distinguishes "a brand-new database" from "a schema applied without a version row".
func (s *Store) centerSchemaPresent(ctx context.Context) (bool, error) {
	// `nodes` is the root of the contract schema: every Center database has it.
	var present *string
	if err := s.db.QueryRowContext(ctx,
		`SELECT to_regclass('nodes')::text`).Scan(&present); err != nil {
		return false, err
	}
	return present != nil, nil
}

func (s *Store) applyPostgresMigrations(ctx context.Context) error {
	current, err := s.readPostgresSchemaVersion(ctx)
	// An unversioned bookkeeping table on a database that already holds the Center schema is
	// NOT a fresh database: refuse rather than re-migrate over populated tables.
	if _, unversioned := err.(unversionedSchemaError); unversioned {
		if present, pErr := s.centerSchemaPresent(ctx); pErr == nil && present {
			// The remediation must be VERIFIABLE. An earlier message told the operator to
			// "record the applied version and restart", which would bless a PARTIALLY
			// applied schema: a `psql -f schema_postgres.sql` that died halfway still has
			// `nodes`, and recording version 1 then makes the store accept a 4-of-41 table
			// database. The message therefore states the required check.
			var tableCount int64
			_ = s.db.QueryRowContext(ctx, `
				SELECT count(*) FROM pg_class c
				JOIN pg_namespace n ON n.oid = c.relnamespace
				WHERE n.nspname = 'public' AND c.relkind = 'r'
				  AND NOT EXISTS (SELECT 1 FROM pg_inherits i WHERE i.inhrelid = c.oid)`).Scan(&tableCount)
			return fmt.Errorf("store: this database HAS the Center schema but no "+
				"`pg_schema_migrations` version record (%d table(s) present, %d expected); "+
				"refusing to re-run migrations over populated tables AND refusing to guess "+
				"that it is complete. Verify the schema is FULLY applied (compare the table "+
				"count against the shipped schema), and only then record the applied version "+
				"as the migrator role; otherwise restore from a backup",
				tableCount, expectedCenterTableCount)
		}
	}
	if err != nil && isUndefinedTable(err) {
		// The BOOKKEEPING table does not exist. Two very different situations produce that:
		//
		//   (a) a brand-new database — migrate it normally;
		//   (b) a schema applied by `psql -f schema_postgres.sql` (or by a tool that did not
		//       record a version), so the tables EXIST but no version row does.
		//
		// Treating (b) as (a) re-runs every migration against populated tables and dies with
		// `relation "admin_audit" already exists`. An independent review reproduced exactly
		// that. So the schema is probed first, and (b) is refused with instructions instead
		// of being migrated.
		if present, pErr := s.centerSchemaPresent(ctx); pErr == nil && present {
			return fmt.Errorf("store: this database HAS the Center schema but no " +
				"`pg_schema_migrations` version record; refusing to re-run migrations over " +
				"populated tables. Record the applied version as the migrator role " +
				"(see um/deploy/postgres/roles.sql) and restart")
		}
		// Applying the migration needs DDL, which the runtime role deliberately lacks.
		if _, cErr := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS pg_schema_migrations (
			version     BIGINT PRIMARY KEY,
			applied_at  BIGINT NOT NULL,
			description TEXT NOT NULL
		)`); cErr != nil {
			return fmt.Errorf("store: this database has no Center schema and the connection "+
				"role cannot apply migrations (%v); apply migrations as the migrator role "+
				"(see um/deploy/postgres/roles.sql) and then start the Center as the runtime "+
				"role: %w", cErr, cErr)
		}
		current = 0
	} else if err != nil {
		return fmt.Errorf("store: read postgres schema version: %w", err)
	}
	if current > PostgresSchemaVersion {
		return fmt.Errorf("store: postgres schema version %d is newer than supported version %d", current, PostgresSchemaVersion)
	}
	for version := current + 1; version <= PostgresSchemaVersion; version++ {
		statements, err := s.postgresMigrationStatementsFor(ctx, version)
		if err != nil {
			return err
		}
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("store: begin postgres migration %d: %w", version, err)
		}
		for _, statement := range statements {
			if _, err := tx.ExecContext(ctx, statement); err != nil {
				_ = tx.Rollback()
				return fmt.Errorf("store: postgres migration %d failed: %w", version, err)
			}
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO pg_schema_migrations(version, applied_at, description) VALUES($1, $2, $3)`,
			version, time.Now().Unix(), postgresMigrationDescription(version)); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("store: record postgres migration %d: %w", version, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("store: commit postgres migration %d: %w", version, err)
		}
	}
	// E6.1: the explicit privilege matrix is re-applied after EVERY migration run, not only
	// by migration 5.
	//
	// Migration 5 installs it once. Re-applying it here means a FUTURE migration that adds a
	// table cannot inherit a stale grant: the new table is not in the matrix, so the per-table
	// loop never touches it and the TRUNCATE sweep strips the one privilege that would let a
	// serving role erase it wholesale. PostgreSQL grants nothing to a non-owner by default, so
	// the table starts with no privilege at all and stays that way until it is classified —
	// which is the fail-closed default, and the reason a new table cannot be forgotten.
	//
	// It runs outside the per-version transaction because it is idempotent and because it
	// must also run when NO version was pending (an already-current database whose grants
	// drifted). When the connecting role cannot grant AT ALL it is skipped with the reason —
	// the serving role legitimately cannot, and the deployment applies it as the migrator. A
	// failure AFTER some statements succeeded is not skipped: the matrix would be half old and
	// half new, which is a state nobody should be told is fine.
	if err := applyGrantMatrix(ctx, s.db); err != nil {
		var failure *grantMatrixFailure
		if errors.As(err, &failure) && failure.Applied == 0 && isPermissionDenied(failure.Err) {
			log.Printf("store: grant matrix not applied (%v); the migrator role applies it "+
				"during provisioning. Serving continues with the privileges already in place", err)
			return nil
		}
		return err
	}
	return nil
}

// databaseStorageBytes measures this database's relation storage from the CATALOGUE.
//
// `pg_database_size()` is exact and unusable on a serving path: it stats every file in the
// database directory, which took 18 s on Windows on a database holding 26,462 relation files
// (what the test suite's per-test schemas produce) and blew the pool's `statement_timeout`. A
// figure that times out is worse than a bounded one: `CapacityStatsExtended` swallows the error
// and reports **0 bytes**, and a zero reads as "storage is free".
//
// So this costs one `pg_total_relation_size` per table instead. Each row already includes that
// table's indexes and TOAST, and a partition leaf is counted individually while its parent
// contributes nothing, so nothing is counted twice. The system catalog is INCLUDED because
// `pg_database_size` includes it — dropping it would answer a different question. `pg_toast`
// schemas are excluded only so a table's TOAST is not counted twice.
//
// Measured on the qualification database as `umc_runtime`: 40,804,352 bytes against
// `pg_database_size`'s 39,966,387, i.e. 2.9 % higher — the safe direction for a size display.
// WAL is in neither figure; `WALSizeBytes` measures it separately.
func (s *Store) databaseStorageBytes(ctx context.Context) (int64, error) {
	var size int64
	err := s.db.QueryRowContext(ctx, `
		SELECT COALESCE(SUM(pg_total_relation_size(c.oid)), 0)::bigint
		  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		 WHERE c.relkind IN ('r','m')
		   AND n.nspname NOT LIKE 'pg\_toast%'`).Scan(&size)
	return size, err
}

// isPermissionDenied reports PostgreSQL SQLSTATE 42501, which is how a role that may not
// GRANT surfaces the refusal.
func isPermissionDenied(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "42501") ||
		strings.Contains(message, "permission denied") ||
		strings.Contains(message, "must be owner of")
}

func postgresMigrationDescription(version int) string {
	if version == 1 {
		return "center schema generated from SQLite v17"
	}
	if version == 2 {
		return "monthly range partitioning for the six telemetry tables (ADR §12.1)"
	}
	if version == 3 {
		return "security_replay_state for restore-time security fact replay (E5.7)"
	}
	if version == 4 {
		return "purge guards require a consumed confirmation receipt, not a forgeable purge state (E6.1)"
	}
	if version == 5 {
		return "explicit privilege matrix: the serving role holds no write on the authorisation chain (E6.1)"
	}
	return fmt.Sprintf("postgres migration %d", version)
}

// postgresMigrationStatementsFor dispatches one schema version. Version 1 is the
// embedded static schema; version 2 needs the database's own data range to decide
// which partitions to create, so it is built from a live query rather than a file.
func (s *Store) postgresMigrationStatementsFor(ctx context.Context, version int) ([]string, error) {
	if version == 2 {
		return s.postgresPartitionMigrationStatements(ctx, time.Now())
	}
	if version == 3 {
		return postgresMigrationStatements(3)
	}
	if version == 5 {
		// Migration 5 exists so an EXISTING database — one that already ran migrations 1-4
		// and therefore already carries the old blanket grant — actually loses it. Its body
		// is the privilege matrix, so it must ask the SAME question the re-apply asks: does
		// this database have the two serving roles at all?
		//
		// A database without them (a developer cluster, a lab that never ran roles.sql) has
		// nothing to revoke from, and emitting the matrix there aborts the migration on the
		// first GRANT. The version is still recorded, because "the privilege model has been
		// installed where it applies" is the true statement; the re-apply after this same
		// run reaches the identical conclusion.
		haveRuntime, _, err := roleMatrixPresence(ctx, s.db)
		if err != nil {
			return nil, err
		}
		if !haveRuntime {
			log.Printf("store: postgres migration 5: umc_runtime/umc_security are not " +
				"provisioned, so the privilege matrix has nothing to grant to; recording the " +
				"version and continuing. Run um/deploy/postgres/roles.sql to provision them")
			return nil, nil
		}
		return postgresMigrationStatements(5)
	}
	return postgresMigrationStatements(version)
}

// postgresMigrationStatements returns the statements for one schema version.
// Version 1 is the embedded full schema; later versions are separate files so a
// diff is always reviewable as a real migration.
func postgresMigrationStatements(version int) ([]string, error) {
	if version == 3 {
		// The durable replay high-water. One row, exactly like `retention_state` and
		// `capacity_state`: replay progress is a property of THIS database, not of a
		// session, so it must survive the restart a restore implies.
		return []string{
			`CREATE TABLE IF NOT EXISTS security_replay_state (
				id          BIGINT PRIMARY KEY CHECK (id = 1),
				last_seq    BIGINT NOT NULL DEFAULT 0,
				last_action TEXT,
				last_target TEXT,
				updated_at  BIGINT NOT NULL DEFAULT 0
			)`,
			`INSERT INTO security_replay_state(id, last_seq, updated_at)
			 VALUES (1, 0, 0) ON CONFLICT (id) DO NOTHING`,
		}, nil
	}
	if version == 4 {
		// Re-define the three purge guards so their authorisation comes from the CONSUMED
		// confirmation receipt instead of the (serving-role-writable) purge state row. See the
		// header of schema_postgres_m4.sql for the reproduced bypass.
		raw, err := postgresSchemaM4FS.ReadFile("schema_postgres_m4.sql")
		if err != nil {
			return nil, fmt.Errorf("store: read embedded postgres migration 4: %w", err)
		}
		statements := splitSQLStatements(string(raw))
		if len(statements) == 0 {
			return nil, errors.New("store: postgres migration 4 is empty")
		}
		return statements, nil
	}
	if version == 5 {
		// E6.1: the explicit privilege matrix. Emitted from `pg_grants.go` rather than a
		// hand-written file so the SQL and the Go list cannot drift; the matrix is also
		// re-applied after every later migration (see applyPostgresMigrations).
		//
		// Migration 5 deliberately has NO other effect. It exists so that an EXISTING
		// database — one that already ran migrations 1-4 and therefore already carries the
		// old blanket grant — actually gets the new privileges. A code change alone would
		// leave every deployed database over-granted, which is exactly the class of defect
		// this gate kept finding.
		return grantMatrixSQL(), nil
	}
	if version != 1 {
		return nil, fmt.Errorf("store: unknown postgres migration version %d", version)
	}
	raw, err := postgresSchemaFS.ReadFile("schema_postgres.sql")
	if err != nil {
		return nil, fmt.Errorf("store: read embedded postgres schema: %w", err)
	}
	statements := splitSQLStatements(string(raw))
	if len(statements) == 0 {
		return nil, errors.New("store: embedded postgres schema is empty")
	}
	return statements, nil
}

// splitSQLStatements splits a SQL script into executable statements, honouring
// single-quoted literals, dollar-quoted function bodies ($$ ... $$), line
// comments and block comments. Embedding this in the store (instead of a string
// split) keeps dollar-quoted PL/pgSQL bodies intact.
func splitSQLStatements(script string) []string {
	var out []string
	var current strings.Builder
	i := 0
	for i < len(script) {
		c := script[i]
		switch {
		case c == '-' && i+1 < len(script) && script[i+1] == '-':
			for i < len(script) && script[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < len(script) && script[i+1] == '*':
			i += 2
			for i+1 < len(script) && !(script[i] == '*' && script[i+1] == '/') {
				i++
			}
			i += 2
		case c == '\'':
			// Single-quoted literal; '' is an escaped quote.
			current.WriteByte(c)
			i++
			for i < len(script) {
				current.WriteByte(script[i])
				if script[i] == '\'' {
					if i+1 < len(script) && script[i+1] == '\'' {
						current.WriteByte(script[i+1])
						i += 2
						continue
					}
					i++
					break
				}
				i++
			}
		case c == '$':
			// Dollar-quoted body: $$ ... $$ or $tag$ ... $tag$.
			tag, next, ok := dollarTag(script, i)
			if !ok {
				current.WriteByte(c)
				i++
				continue
			}
			end := strings.Index(script[next:], tag)
			if end < 0 {
				current.WriteString(script[i:])
				i = len(script)
				continue
			}
			stop := next + end + len(tag)
			current.WriteString(script[i:stop])
			i = stop
		case c == ';':
			statement := strings.TrimSpace(current.String())
			if statement != "" {
				out = append(out, statement)
			}
			current.Reset()
			i++
		default:
			current.WriteByte(c)
			i++
		}
	}
	if statement := strings.TrimSpace(current.String()); statement != "" {
		out = append(out, statement)
	}
	return out
}

func dollarTag(script string, start int) (string, int, bool) {
	j := start + 1
	for j < len(script) {
		c := script[j]
		if c == '$' {
			return script[start : j+1], j + 1, true
		}
		if !(c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return "", 0, false
		}
		j++
	}
	return "", 0, false
}

// ---------------------------------------------------------------------------
// Driver-boundary SQL translation
// ---------------------------------------------------------------------------

// rewriteConnector installs the translator in front of the pgx stdlib connector
// so every statement (prepared or directly executed) is translated exactly once.
type rewriteConnector struct {
	base driver.Connector
}

func (c rewriteConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.base.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &rewriteConn{Conn: conn}, nil
}

func (c rewriteConnector) Driver() driver.Driver { return rewriteDriver{base: c.base.Driver()} }

type rewriteDriver struct{ base driver.Driver }

func (d rewriteDriver) Open(name string) (driver.Conn, error) {
	conn, err := d.base.Open(name)
	if err != nil {
		return nil, err
	}
	return &rewriteConn{Conn: conn}, nil
}

type rewriteConn struct {
	driver.Conn
}

func (c *rewriteConn) Prepare(query string) (driver.Stmt, error) {
	stmt, err := c.Conn.Prepare(rewriteSQL(query))
	if err != nil {
		return nil, err
	}
	return stmt, nil
}

func (c *rewriteConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	if pc, ok := c.Conn.(driver.ConnPrepareContext); ok {
		return pc.PrepareContext(ctx, rewriteSQL(query))
	}
	return c.Prepare(query)
}

func (c *rewriteConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if ec, ok := c.Conn.(driver.ExecerContext); ok {
		return ec.ExecContext(ctx, rewriteSQL(query), args)
	}
	stmt, err := c.PrepareContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	values, err := namedValueToValue(args)
	if err != nil {
		return nil, err
	}
	return stmt.Exec(values) //nolint:staticcheck // fallback for drivers without ExecerContext
}

func (c *rewriteConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if qc, ok := c.Conn.(driver.QueryerContext); ok {
		return qc.QueryContext(ctx, rewriteSQL(query), args)
	}
	stmt, err := c.PrepareContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	values, err := namedValueToValue(args)
	if err != nil {
		return nil, err
	}
	return stmt.Query(values) //nolint:staticcheck // fallback for drivers without QueryerContext
}

// namedValueToValue mirrors database/sql's own conversion for the
// prepare+exec fallback path (drivers that do not implement the context
// exec/query interfaces).
func namedValueToValue(named []driver.NamedValue) ([]driver.Value, error) {
	values := make([]driver.Value, len(named))
	for i, param := range named {
		if param.Name != "" {
			return nil, fmt.Errorf("store: postgres driver does not accept named parameter %q", param.Name)
		}
		values[i] = param.Value
	}
	return values, nil
}

// jsonExtractRe matches SQLite json_extract(<expr>, '$.<key>') with a simple
// key path. Only this shape is used by the Center; anything else is left alone
// so a future complex path fails loudly instead of being silently mangled.
var jsonExtractRe = regexp.MustCompile(`json_extract\(\s*([A-Za-z0-9_.]+)\s*,\s*'\$\.([A-Za-z0-9_]+)'\s*\)`)

// jsonCastExpr builds the PostgreSQL form of json_extract for a column that is
// BYTEA (the Center stores the raw signed report bytes, never a pre-parsed JSON
// type). convert_from(...,'UTF8') keeps the byte identity in the table while
// letting the projection be queried as JSONB.
func jsonCastExpr(column, key string) string {
	return "(convert_from(" + column + ", 'UTF8')::jsonb->>'" + key + "')"
}

// rewriteSQL translates the SQLite dialect used by the frozen query set into
// PostgreSQL. It is deliberately conservative: only the constructs that the
// store actually emits are translated, and everything else is passed through
// (where it either is valid PostgreSQL or fails loudly at the server).
func rewriteSQL(query string) string {
	out := query
	// Every rewrite below must only touch CODE, never a string literal, a
	// dollar-quoted body or a comment: a query that legitimately contains
	// "max(a,b)" or "json_extract(...)" as DATA must not be corrupted. rewriteCode
	// masks those regions while applying fn to the code between them.
	if strings.Contains(out, "json_extract(") {
		// json_extract's SECOND argument is a quoted literal, so it cannot be
		// rewritten by masking literals out first: the whole call spans code AND a
		// literal. Parse it explicitly instead, which keeps the key safe while still
		// refusing anything but the simple `$.key` shape the Center emits.
		out = rewriteJSONExtract(out)
	}
	if strings.Contains(out, "INSERT OR IGNORE INTO") {
		// Only rewrite when the phrase appears in CODE and the statement really is
		// an INSERT. Adding ON CONFLICT to a non-INSERT statement (e.g. an UPDATE
		// whose literal happens to contain this text) would corrupt the SQL.
		out = rewriteCode(out, func(code string) string {
			trimmed := strings.TrimLeft(code, " \t\r\n(")
			if !strings.HasPrefix(strings.ToUpper(trimmed), "INSERT") {
				return code
			}
			replaced := strings.ReplaceAll(code, "INSERT OR IGNORE INTO", "INSERT INTO")
			if replaced == code {
				return code
			}
			return appendConflictClause(replaced, "ON CONFLICT DO NOTHING")
		})
	}
	out = rewriteCode(out, rewriteScalarExtrema)
	if strings.Contains(out, "INSERT OR REPLACE INTO") {
		// The only INSERT OR REPLACE site is the purge tombstone (PK event_id);
		// it is rewritten explicitly rather than guessed here.
		out = rewriteCode(out, func(code string) string {
			return strings.ReplaceAll(code, "INSERT OR REPLACE INTO", "INSERT INTO")
		})
	}
	return rewritePlaceholders(out)
}

// rewriteCode applies fn to the code regions of a SQL statement only, leaving
// single-quoted literals, dollar-quoted bodies, line comments and block comments
// byte-for-byte untouched. It mirrors rewritePlaceholders' scanner so the whole
// translator agrees on what "code" means.
func rewriteCode(query string, fn func(string) string) string {
	var out strings.Builder
	out.Grow(len(query) + 16)
	start := 0
	flush := func(end int) {
		if end > start {
			out.WriteString(fn(query[start:end]))
		}
	}
	i := 0
	for i < len(query) {
		c := query[i]
		switch {
		case c == '-' && i+1 < len(query) && query[i+1] == '-':
			flush(i)
			end := strings.IndexByte(query[i:], '\n')
			if end < 0 {
				out.WriteString(query[i:])
				return out.String()
			}
			out.WriteString(query[i : i+end+1])
			i += end + 1
			start = i
		case c == '/' && i+1 < len(query) && query[i+1] == '*':
			flush(i)
			end := strings.Index(query[i+2:], "*/")
			if end < 0 {
				out.WriteString(query[i:])
				return out.String()
			}
			stop := i + 2 + end + 2
			out.WriteString(query[i:stop])
			i = stop
			start = i
		case c == '\'':
			flush(i)
			begin := i
			i++
			for i < len(query) {
				if query[i] == '\'' {
					if i+1 < len(query) && query[i+1] == '\'' {
						i += 2
						continue
					}
					i++
					break
				}
				i++
			}
			out.WriteString(query[begin:i])
			start = i
		case c == '$':
			tag, next, ok := dollarTag(query, i)
			if !ok {
				i++
				continue
			}
			flush(i)
			end := strings.Index(query[next:], tag)
			if end < 0 {
				out.WriteString(query[i:])
				return out.String()
			}
			stop := next + end + len(tag)
			out.WriteString(query[i:stop])
			i = stop
			start = i
		default:
			i++
		}
	}
	flush(len(query))
	return out.String()
}

// appendConflictClause adds a trailing ON CONFLICT clause before a final
// RETURNING clause if one is present.
func appendConflictClause(query, clause string) string {
	trimmed := strings.TrimRight(query, " \n\t")
	if idx := strings.LastIndex(trimmed, "RETURNING"); idx >= 0 {
		return trimmed[:idx] + clause + " " + trimmed[idx:]
	}
	return trimmed + " " + clause
}

// rewritePlaceholders converts positional `?` parameters to PostgreSQL `$n`,
// skipping single-quoted literals, dollar-quoted bodies, line comments and block
// comments (where a `?` is data, not a parameter).
func rewritePlaceholders(query string) string {
	if !strings.Contains(query, "?") {
		return query
	}
	var out strings.Builder
	out.Grow(len(query) + 8)
	n := 0
	i := 0
	for i < len(query) {
		c := query[i]
		switch {
		case c == '-' && i+1 < len(query) && query[i+1] == '-':
			end := strings.IndexByte(query[i:], '\n')
			if end < 0 {
				out.WriteString(query[i:])
				i = len(query)
				continue
			}
			out.WriteString(query[i : i+end+1])
			i += end + 1
		case c == '/' && i+1 < len(query) && query[i+1] == '*':
			end := strings.Index(query[i+2:], "*/")
			if end < 0 {
				out.WriteString(query[i:])
				i = len(query)
				continue
			}
			out.WriteString(query[i : i+2+end+2])
			i += 2 + end + 2
		case c == '\'':
			start := i
			i++
			for i < len(query) {
				if query[i] == '\'' {
					if i+1 < len(query) && query[i+1] == '\'' {
						i += 2
						continue
					}
					i++
					break
				}
				i++
			}
			out.WriteString(query[start:i])
		case c == '$':
			tag, next, ok := dollarTag(query, i)
			if !ok {
				out.WriteByte(c)
				i++
				continue
			}
			end := strings.Index(query[next:], tag)
			if end < 0 {
				out.WriteString(query[i:])
				i = len(query)
				continue
			}
			stop := next + end + len(tag)
			out.WriteString(query[i:stop])
			i = stop
		case c == '?':
			n++
			out.WriteString("$")
			out.WriteString(strconv.Itoa(n))
			i++
		default:
			out.WriteByte(c)
			i++
		}
	}
	return out.String()
}

// DBForTest exposes the underlying handle to in-tree tests that must assert on
// raw PostgreSQL state (row counts, constraint enforcement). It is deliberately
// named so it cannot be mistaken for a production dependency-injection point.
func (s *Store) DBForTest() *sql.DB { return s.db }

// ---------------------------------------------------------------------------
// PostgreSQL maintenance helpers
// ---------------------------------------------------------------------------

// PGHealthSnapshot is the bounded, cheap self-monitoring projection surfaced on
// the System page. Every query is O(1) or catalog-bounded; it never scans data.
type PGHealthSnapshot struct {
	ServerVersion   string
	DatabaseSize    int64
	ActiveConns     int
	IdleInTxn       int
	WaitingLocks    int
	DeadlocksTotal  int64
	LongestQueryMS  int64
	DeadTuples      int64
	AutovacuumCount int
	SchemaVersion   int
	PoolMax         int
	PoolOpen        int
	PoolInUse       int
	PoolWaitCount   int64
}

// PGHealth collects the bounded PostgreSQL health projection.
func (s *Store) PGHealth(ctx context.Context) (PGHealthSnapshot, error) {
	if s.dialect != dialectPostgres {
		return PGHealthSnapshot{}, errors.New("store: PGHealth requires the postgres runtime")
	}
	var h PGHealthSnapshot
	h.ServerVersion = s.pgDurability.ServerVersion
	h.PoolMax = s.pgConfig.MaxConns
	stats := s.db.Stats()
	h.PoolOpen = stats.OpenConnections
	h.PoolInUse = stats.InUse
	h.PoolWaitCount = stats.WaitCount
	// `pg_database_size()` is the exact number, and it is the wrong query for a health
	// projection: it stats EVERY file in the database directory. With the regression's
	// per-test schemas still present (26,462 relation files) it took 18 s on Windows and blew
	// the pool's `statement_timeout`, so the System page returned an error instead of a
	// number — and it gets slower as the product stores more telemetry, which is exactly when
	// the page matters. `databaseStorageBytes` is the bounded replacement.
	size, err := s.databaseStorageBytes(ctx)
	if err != nil {
		return h, fmt.Errorf("store: pg database size: %w", err)
	}
	h.DatabaseSize = size
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND state = 'active'`).Scan(&h.ActiveConns); err != nil {
		return h, fmt.Errorf("store: pg active connections: %w", err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND state LIKE 'idle in transaction%'`).Scan(&h.IdleInTxn); err != nil {
		return h, fmt.Errorf("store: pg idle-in-transaction: %w", err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM pg_locks WHERE NOT granted`).Scan(&h.WaitingLocks); err != nil {
		return h, fmt.Errorf("store: pg waiting locks: %w", err)
	}
	if err := s.db.QueryRowContext(ctx,
		`SELECT COALESCE(deadlocks, 0) FROM pg_stat_database WHERE datname = current_database()`).Scan(&h.DeadlocksTotal); err != nil {
		return h, fmt.Errorf("store: pg deadlocks: %w", err)
	}
	if err := s.db.QueryRowContext(ctx,
		`SELECT COALESCE(EXTRACT(EPOCH FROM (now() - query_start)) * 1000, 0)::bigint
		 FROM pg_stat_activity
		 WHERE datname = current_database() AND state = 'active' AND query_start IS NOT NULL
		 ORDER BY query_start ASC LIMIT 1`).Scan(&h.LongestQueryMS); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return h, fmt.Errorf("store: pg longest query: %w", err)
	}
	if err := s.db.QueryRowContext(ctx,
		`SELECT COALESCE(SUM(n_dead_tup), 0) FROM pg_stat_user_tables`).Scan(&h.DeadTuples); err != nil {
		return h, fmt.Errorf("store: pg dead tuples: %w", err)
	}
	if err := s.db.QueryRowContext(ctx,
		`SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND query ILIKE 'autovacuum:%'`).Scan(&h.AutovacuumCount); err != nil {
		return h, fmt.Errorf("store: pg autovacuum count: %w", err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM pg_schema_migrations`).Scan(&h.SchemaVersion); err != nil {
		return h, fmt.Errorf("store: pg schema version: %w", err)
	}
	return h, nil
}

// TableSizes returns the physical heap+index size per Center LOGICAL table for
// capacity evidence. It is a catalog read, not a data scan.
//
// "Logical table" matters since migration 2: six telemetry tables are partitioned
// PARENTS, and a parent owns no storage — `pg_total_relation_size(parent)` is 0, and
// every byte lives in a leaf partition. Reporting only relkind 'r' therefore dropped
// those six tables from the result entirely and reported `snapshots = 0 bytes`, which
// is how the E1 capacity measurement came to print a 0.00 GiB projection for the one
// table it exists to measure. A capacity number that silently reads zero is worse
// than an error: zero looks like "storage is free".
//
// So each row reports the LOGICAL table's total: the relation's own storage plus every
// leaf partition beneath it. `pg_partition_tree` is used rather than one level of
// `pg_inherits` so that a future multi-level partitioning would still sum correctly,
// and leaf names are folded back into their parent so the map keeps one entry per
// logical table instead of exploding into one entry per month.
//
// The sum deliberately matches `pg_database_size` in aggregate: leaves are counted
// once (via the parent) and leaf indexes are not listed separately.
func (s *Store) TableSizes(ctx context.Context) (map[string]int64, error) {
	if s.dialect != dialectPostgres {
		return nil, errors.New("store: TableSizes requires the postgres runtime")
	}
	// Scoped to the CURRENT schema: pg_statio_user_tables covers every user
	// schema in the database, so an unscoped read would report other tenants' (or
	// stale test schemas') relations as if they belonged to this Center.
	//
	// Every top-level relation in the schema (a partition leaf excluded — it is
	// counted through its parent, and listing it separately would double count) with
	// its own bytes plus, where it is a parent, the bytes of all of its leaves.
	rows, err := s.db.QueryContext(ctx, `
		WITH top AS (
			SELECT c.oid, c.relname
			FROM pg_catalog.pg_class c
			JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
			WHERE n.nspname = current_schema()
			  AND c.relkind IN ('r', 'p')
			  AND NOT EXISTS (
			      SELECT 1 FROM pg_catalog.pg_inherits i WHERE i.inhrelid = c.oid
			  )
		)
		SELECT t.relname,
		       pg_total_relation_size(t.oid)
		     + COALESCE((
		         SELECT SUM(pg_total_relation_size(pt.relid))
		         FROM pg_partition_tree(t.oid) pt
		         WHERE pt.isleaf AND pt.relid <> t.oid
		       ), 0)
		FROM top t
		ORDER BY t.relname`)
	if err != nil {
		return nil, fmt.Errorf("store: pg table sizes: %w", err)
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var name string
		var size int64
		if err := rows.Scan(&name, &size); err != nil {
			return nil, fmt.Errorf("store: scan table size: %w", err)
		}
		out[name] = size
	}
	return out, rows.Err()
}

var _ = sync.Mutex{}

// TestDSN returns the PostgreSQL connection string for tests that need an
// INDEPENDENT connection (fault injection must not consume the runtime pool).
// It exists only for in-tree tests; callers outside _test files should never
// need it, and it must not be logged or returned over any API.
func (s *Store) TestDSN() string {
	if s.dialect != dialectPostgres {
		return s.path
	}
	return s.pgDSN
}

// rewriteJSONExtract rewrites SQLite `json_extract(<column>, '$.<key>')` into the
// PostgreSQL BYTEA-aware form. It is a hand-written parser rather than a regex
// because the key argument is a string literal: masking literals before a regex
// would hide exactly the part the pattern needs, and running a regex over raw SQL
// could match inside a literal. Anything outside the simple `$.ident` shape is
// left untouched so an unsupported path fails loudly at the server.
func rewriteJSONExtract(query string) string {
	var out strings.Builder
	out.Grow(len(query) + 32)
	i := 0
	for i < len(query) {
		c := query[i]
		// Skip over regions where `json_extract(` is DATA, not code.
		if c == '-' && i+1 < len(query) && query[i+1] == '-' {
			end := strings.IndexByte(query[i:], '\n')
			if end < 0 {
				out.WriteString(query[i:])
				return out.String()
			}
			out.WriteString(query[i : i+end+1])
			i += end + 1
			continue
		}
		if c == '/' && i+1 < len(query) && query[i+1] == '*' {
			end := strings.Index(query[i+2:], "*/")
			if end < 0 {
				out.WriteString(query[i:])
				return out.String()
			}
			stop := i + 2 + end + 2
			out.WriteString(query[i:stop])
			i = stop
			continue
		}
		if c == '\'' {
			start := i
			i++
			for i < len(query) {
				if query[i] == '\'' {
					if i+1 < len(query) && query[i+1] == '\'' {
						i += 2
						continue
					}
					i++
					break
				}
				i++
			}
			out.WriteString(query[start:i])
			continue
		}
		if c == '$' {
			if tag, next, ok := dollarTag(query, i); ok {
				if end := strings.Index(query[next:], tag); end >= 0 {
					stop := next + end + len(tag)
					out.WriteString(query[i:stop])
					i = stop
					continue
				}
			}
		}
		// Code position: try to parse a full json_extract call here.
		if strings.HasPrefix(query[i:], "json_extract(") {
			if column, key, consumed, ok := parseJSONExtractCall(query, i); ok {
				out.WriteString(jsonCastExpr(column, key))
				i += consumed
				continue
			}
		}
		out.WriteByte(c)
		i++
	}
	return out.String()
}

// parseJSONExtractCall parses `json_extract(<ident>, '$.<key>')` starting at start
// and returns the column, key and consumed length.
func parseJSONExtractCall(query string, start int) (column, key string, consumed int, ok bool) {
	i := start + len("json_extract(")
	skipSpace := func() {
		for i < len(query) && (query[i] == ' ' || query[i] == '\t' || query[i] == '\n' || query[i] == '\r') {
			i++
		}
	}
	skipSpace()
	colStart := i
	for i < len(query) && (isIdentByte(query[i]) || query[i] == '.') {
		i++
	}
	if i == colStart {
		return "", "", 0, false
	}
	column = query[colStart:i]
	skipSpace()
	if i >= len(query) || query[i] != ',' {
		return "", "", 0, false
	}
	i++
	skipSpace()
	if i >= len(query) || query[i] != '\'' {
		return "", "", 0, false
	}
	i++
	keyStart := i
	for i < len(query) && query[i] != '\'' {
		i++
	}
	if i >= len(query) {
		return "", "", 0, false
	}
	rawKey := query[keyStart:i]
	i++ // closing quote
	skipSpace()
	if i >= len(query) || query[i] != ')' {
		return "", "", 0, false
	}
	i++
	// Only the simple $.identifier path is supported.
	if !strings.HasPrefix(rawKey, "$.") {
		return "", "", 0, false
	}
	key = rawKey[2:]
	if key == "" {
		return "", "", 0, false
	}
	for j := 0; j < len(key); j++ {
		if !isIdentByte(key[j]) {
			return "", "", 0, false
		}
	}
	return column, key, i - start, true
}

func isIdentByte(b byte) bool {
	return b == '_' ||
		(b >= 'a' && b <= 'z') ||
		(b >= 'A' && b <= 'Z') ||
		(b >= '0' && b <= '9')
}
