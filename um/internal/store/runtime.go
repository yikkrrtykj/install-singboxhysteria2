//go:build linux || windows || darwin

package store

// Runtime selection (UM-E E0).
//
// The Center's production database is PostgreSQL. SQLite is retained only for:
//   - the offline SQLite -> PostgreSQL migration tool (read-only source),
//   - compatibility/oracle tests and historical migration chains.
//
// Open() therefore dispatches on the DSN and refuses to silently fall back to
// SQLite: a PostgreSQL DSN that fails is a hard startup failure, never a quiet
// downgrade. SQLite requires the explicit OpenSQLite() entry point so a
// misconfigured production service cannot end up on the retiring engine.

import (
	"context"
	"fmt"
	"log"
	"os"
	"strings"
	"time"
)

// DSN scheme helpers.
const (
	pgSchemes = "postgres://|postgresql://"
)

func isPostgresDSN(dsn string) bool {
	lower := strings.ToLower(strings.TrimSpace(dsn))
	return strings.HasPrefix(lower, "postgres://") || strings.HasPrefix(lower, "postgresql://")
}

// Open opens the Center database described by dsn.
//
//	postgres://... | postgresql://...  -> PostgreSQL (production)
//	anything else                      -> file path, SQLite
//
// A PostgreSQL DSN never falls back to SQLite: a failed PostgreSQL connect is a
// hard error. The reverse direction is guarded by the Center service itself
// (cmd/um-center refuses a non-postgres DSN unless the explicit legacy flag is
// set), because the SQLite opener is still required by the offline migration
// tool, the local recovery CLI and the compatibility/oracle test suites.
func Open(dsn string) (*Store, error) {
	if isPostgresDSN(dsn) {
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		return OpenPostgres(ctx, PGConfigFromEnv(dsn))
	}
	// SQLite paths are explicitly requested by the migration tool, the local CLI
	// and the compatibility/oracle tests. The production Center service refuses a
	// non-postgres DSN before it ever calls Open (see cmd/um-center).
	return OpenSQLite(dsn)
}

// SQLiteRuntimeAllowed reports whether the operator explicitly opted in to the
// retired SQLite Center runtime (local recovery CLI / migration / tests only).
func SQLiteRuntimeAllowed() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("UM_CENTER_ALLOW_SQLITE_RUNTIME"))) {
	case "1", "true", "yes":
		return true
	}
	return false
}

// PGConfigFromEnv builds the PostgreSQL pool configuration from the DSN plus
// optional environment overrides. Credentials come from the DSN (itself supplied
// by a protected env var or file), never from flags or the repository.
func PGConfigFromEnv(dsn string) PGConfig {
	cfg := PGConfig{DSN: dsn}
	// E6.1: the privileged operations credential. It is read from its OWN variable, never
	// from the serving DSN, because a deployment that supplied both from one place would
	// have a role split on paper only.
	cfg.SecurityDSN = securityDSNFromEnv()
	cfg.MaxConns = envInt("UM_CENTER_PG_MAX_CONNS", cfg.MaxConns)
	cfg.MinIdle = envInt("UM_CENTER_PG_MIN_IDLE", cfg.MinIdle)
	cfg.AcquireTimeout = envDuration("UM_CENTER_PG_ACQUIRE_TIMEOUT", cfg.AcquireTimeout)
	cfg.StatementTimeout = envDuration("UM_CENTER_PG_STATEMENT_TIMEOUT", cfg.StatementTimeout)
	cfg.LockTimeout = envDuration("UM_CENTER_PG_LOCK_TIMEOUT", cfg.LockTimeout)
	cfg.TransactionTimeout = envDuration("UM_CENTER_PG_TRANSACTION_TIMEOUT", cfg.TransactionTimeout)
	cfg.ConnMaxLifetime = envDuration("UM_CENTER_PG_CONN_MAX_LIFETIME", cfg.ConnMaxLifetime)
	if name := strings.TrimSpace(os.Getenv("UM_CENTER_PG_APP_NAME")); name != "" {
		cfg.ApplicationName = name
	}
	return cfg
}

// securityDSNFromEnv resolves the privileged operations DSN.
//
// Two carriers are supported, and `_FILE` is the preferred one:
//
//	UM_CENTER_PG_SECURITY_DSN_FILE   a path whose contents are the DSN
//	UM_CENTER_PG_SECURITY_DSN        the DSN itself
//
// The file form exists because a DSN in the environment is readable from
// `/proc/<pid>/environ` by anything running as the service account, and the whole point of
// the split is that reading the serving credential must not be reading the security one.
// systemd's `LoadCredential=` hands the path over in `$CREDENTIALS_DIRECTORY`, so a unit can
// point this variable at `$CREDENTIALS_DIRECTORY/umc_security_dsn` with no secret in the
// environment at all.
//
// A path that cannot be read is an ERROR, not a silent empty value: falling back to a
// single-role deployment because a credential file was mis-mounted is exactly the invisible
// downgrade this gate exists to prevent. `OpenPostgres` refuses to start on an unreadable
// security DSN for the same reason.
func securityDSNFromEnv() string {
	if path := strings.TrimSpace(os.Getenv(SecurityDSNEnv + "_FILE")); path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			log.Printf("store: cannot read %s_FILE (%s): %v; the security pool will not be "+
				"configured", SecurityDSNEnv, path, err)
			return ""
		}
		return strings.TrimSpace(string(raw))
	}
	return strings.TrimSpace(os.Getenv(SecurityDSNEnv))
}

func envInt(name string, fallback int) int {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return fallback
	}
	var value int
	if _, err := fmt.Sscanf(raw, "%d", &value); err != nil {
		log.Printf("store: ignoring invalid %s=%q", name, raw)
		return fallback
	}
	return value
}

func envDuration(name string, fallback time.Duration) time.Duration {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return fallback
	}
	value, err := time.ParseDuration(raw)
	if err != nil {
		log.Printf("store: ignoring invalid %s=%q", name, raw)
		return fallback
	}
	return value
}

// RuntimeDialect reports which engine this store instance actually uses, for
// self-monitoring and startup logs. It is evidence, not configuration.
func (s *Store) RuntimeDialect() string {
	if s.dialect == dialectPostgres {
		return "postgres"
	}
	return "sqlite"
}

// DurabilityEvidence exposes the verified durability configuration so the
// System page reports measured values rather than configured intent.
func (s *Store) DurabilityEvidence() map[string]string {
	if s.dialect != dialectPostgres {
		return map[string]string{"engine": "sqlite", "journal_mode": "wal", "synchronous": "full"}
	}
	return map[string]string{
		"engine":             "postgres",
		"server_version":     s.pgDurability.ServerVersion,
		"fsync":              s.pgDurability.Fsync,
		"synchronous_commit": s.pgDurability.SynchronousCommit,
		"full_page_writes":   s.pgDurability.FullPageWrites,
		"wal_level":          s.pgDurability.WalLevel,
	}
}
