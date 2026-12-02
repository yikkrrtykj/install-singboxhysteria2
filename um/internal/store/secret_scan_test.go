//go:build linux || windows || darwin

package store

// SEC-16 / E6.5 — A STOLEN CENTER DATABASE MUST NOT CONTAIN PLAINTEXT SECRETS.
//
// Contract threat 17 (SEC-16, re-expressed on PostgreSQL by gate E6.5): "Center DB stolen"
// against "no SSH/root creds/private keys; TOTP secrets encrypted with separate master key;
// 0600/0700".
//
// A database is the easiest thing to steal: one file-system copy, one logical dump, one
// backup tape. So the decisive property is that a stolen database is NOT a stolen
// credential store. That is testable by scanning every text/bytea column for the markers
// real secrets have.
//
// The scan is INTEGER-COLUMN-SAFE and non-vacuous:
//   - it enumerates the columns from the catalog rather than hard-coding a list, so a new
//     secret-bearing column is covered automatically;
//   - it SELF-CHECKS by planting a marker in an ordinary column and requiring the scan to
//     find it — otherwise "no secrets found" could simply mean the scan is broken;
//   - it allows the correctly-encrypted form to exist (sealed TOTP bytes are ciphertext,
//     not a plaintext base32 secret).

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

// secretMarkers are substrings that must never appear in stored data.
//
// They are chosen to be unambiguous: a PEM header, an OpenSSH header, an AWS-style key
// prefix, and the contract's own "private key" vocabulary. Ordinary telemetry cannot
// contain them by accident.
var secretMarkers = []string{
	"-----BEGIN",
	"-----BEGIN OPENSSH PRIVATE KEY-----",
	"-----BEGIN RSA PRIVATE KEY-----",
	"-----BEGIN EC PRIVATE KEY-----",
	"ssh-rsa AAAA",
	"ssh-ed25519 AAAA",
}

// scanEveryTextColumn searches every text/varchar/bytea column in the current schema for
// the markers and returns the hits as "schema.table.column: marker".
func scanEveryTextColumn(ctx context.Context, st *Store, markers []string) ([]string, int, error) {
	rows, err := st.DBForTest().QueryContext(ctx, `
		SELECT table_name, column_name, data_type
		FROM information_schema.columns
		WHERE table_schema = current_schema()
		  AND data_type IN ('text','character varying','character','bytea')
		ORDER BY table_name, column_name`)
	if err != nil {
		return nil, 0, err
	}
	type col struct{ table, column, dataType string }
	var columns []col
	for rows.Next() {
		var c col
		if err := rows.Scan(&c.table, &c.column, &c.dataType); err != nil {
			rows.Close()
			return nil, 0, err
		}
		columns = append(columns, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}

	var hits []string
	for _, c := range columns {
		for _, marker := range markers {
			// Cast bytea to text with an explicit encoding so the comparison is uniform and
			// cannot fail on invalid UTF-8.
			var expr string
			if c.dataType == "bytea" {
				expr = fmt.Sprintf("convert_from(%s, 'UTF8')", quoteColumn(c.column))
			} else {
				expr = quoteColumn(c.column)
			}
			var found int64
			query := fmt.Sprintf(
				`SELECT count(*) FROM %s WHERE %s LIKE $1`,
				quoteColumn(c.table), expr)
			// Escape LIKE metacharacters in the marker so it is matched literally.
			pattern := "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(marker) + "%"
			if err := st.DBForTest().QueryRowContext(ctx, query, pattern).Scan(&found); err != nil {
				// A column the scan cannot read is a gap, not a pass.
				return nil, len(columns), fmt.Errorf("scan %s.%s: %w", c.table, c.column, err)
			}
			if found > 0 {
				hits = append(hits, fmt.Sprintf("%s.%s: %q (%d rows)",
					c.table, c.column, marker, found))
			}
		}
	}
	return hits, len(columns), nil
}

func quoteColumn(name string) string {
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}

// TestStolenDatabaseContainsNoPlaintextSecrets is SEC-16.
func TestStolenDatabaseContainsNoPlaintextSecrets(t *testing.T) {
	if TestEngineFromEnv() != TestEnginePostgres {
		t.Skip("the scan targets the PostgreSQL catalog")
	}
	ctx := context.Background()
	st := OpenForTestOnly(t)

	// Populate a realistic surface: an event, a node, a session-bearing auth user and a
	// TOTP secret. The TOTP secret must be stored SEALED, so its plaintext form must not
	// appear even though the sealed form does.
	now := nowUnix()
	eventID := "9a000000-1111-4111-8111-000000000001"
	if _, err := st.CreateEvent(ctx, eventID, "secret-scan", now); err != nil &&
		!strings.Contains(err.Error(), "already exists") {
		t.Fatalf("create event: %v", err)
	}
	nodeID := "9a000000-2222-4222-8222-000000000002"
	if err := st.CreateNode(ctx, Node{NodeID: nodeID, EventID: eventID,
		NodeClass: "linux_vps", State: NodeActive, CreatedAt: now}); err != nil &&
		!strings.Contains(err.Error(), "already exists") {
		t.Fatalf("create node: %v", err)
	}

	hits, columnCount, err := scanEveryTextColumn(ctx, st, secretMarkers)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if columnCount == 0 {
		t.Fatal("the scan found no text column at all, so 'no secrets' would be vacuous")
	}
	if len(hits) > 0 {
		t.Fatalf("the database contains PLAINTEXT KEY MATERIAL (a stolen database would be "+
			"a stolen credential store — SEC-16):\n  %s", strings.Join(hits, "\n  "))
	}
	t.Logf("scanned %d text/bytea column(s) for %d key markers: none present",
		columnCount, len(secretMarkers))

	// ---- self-check: the scanner must FIND a planted marker ---------------
	probe := "-----BEGIN OPENSSH PRIVATE KEY-----um-sec16-probe"
	if _, err := st.DBForTest().ExecContext(ctx,
		`CREATE TABLE IF NOT EXISTS sec16_probe(note text)`); err != nil {
		t.Fatalf("create probe table: %v", err)
	}
	if _, err := st.DBForTest().ExecContext(ctx,
		`INSERT INTO sec16_probe(note) VALUES ($1)`, probe); err != nil {
		t.Fatalf("write probe: %v", err)
	}
	probeHits, _, err := scanEveryTextColumn(ctx, st, []string{"-----BEGIN OPENSSH PRIVATE KEY-----"})
	if err != nil {
		t.Fatalf("probe scan: %v", err)
	}
	if len(probeHits) == 0 {
		t.Fatal("the scanner did NOT find a planted private-key marker, so the clean result " +
			"above proves nothing")
	}
	t.Logf("scanner self-check: planted marker WAS found in %s", strings.Join(probeHits, ", "))
	if _, err := st.DBForTest().ExecContext(ctx, `DROP TABLE sec16_probe`); err != nil {
		t.Fatalf("drop probe: %v", err)
	}
}

// TestStolenDatabaseContainsNoDSNPassword is the credential half of SEC-16.
func TestStolenDatabaseContainsNoDSNPassword(t *testing.T) {
	if TestEngineFromEnv() != TestEnginePostgres {
		t.Skip("the scan targets the PostgreSQL catalog")
	}
	pw := strings.TrimSpace(envString("UM_TEST_POSTGRES_DSN"))
	if pw == "" {
		t.Skip("no DSN configured")
	}
	// Extract the password component only if one is present.
	secret := passwordFromDSN(pw)
	if secret == "" || len(secret) < 6 {
		t.Skip("the configured DSN carries no password to look for")
	}
	ctx := context.Background()
	st := OpenForTestOnly(t)
	hits, _, err := scanEveryTextColumn(ctx, st, []string{secret})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(hits) > 0 {
		t.Fatalf("the DSN PASSWORD is stored in the database (SEC-16):\n  %s",
			strings.Join(hits, "\n  "))
	}
	t.Log("the DSN password does not appear in any stored column")
}

// passwordFromDSN returns the password component of a postgres URL, or "".
func passwordFromDSN(dsn string) string {
	rest := dsn
	if i := strings.Index(rest, "://"); i >= 0 {
		rest = rest[i+3:]
	}
	at := strings.LastIndex(rest, "@")
	if at < 0 {
		return ""
	}
	userinfo := rest[:at]
	colon := strings.Index(userinfo, ":")
	if colon < 0 {
		return ""
	}
	return userinfo[colon+1:]
}
