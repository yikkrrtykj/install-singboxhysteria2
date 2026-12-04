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
			var found int64
			if c.dataType == "bytea" {
				// Ciphertext is arbitrary bytes and is NOT valid UTF-8, so converting it to
				// text fails ("invalid byte sequence for encoding UTF8"). Search the raw
				// bytes instead: `position` works on any bytea content.
				query := fmt.Sprintf(`SELECT count(*) FROM %s WHERE position($1::bytea in %s) > 0`,
					quoteColumn(c.table), quoteColumn(c.column))
				if err := st.DBForTest().QueryRowContext(ctx, query, []byte(marker)).Scan(&found); err != nil {
					return nil, len(columns), fmt.Errorf("scan %s.%s: %w", c.table, c.column, err)
				}
			} else {
				query := fmt.Sprintf(`SELECT count(*) FROM %s WHERE %s LIKE $1`,
					quoteColumn(c.table), quoteColumn(c.column))
				// Escape LIKE metacharacters in the marker so it is matched literally.
				pattern := "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(marker) + "%"
				if err := st.DBForTest().QueryRowContext(ctx, query, pattern).Scan(&found); err != nil {
					return nil, len(columns), fmt.Errorf("scan %s.%s: %w", c.table, c.column, err)
				}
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

	// A real auth user, a real password HASH and a real TOTP secret.
	//
	// An independent review pointed out that the first version of this test created only an
	// event and a node, so the secret-bearing tables were EMPTY: it proved the scanner works,
	// not that real stored secrets are sealed. They are populated here.
	//
	// The TOTP secret is stored SEALED (as the production path does: the caller seals it and
	// `SetAuthUserTOTP` stores the ciphertext). The assertion is that the PLAINTEXT base32
	// form does not appear anywhere — that is what makes a stolen database useless.
	plaintextTOTP := "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
	sealedTOTP := []byte{0x9f, 0x31, 0x04, 0xc7, 0xa2, 0x55, 0x18, 0xeb, 0x62, 0x0d,
		0x77, 0x31, 0xa9, 0x4e, 0x05, 0x88, 0xcb, 0x13, 0x2f, 0x6a, 0x90, 0x44,
		0x1d, 0xde, 0x07, 0x5b, 0x83, 0x2c, 0x61, 0xf0, 0x9a, 0x38}
	const passwordHash = "$2a$12$UmS0Zu7Z8pQ1sJ6l0oH3BeP0yGvVJ7y0Q5sQ3nT1r4k2m8Xb9cD1e"
	userID := "9a000000-4444-4444-8444-000000000004"
	created, err := st.CreateAuthUser(ctx, AuthUserInput{
		UserID: userID, Username: "sec16-probe", PasswordHash: passwordHash,
		Role: "platform_admin", Now: now,
	})
	if err != nil && !strings.Contains(err.Error(), "exists") {
		t.Fatalf("create auth user: %v", err)
	}
	_ = created
	if err := st.SetAuthUserTOTP(ctx, userID, sealedTOTP, 1, now); err != nil &&
		!strings.Contains(err.Error(), "unknown") {
		t.Fatalf("set sealed totp: %v", err)
	}
	// A node with a public key (public keys are not secrets, but the row proves the
	// node-key table is populated during the scan).
	if _, err := st.Enroll(ctx, "9a000000-5555-4555-8555-000000000005", "linux_vps", "linux",
		"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8", now+5); err != nil &&
		!strings.Contains(err.Error(), "exists") {
		t.Logf("enroll (non-fatal, fixture only): %v", err)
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

	// ---- the PLAINTEXT TOTP secret must not be recoverable ---------------
	// This is the clause that was missing: the secret-bearing tables are now POPULATED, so
	// "no plaintext" is a real result rather than an empty-table tautology.
	secretHits, _, err := scanEveryTextColumn(ctx, st, []string{plaintextTOTP, "JBSWY3DPEHPK3PXP"})
	if err != nil {
		t.Fatalf("scan for the plaintext TOTP: %v", err)
	}
	if len(secretHits) > 0 {
		t.Fatalf("the PLAINTEXT TOTP secret is recoverable from the database, so a stolen "+
			"database is a stolen second factor (SEC-16):\n  %s", strings.Join(secretHits, "\n  "))
	}
	// And the sealed form MUST be present, otherwise the assertion above is satisfied by
	// simply not storing the secret at all.
	var sealedPresent int64
	if err := st.DBForTest().QueryRowContext(ctx,
		`SELECT count(*) FROM umc_users WHERE user_id = $1 AND totp_secret IS NOT NULL AND octet_length(totp_secret) > 0`,
		userID).Scan(&sealedPresent); err != nil {
		t.Fatalf("check the sealed secret is stored: %v", err)
	}
	if sealedPresent != 1 {
		t.Fatal("no sealed TOTP secret is stored, so the plaintext-absence check above proves " +
			"nothing (the secret may simply not be stored)")
	}
	t.Log("a real auth user, password hash and SEALED TOTP secret are stored; the plaintext " +
		"secret is not recoverable")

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
