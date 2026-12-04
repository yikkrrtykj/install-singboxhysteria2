//go:build linux || windows || darwin

package store

// E6.1 — THE SPLIT MUST NOT BREAK THE PRODUCT.
//
// The privilege matrix closes the forgery by taking write access to the authorisation chain
// away from the serving credential. That is only acceptable if every legitimate flow still
// works — the failure mode of a badly-drawn boundary is a Center that is perfectly secure and
// cannot serve, and the Owner's condition was explicit: "不因角色分离破坏正常业务".
//
// This test opens ONE Store with TWO pools — `umc_runtime` for serving and `umc_security` for
// the operations that write the chain — and drives the flows the Owner named, in order:
//
//	auth        bootstrap, TOTP counter, preauth, session create/touch/revoke, recovery codes
//	lifecycle   create, rename, enroll token, enroll, archive
//	retention   the policy-B sweep, which prunes forensic records and marks data purged
//	purge       preview -> receipt -> durable operation -> tombstone -> graveyard
//
// It runs against the `public` schema of a database provisioned by the shipped files, because
// the triggers and grants under test only exist there.
//
//	UM_E_SPLIT_POOLS=1
//	UM_RUNTIME_DSN=postgres://umc_runtime:...      (serving credential)
//	UM_E_SECURITY_DSN=postgres://umc_security:...  (operations credential)
//	UM_E_SUPERUSER_DSN=postgres://...              (cleanup only)

import (
	"context"
	"database/sql"
	"os"
	"strings"
	"testing"
	"time"
)

func TestSplitPoolsServeTheWholeProduct(t *testing.T) {
	if os.Getenv("UM_E_SPLIT_POOLS") != "1" {
		t.Skip("UM_E_SPLIT_POOLS not set")
	}
	runtimeDSN := strings.TrimSpace(os.Getenv("UM_RUNTIME_DSN"))
	securityDSN := strings.TrimSpace(os.Getenv("UM_E_SECURITY_DSN"))
	adminDSN := strings.TrimSpace(os.Getenv("UM_E_SUPERUSER_DSN"))
	if runtimeDSN == "" || securityDSN == "" || adminDSN == "" {
		t.Skip("needs UM_RUNTIME_DSN, UM_E_SECURITY_DSN and UM_E_SUPERUSER_DSN")
	}
	ctx := context.Background()
	now := time.Now().Unix()

	st, err := OpenPostgres(ctx, PGConfig{
		DSN:         runtimeDSN,
		SecurityDSN: securityDSN,
		MaxConns:    8,
		MinIdle:     1,
	})
	if err != nil {
		t.Fatalf("open with the split pools: %v", err)
	}
	defer func() { _ = st.Close() }()
	if !st.SecurityPoolIsSplit() {
		t.Fatal("the store opened WITHOUT a security pool; every operation below would run " +
			"as the serving credential and this test would prove nothing")
	}

	admin, err := sql.Open("pgx", adminDSN)
	if err != nil {
		t.Fatalf("open admin: %v", err)
	}
	defer func() { _ = admin.Close() }()

	suffix := nowStr()
	userID := "split-user-" + suffix
	username := "split-" + suffix
	eventID := newEventIDForTest(t)
	purgeEventID := newEventIDForTest(t)
	nodeID := "split-node-" + suffix
	tokenHash := "split-token-" + suffix

	t.Cleanup(func() {
		cleanupCtx := context.Background()
		for _, stmt := range []string{
			`DELETE FROM purge_tombstones WHERE event_id IN ($1,$2)`,
			`DELETE FROM purge_ops WHERE event_id IN ($1,$2)`,
			`DELETE FROM purge_confirmations WHERE event_id IN ($1,$2)`,
			`DELETE FROM event_graveyard WHERE event_id IN ($1,$2)`,
			`DELETE FROM umc_user_event_scopes WHERE user_id = $3`,
			`DELETE FROM umc_sessions WHERE user_id = $3`,
			`DELETE FROM umc_preauth WHERE access_subject = $3`,
			`DELETE FROM umc_recovery_codes WHERE user_id = $3`,
			`DELETE FROM umc_totp_counters WHERE user_id = $3`,
			`DELETE FROM umc_users WHERE user_id = $3`,
		} {
			_, _ = admin.ExecContext(cleanupCtx, stmt, eventID, purgeEventID, userID)
		}
		// Telemetry and identity rows last, because the forensic guards refuse some of them
		// while a purge is in flight.
		for _, stmt := range []string{
			`DELETE FROM node_config_history WHERE event_id IN ($1,$2)`,
			`DELETE FROM node_configs WHERE event_id IN ($1,$2)`,
			`DELETE FROM node_keys WHERE node_id = $3`,
			`DELETE FROM nodes WHERE event_id IN ($1,$2)`,
			`DELETE FROM enroll_tokens WHERE event_id IN ($1,$2)`,
			`DELETE FROM event_catalog WHERE event_id IN ($1,$2)`,
		} {
			_, _ = admin.ExecContext(cleanupCtx, stmt, eventID, purgeEventID, nodeID)
		}
	})

	// ---- auth ---------------------------------------------------------------------------
	// Every one of these writes `umc_users`, `umc_sessions`, `umc_preauth`,
	// `umc_recovery_codes` or `umc_totp_counters` — tables the serving role may not touch at
	// all, so each call is a proof that the security pool is wired to the right credential.
	// `CreateAuthUser`, not `BootstrapAuthUser`: this database is shared with the rest of the
	// suite and bootstrap is a once-per-database operation by design.
	user, err := st.CreateAuthUser(ctx, AuthUserInput{
		Username:     username,
		PasswordHash: "hash-placeholder",
		Role:         "platform_admin",
		Now:          now,
	})
	if err != nil {
		t.Fatalf("auth: create user: %v", err)
	}
	if user.UserID == "" {
		t.Fatal("auth: bootstrap returned an empty user id")
	}
	userID = user.UserID

	if err := st.SetAuthUserTOTP(ctx, userID, []byte("0123456789abcdef"), 1, now); err != nil {
		t.Fatalf("auth: enrol TOTP: %v", err)
	}
	if err := st.ConsumeTOTPCounter(ctx, userID, 42, now); err != nil {
		t.Fatalf("auth: consume TOTP counter: %v", err)
	}
	if err := st.ConsumeTOTPCounter(ctx, userID, 42, now); err == nil {
		t.Fatal("auth: the TOTP replay high-water accepted the same counter twice; a replayed " +
			"code would authenticate")
	}
	if err := st.ReplaceRecoveryCodes(ctx, userID, []string{strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)}, now); err != nil {
		t.Fatalf("auth: replace recovery codes: %v", err)
	}
	if _, unused, err := st.CountRecoveryCodes(ctx, userID); err != nil {
		t.Fatalf("auth: count recovery codes: %v", err)
	} else if unused != 3 {
		t.Fatalf("auth: %d unused recovery code(s), want 3", unused)
	}
	if err := st.ConsumeRecoveryCode(ctx, userID, strings.Repeat("a", 64), now); err != nil {
		t.Fatalf("auth: consume recovery code: %v", err)
	}
	if err := st.ConsumeRecoveryCode(ctx, userID, strings.Repeat("a", 64), now); err == nil {
		t.Fatal("auth: a recovery code was consumable twice")
	}

	preauth := AuthPreauth{
		TokenHash:     "preauth-" + suffix,
		AccessSubject: userID,
		AccessIssuer:  "um-center",
		CSRFHash:      "csrf-" + suffix,
		CreatedAt:     now,
		ExpiresAt:     now + 300,
	}
	if err := st.CreatePreauth(ctx, preauth); err != nil {
		t.Fatalf("auth: create preauth: %v", err)
	}
	if got, err := st.GetPreauth(ctx, preauth.TokenHash); err != nil {
		t.Fatalf("auth: read preauth: %v", err)
	} else if got.AccessSubject != userID {
		t.Fatalf("auth: preauth subject = %q, want %q", got.AccessSubject, userID)
	}
	if err := st.DeletePreauth(ctx, preauth.TokenHash); err != nil {
		t.Fatalf("auth: delete preauth: %v", err)
	}

	// The epoch is read back rather than assumed: changing TOTP or the recovery codes bumps
	// it, and a session bound to a stale epoch is refused by design.
	fresh, err := st.GetAuthUserByID(ctx, userID)
	if err != nil {
		t.Fatalf("auth: reload user: %v", err)
	}
	sess := AuthSession{
		IDHash:            "sess-" + suffix,
		PublicID:          "pub-" + suffix,
		UserID:            userID,
		State:             AuthSessionActive,
		AuthEpoch:         fresh.AuthEpoch,
		AccessSubject:     userID,
		AccessIssuer:      "um-center",
		CSRFHash:          "csrf-" + suffix,
		CreatedAt:         now,
		LastSeenAt:        now,
		IdleExpiresAt:     now + 3600,
		AbsoluteExpiresAt: now + 86400,
	}
	if err := st.CreateSession(ctx, sess); err != nil {
		t.Fatalf("auth: create session: %v", err)
	}
	if err := st.TouchSession(ctx, sess.IDHash, now+60, now+3660); err != nil {
		t.Fatalf("auth: touch session: %v", err)
	}
	if got, err := st.GetSession(ctx, sess.IDHash); err != nil {
		t.Fatalf("auth: read session: %v", err)
	} else if got.LastSeenAt != now+60 {
		t.Fatalf("auth: session last_seen_at = %d, want %d", got.LastSeenAt, now+60)
	}
	if err := st.MarkAuthLogin(ctx, userID, now); err != nil {
		t.Fatalf("auth: mark login: %v", err)
	}
	if err := st.RevokeSession(ctx, sess.IDHash, now+120); err != nil {
		t.Fatalf("auth: revoke session: %v", err)
	}

	// ---- lifecycle ----------------------------------------------------------------------
	if _, err := st.CreateEvent(ctx, eventID, "split-pools", now); err != nil {
		t.Fatalf("lifecycle: create event: %v", err)
	}
	if err := st.RenameEvent(ctx, eventID, "split-pools-renamed", now); err != nil {
		t.Fatalf("lifecycle: rename event: %v", err)
	}
	if _, err := st.CreateEvent(ctx, purgeEventID, "split-purge", now); err != nil {
		t.Fatalf("lifecycle: create purge event: %v", err)
	}
	if err := st.CreateEnrollToken(ctx, tokenHash, eventID, NodeClassLinuxVPS, now+3600, now); err != nil {
		t.Fatalf("lifecycle: create enroll token: %v", err)
	}
	identity, err := st.Enroll(ctx, tokenHash, NodeClassLinuxVPS, "linux", testPublicKey(t), now)
	if err != nil {
		t.Fatalf("lifecycle: enroll: %v", err)
	}
	nodeID = identity.NodeID
	if err := st.ArchiveEvent(ctx, eventID, now); err != nil {
		t.Fatalf("lifecycle: archive event: %v", err)
	}
	if info, err := st.EventState(ctx, eventID); err != nil {
		t.Fatalf("lifecycle: read event state: %v", err)
	} else if info.State != EventArchived {
		t.Fatalf("lifecycle: event state = %q, want archived", info.State)
	}

	// ---- retention ----------------------------------------------------------------------
	// The sweep writes `retention_runs`, `retention_state` and `event_catalog.data_purged_at`,
	// and prunes `purge_confirmations`/`purge_tombstones`/`admin_audit` — the whole reason it
	// runs on the security pool.
	if _, err := st.RunRetentionB2PolicyB(ctx, now); err != nil {
		t.Fatalf("retention: the policy-B sweep failed on the security pool: %v", err)
	}
	if state, err := st.GetRetentionState(ctx); err != nil {
		t.Fatalf("retention: read state: %v", err)
	} else if state.Degraded {
		t.Fatalf("retention: the sweep reported degraded (%s); a privilege denial in the "+
			"sweep shows up exactly this way", state.LastError)
	}

	// ---- purge: preview -> receipt -> durable operation ---------------------------------
	// Give the purge something to delete. A purge that removes zero rows proves the state
	// machine works but not that the forensic DELETE privileges do, and the DELETE is exactly
	// what the forgery was aiming at.
	purgeToken := "split-purge-token-" + suffix
	if err := st.CreateEnrollToken(ctx, purgeToken, purgeEventID, NodeClassLinuxVPS, now+3600, now); err != nil {
		t.Fatalf("purge: create enroll token: %v", err)
	}
	purgeIdentity, err := st.Enroll(ctx, purgeToken, NodeClassLinuxVPS, "linux", testPublicKey(t), now)
	if err != nil {
		t.Fatalf("purge: enroll node: %v", err)
	}

	preview, err := st.PurgePreview(ctx, purgeEventID)
	if err != nil {
		t.Fatalf("purge: preview: %v", err)
	}
	if preview.StateFingerprint == "" {
		t.Fatal("purge: preview returned no state fingerprint, so no receipt can be bound")
	}
	if preview.TotalRows == 0 {
		t.Fatal("purge: the preview counted zero rows; the purge below would then prove " +
			"nothing about the DELETE privileges it exists to exercise")
	}
	receipt, err := st.IssuePurgeConfirmation(ctx, purgeEventID, "ops", preview.StateFingerprint, now)
	if err != nil {
		t.Fatalf("purge: issue receipt: %v", err)
	}
	if err := st.PurgeEventConfirmed(ctx, purgeEventID, "ops", receipt.ID, true, now); err != nil {
		t.Fatalf("purge: the authorised purge failed on the security pool: %v", err)
	}
	status, err := st.PurgeStatus(ctx, purgeEventID)
	if err != nil {
		t.Fatalf("purge: status: %v", err)
	}
	if status.State != "completed" {
		t.Fatalf("purge: state = %q, want completed (phase %q, error %q)",
			status.State, status.Phase, status.Error)
	}
	if !status.Graveyard || !status.Purged {
		t.Fatalf("purge: graveyard=%t purged=%t, want both true", status.Graveyard, status.Purged)
	}
	// `deleted_rows` only accumulates telemetry batches (phase 1), and this fixture has none,
	// so the decisive assertion is the one below: the forensic record is actually GONE. That
	// row is the exact record the original forgery deleted without authorisation.
	var remaining int64
	if err := admin.QueryRowContext(ctx,
		`SELECT count(*) FROM node_config_history WHERE node_id = $1`, purgeIdentity.NodeID).Scan(&remaining); err != nil {
		t.Fatalf("purge: count remaining config history: %v", err)
	}
	if remaining != 0 {
		t.Fatalf("purge: %d config history row(s) survived an authorised purge", remaining)
	}

	// The receipt is single-use: a second confirmation must not create a second operation.
	if err := st.PurgeEventConfirmed(ctx, purgeEventID, "ops", receipt.ID, true, now); err != nil {
		// Re-running the SAME completed purge is idempotent by design, so an error here would
		// be a regression; a DIFFERENT receipt is the replay case and is covered by the store
		// tests. Accept idempotent success and refuse anything that produced new work.
		t.Fatalf("purge: replaying a completed purge returned an error (%v); completion must "+
			"stay idempotent after the receipt expires", err)
	}
	after, err := st.PurgeStatus(ctx, purgeEventID)
	if err != nil {
		t.Fatalf("purge: status after replay: %v", err)
	}
	if after.DeletedRows != status.DeletedRows {
		t.Fatalf("purge: a replayed confirmation changed deleted_rows from %d to %d; the "+
			"receipt is not single-use", status.DeletedRows, after.DeletedRows)
	}

	t.Logf("split pools served auth, lifecycle, retention and purge end to end "+
		"(purge deleted %d row(s))", status.DeletedRows)
}

// newEventIDForTest returns a canonical lowercase UUIDv4 for a fixture.
func newEventIDForTest(t *testing.T) string {
	t.Helper()
	id, err := randomUUIDv4()
	if err != nil {
		t.Fatalf("generate event id: %v", err)
	}
	return id
}
