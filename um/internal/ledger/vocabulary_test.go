//go:build linux || windows || darwin

package ledger_test

// E3 regression: the external ledger's closed vocabulary MUST cover EVERY fact kind
// the Center can emit.
//
// Wiring the appender introduced a production-breaking defect: the store's own 15
// kinds were mapped, but the UM-C auth layer emits ~30 `umc_*` kinds through the
// same appendLedgerTx path. Because AppendFact fails closed on an unmapped kind,
// every auth mutation (login, logout, password change, TOTP, session revoke, user
// admin) rolled back with HTTP 500 in production.
//
// Unit tests missed it because nothing compared the two vocabularies. This test does
// exactly that, so the lists can never drift apart again.
//
// The kind inventory below is the normative list of what the Center emits; it is
// checked against the mapper, and each entry is also checked against the closed
// external action vocabulary so a mapping cannot point at a non-existent action.

import (
	"testing"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/ledger"
)

// centerFactKinds is every security fact kind the Center emits, grouped by producer.
var centerFactKinds = map[string][]string{
	"store (ingest/lifecycle/admin)": {
		"node_enrolled", "node_revoked", "key_revoked",
		"rotation_started", "rotation_confirmed", "rotation_aborted",
		"boot_generation_gap", "event_created", "event_archived", "event_purged",
		"route_mapping_created", "config_update",
		"enroll_token_created", "enroll_token_revoked", "umc_bootstrap_admin",
	},
	"web auth (UM-C)": {
		"umc_login", "umc_login_failed", "umc_logout",
		"umc_password_changed", "umc_password_change_failed",
		"umc_session_revoked", "umc_sessions",
		"umc_totp_enrolled", "umc_totp_setup_started", "umc_totp_update_started",
		"umc_totp_update_failed", "umc_totp_replay", "umc_totp_locked",
		"umc_recovery_used", "umc_recovery_code_used", "umc_recovery_codes_regenerated",
		"umc_recovery_codes_rotated", "umc_recovery_failed",
		"umc_user_created", "umc_user_disabled", "umc_user_enabled",
		"umc_user_password_reset", "umc_user_scope_changed",
		"umc_user_session_revoked", "umc_user_sessions_listed", "umc_user_viewed",
		"umc_users_listed", "umc_user_admin_denied",
	},
}

func TestEveryCenterFactKindIsMapped(t *testing.T) {
	for producer, kinds := range centerFactKinds {
		for _, kind := range kinds {
			action, ok := ledger.StoreFactKinds[kind]
			if !ok {
				t.Fatalf("%s emits %q, which has NO external vocabulary mapping: "+
					"with the appender wired this mutation fails closed and the user sees a 500",
					producer, kind)
			}
			if _, valid := ledger.AllowedActions[action]; !valid {
				t.Fatalf("%q maps to %q, which is not in the closed external action vocabulary",
					kind, action)
			}
		}
	}
}

// TestNoOrphanMappings proves the mapper has no entry the Center never emits, so the
// list cannot silently rot in the other direction either.
func TestNoOrphanMappings(t *testing.T) {
	emitted := map[string]bool{}
	for _, kinds := range centerFactKinds {
		for _, kind := range kinds {
			emitted[kind] = true
		}
	}
	for kind := range ledger.StoreFactKinds {
		if !emitted[kind] {
			t.Fatalf("mapper has an entry for %q that no producer emits (stale mapping)", kind)
		}
	}
}
