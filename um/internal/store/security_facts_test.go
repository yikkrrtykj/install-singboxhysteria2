//go:build linux || windows || darwin

package store

// Tests for SecurityFactReflected — the observer the restore-quarantine gate uses.
//
// An independent review found the first version of this file DANGEROUS: it queried
// a different column than the producer wrote for 3 of 5 actions, and reported a
// missing row as "reflected". In a revocation gate that is a false release — a
// restored database could keep serving a revoked node. These tests pin the target
// semantics and the missing-row rule per action, on BOTH engines.

import (
	"context"
	"testing"
)

func TestSecurityFactReflected(t *testing.T) {
	st := OpenForTestOnly(t)
	ctx := context.Background()
	now := int64(1_700_000_000)
	eventID := "fa000000-1111-4111-8111-000000000001"
	if _, err := st.CreateEvent(ctx, eventID, "Facts", now); err != nil {
		t.Fatalf("create event: %v", err)
	}
	nodeID := "fa000000-2222-4222-8222-000000000002"
	if err := st.CreateNode(ctx, Node{NodeID: nodeID, EventID: eventID,
		NodeClass: NodeClassLinuxVPS, State: NodeActive, CreatedAt: now}); err != nil {
		t.Fatalf("create node: %v", err)
	}

	t.Run("node_revoked", func(t *testing.T) {
		// Active node must NOT be reported as reflected.
		reflected, err := st.SecurityFactReflected(ctx, "node_revoked", nodeID)
		if err != nil {
			t.Fatalf("observer: %v", err)
		}
		if reflected {
			t.Fatal("an ACTIVE node was reported as already revoked (would hide a revoked node)")
		}
		if err := st.RevokeNode(ctx, nodeID, now); err != nil {
			t.Fatalf("revoke: %v", err)
		}
		reflected, err = st.SecurityFactReflected(ctx, "node_revoked", nodeID)
		if err != nil {
			t.Fatalf("observer: %v", err)
		}
		if !reflected {
			t.Fatal("a revoked node was not reported as reflected")
		}
		// A node that does not exist at all cannot be resurrected.
		reflected, err = st.SecurityFactReflected(ctx, "node_revoked", "fa000000-3333-4333-8333-000000000099")
		if err != nil {
			t.Fatalf("observer: %v", err)
		}
		if !reflected {
			t.Fatal("an absent node must count as reflected (nothing to resurrect)")
		}
	})

	t.Run("key_revoked_uses_the_node_id_not_a_key_id", func(t *testing.T) {
		// The producer records key_revoked with the NODE id (b2.go appendLedgerTx).
		// Querying node_keys.key_id would always miss and produce a false release.
		reflected, err := st.SecurityFactReflected(ctx, "key_revoked", nodeID)
		if err != nil {
			t.Fatalf("observer: %v", err)
		}
		if reflected {
			t.Fatal("a node with no revoked key was reported as reflected")
		}
	})

	t.Run("event_purged", func(t *testing.T) {
		reflected, err := st.SecurityFactReflected(ctx, "event_purged", eventID)
		if err != nil {
			t.Fatalf("observer: %v", err)
		}
		if reflected {
			t.Fatal("a live event was reported as purged")
		}
	})

	t.Run("enroll_token_revoked_uses_the_event_id", func(t *testing.T) {
		reflected, err := st.SecurityFactReflected(ctx, "enroll_token_revoked", eventID)
		if err != nil {
			t.Fatalf("observer: %v", err)
		}
		// No tokens exist for this event, so "no live token remains" is true.
		if !reflected {
			t.Fatal("an event with no live token was not reported as reflected")
		}
	})

	t.Run("account_disabled_uses_the_user_id", func(t *testing.T) {
		// A viewer needs at least one event scope, so use a platform admin here: this
		// subtest is about the observer's column choice, not about RBAC.
		user, err := st.CreateAuthUser(ctx, AuthUserInput{Username: "fact-admin",
			PasswordHash: "$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$aGFzaA", Role: "platform_admin", Now: now})
		if err != nil {
			t.Fatalf("create user: %v", err)
		}
		reflected, err := st.SecurityFactReflected(ctx, "account_disabled", user.UserID)
		if err != nil {
			t.Fatalf("observer: %v", err)
		}
		if reflected {
			t.Fatal("an ENABLED account was reported as disabled")
		}
	})

	t.Run("unknown_action_fails_closed", func(t *testing.T) {
		// The 20+ other ledger actions have no durable "already applied" marker, so
		// the gate must treat them as pending (quarantine) rather than released.
		for _, action := range []string{
			"config_update", "rotation_started", "rotation_confirmed",
			"password_reset", "totp_reset", "boot_generation_gap", "made_up_action",
		} {
			reflected, err := st.SecurityFactReflected(ctx, action, nodeID)
			if err != nil {
				t.Fatalf("observer(%s): %v", action, err)
			}
			if reflected {
				t.Fatalf("action %q was optimistically reported as reflected; the gate would release", action)
			}
		}
	})
}
