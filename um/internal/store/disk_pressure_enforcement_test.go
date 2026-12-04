//go:build linux || windows || darwin

package store

// E2 — WHAT EACH RUNG ACTUALLY STOPS, PROVEN ON THE REAL CALL PATHS.
//
// `disk_pressure_gate_test.go` proves the emergency refusal. This file proves the rest of the
// ladder, and — just as important — that the lower rungs do NOT refuse work the contract still
// authorises. A ladder that refused everything would look like enforcement while being an outage.
//
//	80 %  due retention runs, optional large reads pause, ingest continues
//	90 %  enrolment and archiving are refused, ingest continues, nothing is deleted
//	95 %  ingest is refused, retryably
//
// The 80 % read pause is asserted through `QueryTrafficHistory` and the payload-byte estimate in
// `CapacityStatsExtended`, because those are the two reads that scan historical telemetry. The
// cheap catalogue counts must keep working at every rung: an operator who cannot see the shape of
// the deployment while the disk is filling is being asked to act blind.

import (
	"strings"
	"testing"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/protocol"
)

// TestStopRungRefusesNewStreams is the 90 % behaviour.
//
// A node is a permanent data stream and an archive extends the window an event's payload must be
// kept, so both are capacity commitments the Center must stop making while the volume is nearly
// full. Neither refusal deletes or rewrites anything.
func TestStopRungRefusesNewStreams(t *testing.T) {
	s := openTestStore(t, tempStorePath(t))
	ctx := testContext()
	now := int64(1_700_000_000)
	eventID := "00000000-0000-4000-8000-0000000000e2"

	// Create the event and one enrolled node while the volume is healthy.
	existing := testEnrollEvent(t, s, eventID, NodeClassLinuxVPS, now)

	// A token minted at normal pressure must still be usable if pressure appears later only in
	// the sense that it is REFUSED at redemption — the point is that no partial state is written.
	_, pendingHash, err := NewEnrollToken()
	if err != nil {
		t.Fatalf("NewEnrollToken: %v", err)
	}
	if err := s.CreateEnrollToken(ctx, pendingHash, eventID, NodeClassLinuxVPS, now+3600, now); err != nil {
		t.Fatalf("CreateEnrollToken at normal pressure: %v", err)
	}

	s.SetIngestGateForTest(func() PressureClass { return PressureStopSummaries })
	t.Cleanup(func() { s.SetIngestGateForTest(nil) })

	// 1. Minting a new token is refused.
	_, freshHash, err := NewEnrollToken()
	if err != nil {
		t.Fatalf("NewEnrollToken: %v", err)
	}
	if err := s.CreateEnrollToken(ctx, freshHash, eventID, NodeClassLinuxVPS, now+3600, now); !IsPressureRefused(err) {
		t.Fatalf("CreateEnrollToken at the stop rung = %v, want a pressure refusal", err)
	}
	var tokens int
	if err := s.DBForTest().QueryRowContext(ctx,
		`SELECT count(*) FROM enroll_tokens WHERE token_hash = ?`, freshHash).Scan(&tokens); err != nil {
		t.Fatalf("count tokens: %v", err)
	}
	if tokens != 0 {
		t.Fatal("the refused token was stored anyway")
	}

	// 2. Redeeming the pre-existing token is refused.
	if _, err := s.Enroll(ctx, pendingHash, NodeClassLinuxVPS, "linux", testPublicKey(t), now); !IsPressureRefused(err) {
		t.Fatalf("Enroll at the stop rung = %v, want a pressure refusal", err)
	}
	var used int
	if err := s.DBForTest().QueryRowContext(ctx,
		`SELECT count(*) FROM enroll_tokens WHERE token_hash = ? AND used_at IS NOT NULL`,
		pendingHash).Scan(&used); err != nil {
		t.Fatalf("count used tokens: %v", err)
	}
	if used != 0 {
		t.Fatal("the refused enrolment consumed the token; the operator would have to mint " +
			"another one after freeing space, which is a silent cost of a refusal")
	}

	// 3. Archiving is refused.
	if err := s.ArchiveEvent(ctx, eventID, now); !IsPressureRefused(err) {
		t.Fatalf("ArchiveEvent at the stop rung = %v, want a pressure refusal", err)
	}
	state, err := s.EventState(ctx, eventID)
	if err != nil {
		t.Fatalf("EventState: %v", err)
	}
	if state.State != EventActive {
		t.Fatalf("the refused archive changed the event state to %q", state.State)
	}

	// 4. Ingest is NOT refused at 90 %: the contract only refuses at 95 %, and turning 90 % into
	//    a refusal would take the product offline a full rung early.
	runs := 0
	attempt := protocol.Attempt{Gen: 1, BootID: strings.Repeat("e", 32),
		Seq: 1, Fingerprint: "fp-stop"}
	if _, _, err := s.ApplyIngest(ctx, existing.NodeID, attempt, "fp-stop",
		func(*Tx) error { return nil }, func(tx *Tx) (ReportDisposition, error) {
			runs++
			return DispositionAccepted, nil
		}); err != nil {
		t.Fatalf("ingest was refused at the stop rung (%v); only the emergency rung may refuse", err)
	}
	if runs != 1 {
		t.Fatalf("the ingest payload ran %d time(s) at the stop rung", runs)
	}
}

// TestDegradeRungPausesHistoricalReadsAndKeepsTheCounts is the 80 % behaviour.
//
// The two reads that scan historical telemetry pause. The cheap catalogue counts keep working,
// and the payload-byte estimate is reported as UNAVAILABLE rather than as zero — zero would state
// "this deployment stores no payload", which is false.
func TestDegradeRungPausesHistoricalReadsAndKeepsTheCounts(t *testing.T) {
	s := openTestStore(t, tempStorePath(t))
	ctx := testContext()
	now := int64(1_700_000_000)
	id := testEnrollEvent(t, s, "00000000-0000-4000-8000-0000000000e3", NodeClassLinuxVPS, now)

	// A healthy baseline first, so the paused state is a change and not the only behaviour the
	// test ever saw.
	healthy, err := s.CapacityStatsExtended(ctx)
	if err != nil {
		t.Fatalf("CapacityStatsExtended at normal pressure: %v", err)
	}
	if healthy.BytesUnavailable {
		t.Fatal("the byte estimate is unavailable at normal pressure")
	}
	if _, _, err := s.QueryTrafficHistory(ctx, TrafficEventScope{AllEvents: true},
		TrafficQuery{NodeID: id.NodeID, From: now - 900, To: now, Limit: 10}); err != nil {
		t.Fatalf("traffic history at normal pressure: %v", err)
	}

	s.SetIngestGateForTest(func() PressureClass { return PressureDegrade })
	t.Cleanup(func() { s.SetIngestGateForTest(nil) })

	// 1. The historical scan is PAUSED, and says so.
	if _, _, err := s.QueryTrafficHistory(ctx, TrafficEventScope{AllEvents: true},
		TrafficQuery{NodeID: id.NodeID, From: now - 900, To: now, Limit: 10}); !IsPressurePaused(err) {
		t.Fatalf("traffic history at the degrade rung = %v, want a pause; an empty page would "+
			"read as 'no traffic was recorded', which is a false statement about the data", err)
	}

	// 2. The expensive payload-byte estimate is skipped and flagged.
	paused, err := s.CapacityStatsExtended(ctx)
	if err != nil {
		t.Fatalf("CapacityStatsExtended at the degrade rung must still answer: %v", err)
	}
	if !paused.BytesUnavailable {
		t.Fatal("the payload-byte estimate ran under pressure; it is the largest scan the " +
			"capacity surface performs")
	}
	// 3. The cheap counts still work, so the operator can see the deployment.
	if paused.Nodes != healthy.Nodes || paused.EventsCatalog != healthy.EventsCatalog {
		t.Fatalf("the catalogue counts changed under pressure: %+v vs %+v", paused, healthy)
	}

	// 4. Nothing is refused at 80 %.
	if err := s.admitNewNode(); err != nil {
		t.Fatalf("enrolment refused at the degrade rung: %v", err)
	}
	if err := s.admitArchive(); err != nil {
		t.Fatalf("archiving refused at the degrade rung: %v", err)
	}
	if err := s.admitIngest(); err != nil {
		t.Fatalf("ingest refused at the degrade rung: %v", err)
	}
}

// TestDegradeRungStillRunsDueRetention is the other half of the 80 % behaviour.
//
// Pressure must make ALREADY-DUE retention run sooner, not make retention more aggressive. The
// distinction is the whole point: the sweep prunes what the contract says has expired, and
// nothing about a full disk shortens a window.
func TestDegradeRungStillRunsDueRetention(t *testing.T) {
	s := openTestStore(t, tempStorePath(t))
	ctx := testContext()
	now := int64(1_700_000_000)
	id := testEnrollEvent(t, s, "00000000-0000-4000-8000-0000000000e4", NodeClassLinuxVPS, now)
	seedTelemetry(t, s, id, "e4-old", now-31*24*60*60, now)
	seedTelemetry(t, s, id, "e4-new", now-10*24*60*60, now)

	s.SetIngestGateForTest(func() PressureClass { return PressureDegrade })
	t.Cleanup(func() { s.SetIngestGateForTest(nil) })

	if _, err := s.RunRetentionB2(ctx, now); err != nil {
		t.Fatalf("retention under pressure: %v", err)
	}
	if got := queryInt(t, s, `SELECT COUNT(*) FROM snapshots WHERE report_id='e4-old'`); got != 0 {
		t.Fatal("the expired row survived; due retention must still run under pressure")
	}
	if got := queryInt(t, s, `SELECT COUNT(*) FROM snapshots WHERE report_id='e4-new'`); got != 1 {
		t.Fatal("retention deleted an UNEXPIRED row under pressure; pressure may only run the " +
			"expiry that is already due, never shorten a window")
	}
}

// TestDegradeRungDefersTheOptionalAuthSweep proves the 80 % housekeeping pause has a READER.
//
// An independent review found `PauseHeavyMaintenance` computed into the policy and consulted by
// nobody: the System page would have claimed the Center had paused maintenance while the hourly
// loop kept doing all of it. The flag is now enforced by `RunOptionalAuthCleanup`, and this test
// is what stops it drifting back into decoration.
func TestDegradeRungDefersTheOptionalAuthSweep(t *testing.T) {
	s := openTestStore(t, tempStorePath(t))
	ctx := testContext()
	now := int64(1_700_000_000)

	// Normal pressure: the sweep runs. `skipped` is the only observable difference, and that is
	// the point — the caller cannot run the sweep and forget the check, because the check is the
	// call.
	s.SetDiskPolicySource(func() DiskPolicy { return PolicyForClass(PressureNormal) })
	t.Cleanup(func() { s.SetDiskPolicySource(nil) })
	skipped, err := s.RunOptionalAuthCleanup(ctx, now)
	if err != nil {
		t.Fatalf("auth cleanup at normal pressure: %v", err)
	}
	if skipped {
		t.Fatal("the optional sweep was skipped on a healthy volume")
	}

	// 80 %: deferred, and the Center keeps serving.
	s.SetDiskPolicySource(func() DiskPolicy { return PolicyForClass(PressureDegrade) })
	skipped, err = s.RunOptionalAuthCleanup(ctx, now)
	if err != nil {
		t.Fatalf("auth cleanup at the degrade rung: %v", err)
	}
	if !skipped {
		t.Fatal("the optional auth-state sweep ran at 80 %; pause_heavy_maintenance has no reader")
	}

	// The rung must not refuse work: the pause is a deferral, not an outage.
	if err := s.admitIngest(); err != nil {
		t.Fatalf("ingest was refused at the degrade rung: %v", err)
	}
}
