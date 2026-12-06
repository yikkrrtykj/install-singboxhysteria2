package store

// The atomic receipt classification, new-tuple admission and durable write.
//
// Ordering is load-bearing: receipts are classified BEFORE any new-sample
// bound is applied, so a replay of pruned evidence is still a duplicate or an
// equivocation rather than a "new" sample. Capacity failures are typed and do
// not manufacture state; a legal capacity retry on an existing run refreshes
// activity, a failed progression/epoch check never does.

import (
	"database/sql"
	"math"
)

// Accept is the one admission primitive. The caller supplies authenticated
// canonical bytes; the hash is computed here. The verdict is one closed token
// (accepted/duplicate/equivocation/sample_epoch_out_of_range/
// sequence_not_increasing/sample_epoch_not_increasing) and capacity failures
// are typed *Error values.
func (s *Store) Accept(probeID, run string, seq int64, sampleEpoch float64, body []byte, now *float64) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.opened || s.db == nil {
		return "", errUnavailable
	}
	current := s.now(now)
	verdict, err := s.acceptLocked(probeID, run, seq, sampleEpoch, body, current)
	if err == nil {
		return verdict, nil
	}
	if code, ok := CodeOf(err); ok && code == CodeStorageCapacity {
		// SQLITE_FULL may have rolled back the whole transaction, including the
		// activity refresh. Re-apply a canonical, progression-valid existing-run
		// capacity retry in a fresh bounded transaction; never manufacture
		// accepted state.
		_ = s.transactionLocked(func() error {
			var maxSeq int64
			var maxSampleEpoch, lastActivity float64
			queryErr := s.db.QueryRow("SELECT max_seq,max_sample_epoch,last_activity_epoch "+
				"FROM remote_probe_runs WHERE probe_id=? AND run=?", probeID, run).
				Scan(&maxSeq, &maxSampleEpoch, &lastActivity)
			if queryErr != nil {
				return nil
			}
			if lastActivity >= current-RunLifetimeSeconds && seq > maxSeq &&
				sampleEpoch > maxSampleEpoch &&
				current-NewSampleMaxAge <= sampleEpoch &&
				sampleEpoch <= current+SampleEpochFutureSlack {
				return s.activityLocked(probeID, run, current)
			}
			return nil
		})
	}
	return "", err
}

func (s *Store) acceptLocked(probeID, run string, seq int64, sampleEpoch float64, body []byte, now float64) (string, error) {
	digest := sha256Sum(body)
	verdict := ""
	var failure error
	var pruned int64
	transactionErr := s.transactionLocked(func() error {
		firstPruned, err := s.pruneLocked(now, 0)
		if err != nil {
			return err
		}
		pruned += firstPruned
		// Receipt classification comes first: a duplicate/equivocation verdict
		// is independent of current evidence retention.
		var storedHash []byte
		receiptErr := s.db.QueryRow("SELECT body_hash FROM remote_probe_receipts "+
			"WHERE probe_id=? AND run=? AND seq=?", probeID, run, seq).Scan(&storedHash)
		switch {
		case receiptErr == nil:
			if bytesEqual(storedHash, digest) {
				verdict = VerdictDuplicate
				return s.activityLocked(probeID, run, now)
			}
			verdict = VerdictEquivocation
			return nil
		case receiptErr != sql.ErrNoRows:
			return receiptErr
		}
		var maxSeq int64
		var maxSampleEpoch float64
		stateErr := s.db.QueryRow("SELECT max_seq,max_sample_epoch FROM remote_probe_runs "+
			"WHERE probe_id=? AND run=?", probeID, run).Scan(&maxSeq, &maxSampleEpoch)
		if stateErr != nil && stateErr != sql.ErrNoRows {
			return stateErr
		}
		hasState := stateErr == nil
		switch {
		case math.IsNaN(sampleEpoch) || math.IsInf(sampleEpoch, 0) || sampleEpoch < 0:
			verdict = VerdictSampleEpochOutOfRange
			return nil
		case hasState && seq <= maxSeq:
			verdict = VerdictSequenceNotIncreasing
			return nil
		case hasState && sampleEpoch <= maxSampleEpoch:
			verdict = VerdictSampleEpochNotIncreasing
			return nil
		case sampleEpoch > now+SampleEpochFutureSlack || sampleEpoch < now-NewSampleMaxAge:
			verdict = VerdictSampleEpochOutOfRange
			return nil
		}
		failure = s.capacityLocked(probeID, !hasState)
		if failure != nil {
			if hasState {
				return s.activityLocked(probeID, run, now)
			}
			return nil
		}
		if _, err := s.db.Exec("SAVEPOINT admission"); err != nil {
			return err
		}
		innerErr := func() error {
			// Prune prospective sample pressure before insert, so page ceilings
			// do not preempt legal retention.
			prospectivePruned, err := s.pruneLocked(now, int64(len(body))+SampleRowCharge)
			if err != nil {
				return err
			}
			pruned += prospectivePruned
			if err := s.physicalAdmissionLocked(); err != nil {
				return err
			}
			if !hasState {
				if _, err := s.db.Exec("INSERT INTO remote_probe_runs VALUES(?,?,?,?,?,?)",
					probeID, run, seq, sampleEpoch, now, now); err != nil {
					return err
				}
			}
			if _, err := s.db.Exec("INSERT INTO remote_probe_receipts VALUES(?,?,?,?,?)",
				probeID, run, seq, digest, now); err != nil {
				return err
			}
			if _, err := s.db.Exec("INSERT INTO remote_probe_samples VALUES(?,?,?,?,?,?,?)",
				probeID, run, seq, sampleEpoch, now, digest, body); err != nil {
				return err
			}
			if _, err := s.db.Exec("UPDATE remote_probe_runs SET max_seq=?,max_sample_epoch=?,"+
				"last_activity_epoch=MAX(last_activity_epoch,?) WHERE probe_id=? AND run=?",
				seq, sampleEpoch, now, probeID, run); err != nil {
				return err
			}
			trailingPruned, err := s.pruneLocked(now, 0)
			if err != nil {
				return err
			}
			pruned += trailingPruned
			return s.physicalAdmissionLocked()
		}()
		if innerErr != nil {
			_, _ = s.db.Exec("ROLLBACK TO admission")
			_, _ = s.db.Exec("RELEASE admission")
			if code, ok := CodeOf(innerErr); ok && code == CodeStorageCapacity {
				failure = innerErr
				if hasState {
					return s.activityLocked(probeID, run, now)
				}
				return nil
			}
			return innerErr
		}
		if _, err := s.db.Exec("RELEASE admission"); err != nil {
			return err
		}
		verdict = VerdictAccepted
		return nil
	})
	if transactionErr != nil {
		return "", transactionErr
	}
	s.notePrunedLocked(pruned)
	if failure != nil {
		return "", failure
	}
	return verdict, nil
}
