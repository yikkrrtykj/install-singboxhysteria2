package store

// Bounded reads and the closed capacity/status projections. Receipts are never
// evidence rows: only samples are readable, and a read never widens beyond one
// MAX_AGE window and READ_LIMIT rows.

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"math"
)

// ReceiptHash returns the immutable receipt digest for (probe, run, seq), or
// ok=false when no receipt exists.
func (s *Store) ReceiptHash(probeID, run string, seq int64) ([]byte, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.opened || s.db == nil {
		return nil, false, errUnavailable
	}
	if err := s.enforceRetentionLocked(s.clock(), true); err != nil {
		return nil, false, err
	}
	var digest []byte
	err := s.db.QueryRow("SELECT body_hash FROM remote_probe_receipts "+
		"WHERE probe_id=? AND run=? AND seq=?", probeID, run, seq).Scan(&digest)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, false, nil
		}
		return nil, false, mapDriverError(err)
	}
	return digest, true, nil
}

// RunState returns the durable high-water projection for one run, or nil.
func (s *Store) RunState(probeID, run string) (*RunState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.opened || s.db == nil {
		return nil, errUnavailable
	}
	if err := s.enforceRetentionLocked(s.clock(), true); err != nil {
		return nil, err
	}
	var state RunState
	err := s.db.QueryRow("SELECT max_seq,max_sample_epoch,created_epoch,last_activity_epoch "+
		"FROM remote_probe_runs WHERE probe_id=? AND run=?", probeID, run).
		Scan(&state.MaxSeq, &state.MaxSampleEpoch, &state.CreatedEpoch, &state.LastActivityEpoch)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, mapDriverError(err)
	}
	return &state, nil
}

// ReadSamples returns bounded retained evidence in the oracle's read order.
// The window and limit are validated exactly like the oracle (0 <=
// end-start <= MAX_AGE, 1 <= limit <= READ_LIMIT).
func (s *Store) ReadSamples(startEpoch, endEpoch float64, probeID *string, limit int) ([]map[string]any, error) {
	if limit < 1 || limit > ReadLimit {
		return nil, ErrInvalidReadBounds
	}
	if !finiteNonNegative(startEpoch) || !finiteNonNegative(endEpoch) {
		return nil, ErrInvalidReadBounds
	}
	if endEpoch-startEpoch < 0 || endEpoch-startEpoch > MaxAgeSeconds {
		return nil, ErrInvalidReadBounds
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.opened || s.db == nil {
		return nil, errUnavailable
	}
	if err := s.enforceRetentionLocked(s.clock(), true); err != nil {
		return nil, err
	}
	query := "SELECT body FROM remote_probe_samples WHERE sample_epoch BETWEEN ? AND ?"
	args := []any{startEpoch, endEpoch}
	if probeID != nil {
		query += " AND probe_id=?"
		args = append(args, *probeID)
	}
	query += " ORDER BY sample_epoch,probe_id,run,seq LIMIT ?"
	args = append(args, limit)
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, mapDriverError(err)
	}
	defer rows.Close()
	samples := make([]map[string]any, 0, limit)
	for rows.Next() {
		var body []byte
		if err := rows.Scan(&body); err != nil {
			return nil, mapDriverError(err)
		}
		decoded, err := jsonDecodeObject(body)
		if err != nil {
			return nil, &Error{Code: CodeUnavailable}
		}
		samples = append(samples, decoded)
	}
	if err := rows.Err(); err != nil {
		return nil, mapDriverError(err)
	}
	return samples, nil
}

// ProbeSampleTimes returns the newest retained sample epoch per probe.
func (s *Store) ProbeSampleTimes() (map[string]float64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.opened || s.db == nil {
		return map[string]float64{}, nil
	}
	if err := s.enforceRetentionLocked(s.clock(), true); err != nil {
		return nil, err
	}
	rows, err := s.db.Query("SELECT probe_id,MAX(sample_epoch) FROM remote_probe_samples GROUP BY probe_id")
	if err != nil {
		return nil, mapDriverError(err)
	}
	defer rows.Close()
	times := make(map[string]float64)
	for rows.Next() {
		var probeID string
		var epoch float64
		if err := rows.Scan(&probeID, &epoch); err != nil {
			return nil, mapDriverError(err)
		}
		times[probeID] = epoch
	}
	if err := rows.Err(); err != nil {
		return nil, mapDriverError(err)
	}
	return times, nil
}

// CapacityCode returns the closed capacity code, or "" when within all
// budgets. A non-nil probeID checks the run/receipt admission path for that
// probe; nil checks the global receipt and run budgets.
func (s *Store) CapacityCode(probeID *string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.opened || s.db == nil {
		return CodeUnavailable, nil
	}
	live, allocated, err := s.pageBytesLocked()
	if err != nil {
		return "", mapDriverError(err)
	}
	if live >= s.DBBudget || allocated > s.DBBudget {
		return CodeStorageCapacity, nil
	}
	if err := s.reserveWorkingSpaceLocked(); err != nil {
		if code, ok := CodeOf(err); ok {
			return code, nil
		}
		return "", mapDriverError(err)
	}
	if probeID != nil {
		if err := s.capacityLocked(*probeID, true); err != nil {
			if code, ok := CodeOf(err); ok {
				return code, nil
			}
			return "", mapDriverError(err)
		}
		return "", nil
	}
	receipts, err := s.countLocked(TableReceipts, nil)
	if err != nil {
		return "", mapDriverError(err)
	}
	if receipts >= s.MaxReceiptsGlobal || (receipts+1)*ReceiptRowCharge > s.ReceiptBudget {
		return CodeReceiptCapacity, nil
	}
	runs, err := s.countLocked(TableRuns, nil)
	if err != nil {
		return "", mapDriverError(err)
	}
	if runs >= s.MaxRunsGlobal || (runs+1)*RunRowCharge > s.RunBudget {
		return CodeRunCapacity, nil
	}
	return "", nil
}

// Status prunes on demand and returns the closed snapshot (the oracle's
// status(): enforce_retention() when open, otherwise an empty snapshot).
func (s *Store) Status() (*Status, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.opened || s.db == nil {
		return s.statusSnapshotLocked(), nil
	}
	current := s.clock()
	pruned := int64(0)
	err := s.transactionLocked(func() error {
		var pruneErr error
		pruned, pruneErr = s.pruneLocked(current, 0)
		return pruneErr
	})
	if err != nil {
		return nil, err
	}
	s.notePrunedLocked(pruned)
	return s.statusSnapshotLocked(), nil
}

// statusSnapshotLocked builds the closed status projection.
func (s *Store) statusSnapshotLocked() *Status {
	status := &Status{}
	if !s.opened || s.db == nil {
		return status
	}
	var oldest sql.NullFloat64
	var count int64
	_ = s.db.QueryRow("SELECT MIN(sample_epoch),COUNT(*) FROM remote_probe_samples").Scan(&oldest, &count)
	if oldest.Valid {
		value := oldest.Float64
		status.RetainedSinceEpoch = &value
	}
	status.SampleCount = count
	sampleBytes, err := s.sampleBytesLocked()
	if err == nil {
		status.SampleBytes = sampleBytes
	}
	receipts, err := s.countLocked(TableReceipts, nil)
	if err == nil {
		status.ReceiptCount = receipts
	}
	runs, err := s.countLocked(TableRuns, nil)
	if err == nil {
		status.RunCount = runs
	}
	live, allocated, err := s.pageBytesLocked()
	if err == nil {
		status.DBLiveBytes = live
		status.DBAllocatedBytes = allocated
	}
	status.BudgetPruned = s.budgetPruned
	status.BudgetPrunedTotal = s.budgetPrunedTotal
	status.ReceiptBytes = status.ReceiptCount * ReceiptRowCharge
	status.RunBytes = status.RunCount * RunRowCharge
	if code, err := s.capacityCodeLocked(); err == nil && code != "" {
		status.CapacityCode = &code
	}
	return status
}

// capacityCodeLocked is CapacityCode without requiring the caller to hold a
// second lock (statusSnapshotLocked is already called under s.mu).
func (s *Store) capacityCodeLocked() (string, error) {
	live, allocated, err := s.pageBytesLocked()
	if err != nil {
		return "", err
	}
	if live >= s.DBBudget || allocated > s.DBBudget {
		return CodeStorageCapacity, nil
	}
	if err := s.reserveWorkingSpaceLocked(); err != nil {
		if code, ok := CodeOf(err); ok {
			return code, nil
		}
		return "", err
	}
	receipts, err := s.countLocked(TableReceipts, nil)
	if err != nil {
		return "", err
	}
	if receipts >= s.MaxReceiptsGlobal || (receipts+1)*ReceiptRowCharge > s.ReceiptBudget {
		return CodeReceiptCapacity, nil
	}
	runs, err := s.countLocked(TableRuns, nil)
	if err != nil {
		return "", err
	}
	if runs >= s.MaxRunsGlobal || (runs+1)*RunRowCharge > s.RunBudget {
		return CodeRunCapacity, nil
	}
	return "", nil
}

func finiteNonNegative(value float64) bool {
	return !math.IsNaN(value) && !math.IsInf(value, 0) && value >= 0
}

func jsonDecodeObject(body []byte) (map[string]any, error) {
	var decoded map[string]any
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	if err := decoder.Decode(&decoded); err != nil {
		return nil, err
	}
	return decoded, nil
}
