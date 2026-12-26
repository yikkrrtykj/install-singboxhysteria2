package store

// Physical storage admission: the store bounds the database page footprint AND
// the working space a DELETE journal / VACUUM copy could need. Budgets are
// independent so a full database cannot hide behind a roomy filesystem.

import (
	"os"
)

const workingOverheadBytes = 8 * 1024 * 1024

func (s *Store) pageSizeLocked() (int64, error) {
	var size int64
	if err := s.db.QueryRow("PRAGMA page_size").Scan(&size); err != nil {
		return 0, err
	}
	if size <= 0 {
		size = 4096
	}
	return size, nil
}

func (s *Store) setPageCeilingLocked() error {
	size, err := s.pageSizeLocked()
	if err != nil {
		return err
	}
	ceiling := s.DBBudget / size
	if ceiling < 1 {
		ceiling = 1
	}
	_, err = s.db.Exec("PRAGMA max_page_count=" + itoa(ceiling))
	return err
}

// pageBytesLocked returns (live, allocated) database bytes.
func (s *Store) pageBytesLocked() (int64, int64, error) {
	size, err := s.pageSizeLocked()
	if err != nil {
		return 0, 0, err
	}
	var pages, free int64
	if err := s.db.QueryRow("PRAGMA page_count").Scan(&pages); err != nil {
		return 0, 0, err
	}
	if err := s.db.QueryRow("PRAGMA freelist_count").Scan(&free); err != nil {
		return 0, 0, err
	}
	return (pages - free) * size, pages * size, nil
}

// reserveWorkingSpaceLocked bounds the store directory footprint, the DELETE
// journal and the free disk space needed for a bounded VACUUM copy.
func (s *Store) reserveWorkingSpaceLocked() error {
	entries, err := os.ReadDir(s.directory)
	if err != nil {
		return err
	}
	var footprint, journalBytes int64
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return &Error{Code: CodeUnavailable}
		}
		footprint += info.Size()
		if entry.Name() == DBName+"-journal" {
			journalBytes = info.Size()
		}
	}
	dbInfo, err := os.Stat(s.dbPath)
	if err != nil {
		return err
	}
	other := footprint - dbInfo.Size() - journalBytes
	if other < 0 {
		other = 0
	}
	if 3*s.DBBudget+workingOverheadBytes+other > s.WorkingBudget ||
		footprint > s.WorkingBudget ||
		journalBytes > s.DBBudget+workingOverheadBytes {
		return &Error{Code: CodeStorageCapacity}
	}
	free, err := diskFreeBytes(s.directory)
	if err != nil {
		return err
	}
	required := 2*s.DBBudget + workingOverheadBytes - journalBytes
	if required < 0 {
		required = 0
	}
	if int64(free) < required {
		return &Error{Code: CodeStorageCapacity}
	}
	return nil
}

// physicalAdmissionLocked is the page-ceiling plus working-space gate applied
// before and after admission.
func (s *Store) physicalAdmissionLocked() error {
	if err := s.setPageCeilingLocked(); err != nil {
		return err
	}
	live, allocated, err := s.pageBytesLocked()
	if err != nil {
		return err
	}
	if live > s.DBBudget || allocated > s.DBBudget {
		return &Error{Code: CodeStorageCapacity}
	}
	return s.reserveWorkingSpaceLocked()
}

// -- small helpers -----------------------------------------------------------
