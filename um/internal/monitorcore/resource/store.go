package resource

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	_ "modernc.org/sqlite"
)

// Store is the isolated v1 host-evidence database.
//
// It is a SEPARATE database from the history store, with its own schema and its own
// failure mode, because the two have different lifetimes: history is the product's
// record and host evidence is an accessory to one incident window. Coupling them
// would mean an evidence-plane defect could take the record with it.
//
// The store never creates a schema it does not recognise and never migrates: an
// unknown database is refused by name, so a future version's file fails closed
// instead of being read as if it were v1.
type Store struct {
	root  string
	path  string
	clock func() float64

	// rowCap and readLimit exist ONLY so the retention arithmetic can be exercised
	// at a size a test can afford: the cap is 60,480 samples, which is far too many
	// to insert with synchronous=FULL in a unit test. Zero means the frozen default,
	// and nothing in the service ever sets them, so the shipped numbers are the ones
	// the code uses. The SQL text is unchanged either way -- both bounds are already
	// bound parameters.
	rowCap    int
	readLimit int

	mu   sync.Mutex
	conn *sql.DB
}

// capRows is the effective row cap.
func (s *Store) capRows() int {
	if s.rowCap > 0 {
		return s.rowCap
	}
	return MaxRows
}

// limit is the effective window read limit.
func (s *Store) limit() int {
	if s.readLimit > 0 {
		return s.readLimit
	}
	return ReadLimit
}

// ErrStoreUnavailable is returned when the store was never opened, or was closed.
var ErrStoreUnavailable = errors.New("resource: host store unavailable")

// NewStore builds a store rooted at dataDir/host-evidence.
func NewStore(dataDir string, clock func() float64) *Store {
	absolute, err := filepath.Abs(dataDir)
	if err != nil {
		absolute = dataDir
	}
	root := filepath.Join(absolute, "host-evidence")
	return &Store{root: root, path: filepath.Join(root, "host.sqlite3"), clock: clock}
}

// Path is the database file, for tests and for diagnostics that must not guess.
func (s *Store) Path() string { return s.path }

// Open creates or adopts the database.
func (s *Store) Open() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn != nil {
		return nil
	}
	// The application's existing owner-only state root is the boundary; the store
	// refuses to sit anywhere that is not already private.
	if err := checkPath(filepath.Dir(s.root), true); err != nil {
		return err
	}
	if err := os.Mkdir(s.root, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	if err := checkPath(s.root, true); err != nil {
		return err
	}

	fresh := false
	file, err := os.OpenFile(s.path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	switch {
	case err == nil:
		file.Close()
		fresh = true
	case errors.Is(err, os.ErrExist):
	default:
		return err
	}
	if err := checkPath(s.path, false); err != nil {
		return err
	}
	info, err := os.Stat(s.path)
	if err != nil {
		return err
	}
	if info.Size() > MaxStoreBytes {
		return errors.New("resource: host storage oversized")
	}

	// An existing unknown or hot-journal database is inspected READ-ONLY first, so
	// a refusal cannot have recovered or mutated it on the way out.
	dsn := "file:" + filepath.ToSlash(s.path)
	if !fresh {
		dsn += "?mode=ro"
	}
	conn, err := sql.Open("sqlite", dsn)
	if err != nil {
		return err
	}
	conn.SetMaxOpenConns(1)
	closeWith := func(openErr error) error {
		_ = conn.Close()
		return openErr
	}
	if fresh {
		for _, statement := range []string{
			"PRAGMA auto_vacuum=INCREMENTAL", DDL, IndexDDL,
			"PRAGMA user_version=1",
		} {
			if _, err := conn.Exec(statement); err != nil {
				return closeWith(err)
			}
		}
	}
	if err := verifySchema(conn); err != nil {
		return closeWith(err)
	}
	if !fresh {
		// Reopen for writing only after the file has been proved to be ours.
		if err := conn.Close(); err != nil {
			return err
		}
		if err := checkPath(s.path, false); err != nil {
			return err
		}
		conn, err = sql.Open("sqlite", "file:"+filepath.ToSlash(s.path))
		if err != nil {
			return err
		}
		conn.SetMaxOpenConns(1)
	}
	for _, statement := range []string{
		fmt.Sprintf("PRAGMA max_page_count=%d", PageCountLimit),
		"PRAGMA journal_mode=DELETE",
		"PRAGMA synchronous=FULL",
	} {
		if _, err := conn.Exec(statement); err != nil {
			return closeWith(err)
		}
	}
	s.conn = conn
	return nil
}

// verifySchema is the fail-closed wall: the table text, the object set, the page size
// and the page count must all be exactly what this build wrote.
func verifySchema(conn *sql.DB) error {
	version := 0
	if err := conn.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if version != 1 {
		return errors.New("resource: host schema unsupported")
	}
	rows, err := conn.Query("SELECT name,sql FROM sqlite_master WHERE type='table'")
	if err != nil {
		return err
	}
	defer rows.Close()
	var tables []string
	for rows.Next() {
		var name string
		var ddl sql.NullString
		if err := rows.Scan(&name, &ddl); err != nil {
			return err
		}
		tables = append(tables, name+"\x00"+ddl.String)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(tables) != 1 || tables[0] != "samples\x00"+DDL {
		return errors.New("resource: host schema unsupported")
	}
	objects, err := conn.Query("SELECT type,name FROM sqlite_master")
	if err != nil {
		return err
	}
	defer objects.Close()
	seen := map[string]struct{}{}
	for objects.Next() {
		var kind, name string
		if err := objects.Scan(&kind, &name); err != nil {
			return err
		}
		seen[kind+"\x00"+name] = struct{}{}
	}
	if err := objects.Err(); err != nil {
		return err
	}
	if len(seen) != 2 {
		return errors.New("resource: host objects unsupported")
	}
	for _, want := range []string{"table\x00samples", "index\x00sample_time"} {
		if _, ok := seen[want]; !ok {
			return errors.New("resource: host objects unsupported")
		}
	}
	pageSize, pageCount := 0, 0
	if err := conn.QueryRow("PRAGMA page_size").Scan(&pageSize); err != nil {
		return err
	}
	if pageSize != PageSize {
		return errors.New("resource: host page size unsupported")
	}
	if err := conn.QueryRow("PRAGMA page_count").Scan(&pageCount); err != nil {
		return err
	}
	if pageCount > PageCountLimit {
		return errors.New("resource: host storage oversized")
	}
	return nil
}

// Append stores one sample, applying retention first.
//
// Retention runs before the insert so the row cap holds even when the wall clock
// moves backwards: the age cut removes what is too old, and the count cut removes the
// oldest rows beyond the cap, leaving room for this one.
func (s *Store) Append(row Row) error {
	if !Valid(row) {
		return errors.New("resource: invalid host sample")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn == nil {
		return ErrStoreUnavailable
	}
	tx, err := s.conn.Begin()
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	cutoff := s.clock() - RetentionSeconds
	if cutoff < 0 {
		cutoff = 0
	}
	if _, err := tx.Exec("DELETE FROM samples WHERE epoch<?", cutoff); err != nil {
		return err
	}
	if _, err := tx.Exec(
		"DELETE FROM samples WHERE id IN "+
			"(SELECT id FROM samples ORDER BY id DESC LIMIT -1 OFFSET ?)",
		s.capRows()-1); err != nil {
		return err
	}
	values := make([]any, 0, len(Fields))
	for _, field := range Fields {
		values = append(values, columnValue(row, field))
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(Fields)), ",")
	if _, err := tx.Exec("INSERT INTO samples("+strings.Join(Fields, ",")+
		") VALUES("+placeholders+")", values...); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	committed = true
	// Reclaim a bounded slice; a failure here is not a lost sample.
	_, _ = s.conn.Exec("PRAGMA incremental_vacuum(16)")
	return nil
}

// Window reads one bounded window and projects it.
func (s *Store) Window(start, end float64) (Summary, error) {
	if !isNumber(start) || !isNumber(end) || start > end {
		return Summary{}, errors.New("resource: invalid host window")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn == nil {
		return Summary{}, ErrStoreUnavailable
	}
	cutoff := s.clock() - RetentionSeconds
	if cutoff < 0 {
		cutoff = 0
	}
	lower := start
	if cutoff > lower {
		lower = cutoff
	}
	rows, err := s.conn.Query("SELECT "+strings.Join(Fields, ",")+
		" FROM samples WHERE epoch>=? AND epoch<=? ORDER BY epoch,id LIMIT ?",
		lower, end, s.limit()+1)
	if err != nil {
		return Summary{}, err
	}
	defer rows.Close()
	var samples []Row
	total := 0
	for rows.Next() {
		total++
		if total > s.limit() {
			// The extra row exists only to prove truncation; it is not returned.
			continue
		}
		row, err := scanRow(rows)
		if err != nil {
			return Summary{}, err
		}
		if !Valid(row) {
			return Summary{}, errors.New("resource: invalid retained host sample")
		}
		samples = append(samples, row)
	}
	if err := rows.Err(); err != nil {
		return Summary{}, err
	}
	return Summarize(samples, start, end, total > s.limit(), cutoff), nil
}

// Close releases the handle.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn == nil {
		return nil
	}
	err := s.conn.Close()
	s.conn = nil
	return err
}

func scanRow(rows *sql.Rows) (Row, error) {
	var (
		epoch                              float64
		run                                string
		boot, state                        sql.NullString
		pid, restarts, startUS             sql.NullInt64
		cpu, memory, load, disk, fd, conns sql.NullFloat64
	)
	if err := rows.Scan(&epoch, &run, &boot, &state, &pid, &restarts, &startUS,
		&cpu, &memory, &load, &disk, &fd, &conns); err != nil {
		return Row{}, err
	}
	row := Row{Epoch: epoch, Run: run}
	if boot.Valid {
		value := boot.String
		row.Boot = &value
	}
	if state.Valid {
		value := state.String
		row.ServiceState = &value
	}
	for _, item := range []struct {
		value  sql.NullInt64
		target **int64
	}{{pid, &row.PID}, {restarts, &row.Restarts}, {startUS, &row.StartUS}} {
		if item.value.Valid {
			value := item.value.Int64
			*item.target = &value
		}
	}
	for _, item := range []struct {
		value  sql.NullFloat64
		target **float64
	}{{cpu, &row.CPUPercent}, {memory, &row.MemoryPct}, {load, &row.Load1m},
		{disk, &row.DiskPct}, {fd, &row.FDPct}, {conns, &row.ConntrackPct}} {
		if item.value.Valid {
			value := item.value.Float64
			*item.target = &value
		}
	}
	return row, nil
}

func columnValue(row Row, field string) any {
	switch field {
	case "epoch":
		return row.Epoch
	case "run":
		return row.Run
	case "boot":
		return nullableText(row.Boot)
	case "service_state":
		return nullableText(row.ServiceState)
	case "pid":
		return nullableInt(row.PID)
	case "restarts":
		return nullableInt(row.Restarts)
	case "start_us":
		return nullableInt(row.StartUS)
	case "cpu_percent":
		return nullableFloat(row.CPUPercent)
	case "memory_percent":
		return nullableFloat(row.MemoryPct)
	case "load_1m":
		return nullableFloat(row.Load1m)
	case "disk_percent":
		return nullableFloat(row.DiskPct)
	case "fd_percent":
		return nullableFloat(row.FDPct)
	case "conntrack_percent":
		return nullableFloat(row.ConntrackPct)
	}
	return nil
}

func nullableText(value *string) any {
	if value == nil {
		return nil
	}
	return *value
}

func nullableInt(value *int64) any {
	if value == nil {
		return nil
	}
	return *value
}

func nullableFloat(value *float64) any {
	if value == nil {
		return nil
	}
	return *value
}
