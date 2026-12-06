// Package resource ports the bounded server-local evidence plane
// (monitor-v2/web/host_evidence.py, issue #33).
//
// It answers one question -- "what was this machine doing during the incident
// window" -- from a deliberately narrow set of sources: fixed /proc paths,
// statvfs on the state root, and one fixed `systemctl show` argv. No config, no
// journal, no environment, no command line, no network, no privileged RPC. The
// reader cannot be pointed anywhere, which is the property that makes it safe to run
// on a production host.
//
// The plane is ISOLATED on purpose: its own SQLite database, its own schema, its own
// failure mode. A broken evidence plane reports `unavailable` and nothing else -- it
// never escapes into the Monitor, never blocks a request, and never touches the
// history database or its rollback path.
//
// Nothing here is wired into the running service in G2-A.
package resource

// Cadence and bounds, frozen.
const (
	// CadenceSeconds is the sample beat: 10 s, six rows a minute.
	//
	// These four are untyped INTEGER constants, matching the oracle exactly:
	// `CADENCE = 10`, `RETENTION = 7 * 86400`, `MAX_ROWS = RETENTION // CADENCE`,
	// `MAX_GAP = 25`. Writing 10.0 here would make MaxRows a float and quietly turn
	// the row cap into 60480.0 -- the same number, but no longer usable as a LIMIT
	// count without a conversion at every call site.
	CadenceSeconds = 10
	// RetentionSeconds is how long a sample is kept: seven days.
	RetentionSeconds = 7 * 86400
	// MaxRows is the retention window in samples, which is also the row cap.
	MaxRows = RetentionSeconds / CadenceSeconds
	// ReadLimit bounds one window read.
	ReadLimit = 1024
	// MaxGapSeconds is the largest gap that still counts as consecutive: a
	// 25 s hole at a 10 s beat is one missing beat, not a new episode.
	MaxGapSeconds = 25
	// MaxStoreBytes bounds the database file, and pageCountLimit is the same
	// bound expressed in 4 KiB pages.
	MaxStoreBytes   = 16 * 1024 * 1024
	PageSize        = 4096
	PageCountLimit  = MaxStoreBytes / PageSize
	MaxTextReadSize = 16384
)

// ServiceStates is the closed systemd state vocabulary.
var ServiceStates = []string{
	"active", "inactive", "failed", "activating", "deactivating", "reloading",
	"maintenance", "refreshing",
}

// Resources are the six measured resource keys, in the order the summary carries
// them.
var Resources = []string{
	"cpu_percent", "memory_percent", "load_1m", "disk_percent", "fd_percent",
	"conntrack_percent",
}

// Fields are the row's columns, in the order the schema declares them.
var Fields = []string{
	"epoch", "run", "boot", "service_state", "pid", "restarts", "start_us",
	"cpu_percent", "memory_percent", "load_1m", "disk_percent", "fd_percent",
	"conntrack_percent",
}

// DDL is the v1 schema, character for character. It is written once and never
// migrated: the store refuses any database that does not match it exactly, which is
// how an unknown or future schema fails closed instead of being read as if it were
// v1.
const DDL = `CREATE TABLE samples (
 id INTEGER PRIMARY KEY, epoch REAL NOT NULL CHECK(epoch>=0),
 run TEXT NOT NULL, boot TEXT, service_state TEXT,
 pid INTEGER, restarts INTEGER, start_us INTEGER,
 cpu_percent REAL, memory_percent REAL, load_1m REAL,
 disk_percent REAL, fd_percent REAL, conntrack_percent REAL)`

// IndexDDL is the only index. Its name and text are part of the schema check.
const IndexDDL = `CREATE INDEX sample_time ON samples(epoch)`

// Row is one sample.
//
// Every nullable column is a pointer, because "not measured" and "measured zero" are
// different facts: a CPU percentage of 0 is an idle machine, and a nil CPU
// percentage is a machine whose /proc read failed.
type Row struct {
	Epoch        float64
	Run          string
	Boot         *string
	ServiceState *string
	PID          *int64
	Restarts     *int64
	StartUS      *int64
	CPUPercent   *float64
	MemoryPct    *float64
	Load1m       *float64
	DiskPct      *float64
	FDPct        *float64
	ConntrackPct *float64
}
