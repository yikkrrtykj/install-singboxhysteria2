package resource

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Reader collects one sample from a fixed, enumerated set of local sources.
//
// The list is the security boundary and it is closed: fixed /proc paths, statvfs on
// the state root, and one fixed `systemctl show` argv. There is no configuration
// here, and therefore no way to point the reader at a file, a journal, an
// environment, a command line, a socket or a privileged RPC. A reader that could be
// aimed is a reader that can be aimed at a secret.
type Reader struct {
	// DataDir is the state root whose filesystem the disk column measures.
	DataDir string
	// ProcRoot is the /proc mount; a test points it at a fixture tree.
	ProcRoot string
	// RunCommand is the one fixed argv; a test replaces it.
	RunCommand func(ctx context.Context) (stdout []byte, ok bool)

	mu          sync.Mutex
	previousCPU *CPUSnapshot
}

// NewReader returns a reader over the real /proc and the real systemctl.
func NewReader(dataDir string) *Reader {
	return &Reader{DataDir: dataDir, ProcRoot: "/proc", RunCommand: systemctlShow}
}

// systemctlShow is the only external command this package runs: a fixed unit, a fixed
// property list, a one-second timeout, and no lifecycle verb anywhere in it.
func systemctlShow(ctx context.Context) ([]byte, bool) {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/systemctl", "show",
		"sing-box.service", "--no-pager",
		"--property=ActiveState,MainPID,NRestarts,ExecMainStartTimestampMonotonic")
	out, err := cmd.Output()
	if err != nil {
		return nil, false
	}
	if len(out) > 4096 {
		return nil, false
	}
	return out, true
}

// Sample collects one row. Every source is optional and independent: a source that
// fails leaves its column nil, and the row is still a valid sample.
func (r *Reader) Sample(epoch float64, run string) Row {
	row := Row{Epoch: epoch, Run: run}

	if text, ok := boundedText(filepath.Join(r.ProcRoot, "sys/kernel/random/boot_id"), 64); ok {
		row.Boot = ParseBootID(text)
	}

	if r.RunCommand != nil {
		if out, ok := r.RunCommand(context.Background()); ok {
			if props, parsed := ParseServiceProps(string(out)); parsed {
				state := props.State
				pid, restarts, startUS := props.PID, props.Restarts, props.StartUS
				row.ServiceState = &state
				row.PID = &pid
				row.Restarts = &restarts
				row.StartUS = &startUS
			}
		}
	}

	r.mu.Lock()
	if text, ok := boundedText(filepath.Join(r.ProcRoot, "stat"), MaxTextReadSize); ok {
		if total, idle, parsed := ParseCPUStat(text); parsed {
			row.CPUPercent, r.previousCPU = CPUDelta(r.previousCPU, row.Boot, epoch,
				total, idle)
		} else {
			r.previousCPU = nil
		}
	} else {
		r.previousCPU = nil
	}
	r.mu.Unlock()

	if text, ok := boundedText(filepath.Join(r.ProcRoot, "meminfo"), MaxTextReadSize); ok {
		row.MemoryPct = ParseMeminfo(text)
	}
	if text, ok := boundedText(filepath.Join(r.ProcRoot, "loadavg"), 512); ok {
		row.Load1m = ParseLoadavg(text)
	}
	if percent, err := diskPercentUsed(r.DataDir); err == nil {
		row.DiskPct = percent
	}
	if text, ok := boundedText(filepath.Join(r.ProcRoot, "sys/fs/file-nr"), 512); ok {
		row.FDPct = ParseFileNR(text)
	}
	if count, ok := boundedText(filepath.Join(r.ProcRoot, "sys/net/netfilter/nf_conntrack_count"), 64); ok {
		if maximum, ok := boundedText(filepath.Join(r.ProcRoot, "sys/net/netfilter/nf_conntrack_max"), 64); ok {
			row.ConntrackPct = ParseConntrack(count, maximum)
		}
	}
	return row
}

// boundedText reads a file that must be ASCII and no larger than limit bytes.
//
// The size is bounded BEFORE the content is trusted: /proc files are small, so one
// that is not is not a /proc file, and reading it to the end to find that out is how
// a reader becomes a memory amplifier.
func boundedText(path string, limit int) (string, bool) {
	file, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer file.Close()
	buf := make([]byte, limit+1)
	read, err := file.Read(buf)
	if err != nil && read == 0 {
		return "", false
	}
	if read > limit {
		return "", false
	}
	for _, char := range buf[:read] {
		if char >= 0x80 {
			return "", false
		}
	}
	return string(buf[:read]), true
}

// Collection statuses: the closed vocabulary the evidence plane reports.
const (
	StatusDisabled    = "disabled"
	StatusRecording   = "recording"
	StatusUnavailable = "unavailable"
)

// Sampler drives the sampling loop on one goroutine.
//
// It is an accessory plane, so every failure mode is contained: a store that will not
// open leaves the status at unavailable and starts NO goroutine, a failed cycle marks
// the plane unavailable and the next cycle still runs, and nothing here returns an
// error to a caller. An evidence plane that can take the Monitor down with it is worse
// than no evidence plane.
type Sampler struct {
	Clock  func() float64
	Reader *Reader
	Store  *Store
	Run    string

	mu       sync.Mutex
	status   string
	stop     chan struct{}
	finished chan struct{}
	started  bool
}

// NewSampler builds a sampler with a fresh run token.
func NewSampler(dataDir string, clock func() float64) *Sampler {
	if clock == nil {
		clock = func() float64 { return float64(time.Now().UnixNano()) / 1e9 }
	}
	return &Sampler{
		Clock:  clock,
		Reader: NewReader(dataDir),
		Store:  NewStore(dataDir, clock),
		Run:    newRunToken(),
		status: StatusDisabled,
	}
}

func newRunToken() string {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		// A run token that cannot be generated is still a token: all zeroes is
		// obviously not a real incarnation, and a sampler that refused to start
		// over it would lose the whole plane.
		return strings.Repeat("0", 32)
	}
	return hex.EncodeToString(buf)
}

// Status is the closed collection state.
func (s *Sampler) Status() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status
}

// Start opens the store and spawns the loop; it never blocks and never panics.
func (s *Sampler) Start() {
	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()
	if err := s.Store.Open(); err != nil {
		s.mu.Lock()
		s.status = StatusUnavailable
		s.mu.Unlock()
		_ = s.Store.Close()
		return
	}
	s.mu.Lock()
	s.started = true
	s.status = StatusRecording
	s.stop = make(chan struct{})
	s.finished = make(chan struct{})
	stop, finished := s.stop, s.finished
	s.mu.Unlock()
	go s.loop(stop, finished)
}

// Cycle records one sample.
func (s *Sampler) Cycle() {
	if err := s.Store.Append(s.Reader.Sample(s.Clock(), s.Run)); err != nil {
		s.mu.Lock()
		s.status = StatusUnavailable
		s.mu.Unlock()
		return
	}
	s.mu.Lock()
	s.status = StatusRecording
	s.mu.Unlock()
}

func (s *Sampler) loop(stop <-chan struct{}, finished chan<- struct{}) {
	defer close(finished)
	for {
		s.Cycle()
		timer := time.NewTimer(time.Duration(CadenceSeconds * float64(time.Second)))
		select {
		case <-stop:
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

// Stop ends the loop and closes the store.
func (s *Sampler) Stop() {
	s.mu.Lock()
	started, stop, finished := s.started, s.stop, s.finished
	s.mu.Unlock()
	if started {
		close(stop)
		select {
		case <-finished:
		case <-time.After(3 * time.Second):
			// Do not close a store an in-flight writer still owns; the goroutine is
			// isolated and will exit on its own.
			return
		}
	}
	s.mu.Lock()
	s.started = false
	s.mu.Unlock()
	if err := s.Store.Close(); err != nil {
		s.mu.Lock()
		s.status = StatusUnavailable
		s.mu.Unlock()
		return
	}
	s.mu.Lock()
	s.status = StatusDisabled
	s.mu.Unlock()
}

// Evidence projects one window for an incident.
//
// A failed read is reported as an UNAVAILABLE window rather than an error: the caller
// is building an incident report, and "the evidence plane could not answer" is a fact
// about the report, not a reason to abandon it.
func (s *Sampler) Evidence(incidentID string, start, end float64) IncidentEvidence {
	summary, err := s.Store.Window(start, end)
	if err != nil {
		cutoff := s.Clock() - RetentionSeconds
		if cutoff < 0 {
			cutoff = 0
		}
		summary = Summarize(nil, start, end, false, cutoff)
		// A plane that could not read says so, and keeps the three-valued
		// availability it would have had: "unavailable" is a fourth word the
		// vocabulary does not have, so the field carries the refusal instead.
		summary.Availability = "unavailable"
	}
	return IncidentEvidence{Summary: summary, IncidentID: incidentID,
		CollectionStatus: s.Status()}
}
