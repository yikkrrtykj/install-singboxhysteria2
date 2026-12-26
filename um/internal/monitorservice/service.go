package monitorservice

// The VPS-local Monitor's process ordering.
//
// This package is the Go counterpart of `monitor-v2/webapp.py::cmd_serve` -- the
// part that decides WHAT starts, in WHAT order, and what happens when one of
// those starts fails. It is deliberately separate from the components it wires:
// `monitorcore` owns behaviour, this owns sequencing, and the only way to keep
// "the publisher never waits for a consumer" true across a process lifetime is to
// have one place that knows the dependency order.
//
// The oracle's order, and why each step sits where it does:
//
//	1. validate the listen/auth gates   -- before any component exists, so a
//	                                       misconfigured remote listener costs
//	                                       nothing and leaves no thread behind
//	2. prepare the traffic export       -- fail closed; its destination is
//	                                       validated BEFORE the collector runs,
//	                                       and a leftover file from a previous
//	                                       process is removed before serving
//	3. open the history store           -- never fatal: a refused path leaves
//	                                       history degraded while everything else
//	                                       still serves
//	4. build the broker over the        -- the collector is not started yet
//	   collector
//	5. start the export writer          -- BEFORE the publisher, so no first
//	                                       publication is dropped on startup
//	6. start the broker                 -- consumer + publisher goroutines
//	7. start the probe scheduler        -- its own goroutine; DARK unless armed
//	8. start the incident scanner       -- its own goroutine
//	9. start host evidence              -- its own store and goroutine
//
// Shutdown is the exact reverse, with two ordering constraints that are not
// symmetric and therefore worth stating: the scanner stops BEFORE the history
// store closes (an in-flight scan reads the runtime-state row, and a missing row
// is a fail-closed error, never a silent recreation), and the export writer stops
// AFTER the publisher (so it cannot be asked to write a projection nobody will
// send).
//
// Failure policy, from the oracle: a component that cannot start degrades only
// its own plane. The exceptions are the ones the oracle makes fatal -- an invalid
// listen configuration, unsafe TLS material, and an export configuration that
// cannot be honoured -- because those would otherwise serve with a safety
// property silently absent. When a fatal failure happens after earlier
// components started, everything already started is torn down in reverse order
// before the error is returned: a half-started process that exits without
// cleanup leaves a socket bound, a SQLite file open and an export file on disk.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/broker"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/collector"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/e3broker"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/e3rpc"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/export"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/history"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/incidentruntime"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/monitorauth"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/probe"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/remoteprobe/ingest"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/resource"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/tracker"
)

// Defaults that the oracle also hard-codes. They are exported so the entry point's
// flag defaults and the tests agree with the runtime by construction.
const (
	DefaultDataDir = "/var/lib/singbox-monitor"
	DefaultPort    = 9191
	DefaultURL     = "http://127.0.0.1:9091"

	// DefaultPollSeconds is the dashboard snapshot cadence.
	DefaultPollSeconds = 1.0
	// DefaultIntervalSeconds is the stream UPDATE pacing.
	DefaultIntervalSeconds = 2.0
	// DefaultClosedTTLSeconds is the closed-connection retention.
	DefaultClosedTTLSeconds = 600.0
	// DefaultSessionTTLSeconds is the admin session lifetime.
	DefaultSessionTTLSeconds = 8 * 3600.0
)

// Config is everything the runtime needs to start. It carries no defaults: the
// entry point resolves them, so a caller that constructs a Config directly
// (a test, a future supervisor) cannot get a different runtime than the shipped
// one by relying on zero values.
type Config struct {
	// Singular inputs.
	DataDir       string
	ListenAddress string
	Port          int
	APIURL        string
	Secret        string

	// Cadences.
	PollSeconds     float64
	IntervalSeconds float64
	ClosedTTL       float64
	SessionTTL      float64

	// Optional planes. Each empty value means "this plane is absent", which is a
	// different state from "configured but failing" and must stay one.
	HealthFile         string
	TrafficExportFile  string
	TrafficExportSpecs []string
	JournalExchangeDir string
	ProbeTargetFile    string

	// ManagementSocket is the sbox-cm AF_UNIX socket. Empty means the privileged
	// plane is not wired in this build, and every management read answers 503.
	ManagementSocket string

	// P6ArtifactDir / P6DistributionRoot / P6QualityRoot are the root-published
	// read authorities for the P6 delivery plane. Empty means the plane is not
	// installed on this host and its routes refuse with the closed P6 code.
	P6ArtifactDir      string
	P6DistributionRoot string
	P6QualityRoot      string

	// RemoteMode is true when the listener is not loopback. It is resolved by the
	// caller because it decides which startup gates apply.
	RemoteMode bool

	// MonitorVersion is recorded in the history database's meta so a later
	// reader can tell which build wrote a row.
	MonitorVersion string

	// Clock is injectable for tests; nil means wall clock.
	Clock func() float64
}

// Components is the started runtime. Every field is safe to read; the ones that
// serve requests are the same objects the HTTP layer will be handed.
type Components struct {
	// p6Slot is the single sensitive-delivery slot (the oracle bundle_slots):
	// one bundle/windows/quality response at a time, refused as 429 bundle_busy.
	p6Slot  atomic.Bool
	Config  Config
	History *history.Store
	Broker  *broker.Broker
	Probes  *probe.Scheduler
	// Auth is the credential and session store. It is always present: a monitor
	// without auth.json still answers "authentication not configured", and a nil
	// store would make every session route indistinguishable from a bad password.
	Auth *monitorauth.Store
	// Remote is the machine-ingest plane. It is always constructed and reports
	// DARK through Configured() when no registry config exists.
	Remote *ingest.Ingest
	// Management is the privileged plane's read broker. nil means the adapter is
	// not wired, which is a 503 rather than a fabricated empty document.
	Management *e3broker.Broker
	// Recovery is the recovery flow's rate state, held here so it outlives a
	// rebuilt surface.
	Recovery *RecoveryState
	// Incidents is the classifier's only runtime consumer. It is non-nil whenever
	// the history store exists, because its dark state is a STATUS (enabled false)
	// rather than an absence -- the web layer reports it either way.
	Incidents *incidentruntime.Scanner
	Host      *resource.Sampler
	Export    *export.Writer
	RunID     string

	closeOnce sync.Once
}

// StartReport records what actually started, so the caller can log an honest
// summary instead of a list of intentions.
type StartReport struct {
	RunID             string
	HistoryEnabled    bool
	HistoryCode       string
	ProbesEnabled     bool
	ProbeStartup      string
	IncidentsEnabled  bool
	ExecuteExport     bool
	ExportInbounds    int
	JournalConfigured bool
}

// Start brings the runtime up in the oracle's order.
//
// A returned error means the process must NOT serve: either a fatal gate refused
// (listen/auth/export configuration) or a component that has no degraded mode
// failed. In both cases everything already started has been stopped and released
// before the error reaches the caller.
func Start(ctx context.Context, cfg Config) (*Components, StartReport, error) {
	if ctx == nil {
		return nil, StartReport{}, errors.New("monitorservice: Start requires a context")
	}
	// Step -1: the private state directory. Best effort and not fatal, matching
	// monitor-v2's ensure_data_dir(): the host-evidence store (and the history
	// directory check) require an owner-only 0700 data root, and Python has always
	// created/narrowed it at startup. See datadir.go.
	ensureDataDir(cfg.DataDir)
	clock := cfg.Clock
	if clock == nil {
		clock = wallClock
	}
	runID, err := newRunID()
	if err != nil {
		return nil, StartReport{}, fmt.Errorf("monitorservice: run id: %w", err)
	}

	components := &Components{Config: cfg, RunID: runID}
	report := StartReport{RunID: runID}

	// Step 0: credentials and sessions.
	//
	// This is FIRST because it is the plane the listener's policy is built on: a
	// failed load here must refuse the start rather than hand back a runtime that
	// will answer 503 to every login. The clock is the configurable one, so a test
	// that moves time moves the session deadlines with it.
	auth, err := monitorauth.Open(cfg.DataDir, monitorauth.Options{
		Clock:      wallClockFromFloat(clock),
		SessionTTL: secondsToDuration(cfg.SessionTTL),
	})
	if err != nil {
		return nil, report, err
	}
	components.Auth = auth
	components.Recovery = NewRecoveryState(wallClockFromFloat(clock))

	// Step 0b: the privileged plane's READ broker. A missing socket is not fatal:
	// the helper is a separate process, and the oracle treats its absence as a
	// degraded plane whose reads answer 503. Wiring it here is what makes the two
	// management GETs real rather than empty documents.
	if cfg.ManagementSocket != "" {
		components.Management = e3broker.New(
			e3rpc.NewClient(cfg.ManagementSocket), e3broker.Options{})
	}

	// Step 1: the optional export plane, validated and prepared BEFORE anything
	// else exists. A refused destination is fatal here precisely because the
	// alternative -- serving with the feature silently off -- is the failure mode
	// the oracle's fail-closed rule exists to prevent.
	if cfg.TrafficExportFile != "" {
		specs, err := export.ParseInboundSpecs(cfg.TrafficExportSpecs)
		if err != nil {
			return nil, report, err
		}
		writer, err := export.NewWriter(export.WriterOptions{
			Path:     cfg.TrafficExportFile,
			Inbounds: specs,
		})
		if err != nil {
			return nil, report, err
		}
		// Prepare removes a leftover file from a previous process and re-validates
		// the path; it must run before the monitor serves.
		if err := writer.Prepare(); err != nil {
			return nil, report, err
		}
		components.Export = writer
		report.ExecuteExport = true
		report.ExportInbounds = len(specs)
	} else if len(cfg.TrafficExportSpecs) > 0 {
		// An allow-list with no destination is a configuration mistake: it looks
		// like the export is enabled and it is not.
		return nil, report, errors.New(
			"monitorservice: traffic export inbounds require a traffic export file")
	}

	// Step 2: the history store. A refusal is NOT fatal -- it returns a usable
	// Store whose Health() carries the sanitized code, and every other plane
	// keeps working. That is the oracle's rule and it is the right one: a
	// diagnostics database is not a prerequisite for serving a dashboard.
	// Reuse the Python deployment database across upgrade and rollback.
	store, err := history.Open(history.Options{
		Dir:                filepath.Join(cfg.DataDir, "diagnostics"),
		RunID:              runID,
		MonitorVersion:     cfg.MonitorVersion,
		Clock:              clock,
		JournalExchangeDir: cfg.JournalExchangeDir,
	})
	if err != nil {
		// Deliberately not returned: the components below are still valid, and the
		// health surface reports the code. Logged by the caller via the report.
		_ = err
	}
	components.History = store
	health := store.Health()
	report.HistoryEnabled = health.Enabled && !health.Degraded
	report.HistoryCode = health.LastErrorCode
	report.JournalConfigured = cfg.JournalExchangeDir != ""

	// Step 3: the collector. A bad URL or cadence IS fatal -- there is no
	// degraded collector, because a collector that cannot be built cannot be
	// retried into existence.
	consumer, err := collector.New(collector.Config{
		URL:       cfg.APIURL,
		Interval:  cfg.IntervalSeconds,
		Secret:    cfg.Secret,
		ClosedTTL: cfg.ClosedTTL,
	})
	if err != nil {
		components.closeStarted()
		return nil, report, err
	}

	// Step 4: the broker, which owns the collector goroutines. It is built but not
	// started, so the export writer can start first.
	brokerOptions := broker.Options{
		Poll:       seconds(cfg.PollSeconds),
		Clock:      clock,
		HealthFile: cfg.HealthFile,
		OnPublish:  store.OnPublish,
	}
	if components.Export != nil {
		// The broker's exporter contract is fire-and-forget; the writer's Submit
		// returns whether the projection was queued. The bool is not actionable at
		// the broker (a busy writer means the previous document is still newer than
		// nothing), so the adapter drops it rather than making the broker's
		// signature carry a value no caller can use.
		brokerOptions.TrafficExport = trafficExporter{writer: components.Export}
	}
	components.Broker = broker.New(consumer, brokerOptions)

	// Step 5: the export writer starts BEFORE the publisher, so no first
	// publication is dropped on startup.
	if components.Export != nil {
		if _, err := components.Export.Start(); err != nil {
			components.closeStarted()
			return nil, report, err
		}
	}

	// Step 6: the broker (consumer + publisher).
	if !components.Broker.Start(ctx) {
		components.closeStarted()
		return nil, report, errors.New("monitorservice: broker refused to start")
	}

	// Step 7: the probe scheduler. DARK unless the opt-in target file exists; a
	// dark scheduler starts no goroutine at all.
	// StartupDelay is passed explicitly: NewScheduler replaces its StartupDelaySeconds
	// default with ANY non-negative option value, so omitting the field (zero value)
	// silently made the first cycle fire almost immediately after a restart instead of
	// the intended 5 s pause. Found by the B3 switch rehearsal on the installed unit.
	components.Probes = probe.NewScheduler(probe.SchedulerOptions{
		TargetFile:   cfg.ProbeTargetFile,
		Store:        store,
		Clock:        clock,
		StartupDelay: probe.StartupDelaySeconds,
	})
	components.Probes.Start()
	probeStatus := components.Probes.Status()
	report.ProbesEnabled = probeStatus.Enabled
	report.ProbeStartup = probeStatus.StartupError

	// Step 8: the incident scanner, on its own goroutine. It is the classifier's
	// ONLY runtime consumer, and it is DARK -- no goroutine, zero cycles, enabled
	// false -- whenever the store refused to open, because its activation and its
	// first continuity mark are store writes. A refused activation is not fatal:
	// the rest of the runtime serves, and the status endpoint reports the dark
	// plane instead of a process that failed to start.
	components.Incidents = incidentruntime.New(incidentruntime.Options{
		History:         store,
		Clock:           clock,
		ReaderHeartbeat: journalHeartbeat(store, clock, cfg.JournalExchangeDir),
	})
	if components.Incidents.Start() {
		report.IncidentsEnabled = true
	}

	// Step 9: host evidence, on its own store and goroutine. It reports
	// disabled/recording/unavailable and never fails the process.
	components.Host = resource.NewSampler(cfg.DataDir, clock)
	components.Host.Start()

	// Step 10: the OPTIONAL machine-ingest plane. It is built LAST so no earlier
	// fatal validation can leave its store open: it loads the operator's registry
	// from fixed system paths and stays DARK when that config is absent. A failure
	// here degrades only this plane.
	components.Remote = ingest.New(cfg.DataDir, ingest.Options{Clock: clock})

	return components, report, nil
}

// RegisterStreamDrain makes http.Server.Shutdown able to FINISH while dashboard
// SSE streams are open.
//
// Go's Shutdown waits for active handlers but does not cancel their request
// contexts, and the stream handler deliberately exits only when its client
// leaves or when the broker closes the subscription. Without this hook, an open
// dashboard tab holds the drain for the whole 15s budget and the process then
// reports a clean exit for a teardown it did not complete. Stopping the broker
// is the one action that unblocks every stream; the later Components.Stop is
// idempotent and remains the single owner of the rest of the ordering.
func RegisterStreamDrain(server *http.Server, components *Components) {
	if server == nil || components == nil || components.Broker == nil {
		return
	}
	server.RegisterOnShutdown(func() { components.Broker.Stop() })
}

// acquireP6Slot takes the one sensitive-delivery slot without blocking.
func (c *Components) acquireP6Slot() bool { return c.p6Slot.CompareAndSwap(false, true) }

// releaseP6Slot returns the slot; every acquisition must defer this.
func (c *Components) releaseP6Slot() { c.p6Slot.Store(false) }

// journalHeartbeat projects the journal reader's availability for the scanner.
//
// A nil function is the honest answer when no exchange directory is configured:
// the scanner then treats the reader as unseen, which is NOT freshness, and clears
// continuity rather than borrowing a stamp from a process that could actually
// read the journal. Returning a token unconditionally would let a configured-away
// reader certify journal negatives it never witnessed.
//
// The status is recomputed per call rather than cached: the scanner asks once per
// cycle, and a cached token would keep reporting "fresh" after the heartbeat file
// went stale -- exactly the transition this projection exists to notice.
func journalHeartbeat(store *history.Store, clock func() float64,
	exchangeDir string) func() *string {

	if store == nil || exchangeDir == "" {
		return nil
	}
	return func() *string {
		status := store.JournalStatus(exchangeDir, clock).Reader.Status
		return &status
	}
}

// Stop tears the runtime down in reverse start order.
//
// Idempotent and bounded: every stop call has its own timeout, and the whole
// sequence has an outside bound, so a wedged plane cannot hold shutdown open. The
// process is expected to exit afterwards either way -- a shutdown that hangs is
// worse than one that abandons a broken goroutine, because the supervisor will
// kill it anyway and the operator loses the log.
func (c *Components) Stop() {
	if c == nil {
		return
	}
	c.closeOnce.Do(func() {
		// Host evidence first: it is the outermost, independent plane and
		// nothing below depends on it.
		if c.Host != nil {
			c.Host.Stop()
		}
		// The probe scheduler writes probe rows through the history store, so it
		// must be down before the store closes -- the same rule the scanner has:
		// a write against a closed store is a fail-closed error, not a retry.
		if c.Probes != nil {
			c.Probes.Stop(0)
		}
		// The scanner also reads and writes the store (the runtime-state row, the
		// window rows, the evidence bundle). It stops BEFORE the store closes for
		// the same reason, and BEFORE the broker so an in-flight cycle cannot be
		// waiting on a publication that is already shutting down.
		if c.Incidents != nil {
			c.Incidents.Stop()
		}
		// The broker next: it is the only thing that submits to the export writer
		// and calls OnPublish, so both must still be alive while it stops.
		if c.Broker != nil {
			c.Broker.Stop()
		}
		// The export writer AFTER the publisher, so it is never asked to write a
		// projection nobody will send.
		if c.Export != nil {
			c.Export.Stop(2 * time.Second)
		}
		// The machine-ingest plane: its own store and registry authority, independent
		// of everything above.
		if c.Remote != nil {
			c.Remote.Close()
		}
		// The store last.
		if c.History != nil {
			c.History.Close()
		}
	})
}

// closeStarted releases whatever Start managed to launch before it failed.
//
// It is the same sequence as Stop and shares its bound, which matters more than it
// looks: the common failure is "the broker started and the probe plane did not",
// and leaking the broker's two goroutines plus a bound socket on the way out of a
// failed start is exactly the half-started process this function exists to
// prevent.
func (c *Components) closeStarted() {
	c.Stop()
}

// Ready reports whether the runtime can serve a request.
//
// It is narrower than Health on purpose. Ready means "the pieces that a request
// touches are up": the store is open enough to answer, and the broker has
// published at least once. A stale collector is NOT a readiness failure -- the
// dashboard's whole purpose is to show that state.
func (c *Components) Ready() bool {
	if c == nil || c.Broker == nil {
		return false
	}
	if !c.Broker.Running() {
		return false
	}
	if c.History != nil && !c.History.Health().Enabled {
		return false
	}
	return c.Broker.Snapshot() != nil
}

// Health is the composed runtime health, as a caller (a supervisor, a status
// endpoint) sees it. The fields are deliberately coarse: an operator needs to know
// WHICH plane is down, not a merged boolean.
type Health struct {
	Ready          bool
	BrokerHealthy  bool
	ConsumerAlive  bool
	PublisherALive bool
	HistoryEnabled bool
	HistoryCode    string
	ProbeEnabled   bool
	ProbeRunning   bool
	// IncidentsEnabled / IncidentsRunning / IncidentsPhase report the scanner's own
	// closed vocabulary. They are separate fields rather than one bool because a
	// DARK scanner and a RUNNING one that is warming up are different operator
	// facts, and a supervisor that could only see "false" would page for both.
	IncidentsEnabled bool
	IncidentsRunning bool
	IncidentsPhase   string
	HostStatus       string
	ExportRunning    bool
}

// HealthSnapshot reads every plane once.
func (c *Components) HealthSnapshot() Health {
	out := Health{}
	if c == nil {
		return out
	}
	if c.Broker != nil {
		out.BrokerHealthy = c.Broker.Healthy()
		out.ConsumerAlive = c.Broker.ConsumerAlive()
		out.PublisherALive = c.Broker.PublisherAlive()
	}
	if c.History != nil {
		health := c.History.Health()
		out.HistoryEnabled = health.Enabled
		out.HistoryCode = health.LastErrorCode
	}
	if c.Probes != nil {
		status := c.Probes.Status()
		out.ProbeEnabled = status.Enabled
		out.ProbeRunning = status.Running
	}
	if c.Incidents != nil {
		status := c.Incidents.Status()
		out.IncidentsEnabled = status.Enabled
		out.IncidentsRunning = status.Running
		out.IncidentsPhase = status.Phase
	}
	if c.Host != nil {
		out.HostStatus = c.Host.Status()
	}
	if c.Export != nil {
		out.ExportRunning = c.Export.Running()
	}
	out.Ready = c.Ready()
	return out
}

// Config accessors used by the entry point and by tests.

// PollInterval is the broker publication cadence as a Duration.
func (c Config) PollInterval() time.Duration { return seconds(c.PollSeconds) }

func seconds(value float64) time.Duration {
	return time.Duration(value * float64(time.Second))
}

func wallClock() float64 { return float64(time.Now().UnixNano()) / 1e9 }

// wallClockFromFloat adapts the injectable epoch-seconds clock to the time.Time clock
// the auth store needs. It is the SAME clock, not a second one: a test that freezes
// time for the history store must freeze the session deadlines with it.
func wallClockFromFloat(clock func() float64) func() time.Time {
	return func() time.Time {
		seconds := clock()
		whole := int64(seconds)
		return time.Unix(whole, int64((seconds-float64(whole))*1e9))
	}
}

// secondsToDuration converts a configured seconds value, treating zero as "default"
// rather than as an instantly-expiring session.
func secondsToDuration(seconds float64) time.Duration {
	if seconds <= 0 {
		return 0
	}
	return time.Duration(seconds * float64(time.Second))
}

// trafficExporter adapts export.Writer to the broker's fire-and-forget contract.
type trafficExporter struct{ writer *export.Writer }

func (t trafficExporter) Inbounds() []tracker.InboundSpec { return t.writer.Inbounds() }

func (t trafficExporter) Submit(projection tracker.ExportProjection) {
	t.writer.Submit(projection)
}
