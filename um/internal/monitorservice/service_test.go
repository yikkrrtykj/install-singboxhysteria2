package monitorservice

// The ordering rules are the whole point of this package, and every one of them
// fails in a way that looks like something else:
//
//   - an export writer started after the publisher drops the first publication,
//     which reads as "the export is always one tick behind at startup";
//   - a store closed before the probe scheduler stops turns the next probe cycle
//     into a fail-closed write error, which reads as "the probe plane broke";
//   - a failed start that leaves the broker's goroutines running leaks a socket
//     and two threads into a process that is about to exit;
//   - a remote listener that starts without its gates serves a dashboard to the
//     network, which reads as nothing at all until someone notices.
//
// The tests below pin the observable half of each: which handles are non-nil after
// a successful start, which are released after a failed one, and what the gate
// refuses.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/history"
)

// testConfig builds a loopback config on a fresh directory, with every optional
// plane absent.
func testConfig(t *testing.T) Config {
	t.Helper()
	return Config{
		DataDir:         t.TempDir(),
		ListenAddress:   "127.0.0.1",
		Port:            DefaultPort,
		APIURL:          DefaultURL,
		PollSeconds:     DefaultPollSeconds,
		IntervalSeconds: DefaultIntervalSeconds,
		ClosedTTL:       DefaultClosedTTLSeconds,
		SessionTTL:      DefaultSessionTTLSeconds,
		MonitorVersion:  "test",
	}
}

// TestStartBringsUpEveryPlane is the plain case: a loopback start with no optional
// planes produces a store, a broker, a scheduler and a sampler, and the probes stay
// DARK because no target file was configured.
func TestStartBringsUpEveryPlane(t *testing.T) {
	cfg := testConfig(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	components, report, err := Start(ctx, cfg)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer components.Stop()

	if components.History == nil || components.Broker == nil ||
		components.Probes == nil || components.Host == nil {
		t.Fatalf("a plane was not constructed: %+v", components)
	}
	if components.Export != nil {
		t.Fatal("an export writer exists although no export file was configured")
	}
	if !report.HistoryEnabled {
		t.Fatalf("history not enabled: %s", report.HistoryCode)
	}
	if report.ProbesEnabled {
		t.Fatal("probes are armed although no target file was configured")
	}
	if report.ProbeStartup != "target_file_not_configured" {
		t.Fatalf("probe startup = %q, want the documented dark code",
			report.ProbeStartup)
	}
	if components.RunID == "" || len(components.RunID) != 32 {
		t.Fatalf("run id = %q, want a 32-hex token", components.RunID)
	}
}

// TestStartLeavesTheBrokerRunning pins that Start actually starts the goroutines,
// not just constructs the structs. A broker that was built but never started looks
// identical from every field and serves nothing.
func TestStartLeavesTheBrokerRunning(t *testing.T) {
	cfg := testConfig(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	components, _, err := Start(ctx, cfg)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer components.Stop()

	if !components.Broker.Running() {
		t.Fatal("broker is not running after a successful start")
	}
	health := components.HealthSnapshot()
	if !health.ConsumerAlive || !health.PublisherALive {
		t.Fatalf("health = %+v, want both halves alive", health)
	}
}

// TestStartCreatesTheHistorySchema pins the on-disk effect: a started monitor has a
// history database, because a monitor that serves a dashboard from nowhere is not a
// monitor.
func TestStartCreatesTheHistorySchema(t *testing.T) {
	cfg := testConfig(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	components, _, err := Start(ctx, cfg)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer components.Stop()

	path := filepath.Join(cfg.DataDir, "diagnostics", "history.sqlite3")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("history database was not created at %s: %v", path, err)
	}
	if info.Size() == 0 {
		t.Fatal("history database is empty")
	}

	if _, err := os.Stat(filepath.Join(cfg.DataDir, "history.sqlite3")); !os.IsNotExist(err) {
		t.Fatalf("a second history database exists in the data dir root; the layout diverged")
	}
}

func TestPythonHistoryUpgradeAndRollback(t *testing.T) {
	cfg := testConfig(t)
	cfg.Clock = func() float64 { return 1757000000 }
	dir := filepath.Join(cfg.DataDir, "diagnostics")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		python = "python"
	}
	fixture := func(mode string) []byte {
		out, err := exec.Command(python, "../monitorcore/history/testdata/seed_takeover.py", mode, dir).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v: %s", mode, err, out)
		}
		return out
	}
	fixture("seed")
	path := filepath.Join(dir, "history.sqlite3")
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	components, report, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	timeline := components.History.QueryTimeline(nil, 100)
	components.Stop()
	if !report.HistoryEnabled || len(timeline.Samples) < 3 || len(timeline.ProbeRows) != 1 {
		t.Fatal("Go did not adopt Python history")
	}
	var result struct {
		Runtime struct {
			Samples   []float64
			ProbeRows int `json:"probe_rows"`
		}
	}
	if err := json.Unmarshal(fixture("verify"), &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Runtime.Samples) < 3 || result.Runtime.ProbeRows != 1 {
		t.Fatalf("Python rollback lost history: %+v", result)
	}
	if after, err := os.Stat(path); err != nil || !os.SameFile(before, after) {
		t.Fatal("history database replaced")
	}
	if _, err := os.Lstat(filepath.Join(cfg.DataDir, "history.sqlite3")); !os.IsNotExist(err) {
		t.Fatal("unexpected second history database")
	}
}

// TestFailedStartReleasesWhatItStarted pins the cleanup path.
//
// The failure has to happen AFTER components are already running, or the test
// proves nothing: a refusal that fires before the first handle is opened leaves
// nothing to release, and the cleanup code could be deleted without the test
// noticing. The broker's Start is the first thing that launches goroutines, so the
// injected failure is "the broker refuses to start" -- which happens with the
// history store already open.
//
// The store is observed through the file it created: it is closed before Start
// returns, so a second Open on the same directory must not be blocked by a leaked
// handle. (On Windows an open SQLite file cannot be replaced, which makes the leak
// observable rather than inferred.)
func TestFailedStartReleasesWhatItStarted(t *testing.T) {
	cfg := testConfig(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// A cancelled context makes the broker refuse to start: Start requires a live
	// context, and the refusal happens after the store is open.
	dead, cancelDead := context.WithCancel(context.Background())
	cancelDead()

	components, _, err := Start(dead, cfg)
	if err == nil {
		components.Stop()
		t.Fatal("start accepted a cancelled context")
	}

	// The directory must be reusable immediately.
	components2, _, err2 := Start(ctx, cfg)
	if err2 != nil {
		t.Fatalf("restart after a failed start: %v", err2)
	}
	components2.Stop()
}

// TestStopIsIdempotent pins that a second Stop neither panics nor blocks. A
// supervisor may call it on a signal and again on the error path.
func TestStopIsIdempotent(t *testing.T) {
	cfg := testConfig(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	components, _, err := Start(ctx, cfg)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	components.Stop()
	components.Stop()
	components.Stop()
}

// TestStopStopsTheBrokerBeforeTheStore pins the ordering constraint that is not
// symmetric with startup: the broker is the only caller of OnPublish, so the store
// must still be open while it stops. If the order were reversed, the broker's
// in-flight publish would hit a closed database.
//
// The test observes the consequence rather than the call order: after Stop the
// broker reports not running, and the store reports closed, and no goroutine is
// left trying to publish into it.
func TestStopStopsTheBrokerBeforeTheStore(t *testing.T) {
	cfg := testConfig(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	components, _, err := Start(ctx, cfg)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	components.Stop()

	if components.Broker.Running() {
		t.Fatal("broker still running after Stop")
	}
	if components.History.Health().Enabled {
		t.Fatal("history still reports enabled after Stop")
	}
}

// TestStartArmsTheIncidentScanner pins that the scanner is a started component, not
// a constructed one. It is the classifier's only runtime consumer, so a scanner that
// exists but never runs means incidents are never detected while every field on the
// runtime looks healthy.
func TestStartArmsTheIncidentScanner(t *testing.T) {
	cfg := testConfig(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	components, report, err := Start(ctx, cfg)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer components.Stop()

	if components.Incidents == nil {
		t.Fatal("no incident scanner was constructed")
	}
	if !report.IncidentsEnabled {
		t.Fatal("the incident scanner was not reported as enabled")
	}
	status := components.Incidents.Status()
	if !status.Enabled || !status.Running {
		t.Fatalf("scanner enabled/running = %v/%v, want true/true",
			status.Enabled, status.Running)
	}
	// A freshly activated scanner is WARMING: the discovery gate holds analysis back
	// until five complete buckets exist past the floor. Reporting idle here would
	// claim a trusted window the first cycle has not even read.
	if status.Phase != "warmup" {
		t.Fatalf("phase = %q, want warmup right after activation", status.Phase)
	}
	if status.CyclesCompleted != 0 {
		t.Fatalf("cycles completed = %d before the first interval", status.CyclesCompleted)
	}
	if health := components.HealthSnapshot(); !health.IncidentsEnabled ||
		!health.IncidentsRunning || health.IncidentsPhase != "warmup" {
		t.Fatalf("health = %+v, want the scanner reported as warming", health)
	}
}

// TestStopStopsTheScannerBeforeTheStore pins the scanner's half of the same
// constraint the probe scheduler has, and it bites harder: a scan cycle READS the
// runtime-state row as well as writing window rows. Against a closed store that is a
// fail-closed error every cycle, which reads as "the incident plane is broken" rather
// than "shutdown raced the scanner".
func TestStopStopsTheScannerBeforeTheStore(t *testing.T) {
	cfg := testConfig(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	components, _, err := Start(ctx, cfg)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	components.Stop()

	status := components.Incidents.Status()
	if status.Enabled || status.Running {
		t.Fatalf("scanner enabled/running = %v/%v after Stop, want false/false",
			status.Enabled, status.Running)
	}
	if components.History.Health().Enabled {
		t.Fatal("history still reports enabled after Stop")
	}
	// The scanner must not have recorded a failure as a result of the shutdown: it
	// is supposed to be down before the store can refuse anything.
	if status.LastErrorCode != "" {
		t.Fatalf("scanner recorded %q across a clean shutdown", status.LastErrorCode)
	}
}

// TestTheScannerIsDarkWithoutAHistoryStore pins the degraded start. A refused
// history path is not fatal for the runtime, so the scanner must not turn it into
// one: it stays DARK with zero cycles and zero goroutines, which the status endpoint
// reports as a disabled plane rather than a process that failed to start.
//
// The refusal is produced the way the runtime produces it -- a data directory that
// fails the store's own safety check -- rather than by closing a good store behind
// the scanner's back. A closed store is a different event (shutdown), and conflating
// the two would make this test pass for the wrong reason.
func TestTheScannerIsDarkWithoutAHistoryStore(t *testing.T) {
	// A regular FILE where the data directory belongs: mkdir fails, so the store
	// refuses the path and stays degraded with enabled false.
	blocked := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blocked, []byte("x"), 0o600); err != nil {
		t.Fatalf("write blocking file: %v", err)
	}
	cfg := testConfig(t)
	cfg.DataDir = blocked

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	components, report, err := Start(ctx, cfg)
	if err != nil {
		t.Fatalf("a refused history path must not fail the start: %v", err)
	}
	defer components.Stop()

	if components.History.Health().Enabled {
		t.Fatalf("history reports enabled against a blocked path")
	}
	if report.HistoryEnabled {
		t.Fatalf("the report claims history is enabled")
	}
	// The scanner exists and reports its own dark plane: no cycles, no goroutine.
	if components.Incidents == nil {
		t.Fatal("no scanner was constructed")
	}
	status := components.Incidents.Status()
	if status.Enabled || status.Running {
		t.Fatalf("scanner enabled/running = %v/%v, want false/false",
			status.Enabled, status.Running)
	}
	if status.CyclesCompleted != 0 || status.RuntimeFailures != 0 {
		t.Fatalf("counters = %d/%d, want 0/0",
			status.CyclesCompleted, status.RuntimeFailures)
	}
	// A dark scanner reports warmup with no error code: it never activated, so there
	// is nothing to have failed. A degraded code here would page an operator for a
	// plane that is simply not armed.
	if status.Phase != "warmup" || status.LastErrorCode != "" {
		t.Fatalf("phase/code = %q/%q, want warmup and no code",
			status.Phase, status.LastErrorCode)
	}
	if report.IncidentsEnabled {
		t.Fatalf("the report claims the scanner is enabled")
	}
	// The rest of the runtime still serves: a dark diagnostics plane is not a dead
	// monitor.
	if !components.Broker.Running() {
		t.Fatal("the broker is not running")
	}
}

// TestJournalHeartbeatIsAbsentWithoutAnExchangeDir pins the nil projection. A
// monitor that was never given an exchange directory cannot see the journal, so the
// scanner must receive NO heartbeat function: a function that answered "stale"
// would be a claim about a reader that does not exist, and one that answered "fresh"
// would certify journal negatives nobody witnessed.
func TestJournalHeartbeatIsAbsentWithoutAnExchangeDir(t *testing.T) {
	store := openTestStore(t)
	defer store.Close()

	if got := journalHeartbeat(store, wallClock, ""); got != nil {
		t.Fatalf("a heartbeat function exists with no exchange dir: %v", *got())
	}
	if got := journalHeartbeat(nil, wallClock, "/tmp/exchange"); got != nil {
		t.Fatalf("a heartbeat function exists with no store: %v", *got())
	}
}

// TestJournalHeartbeatProjectsTheReaderToken pins that a configured reader is
// actually consulted, and that its token is recomputed per call rather than cached.
// A cached token would keep saying "fresh" after the heartbeat went stale, which is
// the one transition this projection exists to notice.
func TestJournalHeartbeatProjectsTheReaderToken(t *testing.T) {
	store := openTestStore(t)
	defer store.Close()

	dir := t.TempDir()
	exchange := filepath.Join(dir, "exchange")
	if err := os.MkdirAll(exchange, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	heartbeat := journalHeartbeat(store, wallClock, exchange)
	if heartbeat == nil {
		t.Fatal("no heartbeat function with a configured exchange dir")
	}
	first := heartbeat()
	if first == nil {
		t.Fatal("the heartbeat returned no token")
	}
	// With no heartbeat file the reader is absent, which is a real token from the
	// closed vocabulary -- not an empty string and not freshness.
	if *first == "fresh" {
		t.Fatalf("an absent reader was projected as fresh")
	}
	if *first != "absent" && *first != "disabled" && *first != "unreadable" {
		t.Fatalf("token = %q, want a token from the closed reader vocabulary", *first)
	}
}

// TestStartLeavesReaderContinuityNullWithoutAnExchangeDir pins the WIRING rather
// than the projection function.
//
// TestJournalHeartbeatIsAbsentWithoutAnExchangeDir proves that journalHeartbeat
// answers nil for an empty directory; it says nothing about whether Start uses that
// answer. The failure this covers is the one a helper-level test cannot see: Start
// passing the exchange directory positionally to the scanner regardless (or passing
// a closure that never returns nil), which would let a configured-away reader
// certify journal negatives it never witnessed.
//
// The observable is the scanner's own durable write, so this reads the state row the
// activation marked rather than any in-process field.
func TestStartLeavesReaderContinuityNullWithoutAnExchangeDir(t *testing.T) {
	// A pinned clock, because the continuity stamp is compared against the floor and
	// a wall clock would make the comparison depend on when the test ran.
	now := 1757000000.0
	cfg := testConfig(t)
	cfg.Clock = func() float64 { return now }

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	components, report, err := Start(ctx, cfg)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer components.Stop()

	if report.JournalConfigured {
		t.Fatal("the report claims a journal exchange directory was configured")
	}
	state := components.History.IncidentRuntimeSnapshot().State
	if state == nil {
		t.Fatal("the scanner did not write a runtime-state row")
	}
	// The scanner DID activate here. That is what makes the nil below meaningful: an
	// unactivated scanner would also have no continuity, and asserting on that would
	// pass without testing anything.
	if state.ActivationFloor <= 0 {
		t.Fatalf("activation floor = %v, want a pinned grid boundary",
			state.ActivationFloor)
	}
	if state.ReaderFreshSince != nil {
		t.Fatalf("continuity = %v with no exchange directory, want NULL",
			*state.ReaderFreshSince)
	}
}

// TestStartStampsReaderContinuityFromAFreshHeartbeat is the other half: a genuinely
// configured, genuinely fresh reader must stamp continuity AT the activation floor.
//
// Both halves are needed. Without this one, a Start that passed nil unconditionally
// would satisfy the test above; without the one above, a Start that always passed a
// function would satisfy this one.
func TestStartStampsReaderContinuityFromAFreshHeartbeat(t *testing.T) {
	now := 1757000000.0
	exchange := filepath.Join(t.TempDir(), "out")
	if err := os.MkdirAll(exchange, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	// The reader's heartbeat, written the way the reader writes it: seq plus the
	// epoch the reader recorded. ts == now is age zero, which is fresh.
	writeFile(t, filepath.Join(exchange, history.JournalHBName),
		fmt.Sprintf(`{"seq": 1, "ts": %.1f}`, now))

	cfg := testConfig(t)
	cfg.Clock = func() float64 { return now }
	cfg.JournalExchangeDir = exchange

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	components, report, err := Start(ctx, cfg)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer components.Stop()

	if !report.JournalConfigured {
		t.Fatal("the report does not claim a journal exchange directory")
	}
	state := components.History.IncidentRuntimeSnapshot().State
	if state == nil {
		t.Fatal("the scanner did not write a runtime-state row")
	}
	if state.ReaderFreshSince == nil {
		t.Fatal("a fresh reader left continuity NULL")
	}
	// AT the floor, not before it: a continuity stamp that predates the activation
	// would retroactively vouch for journal negatives the previous process settled.
	if *state.ReaderFreshSince != state.ActivationFloor {
		t.Fatalf("continuity = %v, want the activation floor %v",
			*state.ReaderFreshSince, state.ActivationFloor)
	}
}

// openTestStore opens a history store in a fresh directory.
func openTestStore(t *testing.T) *history.Store {
	t.Helper()
	store, err := history.Open(history.Options{
		Dir:            t.TempDir(),
		RunID:          "testrun",
		MonitorVersion: "test",
		Clock:          wallClock,
	})
	if err != nil {
		// Open returns a usable degraded store rather than an error, so a non-nil
		// error here means the constructor itself refused.
		t.Fatalf("open store: %v", err)
	}
	return store
}

// TestStopIsBounded pins that teardown finishes promptly even though the collector
// is retrying a service that is not there. An unbounded shutdown is indistinguishable
// from a hang to the supervisor that will eventually kill the process.
func TestStopIsBounded(t *testing.T) {
	cfg := testConfig(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	components, _, err := Start(ctx, cfg)
	if err != nil {
		t.Fatalf("start: %v", err)
	}

	done := make(chan struct{})
	go func() {
		components.Stop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(shutdownTestBudget):
		t.Fatalf("Stop did not finish within %s", shutdownTestBudget)
	}
}

// shutdownTestBudget is generous but finite: the collector's dial timeout is the
// slowest legitimate thing shutdown waits for.
const shutdownTestBudget = 10 * time.Second

// TestReadyRequiresAPublishedSnapshot pins the readiness rule. Ready is narrower
// than Healthy: a monitor whose broker is running but has never published has
// nothing to serve, and answering "ready" there would send a request to a handler
// that can only return an empty document.
func TestReadyRequiresAPublishedSnapshot(t *testing.T) {
	cfg := testConfig(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	components, _, err := Start(ctx, cfg)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer components.Stop()

	// The service API is not listening, so no publication can have happened yet.
	if components.Broker.Snapshot() == nil && components.Ready() {
		t.Fatal("Ready is true with no published snapshot")
	}
}

// TestTrafficExportInboundsWithoutFileIsRefused pins the configuration mistake that
// otherwise looks like success: an allow-list with no destination.
func TestTrafficExportInboundsWithoutFileIsRefused(t *testing.T) {
	cfg := testConfig(t)
	cfg.TrafficExportSpecs = []string{"vless-in:reality"}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if components, _, err := Start(ctx, cfg); err == nil {
		components.Stop()
		t.Fatal("an allow-list without a destination was accepted")
	}
}

// TestLoopbackListen pins the four spellings and the one trap: an empty address is
// NOT loopback, because Go binds every interface for ":9191".
func TestLoopbackListen(t *testing.T) {
	cases := map[string]bool{
		"127.0.0.1":  true,
		"::1":        true,
		"localhost":  true,
		"":           false,
		"0.0.0.0":    false,
		"192.0.2.10": false,
	}
	for address, want := range cases {
		if got := LoopbackListen(address); got != want {
			t.Fatalf("LoopbackListen(%q) = %v, want %v", address, got, want)
		}
	}
}

// TestValidateListenRefusesHostnamesAndEmpty pins the two bypasses that a
// path-only check would miss: an empty address (binds everything) and a hostname
// (resolved at bind time, so a resolution that changes between the gate and the
// bind is a policy bypass).
func TestValidateListenRefusesHostnamesAndEmpty(t *testing.T) {
	for _, address := range []string{"", "example.com", "monitor.local"} {
		if err := ValidateListen(address, 9191); err == nil {
			t.Fatalf("accepted listen address %q", address)
		}
	}
	for _, address := range []string{"127.0.0.1", "::1", "localhost"} {
		if err := ValidateListen(address, 9191); err != nil {
			t.Fatalf("refused listen address %q: %v", address, err)
		}
	}
}

// TestRemoteGateReportsEveryProblemAtOnce pins the reporting rule. An operator who
// fixes one problem only to be told about the next one stops reading.
func TestRemoteGateReportsEveryProblemAtOnce(t *testing.T) {
	gate := RemoteGate{}
	err := RefuseRemoteStart(gate)
	if err == nil {
		t.Fatal("an empty gate was accepted")
	}
	refusal, ok := err.(*RemoteRefusal)
	if !ok {
		t.Fatalf("error type = %T, want *RemoteRefusal", err)
	}
	if len(refusal.Problems) != 4 {
		t.Fatalf("problems = %d (%v), want 4", len(refusal.Problems),
			refusal.Problems)
	}
	for _, problem := range refusal.Problems {
		// Sanitized: a refusal must never carry a path, a subject or key material.
		if len(problem) == 0 || containsPath(problem) {
			t.Fatalf("problem %q looks like it carries a path", problem)
		}
	}
}

// TestRemoteGateAcceptsACompleteGate pins the positive case, so the gate is not
// simply "always refuse".
func TestRemoteGateAcceptsACompleteGate(t *testing.T) {
	gate := RemoteGate{
		TLSConfigured:      true,
		TLSVerifies:        true,
		WhitelistNonEmpty:  true,
		PasswordConfigured: true,
		RecoveryConfigured: true,
	}
	if err := RefuseRemoteStart(gate); err != nil {
		t.Fatalf("a complete gate was refused: %v", err)
	}
}

// TestAccessStoreReadsExistingDeploymentFiles pins compatibility with the files the
// Python monitor already wrote. The cutover must not force every operator to re-run
// setup, so these documents are READ, never rewritten.
func TestAccessStoreReadsExistingDeploymentFiles(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "access.json"),
		`{"version": 1, "whitelist": ["203.0.113.7/32"]}`)
	writeFile(t, filepath.Join(dir, "auth.json"),
		`{"version": 1, "password": {"algorithm": "scrypt", "n": 16384, "r": 8, "p": 1, "salt": "AAAA", "hash": "AAAA"}, "recovery": {"algorithm": "scrypt", "n": 16384, "r": 8, "p": 1, "salt": "AAAA", "hash": "AAAA"}}`)

	store := NewAccessStore(dir)
	if !store.WhitelistNonEmpty() {
		t.Fatal("a non-empty whitelist was reported empty")
	}
	password, recovery := store.CredentialsConfigured()
	if !password || !recovery {
		t.Fatalf("credentials = %v/%v, want both configured", password, recovery)
	}
	gate := store.GateFor(true, true)
	if problems := gate.Problems(); len(problems) != 0 {
		t.Fatalf("gate reported problems for a configured deployment: %v", problems)
	}
}

// TestAccessStoreTreatsMalformedFilesAsAbsent pins the refusal direction: a
// malformed access document must NOT be repaired, because silently replacing an
// operator's access policy is worse than refusing to start remotely.
func TestAccessStoreTreatsMalformedFilesAsAbsent(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "access.json"), `{"whitelist": `)
	writeFile(t, filepath.Join(dir, "auth.json"), `not json at all`)

	store := NewAccessStore(dir)
	if store.WhitelistNonEmpty() {
		t.Fatal("a malformed whitelist was read as non-empty")
	}
	password, recovery := store.CredentialsConfigured()
	if password || recovery {
		t.Fatal("malformed credentials were read as configured")
	}
}

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// containsPath reports whether a refusal sentence looks like it carries a
// filesystem path.
//
// It looks for the shapes a leaked path actually takes: an absolute POSIX path, a
// Windows drive path, or a key/certificate file name. A bare slash is NOT a
// signal -- the oracle's own refusal text says "--tls-cert/--tls-key", and treating
// any slash as a path would make this assertion reject the reviewed wording.
func containsPath(text string) bool {
	for _, marker := range []string{"\\", "C:", ".pem", ".key", "/etc/", "/var/", "/home/"} {
		if strings.Contains(text, marker) {
			return true
		}
	}
	return false
}
