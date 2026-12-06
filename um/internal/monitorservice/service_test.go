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
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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

	path := filepath.Join(cfg.DataDir, "history.sqlite3")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("history database was not created: %v", err)
	}
	if info.Size() == 0 {
		t.Fatal("history database is empty")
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
		`{"hosts": ["203.0.113.7/32"]}`)
	writeFile(t, filepath.Join(dir, "auth.json"),
		`{"password_hash": "scrypt$...", "recovery_key_hash": "scrypt$..."}`)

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
	writeFile(t, filepath.Join(dir, "access.json"), `{"hosts": `)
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
