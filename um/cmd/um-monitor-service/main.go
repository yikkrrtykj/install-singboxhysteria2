// Command um-monitor-service is the VPS-local Monitor's service entry point.
//
// It replaces `monitor-v2/webapp.py serve` as the process the deployment starts.
// This file is the command line: flags in, one runtime started, one signal
// handled, an honest exit code out. The ordering lives in
// `internal/monitorservice` because that is the part worth testing without a
// process.
//
// Two things this binary deliberately does NOT do:
//
//   - it never falls back to the Python monitor. A Go binary that silently
//     re-executes the interpreter would make the cutover impossible to audit.
//   - it does not serve without a listener. A process that ran the data
//     pipelines but answered no requests would report healthy to a supervisor
//     while the dashboard was unreachable, which is the failure this file's
//     startup ordering exists to prevent.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/collector"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/e3rpc"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/p6"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorservice"
)

// exitRefused is the code the oracle uses for a refused start (2), distinct from
// a crash (1). A supervisor can tell "the configuration is wrong, do not retry"
// from "something broke, retry" without parsing log text.
const (
	exitOK      = 0
	exitFailure = 1
	exitRefused = 2
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(argv []string) int {
	// `--version` is answered BEFORE the flag set is built and before anything is
	// resolved from the environment.
	//
	// Two reasons, and both are about what a version query must not depend on. First,
	// the installer asks this question on a host where the service is not configured:
	// no data dir, no secret file, no loopback port free, possibly no sing-box at all.
	// A version answer that required a valid configuration would make the installer's
	// identity check fail on exactly the hosts where it matters most. Second, answering
	// early means the query cannot have side effects -- it opens no database, binds no
	// listener, and creates no state directory, so running it can never disturb a
	// deployed service or leave debris behind on a failed install.
	//
	// It is scanned by hand rather than parsed by the flag set so that a future flag
	// cannot accidentally make `--version` require a value, and so that `--version`
	// still works when another argument is malformed: an operator debugging an install
	// should not have to fix their command line to learn which binary they have.
	for _, arg := range argv {
		if arg != "--version" {
			continue
		}
		if reason := refuseUnstampedRelease(); reason != "" {
			fmt.Fprintf(os.Stderr, "um-monitor-service: %s\n", reason)
			return exitRefused
		}
		if err := writeIdentity(os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "um-monitor-service: %v\n", err)
			return exitFailure
		}
		return exitOK
	}

	var exportInbounds stringList
	flags := flag.NewFlagSet("um-monitor-service", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)

	dataDir := flags.String("data-dir", "",
		"state directory (default: $"+monitorservice.DataDirEnv+" or "+
			monitorservice.DefaultDataDir+")")
	listen := flags.String("listen", "127.0.0.1",
		"bind address; MUST stay loopback for local-only use")
	port := flags.Int("port", monitorservice.DefaultPort, "bind port")
	url := flags.String("url", monitorservice.DefaultURL,
		"sing-box service.api URL; MUST be loopback")
	interval := flags.Float64("interval", monitorservice.DefaultIntervalSeconds,
		"stream UPDATE pacing in seconds")
	closedTTL := flags.Float64("closed-ttl", monitorservice.DefaultClosedTTLSeconds,
		"closed-connection retention in seconds")
	secretFile := flags.String("secret-file", "",
		"file holding the service.api bearer token (0600); "+collector.SecretEnv+
			" takes precedence")
	sessionTTL := flags.Float64("session-ttl", monitorservice.DefaultSessionTTLSeconds,
		"admin session lifetime in seconds")
	poll := flags.Float64("poll", monitorservice.DefaultPollSeconds,
		"dashboard snapshot cadence in seconds")
	tlsCert := flags.String("tls-cert", "", "TLS certificate (required for a remote listener)")
	tlsKey := flags.String("tls-key", "", "TLS private key (required for a remote listener)")
	healthFile := flags.String("health-file", "",
		"optional packaging health export (atomic, key-whitelisted, per tick)")
	exportFile := flags.String("traffic-export-file", "",
		"optional UM-LT restricted traffic export; empty disables the writer entirely")
	flags.Var(&exportInbounds, "traffic-export-inbound",
		"tag:kind for the export allow-list (repeatable, at most 8)")
	probeTargets := flags.String("probe-targets-file", "",
		"opt-in probe target document; empty leaves the probe plane DARK")
	managementSocket := flags.String("management-socket", e3rpc.DefaultSocketPath,
		"sbox-cm privileged-plane socket; empty leaves the management reads unmounted")
	p6ArtifactDir := flags.String("p6-artifact-dir", p6.ArtifactDir,
		"root-published generic Agent artifact directory reported by p6_artifact")
	p6DistributionRoot := flags.String("p6-distribution-root", p6.DistributionDir,
		"root-published p6-windows-distribution/1 publication root")
	p6QualityRoot := flags.String("p6-quality-root", p6.QualityRoot,
		"root-published per-device quality publication root")
	journalDir := flags.String("journal-exchange-dir", "",
		"journal reader exchange directory; empty disables journal ingest")
	staticDir := flags.String("static-dir", "",
		"directory holding the existing dashboard shell; required to serve the UI")
	monitorVersion := flags.String("monitor-version", version,
		"version recorded in the history meta; this is DATA compatibility, not build "+
			"identity -- use --version to ask which binary this is")
	verbose := flags.Bool("verbose", false, "log each startup decision")

	if err := flags.Parse(argv); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitRefused
	}
	if flags.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "um-monitor-service: unexpected argument %q\n",
			flags.Arg(0))
		return exitRefused
	}

	resolved := monitorservice.Config{
		DataDir:            resolveDataDir(*dataDir),
		ListenAddress:      *listen,
		Port:               *port,
		APIURL:             *url,
		PollSeconds:        *poll,
		IntervalSeconds:    *interval,
		ClosedTTL:          *closedTTL,
		SessionTTL:         *sessionTTL,
		HealthFile:         *healthFile,
		TrafficExportFile:  *exportFile,
		TrafficExportSpecs: exportInbounds,
		JournalExchangeDir: *journalDir,
		ManagementSocket:   *managementSocket,
		P6ArtifactDir:      *p6ArtifactDir,
		P6DistributionRoot: *p6DistributionRoot,
		P6QualityRoot:      *p6QualityRoot,
		ProbeTargetFile:    *probeTargets,
		MonitorVersion:     *monitorVersion,
		RemoteMode:         !monitorservice.LoopbackListen(*listen),
	}

	// The listen policy is checked before anything is built, so a bad address
	// costs no goroutine and leaves no state behind.
	if err := monitorservice.ValidateListen(resolved.ListenAddress, resolved.Port); err != nil {
		return refuse(err)
	}

	secret, err := resolveSecret(*secretFile)
	if err != nil {
		return refuse(err)
	}
	resolved.Secret = secret

	// TLS is loaded whenever the operator supplied material, on loopback too: a
	// loopback listener can still be HTTPS, and the cookie's Secure flag follows
	// the transport rather than the deployment mode.
	tlsState := loadTLS(*tlsCert, *tlsKey)
	if tlsState.problem != "" {
		return refuse(errors.New(tlsState.problem))
	}

	if resolved.RemoteMode {
		gate := gateForRemote(resolved.DataDir, tlsState)
		if err := monitorservice.RefuseRemoteStart(gate); err != nil {
			fmt.Fprintf(os.Stderr, "um-monitor-service: %v\n", err)
			for _, problem := range err.(*monitorservice.RemoteRefusal).Problems {
				fmt.Fprintf(os.Stderr, "  - %s\n", problem)
			}
			return exitRefused
		}
	}

	// The dashboard shell, when the release provides one. A missing asset is a
	// refused start: serving without the shell would report a healthy monitor whose
	// UI cannot load.
	var assets monitorservice.StaticSource
	if *staticDir != "" {
		loaded, err := monitorservice.StaticFromDir(*staticDir)
		if err != nil {
			return refuse(err)
		}
		assets = loaded
	}

	// The listener is bound BEFORE the runtime starts. A port that cannot be taken
	// is a configuration problem, and discovering it after nine components have
	// started would leave goroutines to unwind for no reason.
	listener, err := net.Listen("tcp",
		net.JoinHostPort(resolved.ListenAddress, fmt.Sprint(resolved.Port)))
	if err != nil {
		return refuse(fmt.Errorf("bind %s:%d: %w", resolved.ListenAddress,
			resolved.Port, err))
	}
	if tlsState.configured {
		listener = tlsListener(listener, tlsState)
	}

	// SIGTERM and SIGINT both mean "stop serving" on Linux, which is what the
	// packaged unit sends. On Windows only Ctrl+C reaches this handler: SIGTERM
	// there terminates the process directly, because the Go runtime has no console
	// control event to map it to. That is a platform difference in the signal, not
	// in the shutdown sequence -- the sequence below is exercised by the package
	// tests, which do not depend on being able to deliver a signal.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	components, report, err := monitorservice.Start(ctx, resolved)
	if err != nil {
		_ = listener.Close()
		return refuse(err)
	}
	if *verbose {
		logStart(report, resolved)
	}

	surface := monitorservice.BuildSurface(components, monitorservice.SurfaceOptions{
		Access:  monitorservice.LoadAccessPolicy(resolved.DataDir),
		Static:  assets,
		Auth:    components.Auth,
		Version: *monitorVersion,
	})
	server := &http.Server{
		Handler:           surface,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       75 * time.Second,
		MaxHeaderBytes:    16 * 1024,
	}
	// An open dashboard SSE stream exits only when its client leaves or the
	// broker closes the subscription. Without this hook, Shutdown waits the whole
	// drain budget for a connection that will never leave on its own.
	monitorservice.RegisterStreamDrain(server, components)

	serveDone := make(chan error, 1)
	go func() { serveDone <- server.Serve(listener) }()
	if *verbose {
		logf("listening on %s:%d", resolved.ListenAddress, resolved.Port)
	}

	// Serve until a signal arrives or the listener fails. A failed listener is a
	// fatal condition even though the runtime itself is healthy: a monitor nobody
	// can reach must not keep reporting success.
	select {
	case <-ctx.Done():
	case err := <-serveDone:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintf(os.Stderr, "um-monitor-service: listener: %v\n", err)
			_ = listener.Close()
			components.Stop()
			return exitFailure
		}
	}
	// A second signal during shutdown should not be swallowed: an operator who
	// presses Ctrl-C twice wants the process gone, not a longer wait.
	stop()

	shutdownDone := make(chan struct{})
	go func() {
		// The HTTP server drains first: a handler may still be reading a component
		// that the runtime is about to tear down.
		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownBudget)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
		_ = listener.Close()
		components.Stop()
		close(shutdownDone)
	}()
	select {
	case <-shutdownDone:
	case <-time.After(shutdownBudget + 5*time.Second):
		fmt.Fprintln(os.Stderr,
			"um-monitor-service: shutdown exceeded its budget; exiting anyway")
	}
	return exitOK
}

// shutdownBudget bounds the whole teardown. Each component has its own bound; this
// is the outer one for a component that ignores its own.
const shutdownBudget = 15 * time.Second

func refuse(err error) int {
	fmt.Fprintf(os.Stderr, "um-monitor-service: %v\n", err)
	return exitRefused
}

func resolveDataDir(explicit string) string {
	if explicit != "" {
		return explicit
	}
	if env := os.Getenv(monitorservice.DataDirEnv); env != "" {
		return env
	}
	return monitorservice.DefaultDataDir
}

// resolveSecret reads the bearer token, honouring the environment first because
// the packaged deployment exports it and a deployment that does must keep working.
func resolveSecret(path string) (string, error) {
	value := os.Getenv(collector.SecretEnv)
	if path == "" {
		return value, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read secret file: %w", err)
	}
	secret := strings.TrimSpace(string(raw))
	if secret == "" {
		return "", errors.New("secret file is empty")
	}
	if strings.ContainsAny(secret, "\r\n") {
		return "", errors.New("secret file must hold exactly one line")
	}
	if value != "" && value != secret {
		// Both are configured and they disagree. Guessing which one the operator
		// meant is how a monitor ends up silently reading the wrong service.
		return "", errors.New("secret file and " + collector.SecretEnv + " disagree")
	}
	return secret, nil
}

func logStart(report monitorservice.StartReport, cfg monitorservice.Config) {
	logf("run %s starting", report.RunID)
	logf("  data dir:      %s", cfg.DataDir)
	logf("  listen:        %s:%d (%s)", cfg.ListenAddress, cfg.Port,
		remoteLabel(cfg.RemoteMode))
	logf("  service api:   %s", cfg.APIURL)
	logf("  poll/interval: %.1fs / %.1fs", cfg.PollSeconds, cfg.IntervalSeconds)
	if report.HistoryEnabled {
		logf("  history:       enabled")
	} else {
		logf("  history:       DEGRADED (%s)", report.HistoryCode)
	}
	if report.ExecuteExport {
		logf("  traffic export: %d inbound(s)", report.ExportInbounds)
	} else {
		logf("  traffic export: disabled")
	}
	if report.ProbesEnabled {
		logf("  probes:        armed (%s)", report.ProbeStartup)
	} else {
		logf("  probes:        DARK (%s)", report.ProbeStartup)
	}
	if report.JournalConfigured {
		logf("  journal:       configured")
	} else {
		logf("  journal:       not configured")
	}
}

func remoteLabel(remote bool) string {
	if remote {
		return "remote+TLS"
	}
	return "loopback"
}

func logf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "um-monitor-service: "+format+"\n", args...)
}

// stringList collects a repeatable flag.
type stringList []string

func (l *stringList) String() string { return strings.Join(*l, ",") }

func (l *stringList) Set(value string) error {
	*l = append(*l, value)
	return nil
}
