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
//   - it does not become the HTTP surface yet. The runtime it starts is the
//     complete data path, and the listener is mounted in a later milestone. Until
//     then the process serves no requests and says so, rather than binding a port
//     that answers 404 to everything.
//   - it never falls back to the Python monitor. A Go binary that silently
//     re-executes the interpreter would make the cutover impossible to audit.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/collector"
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
	journalDir := flags.String("journal-exchange-dir", "",
		"journal reader exchange directory; empty disables journal ingest")
	monitorVersion := flags.String("monitor-version", version,
		"version recorded in the history meta")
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

	// A non-loopback listener requires TLS, a whitelist, a password and a recovery
	// key. The gate is evaluated here and every missing piece is reported at once;
	// the runtime is never started to find out.
	if resolved.RemoteMode {
		gate, _, err := remoteGate(resolved.DataDir, *tlsCert, *tlsKey)
		if err != nil {
			return refuse(err)
		}
		if err := monitorservice.RefuseRemoteStart(gate); err != nil {
			fmt.Fprintf(os.Stderr, "um-monitor-service: %v\n", err)
			for _, problem := range err.(*monitorservice.RemoteRefusal).Problems {
				fmt.Fprintf(os.Stderr, "  - %s\n", problem)
			}
			return exitRefused
		}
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
		return refuse(err)
	}
	if *verbose {
		logStart(report, resolved)
	}

	// The runtime is up. Serve until a signal arrives.
	<-ctx.Done()
	// A second signal during shutdown should not be swallowed: an operator who
	// presses Ctrl-C twice wants the process gone, not a longer wait.
	stop()

	shutdownDone := make(chan struct{})
	go func() {
		components.Stop()
		close(shutdownDone)
	}()
	select {
	case <-shutdownDone:
	case <-time.After(shutdownBudget):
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
