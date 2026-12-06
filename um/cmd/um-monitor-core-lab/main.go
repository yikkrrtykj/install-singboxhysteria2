// Command um-monitor-core-lab runs the Go Monitor Core's data path without the web
// layer, so the UM-LT real-protocol lab can put it where monitor-v2's webapp.py
// normally sits:
//
//	real sing-box (Reality + Hysteria2) -> THIS -> restricted traffic export -> um-agent
//
// It is a LAB TOOL and nothing else. It serves no HTTP, authenticates nobody, stores
// no history and exposes no management surface; the only thing it produces is the
// restricted export file. That is deliberate: the point of the experiment is to prove
// the collector/tracker/export path against a real sing-box and a real agent, not to
// preview a service that G2-B will build.
//
// It is not installed by the installer, not referenced by any systemd unit and not a
// candidate for the production cutover.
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
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/export"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/tracker"
)

// stringList collects a repeatable flag.
type stringList []string

func (l *stringList) String() string { return strings.Join(*l, ",") }

func (l *stringList) Set(value string) error {
	*l = append(*l, value)
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "um-monitor-core-lab: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	var inbounds stringList
	flag.String("url", "", "sing-box service API base URL (loopback only)")
	secretFile := flag.String("secret-file", "", "file holding the service API secret")
	exportFile := flag.String("traffic-export-file", "",
		"restricted export path; empty disables the writer entirely")
	flag.Var(&inbounds, "traffic-export-inbound", "tag:kind (repeatable)")
	poll := flag.Float64("poll", 0.5, "publisher cadence in seconds")
	interval := flag.Float64("interval", 0.5, "collector UPDATE cadence in seconds")
	closedTTL := flag.Float64("closed-ttl", 120.0, "closed-connection retention in seconds")
	connectTimeout := flag.Duration("connect-timeout", 5*time.Second, "per-attempt dial timeout")
	idleTimeout := flag.Duration("idle-timeout", 45*time.Second, "idle stream timeout")
	verbose := flag.Bool("verbose", false, "log the lifecycle to stderr")
	flag.Parse()

	url := flag.Lookup("url").Value.String()
	if url == "" {
		return errors.New("--url is required")
	}
	if *poll <= 0 || *interval <= 0 {
		return errors.New("--poll and --interval must be positive")
	}

	// Disabled usage is the absence of a file, not a flag that turns a writer off:
	// with no path there is no writer, no goroutine and no directory access at all.
	var writer *export.Writer
	if *exportFile != "" {
		specs, err := export.ParseInboundSpecs(inbounds)
		if err != nil {
			return err
		}
		writer, err = export.NewWriter(export.WriterOptions{Path: *exportFile, Inbounds: specs})
		if err != nil {
			return err
		}
		// Prepare before Start: a refused path must fail here, not on the first
		// publication, so the lab sees the refusal as a startup error.
		if err := writer.Prepare(); err != nil {
			return err
		}
		if _, err := writer.Start(); err != nil {
			return err
		}
		defer writer.Stop(2 * time.Second)
		if *verbose {
			logf("export: %s epoch %s inbounds %d", writer.Path(), writer.SourceEpoch(),
				len(writer.Inbounds()))
		}
	}

	secret, err := readSecret(*secretFile)
	if err != nil {
		return err
	}
	consumer, err := collector.New(collector.Config{
		URL:            url,
		Interval:       *interval,
		Secret:         secret,
		ClosedTTL:      *closedTTL,
		ConnectTimeout: *connectTimeout,
		IdleTimeout:    *idleTimeout,
	})
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	collectorErr := make(chan error, 1)
	go func() { collectorErr <- consumer.Run(ctx) }()

	if writer != nil {
		go publish(ctx, consumer, writer, *poll, *verbose)
	}

	select {
	case <-ctx.Done():
		return nil
	case err := <-collectorErr:
		// A collector that returns is a fatal configuration or transport error;
		// Run only returns when the context is done or the stream cannot be built.
		if err != nil && !errors.Is(err, context.Canceled) {
			return err
		}
		return nil
	}
}

// publish is the lab's publisher loop. It is the same shape as the Python broker's
// export path, reduced to what the export needs:
//
//	monitor_stale = consumer stale OR never observed
//
// which is the rule that keeps a fresh-looking document from claiming traffic before
// the collector has ever completed a batch.
func publish(ctx context.Context, consumer *collector.Collector, writer *export.Writer,
	poll float64, verbose bool) {
	ticker := time.NewTicker(time.Duration(poll * float64(time.Second)))
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		status := consumer.Status()
		var lastSuccess *float64
		if status.LastSuccessAt > 0 {
			value := status.LastSuccessAt
			lastSuccess = &value
		}
		stale := status.Stale || lastSuccess == nil
		projection := consumer.ExportTraffic(nowSeconds(), writer.Inbounds(), stale, lastSuccess)
		if !writer.Submit(projection) && verbose {
			logf("export: submit dropped (writer busy)")
		}
	}
}

func readSecret(path string) (string, error) {
	if path == "" {
		// The environment variable is honoured because the Python runtime honours it
		// too; a deployment that exports it must keep working.
		return os.Getenv(collector.SecretEnv), nil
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
	return secret, nil
}

func nowSeconds() float64 { return float64(time.Now().UnixNano()) / 1e9 }

func logf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "um-monitor-core-lab: "+format+"\n", args...)
}

var _ = tracker.DefaultClosedTTL
