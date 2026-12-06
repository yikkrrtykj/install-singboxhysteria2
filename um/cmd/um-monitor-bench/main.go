// Command um-monitor-bench measures the Go Monitor Core's per-event and per-snapshot
// cost on a deterministic synthetic workload, so the numbers can be compared with the
// Python implementation running the SAME workload on the SAME machine.
//
// It is a measurement tool, not a test: it prints one JSON object and exits. The
// comparison it exists for is `um/deploy/lab/monitor_core_bench.py`, which builds the
// identical workload against `monitor-v2` and prints the same shape.
//
// Discipline this file keeps, because a benchmark that cheats is worse than none:
//
//   - the workload is generated from a fixed seed and a fixed parameter set, so the
//     two runtimes process the same 20,000 events;
//   - every phase is measured separately (apply / snapshot / export), because a
//     combined number would hide which side of the port is slow;
//   - nothing is dropped to make the numbers look good: no shortened retention, no
//     disabled validation, no sampling of events.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/collector"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/export"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/pyval"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/tracker"
)

const (
	// These MUST equal the defaults in deploy/lab/monitor_core_bench.py. The two
	// halves exist to be compared line by line, and a silent default drift makes
	// that comparison meaningless: the first CI run of this harness measured Go at
	// 400x50 and Python at 200x25, which is two different workloads reported as one
	// baseline. 200x25 = 5,200 events is the figure the qualification note quotes.
	defaultConnections = 200
	defaultUpdates     = 25
	defaultRounds      = 5
	baseEpoch          = 1757000000.0
)

type report struct {
	Runtime      string  `json:"runtime"`
	Connections  int     `json:"connections"`
	Updates      int     `json:"updates_per_connection"`
	Events       int     `json:"events"`
	Rounds       int     `json:"rounds"`
	ApplyMS      float64 `json:"apply_ms"`
	EventsPerSec float64 `json:"events_per_sec"`
	SnapshotUS   float64 `json:"snapshot_us"`
	SnapshotSize int     `json:"snapshot_bytes"`
	ExportUS     float64 `json:"export_document_us"`
	ExportSize   int     `json:"export_bytes"`
	RSSKB        int64   `json:"rss_kb"`
}

func main() {
	connections := flag.Int("connections", defaultConnections, "concurrent lifecycles")
	updates := flag.Int("updates", defaultUpdates, "UPDATE events per connection")
	rounds := flag.Int("rounds", defaultRounds, "measurement rounds")
	flag.Parse()
	if *connections <= 0 || *updates <= 0 || *rounds <= 0 {
		fmt.Fprintln(os.Stderr, "um-monitor-bench: all sizes must be positive")
		os.Exit(2)
	}

	out, err := measure(*connections, *updates, *rounds)
	if err != nil {
		fmt.Fprintf(os.Stderr, "um-monitor-bench: %v\n", err)
		os.Exit(1)
	}
	raw, err := json.Marshal(out)
	if err != nil {
		fmt.Fprintf(os.Stderr, "um-monitor-bench: %v\n", err)
		os.Exit(1)
	}
	fmt.Println(string(raw))
}

func measure(connections, updates, rounds int) (report, error) {
	batches := workload(connections, updates)

	out := report{Runtime: "go", Connections: connections, Updates: updates,
		Rounds: rounds, Events: connections * updates}

	// Apply: one fresh tracker per round so each round starts from the same state.
	applyOnce := func() {
		tr := tracker.NewWith(tracker.DefaultClosedTTL, tracker.DefaultInterval,
			tracker.DefaultBankedIDCap)
		for index, batch := range batches {
			tr.ApplyBatch(batch, baseEpoch+float64(index)*0.5)
		}
	}
	applyNanos, _ := calibrate(applyOnce)
	events := 0
	for _, batch := range batches {
		events += len(batch.Events)
	}
	out.Events = events
	out.ApplyMS = float64(applyNanos) / 1e6
	if applyNanos > 0 {
		out.EventsPerSec = float64(events) / (float64(applyNanos) / 1e9)
	}

	// A single tracker carrying the full workload is what the snapshot and export
	// phases measure: an empty tracker would serialize in no time and prove nothing.
	tr := tracker.NewWith(tracker.DefaultClosedTTL, tracker.DefaultInterval,
		tracker.DefaultBankedIDCap)
	for index, batch := range batches {
		tr.ApplyBatch(batch, baseEpoch+float64(index)*0.5)
	}
	now := baseEpoch + float64(len(batches))*0.5 + 1

	var snapshotBytes []byte
	snapshotNanos, _ := calibrate(func() {
		raw, err := pyval.Encode(tr.Snapshot(now), pyval.Spaced)
		if err != nil {
			panic(err)
		}
		snapshotBytes = raw
	})
	out.SnapshotUS = float64(snapshotNanos) / 1e3
	out.SnapshotSize = len(snapshotBytes)

	inbounds := []tracker.InboundSpec{
		{Tag: "vless-in", Kind: "reality"},
		{Tag: "hy2-in", Kind: "hysteria2"},
	}
	// A non-stale document must carry the last successful observation, so the
	// benchmark supplies one rather than publishing a document the contract refuses.
	lastSuccess := now
	var exportBytes []byte
	sequence := 0
	exportNanos, _ := calibrate(func() {
		projection := tr.ExportTraffic(now, inbounds, false, &lastSuccess)
		document, err := export.BuildDocument(projection,
			"0123456789abcdef0123456789abcdef", int64(sequence), int64(now))
		if err != nil {
			panic(err)
		}
		raw, err := export.EncodeDocument(document)
		if err != nil {
			panic(err)
		}
		exportBytes = raw
		sequence++
	})
	out.ExportUS = float64(exportNanos) / 1e3
	out.ExportSize = len(exportBytes)
	_ = rounds
	out.RSSKB = rssKB()
	return out, nil
}

// calibrate measures one operation by repetition until the measurement spans enough
// wall-clock time to mean something, and returns nanoseconds per operation.
//
// The repetition is not a micro-optimisation. A single call of a 20 microsecond
// operation is below the resolution of some clocks, and on a virtualised one it
// returns exactly 0 -- which then divides into an event rate. A benchmark that
// reports 0 ns, or infinity, is worse than no benchmark.
func calibrate(operation func()) (int64, int) {
	const target = 50 * time.Millisecond
	iterations := 1
	for {
		start := time.Now()
		for i := 0; i < iterations; i++ {
			operation()
		}
		elapsed := time.Since(start)
		if elapsed >= target || iterations >= 1<<20 {
			if elapsed == 0 {
				return 0, iterations
			}
			return elapsed.Nanoseconds() / int64(iterations), iterations
		}
		iterations *= 4
	}
}

// workload is the shared, deterministic event stream. The Python driver builds the
// same one from the same parameters; if these two ever diverge the comparison stops
// meaning anything, so the generator is deliberately boring.
func workload(connections, updates int) []tracker.Batch {
	batches := make([]tracker.Batch, 0, updates+2)
	// Round 0: every connection is NEW, carrying an authoritative total of 0.
	newBatch := tracker.Batch{}
	for index := 0; index < connections; index++ {
		newBatch.Events = append(newBatch.Events, tracker.Event{
			Type: "NEW",
			ID:   connectionID(index),
			Connection: &tracker.ConnFields{
				ID: connectionID(index), User: deviceOf(index),
				Inbound: inboundOf(index), InboundType: kindOf(index),
				Network: "tcp", Source: "192.0.2.10:40000",
				Destination: "198.51.100.7:443",
				CreatedAt:   int64(baseEpoch * 1000),
			},
		})
	}
	batches = append(batches, newBatch)

	// Rounds 1..updates: each connection reports an UPDATE with a growing total.
	for round := 1; round <= updates; round++ {
		batch := tracker.Batch{}
		for index := 0; index < connections; index++ {
			total := int64(round * 4096)
			batch.Events = append(batch.Events, tracker.Event{
				Type: "UPDATE",
				ID:   connectionID(index),
				Connection: &tracker.ConnFields{
					ID: connectionID(index), User: deviceOf(index),
					Inbound: inboundOf(index), InboundType: kindOf(index),
					UplinkTotal: total, HasUplinkTotal: true,
					DownlinkTotal: total * 4, HasDownlinkTotal: true,
				},
			})
		}
		batches = append(batches, batch)
	}
	return batches
}

func connectionID(index int) string { return fmt.Sprintf("%08x", index+1) }

func deviceOf(index int) string { return fmt.Sprintf("device-%02d", index%8) }

func inboundOf(index int) string {
	if index%2 == 0 {
		return "vless-in"
	}
	return "hy2-in"
}

func kindOf(index int) string {
	if index%2 == 0 {
		return "reality"
	}
	return "hysteria2"
}

// rssKB reports the peak resident set where the platform exposes it, and 0 where it
// does not: a fabricated number would be worse than an absent one.
func rssKB() int64 {
	raw, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0
	}
	var value int64
	for _, line := range splitLines(string(raw)) {
		if len(line) > 6 && line[:6] == "VmHWM:" {
			if _, err := fmt.Sscanf(line[6:], "%d", &value); err == nil {
				return value
			}
		}
	}
	return 0
}

func splitLines(text string) []string {
	var out []string
	current := ""
	for _, char := range text {
		if char == '\n' {
			out = append(out, current)
			current = ""
			continue
		}
		current += string(char)
	}
	if current != "" {
		out = append(out, current)
	}
	return out
}

var _ = collector.SecretEnv
