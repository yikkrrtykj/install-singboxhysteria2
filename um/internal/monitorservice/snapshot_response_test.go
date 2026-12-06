package monitorservice

// Regression: GET /api/v1/snapshot must serve the dashboard DOCUMENT, not the
// pyval encoder's struct internals.
//
// The broker publishes a *pyval.Value (an ordered, Python-compatible document
// model) plus the exact bytes it encoded for SSE subscribers. The route used to
// pass the Value as Response.Payload, which encoding/json rendered as
// {"Kind":...,"O":...}: a 200 that no dashboard can read. The DARK/503 paths hid
// it in CI because no lane ever published a snapshot and then parsed the body.

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/broker"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/pyval"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/tracker"
)

// fixedSource publishes one deterministic snapshot forever.
type fixedSource struct{ doc *pyval.Value }

func (s fixedSource) Run(ctx context.Context) error {
	<-ctx.Done()
	return nil
}

func (s fixedSource) Snapshot(float64) *pyval.Value { return s.doc }

func (s fixedSource) ExportTraffic(float64, []tracker.InboundSpec, bool,
	*float64) tracker.ExportProjection {
	return tracker.ExportProjection{}
}

func TestSnapshotRouteServesTheDocument(t *testing.T) {
	source := fixedSource{doc: pyval.VObject(
		"batch_count", pyval.VInt(3),
		"devices", pyval.VArray(),
		"connections", pyval.VArray(),
	)}
	published := broker.New(source, broker.Options{Poll: 10 * time.Millisecond})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if !published.Start(ctx) {
		t.Fatal("broker did not start")
	}
	t.Cleanup(published.Stop)
	if !published.WaitForSnapshot(5 * time.Second) {
		t.Fatal("broker published no snapshot")
	}

	response := snapshotResponse(&Components{Broker: published})
	if response.Status != 200 {
		t.Fatalf("status = %d", response.Status)
	}
	if len(response.Raw) == 0 {
		t.Fatal("snapshot response carries no bytes")
	}
	if response.ContentType != "application/json" {
		t.Fatalf("content type = %q", response.ContentType)
	}
	var document map[string]any
	if err := json.Unmarshal(response.Raw, &document); err != nil {
		t.Fatalf("snapshot body is not a JSON document: %v (%q)",
			err, string(response.Raw[:min(200, len(response.Raw))]))
	}
	for _, key := range []string{"batch_count", "devices", "connections",
		"snapshot_version", "web_status"} {
		if _, present := document[key]; !present {
			t.Fatalf("snapshot document is missing %q: %v", key, document)
		}
	}
	for _, internal := range []string{"Kind", "\"O\"", "\"A\"", "\"I\""} {
		if strings.Contains(string(response.Raw), internal) {
			t.Fatalf("snapshot body leaks the pyval struct internals (%q): %q",
				internal, string(response.Raw[:min(300, len(response.Raw))]))
		}
	}
}
