package resource

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The sampler is an accessory plane, so the properties worth testing are the failure
// ones: a plane that cannot start must say so and stay quiet, and a plane that cannot
// read must report the refusal inside the report rather than as an error.

// TestSamplerUnavailableWithoutAStore: if the store will not open, no goroutine is
// started at all. A sampler that spun anyway would retry a broken disk forever.
func TestSamplerUnavailableWithoutAStore(t *testing.T) {
	dir := secureTempRoot(t)
	// A regular file where the store's directory must go makes Open fail.
	if err := os.WriteFile(filepath.Join(dir, "host-evidence"), []byte("x"), 0o600); err != nil {
		t.Fatalf("block the store root: %v", err)
	}
	sampler := NewSampler(dir, fixedClock)
	sampler.Start()
	defer sampler.Stop()

	if got := sampler.Status(); got != StatusUnavailable {
		t.Errorf("status = %q, want %q", got, StatusUnavailable)
	}
	sampler.mu.Lock()
	started := sampler.started
	sampler.mu.Unlock()
	if started {
		t.Error("the loop was started even though the store could not open")
	}
}

// TestSamplerEvidenceReportsRefusal: a read that cannot happen is an UNAVAILABLE
// window inside the report, not an error out of it.
func TestSamplerEvidenceReportsRefusal(t *testing.T) {
	sampler := NewSampler(secureTempRoot(t), fixedClock)
	// Never started, so the store is closed and Window returns ErrStoreUnavailable.
	evidence := sampler.Evidence("incident-1", storeEpoch-100, storeEpoch)
	if evidence.Availability != "unavailable" {
		t.Errorf("availability = %q, want unavailable", evidence.Availability)
	}
	if evidence.CollectionStatus != StatusDisabled {
		t.Errorf("collection status = %q, want %q", evidence.CollectionStatus, StatusDisabled)
	}
	if evidence.IncidentID != "incident-1" {
		t.Errorf("incident id = %q", evidence.IncidentID)
	}
	// The window itself is still echoed: the caller must know WHAT could not be read.
	if evidence.Window.Start != storeEpoch-100 || evidence.Window.End != storeEpoch {
		t.Errorf("window = %v", evidence.Window)
	}
	if evidence.SampleCount != 0 {
		t.Errorf("sample count = %d, want 0", evidence.SampleCount)
	}
}

// TestSamplerRecordsAndStops drives one real loop over a fixture /proc tree: the
// first cycle runs immediately, so the test does not have to wait a cadence.
func TestSamplerRecordsAndStops(t *testing.T) {
	dir := secureTempRoot(t)
	root := t.TempDir()
	writeFixture(t, root, map[string]*string{
		"boot":            textPointer("01234567-89ab-cdef-0123-456789abcdef\n"),
		"stat":            textPointer("cpu  100 0 100 800 0 0 0 0 0 0\n"),
		"meminfo":         textPointer("MemTotal: 1000 kB\nMemAvailable: 250 kB\n"),
		"loadavg":         textPointer("0.50 0.25 0.10 1/100 1234\n"),
		"filenr":          textPointer("100 20 200\n"),
		"conntrack_count": textPointer("10\n"),
		"conntrack_max":   textPointer("100\n"),
	})

	sampler := NewSampler(dir, fixedClock)
	sampler.Reader = &Reader{
		DataDir:  dir,
		ProcRoot: root,
		RunCommand: func(context.Context) ([]byte, bool) {
			return []byte("ActiveState=active\nMainPID=1234\nNRestarts=0\n" +
				"ExecMainStartTimestampMonotonic=1000\n"), true
		},
	}
	sampler.Start()
	defer sampler.Stop()
	if got := sampler.Status(); got != StatusRecording {
		t.Fatalf("status after start = %q", got)
	}

	deadline := time.Now().Add(3 * time.Second)
	for {
		sampler.Store.mu.Lock()
		var count int
		err := sampler.Store.conn.QueryRow("SELECT COUNT(*) FROM samples").Scan(&count)
		sampler.Store.mu.Unlock()
		if err != nil {
			t.Fatalf("count: %v", err)
		}
		if count > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the loop never recorded a sample")
		}
		time.Sleep(10 * time.Millisecond)
	}

	sampler.Stop()
	if got := sampler.Status(); got != StatusDisabled {
		t.Errorf("status after stop = %q, want %q", got, StatusDisabled)
	}
	// Stop closed the store, so a further cycle must not resurrect it.
	sampler.Cycle()
	if got := sampler.Status(); got != StatusUnavailable {
		t.Errorf("status after a cycle on a closed store = %q", got)
	}
}

func textPointer(value string) *string { return &value }
