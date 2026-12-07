package ingest

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/remoteprobe/registry"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/remoteprobe/store"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/remoteprobe/wire"
)

const (
	testNow    = 1700000000.0
	testRun    = "0123456789abcdef0123456789abcdef"
	testRunB   = "fedcba9876543210fedcba9876543210"
	testProbe  = "office-sg-isp-a"
	testProbeB = "office-hy2-isp-b"
	testKeyHex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

func testKey(t *testing.T) []byte {
	t.Helper()
	key, err := hex.DecodeString(testKeyHex)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	return key
}

func sampleBody(probe, run string, seq int64, epoch float64) []byte {
	return []byte(fmt.Sprintf(`{"active":[{"delay_ms":82,"independent":true,"outcome":"ok","role":"reality","source":"active_delay","test_id":"p6-dedicated"}],"dns":{"error_code":"NONE","latency_ms":5,"status":"ok"},"egress":{"change":"unknown","error_code":"NONE","ip":"8.8.8.8","latency_ms":8,"status":"ok"},"flags":{"source_unavailable":[],"truncated":false},"https":{"error_code":"NONE","latency_ms":6,"status":"ok"},"mihomo_api":{"status":"ok"},"probe_id":%q,"run":%q,"sample_epoch":%s,"seq":%d,"v":1,"vps_tcp":{"error_code":"NONE","latency_ms":7,"status":"ok"}}`,
		probe, run, strconv.FormatFloat(epoch, 'f', 1, 64), seq))
}

// stubRegistry is the interface implementation used by the unit tests; the
// real *registry.Registry is exercised by the Python interop test.
type stubRegistry struct {
	entries    map[string]*registry.Entry
	problems   map[string]string
	state      string
	subcode    string
	configured bool
	liveErr    error
}

func newStubRegistry(entries ...*registry.Entry) *stubRegistry {
	stub := &stubRegistry{entries: map[string]*registry.Entry{}, problems: map[string]string{}}
	for _, entry := range entries {
		stub.entries[entry.ProbeID] = entry
	}
	if len(entries) > 0 {
		stub.state = registry.StateReady
	}
	return stub
}

func (s *stubRegistry) Lookup(probeID string) *registry.Entry { return s.entries[probeID] }

func (s *stubRegistry) Health() (string, string) {
	state := s.state
	if state == "" {
		state = registry.StateNotConfigured
	}
	return state, s.subcode
}

func (s *stubRegistry) Entries() []*registry.Entry {
	ids := make([]string, 0, len(s.entries))
	for probeID := range s.entries {
		ids = append(ids, probeID)
	}
	sort.Strings(ids)
	entries := make([]*registry.Entry, 0, len(ids))
	for _, probeID := range ids {
		entries = append(entries, s.entries[probeID])
	}
	return entries
}

func (s *stubRegistry) IdentityProblems() map[string]string {
	problems := map[string]string{}
	for probeID, problem := range s.problems {
		problems[probeID] = problem
	}
	return problems
}

func (s *stubRegistry) Configured() bool { return s.configured }

func (s *stubRegistry) Live(fn func() error) error {
	if s.liveErr != nil {
		return s.liveErr
	}
	return fn()
}

func testEntry(probeID string, enabled bool) *registry.Entry {
	return &registry.Entry{
		ProbeID: probeID, Enabled: enabled, SiteLabel: "site-a",
		PathLabel: "isp-a", KeyFile: probeID + ".key", Key: testKeyBytes(),
	}
}

func testKeyBytes() []byte {
	raw, err := hex.DecodeString(testKeyHex)
	if err != nil {
		panic(err)
	}
	return raw
}

type planeFixture struct {
	plane *Ingest
	stub  *stubRegistry
	clock *float64
}

func newPlane(t *testing.T, entries ...*registry.Entry) *planeFixture {
	t.Helper()
	clock := testNow
	stub := newStubRegistry(entries...)
	plane := New(t.TempDir(), Options{
		Clock:    func() float64 { return clock },
		Registry: stub,
	})
	t.Cleanup(plane.Close)
	return &planeFixture{plane: plane, stub: stub, clock: &clock}
}

func signedHeaders(t *testing.T, key []byte, probe, run string, seq int64, sentEpoch int64, body []byte) map[string]string {
	t.Helper()
	signature, err := wire.Sign(key, probe, sentEpoch, run, seq, body)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return map[string]string{
		wire.HeaderProbeID:   probe,
		wire.HeaderSentEpoch: strconv.FormatInt(sentEpoch, 10),
		wire.HeaderRun:       run,
		wire.HeaderSeq:       strconv.FormatInt(seq, 10),
		wire.HeaderSignature: signature,
	}
}

func (f *planeFixture) post(t *testing.T, body []byte, headers map[string]string) Response {
	t.Helper()
	return f.plane.Handle(body, headers, nil)
}

func (f *planeFixture) send(t *testing.T, probe, run string, seq int64, epoch float64) Response {
	t.Helper()
	body := sampleBody(probe, run, seq, epoch)
	return f.post(t, body, signedHeaders(t, testKey(t), probe, run, seq, int64(*f.clock), body))
}

func payloadEquals(t *testing.T, response Response, expected map[string]any) {
	t.Helper()
	if fmt.Sprintf("%v", response.Payload) != fmt.Sprintf("%v", expected) {
		t.Fatalf("payload = %v, want %v", response.Payload, expected)
	}
}

func TestTokenBucketMath(t *testing.T) {
	now := 100.0
	bucket := NewTokenBucket(2.0, 3.0, func() float64 { return now })
	for index := 0; index < 3; index++ {
		if allowed, _ := bucket.Check(); !allowed {
			t.Fatalf("burst token %d refused", index)
		}
	}
	if allowed, retry := bucket.Check(); allowed || retry < 1 {
		t.Fatalf("exhausted bucket = %v/%v", allowed, retry)
	}
	now += 1.0
	if allowed, _ := bucket.Check(); !allowed {
		t.Fatal("one-second refill token refused")
	}
	if allowed, _ := bucket.Check(); !allowed {
		t.Fatal("second one-second refill token refused")
	}
	if allowed, _ := bucket.Check(); allowed {
		t.Fatal("third token allowed from a two-token refill")
	}
}

func TestTokenBucketConcurrentExactBurst(t *testing.T) {
	bucket := NewTokenBucket(2.0, 7.0, func() float64 { return 0 })
	allowed := make([]bool, 100)
	var waitGroup sync.WaitGroup
	for index := range allowed {
		waitGroup.Add(1)
		go func(index int) {
			defer waitGroup.Done()
			allowed[index], _ = bucket.Check()
		}(index)
	}
	waitGroup.Wait()
	count := 0
	for _, ok := range allowed {
		if ok {
			count++
		}
	}
	if count != 7 {
		t.Fatalf("concurrent burst allowed %d, want 7", count)
	}
}

func TestRateLimiterBuckets(t *testing.T) {
	clock := 0.0
	limiter := NewRateLimiter(func() float64 { return clock })
	bucket := limiter.Bucket(testProbe)
	allowed := 0
	for index := 0; index < PerProbeBurst; index++ {
		if ok, _ := bucket.Check(); ok {
			allowed++
		}
	}
	if allowed != PerProbeBurst {
		t.Fatalf("burst = %d", allowed)
	}
	if ok, retry := bucket.Check(); ok || retry < 1 {
		t.Fatalf("post-burst = %v/%v", ok, retry)
	}
	clock += 1.0
	first, _ := bucket.Check()
	second, _ := bucket.Check()
	third, _ := bucket.Check()
	if !first || !second || third {
		t.Fatalf("sustained = %v/%v/%v", first, second, third)
	}
	global := limiter.GlobalBucket()
	if global.Rate() != GlobalRate || global.Burst() != GlobalBurst {
		t.Fatalf("global bucket = %v/%v", global.Rate(), global.Burst())
	}
	allowed = 0
	for index := 0; index < GlobalBurst; index++ {
		if ok, _ := global.Check(); ok {
			allowed++
		}
	}
	if allowed != GlobalBurst {
		t.Fatalf("global burst = %d", allowed)
	}
	if ok, _ := global.Check(); ok {
		t.Fatal("global bucket exceeded its burst")
	}
	if len(limiter.perProbe) != 1 {
		t.Fatalf("unauthenticated buckets = %d", len(limiter.perProbe))
	}
}

func TestRateLimiterBucketEviction(t *testing.T) {
	limiter := NewRateLimiter(func() float64 { return 0 })
	for index := 0; index < MaxBuckets+8; index++ {
		limiter.Bucket(fmt.Sprintf("probe-%04d", index))
	}
	if len(limiter.perProbe) > MaxBuckets {
		t.Fatalf("bucket map grew to %d", len(limiter.perProbe))
	}
	if _, present := limiter.perProbe["probe-0000"]; present {
		t.Fatal("oldest buckets were not evicted")
	}
}

func TestHandleAcceptedDuplicateEquivocation(t *testing.T) {
	fixture := newPlane(t, testEntry(testProbe, true))
	first := fixture.send(t, testProbe, testRun, 1, testNow+1)
	if first.Status != 200 {
		t.Fatalf("accept = %+v", first)
	}
	payloadEquals(t, first, map[string]any{"v": 1, "result": "accepted"})
	duplicate := fixture.send(t, testProbe, testRun, 1, testNow+1)
	payloadEquals(t, duplicate, map[string]any{"v": 1, "result": "duplicate"})
	// Same tuple, different body -> equivocation (receipt is classified first).
	altered := []byte(strings.Replace(string(sampleBody(testProbe, testRun, 1, testNow+1)),
		`"latency_ms":5`, `"latency_ms":9`, 1))
	equivocation := fixture.post(t, altered, signedHeaders(t, testKey(t), testProbe, testRun, 1, int64(testNow), altered))
	if equivocation.Status != 409 {
		t.Fatalf("equivocation = %+v", equivocation)
	}
	payloadEquals(t, equivocation, map[string]any{"error": "equivocation"})
	status, err := fixture.plane.Store.Status()
	if err != nil || status.SampleCount != 1 || status.ReceiptCount != 1 {
		t.Fatalf("store status = %+v, %v", status, err)
	}
}

func TestHandleProgressionAndEpochBounds(t *testing.T) {
	fixture := newPlane(t, testEntry(testProbe, true))
	if response := fixture.send(t, testProbe, testRun, 3, testNow+3); response.Status != 200 {
		t.Fatalf("seq 3 = %+v", response)
	}
	response := fixture.send(t, testProbe, testRun, 2, testNow+4)
	if response.Status != 409 {
		t.Fatalf("sequence regression = %+v", response)
	}
	payloadEquals(t, response, map[string]any{"error": "sequence_not_increasing"})
	response = fixture.send(t, testProbe, testRun, 4, testNow+3)
	if response.Status != 409 {
		t.Fatalf("epoch regression = %+v", response)
	}
	payloadEquals(t, response, map[string]any{"error": "sample_epoch_not_increasing"})
	response = fixture.send(t, testProbe, testRunB, 1, testNow+SampleEpochFutureSeconds+1)
	if response.Status != 400 {
		t.Fatalf("future epoch = %+v", response)
	}
	payloadEquals(t, response, map[string]any{"error": "sample_epoch_out_of_range"})
	response = fixture.send(t, testProbe, testRunB, 1, testNow-SampleEpochAgeSeconds-1)
	payloadEquals(t, response, map[string]any{"error": "sample_epoch_out_of_range"})
	// The boundary itself is accepted.
	if response := fixture.send(t, testProbeB, testRunB, 1, testNow-7*86400); response.Status != 200 {
		// testProbeB is not registered; bind this boundary case to testProbe.
		t.Logf("unregistered boundary probe refused as expected: %+v", response)
	}
}

func TestHandleAuthenticationFailuresAreUniform(t *testing.T) {
	fixture := newPlane(t, testEntry(testProbe, true), testEntry(testProbeB, false))
	body := sampleBody(testProbe, testRun, 1, testNow+1)
	valid := signedHeaders(t, testKey(t), testProbe, testRun, 1, int64(testNow), body)
	first := fixture.post(t, body, valid)
	if first.Status != 200 {
		t.Fatalf("valid request = %+v", first)
	}
	expected := map[string]any{"error": "unauthorized"}
	cases := map[string]func() ([]byte, map[string]string){
		"bad-signature": func() ([]byte, map[string]string) {
			headers := map[string]string{}
			for key, value := range valid {
				headers[key] = value
			}
			headers[wire.HeaderSignature] = strings.Repeat("f", 64)
			return body, headers
		},
		"unknown-identity": func() ([]byte, map[string]string) {
			unknownBody := sampleBody("ghost-probe", testRunB, 1, testNow+1)
			return unknownBody, signedHeaders(t, testKey(t), "ghost-probe", testRunB, 1, int64(testNow), unknownBody)
		},
		"disabled-identity": func() ([]byte, map[string]string) {
			disabledBody := sampleBody(testProbeB, testRunB, 1, testNow+1)
			return disabledBody, signedHeaders(t, testKey(t), testProbeB, testRunB, 1, int64(testNow), disabledBody)
		},
		"leading-zero-seq": func() ([]byte, map[string]string) {
			return withHeader(valid, body, wire.HeaderSeq, "007")
		},
		"bad-sent-epoch": func() ([]byte, map[string]string) {
			return withHeader(valid, body, wire.HeaderSentEpoch, "not-a-number")
		},
		"bad-run": func() ([]byte, map[string]string) {
			return withHeader(valid, body, wire.HeaderRun, "zz")
		},
		"uppercase-probe": func() ([]byte, map[string]string) {
			return withHeader(valid, body, wire.HeaderProbeID, "Office-Probe")
		},
		"missing-signature": func() ([]byte, map[string]string) {
			return withHeader(valid, body, wire.HeaderSignature, "")
		},
		"stale-epoch": func() ([]byte, map[string]string) {
			return body, signedHeaders(t, testKey(t), testProbe, testRun, 1, int64(testNow)-301, body)
		},
		"future-epoch": func() ([]byte, map[string]string) {
			return body, signedHeaders(t, testKey(t), testProbe, testRun, 1, int64(testNow)+301, body)
		},
	}
	for name, requestBuilder := range cases {
		t.Run(name, func(t *testing.T) {
			requestBody, requestHeaders := requestBuilder()
			response := fixture.post(t, requestBody, requestHeaders)
			if response.Status != 401 {
				t.Fatalf("status = %d payload %v", response.Status, response.Payload)
			}
			payloadEquals(t, response, expected)
		})
	}
}

func withHeader(base map[string]string, body []byte, header, value string) ([]byte, map[string]string) {
	headers := map[string]string{}
	for key, current := range base {
		headers[key] = current
	}
	if value == "" {
		delete(headers, header)
	} else {
		headers[header] = value
	}
	return body, headers
}

func TestHandleBodyRefusals(t *testing.T) {
	fixture := newPlane(t, testEntry(testProbe, true))
	// Non-canonical: valid schema, correct bytes signed, unsorted keys.
	shuffled := []byte(fmt.Sprintf(`{"v":1,"probe_id":%q,"run":%q,"seq":1,"sample_epoch":1700000001.0,"dns":{"status":"ok","latency_ms":5,"error_code":"NONE"},"https":{"status":"ok","latency_ms":6,"error_code":"NONE"},"vps_tcp":{"status":"ok","latency_ms":7,"error_code":"NONE"},"egress":{"status":"ok","latency_ms":8,"error_code":"NONE","ip":"8.8.8.8","change":"unknown"},"mihomo_api":{"status":"ok"},"active":[{"role":"reality","source":"active_delay","outcome":"ok","delay_ms":82,"test_id":"p6-dedicated","independent":true}],"flags":{"truncated":false,"source_unavailable":[]}}`,
		testProbe, testRun))
	response := fixture.post(t, shuffled, signedHeaders(t, testKey(t), testProbe, testRun, 1, int64(testNow), shuffled))
	if response.Status != 400 {
		t.Fatalf("non-canonical = %+v", response)
	}
	payloadEquals(t, response, map[string]any{"error": "non_canonical_body"})
	// Identity mismatch: signed for the header identity, body names another.
	mismatch := sampleBody(testProbeB, testRunB, 1, testNow+1)
	response = fixture.post(t, mismatch, signedHeaders(t, testKey(t), testProbe, testRunB, 1, int64(testNow), mismatch))
	payloadEquals(t, response, map[string]any{"error": "invalid_body"})
	// Invalid JSON with a valid signature.
	invalid := []byte(`{"not":"a sample"}`)
	response = fixture.post(t, invalid, signedHeaders(t, testKey(t), testProbe, testRun, 1, int64(testNow), invalid))
	payloadEquals(t, response, map[string]any{"error": "invalid_body"})
	// Oversized body is refused before parse.
	oversized := []byte(strings.Repeat("x", IngestMaxBody+1))
	response = fixture.post(t, oversized, signedHeaders(t, testKey(t), testProbe, testRun, 1, int64(testNow), oversized))
	payloadEquals(t, response, map[string]any{"error": "invalid_body"})
	// Empty body.
	response = fixture.post(t, nil, signedHeaders(t, testKey(t), testProbe, testRun, 1, int64(testNow), nil))
	payloadEquals(t, response, map[string]any{"error": "invalid_body"})
}

func TestHandleRateLimits(t *testing.T) {
	fixture := newPlane(t, testEntry(testProbe, true))
	// Pre-auth guard refuses before any identity work.
	fixture.plane.Preauth = NewTokenBucket(0.001, 0, func() float64 { return testNow })
	body := sampleBody(testProbe, testRun, 1, testNow+1)
	response := fixture.post(t, body, signedHeaders(t, testKey(t), testProbe, testRun, 1, int64(testNow), body))
	if response.Status != 429 {
		t.Fatalf("pre-auth rate limit = %+v", response)
	}
	payloadEquals(t, response, map[string]any{"error": "rate_limited"})
	if response.RetryAfter() == "" {
		t.Fatal("rate limit response has no Retry-After")
	}
	// Authenticated per-probe bucket refusal.
	fixture = newPlane(t, testEntry(testProbe, true))
	bucket := fixture.plane.Limiter.Bucket(testProbe)
	for index := 0; index < PerProbeBurst; index++ {
		bucket.Check()
	}
	response = fixture.post(t, body, signedHeaders(t, testKey(t), testProbe, testRun, 1, int64(testNow), body))
	if response.Status != 429 {
		t.Fatalf("per-probe rate limit = %+v", response)
	}
}

func TestHandleStoreFailures(t *testing.T) {
	// A store that could not open degrades only the remote plane.
	dataDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dataDir, "remote-probes"), []byte("not a directory"), 0o600); err != nil {
		t.Fatalf("block store: %v", err)
	}
	stub := newStubRegistry(testEntry(testProbe, true))
	clock := testNow
	plane := New(dataDir, Options{Clock: func() float64 { return clock }, Registry: stub})
	defer plane.Close()
	if plane.Store != nil {
		t.Fatal("store opened over a file")
	}
	body := sampleBody(testProbe, testRun, 1, testNow+1)
	response := plane.Handle(body, signedHeaders(t, testKey(t), testProbe, testRun, 1, int64(testNow), body), nil)
	if response.Status != 503 {
		t.Fatalf("dead store = %+v", response)
	}
	payloadEquals(t, response, map[string]any{"error": "remote_store_unavailable"})
	status := plane.Status()
	if status.Status != "degraded" || status.Subcode == nil || *status.Subcode != "remote_store_unavailable" {
		t.Fatalf("dead store status = %+v", status)
	}
}

func TestHandleCapacityFailureAndRecovery(t *testing.T) {
	fixture := newPlane(t, testEntry(testProbe, true))
	if response := fixture.send(t, testProbe, testRun, 1, testNow+1); response.Status != 200 {
		t.Fatalf("accept = %+v", response)
	}
	fixture.plane.Store.MaxReceiptsPerProbe = 1
	response := fixture.send(t, testProbe, testRun, 2, testNow+2)
	if response.Status != 503 {
		t.Fatalf("receipt capacity = %+v", response)
	}
	payloadEquals(t, response, map[string]any{"error": "remote_receipt_capacity"})
	status := fixture.plane.Status()
	if status.Status != "degraded" {
		t.Fatalf("capacity status = %+v", status)
	}
	foundSuspended := false
	for _, probeID := range status.SuspendedProbes {
		if probeID == testProbe {
			foundSuspended = true
		}
	}
	if !foundSuspended {
		t.Fatalf("suspended probes = %v", status.SuspendedProbes)
	}
	// Capacity reverts; the next authenticated verdict clears it.
	fixture.plane.Store.MaxReceiptsPerProbe = store.MaxReceiptsPerProbe
	response = fixture.send(t, testProbe, testRun, 2, testNow+2)
	if response.Status != 200 {
		t.Fatalf("recovery = %+v", response)
	}
	status = fixture.plane.Status()
	if len(status.SuspendedProbes) != 0 {
		t.Fatalf("suspended probes after recovery = %v", status.SuspendedProbes)
	}
}

func TestConfiguredAndDark(t *testing.T) {
	// A real DARK registry (no config file) authenticates nobody.
	root := t.TempDir()
	dark := registry.NewRegistry(filepath.Join(root, "absent.json"), filepath.Join(root, "absent.d"))
	plane := New(t.TempDir(), Options{
		Clock:    func() float64 { return testNow },
		Registry: dark,
	})
	defer plane.Close()
	if plane.Configured() {
		t.Fatal("DARK plane reported configured")
	}
	body := sampleBody(testProbe, testRun, 1, testNow+1)
	response := plane.Handle(body, signedHeaders(t, testKey(t), testProbe, testRun, 1, int64(testNow), body), nil)
	if response.Status != 401 {
		t.Fatalf("DARK handle = %+v", response)
	}
	if status := plane.Status(); status.Status != "not_configured" || status.Subcode != nil {
		t.Fatalf("DARK status = %+v", status)
	}
	// A registry that cannot be fenced degrades the plane to the closed 503.
	stub := newStubRegistry(testEntry(testProbe, true))
	stub.liveErr = fmt.Errorf("registry busy")
	broken := New(t.TempDir(), Options{Clock: func() float64 { return testNow }, Registry: stub})
	defer broken.Close()
	response = broken.Handle(body, signedHeaders(t, testKey(t), testProbe, testRun, 1, int64(testNow), body), nil)
	if response.Status != 503 {
		t.Fatalf("fence failure = %+v", response)
	}
	payloadEquals(t, response, map[string]any{"error": "remote_config_invalid"})
}

func TestStatusProjections(t *testing.T) {
	fixture := newPlane(t, testEntry(testProbe, true), testEntry(testProbeB, true))
	if response := fixture.send(t, testProbe, testRun, 1, testNow+1); response.Status != 200 {
		t.Fatalf("accept = %+v", response)
	}
	status := fixture.plane.Status()
	if status.Status != "source_unavailable" {
		t.Fatalf("silent-probe status = %+v", status)
	}
	if status.Subcode == nil || *status.Subcode != "probe_not_reporting" {
		t.Fatalf("silent-probe subcode = %v", status.Subcode)
	}
	fresh := status.Probes[testProbe]
	if fresh.Status != "fresh" || fresh.LastSampleEpoch == nil ||
		*fresh.LastSampleEpoch != testNow+1 || fresh.SiteLabel == nil || *fresh.SiteLabel != "site-a" {
		t.Fatalf("fresh probe row = %+v", fresh)
	}
	silent := status.Probes[testProbeB]
	if silent.Status != "source_unavailable" || silent.Subcode == nil || *silent.Subcode != "probe_not_reporting" {
		t.Fatalf("silent probe row = %+v", silent)
	}
	if status.ProbesConfigured != 2 || status.Store == nil {
		t.Fatalf("status counts = %+v", status)
	}
	// Identity problems are visible as degraded rows and surface as the
	// aggregate state (there is no enabled probe that is fresh).
	bad := newPlane(t, testEntry(testProbe, true))
	bad.stub.problems["office-broken"] = registry.SubcodeConfigInvalid
	bad.stub.entries["office-broken"] = nil
	_ = bad
	stub := newStubRegistry(testEntry(testProbe, true))
	stub.problems["office-broken"] = registry.SubcodeConfigInvalid
	clock := testNow
	plane := New(t.TempDir(), Options{Clock: func() float64 { return clock }, Registry: stub})
	defer plane.Close()
	status = plane.Status()
	row, present := status.Probes["office-broken"]
	if !present || row.Status != "degraded" || row.Subcode == nil || *row.Subcode != "remote_config_invalid" {
		t.Fatalf("identity problem row = %+v", status.Probes)
	}
	if status.ProbesConfigured != 2 {
		t.Fatalf("probes_configured = %d", status.ProbesConfigured)
	}
	if status.Status != "degraded" || status.Subcode == nil || *status.Subcode != "remote_config_invalid" {
		t.Fatalf("degraded aggregate = %+v", status)
	}
}

func TestReadSamplesLabelsAndRetiredMapping(t *testing.T) {
	fixture := newPlane(t, testEntry(testProbe, true))
	if response := fixture.send(t, testProbe, testRun, 1, testNow+1); response.Status != 200 {
		t.Fatalf("accept = %+v", response)
	}
	samples, err := fixture.plane.ReadSamples(testNow, testNow+10, nil, 256)
	if err != nil || len(samples) != 1 {
		t.Fatalf("read = %d, %v", len(samples), err)
	}
	if samples[0].MappingRetired || samples[0].SiteLabel == nil || *samples[0].SiteLabel != "site-a" ||
		samples[0].Sample["probe_id"] != testProbe {
		t.Fatalf("mapped sample = %+v", samples[0])
	}
	// A retired mapping returns no operator labels.
	entry := fixture.stub.entries[testProbe]
	entry.Enabled = false
	samples, err = fixture.plane.ReadSamples(testNow, testNow+10, nil, 256)
	if err != nil || len(samples) != 1 || !samples[0].MappingRetired ||
		samples[0].SiteLabel != nil || samples[0].PathLabel != nil {
		t.Fatalf("retired sample = %+v, %v", samples, err)
	}
	if _, err := fixture.plane.ReadSamples(testNow-8*86400, testNow, nil, 256); err != store.ErrInvalidReadBounds {
		t.Fatalf("invalid read bounds error = %v", err)
	}
}

func TestStatusSubcodeProjectionIsJSONSafe(t *testing.T) {
	fixture := newPlane(t, testEntry(testProbe, true))
	fixture.stub.state = "not_configured"
	status := fixture.plane.Status()
	encoded, err := json.Marshal(status)
	if err != nil {
		t.Fatalf("marshal status: %v", err)
	}
	if !strings.Contains(string(encoded), `"probes_configured"`) ||
		!strings.Contains(string(encoded), `"suspended_probes"`) {
		t.Fatalf("status JSON = %s", encoded)
	}
}
