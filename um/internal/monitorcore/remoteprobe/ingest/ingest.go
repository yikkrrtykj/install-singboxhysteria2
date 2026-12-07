// Package ingest is the Go port of monitor-v2/web/remote_ingest.py: the machine
// ingest plane. It is the SERVER half of the frozen P6 wire contract and
// deliberately has no HTTP handler -- the HTTP layer owns only route dispatch
// and byte framing, and calls Handle with the exact received bytes plus the
// closed five-header map.
//
// Ordering inside Handle is load-bearing:
//
//  1. process-wide PRE-AUTH guard (identity-blind, bounded);
//  2. header grammar (five exact headers, canonical integer text);
//  3. registry lookup -- unknown/disabled identities perform the SAME dummy-key
//     HMAC work and get the SAME closed authentication failure;
//  4. HMAC-SHA256 over the frozen signature input, constant-time comparison;
//  5. transport freshness (sent_epoch within server_now +/- 300 s);
//  6. per-probe + authenticated-global token buckets, charged only AFTER
//     successful authentication;
//  7. body parse -> closed sample schema -> canonical re-encode == exact bytes;
//  8. one serialized store transaction for receipt verdict + admission.
//
// A machine-auth route has NO session, password or CSRF fallback. A DARK plane
// (no registry config) is reported through Configured(); the HTTP layer answers
// a plain 404 exactly like any unknown path.
package ingest

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"math"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/remoteprobe/registry"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/remoteprobe/store"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/remoteprobe/wire"
)

// The exact route and the five exact wire headers.
const (
	IngestMethod = wire.IngestMethod
	IngestPath   = wire.IngestPath

	HeaderProbeID   = wire.HeaderProbeID
	HeaderSentEpoch = wire.HeaderSentEpoch
	HeaderRun       = wire.HeaderRun
	HeaderSeq       = wire.HeaderSeq
	HeaderSignature = wire.HeaderSignature

	// IngestMaxBody is the exact 16 KiB route cap, enforced again before parse.
	IngestMaxBody = wire.MaxBodyBytes

	ContentTypeJSON = "application/json"

	SentEpochFreshnessSeconds = 300.0
	SampleEpochFutureSeconds  = 300.0
	SampleEpochAgeSeconds     = 7*86400.0 + 12*3600.0

	SeqMax = wire.SeqMax

	// Closed success vocabulary: {"v": 1, "result": "accepted"|"duplicate"}.
	SuccessVersion  = 1
	ResultAccepted  = "accepted"
	ResultDuplicate = "duplicate"
)

// Closed error tokens (one key, one token; never exception text).
const (
	ErrUnauthorized          = "unauthorized"
	ErrRateLimited           = "rate_limited" // 429, retryable
	ErrInvalidBody           = "invalid_body"
	ErrNonCanonical          = "non_canonical_body"
	ErrSampleEpochRange      = "sample_epoch_out_of_range"
	ErrSequenceNotIncreasing = "sequence_not_increasing"
	ErrEpochNotIncreasing    = "sample_epoch_not_increasing"
	ErrEquivocation          = "equivocation"
	ErrRemoteStore           = "remote_store_unavailable" // 503, retryable
	ErrRemoteRunCapacity     = "remote_run_capacity"      // 503, retryable
	ErrRemoteReceiptCapacity = "remote_receipt_capacity"
	ErrRemoteStorageCapacity = "remote_storage_capacity"
	ErrConfigInvalid         = "remote_config_invalid"

	ProbeReportingSeconds = 180.0

	// Framing vocabulary the HTTP layer shares (it owns the actual gates).
	ErrBadFraming      = "invalid_framing"
	ErrPayloadTooLarge = "payload_too_large"
	ErrContentType     = "unsupported_media_type"
)

// Authenticated token buckets (§10).
const (
	PerProbeRate  = 2.0
	PerProbeBurst = 120
	GlobalRate    = 20.0
	GlobalBurst   = 240
	PreAuthRate   = 40.0
	PreAuthBurst  = 600
	// MaxBuckets bounds the per-probe map (>= 64 identities, idle-evicted).
	MaxBuckets = 512
)

// Response is the closed (status, payload, extra headers) triple the HTTP layer
// serialises. Payload never contains secret material.
type Response struct {
	Status  int
	Payload map[string]any
	Headers [][2]string
}

// RetryAfter returns the Retry-After header value, if any.
func (r Response) RetryAfter() string {
	for _, header := range r.Headers {
		if header[0] == "Retry-After" {
			return header[1]
		}
	}
	return ""
}

// DefaultMonotonic is the monotonic clock the rate limiter uses.
func DefaultMonotonic() float64 { return float64(time.Now().UnixNano()) / 1e9 }

// DefaultWallClock is the wall clock for transport/sample epochs.
func DefaultWallClock() float64 { return float64(time.Now().Unix()) }

// TokenBucket is a bounded token bucket over an injectable clock.
type TokenBucket struct {
	rate  float64
	burst float64
	clock func() float64

	mu      sync.Mutex
	tokens  float64
	updated float64
}

// NewTokenBucket builds a bucket at full burst.
func NewTokenBucket(rate, burst float64, clock func() float64) *TokenBucket {
	if clock == nil {
		clock = DefaultMonotonic
	}
	return &TokenBucket{rate: rate, burst: burst, clock: clock,
		tokens: burst, updated: clock()}
}

// Rate returns the sustained refill rate.
func (b *TokenBucket) Rate() float64 { return b.rate }

// Burst returns the bucket capacity.
func (b *TokenBucket) Burst() float64 { return b.burst }

// Check consumes one token if available, returning (allowed, retry-after s).
func (b *TokenBucket) Check() (bool, float64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.clock()
	withToken := math.Min(b.burst, b.tokens+math.Max(0, now-b.updated)*b.rate)
	b.updated = math.Max(now, b.updated)
	if withToken >= 1.0 {
		b.tokens = withToken - 1.0
		return true, 0
	}
	b.tokens = withToken
	needed := (1.0 - withToken) / b.rate
	retryAfter := float64(int(needed))
	if needed != math.Trunc(needed) {
		retryAfter++
	}
	if retryAfter < 1 {
		retryAfter = 1
	}
	return false, retryAfter
}

// RateLimiter keeps per-probe buckets (created only for authenticated
// identities) plus one authenticated-global bucket, bounded to MaxBuckets with
// oldest-half idle eviction.
type RateLimiter struct {
	clock func() float64

	mu       sync.Mutex
	global   *TokenBucket
	perProbe map[string]*TokenBucket
}

// NewRateLimiter builds an empty limiter.
func NewRateLimiter(clock func() float64) *RateLimiter {
	if clock == nil {
		clock = DefaultMonotonic
	}
	return &RateLimiter{
		clock:    clock,
		global:   NewTokenBucket(GlobalRate, GlobalBurst, clock),
		perProbe: map[string]*TokenBucket{},
	}
}

// Bucket returns (creating on demand) the per-probe bucket.
func (l *RateLimiter) Bucket(probeID string) *TokenBucket {
	l.mu.Lock()
	defer l.mu.Unlock()
	bucket := l.perProbe[probeID]
	if bucket == nil {
		if len(l.perProbe) >= MaxBuckets {
			// Buckets hold no secrets and are rebuilt on demand, so eviction
			// loses at most one cadence window.
			keys := make([]string, 0, len(l.perProbe))
			for key := range l.perProbe {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			for _, key := range keys[:MaxBuckets/2] {
				delete(l.perProbe, key)
			}
		}
		bucket = NewTokenBucket(PerProbeRate, PerProbeBurst, l.clock)
		l.perProbe[probeID] = bucket
	}
	return bucket
}

// GlobalBucket is the authenticated-global bucket.
func (l *RateLimiter) GlobalBucket() *TokenBucket { return l.global }

// RegistrySource is the closed read/fence surface the ingest plane needs from
// the registry authority. *registry.Registry satisfies it; wiring may pass any
// implementation, and a nil registry means the plane is DARK for lookup (the
// HTTP layer answers 404 before Handle).
type RegistrySource interface {
	Lookup(probeID string) *registry.Entry
	Health() (state, subcode string)
	Entries() []*registry.Entry
	IdentityProblems() map[string]string
	Configured() bool
	// Live reloads the authority and runs fn under the publication fence.
	Live(fn func() error) error
}

// Options configures an Ingest plane.
type Options struct {
	Clock    func() float64
	Registry RegistrySource
	Store    *store.Store
	Limiter  *RateLimiter
}

// Ingest is the machine ingest plane: registry + store + limits + disposition.
type Ingest struct {
	clock    func() float64
	Registry RegistrySource
	Store    *store.Store
	Limiter  *RateLimiter
	Preauth  *TokenBucket

	mu               sync.Mutex
	capacityFailures map[string]string
	storeError       string
}

// New builds the ingest plane. A store that cannot open degrades only this
// plane (Store stays nil and Handle answers 503); core Monitor is untouched.
func New(dataDir string, opts Options) *Ingest {
	if opts.Clock == nil {
		opts.Clock = DefaultWallClock
	}
	if opts.Limiter == nil {
		opts.Limiter = NewRateLimiter(DefaultMonotonic)
	}
	if opts.Registry == nil {
		opts.Registry = registry.NewRegistry(registry.DefaultConfigPath, registry.DefaultKeyDir)
	}
	plane := &Ingest{
		clock:            opts.Clock,
		Registry:         opts.Registry,
		Store:            opts.Store,
		Limiter:          opts.Limiter,
		Preauth:          NewTokenBucket(PreAuthRate, PreAuthBurst, DefaultMonotonic),
		capacityFailures: map[string]string{},
	}
	if plane.Store == nil {
		opened, err := store.New(dataDir, plane.clock).Open()
		if err != nil {
			plane.storeError = ErrRemoteStore
		} else {
			plane.Store = opened
		}
	}
	return plane
}

// Close releases the owned store.
func (ing *Ingest) Close() {
	if ing.Store != nil {
		ing.Store.Close()
	}
}

// Configured reports whether the operator has configured the remote plane at
// all. False is the DARK default (the route answers a plain 404).
func (ing *Ingest) Configured() bool {
	if ing.Registry == nil {
		return false
	}
	return ing.Registry.Configured()
}

// -- status ------------------------------------------------------------------

// ProbeStatus is one closed probe status row.
type ProbeStatus struct {
	Status          string   `json:"status"`
	Subcode         *string  `json:"subcode"`
	LastSampleEpoch *float64 `json:"last_sample_epoch"`
	SiteLabel       *string  `json:"site_label"`
	PathLabel       *string  `json:"path_label"`
}

// PlaneStatus is the closed remote-plane status projection.
type PlaneStatus struct {
	Status           string                 `json:"status"`
	Subcode          *string                `json:"subcode"`
	ProbesConfigured int                    `json:"probes_configured"`
	SuspendedProbes  []string               `json:"suspended_probes"`
	Probes           map[string]ProbeStatus `json:"probes"`
	Store            *store.Status          `json:"store"`
}

// Status returns the closed remote-plane status. A store failure never touches
// the core History health object; this projection is remote-only.
func (ing *Ingest) Status() PlaneStatus {
	now := ing.clock()
	state, subcode := ing.Registry.Health()
	status := PlaneStatus{
		Status:           state,
		Subcode:          optionalString(subcode),
		Probes:           map[string]ProbeStatus{},
		SuspendedProbes:  []string{},
		ProbesConfigured: 0,
	}
	var storeStatus *store.Status
	times := map[string]float64{}
	failures := map[string]string{}
	if ing.Store != nil {
		snapshot, err := ing.Store.Status()
		if err != nil {
			ing.setStoreError(ErrRemoteStore)
		} else {
			storeStatus = snapshot
			sampleTimes, err := ing.Store.ProbeSampleTimes()
			if err != nil {
				ing.setStoreError(ErrRemoteStore)
			} else {
				times = sampleTimes
				ing.mu.Lock()
				for probeID := range ing.capacityFailures {
					id := probeID
					if code, err := ing.Store.CapacityCode(&id); err == nil && code == "" {
						delete(ing.capacityFailures, probeID)
					}
				}
				for probeID, code := range ing.capacityFailures {
					failures[probeID] = code
				}
				ing.mu.Unlock()
				ing.setStoreError("")
			}
		}
	}
	ordered := make([]string, 0, len(ing.Registry.Entries()))
	entries := ing.Registry.Entries()
	for _, entry := range entries {
		if !entry.Enabled {
			continue
		}
		probeID := entry.ProbeID
		epoch, hasEpoch := times[probeID]
		code := failures[probeID]
		if code == "" && ing.Store != nil && ing.storeErrorValue() == "" {
			id := probeID
			value, err := ing.Store.CapacityCode(&id)
			if err != nil {
				ing.setStoreError(ErrRemoteStore)
			}
			code = value
		}
		row := ProbeStatus{Status: "fresh"}
		switch {
		case ing.storeErrorValue() != "":
			row.Status = "degraded"
			row.Subcode = optionalString(ErrRemoteStore)
		case code != "":
			row.Status = "degraded"
			row.Subcode = optionalString(code)
		case !hasEpoch || now-epoch > ProbeReportingSeconds:
			row.Status = "source_unavailable"
			row.Subcode = optionalString("probe_not_reporting")
		case storeStatus != nil && storeStatus.BudgetPruned:
			row.Status = "degraded"
			row.Subcode = optionalString("remote_budget_pruned")
		}
		if hasEpoch {
			value := epoch
			row.LastSampleEpoch = &value
		}
		site := entry.SiteLabel
		path := entry.PathLabel
		row.SiteLabel = &site
		row.PathLabel = &path
		status.Probes[probeID] = row
		ordered = append(ordered, probeID)
	}
	problems := ing.Registry.IdentityProblems()
	problemIDs := make([]string, 0, len(problems))
	for probeID := range problems {
		problemIDs = append(problemIDs, probeID)
	}
	sort.Strings(problemIDs)
	for _, probeID := range problemIDs {
		status.Probes[probeID] = ProbeStatus{Status: "degraded",
			Subcode: optionalString(ErrConfigInvalid)}
		ordered = append(ordered, probeID)
	}
	status.ProbesConfigured = len(entries) + len(problems)
	if state == "ready" {
		status.Status, status.Subcode = "not_configured", nil
		if len(status.Probes) > 0 {
			status.Status = "fresh"
			for _, target := range []string{"degraded", "source_unavailable"} {
				for _, probeID := range ordered {
					if status.Probes[probeID].Status == target {
						status.Status = target
						status.Subcode = status.Probes[probeID].Subcode
						break
					}
				}
				if status.Status == target {
					break
				}
			}
		}
	}
	if status.Status != "not_configured" && ing.storeErrorValue() != "" {
		status.Status, status.Subcode = "degraded", optionalString(ErrRemoteStore)
	}
	for probeID, row := range status.Probes {
		if row.Subcode == nil {
			continue
		}
		switch *row.Subcode {
		case ErrRemoteRunCapacity, ErrRemoteReceiptCapacity, ErrRemoteStorageCapacity:
			status.SuspendedProbes = append(status.SuspendedProbes, probeID)
		}
	}
	sort.Strings(status.SuspendedProbes)
	status.Store = storeStatus
	return status
}

func (ing *Ingest) storeErrorValue() string {
	ing.mu.Lock()
	defer ing.mu.Unlock()
	return ing.storeError
}

func (ing *Ingest) setStoreError(code string) {
	ing.mu.Lock()
	defer ing.mu.Unlock()
	ing.storeError = code
}

func optionalString(value string) *string {
	if value == "" {
		return nil
	}
	copy := value
	return &copy
}

// RetainedSample is one bounded evidence row plus current operator labels.
type RetainedSample struct {
	Sample         map[string]any `json:"sample"`
	MappingRetired bool           `json:"mapping_retired"`
	SiteLabel      *string        `json:"site_label"`
	PathLabel      *string        `json:"path_label"`
}

// ReadSamples is the bounded internal retained-sample primitive. Labels are
// current operator assertions; retired mappings return no labels. Receipts are
// never evidence rows.
func (ing *Ingest) ReadSamples(startEpoch, endEpoch float64, probeID *string, limit int) ([]RetainedSample, error) {
	if ing.Registry != nil {
		var result []RetainedSample
		var readErr error
		liveErr := ing.Registry.Live(func() error {
			result, readErr = ing.readSamplesLive(startEpoch, endEpoch, probeID, limit)
			return nil
		})
		if liveErr != nil {
			return nil, liveErr
		}
		return result, readErr
	}
	return ing.readSamplesLive(startEpoch, endEpoch, probeID, limit)
}

func (ing *Ingest) readSamplesLive(startEpoch, endEpoch float64, probeID *string, limit int) ([]RetainedSample, error) {
	if ing.Store == nil {
		return nil, &store.Error{Code: store.CodeUnavailable}
	}
	samples, err := ing.Store.ReadSamples(startEpoch, endEpoch, probeID, limit)
	if err != nil {
		return nil, err
	}
	result := make([]RetainedSample, 0, len(samples))
	for _, sample := range samples {
		sampleProbeID, _ := sample["probe_id"].(string)
		entry := ing.Registry.Lookup(sampleProbeID)
		mapped := entry != nil && entry.Enabled
		row := RetainedSample{Sample: sample, MappingRetired: !mapped}
		if mapped {
			site := entry.SiteLabel
			path := entry.PathLabel
			row.SiteLabel = &site
			row.PathLabel = &path
		}
		result = append(result, row)
	}
	return result, nil
}

// -- the one machine entry point ---------------------------------------------

// Handle returns the closed ingest verdict. rawBody is the EXACT received byte
// string; headers is the closed five-key map the HTTP layer extracted. It never
// panics outward: every outcome is a closed status.
func (ing *Ingest) Handle(rawBody []byte, headers map[string]string, now *float64) Response {
	if allowed, retryAfter := ing.Preauth.Check(); !allowed {
		return rateLimited(retryAfter)
	}
	if ing.Registry != nil {
		var response Response
		liveErr := ing.Registry.Live(func() error {
			response = ing.handleLive(rawBody, headers, now)
			return nil
		})
		if liveErr != nil {
			return Response{Status: 503, Payload: map[string]any{"error": ErrConfigInvalid}}
		}
		return response
	}
	return ing.handleLive(rawBody, headers, now)
}

func (ing *Ingest) handleLive(rawBody []byte, headers map[string]string, now *float64) Response {
	nowValue := ing.clock()
	if now != nil {
		nowValue = *now
	}
	probeID := headers[HeaderProbeID]
	run := headers[HeaderRun]
	signature := headers[HeaderSignature]
	sentEpoch, sentOK := wire.ParseCanonicalInt(headers[HeaderSentEpoch], 0, SeqMax)
	seq, seqOK := wire.ParseCanonicalInt(headers[HeaderSeq], 1, SeqMax)
	if !wire.ValidProbeID(probeID) || !wire.ValidRun(run) || !sentOK || !seqOK || signature == "" {
		ing.dummyWork(rawBody, probeID, sentEpoch, sentOK, run, seq, seqOK)
		return unauthorized()
	}
	var entry *registry.Entry
	if ing.Registry != nil {
		entry = ing.Registry.Lookup(probeID)
	}
	if entry == nil || !entry.Enabled {
		// Unknown AND disabled identities do the same dummy-key HMAC work as
		// known ones: identical timing, identical response.
		ing.dummyWork(rawBody, probeID, sentEpoch, sentOK, run, seq, seqOK)
		return unauthorized()
	}
	if !wire.VerifySignature(entry.Key, probeID, sentEpoch, run, seq, rawBody, signature) {
		return unauthorized()
	}
	// Transport freshness: a captured request dies here, before storage work.
	if math.Abs(float64(sentEpoch)-nowValue) > SentEpochFreshnessSeconds {
		return unauthorized()
	}
	// Authenticated rate limits: the per-probe bucket is charged only now.
	allowed, retryAfter := ing.Limiter.Bucket(probeID).Check()
	if allowed {
		allowed, retryAfter = ing.Limiter.GlobalBucket().Check()
	}
	if !allowed {
		return rateLimited(retryAfter)
	}
	sample, err := wire.DecodeSample(rawBody)
	if err != nil {
		return Response{Status: 400, Payload: map[string]any{"error": ErrInvalidBody}}
	}
	if sample.ProbeID != probeID || sample.Run != run || sample.Seq != seq {
		return Response{Status: 400, Payload: map[string]any{"error": ErrInvalidBody}}
	}
	canonical, err := wire.CanonicalJSON(sample.Value())
	if err != nil || !bytes.Equal(canonical, rawBody) {
		return Response{Status: 400, Payload: map[string]any{"error": ErrNonCanonical}}
	}
	epoch := sample.SampleEpoch
	if ing.Store == nil {
		return Response{Status: 503, Payload: map[string]any{"error": ErrRemoteStore}}
	}
	verdict, err := ing.Store.Accept(probeID, run, seq, epoch, rawBody, &nowValue)
	if err == nil {
		switch verdict {
		case store.VerdictAccepted, store.VerdictDuplicate:
			ing.mu.Lock()
			delete(ing.capacityFailures, probeID)
			ing.mu.Unlock()
			return Response{Status: 200, Payload: map[string]any{
				"v": SuccessVersion, "result": verdict}}
		case store.VerdictSampleEpochOutOfRange:
			return Response{Status: 400, Payload: map[string]any{"error": verdict}}
		default:
			return Response{Status: 409, Payload: map[string]any{"error": verdict}}
		}
	}
	if code, ok := store.CodeOf(err); ok {
		switch code {
		case store.CodeRunCapacity, store.CodeReceiptCapacity, store.CodeStorageCapacity:
			ing.mu.Lock()
			ing.capacityFailures[probeID] = code
			ing.mu.Unlock()
			return Response{Status: 503, Payload: map[string]any{"error": code}}
		}
	}
	ing.setStoreError(ErrRemoteStore)
	return Response{Status: 503, Payload: map[string]any{"error": ErrRemoteStore}}
}

// -- helpers -----------------------------------------------------------------

func unauthorized() Response {
	return Response{Status: 401, Payload: map[string]any{"error": ErrUnauthorized}}
}

func rateLimited(retryAfter float64) Response {
	if retryAfter < 1 {
		retryAfter = 1
	}
	return Response{
		Status:  429,
		Payload: map[string]any{"error": ErrRateLimited},
		Headers: [][2]string{{"Retry-After", strconv.Itoa(int(math.Max(1, math.Trunc(retryAfter))))}},
	}
}

// dummyWork runs one real HMAC over the same frozen input with the dummy key, so
// an unknown identity costs the same as a known one.
func (ing *Ingest) dummyWork(rawBody []byte, probeID string, sentEpoch int64, sentOK bool, run string, seq int64, seqOK bool) {
	if !sentOK {
		sentEpoch = 0
	}
	if !seqOK {
		seq = 0
	}
	if !wire.ValidProbeID(probeID) {
		probeID = ""
	}
	if !wire.ValidRun(run) {
		run = ""
	}
	digest := sha256.Sum256(rawBody)
	message := "" +
		wire.Protocol + "\n" + wire.IngestMethod + "\n" + wire.IngestPath + "\n" +
		probeID + "\n" + strconv.FormatInt(sentEpoch, 10) + "\n" +
		run + "\n" + strconv.FormatInt(seq, 10) + "\n" +
		hex.EncodeToString(digest[:])
	mac := hmac.New(sha256.New, wire.DummyKey[:])
	_, _ = mac.Write([]byte(message))
	_ = mac.Sum(nil)
}
