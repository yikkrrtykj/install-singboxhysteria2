package e3broker

// The TTL caches, single-flight and breaker in front of the privileged plane.
//
// Ported from `monitor-v2/web/e3_broker.py`. The failure modes this file prevents are
// all invisible in a happy-path test:
//
//   - a cache that serves a STALE "management_active: true" as if it were current turns
//     a dead helper into a writable UI;
//   - a missing single-flight lets a burst of dashboard tabs become a burst of RPCs to
//     a root-owned daemon;
//   - a breaker that a HELPER VERDICT counts as a transport failure pins itself open on
//     a working daemon;
//   - a snapshot captured before a confirmed mutation can repopulate an invalidated
//     cache and show the pre-mutation world as truth.
//
// Every one of those is a rule below, and every rule has a test.

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// Transport names the freshness of a read.
const (
	Fresh       = "fresh"
	Stale       = "stale"
	Unavailable = "unavailable"
)

const (
	statusOp = "management.status"
	listOp   = "client.list"
	exportOp = "client.export"
)

// Caller is the transport the broker drives. It is an interface so the broker's rules
// can be tested without a socket, and so the REAL client is the only thing a production
// build wires in.
type Caller interface {
	Call(ctx context.Context, op string, payload map[string]any,
		actor map[string]string) (map[string]any, error)
}

// VerdictError is a helper `ok:false` answer, mapped through the error table by the
// HTTP layer. It is NOT a transport failure and never touches the breaker.
type VerdictError struct {
	Code      string
	Stage     string
	Retriable bool
	Detail    string
	RequestID string
}

func (e *VerdictError) Error() string {
	return fmt.Sprintf("helper verdict %s at %s", e.Code, e.Stage)
}

// Result is one read outcome: a transport state plus, when available, the HELPER's full
// envelope. VerdictError is set only when the transport worked and the helper refused.
type Result struct {
	Transport string
	Payload   map[string]any
	AsOf      float64
	Verdict   *VerdictError
}

// BrokerUnavailable is the refusal for a mutation that must not be dispatched.
type BrokerUnavailable struct{ Reason string }

func (e *BrokerUnavailable) Error() string { return e.Reason }

// Options configure a broker. Zero values select the oracle's numbers.
type Options struct {
	StatusTTL       time.Duration
	ListTTL         time.Duration
	BreakerFailures int
	BreakerOpen     time.Duration
	Clock           func() time.Time
}

// Broker is safe for concurrent use.
type Broker struct {
	client Caller
	opts   Options

	statusFlight sync.Mutex
	listFlight   sync.Mutex

	mu                sync.Mutex
	statusCache       *cacheEntry
	listCache         *cacheEntry
	statusAttemptedAt time.Time
	listAttemptedAt   time.Time
	failures          int
	state             string
	openedAt          time.Time
	statusEpoch       int64
	listEpoch         int64
}

type cacheEntry struct {
	payload  map[string]any
	fetched  time.Time
	fetchedW float64
}

// New builds a broker.
func New(client Caller, options Options) *Broker {
	if options.StatusTTL <= 0 {
		options.StatusTTL = 2 * time.Second
	}
	if options.ListTTL <= 0 {
		options.ListTTL = 5 * time.Second
	}
	if options.BreakerFailures <= 0 {
		options.BreakerFailures = 3
	}
	if options.BreakerOpen <= 0 {
		options.BreakerOpen = 10 * time.Second
	}
	if options.Clock == nil {
		options.Clock = time.Now
	}
	return &Broker{client: client, opts: options, state: "closed"}
}

// BreakerState reports closed / open / half-open.
func (b *Broker) BreakerState() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.state
}

// Status is GET /api/v1/management/status's read.
func (b *Broker) Status(force bool) Result {
	now := b.opts.Clock()
	b.mu.Lock()
	cache := b.statusCache
	transport := serve(cache, now, b.opts.StatusTTL)
	b.mu.Unlock()
	if transport == Fresh && !force {
		return result(transport, cache)
	}

	b.statusFlight.Lock()
	defer b.statusFlight.Unlock()
	now = b.opts.Clock()
	b.mu.Lock()
	cache = b.statusCache
	transport = serve(cache, now, b.opts.StatusTTL)
	if transport == Fresh && !force {
		b.mu.Unlock()
		return result(transport, cache)
	}
	if !force && now.Sub(b.statusAttemptedAt) < b.opts.StatusTTL {
		b.mu.Unlock()
		return result(staleOrUnavailable(cache), cache)
	}
	if b.state == "open" {
		if now.Sub(b.openedAt) < b.opts.BreakerOpen {
			b.mu.Unlock()
			return result(staleOrUnavailable(cache), cache)
		}
		b.state = "half-open"
	} else if b.state == "half-open" {
		// Unreachable while the prober holds the flight lock; do not add a probe.
		b.mu.Unlock()
		return result(staleOrUnavailable(cache), cache)
	}
	epoch := b.statusEpoch
	b.mu.Unlock()

	verdict, err := b.client.Call(context.Background(), statusOp, nil, nil)
	if err != nil {
		now = b.opts.Clock()
		b.mu.Lock()
		b.failures++
		if epoch == b.statusEpoch {
			b.statusAttemptedAt = now
		}
		if b.state == "half-open" || b.failures >= b.opts.BreakerFailures {
			b.state = "open"
			b.openedAt = now
		}
		cache = b.statusCache
		state := staleOrUnavailable(cache)
		b.mu.Unlock()
		return result(state, cache)
	}

	if verdict["ok"] == false {
		// The transport works. A semantic refusal ends the failure streak and leaves
		// the last-known-good cache untouched.
		b.mu.Lock()
		b.failures = 0
		b.state = "closed"
		if epoch == b.statusEpoch {
			b.statusAttemptedAt = b.opts.Clock()
		}
		b.mu.Unlock()
		return verdictResult(verdict)
	}

	now = b.opts.Clock()
	b.mu.Lock()
	b.failures = 0
	b.state = "closed"
	if epoch != b.statusEpoch {
		cache = b.statusCache
		state := staleOrUnavailable(cache)
		b.mu.Unlock()
		return result(state, cache)
	}
	b.statusAttemptedAt = now
	b.statusCache = &cacheEntry{payload: verdict, fetched: now,
		fetchedW: wallClock()}
	entry := b.statusCache
	b.mu.Unlock()
	return result(Fresh, entry)
}

// ListClients is GET /api/v1/clients's read.
func (b *Broker) ListClients(force bool) Result {
	now := b.opts.Clock()
	b.mu.Lock()
	cache := b.listCache
	transport := serve(cache, now, b.opts.ListTTL)
	breaker := b.state
	b.mu.Unlock()
	if transport == Fresh && !force {
		return result(transport, cache)
	}

	b.listFlight.Lock()
	defer b.listFlight.Unlock()
	now = b.opts.Clock()
	b.mu.Lock()
	cache = b.listCache
	transport = serve(cache, now, b.opts.ListTTL)
	breaker = b.state
	if transport == Fresh && !force {
		b.mu.Unlock()
		return result(transport, cache)
	}
	if breaker != "closed" {
		b.mu.Unlock()
		return result(staleOrUnavailable(cache), cache)
	}
	if !force && now.Sub(b.listAttemptedAt) < b.opts.ListTTL {
		b.mu.Unlock()
		return result(staleOrUnavailable(cache), cache)
	}
	epoch := b.listEpoch
	b.mu.Unlock()

	verdict, err := b.client.Call(context.Background(), listOp, nil, nil)
	if err != nil {
		b.mu.Lock()
		if epoch == b.listEpoch {
			b.listAttemptedAt = b.opts.Clock()
		}
		cache = b.listCache
		state := staleOrUnavailable(cache)
		b.mu.Unlock()
		return result(state, cache)
	}
	if verdict["ok"] == false {
		b.mu.Lock()
		if epoch == b.listEpoch {
			b.listAttemptedAt = b.opts.Clock()
		}
		b.mu.Unlock()
		return verdictResult(verdict)
	}

	now = b.opts.Clock()
	b.mu.Lock()
	if epoch != b.listEpoch {
		cache = b.listCache
		state := staleOrUnavailable(cache)
		b.mu.Unlock()
		return result(state, cache)
	}
	b.listAttemptedAt = now
	b.listCache = &cacheEntry{payload: verdict, fetched: now, fetchedW: wallClock()}
	entry := b.listCache
	b.mu.Unlock()
	return result(Fresh, entry)
}

// ManagementActive is the FRESH-ONLY writability gate: a stale "active" is never
// trusted, because the UI would offer a mutation the helper may refuse.
func (b *Broker) ManagementActive() bool {
	b.mu.Lock()
	cache := b.statusCache
	b.mu.Unlock()
	if cache == nil || b.opts.Clock().Sub(cache.fetched) >= b.opts.StatusTTL {
		return false
	}
	data := dataOf(cache.payload)
	return data["management_active"] == true
}

// InvalidateAfterClientMutation retires every snapshot whose RPC began before a
// confirmed mutation.
func (b *Broker) InvalidateAfterClientMutation() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.statusEpoch++
	b.listEpoch++
	if b.statusCache != nil {
		b.statusCache = &cacheEntry{payload: b.statusCache.payload,
			fetched: time.Time{}, fetchedW: b.statusCache.fetchedW}
	}
	if b.listCache != nil {
		b.listCache = &cacheEntry{payload: b.listCache.payload,
			fetched: time.Time{}, fetchedW: b.listCache.fetchedW}
	}
	b.statusAttemptedAt = time.Time{}
	b.listAttemptedAt = time.Time{}
}

// Mutate dispatches one mutation, refused unless the breaker is closed.
func (b *Broker) Mutate(ctx context.Context, op string, payload map[string]any,
	actor map[string]string) (map[string]any, error) {

	b.mu.Lock()
	state := b.state
	b.mu.Unlock()
	if state != "closed" {
		return nil, &BrokerUnavailable{Reason: fmt.Sprintf(
			"breaker is %s; mutation not dispatched", state)}
	}
	return b.client.Call(ctx, op, payload, actor)
}

// ExportClient dispatches one read-only client.export after the fresh-only gate.
func (b *Broker) ExportClient(ctx context.Context, name string,
	actor map[string]string) (map[string]any, error) {

	if err := b.requireExportReady(); err != nil {
		return nil, err
	}
	return b.client.Call(ctx, exportOp, map[string]any{"name": name}, actor)
}

// P6Request dispatches one of the five probe/delivery reads through the same gate.
func (b *Broker) P6Request(ctx context.Context, op string, payload map[string]any,
	actor map[string]string) (map[string]any, error) {

	switch op {
	case "probe.enroll", "probe.revoke", "probe.list", "probe.resume", "client.bundle":
	default:
		return nil, &BrokerUnavailable{Reason: "unknown P6 operation"}
	}
	if err := b.requireExportReady(); err != nil {
		return nil, err
	}
	return b.client.Call(ctx, op, payload, actor)
}

// RequireExportReady is the exported form of the fresh management gate. Handlers
// that read an artifact or a publication BEFORE dispatching must call it first, so
// a stale/degraded management plane refuses without any credential-side I/O.
func (b *Broker) RequireExportReady() error { return b.requireExportReady() }

// requireExportReady is the stricter gate for anything that hands material out.
func (b *Broker) requireExportReady() error {
	b.mu.Lock()
	state := b.state
	b.mu.Unlock()
	if state != "closed" {
		return &BrokerUnavailable{Reason: fmt.Sprintf(
			"breaker is %s; export not dispatched", state)}
	}
	read := b.Status(false)
	if read.Transport != Fresh || read.Payload == nil {
		return &BrokerUnavailable{Reason: "no fresh management.status; export refused"}
	}
	data := dataOf(read.Payload)
	helper := mapField(data, "helper")
	lock := mapField(data, "lock")
	if data["management_active"] != true ||
		helper["degraded"] != false || helper["reconcile"] != "clean" ||
		lock["acquirable"] != true {
		return &BrokerUnavailable{Reason: "management gate not satisfied; export refused"}
	}
	return nil
}

// -- helpers -----------------------------------------------------------------------

func serve(cache *cacheEntry, now time.Time, ttl time.Duration) string {
	if cache == nil {
		return Unavailable
	}
	if now.Sub(cache.fetched) < ttl {
		return Fresh
	}
	return Stale
}

func result(transport string, cache *cacheEntry) Result {
	if cache == nil {
		return Result{Transport: Unavailable}
	}
	return Result{Transport: transport, Payload: cache.payload, AsOf: cache.fetchedW}
}

func staleOrUnavailable(cache *cacheEntry) string {
	if cache == nil {
		return Unavailable
	}
	return Stale
}

func verdictResult(verdict map[string]any) Result {
	errorBody := mapField(verdict, "error")
	code, _ := errorBody["code"].(string)
	if code == "" {
		code = "E_INTERNAL"
	}
	detail, _ := errorBody["detail"].(string)
	if detail == "" {
		detail, _ = errorBody["code"].(string)
	}
	if detail == "" {
		detail = "E_INTERNAL"
	}
	stage, _ := errorBody["stage"].(string)
	retriable, _ := errorBody["retriable"].(bool)
	requestID, _ := verdict["request_id"].(string)
	return Result{Verdict: &VerdictError{Code: code, Stage: stage,
		Retriable: retriable, Detail: detail, RequestID: requestID}}
}

func dataOf(payload map[string]any) map[string]any {
	return mapField(payload, "data")
}

func mapField(parent map[string]any, key string) map[string]any {
	value, ok := parent[key].(map[string]any)
	if !ok || value == nil {
		return map[string]any{}
	}
	return value
}

// wallClock is the epoch the UI displays as `as_of`.
func wallClock() float64 { return float64(time.Now().UnixNano()) / 1e9 }

// IsUnavailable reports whether a broker error means "no snapshot at all".
func IsUnavailable(err error) bool {
	var unavailable *BrokerUnavailable
	return errors.As(err, &unavailable)
}
