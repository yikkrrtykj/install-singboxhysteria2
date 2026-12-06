// Package collector owns the single connection-event consumer.
//
// There is exactly one of these per monitor process. It dials the loopback
// service.api, decodes the official event stream, feeds the single lifecycle
// tracker and records whether the stream is healthy. It never touches the
// database, never serves HTTP and never starts a second consumer: the broker
// reads the tracker, it does not collect.
//
// Staleness rules, carried over from the Python runtime unchanged:
//
//   - a batch that carries data (any event, or reset=true) clears stale and
//     records last_success_at;
//   - an idle heartbeat does NOT clear stale and does NOT count as data, but it
//     is also not a failure: a healthy server sends nothing while nothing
//     happens;
//   - any transport, decode or gRPC-status failure marks the monitor stale,
//     increments consecutive_failures, records a REDACTED last_error and
//     reconnects with capped backoff;
//   - an orderly end of the call is a failure too, because the subscription is
//     supposed to outlive the process.
//
// Counters are never cleared on failure. A stale monitor keeps showing the last
// known numbers; losing them would turn a transport hiccup into a fake outage.
package collector

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/pyval"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/tracker"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/wire"
)

// SecretEnv is the environment variable the Python runtime also honours. It is
// read so a deployment that exports it keeps working, and so the value is
// redacted out of every error string.
const SecretEnv = "BOX_API_SECRET"

const (
	initialBackoff = 200 * time.Millisecond
	maxBackoff     = 2 * time.Second
)

// Config configures a Collector.
type Config struct {
	URL            string
	Interval       float64 // seconds; the UPDATE ticker cadence
	Secret         string
	ClosedTTL      float64
	ConnectTimeout time.Duration
	IdleTimeout    time.Duration
}

// Status is the health projection of the consumer at one instant.
type Status struct {
	Stale               bool
	LastError           string
	LastSuccessAt       float64 // unix seconds, 0 when never
	ConsecutiveFailures int
}

// Collector is the single event consumer.
type Collector struct {
	cfg      Config
	endpoint wire.Endpoint
	tracker  *tracker.Tracker

	stale               bool
	lastError           string
	lastSuccessAt       float64
	consecutiveFailures int

	// mu serialises the tracker and the health fields. The consumer goroutine
	// applies batches while the publisher reads snapshots, so the lock lives
	// here -- one accumulator, one lock -- rather than being bolted on by the
	// broker.
	mu sync.Mutex

	clock func() float64
	// dial is a seam for tests. Production always uses wire.Connect.
	dial func(ctx context.Context, cfg wire.StreamConfig) (EventStream, error)
}

// EventStream is the slice of the transport the collector actually uses. Keeping
// it an interface is what lets the reconnect and staleness rules be tested
// without a live server, while production always gets a real *wire.Stream.
type EventStream interface {
	Batch(ctx context.Context) (tracker.Batch, bool, error)
	Close() error
}

// New validates the configuration and returns a Collector.
//
// A non-loopback URL is refused here, before any socket is opened, so a bearer
// token cannot be sent off-box even by a mistyped flag.
func New(cfg Config) (*Collector, error) {
	endpoint, err := wire.ParseAPIURL(cfg.URL)
	if err != nil {
		return nil, err
	}
	if cfg.Interval <= 0 {
		return nil, fmt.Errorf("collector: interval must be positive, got %v", cfg.Interval)
	}
	if cfg.ClosedTTL <= 0 {
		cfg.ClosedTTL = tracker.DefaultClosedTTL
	}
	return &Collector{
		cfg:      cfg,
		endpoint: endpoint,
		tracker:  tracker.NewWith(cfg.ClosedTTL, cfg.Interval, tracker.DefaultBankedIDCap),
		clock:    nowSeconds,
		dial: func(ctx context.Context, cfg wire.StreamConfig) (EventStream, error) {
			return wire.Connect(ctx, cfg)
		},
	}, nil
}

func nowSeconds() float64 { return float64(time.Now().UnixNano()) / 1e9 }

// Tracker exposes the single accumulator for inspection. It is NOT safe for
// concurrent use: read it before Run starts or after Run returns. Every runtime
// path goes through Apply / Snapshot / Status, which take the lock.
func (c *Collector) Tracker() *tracker.Tracker { return c.tracker }

// Status reports the current health projection.
func (c *Collector) Status() Status {
	c.mu.Lock()
	defer c.mu.Unlock()
	return Status{
		Stale:               c.stale,
		LastError:           c.lastError,
		LastSuccessAt:       c.lastSuccessAt,
		ConsecutiveFailures: c.consecutiveFailures,
	}
}

// Secrets returns every value that must never appear in an error string.
func (c *Collector) Secrets() []string {
	out := make([]string, 0, 2)
	if c.cfg.Secret != "" {
		out = append(out, c.cfg.Secret)
	}
	if env := os.Getenv(SecretEnv); env != "" {
		out = append(out, env)
	}
	return out
}

// Redact removes every known secret from text. It is exported because the
// broker and the HTTP layer must use the same rule, not their own.
func Redact(text string, secrets []string) string {
	if text == "" {
		return text
	}
	for _, secret := range secrets {
		if secret != "" {
			text = strings.ReplaceAll(text, secret, "[redacted]")
		}
	}
	return text
}

// Apply applies one batch at clock reading now. It is exported so tests and the
// broker can drive the same path the run loop uses.
func (c *Collector) Apply(batch tracker.Batch, now float64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.applyLocked(batch, now)
}

func (c *Collector) applyLocked(batch tracker.Batch, now float64) {
	c.tracker.ApplyBatch(batch, now)
	if len(batch.Events) > 0 || batch.Reset {
		c.stale = false
		c.consecutiveFailures = 0
		c.lastSuccessAt = now
		c.lastError = ""
	}
}

func (c *Collector) fail(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.failLocked(err)
}

func (c *Collector) failLocked(err error) {
	c.stale = true
	c.consecutiveFailures++
	c.lastError = Redact(fmt.Sprintf("%T: %v", err, err), c.Secrets())
}

// Run consumes the stream until ctx is cancelled. It reconnects with capped
// backoff on every failure and never returns an error for a stream problem:
// stream problems are staleness, not termination.
func (c *Collector) Run(ctx context.Context) error {
	backoff := initialBackoff
	streamCfg := wire.StreamConfig{
		Endpoint:       c.endpoint,
		Interval:       c.cfg.Interval,
		Secret:         c.cfg.Secret,
		ConnectTimeout: c.cfg.ConnectTimeout,
		IdleTimeout:    c.cfg.IdleTimeout,
	}

	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		stream, err := c.dial(ctx, streamCfg)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			c.fail(err)
			if !sleepCtx(ctx, backoff) {
				return ctx.Err()
			}
			backoff = nextBackoff(backoff)
			continue
		}

		err = c.consume(ctx, stream)
		stream.Close()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// The oracle does not reset the backoff after a successful connect; the
		// cap is 2s, so the only effect is that a reconnect after a long healthy
		// period waits at most 2s instead of 0.2s. Keeping it identical avoids an
		// unapproved change in reconnect pacing.
		c.fail(err)
		if !sleepCtx(ctx, backoff) {
			return ctx.Err()
		}
		backoff = nextBackoff(backoff)
	}
}

func nextBackoff(current time.Duration) time.Duration {
	next := current * 2
	if next > maxBackoff {
		next = maxBackoff
	}
	return next
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// consume drains one stream until it fails or ctx is cancelled.
func (c *Collector) consume(ctx context.Context, stream EventStream) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		batch, heartbeat, err := stream.Batch(ctx)
		if err != nil {
			if errors.Is(err, wire.ErrStreamEnded) {
				return errors.New("event stream ended by the server")
			}
			return err
		}
		if heartbeat {
			// Healthy silence: the loop stays alive, the counters stay put and
			// stale is left exactly as it was.
			continue
		}
		c.Apply(batch, c.clock())
	}
}

// ExportTraffic projects the tracker for the OPTIONAL restricted export. It
// takes the same lock as every other read, so the projection is a consistent
// view of the same single accumulator.
func (c *Collector) ExportTraffic(now float64, inbounds []tracker.InboundSpec, monitorStale bool, lastSuccessAt *float64) tracker.ExportProjection {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.tracker.ExportTraffic(now, inbounds, monitorStale, lastSuccessAt)
}

// Snapshot builds the tracker snapshot plus the consumer health fields the
// dashboard already exposes, at clock reading now.
func (c *Collector) Snapshot(now float64) *pyval.Value {
	c.mu.Lock()
	defer c.mu.Unlock()
	base := c.tracker.Snapshot(now)
	out := pyval.NewObject()
	for _, key := range base.O.Keys() {
		out.Set(key, base.O.Get(key))
	}
	out.Set("stale", pyval.VBool(c.stale))
	out.Set("last_error", nullableString(c.lastError))
	out.Set("last_success_at", isoOrNull(c.lastSuccessAt))
	out.Set("generated_at", isoOrNull(now))
	return &pyval.Value{Kind: pyval.KindObject, O: out}
}

func nullableString(s string) *pyval.Value {
	if s == "" {
		return pyval.VNull()
	}
	return pyval.VString(s)
}

// isoOrNull renders unix seconds the way the oracle does, and null for the zero
// clock (never observed) rather than the epoch.
func isoOrNull(ts float64) *pyval.Value {
	if ts == 0 {
		return pyval.VNull()
	}
	return pyval.VString(tracker.ISO(ts))
}
