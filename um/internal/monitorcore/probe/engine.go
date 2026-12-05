package probe

import (
	"crypto/rand"
	"encoding/hex"
	"sync"
	"time"
)

// workerFunc runs one probe and returns its closed slot. It never returns an
// error: a probe failure IS the slot.
type workerFunc func(spec any) Slot

// Engine runs bounded probe cycles.
//
// It holds no network state of its own (the workers are stateless) and persists
// nothing: the store is the single sink, and the scheduler goroutine is the only
// writer, so no cross-thread write ordering exists to defend against.
type Engine struct {
	mu       sync.Mutex
	inflight map[string]*flight

	// Now is the monotonic clock the deadlines are measured against.
	Now func() time.Time
	// Wall is the wall clock the result's epoch is taken from.
	Wall func() float64
	// Workers may be overridden by a test. Production leaves it nil and uses the
	// real probe implementations.
	Workers map[string]workerFunc
	// Probes may be overridden by a test to avoid real I/O.
	Probes map[string]probeRunner
}

// flight is one outstanding worker for a slot.
type flight struct {
	done      chan struct{}
	recorded  bool
	outcome   Slot
	completed time.Time
}

// NewEngine returns an engine with the production clocks.
func NewEngine() *Engine {
	return &Engine{
		inflight: map[string]*flight{},
		Now:      time.Now,
		Wall:     func() float64 { return float64(time.Now().UnixNano()) / 1e9 },
	}
}

// RunCycle runs one bounded probe cycle and returns the CLOSED result.
//
// It never panics and never returns an error: caller mistakes (a junk target set,
// a cycle id that is not an exact lowercase 32-hex token, a clock that returns
// nonsense, an invalid total deadline) can only widen failure codes or be replaced
// by engine defaults, never escape.
//
// Each configured probe gets its own goroutine under an ABSOLUTE per-worker
// deadline of `cycle start + min(spec timeout, total deadline)`. Anything a worker
// records later -- ok or failed alike -- is rejected and adjudicated `timeout`,
// and while a previous cycle's worker is still alive its slot is `unavailable`
// rather than accumulating another goroutine.
func (e *Engine) RunCycle(targets *Targets, cycleID string, totalDeadline float64) Result {
	defer func() {
		// Absolute containment line: a panic anywhere below must still produce a
		// complete dark result rather than tearing the caller's goroutine.
		_ = recover()
	}()
	if !(totalDeadline > 0 && totalDeadline < 3600.0) {
		totalDeadline = CycleDeadlineSeconds
	}
	if targets == nil {
		targets = &Targets{}
	}
	cycleStarted := e.Now()
	slots := darkSlots()

	type pending struct {
		slot     string
		flight   *flight
		deadline time.Time
	}
	var started []pending

	arm := func(slot string, spec any, timeout float64) {
		if spec == nil {
			return // unconfigured: stays dark
		}
		if !(timeout > 0 && timeout < 3600.0) {
			timeout = CycleDeadlineSeconds
		}
		budget := timeout
		if totalDeadline < budget {
			budget = totalDeadline
		}
		deadline := cycleStarted.Add(time.Duration(budget * float64(time.Second)))

		e.mu.Lock()
		previous := e.inflight[slot]
		if previous != nil {
			select {
			case <-previous.done:
				// Finished but not yet observed: treat it as free. The goroutine
				// clears its own registration, so this is only a safety net.
				previous = nil
			default:
			}
		}
		if previous != nil {
			// Occupied by a hung worker: no new goroutine and no I/O. Later
			// cycles must not stack one goroutine per cycle on an abandoned slot.
			e.mu.Unlock()
			return
		}
		current := &flight{done: make(chan struct{})}
		e.inflight[slot] = current
		e.mu.Unlock()

		worker := e.workerFor(slot)
		go func() {
			var outcome Slot
			func() {
				defer func() {
					// Last containment line: a panicking worker is a failed
					// probe, not a process event.
					_ = recover()
				}()
				outcome = worker(spec)
			}()
			// Record completion BEFORE releasing the slot, so any accepted
			// outcome provably belongs to THIS cycle.
			current.outcome = outcome
			current.recorded = true
			current.completed = e.Now()
			e.mu.Lock()
			if e.inflight[slot] == current {
				e.inflight[slot] = nil
			}
			e.mu.Unlock()
			close(current.done)
		}()
		started = append(started, pending{slot: slot, flight: current, deadline: deadline})
	}

	if targets.DNS != nil {
		arm("dns", targets.DNS, targets.DNS.TimeoutSeconds)
	}
	if targets.HTTPS != nil {
		arm("https", targets.HTTPS, targets.HTTPS.TimeoutSeconds)
	}
	if targets.UDP != nil {
		arm("udp", targets.UDP, targets.UDP.TimeoutSeconds)
	}
	if targets.Egress != nil {
		arm("egress", targets.Egress, targets.Egress.TimeoutSeconds)
	}

	for _, item := range started {
		defaultSlot := probeSlot
		if item.slot == "egress" {
			defaultSlot = egressSlot
		}
		remaining := item.deadline.Sub(e.Now())
		if remaining < 0 {
			remaining = 0
		}
		timer := time.NewTimer(remaining)
		select {
		case <-item.flight.done:
			timer.Stop()
		case <-timer.C:
			// Abandoned: the worker is still running and holds the slot.
			slots[item.slot] = defaultSlot(ErrorTimeout)
			continue
		}
		if !item.flight.recorded {
			// Unreachable in practice: the goroutine records before closing.
			slots[item.slot] = defaultSlot(ErrorUnavailable)
			continue
		}
		if item.flight.completed.After(item.deadline) {
			// LATE outcome: rejected whatever it contains. A failure recorded
			// past the absolute deadline is adjudicated the same `timeout` an ok
			// would be, and can never overwrite the already-decided slot.
			slots[item.slot] = defaultSlot(ErrorTimeout)
			continue
		}
		if item.slot == "egress" {
			slots[item.slot] = normalizeEgress(item.flight.outcome)
		} else {
			slots[item.slot] = normalizeProbe(item.flight.outcome)
		}
	}

	return Result{
		V:       ResultVersion,
		Epoch:   e.sanitizeEpoch(),
		CycleID: sanitizeCycleID(cycleID),
		Slots:   slots,
	}
}

// workerFor returns the worker for a slot, preferring a test override.
func (e *Engine) workerFor(slot string) workerFunc {
	if e.Workers != nil {
		if worker, ok := e.Workers[slot]; ok {
			return worker
		}
	}
	if e.Probes != nil {
		if runner, ok := e.Probes[slot]; ok {
			return func(spec any) Slot { return runner.run(spec) }
		}
	}
	return defaultWorker(slot)
}

// Busy reports whether a previous cycle's worker still occupies a slot. It is the
// test surface for the one-outstanding-worker discipline.
func (e *Engine) Busy(slot string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	current := e.inflight[slot]
	if current == nil {
		return false
	}
	select {
	case <-current.done:
		return false
	default:
		return true
	}
}

// sanitizeEpoch forces a finite, non-negative epoch whatever the clock does.
//
// A misbehaving clock is replaced by the engine's own wall clock. The judgement is
// type-only: the value is never inspected for meaning, and an out-of-range result
// is replaced rather than clamped, because clamping a nonsense clock would invent a
// timestamp that looks real.
func (e *Engine) sanitizeEpoch() float64 {
	value := e.Wall()
	if value < 0 || value != value || value > 1e18 {
		return float64(time.Now().UnixNano()) / 1e9
	}
	return value
}

// sanitizeCycleID keeps a caller id only as an EXACT lowercase 32-hex token -- the
// shape the engine itself emits. Everything else is replaced by an engine-generated
// id, never echoed toward a result.
func sanitizeCycleID(value string) string {
	if cycleIDRe.MatchString(value) {
		return value
	}
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "00000000000000000000000000000000"
	}
	return hex.EncodeToString(buf)
}

// SlotOrder is the fixed slot order the result carries, so a consumer that
// iterates the result sees a stable sequence.
func SlotOrder() []string { return append([]string(nil), Slots...) }
