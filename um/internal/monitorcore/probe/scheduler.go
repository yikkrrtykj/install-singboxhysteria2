package probe

import (
	"sync"
	"time"
)

// Scheduler cadence constants, frozen.
const (
	// CadenceSeconds is the 60 s medium lane: at most four requests per minute,
	// invisible on VPS bandwidth and low-frequency anonymous traffic for the
	// endpoints.
	CadenceSeconds = 60.0
	// StartupDelaySeconds delays the first cycle, so a Monitor restart does not
	// race its own startup path with an immediate outbound burst.
	StartupDelaySeconds = 5.0
	// TotalDeadlineSeconds is passed to the engine as the cycle-wide deadline.
	TotalDeadlineSeconds = CycleDeadlineSeconds
	// TargetSetCadence names the frozen target set this scheduler was reviewed
	// against.
	TargetSetCadence = "FROZEN-PR3B"
)

// Store is the single sink for probe results. It returns whether the cycle was
// accepted, which is what separates "the probe plane ran" from "the probe plane
// ran and its evidence landed".
type Store interface {
	RecordProbeResult(result Result, egressChange string) bool
	LastPersistedEgressIP() *string
}

// Scheduler drives bounded probe cycles on one goroutine.
//
// Every public method is safe to call concurrently and none of them panics or
// returns an error: a scheduler defect must not be able to travel outward as an
// exception. The scheduler persists nothing directly -- the store is the single
// sink -- and it is the ONLY writer of probe rows, so no cross-thread write
// ordering exists to defend against.
type Scheduler struct {
	engine   *Engine
	store    Store
	clock    func() float64
	cadence  float64
	delay    float64
	targets  *Targets
	source   string
	startup  string
	stop     chan struct{}
	stopOnce sync.Once

	mu              sync.Mutex
	running         bool
	cyclesCompleted int64
	cyclesRejected  int64
	runtimeFailures int64
	lastCycleEpoch  *float64
	lastStoreEpoch  *float64
}

// SchedulerOptions configures a scheduler.
type SchedulerOptions struct {
	// Targets is an explicitly injected target set. When nil, the opt-in file at
	// TargetFile decides, and its absence leaves the scheduler dark.
	Targets    *Targets
	TargetFile string
	Store      Store
	Cadence    float64
	// StartupDelay delays the first cycle in seconds. Any non-negative value replaces the
	// StartupDelaySeconds default -- including the zero value of an omitted field, which
	// means "no delay". Callers that want the documented pause pass
	// StartupDelaySeconds explicitly; 0 is only for tests that drive the loop directly.
	StartupDelay float64
	Clock        func() float64
	Engine       *Engine
}

// NewScheduler builds a scheduler. It resolves the target set exactly once, at
// construction, so the opt-in decision cannot change under a running loop.
func NewScheduler(opts SchedulerOptions) *Scheduler {
	scheduler := &Scheduler{
		engine:  opts.Engine,
		store:   opts.Store,
		clock:   opts.Clock,
		cadence: CadenceSeconds,
		delay:   StartupDelaySeconds,
		stop:    make(chan struct{}),
	}
	if scheduler.engine == nil {
		scheduler.engine = NewEngine()
	}
	if scheduler.clock == nil {
		scheduler.clock = func() float64 { return float64(time.Now().UnixNano()) / 1e9 }
	}
	if opts.Cadence > 0 {
		scheduler.cadence = opts.Cadence
	}
	if opts.StartupDelay >= 0 {
		scheduler.delay = opts.StartupDelay
	}
	if opts.Targets != nil && opts.Targets.Configured() {
		scheduler.targets = opts.Targets
		// Structural equality, so an explicitly passed production-shaped set is
		// labelled honestly instead of as an injection.
		if sameAsProduction(opts.Targets) {
			scheduler.source = SourceProduction
		} else {
			scheduler.source = SourceInjected
		}
		return scheduler
	}
	scheduler.targets, scheduler.source, scheduler.startup = ResolveTargets(opts.TargetFile)
	return scheduler
}

// sameAsProduction reports whether a target set equals the reviewed production
// set field for field.
func sameAsProduction(targets *Targets) bool {
	production, err := ProductionTargets(DefaultProductionEndpoints())
	if err != nil {
		return false
	}
	if (targets.DNS == nil) != (production.DNS == nil) ||
		(targets.HTTPS == nil) != (production.HTTPS == nil) ||
		(targets.UDP == nil) != (production.UDP == nil) ||
		(targets.Egress == nil) != (production.Egress == nil) {
		return false
	}
	if targets.DNS != nil && *targets.DNS != *production.DNS {
		return false
	}
	if targets.HTTPS != nil && (targets.HTTPS.Host != production.HTTPS.Host ||
		targets.HTTPS.Port != production.HTTPS.Port ||
		targets.HTTPS.Path != production.HTTPS.Path) {
		return false
	}
	if targets.UDP != nil && (targets.UDP.ResolverHost != production.UDP.ResolverHost ||
		targets.UDP.QueryHostname != production.UDP.QueryHostname ||
		targets.UDP.ResolverPort != production.UDP.ResolverPort) {
		return false
	}
	if targets.Egress != nil && (targets.Egress.Host != production.Egress.Host ||
		targets.Egress.Port != production.Egress.Port ||
		targets.Egress.Path != production.Egress.Path) {
		return false
	}
	return true
}

// Start spawns the loop; it is idempotent and never blocks.
//
// A dark scheduler starts NO goroutine at all: zero cycles, zero I/O, with the
// closed startup code visible in Status. That is the ordinary state of a host that
// has not opted in, not a defect.
func (s *Scheduler) Start() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running || s.targets == nil {
		return
	}
	select {
	case <-s.stop:
		return
	default:
	}
	s.running = true
	go s.loop()
}

// Stop signals the loop and waits for it, bounded.
func (s *Scheduler) Stop(joinTimeout time.Duration) {
	s.stopOnce.Do(func() { close(s.stop) })
	if joinTimeout <= 0 {
		joinTimeout = time.Duration((TotalDeadlineSeconds + 3.0) * float64(time.Second))
	}
	deadline := time.Now().Add(joinTimeout)
	for {
		s.mu.Lock()
		running := s.running
		s.mu.Unlock()
		if !running || time.Now().After(deadline) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// loop is the guarded cycle loop: nothing from a probe cycle may travel outward,
// so a runtime defect becomes a closed counter.
func (s *Scheduler) loop() {
	defer func() {
		s.mu.Lock()
		s.running = false
		s.mu.Unlock()
	}()
	delay := s.delay
	for {
		timer := time.NewTimer(time.Duration(delay * float64(time.Second)))
		select {
		case <-s.stop:
			timer.Stop()
			return
		case <-timer.C:
		}
		delay = s.cadence
		func() {
			defer func() {
				if recover() != nil {
					s.mu.Lock()
					s.runtimeFailures++
					s.mu.Unlock()
				}
			}()
			s.runOneCycle()
		}()
	}
}

// RunOnce runs a single cycle. It exists so a caller can drive the plane without
// the loop, and so a test can step it deterministically.
func (s *Scheduler) RunOnce() {
	defer func() {
		if recover() != nil {
			s.mu.Lock()
			s.runtimeFailures++
			s.mu.Unlock()
		}
	}()
	s.runOneCycle()
}

// runOneCycle executes one probe cycle, judges the egress change and hands the
// result to the store.
func (s *Scheduler) runOneCycle() {
	result := s.engine.RunCycle(s.targets, "", TotalDeadlineSeconds)
	var currentIP *string
	if egress, ok := result.Slots["egress"]; ok && egress.Status == StatusOK {
		currentIP = egress.IP
	}
	var previousIP *string
	if s.store != nil {
		previousIP = s.store.LastPersistedEgressIP()
	}
	change := ClassifyEgressChange(previousIP, currentIP)
	accepted := false
	if s.store != nil {
		accepted = s.store.RecordProbeResult(result, change)
	}
	now := s.clock()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastCycleEpoch = &now
	if accepted {
		s.cyclesCompleted++
		stored := s.clock()
		s.lastStoreEpoch = &stored
	} else {
		s.cyclesRejected++
	}
}

// Status is the closed, sanitised status object: never free text, no paths, no
// endpoints, no probe results.
type Status struct {
	Enabled         bool
	Running         bool
	TargetSource    string
	StartupError    string
	CadenceSeconds  float64
	CyclesCompleted int64
	CyclesRejected  int64
	RuntimeFailures int64
	LastCycleEpoch  *float64
	LastStoreEpoch  *float64
}

// Status projects the scheduler state.
func (s *Scheduler) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	source := SourceDark
	if s.targets != nil {
		source = s.source
	}
	return Status{
		Enabled:         s.targets != nil,
		Running:         s.running,
		TargetSource:    source,
		StartupError:    s.startup,
		CadenceSeconds:  s.cadence,
		CyclesCompleted: s.cyclesCompleted,
		CyclesRejected:  s.cyclesRejected,
		RuntimeFailures: s.runtimeFailures,
		LastCycleEpoch:  s.lastCycleEpoch,
		LastStoreEpoch:  s.lastStoreEpoch,
	}
}
