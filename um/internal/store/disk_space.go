//go:build linux || windows || darwin

package store

// E2 — NON-DESTRUCTIVE DISK-PRESSURE PROTECTION.
//
// WHAT CHANGED AND WHY
// --------------------
// The previous ladder implemented 70/80/90 as *lossy transformations of already-stored data*
// (coarsen rollups, stop producing summaries) and 95 as "retain only the latest state". Two of
// those were never implemented, and the third was reinterpreted as a refusal — honestly recorded
// as a deviation, but still a ladder whose rungs either did nothing or destroyed data.
//
// The Owner's decision replaces that with a ladder that never destroys anything:
//
//	70 %  warn: capacity trend, real free space, and the risk stated in days.
//	80 %  run the retention that is ALREADY DUE (legal expiry only), and stop spending disk on
//	      optional work: large historical queries pause, and so does the optional auth-state
//	      housekeeping sweep. Partition creation continues (without it, ingest fails outright).
//	      Collection cadence is untouched. No unexpired history is deleted.
//	90 %  refuse NEW load: no new nodes, no archive (which duplicates a live event's payload into
//	      the archive window). Degraded mode is shown. Still nothing deleted, still no cadence
//	      change. There is no rebuildable derived dataset in this build, so this rung pauses no
//	      background job beyond the 80 % one — and carries no flag claiming otherwise.
//	95 %  refuse ingest, retryably: no false ACK, no silent drop, nothing written. The node keeps
//	      the report in its durable spool, and the refusal is reported with the spool's capacity
//	      and the time it can sustain.
//
// There is no rung at which the Center deletes unexpired data, rewrites stored precision, or
// pretends a derived value exists that it did not compute.
//
// MEASUREMENT
// -----------
// Real filesystem free space, on every configured path, deduplicated by volume. `pg_database_size`
// cannot answer "is the disk full" and a configured total cannot see a second filesystem, a
// resized volume, or WAL and backups sharing the data disk.
//
// Sampling is periodic and bounded (one `statfs` per path per interval, never per ingest): the
// ingest gate reads a cached decision. An unmeasurable volume is `unknown` — a controlled,
// conservative state that is visibly NOT healthy, never a comfortable percentage.

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// PressureThresholds are the rung boundaries and the hysteresis band, in percent.
type PressureThresholds struct {
	Warning    int
	Degrade    int
	Stop       int
	Emergency  int
	Hysteresis int
}

// DefaultPressureThresholds are the frozen 70/80/90/95 boundaries with a 3-point recovery band.
//
// The band is not cosmetic: without it, a volume hovering at 80.0 % flips between `degrade` and
// `warning` on every sample, so the Center would pause and resume maintenance, and raise and clear
// the same alarm, indefinitely. Recovery therefore requires falling 3 points BELOW the rung that
// was entered, while escalation happens at the boundary itself.
func DefaultPressureThresholds() PressureThresholds {
	return PressureThresholds{Warning: 70, Degrade: 80, Stop: 90, Emergency: 95, Hysteresis: 3}
}

func (t PressureThresholds) normalized() PressureThresholds {
	if t.Warning <= 0 {
		t.Warning = 70
	}
	if t.Degrade <= t.Warning {
		t.Degrade = 80
	}
	if t.Stop <= t.Degrade {
		t.Stop = 90
	}
	if t.Emergency <= t.Stop {
		t.Emergency = 95
	}
	if t.Hysteresis < 0 {
		t.Hysteresis = 0
	}
	if t.Hysteresis > 10 {
		t.Hysteresis = 10
	}
	return t
}

// VolumeSpace is one filesystem, after deduplication.
type VolumeSpace struct {
	// ID is stable per filesystem: a device number on Unix, a volume root on Windows.
	ID string
	// Paths lists every configured path that resolved to this volume, so an operator can see that
	// data and backups share a disk — the deployment mistake this deduplication exists to reveal.
	Paths          []string
	TotalBytes     int64
	AvailableBytes int64
}

// UsedPercent is integer percent of the volume in use.
func (v VolumeSpace) UsedPercent() int {
	if v.TotalBytes <= 0 {
		return 0
	}
	used := v.TotalBytes - v.AvailableBytes
	if used < 0 {
		used = 0
	}
	return int(used * 100 / v.TotalBytes)
}

// SpaceSnapshot is one bounded measurement of every configured volume.
type SpaceSnapshot struct {
	At      time.Time
	Volumes []VolumeSpace
	// Failures records paths that could not be measured. A snapshot with failures AND no volumes
	// is `unknown`, not healthy.
	Failures []string
	// Measured is true only when at least one volume was read.
	Measured bool
	// MeasuredClass is the rung the volumes that COULD be read justify, before the incomplete
	// measurement is taken into account. It is evidence: when a path is missing the effective
	// class is Unknown, and this field is what stops the report from claiming the Center saw
	// nothing at all.
	MeasuredClass PressureClass
}

// WorstUsedPercent is the binding constraint across volumes: the fullest filesystem decides.
func (s SpaceSnapshot) WorstUsedPercent() int {
	worst := -1
	for _, v := range s.Volumes {
		if p := v.UsedPercent(); p > worst {
			worst = p
		}
	}
	if worst < 0 {
		return 0
	}
	return worst
}

// BindingVolume is the fullest volume, which is the one the decision is about.
func (s SpaceSnapshot) BindingVolume() (VolumeSpace, bool) {
	var best VolumeSpace
	found := false
	for _, v := range s.Volumes {
		if !found || v.UsedPercent() > best.UsedPercent() {
			best, found = v, true
		}
	}
	return best, found
}

// DiskPolicy is the behaviour the Center adopts RIGHT NOW. Every field is non-destructive.
type DiskPolicy struct {
	Class    PressureClass
	Measured bool
	// Unmeasured is true when the ladder could not be evaluated. It is a controlled protection
	// state, not an all-clear: the optional work below is paused anyway.
	Unmeasured      bool
	UsedPercent     int
	AvailableBytes  int64
	TotalBytes      int64
	BindingVolumeID string
	BindingPaths    []string
	Reason          string

	// Warning and above.
	RaiseCapacityAlarm bool
	// Degrade and above.
	RunDueRetention        bool
	PauseHistoricalQueries bool
	// PauseHeavyMaintenance pauses the OPTIONAL periodic sweeps — the auth-state housekeeping
	// (expired pre-auth rows, sessions, stale TOTP counters). It does not pause retention
	// (`RunDueRetention` is the opposite instruction) and it does not pause partition creation,
	// without which ingest fails outright. Every one of the paused deletes is enforced on read
	// as well, so skipping it defers work; it never makes an expired credential valid.
	PauseHeavyMaintenance bool
	// Stop and above.
	LimitNewNodes bool
	LimitArchive  bool
	DegradedMode  bool
	// Emergency only.
	RefuseIngest bool
}

// PolicyForClass maps a rung onto its behaviour. It is the single place the ladder's semantics
// live, so a class computed anywhere produces the same decisions.
//
// Every flag here has a reader. An independent review found two that did not — the 90 % rung
// carried a "pause rebuildable derived work" flag that no code path consulted, because this
// build has no rebuildable derived dataset: every summary the product shows is computed on read
// from the raw rows, and `traffic_observation_buckets` is written at ingest, not rebuilt. The
// flag was removed rather than left as a claim the System page would make and the code would not
// honour. If a derived dataset is ever added, the rung must gain its reader in the same change.
func PolicyForClass(class PressureClass) DiskPolicy {
	p := DiskPolicy{Class: class}
	switch class {
	case PressureEmergency:
		p.RefuseIngest = true
		fallthrough
	case PressureStopSummaries:
		p.LimitNewNodes = true
		p.LimitArchive = true
		p.DegradedMode = true
		fallthrough
	case PressureDegrade:
		p.RunDueRetention = true
		p.PauseHistoricalQueries = true
		p.PauseHeavyMaintenance = true
		fallthrough
	case PressureWarning:
		p.RaiseCapacityAlarm = true
	case PressureUnknown:
		// A controlled protection state. The optional, non-essential work is paused — the Center
		// behaves as if the volume were under pressure, because it cannot prove that it is not —
		// but nothing is refused: an unmeasurable volume must not become an outage. What it must
		// also never be is `normal`, and `DegradedMode` is what carries that.
		p.Unmeasured = true
		p.RaiseCapacityAlarm = true
		p.RunDueRetention = true
		p.PauseHistoricalQueries = true
		p.PauseHeavyMaintenance = true
		p.DegradedMode = true
	}
	return p
}

// SpaceProbe is the measurement primitive. It exists as a field so a test can drive the ladder
// deterministically without filling a real disk — the decision, not the filesystem, is what the
// gate asserts.
type SpaceProbe func(path string) (total, available int64, volumeID string, err error)

// DiskSpaceMonitor samples the configured paths and holds the hysteretic decision.
//
// It is safe for concurrent use: `Sample` is serialised, and readers take a copy.
type DiskSpaceMonitor struct {
	paths      []string
	interval   time.Duration
	thresholds PressureThresholds
	probe      SpaceProbe

	mu       sync.RWMutex
	snapshot SpaceSnapshot
	class    PressureClass
	// anchor is the rung the last COMPLETE measurement justified. Hysteresis is
	// measured against it, not against `class`, because `class` becomes the
	// controlled `unknown` state whenever a sample is incomplete — and
	// `thresholdForClass(unknown)` is 0, so anchoring on `class` made the release
	// threshold 0-hysteresis, i.e. negative, i.e. "release immediately". That let
	// ONE failed probe drop a 90 % refusal at 88 % usage: the exact protection the
	// rung exists to provide, removed by a measurement that told us nothing.
	anchor  PressureClass
	sampled bool
}

// NewDiskSpaceMonitor builds a monitor. An empty path list is allowed and produces `unknown`:
// a Center that was not told where its data lives must not claim to be healthy.
func NewDiskSpaceMonitor(paths []string, interval time.Duration, thresholds PressureThresholds) *DiskSpaceMonitor {
	clean := make([]string, 0, len(paths))
	for _, p := range paths {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			clean = append(clean, trimmed)
		}
	}
	if interval <= 0 {
		interval = 15 * time.Second
	}
	return &DiskSpaceMonitor{
		paths:      clean,
		interval:   interval,
		thresholds: thresholds.normalized(),
		probe:      volumeSpace,
		class:      PressureUnknown,
	}
}

// SetProbeForTest replaces the measurement primitive. Production never calls it.
func (m *DiskSpaceMonitor) SetProbeForTest(probe SpaceProbe) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if probe == nil {
		m.probe = volumeSpace
		return
	}
	m.probe = probe
}

// Thresholds exposes the normalised boundaries for the System page.
func (m *DiskSpaceMonitor) Thresholds() PressureThresholds { return m.thresholds }

// Sample measures every configured path and advances the hysteretic class.
func (m *DiskSpaceMonitor) Sample() SpaceSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.sampleLocked()
}

func (m *DiskSpaceMonitor) sampleLocked() SpaceSnapshot {
	snap := SpaceSnapshot{At: time.Now()}
	type aggregate struct {
		total     int64
		available int64
		paths     []string
	}
	byVolume := map[string]*aggregate{}
	var order []string
	for _, path := range m.paths {
		// A configured path that does not exist yet (a backup directory before the first
		// backup, a work directory before the first archive) is not a measurement failure: the
		// volume it will live on is the volume its nearest existing ancestor is on. Resolving
		// the ancestor keeps the honest `unknown` state for real failures — a permission
		// error, an I/O error, a volume that went away — instead of spending it on "not
		// created yet", which would leave the Center permanently degraded on a healthy host.
		total, available, id, err := m.probe(existingAncestor(path))
		if err != nil {
			snap.Failures = append(snap.Failures, path+": "+err.Error())
			continue
		}
		if total <= 0 {
			snap.Failures = append(snap.Failures, path+": reported a zero total size")
			continue
		}
		if available < 0 {
			available = 0
		}
		if available > total {
			available = total
		}
		agg, seen := byVolume[id]
		if !seen {
			// The total is recorded ONCE per volume: two paths on one filesystem do not give it
			// twice the capacity, and summing them would understate pressure by half.
			agg = &aggregate{total: total, available: available}
			byVolume[id] = agg
			order = append(order, id)
		}
		// Same volume, second path: keep the SMALLER free figure. It is the same filesystem, so
		// the readings should agree; if they do not, the conservative one is the safe choice.
		if available < agg.available {
			agg.available = available
		}
		agg.paths = append(agg.paths, path)
	}
	sort.Strings(order)
	for _, id := range order {
		agg := byVolume[id]
		snap.Volumes = append(snap.Volumes, VolumeSpace{
			ID:             id,
			Paths:          agg.paths,
			TotalBytes:     agg.total,
			AvailableBytes: agg.available,
		})
	}
	snap.Measured = len(snap.Volumes) > 0
	snap.MeasuredClass = classForPercent(snap.WorstUsedPercent(), m.thresholds)
	if !snap.Measured {
		snap.MeasuredClass = PressureUnknown
	}
	m.snapshot = snap
	m.sampled = true
	// Hysteresis is advanced from the ANCHOR — the last rung a COMPLETE measurement
	// justified — never from `class`, which becomes the controlled `unknown` state
	// whenever a sample is incomplete. Anchoring on `class` made the release
	// threshold `thresholdForClass(unknown)-hysteresis`, i.e. negative, so one
	// failed probe released a 90 % refusal at 88 % usage.
	m.class = m.advanceLocked(snap, m.anchor)
	if snap.Measured && len(snap.Failures) == 0 {
		// Only a complete measurement may move the anchor. An incomplete one has no
		// defensible rung of its own, and keeping the last complete rung is what
		// stops a blip from widening the band the next sample is judged against.
		m.anchor = m.class
	}
	return snap
}

// existingAncestor returns path if it exists, otherwise the nearest ancestor that does.
//
// The measurement is about a VOLUME, not a directory: `statfs` on `/var/lib/um/work` and on
// `/var/lib/um` answer the same question when neither is a mount point. Walking up is
// therefore not a guess — it is the same reading for the filesystem the path would be
// created on. If nothing on the chain exists (an unmounted volume, a broken path) the
// original path is returned and the probe reports the real error.
func existingAncestor(path string) string {
	if _, err := os.Stat(path); err == nil {
		return path
	}
	for current := path; ; {
		parent := filepath.Dir(current)
		if parent == current {
			return path
		}
		if _, err := os.Stat(parent); err == nil {
			return parent
		}
		current = parent
	}
}

// advanceLocked applies the hysteresis band, measuring de-escalation against
// `anchor` rather than against the value being computed.
//
// The two are separate because `class` is not always a rung: an incomplete
// measurement deliberately reports the controlled `unknown` state, and
// `thresholdForClass(unknown)` is 0. Using that as the anchor made the release
// band `0 - hysteresis`, which releases at any usage — so one unreadable probe
// could drop a 90 % refusal while the volume was still at 88 %. The anchor is the
// last rung a COMPLETE measurement justified, which is the only defensible thing
// to hold a band against.
func (m *DiskSpaceMonitor) advanceLocked(snap SpaceSnapshot, anchor PressureClass) PressureClass {
	if !snap.Measured {
		return PressureUnknown
	}
	percent := snap.WorstUsedPercent()
	target := classForPercent(percent, m.thresholds)
	if len(snap.Failures) > 0 {
		// A PARTIAL measurement is not a measurement. The path that failed may be the fullest
		// volume in the deployment, and a ladder computed from the ones that answered would
		// report `normal` while an unmeasured filesystem is full — the precise failure this
		// gate exists to prevent. So the effective class is the controlled state; the rung the
		// measured volumes justify is kept in the snapshot and its REFUSALS are still applied
		// by Policy(), so an incomplete measurement can never remove a protection that the
		// measured evidence had already earned.
		return PressureUnknown
	}
	if target == anchor {
		return anchor
	}
	if rungIndex(target) > rungIndex(anchor) {
		// Escalation is immediate at the boundary: waiting for an extra band would mean writing
		// into a volume that is already at the rung.
		return target
	}
	// De-escalation requires clearing the anchor rung by the hysteresis band, so a volume
	// oscillating around 80 % does not flip the Center's behaviour on every sample.
	release := thresholdForClass(anchor, m.thresholds) - m.thresholds.Hysteresis
	if percent <= release {
		return target
	}
	return anchor
}

// rungIndex orders the classes so "up" and "down" are decidable.
func rungIndex(c PressureClass) int {
	switch c {
	case PressureNormal:
		return 0
	case PressureWarning:
		return 1
	case PressureDegrade:
		return 2
	case PressureStopSummaries:
		return 3
	case PressureEmergency:
		return 4
	default:
		return -1
	}
}

// classForPercent is the raw ladder, without hysteresis.
func classForPercent(percent int, t PressureThresholds) PressureClass {
	switch {
	case percent >= t.Emergency:
		return PressureEmergency
	case percent >= t.Stop:
		return PressureStopSummaries
	case percent >= t.Degrade:
		return PressureDegrade
	case percent >= t.Warning:
		return PressureWarning
	default:
		return PressureNormal
	}
}

// thresholdForClass is the boundary that class is entered at.
func thresholdForClass(c PressureClass, t PressureThresholds) int {
	switch c {
	case PressureEmergency:
		return t.Emergency
	case PressureStopSummaries:
		return t.Stop
	case PressureDegrade:
		return t.Degrade
	case PressureWarning:
		return t.Warning
	default:
		return 0
	}
}

// Class returns the current hysteretic rung.
func (m *DiskSpaceMonitor) Class() PressureClass {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if !m.sampled {
		// Never sampled: the monitor cannot claim a rung, so it reports the controlled state.
		return PressureUnknown
	}
	return m.class
}

// Policy returns the current decision, with the measurement attached.
func (m *DiskSpaceMonitor) Policy() DiskPolicy {
	m.mu.RLock()
	snap := m.snapshot
	class := m.class
	sampled := m.sampled
	m.mu.RUnlock()
	if !sampled {
		p := PolicyForClass(PressureUnknown)
		p.Reason = "the disk monitor has not sampled yet"
		return p
	}
	p := PolicyForClass(class)
	p.Measured = snap.Measured
	p.UsedPercent = snap.WorstUsedPercent()
	if vol, ok := snap.BindingVolume(); ok {
		p.AvailableBytes = vol.AvailableBytes
		p.TotalBytes = vol.TotalBytes
		p.BindingVolumeID = vol.ID
		p.BindingPaths = append([]string(nil), vol.Paths...)
	}
	if len(snap.Failures) > 0 && snap.Measured {
		// The controlled state is a FLOOR, never a ceiling. `Unknown` already pauses the
		// optional work that `Degrade` pauses, but it does not limit new nodes, limit
		// archiving or refuse ingest — and if the volumes that DID answer are at 92 % or
		// 96 %, dropping those refusals because a third path failed would make an
		// incomplete measurement strictly less protective than a complete one. The three
		// refusal bits are therefore taken from the measured rung.
		measured := PolicyForClass(snap.MeasuredClass)
		p.LimitNewNodes = p.LimitNewNodes || measured.LimitNewNodes
		p.LimitArchive = p.LimitArchive || measured.LimitArchive
		p.RefuseIngest = p.RefuseIngest || measured.RefuseIngest
	}
	switch {
	case !snap.Measured:
		p.Reason = "no configured path could be measured"
		if len(snap.Failures) > 0 {
			p.Reason += ": " + strings.Join(snap.Failures, "; ")
		}
	case len(snap.Failures) > 0:
		p.Reason = fmt.Sprintf("%d of %d path(s) could not be measured, so the volume that "+
			"matters may be the one that did not answer; the paths that did answer are at %d%% "+
			"(%s): %s",
			len(snap.Failures), len(snap.Failures)+len(snap.Volumes), p.UsedPercent,
			snap.MeasuredClass, strings.Join(snap.Failures, "; "))
	}
	return p
}

// Start samples immediately and then on a bounded interval until ctx is done.
//
// The interval is the reason ingest never pays for a measurement: `statfs` is cheap, but a
// per-report call would still be one syscall per write on the hottest path in the product, and it
// would make the gate's answer depend on the caller's timing rather than on the volume.
func (m *DiskSpaceMonitor) Start(ctx context.Context) {
	m.Sample()
	go func() {
		ticker := time.NewTicker(m.interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				snap := m.Sample()
				if !snap.Measured || len(snap.Failures) > 0 {
					// Loud, once per sample: an unmeasurable volume is a configuration defect and
					// must not scroll past unnoticed.
					log.Printf("E2 DISK PRESSURE: measurement incomplete (%d of %d configured "+
						"path(s) failed); the Center is in its controlled unknown state, NOT healthy: %s",
						len(snap.Failures), len(snap.Failures)+len(snap.Volumes),
						strings.Join(snap.Failures, "; "))
				}
			}
		}
	}()
}

// SpoolEstimate describes what a 95 % refusal means for an agent's durable spool.
//
// It is derived from measured numbers only — free bytes on the binding volume and the observed
// ingest rate — and it is `unknown` when either is unavailable. Reporting a made-up duration would
// be worse than reporting none: an operator planning around a fabricated number stops planning.
type SpoolEstimate struct {
	Known            bool
	Reason           string
	AvailableBytes   int64
	BytesPerDay      int64
	DaysUntilExhaust int
}

// EstimateSpool projects how long the remaining free space covers at the observed rate.
func (p DiskPolicy) EstimateSpool(bytesPerDay int64) SpoolEstimate {
	est := SpoolEstimate{AvailableBytes: p.AvailableBytes, BytesPerDay: bytesPerDay}
	if !p.Measured || p.TotalBytes <= 0 {
		est.Reason = "the binding volume could not be measured"
		return est
	}
	if bytesPerDay <= 0 {
		// Deliberately not a made-up rate. The Center has no measured ingest rate for this
		// deployment (the store never sees the request body, and the accepted-bytes rate is not
		// recorded anywhere), so the honest answer is the free space plus the reason the duration
		// is missing. An operator sizes the spool from bytes and the node's own report cadence;
		// inventing a duration here would be a number they could plan around and be wrong about.
		est.Reason = "the Center has not measured this deployment's ingest rate, so it will not " +
			"project a duration; size the spool from the free bytes and the node's report cadence"
		return est
	}
	est.Known = true
	est.DaysUntilExhaust = int(p.AvailableBytes / bytesPerDay)
	return est
}

// DiskPressurePathsFromEnv parses the comma-separated path list.
func DiskPressurePathsFromEnv(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
