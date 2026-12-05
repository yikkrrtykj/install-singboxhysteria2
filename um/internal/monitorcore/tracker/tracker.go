// Package tracker ports the Monitor's lifecycle accumulator.
//
// THE MODEL, WHICH IS NOT NEGOTIABLE
//
//	Device    = API USER
//	Protocol  = API INBOUND TAG   (inbound_type is metadata, not identity)
//	Lifecycle = API connection ID (immutable for its whole life)
//	Source IP = display metadata  (NEVER an identity key)
//
// The official service.api stream has five facts a naive accumulator gets
// wrong, and each one is a rule below:
//
//   - the first batch of a subscription has reset=true and replays every active
//     connection plus ~1000 recently closed ones. A replayed lifecycle must
//     never be banked twice, so the replay guard is keyed by ID and is
//     INDEPENDENT of the 10-minute display cache.
//   - an active id missing from a reset is ABANDONED, never CLOSED. We never
//     invent a closed_at, but its last known totals are banked as a LOWER BOUND
//     so device totals cannot go backwards. If the id returns, the bound is
//     un-banked first.
//   - UPDATE without a Connection object ADDS deltas; UPDATE with one REPLACES
//     totals. Adding a total, or replacing with a delta, double counts or loses
//     the tail of the traffic.
//   - CLOSED normally carries the final Connection whose totals include traffic
//     after the last UPDATE tick, so the totals are refreshed BEFORE finalizing.
//   - an idle-but-healthy stream is silent for a long time (the server skips
//     empty ticker batches). Silence is a heartbeat, not staleness.
//
// An id keeps its (user, inbound) identity forever. A conflicting event is
// counted and dropped: traffic must never migrate to another device because a
// buggy or hostile server said so.
package tracker

import (
	"fmt"
	"math"
	"sort"
	"time"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/pyval"
)

// Statuses are the three states the dashboard has always had. There is
// deliberately no ONLINE/OFFLINE: the Monitor observes traffic, not liveness.
const (
	StatusActive = "ACTIVE"
	StatusRecent = "RECENT ACTIVITY"
	StatusIdle   = "IDLE"
)

// Display and evidence caps, matching the Python literals.
const (
	DefaultClosedTTL     = 600.0
	DefaultInterval      = 2.0
	DefaultBankedIDCap   = 4096
	RecentSourcesMax     = 10
	RecentConnectionsMax = 20
	ClosedIDsEvidenceMax = 512
	ConnectionsRecentMax = 200
)

// Conn is one lifecycle.
type Conn struct {
	ID          string
	User        string
	Inbound     string
	InboundType string
	Network     string
	Source      string
	Destination string

	CreatedAt float64 // unix seconds
	ClosedAt  float64 // 0 while active
	LastSeen  float64

	UplinkRate   float64
	DownlinkRate float64
	// RateObserved is internal-only: a rate is "observed" only after an UPDATE
	// sample. The restricted export publishes null rather than a fabricated 0.
	RateObserved bool

	// Totals are EXACT integers. The upstream protobuf fields are int64; a
	// float64 round trip would lose bytes above 2^53 and the export's whole
	// point is that its counters are exact.
	UplinkTotal   int64
	DownlinkTotal int64
}

// identity is the (user, inbound) pair that owns a lifecycle's totals. It is
// deliberately a single value: Go will not spread a two-result call into a
// one-argument call, and every caller here needs the pair, not the halves.
func (c *Conn) identity() [2]string { return [2]string{c.User, c.Inbound} }

// ConnFields is the Connection message of one event, as decoded from protobuf.
type ConnFields struct {
	ID            string
	User          string
	Inbound       string
	InboundType   string
	Network       string
	Source        string
	Destination   string
	CreatedAt     int64 // epoch millis, per the official proto
	ClosedAt      int64 // epoch millis
	UplinkTotal   int64
	DownlinkTotal int64
	// HasUplinkTotal / HasDownlinkTotal record that the wire message CARRIED
	// that totals field, even when the value is 0. The oracle tests field
	// PRESENCE, not the value, and it tests the two directions separately: an
	// UPDATE that carries only uplinkTotal must leave downlink_total alone
	// instead of replacing it with 0 or adding a delta to it. Collapsing the
	// two into one flag would silently invent traffic in one direction.
	HasUplinkTotal   bool
	HasDownlinkTotal bool
}

// hasAnyTotals reports whether the message carried at least one totals field,
// which is the oracle's `"uplink_total" in fields or "downlink_total" in fields`.
func (f *ConnFields) hasAnyTotals() bool {
	return f != nil && (f.HasUplinkTotal || f.HasDownlinkTotal)
}

// Event is one ConnectionEvent.
type Event struct {
	Type          string // NEW | UPDATE | CLOSED
	ID            string
	Connection    *ConnFields // nil when the event carries none
	UplinkDelta   int64
	DownlinkDelta int64
	ClosedAt      int64 // epoch millis
}

// Batch is one ConnectionEvents message.
type Batch struct {
	Reset  bool
	Events []Event
}

// Tracker is the single accumulator. It is not safe for concurrent use: the
// broker owns the lock, exactly as the Python broker wraps the tracker.
type Tracker struct {
	ClosedTTL float64
	Interval  float64
	BankedCap int

	active orderedConns
	closed orderedConns

	finalized map[[2]string]*slot

	banked orderedBanked

	devices map[string]struct{}

	BatchCount        int64
	SkippedEvents     int64
	DuplicateEvents   int64
	IdentityConflicts int64
	AbandonedOnReset  int64
}

type slot struct{ Uplink, Downlink int64 }

type bankedRec struct {
	User, Inbound    string
	Uplink, Downlink int64
	State            string // "closed" | "abandoned"
}

// New returns a tracker with the product defaults.
func New() *Tracker {
	return NewWith(DefaultClosedTTL, DefaultInterval, DefaultBankedIDCap)
}

// NewWith returns a tracker with explicit bounds (tests pin them).
func NewWith(closedTTL, interval float64, bankedCap int) *Tracker {
	return &Tracker{
		ClosedTTL: closedTTL,
		Interval:  interval,
		BankedCap: bankedCap,
		active:    newOrderedConns(),
		closed:    newOrderedConns(),
		finalized: map[[2]string]*slot{},
		banked:    newOrderedBanked(),
		devices:   map[string]struct{}{},
	}
}

// ---------------------------------------------------------------------------
// accounting
// ---------------------------------------------------------------------------

func (t *Tracker) bank(key [2]string, up, down int64) {
	s := t.finalized[key]
	if s == nil {
		s = &slot{}
		t.finalized[key] = s
	}
	s.Uplink += up
	s.Downlink += down
}

func (t *Tracker) unbank(key [2]string, up, down int64) {
	s := t.finalized[key]
	if s == nil {
		s = &slot{}
		t.finalized[key] = s
	}
	s.Uplink = max64(0, s.Uplink-up)
	s.Downlink = max64(0, s.Downlink-down)
}

func (t *Tracker) recordBanked(id string, rec bankedRec) {
	t.banked.set(id, rec)
	for t.banked.len() > t.BankedCap {
		t.banked.dropOldest()
	}
}

func (t *Tracker) unbankRecord(rec bankedRec) {
	t.unbank([2]string{rec.User, rec.Inbound}, rec.Uplink, rec.Downlink)
}

// identityConflict is the HIGH guard. It reports whether the event may proceed.
func (t *Tracker) identityConflict(c *Conn, f *ConnFields, now float64) bool {
	if f == nil || f.User == "" || f.Inbound == "" {
		return true // nothing to compare
	}
	if f.User == c.User && f.Inbound == c.Inbound {
		return true
	}
	t.IdentityConflicts++
	c.LastSeen = now
	return false
}

func (t *Tracker) finalize(c *Conn, now, closedAt float64) {
	if closedAt != 0 {
		c.ClosedAt = closedAt
	} else if c.ClosedAt == 0 {
		c.ClosedAt = now
	}
	c.LastSeen = now
	c.UplinkRate = 0
	c.DownlinkRate = 0
	t.bank(c.identity(), c.UplinkTotal, c.DownlinkTotal)
	t.recordBanked(c.ID, bankedRec{User: c.User, Inbound: c.Inbound,
		Uplink: c.UplinkTotal, Downlink: c.DownlinkTotal, State: "closed"})
	t.closed.set(c.ID, c)
}

// ---------------------------------------------------------------------------
// batch application
// ---------------------------------------------------------------------------

// ApplyBatch applies one decoded ConnectionEvents message.
func (t *Tracker) ApplyBatch(b Batch, now float64) {
	if !b.Reset && len(b.Events) == 0 {
		return // heartbeat from an idle-but-healthy stream
	}
	t.BatchCount++
	if b.Reset {
		t.applyReset(b.Events, now)
		return
	}
	for _, e := range b.Events {
		t.applyEvent(e, now)
	}
}

func (t *Tracker) applyReset(events []Event, now float64) {
	seen := make(map[string]struct{}, len(events))
	for _, e := range events {
		f := e.Connection
		if f == nil {
			t.SkippedEvents++
			continue
		}
		id := e.ID
		if id == "" {
			id = f.ID
		}
		if id == "" || f.User == "" || f.Inbound == "" {
			t.SkippedEvents++
			continue
		}
		seen[id] = struct{}{}
		if closedAt := toSeconds(f.ClosedAt); closedAt != 0 {
			t.recordClosedRow(id, f, now, closedAt)
		} else {
			t.upsertActive(id, f, now)
		}
	}
	for _, id := range t.active.keysSnapshot() {
		if _, ok := seen[id]; ok {
			continue
		}
		c := t.active.del(id)
		t.AbandonedOnReset++
		t.bank(c.identity(), c.UplinkTotal, c.DownlinkTotal)
		t.recordBanked(id, bankedRec{User: c.User, Inbound: c.Inbound,
			Uplink: c.UplinkTotal, Downlink: c.DownlinkTotal, State: "abandoned"})
	}
}

func (t *Tracker) upsertActive(id string, f *ConnFields, now float64) {
	if existing := t.active.get(id); existing != nil {
		if !t.identityConflict(existing, f, now) {
			return
		}
		// Authoritative totals: same lifecycle, values REPLACED not added.
		existing.UplinkTotal = max64(existing.UplinkTotal, f.UplinkTotal)
		existing.DownlinkTotal = max64(existing.DownlinkTotal, f.DownlinkTotal)
		existing.LastSeen = now
		return
	}
	display := t.closed.get(id)
	banked, hasBanked := t.banked.get(id)
	var idUser, idInbound string
	switch {
	case display != nil:
		idUser, idInbound = display.User, display.Inbound
	case hasBanked:
		idUser, idInbound = banked.User, banked.Inbound
	}
	if display != nil || hasBanked {
		if idUser != f.User || idInbound != f.Inbound {
			// Reactivation with a different identity is a conflict too.
			t.IdentityConflicts++
			return
		}
	}
	t.closed.del(id)
	carried, carriedOK := t.banked.take(id)
	c := newConn(id, f, now)
	if carriedOK {
		t.unbankRecord(carried)
		c.UplinkTotal = max64(carried.Uplink, c.UplinkTotal)
		c.DownlinkTotal = max64(carried.Downlink, c.DownlinkTotal)
	}
	if display != nil && display.CreatedAt != 0 {
		c.CreatedAt = display.CreatedAt
	}
	t.active.set(id, c)
	t.devices[c.User] = struct{}{}
}

// recordClosedRow handles a closed connection announced as NEW (reset batches
// and server replay). The banked-id guard, not the display cache, decides
// whether this lifecycle was already accounted for.
func (t *Tracker) recordClosedRow(id string, f *ConnFields, now, closedAt float64) {
	// The oracle adds the raw user unconditionally here, which would put a
	// literal None into its device set and then raise on the next sorted().
	// That is a latent defect in the oracle, not a contract: a nameless row
	// cannot name a device, so an empty user simply contributes no device.
	if f.User != "" {
		t.devices[f.User] = struct{}{}
	}
	if banked, ok := t.banked.get(id); ok {
		if banked.User != f.User || banked.Inbound != f.Inbound {
			t.IdentityConflicts++
			return
		}
		t.DuplicateEvents++
		if banked.State == "abandoned" {
			// Replace the lower bound with the true final values.
			t.banked.del(id)
			t.unbankRecord(banked)
			original := newConn(id, f, now)
			original.ClosedAt = closedAt
			t.finalize(original, now, closedAt)
		}
		return
	}
	if t.closed.get(id) != nil {
		t.DuplicateEvents++
		return
	}
	if c := t.active.del(id); c != nil {
		c.UplinkTotal = max64(c.UplinkTotal, f.UplinkTotal)
		c.DownlinkTotal = max64(c.DownlinkTotal, f.DownlinkTotal)
		t.finalize(c, now, closedAt)
		return
	}
	c := newConn(id, f, now)
	c.ClosedAt = closedAt
	t.finalize(c, now, closedAt)
}

func (t *Tracker) applyEvent(e Event, now float64) {
	switch e.Type {
	case "NEW":
		f := e.Connection
		if f == nil {
			f = &ConnFields{}
		}
		if closedAt := toSeconds(f.ClosedAt); closedAt != 0 {
			t.recordClosedRow(e.ID, f, now, closedAt)
			return
		}
		if e.ID == "" {
			t.SkippedEvents++
			return
		}
		if f.User == "" || f.Inbound == "" {
			t.SkippedEvents++
			return
		}
		t.upsertActive(e.ID, f, now)

	case "UPDATE":
		c := t.active.get(e.ID)
		if c == nil {
			// Unknown id: fail-safe, never a phantom device.
			t.SkippedEvents++
			return
		}
		if e.Connection != nil && !t.identityConflict(c, e.Connection, now) {
			return
		}
		elapsed := math.Max(now-c.LastSeen, 1e-6)
		if e.Connection.hasAnyTotals() {
			// Authoritative totals inside the UPDATE: replace, never add --
			// and only for the directions the message actually carried.
			if e.Connection.HasUplinkTotal {
				c.UplinkTotal = max64(c.UplinkTotal, e.Connection.UplinkTotal)
			}
			if e.Connection.HasDownlinkTotal {
				c.DownlinkTotal = max64(c.DownlinkTotal, e.Connection.DownlinkTotal)
			}
		} else {
			c.UplinkTotal += e.UplinkDelta
			c.DownlinkTotal += e.DownlinkDelta
		}
		c.UplinkRate = float64(e.UplinkDelta) / elapsed
		c.DownlinkRate = float64(e.DownlinkDelta) / elapsed
		c.RateObserved = true
		c.LastSeen = now

	case "CLOSED":
		if c := t.active.del(e.ID); c != nil {
			if e.Connection != nil && t.identityConflict(c, e.Connection, now) {
				if e.Connection.HasUplinkTotal {
					c.UplinkTotal = max64(c.UplinkTotal, e.Connection.UplinkTotal)
				}
				if e.Connection.HasDownlinkTotal {
					c.DownlinkTotal = max64(c.DownlinkTotal, e.Connection.DownlinkTotal)
				}
			}
			closedAt := toSeconds(e.ClosedAt)
			if closedAt == 0 && e.Connection != nil {
				closedAt = toSeconds(e.Connection.ClosedAt)
			}
			t.finalize(c, now, closedAt)
			return
		}
		if banked, ok := t.banked.get(e.ID); ok {
			if banked.State == "closed" {
				t.DuplicateEvents++ // finalize exactly once
				return
			}
			if e.Connection == nil {
				return // nothing better than the lower bound is available
			}
			if banked.User != e.Connection.User || banked.Inbound != e.Connection.Inbound {
				t.IdentityConflicts++
				return
			}
			t.banked.del(e.ID)
			t.unbankRecord(banked)
			final := newConn(e.ID, e.Connection, now)
			closedAt := toSeconds(e.ClosedAt)
			if closedAt == 0 {
				closedAt = toSeconds(e.Connection.ClosedAt)
			}
			if closedAt == 0 {
				closedAt = now
			}
			final.ClosedAt = closedAt
			t.finalize(final, now, closedAt)
			return
		}
		if t.closed.get(e.ID) != nil {
			t.DuplicateEvents++
			return
		}
		t.SkippedEvents++ // unknown id: no invented traffic

	default:
		t.SkippedEvents++
	}
}

func newConn(id string, f *ConnFields, now float64) *Conn {
	created := toSeconds(f.CreatedAt)
	if created == 0 {
		created = now
	}
	return &Conn{
		ID: id, User: f.User, Inbound: f.Inbound,
		InboundType: f.InboundType, Network: f.Network,
		Source: f.Source, Destination: f.Destination,
		CreatedAt: created, LastSeen: now,
		UplinkTotal: f.UplinkTotal, DownlinkTotal: f.DownlinkTotal,
	}
}

// ---------------------------------------------------------------------------
// snapshot
// ---------------------------------------------------------------------------

// Snapshot builds the dashboard document for time `now`.
func (t *Tracker) Snapshot(now float64) *pyval.Value {
	// Prune the display cache by the REAL closed_at, never by last_seen: a reset
	// replay may deliver a connection that closed long ago and it must not
	// resurface as recent activity.
	for _, id := range t.closed.keysSnapshot() {
		c := t.closed.get(id)
		if c != nil && now-toSecondsF(c.ClosedAt) > t.ClosedTTL {
			t.closed.del(id)
		}
	}

	perDeviceActive := map[string][]*Conn{}
	for _, c := range t.active.values() {
		perDeviceActive[c.User] = append(perDeviceActive[c.User], c)
	}
	perDeviceClosed := map[string][]*Conn{}
	for _, c := range t.closed.values() {
		perDeviceClosed[c.User] = append(perDeviceClosed[c.User], c)
	}

	nameSet := map[string]struct{}{}
	for n := range t.devices {
		nameSet[n] = struct{}{}
	}
	for n := range perDeviceActive {
		nameSet[n] = struct{}{}
	}
	for n := range perDeviceClosed {
		nameSet[n] = struct{}{}
	}
	names := make([]string, 0, len(nameSet))
	for n := range nameSet {
		names = append(names, n)
	}
	sort.Strings(names)

	devices := pyval.NewObject()
	for _, name := range names {
		active := perDeviceActive[name]
		closed := perDeviceClosed[name]

		protoSet := map[string]struct{}{}
		for _, c := range active {
			protoSet[c.Inbound] = struct{}{}
		}
		for _, c := range closed {
			protoSet[c.Inbound] = struct{}{}
		}
		for key := range t.finalized {
			if key[0] == name {
				protoSet[key[1]] = struct{}{}
			}
		}
		protoNames := make([]string, 0, len(protoSet))
		for p := range protoSet {
			protoNames = append(protoNames, p)
		}
		sort.Strings(protoNames)

		protocols := pyval.NewObject()
		var bankedUplink, bankedDownlink int64
		for _, inbound := range protoNames {
			var protoActive []*Conn
			for _, c := range active {
				if c.Inbound == inbound {
					protoActive = append(protoActive, c)
				}
			}
			var bUp, bDown int64
			if s := t.finalized[[2]string{name, inbound}]; s != nil {
				bUp, bDown = s.Uplink, s.Downlink
			}
			bankedUplink += bUp
			bankedDownlink += bDown

			var upRate, downRate float64
			var upTotal, downTotal int64
			for _, c := range protoActive {
				upRate += c.UplinkRate
				downRate += c.DownlinkRate
				upTotal += c.UplinkTotal
				downTotal += c.DownlinkTotal
			}
			protocols.Set(inbound, pyval.VObject(
				"device_name", pyval.VString(name),
				"inbound", pyval.VString(inbound),
				"active_connections", pyval.VInt(int64(len(protoActive))),
				"uplink_rate", pyval.RoundValue(upRate, 3),
				"downlink_rate", pyval.RoundValue(downRate, 3),
				"uplink_total", pyval.RoundValue(float64(upTotal+bUp), 3),
				"downlink_total", pyval.RoundValue(float64(downTotal+bDown), 3),
			))
		}

		status := StatusIdle
		if len(active) > 0 {
			status = StatusActive
		} else if len(closed) > 0 {
			status = StatusRecent
		}

		closedNewest := append([]*Conn(nil), closed...)
		sort.SliceStable(closedNewest, func(i, j int) bool {
			return closedNewest[i].ClosedAt > closedNewest[j].ClosedAt
		})

		var upRate, downRate float64
		var upTotal, downTotal int64
		var lastSeen float64
		hasLast := false
		srcSet := map[string]struct{}{}
		for _, c := range append(append([]*Conn(nil), active...), closed...) {
			if c.LastSeen > lastSeen || !hasLast {
				lastSeen = c.LastSeen
				hasLast = true
			}
			if c.Source != "" {
				srcSet[c.Source] = struct{}{}
			}
		}
		for _, c := range active {
			upRate += c.UplinkRate
			downRate += c.DownlinkRate
			upTotal += c.UplinkTotal
			downTotal += c.DownlinkTotal
		}
		sources := make([]string, 0, len(srcSet))
		for s := range srcSet {
			sources = append(sources, s)
		}
		sort.Strings(sources)
		if len(sources) > RecentSourcesMax {
			sources = sources[:RecentSourcesMax]
		}
		srcArr := make([]*pyval.Value, 0, len(sources))
		for _, s := range sources {
			srcArr = append(srcArr, pyval.VString(s))
		}

		recent := closedNewest
		if len(recent) > RecentConnectionsMax {
			recent = recent[:RecentConnectionsMax]
		}
		recentArr := make([]*pyval.Value, 0, len(recent))
		for _, c := range recent {
			recentArr = append(recentArr, pyval.VObject(
				"id", pyval.VString(c.ID),
				"inbound", pyval.VString(c.Inbound),
				"source", pyval.VString(c.Source),
				"destination", pyval.VString(c.Destination),
				"uplink_total", pyval.RoundValue(float64(c.UplinkTotal), 3),
				"downlink_total", pyval.RoundValue(float64(c.DownlinkTotal), 3),
				"closed_at", isoOrNull(c.ClosedAt),
			))
		}
		evidence := closedNewest
		if len(evidence) > ClosedIDsEvidenceMax {
			evidence = evidence[:ClosedIDsEvidenceMax]
		}
		evidenceArr := make([]*pyval.Value, 0, len(evidence))
		for _, c := range evidence {
			evidenceArr = append(evidenceArr, pyval.VObject(
				"id", pyval.VString(c.ID),
				"inbound", pyval.VString(c.Inbound),
				"closed_at", isoOrNull(c.ClosedAt),
			))
		}

		var lastActivity *pyval.Value
		if hasLast {
			lastActivity = isoOrNull(lastSeen)
		}
		devices.Set(name, pyval.VObject(
			"name", pyval.VString(name),
			"status", pyval.VString(status),
			"protocols", &pyval.Value{Kind: pyval.KindObject, O: protocols},
			"active_connections", pyval.VInt(int64(len(active))),
			"uplink_rate", pyval.RoundValue(upRate, 3),
			"downlink_rate", pyval.RoundValue(downRate, 3),
			"uplink_total", pyval.RoundValue(float64(upTotal+bankedUplink), 3),
			"downlink_total", pyval.RoundValue(float64(downTotal+bankedDownlink), 3),
			"recent_sources", pyval.VArray(srcArr...),
			"last_activity", lastActivity,
			"recent_connections", pyval.VArray(recentArr...),
			"closed_ids", pyval.VArray(evidenceArr...),
		))
	}

	// Flat per-connection view: every ACTIVE lifecycle plus the newest RECENT
	// rows (capped), sorted by created_at descending.
	rows := make([]*Conn, 0, len(t.active.values()))
	activeRows := t.active.values()
	rows = append(rows, activeRows...)
	closedSorted := append([]*Conn(nil), t.closed.values()...)
	sort.SliceStable(closedSorted, func(i, j int) bool {
		return closedSorted[i].ClosedAt > closedSorted[j].ClosedAt
	})
	if len(closedSorted) > ConnectionsRecentMax {
		closedSorted = closedSorted[:ConnectionsRecentMax]
	}
	rows = append(rows, closedSorted...)

	rowVals := make([]*pyval.Value, 0, len(rows))
	for _, c := range rows {
		state := StatusRecent
		if t.active.get(c.ID) != nil {
			state = StatusActive
		}
		rowVals = append(rowVals, connectionRow(c, state))
	}
	// Stable sort on the ISO created_at string, descending -- the same key the
	// Python projection sorts on.
	sort.SliceStable(rowVals, func(i, j int) bool {
		return createdKey(rowVals[i]) > createdKey(rowVals[j])
	})

	return pyval.VObject(
		"batch_count", pyval.VInt(t.BatchCount),
		"skipped_events", pyval.VInt(t.SkippedEvents),
		"duplicate_events", pyval.VInt(t.DuplicateEvents),
		"identity_conflicts", pyval.VInt(t.IdentityConflicts),
		"abandoned_on_reset", pyval.VInt(t.AbandonedOnReset),
		"active_connections", pyval.VInt(int64(len(t.active.values()))),
		"recently_closed", pyval.VInt(int64(len(t.closed.values()))),
		"connections", pyval.VArray(rowVals...),
		"devices", &pyval.Value{Kind: pyval.KindObject, O: devices},
	)
}

func connectionRow(c *Conn, state string) *pyval.Value {
	return pyval.VObject(
		"id", pyval.VString(c.ID),
		"user", pyval.VString(c.User),
		"inbound", pyval.VString(c.Inbound),
		"inbound_type", pyval.VString(c.InboundType),
		"network", pyval.VString(c.Network),
		"source", pyval.VString(c.Source),
		"destination", pyval.VString(c.Destination),
		"created_at", isoOrNull(c.CreatedAt),
		"closed_at", isoOrNull(c.ClosedAt),
		"uplink_rate", pyval.RoundValue(c.UplinkRate, 3),
		"downlink_rate", pyval.RoundValue(c.DownlinkRate, 3),
		"uplink_total", pyval.RoundValue(float64(c.UplinkTotal), 3),
		"downlink_total", pyval.RoundValue(float64(c.DownlinkTotal), 3),
		"state", pyval.VString(state),
	)
}

func createdKey(v *pyval.Value) string {
	if c := v.O.Get("created_at"); c != nil && c.Kind == pyval.KindString {
		return c.S
	}
	return ""
}

// ---------------------------------------------------------------------------
// time helpers
// ---------------------------------------------------------------------------

// toSeconds normalizes a proto epoch timestamp to seconds.
//
// The official proto carries createdAt/closedAt as UnixMilli; the clock runs in
// seconds. Milliseconds are ~1.7e12 and seconds ~1.7e9, so the threshold is
// unambiguous for any plausible clock.
// toSeconds mirrors the Python oracle's _to_seconds: wire timestamps arrive as
// epoch milliseconds, but values already normalised to seconds flow through the
// same helper again (closed_at is stored in seconds and re-tested at prune
// time). The threshold test makes the conversion idempotent, so both callers
// get the same answer.
func toSeconds(ts int64) float64 { return toSecondsF(float64(ts)) }

func toSecondsF(v float64) float64 {
	if v == 0 {
		return 0
	}
	if v > 1e11 {
		return v / 1000.0
	}
	return v
}

// isoOrNull reproduces datetime.fromtimestamp(ts, timezone.utc).isoformat():
// microseconds only when non-zero, always with an explicit +00:00 offset.
func isoOrNull(ts float64) *pyval.Value {
	if ts == 0 {
		return pyval.VNull()
	}
	return pyval.VString(ISO(ts))
}

// ISO renders a unix-second timestamp the way Python's isoformat does.
func ISO(ts float64) string {
	sec := math.Floor(ts)
	frac := ts - sec
	micros := int64(math.RoundToEven(frac * 1e6))
	if micros >= 1e6 {
		sec++
		micros -= 1e6
	}
	t := time.Unix(int64(sec), micros*1000).UTC()
	if micros == 0 {
		return t.Format("2006-01-02T15:04:05+00:00")
	}
	return t.Format("2006-01-02T15:04:05.000000+00:00")
}

func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

// ---------------------------------------------------------------------------
// ordered containers
// ---------------------------------------------------------------------------

type orderedConns struct {
	keys []string
	m    map[string]*Conn
}

func newOrderedConns() orderedConns { return orderedConns{m: map[string]*Conn{}} }

func (o *orderedConns) get(k string) *Conn { return o.m[k] }

func (o *orderedConns) set(k string, v *Conn) {
	if _, ok := o.m[k]; !ok {
		o.keys = append(o.keys, k)
	}
	o.m[k] = v
}

func (o *orderedConns) del(k string) *Conn {
	v, ok := o.m[k]
	if !ok {
		return nil
	}
	delete(o.m, k)
	for i, key := range o.keys {
		if key == k {
			o.keys = append(o.keys[:i], o.keys[i+1:]...)
			break
		}
	}
	return v
}

func (o *orderedConns) values() []*Conn {
	out := make([]*Conn, 0, len(o.keys))
	for _, k := range o.keys {
		out = append(out, o.m[k])
	}
	return out
}

func (o *orderedConns) keysSnapshot() []string {
	return append([]string(nil), o.keys...)
}

type orderedBanked struct {
	keys []string
	m    map[string]bankedRec
}

func newOrderedBanked() orderedBanked { return orderedBanked{m: map[string]bankedRec{}} }

func (o *orderedBanked) get(k string) (bankedRec, bool) {
	r, ok := o.m[k]
	return r, ok
}

func (o *orderedBanked) set(k string, v bankedRec) {
	if _, ok := o.m[k]; ok {
		// Re-recording moves the id to the newest position (LRU semantics).
		for i, key := range o.keys {
			if key == k {
				o.keys = append(o.keys[:i], o.keys[i+1:]...)
				break
			}
		}
	}
	o.keys = append(o.keys, k)
	o.m[k] = v
}

func (o *orderedBanked) take(k string) (bankedRec, bool) {
	r, ok := o.m[k]
	if !ok {
		return bankedRec{}, false
	}
	o.del(k)
	return r, true
}

func (o *orderedBanked) del(k string) {
	if _, ok := o.m[k]; !ok {
		return
	}
	delete(o.m, k)
	for i, key := range o.keys {
		if key == k {
			o.keys = append(o.keys[:i], o.keys[i+1:]...)
			break
		}
	}
}

func (o *orderedBanked) dropOldest() {
	if len(o.keys) == 0 {
		return
	}
	o.del(o.keys[0])
}

func (o *orderedBanked) len() int { return len(o.keys) }

// String is for test diagnostics only.
func (t *Tracker) String() string {
	return fmt.Sprintf("tracker{active=%d closed=%d banked=%d}", len(t.active.keys), len(t.closed.keys), len(t.banked.keys))
}
