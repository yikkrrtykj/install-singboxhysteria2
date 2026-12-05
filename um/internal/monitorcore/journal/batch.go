package journal

import (
	"encoding/json"
	"sort"
	"strconv"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/pyval"
)

// Hard limits from the design. All code defaults, no runtime knobs -- a limit an
// operator can raise is a limit an attacker can raise.
const (
	// WindowSeconds is one poll window.
	WindowSeconds = 10.0
	// BacklogCap bounds decoded entries per poll (hang guard).
	BacklogCap = 50000
	// MaxRecordsPerFile bounds aggregated records; overflow folds by class.
	MaxRecordsPerFile = 200
	// MaxFPPerWindow bounds the unknown-template flood.
	MaxFPPerWindow = 16
	// RetentionMaxFiles bounds retained exchange files (~2h of non-empty
	// windows).
	RetentionMaxFiles = 720
	// RetentionMaxBytes bounds retained exchange bytes.
	RetentionMaxBytes = 8 * 1024 * 1024
	// ChildWaitTimeout bounds a journalctl child wait.
	ChildWaitTimeout = 5.0
	// MaxFileBytes is the ingest-side hard validation bound for one file.
	MaxFileBytes = 256 * 1024
)

// group is one aggregation bucket: first timestamp, last timestamp, count.
type group struct {
	first float64
	last  float64
	count int64
}

// groupKey identifies an aggregation bucket. The zero values are the Python
// `or` defaults: port 0 for a missing port, "" for a missing dcls or fp.
type groupKey struct {
	cls   string
	proto string
	port  int
	dcls  string
	fp    string
}

// Batch is per-window aggregation. The only evidence that leaves it is the
// closed-schema record set -- the original line is dropped by construction,
// never redacted after the fact.
type Batch struct {
	Lines            int64
	Processed        int64
	Pfail            int64
	Eligible         int64
	InfoDropped      int64
	NomatchDropped   int64
	PriorityUnusable int64
	Limited          int64
	CursorInvalid    bool
	LastCursor       string
	FinalRC          int

	order  []groupKey
	groups map[groupKey]*group
	fps    map[string]struct{}

	// The fingerprint key is loaded LAZILY, on the first `other`-class eligible
	// line. Loading it eagerly would make a broken key abort a window that never
	// needed one, which is not what the oracle does.
	key    []byte
	keyFn  func() ([]byte, error)
	KeyErr error
}

// NewBatch returns an empty batch. key may be nil, in which case keyFn supplies it
// on first use; a test can pass a fixed key and no provider.
func NewBatch(key []byte, keyFn func() ([]byte, error)) *Batch {
	return &Batch{
		groups: map[groupKey]*group{},
		fps:    map[string]struct{}{},
		key:    key,
		keyFn:  keyFn,
	}
}

// Absorb folds one verdict into the window.
//
// It returns an error only when the fingerprint key is needed and unavailable. The
// caller must abandon the whole cycle then: the window cannot be represented
// without a key, and committing it with an empty fp would silently change what the
// Monitor stores.
func (b *Batch) Absorb(verdict Verdict, ts float64) error {
	if verdict.Disposition == DispositionDrop {
		switch verdict.Counter {
		case DropInfo:
			b.InfoDropped++
		case DropNomatch:
			b.NomatchDropped++
			if verdict.PriorityUnusable {
				b.PriorityUnusable++
			}
		}
		return nil
	}
	b.Eligible++
	cls := verdict.Cls
	proto := verdict.Proto
	port := verdict.Port
	havePort := verdict.HavePort
	dcls := verdict.Dcls
	fp := ""
	if cls == "" {
		cls = "other"
		template := BuildTemplate(verdict.Text)
		if ResidualUnsafe(template) {
			// R4 defense-in-depth fold: never hash questionable text.
			b.Limited++
		} else {
			key, err := b.fingerprintKey()
			if err != nil {
				b.KeyErr = err
				return err
			}
			fp = Fingerprint(key, template)
			if _, seen := b.fps[fp]; !seen {
				if len(b.fps) >= MaxFPPerWindow {
					// Template-flood fold: everything past the bound becomes
					// counted class-level records, so neither exchange size nor
					// database cardinality is attackable by a storm of novel
					// formats.
					fp = ""
					proto = "OTHER"
					havePort = false
					port = 0
					dcls = ""
					b.Limited++
				} else {
					b.fps[fp] = struct{}{}
				}
			}
		}
	}
	if !havePort {
		port = 0
	}
	key := groupKey{cls: cls, proto: proto, port: port, dcls: dcls, fp: fp}
	existing, ok := b.groups[key]
	if !ok {
		b.groups[key] = &group{first: ts, last: ts, count: 1}
		b.order = append(b.order, key)
		return nil
	}
	if ts < existing.first {
		existing.first = ts
	}
	if ts > existing.last {
		existing.last = ts
	}
	existing.count++
	return nil
}

// fingerprintKey resolves the HMAC key once per batch.
func (b *Batch) fingerprintKey() ([]byte, error) {
	if b.key != nil {
		return b.key, nil
	}
	if b.keyFn == nil {
		return nil, errWriterFailed
	}
	key, err := b.keyFn()
	if err != nil {
		return nil, err
	}
	b.key = key
	return key, nil
}

// ExchangeBody renders the exchange file body for this window.
//
// Records are computed FIRST: deterministic overflow folding bumps `limited`, and
// the header counters must describe the file as written, not as it was before the
// fold.
func (b *Batch) ExchangeBody(seq int64, runID string, pending Pending) ([]byte, error) {
	records := b.records()
	header := sortedObject(
		"t", pyval.VString("h"),
		"v", pyval.VInt(FormatVersion),
		"cv", pyval.VInt(ClassifierVersion),
		"seq", pyval.VInt(seq),
		"run", pyval.VString(runID),
		"epoch", pyval.VInt(pending.Epoch),
		"boundary", pyval.VString(pending.Boundary),
		"lines", pyval.VInt(b.Lines),
		"eligible", pyval.VInt(b.Eligible),
		"info_dropped", pyval.VInt(b.InfoDropped),
		"nomatch_dropped", pyval.VInt(b.NomatchDropped),
		"priority_unusable", pyval.VInt(b.PriorityUnusable),
		"pfail", pyval.VInt(b.Pfail),
		"limited", pyval.VInt(b.Limited),
	)
	if !ValidateHeader(objectOf(header)) {
		return nil, errWriterFailed
	}
	lines := make([][]byte, 0, len(records)+1)
	encoded, err := encodeObject(header)
	if err != nil {
		return nil, errWriterFailed
	}
	lines = append(lines, encoded)
	for _, record := range records {
		if !ValidateEvent(objectOf(record)) {
			return nil, errWriterFailed
		}
		encoded, err := encodeObject(record)
		if err != nil {
			return nil, errWriterFailed
		}
		lines = append(lines, encoded)
	}
	body := make([]byte, 0, 4096)
	for _, line := range lines {
		body = append(body, line...)
		body = append(body, '\n')
	}
	return body, nil
}

// records renders the aggregation buckets as event records, folding overflow
// deterministically by class.
func (b *Batch) records() []*pyval.Value {
	rows := make([]*pyval.Value, 0, len(b.order))
	for _, key := range b.order {
		rows = append(rows, eventValue(key, b.groups[key].first, b.groups[key].count))
	}
	if len(rows) <= MaxRecordsPerFile {
		return rows
	}
	// Deterministic overflow folding: counts ALWAYS survive; detail is reduced to
	// class level, never dropped silently. Keeping MAX-|CLASSES| rows plus at most
	// |CLASSES| fold rows keeps the file within the hard cap.
	type sortRow struct {
		value *pyval.Value
		key   groupKey
		count int64
	}
	ordered := make([]sortRow, len(b.order))
	for i, key := range b.order {
		ordered[i] = sortRow{value: rows[i], key: key, count: b.groups[key].count}
	}
	sort.SliceStable(ordered, func(i, j int) bool {
		a, b2 := ordered[i], ordered[j]
		if a.count != b2.count {
			return a.count > b2.count
		}
		if a.key.cls != b2.key.cls {
			return a.key.cls < b2.key.cls
		}
		if a.key.proto != b2.key.proto {
			return a.key.proto < b2.key.proto
		}
		if a.key.port != b2.key.port {
			return a.key.port < b2.key.port
		}
		if a.key.dcls != b2.key.dcls {
			return a.key.dcls < b2.key.dcls
		}
		return a.key.fp < b2.key.fp
	})
	keepCount := MaxRecordsPerFile - len(Classes)
	keep := make([]*pyval.Value, 0, MaxRecordsPerFile)
	for i := 0; i < keepCount; i++ {
		keep = append(keep, ordered[i].value)
	}
	type bucket struct {
		ts    float64
		count int64
	}
	fold := map[string]*bucket{}
	for _, row := range ordered[keepCount:] {
		b.Limited++
		entry, ok := fold[row.key.cls]
		if !ok {
			entry = &bucket{ts: b.groups[row.key].first}
			fold[row.key.cls] = entry
		}
		if b.groups[row.key].first < entry.ts {
			entry.ts = b.groups[row.key].first
		}
		entry.count += b.groups[row.key].count
	}
	classes := make([]string, 0, len(fold))
	for cls := range fold {
		classes = append(classes, cls)
	}
	sort.Strings(classes)
	for _, cls := range classes {
		entry := fold[cls]
		keep = append(keep, eventValue(
			groupKey{cls: cls, proto: "OTHER"}, entry.ts, entry.count))
	}
	return keep
}

// eventValue builds one event record with keys inserted in sorted order.
func eventValue(key groupKey, ts float64, count int64) *pyval.Value {
	var port *pyval.Value = pyval.VNull()
	if key.port != 0 {
		port = pyval.VInt(int64(key.port))
	}
	var dcls *pyval.Value = pyval.VNull()
	if key.dcls != "" {
		dcls = pyval.VString(key.dcls)
	}
	var fp *pyval.Value = pyval.VNull()
	if key.fp != "" {
		fp = pyval.VString(key.fp)
	}
	return sortedObject(
		"t", pyval.VString("e"),
		"ts", pyval.VFloat(ts),
		"cls", pyval.VString(key.cls),
		"proto", pyval.VString(key.proto),
		"port", port,
		"dcls", dcls,
		"fp", fp,
		"n", pyval.VInt(count),
	)
}

// objectOf extracts the object payload of a value that is known to be an object,
// as the decoded-JSON shape the validators take.
//
// Going back through the decoded shape instead of validating the Go structs
// directly is deliberate: it is the same input the consumer will see after
// parsing the file, so a validator that accepts the writer's output here accepts
// the file the Monitor will read.
func objectOf(value *pyval.Value) map[string]any {
	out := map[string]any{}
	if value == nil || value.Kind != pyval.KindObject {
		return out
	}
	for _, key := range value.O.Keys() {
		member := value.O.Get(key)
		switch member.Kind {
		case pyval.KindInt:
			out[key] = json.Number(strconv.FormatInt(member.I, 10))
		case pyval.KindFloat:
			out[key] = json.Number(strconv.FormatFloat(member.F, 'f', -1, 64))
		case pyval.KindString:
			out[key] = member.S
		case pyval.KindBool:
			out[key] = member.B
		case pyval.KindNull:
			out[key] = nil
		default:
			return map[string]any{}
		}
	}
	return out
}
