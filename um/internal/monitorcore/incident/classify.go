package incident

import (
	"math"
	"sort"
	"strconv"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/pyval"
)

// Classify returns the verdict for one bounded evidence bundle. It never panics and
// never blocks: a caller mistake can only widen the refusal tokens or degrade to the
// conservative indeterminate result.
func Classify(document any) Classification { return Detect(document).Classification }

// Detect is Classify plus the anomalous-bucket positions behind the verdict.
//
// There is exactly ONE analysis path (analyse) and Detect reads its candidate list,
// so Detect(e).Classification == Classify(e) holds by construction rather than by a
// second derivation.
func Detect(document any) Detection {
	refusals := Refusals(document)
	if len(refusals) > 0 {
		start, end, count := echoWindow(document)
		return Detection{Classification: seal(StatusIndeterminate,
			CategoryInsufficient, start, end, count, nil, setOf(refusals))}
	}
	evidence := decodeEvidence(document)
	start := evidence.Window.Start
	count := int(pyval.Round((evidence.Window.End-start)/BucketSeconds, 0))
	classification, indices := analyse(evidence, start, count)
	if len(indices) == 0 {
		return Detection{Classification: classification}
	}
	return Detection{
		Classification:     classification,
		AnomalyBucketIndex: indices,
		FirstSignalEpoch:   start + float64(indices[0])*BucketSeconds,
		LastSignalEpoch:    start + float64(indices[len(indices)-1]+1)*BucketSeconds,
		hasSignal:          true,
	}
}

// echoWindow restates a window the bundle got wrong, so a refusal still reports the
// span it was asked about -- but only when that span is itself valid.
func echoWindow(document any) (float64, float64, int) {
	doc, ok := document.(map[string]any)
	if !ok {
		return 0, 0, 0
	}
	window, ok := validWindow(doc["window"])
	if !ok {
		return 0, 0, 0
	}
	return window.Start, window.End,
		int(pyval.Round((window.End-window.Start)/BucketSeconds, 0))
}

// decodeEvidence converts an admissible bundle to typed rows. It is only called
// after Refusals returned nil, so every value it reads has already been proved to
// exist, to be in vocabulary and to be inside the window.
func decodeEvidence(document any) Evidence {
	doc := document.(map[string]any)
	window, _ := validWindow(doc["window"])
	out := Evidence{Window: window}

	health := doc["health"].(map[string]any)
	out.Health.Enabled = health["enabled"].(bool)
	out.Health.Degraded = health["degraded"].(bool)
	if code, ok := health["last_error_code"].(string); ok {
		out.Health.LastErrorCode = &code
	}
	reader := doc["reader"].(map[string]any)
	out.Reader.Status = reader["status"].(string)

	for _, value := range doc["samples"].([]any) {
		row := value.(map[string]any)
		out.Samples = append(out.Samples, SampleRow{
			Epoch:          mustReal(row["epoch"]),
			CollectorStale: mustInt(row["collector_stale"]),
			APIStatus:      optionalText(row["api_status"]),
			Total:          mustInt(row["total_active_connections"]),
			Reality:        mustInt(row["reality_active_connections"]),
			Hy2:            mustInt(row["hysteria2_active_connections"]),
			Other:          mustInt(row["other_active_connections"]),
		})
	}
	for _, value := range doc["device_states"].([]any) {
		row := value.(map[string]any)
		out.Devices = append(out.Devices, DeviceRow{
			Epoch:   mustReal(row["epoch"]),
			Device:  mustText(row["device"]),
			Inbound: mustText(row["inbound"]),
			Active:  mustInt(row["active_connections"]),
			Reason:  mustText(row["reason"]),
		})
	}
	for _, value := range doc["probe_rows"].([]any) {
		row := value.(map[string]any)
		probe := ProbeRow{Epoch: mustReal(row["epoch"]), Change: mustText(row["egress_change"])}
		for position, slot := range ProbeSlots {
			probe.Status[position] = mustText(row[slot+"_status"])
			probe.Code[position] = mustText(row[slot+"_error_code"])
		}
		out.Probes = append(out.Probes, probe)
	}
	for _, value := range doc["journal_events"].([]any) {
		row := value.(map[string]any)
		out.Journal = append(out.Journal, JournalRow{
			TS:    mustReal(row["ts"]),
			Cls:   mustText(row["cls"]),
			Proto: mustText(row["proto"]),
			Dcls:  mustText(row["dcls"]),
			Port:  mustInt(row["port"]),
			N:     mustInt(row["n"]),
		})
	}
	for _, value := range doc["audit"].([]any) {
		row := value.(map[string]any)
		out.Audit = append(out.Audit, AuditRow{
			Epoch: mustReal(row["epoch"]),
			Kind:  mustText(row["kind"]),
			Code:  mustText(row["code"]),
		})
	}
	return out
}

func mustReal(value any) float64 {
	number, _ := realValue(value)
	return number
}

func mustInt(value any) int64 {
	number, _ := intValue(value)
	return number
}

func mustText(value any) string {
	text, _ := value.(string)
	return text
}

func optionalText(value any) *string {
	if text, ok := value.(string); ok {
		return &text
	}
	return nil
}

// ---------------------------------------------------------------------------
// aggregation
// ---------------------------------------------------------------------------

// journalKey is one journal aggregation key: what the classifier counts together.
type journalKey struct {
	Cls   string
	Proto string
	Dcls  string
	Port  int64
}

type sampleStats struct {
	rows           int
	means          map[string]float64
	stale          int
	collectorStale int
}

type deviceStats struct {
	seen     int
	allQuiet bool
}

type slotStats struct {
	ok       int
	network  int
	unusable int
}

type probeStats struct {
	rows    int
	slots   map[string]*slotStats
	changed int
}

type journalStats struct {
	keys    map[journalKey]int64
	classes map[string]int64
}

type auditView struct {
	gap      bool
	rejected bool
	codes    map[string]struct{}
}

type baselineView struct {
	means      map[string]*float64
	usable     bool
	thresholds map[journalKey]float64
}

type anomalyMarks struct {
	connections map[string]struct{}
	device      map[string]struct{}
	journal     map[journalKey]struct{}
	probe       map[string]struct{}
	process     map[string]struct{}
}

type anomaly struct {
	families map[string]struct{}
	marks    anomalyMarks
	index    int
}

// analyse is THE single analysis path: the verdict plus the sorted indices of the
// buckets that carried the anomaly.
func analyse(evidence Evidence, start float64, buckets int) (Classification, []int) {
	samples := make([]sampleStats, buckets)
	for index, rows := range bucketedSamples(evidence.Samples, start, buckets) {
		samples[index] = sampleStatsOf(rows)
	}
	deviceBuckets := bucketedDevices(evidence.Devices, start, buckets)
	pairsKnown := map[[2]string]struct{}{}
	for _, rows := range deviceBuckets {
		for _, row := range rows {
			pairsKnown[[2]string{row.Device, row.Inbound}] = struct{}{}
		}
	}
	devices := make([]deviceStats, buckets)
	for index, rows := range deviceBuckets {
		devices[index] = deviceStatsOf(rows, pairsKnown)
	}
	probes := make([]probeStats, buckets)
	for index, rows := range bucketedProbes(evidence.Probes, start, buckets) {
		probes[index] = probeStatsOf(rows)
	}
	journal := make([]journalStats, buckets)
	for index, rows := range bucketedJournal(evidence.Journal, start, buckets) {
		journal[index] = journalStatsOf(rows)
	}
	audit := auditViewOf(bucketedAudit(evidence.Audit, start, buckets))

	degraded := evidence.Health.Degraded
	seen, unknown := observations(samples, probes, journal, audit, degraded)
	windowEnd := start + float64(buckets)*BucketSeconds
	probeSeen := len(evidence.Probes) > 0
	journalSeen := len(evidence.Journal) > 0
	// A window of samples that is entirely empty says "this caller handed me
	// nothing", not "the Monitor was down": absence of input is never evidence of
	// a fault, so it must not fabricate a coverage gap.
	windowHasSamples := anyRows(samples)

	noteHealth := func(indices []int) bool {
		if genericTCPHealthy(probes, indices) {
			seen["probe_generic_tcp_healthy"] = struct{}{}
			return true
		}
		return false
	}

	if buckets <= MinBaselineBuckets {
		// Too short to hold a candidate bucket: nothing here is provable, and an
		// unprovable window is never an incident.
		unknown["baseline_evidence_absent"] = struct{}{}
		return seal(StatusIndeterminate, CategoryInsufficient, start, windowEnd,
			buckets, seen, unknown), nil
	}

	reference := baselineOf(samples, journal, buckets)
	if !reference.usable {
		unknown["baseline_evidence_absent"] = struct{}{}
	}
	probeMarks := probeFailures(probes)
	// Whether the JOURNAL can prove a negative is a property of the window -- a gap
	// or an unreadable reader is a gap wherever it is found. Whether the PROBE plane
	// vouches for the outbound path is a property of the minutes being judged, so it
	// is only ever computed per cluster.
	journalState := journalViewState(evidence.Reader.Status, audit)
	journalProvable := journalState == "complete"
	if journalState == "incomplete" {
		unknown["journal_evidence_incomplete"] = struct{}{}
	} else if journalState == "absent" {
		unknown["journal_evidence_absent"] = struct{}{}
	}

	var candidates []*anomaly
	for index := MinBaselineBuckets; index < buckets; index++ {
		item := bucketAnomaly(index, samples, devices, journal, reference,
			probeMarks, windowHasSamples)
		if item != nil {
			item.index = index
			candidates = append(candidates, item)
		}
	}
	if len(candidates) == 0 {
		// "Nothing anomalous" is only a finding when there was something to look
		// at: with no count baseline and no independent plane, the honest answer is
		// that this window cannot answer the question.
		noteHealth(allIndices(buckets))
		if reference.usable && (probeSeen || journalSeen) {
			seen["no_anomaly"] = struct{}{}
			return seal(StatusNoIncident, CategoryNone, start, windowEnd, buckets,
				seen, unknown), nil
		}
		return seal(StatusIndeterminate, CategoryInsufficient, start, windowEnd,
			buckets, seen, unknown), nil
	}

	families := map[string]struct{}{}
	for _, item := range candidates {
		for family := range item.families {
			families[family] = struct{}{}
		}
	}
	corroborated := false
	for family := range families {
		if _, ok := CorroboratingFamilies[family]; ok {
			corroborated = true
		}
	}
	if !corroborated {
		// Exactly the case the spec forbids from becoming an incident: the API view
		// moved and nothing independent agrees with it.
		collect(candidates, seen, unknown)
		noteHealth(allIndices(buckets))
		unknown["count_drop_only"] = struct{}{}
		unknown["no_corroboration"] = struct{}{}
		return seal(StatusNoIncident, CategoryNone, start, windowEnd, buckets,
			seen, unknown), nil
	}

	clusters := clusterIndices(candidates)
	if len(clusters) > 1 {
		// Two episodes with a quiet bucket between them. One verdict cannot
		// describe both, and merging them would attach the second episode's
		// evidence to the first episode's attribution, so the window is refused as
		// a whole instead of folded.
		collect(candidates, seen, unknown)
		noteHealth(allIndices(buckets))
		unknown["multiple_anomaly_clusters"] = struct{}{}
		return seal(StatusIncident, CategoryInsufficient, start, windowEnd, buckets,
			seen, unknown), candidateIndices(candidates)
	}

	indices := clusters[0]
	flags := collect(candidates, seen, unknown)
	genericHealthy := noteHealth(indices)
	apiHealthy := apiViewHealthy(samples, indices)
	negativesProvable := journalProvable || genericHealthy
	return attribute(flags, seen, unknown, start, windowEnd, buckets, probeSeen,
		negativesProvable, genericHealthy, apiHealthy), indices
}

func allIndices(buckets int) []int {
	out := make([]int, buckets)
	for index := range out {
		out[index] = index
	}
	return out
}

func anyRows(stats []sampleStats) bool {
	for _, item := range stats {
		if item.rows > 0 {
			return true
		}
	}
	return false
}

func clusterIndices(candidates []*anomaly) [][]int {
	order := candidateIndices(candidates)
	var runs [][]int
	for _, index := range order {
		if len(runs) > 0 && index == runs[len(runs)-1][len(runs[len(runs)-1])-1]+ClusterAdjacencyBucket {
			runs[len(runs)-1] = append(runs[len(runs)-1], index)
			continue
		}
		runs = append(runs, []int{index})
	}
	return runs
}

func candidateIndices(candidates []*anomaly) []int {
	out := make([]int, 0, len(candidates))
	for _, item := range candidates {
		out = append(out, item.index)
	}
	sort.Ints(out)
	return out
}

// apiViewHealthy is positive proof the API view was ANSWERING, over exactly the
// buckets being judged. An absent or stale row cannot count as health, and health
// measured in the baseline cannot vouch for the incident.
func apiViewHealthy(samples []sampleStats, indices []int) bool {
	if len(indices) == 0 {
		return false
	}
	for _, index := range indices {
		stats := samples[index]
		if stats.rows == 0 || stats.stale > 0 || stats.collectorStale > 0 {
			return false
		}
	}
	return true
}

func bucketedSamples(rows []SampleRow, start float64, buckets int) [][]SampleRow {
	out := make([][]SampleRow, buckets)
	for _, row := range rows {
		index := int(math.Floor((row.Epoch - start) / BucketSeconds))
		if index >= 0 && index < buckets {
			out[index] = append(out[index], row)
		}
	}
	return out
}

func bucketedDevices(rows []DeviceRow, start float64, buckets int) [][]DeviceRow {
	out := make([][]DeviceRow, buckets)
	for _, row := range rows {
		index := int(math.Floor((row.Epoch - start) / BucketSeconds))
		if index >= 0 && index < buckets {
			out[index] = append(out[index], row)
		}
	}
	return out
}

func bucketedProbes(rows []ProbeRow, start float64, buckets int) [][]ProbeRow {
	out := make([][]ProbeRow, buckets)
	for _, row := range rows {
		index := int(math.Floor((row.Epoch - start) / BucketSeconds))
		if index >= 0 && index < buckets {
			out[index] = append(out[index], row)
		}
	}
	return out
}

func bucketedJournal(rows []JournalRow, start float64, buckets int) [][]JournalRow {
	out := make([][]JournalRow, buckets)
	for _, row := range rows {
		index := int(math.Floor((row.TS - start) / BucketSeconds))
		if index >= 0 && index < buckets {
			out[index] = append(out[index], row)
		}
	}
	return out
}

func bucketedAudit(rows []AuditRow, start float64, buckets int) [][]AuditRow {
	out := make([][]AuditRow, buckets)
	for _, row := range rows {
		index := int(math.Floor((row.Epoch - start) / BucketSeconds))
		if index >= 0 && index < buckets {
			out[index] = append(out[index], row)
		}
	}
	return out
}

func sampleStatsOf(rows []SampleRow) sampleStats {
	values := map[string][]float64{}
	for _, row := range rows {
		values["total_active_connections"] = append(values["total_active_connections"], float64(row.Total))
		values["reality_active_connections"] = append(values["reality_active_connections"], float64(row.Reality))
		values["hysteria2_active_connections"] = append(values["hysteria2_active_connections"], float64(row.Hy2))
		values["other_active_connections"] = append(values["other_active_connections"], float64(row.Other))
	}
	out := sampleStats{rows: len(rows), means: map[string]float64{}}
	for _, name := range SampleCountFields {
		out.means[name] = meanOf(values[name])
	}
	for _, row := range rows {
		if row.APIStatus != nil && *row.APIStatus == "STALE" {
			out.stale++
		}
		if row.CollectorStale != 0 {
			out.collectorStale++
		}
	}
	return out
}

// deviceStatsOf aggregates device_protocol_states the way the table is actually
// keyed: (device, inbound, epoch).
//
// One device holds a row PER INBOUND, so vmix-01/vless-in=0 and vmix-01/hy2-in=3 are
// two facts about one machine and neither overwrites the other. Within a bucket the
// latest row per pair wins, and a tie on epoch is broken toward the LARGER count:
// two rows that disagree about the same instant cannot support the negative claim
// "this pair is empty", and the answer must not depend on which row happened to be
// read last.
//
// The table is a change/heartbeat log, not a snapshot, so a pair with no row in this
// bucket did not report zero -- it did not report. Quiet therefore requires every
// pair the WINDOW saw to have answered, with zero, in this bucket.
func deviceStatsOf(rows []DeviceRow, pairsKnown map[[2]string]struct{}) deviceStats {
	latest := map[[2]string]DeviceRow{}
	for _, row := range rows {
		pair := [2]string{row.Device, row.Inbound}
		current, ok := latest[pair]
		if !ok || row.Epoch > current.Epoch ||
			(row.Epoch == current.Epoch && row.Active > current.Active) {
			latest[pair] = row
		}
	}
	quiet := 0
	for _, row := range latest {
		if row.Active == 0 {
			quiet++
		}
	}
	seen := len(latest)
	allQuiet := seen >= AllDevicesQuietMin && seen == len(pairsKnown) && quiet == seen
	return deviceStats{seen: seen, allQuiet: allQuiet}
}

func probeStatsOf(rows []ProbeRow) probeStats {
	out := probeStats{rows: len(rows), slots: map[string]*slotStats{}}
	for _, slot := range ProbeSlots {
		out.slots[slot] = &slotStats{}
	}
	for _, row := range rows {
		for position, slot := range ProbeSlots {
			stats := out.slots[slot]
			if row.Status[position] == "ok" {
				stats.ok++
				continue
			}
			if containsText(ProbeNetworkCodes, row.Code[position]) {
				stats.network++
				continue
			}
			stats.unusable++
		}
		if row.Change == "changed" {
			out.changed++
		}
	}
	return out
}

func journalStatsOf(rows []JournalRow) journalStats {
	out := journalStats{keys: map[journalKey]int64{}, classes: map[string]int64{}}
	for _, row := range rows {
		key := journalKey{Cls: row.Cls, Proto: row.Proto, Dcls: row.Dcls, Port: row.Port}
		out.keys[key] += row.N
		out.classes[row.Cls] += row.N
	}
	return out
}

func auditViewOf(buckets [][]AuditRow) auditView {
	out := auditView{codes: map[string]struct{}{}}
	for _, rows := range buckets {
		for _, row := range rows {
			out.codes[row.Code] = struct{}{}
			if row.Kind == "gap" {
				out.gap = true
			} else {
				out.rejected = true
			}
		}
	}
	return out
}

// baselineOf computes reference means for the connection classes and a per-key burst
// threshold for every journal key that appears anywhere in the window.
func baselineOf(samples []sampleStats, journal []journalStats, buckets int) baselineView {
	usable := 0
	for index := 0; index < MinBaselineBuckets; index++ {
		if samples[index].rows >= MinSamplesPerBucket {
			usable++
		}
	}
	out := baselineView{means: map[string]*float64{}, thresholds: map[journalKey]float64{}}
	for _, name := range SampleCountFields {
		var values []float64
		for index := 0; index < MinBaselineBuckets; index++ {
			if samples[index].rows >= MinSamplesPerBucket {
				values = append(values, samples[index].means[name])
			}
		}
		if len(values) > 0 {
			value := meanOf(values)
			out.means[name] = &value
		}
	}
	keys := map[journalKey]struct{}{}
	for index := 0; index < buckets; index++ {
		for key := range journal[index].keys {
			keys[key] = struct{}{}
		}
	}
	for key := range keys {
		history := make([]float64, 0, MinBaselineBuckets)
		for index := 0; index < MinBaselineBuckets; index++ {
			history = append(history, float64(journal[index].keys[key]))
		}
		threshold := JournalBurstMultiplier * medianOf(history)
		if float64(JournalBurstMinCount) > threshold {
			threshold = float64(JournalBurstMinCount)
		}
		out.thresholds[key] = threshold
	}
	out.usable = usable >= MinBaselineBuckets
	return out
}

// probeFailures marks, per slot and per bucket, the runs where a slot FAILED FOR THE
// NETWORK in at least PROBE_FAIL_MIN_BUCKETS consecutive buckets. A single failed
// cycle is a blip.
//
// Unusable slots are deliberately NOT marked here: an unavailable or unparseable
// endpoint answer is the absence of a witness, not a fault, so it can only ever
// weaken a claim.
func probeFailures(probes []probeStats) map[string][]bool {
	buckets := len(probes)
	marks := map[string][]bool{}
	for _, slot := range ProbeSlots {
		marks[slot] = make([]bool, buckets)
	}
	for _, slot := range ProbeSlots {
		var run []int
		for index := 0; index < buckets; index++ {
			stats := probes[index].slots[slot]
			if stats.network > 0 && stats.ok == 0 {
				run = append(run, index)
				continue
			}
			if len(run) >= ProbeFailMinBuckets {
				for _, mark := range run {
					marks[slot][mark] = true
				}
			}
			run = nil
		}
		if len(run) >= ProbeFailMinBuckets {
			for _, mark := range run {
				marks[slot][mark] = true
			}
		}
	}
	return marks
}

// genericTCPHealthy is positive proof the VPS reaches the internet over generic TCP,
// counted ONLY over indices.
//
// Health measured in the quiet baseline is deliberately not admitted: "it worked
// before" cannot vouch for the minutes that are already hurting, and only
// contemporaneous health is a witness that the outbound path was fine WHILE the
// clients were dropping.
func genericTCPHealthy(probes []probeStats, indices []int) bool {
	healthy := 0
	for _, index := range indices {
		stats := probes[index]
		all := true
		for _, slot := range GenericProbeSlots {
			slotStats := stats.slots[slot]
			if slotStats.ok == 0 || slotStats.network > 0 || slotStats.unusable > 0 {
				all = false
				break
			}
		}
		if all {
			healthy++
		}
	}
	return healthy >= ProbeHealthMinBuckets
}

// journalViewState is "complete" only when the reader is fresh AND nothing was lost
// or refused inside the window. A gap means the journal cannot prove a negative; a
// reader that never ran means there is no journal view at all. "I could not look" is
// never treated as "I looked and found nothing".
func journalViewState(readerStatus string, audit auditView) string {
	if audit.gap || audit.rejected {
		return "incomplete"
	}
	switch readerStatus {
	case "fresh":
		return "complete"
	case "stale", "invalid", "unreadable":
		return "incomplete"
	}
	return "absent"
}

func newMarks() anomalyMarks {
	return anomalyMarks{
		connections: map[string]struct{}{}, device: map[string]struct{}{},
		journal: map[journalKey]struct{}{}, probe: map[string]struct{}{},
		process: map[string]struct{}{},
	}
}

func bucketAnomaly(index int, samples []sampleStats, devices []deviceStats,
	journal []journalStats, reference baselineView, probeMarks map[string][]bool,
	windowHasSamples bool) *anomaly {
	marks := newMarks()
	stats := samples[index]
	if windowHasSamples && stats.rows < MinSamplesPerBucket {
		marks.process["sample_coverage_gap"] = struct{}{}
	}
	floor := 1
	if half := int(float64(stats.rows) * APIStaleBucketFraction); half > floor {
		floor = half
	}
	if stats.rows > 0 && stats.stale >= floor {
		marks.process["api_stale"] = struct{}{}
	}
	if stats.rows > 0 && stats.collectorStale >= floor {
		marks.process["collector_stale"] = struct{}{}
	}

	if reference.usable && stats.rows >= MinSamplesPerBucket {
		// A bucket with too few samples proves only that the Monitor was not
		// publishing (a process signal), never that clients dropped.
		for _, name := range SampleCountFields {
			base := reference.means[name]
			if base == nil {
				continue
			}
			value := stats.means[name]
			if *base >= CountDropMinBaseline &&
				*base-value >= CountDropMinAbsolute &&
				value <= *base*(1.0-CountDropRatio) {
				marks.connections[name] = struct{}{}
			}
		}
	}
	if devices[index].allQuiet {
		marks.device["all_devices_quiet"] = struct{}{}
	}

	for key, count := range journal[index].keys {
		threshold, ok := reference.thresholds[key]
		if ok && float64(count) >= threshold {
			marks.journal[key] = struct{}{}
		}
	}

	for _, slot := range ProbeSlots {
		if probeMarks[slot][index] {
			marks.probe[slot] = struct{}{}
		}
	}

	families := map[string]struct{}{}
	if len(marks.process) > 0 {
		families["process"] = struct{}{}
	}
	if len(marks.connections) > 0 || len(marks.device) > 0 {
		families["connections"] = struct{}{}
	}
	if len(marks.journal) > 0 {
		families["journal"] = struct{}{}
	}
	if len(marks.probe) > 0 {
		families["probe"] = struct{}{}
	}
	if len(families) == 0 {
		return nil
	}
	return &anomaly{families: families, marks: marks}
}

// observations is what the window shows even when nothing is anomalous, so a quiet
// verdict still carries its own evidence and its own unknowns.
func observations(samples []sampleStats, probes []probeStats, journal []journalStats,
	audit auditView, degraded bool) (map[string]struct{}, map[string]struct{}) {
	seen := map[string]struct{}{}
	unknown := map[string]struct{}{}
	classes := map[string]struct{}{}
	for _, stats := range journal {
		for class := range stats.classes {
			classes[class] = struct{}{}
		}
	}
	for class := range classes {
		seen["journal_cls_"+class] = struct{}{}
	}
	for code := range audit.codes {
		seen["journal_audit_"+code] = struct{}{}
	}
	if audit.gap {
		seen["journal_continuity_gap"] = struct{}{}
	}
	if audit.rejected {
		seen["journal_rejected_batch"] = struct{}{}
	}
	for _, stats := range samples {
		if stats.rows > 0 && stats.stale > 0 {
			seen["api_stale"] = struct{}{}
			break
		}
	}
	for _, stats := range probes {
		if stats.changed > 0 {
			seen["egress_ip_changed"] = struct{}{}
			break
		}
	}
	// Degraded diagnostics is a statement about THIS classifier's own evidence
	// plane, never about the client's incident: it is named so a quiet verdict says
	// which plane was shaky, and it votes for nothing.
	if degraded {
		seen["history_degraded"] = struct{}{}
	}
	unusable := false
	for _, stats := range probes {
		for _, slot := range ProbeSlots {
			if stats.slots[slot].unusable > 0 {
				unusable = true
			}
		}
	}
	if unusable {
		seen["probe_source_unavailable"] = struct{}{}
		unknown["probe_evidence_unusable"] = struct{}{}
	}
	if !anyRows(samples) {
		unknown["baseline_evidence_absent"] = struct{}{}
	}
	probesSeen := false
	for _, stats := range probes {
		if stats.rows > 0 {
			probesSeen = true
		}
	}
	if !probesSeen {
		unknown["probe_evidence_absent"] = struct{}{}
	}
	return seen, unknown
}

// ---------------------------------------------------------------------------
// attribution
// ---------------------------------------------------------------------------

var dropTokens = map[string]string{
	"total_active_connections":     "count_drop_total",
	"reality_active_connections":   "count_drop_reality",
	"hysteria2_active_connections": "count_drop_hysteria2",
	"other_active_connections":     "count_drop_other",
}

type attributionFlags struct {
	reality        bool
	hy2            bool
	genericJournal bool
	genericProbe   bool
	process        bool
	unattributed   bool
	realityImpact  bool
	hy2Impact      bool
	destination    map[[2]string]struct{}
}

// collect records what every candidate bucket actually shows, then folds the marks
// into the attribution facts.
//
// Faults (what is failing) and impacts (whose clients dropped) are kept apart: a
// Reality failure that also emptied the HY2 counter is not a Reality-only incident,
// and only the impact facts can say that.
func collect(candidates []*anomaly, seen, unknown map[string]struct{}) attributionFlags {
	flags := attributionFlags{destination: map[[2]string]struct{}{}}
	for _, item := range candidates {
		marks := item.marks
		pairs := map[[2]string]struct{}{}
		for name := range marks.connections {
			seen[dropTokens[name]] = struct{}{}
			// Impact is read from a transport's OWN counter. The total is the sum of
			// the parts, so a Reality-only collapse necessarily drops it too --
			// treating count_drop_total as HY2 impact would turn one path's outage
			// into proof that the other path also lost clients.
			if name == "reality_active_connections" {
				flags.realityImpact = true
			}
			if name == "hysteria2_active_connections" {
				flags.hy2Impact = true
			}
		}
		if len(marks.device) > 0 {
			// Every (device, inbound) pair this window knows about answered zero in
			// this bucket. That is context, not impact: the pair set is only what
			// this window happened to see, the table is change/heartbeat sparse, and
			// a device's other inbound can hold the clients.
			seen["all_devices_quiet"] = struct{}{}
			unknown["device_states_are_change_only"] = struct{}{}
		}
		for token := range marks.process {
			seen[token] = struct{}{}
			flags.process = true
		}
		for slot := range marks.probe {
			seen["probe_failed_"+slot] = struct{}{}
			if containsText(GenericProbeSlots, slot) {
				flags.genericProbe = true
			}
		}
		for key := range marks.journal {
			switch {
			case key.Proto == "Reality":
				flags.reality = true
				seen["journal_burst_reality"] = struct{}{}
			case key.Proto == "Hysteria2":
				flags.hy2 = true
				seen["journal_burst_hysteria2"] = struct{}{}
			case key.Proto == "OTHER" && containsText(GenericTCPDcls, key.Dcls):
				flags.genericJournal = true
				seen["journal_burst_other_generic"] = struct{}{}
			case key.Proto == "OTHER" && key.Dcls != "NONE":
				pairs[[2]string{key.Dcls, strconv.FormatInt(key.Port, 10)}] = struct{}{}
				seen["journal_burst_destination"] = struct{}{}
			default:
				flags.unattributed = true
				seen["journal_burst_unattributed"] = struct{}{}
			}
		}
		for pair := range pairs {
			flags.destination[pair] = struct{}{}
		}
	}
	return flags
}

func setOf(tokens []string) map[string]struct{} {
	out := make(map[string]struct{}, len(tokens))
	for _, token := range tokens {
		out[token] = struct{}{}
	}
	return out
}

func attribute(flags attributionFlags, seen, unknown map[string]struct{},
	start, windowEnd float64, buckets int, probeSeen, negativesProvable,
	genericHealthy, apiHealthy bool) Classification {
	sharedImpact := flags.realityImpact && flags.hy2Impact
	network := flags.reality || flags.hy2 || flags.genericJournal ||
		flags.genericProbe || len(flags.destination) > 0 || sharedImpact

	if flags.process && network {
		// Two independent planes each show a real fault. Naming either one as THE
		// cause would be a claim the evidence does not support.
		unknown["process_and_network_evidence_conflict"] = struct{}{}
		return seal(StatusIncident, CategoryInsufficient, start, windowEnd, buckets,
			seen, unknown)
	}
	if flags.process {
		return seal(StatusIncident, CategoryVPSProcess, start, windowEnd, buckets,
			seen, unknown)
	}
	if len(flags.destination) > 0 {
		// v3 stores a destination as a CLASS and a port, never an identity, so this
		// evidence is named and then set aside: it can widen a verdict to
		// vps_outbound below, it cannot narrow one to a target.
		unknown["no_target_specific_proof"] = struct{}{}
		if len(flags.destination) > 1 {
			unknown["multiple_destinations"] = struct{}{}
		}
		if !(flags.reality || flags.hy2 || flags.genericJournal ||
			flags.genericProbe || sharedImpact) {
			return seal(StatusIncident, CategoryInsufficient, start, windowEnd,
				buckets, seen, unknown)
		}
	}
	if flags.genericJournal || flags.genericProbe {
		// Generic TCP reachability, or generic HTTPS/OTHER-protocol journal errors,
		// is BROADER than any one transport: it upgrades a path-specific candidate
		// to vps_outbound.
		if flags.genericProbe && !flags.genericJournal {
			// dns and https both aim at the Cloudflare leaf and egress at ipify, so
			// all three failing together is ALSO what a single endpoint outage looks
			// like. It names vps_outbound only when a plane OUTSIDE the probe
			// scheduler agrees in the same buckets: a path-specific journal error,
			// or impact on a transport's own client counts. A changed egress IP is
			// not that second plane -- it is the same scheduler's own row, and
			// `changed` means ipify ANSWERED.
			if !(flags.reality || flags.hy2 || flags.realityImpact || flags.hy2Impact) {
				unknown["probe_endpoint_confounded"] = struct{}{}
				return seal(StatusIncident, CategoryInsufficient, start, windowEnd,
					buckets, seen, unknown)
			}
		}
		return seal(StatusIncident, CategoryVPSOutbound, start, windowEnd, buckets,
			seen, unknown)
	}
	if sharedImpact || (flags.reality && flags.hy2) {
		// Both transports hurt at once, so no single transport explains it. Naming
		// the shared path needs IMPACT on both paths in these same buckets and
		// POSITIVE contemporaneous proof that the VPS's own outbound probes and API
		// view were healthy while it was happening; baseline health is not admitted
		// as that proof.
		if !sharedImpact {
			unknown["attribution_ambiguous"] = struct{}{}
			return seal(StatusIncident, CategoryInsufficient, start, windowEnd,
				buckets, seen, unknown)
		}
		if !(genericHealthy && apiHealthy) {
			unknown["contemporaneous_negatives_unproven"] = struct{}{}
			return seal(StatusIncident, CategoryInsufficient, start, windowEnd,
				buckets, seen, unknown)
		}
		return guarded(CategoryCommonInbound, flags.unattributed, seen, unknown,
			start, windowEnd, buckets, negativesProvable, probeSeen)
	}
	if flags.reality && !flags.hy2 {
		return guarded(CategoryRealityTCP, flags.unattributed, seen, unknown, start,
			windowEnd, buckets, negativesProvable, probeSeen)
	}
	if flags.hy2 && !flags.reality {
		return guarded(CategoryHy2UDP, flags.unattributed, seen, unknown, start,
			windowEnd, buckets, negativesProvable, probeSeen)
	}
	unknown["attribution_ambiguous"] = struct{}{}
	return seal(StatusIncident, CategoryInsufficient, start, windowEnd, buckets,
		seen, unknown)
}

// guarded emits a path attribution only when the negatives it relies on are
// provable; otherwise it fails closed with the reason named. Journal errors nothing
// can place are named even on the emitting path, so a positive attribution never
// reads as complete understanding.
func guarded(category string, unattributed bool, seen, unknown map[string]struct{},
	start, windowEnd float64, buckets int, negativesProvable, probeSeen bool) Classification {
	if unattributed {
		unknown["unattributed_evidence_present"] = struct{}{}
	}
	if !negativesProvable {
		unknown["transport_negatives_unproven"] = struct{}{}
		return seal(StatusIncident, CategoryInsufficient, start, windowEnd, buckets,
			seen, unknown)
	}
	if !probeSeen {
		unknown["probe_evidence_absent"] = struct{}{}
	}
	return seal(StatusIncident, category, start, windowEnd, buckets, seen, unknown)
}

// seal is the closure wall: nothing outside a reviewed vocabulary can leave, and the
// status/category pairing is enforced. A violation degrades to the conservative
// indeterminate result instead of emitting an unclosed object the next layer would
// have to trust.
func seal(status, category string, windowStart, windowEnd float64, buckets int,
	evidence, unknowns map[string]struct{}) Classification {
	_, knownStatus := Statuses[status]
	_, emittable := EmittableCategories[category]
	pairingValid := (status == StatusNoIncident && category == CategoryNone) ||
		((status == StatusIncident || status == StatusIndeterminate) && emittable)
	if !knownStatus || !pairingValid {
		return unclosable(windowStart, windowEnd, buckets)
	}
	for token := range evidence {
		if _, ok := evidenceSet[token]; !ok {
			return unclosable(windowStart, windowEnd, buckets)
		}
	}
	for token := range unknowns {
		if _, ok := unknownSet[token]; !ok {
			return unclosable(windowStart, windowEnd, buckets)
		}
	}
	if status == StatusIncident {
		// The standing unknown of EVERY incident: the evidence says WHERE it hurts,
		// never WHY.
		unknowns["root_cause_not_established"] = struct{}{}
	}
	return Classification{
		Version:     ClassifierVersion,
		Status:      status,
		Category:    category,
		WindowStart: windowStart,
		WindowEnd:   windowEnd,
		Buckets:     buckets,
		Evidence:    sortedSet(evidence),
		Unknowns:    sortedSet(unknowns),
	}
}

func unclosable(windowStart, windowEnd float64, buckets int) Classification {
	return Classification{
		Version: ClassifierVersion, Status: StatusIndeterminate,
		Category: CategoryInsufficient, WindowStart: windowStart,
		WindowEnd: windowEnd, Buckets: buckets, Evidence: []string{},
		Unknowns: []string{"attribution_ambiguous"},
	}
}

func sortedSet(set map[string]struct{}) []string {
	out := make([]string, 0, len(set))
	for token := range set {
		out = append(out, token)
	}
	sort.Strings(out)
	return out
}

func meanOf(values []float64) float64 {
	if len(values) == 0 {
		return 0
	}
	total := 0.0
	for _, value := range values {
		total += value
	}
	return total / float64(len(values))
}

func medianOf(values []float64) float64 {
	if len(values) == 0 {
		return 0
	}
	ordered := append([]float64(nil), values...)
	sort.Float64s(ordered)
	mid := len(ordered) / 2
	if len(ordered)%2 == 1 {
		return ordered[mid]
	}
	return (ordered[mid-1] + ordered[mid]) / 2.0
}
