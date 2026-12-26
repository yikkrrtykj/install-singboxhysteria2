package incidentpresenter

import (
	"errors"
	"sort"
)

// This file is the P6C presentation boundary: it turns the remote plane's current
// status and retained samples into the closed GET
// /api/v1/incidents/<incident_id>/remote-probes document, with no HTTP and no
// import of the monitor service.
//
// The split of responsibility is the oracle's:
//
//   - the PLANE owns the registry and the store (retention, admission, the
//     lifecycle fence). This package never opens a file, a database or a socket;
//   - THIS package owns the presentation rules: which window is readable
//     (incident window intersected with the retention horizon and the capture
//     time), how many rows may be presented, which fields may leave the store,
//     and which degradation token describes a failure.
//
// Current status and historical samples are deliberately separate: current
// status is an operator assertion about NOW, never a claim about the incident
// window. A silent device is unavailable evidence, never proof of path failure,
// and a retired mapping gets no reconstructed label.

// Version and bounds. The row limit is 255 because the existing store read cap is
// 256: one extra row can be requested, so a 256th row is an actual truncation
// witness rather than an off-by-one guess.
const (
	RemoteProbesVersion = 1
	RemoteRowLimit      = 255
	// RemoteReadLimit is the one extra row requested to WITNESS truncation. The
	// store cap permits exactly this many.
	RemoteReadLimit = RemoteRowLimit + 1
	// MaxAgeSeconds is the remote evidence horizon (seven days), the same number
	// the store prunes by. It is restated here because the response reports the
	// cutoff it is derived from.
	MaxAgeSeconds = 7 * 86400.0
)

// Closed current-status vocabulary of the remote plane.
const (
	RemoteStatusNotConfigured = "not_configured"
	RemoteStatusDegraded      = "degraded"
)

// Closed remote-only degradation subcodes. They cross the wire; anything else is
// a caller defect and is not invented here.
const (
	SubcodeRemoteStoreUnavailable = "remote_store_unavailable"
	SubcodeRemoteConfigInvalid    = "remote_config_invalid"
)

// Sentinel errors the plane contract exposes.
var (
	// ErrInvalidWindow refuses a caller-supplied incident window: every bound
	// must be a finite, non-negative number and end must not precede start. The
	// oracle raises ValueError for exactly this shape.
	ErrInvalidWindow = errors.New("incidentpresenter: invalid incident window")
	// ErrRegistry marks a registry/config failure. Errors from Live and
	// ReadSamples are classified with errors.Is; a registry failure degrades the
	// response to remote_config_invalid and never leaks the error text.
	ErrRegistry = errors.New("incidentpresenter: remote probe registry unavailable")
	// ErrStore marks a retained-store failure (including a malformed retained
	// sample discovered at presentation). Any other error is treated as a store
	// failure too: the response has to stay closed, and "unexpected" is not an
	// alibi for leaking text.
	ErrStore = errors.New("incidentpresenter: remote probe store unavailable")
)

// RemoteProbeStatus is one current per-probe status row. Every optional field is a
// pointer because the oracle distinguishes null from a zero value: a probe with no
// retained sample has last_sample_epoch null, and a probe without a live mapping
// has null labels -- none of those is 0 or "".
type RemoteProbeStatus struct {
	Status          string
	Subcode         *string
	LastSampleEpoch *float64
	SiteLabel       *string
	PathLabel       *string
}

// RemoteStoreStatus is the store's self-reported retention state. A nil
// RemoteStatus.Store means the store could not report at all -- the retention
// fields stay null/default rather than being zero-filled.
type RemoteStoreStatus struct {
	RetainedSinceEpoch *float64
	BudgetPruned       bool
}

// RemoteStatus is the plane's CURRENT status document, reduced to the fields the
// incident response consumes. Degradation is reported in the status (as the
// oracle's plane.status() does), not as an error.
type RemoteStatus struct {
	Status  string
	Subcode *string
	Probes  map[string]RemoteProbeStatus
	Store   *RemoteStoreStatus
}

// RemoteSampleEntry is one retained evidence row as the store hands it over.
//
// SampleJSON is the retained canonical body, exactly as stored. It is passed as
// bytes rather than a decoded map on purpose: the presentation layer decodes it
// and re-applies the closed admission schema (as the oracle does), so malformed
// or extended nested data cannot leak through a pass-through projection. An
// adapter over a store that hands back an already-decoded document may
// re-encode it with encoding/json; json.Number values re-emit their original
// integer/float spelling, which is what the admission gate distinguishes.
//
// MappingRetired reports that the probe's operator mapping is no longer live. Its
// labels must then be null: a current registry never reconstructs an old one.
type RemoteSampleEntry struct {
	SampleJSON     []byte
	MappingRetired bool
	SiteLabel      *string
	PathLabel      *string
}

// RemotePlane is the retained remote-probe evidence plane (registry + store) the
// incident presentation reads. It is deliberately an interface: this package does
// not import the monitor service, an HTTP server or a database driver.
//
// Implementations own all I/O and all security boundaries. The method set is the
// oracle's call surface (one lifecycle fence, one status read, one bounded sample
// read) and nothing wider.
type RemotePlane interface {
	// Live acquires the registry lifecycle fence: it reloads the published
	// registry and keeps the current labels coherent through the evidence read.
	// release must be called exactly once when non-nil; a plane with no
	// config-backed registry returns a no-op release and nil error. A returned
	// error means the registry is unusable for the whole read and degrades the
	// response to remote_config_invalid.
	Live() (release func(), err error)
	// Status reports the CURRENT plane status. It must not fail into the caller:
	// a store that cannot answer is reported as a degraded status with the closed
	// subcode, which is what the oracle's plane does.
	Status() RemoteStatus
	// ReadSamples returns at most limit retained samples whose sample epoch lies
	// inside [startEpoch, endEpoch], in the store's stable oldest-first order. The
	// implementation enforces store retention before reading. The presenter asks
	// for RemoteReadLimit (256) rows -- the store's own read ceiling -- so one row
	// past the presented limit can witness truncation. A failure to read returns an
	// error wrapping ErrStore, or ErrRegistry for a registry failure.
	ReadSamples(startEpoch, endEpoch float64, limit int) ([]RemoteSampleEntry, error)
}

// RemoteWindow is the ORIGINAL incident analysis window, presented as the bounds
// the server used -- not a window a caller chose.
type RemoteWindow struct {
	StartEpoch float64 `json:"start_epoch"`
	EndEpoch   float64 `json:"end_epoch"`
}

// RemoteRetention is the evidence horizon context. retained_since_epoch is the
// store's global earliest retained time (null when it cannot say), and
// budget_pruned says the store has already dropped evidence for capacity.
type RemoteRetention struct {
	MaxAgeSeconds        float64  `json:"max_age_seconds"`
	RetentionCutoffEpoch float64  `json:"retention_cutoff_epoch"`
	RetainedSinceEpoch   *float64 `json:"retained_since_epoch"`
	BudgetPruned         bool     `json:"budget_pruned"`
}

// RemoteProbe is one CURRENT per-probe status entry.
type RemoteProbe struct {
	ProbeID         string   `json:"probe_id"`
	Status          string   `json:"status"`
	Subcode         *string  `json:"subcode"`
	LastSampleEpoch *float64 `json:"last_sample_epoch"`
	SiteLabel       *string  `json:"site_label"`
	PathLabel       *string  `json:"path_label"`
}

// RemoteCurrentStatus is CURRENT reporting status, deliberately separate from the
// historical rows.
type RemoteCurrentStatus struct {
	ObservedEpoch float64       `json:"observed_epoch"`
	Status        string        `json:"status"`
	Subcode       *string       `json:"subcode"`
	Probes        []RemoteProbe `json:"probes"`
}

// RemoteProbesResponse is the closed response document. Rows are the oracle's row
// dicts: exactly the accepted sample's closed slots plus mapping_retired and the
// current labels. They are maps because the retained slot values are re-emitted
// verbatim (ints stay ints) after having passed the admission gate; the projection
// is built key by key, never by pass-through.
type RemoteProbesResponse struct {
	V             int                 `json:"v"`
	IncidentID    int64               `json:"incident_id"`
	Window        RemoteWindow        `json:"window"`
	Retention     RemoteRetention     `json:"retention"`
	CurrentStatus RemoteCurrentStatus `json:"current_status"`
	Rows          []map[string]any    `json:"rows"`
	Truncated     bool                `json:"truncated"`
	Limit         int                 `json:"limit"`
}

// IncidentRemote builds the closed, bounded response for the SERVER's stored
// analysis window.
//
// HTTP callers cannot supply bounds, limits or probe filters: startEpoch/endEpoch
// are the incident row's own analysis_start_epoch/last_classified_end_epoch, and
// now is the caller's wall clock. Both bounds and now are re-validated here on
// shape (the oracle refuses to trust a caller even when it derived the values).
//
// A nil plane is the oracle's `plane is None`: the response is the closed
// not_configured document with no rows. A plane failure is reported INSIDE the
// response as remote-only degradation; only a malformed window is returned as an
// error, because there is no honest document for it.
func IncidentRemote(plane RemotePlane, incidentID int64, startEpoch, endEpoch, now float64) (RemoteProbesResponse, error) {
	if !finiteNumber(startEpoch) || !finiteNumber(endEpoch) || !finiteNumber(now) ||
		startEpoch < 0 || endEpoch < 0 || now < 0 || endEpoch < startEpoch {
		return RemoteProbesResponse{}, ErrInvalidWindow
	}
	response := newRemoteProbesResponse(incidentID, startEpoch, endEpoch, now)
	if plane == nil {
		return response, nil
	}

	release, err := plane.Live()
	if err != nil {
		degradeRemote(&response, SubcodeRemoteConfigInvalid)
		return response, nil
	}
	if release != nil {
		defer release()
	}

	status := plane.Status()
	response.CurrentStatus.Status = status.Status
	response.CurrentStatus.Subcode = status.Subcode
	response.CurrentStatus.Probes = projectProbes(status.Probes)
	if status.Store != nil {
		response.Retention.RetainedSinceEpoch = status.Store.RetainedSinceEpoch
		response.Retention.BudgetPruned = status.Store.BudgetPruned
	}
	// A degraded plane answers now: a status that cannot locate the store or the
	// config must not be followed by a read that pretends it can.
	if status.Subcode != nil && (*status.Subcode == SubcodeRemoteStoreUnavailable ||
		*status.Subcode == SubcodeRemoteConfigInvalid) {
		return response, nil
	}

	// Retention is enforced by the store before its own read; intersecting the
	// window here is the presentation's own bound: an incident may be longer than
	// the evidence horizon, and no read may start before the horizon or end after
	// the capture time.
	readStart, readEnd := readableWindow(response, now)
	if readStart > readEnd {
		return response, nil
	}
	entries, err := plane.ReadSamples(readStart, readEnd, RemoteReadLimit)
	if err != nil {
		if errors.Is(err, ErrRegistry) {
			degradeRemote(&response, SubcodeRemoteConfigInvalid)
		} else {
			degradeRemote(&response, SubcodeRemoteStoreUnavailable)
		}
		return response, nil
	}

	response.Truncated = len(entries) > RemoteRowLimit
	rows := make([]map[string]any, 0, min(len(entries), RemoteRowLimit))
	for _, entry := range entries {
		if len(rows) == RemoteRowLimit {
			break
		}
		row, ok := presentSample(entry)
		if !ok {
			// A malformed retained sample is never partially presented: the whole
			// history read closes as a store failure, exactly like the oracle
			// raising RemoteStoreError mid-loop. The truncation flag, already decided
			// from the returned count, is kept.
			degradeRemote(&response, SubcodeRemoteStoreUnavailable)
			return response, nil
		}
		rows = append(rows, row)
	}
	response.Rows = rows
	return response, nil
}

// newRemoteProbesResponse is the closed initial document: everything unknown is
// explicitly null/default, never zero-filled.
func newRemoteProbesResponse(incidentID int64, startEpoch, endEpoch, now float64) RemoteProbesResponse {
	cutoff := now - MaxAgeSeconds
	if cutoff < 0 {
		cutoff = 0
	}
	return RemoteProbesResponse{
		V:          RemoteProbesVersion,
		IncidentID: incidentID,
		Window:     RemoteWindow{StartEpoch: startEpoch, EndEpoch: endEpoch},
		Retention: RemoteRetention{
			MaxAgeSeconds:        MaxAgeSeconds,
			RetentionCutoffEpoch: cutoff,
		},
		CurrentStatus: RemoteCurrentStatus{
			ObservedEpoch: now,
			Status:        RemoteStatusNotConfigured,
			Probes:        make([]RemoteProbe, 0),
		},
		Rows:  make([]map[string]any, 0),
		Limit: RemoteRowLimit,
	}
}

// readableWindow intersects the incident window with the retention horizon and
// the capture time. It returns start > end when nothing is readable.
func readableWindow(response RemoteProbesResponse, now float64) (float64, float64) {
	start := response.Window.StartEpoch
	if cutoff := response.Retention.RetentionCutoffEpoch; cutoff > start {
		start = cutoff
	}
	end := response.Window.EndEpoch
	if now < end {
		end = now
	}
	return start, end
}

// degradeRemote applies the closed remote-only degradation: current status
// degraded with the closed subcode, probes empty, rows empty. Retention and the
// truncation witness are left as they were, because they are facts already
// established by the read.
func degradeRemote(response *RemoteProbesResponse, subcode string) {
	code := subcode
	response.CurrentStatus.Status = RemoteStatusDegraded
	response.CurrentStatus.Subcode = &code
	response.CurrentStatus.Probes = make([]RemoteProbe, 0)
	response.Rows = make([]map[string]any, 0)
}

// projectProbes renders the current probe map as the oracle's sorted list. Sorting
// by probe id is observable on the wire, and the map iteration order is not.
func projectProbes(probes map[string]RemoteProbeStatus) []RemoteProbe {
	out := make([]RemoteProbe, 0, len(probes))
	ids := make([]string, 0, len(probes))
	for probeID := range probes {
		ids = append(ids, probeID)
	}
	sort.Strings(ids)
	for _, probeID := range ids {
		row := probes[probeID]
		out = append(out, RemoteProbe{
			ProbeID:         probeID,
			Status:          row.Status,
			Subcode:         row.Subcode,
			LastSampleEpoch: row.LastSampleEpoch,
			SiteLabel:       row.SiteLabel,
			PathLabel:       row.PathLabel,
		})
	}
	return out
}

// optionalString renders a nullable label as its JSON value: the string, or null.
func optionalString(value *string) any {
	if value == nil {
		return nil
	}
	return *value
}
