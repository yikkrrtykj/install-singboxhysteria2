package resource

// Summary is the closed window projection: what the evidence plane can say about a
// span of time, and what it cannot.
//
// Availability is three-valued on purpose. `no_records` (nothing was ever written),
// `partial` (something was, but the window is not fully covered) and `available`
// (the window is covered end to end with no gap) are different answers, and a
// caller that collapsed them would report "the machine was idle" when the truth is
// "nobody was looking".
type Summary struct {
	V            int                      `json:"v"`
	Window       WindowJSON               `json:"window"`
	Availability string                   `json:"availability"`
	SampleCount  int                      `json:"sample_count"`
	FirstSample  *float64                 `json:"first_sample_epoch"`
	LastSample   *float64                 `json:"last_sample_epoch"`
	Cadence      float64                  `json:"cadence_seconds"`
	Gaps         int                      `json:"gaps"`
	Truncated    bool                     `json:"truncated"`
	Cutoff       float64                  `json:"retention_cutoff_epoch"`
	Service      ServiceStats             `json:"service"`
	Resources    map[string]ResourceStats `json:"resources"`
}

// WindowJSON is the echoed window.
type WindowJSON struct {
	Start float64 `json:"start_epoch"`
	End   float64 `json:"end_epoch"`
}

// ServiceStats is what the samples say about sing-box.service.
//
// The counters are deliberately asymmetric: restarts that only ever increase are
// increments, a DECREASE is a counter reset (a new unit incarnation, not a negative
// number of restarts), and a transition that cannot be compared is neither. Counting
// an incomparable pair as zero would understate a restart storm; counting it as an
// increment would invent one.
type ServiceStats struct {
	Observations              int `json:"observations"`
	NotRunningSamples         int `json:"not_running_samples"`
	AutomaticRestartIncrement int `json:"automatic_restart_increments"`
	ProcessChangesObserved    int `json:"process_changes_observed"`
	CounterResets             int `json:"counter_resets"`
	IncomparableTransitions   int `json:"incomparable_transitions"`
}

// ResourceStats is one resource column over the window: how many samples measured
// it, and its peak. A column nothing measured has no peak at all rather than a peak
// of zero.
type ResourceStats struct {
	Observations int      `json:"observations"`
	Peak         *float64 `json:"peak"`
}

// Summarize projects a bounded, ordered set of rows into the closed window summary.
//
// `truncated` says the read hit its limit, so the rows are a prefix of the window
// and coverage cannot be claimed even when the prefix looks continuous. `cutoff` is
// the retention horizon: a window that starts before it cannot be complete, because
// the older samples are gone by policy rather than by failure.
func Summarize(rows []Row, start, end float64, truncated bool, cutoff float64) Summary {
	out := Summary{
		V:           1,
		Window:      WindowJSON{Start: start, End: end},
		Cadence:     CadenceSeconds,
		Truncated:   truncated,
		Cutoff:      cutoff,
		SampleCount: len(rows),
		Resources:   map[string]ResourceStats{},
	}
	serviceRows := 0
	for _, row := range rows {
		if row.ServiceState == nil {
			continue
		}
		serviceRows++
		if *row.ServiceState != "active" && *row.ServiceState != "reloading" {
			out.Service.NotRunningSamples++
		}
	}
	out.Service.Observations = serviceRows

	gaps := 0
	for index := 1; index < len(rows); index++ {
		before, after := rows[index-1], rows[index]
		comparable := after.Epoch > before.Epoch &&
			after.Epoch-before.Epoch <= MaxGapSeconds &&
			after.Run == before.Run &&
			before.Boot != nil && after.Boot != nil && *before.Boot == *after.Boot
		if !comparable {
			gaps++
		}
		if !comparable || before.ServiceState == nil || after.ServiceState == nil {
			out.Service.IncomparableTransitions++
			continue
		}
		delta := *after.Restarts - *before.Restarts
		if delta >= 0 {
			out.Service.AutomaticRestartIncrement += int(delta)
		} else {
			out.Service.CounterResets++
		}
		if *before.PID > 0 && *after.PID > 0 &&
			(*before.PID != *after.PID || *before.StartUS != *after.StartUS) {
			out.Service.ProcessChangesObserved++
		}
	}
	out.Gaps = gaps

	complete := len(rows) > 0 && !truncated && start >= cutoff &&
		rows[0].Epoch-start <= MaxGapSeconds &&
		end-rows[len(rows)-1].Epoch <= MaxGapSeconds && gaps == 0
	switch {
	case complete:
		out.Availability = "available"
	case len(rows) > 0:
		out.Availability = "partial"
	default:
		out.Availability = "no_records"
	}
	if len(rows) > 0 {
		first := rows[0].Epoch
		last := rows[len(rows)-1].Epoch
		out.FirstSample = &first
		out.LastSample = &last
	}
	for _, key := range Resources {
		stats := ResourceStats{}
		for _, row := range rows {
			value := resourceValue(row, key)
			if value == nil {
				continue
			}
			stats.Observations++
			if stats.Peak == nil || *value > *stats.Peak {
				peak := *value
				stats.Peak = &peak
			}
		}
		out.Resources[key] = stats
	}
	return out
}

func resourceValue(row Row, key string) *float64 {
	switch key {
	case "cpu_percent":
		return row.CPUPercent
	case "memory_percent":
		return row.MemoryPct
	case "load_1m":
		return row.Load1m
	case "disk_percent":
		return row.DiskPct
	case "fd_percent":
		return row.FDPct
	case "conntrack_percent":
		return row.ConntrackPct
	}
	return nil
}

// IncidentEvidence is one window projected FOR an incident: the summary plus the two
// fields that say which incident it was for and whether the plane was recording.
//
// The summary is embedded rather than nested, because a caller reads it as the
// evidence and the two extra keys as the envelope around it.
type IncidentEvidence struct {
	Summary
	IncidentID       string `json:"incident_id"`
	CollectionStatus string `json:"collection_status"`
}
