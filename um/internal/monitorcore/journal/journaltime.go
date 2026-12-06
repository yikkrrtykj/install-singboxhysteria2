package journal

import (
	"strings"
	"time"
)

// jctlForm is the exact local wall-clock form journalctl --since accepts on every
// supported baseline.
const jctlForm = "2006-01-02 15:04:05"

// isoLayouts are the RFC3339 shapes accepted on the way in.
//
// Python's datetime.fromisoformat accepts any single-character date/time
// separator and a missing offset; this port accepts the two separators that
// actually appear (T and space) and the same optional offset and fraction. A
// message carrying an exotic separator would fail here where the oracle succeeds
// -- the failure is fail-closed (the reader refuses rather than guessing a
// window), and no baseline emits one.
// zoneLayouts carry an explicit offset; naiveLayouts do not, and take the canary
// convention (UTC) exactly as the oracle does.
var zoneLayouts = []string{
	"2006-01-02T15:04:05Z07:00",
	"2006-01-02T15:04:05.999999999Z07:00",
	"2006-01-02T15:04:05-0700",
	"2006-01-02T15:04:05.999999999-0700",
	"2006-01-02 15:04:05Z07:00",
	"2006-01-02 15:04:05.999999999Z07:00",
	"2006-01-02 15:04:05-0700",
	"2006-01-02 15:04:05.999999999-0700",
}

var naiveLayouts = []string{
	"2006-01-02T15:04:05",
	"2006-01-02T15:04:05.999999999",
	"2006-01-02 15:04:05",
	"2006-01-02 15:04:05.999999999",
}

// NormalizeJournalctlSince returns the exact local "YYYY-MM-DD HH:MM:SS" string
// for --since.
//
// A raw RFC3339 "...Z" is NEVER handed to journalctl: 22.04 rejects it. The
// already-normalised form passes through unchanged after a strict shape check, so
// the function is idempotent. Empty or unparseable input fails closed -- the
// reader never proceeds on a wrong window, because a silently wrong window is a
// silent gap in the evidence.
func NormalizeJournalctlSince(raw string) (string, error) {
	text := strings.TrimSpace(raw)
	if text == "" {
		return "", errTimeUnusable
	}
	if !strings.Contains(text, "T") && !strings.Contains(text, "Z") {
		if sinceFormRe.MatchString(text) {
			if _, err := time.Parse(jctlForm, text); err == nil {
				return text, nil
			}
		}
		return "", errTimeUnusable
	}
	if last := text[len(text)-1]; last == 'Z' || last == 'z' {
		// Python 3.10's fromisoformat does not accept a trailing Z.
		text = text[:len(text)-1] + "+00:00"
	}
	var parsed time.Time
	ok := false
	for _, layout := range zoneLayouts {
		if value, err := time.Parse(layout, text); err == nil {
			parsed, ok = value, true
			break
		}
	}
	if !ok {
		for _, layout := range naiveLayouts {
			if value, err := time.ParseInLocation(layout, text, time.UTC); err == nil {
				parsed, ok = value, true
				break
			}
		}
	}
	if !ok {
		return "", errTimeUnusable
	}
	return parsed.Local().Format(jctlForm), nil
}

// NowJournalctlForm captures "now" ONCE in the canonical local form. The caller
// persists the returned string verbatim: a value recomputed per poll would move
// the window under the reader's feet.
func NowJournalctlForm(now func() time.Time) string {
	if now == nil {
		now = time.Now
	}
	value := now()
	if value.Location() == nil {
		value = value.Local()
	}
	return value.Format(jctlForm)
}
