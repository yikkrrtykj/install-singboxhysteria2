package incidentpresenter

// The retained-sample admission tests pin the presentation-time schema gate rule by
// rule: the same exact key sets, closed enums, integer-only fields, positive delay
// invariants and bounds as remote_probe.payload.validate_sample. The point is not
// the diagnostic token text but that a malformed retained sample is REFUSED before
// any slot can be exposed.

import (
	"encoding/json"
	"testing"
)

// decodeFixtureSample decodes a fixture the way the presentation gate decodes a
// retained body: Python-style int/float classification, exact object shapes.
func decodeFixtureSample(t *testing.T, sample map[string]any) map[string]any {
	t.Helper()
	decoded, ok := decodeRetainedSample(mustJSON(t, sample))
	if !ok {
		t.Fatal("fixture is not valid JSON")
	}
	object, ok := decoded.(map[string]any)
	if !ok {
		t.Fatal("fixture is not a JSON object")
	}
	return object
}

// slotOf returns one nested slot of a decoded fixture.
func slotOf(t *testing.T, sample map[string]any, name string) map[string]any {
	t.Helper()
	slot, ok := sample[name].(map[string]any)
	if !ok {
		t.Fatalf("%q is not an object", name)
	}
	return slot
}

// firstActive returns the first active entry of a decoded fixture.
func firstActive(t *testing.T, sample map[string]any) map[string]any {
	t.Helper()
	active, ok := sample["active"].([]any)
	if !ok || len(active) == 0 {
		t.Fatal("fixture has no active entries")
	}
	entry, ok := active[0].(map[string]any)
	if !ok {
		t.Fatal("first active entry is not an object")
	}
	return entry
}

func number(text string) json.Number { return json.Number(text) }

// TestSampleAdmissionAcceptsTheAdmissibleShapes pins the valid half, including the
// Python int/float distinction: both an int and a float epoch/v are admissible.
func TestSampleAdmissionAcceptsTheAdmissibleShapes(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(sample map[string]any)
	}{
		{"canonical sample", func(sample map[string]any) {}},
		{"float body version", func(sample map[string]any) { sample["v"] = number("1.0") }},
		{"float sample epoch", func(sample map[string]any) {
			sample["sample_epoch"] = number("1700000000.5")
		}},
		{"failed slot", func(sample map[string]any) {
			sample["dns"] = map[string]any{
				"status": "failed", "latency_ms": nil, "error_code": "timeout",
			}
		}},
		{"failed egress with null ip", func(sample map[string]any) {
			sample["egress"] = map[string]any{
				"status": "failed", "latency_ms": nil, "error_code": "timeout",
				"ip": nil, "change": "unknown",
			}
		}},
		{"empty active list", func(sample map[string]any) { sample["active"] = []any{} }},
		{"empty unavailable sources", func(sample map[string]any) {
			sample["flags"] = map[string]any{"truncated": true, "source_unavailable": []any{}}
		}},
		{"known unavailable source", func(sample map[string]any) {
			sample["flags"] = map[string]any{
				"truncated": false, "source_unavailable": []any{"egress", "mihomo_api"},
			}
		}},
		{"egress ip null on success slot with code none", func(sample map[string]any) {
			slotOf(t, sample, "egress")["ip"] = nil
		}},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			sample := decodeFixtureSample(t, baseSample(1, "device-a", 1700000010))
			testCase.mutate(sample)
			if problems := sampleViolations(sample); len(problems) != 0 {
				t.Fatalf("violations = %v, want none", problems)
			}
		})
	}
}

// TestSampleAdmissionRefusesEveryMalformedRule pins the refusal half rule by rule.
func TestSampleAdmissionRefusesEveryMalformedRule(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(sample map[string]any)
		want   string
	}{
		{"missing flags", func(sample map[string]any) { delete(sample, "flags") }, "root: key-set"},
		{"extra root key", func(sample map[string]any) { sample["extra"] = true }, "root: key-set"},
		{"bool body version", func(sample map[string]any) { sample["v"] = true }, "v"},
		{"wrong body version", func(sample map[string]any) { sample["v"] = number("2") }, "v"},
		{"string body version", func(sample map[string]any) { sample["v"] = "1" }, "v"},
		{"null body version", func(sample map[string]any) { sample["v"] = nil }, "v"},
		{"uppercase probe id", func(sample map[string]any) { sample["probe_id"] = "Device" }, "probe_id"},
		{"empty probe id", func(sample map[string]any) { sample["probe_id"] = "" }, "probe_id"},
		{"underscore probe id", func(sample map[string]any) { sample["probe_id"] = "device_a" }, "probe_id"},
		{"long probe id", func(sample map[string]any) { sample["probe_id"] = repeat("a", 65) }, "probe_id"},
		{"short run", func(sample map[string]any) { sample["run"] = "abc" }, "run"},
		{"uppercase run", func(sample map[string]any) { sample["run"] = repeat("A", 32) }, "run"},
		{"zero seq", func(sample map[string]any) { sample["seq"] = number("0") }, "seq"},
		{"float seq", func(sample map[string]any) { sample["seq"] = number("1.5") }, "seq"},
		{"integer-valued float seq", func(sample map[string]any) { sample["seq"] = number("1.0") }, "seq"},
		{"bool seq", func(sample map[string]any) { sample["seq"] = true }, "seq"},
		{"null seq", func(sample map[string]any) { sample["seq"] = nil }, "seq"},
		{"negative sample epoch", func(sample map[string]any) { sample["sample_epoch"] = number("-1") }, "sample_epoch"},
		{"string sample epoch", func(sample map[string]any) { sample["sample_epoch"] = "now" }, "sample_epoch"},
		{"bool sample epoch", func(sample map[string]any) { sample["sample_epoch"] = true }, "sample_epoch"},
		{"dns not an object", func(sample map[string]any) { sample["dns"] = nil }, "dns: shape"},
		{"dns extra key", func(sample map[string]any) {
			slotOf(t, sample, "dns")["private"] = "x"
		}, "dns: shape"},
		{"unknown slot status", func(sample map[string]any) {
			slotOf(t, sample, "dns")["status"] = "maybe"
		}, "dns: status"},
		{"unknown error code", func(sample map[string]any) {
			slotOf(t, sample, "dns")["error_code"] = "exploded"
		}, "dns: error_code"},
		{"negative latency", func(sample map[string]any) {
			slotOf(t, sample, "dns")["latency_ms"] = number("-1")
		}, "dns: latency_ms"},
		{"float latency", func(sample map[string]any) {
			slotOf(t, sample, "dns")["latency_ms"] = number("7.0")
		}, "dns: latency_ms"},
		{"ok slot without latency", func(sample map[string]any) {
			slotOf(t, sample, "dns")["latency_ms"] = nil
		}, "dns: ok-invariant"},
		{"ok slot with an error code", func(sample map[string]any) {
			slotOf(t, sample, "dns")["error_code"] = "timeout"
		}, "dns: ok-invariant"},
		{"failed slot with NONE", func(sample map[string]any) {
			slot := slotOf(t, sample, "https")
			slot["status"], slot["latency_ms"] = "failed", nil
		}, "https: failed-invariant"},
		{"failed slot with a latency", func(sample map[string]any) {
			slot := slotOf(t, sample, "vps_tcp")
			slot["status"], slot["error_code"] = "failed", "timeout"
		}, "vps_tcp: failed-invariant"},
		{"egress extra key", func(sample map[string]any) {
			slotOf(t, sample, "egress")["private"] = "x"
		}, "egress: shape"},
		{"unknown egress change", func(sample map[string]any) {
			slotOf(t, sample, "egress")["change"] = "probably"
		}, "egress: change"},
		{"egress ip grammar", func(sample map[string]any) {
			slotOf(t, sample, "egress")["ip"] = "not an address"
		}, "egress: ip"},
		{"egress ip length", func(sample map[string]any) {
			slotOf(t, sample, "egress")["ip"] = repeat("1", 65)
		}, "egress: ip"},
		{"egress ip on a failed slot", func(sample map[string]any) {
			slot := slotOf(t, sample, "egress")
			slot["status"], slot["error_code"], slot["latency_ms"] = "failed", "timeout", nil
			slot["ip"] = "203.0.113.7"
		}, "egress: ip-on-failure"},
		{"mihomo unknown status", func(sample map[string]any) {
			sample["mihomo_api"] = map[string]any{"status": "maybe"}
		}, "mihomo_api"},
		{"mihomo extra key", func(sample map[string]any) {
			sample["mihomo_api"] = map[string]any{"status": "ok", "extra": true}
		}, "mihomo_api"},
		{"active not a list", func(sample map[string]any) { sample["active"] = "none" }, "active: shape"},
		{"too many active entries", func(sample map[string]any) {
			entry := firstActive(t, sample)
			entries := make([]any, 0, maxActiveEntries+1)
			for index := 0; index <= maxActiveEntries; index++ {
				copied := make(map[string]any, len(entry))
				for key, value := range entry {
					copied[key] = value
				}
				copied["role"] = "hy2"
				copied["source"] = "passive_cache"
				entries = append(entries, copied)
			}
			sample["active"] = entries
		}, "active: shape"},
		{"active entry not an object", func(sample map[string]any) {
			sample["active"] = []any{"nope"}
		}, "active: entry-shape"},
		{"active entry extra key", func(sample map[string]any) {
			firstActive(t, sample)["private"] = "x"
		}, "active: entry-shape"},
		{"unknown active role", func(sample map[string]any) {
			firstActive(t, sample)["role"] = "other"
		}, "active: role"},
		{"duplicate active pair", func(sample map[string]any) {
			entry := firstActive(t, sample)
			copied := make(map[string]any, len(entry))
			for key, value := range entry {
				copied[key] = value
			}
			sample["active"] = []any{entry, copied}
		}, "active: role"},
		{"unknown active source", func(sample map[string]any) {
			firstActive(t, sample)["source"] = "passive"
		}, "active: source"},
		{"active delay source not independent", func(sample map[string]any) {
			firstActive(t, sample)["independent"] = false
		}, "active: active-not-independent"},
		{"unknown active outcome", func(sample map[string]any) {
			firstActive(t, sample)["outcome"] = "maybe"
		}, "active: outcome"},
		{"zero active delay", func(sample map[string]any) {
			firstActive(t, sample)["delay_ms"] = number("0")
		}, "active: delay_ms"},
		{"negative active delay", func(sample map[string]any) {
			firstActive(t, sample)["delay_ms"] = number("-5")
		}, "active: delay_ms"},
		{"float active delay", func(sample map[string]any) {
			firstActive(t, sample)["delay_ms"] = number("72.0")
		}, "active: delay_ms"},
		{"ok active outcome without delay", func(sample map[string]any) {
			firstActive(t, sample)["delay_ms"] = nil
		}, "active: ok-without-delay"},
		{"timeout active outcome with delay", func(sample map[string]any) {
			firstActive(t, sample)["outcome"] = "timeout"
		}, "active: delay-without-ok"},
		{"empty active test id", func(sample map[string]any) {
			firstActive(t, sample)["test_id"] = ""
		}, "active: test_id"},
		{"long active test id", func(sample map[string]any) {
			firstActive(t, sample)["test_id"] = repeat("t", 65)
		}, "active: test_id"},
		{"non-bool active independent", func(sample map[string]any) {
			firstActive(t, sample)["independent"] = "yes"
		}, "active: independent"},
		{"flags missing truncated", func(sample map[string]any) {
			sample["flags"] = map[string]any{"source_unavailable": []any{}}
		}, "flags: shape"},
		{"non-bool flags truncated", func(sample map[string]any) {
			sample["flags"] = map[string]any{"truncated": "false", "source_unavailable": []any{}}
		}, "flags: truncated"},
		{"flags sources not a list", func(sample map[string]any) {
			sample["flags"] = map[string]any{"truncated": false, "source_unavailable": "egress"}
		}, "flags: source_unavailable"},
		{"too many flags sources", func(sample map[string]any) {
			sources := make([]any, 0, maxSourceTokens+1)
			for index := 0; index <= maxSourceTokens; index++ {
				sources = append(sources, "egress")
			}
			sample["flags"] = map[string]any{"truncated": false, "source_unavailable": sources}
		}, "flags: source_unavailable"},
		{"unknown flags source", func(sample map[string]any) {
			sample["flags"] = map[string]any{"truncated": false, "source_unavailable": []any{"gps"}}
		}, "flags: source_unavailable"},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			sample := decodeFixtureSample(t, baseSample(1, "device-a", 1700000010))
			testCase.mutate(sample)
			problems := sampleViolations(sample)
			if len(problems) == 0 {
				t.Fatalf("sample was admitted; want a %q violation", testCase.want)
			}
			if !containsText(problems, testCase.want) {
				t.Fatalf("violations = %v, want one naming %q", problems, testCase.want)
			}
		})
	}
}

// TestSampleAdmissionRefusesNonObjects pins the root shape gate.
func TestSampleAdmissionRefusesNonObjects(t *testing.T) {
	for _, value := range []any{nil, []any{}, "sample", 1.0, true} {
		problems := sampleViolations(value)
		if len(problems) != 1 || problems[0] != "root: shape" {
			t.Errorf("sampleViolations(%#v) = %v, want [root: shape]", value, problems)
		}
	}
}

// repeat builds a bounded-length fixture string.
func repeat(text string, count int) string {
	out := make([]byte, 0, count*len(text))
	for index := 0; index < count; index++ {
		out = append(out, text...)
	}
	return string(out)
}
