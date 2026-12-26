package wire

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"math"
	"strings"
	"testing"
)

// validSample is the canonical v1 body produced by the Python oracle
// (remote_probe.payload.encode_sample). Its exact bytes are asserted below.
const validSample = `{"active":[{"delay_ms":82,"independent":true,"outcome":"ok","role":"reality","source":"active_delay","test_id":"p6-dedicated"}],"dns":{"error_code":"NONE","latency_ms":5,"status":"ok"},"egress":{"change":"unknown","error_code":"NONE","ip":"8.8.8.8","latency_ms":8,"status":"ok"},"flags":{"source_unavailable":[],"truncated":false},"https":{"error_code":"NONE","latency_ms":6,"status":"ok"},"mihomo_api":{"status":"ok"},"probe_id":"office-sg-isp-a","run":"0123456789abcdef0123456789abcdef","sample_epoch":1700000001.0,"seq":1,"v":1,"vps_tcp":{"error_code":"NONE","latency_ms":7,"status":"ok"}}`

func TestPythonFloatRepr(t *testing.T) {
	// Expected strings are CPython repr() == json.dumps float formatting.
	cases := []struct {
		value    float64
		expected string
	}{
		{0.0, "0.0"},
		{math.Copysign(0, -1), "-0.0"},
		{1.0, "1.0"},
		{1.5, "1.5"},
		{0.1, "0.1"},
		{1e-4, "0.0001"},
		{1e-5, "1e-05"},
		{1e15, "1000000000000000.0"},
		{1e16, "1e+16"},
		{1700000001.0, "1700000001.0"},
		{1.2345678901234569e14, "123456789012345.69"},
		{-1.25e-7, "-1.25e-07"},
		{3e-300, "3e-300"},
		{5e-324, "5e-324"},
		{1.7976931348623157e308, "1.7976931348623157e+308"},
	}
	for _, testCase := range cases {
		if got := pythonFloatRepr(testCase.value); got != testCase.expected {
			t.Errorf("pythonFloatRepr(%v) = %q, want %q", testCase.value, got, testCase.expected)
		}
	}
}

func TestCanonicalJSONEscapingAndNumbers(t *testing.T) {
	input := `{"c":"x\ny\u00e9\ud83d\ude00","b":[1,2.5,null,true],"a":1.0}`
	decoded, err := Decode([]byte(input))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	expected := `{"a":1.0,"b":[1,2.5,null,true],"c":"x\ny\u00e9\ud83d\ude00"}`
	encoded, err := CanonicalJSON(decoded)
	if err != nil {
		t.Fatalf("canonical: %v", err)
	}
	if string(encoded) != expected {
		t.Fatalf("canonical = %s, want %s", encoded, expected)
	}
}

func TestCanonicalJSONIntegerNormalisation(t *testing.T) {
	cases := []struct{ input, expected string }{
		{`-0`, `0`},
		{`123`, `123`},
		{`-123`, `-123`},
		{`1e2`, `100.0`},
		{`"a\"b\\c"`, `"a\"b\\c"`},
		{`"\u0000\u007f"`, `"\u0000\u007f"`},
		{`[]`, `[]`},
		{`{}`, `{}`},
		{`null`, `null`},
	}
	for _, testCase := range cases {
		decoded, err := Decode([]byte(testCase.input))
		if err != nil {
			t.Fatalf("decode %s: %v", testCase.input, err)
		}
		encoded, err := CanonicalJSON(decoded)
		if err != nil {
			t.Fatalf("canonical %s: %v", testCase.input, err)
		}
		if string(encoded) != testCase.expected {
			t.Errorf("canonical(%s) = %s, want %s", testCase.input, encoded, testCase.expected)
		}
	}
}

func TestDecodeSampleAcceptsPythonOracleBytes(t *testing.T) {
	sample, err := DecodeSample([]byte(validSample))
	if err != nil {
		t.Fatalf("decode valid sample: %v", err)
	}
	if sample.ProbeID != "office-sg-isp-a" || sample.Run != "0123456789abcdef0123456789abcdef" ||
		sample.Seq != 1 || sample.SampleEpoch != 1700000001.0 {
		t.Fatalf("unexpected typed values: %+v", sample)
	}
	canonical, err := CanonicalJSON(sample.Value())
	if err != nil {
		t.Fatalf("canonical: %v", err)
	}
	if !bytes.Equal(canonical, []byte(validSample)) {
		t.Fatalf("canonical re-encode differs from oracle bytes:\n got %s\nwant %s", canonical, validSample)
	}
}

func TestDecodeSampleRefusesBodyOutOfBounds(t *testing.T) {
	if _, err := DecodeSample(nil); err == nil {
		t.Fatal("empty body accepted")
	}
	oversized := bytes.Repeat([]byte("x"), MaxBodyBytes+1)
	if _, err := DecodeSample(oversized); err != ErrBodyTooLarge {
		t.Fatalf("oversized body error = %v, want ErrBodyTooLarge", err)
	}
}

// mutateSample returns the decoded valid sample with one targeted mutation
// applied, re-encoded as JSON (key order is irrelevant for schema refusals).
func mutateSample(t *testing.T, mutate func(map[string]any)) []byte {
	t.Helper()
	decoded, err := Decode([]byte(validSample))
	if err != nil {
		t.Fatalf("decode fixture: %v", err)
	}
	object := decoded.(map[string]any)
	mutate(object)
	encoded, err := json.Marshal(object)
	if err != nil {
		t.Fatalf("marshal mutation: %v", err)
	}
	return encoded
}

func TestValidateSampleRefusals(t *testing.T) {
	cases := map[string]func(map[string]any){
		"root-shape":        func(m map[string]any) { delete(m, "dns") },
		"extra-key":         func(m map[string]any) { m["extra"] = 1 },
		"v-bool":            func(m map[string]any) { m["v"] = true },
		"v-two":             func(m map[string]any) { m["v"] = 2 },
		"probe-uppercase":   func(m map[string]any) { m["probe_id"] = "Office-Probe" },
		"probe-empty":       func(m map[string]any) { m["probe_id"] = "" },
		"probe-newline":     func(m map[string]any) { m["probe_id"] = "office\nprobe" },
		"run-short":         func(m map[string]any) { m["run"] = "zz" },
		"run-uppercase-hex": func(m map[string]any) { m["run"] = strings.ToUpper(m["run"].(string)) },
		"seq-zero":          func(m map[string]any) { m["seq"] = json.Number("0") },
		"seq-float":         func(m map[string]any) { m["seq"] = json.Number("1.0") },
		"seq-string":        func(m map[string]any) { m["seq"] = "1" },
		"epoch-negative":    func(m map[string]any) { m["sample_epoch"] = json.Number("-1") },
		"epoch-string":      func(m map[string]any) { m["sample_epoch"] = "1700000001.0" },
		"slot-shape":        func(m map[string]any) { m["dns"] = map[string]any{} },
		"slot-status":       func(m map[string]any) { m["dns"].(map[string]any)["status"] = "pending" },
		"slot-code":         func(m map[string]any) { m["dns"].(map[string]any)["error_code"] = "bogus" },
		"slot-latency-float": func(m map[string]any) {
			m["dns"].(map[string]any)["latency_ms"] = json.Number("5.0")
		},
		"slot-ok-without-latency": func(m map[string]any) {
			m["dns"].(map[string]any)["latency_ms"] = nil
		},
		"slot-failed-with-latency": func(m map[string]any) {
			slot := m["dns"].(map[string]any)
			slot["status"] = "failed"
			slot["error_code"] = "timeout"
		},
		"slot-failed-none-code": func(m map[string]any) {
			slot := m["dns"].(map[string]any)
			slot["status"] = "failed"
			slot["latency_ms"] = nil
		},
		"egress-shape": func(m map[string]any) {
			m["egress"].(map[string]any)["extra"] = true
		},
		"egress-change": func(m map[string]any) {
			m["egress"].(map[string]any)["change"] = "moved"
		},
		"egress-ip-grammar": func(m map[string]any) {
			m["egress"].(map[string]any)["ip"] = "host name"
		},
		"egress-ip-too-long": func(m map[string]any) {
			m["egress"].(map[string]any)["ip"] = strings.Repeat("a", 65)
		},
		"egress-ip-on-failure": func(m map[string]any) {
			egress := m["egress"].(map[string]any)
			egress["status"] = "failed"
			egress["error_code"] = "timeout"
			egress["latency_ms"] = nil
		},
		"mihomo-shape":  func(m map[string]any) { m["mihomo_api"] = map[string]any{"status": "ok", "x": 1} },
		"mihomo-status": func(m map[string]any) { m["mihomo_api"].(map[string]any)["status"] = "down" },
		"active-shape":  func(m map[string]any) { m["active"] = map[string]any{} },
		"active-too-many": func(m map[string]any) {
			entry := m["active"].([]any)[0]
			m["active"] = []any{entry, entry, entry, entry, entry}
		},
		"active-entry-shape": func(m map[string]any) {
			m["active"].([]any)[0].(map[string]any)["extra"] = 1
		},
		"active-role": func(m map[string]any) {
			m["active"].([]any)[0].(map[string]any)["role"] = "admin"
		},
		"active-duplicate-pair": func(m map[string]any) {
			entry := m["active"].([]any)[0]
			m["active"] = []any{entry, entry}
		},
		"active-source": func(m map[string]any) {
			m["active"].([]any)[0].(map[string]any)["source"] = "direct"
		},
		"active-not-independent": func(m map[string]any) {
			m["active"].([]any)[0].(map[string]any)["independent"] = false
		},
		"active-outcome": func(m map[string]any) {
			m["active"].([]any)[0].(map[string]any)["outcome"] = "pending"
		},
		"active-delay-zero": func(m map[string]any) {
			m["active"].([]any)[0].(map[string]any)["delay_ms"] = json.Number("0")
		},
		"active-delay-float": func(m map[string]any) {
			m["active"].([]any)[0].(map[string]any)["delay_ms"] = json.Number("82.0")
		},
		"active-ok-without-delay": func(m map[string]any) {
			m["active"].([]any)[0].(map[string]any)["delay_ms"] = nil
		},
		"active-delay-without-ok": func(m map[string]any) {
			entry := m["active"].([]any)[0].(map[string]any)
			entry["outcome"] = "timeout"
		},
		"active-test-id-empty": func(m map[string]any) {
			m["active"].([]any)[0].(map[string]any)["test_id"] = ""
		},
		"active-test-id-long": func(m map[string]any) {
			m["active"].([]any)[0].(map[string]any)["test_id"] = strings.Repeat("t", 65)
		},
		"active-independent-string": func(m map[string]any) {
			m["active"].([]any)[0].(map[string]any)["independent"] = "true"
		},
		"flags-shape":     func(m map[string]any) { m["flags"] = map[string]any{} },
		"flags-truncated": func(m map[string]any) { m["flags"].(map[string]any)["truncated"] = "no" },
		"flags-token": func(m map[string]any) {
			m["flags"].(map[string]any)["source_unavailable"] = []any{"bogus"}
		},
		"flags-too-many-tokens": func(m map[string]any) {
			m["flags"].(map[string]any)["source_unavailable"] = []any{
				"active_delay", "direct", "egress", "mihomo_api", "passive_cache", "direct"}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			body := mutateSample(t, mutate)
			if _, err := DecodeSample(body); err == nil {
				t.Fatalf("mutation %q was accepted", name)
			}
		})
	}
}

func TestValidateSampleAcceptsAlternateLegals(t *testing.T) {
	legals := map[string]func(map[string]any){
		"v-as-float-one":   func(m map[string]any) { m["v"] = json.Number("1.0") },
		"epoch-as-integer": func(m map[string]any) { m["sample_epoch"] = json.Number("1700000001") },
		"failed-slot": func(m map[string]any) {
			m["dns"] = map[string]any{"status": "failed", "latency_ms": nil, "error_code": "timeout"}
		},
		"egress-failed-no-ip": func(m map[string]any) {
			m["egress"] = map[string]any{"status": "failed", "latency_ms": nil,
				"error_code": "connect_failed", "ip": nil, "change": "unknown"}
		},
		"no-active": func(m map[string]any) { m["active"] = []any{} },
		"unavailable-flag": func(m map[string]any) {
			m["flags"] = map[string]any{"truncated": true,
				"source_unavailable": []any{"passive_cache"}}
		},
	}
	for name, mutate := range legals {
		t.Run(name, func(t *testing.T) {
			body := mutateSample(t, mutate)
			if _, err := DecodeSample(body); err != nil {
				t.Fatalf("legal mutation %q refused: %v", name, err)
			}
		})
	}
}

func TestSignatureMatchesPythonOracle(t *testing.T) {
	// Vector produced by monitor-v2 remote_probe.payload.sign:
	// secret = bytes.fromhex("0123456789abcdef" * 4), sent_epoch 1700000000.
	secret, err := hex.DecodeString("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatalf("decode secret: %v", err)
	}
	expected := "f03259400d41569a7120c1a19b46f6413dfc91b03c9e5130bad04af75af8f19c"
	signature, err := Sign(secret, "office-sg-isp-a", 1700000000,
		"0123456789abcdef0123456789abcdef", 1, []byte(validSample))
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if signature != expected {
		t.Fatalf("signature = %s, want %s", signature, expected)
	}
	if !VerifySignature(secret, "office-sg-isp-a", 1700000000,
		"0123456789abcdef0123456789abcdef", 1, []byte(validSample), expected) {
		t.Fatal("verify rejected the oracle signature")
	}
	if VerifySignature(secret, "office-sg-isp-a", 1700000000,
		"0123456789abcdef0123456789abcdef", 1, []byte(validSample), expected[:63]) {
		t.Fatal("verify accepted a truncated signature")
	}
	// probe id is cryptographically bound into the signature.
	if VerifySignature(secret, "office-sg-isp-b", 1700000000,
		"0123456789abcdef0123456789abcdef", 1, []byte(validSample), expected) {
		t.Fatal("verify accepted a signature under another probe id")
	}
}

func TestParseCanonicalInt(t *testing.T) {
	cases := []struct {
		text    string
		minimum int64
		maximum int64
		value   int64
		ok      bool
	}{
		{"1", 1, SeqMax, 1, true},
		{"0", 0, SeqMax, 0, true},
		{"007", 1, SeqMax, 0, false},
		{"+5", 1, SeqMax, 0, false},
		{"5 ", 1, SeqMax, 0, false},
		{"", 1, SeqMax, 0, false},
		{"1\n", 1, SeqMax, 0, false},
		{"-1", 1, SeqMax, 0, false},
		{"9223372036854775807", 1, SeqMax, 9223372036854775807, true},
		{"9223372036854775808", 1, SeqMax, 0, false},
		{"12345678901234567890", 0, SeqMax, 0, false},
	}
	for _, testCase := range cases {
		value, ok := ParseCanonicalInt(testCase.text, testCase.minimum, testCase.maximum)
		if ok != testCase.ok || (ok && value != testCase.value) {
			t.Errorf("ParseCanonicalInt(%q) = (%d,%v), want (%d,%v)",
				testCase.text, value, ok, testCase.value, testCase.ok)
		}
	}
}

func TestGrammarHelpers(t *testing.T) {
	if !ValidProbeID("office-sg-isp-a") || !ValidProbeID(strings.Repeat("a", 64)) {
		t.Fatal("valid probe ids refused")
	}
	if ValidProbeID(strings.Repeat("a", 65)) || ValidProbeID("Office") ||
		ValidProbeID("probe_id") || ValidProbeID("probe\n") {
		t.Fatal("invalid probe id accepted")
	}
	if !ValidRun(strings.Repeat("0123456789abcdef", 2)) {
		t.Fatal("valid run refused")
	}
	if ValidRun("RUN") || ValidRun(strings.Repeat("0", 31)) {
		t.Fatal("invalid run accepted")
	}
}

func TestDecodeRejectsTrailingGarbage(t *testing.T) {
	if _, err := Decode([]byte(`{"a":1}{"b":2}`)); err == nil {
		t.Fatal("trailing value accepted")
	}
}
