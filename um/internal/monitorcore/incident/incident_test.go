package incident

import (
	"bytes"
	"encoding/json"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/internal/corpusdigest"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// corpus mirrors testdata/incidentcases.json, which gen_incidentcases.py produces by
// running the shipped classifier.
type incidentCorpus struct {
	Provenance struct {
		Python  string            `json:"python"`
		Sources map[string]string `json:"sources"`
	} `json:"provenance"`
	Vocab struct {
		Evidence     []string `json:"evidence"`
		Unknown      []string `json:"unknown"`
		EvidenceBits []bitRow `json:"evidence_bits"`
		UnknownBits  []bitRow `json:"unknown_bits"`
		Decode       []struct {
			Bits     int64    `json:"bits"`
			Evidence []string `json:"evidence"`
		} `json:"decode"`
		DecodeUnknown []struct {
			Bits    int64    `json:"bits"`
			Unknown []string `json:"unknown"`
		} `json:"decode_unknown"`
		RejectedEncodings []struct {
			Tokens   any    `json:"tokens"`
			Evidence *int64 `json:"evidence"`
		} `json:"rejected_encodings"`
		Categories []string `json:"categories"`
		Emittable  []string `json:"emittable"`
		Statuses   []string `json:"statuses"`
	} `json:"vocab"`
	Cases []struct {
		Name           string          `json:"name"`
		Bundle         json.RawMessage `json:"bundle"`
		Classification struct {
			Version     int      `json:"version"`
			Status      string   `json:"status"`
			Category    string   `json:"category"`
			WindowStart float64  `json:"window_start"`
			WindowEnd   float64  `json:"window_end"`
			Buckets     int      `json:"buckets"`
			Evidence    []string `json:"evidence"`
			Unknowns    []string `json:"unknowns"`
		} `json:"classification"`
		Detection struct {
			Indices []int    `json:"indices"`
			First   *float64 `json:"first"`
			Last    *float64 `json:"last"`
		} `json:"detection"`
	} `json:"cases"`
}

type bitRow struct {
	Token string `json:"token"`
	Bits  *int64 `json:"bits"`
}

func loadIncidentCorpus(t *testing.T) *incidentCorpus {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "incidentcases.json"))
	if err != nil {
		t.Fatalf("read corpus: %v", err)
	}
	var c incidentCorpus
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatalf("decode corpus: %v", err)
	}
	return &c
}

// decodeBundle turns one corpus bundle into the loose document the boundary takes,
// keeping JSON number text so "443" and "443.0" stay different shapes.
func decodeBundle(t *testing.T, raw json.RawMessage) any {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		t.Fatalf("decode bundle %s: %v", raw, err)
	}
	return substituteNonFinite(value)
}

// substituteNonFinite replaces the corpus's {"$float": "nan"} marker with a real
// non-finite float. JSON cannot carry NaN, and a genuine NaN is what the boundary
// has to refuse.
func substituteNonFinite(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		if marker, ok := typed["$float"].(string); ok && len(typed) == 1 {
			switch marker {
			case "nan":
				return math.NaN()
			case "inf":
				return math.Inf(1)
			case "-inf":
				return math.Inf(-1)
			}
		}
		for key, member := range typed {
			typed[key] = substituteNonFinite(member)
		}
		return typed
	case []any:
		for index, member := range typed {
			typed[index] = substituteNonFinite(member)
		}
		return typed
	}
	return value
}

// TestIncidentProvenance refuses to run against a corpus from a different oracle.
func TestIncidentProvenance(t *testing.T) {
	c := loadIncidentCorpus(t)
	repo := filepath.Join("..", "..", "..", "..")
	for rel, want := range c.Provenance.Sources {
		got, err := corpusdigest.SourceDigest(filepath.Join(repo, "monitor-v2", filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("read oracle source %s: %v", rel, err)
		}
		if got != want {
			t.Fatalf("%s changed since the corpus was generated; regenerate "+
				"testdata/incidentcases.json", rel)
		}
	}
}

// TestLiveIncidentOracleMatchesGolden re-runs the generator and requires byte
// equality, so the checked-in golden cannot have been hand-edited.
func TestLiveIncidentOracleMatchesGolden(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		python, err = exec.LookPath("python")
	}
	if err != nil {
		t.Skip("no python interpreter on PATH")
	}
	golden, err := os.ReadFile(filepath.Join("testdata", "incidentcases.json"))
	if err != nil {
		t.Fatalf("read golden: %v", err)
	}
	cmd := exec.Command(python, "gen_incidentcases.py")
	cmd.Dir = filepath.Join("testdata")
	cmd.Env = append(os.Environ(), "TMPDIR=/tmp", "PYTHONHASHSEED=0")
	fresh, err := cmd.Output()
	if err != nil {
		t.Fatalf("run oracle: %v", err)
	}
	if string(fresh) != string(golden) {
		t.Fatalf("live oracle output differs from the golden (%d vs %d bytes)",
			len(fresh), len(golden))
	}
}

// TestIncidentVocabMatchesOracle pins both closed vocabularies in full.
//
// Comparing only the tokens some scenario produced would let the rest of the
// vocabulary drift -- and since the persistence bitsets are POSITIONAL, one inserted
// token would silently re-point every stored bit.
func TestIncidentVocabMatchesOracle(t *testing.T) {
	c := loadIncidentCorpus(t)
	if got := EvidenceTokens(); !reflect.DeepEqual(got, c.Vocab.Evidence) {
		t.Errorf("evidence vocabulary differs:\n port %v\n oracle %v",
			got, c.Vocab.Evidence)
	}
	if got := UnknownTokens(); !reflect.DeepEqual(got, c.Vocab.Unknown) {
		t.Errorf("unknown vocabulary differs:\n port %v\n oracle %v",
			got, c.Vocab.Unknown)
	}
	if !reflect.DeepEqual(Categories, c.Vocab.Categories) {
		t.Errorf("categories differ: %v vs %v", Categories, c.Vocab.Categories)
	}
	emittable := make([]string, 0, len(EmittableCategories))
	for _, name := range Categories {
		if _, ok := EmittableCategories[name]; ok {
			emittable = append(emittable, name)
		}
	}
	if !reflect.DeepEqual(emittable, c.Vocab.Emittable) {
		t.Errorf("emittable categories differ: %v vs %v", emittable, c.Vocab.Emittable)
	}
	statuses := make([]string, 0, len(Statuses))
	for name := range Statuses {
		statuses = append(statuses, name)
	}
	sortedStatuses := append([]string(nil), statuses...)
	sortStrings(sortedStatuses)
	wantStatuses := append([]string(nil), c.Vocab.Statuses...)
	sortStrings(wantStatuses)
	if !reflect.DeepEqual(sortedStatuses, wantStatuses) {
		t.Errorf("statuses differ: %v vs %v", sortedStatuses, wantStatuses)
	}
	// The DDL's upper bounds are exactly these widths; a growth past them is a
	// failed write rather than a shifted meaning.
	if len(c.Vocab.Evidence) != 45 {
		t.Errorf("evidence vocabulary is %d tokens, the v4 CHECK allows 45",
			len(c.Vocab.Evidence))
	}
	if len(c.Vocab.Unknown) != 28 {
		t.Errorf("unknown vocabulary is %d tokens, the v4 CHECK allows 28",
			len(c.Vocab.Unknown))
	}
}

func sortStrings(values []string) {
	for outer := 1; outer < len(values); outer++ {
		for inner := outer; inner > 0 && values[inner] < values[inner-1]; inner-- {
			values[inner], values[inner-1] = values[inner-1], values[inner]
		}
	}
}

// TestIncidentBitsetsMatchOracle pins the positional encoding in both directions.
func TestIncidentBitsetsMatchOracle(t *testing.T) {
	c := loadIncidentCorpus(t)
	for _, item := range c.Vocab.EvidenceBits {
		got := EvidenceToBits([]string{item.Token})
		if !sameBits(got, item.Bits) {
			t.Errorf("EvidenceToBits(%q) = %v, oracle %v", item.Token, showBits(got),
				showBits(item.Bits))
		}
		decoded := BitsToEvidence(*item.Bits)
		if !reflect.DeepEqual(decoded, []string{item.Token}) {
			t.Errorf("BitsToEvidence(%d) = %v, want [%s]", *item.Bits, decoded,
				item.Token)
		}
	}
	for _, item := range c.Vocab.UnknownBits {
		got := UnknownToBits([]string{item.Token})
		if !sameBits(got, item.Bits) {
			t.Errorf("UnknownToBits(%q) = %v, oracle %v", item.Token, showBits(got),
				showBits(item.Bits))
		}
	}
	for _, item := range c.Vocab.Decode {
		got := BitsToEvidence(item.Bits)
		if !reflect.DeepEqual(got, item.Evidence) {
			t.Errorf("BitsToEvidence(%d) = %v, oracle %v", item.Bits, got,
				item.Evidence)
		}
	}
	for _, item := range c.Vocab.DecodeUnknown {
		got := BitsToUnknown(item.Bits)
		if !reflect.DeepEqual(got, item.Unknown) {
			t.Errorf("BitsToUnknown(%d) = %v, oracle %v", item.Bits, got,
				item.Unknown)
		}
	}
	for _, item := range c.Vocab.RejectedEncodings {
		tokens, isList := item.Tokens.([]any)
		if !isList {
			// The oracle also refuses a NON-LIST (a bare string). A []string
			// parameter cannot express that shape at all, which is the typed
			// port's whole point, so there is nothing to compare.
			continue
		}
		list := make([]string, 0, len(tokens))
		bad := false
		for _, token := range tokens {
			text, ok := token.(string)
			if !ok {
				bad = true
				continue
			}
			list = append(list, text)
		}
		if bad {
			// A non-string member is not representable as []string, which is the
			// typed port's whole point: the caller cannot build it.
			continue
		}
		if got := EvidenceToBits(list); !sameBits(got, item.Evidence) {
			t.Errorf("EvidenceToBits(%v) = %v, oracle %v", list, showBits(got),
				showBits(item.Evidence))
		}
	}
}

func sameBits(got, want *int64) bool {
	if got == nil || want == nil {
		return got == nil && want == nil
	}
	return *got == *want
}

func showBits(value *int64) string {
	if value == nil {
		return "nil"
	}
	return jsonNumber(*value)
}

func jsonNumber(value int64) string {
	raw, _ := json.Marshal(value)
	return string(raw)
}

// TestClassifyMatchesOracle is the differential core: every bundle in the corpus,
// compared field for field against the oracle's verdict.
func TestClassifyMatchesOracle(t *testing.T) {
	c := loadIncidentCorpus(t)
	if len(c.Cases) < 80 {
		t.Fatalf("corpus carries %d cases", len(c.Cases))
	}
	for _, item := range c.Cases {
		bundle := decodeBundle(t, item.Bundle)
		want := item.Classification
		got := Classify(bundle)
		if got.Version != want.Version || got.Status != want.Status ||
			got.Category != want.Category || got.Buckets != want.Buckets {
			t.Errorf("%s: verdict = {%d %s %s b=%d}, oracle {%d %s %s b=%d}",
				item.Name, got.Version, got.Status, got.Category, got.Buckets,
				want.Version, want.Status, want.Category, want.Buckets)
		}
		if got.WindowStart != want.WindowStart || got.WindowEnd != want.WindowEnd {
			t.Errorf("%s: window = [%v, %v], oracle [%v, %v]", item.Name,
				got.WindowStart, got.WindowEnd, want.WindowStart, want.WindowEnd)
		}
		if !reflect.DeepEqual(got.Evidence, want.Evidence) {
			t.Errorf("%s: evidence = %v, oracle %v", item.Name, got.Evidence,
				want.Evidence)
		}
		if !reflect.DeepEqual(got.Unknowns, want.Unknowns) {
			t.Errorf("%s: unknowns = %v, oracle %v", item.Name, got.Unknowns,
				want.Unknowns)
		}
	}
}

// TestDetectMatchesOracle pins the bucket positions, and proves by construction that
// Detect's verdict is the same one Classify returns.
func TestDetectMatchesOracle(t *testing.T) {
	c := loadIncidentCorpus(t)
	for _, item := range c.Cases {
		bundle := decodeBundle(t, item.Bundle)
		detection := Detect(bundle)
		if !reflect.DeepEqual(detection.Classification, Classify(bundle)) {
			t.Errorf("%s: Detect and Classify disagree", item.Name)
		}
		indices := detection.AnomalyBucketIndex
		if len(indices) == 0 {
			indices = nil
		}
		want := item.Detection.Indices
		if len(want) == 0 {
			want = nil
		}
		if !reflect.DeepEqual(indices, want) {
			t.Errorf("%s: anomaly buckets = %v, oracle %v", item.Name, indices, want)
		}
		if detection.HasSignal() != (len(want) > 0) {
			t.Errorf("%s: HasSignal = %v with %d indices", item.Name,
				detection.HasSignal(), len(want))
		}
		if !detection.HasSignal() {
			continue
		}
		if item.Detection.First == nil || item.Detection.Last == nil {
			t.Fatalf("%s: oracle carries indices without epochs", item.Name)
		}
		if detection.FirstSignalEpoch != *item.Detection.First {
			t.Errorf("%s: first signal = %v, oracle %v", item.Name,
				detection.FirstSignalEpoch, *item.Detection.First)
		}
		if detection.LastSignalEpoch != *item.Detection.Last {
			t.Errorf("%s: last signal = %v, oracle %v", item.Name,
				detection.LastSignalEpoch, *item.Detection.Last)
		}
	}
}

// TestClassificationCarriesNoFreeText is the privacy gate: whatever a caller hands
// over, the verdict can only contain vocabulary tokens and numbers.
func TestClassificationCarriesNoFreeText(t *testing.T) {
	c := loadIncidentCorpus(t)
	poison := "vmix-01.example.net/secret"
	for _, item := range c.Cases {
		bundle := decodeBundle(t, item.Bundle)
		verdict := Classify(bundle)
		for _, token := range verdict.Evidence {
			if _, ok := evidenceSet[token]; !ok {
				t.Errorf("%s: evidence carries %q", item.Name, token)
			}
			if strings.Contains(token, poison) {
				t.Errorf("%s: evidence leaked caller text", item.Name)
			}
		}
		for _, token := range verdict.Unknowns {
			if _, ok := unknownSet[token]; !ok {
				t.Errorf("%s: unknown carries %q", item.Name, token)
			}
		}
		if _, ok := Statuses[verdict.Status]; !ok {
			t.Errorf("%s: status %q is outside the vocabulary", item.Name,
				verdict.Status)
		}
		if verdict.Category != CategoryNone {
			if _, ok := EmittableCategories[verdict.Category]; !ok {
				t.Errorf("%s: category %q is not emittable", item.Name,
					verdict.Category)
			}
		}
	}
}

// TestPoisonedDeviceNameCannotEscape is the same gate from the other side: a caller
// that fills the naming columns with text gets a verdict that does not contain it.
func TestPoisonedDeviceNameCannotEscape(t *testing.T) {
	bundle := map[string]any{
		"window": map[string]any{
			"start_epoch": json.Number("1756999980"),
			"end_epoch":   json.Number("1757000580"),
		},
		"health": map[string]any{"enabled": true, "degraded": false,
			"last_error_code": nil},
		"reader":  map[string]any{"status": "fresh"},
		"samples": []any{},
		"device_states": []any{
			map[string]any{
				"epoch": json.Number("1757000040"), "device": "secret-host",
				"inbound": "secret-inbound", "active_connections": json.Number("0"),
				"reason": "change",
			},
			map[string]any{
				"epoch": json.Number("1757000040"), "device": "secret-host",
				"inbound": "other-inbound", "active_connections": json.Number("0"),
				"reason": "change",
			},
		},
		"probe_rows":     []any{},
		"journal_events": []any{},
		"audit":          []any{},
	}
	verdict := Classify(bundle)
	rendered := strings.Join(append(append([]string{}, verdict.Evidence...),
		verdict.Unknowns...), " ")
	if strings.Contains(rendered, "secret") {
		t.Fatalf("a device name reached the verdict: %s", rendered)
	}
	if _, ok := unknownSet[verdict.Unknowns[0]]; !ok {
		t.Fatalf("verdict carries a non-token: %v", verdict.Unknowns)
	}
}

// TestNonStringDeviceIsRefused records the ONE place this port is deliberately
// stricter than the oracle.
//
// The oracle never type-checks the naming columns, because Python will happily use
// an int as a dict key -- so it would count `1` and `"1"` as two different machines.
// The stored columns are TEXT, so no real bundle carries anything but a string, and
// the typed port refuses the shape instead of inventing a key for it. Refusing is
// the conservative direction: a merged pair could otherwise make an "every pair is
// quiet" claim out of a caller typo.
func TestNonStringDeviceIsRefused(t *testing.T) {
	base := func(device any) map[string]any {
		return map[string]any{
			"window": map[string]any{
				"start_epoch": json.Number("1756999980"),
				"end_epoch":   json.Number("1757000220"),
			},
			"health": map[string]any{"enabled": true, "degraded": false,
				"last_error_code": nil},
			"reader":         map[string]any{"status": "fresh"},
			"samples":        []any{},
			"probe_rows":     []any{},
			"journal_events": []any{},
			"audit":          []any{},
			"device_states": []any{map[string]any{
				"epoch": json.Number("1757000040"), "device": device,
				"inbound": "vless-in", "active_connections": json.Number("0"),
				"reason": "change",
			}},
		}
	}
	if refusals := Refusals(base(json.Number("1"))); len(refusals) != 1 ||
		refusals[0] != "evidence_rejected_device_states" {
		t.Errorf("a numeric device was accepted: %v", refusals)
	}
	if refusals := Refusals(base("vmix-01")); refusals != nil {
		t.Errorf("a string device was refused: %v", refusals)
	}
}
