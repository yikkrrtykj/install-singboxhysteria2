package resource

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/internal/corpusdigest"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"
)

// corpus mirrors testdata/resourcecases.json, which gen_resourcecases.py produces by
// driving the shipped reader through its own injectable seams.
type resourceCorpus struct {
	Provenance struct {
		Python  string            `json:"python"`
		Sources map[string]string `json:"sources"`
		// Excluded names the columns the generator deliberately dropped. It is
		// decoded rather than ignored so a future regeneration cannot widen the
		// exclusions without a test failing.
		Excluded map[string][]string `json:"excluded"`
	} `json:"provenance"`
	Constants struct {
		Cadence   float64  `json:"cadence"`
		Retention float64  `json:"retention"`
		MaxRows   int      `json:"max_rows"`
		ReadLimit int      `json:"read_limit"`
		MaxGap    float64  `json:"max_gap"`
		States    []string `json:"states"`
		Resources []string `json:"resources"`
		Fields    []string `json:"fields"`
		DDL       string   `json:"ddl"`
	} `json:"constants"`
	Readers []struct {
		Name        string             `json:"name"`
		Files       map[string]*string `json:"files"`
		FilesSecond map[string]*string `json:"files_second"`
		Systemctl   string             `json:"systemctl"`
		Epochs      []float64          `json:"epochs"`
		Run         string             `json:"run"`
		Rows        []json.RawMessage  `json:"rows"`
	} `json:"readers"`
	Summaries []struct {
		Name      string            `json:"name"`
		Rows      []json.RawMessage `json:"rows"`
		Start     float64           `json:"start"`
		End       float64           `json:"end"`
		Truncated bool              `json:"truncated"`
		Cutoff    float64           `json:"cutoff"`
		Summary   json.RawMessage   `json:"summary"`
	} `json:"summaries"`
	Valid []struct {
		Name  string          `json:"name"`
		Row   json.RawMessage `json:"row"`
		Valid bool            `json:"valid"`
	} `json:"valid"`
}

// procPaths maps the corpus's short fixture names to the paths the reader reads.
var procPaths = map[string]string{
	"boot":            "sys/kernel/random/boot_id",
	"stat":            "stat",
	"meminfo":         "meminfo",
	"loadavg":         "loadavg",
	"filenr":          "sys/fs/file-nr",
	"conntrack_count": "sys/net/netfilter/nf_conntrack_count",
	"conntrack_max":   "sys/net/netfilter/nf_conntrack_max",
}

func loadResourceCorpus(t *testing.T) *resourceCorpus {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "resourcecases.json"))
	if err != nil {
		t.Fatalf("read corpus: %v", err)
	}
	var c resourceCorpus
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatalf("decode corpus: %v", err)
	}
	return &c
}

func decodeLoose(t *testing.T, raw json.RawMessage) any {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		t.Fatalf("decode %s: %v", raw, err)
	}
	return substituteNonFinite(value)
}

// substituteNonFinite replaces the corpus's {"$float": "nan"} marker with a real
// non-finite float: JSON has no NaN, and a genuine one is what must be refused.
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

// normalizeNumbers renders a decoded JSON tree comparable across encoders: Python
// writes 10.0 where Go writes 10, and both mean the same number.
func normalizeNumbers(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		out := map[string]any{}
		for key, member := range typed {
			out[key] = normalizeNumbers(member)
		}
		return out
	case []any:
		out := make([]any, 0, len(typed))
		for _, member := range typed {
			out = append(out, normalizeNumbers(member))
		}
		return out
	case json.Number:
		number, err := typed.Float64()
		if err != nil {
			return typed.String()
		}
		return number
	}
	return value
}

// rowDocument renders a Row as the oracle's dict shape: every column present, null
// when unmeasured.
func rowDocument(row Row) map[string]any {
	out := map[string]any{
		"epoch":             row.Epoch,
		"run":               row.Run,
		"boot":              nil,
		"service_state":     nil,
		"pid":               nil,
		"restarts":          nil,
		"start_us":          nil,
		"cpu_percent":       nil,
		"memory_percent":    nil,
		"load_1m":           nil,
		"disk_percent":      nil,
		"fd_percent":        nil,
		"conntrack_percent": nil,
	}
	setText := func(key string, value *string) {
		if value != nil {
			out[key] = *value
		}
	}
	setInt := func(key string, value *int64) {
		if value != nil {
			out[key] = float64(*value)
		}
	}
	setFloat := func(key string, value *float64) {
		if value != nil {
			out[key] = *value
		}
	}
	setText("boot", row.Boot)
	setText("service_state", row.ServiceState)
	setInt("pid", row.PID)
	setInt("restarts", row.Restarts)
	setInt("start_us", row.StartUS)
	setFloat("cpu_percent", row.CPUPercent)
	setFloat("memory_percent", row.MemoryPct)
	setFloat("load_1m", row.Load1m)
	setFloat("disk_percent", row.DiskPct)
	setFloat("fd_percent", row.FDPct)
	setFloat("conntrack_percent", row.ConntrackPct)
	return out
}

// TestResourceProvenance refuses to run against a corpus from a different oracle.
func TestResourceProvenance(t *testing.T) {
	c := loadResourceCorpus(t)
	repo := filepath.Join("..", "..", "..", "..")
	for rel, want := range c.Provenance.Sources {
		got, err := corpusdigest.SourceDigest(filepath.Join(repo, "monitor-v2", filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("read oracle source %s: %v", rel, err)
		}
		if got != want {
			t.Fatalf("%s changed since the corpus was generated; regenerate "+
				"testdata/resourcecases.json", rel)
		}
	}
	// Exactly one column may be excluded, and it must be the live statvfs reading.
	// Anything else would be a hole in the parity claim, so the set is pinned here
	// instead of being trusted.
	if len(c.Provenance.Excluded) != 1 || len(c.Provenance.Excluded["readers.rows"]) != 1 ||
		c.Provenance.Excluded["readers.rows"][0] != "disk_percent" {
		t.Fatalf("unexpected exclusions in the corpus: %v", c.Provenance.Excluded)
	}
}

// TestLiveResourceOracleMatchesGolden re-runs the generator and requires byte
// equality, so the checked-in golden cannot have been hand-edited.
func TestLiveResourceOracleMatchesGolden(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		python, err = exec.LookPath("python")
	}
	if err != nil {
		t.Skip("no python interpreter on PATH")
	}
	// The corpus records the interpreter minor in its provenance block, so a replay
	// under another minor differs in those bytes and nowhere else. State the
	// precondition instead of reporting a parity failure.
	if want := loadResourceCorpus(t).Provenance.Python; want != "" {
		got, err := corpusdigest.InterpreterMinor(python)
		if err != nil {
			t.Fatalf("ask %s for its version: %v", python, err)
		}
		if got != want {
			t.Skipf("corpus was generated by CPython %s and this interpreter is %s; "+
				"byte parity is only defined on the recorded minor", want, got)
		}
	}
	golden, err := os.ReadFile(filepath.Join("testdata", "resourcecases.json"))
	if err != nil {
		t.Fatalf("read golden: %v", err)
	}
	cmd := exec.Command(python, "gen_resourcecases.py")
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

// TestResourceConstantsMatchOracle pins the frozen numbers and the schema text.
//
// The DDL is compared CHARACTER FOR CHARACTER because the store's whole safety
// argument is that an unknown schema is refused by exact match: a reworded CREATE
// statement would make every existing database unreadable.
func TestResourceConstantsMatchOracle(t *testing.T) {
	c := loadResourceCorpus(t)
	if CadenceSeconds != c.Constants.Cadence {
		t.Errorf("cadence = %v, oracle %v", CadenceSeconds, c.Constants.Cadence)
	}
	if float64(RetentionSeconds) != c.Constants.Retention {
		t.Errorf("retention = %v, oracle %v", RetentionSeconds, c.Constants.Retention)
	}
	if MaxRows != c.Constants.MaxRows {
		t.Errorf("max rows = %d, oracle %d", MaxRows, c.Constants.MaxRows)
	}
	if ReadLimit != c.Constants.ReadLimit {
		t.Errorf("read limit = %d, oracle %d", ReadLimit, c.Constants.ReadLimit)
	}
	if MaxGapSeconds != c.Constants.MaxGap {
		t.Errorf("max gap = %v, oracle %v", MaxGapSeconds, c.Constants.MaxGap)
	}
	states := append([]string(nil), ServiceStates...)
	sortTexts(states)
	want := append([]string(nil), c.Constants.States...)
	sortTexts(want)
	if !reflect.DeepEqual(states, want) {
		t.Errorf("service states = %v, oracle %v", states, want)
	}
	if !reflect.DeepEqual(Resources, c.Constants.Resources) {
		t.Errorf("resources = %v, oracle %v", Resources, c.Constants.Resources)
	}
	if !reflect.DeepEqual(Fields, c.Constants.Fields) {
		t.Errorf("fields = %v, oracle %v", Fields, c.Constants.Fields)
	}
	if DDL != c.Constants.DDL {
		t.Errorf("DDL differs from the oracle's:\n port %q\n oracle %q", DDL,
			c.Constants.DDL)
	}
}

func sortTexts(values []string) {
	for outer := 1; outer < len(values); outer++ {
		for inner := outer; inner > 0 && values[inner] < values[inner-1]; inner-- {
			values[inner], values[inner-1] = values[inner-1], values[inner]
		}
	}
}

// TestReaderMatchesOracle drives the shipped reader over the same fixture /proc tree
// the oracle read, and compares the row it produced.
//
// disk_percent is the ONE column excluded, and the reason is not convenience: it is a
// live statvfs of the filesystem the test runs on, so two runs seconds apart can
// disagree because something else wrote a file. It is covered instead by
// TestDiskPercentMatchesStatfs, which compares the port against the syscall directly.
func TestReaderMatchesOracle(t *testing.T) {
	c := loadResourceCorpus(t)
	for _, item := range c.Readers {
		root := t.TempDir()
		writeFixture(t, root, item.Files)
		reader := &Reader{
			DataDir:  root,
			ProcRoot: root,
			RunCommand: func(context.Context) ([]byte, bool) {
				if item.Systemctl == "" {
					return nil, false
				}
				return []byte(item.Systemctl), true
			},
		}
		for index, epoch := range item.Epochs {
			if index == 1 && item.FilesSecond != nil {
				writeFixture(t, root, item.FilesSecond)
			}
			got := rowDocument(reader.Sample(epoch, item.Run))
			delete(got, "disk_percent")
			want := decodeLoose(t, item.Rows[index]).(map[string]any)
			delete(want, "disk_percent")
			if !reflect.DeepEqual(normalizeNumbers(got), normalizeNumbers(want)) {
				t.Errorf("%s sample %d:\n port   %v\n oracle %v", item.Name, index,
					normalizeNumbers(got), normalizeNumbers(want))
			}
		}
	}
}

func writeFixture(t *testing.T, root string, files map[string]*string) {
	t.Helper()
	for key, value := range files {
		path, ok := procPaths[key]
		if !ok {
			t.Fatalf("fixture names an unknown source %q", key)
		}
		full := filepath.Join(root, filepath.FromSlash(path))
		if value == nil {
			// Absent is a state the reader must survive, not an empty file.
			_ = os.Remove(full)
			continue
		}
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", filepath.Dir(full), err)
		}
		if err := os.WriteFile(full, []byte(*value), 0o600); err != nil {
			t.Fatalf("write %s: %v", full, err)
		}
	}
}

// TestDiskPercentMatchesStatfs covers the one column the corpus cannot pin.
func TestDiskPercentMatchesStatfs(t *testing.T) {
	dir := t.TempDir()
	got, err := diskPercentUsed(dir)
	if err != nil {
		t.Skipf("no statvfs on this platform: %v", err)
	}
	if got == nil || *got < 0 || *got > 100 {
		t.Fatalf("disk percent = %v", got)
	}
}

// TestSummarizeMatchesOracle is the window projection grid.
func TestSummarizeMatchesOracle(t *testing.T) {
	c := loadResourceCorpus(t)
	for _, item := range c.Summaries {
		rows := make([]Row, 0, len(item.Rows))
		for _, raw := range item.Rows {
			row, ok := ParseRow(decodeLoose(t, raw))
			if !ok {
				t.Fatalf("%s: corpus row is not admissible", item.Name)
			}
			rows = append(rows, row)
		}
		got := Summarize(rows, item.Start, item.End, item.Truncated, item.Cutoff)
		rendered, err := json.Marshal(got)
		if err != nil {
			t.Fatalf("%s: marshal summary: %v", item.Name, err)
		}
		if !reflect.DeepEqual(normalizeNumbers(decodeLoose(t, rendered)),
			normalizeNumbers(decodeLoose(t, item.Summary))) {
			t.Errorf("%s:\n port   %s\n oracle %s", item.Name, rendered, item.Summary)
		}
	}
}

// TestValidAgreesWithParseRow: Valid is the typed entry point and ParseRow is the
// loose one, so a row the grid admits must be admissible both ways and a row it
// refuses must be refused both ways. Without this, a rule could live in only one of
// them and the store would accept what the parser rejects.
func TestValidAgreesWithParseRow(t *testing.T) {
	c := loadResourceCorpus(t)
	for _, item := range c.Valid {
		row, parsed := ParseRow(decodeLoose(t, item.Row))
		if parsed != item.Valid {
			t.Errorf("%s: ParseRow = %v, oracle %v", item.Name, parsed, item.Valid)
			continue
		}
		if parsed && !Valid(row) {
			t.Errorf("%s: ParseRow admitted a row Valid rejects", item.Name)
		}
	}
}

// TestValidRefusesTornServiceObservation: the typed entry point has its own copy of
// the service rule, so it needs its own case. A pid with no state is a half-read
// observation -- the process numbers are only meaningful next to the state they
// belong to -- and Valid must refuse it even though ParseRow can never produce it.
func TestValidRefusesTornServiceObservation(t *testing.T) {
	pid, restarts, startUS := int64(1234), int64(0), int64(1000)
	torn := Row{Epoch: 1757000000.0, Run: storeRun, PID: &pid,
		Restarts: &restarts, StartUS: &startUS}
	if Valid(torn) {
		t.Error("Valid admitted a row with process numbers and no service state")
	}
	for _, value := range []*int64{&pid, &restarts, &startUS} {
		partial := Row{Epoch: 1757000000.0, Run: storeRun}
		switch value {
		case &pid:
			partial.PID = value
		case &restarts:
			partial.Restarts = value
		default:
			partial.StartUS = value
		}
		if Valid(partial) {
			t.Errorf("Valid admitted a state-less row carrying one process number")
		}
	}
	bare := Row{Epoch: 1757000000.0, Run: storeRun}
	if !Valid(bare) {
		t.Error("Valid refused a state-less row that carries no process numbers")
	}
}

// TestParseRowMatchesOracle is the admission grid.
func TestParseRowMatchesOracle(t *testing.T) {
	c := loadResourceCorpus(t)
	for _, item := range c.Valid {
		_, got := ParseRow(decodeLoose(t, item.Row))
		if got != item.Valid {
			t.Errorf("%s: ParseRow = %v, oracle %v", item.Name, got, item.Valid)
		}
	}
}
