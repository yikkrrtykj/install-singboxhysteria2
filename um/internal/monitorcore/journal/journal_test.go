package journal

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/internal/corpusdigest"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/pyval"
)

// corpus mirrors testdata/journalcases.json, which gen_journalcases.py produces by
// running the REAL journal_reader package. Every expectation in this file is
// therefore the oracle's answer, not the author's belief about it.
type corpus struct {
	Provenance struct {
		Python  string            `json:"python"`
		Sources map[string]string `json:"sources"`
	} `json:"provenance"`
	Cursor struct {
		Validate []struct {
			In    string `json:"in"`
			Valid bool   `json:"valid"`
		} `json:"validate"`
		Show []struct {
			In  string  `json:"in"`
			Out *string `json:"out"`
		} `json:"show"`
	} `json:"cursor"`
	Text struct {
		Normalize []struct {
			In  string `json:"in"`
			Out []any  `json:"out"`
		} `json:"normalize"`
		Assess []struct {
			Message  string         `json:"message"`
			Priority any            `json:"priority"`
			Out      map[string]any `json:"out"`
		} `json:"assess"`
		Template []struct {
			In       string `json:"in"`
			Template string `json:"template"`
			Residual bool   `json:"residual"`
			Fp       string `json:"fp"`
		} `json:"template"`
	} `json:"text"`
	Schema struct {
		Header []struct {
			Obj   json.RawMessage `json:"obj"`
			Valid bool            `json:"valid"`
		} `json:"header"`
		Event []struct {
			Obj   json.RawMessage `json:"obj"`
			Valid bool            `json:"valid"`
		} `json:"event"`
		Exchange []struct {
			Body string  `json:"body"`
			Seq  int64   `json:"seq"`
			Code *string `json:"code"`
		} `json:"exchange"`
	} `json:"schema"`
	State struct {
		Grammar []struct {
			Kind  string         `json:"kind"`
			Obj   map[string]any `json:"obj"`
			Valid bool           `json:"valid"`
		} `json:"grammar"`
		Recovery []struct {
			Name      string         `json:"name"`
			Committed map[string]any `json:"committed"`
			Pending   map[string]any `json:"pending"`
			Durable   []int64        `json:"durable"`
			HeaderOK  bool           `json:"header_ok"`
			Row       int            `json:"row"`
			Action    string         `json:"action"`
		} `json:"recovery"`
	} `json:"state"`
	Batch []struct {
		Name     string   `json:"name"`
		Steps    [][]any  `json:"steps"`
		BaseTS   float64  `json:"base_ts"`
		Seq      int64    `json:"seq"`
		Run      string   `json:"run"`
		Epoch    int64    `json:"epoch"`
		Boundary string   `json:"boundary"`
		Lines    []string `json:"lines"`
		Body     string   `json:"body"`
	} `json:"-"`
	Settle struct {
		Cases []struct {
			Name     string `json:"name"`
			Terminal int64  `json:"terminal"`
			FailAt   *int64 `json:"fail_at"`
			Files    []struct {
				Seq  int64  `json:"seq"`
				Body string `json:"body"`
			} `json:"files"`
			Result struct {
				Terminal      int64             `json:"terminal"`
				Gaps          int64             `json:"gaps"`
				Rejected      int64             `json:"rejected"`
				Consumed      int64             `json:"consumed"`
				LastConsumed  *int64            `json:"last_consumed"`
				BlockedAt     *int64            `json:"blocked_at"`
				RejectedCodes map[string]string `json:"rejected_codes"`
			} `json:"result"`
			Applied []struct {
				Seq     int64  `json:"seq"`
				Records int    `json:"records"`
				Run     string `json:"run"`
			} `json:"applied"`
		} `json:"cases"`
		UnreadableDir string `json:"unreadable_dir"`
	} `json:"settle"`
}

// batchRaw is decoded separately because the batch section's counters live under
// a key whose shape differs from the rest of the corpus.
type batchRaw struct {
	Name     string   `json:"name"`
	Steps    [][]any  `json:"steps"`
	BaseTS   float64  `json:"base_ts"`
	Seq      int64    `json:"seq"`
	Run      string   `json:"run"`
	Epoch    int64    `json:"epoch"`
	Boundary string   `json:"boundary"`
	Lines    []string `json:"lines"`
	Body     string   `json:"body"`
	Counters struct {
		Lines            int64 `json:"lines"`
		Processed        int64 `json:"processed"`
		Pfail            int64 `json:"pfail"`
		Eligible         int64 `json:"eligible"`
		InfoDropped      int64 `json:"info_dropped"`
		NomatchDropped   int64 `json:"nomatch_dropped"`
		PriorityUnusable int64 `json:"priority_unusable"`
		Limited          int64 `json:"limited"`
	} `json:"counters"`
}

func loadCorpus(t *testing.T) (*corpus, []batchRaw) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "journalcases.json"))
	if err != nil {
		t.Fatalf("read corpus: %v", err)
	}
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.UseNumber()
	var c corpus
	if err := decoder.Decode(&c); err != nil {
		t.Fatalf("decode corpus: %v", err)
	}
	// The batch section is decoded a second time into its own shape: sharing one
	// struct would mean a field name typo silently compares zero to zero.
	var wrapper struct {
		Batch []batchRaw `json:"batch"`
	}
	decoder = json.NewDecoder(strings.NewReader(string(raw)))
	decoder.UseNumber()
	if err := decoder.Decode(&wrapper); err != nil {
		t.Fatalf("decode batch section: %v", err)
	}
	return &c, wrapper.Batch
}

// decodeRaw turns a raw JSON object into the decoded shape the validators take.
func decodeRaw(t *testing.T, raw json.RawMessage) map[string]any {
	t.Helper()
	obj, ok := DecodeJSONObject(string(raw))
	if !ok {
		t.Fatalf("corpus object does not decode: %s", string(raw))
	}
	return obj
}

// TestProvenanceMatchesCheckout refuses to run against a corpus generated from a
// different oracle.
//
// This is the anti-rot mechanism: the golden is only meaningful if it came from
// the code under review. A mismatch means someone changed journal_reader and did
// not regenerate, and every other test in this file would then be comparing the
// port against a stale answer.
func TestProvenanceMatchesCheckout(t *testing.T) {
	c, _ := loadCorpus(t)
	if len(c.Provenance.Sources) == 0 {
		t.Fatal("corpus records no oracle sources")
	}
	repo := filepath.Join("..", "..", "..", "..")
	for rel, want := range c.Provenance.Sources {
		got, err := corpusdigest.SourceDigest(filepath.Join(repo, "monitor-v2", filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("read oracle source %s: %v", rel, err)
		}
		if got != want {
			t.Fatalf("%s changed since the corpus was generated\n  corpus: %s\n  tree:   %s\nregenerate testdata/journalcases.json with gen_journalcases.py",
				rel, want, got)
		}
	}
}

func TestCursorMatchesOracle(t *testing.T) {
	c, _ := loadCorpus(t)
	for _, item := range c.Cursor.Validate {
		if got := ValidateCursor(item.In); got != item.Valid {
			t.Errorf("ValidateCursor(%q) = %v, oracle %v", item.In, got, item.Valid)
		}
	}
	for _, item := range c.Cursor.Show {
		got, ok := ParseShowCursor(item.In)
		switch {
		case item.Out == nil && ok:
			t.Errorf("ParseShowCursor(%q) = %q, oracle none", item.In, got)
		case item.Out != nil && !ok:
			t.Errorf("ParseShowCursor(%q) = none, oracle %q", item.In, *item.Out)
		case item.Out != nil && got != *item.Out:
			t.Errorf("ParseShowCursor(%q) = %q, oracle %q", item.In, got, *item.Out)
		}
	}
}

func TestNormalizeMatchesOracle(t *testing.T) {
	c, _ := loadCorpus(t)
	for _, item := range c.Text.Normalize {
		text, level := NormalizeMessage(item.In)
		wantText, _ := item.Out[0].(string)
		var wantLevel string
		if len(item.Out) > 1 && item.Out[1] != nil {
			wantLevel, _ = item.Out[1].(string)
		}
		if text != wantText {
			t.Errorf("NormalizeMessage(%q) text = %q, oracle %q", item.In, text, wantText)
		}
		if level != wantLevel {
			t.Errorf("NormalizeMessage(%q) level = %q, oracle %q", item.In, level, wantLevel)
		}
	}
}

func TestAssessMatchesOracle(t *testing.T) {
	c, _ := loadCorpus(t)
	for _, item := range c.Text.Assess {
		verdict := Assess(item.Message, item.Priority)
		got := verdictMap(verdict)
		want := normalizeNumbers(item.Out)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("Assess(%q, %v)\n  go:     %v\n  oracle: %v",
				item.Message, item.Priority, got, want)
		}
	}
}

// verdictMap renders a Verdict in the oracle's dict shape so the comparison is
// field-for-field rather than by inspection.
func verdictMap(v Verdict) map[string]any {
	out := map[string]any{
		"disposition":       v.Disposition,
		"priority_unusable": v.PriorityUnusable,
		"cls":               nilIfEmpty(v.Cls),
		"proto":             nilIfEmpty(v.Proto),
		"dcls":              nilIfEmpty(v.Dcls),
		"port":              nil,
		"text":              v.Text,
	}
	if v.HavePort {
		// A string, not json.Number: the oracle side is normalized the same way,
		// so the comparison is on the VALUE rather than on which numeric type
		// each decoder happened to produce.
		out["port"] = fmt.Sprintf("%d", v.Port)
	}
	if v.Counter == "" {
		out["counter"] = nil
	} else {
		out["counter"] = v.Counter
	}
	return out
}

func nilIfEmpty(value string) any {
	if value == "" {
		return nil
	}
	return value
}

// normalizeNumbers rewrites json.Number to its literal string so two decodes of
// the same JSON compare equal regardless of which numeric type they landed in.
func normalizeNumbers(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(typed))
		for key, member := range typed {
			out[key] = normalizeNumbers(member)
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for i, member := range typed {
			out[i] = normalizeNumbers(member)
		}
		return out
	case json.Number:
		return typed.String()
	}
	return value
}

func TestTemplateMatchesOracle(t *testing.T) {
	c, _ := loadCorpus(t)
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	for _, item := range c.Text.Template {
		text, _ := NormalizeMessage(item.In)
		template := BuildTemplate(text)
		if template != item.Template {
			t.Errorf("BuildTemplate(%q) = %q, oracle %q", item.In, template, item.Template)
		}
		if got := ResidualUnsafe(template); got != item.Residual {
			t.Errorf("ResidualUnsafe(%q) = %v, oracle %v", template, got, item.Residual)
		}
		if got := Fingerprint(key, template); got != item.Fp {
			t.Errorf("Fingerprint(%q) = %q, oracle %q", template, got, item.Fp)
		}
	}
}

func TestSchemaMatchesOracle(t *testing.T) {
	c, _ := loadCorpus(t)
	for index, item := range c.Schema.Header {
		if got := ValidateHeader(decodeRaw(t, item.Obj)); got != item.Valid {
			t.Errorf("header case %d: ValidateHeader = %v, oracle %v (%s)",
				index, got, item.Valid, string(item.Obj))
		}
	}
	for index, item := range c.Schema.Event {
		if got := ValidateEvent(decodeRaw(t, item.Obj)); got != item.Valid {
			t.Errorf("event case %d: ValidateEvent = %v, oracle %v (%s)",
				index, got, item.Valid, string(item.Obj))
		}
	}
	for index, item := range c.Schema.Exchange {
		got := ParseExchangeText(item.Body, item.Seq)
		want := ""
		if item.Code != nil {
			want = *item.Code
		}
		if got != want {
			t.Errorf("exchange case %d: ParseExchangeText = %q, oracle %q (body %q)",
				index, got, want, item.Body)
		}
	}
}

func TestStateGrammarMatchesOracle(t *testing.T) {
	c, _ := loadCorpus(t)
	for index, item := range c.State.Grammar {
		var got bool
		switch item.Kind {
		case "committed":
			committed, ok := parseCommitted(item.Obj)
			got = ok && ValidateCommitted(committed)
		case "pending":
			pending, ok := parsePending(item.Obj)
			got = ok && ValidatePending(pending)
		default:
			t.Fatalf("unknown grammar kind %q", item.Kind)
		}
		if got != item.Valid {
			t.Errorf("%s case %d: valid = %v, oracle %v (%v)",
				item.Kind, index, got, item.Valid, item.Obj)
		}
	}
}

func TestRecoveryMatchesOracle(t *testing.T) {
	c, _ := loadCorpus(t)
	const otherRun = "ffffffffffffffffffffffffffffffff"
	for _, item := range c.State.Recovery {
		dir := t.TempDir()
		var pending *Pending
		if item.Pending != nil {
			parsed, ok := parsePending(item.Pending)
			if !ok {
				t.Fatalf("%s: pending does not parse", item.Name)
			}
			pending = &parsed
		}
		for _, seq := range item.Durable {
			run := otherRun
			if item.HeaderOK && pending != nil && seq == pending.Seq {
				run = pending.Run
			}
			body, err := encodeObject(sortedObject(
				"t", pyval.VString("h"),
				"v", pyval.VInt(1), "cv", pyval.VInt(1),
				"seq", pyval.VInt(seq), "run", pyval.VString(run),
				"epoch", pyval.VInt(1), "boundary", pyval.VString("NONE"),
				"lines", pyval.VInt(0), "eligible", pyval.VInt(0),
				"info_dropped", pyval.VInt(0), "nomatch_dropped", pyval.VInt(0),
				"priority_unusable", pyval.VInt(0), "pfail", pyval.VInt(0),
				"limited", pyval.VInt(0),
			))
			if err != nil {
				t.Fatalf("%s: encode header: %v", item.Name, err)
			}
			if err := os.WriteFile(filepath.Join(dir, EVFilename(seq)),
				append(body, '\n'), 0o600); err != nil {
				t.Fatalf("%s: write durable file: %v", item.Name, err)
			}
		}
		var committed *Committed
		if item.Committed != nil {
			parsed, ok := parseCommitted(item.Committed)
			if !ok {
				t.Fatalf("%s: committed does not parse", item.Name)
			}
			committed = &parsed
		}
		durable := map[int64]struct{}{}
		for _, seq := range item.Durable {
			durable[seq] = struct{}{}
		}
		row, action := EvaluateRecovery(committed, pending, durable, dir)
		if row != item.Row || action != item.Action {
			t.Errorf("%s: got row %d/%s, oracle %d/%s",
				item.Name, row, action, item.Row, item.Action)
		}
	}
}

func TestBatchMatchesOracle(t *testing.T) {
	_, batches := loadCorpus(t)
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	for _, item := range batches {
		batch := NewBatch(key, nil)
		ts := item.BaseTS
		for _, step := range item.Steps {
			ts += 0.25
			message, _ := step[1].(string)
			priority := step[2]
			batch.Lines++
			batch.Processed++
			if err := batch.Absorb(Assess(message, priority), ts); err != nil {
				t.Fatalf("%s: absorb: %v", item.Name, err)
			}
		}
		body, err := batch.ExchangeBody(item.Seq, item.Run, Pending{
			Epoch: item.Epoch, Boundary: item.Boundary,
		})
		if err != nil {
			t.Fatalf("%s: exchange body: %v", item.Name, err)
		}
		if string(body) != item.Body {
			t.Errorf("%s: body differs\n  go:     %q\n  oracle: %q",
				item.Name, string(body), item.Body)
		}
		got := []int64{
			batch.Lines, batch.Processed, batch.Pfail, batch.Eligible,
			batch.InfoDropped, batch.NomatchDropped, batch.PriorityUnusable,
			batch.Limited,
		}
		want := []int64{
			item.Counters.Lines, item.Counters.Processed, item.Counters.Pfail,
			item.Counters.Eligible, item.Counters.InfoDropped,
			item.Counters.NomatchDropped, item.Counters.PriorityUnusable,
			item.Counters.Limited,
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: counters\n  go:     %v\n  oracle: %v", item.Name, got, want)
		}
	}
}

func TestSettleMatchesOracle(t *testing.T) {
	c, _ := loadCorpus(t)
	for _, item := range c.Settle.Cases {
		dir := t.TempDir()
		for _, file := range item.Files {
			path := filepath.Join(dir, fmt.Sprintf("ev-%d.jsonl", file.Seq))
			if err := os.WriteFile(path, []byte(file.Body), 0o600); err != nil {
				t.Fatalf("%s: write file: %v", item.Name, err)
			}
		}
		var applied []map[string]any
		result, err := Settle(dir, item.Terminal, SettleHooks{Apply: func(header map[string]any, records []map[string]any, seq int64) error {
			if item.FailAt != nil && seq == *item.FailAt {
				return fmt.Errorf("apply refused")
			}
			run, _ := header["run"].(string)
			applied = append(applied, map[string]any{
				"seq":     json.Number(fmt.Sprintf("%d", seq)),
				"records": json.Number(fmt.Sprintf("%d", len(records))),
				"run":     run,
			})
			return nil
		}})
		if err != nil {
			t.Fatalf("%s: settle: %v", item.Name, err)
		}
		if result.Terminal != item.Result.Terminal ||
			result.Gaps != item.Result.Gaps ||
			result.Rejected != item.Result.Rejected ||
			result.Consumed != item.Result.Consumed {
			t.Errorf("%s: got terminal=%d gaps=%d rejected=%d consumed=%d, oracle %d/%d/%d/%d",
				item.Name, result.Terminal, result.Gaps, result.Rejected,
				result.Consumed, item.Result.Terminal, item.Result.Gaps,
				item.Result.Rejected, item.Result.Consumed)
		}
		if !sameOptionalInt(result.LastConsumed, item.Result.LastConsumed) {
			t.Errorf("%s: last_consumed = %v, oracle %v",
				item.Name, deref(result.LastConsumed), deref(item.Result.LastConsumed))
		}
		if !sameOptionalInt(result.BlockedAt, item.Result.BlockedAt) {
			t.Errorf("%s: blocked_at = %v, oracle %v",
				item.Name, deref(result.BlockedAt), deref(item.Result.BlockedAt))
		}
		gotCodes := map[string]string{}
		for seq, code := range result.RejectedCodes {
			gotCodes[fmt.Sprintf("%d", seq)] = code
		}
		if len(item.Result.RejectedCodes) != 0 || len(gotCodes) != 0 {
			if !reflect.DeepEqual(gotCodes, item.Result.RejectedCodes) {
				t.Errorf("%s: rejected codes = %v, oracle %v",
					item.Name, gotCodes, item.Result.RejectedCodes)
			}
		}
		var wantApplied []map[string]any
		for _, entry := range item.Applied {
			wantApplied = append(wantApplied, map[string]any{
				"seq":     json.Number(fmt.Sprintf("%d", entry.Seq)),
				"records": json.Number(fmt.Sprintf("%d", entry.Records)),
				"run":     entry.Run,
			})
		}
		if len(wantApplied) != 0 || len(applied) != 0 {
			if !reflect.DeepEqual(applied, wantApplied) {
				t.Errorf("%s: applied = %v, oracle %v", item.Name, applied, wantApplied)
			}
		}
	}
}

func sameOptionalInt(a, b *int64) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func deref(value *int64) any {
	if value == nil {
		return nil
	}
	return *value
}

// TestUnreadableExchangeDirIsNotAnEmptyOne pins the B7-B distinction.
//
// Collapsing the two would freeze ingest at its current terminal while looking
// exactly like a healthy pass -- the failure mode this whole separation exists to
// prevent.
func TestUnreadableExchangeDirIsNotAnEmptyOne(t *testing.T) {
	c, _ := loadCorpus(t)
	if c.Settle.UnreadableDir != "ExchangeDirUnreadable" {
		t.Fatalf("corpus records %q; the oracle no longer raises", c.Settle.UnreadableDir)
	}
	missing := filepath.Join(t.TempDir(), "does-not-exist")
	if _, err := Settle(missing, 0, SettleHooks{Apply: func(map[string]any, []map[string]any, int64) error {
		return nil
	}}); err != ErrExchangeDirUnreadable {
		t.Fatalf("missing dir: err = %v, want ErrExchangeDirUnreadable", err)
	}
	// An empty but readable directory is a clean pass, not a failure.
	if result, err := Settle(t.TempDir(), 0, SettleHooks{Apply: func(map[string]any, []map[string]any, int64) error {
		return nil
	}}); err != nil || result.Terminal != 0 || result.Consumed != 0 {
		t.Fatalf("empty dir: result=%+v err=%v", result, err)
	}
}

// TestLiveOracleMatchesGolden re-runs gen_journalcases.py and compares it to the
// checked-in golden.
//
// TestProvenanceMatchesCheckout proves the golden came from the current sources;
// this proves the generator itself is deterministic, so a reviewer can trust that
// the recorded answer was not hand-edited.
func TestLiveOracleMatchesGolden(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		python, err = exec.LookPath("python")
	}
	if err != nil {
		t.Skip("no python interpreter on PATH; the golden was verified by provenance hashes")
	}
	// The corpus records the interpreter minor in its provenance block, so a replay
	// under another minor differs in those bytes and nowhere else. That is a
	// precondition of the comparison, not a parity failure.
	decoded, _ := loadCorpus(t)
	if want := decoded.Provenance.Python; want != "" {
		got, err := corpusdigest.InterpreterMinor(python)
		if err != nil {
			t.Fatalf("ask %s for its version: %v", python, err)
		}
		if got != want {
			t.Skipf("corpus was generated by CPython %s and this interpreter is %s; "+
				"byte parity is only defined on the recorded minor", want, got)
		}
	}
	golden, err := os.ReadFile(filepath.Join("testdata", "journalcases.json"))
	if err != nil {
		t.Fatalf("read golden: %v", err)
	}
	cmd := exec.Command(python, "gen_journalcases.py")
	cmd.Dir = filepath.Join("testdata")
	cmd.Env = append(os.Environ(), "TMPDIR=/tmp", "PYTHONHASHSEED=0")
	fresh, err := cmd.Output()
	if err != nil {
		t.Fatalf("run oracle: %v", err)
	}
	if len(fresh) == 0 {
		t.Fatal("oracle produced no output")
	}
	if string(fresh) != string(golden) {
		t.Fatalf("live oracle output differs from the golden (%d vs %d bytes); regenerate testdata/journalcases.json",
			len(fresh), len(golden))
	}
}
