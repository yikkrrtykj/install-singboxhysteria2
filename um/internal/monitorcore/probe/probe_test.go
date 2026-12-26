package probe

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/internal/corpusdigest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// corpus mirrors testdata/probecases.json, which gen_probecases.py produces by
// running the shipped diagnostics package.
type corpus struct {
	Provenance struct {
		Python  string            `json:"python"`
		Sources map[string]string `json:"sources"`
	} `json:"provenance"`
	IPGate struct {
		IPs []struct {
			In  string  `json:"in"`
			Out *string `json:"out"`
		} `json:"ips"`
		Changes []struct {
			Previous *string `json:"previous"`
			Current  *string `json:"current"`
			Out      string  `json:"out"`
		} `json:"changes"`
		Tables map[string]struct {
			PrivateNetworks           []string `json:"private_networks"`
			PrivateNetworksExceptions []string `json:"private_networks_exceptions"`
			PublicNetwork             []string `json:"public_network"`
		} `json:"tables"`
		Grids []struct {
			Network     string   `json:"network"`
			Step        int      `json:"step"`
			Total       int      `json:"total"`
			GlobalCount int      `json:"global_count"`
			NonGlobal   []string `json:"non_global"`
		} `json:"grids"`
	} `json:"ipgate"`
	Slots struct {
		ProbeSlot []struct {
			Code any            `json:"code"`
			Out  map[string]any `json:"out"`
		} `json:"probe_slot"`
		EgressSlot []struct {
			Code any            `json:"code"`
			Out  map[string]any `json:"out"`
		} `json:"egress_slot"`
		OKSlot []struct {
			MS  float64        `json:"ms"`
			Out map[string]any `json:"out"`
		} `json:"ok_slot"`
		Normalize []struct {
			In            map[string]any `json:"in"`
			Probe         map[string]any `json:"probe"`
			Egress        map[string]any `json:"egress"`
			EgressPrivate map[string]any `json:"egress_private"`
			EgressNone    map[string]any `json:"egress_none"`
		} `json:"normalize"`
		Dark map[string]map[string]any `json:"dark"`
	} `json:"slots"`
	EgressAnswer []struct {
		Body string  `json:"body"`
		IP   *string `json:"ip"`
		Code string  `json:"code"`
	} `json:"egress_answer"`
	UDP struct {
		Queries []struct {
			Name        string `json:"name"`
			OK          bool   `json:"ok"`
			Hex         string `json:"hex"`
			QuestionHex string `json:"question_hex"`
		} `json:"queries"`
		Replies []struct {
			Label string `json:"label"`
			Code  string `json:"code"`
		} `json:"replies"`
	} `json:"udp"`
	Specs struct {
		DNS []struct {
			Hostname any    `json:"hostname"`
			Out      string `json:"out"`
		} `json:"dns"`
		HTTPS []struct {
			Host string `json:"host"`
			Port int    `json:"port"`
			Path string `json:"path"`
			Out  string `json:"out"`
		} `json:"https"`
		UDP []struct {
			Resolver string `json:"resolver"`
			Query    string `json:"query"`
			Port     int    `json:"port"`
			Out      string `json:"out"`
		} `json:"udp"`
		Statuses []struct {
			Statuses []int  `json:"statuses"`
			Out      string `json:"out"`
		} `json:"statuses"`
	} `json:"specs"`
	Cycle struct {
		Dark struct {
			V      int                       `json:"v"`
			Slots  map[string]map[string]any `json:"-"`
			DNS    map[string]any            `json:"dns"`
			HTTPS  map[string]any            `json:"https"`
			UDP    map[string]any            `json:"udp"`
			Egress map[string]any            `json:"egress"`
		} `json:"dark"`
		CycleIDs []struct {
			In    any  `json:"in"`
			Kept  bool `json:"kept"`
			Shape bool `json:"shape"`
		} `json:"cycle_ids"`
	} `json:"cycle"`
	Targets []struct {
		Name       string  `json:"name"`
		Source     string  `json:"source"`
		Startup    *string `json:"startup"`
		Enabled    bool    `json:"enabled"`
		Production bool    `json:"production"`
	} `json:"targets"`
}

func loadProbeCorpus(t *testing.T) *corpus {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "probecases.json"))
	if err != nil {
		t.Fatalf("read corpus: %v", err)
	}
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.UseNumber()
	var c corpus
	if err := decoder.Decode(&c); err != nil {
		t.Fatalf("decode corpus: %v", err)
	}
	return &c
}

// TestProbeProvenance refuses to run against a corpus from a different oracle.
func TestProbeProvenance(t *testing.T) {
	c := loadProbeCorpus(t)
	repo := filepath.Join("..", "..", "..", "..")
	for rel, want := range c.Provenance.Sources {
		got, err := corpusdigest.SourceDigest(filepath.Join(repo, "monitor-v2", filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("read oracle source %s: %v", rel, err)
		}
		if got != want {
			t.Fatalf("%s changed since the corpus was generated; regenerate testdata/probecases.json", rel)
		}
	}
}

// TestLiveProbeOracleMatchesGolden re-runs the generator and requires byte
// equality, so the checked-in golden cannot have been hand-edited.
func TestLiveProbeOracleMatchesGolden(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		python, err = exec.LookPath("python")
	}
	if err != nil {
		t.Skip("no python interpreter on PATH")
	}
	// A byte comparison against this corpus is only defined on the interpreter that
	// generated it. Two things in it are CPython-release-dependent rather than
	// ours: `ipaddress` carries its private/reserved/global tables inside the
	// stdlib, and the provenance block records the minor itself. Saying that out
	// loud beats reporting "parity broken" for an interpreter mismatch -- the
	// pinned job in um-go-monitor-core.yml is where this test must actually run,
	// and that job fails on any SKIP.
	if want := loadProbeCorpus(t).Provenance.Python; want != "" {
		got, err := corpusdigest.InterpreterMinor(python)
		if err != nil {
			t.Fatalf("ask %s for its version: %v", python, err)
		}
		if got != want {
			t.Skipf("corpus was generated by CPython %s and this interpreter is %s; "+
				"byte parity is only defined on the recorded minor", want, got)
		}
	}
	golden, err := os.ReadFile(filepath.Join("testdata", "probecases.json"))
	if err != nil {
		t.Fatalf("read golden: %v", err)
	}
	cmd := exec.Command(python, "gen_probecases.py")
	cmd.Dir = filepath.Join("testdata")
	cmd.Env = append(os.Environ(), "TMPDIR=/tmp", "PYTHONHASHSEED=0")
	fresh, err := cmd.Output()
	if err != nil {
		t.Fatalf("run oracle: %v", err)
	}
	if string(fresh) != string(golden) {
		t.Fatalf("live oracle output differs from the golden (%d vs %d bytes)", len(fresh), len(golden))
	}
}

// slotJSON renders a Slot the way the CORPUS generator normalises a slot
// (gen_probecases.slot_json): always four members, ip possibly null.
//
// That is the corpus's projection, not the wire shape. The shipped document is
// produced by Result.MarshalJSON, which deliberately gives the egress slot a
// member the other three do not have; wireResult below is what pins that.
func slotJSON(slot Slot) map[string]any {
	out := map[string]any{
		"status":     slot.Status,
		"error_code": slot.ErrorCode,
		"latency_ms": nil,
		"ip":         nil,
	}
	if slot.LatencyMS != nil {
		out["latency_ms"] = json.Number(fmt.Sprintf("%d", *slot.LatencyMS))
	}
	if slot.IP != nil {
		out["ip"] = *slot.IP
	}
	return out
}

// wireResult marshals a result through the real serialiser and decodes it back
// with UseNumber, so the comparison sees the document a consumer would see rather
// than a struct this test built.
func wireResult(t *testing.T, result Result) map[string]any {
	t.Helper()
	raw, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("marshal result: %v", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var doc map[string]any
	if err := decoder.Decode(&doc); err != nil {
		t.Fatalf("decode result %s: %v", raw, err)
	}
	return doc
}

func normalizeProbeJSON(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		out := map[string]any{}
		for key, member := range typed {
			out[key] = normalizeProbeJSON(member)
		}
		return out
	case json.Number:
		return typed.String()
	}
	return value
}

func TestCanonicalIPMatchesOracle(t *testing.T) {
	c := loadProbeCorpus(t)
	for _, item := range c.IPGate.IPs {
		value := item.In
		got := canonicalIP(&value)
		switch {
		case item.Out == nil && got != nil:
			t.Errorf("canonicalIP(%q) = %q, oracle nil", item.In, *got)
		case item.Out != nil && got == nil:
			t.Errorf("canonicalIP(%q) = nil, oracle %q", item.In, *item.Out)
		case item.Out != nil && *got != *item.Out:
			t.Errorf("canonicalIP(%q) = %q, oracle %q", item.In, *got, *item.Out)
		}
	}
	for _, item := range c.IPGate.Changes {
		if got := ClassifyEgressChange(item.Previous, item.Current); got != item.Out {
			t.Errorf("ClassifyEgressChange(%q, %q) = %q, oracle %q",
				derefText(item.Previous), derefText(item.Current), got, item.Out)
		}
	}
}

func derefText(value *string) string {
	if value == nil {
		return "<nil>"
	}
	return *value
}

// TestGlobalityTablesMatchOracle pins the compiled tables to the oracle's own
// tables.
//
// The address list above can only test the addresses somebody thought of. This test
// closes that gap from the other end: if the two prefix sets are equal, the gate
// agrees on EVERY address, not just on 91 of them. It is also the test that will
// fail the day a Python release moves a range -- which is exactly when a port
// silently starts disagreeing with its oracle.
func TestGlobalityTablesMatchOracle(t *testing.T) {
	c := loadProbeCorpus(t)
	for _, family := range []struct {
		name   string
		is4    bool
		public []string
	}{
		{"ipv4", true, prefixesText(sharedAddressSpace)},
		{"ipv6", false, nil},
	} {
		want, ok := c.IPGate.Tables[family.name]
		if !ok {
			t.Fatalf("corpus has no %s table", family.name)
		}
		gotPrivate := filterFamily(notGlobalPrefixes, family.is4)
		gotExceptions := filterFamily(notGlobalExceptions, family.is4)
		if diff := setDiff(gotPrivate, want.PrivateNetworks); diff != "" {
			t.Errorf("%s private tables differ:\n%s", family.name, diff)
		}
		if diff := setDiff(gotExceptions, want.PrivateNetworksExceptions); diff != "" {
			t.Errorf("%s exception tables differ:\n%s", family.name, diff)
		}
		if diff := setDiff(family.public, want.PublicNetwork); diff != "" {
			t.Errorf("%s public-network table differs:\n%s", family.name, diff)
		}
	}
}

// TestGlobalityGridMatchesOracle walks whole blocks of the address space and
// compares the ACCEPT/REJECT verdicts, not just the table text.
//
// The tables test above proves the data is the same; this proves the function uses
// it the way the oracle does -- exceptions before private ranges, the shared
// address space only for IPv4, the IPv4-mapped delegation. A port can hold the
// right tables and still get those three orderings wrong.
func TestGlobalityGridMatchesOracle(t *testing.T) {
	c := loadProbeCorpus(t)
	if len(c.IPGate.Grids) == 0 {
		t.Fatal("corpus carries no globality grids")
	}
	for _, grid := range c.IPGate.Grids {
		prefix := netip.MustParsePrefix(grid.Network)
		// The grid is "every /step block INSIDE this network", so the number of
		// blocks is fixed by how much of the network the step subdivides, and the
		// offset between consecutive block addresses is the remaining host bits.
		blockBits := grid.Step - prefix.Bits()
		shift := prefix.Addr().BitLen() - grid.Step
		if blockBits < 0 || shift < 0 || blockBits > 20 {
			t.Fatalf("grid %s at /%d is not walkable here", grid.Network, grid.Step)
		}
		count := 1 << blockBits
		if count != grid.Total {
			t.Fatalf("grid %s at /%d walks %d blocks, corpus says %d",
				grid.Network, grid.Step, count, grid.Total)
		}
		wantNonGlobal := map[string]struct{}{}
		for _, item := range grid.NonGlobal {
			wantNonGlobal[item] = struct{}{}
		}
		global := 0
		for index := 0; index < count; index++ {
			addr := blockAddress(prefix.Addr(), index, uint(shift))
			text := addr.String()
			_, wantBlocked := wantNonGlobal[text]
			got := isGlobal(addr)
			if got == wantBlocked {
				t.Errorf("grid %s at /%d: isGlobal(%s) = %v, oracle %v",
					grid.Network, grid.Step, text, got, !wantBlocked)
				continue
			}
			if got {
				global++
			}
		}
		if global != grid.GlobalCount {
			t.Errorf("grid %s at /%d: %d global blocks, corpus says %d",
				grid.Network, grid.Step, global, grid.GlobalCount)
		}
	}
}

// blockAddress returns the network address of block `index`, where consecutive
// blocks are `shift` host bits apart.
func blockAddress(base netip.Addr, index int, shift uint) netip.Addr {
	if base.Is4() {
		v4 := base.As4()
		var raw [4]byte
		value := binary.BigEndian.Uint32(v4[:]) + uint32(index)<<shift
		binary.BigEndian.PutUint32(raw[:], value)
		return netip.AddrFrom4(raw)
	}
	raw := base.As16()
	high := binary.BigEndian.Uint64(raw[0:8])
	low := binary.BigEndian.Uint64(raw[8:16])
	if shift >= 64 {
		high += uint64(index) << (shift - 64)
	} else {
		low += uint64(index) << shift
	}
	binary.BigEndian.PutUint64(raw[0:8], high)
	binary.BigEndian.PutUint64(raw[8:16], low)
	return netip.AddrFrom16(raw)
}

func prefixesText(prefixes []netip.Prefix) []string {
	out := make([]string, 0, len(prefixes))
	for _, prefix := range prefixes {
		out = append(out, prefix.String())
	}
	return out
}

func filterFamily(prefixes []netip.Prefix, is4 bool) []string {
	out := []string{}
	for _, prefix := range prefixes {
		if prefix.Addr().Is4() == is4 {
			out = append(out, prefix.String())
		}
	}
	return out
}

// setDiff reports the symmetric difference of two prefix lists, or "" when the
// sets are equal. Order is not part of the contract; membership is.
func setDiff(got, want []string) string {
	seen := map[string]struct{}{}
	for _, item := range got {
		seen[item] = struct{}{}
	}
	wanted := map[string]struct{}{}
	for _, item := range want {
		wanted[item] = struct{}{}
	}
	var problems []string
	for item := range seen {
		if _, ok := wanted[item]; !ok {
			problems = append(problems, "  port has "+item+", oracle does not")
		}
	}
	for item := range wanted {
		if _, ok := seen[item]; !ok {
			problems = append(problems, "  oracle has "+item+", port does not")
		}
	}
	sort.Strings(problems)
	return strings.Join(problems, "\n")
}

func TestSlotBuildersMatchOracle(t *testing.T) {
	c := loadProbeCorpus(t)
	for _, item := range c.Slots.ProbeSlot {
		code, _ := item.Code.(string)
		got := normalizeProbeJSON(slotJSON(probeSlot(code)))
		if !reflect.DeepEqual(got, normalizeProbeJSON(item.Out)) {
			t.Errorf("probeSlot(%v) = %v, oracle %v", item.Code, got, item.Out)
		}
	}
	for _, item := range c.Slots.EgressSlot {
		code, _ := item.Code.(string)
		got := normalizeProbeJSON(slotJSON(egressSlot(code)))
		if !reflect.DeepEqual(got, normalizeProbeJSON(item.Out)) {
			t.Errorf("egressSlot(%v) = %v, oracle %v", item.Code, got, item.Out)
		}
	}
	for _, item := range c.Slots.OKSlot {
		got := normalizeProbeJSON(slotJSON(okSlot(item.MS)))
		if !reflect.DeepEqual(got, normalizeProbeJSON(item.Out)) {
			t.Errorf("okSlot(%v) = %v, oracle %v", item.MS, got, item.Out)
		}
	}
	dark := darkSlots()
	for _, slot := range Slots {
		got := normalizeProbeJSON(slotJSON(dark[slot]))
		if !reflect.DeepEqual(got, normalizeProbeJSON(c.Slots.Dark[slot])) {
			t.Errorf("darkSlots()[%q] = %v, oracle %v", slot, got, c.Slots.Dark[slot])
		}
	}
}

// TestNormalizeGatesMatchOracle covers the final closed-shape gates.
//
// Cases whose latency is a float, a bool or a string are skipped: the port's Slot
// type cannot represent them, which is the point of a typed port -- the oracle
// needs a runtime check for a shape that is unrepresentable here.
func TestNormalizeGatesMatchOracle(t *testing.T) {
	c := loadProbeCorpus(t)
	checked := 0
	for _, item := range c.Slots.Normalize {
		latency, representable := probeLatency(item.In["latency_ms"])
		if !representable {
			continue
		}
		status, _ := item.In["status"].(string)
		code, _ := item.In["error_code"].(string)
		slot := Slot{Status: status, ErrorCode: code, LatencyMS: latency}
		got := normalizeProbeJSON(slotJSON(normalizeProbe(slot)))
		if !reflect.DeepEqual(got, normalizeProbeJSON(item.Probe)) {
			t.Errorf("normalizeProbe(%v) = %v, oracle %v", item.In, got, item.Probe)
		}
		withPublic := slot
		public := "1.1.1.1"
		withPublic.IP = &public
		got = normalizeProbeJSON(slotJSON(normalizeEgress(withPublic)))
		if !reflect.DeepEqual(got, normalizeProbeJSON(item.Egress)) {
			t.Errorf("normalizeEgress(%v, 1.1.1.1) = %v, oracle %v", item.In, got, item.Egress)
		}
		withPrivate := slot
		private := "10.0.0.1"
		withPrivate.IP = &private
		got = normalizeProbeJSON(slotJSON(normalizeEgress(withPrivate)))
		if !reflect.DeepEqual(got, normalizeProbeJSON(item.EgressPrivate)) {
			t.Errorf("normalizeEgress(%v, 10.0.0.1) = %v, oracle %v", item.In, got, item.EgressPrivate)
		}
		got = normalizeProbeJSON(slotJSON(normalizeEgress(slot)))
		if !reflect.DeepEqual(got, normalizeProbeJSON(item.EgressNone)) {
			t.Errorf("normalizeEgress(%v, nil) = %v, oracle %v", item.In, got, item.EgressNone)
		}
		checked++
	}
	if checked == 0 {
		t.Fatal("no normalize cases were checked; the corpus shape changed")
	}
}

// probeLatency maps a corpus latency to a Slot latency, reporting whether the
// value is representable at all.
func probeLatency(value any) (*int64, bool) {
	switch typed := value.(type) {
	case nil:
		return nil, true
	case json.Number:
		n, err := typed.Int64()
		if err != nil {
			return nil, false
		}
		return &n, true
	case bool:
		return nil, false
	}
	return nil, false
}

func TestEgressAnswerMatchesOracle(t *testing.T) {
	c := loadProbeCorpus(t)
	for _, item := range c.EgressAnswer {
		body := latin1Bytes(item.Body)
		address, code := parseEgressAnswer(body)
		if code != item.Code {
			t.Errorf("parseEgressAnswer(%q) code = %q, oracle %q", item.Body, code, item.Code)
			continue
		}
		switch {
		case item.IP == nil && address != nil:
			t.Errorf("parseEgressAnswer(%q) = %q, oracle nil", item.Body, *address)
		case item.IP != nil && address == nil:
			t.Errorf("parseEgressAnswer(%q) = nil, oracle %q", item.Body, *item.IP)
		case item.IP != nil && *address != *item.IP:
			t.Errorf("parseEgressAnswer(%q) = %q, oracle %q", item.Body, *address, *item.IP)
		}
	}
}

// latin1Bytes reverses the corpus's latin-1 transport encoding for a body, so a
// non-UTF-8 answer can still be exercised.
func latin1Bytes(text string) []byte {
	out := make([]byte, 0, len(text))
	for i := 0; i < len(text); i++ {
		out = append(out, text[i])
	}
	return out
}

func TestUDPEncodingMatchesOracle(t *testing.T) {
	c := loadProbeCorpus(t)
	for _, item := range c.UDP.Queries {
		packet, ok := udpEncodeQuery(item.Name, 0x1234)
		if ok != item.OK {
			t.Errorf("udpEncodeQuery(%q) ok = %v, oracle %v", item.Name, ok, item.OK)
			continue
		}
		if !ok {
			continue
		}
		if got := hex.EncodeToString(packet); got != item.Hex {
			t.Errorf("udpEncodeQuery(%q) = %s, oracle %s", item.Name, got, item.Hex)
		}
		if got := hex.EncodeToString(packet[12:]); got != item.QuestionHex {
			t.Errorf("udpEncodeQuery(%q) question = %s, oracle %s", item.Name, got, item.QuestionHex)
		}
	}
}

// TestUDPReplyClassificationMatchesOracle replays the same synthetic datagrams the
// oracle classified.
//
// The datagrams are rebuilt here rather than shipped as hex in the corpus because
// the interesting property is the CLASSIFICATION, and rebuilding them keeps the
// test readable: each case names the contract clause it breaks.
func TestUDPReplyClassificationMatchesOracle(t *testing.T) {
	c := loadProbeCorpus(t)
	question := mustQuestion(t, "example.com")
	good := append([]byte{0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01,
		0x00, 0x00, 0x00, 0x00}, question...)
	good = append(good, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01,
		0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 0x01, 0x01, 0x01, 0x01)

	cases := map[string]struct {
		data     []byte
		queryID  uint16
		maxBytes int
	}{
		"good":                {good, 0x1234, 2048},
		"short":               {[]byte{0x12, 0x34}, 0x1234, 2048},
		"wrong-id":            {append([]byte{0x99, 0x99}, good[2:]...), 0x1234, 2048},
		"no-qr":               {replace(good, 2, 0x01, 0x80), 0x1234, 2048},
		"qd-zero":             {replace(good, 4, 0x00, 0x00), 0x1234, 2048},
		"truncated-flag":      {replace(good, 2, 0x83, 0x80), 0x1234, 2048},
		"rcode-nxdomain":      {replace(good, 3, 0x83), 0x1234, 2048},
		"rcode-servfail":      {replace(good, 3, 0x82), 0x1234, 2048},
		"question-mismatch":   {append(append([]byte{}, good[:12]...), append([]byte{0x07, 'o', 't', 'h', 'e', 'r', 0x03, 'c', 'o', 'm', 0x00}, good[12+len(question):]...)...), 0x1234, 2048},
		"too-large":           {good, 0x1234, 8},
		"exact-question-only": {append([]byte{0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, question...), 0x1234, 2048},
		"extra-bytes-ok":      {append(append([]byte{}, good...), 0x00, 0x00), 0x1234, 2048},
		"header-only":         {[]byte{0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, 0x1234, 2048},
	}
	if len(cases) != len(c.UDP.Replies) {
		t.Fatalf("case count %d, corpus %d", len(cases), len(c.UDP.Replies))
	}
	for _, item := range c.UDP.Replies {
		spec, ok := cases[item.Label]
		if !ok {
			t.Fatalf("corpus labels %q which this test does not build", item.Label)
		}
		got := udpClassifyReply(spec.data, spec.queryID, spec.maxBytes, question)
		if got != item.Code {
			t.Errorf("udpClassifyReply(%s) = %q, oracle %q", item.Label, got, item.Code)
		}
	}
}

// replace returns a copy of data with bytes overwritten at offset.
func replace(data []byte, offset int, values ...byte) []byte {
	out := append([]byte{}, data...)
	copy(out[offset:], values)
	return out
}

func mustQuestion(t *testing.T, name string) []byte {
	t.Helper()
	packet, ok := udpEncodeQuery(name, 0x1234)
	if !ok {
		t.Fatalf("cannot encode %q", name)
	}
	return packet[12:]
}

func TestSpecValidationMatchesOracle(t *testing.T) {
	c := loadProbeCorpus(t)
	outcome := func(err error) string {
		if err == nil {
			return "ok"
		}
		if _, ok := err.(*SpecError); ok {
			return "spec_error"
		}
		return "other"
	}
	for _, item := range c.Specs.DNS {
		hostname, ok := item.Hostname.(string)
		if !ok {
			// A non-string hostname cannot be passed to a typed constructor; the
			// oracle's SpecError is the type error, which the port expresses by not
			// having the call at all.
			if item.Out != "spec_error" {
				t.Errorf("dns hostname %v: oracle %q, port cannot express it", item.Hostname, item.Out)
			}
			continue
		}
		_, err := NewDnsProbeSpec(hostname)
		if got := outcome(err); got != item.Out {
			t.Errorf("NewDnsProbeSpec(%q) = %s, oracle %s", hostname, got, item.Out)
		}
	}
	for _, item := range c.Specs.HTTPS {
		_, err := NewHttpsProbeSpec(item.Host, item.Port, item.Path)
		if got := outcome(err); got != item.Out {
			t.Errorf("NewHttpsProbeSpec(%q,%d,%q) = %s, oracle %s",
				item.Host, item.Port, item.Path, got, item.Out)
		}
	}
	for _, item := range c.Specs.UDP {
		_, err := NewUdpProbeSpec(item.Resolver, item.Query, item.Port)
		if got := outcome(err); got != item.Out {
			t.Errorf("NewUdpProbeSpec(%q,%q,%d) = %s, oracle %s",
				item.Resolver, item.Query, item.Port, got, item.Out)
		}
	}
	for _, item := range c.Specs.Statuses {
		statuses := map[int]struct{}{}
		for _, status := range item.Statuses {
			statuses[status] = struct{}{}
		}
		_, err := requireStatuses(statuses, "allowed_statuses")
		if got := outcome(err); got != item.Out {
			t.Errorf("requireStatuses(%v) = %s, oracle %s", item.Statuses, got, item.Out)
		}
	}
}

// TestDarkCycleMatchesOracle pins the dark state: four unavailable slots and zero
// network I/O when no target is configured.
//
// It also pins the shape asymmetry the oracle's own constructors encode -- the
// three probe slots have no "ip" member, the egress slot always does -- through the
// shipped serialiser rather than through a map the test assembles itself.
func TestDarkCycleMatchesOracle(t *testing.T) {
	c := loadProbeCorpus(t)
	engine := NewEngine()
	engine.Wall = func() float64 { return 1757000000.0 }
	result := engine.RunCycle(nil, "", CycleDeadlineSeconds)
	if result.V != c.Cycle.Dark.V {
		t.Fatalf("v = %d, oracle %d", result.V, c.Cycle.Dark.V)
	}
	doc := wireResult(t, result)
	expected := map[string]map[string]any{
		"dns": c.Cycle.Dark.DNS, "https": c.Cycle.Dark.HTTPS,
		"udp": c.Cycle.Dark.UDP, "egress": c.Cycle.Dark.Egress,
	}
	for slot, want := range expected {
		got, ok := doc[slot].(map[string]any)
		if !ok {
			t.Fatalf("slot %q is missing from the document: %v", slot, doc)
		}
		if !reflect.DeepEqual(normalizeProbeJSON(got), normalizeProbeJSON(want)) {
			t.Errorf("dark slot %q = %v, oracle %v", slot, got, want)
		}
		_, hasIP := got["ip"]
		if slot == "egress" && !hasIP {
			t.Errorf("dark egress slot lost its always-present ip member: %v", got)
		}
		if slot != "egress" && hasIP {
			t.Errorf("dark slot %q grew an ip member the oracle does not emit: %v", slot, got)
		}
	}
	for _, key := range []string{"v", "epoch", "cycle_id", "dns", "https", "udp", "egress"} {
		if _, ok := doc[key]; !ok {
			t.Errorf("document is missing top-level key %q: %v", key, doc)
		}
	}
	if len(doc) != 7 {
		t.Errorf("document has %d top-level keys, want the closed 7: %v", len(doc), doc)
	}
	if got := doc["epoch"]; got != json.Number("1757000000.0") {
		t.Errorf("epoch = %v, want the float token 1757000000.0", got)
	}
}

func TestCycleIDSanitisationMatchesOracle(t *testing.T) {
	c := loadProbeCorpus(t)
	engine := NewEngine()
	engine.Wall = func() float64 { return 1757000000.0 }
	for _, item := range c.Cycle.CycleIDs {
		value, _ := item.In.(string)
		result := engine.RunCycle(nil, value, CycleDeadlineSeconds)
		kept := result.CycleID == value
		if kept != item.Kept {
			t.Errorf("cycle id %v: kept = %v, oracle %v", item.In, kept, item.Kept)
		}
		if shape := cycleIDRe.MatchString(result.CycleID); shape != item.Shape {
			t.Errorf("cycle id %v: shape = %v, oracle %v", item.In, shape, item.Shape)
		}
	}
}

// TestTargetResolutionMatchesOracle drives the opt-in document path.
func TestTargetResolutionMatchesOracle(t *testing.T) {
	c := loadProbeCorpus(t)
	documents := map[string]*string{
		"absent":           nil,
		"not-json":         strPtr("{"),
		"empty-object":     strPtr("{}"),
		"wrong-version":    strPtr(`{"v":2}`),
		"version-only":     strPtr(`{"v":1}`),
		"production":       strPtr(`{"v":1,"source":"production"}`),
		"production-extra": strPtr(`{"v":1,"source":"production","dns":{}}`),
		"production-wrong": strPtr(`{"v":1,"source":"other"}`),
		"dns-only":         strPtr(`{"v":1,"dns":{"hostname":"example.com"}}`),
		"https-only":       strPtr(`{"v":1,"https":{"host":"1.1.1.1","port":443,"path":"/"}}`),
		"udp-only":         strPtr(`{"v":1,"udp":{"resolver_host":"1.1.1.1","query_hostname":"example.com","resolver_port":53}}`),
		"egress-only":      strPtr(`{"v":1,"egress":{"host":"api.ipify.org","port":443,"path":"/"}}`),
		"extra-key":        strPtr(`{"v":1,"dns":{"hostname":"example.com"},"nope":1}`),
		"bad-dns":          strPtr(`{"v":1,"dns":{"hostname":""}}`),
		"bad-udp":          strPtr(`{"v":1,"udp":{"resolver_host":"example.com","query_hostname":"example.com"}}`),
		"empty-slots":      strPtr(`{"v":1,"dns":null}`),
		"array-doc":        strPtr(`[]`),
		"nested-array":     strPtr(`{"v":1,"dns":[]}`),
		"missing-path":     strPtr(""),
	}
	for _, item := range c.Targets {
		body, ok := documents[item.Name]
		if !ok {
			t.Fatalf("corpus names %q which this test does not build", item.Name)
		}
		path := ""
		if body != nil {
			if *body == "" {
				path = filepath.Join(t.TempDir(), "does-not-exist.json")
			} else {
				path = filepath.Join(t.TempDir(), "targets.json")
				if err := os.WriteFile(path, []byte(*body), 0o600); err != nil {
					t.Fatalf("%s: write document: %v", item.Name, err)
				}
			}
		}
		targets, source, startup := ResolveTargets(path)
		if source != item.Source {
			t.Errorf("%s: source = %q, oracle %q", item.Name, source, item.Source)
		}
		wantStartup := ""
		if item.Startup != nil {
			wantStartup = *item.Startup
		}
		if startup != wantStartup {
			t.Errorf("%s: startup = %q, oracle %q", item.Name, startup, wantStartup)
		}
		if (targets != nil) != item.Enabled {
			t.Errorf("%s: enabled = %v, oracle %v", item.Name, targets != nil, item.Enabled)
		}
		if item.Production && !sameAsProduction(targets) {
			t.Errorf("%s: not the production set", item.Name)
		}
	}
}

func strPtr(value string) *string { return &value }

// ---------------------------------------------------------------------------
// engine discipline: deadlines, slot ownership, containment
// ---------------------------------------------------------------------------
//
// The corpus cannot reach any of this: it is about goroutines and clocks, not
// values. These four properties are what keeps a probe cycle from turning into an
// unbounded pile of threads or from publishing a measurement it took too late.

func dnsTargets(t *testing.T) *Targets {
	t.Helper()
	spec, err := NewDnsProbeSpec("example.com")
	if err != nil {
		t.Fatalf("build dns spec: %v", err)
	}
	return &Targets{DNS: &spec}
}

// fakeClock is a clock the test moves by hand. It exists so the "recorded after the
// deadline" branch can be reached deterministically: a worker that sleeps past the
// deadline loses the race to the cycle timer instead, and the two paths deserve
// separate evidence.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// TestEngineRejectsLateResult: an outcome recorded after the absolute deadline is
// adjudicated `timeout` whatever it contains, and carries no latency. A late ok is
// still a late observation.
//
// The worker returns a perfectly good slot; only its TIMESTAMP is late. Accepting it
// would publish a measurement the cycle had already given up on.
func TestEngineRejectsLateResult(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1757000000, 0)}
	engine := NewEngine()
	engine.Now = clock.Now
	targets := dnsTargets(t)
	targets.DNS.TimeoutSeconds = 0.5
	engine.Workers = map[string]workerFunc{
		"dns": func(any) Slot {
			// Record one second past the deadline, then return a healthy slot.
			clock.Advance(2 * time.Second)
			return okSlot(1.0)
		},
	}
	result := engine.RunCycle(targets, "", CycleDeadlineSeconds)
	slot := result.Slots["dns"]
	if slot.Status != StatusFailed || slot.ErrorCode != ErrorTimeout {
		t.Fatalf("late ok became %+v, want failed/timeout", slot)
	}
	if slot.LatencyMS != nil {
		t.Errorf("timeout carries a latency: %d", *slot.LatencyMS)
	}
}

// TestEngineKeepsOneWorkerPerSlot: while a worker is still alive, later cycles must
// report the slot unavailable WITHOUT starting another goroutine. One hung probe
// must not cost one thread per cycle forever.
func TestEngineKeepsOneWorkerPerSlot(t *testing.T) {
	engine := NewEngine()
	targets := dnsTargets(t)
	targets.DNS.TimeoutSeconds = 0.01
	started := make(chan struct{}, 8)
	release := make(chan struct{})
	engine.Workers = map[string]workerFunc{
		"dns": func(any) Slot {
			started <- struct{}{}
			<-release
			return okSlot(1.0)
		},
	}
	first := engine.RunCycle(targets, "", CycleDeadlineSeconds)
	if first.Slots["dns"].ErrorCode != ErrorTimeout {
		t.Fatalf("first cycle: %+v, want timeout", first.Slots["dns"])
	}
	if !engine.Busy("dns") {
		t.Fatal("the abandoned worker is not registered as busy")
	}
	for round := 0; round < 3; round++ {
		again := engine.RunCycle(targets, "", CycleDeadlineSeconds)
		if again.Slots["dns"].ErrorCode != ErrorUnavailable {
			t.Fatalf("cycle %d over a live worker: %+v, want unavailable",
				round, again.Slots["dns"])
		}
	}
	select {
	case <-started:
		// the one allowed worker
	default:
		t.Fatal("the worker never ran")
	}
	select {
	case <-started:
		t.Fatal("a second worker was started for the same slot")
	default:
	}
	close(release)
	// Let the abandoned worker retire before the test ends.
	deadline := time.Now().Add(2 * time.Second)
	for engine.Busy("dns") && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if engine.Busy("dns") {
		t.Error("the slot never went idle after the worker returned")
	}
}

// TestEngineContainsPanickingWorker: a panicking worker is a failed probe, not a
// process event, and it must not take the cycle down with it.
func TestEngineContainsPanickingWorker(t *testing.T) {
	engine := NewEngine()
	engine.Workers = map[string]workerFunc{
		"dns": func(any) Slot { panic("worker exploded") },
	}
	result := engine.RunCycle(dnsTargets(t), "", CycleDeadlineSeconds)
	if result.Slots["dns"].Status != StatusFailed {
		t.Fatalf("panicking worker produced %+v", result.Slots["dns"])
	}
	if len(result.Slots) != 4 {
		t.Errorf("result carries %d slots, want the closed 4", len(result.Slots))
	}
}

// TestEngineArmsOnlyConfiguredSlots: a target document that names one probe must
// leave the other three dark. "Configured" is per slot, not per cycle.
func TestEngineArmsOnlyConfiguredSlots(t *testing.T) {
	engine := NewEngine()
	calls := 0
	engine.Workers = map[string]workerFunc{
		"dns": func(any) Slot { calls++; return okSlot(2.0) },
		"https": func(any) Slot {
			t.Error("https ran without a configured target")
			return okSlot(2.0)
		},
		"udp": func(any) Slot {
			t.Error("udp ran without a configured target")
			return okSlot(2.0)
		},
		"egress": func(any) Slot {
			t.Error("egress ran without a configured target")
			return okSlot(2.0)
		},
	}
	result := engine.RunCycle(dnsTargets(t), "", CycleDeadlineSeconds)
	if calls != 1 {
		t.Errorf("dns worker ran %d times, want 1", calls)
	}
	if result.Slots["dns"].Status != StatusOK {
		t.Errorf("dns = %+v, want ok", result.Slots["dns"])
	}
	for _, slot := range []string{"https", "udp"} {
		if got := result.Slots[slot].ErrorCode; got != ErrorUnavailable {
			t.Errorf("%s = %q, want unavailable", slot, got)
		}
	}
	if result.Slots["egress"].IP != nil {
		t.Errorf("dark egress carries an address: %v", *result.Slots["egress"].IP)
	}
}

// TestEngineDarkCycleStartsNothing: with no targets at all, no worker is looked up
// and no goroutine exists. This is the DARK guarantee in its strongest form.
func TestEngineDarkCycleStartsNothing(t *testing.T) {
	engine := NewEngine()
	engine.Workers = map[string]workerFunc{
		"dns":    func(any) Slot { t.Fatal("dark cycle ran dns"); return Slot{} },
		"https":  func(any) Slot { t.Fatal("dark cycle ran https"); return Slot{} },
		"udp":    func(any) Slot { t.Fatal("dark cycle ran udp"); return Slot{} },
		"egress": func(any) Slot { t.Fatal("dark cycle ran egress"); return Slot{} },
	}
	for _, targets := range []*Targets{nil, {}} {
		result := engine.RunCycle(targets, "", CycleDeadlineSeconds)
		for _, slot := range Slots {
			if got := result.Slots[slot].ErrorCode; got != ErrorUnavailable {
				t.Errorf("dark %s = %q, want unavailable", slot, got)
			}
			if engine.Busy(slot) {
				t.Errorf("dark %s is busy", slot)
			}
		}
	}
}

// TestEngineSanitisesEpochAndCycleID: neither the caller's id nor the clock can
// widen the result. A junk id is replaced by an engine token, never echoed.
func TestEngineSanitisesEpochAndCycleID(t *testing.T) {
	engine := NewEngine()
	engine.Wall = func() float64 { return -1 }
	result := engine.RunCycle(nil, "../../etc/passwd", CycleDeadlineSeconds)
	if !cycleIDRe.MatchString(result.CycleID) {
		t.Errorf("cycle id %q is not an engine token", result.CycleID)
	}
	if result.Epoch <= 0 {
		t.Errorf("epoch %v was not replaced by a real clock", result.Epoch)
	}
	if strings.Contains(result.CycleID, "passwd") {
		t.Error("caller text survived into the result")
	}
}

// ---------------------------------------------------------------------------
// scheduler: dark by default, one sink, no fatal store
// ---------------------------------------------------------------------------

// fakeStore is the single sink the scheduler is allowed to write to.
type fakeStore struct {
	mu       sync.Mutex
	results  []Result
	changes  []string
	lastIP   *string
	accept   bool
	accepted int
}

func (s *fakeStore) RecordProbeResult(result Result, change string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.results = append(s.results, result)
	s.changes = append(s.changes, change)
	if !s.accept {
		return false
	}
	s.accepted++
	if egress, ok := result.Slots["egress"]; ok && egress.Status == StatusOK {
		s.lastIP = egress.IP
	}
	return true
}

func (s *fakeStore) LastPersistedEgressIP() *string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastIP
}

func (s *fakeStore) seen() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.results)
}

// TestSchedulerDarkWithoutTargets: no injected set and no opt-in file means no
// goroutine, no cycle, no I/O -- and the status says why, in the closed vocabulary.
func TestSchedulerDarkWithoutTargets(t *testing.T) {
	store := &fakeStore{accept: true}
	scheduler := NewScheduler(SchedulerOptions{
		TargetFile: filepath.Join(t.TempDir(), "absent.json"),
		Store:      store,
	})
	status := scheduler.Status()
	if status.Enabled {
		t.Error("a scheduler with no target file is enabled")
	}
	if status.TargetSource != SourceDark {
		t.Errorf("target source = %q, want dark", status.TargetSource)
	}
	if status.StartupError != StartupFileAbsent {
		t.Errorf("startup error = %q, want %q", status.StartupError, StartupFileAbsent)
	}
	scheduler.Start()
	if scheduler.Status().Running {
		t.Error("a dark scheduler started a loop")
	}
	scheduler.Stop(10 * time.Millisecond)
	if store.seen() != 0 {
		t.Errorf("a dark scheduler wrote %d results", store.seen())
	}
}

// TestSchedulerStatusVocabularyIsClosed: the status object carries codes, never
// paths or endpoints.
func TestSchedulerStatusVocabularyIsClosed(t *testing.T) {
	allowed := map[string]struct{}{
		"": {}, StartupNotConfigured: {}, StartupFileAbsent: {},
		StartupInjectionInvalid: {},
	}
	for _, opts := range []SchedulerOptions{
		{TargetFile: filepath.Join(t.TempDir(), "absent.json")},
		{TargetFile: ""},
		{Targets: dnsTargets(t)},
	} {
		scheduler := NewScheduler(opts)
		status := scheduler.Status()
		if _, ok := allowed[status.StartupError]; !ok {
			t.Errorf("startup error %q is outside the closed vocabulary", status.StartupError)
		}
		if strings.Contains(status.StartupError, string(filepath.Separator)) {
			t.Errorf("startup error leaks a path: %q", status.StartupError)
		}
	}
}

// TestSchedulerClassifiesEgressChangeAcrossCycles: the change judgement is made
// against what the STORE last persisted, so a restart does not manufacture a change
// and a real move is reported once.
func TestSchedulerClassifiesEgressChangeAcrossCycles(t *testing.T) {
	store := &fakeStore{accept: true}
	engine := NewEngine()
	answers := []string{"1.1.1.1", "1.1.1.1", "8.8.8.8"}
	index := 0
	engine.Workers = map[string]workerFunc{
		"egress": func(any) Slot {
			slot := okSlot(3.0)
			answer := answers[index%len(answers)]
			index++
			slot.IP = &answer
			return slot
		},
	}
	scheduler := NewScheduler(SchedulerOptions{
		Targets: &Targets{Egress: &EgressProbeSpec{
			Host: "example.com", Port: 443, Path: "/ip",
			TimeoutSeconds: EgressTimeoutSeconds,
		}},
		Store:  store,
		Engine: engine,
	})
	scheduler.RunOnce()
	scheduler.RunOnce()
	scheduler.RunOnce()
	want := []string{ChangeUnknown, ChangeUnchanged, ChangeChanged}
	store.mu.Lock()
	got := append([]string(nil), store.changes...)
	store.mu.Unlock()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("change sequence = %v, want %v", got, want)
	}
	status := scheduler.Status()
	if status.CyclesCompleted != 3 || status.CyclesRejected != 0 {
		t.Errorf("counters = %+v, want 3 completed / 0 rejected", status)
	}
}

// TestSchedulerRejectedWriteIsCountedNotFatal: a store that refuses the cycle is a
// rejected cycle, not a dead plane. The loop must keep probing.
func TestSchedulerRejectedWriteIsCountedNotFatal(t *testing.T) {
	store := &fakeStore{accept: false}
	scheduler := NewScheduler(SchedulerOptions{
		Targets: dnsTargets(t), Store: store,
		Engine: NewEngine(),
	})
	scheduler.RunOnce()
	scheduler.RunOnce()
	status := scheduler.Status()
	if status.CyclesRejected != 2 {
		t.Errorf("rejected = %d, want 2", status.CyclesRejected)
	}
	if status.CyclesCompleted != 0 {
		t.Errorf("completed = %d, want 0", status.CyclesCompleted)
	}
	if status.RuntimeFailures != 0 {
		t.Errorf("runtime failures = %d, want 0: a refusal is not a crash",
			status.RuntimeFailures)
	}
	if store.seen() != 2 {
		t.Errorf("store saw %d results, want 2", store.seen())
	}
}

// TestSchedulerLoopRunsAndStops: the loop is bounded and stoppable, and Stop waits
// for the goroutine instead of leaking it.
func TestSchedulerLoopRunsAndStops(t *testing.T) {
	store := &fakeStore{accept: true}
	// A real DNS timeout can consume two of the three seconds available
	// for all three cycles. Exercise the scheduler with a local worker.
	engine := NewEngine()
	engine.Workers = map[string]workerFunc{"dns": func(any) Slot { return okSlot(1) }}
	scheduler := NewScheduler(SchedulerOptions{
		Targets:      dnsTargets(t),
		Engine:       engine,
		Store:        store,
		Cadence:      0.01,
		StartupDelay: 0,
	})
	scheduler.Start()
	t.Cleanup(func() { scheduler.Stop(2 * time.Second) })
	scheduler.Start() // idempotent
	deadline := time.Now().Add(3 * time.Second)
	for store.seen() < 3 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if store.seen() < 3 {
		t.Fatalf("the loop ran %d cycles in 3s", store.seen())
	}
	scheduler.Stop(2 * time.Second)
	if scheduler.Status().Running {
		t.Error("the loop is still running after Stop")
	}
	after := store.seen()
	time.Sleep(30 * time.Millisecond)
	if store.seen() != after {
		t.Error("the loop kept probing after Stop returned")
	}
}
