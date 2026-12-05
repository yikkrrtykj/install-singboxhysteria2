package wire

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/pyval"
	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/tracker"
)

type wireCase struct {
	Name    string          `json:"name"`
	Hex     string          `json:"hex"`
	Note    string          `json:"note"`
	Decoded json.RawMessage `json:"decoded"`
	Error   string          `json:"error"`
}

type wireCorpus struct {
	Cases []wireCase `json:"cases"`
}

func readWireCorpus(t *testing.T) wireCorpus {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "wirecases.json"))
	if err != nil {
		t.Fatalf("read wire corpus (run: python3 testdata/gen_wirecases.py > testdata/wirecases.json): %v", err)
	}
	var corpus wireCorpus
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatalf("decode wire corpus: %v", err)
	}
	if len(corpus.Cases) == 0 {
		t.Fatal("wire corpus is empty")
	}
	return corpus
}

// batchShape builds the same document the Python generator records, so the two
// can be compared byte for byte. Byte counters appear only when the field was
// on the wire; strings always appear because only emptiness is ever tested.
func batchShape(b tracker.Batch) *pyval.Value {
	events := make([]*pyval.Value, 0, len(b.Events))
	for i := range b.Events {
		e := &b.Events[i]
		var conn *pyval.Value
		if e.Connection != nil {
			conn = connectionShape(e.Connection)
		}
		events = append(events, pyval.VObject(
			"type", pyval.VString(e.Type),
			"id", pyval.VString(e.ID),
			"uplink_delta", pyval.VInt(e.UplinkDelta),
			"downlink_delta", pyval.VInt(e.DownlinkDelta),
			"closed_at", pyval.VInt(e.ClosedAt),
			"connection", conn,
		))
	}
	return pyval.VObject(
		"reset", pyval.VBool(b.Reset),
		"events", pyval.VArray(events...),
	)
}

func connectionShape(c *tracker.ConnFields) *pyval.Value {
	pairs := []any{
		"id", pyval.VString(c.ID),
		"inbound", pyval.VString(c.Inbound),
		"inbound_type", pyval.VString(c.InboundType),
		"network", pyval.VString(c.Network),
		"source", pyval.VString(c.Source),
		"destination", pyval.VString(c.Destination),
		"user", pyval.VString(c.User),
		"created_at", pyval.VInt(c.CreatedAt),
		"closed_at", pyval.VInt(c.ClosedAt),
	}
	if c.HasUplinkTotal {
		pairs = append(pairs, "uplink_total", pyval.VInt(c.UplinkTotal))
	}
	if c.HasDownlinkTotal {
		pairs = append(pairs, "downlink_total", pyval.VInt(c.DownlinkTotal))
	}
	return pyval.VObject(pairs...)
}

func TestDecodeMatchesPythonOracle(t *testing.T) {
	corpus := readWireCorpus(t)
	for _, c := range corpus.Cases {
		c := c
		t.Run(c.Name, func(t *testing.T) {
			raw, err := hex.DecodeString(c.Hex)
			if err != nil {
				t.Fatalf("corpus hex is invalid: %v", err)
			}
			batch, decodeErr := DecodeConnectionEvents(raw)

			if c.Error != "" {
				if decodeErr == nil {
					t.Fatalf("python rejected this payload (%s) but go accepted it", c.Error)
				}
				// Compare the reason, not the wrapper type.
				want := c.Error
				if _, after, ok := strings.Cut(want, ": "); ok {
					want = after
				}
				if !strings.Contains(decodeErr.Error(), want) {
					t.Fatalf("error mismatch\n  go:     %v\n  oracle: %s", decodeErr, c.Error)
				}
				return
			}
			if decodeErr != nil {
				t.Fatalf("go rejected a payload python accepted: %v", decodeErr)
			}

			got, err := pyval.Encode(batchShape(batch), pyval.Compact)
			if err != nil {
				t.Fatalf("encode: %v", err)
			}
			// UseNumber, not the default float64: the corpus carries int64
			// counters above 2^53, and a float round trip would turn a decode
			// difference into a rounding difference.
			dec := json.NewDecoder(bytes.NewReader(c.Decoded))
			dec.UseNumber()
			var want any
			if err := dec.Decode(&want); err != nil {
				t.Fatalf("corpus decoded value is not JSON: %v", err)
			}
			wantBytes, err := pyval.Encode(fromJSON(t, want), pyval.Compact)
			if err != nil {
				t.Fatalf("encode oracle value: %v", err)
			}
			if !bytes.Equal(got, wantBytes) {
				t.Fatalf("decode diverges\n  go:     %s\n  oracle: %s", got, wantBytes)
			}
		})
	}
}

// fromJSON converts a generic JSON value into a pyval tree so the oracle side of
// the comparison goes through the same encoder as the Go side. Comparing two
// hand-rolled strings would let an encoding difference masquerade as a decode
// difference.
func fromJSON(t *testing.T, v any) *pyval.Value {
	t.Helper()
	switch value := v.(type) {
	case nil:
		return pyval.VNull()
	case bool:
		return pyval.VBool(value)
	case string:
		return pyval.VString(value)
	case json.Number:
		if i, err := value.Int64(); err == nil {
			return pyval.VInt(i)
		}
		f, err := value.Float64()
		if err != nil {
			t.Fatalf("unrepresentable number %q", value.String())
		}
		return pyval.VFloat(f)
	case []any:
		items := make([]*pyval.Value, 0, len(value))
		for _, item := range value {
			items = append(items, fromJSON(t, item))
		}
		return pyval.VArray(items...)
	case map[string]any:
		obj := pyval.NewObject()
		for key, item := range value {
			obj.Set(key, fromJSON(t, item))
		}
		return &pyval.Value{Kind: pyval.KindObject, O: obj}
	default:
		t.Fatalf("unexpected JSON type %T", v)
		return nil
	}
}

func TestParseAPIURLRefusesNonLoopback(t *testing.T) {
	good := []struct {
		url  string
		addr string
	}{
		{"http://127.0.0.1:9091", "127.0.0.1:9091"},
		{"http://127.0.0.1", "127.0.0.1:9091"},
		{"http://localhost:9091", "localhost:9091"},
		{"http://LOCALHOST:9091", "localhost:9091"},
		{"https://127.0.0.1", "127.0.0.1:443"},
		{"http://[::1]:9091", "[::1]:9091"},
	}
	for _, tc := range good {
		ep, err := ParseAPIURL(tc.url)
		if err != nil {
			t.Fatalf("%s: unexpected rejection: %v", tc.url, err)
		}
		if ep.Addr() != tc.addr {
			t.Fatalf("%s: addr = %q, want %q", tc.url, ep.Addr(), tc.addr)
		}
	}

	// Every one of these would send a bearer token somewhere it must never go.
	bad := []string{
		"http://0.0.0.0:9091",
		"http://10.0.0.1:9091",
		"http://192.168.1.1:9091",
		"http://example.com:9091",
		"http://127.0.0.2:9091", // loopback by range, not on the allow-list
		"ftp://127.0.0.1:9091",
		"http://127.0.0.1:0",
		"http://127.0.0.1:70000",
		"",
	}
	for _, raw := range bad {
		if _, err := ParseAPIURL(raw); err == nil {
			t.Fatalf("%q was accepted; a secret could be sent off-loopback", raw)
		}
	}
}

func TestIntervalNs(t *testing.T) {
	cases := []struct {
		seconds float64
		want    int64
	}{
		{2.0, 2000000000},
		{1.0, 1000000000},
		{0.5, 500000000},
		{0, 1}, // the oracle's `or 1`: never ask for an unbounded ticker
		{0.1, 100000000},
	}
	for _, tc := range cases {
		if got := IntervalNs(tc.seconds); got != tc.want {
			t.Fatalf("IntervalNs(%v) = %d, want %d", tc.seconds, got, tc.want)
		}
	}
}

func TestSubscribeRequestRoundTrip(t *testing.T) {
	for _, ns := range []int64{1, 100000000, 2000000000, 9007199254740993} {
		raw := EncodeSubscribeConnectionsRequest(ns)
		got, err := DecodeSubscribeConnectionsRequest(raw)
		if err != nil {
			t.Fatalf("decode %d: %v", ns, err)
		}
		if got != ns {
			t.Fatalf("round trip: %d -> %d", ns, got)
		}
	}
	// Field 1, wire type 0 is the only field the official request has; if this
	// byte ever changes, the request is no longer a SubscribeConnectionsRequest.
	if raw := EncodeSubscribeConnectionsRequest(2000000000); raw[0] != 0x08 {
		t.Fatalf("request tag = 0x%02x, want 0x08", raw[0])
	}
}

// TestParseAPIURLMatchesPythonOracle compares the accept/reject decision against
// the real parse_api_url, including the URLs that must be refused. The Python
// side prints one verdict per URL; Go must agree on every line.
func TestParseAPIURLMatchesPythonOracle(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		python, err = exec.LookPath("python")
	}
	if err != nil {
		t.Skip("no python3 on PATH: the live URL oracle cannot run here")
	}

	urls := []string{
		"http://127.0.0.1:9091", "http://127.0.0.1", "http://localhost:9091",
		"http://LOCALHOST:9091", "https://127.0.0.1", "http://[::1]:9091",
		"http://0.0.0.0:9091", "http://10.0.0.1:9091", "http://192.168.1.1:9091",
		"http://example.com:9091", "http://127.0.0.2:9091", "ftp://127.0.0.1:9091",
		"http://127.0.0.1:0", "http://127.0.0.1:70000", "",
	}

	// The oracle returns (host, port); it does not render an address. Comparing
	// rendered strings would fail on the IPv6 literal, where the oracle's own
	// Host header would be "::1:9091" and this package deliberately brackets it
	// (see the deviation note in grpcweb.go). The decision under test is which
	// host and port are accepted, so that is what is compared.
	script := `
import json, sys
sys.path.insert(0, sys.argv[1])
from api_bridge.grpc_web import parse_api_url
out = []
for raw in json.load(sys.stdin):
    try:
        host, port = parse_api_url(raw)
        out.append({"ok": True, "host": host, "port": port})
    except Exception:
        out.append({"ok": False})
print(json.dumps(out))
`
	// The package directory is um/internal/monitorcore/wire, so the repository
	// root is four levels up.
	monitorDir := filepath.Join("..", "..", "..", "..", "monitor-v2")
	payload, err := json.Marshal(urls)
	if err != nil {
		t.Fatalf("marshal urls: %v", err)
	}
	cmd := exec.Command(python, "-c", script, monitorDir)
	cmd.Stdin = bytes.NewReader(payload)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("run url oracle: %v\n%s", err, stderr.String())
	}
	type verdict struct {
		OK   bool   `json:"ok"`
		Host string `json:"host"`
		Port int    `json:"port"`
	}
	var verdicts []verdict
	if err := json.Unmarshal(stdout.Bytes(), &verdicts); err != nil {
		t.Fatalf("decode url oracle output: %v\n%s", err, stdout.String())
	}
	if len(verdicts) != len(urls) {
		t.Fatalf("oracle returned %d verdicts for %d urls", len(verdicts), len(urls))
	}
	for i, raw := range urls {
		ep, err := ParseAPIURL(raw)
		want := verdicts[i]
		if want.OK != (err == nil) {
			t.Fatalf("%q: go accepted=%v oracle accepted=%v (%v)", raw, err == nil, want.OK, err)
		}
		if !want.OK {
			continue
		}
		if ep.Host != want.Host || ep.Port != want.Port {
			t.Fatalf("%q: go=%s:%d oracle=%s:%d", raw, ep.Host, ep.Port, want.Host, want.Port)
		}
	}
}
