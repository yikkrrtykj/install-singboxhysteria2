package p6

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os/exec"
	"testing"
)

// Differential tests against the Python oracle itself. They are opt-in: a build
// host without a working python3 interpreter skips them (and the skip is
// reported). They exist because the manifest release digest and the ZIP layout
// are byte contracts, not "equivalent JSON" contracts; the only honest proof is
// comparing the bytes CPython produces.
func pythonInterpreter(t *testing.T) string {
	t.Helper()
	for _, name := range []string{"python3", "python"} {
		path, err := exec.LookPath(name)
		if err != nil {
			continue
		}
		probe := exec.Command(path, "-c", "print(1)")
		if output, err := probe.Output(); err == nil && bytes.Equal(bytes.TrimSpace(output), []byte("1")) {
			return path
		}
	}
	t.Skip("no working python interpreter; differential oracle test skipped")
	return ""
}

func runPython(t *testing.T, script string, stdin []byte) []byte {
	t.Helper()
	python := pythonInterpreter(t)
	command := exec.Command(python, "-c", script)
	command.Stdin = bytes.NewReader(stdin)
	var stderr bytes.Buffer
	command.Stderr = &stderr
	output, err := command.Output()
	if err != nil {
		t.Fatalf("python oracle failed: %v\n%s", err, stderr.String())
	}
	return output
}

func TestCanonicalJSONDifferentialAgainstPython(t *testing.T) {
	document := map[string]any{
		"v":      1,
		"kind":   "p6-windows-distribution/1",
		"note":   "自动 选择 <tag> & \"quoted\"\ttab",
		"nested": map[string]any{"b": []any{1, 2, 3}, "a": nil, "flag": true, "big": int64(9007199254740993)},
	}
	input, err := json.Marshal(document)
	if err != nil {
		t.Fatalf("marshal input: %v", err)
	}
	script := `import json,sys
doc=json.loads(sys.stdin.buffer.read())
sys.stdout.buffer.write(json.dumps(doc,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode())`
	oracle := runPython(t, script, input)
	ours, err := CanonicalJSON(document)
	if err != nil {
		t.Fatalf("CanonicalJSON: %v", err)
	}
	if !bytes.Equal(ours, oracle) {
		t.Fatalf("canonical JSON differs from CPython\ngot:  %s\nwant: %s", ours, oracle)
	}
}

func TestStoredZipDifferentialAgainstPython(t *testing.T) {
	type entrySpec struct {
		Name         string `json:"name"`
		Data         string `json:"data"`
		ExternalAttr uint32 `json:"external_attr"`
	}
	spec := map[string]any{
		"entries": []entrySpec{
			{Name: "README.txt", Data: base64.StdEncoding.EncodeToString([]byte("ascii only\n")), ExternalAttr: 0o100600 << 16},
			{Name: "agent/p6-agent.pyz", Data: base64.StdEncoding.EncodeToString([]byte{0x00, 0x01, 0x02, 0xff}), ExternalAttr: 0o100600 << 16},
			{Name: "质量切换.exe", Data: base64.StdEncoding.EncodeToString([]byte("utf8 name entry")), ExternalAttr: 0o600 << 16},
		},
	}
	input, err := json.Marshal(spec)
	if err != nil {
		t.Fatalf("marshal input: %v", err)
	}
	script := `import base64,io,json,sys,zipfile
spec=json.loads(sys.stdin.buffer.read())
out=io.BytesIO()
with zipfile.ZipFile(out,'w',compression=zipfile.ZIP_STORED) as archive:
    for entry in spec['entries']:
        info=zipfile.ZipInfo(entry['name'],(1980,1,1,0,0,0))
        info.create_system=3
        info.external_attr=entry['external_attr']
        archive.writestr(info,base64.b64decode(entry['data']))
sys.stdout.buffer.write(out.getvalue())`
	oracle := runPython(t, script, input)

	entries := make([]zipEntry, 0, len(spec["entries"].([]entrySpec)))
	for _, entry := range spec["entries"].([]entrySpec) {
		data, err := base64.StdEncoding.DecodeString(entry.Data)
		if err != nil {
			t.Fatalf("decode fixture: %v", err)
		}
		entries = append(entries, zipEntry{name: entry.Name, data: data, externalAttr: entry.ExternalAttr})
	}
	ours, err := buildStoredZip(entries)
	if err != nil {
		t.Fatalf("buildStoredZip: %v", err)
	}
	if !bytes.Equal(ours, oracle) {
		t.Fatalf("stored ZIP layout differs from Python zipfile\nours (%d bytes): %x\noracle (%d bytes): %x",
			len(ours), ours, len(oracle), oracle)
	}
}
