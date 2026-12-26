package probe

// The address-safety differential across CPython minors.
//
// Go's outbound-permission decision must never be WIDER than the Python oracle's. This
// test therefore runs the REAL ipaddress module from every interpreter named in
// UM_PYTHON_MINORS and compares is_global against this package's isGlobal:
//
//   - a WIDENING (Go says global, Python says not) fails, on every minor;
//   - a NARROWING is reported, because it can make a legitimate target unreachable and
//     is a product-scope question rather than a silent fix;
//   - if no interpreter is available the test skips, so a Linux lab without a matrix
//     does not pretend to have run it.
//
// The corpus deliberately walks the special-purpose registries that have MOVED between
// CPython releases (ORCHID, Teredo, 6to4 relay, benchmark, documentation, CGNAT,
// IPv4-mapped delegation), because those are the addresses where a minor difference
// would change what this Monitor may probe.

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"net/netip"
)

const addressCorpus = `0.0.0.0
0.0.0.1
10.0.0.1
100.64.0.1
100.127.255.254
127.0.0.1
169.254.1.1
172.16.0.1
192.0.0.1
192.0.0.9
192.0.0.10
192.0.2.1
192.31.196.1
192.52.193.1
192.88.99.1
192.168.1.1
192.175.48.1
198.18.0.1
198.51.100.1
203.0.113.1
224.0.0.1
239.255.255.255
240.0.0.1
255.255.255.255
::
::1
::ffff:10.0.0.5
::ffff:127.0.0.1
64:ff9b::1
64:ff9b:1::1
100::1
2001::1
2001:2::1
2001:10::1
2001:20::1
2001:db8::1
2002::1
3fff::1
5f00::1
fc00::1
fd12:3456::1
fe80::1
ff00::1
2001:4860:4860::8888
2606:4700:4700::1111
2001:db8:0:1::1
::ffff:192.0.2.1`

// pythonAddressScript classifies the corpus with the interpreter's own ipaddress.
const pythonAddressScript = `import ipaddress, json, sys
addresses = [line.strip() for line in open(sys.argv[1], encoding="utf-8") if line.strip()]
rows = []
for text in addresses:
    address = ipaddress.ip_address(text)
    rows.append({"addr": text, "global": bool(address.is_global),
                 "private": bool(address.is_private),
                 "reserved": bool(address.is_reserved)})
print(json.dumps(rows))
`

// addressInterpreters returns the interpreters to compare.
//
// UM_PYTHON_MINORS is an os.PathListSeparator-separated list of absolute paths; the
// test never guesses a version from PATH beyond the default python3, because an oracle
// whose minor is unknown cannot be used as evidence.
func addressInterpreters() []string {
	raw := os.Getenv("UM_PYTHON_MINORS")
	if strings.TrimSpace(raw) != "" {
		var out []string
		for _, path := range filepath.SplitList(raw) {
			if strings.TrimSpace(path) != "" {
				out = append(out, path)
			}
		}
		return out
	}
	for _, candidate := range []string{"python3", "python"} {
		if path, err := exec.LookPath(candidate); err == nil {
			return []string{path}
		}
	}
	return nil
}

// TestAddressSafetyIsNeverWiderThanTheOracle runs the matrix.
func TestAddressSafetyIsNeverWiderThanTheOracle(t *testing.T) {
	interpreters := addressInterpreters()
	if len(interpreters) == 0 {
		t.Skip("no python interpreter available: the address matrix cannot run here")
	}
	corpusPath := filepath.Join(t.TempDir(), "addresses.txt")
	if err := os.WriteFile(corpusPath, []byte(addressCorpus), 0o600); err != nil {
		t.Fatal(err)
	}
	addresses := strings.Split(strings.TrimSpace(addressCorpus), "\n")

	for _, interpreter := range interpreters {
		interpreter := interpreter
		t.Run(filepath.Base(interpreter), func(t *testing.T) {
			cmd := exec.Command(interpreter, "-c", pythonAddressScript, corpusPath)
			raw, err := cmd.Output()
			if err != nil {
				t.Fatalf("oracle: %v", err)
			}
			var rows []struct {
				Addr    string `json:"addr"`
				Global  bool   `json:"global"`
				Private bool   `json:"private"`
			}
			if err := json.Unmarshal(raw, &rows); err != nil {
				t.Fatalf("oracle output: %v", err)
			}
			if len(rows) != len(addresses) {
				t.Fatalf("oracle returned %d rows for %d addresses", len(rows), len(addresses))
			}
			widened, narrowed := 0, 0
			for index, row := range rows {
				parsed, err := netip.ParseAddr(row.Addr)
				if err != nil {
					t.Fatalf("corpus address %q: %v", row.Addr, err)
				}
				goGlobal := isGlobal(parsed)
				switch {
				case goGlobal && !row.Global:
					// A widening is a security finding, never a compatibility
					// convenience: this Monitor would probe an address the frozen
					// oracle refuses.
					t.Errorf("WIDENED at %q: go global=true, oracle global=false",
						row.Addr)
					widened++
				case !goGlobal && row.Global:
					narrowed++
					t.Logf("narrowed at %q: go global=false, oracle global=true "+
						"(safe direction; product-scope question)", row.Addr)
				}
				_ = index
			}
			if widened != 0 {
				t.Fatalf("%d widening(s) against %s", widened, interpreter)
			}
			t.Logf("%d addresses compared against %s: 0 widened, %d narrowed",
				len(rows), interpreter, narrowed)
		})
	}
}
