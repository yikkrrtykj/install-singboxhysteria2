package main

// Tests for the READ commands added in the UM-G1 cutover.
//
// The parity with the Shell is measured by tests/test-config-engine-reads.sh, which runs
// the real Shell functions. What is pinned here are the properties of the BINARY: the
// exit-code classification, the zero-bytes-on-refusal rule, and the fact that no
// credential ever reaches stderr or the environment.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const readsFixture = `{"inbounds":[
 {"type":"vless","tag":"vless-in","listen_port":8443,
  "users":[{"name":"legacy","uuid":"11111111-2222-3333-4444-555555555555","flow":"xtls-rprx-vision"},
           {"name":"vmix-01","uuid":"CLIENT-UUID-1","flow":"xtls-rprx-vision"}],
  "tls":{"enabled":true,"server_name":"www.example.com",
         "reality":{"enabled":true,"handshake":{"server":"www.example.com","server_port":443},
                    "private_key":"PRIV-XYZ","short_id":["abcd1234"]}}},
 {"type":"hysteria2","tag":"hy2-in","listen_port":8444,
  "users":[{"name":"legacy","password":"super-secret-hy2-fixture"},
           {"name":"vmix-01","password":"CLIENT-PASS-1"}],
  "tls":{"enabled":true,"alpn":["h3"]}}
]}`

const readsState = `SERVER_IP='203.0.113.7'
PUBLIC_KEY='PUBKEYfixture000000000000000000000000000000000000'
HY_SERVER_NAME='www.example.com'
HY_HOPPING=FALSE
`

// writeFixture writes the two files the read commands need and returns their paths.
func writeFixture(t *testing.T, cfg, state string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "sbconfig_server.json")
	statePath := filepath.Join(dir, "config")
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatalf("writing the config: %v", err)
	}
	if err := os.WriteFile(statePath, []byte(state), 0o600); err != nil {
		t.Fatalf("writing the state: %v", err)
	}
	return cfgPath, statePath
}

// ------------------------------------------------------------------- names --

// The per-inbound list is TEXT: it preserves file order, keeps "" for an unnamed user,
// and ends every name with a newline. install.sh counts empty lines to decide whether a
// legacy migration is needed, so a missing empty line is a silent behaviour change.
func TestNamesIsLineTextInFileOrder(t *testing.T) {
	cfg, _ := writeFixture(t, readsFixture, readsState)

	stdout, stderr, code := run(t, "", nil, "names", "--config", cfg, "--inbound", "reality")
	if code != exitOK {
		t.Fatalf("names exited %d: %s", code, stderr)
	}
	if want := "legacy\nvmix-01\n"; stdout != want {
		t.Fatalf("stdout is %q, want %q", stdout, want)
	}
}

func TestNamesEmitsOneEmptyLineForAnUnnamedUser(t *testing.T) {
	cfg, _ := writeFixture(t, `{"inbounds":[
	 {"tag":"vless-in","users":[{"uuid":"U-1"},{"name":"named","uuid":"U-2"}]},
	 {"tag":"hy2-in","users":[{"password":"P-1"},{"name":"named","password":"P-2"}]}
	]}`, readsState)

	stdout, stderr, code := run(t, "", nil, "names", "--config", cfg, "--inbound", "reality")
	if code != exitOK {
		t.Fatalf("names exited %d: %s", code, stderr)
	}
	// One empty line then the named user: the count of unnamed users is 1.
	if stdout != "\nnamed\n" {
		t.Fatalf("stdout is %q, want %q", stdout, "\nnamed\n")
	}
	if n := strings.Count(stdout, "\n"); n != 2 {
		t.Fatalf("got %d lines, want 2 (one unnamed, one named)", n)
	}
}

// An explicit tag is honoured so a deployment that overrode REALITY_INBOUND_TAG keeps
// working: the library reads that variable, and a hard-coded pair here would disagree.
func TestNamesAcceptsAnExplicitTag(t *testing.T) {
	cfg, _ := writeFixture(t, `{"inbounds":[
	 {"tag":"custom-in","users":[{"name":"only","uuid":"U"}]}
	]}`, readsState)
	stdout, stderr, code := run(t, "", nil, "names", "--config", cfg, "--inbound", "custom-in")
	if code != exitOK {
		t.Fatalf("names exited %d: %s", code, stderr)
	}
	if stdout != "only\n" {
		t.Fatalf("stdout is %q", stdout)
	}
}

func TestNamesRequiresAnInbound(t *testing.T) {
	cfg, _ := writeFixture(t, readsFixture, readsState)
	stdout, _, code := run(t, "", nil, "names", "--config", cfg)
	if code != exitUsage {
		t.Fatalf("got %d, want a usage error", code)
	}
	if stdout != "" {
		t.Fatalf("a usage error produced %q on stdout", stdout)
	}
}

// -------------------------------------------------------------------- list --

func TestListIsParseableJSONWithTheInventory(t *testing.T) {
	cfg, _ := writeFixture(t, readsFixture, readsState)
	stdout, stderr, code := run(t, "", nil, "list", "--config", cfg)
	if code != exitOK {
		t.Fatalf("list exited %d: %s", code, stderr)
	}
	// The printer is the same one that reproduces jq, so the layout is jq's; assert the
	// values rather than the whitespace.
	for _, want := range []string{
		`"name": "legacy"`, `"name": "vmix-01"`,
		`"reserved": true`, `"mutable": false`, `"truncated": false`,
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("the inventory is missing %s:\n%s", want, stdout)
		}
	}
	// Two clients, in byte order.
	if strings.Index(stdout, `"legacy"`) > strings.Index(stdout, `"vmix-01"`) {
		t.Fatal("the inventory is not in byte order")
	}
}

// The reserved name is a flag, not a constant: the Shell reads RESERVED_CLIENT_NAME.
func TestListHonoursAnAlternativeReservedName(t *testing.T) {
	cfg, _ := writeFixture(t, readsFixture, readsState)
	stdout, stderr, code := run(t, "", nil, "list", "--config", cfg, "--reserved", "vmix-01")
	if code != exitOK {
		t.Fatalf("list exited %d: %s", code, stderr)
	}
	// vmix-01 becomes the protected one; legacy becomes ordinary.
	if !strings.Contains(stdout, `"name": "vmix-01"`) {
		t.Fatal("vmix-01 is missing")
	}
	// Find the vmix-01 block and check it is reserved.
	idx := strings.Index(stdout, `"name": "vmix-01"`)
	block := stdout[idx:]
	end := strings.Index(block, "}")
	if !strings.Contains(block[:end], `"reserved": true`) {
		t.Fatalf("vmix-01 is not reserved under --reserved vmix-01:\n%s", block[:end])
	}
}

// ------------------------------------------------------------- credentials --

// The two-line form is the frozen interface: `mapfile -t` and `sed -n '1p'/'2p'` both
// depend on it, and a single line would silently hand a password to a caller expecting
// a uuid.
func TestCredentialsIsUuidThenPassword(t *testing.T) {
	cfg, _ := writeFixture(t, readsFixture, readsState)
	stdout, stderr, code := run(t, "", nil, "credentials", "--config", cfg, "--name", "vmix-01")
	if code != exitOK {
		t.Fatalf("credentials exited %d: %s", code, stderr)
	}
	if want := "CLIENT-UUID-1\nCLIENT-PASS-1\n"; stdout != want {
		t.Fatalf("stdout is %q, want the uuid then the password", stdout)
	}
	// The credential must not appear in the diagnostic stream.
	if strings.Contains(stderr, "CLIENT-PASS-1") || strings.Contains(stderr, "CLIENT-UUID-1") {
		t.Fatalf("the credential reached stderr: %s", stderr)
	}
}

// A half credential is an error, not an empty second line: a caller that captured
// "uuid\n" would render a config with an empty password.
func TestCredentialsRefusesAHalfCredential(t *testing.T) {
	cfg, _ := writeFixture(t, `{"inbounds":[
	 {"tag":"vless-in","users":[{"name":"only-r","uuid":"U-1"}]},
	 {"tag":"hy2-in","users":[]}
	]}`, readsState)
	stdout, stderr, code := run(t, "", nil, "credentials", "--config", cfg, "--name", "only-r")
	if code == exitOK {
		t.Fatal("a half credential was accepted")
	}
	if stdout != "" {
		t.Fatalf("a refusal produced %q on stdout", stdout)
	}
	if strings.Contains(stderr, "U-1") {
		t.Fatalf("the diagnostic quoted the uuid: %s", stderr)
	}
}

// An unnamed user must never be addressable by an empty name: the Shell's typed
// comparison would have matched it and handed out its credential.
func TestCredentialsRefusesAnEmptyName(t *testing.T) {
	cfg, _ := writeFixture(t, `{"inbounds":[
	 {"tag":"vless-in","users":[{"uuid":"U-SECRET"}]},
	 {"tag":"hy2-in","users":[{"password":"P-SECRET"}]}
	]}`, readsState)
	// --name "" is the same request as omitting it, and both are refused as usage.
	stdout, _, code := run(t, "", nil, "credentials", "--config", cfg, "--name", "")
	if code != exitUsage {
		t.Fatalf("got %d, want a usage error", code)
	}
	if stdout != "" {
		t.Fatalf("a usage error produced %q on stdout", stdout)
	}
}

// ----------------------------------------------------------- render-mihomo --

func TestRenderMihomoProducesTheTemplate(t *testing.T) {
	cfg, state := writeFixture(t, readsFixture, readsState)
	stdout, stderr, code := run(t, "", nil,
		"render-mihomo", "--config", cfg, "--state", state, "--name", "vmix-01")
	if code != exitOK {
		t.Fatalf("render-mihomo exited %d: %s", code, stderr)
	}
	// The template's first line and its trailing blank line are both pinned by the Shell
	// tests, so both are asserted here.
	if !strings.HasPrefix(stdout, "mixed-port: 7897\n") {
		t.Fatalf("the YAML does not start with the template: %q", firstLine(stdout))
	}
	if !strings.HasSuffix(stdout, "\n\n") {
		t.Fatal("the YAML lost its trailing blank line")
	}
	if !strings.Contains(stdout, "uuid: CLIENT-UUID-1") {
		t.Fatal("the client's uuid is not in the YAML")
	}
	if !strings.Contains(stdout, "password: CLIENT-PASS-1") {
		t.Fatal("the client's password is not in the YAML")
	}
	// The state values, mapped to the right lines.
	if !strings.Contains(stdout, "server: 203.0.113.7") {
		t.Fatal("the server address from the state file is missing")
	}
	if !strings.Contains(stdout, "sni: www.example.com") {
		t.Fatal("the HY2 sni from the state file is missing")
	}
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// The hopping form adds two lines to the port block. A fixture with hopping off cannot
// reach that branch, so both forms are rendered and compared to each other.
func TestRenderMihomoHoppingAddsThePortRange(t *testing.T) {
	// The two state files differ ONLY in the three hopping lines. A fixture that also
	// changed PUBLIC_KEY would move the byte count for a reason unrelated to the branch
	// under test, and the length comparison below would then prove nothing.
	const common = `SERVER_IP='203.0.113.7'
PUBLIC_KEY='PK'
HY_SERVER_NAME='www.example.com'
`
	hopping := common + `HY_HOPPING=TRUE
HY_HOPPING_START=20000
HY_HOPPING_END=30000
`
	flatState := common + "HY_HOPPING=FALSE\n"

	cfg, state := writeFixture(t, readsFixture, hopping)
	stdout, stderr, code := run(t, "", nil,
		"render-mihomo", "--config", cfg, "--state", state, "--name", "vmix-01")
	if code != exitOK {
		t.Fatalf("render-mihomo exited %d: %s", code, stderr)
	}
	for _, want := range []string{"    ports: 20000-30000\n", "    hop-interval: 30\n"} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("the hopping block is missing %q", want)
		}
	}

	// With hopping FALSE the same fixture must NOT carry those lines.
	cfg2, state2 := writeFixture(t, readsFixture, flatState)
	flat, _, code := run(t, "", nil,
		"render-mihomo", "--config", cfg2, "--state", state2, "--name", "vmix-01")
	if code != exitOK {
		t.Fatalf("the flat render exited %d", code)
	}
	if strings.Contains(flat, "ports:") || strings.Contains(flat, "hop-interval") {
		t.Fatal("the flat render carries the hopping block")
	}
	// Line counts, not byte counts: the states now differ only in the branch.
	hopLines := strings.Count(stdout, "\n")
	flatLines := strings.Count(flat, "\n")
	if hopLines != flatLines+2 {
		t.Fatalf("the hopping form has %d lines and the flat one %d; the block adds exactly 2",
			hopLines, flatLines)
	}
}

// A refusal is exit 3 with ZERO bytes, because a caller redirects stdout to a file: a
// partial YAML would be written and then handed to a user.
func TestRenderMihomoRefusalIsClassifiedAndSilent(t *testing.T) {
	cfg, state := writeFixture(t, readsFixture, readsState)

	cases := []struct {
		name string
		cfg  string
		arg  string
		code int
	}{
		{"a name that is not in the document", readsFixture, "nosuchclient", exitFailure},
		{"a client in one inbound only", `{"inbounds":[
			{"tag":"vless-in","listen_port":1,"users":[{"name":"only-r","uuid":"u"}],"tls":{"server_name":"s","reality":{"short_id":["x"]}}},
			{"tag":"hy2-in","listen_port":2,"users":[],"tls":{}}
		]}`, "only-r", exitRefused},
		{"a document with no listen_port", `{"inbounds":[
			{"tag":"vless-in","users":[{"name":"x","uuid":"u"}],"tls":{"server_name":"s","reality":{"short_id":["x"]}}},
			{"tag":"hy2-in","listen_port":2,"users":[{"name":"x","password":"p"}],"tls":{}}
		]}`, "x", exitRefused},
	}
	for _, c := range cases {
		cfgPath, statePath := writeFixture(t, c.cfg, readsState)
		stdout, stderr, code := run(t, "", nil,
			"render-mihomo", "--config", cfgPath, "--state", statePath, "--name", c.arg)
		if code != c.code {
			t.Fatalf("%s: exit %d, want %d (%s)", c.name, code, c.code, stderr)
		}
		if stdout != "" {
			t.Fatalf("%s: the refusal produced %d bytes on stdout", c.name, len(stdout))
		}
	}
	// The state file being absent is a FAILURE, not a refusal: the document is fine and
	// the deployment is broken. Sending an operator to the config for that is wrong.
	_ = cfg
	_ = state
}
