package configengine

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// THE TRUST ANCHOR TESTS.
//
// The digest is a frozen definition with exactly one formula, and the Mihomo YAML is
// the one product whose bytes are pinned on the Shell side already
// (tests/e3/test-m4-renderer.sh). Both are therefore testable as byte facts rather
// than as "whatever the implementation currently does".

// TestCredentialDigestKnownVectors pins SHA256(uuid + "\n" + password).
//
// The vectors are computed independently here with crypto/sha256 over an explicitly
// built byte slice, not by calling CredentialDigest, so a change to the function's
// separator or encoding cannot pass by agreeing with itself.
func TestCredentialDigestKnownVectors(t *testing.T) {
	cases := []struct{ uuid, password string }{
		{"6f8b1e2c-4a3d-4f52-9c1e-2d7a5b8c9d01", "hunter2pass"},
		{"11111111-2222-3333-4444-555555555555", "s3cret-pass-1"},
		{"", "only-password"},
		{"only-uuid", ""},
		{"a", "b"},
		{"客户", "密码"},
		// A password that itself contains a newline: the separator is one declared
		// byte, and a password with its own newline must not be normalised away.
		{"u", "p\nq"},
	}
	for _, c := range cases {
		want := ""
		if c.uuid != "" && c.password != "" {
			sum := sha256.Sum256([]byte(c.uuid + "\n" + c.password))
			want = hex.EncodeToString(sum[:])
		}
		got, err := CredentialDigest(c.uuid, c.password)
		if want == "" {
			if err == nil {
				t.Errorf("CredentialDigest(%q, %q) hashed a half credential: %s", c.uuid, c.password, got)
			}
			continue
		}
		if err != nil {
			t.Fatalf("CredentialDigest(%q, %q): %v", c.uuid, c.password, err)
		}
		if got != want {
			t.Errorf("CredentialDigest(%q, %q) = %s, want %s", c.uuid, c.password, got, want)
		}
		if len(got) != 64 {
			t.Errorf("digest is %d hex chars, want 64", len(got))
		}
		if strings.ToLower(got) != got {
			t.Errorf("digest is not lowercase hex: %s", got)
		}
	}
}

// TestCredentialDigestSeparatorIsLoadBearing proves the separator is exactly one
// newline and not, say, nothing or a NUL: each alternative produces a different
// digest, so an implementation that dropped the newline would fail this test rather
// than silently writing unverifiable journal entries.
func TestCredentialDigestSeparatorIsLoadBearing(t *testing.T) {
	uuid, password := "u", "p"
	got, err := CredentialDigest(uuid, password)
	if err != nil {
		t.Fatal(err)
	}
	for _, alt := range [][2]string{
		{"u" + "p"},          // no separator
		{"u" + "\n\n" + "p"}, // doubled newline
		{"u" + "\r\n" + "p"}, // CRLF
		{"u" + " " + "p"},    // space
		{"u" + "\x00" + "p"}, // NUL
	} {
		sum := sha256.Sum256([]byte(alt[0]))
		if hex.EncodeToString(sum[:]) == got {
			t.Fatalf("digest of %q collides with the canonical form; separator is wrong", alt[0])
		}
	}
}

// TestMihomoTemplateMatchesShellSource compares the Go constant against the printf
// format literal in lib/client-management.sh. This is the only place in the package
// where byte parity with a SOURCE LITERAL can be asserted without running anything,
// and it is worth asserting: the template is 1570 bytes of YAML whose indentation
// matters, and a stray blank line is invisible in review but changes the file.
func TestMihomoTemplateMatchesShellSource(t *testing.T) {
	root := repoRoot(t)
	shPath := filepath.Join(root, "lib", "client-management.sh")
	sh, err := os.ReadFile(shPath)
	if err != nil {
		t.Skipf("Shell source not readable from %s: %v", shPath, err)
	}
	src := string(sh)

	const marker = "    printf 'mixed-port: 7897\n"
	i := strings.Index(src, marker)
	if i < 0 {
		t.Fatalf("could not locate the mihomo printf format in %s; "+
			"if the Shell renderer moved, update this test rather than deleting it", shPath)
	}
	start := i + len("    printf '")
	// The literal ends at the CLOSING QUOTE, and it ends with two newlines: the printf
	// format's final line is blank, and tests/e3/test-m4-renderer.sh asserts the rendered
	// file ends with LF LF ("the template trailing blank line survives"). Locating the end
	// as newline-quote would consume one of those newlines and make the comparison agree
	// with a shortened constant -- exactly the kind of self-certifying test that hides a
	// real byte difference.
	end := strings.Index(src[start:], "' \"$server_ip\"")
	if end < 0 {
		t.Fatal("could not locate the end of the mihomo printf format")
	}
	want := src[start : start+end]

	if mihomoTemplate != want {
		// Report the first differing byte, which is far more actionable for a
		// whitespace difference than a unified diff of 96 lines.
		n := len(want)
		if len(mihomoTemplate) < n {
			n = len(mihomoTemplate)
		}
		for k := 0; k < n; k++ {
			if mihomoTemplate[k] != want[k] {
				lo := k - 30
				if lo < 0 {
					lo = 0
				}
				hi := k + 30
				if hi > n {
					hi = n
				}
				t.Fatalf("mihomo template differs from the Shell source at byte %d\n"+
					"  go:    %q\n  shell: %q", k, mihomoTemplate[lo:hi], want[lo:hi])
			}
		}
		t.Fatalf("mihomo template length differs: go %d, shell %d (the common prefix matches)",
			len(mihomoTemplate), len(want))
	}
}

// TestRenderMihomoGolden renders a fixed input and compares against the bytes the
// Shell printf would produce for the same arguments. The expectation is built here
// from the template plus the same arguments, so this test asserts the ARGUMENT
// ORDER, which is the one thing that can silently be permuted.
func TestRenderMihomoGolden(t *testing.T) {
	doc := mustParse(t, `{"inbounds":[
	  {"tag":"vless-in","listen_port":8443,"tls":{"server_name":"www.example.com",
	    "reality":{"short_id":["0123456789abcdef"]}},
	    "users":[{"name":"a","uuid":"11111111-2222-3333-4444-555555555555","flow":"xtls-rprx-vision"}]},
	  {"tag":"hy2-in","listen_port":8444,
	    "users":[{"name":"a","password":"hy2-pass-1"}]}]}`)
	in := MihomoInput{
		Credentials:       Credentials{UUID: "11111111-2222-3333-4444-555555555555", Password: "hy2-pass-1"},
		RealityPort:       "8443",
		RealityServerName: "www.example.com",
		ShortID:           "0123456789abcdef",
		Hysteria2Port:     "8444",
		State: StateFileValues{
			ServerIP:      "203.0.113.10",
			PublicKey:     "PUBKEYBASE64==",
			Hysteria2Name: "hy2.example.com",
			Hopping:       "FALSE",
		},
	}
	got, err := RenderMihomo(doc, "a", in)
	if err != nil {
		t.Fatalf("RenderMihomo: %v", err)
	}

	wantStr := substituteMihomoTemplate(t, mihomoTemplate, []string{
		in.State.ServerIP,    // reality server
		in.RealityPort,       // reality port
		in.Credentials.UUID,  // reality uuid
		in.RealityServerName, // reality servername
		in.State.PublicKey,   // public-key
		in.ShortID,           // short-id
		in.State.ServerIP,    // hy2 server
		"    port: " + in.Hysteria2Port,
		in.Credentials.Password, // hy2 password
		in.State.Hysteria2Name,  // sni
	})
	if string(got) != wantStr {
		t.Fatalf("render differs from the template with the same arguments at byte %d\n"+
			"got:\n%s", firstDiffIndex(got, []byte(wantStr)), got)
	}
	// The renderer must end with the template's trailing blank line: LF LF. The Shell's
	// own renderer test asserts this, and it is part of the file's bytes.
	if !bytes.HasSuffix(got, []byte("\n\n")) {
		t.Fatalf("render does not end with LF LF (the trailing blank line): %q", tail(got, 8))
	}
}

// TestRenderMihomoHoppingForm covers the second port-block shape: hopping enabled
// with a digit-only range adds `ports:` and `hop-interval:`.
func TestRenderMihomoHoppingForm(t *testing.T) {
	doc := mustParse(t, `{"inbounds":[
	  {"tag":"vless-in","listen_port":8443,"tls":{"server_name":"s.example.com",
	    "reality":{"short_id":["abc"]}},
	    "users":[{"name":"a","uuid":"u","flow":"xtls-rprx-vision"}]},
	  {"tag":"hy2-in","listen_port":8444,"users":[{"name":"a","password":"p"}]}]}`)
	base := MihomoInput{
		Credentials:       Credentials{UUID: "u", Password: "p"},
		RealityPort:       "8443",
		RealityServerName: "s.example.com",
		ShortID:           "abc",
		Hysteria2Port:     "8444",
		State: StateFileValues{
			ServerIP: "1.2.3.4", PublicKey: "PK", Hysteria2Name: "h.example.com",
			Hopping: "TRUE", HoppingStart: "20000", HoppingEnd: "30000",
		},
	}
	got, err := RenderMihomo(doc, "a", base)
	if err != nil {
		t.Fatal(err)
	}
	s := string(got)
	for _, want := range []string{
		"    port: 8444\n    ports: 20000-30000\n    hop-interval: 30\n",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("hopping port block missing; expected %q in:\n%s", want, s)
		}
	}

	// A non-digit range must fall back to the single-port form, exactly as the
	// Shell's `[[ ... =~ ^[0-9]+$ ]]` guards do. A range like "20000-" must not
	// reach the YAML.
	base.State.HoppingEnd = "30000-"
	got2, err := RenderMihomo(doc, "a", base)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(got2), "ports:") {
		t.Fatalf("a non-digit range must not produce a ports: line:\n%s", got2)
	}
	if !strings.Contains(string(got2), "    port: 8444\n") {
		t.Fatalf("single-port form missing:\n%s", got2)
	}
}

// TestRenderMihomoRefuses covers every refusal path, and asserts ZERO bytes each
// time. A partial YAML is worse than none because it would be written to a file.
func TestRenderMihomoRefuses(t *testing.T) {
	consistent := `{"inbounds":[
	  {"tag":"vless-in","listen_port":8443,"tls":{"server_name":"s.example.com",
	    "reality":{"short_id":["abc"]}},
	    "users":[{"name":"a","uuid":"u","flow":"xtls-rprx-vision"}]},
	  {"tag":"hy2-in","listen_port":8444,"users":[{"name":"a","password":"p"}]}]}`
	inconsistent := `{"inbounds":[
	  {"tag":"vless-in","listen_port":8443,"tls":{"server_name":"s.example.com",
	    "reality":{"short_id":["abc"]}},
	    "users":[{"name":"a","uuid":"u","flow":"xtls-rprx-vision"},
	             {"name":"b","uuid":"v","flow":"xtls-rprx-vision"}]},
	  {"tag":"hy2-in","listen_port":8444,"users":[{"name":"a","password":"p"}]}]}`

	goodIn := MihomoInput{
		Credentials:       Credentials{UUID: "u", Password: "p"},
		RealityPort:       "8443",
		RealityServerName: "s.example.com",
		ShortID:           "abc",
		Hysteria2Port:     "8444",
		State:             StateFileValues{ServerIP: "1.2.3.4", PublicKey: "PK", Hysteria2Name: "h"},
	}

	cases := []struct {
		name string
		doc  string
		who  string
		in   MihomoInput
	}{
		{"invalid name", consistent, "bad name", goodIn},
		{"empty name", consistent, "", goodIn},
		{"absent client", consistent, "nobody", goodIn},
		{"global inconsistency", inconsistent, "a", goodIn},
		{"credential mismatch", consistent, "a", func() MihomoInput {
			m := goodIn
			m.Credentials.Password = "different"
			return m
		}()},
		{"missing reality port", consistent, "a", func() MihomoInput {
			m := goodIn
			m.RealityPort = ""
			return m
		}()},
		{"missing server name", consistent, "a", func() MihomoInput {
			m := goodIn
			m.RealityServerName = ""
			return m
		}()},
		{"missing short id", consistent, "a", func() MihomoInput {
			m := goodIn
			m.ShortID = ""
			return m
		}()},
		{"missing hy2 port", consistent, "a", func() MihomoInput {
			m := goodIn
			m.Hysteria2Port = ""
			return m
		}()},
		{"missing server ip", consistent, "a", func() MihomoInput {
			m := goodIn
			m.State.ServerIP = ""
			return m
		}()},
		{"missing public key", consistent, "a", func() MihomoInput {
			m := goodIn
			m.State.PublicKey = ""
			return m
		}()},
		{"missing hy2 sni", consistent, "a", func() MihomoInput {
			m := goodIn
			m.State.Hysteria2Name = ""
			return m
		}()},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			doc := mustParse(t, c.doc)
			got, err := RenderMihomo(doc, c.who, c.in)
			if err == nil {
				t.Fatalf("expected a refusal, got %d bytes", len(got))
			}
			if len(got) != 0 {
				t.Fatalf("refusal must produce ZERO bytes, got %d: %q", len(got), got)
			}
		})
	}
}

// TestRenderMihomoCredentialIsData proves a credential containing a printf
// placeholder is emitted literally. The Shell achieves this by passing every value as
// an ARGUMENT rather than into the format; Go achieves it because %s substitution is
// positional. A single-pass string replacement that re-scanned its own output would
// expand the second %s, and this test is what would catch that.
func TestRenderMihomoCredentialIsData(t *testing.T) {
	tricky := "pa%s%s-x%dy"
	doc := mustParse(t, `{"inbounds":[
	  {"tag":"vless-in","listen_port":8443,"tls":{"server_name":"s",
	    "reality":{"short_id":["abc"]}},
	    "users":[{"name":"a","uuid":"u%v","flow":"xtls-rprx-vision"}]},
	  {"tag":"hy2-in","listen_port":8444,"users":[{"name":"a","password":"`+
		strings.ReplaceAll(tricky, "%", "%")+`"}]}]}`)
	in := MihomoInput{
		Credentials:       Credentials{UUID: "u%v", Password: tricky},
		RealityPort:       "8443",
		RealityServerName: "s",
		ShortID:           "abc",
		Hysteria2Port:     "8444",
		State:             StateFileValues{ServerIP: "1.2.3.4", PublicKey: "PK", Hysteria2Name: "h"},
	}
	got, err := RenderMihomo(doc, "a", in)
	if err != nil {
		t.Fatalf("RenderMihomo: %v", err)
	}
	if !strings.Contains(string(got), "    password: "+tricky+"\n") {
		t.Fatalf("password containing %% was altered; got:\n%s", got)
	}
	if !strings.Contains(string(got), "    uuid: u%v\n") {
		t.Fatalf("uuid containing %% was altered; got:\n%s", got)
	}
}

// --- helpers -----------------------------------------------------------------

func mustParse(t *testing.T, s string) *Value {
	t.Helper()
	v, err := Parse([]byte(s))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return v
}

// substituteMihomoTemplate replaces the template's %s verbs with the arguments in
// order, one pass, mirroring printf's positional substitution.
func substituteMihomoTemplate(t *testing.T, tmpl string, args []string) string {
	t.Helper()
	var b strings.Builder
	ai := 0
	for i := 0; i < len(tmpl); i++ {
		if tmpl[i] == '%' && i+1 < len(tmpl) && tmpl[i+1] == 's' {
			if ai >= len(args) {
				t.Fatalf("template has more %%s verbs than the %d arguments supplied", len(args))
			}
			b.WriteString(args[ai])
			ai++
			i++
			continue
		}
		b.WriteByte(tmpl[i])
	}
	if ai != len(args) {
		t.Fatalf("template consumed %d of %d arguments", ai, len(args))
	}
	return b.String()
}

func firstDiffIndex(a, b []byte) int {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		if a[i] != b[i] {
			return i
		}
	}
	return n
}

func tail(b []byte, n int) []byte {
	if len(b) <= n {
		return b
	}
	return b[len(b)-n:]
}

// repoRoot finds the repository root by walking up until a directory containing
// both `install.sh` and `um/go.mod` is found.
func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 12; i++ {
		if _, err := os.Stat(filepath.Join(dir, "install.sh")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	t.Skipf("repository root not found from %s (running from %s)", dir, runtime.GOOS)
	return ""
}

// TestDigestMatchesShell is the differential test for the frozen formula: it runs the
// Shell's own cm_cred_digest_of and compares. Where bash and sha256sum are available
// this turns "the formula is SHA256(uuid + newline + password)" from a comment into a
// checked fact.
func TestDigestMatchesShell(t *testing.T) {
	// bash and sha256sum are what the Shell primitive itself requires, so probe for
	// them rather than assuming a platform: Git Bash on Windows provides both, and a
	// platform check would skip a run that would actually have proved the formula.
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not on PATH; the Shell digest oracle is unavailable")
	}
	if _, err := exec.LookPath("sha256sum"); err != nil {
		if _, err2 := exec.LookPath("openssl"); err2 != nil {
			t.Skip("neither sha256sum nor openssl on PATH; the Shell primitive cannot run")
		}
	}
	root := repoRoot(t)
	lib := filepath.Join(root, "lib", "client-management.sh")
	if _, err := os.Stat(lib); err != nil {
		t.Skipf("Shell library unavailable: %v", err)
	}
	// cm_cred_digest_of reads the two values from stdin (one per line) and feeds the
	// exact bytes to sha256sum, so the oracle and this package must agree on the
	// separator without either one being told what it is.
	script := `set -eu
. "$1"
cm_cred_digest_of "$2" "$3"
`
	cases := []struct{ uuid, password string }{
		{"u", "p"},
		{"11111111-2222-3333-4444-555555555555", "s3cret-pass-1"},
		{"6f8b1e2c-4a3d-4f52-9c1e-2d7a5b8c9d01", "hunter2pass"},
	}
	for _, c := range cases {
		cmd := exec.Command("bash", "-c", script, "bash", lib, c.uuid, c.password)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("Shell digest failed: %v", err)
		}
		shellDigest := strings.TrimSpace(strings.ReplaceAll(string(out), "\r", ""))
		goDigest, err := CredentialDigest(c.uuid, c.password)
		if err != nil {
			t.Fatal(err)
		}
		if shellDigest != goDigest {
			t.Fatalf("digest differs for (%q,%q): shell %s, go %s", c.uuid, c.password, shellDigest, goDigest)
		}
	}
}

// TestMihomoRenderEndsWithBlankLine pins the trailing-byte contract that the Shell's
// own renderer test asserts (tests/e3/test-m4-renderer.sh, "the template trailing blank
// line survives (ends with LF LF)"). It is separate from the template comparison above
// because that test can be made to agree with a truncated constant by moving its end
// anchor; this one asserts the specific byte sequence the product contract names.
func TestMihomoRenderEndsWithBlankLine(t *testing.T) {
	doc := mustParse(t, `{"inbounds":[
	  {"tag":"vless-in","listen_port":8443,"tls":{"server_name":"s.example.com",
	    "reality":{"short_id":["abc"]}},
	    "users":[{"name":"a","uuid":"u","flow":"xtls-rprx-vision"}]},
	  {"tag":"hy2-in","listen_port":8444,"users":[{"name":"a","password":"p"}]}]}`)
	in := MihomoInput{
		Credentials:       Credentials{UUID: "u", Password: "p"},
		RealityPort:       "8443",
		RealityServerName: "s.example.com",
		ShortID:           "abc",
		Hysteria2Port:     "8444",
		State:             StateFileValues{ServerIP: "1.2.3.4", PublicKey: "PK", Hysteria2Name: "h"},
	}
	out, err := RenderMihomo(doc, "a", in)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(out); n < 2 || out[n-1] != '\n' || out[n-2] != '\n' {
		t.Fatalf("the render must end with LF LF (the template's trailing blank line); "+
			"it ends with %q", out[maxInt(0, len(out)-4):])
	}
	// And the template constant itself must carry it, so a change to the constant is
	// caught even before a render is attempted.
	if !strings.HasSuffix(mihomoTemplate, "\n\n") {
		t.Fatal("mihomoTemplate does not end with a blank line")
	}
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
