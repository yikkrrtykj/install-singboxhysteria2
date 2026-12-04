package configengine

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// THE DIFFERENTIAL ORACLE.
//
// These tests compare this package against the real `jq` binary rather than against
// this package's own expectations. That distinction matters: a test that asserts
// only what the Go code already produces proves the code is self-consistent, not
// that it agrees with the Shell engine. Byte parity is a claim about jq, so jq has
// to be in the loop.
//
// When jq is not on PATH the differential tests SKIP rather than fail, and say so
// loudly, because a green run that silently skipped the oracle would be worse than
// a red one. CI installs a pinned jq so the skip does not occur there.
//
// The one thing these tests cannot do on this host: jq still emits CRLF on Windows,
// so the comparison strips a trailing CR from the oracle's output. That normalises
// the PLATFORM, not the behaviour — the byte-parity claim is asserted only for the
// bytes jq itself produced, and the LF-only file contract is enforced separately by
// TestMarshalTrailingNewlineExactlyOne.

// jqBin locates the oracle once.
func jqBin(t *testing.T) string {
	t.Helper()
	path, err := exec.LookPath("jq")
	if err != nil {
		t.Skip("jq not on PATH: the differential oracle is unavailable; " +
			"byte parity is asserted in CI where a pinned jq is installed")
	}
	return path
}

// runJQ filters a document through jq with the given program and arguments, and
// returns the oracle's stdout as LF-terminated bytes.
func runJQ(t *testing.T, bin string, input []byte, program string, args ...string) []byte {
	t.Helper()
	// jq option parsing stops at the first non-option, so every flag must precede
	// the filter program. Putting a flag after it makes jq treat the flag as an
	// input filename, which silently yields a null $cfg rather than an error.
	argv := append([]string{"-c"}, args...)
	argv = append(argv, program)
	cmd := exec.Command(bin, argv...)
	cmd.Stdin = bytes.NewReader(input)
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("jq %q failed: %v\nstderr: %s", program, err, errb.String())
	}
	// Normalise the Windows CRLF artefact, never content.
	return bytes.ReplaceAll(out.Bytes(), []byte("\r\n"), []byte("\n"))
}

// runJQLine runs jq's default (pretty) output, which is what the Shell's candidate
// transforms produce.
func runJQPretty(t *testing.T, bin string, input []byte, program string, args ...string) []byte {
	t.Helper()
	argv := append([]string{}, args...)
	argv = append(argv, program)
	cmd := exec.Command(bin, argv...)
	cmd.Stdin = bytes.NewReader(input)
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("jq %q failed: %v\nstderr: %s", program, err, errb.String())
	}
	return bytes.ReplaceAll(out.Bytes(), []byte("\r\n"), []byte("\n"))
}

// corpusFiles returns every JSON document under testdata/corpus.
func corpusFiles(t *testing.T) []string {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join("testdata", "corpus", "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) == 0 {
		t.Fatal("no corpus files: every byte-parity claim in this package would be untested")
	}
	return paths
}

// TestRoundTripMatchesJQ is the central parity test: parsing each corpus document
// and printing it must yield exactly what `jq .` yields. If this passes, the printer
// and the parser agree with the oracle on the documents the engine actually handles.
func TestRoundTripMatchesJQ(t *testing.T) {
	bin := jqBin(t)
	for _, path := range corpusFiles(t) {
		path := path
		t.Run(filepath.Base(path), func(t *testing.T) {
			src, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			v, err := Parse(src)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			got := Marshal(v)
			want := runJQPretty(t, bin, src, ".")
			if !bytes.Equal(got, want) {
				t.Fatalf("byte mismatch with jq on %s\ngot  %d bytes\nwant %d bytes\nfirst difference:\n%s",
					path, len(got), len(want), describeFirstDiff(got, want))
			}
		})
	}
}

// TestAddCandidateMatchesJQ replays cm_add_candidate_planned against the oracle.
// The jq program below is transcribed from the Shell function verbatim, including
// the member order of the appended objects, because that order IS the bytes.
func TestAddCandidateMatchesJQ(t *testing.T) {
	bin := jqBin(t)

	// The exact program from lib/client-management.sh:753, with the credential
	// shape check expressed the same way. `--slurpfile` reads the document, which
	// is how the Shell avoids passing the config on stdin.
	program := `. as $cred
	  | if (($cred | type) != "object")
	       or (($cred.uuid | type) != "string") or ($cred.uuid == "")
	       or (($cred.password | type) != "string") or ($cred.password == "")
	    then error("planned credential shape invalid")
	    else
	      $cfg[0]
	      | (.inbounds[] | select(.tag == "vless-in") | .users) +=
	          [{"name": $name, "uuid": $cred.uuid, "flow": "xtls-rprx-vision"}]
	      | (.inbounds[] | select(.tag == "hy2-in") | .users) +=
	          [{"name": $name, "password": $cred.password}]
	    end`

	creds := []Credentials{
		{UUID: "11111111-2222-3333-4444-555555555555", Password: "s3cret-pass-1"},
		{UUID: "6f8b1e2c-4a3d-4f52-9c1e-2d7a5b8c9d01", Password: "hunter2pass"},
		// Escaping stress: a quote, a backslash, a tab, a DEL and a U+2028 in the
		// password. If the printer and jq disagreed about any of these, the added
		// member would differ in bytes even though the JSON value were equal.
		{UUID: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", Password: "p\"q\\r\ts\x7fu\u2028v"},
	}

	for _, path := range corpusFiles(t) {
		path := path
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		doc, err := Parse(src)
		if err != nil {
			t.Fatalf("%s: Parse: %v", path, err)
		}
		// See the note in TestDeleteCandidateMatchesJQ: an inconsistent document is
		// refused by design, so it has no positive jq replay.
		if ok, _, err := Consistent(doc); err != nil || !ok {
			continue
		}
		for _, cred := range creds {
			cred := cred
			name := freeAddableName(doc)
			if name == "" {
				t.Skip("no addable name is free in this document")
			}
			t.Run(filepath.Base(path)+"/"+name, func(t *testing.T) {
				got, err := GenerateAddCandidate(doc, name, FixedCredentials{cred})
				if err != nil {
					t.Fatalf("GenerateAddCandidate: %v", err)
				}
				// The Shell streams the CREDENTIAL on stdin (inherited fd 8) and
				// passes the config via --slurpfile, so `.` is the credential and
				// $cfg[0] is the document. Transcribing the program without
				// transcribing that wiring would test a different program.
				want := runJQPretty(t, bin, []byte(credJSON(t, cred)), program,
					"--slurpfile", "cfg", path,
					"--arg", "name", name,
				)
				if !bytes.Equal(got, want) {
					t.Fatalf("add candidate mismatch with jq\ngot  %d bytes\nwant %d bytes\nfirst difference:\n%s",
						len(got), len(want), describeFirstDiff(got, want))
				}
			})
		}
	}
}

// TestDeleteCandidateMatchesJQ replays cm_delete_candidate against the oracle.
func TestDeleteCandidateMatchesJQ(t *testing.T) {
	bin := jqBin(t)
	program := `(.inbounds[] | select(.tag == "vless-in") | .users) |=
	    map(select(.name != $name)) |
	  (.inbounds[] | select(.tag == "hy2-in") | .users) |=
	    map(select(.name != $name))`

	paths := corpusFiles(t)
	for _, path := range paths {
		path := path
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		doc, err := Parse(src)
		if err != nil {
			t.Fatalf("%s: Parse: %v", path, err)
		}
		// Delete a name the document actually carries and that the engine will
		// accept for deletion. The reserved name is deliberately excluded here: it
		// is refused by DeletableClientName, which has its own test, and comparing
		// a refused Go operation against a jq run that happily deletes it would be
		// comparing two different questions.
		// An inconsistent document is deliberately refused here (the Shell refuses
		// it too, in candidate_problems before commit), so a jq replay would be
		// comparing a refused operation against a performed one. Those documents
		// are covered by TestInconsistentDocumentsAreRefused.
		if ok, _, err := Consistent(doc); err != nil || !ok {
			continue
		}
		for _, name := range deletableNames(doc) {
			name := name
			t.Run(filepath.Base(path)+"/"+name, func(t *testing.T) {
				got, err := GenerateDeleteCandidate(doc, name)
				if err != nil {
					t.Fatalf("GenerateDeleteCandidate: %v", err)
				}
				// cm_delete_candidate passes the config as a file ARGUMENT, not on
				// stdin: `jq --arg name "$name" '<program>' "$cfg" > "$out"`.
				_ = src
				want := runJQFile(t, bin, path, program, "--arg", "name", name)
				if !bytes.Equal(got, want) {
					t.Fatalf("delete candidate mismatch with jq\ngot  %d bytes\nwant %d bytes\nfirst difference:\n%s",
						len(got), len(want), describeFirstDiff(got, want))
				}
			})
		}
	}
}

// credJSON renders a credential pair the way the Shell streams it to jq: a small
// JSON object. encoding/json is correct HERE because the value is fed to jq as
// --argjson and jq re-serialises it; this is not the parity-critical path.
func credJSON(t *testing.T, c Credentials) string {
	t.Helper()
	b, err := json.Marshal(map[string]string{"uuid": c.UUID, "password": c.Password})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// describeFirstDiff renders the first differing byte with context, which is far
// more useful for a byte-parity failure than a line-oriented diff: the difference is
// often a single escaped byte inside a long line.
func describeFirstDiff(got, want []byte) string {
	n := len(got)
	if len(want) < n {
		n = len(want)
	}
	for i := 0; i < n; i++ {
		if got[i] != want[i] {
			lo := i - 40
			if lo < 0 {
				lo = 0
			}
			hi := i + 40
			if hi > n {
				hi = n
			}
			return fmt.Sprintf("byte %d: got %q want %q\n  context got:  %q\n  context want: %q",
				i, got[i], want[i], got[lo:hi], want[lo:hi])
		}
	}
	return fmt.Sprintf("common prefix of %d bytes; lengths got=%d want=%d", n, len(got), len(want))
}

// TestEqualityMatchesJQ is the differential test for Equal / EquivalentNumber: it asks
// the pinned jq binary the same question the package answers, for every pair in a fixed
// corpus of tricky values, and requires the two to agree.
//
// This matters because the set comparison and the duplicate test are BUILT on equality.
// A hand-written equality that is self-consistent but differs from jq would make both
// predicates disagree with the Shell in the same direction, and no differential test at
// the predicate level would catch it.
func TestEqualityMatchesJQ(t *testing.T) {
	jqBin := jqBin(t)

	values := []string{
		"null", "true", "false",
		"0", "-0", "0.0", "1", "1.0", "1e0", "10e-1", "1.5", "1.50",
		"0.1", "0.10", "0.10000000000000001", "1e3", "1000", "1e-3", "0.001",
		"1e400", "10e399", "1e401",
		`""`, `"0"`, `"1"`, `"true"`, `"a"`, `"a b"`,
		"[]", "[1]", "[1,2]", "[2,1]", "[0]",
		"{}", `{"a":1}`, `{"a":1,"b":2}`, `{"b":2,"a":1}`, `{"a":1,"b":3}`,
	}

	// One jq invocation for the whole matrix: 37 values is 1369 pairs, and spawning a
	// process per pair made this test take a minute for no extra coverage.
	doc := "[" + strings.Join(values, ",") + "]"
	raw := string(runJQ(t, jqBin, []byte(doc),
		"[.[] as $a | [.[] as $b | ($a == $b)]]"))
	var matrix [][]bool
	if err := json.Unmarshal([]byte(raw), &matrix); err != nil {
		t.Fatalf("could not decode the jq equality matrix: %v\n%s", err, raw)
	}
	if len(matrix) != len(values) {
		t.Fatalf("jq returned %d rows for %d values", len(matrix), len(values))
	}

	parsed := make([]*Value, len(values))
	for i, src := range values {
		v, err := Parse([]byte(src))
		if err != nil {
			t.Fatalf("Parse(%s): %v", src, err)
		}
		parsed[i] = v
	}

	for i, a := range values {
		if len(matrix[i]) != len(values) {
			t.Fatalf("jq row %d has %d columns, want %d", i, len(matrix[i]), len(values))
		}
		for j, b := range values {
			want := matrix[i][j]
			got := Equal(parsed[i], parsed[j])
			if got != want {
				t.Errorf("Equal(%s, %s) = %v, jq says %v", a, b, got, want)
			}
		}
	}
}

// TestOracleIsThePinnedVersion guards against a differential suite that passes
// because the local jq is not the jq CI pins. A jq whose major/minor differ could
// legitimately format differently, and a silent difference would invalidate every
// parity claim above.
//
// This is deliberately STRICT: it fails on jq 1.7.1, which is what Ubuntu 24.04 ships
// and therefore what the Shell engine runs in production. Two jq versions are not
// "naturally equivalent", and treating them as such would be the exact mistake this
// test exists to prevent. Production conformance is proved separately, by running the
// same assertions against the production version and recording that they agree --
// see the `config engine (production jq)` CI job. Strict here, evidenced there.
func TestOracleIsThePinnedVersion(t *testing.T) {
	const wantMajorMinor = "1.8"
	bin := jqBin(t)
	out, err := exec.Command(bin, "--version").Output()
	if err != nil {
		t.Fatalf("jq --version: %v", err)
	}
	v := string(bytes.TrimSpace(out))
	if len(v) < len("jq-1.8") || v[:len("jq-1.8")] != "jq-"+wantMajorMinor {
		t.Fatalf("oracle is %q, but the parity table was measured against jq-%s; "+
			"re-measure or pin the version", v, wantMajorMinor)
	}
}

// runJQFile runs jq with the document as an input FILE argument, which is how
// cm_delete_candidate invokes it. A nil stdin is passed so a program that tried to
// read stdin would get EOF rather than the document by accident.
func runJQFile(t *testing.T, bin, path, program string, args ...string) []byte {
	t.Helper()
	argv := append([]string{}, args...)
	argv = append(argv, program, path)
	cmd := exec.Command(bin, argv...)
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("jq (file input) %q failed: %v\nstderr: %s", program, err, errb.String())
	}
	return bytes.ReplaceAll(out.Bytes(), []byte("\r\n"), []byte("\n"))
}

// deletableNames lists the client names in a document that DeletableClientName
// accepts, taking the union across both inbounds so a name present in only one is
// still covered.
//
// The name is read through DashSlashDash and kept as its Text form only AFTER the
// substitution: `DeletableClientName` takes a string, so the type identity that matters
// to the predicates has already been resolved. A numeric name renders through RawText,
// which is what `jq -r` would hand to the Shell, so the delete candidate is generated for
// the same name the Shell would use.
func deletableNames(doc *Value) []string {
	seen := map[string]bool{}
	var out []string
	for _, tag := range []string{RealityInboundTag, Hysteria2InboundTag} {
		in := firstInboundWithTag(doc, tag)
		if in == nil {
			continue
		}
		users := in.Get("users")
		if !users.IsArray() {
			continue
		}
		for _, u := range users.Items {
			if !u.IsObject() {
				continue
			}
			v, _ := u.Get("name").DashSlashDash(emptyString())
			n := v.RawText()
			if n == "" || seen[n] {
				continue
			}
			seen[n] = true
			if _, ok := DeletableClientName(n); ok {
				out = append(out, n)
			}
		}
	}
	return out
}

// freeAddableName returns a name that AddableClientName accepts and that the
// document does not already carry. Hard-coding one name would make the corpus
// documents that already contain it fail for a reason unrelated to parity.
func freeAddableName(doc *Value) string {
	candidates := []string{
		"alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi",
		"client-01", "client_02", "client.03", "A", "9z", "zz-top",
	}
	for _, n := range candidates {
		if _, ok := AddableClientName(n); !ok {
			continue
		}
		if !NameExists(doc, n) {
			return n
		}
	}
	return ""
}

// readFile is a tiny indirection so the differential tests can share one helper name.
func readFile(path string) ([]byte, error) { return os.ReadFile(path) }
