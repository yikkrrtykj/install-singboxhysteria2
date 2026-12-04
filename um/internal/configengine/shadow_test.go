package configengine

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"go/ast"
	goparser "go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// STAGE 3 SHADOW TEST.
//
// This is the end-to-end comparison: a real document goes through the real Shell
// functions and through this package, and the two answers are compared with
// CompareOutcomes. It is the only test in the package that exercises the SHELL
// ENGINE'S OWN CODE rather than a transcription of its jq programs, so it catches the
// class of error a transcription cannot: a mistake shared by the transcription and the
// Go implementation.

// shellHarness sources the real client-management library and exposes a tiny
// command interface over stdin. Credentials travel as base64 so an empty or
// quote-bearing value survives transport.
//
// Everything the harness emits is either a byte stream or a machine-readable verdict:
// no Shell prose is compared, because this package does not reproduce it.
const shellHarness = `set -uo pipefail
LIB="$1"; CFG="$2"; shift 2
# The library expects these globals; the functions used here do not touch the network,
# the database or the live config path beyond reading CFG.
SB_SERVER_CONFIG="$CFG"
SB_STATE_FILE="${SB_STATE_FILE:-/nonexistent-state-file}"
REALITY_INBOUND_TAG="vless-in"
HY2_INBOUND_TAG="hy2-in"
SB_SING_BOX_BIN="${SB_SING_BOX_BIN:-/bin/true}"
. "$LIB" || { echo "SOURCING FAILED" >&2; exit 90; }

cmd="$1"
case "$cmd" in
  validate)
    if ! problems="$(candidate_problems "$CFG")"; then
      printf 'FAILED\n'; exit 0
    fi
    if [ -z "$problems" ]; then
      printf 'PRODUCED\n'
    else
      printf 'REFUSED\n'
      printf '%s\n' "$problems"
    fi
    ;;
  names)
    # The deletable/addable name inventory, one base64 name per line.
    get_reality_client_names "$CFG" | base64 -w0 2>/dev/null | fold -w0 >/dev/null 2>&1 || true
    for n in $(get_reality_client_names "$CFG" | sort -u); do
      [ -n "$n" ] && printf '%s\n' "$(printf '%s' "$n" | base64 -w0 2>/dev/null || printf '%s' "$n" | base64)"
    done
    ;;
  delete)
    name="$(printf '%s' "$2" | base64 -d)"
    out="$SB_TMP_OUT"
    if cm_delete_candidate "$CFG" "$name" "$out"; then
      printf 'PRODUCED\n'; cat "$out"
    else
      printf 'FAILED\n'
    fi
    ;;
  digest)
    # After the preamble shifts the two leading arguments away, $1 is the command
    # itself, so the first payload argument is $2. Using $1 here decodes the command
    # name "digest" as the uuid, which yields a valid-looking digest of the wrong bytes.
    uuid="$(printf '%s' "$2" | base64 -d)"
    password="$(printf '%s' "$3" | base64 -d)"
    if d="$(cm_cred_digest_of "$uuid" "$password")"; then
      printf 'PRODUCED\n%s\n' "$d"
    else
      printf 'FAILED\n'
    fi
    ;;
  *)
    echo "unknown command: $cmd" >&2; exit 91
    ;;
esac
`

// shellRun executes the harness and returns its parsed answer.
//
// Commands are separated from payload by a fixed protocol: the first line is the
// verdict, the remainder is the payload. A verdict the parser does not recognise is a
// test failure rather than a silent "failed", because an unrecognised verdict means the
// harness itself broke.
func shellRun(t *testing.T, lib, cfg, tmpOut, cmd string, args ...string) Outcome {
	t.Helper()
	all := append([]string{"-c", shellHarness, "bash", lib, cfg, cmd}, args...)
	c := exec.Command("bash", all...)
	c.Env = append(os.Environ(), "SB_TMP_OUT="+tmpOut)
	var out, errb bytes.Buffer
	c.Stdout = &out
	c.Stderr = &errb
	if err := c.Run(); err != nil {
		t.Fatalf("shell harness %s failed: %v\nstderr: %s", cmd, err, errb.String())
	}
	raw := out.String()
	line, rest, _ := strings.Cut(raw, "\n")
	line = strings.TrimSpace(line)
	switch line {
	case "PRODUCED":
		// The harness reads everything after the verdict line. For a shell command
		// whose own output ends with printf '%s\n', the payload therefore ends with one
		// trailing newline that is transport rather than content. Strip exactly one, so
		// "digest bytes" means the digest and not the newline that carried it.
		// jq emits CRLF when it runs on Windows, so a candidate written by the Shell
		// on this host is the same CONTENT as the Go output with every LF doubled by a
		// CR. Normalise the platform artefact here, in the harness, and say so: the
		// parity claim is about bytes jq produced, and on the platform where the Shell
		// actually runs (Linux CI) there is no CR to strip. Hiding this inside the
		// comparison instead would weaken the contract on every platform.
		payload := strings.ReplaceAll(rest, "\r\n", "\n")
		if payload == "" {
			// validate: the audit prints nothing on success, and the harness's own
			// verdict line already consumed the newline.
			return Outcome{Kind: OutcomeProduced}
		}
		// A candidate legitimately ends with a newline -- that trailing byte IS part of
		// the file the Shell would commit, so it must not be trimmed. Only a digest,
		// whose newline is printf transport rather than content, is trimmed, and each
		// caller says which it is receiving.
		return Outcome{Kind: OutcomeProduced, Bytes: []byte(payload)}
	case "REFUSED":
		// The Shell's problem lines are Chinese prose. Only the fact of a refusal is
		// compared for validate, because this package's codes are a different
		// vocabulary; the mapping is asserted in validate_test.go instead.
		return Outcome{Kind: OutcomeRefused, Code: CodeRefusedUnspecified, Detail: rest}
	case "FAILED":
		return Outcome{Kind: OutcomeFailed, Code: CodeParseFailed, Detail: strings.TrimSpace(rest)}
	default:
		t.Fatalf("shell harness %s produced an unrecognised verdict %q\nstdout: %s\nstderr: %s",
			cmd, line, raw, errb.String())
		return Outcome{}
	}
}

// TestShadowAgainstRealShellFunctions is the Stage 3 comparison over the corpus.
//
// It runs the REAL cm_delete_candidate and cm_cred_digest_of, and candidate_problems,
// and compares against this package. A document whose audit fails is skipped for the
// byte comparisons (both engines refuse, and the refusal vocabularies differ by design)
// but is still compared at the "does it pass" level.
func TestShadowAgainstRealShellFunctions(t *testing.T) {
	root := repoRoot(t)
	lib := filepath.Join(root, "lib", "client-management.sh")
	if _, err := os.Stat(lib); err != nil {
		t.Skipf("Shell library unavailable: %v", err)
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not on PATH")
	}
	tmp := t.TempDir()

	var report ShadowReport
	for _, path := range corpusFiles(t) {
		path := path
		base := filepath.Base(path)
		src, err := readFile(path)
		if err != nil {
			t.Fatal(err)
		}
		doc, err := Parse(src)
		if err != nil {
			t.Fatalf("%s: Parse: %v", base, err)
		}

		// VALIDATE: does the audit accept the document?
		//
		// The refusal REASON is compared through the phase tables in validate_test.go,
		// not here, because the Shell prints Chinese sentences and this package emits
		// codes. But "both refused" is NOT enough to count as agreement: the COUNT of
		// problems must match too. Without that, a Go audit that reported one problem
		// where the Shell reported four would pass silently -- which is exactly how a
		// real divergence could hide inside the shadow run.
		shellV := shellRun(t, lib, path, "", "validate")
		goV := shadowValidate(doc)
		if shellV.Kind == OutcomeRefused && goV.Kind == OutcomeRefused {
			shellCount := countNonEmptyLines(shellV.Detail)
			goCount := countProblemsInDetail(goV.Detail)
			if shellCount == goCount {
				report.Compared++
			} else {
				report.Divergences = append(report.Divergences, Divergence{
					Scenario: ScenarioValidate, Subject: base,
					Shell: shellV, Go: goV,
					Note: fmt.Sprintf("both refused but with %d vs %d problems", shellCount, goCount),
				})
			}
		} else if ok, why := CompareOutcomes(shellV, goV); ok {
			report.Compared++
		} else {
			report.Divergences = append(report.Divergences, Divergence{
				Scenario: ScenarioValidate, Subject: base,
				Shell: shellV, Go: goV, Note: why,
			})
		}

		// DELETE: byte comparison for each deletable name the audit accepts.
		if shellV.Kind != OutcomeProduced || goV.Kind != OutcomeProduced {
			report.Skipped = append(report.Skipped,
				base+"/delete: the audit does not accept this document, so there is no candidate to compare")
			continue
		}
		for _, name := range deletableNames(doc) {
			name := name
			outPath := filepath.Join(tmp, "cand.json")
			_ = os.Remove(outPath)
			b64 := base64.StdEncoding.EncodeToString([]byte(name))
			// The harness base64-decodes; Go's base64 padding is compatible.
			shellD := shellRun(t, lib, path, outPath, "delete", b64)
			goD := shadowDelete(doc, name)
			subject := base + "/" + name
			if ok, why := CompareOutcomes(shellD, goD); ok {
				report.Compared++
			} else {
				report.Divergences = append(report.Divergences, Divergence{
					Scenario: ScenarioDelete, Subject: subject,
					Shell: shellD, Go: goD, Note: why,
				})
			}
		}

		// DIGEST: the frozen formula, on the document's own credentials.
		for _, name := range deletableNames(doc) {
			cred, err := GetCredentials(doc, name)
			if err != nil {
				// The audit passed, so a half credential here would itself be a bug;
				// treat it as a skip rather than a divergence so it is visible.
				report.Skipped = append(report.Skipped, base+"/digest/"+name+": "+err.Error())
				continue
			}
			shellG := shellRun(t, lib, path, "",
				"digest",
				base64.StdEncoding.EncodeToString([]byte(cred.UUID)),
				base64.StdEncoding.EncodeToString([]byte(cred.Password)))
			// cm_cred_digest ends with printf '%s\n', so the hex arrives with one
			// trailing newline that is transport. Trim it here rather than in the harness,
			// so the harness stays a faithful relay of stdout.
			shellG.Bytes = bytes.TrimSuffix(shellG.Bytes, []byte("\n"))
			goG := shadowDigest(cred)
			subject := base + "/digest/" + name
			if ok, why := CompareOutcomes(shellG, goG); ok {
				report.Compared++
			} else {
				report.Divergences = append(report.Divergences, Divergence{
					Scenario: ScenarioDigest, Subject: subject,
					Shell: shellG, Go: goG, Note: why,
				})
			}
		}
	}

	t.Log(report.Summary())
	if !report.Ok() {
		t.Fatalf("shadow comparison did not reach agreement:\n%s", report.Summary())
	}
	if report.Compared < 10 {
		// A report that compared almost nothing is not evidence. Assert a floor so a
		// future change that quietly stops comparing shows up as a failure.
		t.Fatalf("only %d scenarios compared; the shadow run is not exercising the corpus",
			report.Compared)
	}
}

// TestShadowIsReadOnly is the structural guard for the stage's hardest constraint.
//
// It parses each shipped file and inspects the AST rather than scanning text, because a
// text scan is defeated by identifiers that carry the capability without the spelling:
// `syscall.Open` + `syscall.Write` writes a file, `//go:linkname` can bind to an
// unexported write function, and either would pass a substring check while making the
// package side-effecting. The AST sees the selector and the import path, so it sees both.
//
// A test that only checked runtime behaviour would also pass while a dormant write path
// sat in the file; this one fails the moment such a call is added.
func TestShadowIsReadOnly(t *testing.T) {
	// Forbidden IMPORT PATHS, not just call spellings: importing any of these gives the
	// package a capability it must not have.
	bannedImports := map[string]string{
		"os/exec":       "the package must not spawn subprocesses; an engine that shells out is not a pure function of its input",
		"net":           "the package must not open sockets",
		"net/http":      "the package must not perform network I/O",
		"syscall":       "syscall.Open/syscall.Write can write a file without any os.* identifier appearing",
		"unsafe":        "unsafe plus //go:linkname can reach an unexported write function from another package",
		"plugin":        "loading a plugin would make behaviour depend on external code",
		"os/user":       "the package must not depend on the ambient identity",
		"path/filepath": "path manipulation alone is fine, but its presence next to a banned call usually means a path is being composed for I/O",
	}
	// Forbidden CALLS: the import may be legitimate (os is imported for nothing here, but
	// os.ReadFile in a test is fine), while the specific function must not be reachable.
	bannedCalls := []string{
		"os.WriteFile", "os.Create", "os.OpenFile", "os.Remove", "os.RemoveAll",
		"os.Rename", "os.Mkdir", "os.MkdirAll", "os.Chmod", "os.Chown",
		"os.Symlink", "os.Link", "os.Truncate", "os.CreateTemp", "os.MkdirTemp",
		"ioutil.WriteFile", "ioutil.TempFile",
		"exec.Command", "exec.CommandContext",
	}

	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("no Go files found; the guard would pass vacuously")
	}
	checked := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			// Tests create temp files and run oracles on purpose; the constraint is on
			// the shipped package.
			continue
		}
		checked++
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		fset := token.NewFileSet()
		file, err := goparser.ParseFile(fset, f, src, 0)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		for _, imp := range file.Imports {
			path := strings.Trim(imp.Path.Value, `"`)
			if why, bad := bannedImports[path]; bad {
				t.Errorf("%s imports %q: %s", f, path, why)
			}
		}
		ast.Inspect(file, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if id, ok := sel.X.(*ast.Ident); ok {
				full := id.Name + "." + sel.Sel.Name
				for _, bad := range bannedCalls {
					if full == bad {
						t.Errorf("%s calls %s; the shadow stage must stay read-only and side-effect free", f, full)
					}
				}
			}
			return true
		})
	}
	if checked == 0 {
		t.Fatal("every file was a test file; the guard checked nothing")
	}
	t.Logf("inspected %d shipped files", checked)
}

// TestShadowRefusesToCompareUnsetOutcomes pins the anti-vacuity property: two
// unpopulated outcomes must NEVER count as agreement, because that would let a broken
// harness report success.
func TestShadowRefusesToCompareUnsetOutcomes(t *testing.T) {
	if ok, _ := CompareOutcomes(Outcome{}, Outcome{}); ok {
		t.Fatal("two unset outcomes compared equal; the comparison is vacuous")
	}
	if ok, _ := CompareOutcomes(Outcome{}, Outcome{Kind: OutcomeProduced}); ok {
		t.Fatal("an unset outcome compared equal to a produced one")
	}
	// And a report with nothing compared must not be Ok.
	if (ShadowReport{}).Ok() {
		t.Fatal("an empty report reported Ok")
	}
}

// TestCompareOutcomesSemantics pins the comparison rules themselves, so a future
// loosening (say, comparing JSON semantics instead of bytes) fails here.
func TestCompareOutcomesSemantics(t *testing.T) {
	prod := func(s string) Outcome { return Outcome{Kind: OutcomeProduced, Bytes: []byte(s)} }

	cases := []struct {
		name  string
		a, b  Outcome
		agree bool
	}{
		{"identical bytes", prod("x\n"), prod("x\n"), true},
		{"trailing newline differs", prod("x\n"), prod("x"), false},
		{"whitespace differs", prod("{\"a\": 1}"), prod("{\"a\":1}"), false},
		// Semantic equality is NOT agreement. This is the rule that keeps the stage
		// honest: the committed artifact is bytes.
		{"same JSON, different bytes", prod("{\n  \"a\": 1\n}\n"), prod("{\"a\":1}\n"), false},
		{"both refused same code",
			Outcome{Kind: OutcomeRefused, Code: CodeNameExists},
			Outcome{Kind: OutcomeRefused, Code: CodeNameExists}, true},
		{"both refused different code",
			Outcome{Kind: OutcomeRefused, Code: CodeNameExists},
			Outcome{Kind: OutcomeRefused, Code: CodeNameNotFound}, false},
		// Different prose with the same code IS agreement: the message is not the
		// contract, the code is.
		{"same code, different prose",
			Outcome{Kind: OutcomeRefused, Code: CodeNameExists, Detail: "客户端已存在"},
			Outcome{Kind: OutcomeRefused, Code: CodeNameExists, Detail: "client exists"}, true},
		{"produced vs refused", prod("x"), Outcome{Kind: OutcomeRefused, Code: CodeNameExists}, false},
		{"failed vs refused",
			Outcome{Kind: OutcomeFailed, Code: CodeParseFailed},
			Outcome{Kind: OutcomeRefused, Code: CodeParseFailed}, false},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			ok, why := CompareOutcomes(c.a, c.b)
			if ok != c.agree {
				t.Fatalf("CompareOutcomes = %v (%s), want %v", ok, why, c.agree)
			}
		})
	}
}

// countNonEmptyLines counts the Shell's problem lines.
func countNonEmptyLines(s string) int {
	n := 0
	for _, line := range strings.Split(s, "\n") {
		if strings.TrimSpace(line) != "" {
			n++
		}
	}
	return n
}

// countProblemsInDetail counts the codes summarize() packed into a Detail string.
//
// summarize renders "code,code,+N more", so the count is the number of comma-separated
// codes plus the "+N more" tail. This is only used to compare a COUNT of problems, never
// their identity.
func countProblemsInDetail(s string) int {
	s = strings.TrimSpace(s)
	if s == "" || s == "no problems" {
		return 0
	}
	parts := strings.Split(s, ",")
	n := 0
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if strings.HasPrefix(p, "+") && strings.HasSuffix(p, " more") {
			var extra int
			if _, err := fmt.Sscanf(p, "+%d more", &extra); err == nil {
				n += extra
			}
			continue
		}
		if p != "" {
			n++
		}
	}
	return n
}
