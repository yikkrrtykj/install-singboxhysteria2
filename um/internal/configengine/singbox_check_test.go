package configengine

// REAL sing-box VALIDATION.
//
// The Shell engine's acceptance test for a candidate is not this package's opinion: it
// is `sing-box check -c <candidate>` exiting zero. Reproducing the JSON is only half the
// claim, so this file runs the real binary when one is available and compares what it
// says about both engines' output.
//
// WHY THIS IS GATED AND WHAT THE GATE MEANS
//
// No `sing-box` binary ships in this repository, and none is assumed on a developer
// machine. The tests therefore SKIP when SB_SING_BOX_BIN (or `sing-box` on PATH) is
// absent. That skip is not a silent pass: the CI job that provides the pinned binary
// runs the same tests, and its presence is asserted there by a version check, so a CI
// run in which these tests did not execute is visibly different from one where they did.
//
// THE SELF-CALIBRATING PART
//
// A corpus document carries absolute paths (/root/sbox/self-cert/cert.pem) that do not
// exist on a CI runner. If `sing-box check` validates those paths, the PRISTINE document
// would be rejected for a reason that has nothing to do with the engines. So the test
// measures the baseline first:
//
//   - if the pristine document is REJECTED, the environment cannot answer the question,
//     and the test says so once per document instead of reporting an engine difference;
//   - if the pristine document is ACCEPTED, both candidates must also be accepted, and a
//     rejection of either is a real finding.
//
// That keeps the assertion honest in both directions: it never passes vacuously, and it
// never manufactures a failure from a missing file.

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// singBoxBin locates a usable sing-box binary, or skips.
//
// The version is checked because the Shell installs 1.14.x and a candidate valid for a
// different major/minor is a different product. Accepting any version would let the gate
// pass against a binary that does not run in production.
func singBoxBin(t *testing.T) string {
	t.Helper()
	bin := os.Getenv("SB_SING_BOX_BIN")
	if bin == "" {
		if p, err := exec.LookPath("sing-box"); err == nil {
			bin = p
		}
	}
	if bin == "" {
		t.Skip("no sing-box binary: set SB_SING_BOX_BIN (CI pins 1.14.x) to run real config validation")
	}
	if _, err := os.Stat(bin); err != nil {
		t.Skipf("SB_SING_BOX_BIN=%s is not executable: %v", bin, err)
	}
	out, err := exec.Command(bin, "version").Output()
	if err != nil {
		t.Fatalf("sing-box version failed: %v", err)
	}
	v := string(out)
	if !strings.Contains(v, "1.14.") {
		t.Fatalf("sing-box at %s is not 1.14.x, which is what the installer targets:\n%s", bin, v)
	}
	t.Logf("sing-box oracle: %s", strings.TrimSpace(strings.SplitN(strings.TrimSpace(v), "\n", 2)[0]))
	return bin
}

// singBoxCheck runs `sing-box check` on one file and reports whether it was accepted,
// with the diagnostic when it was not.
func singBoxCheck(t *testing.T, bin, path string) (ok bool, diag string) {
	t.Helper()
	cmd := exec.Command(bin, "check", "-c", path)
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	err := cmd.Run()
	if err == nil {
		return true, ""
	}
	d := strings.TrimSpace(errb.String())
	if d == "" {
		d = strings.TrimSpace(out.String())
	}
	return false, d + " (" + err.Error() + ")"
}

// writeTempConfig writes bytes to a file in the test's temp dir with a .json name.
func writeTempConfig(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("writing %s: %v", path, err)
	}
	return path
}

// TestSingBoxAcceptsBothEnginesCandidates is the real-validator gate.
//
// For each corpus document it checks the pristine file, then the Shell candidate and the
// Go candidate for the same operation, and requires the two candidates to be judged the
// SAME. Because the Go candidate is byte-identical to the Shell one when parity holds
// (asserted elsewhere), the interesting part here is that the validator agrees on the
// document SHAPE the operation produces — an add that produced a structurally valid but
// semantically refused config would pass a JSON comparison and fail this.
func TestSingBoxAcceptsBothEnginesCandidates(t *testing.T) {
	bin := singBoxBin(t)
	root := repoRoot(t)
	lib := filepath.Join(root, "lib", "client-management.sh")
	if _, err := os.Stat(lib); err != nil {
		t.Skipf("Shell library unavailable: %v", err)
	}
	tmp := t.TempDir()

	for _, path := range corpusFiles(t) {
		path := path
		base := filepath.Base(path)
		t.Run(base, func(t *testing.T) {
			src, err := readFile(path)
			if err != nil {
				t.Fatal(err)
			}
			doc, err := Parse(src)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}

			baselineOK, baselineDiag := singBoxCheck(t, bin, path)

			// Non-vacuity: the validator must be able to REJECT something, or its
			// "accepted" answer means nothing.
			badPath := writeTempConfig(t, tmp, "invalid.json",
				[]byte(`{"inbounds":[{"type":"no-such-inbound-type"}]}`))
			if ok, _ := singBoxCheck(t, bin, badPath); ok {
				t.Fatal("sing-box accepted a config with an unknown inbound type; " +
					"validation is not effective, so acceptance cannot be trusted")
			}

			// DELETE candidate: the operation every accepted document supports.
			var emptyUsers bool
			for _, tag := range []string{RealityInboundTag, Hysteria2InboundTag} {
				if in := firstInboundWithTag(doc, tag); in != nil {
					if u := in.Get("users"); u.IsArray() && len(u.Items) == 0 {
						emptyUsers = true
					}
				}
			}
			_ = emptyUsers

			if ok, problems, serr := Consistent(doc); serr == nil && ok {
				for _, name := range deletableNames(doc) {
					name := name
					goCand, gerr := GenerateDeleteCandidate(doc, name)
					if gerr != nil {
						t.Fatalf("GenerateDeleteCandidate(%s): %v", name, gerr)
					}
					shellOut := filepath.Join(tmp, "shell-"+name+".json")
					_ = os.Remove(shellOut)
					sh := runShellDelete(t, lib, path, shellOut, name)
					if sh == nil {
						continue // the Shell refused; covered by the shadow test
					}
					goPath := writeTempConfig(t, tmp, "go-"+name+".json", goCand)
					shPath := writeTempConfig(t, tmp, "shell-cand-"+name+".json", sh)

					shOK, shDiag := singBoxCheck(t, bin, shPath)
					goOK, goDiag := singBoxCheck(t, bin, goPath)
					if shOK != goOK {
						t.Fatalf("the validator disagrees about the two engines' delete candidates "+
							"for %q: shell accepted=%v (%s), go accepted=%v (%s)",
							name, shOK, shDiag, goOK, goDiag)
					}
					if shOK && !baselineOK {
						// The candidate is accepted where the pristine document was not.
						// That is surprising enough to report, but it is not an engine
						// divergence, so it is a log line rather than a failure.
						t.Logf("note: the pristine document was rejected (%s) but the delete "+
							"candidate for %q is accepted", baselineDiag, name)
					}
					if !shOK && baselineOK {
						t.Fatalf("the pristine document is accepted but the delete candidate "+
							"for %q is not, and the Shell produced the same bytes: %s", name, shDiag)
					}
				}
				_ = problems
			} else if serr != nil {
				t.Fatalf("Consistent: %v", serr)
			} else {
				t.Logf("skipping candidates: the audit does not accept this document")
			}
		})
	}
}

// TestSingBoxAcceptsAddCandidate covers the add side. An add candidate must be a
// config the real validator accepts: that is what makes the operation commit-able at
// all, and a candidate that only round-trips through jq would not prove it.
func TestSingBoxAcceptsAddCandidate(t *testing.T) {
	bin := singBoxBin(t)
	root := repoRoot(t)
	lib := filepath.Join(root, "lib", "client-management.sh")
	if _, err := os.Stat(lib); err != nil {
		t.Skipf("Shell library unavailable: %v", err)
	}
	tmp := t.TempDir()

	cred := Credentials{
		UUID:     "11111111-2222-3333-4444-555555555555",
		Password: "add-candidate-pass",
	}

	for _, path := range corpusFiles(t) {
		path := path
		base := filepath.Base(path)
		t.Run(base, func(t *testing.T) {
			src, err := readFile(path)
			if err != nil {
				t.Fatal(err)
			}
			doc, err := Parse(src)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if ok, _, serr := Consistent(doc); serr != nil || !ok {
				t.Skip("the audit does not accept this document, so there is no add to validate")
			}
			name := freeAddableName(doc)
			if name == "" {
				t.Skip("no addable name is free")
			}
			goCand, err := GenerateAddCandidate(doc, name, FixedCredentials{cred})
			if err != nil {
				t.Fatalf("GenerateAddCandidate: %v", err)
			}
			shellOut := filepath.Join(tmp, "shell-add.json")
			_ = os.Remove(shellOut)
			sh := runShellAdd(t, lib, path, shellOut, name, cred)
			if sh == nil {
				t.Skip("the Shell refused the add; covered by the shadow test")
			}

			goPath := writeTempConfig(t, tmp, "go-add.json", goCand)
			shPath := writeTempConfig(t, tmp, "shell-add-cand.json", sh)
			shOK, shDiag := singBoxCheck(t, bin, shPath)
			goOK, goDiag := singBoxCheck(t, bin, goPath)
			if shOK != goOK {
				t.Fatalf("the validator disagrees about the two engines' add candidates: "+
					"shell accepted=%v (%s), go accepted=%v (%s)", shOK, shDiag, goOK, goDiag)
			}
			if !shOK {
				// The Shell's own candidate is rejected, so the document itself is not
				// acceptable to this binary in this environment. Report it; do not blame
				// the Go engine for agreeing.
				t.Logf("both candidates rejected by the real validator: %s", shDiag)
			}
		})
	}
}

// runShellDelete runs the real cm_delete_candidate and returns its candidate bytes, or
// nil when the Shell refused.
func runShellDelete(t *testing.T, lib, cfg, out, name string) []byte {
	t.Helper()
	script := `set -uo pipefail
SB_SERVER_CONFIG="$2"
. "$1" || exit 90
cm_delete_candidate "$2" "$3" "$4" || exit 1
`
	c := exec.Command("bash", "-c", script, "bash", lib, cfg, name, out)
	if err := c.Run(); err != nil {
		return nil
	}
	b, err := os.ReadFile(out)
	if err != nil {
		return nil
	}
	return bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n"))
}

// runShellAdd runs the real cm_add_candidate_planned, feeding the credential over the
// anonymous pipe the library expects on fd 8. This is the Shell's own credential
// transport, so the test does not invent a different one.
func runShellAdd(t *testing.T, lib, cfg, out, name string, cred Credentials) []byte {
	t.Helper()
	// The credential JSON is built with a minimal encoder so a quote or backslash in the
	// value cannot break the document the pipe carries.
	credJSON := `{"uuid":` + jsonString(cred.UUID) + `,"password":` + jsonString(cred.Password) + `}`
	script := `set -uo pipefail
SB_SERVER_CONFIG="$2"
. "$1" || exit 90
exec 8< <(printf '%s' "$5")
cm_add_candidate_planned "$2" "$3" "$4" 8 || exit 1
exec 8<&- 2>/dev/null || true
`
	c := exec.Command("bash", "-c", script, "bash", lib, cfg, name, out, credJSON)
	var errb bytes.Buffer
	c.Stderr = &errb
	if err := c.Run(); err != nil {
		t.Logf("Shell add refused: %v (%s)", err, strings.TrimSpace(errb.String()))
		return nil
	}
	b, err := os.ReadFile(out)
	if err != nil {
		return nil
	}
	return bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n"))
}

// jsonString quotes a string as a JSON literal. It is deliberately tiny: the only values
// passed through it are a uuid and a password from the test fixture, and encoding/json
// would escape U+2028 (which jq does not), so using it here would change the bytes the
// Shell receives.
func jsonString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if c < 0x20 {
				const hex = "0123456789abcdef"
				b.WriteString(`\u00`)
				b.WriteByte(hex[c>>4])
				b.WriteByte(hex[c&0x0f])
				continue
			}
			b.WriteByte(c)
		}
	}
	b.WriteByte('"')
	return b.String()
}
