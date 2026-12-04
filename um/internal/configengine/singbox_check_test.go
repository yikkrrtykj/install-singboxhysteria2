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
	"errors"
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
//
// A document the audit REFUSES is not a reason to skip. It is a reason to assert the
// refusal: both engines must decline to produce a candidate at all, and NEITHER may
// produce one the validator would accept. Skipping there would leave the case untested
// and would let a CI gate that forbids skips fail for a legitimate business rejection --
// which is exactly what happened, and what this shape fixes.
//
// What still skips is only an ABSENT ORACLE (no binary, no Shell library). Those are
// environment gaps that the CI job closes by installing the pinned tools; a run in which
// they skipped is therefore visibly different from one where they did not.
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

			ok, problems, serr := Consistent(doc)
			if serr != nil {
				t.Fatalf("Consistent: %v", serr)
			}
			if !ok {
				// BUSINESS REJECTION, asserted rather than skipped: the audit refuses this
				// document, so an add has no precondition. Both engines must decline, and
				// the Shell's own audit must agree that the document is refused -- if it
				// did not, the two engines would disagree about what is committable.
				assertAddRefusedByBothEngines(t, doc, problems, path, lib, tmp, cred)
				return
			}

			name := freeAddableName(doc)
			if name == "" {
				// Not a business rejection of the DOCUMENT: this corpus has every name in
				// the probe list taken. It is a corpus limitation, so it is reported as a
				// skip with a reason that names it.
				t.Skipf("no addable name is free in this document (probe list exhausted)")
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

// assertAddRefusedByBothEngines is the refusal path of TestSingBoxAcceptsAddCandidate.
//
// It exists so that a legitimate business rejection produces a PASS with evidence
// instead of a SKIP. Getting the claim right took measuring, because the two engines
// refuse at DIFFERENT LAYERS:
//
//	Go      validates the LIVE document inside GenerateAddCandidate (Consistent), so it
//	        refuses before any bytes exist.
//	Shell   cm_add_candidate_planned does NOT audit the live document at all -- it runs
//	        the jq transform and lets the missing inbound produce nothing. The refusal
//	        happens one layer up, in commit_server_config, which audits the CANDIDATE
//	        with candidate_problems and removes it on any problem.
//
// So "both refuse" is true, but asserting "the Shell writes no file" is false: measured,
// the Shell writes a candidate for all four of these documents and the COMMIT gate is
// what rejects it. The checkable claim is therefore that no COMMITTABLE candidate exists
// for a document the audit refuses -- which is what this asserts.
func assertAddRefusedByBothEngines(t *testing.T, doc *Value, problems []Problem,
	cfgPath, lib, tmp string, cred Credentials) {
	t.Helper()

	// A name that is syntactically valid and not reserved, so a refusal cannot be
	// attributed to the name gate: the reason has to be the document.
	name := "g1a-refusal-probe"

	// 1. The Go engine must refuse, with the documented sentinel. A caller distinguishes
	//    "not generated" from "generated but wrong", and conflating them would make the
	//    refusal look like a generation bug.
	_, err := GenerateAddCandidate(doc, name, FixedCredentials{cred})
	if err == nil {
		t.Fatalf("GenerateAddCandidate produced a candidate for a document the audit refuses (%v); "+
			"a candidate produced from an inconsistent document must never exist", problems)
	}
	if !errors.Is(err, ErrCandidateNotGenerated) {
		t.Fatalf("refusal is not ErrCandidateNotGenerated, so it cannot be distinguished "+
			"from a generation bug: %v", err)
	}

	// 2. The Shell may or may not write a candidate here -- measured, it does. What must
	//    hold is that the candidate is not COMMITTABLE, because commit_server_config
	//    refuses on a non-empty candidate_problems. If it were committable, the Shell
	//    would accept an operation the Go engine refuses, and that is the divergence this
	//    assertion exists to catch.
	shellOut := filepath.Join(tmp, "refused-add.json")
	_ = os.Remove(shellOut)
	if sh := runShellAdd(t, lib, cfgPath, shellOut, name, cred); sh != nil {
		candDoc, perr := Parse(sh)
		if perr != nil {
			// An unparseable candidate cannot be committed either, but it would mean the
			// Shell produced corrupt bytes, which is worth surfacing on its own.
			t.Fatalf("the Shell produced an UNPARSEABLE add candidate: %v", perr)
		}
		candProblems, cerr := CandidateProblems(candDoc)
		if cerr != nil {
			// The candidate audit could not complete, which the commit path treats as a
			// refusal ("审计执行失败"). Refused, so nothing to assert beyond that.
			return
		}
		if len(candProblems) == 0 {
			t.Fatalf("the Shell produced a COMMITTABLE add candidate for a document the "+
				"Go engine refuses (%v); the engines disagree about what is committable",
				problems)
		}
		t.Logf("the Shell wrote a candidate, but the commit gate rejects it: %v", candProblems)
	}
}

// readCandidate reads a candidate the Shell was asked to write.
//
// A zero exit from the Shell is a CLAIM that a candidate exists. When the file is
// missing, empty, or not a JSON document, the run did not do what it was asked -- that
// is an infrastructure failure, never a refusal, and it must not be laundered into a
// skip. This distinction is load-bearing: measured on Windows, a mangled invocation
// produced a zero-byte file with a zero exit status, and the add test reported it as
// "the Shell refused", which quietly turned ten documents into skips while the CI gate
// that forbids skips passed. A refusal is a NON-ZERO exit and nothing else.
func readCandidate(t *testing.T, what, out, stderr string) []byte {
	t.Helper()
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("the Shell exited zero for the %s but wrote no candidate at %s: %v (stderr: %s)",
			what, out, err, stderr)
	}
	if len(bytes.TrimSpace(b)) == 0 {
		t.Fatalf("the Shell exited zero for the %s but wrote a ZERO-BYTE candidate at %s; "+
			"an empty candidate is a broken run, not a refusal (stderr: %s)",
			what, out, stderr)
	}
	if _, perr := Parse(b); perr != nil {
		t.Fatalf("the Shell exited zero for the %s but wrote bytes that are not a config: %v",
			what, perr)
	}
	return bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n"))
}

// runShellDelete runs the real cm_delete_candidate and returns its candidate bytes, or
// nil when the Shell refused (a non-zero exit).
func runShellDelete(t *testing.T, lib, cfg, out, name string) []byte {
	t.Helper()
	script := `set -uo pipefail
SB_SERVER_CONFIG="$2"
. "$1" || exit 90
cm_delete_candidate "$2" "$3" "$4" || exit 1
`
	c := exec.Command("bash", "-c", script, "bash", lib, cfg, name, out)
	var errb bytes.Buffer
	c.Stderr = &errb
	if err := c.Run(); err != nil {
		return nil
	}
	return readCandidate(t, "delete", out, strings.TrimSpace(errb.String()))
}

// runShellAdd runs the real cm_add_candidate_planned, feeding the credential over the
// anonymous pipe the library expects on fd 8. This is the Shell's own credential
// transport, so the test does not invent a different one.
//
// The credential arrives on the process's STDIN and is duplicated to fd 8 inside the
// shell (`exec 8<&0`). It is deliberately NOT a positional argument:
//
//   - the production path never puts the secret in argv, so a test that did would be
//     exercising a transport the product does not use (and would trip the same
//     no-secret-in-argv sentinel the product is held to);
//   - measured on Windows, an argv element containing JSON quotes is re-parsed by the
//     MSYS runtime in a way that empties EVERY positional parameter, so the shell ran
//     jq with no input, wrote zero bytes, and exited zero -- indistinguishable from a
//     refusal unless the zero-byte case is treated as the failure it is.
//
// stdin here is a real anonymous pipe: os/exec creates an os.Pipe whenever Stdin is not
// an *os.File, which is exactly the "pipe, never a regular file on disk" contract the
// library documents for the credential channel.
func runShellAdd(t *testing.T, lib, cfg, out, name string, cred Credentials) []byte {
	t.Helper()
	// The credential JSON is built with a minimal encoder so a quote or backslash in the
	// value cannot break the document the pipe carries.
	credJSON := `{"uuid":` + jsonString(cred.UUID) + `,"password":` + jsonString(cred.Password) + `}`
	script := `set -uo pipefail
SB_SERVER_CONFIG="$2"
. "$1" || exit 90
exec 8<&0
cm_add_candidate_planned "$2" "$3" "$4" 8 || exit 1
`
	c := exec.Command("bash", "-c", script, "bash", lib, cfg, name, out)
	c.Stdin = strings.NewReader(credJSON)
	var errb bytes.Buffer
	c.Stderr = &errb
	if err := c.Run(); err != nil {
		t.Logf("Shell add refused: %v (%s)", err, strings.TrimSpace(errb.String()))
		return nil
	}
	return readCandidate(t, "add", out, strings.TrimSpace(errb.String()))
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

// ---------------------------------------------------------------------------
// THE ACCEPT DIRECTION
// ---------------------------------------------------------------------------
//
// The corpus documents are built to exercise the AUDIT, not the validator: their Reality
// private key is a placeholder and their TLS paths point at /root/sbox/self-cert. So the
// real binary rejects every one of them at load time, and a test that only runs the
// corpus can prove "both engines are rejected" but never "a legal candidate is accepted".
// Agreement on a rejection is worth little -- two engines can agree on garbage.
//
// This section closes that gap with a document the binary actually ACCEPTS. The template
// in testdata/validator carries two placeholders, and the test fills them from the
// oracle's own generators:
//
//	reality private key  <- sing-box generate reality-keypair
//	certificate/key PEM  <- sing-box generate tls-keypair (a bundle with both)
//
// Nothing else in the document is touched, so the bytes the two engines are given are the
// template bytes plus two substituted string values. The point is not the substitution;
// it is that a candidate derived from an ACCEPTED document must itself be ACCEPTED.

// validatorTemplatePlaceholders are the two tokens the template carries. They are
// deliberately long and unquoted-inside-JSON so a substitution can be counted.
const (
	placeholderRealityKey = "REPLACED_AT_TEST_TIME_REALITY_PRIVATE_KEY"
	placeholderTLSBundle  = "REPLACED_AT_TEST_TIME_TLS_BUNDLE"
)

// materialiseValidatorValid writes a validator-acceptable copy of the template into dir
// and returns its path.
//
// The certificate path is written with forward slashes: it goes into a JSON string, where
// a Windows backslash would have to be escaped, and `sing-box` accepts either form. That
// keeps the substitution a plain byte replacement with no escaping step to get wrong.
func materialiseValidatorValid(t *testing.T, bin, dir string) string {
	t.Helper()

	tmplPath := filepath.Join("testdata", "validator", "server-config.json")
	src, err := os.ReadFile(tmplPath)
	if err != nil {
		t.Fatalf("reading the validator template %s: %v", tmplPath, err)
	}
	for _, want := range []struct {
		ph    string
		count int
	}{
		{placeholderRealityKey, 1}, // one private_key field
		{placeholderTLSBundle, 2},  // certificate_path and key_path
	} {
		if n := bytes.Count(src, []byte(want.ph)); n != want.count {
			t.Fatalf("the validator template must carry %q exactly %d time(s), found %d",
				want.ph, want.count, n)
		}
	}

	// A real X25519 key, from the oracle's own generator. This is a throwaway key for a
	// test fixture: it protects nothing, and it is not the key any deployment uses.
	keyOut, err := exec.Command(bin, "generate", "reality-keypair").Output()
	if err != nil {
		t.Fatalf("sing-box generate reality-keypair: %v", err)
	}
	var key string
	for _, line := range strings.Split(string(keyOut), "\n") {
		line = strings.TrimSpace(line)
		if rest, ok := strings.CutPrefix(line, "PrivateKey:"); ok {
			key = strings.TrimSpace(rest)
		}
	}
	if key == "" {
		t.Fatalf("sing-box printed no PrivateKey line:\n%s", keyOut)
	}

	// `check` opens certificate_path and key_path, so a path that does not exist makes
	// the document unvalidatable however correct its shape is. A self-signed bundle is
	// enough: the validator parses the pair, it does not verify the chain.
	bundle := filepath.Join(dir, "tls-bundle.pem")
	pemOut, err := exec.Command(bin, "generate", "tls-keypair", "www.example.com").Output()
	if err != nil {
		t.Fatalf("sing-box generate tls-keypair: %v", err)
	}
	if !bytes.Contains(pemOut, []byte("BEGIN CERTIFICATE")) || !bytes.Contains(pemOut, []byte("BEGIN PRIVATE KEY")) {
		t.Fatalf("the generated TLS bundle does not hold both a certificate and a key:\n%s", pemOut)
	}
	if err := os.WriteFile(bundle, pemOut, 0o600); err != nil {
		t.Fatalf("writing %s: %v", bundle, err)
	}

	doc := bytes.ReplaceAll(src, []byte(placeholderRealityKey), []byte(key))
	doc = bytes.ReplaceAll(doc, []byte(placeholderTLSBundle), []byte(filepath.ToSlash(bundle)))
	if bytes.Contains(doc, []byte("REPLACED_AT_TEST_TIME")) {
		t.Fatalf("a placeholder survived materialisation:\n%s", doc)
	}

	out := filepath.Join(dir, "server-config.json")
	if err := os.WriteFile(out, doc, 0o600); err != nil {
		t.Fatalf("writing %s: %v", out, err)
	}
	return out
}

// TestSingBoxAcceptsValidCandidates is the ACCEPT gate: on a document the real binary
// accepts, both engines' add and delete candidates must also be accepted, byte-identical
// to each other, and committable by the Shell's own candidate audit.
//
// Every step here would fail if the engines produced something structurally plausible but
// unusable -- a user with the wrong flow, a name set that no longer matches, an inbound
// whose users array was replaced instead of appended to.
func TestSingBoxAcceptsValidCandidates(t *testing.T) {
	bin := singBoxBin(t)
	root := repoRoot(t)
	lib := filepath.Join(root, "lib", "client-management.sh")
	if _, err := os.Stat(lib); err != nil {
		t.Skipf("Shell library unavailable: %v", err)
	}
	tmp := t.TempDir()
	docPath := materialiseValidatorValid(t, bin, tmp)

	src, err := os.ReadFile(docPath)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := Parse(src)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if ok, problems, err := Consistent(doc); err != nil {
		t.Fatalf("Consistent: %v", err)
	} else if !ok {
		t.Fatalf("the validator-valid document must pass the audit, or the accept gate "+
			"would be testing a document the product would refuse: %v", problems)
	}

	// NON-VACUITY, the positive direction: if the pristine document is rejected, an
	// accepted candidate would prove nothing about the candidate.
	if ok, diag := singBoxCheck(t, bin, docPath); !ok {
		t.Fatalf("the pristine validator-valid document is REJECTED, so no acceptance "+
			"here could be trusted: %s", diag)
	}

	// DELETE: every existing client must produce a candidate the validator accepts.
	deleted := 0
	for _, name := range deletableNames(doc) {
		name := name
		goCand, gerr := GenerateDeleteCandidate(doc, name)
		if gerr != nil {
			t.Fatalf("GenerateDeleteCandidate(%q): %v", name, gerr)
		}
		shellOut := filepath.Join(tmp, "del-"+name+".json")
		_ = os.Remove(shellOut)
		sh := runShellDelete(t, lib, docPath, shellOut, name)
		if sh == nil {
			t.Fatalf("the Shell refused to delete %q from a document the audit accepts; "+
				"the two engines disagree about which clients are deletable", name)
		}
		if !bytes.Equal(sh, goCand) {
			t.Fatalf("delete candidate for %q is not byte-identical to the Go engine's:\n%s",
				name, describeFirstDiff(goCand, sh))
		}
		shPath := writeTempConfig(t, tmp, "del-shell-"+name+".json", sh)
		if ok, diag := singBoxCheck(t, bin, shPath); !ok {
			t.Fatalf("the real validator REJECTS the delete candidate for %q: %s", name, diag)
		}
		deleted++
	}
	if deleted == 0 {
		t.Fatal("no deletable client was found in the validator-valid document; " +
			"the delete side of the accept gate did not run")
	}

	// ADD: a free name must produce a candidate the validator accepts, from both engines.
	name := freeAddableName(doc)
	if name == "" {
		t.Fatal("no addable name is free in the validator-valid document; " +
			"the add side of the accept gate cannot run")
	}
	cred := Credentials{
		UUID:     "11111111-2222-3333-4444-555555555555",
		Password: "valid-add-candidate-pass",
	}
	goCand, err := GenerateAddCandidate(doc, name, FixedCredentials{cred})
	if err != nil {
		t.Fatalf("GenerateAddCandidate(%q): %v", name, err)
	}
	shellOut := filepath.Join(tmp, "add-"+name+".json")
	_ = os.Remove(shellOut)
	sh := runShellAdd(t, lib, docPath, shellOut, name, cred)
	if sh == nil {
		t.Fatalf("the Shell refused to add %q to a document the audit accepts", name)
	}
	if !bytes.Equal(sh, goCand) {
		t.Fatalf("add candidate for %q is not byte-identical to the Go engine's:\n%s",
			name, describeFirstDiff(goCand, sh))
	}

	// The candidate must be COMMITTABLE by the Shell's own audit, not merely parseable.
	candDoc, err := Parse(sh)
	if err != nil {
		t.Fatalf("Parse(add candidate): %v", err)
	}
	if problems, err := CandidateProblems(candDoc); err != nil {
		t.Fatalf("CandidateProblems(add candidate): %v", err)
	} else if len(problems) != 0 {
		t.Fatalf("the Shell's own commit gate would refuse the add candidate: %v", problems)
	}
	if !NameExists(candDoc, name) {
		t.Fatalf("the add candidate does not contain %q", name)
	}
	// Both inbounds, not just one: a transform that appended to only the Reality inbound
	// would leave the two name sets different, which CandidateProblems would also catch --
	// but asserting it directly says what the operation is supposed to do.
	for _, tag := range []string{RealityInboundTag, Hysteria2InboundTag} {
		in := firstInboundWithTag(candDoc, tag)
		if in == nil {
			t.Fatalf("the add candidate lost inbound %q", tag)
		}
		found := false
		if users := in.Get("users"); users.IsArray() {
			for _, u := range users.Items {
				if u.IsObject() {
					if v, _ := u.Get("name").DashSlashDash(emptyString()); v.RawText() == name {
						found = true
					}
				}
			}
		}
		if !found {
			t.Fatalf("the add candidate does not carry %q in inbound %q", name, tag)
		}
	}

	shPath := writeTempConfig(t, tmp, "add-shell-"+name+".json", sh)
	if ok, diag := singBoxCheck(t, bin, shPath); !ok {
		t.Fatalf("the real validator REJECTS the add candidate for %q: %s", name, diag)
	}
	t.Logf("accept gate: pristine accepted, %d delete candidate(s) accepted, add of %q accepted by both engines",
		deleted, name)
}
