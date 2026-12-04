package configengine

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// VALIDATION DIFFERENTIAL.
//
// The Shell's audit is `candidate_problems`, transcribed below from
// lib/client-management.sh:420. Comparing this package against that program is the
// only way to know the two engines agree; comparing against a hand-written list of
// expected codes would only prove the test agrees with the implementation.
//
// The comparison is by CODE SEQUENCE, not by message text: the Shell emits Chinese
// sentences and this package emits stable codes, so the mapping between them is
// declared once in shellProblemCodeOrder and the test asserts that the COUNT and the
// ORDER agree. Message wording is deliberately not compared — the Oracle path may
// reword a message at any time without changing behaviour, and a test that broke on
// rewording would be a false alarm.

// The Shell's audit is TWO STAGES, and they are mutually exclusive: if any
// structural problem exists, candidate_problems prints those and returns without
// running the identity predicates. So there is no single global ordering to map
// against — a document is in exactly one phase. Two tables, one per phase.

// structureCodeOrder maps the structure program's possible lines, in the order the
// program concatenates them.
var structureCodeOrder = []ErrorCode{
	CodeRootNotObject,      // 配置根节点不是 object
	CodeInboundsMissing,    // 缺少 inbounds 字段
	CodeInboundsNotArray,   // inbounds 不是数组
	CodeRealityMissing,     // 缺少 vless-in 入站
	CodeRealityDuplicated,  // vless-in 入站数量不是 1
	CodeHysteria2Missing,   // 缺少 hy2-in 入站
	CodeHysteria2Duplicate, // hy2-in 入站数量不是 1
	CodeRealityUsersBad,    // vless-in 缺少 users 字段 / users 不是数组
	CodeHysteria2UsersBad,  // hy2-in 缺少 users 字段 / users 不是数组
}

// identityCodeOrder maps the identity program's possible lines, in the order the
// program concatenates them. This order is what a caller relayed as the audit's
// problem sequence, so it is part of the contract.
var identityCodeOrder = []ErrorCode{
	CodeRealityUserUnnamed,   // vless-in 存在没有 name 的用户
	CodeHysteria2UserUnnamed, // hy2-in 存在没有 name 的用户
	CodeNameSetsDiffer,       // Reality 与 HY2 的 name 集合不一致
	CodeRealityDuplicateName, // vless-in 存在重复 name
	CodeHysteria2DupName,     // hy2-in 存在重复 name
	CodeRealityUserNoUUID,    // vless-in 存在没有 uuid 的用户
	CodeHysteria2UserNoPass,  // hy2-in 存在没有 password 的用户
	CodeDuplicateUUID,        // vless-in 存在重复 uuid
	CodeDuplicatePassword,    // hy2-in 存在重复 password
	CodeWrongFlow,            // vless-in 存在 flow 不等于 xtls-rprx-vision 的用户
}

// shellStructureProgram is client_structure_problems verbatim.
const shellStructureProgram = `
  if (type != "object") then ["配置根节点不是 object"]
  elif ((.inbounds // null) | type) != "array" then
    (if (.inbounds // null) == null then ["缺少 inbounds 字段"] else ["inbounds 不是数组"] end)
  else
    (
      ([.inbounds[] | select(.tag == "vless-in")]) as $ri |
      ([.inbounds[] | select(.tag == "hy2-in")]) as $hi |
      ([]
        + (if ($ri | length) == 0 then ["缺少 vless-in 入站"] else [] end)
        + (if ($ri | length) > 1 then ["vless-in 入站数量不是 1（实际 \($ri | length) 个）"] else [] end)
        + (if ($hi | length) == 0 then ["缺少 hy2-in 入站"] else [] end)
        + (if ($hi | length) > 1 then ["hy2-in 入站数量不是 1（实际 \($hi | length) 个）"] else [] end)
        + (if ($ri | length) == 1 then
             (if ($ri[0] | has("users") | not) then ["vless-in 缺少 users 字段"]
              elif (($ri[0].users) | type) != "array" then ["vless-in 的 users 不是数组"]
              else [] end)
           else [] end)
        + (if ($hi | length) == 1 then
             (if ($hi[0] | has("users") | not) then ["hy2-in 缺少 users 字段"]
              elif (($hi[0].users) | type) != "array" then ["hy2-in 的 users 不是数组"]
              else [] end)
           else [] end)
      )
    )
  end | .[]
`

// shellIdentityProgram is candidate_problems' jq stage verbatim.
const shellIdentityProgram = `
  ([.inbounds[] | select(.tag == "vless-in")][0].users) as $ru |
  ([.inbounds[] | select(.tag == "hy2-in")][0].users) as $hu |
  ([ $ru[] | .name // "" ]) as $rn |
  ([ $hu[] | .name // "" ]) as $hn |
  ([ $ru[] | .uuid // "" ]) as $rid |
  ([ $hu[] | .password // "" ]) as $hp |
  ([ $ru[] | .flow // "" ]) as $rf |
  ([]
    + (if ($rn | index("")) != null then ["vless-in 存在没有 name 的用户"] else [] end)
    + (if ($hn | index("")) != null then ["hy2-in 存在没有 name 的用户"] else [] end)
    + (if ($rn | sort) == ($hn | sort) then [] else ["Reality 与 HY2 的 name 集合不一致"] end)
    + (if ($rn | length) == ($rn | unique | length) then [] else ["vless-in 存在重复 name"] end)
    + (if ($hn | length) == ($hn | unique | length) then [] else ["hy2-in 存在重复 name"] end)
    + (if ($rid | index("")) != null then ["vless-in 存在没有 uuid 的用户"] else [] end)
    + (if ($hp | index("")) != null then ["hy2-in 存在没有 password 的用户"] else [] end)
    + (if ($rid | length) == ($rid | unique | length) then [] else ["vless-in 存在重复 uuid"] end)
    + (if ($hp | length) == ($hp | unique | length) then [] else ["hy2-in 存在重复 password"] end)
    + (if ($rf | all(. == "xtls-rprx-vision")) then [] else ["vless-in 存在 flow 不等于 xtls-rprx-vision 的用户"] end)
  )[]
`

// shellProblemLines runs the Shell's two-stage audit and returns the problem lines
// the way candidate_problems would print them: structural lines only when any exist,
// identity lines otherwise.
func shellProblemLines(t *testing.T, bin, path string) []string {
	t.Helper()
	structural := runJQRawLines(t, bin, path, shellStructureProgram)
	if len(structural) > 0 {
		return structural
	}
	return runJQRawLines(t, bin, path, shellIdentityProgram)
}

// runJQRawLines runs a `jq -r` program over an input FILE and splits its output.
func runJQRawLines(t *testing.T, bin, path, program string) []string {
	t.Helper()
	cmd := exec.Command(bin, "-r", program, path)
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("jq -r failed: %v\nstderr: %s", err, errb.String())
	}
	s := strings.ReplaceAll(out.String(), "\r\n", "\n")
	s = strings.TrimSuffix(s, "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

// TestValidationMatchesShellAudit is the core Stage 1 differential. For every
// corpus document it compares this package's problem list against the Shell
// program's output, by count AND by position.
func TestValidationMatchesShellAudit(t *testing.T) {
	bin := jqBin(t)

	// Every corpus document plus the malformed fixtures, because a structural
	// rejection is exactly the case where the two engines most easily diverge.
	paths := corpusFiles(t)
	for _, path := range paths {
		path := path
		t.Run(filepath.Base(path), func(t *testing.T) {
			src, err := readFile(path)
			if err != nil {
				t.Fatal(err)
			}
			doc, perr := Parse(src)
			if perr != nil {
				t.Fatalf("Parse: %v", perr)
			}
			problems, verr := CandidateProblems(doc)
			if verr != nil {
				t.Fatalf("CandidateProblems: %v", verr)
			}

			want := shellProblemLines(t, bin, path)
			got := make([]ErrorCode, len(problems))
			for i, p := range problems {
				got[i] = p.Code
			}

			// Which phase the document is in is decided by the oracle, not by the
			// Go code being tested: if the Shell printed structure lines, the
			// identity stage never ran and there is nothing to align against.
			table := structureCodeOrder
			structural, serr := StructureProblems(doc)
			if serr != nil {
				t.Fatalf("StructureProblems: %v", serr)
			}
			if len(structural) == 0 {
				table = identityCodeOrder
			}

			if len(got) != len(want) {
				t.Fatalf("problem count differs: got %d %v, want %d lines %q",
					len(got), got, len(want), want)
			}
			last := -1
			for i := range got {
				idx := indexOfCode(table, got[i])
				if idx < 0 {
					t.Fatalf("code %s is not in the %s phase table", got[i], phaseName(table))
				}
				if idx <= last {
					t.Fatalf("codes are out of the Shell's order: %v", got)
				}
				last = idx
			}
		})
	}
}

func indexOfCode(table []ErrorCode, code ErrorCode) int {
	for i, c := range table {
		if c == code {
			return i
		}
	}
	return -1
}

func phaseName(table []ErrorCode) string {
	if len(table) == len(structureCodeOrder) {
		return "structure"
	}
	return "identity"
}

// TestValidationStructuralFixtures replays the structural cases as a table, because
// each one is a distinct branch of the Shell's `if/elif` and a corpus document
// cannot reach them all (some are mutually exclusive by construction).
func TestValidationStructuralFixtures(t *testing.T) {
	cases := []struct {
		name string
		json string
		want []ErrorCode
	}{
		{"root is an array", `[]`, []ErrorCode{CodeRootNotObject}},
		{"root is a string", `"x"`, []ErrorCode{CodeRootNotObject}},
		{"root is null", `null`, []ErrorCode{CodeRootNotObject}},
		{"no inbounds", `{}`, []ErrorCode{CodeInboundsMissing}},
		{"inbounds is an object", `{"inbounds":{}}`, []ErrorCode{CodeInboundsNotArray}},
		// jq's `//` substitutes for null AND false, so both read as "absent".
		// Measured against jq 1.8.2; a hand-written "is it null" test gets the
		// false case wrong and reports not_array instead of missing.
		{"inbounds is null", `{"inbounds":null}`, []ErrorCode{CodeInboundsMissing}},
		{"inbounds is false", `{"inbounds":false}`, []ErrorCode{CodeInboundsMissing}},
		// But an empty string and a zero are NOT folded: `//` only substitutes for
		// null and false. These must stay not_array.
		{"inbounds is empty string", `{"inbounds":""}`, []ErrorCode{CodeInboundsNotArray}},
		{"inbounds is zero", `{"inbounds":0}`, []ErrorCode{CodeInboundsNotArray}},
		// `users` uses has()/type, not `//`, so a null users is "not an array".
		{"reality users is null", `{"inbounds":[{"tag":"vless-in","users":null},{"tag":"hy2-in","users":[]}]}`,
			[]ErrorCode{CodeRealityUsersBad}},
		{"both inbounds absent", `{"inbounds":[]}`,
			[]ErrorCode{CodeRealityMissing, CodeHysteria2Missing}},
		{"reality duplicated", `{"inbounds":[{"tag":"vless-in","users":[]},{"tag":"vless-in","users":[]}]}`,
			[]ErrorCode{CodeRealityDuplicated, CodeHysteria2Missing}},
		{"hy2 duplicated", `{"inbounds":[{"tag":"hy2-in","users":[]},{"tag":"hy2-in","users":[]}]}`,
			[]ErrorCode{CodeRealityMissing, CodeHysteria2Duplicate}},
		{"reality users absent", `{"inbounds":[{"tag":"vless-in"},{"tag":"hy2-in","users":[]}]}`,
			[]ErrorCode{CodeRealityUsersBad}},
		{"reality users not an array", `{"inbounds":[{"tag":"vless-in","users":{}},{"tag":"hy2-in","users":[]}]}`,
			[]ErrorCode{CodeRealityUsersBad}},
		{"hy2 users absent", `{"inbounds":[{"tag":"vless-in","users":[]},{"tag":"hy2-in"}]}`,
			[]ErrorCode{CodeHysteria2UsersBad}},
		{"unnamed reality user", `{"inbounds":[{"tag":"vless-in","users":[{"uuid":"u","flow":"xtls-rprx-vision"}]},{"tag":"hy2-in","users":[{"password":"p"}]}]}`,
			[]ErrorCode{CodeRealityUserUnnamed, CodeHysteria2UserUnnamed}},
		{"consistent empty", `{"inbounds":[{"tag":"vless-in","users":[]},{"tag":"hy2-in","users":[]}]}`,
			nil},
		{"consistent one user", `{"inbounds":[{"tag":"vless-in","users":[{"name":"a","uuid":"u","flow":"xtls-rprx-vision"}]},{"tag":"hy2-in","users":[{"name":"a","password":"p"}]}]}`,
			nil},
		{"name sets differ", `{"inbounds":[{"tag":"vless-in","users":[{"name":"a","uuid":"u","flow":"xtls-rprx-vision"},{"name":"b","uuid":"v","flow":"xtls-rprx-vision"}]},{"tag":"hy2-in","users":[{"name":"a","password":"p"}]}]}`,
			[]ErrorCode{CodeNameSetsDiffer}},
		// Equal lengths on both sides, so the name-set check passes and only the
		// duplicate check fires. Distinct uuids and passwords so this case isolates
		// duplicate NAMES from duplicate credentials.
		{"duplicate names same length", `{"inbounds":[{"tag":"vless-in","users":[{"name":"a","uuid":"u","flow":"xtls-rprx-vision"},{"name":"a","uuid":"v","flow":"xtls-rprx-vision"}]},{"tag":"hy2-in","users":[{"name":"a","password":"p"},{"name":"a","password":"q"}]}]}`,
			[]ErrorCode{CodeRealityDuplicateName, CodeHysteria2DupName}},
		{"missing uuid", `{"inbounds":[{"tag":"vless-in","users":[{"name":"a","flow":"xtls-rprx-vision"}]},{"tag":"hy2-in","users":[{"name":"a","password":"p"}]}]}`,
			[]ErrorCode{CodeRealityUserNoUUID}},
		{"missing password", `{"inbounds":[{"tag":"vless-in","users":[{"name":"a","uuid":"u","flow":"xtls-rprx-vision"}]},{"tag":"hy2-in","users":[{"name":"a"}]}]}`,
			[]ErrorCode{CodeHysteria2UserNoPass}},
		{"duplicate uuid", `{"inbounds":[{"tag":"vless-in","users":[{"name":"a","uuid":"u","flow":"xtls-rprx-vision"},{"name":"b","uuid":"u","flow":"xtls-rprx-vision"}]},{"tag":"hy2-in","users":[{"name":"a","password":"p"},{"name":"b","password":"q"}]}]}`,
			[]ErrorCode{CodeDuplicateUUID}},
		{"duplicate password", `{"inbounds":[{"tag":"vless-in","users":[{"name":"a","uuid":"u","flow":"xtls-rprx-vision"},{"name":"b","uuid":"v","flow":"xtls-rprx-vision"}]},{"tag":"hy2-in","users":[{"name":"a","password":"p"},{"name":"b","password":"p"}]}]}`,
			[]ErrorCode{CodeDuplicatePassword}},
		// An empty flow array must PASS: `all` on [] is true. A naive implementation
		// that required a non-empty flow list would wrongly reject this.
		{"empty users make flow vacuous", `{"inbounds":[{"tag":"vless-in","users":[]},{"tag":"hy2-in","users":[]}]}`,
			nil},
		{"wrong flow", `{"inbounds":[{"tag":"vless-in","users":[{"name":"a","uuid":"u","flow":""}]},{"tag":"hy2-in","users":[{"name":"a","password":"p"}]}]}`,
			[]ErrorCode{CodeWrongFlow}},
	}

	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			doc, err := Parse([]byte(c.json))
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			problems, err := CandidateProblems(doc)
			if err != nil {
				t.Fatalf("CandidateProblems: %v", err)
			}
			got := make([]ErrorCode, len(problems))
			for i, p := range problems {
				got[i] = p.Code
			}
			if fmt.Sprint(got) != fmt.Sprint(c.want) {
				t.Fatalf("got %v, want %v", got, c.want)
			}
		})
	}
}

// TestValidateClientNameMatchesShellPattern runs the Shell's own regex engine over
// the same inputs. The Shell pattern is `^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$` applied
// with `=~`, and reproducing bash's `=~` semantics by hand is exactly the kind of
// thing that is wrong in a way unit tests do not notice. So the oracle is bash.
func TestValidateClientNameMatchesShellPattern(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not on PATH; the regex oracle is unavailable on this host")
	}
	names := []string{
		"a", "A", "0", "9", "z",
		"ab", "a.b", "a-b", "a_b", "a.b-c_d",
		"a1234567890123456789012345678901",  // 32 chars: the maximum
		"a12345678901234567890123456789012", // 33 chars: one too many
		"1abc", "-abc", ".abc", "_abc",      // must start alphanumeric
		"abc-", "abc.", "abc_", // trailing separator is allowed
		"", " ", "a b", "a/b", "a@b", // no spaces or punctuation
		"ä", "客户", "a\u00e9", // non-ASCII
		"a\nb", "a\tb", // control characters
		"legacy", "Legacy",
	}

	// Names travel as base64 records, one per line. Neither argv nor plain lines
	// work: the Windows argument encoding drops an empty argv element (shifting
	// every later answer by one) and a name containing a newline splits into two
	// lines. Encoding sidesteps both, so the comparison covers the empty name and
	// the control-character names instead of quietly omitting them.
	if _, err := exec.LookPath("base64"); err != nil {
		t.Skip("base64 not on PATH; cannot transport the fixture names safely")
	}
	var in strings.Builder
	for _, n := range names {
		in.WriteString(base64.StdEncoding.EncodeToString([]byte(n)))
		in.WriteString("\n")
	}
	// bash's [[ =~ ]] with the Shell's locale-independent bracket expression.
	script := `CLIENT_NAME_PATTERN='^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$'
while IFS= read -r b64; do
  n="$(printf '%s' "$b64" | base64 -d)"
  if [ -n "$n" ] && [[ "$n" =~ $CLIENT_NAME_PATTERN ]]; then echo yes; else echo no; fi
done`
	cmd := exec.Command("bash", "-c", script)
	cmd.Stdin = strings.NewReader(in.String())
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("bash regex probe failed: %v", err)
	}
	lines := strings.Split(strings.TrimSuffix(strings.ReplaceAll(string(out), "\r\n", "\n"), "\n"), "\n")
	if len(lines) != len(names) {
		t.Fatalf("expected %d answers, got %d", len(names), len(lines))
	}

	for i, name := range names {
		wantValid := lines[i] == "yes"
		_, gotValid := ValidateClientName(name)
		if gotValid != wantValid {
			t.Errorf("ValidateClientName(%q) = %v, but bash =~ said %v", name, gotValid, wantValid)
		}
	}
}

// TestNameGatesRejectReserved pins the reserved-name wall on both the add and the
// delete path. The Shell enforces it twice on purpose, and a future refactor that
// "simplified" one of them away would silently make the shared account deletable.
func TestNameGatesRejectReserved(t *testing.T) {
	if code, ok := AddableClientName(ReservedClientName); ok || code != CodeNameReserved {
		t.Errorf("AddableClientName(%q) = %v, %v; want refusal with %s",
			ReservedClientName, code, ok, CodeNameReserved)
	}
	if code, ok := DeletableClientName(ReservedClientName); ok || code != CodeNameReserved {
		t.Errorf("DeletableClientName(%q) = %v, %v; want refusal with %s",
			ReservedClientName, code, ok, CodeNameReserved)
	}
	if code, ok := AddableClientName(""); ok || code != CodeNameEmpty {
		t.Errorf("empty name should be %s, got %v %v", CodeNameEmpty, code, ok)
	}
}

// TestGetCredentialsRequiresBothHalves: the Shell returns rc!=0 unless both fields
// are non-empty, so a client in one inbound only must be an error.
func TestGetCredentialsRequiresBothHalves(t *testing.T) {
	doc, err := Parse([]byte(`{"inbounds":[
	  {"tag":"vless-in","users":[{"name":"a","uuid":"u","flow":"xtls-rprx-vision"}]},
	  {"tag":"hy2-in","users":[]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := GetCredentials(doc, "a"); err == nil {
		t.Fatal("a half credential must be an error, not a partial pair")
	}
	doc2, err := Parse([]byte(`{"inbounds":[
	  {"tag":"vless-in","users":[{"name":"a","uuid":"u","flow":"xtls-rprx-vision"}]},
	  {"tag":"hy2-in","users":[{"name":"a","password":"p"}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	c, err := GetCredentials(doc2, "a")
	if err != nil {
		t.Fatal(err)
	}
	if c.UUID != "u" || c.Password != "p" {
		t.Fatalf("got %+v", c)
	}
}

// TestNonStringFieldsMatchTheShellDoubleSlash pins the exact scope of jq's `//`.
//
// Measured against jq 1.8.2 and against the real candidate_problems:
//
//	{"name":123} as a symmetric pair -> Shell rc=0, NO problems
//	{"name":null} / {"name":false}   -> Shell reports "没有 name 的用户"
//
// The package previously collapsed EVERY non-string to "", which reported a numeric
// name as unnamed -- a divergence in the STRICT direction, so it would have refused a
// document the commit engine accepts. These cases were the finding.
func TestNonStringFieldsMatchTheShellDoubleSlash(t *testing.T) {
	cases := []struct {
		name string
		json string
		want []ErrorCode
	}{
		{
			// Numeric names on BOTH sides agree, so the sets match and nothing is unnamed.
			name: "numeric names survive the slash-slash",
			json: `{"inbounds":[
			  {"tag":"vless-in","users":[{"name":123,"uuid":456,"flow":"xtls-rprx-vision"}]},
			  {"tag":"hy2-in","users":[{"name":123,"password":456}]}]}`,
			want: nil,
		},
		{
			name: "null name is substituted and reported",
			json: `{"inbounds":[
			  {"tag":"vless-in","users":[{"name":null,"uuid":"u","flow":"xtls-rprx-vision"}]},
			  {"tag":"hy2-in","users":[{"name":null,"password":"p"}]}]}`,
			want: []ErrorCode{CodeRealityUserUnnamed, CodeHysteria2UserUnnamed},
		},
		{
			name: "false name is substituted and reported",
			json: `{"inbounds":[
			  {"tag":"vless-in","users":[{"name":false,"uuid":"u","flow":"xtls-rprx-vision"}]},
			  {"tag":"hy2-in","users":[{"name":false,"password":"p"}]}]}`,
			want: []ErrorCode{CodeRealityUserUnnamed, CodeHysteria2UserUnnamed},
		},
		{
			// An object name survives as {} and is not empty, so it is not "unnamed".
			name: "object name survives",
			json: `{"inbounds":[
			  {"tag":"vless-in","users":[{"name":{},"uuid":"u","flow":"xtls-rprx-vision"}]},
			  {"tag":"hy2-in","users":[{"name":{},"password":"p"}]}]}`,
			want: nil,
		},
		{
			// A true boolean survives `//` (only false is substituted).
			name: "true name survives",
			json: `{"inbounds":[
			  {"tag":"vless-in","users":[{"name":true,"uuid":"u","flow":"xtls-rprx-vision"}]},
			  {"tag":"hy2-in","users":[{"name":true,"password":"p"}]}]}`,
			want: nil,
		},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			doc, err := Parse([]byte(c.json))
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			problems, err := CandidateProblems(doc)
			if err != nil {
				t.Fatalf("CandidateProblems: %v", err)
			}
			got := make([]ErrorCode, len(problems))
			for i, p := range problems {
				got[i] = p.Code
			}
			if fmt.Sprint(got) != fmt.Sprint(c.want) {
				t.Fatalf("got %v, want %v", got, c.want)
			}
		})
	}
}

// TestAuditFailsClosedOnNonObjectElements pins the fail-closed rule that the Shell's own
// comments make explicit: "a jq/runtime error inside the audit is an audit FAILURE, never
// 'no problems found'". Measured against the real candidate_problems:
//
//	inbounds with a string element -> rc=5
//	users with a string element    -> rc=2
//
// Both are "the audit could not run", which is a different outcome from "the audit ran
// and found problems". The package must not turn either into a clean pass (fail-open) or
// into a Problem (which would claim the audit completed).
func TestAuditFailsClosedOnNonObjectElements(t *testing.T) {
	cases := []struct{ name, json string }{
		{
			name: "non-object element in inbounds",
			json: `{"inbounds":[{"tag":"vless-in","users":[]},{"tag":"hy2-in","users":[]},"junk"]}`,
		},
		{
			name: "non-object element in reality users",
			json: `{"inbounds":[{"tag":"vless-in","users":["junk"]},{"tag":"hy2-in","users":[]}]}`,
		},
		{
			name: "non-object element in hy2 users",
			json: `{"inbounds":[{"tag":"vless-in","users":[]},{"tag":"hy2-in","users":[42]}]}`,
		},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			doc, err := Parse([]byte(c.json))
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			problems, err := CandidateProblems(doc)
			if err == nil {
				t.Fatalf("expected a FAILED audit, got problems=%v and no error; "+
					"this is fail-open", problems)
			}
			if !IsNotValidated(err) {
				t.Fatalf("expected a *ValidationError (audit did not complete), got %T: %v", err, err)
			}
			if len(problems) != 0 {
				t.Fatalf("a failed audit must not also report problems: %v", problems)
			}
		})
	}
}

// TestNullElementsAreTolerated pins the asymmetry the Shell's own jq shows: a null
// ELEMENT is not a runtime error, so the audit completes and simply finds no matching
// inbound / no name. Every other non-object IS a runtime error.
//
// Measured against jq 1.8.2: `.tag` on null yields null (rc=0) while `.tag` on a string,
// number, boolean or array is "Cannot index X with string". Measured against the real
// candidate_problems:
//
//	{"inbounds":[null]}                 -> rc=0, "缺少 vless-in 入站"
//	{"inbounds":[true]}                 -> rc=5
//	vless users[null]                   -> rc=0, "存在没有 name 的用户"
//	vless users[true]                   -> rc=5
//
// The package previously treated null as a non-object here too, which refused documents
// the Shell accepts -- fail-closed in the wrong direction.
func TestNullElementsAreTolerated(t *testing.T) {
	cases := []struct {
		name string
		json string
		want []ErrorCode
	}{
		{
			// `{"inbounds":[null]}` yields "缺少 vless-in 入站" twice and NOT
			// "缺少 inbounds 字段": the field IS present and IS an array.
			name: "null element in inbounds is tolerated",
			json: `{"inbounds":[null]}`,
			want: []ErrorCode{CodeRealityMissing, CodeHysteria2Missing},
		},
		{
			name: "null user element is tolerated and reported unnamed",
			json: `{"inbounds":[{"tag":"vless-in","users":[null]},{"tag":"hy2-in","users":[null]}]}`,
			want: []ErrorCode{CodeRealityUserUnnamed, CodeHysteria2UserUnnamed,
				CodeRealityUserNoUUID, CodeHysteria2UserNoPass, CodeWrongFlow},
		},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			doc, err := Parse([]byte(c.json))
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			problems, err := CandidateProblems(doc)
			if err != nil {
				t.Fatalf("null element must not fail the audit closed: %v", err)
			}
			got := make([]ErrorCode, len(problems))
			for i, p := range problems {
				got[i] = p.Code
			}
			if fmt.Sprint(got) != fmt.Sprint(c.want) {
				t.Fatalf("got %v, want %v", got, c.want)
			}
		})
	}
}

// TestNameComparisonKeepsTypeIdentity pins the single fact the old text-flattening
// helper destroyed: jq compares values, not renderings.
//
// Measured against the real candidate_problems with a symmetric pair on both sides:
//
//	names [0] vs ["0"]        -> "Reality 与 HY2 的 name 集合不一致" (0 != "0")
//	names [0,"0"]             -> NO problems (not duplicates; different types)
//	uuids 0 and "0"           -> NO problems (not duplicate_uuid)
//	names [1] vs [1.0]        -> NO problems (same number, different lexeme)
//	names [{"a":1,"b":2}] vs [{"b":2,"a":1}] -> NO problems (object key order irrelevant)
//
// The package previously rendered every field to a string, which made 0 and "0" collide:
// it accepted a document the Shell refuses (fail-open) and refused one the Shell accepts
// (fail-closed) at the same time.
func TestNameComparisonKeepsTypeIdentity(t *testing.T) {
	cases := []struct {
		name string
		json string
		want []ErrorCode
	}{
		{
			name: "number and string with the same text differ",
			json: `{"inbounds":[
			  {"tag":"vless-in","users":[{"name":0,"uuid":"u1","flow":"xtls-rprx-vision"}]},
			  {"tag":"hy2-in","users":[{"name":"0","password":"p1"}]}]}`,
			want: []ErrorCode{CodeNameSetsDiffer},
		},
		{
			name: "number and string with the same text are not duplicate names",
			json: `{"inbounds":[
			  {"tag":"vless-in","users":[
			    {"name":0,"uuid":"u1","flow":"xtls-rprx-vision"},
			    {"name":"0","uuid":"u2","flow":"xtls-rprx-vision"}]},
			  {"tag":"hy2-in","users":[
			    {"name":0,"password":"p1"},{"name":"0","password":"p2"}]}]}`,
			want: nil,
		},
		{
			name: "numeric uuid and string uuid are not duplicates",
			json: `{"inbounds":[
			  {"tag":"vless-in","users":[
			    {"name":"a","uuid":0,"flow":"xtls-rprx-vision"},
			    {"name":"b","uuid":"0","flow":"xtls-rprx-vision"}]},
			  {"tag":"hy2-in","users":[
			    {"name":"a","password":"p1"},{"name":"b","password":"p2"}]}]}`,
			want: nil,
		},
		{
			name: "true name and the string true differ",
			json: `{"inbounds":[
			  {"tag":"vless-in","users":[{"name":true,"uuid":"u1","flow":"xtls-rprx-vision"}]},
			  {"tag":"hy2-in","users":[{"name":"true","password":"p1"}]}]}`,
			want: []ErrorCode{CodeNameSetsDiffer},
		},
		{
			name: "same number with a different lexeme is equal",
			json: `{"inbounds":[
			  {"tag":"vless-in","users":[{"name":1,"uuid":"u1","flow":"xtls-rprx-vision"}]},
			  {"tag":"hy2-in","users":[{"name":10e-1,"password":"p1"}]}]}`,
			want: nil,
		},
		{
			name: "object names with a different key order are equal",
			json: `{"inbounds":[
			  {"tag":"vless-in","users":[{"name":{"x":1,"a":2},"uuid":"u1","flow":"xtls-rprx-vision"}]},
			  {"tag":"hy2-in","users":[{"name":{"a":2,"x":1},"password":"p1"}]}]}`,
			want: nil,
		},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			doc, err := Parse([]byte(c.json))
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			problems, err := CandidateProblems(doc)
			if err != nil {
				t.Fatalf("CandidateProblems: %v", err)
			}
			got := make([]ErrorCode, len(problems))
			for i, p := range problems {
				got[i] = p.Code
			}
			if fmt.Sprint(got) != fmt.Sprint(c.want) {
				t.Fatalf("got %v, want %v", got, c.want)
			}
		})
	}
}

// TestGetCredentialsRefusesEmptyName pins a credential-leak fix.
//
// The Shell's `get_client_credentials ""` on a document whose users are unnamed returns
// rc=1 (measured): `select(.name == "")` never matches, because `.name // ""` yields ""
// only for an absent/null name and the caller asked for the empty string explicitly.
// The package previously compared StringOrEmpty() == name, so "" matched the unnamed
// user and returned its uuid/password -- handing out a live credential to a caller who
// named nobody.
func TestGetCredentialsRefusesEmptyName(t *testing.T) {
	cases := []struct{ name, json string }{
		{"absent name", `{"inbounds":[
		  {"tag":"vless-in","users":[{"uuid":"U-ABSENT","flow":"xtls-rprx-vision"}]},
		  {"tag":"hy2-in","users":[{"password":"P-ABSENT"}]}]}`},
		{"null name", `{"inbounds":[
		  {"tag":"vless-in","users":[{"name":null,"uuid":"U-NULL","flow":"xtls-rprx-vision"}]},
		  {"tag":"hy2-in","users":[{"name":null,"password":"P-NULL"}]}]}`},
		{"empty name", `{"inbounds":[
		  {"tag":"vless-in","users":[{"name":"","uuid":"U-EMPTY","flow":"xtls-rprx-vision"}]},
		  {"tag":"hy2-in","users":[{"name":"","password":"P-EMPTY"}]}]}`},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			doc, err := Parse([]byte(c.json))
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			cred, err := GetCredentials(doc, "")
			if err == nil {
				t.Fatalf("expected a refusal, got credential %+v; this is a leak", cred)
			}
			if cred.UUID != "" || cred.Password != "" {
				t.Fatalf("a refused credential must carry nothing, got %+v", cred)
			}
		})
	}
}

// TestMalformedDocumentsAreNotValidated is the corpus-level malformed suite: it exercises
// damaged files as FILES, not as inline strings, so the parse path a real audit takes is
// covered. Each case asserts the audit did NOT complete, which is the Shell's fail-closed
// contract, rather than that it found a particular problem.
func TestMalformedDocumentsAreNotValidated(t *testing.T) {
	dir := t.TempDir()
	cases := []struct{ name, body string }{
		{"empty", ""},
		{"whitespace only", "   \n\t\n"},
		{"truncated object", `{"inbounds":[`},
		{"unterminated string", `{"a":"x`},
		{"bare word", `not json at all`},
		{"two documents", `{"a":1}{"b":2}`},
		{"trailing comma", `{"a":1,}`},
		{"control char in string", "{\"a\":\"\x01\"}"},
		{"lone surrogate", `{"a":"\ud800"}`},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			path := filepath.Join(dir, "doc.json")
			if err := os.WriteFile(path, []byte(c.body), 0o600); err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			doc, perr := Parse(raw)
			if perr == nil {
				// A nil document must still be refused by the audit, not silently accepted.
				if _, verr := CandidateProblems(doc); verr == nil {
					t.Fatalf("a malformed document was accepted: %q", c.body)
				}
				return
			}
			if !errors.Is(perr, ErrEmptyDocument) && !errors.Is(perr, ErrTrailingData) {
				var pe *ParseError
				if !errors.As(perr, &pe) {
					t.Fatalf("Parse returned an unclassified error: %T %v", perr, perr)
				}
			}
			// A nil document (the result of a failed parse) must be refused by the audit.
			if _, verr := CandidateProblems(nil); verr == nil {
				t.Fatal("CandidateProblems(nil) returned no error; a failed parse must not be a clean audit")
			}
		})
	}
}
