package configengine

// STAGE 1 — PURE VALIDATION.
//
// This file reproduces, in Go, the validation semantics that
// `lib/client-management.sh` implements in jq. It is a CANDIDATE, not a
// replacement: nothing here is wired into a production path, and the Shell
// implementation remains the behaviour oracle until a later stage is authorized.
//
// THE ORACLE, AND HOW IT IS MATCHED
//
// The Shell side is four jq programs plus one regex:
//
//	validate_client_name        CLIENT_NAME_PATTERN='^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$'
//	client_structure_problems   .inbounds must be an array; vless-in and hy2-in exactly once;
//	                            each must have a `users` array
//	candidate_problems          structure first, then the identity predicates
//	audit_client_consistency    file exists -> jq parses -> candidate_problems
//
// Three details of that oracle are load-bearing and are reproduced deliberately
// rather than "cleaned up":
//
//  1. The Shell reads missing and non-string fields through `.name // ""`. What `//`
//     collapses is NARROWER than "anything that is not a string": it substitutes for
//     absent, null and false, and lets `0`, `""`, `{}` and `[]` through unchanged. So
//     an absent name, a null name and a `false` name read as "", while a NUMBER name
//     and an OBJECT name survive as themselves. Reproducing that is what makes the two
//     engines agree on a damaged file; collapsing every non-string to "" instead would
//     report `[0]` and `["0"]` as the same client (fail-open: it would commit a
//     document the Shell refuses) while reporting `[0,"0"]` as a duplicate name
//     (fail-closed: it would refuse a document the Shell accepts). Both were measured,
//     and the values are carried through the comparison rather than rendered.
//
//  2. `candidate_problems` returns rc!=0 on a jq error and callers check the exit
//     code, not just stdout. So a malformed document is an AUDIT FAILURE, never
//     "no problems found". This package models that as a distinct error result.
//
//  3. The name-set comparison is `sort($rn) == sort($hn)`, i.e. multiset equality.
//     Duplicates are reported separately, so set equality alone would let a
//     duplicate-bearing config pass the cross-inbound check.
//
// Nothing in this file reads a clock, a file, the environment or the network, so its
// result depends only on the bytes it is given. Stage 3 depends on that.

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Inbound tags. These are frozen: they are the keys the commit engine, the worker
// and the HA-UI all select on.
const (
	// RealityInboundTag is the VLESS/Reality inbound.
	RealityInboundTag = "vless-in"
	// Hysteria2InboundTag is the Hysteria2 inbound.
	Hysteria2InboundTag = "hy2-in"
	// ReservedClientName is the shared pre-Phase-C account. It may be exported and
	// read, but cannot be added or deleted through the client-management paths.
	ReservedClientName = "legacy"
	// RequiredFlow is the only flow the Reality inbound may carry.
	RequiredFlow = "xtls-rprx-vision"
)

// clientNamePattern is the compiled form of the Shell's CLIENT_NAME_PATTERN.
//
// Anchored by ^ and $ inside the expression rather than by Go's match semantics,
// because Go's `MatchString` is already a "contains" match and the Shell's `=~` is
// too. The Shell wraps the pattern in `[[ "$name" =~ $CLIENT_NAME_PATTERN ]]` and
// relies on the explicit anchors, so the anchors are part of the contract.
var clientNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$`)

// ErrorCode is a closed vocabulary of validation failures.
//
// A closed set is required rather than "an error string": the worker, the CLI and
// (later) the shadow comparison classify failures by code, and a message can be
// reworded at any time while the code cannot. Each code corresponds to one
// predicate on the Shell side — the mapping is stated on the constant.
type ErrorCode string

const (
	// CodeParseFailed: the document is not valid JSON. Oracle: `jq empty` fails.
	CodeParseFailed ErrorCode = "parse_failed"

	// Structure codes. Oracle: client_structure_problems.
	CodeRootNotObject      ErrorCode = "root_not_object"
	CodeInboundsMissing    ErrorCode = "inbounds_missing"
	CodeInboundsNotArray   ErrorCode = "inbounds_not_array"
	CodeRealityMissing     ErrorCode = "reality_inbound_missing"
	CodeRealityDuplicated  ErrorCode = "reality_inbound_duplicated"
	CodeHysteria2Missing   ErrorCode = "hysteria2_inbound_missing"
	CodeHysteria2Duplicate ErrorCode = "hysteria2_inbound_duplicated"
	CodeRealityUsersBad    ErrorCode = "reality_users_not_array"
	CodeHysteria2UsersBad  ErrorCode = "hysteria2_users_not_array"

	// Identity codes. Oracle: candidate_problems.
	CodeRealityUserUnnamed   ErrorCode = "reality_user_unnamed"
	CodeHysteria2UserUnnamed ErrorCode = "hysteria2_user_unnamed"
	CodeNameSetsDiffer       ErrorCode = "name_sets_differ"
	CodeRealityDuplicateName ErrorCode = "reality_duplicate_name"
	CodeHysteria2DupName     ErrorCode = "hysteria2_duplicate_name"
	CodeRealityUserNoUUID    ErrorCode = "reality_user_without_uuid"
	CodeHysteria2UserNoPass  ErrorCode = "hysteria2_user_without_password"
	CodeDuplicateUUID        ErrorCode = "duplicate_uuid"
	CodeDuplicatePassword    ErrorCode = "duplicate_password"
	CodeWrongFlow            ErrorCode = "wrong_flow"

	// CodeRefusedUnspecified is used ONLY by the shadow harness, when the Shell side
	// refuses a document but the comparison has no shared vocabulary for WHY: the
	// Shell prints Chinese problem sentences and this package emits codes, so the
	// fact of a refusal is comparable while the reason needs the mapping in
	// validate_test.go. It is never returned by ValidateClientName or
	// CandidateProblems, and never by a production path.
	CodeRefusedUnspecified ErrorCode = "refused_unspecified"

	// Client-name codes. Oracle: validate_client_name + the reserved-name wall.
	CodeNameEmpty    ErrorCode = "client_name_empty"
	CodeNameInvalid  ErrorCode = "client_name_invalid"
	CodeNameReserved ErrorCode = "client_name_reserved"
	CodeNameExists   ErrorCode = "client_name_exists"
	CodeNameNotFound ErrorCode = "client_name_not_found"
)

// Problem is one validation failure.
//
// It carries the code and the detail an operator needs, and NOTHING credential
// bearing: `Detail` may name a client but never a uuid or password, because the
// Shell path never prints those either and a validator that did would become a new
// leak the original design does not have.
type Problem struct {
	Code   ErrorCode
	Detail string
}

func (p Problem) String() string {
	if p.Detail == "" {
		return string(p.Code)
	}
	return string(p.Code) + ": " + p.Detail
}

// ValidationError reports a document that could not be validated at all, as
// distinct from a document that was validated and found inconsistent.
//
// This distinction is the Go form of the Shell's "a jq error is an audit FAILURE,
// never 'no problems found'". Callers MUST NOT treat a ValidationError as an empty
// problem list.
type ValidationError struct {
	Code   ErrorCode
	Detail string
	Err    error
}

func (e *ValidationError) Error() string {
	msg := fmt.Sprintf("configengine: %s", e.Code)
	if e.Detail != "" {
		msg += ": " + e.Detail
	}
	if e.Err != nil {
		msg += ": " + e.Err.Error()
	}
	return msg
}

func (e *ValidationError) Unwrap() error { return e.Err }

// ErrNotValidated is the sentinel a caller can test for. It exists so a caller that
// only wants "was this document validated at all" does not have to know the code
// vocabulary.
var ErrNotValidated = errors.New("configengine: document could not be validated")

// IsNotValidated reports whether an error means validation did not complete.
func IsNotValidated(err error) bool {
	var ve *ValidationError
	return errors.As(err, &ve)
}

// ValidateClientName reproduces validate_client_name.
//
// The Shell's function is a pure predicate returning rc 0/1. This returns a code so
// the caller can distinguish "empty" from "syntactically invalid" — the CLI prints a
// different message for each, and the shadow comparison needs to know which one the
// Shell produced.
func ValidateClientName(name string) (ErrorCode, bool) {
	if name == "" {
		return CodeNameEmpty, false
	}
	if !clientNamePattern.MatchString(name) {
		return CodeNameInvalid, false
	}
	return "", true
}

// AddableClientName applies the full name gate an ADD must pass: syntactic validity
// plus the reserved-name wall. Oracle: `_add_client_locked` lines 942-949.
func AddableClientName(name string) (ErrorCode, bool) {
	if code, ok := ValidateClientName(name); !ok {
		return code, false
	}
	if name == ReservedClientName {
		return CodeNameReserved, false
	}
	return "", true
}

// DeletableClientName applies the full name gate a DELETE must pass.
//
// The reserved name is refused for deletion too: `delete_client` and
// `_delete_client_locked` both enforce it, deliberately twice. Legacy retirement is a
// separate future capability, so allowing deletion through this path would remove the
// shared account with no replacement.
func DeletableClientName(name string) (ErrorCode, bool) {
	return AddableClientName(name)
}

// StructureProblems reproduces client_structure_problems.
//
// Order matters: the Shell prints problems in a fixed sequence and the CLI relays
// them in that sequence, so a differential comparison that ignored order would miss
// a regression in message ordering.
//
// A parse failure is returned as a *ValidationError, not as a Problem, because the
// Shell's jq exits non-zero in that case and callers branch on the exit code.
func StructureProblems(doc *Value) ([]Problem, error) {
	if doc == nil {
		return nil, &ValidationError{Code: CodeParseFailed, Detail: "nil document", Err: ErrNotValidated}
	}
	if doc.Kind != KindObject {
		// Oracle: `if (type != "object") then ["配置根节点不是 object"]`
		return []Problem{{Code: CodeRootNotObject}}, nil
	}
	inbounds := doc.Get("inbounds")
	// A `null` — and a `false` — inbounds is treated as ABSENT, not as "not an
	// array". The Shell's test is `(.inbounds // null)`, and jq's `//` substitutes
	// for BOTH null and false, not just for absence. Measured against jq 1.8.2:
	//   {"inbounds":null}  -> missing      {"inbounds":false} -> missing
	//   {"inbounds":""}    -> not_array    {"inbounds":0}     -> not_array
	// So the collapse is narrower than "any falsy value", which is exactly the
	// kind of detail that a hand-written rule gets wrong. `users` is different: the
	// Shell uses `has("users")` and `type`, not `//`, so there a null users IS
	// "not an array" — and that asymmetry is reproduced rather than smoothed over.
	if inbounds == nil || inbounds.Kind == KindNull ||
		(inbounds.Kind == KindBool && !inbounds.Bool) {
		return []Problem{{Code: CodeInboundsMissing}}, nil
	}
	if inbounds.Kind != KindArray {
		return []Problem{{Code: CodeInboundsNotArray}}, nil
	}

	var problems []Problem
	var reality, hy2 []*Value
	for idx, in := range inbounds.Items {
		if in.Kind == KindNull {
			// jq tolerates a null ELEMENT: `.tag` on null is null, not a runtime error,
			// so the Shell's audit completes and simply finds no matching inbound.
			// Measured: {"inbounds":[null]} -> rc=0, "缺少 vless-in 入站". Every OTHER
			// non-object is a jq runtime error (measured rc=5), so the distinction is
			// load-bearing rather than a convenience.
			continue
		}
		if !in.IsObject() {
			// FAIL CLOSED. `.inbounds[] | select(.tag == ...)` on a string, number,
			// boolean or array is a jq RUNTIME ERROR, so candidate_problems exits
			// non-zero and the Shell treats the audit as not having completed.
			// Measured: rc=5 for a string element. Skipping it would be fail-open --
			// the exact mistake the Shell's comments call out ("a jq/runtime error
			// inside the audit is an audit failure, never 'no problems found'").
			return nil, &ValidationError{
				Code:   CodeParseFailed,
				Detail: fmt.Sprintf("inbounds[%d] is %s, not an object", idx, in.Kind),
				Err:    ErrNotValidated,
			}
		}
		switch in.Get("tag").StringOrEmpty() {
		case RealityInboundTag:
			reality = append(reality, in)
		case Hysteria2InboundTag:
			hy2 = append(hy2, in)
		}
	}
	if len(reality) == 0 {
		problems = append(problems, Problem{Code: CodeRealityMissing})
	} else if len(reality) > 1 {
		problems = append(problems, Problem{Code: CodeRealityDuplicated,
			Detail: fmt.Sprintf("found %d", len(reality))})
	}
	if len(hy2) == 0 {
		problems = append(problems, Problem{Code: CodeHysteria2Missing})
	} else if len(hy2) > 1 {
		problems = append(problems, Problem{Code: CodeHysteria2Duplicate,
			Detail: fmt.Sprintf("found %d", len(hy2))})
	}
	// The users checks are made only when the inbound is present exactly once, which
	// is what the Shell's `if ($ri | length) == 1 then ... else [] end` does: with two
	// copies there is no single users array to judge.
	if len(reality) == 1 {
		if u := reality[0].Get("users"); u == nil || !u.IsArray() {
			problems = append(problems, Problem{Code: CodeRealityUsersBad})
		}
	}
	if len(hy2) == 1 {
		if u := hy2[0].Get("users"); u == nil || !u.IsArray() {
			problems = append(problems, Problem{Code: CodeHysteria2UsersBad})
		}
	}
	return problems, nil
}

// CandidateProblems reproduces candidate_problems: structure first, then identity.
//
// The returned slice is the complete problem list in the Shell's order. A nil, nil
// result means the document is consistent. A non-nil error means validation did not
// complete and the caller must not read the slice as authoritative.
func CandidateProblems(doc *Value) ([]Problem, error) {
	structural, err := StructureProblems(doc)
	if err != nil {
		return nil, err
	}
	if len(structural) > 0 {
		// The Shell returns the structural problems WITHOUT running the identity
		// predicates: there is no single users array to compare. Returning both would
		// produce a longer list than the oracle and break the differential test.
		return structural, nil
	}

	reality := firstInboundWithTag(doc, RealityInboundTag)
	hy2 := firstInboundWithTag(doc, Hysteria2InboundTag)
	if reality == nil || hy2 == nil {
		// Unreachable after a clean StructureProblems, but treated as a validation
		// failure rather than a silent pass.
		return nil, &ValidationError{Code: CodeParseFailed,
			Detail: "structure reported no problems but an inbound is absent", Err: ErrNotValidated}
	}

	realityUsers := reality.Get("users")
	hy2Users := hy2.Get("users")

	// FAIL CLOSED on a non-object user element, for the same reason as above: `$ru[] |
	// .name` on a string is a jq runtime error, so the Shell's audit exits non-zero
	// (measured rc=2). Reporting "unnamed user" instead would turn "the audit could not
	// run" into "the audit ran and found a problem", which are different outcomes on the
	// commit path.
	if bad := firstNonObjectElement(realityUsers); bad >= 0 {
		return nil, &ValidationError{
			Code:   CodeParseFailed,
			Detail: fmt.Sprintf("vless-in users[%d] is not an object", bad),
			Err:    ErrNotValidated,
		}
	}
	if bad := firstNonObjectElement(hy2Users); bad >= 0 {
		return nil, &ValidationError{
			Code:   CodeParseFailed,
			Detail: fmt.Sprintf("hy2-in users[%d] is not an object", bad),
			Err:    ErrNotValidated,
		}
	}

	// The exact reading the Shell applies: `.field // ""` per user.
	rn := userNames(realityUsers)
	hn := userNames(hy2Users)
	rid := userField(realityUsers, "uuid")
	hp := userField(hy2Users, "password")
	rf := userField(realityUsers, "flow")

	var problems []Problem
	if hasEmpty(rn) {
		problems = append(problems, Problem{Code: CodeRealityUserUnnamed})
	}
	if hasEmpty(hn) {
		problems = append(problems, Problem{Code: CodeHysteria2UserUnnamed})
	}
	// Multiset equality, matching `($rn | sort) == ($hn | sort)`.
	if !equalAsMultiset(rn, hn) {
		problems = append(problems, Problem{Code: CodeNameSetsDiffer})
	}
	if hasDuplicate(rn) {
		problems = append(problems, Problem{Code: CodeRealityDuplicateName})
	}
	if hasDuplicate(hn) {
		problems = append(problems, Problem{Code: CodeHysteria2DupName})
	}
	if hasEmpty(rid) {
		problems = append(problems, Problem{Code: CodeRealityUserNoUUID})
	}
	if hasEmpty(hp) {
		problems = append(problems, Problem{Code: CodeHysteria2UserNoPass})
	}
	if hasDuplicate(rid) {
		problems = append(problems, Problem{Code: CodeDuplicateUUID})
	}
	if hasDuplicate(hp) {
		problems = append(problems, Problem{Code: CodeDuplicatePassword})
	}
	for _, f := range rf {
		// `.flow // ""` on a numeric flow yields the number, so it is not the required
		// flow and is reported. Compare by value, not by rendered text.
		if !Equal(f, flowValue()) {
			problems = append(problems, Problem{Code: CodeWrongFlow})
			break
		}
	}
	return problems, nil
}

// flowValue is the shared `"xtls-rprx-vision"` value the flow predicate compares against.
func flowValue() *Value { return &Value{Kind: KindString, String: RequiredFlow} }

// Consistent reports whether the document passes the full identity audit. It is the
// predicate the commit engine uses, expressed as one call.
func Consistent(doc *Value) (bool, []Problem, error) {
	problems, err := CandidateProblems(doc)
	if err != nil {
		return false, nil, err
	}
	return len(problems) == 0, problems, nil
}

func firstInboundWithTag(doc *Value, tag string) *Value {
	if doc == nil || doc.Kind != KindObject {
		return nil
	}
	inbounds := doc.Get("inbounds")
	if !inbounds.IsArray() {
		return nil
	}
	for _, in := range inbounds.Items {
		if in.IsObject() && in.Get("tag").StringOrEmpty() == tag {
			return in
		}
	}
	return nil
}

// The helpers below reproduce jq's `($ru[] | .field // "")` -- read the field, substitute
// ONLY for absent/null/false, and keep whatever survives AS ITSELF.
//
// Keeping the value rather than a rendering of it is what makes the predicates agree
// with the Shell. jq compares values, so with names [0] against ["0"] the set comparison
// is FALSE (they differ) and with [0,"0"] the duplicate test is FALSE (they don't
// collide). A previous version rendered each field to a string, which inverted both
// comparisons: it silently accepted a document the Shell refuses, and refused one the
// Shell accepts.

// emptyString is the shared `// ""` default. One instance is enough because every
// operation that touches it is read-only.
func emptyString() *Value { return &Value{Kind: KindString} }

// userNames reads every user's name the way the Shell's `($ru[] | .name // "")` does.
func userNames(users *Value) []*Value {
	out := make([]*Value, 0, len(users.Items))
	for _, u := range users.Items {
		t, _ := u.Get("name").DashSlashDash(emptyString())
		out = append(out, t)
	}
	return out
}

// userField reads one field from every user with the same `//` semantics.
func userField(users *Value, field string) []*Value {
	out := make([]*Value, 0, len(users.Items))
	for _, u := range users.Items {
		t, _ := u.Get(field).DashSlashDash(emptyString())
		out = append(out, t)
	}
	return out
}

// contains reports `xs | index(want) != null`, which is presence by VALUE equality. The
// Shell's predicates all test against the empty string, so `hasEmpty` is the common case.
func contains(xs []*Value, want *Value) bool {
	for _, x := range xs {
		if Equal(x, want) {
			return true
		}
	}
	return false
}

// hasEmpty reports whether any element is the empty string, which is what every
// `| index("")` site in candidate_problems asks. A number, object or array that survived
// `//` is NOT the empty string and must not be counted here.
func hasEmpty(xs []*Value) bool {
	return contains(xs, emptyString())
}

// hasDuplicate reports `(xs | length) != (xs | unique | length)`.
//
// The comparison is by value, so 1 and 1.0 collide (same number) while 0 and "0" do not
// (different types) -- both measured against jq 1.8.2 and both are load-bearing.
func hasDuplicate(xs []*Value) bool {
	for i := 0; i < len(xs); i++ {
		for j := i + 1; j < len(xs); j++ {
			if Equal(xs[i], xs[j]) {
				return true
			}
		}
	}
	return false
}

// equalAsMultiset reports whether two slices hold the same values the same number of
// times, which is what `sort(a) == sort(b)` compares.
//
// Sorting is emulated by matching rather than by ordering, because the Shell's sort is
// jq's total order over ALL types and reproducing that order for its own sake would be a
// second place to get wrong. What the predicate needs is the multiset equality, and that
// a greedy one-to-one match decides exactly.
func equalAsMultiset(a, b []*Value) bool {
	if len(a) != len(b) {
		return false
	}
	used := make([]bool, len(b))
	for _, x := range a {
		found := false
		for j, y := range b {
			if !used[j] && Equal(x, y) {
				used[j] = true
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// ClientNames reproduces get_reality_client_names / get_hy2_client_names: one name per
// line, "" for an unnamed user, in file order.
//
// Those Shell functions pipe through `jq -r`, so the result is TEXT: a numeric name
// arrives as its canonical rendering, and an object name arrives as multi-line JSON. This
// is deliberately different from userNames, which keeps the value for the predicates.
func ClientNames(doc *Value, tag string) []string {
	in := firstInboundWithTag(doc, tag)
	if in == nil {
		return nil
	}
	users := in.Get("users")
	if !users.IsArray() {
		return nil
	}
	out := make([]string, 0, len(users.Items))
	for _, u := range users.Items {
		t, _ := u.Get("name").DashSlashDash(emptyString())
		out = append(out, t.RawText())
	}
	return out
}

// NameExists reproduces client_name_exists: present in EITHER inbound.
//
// The Shell compares with `grep -qxF`, i.e. as text, which is why this goes through the
// rendered form and contains on strings rather than through Equal.
func NameExists(doc *Value, name string) bool {
	for _, tag := range []string{RealityInboundTag, Hysteria2InboundTag} {
		for _, have := range ClientNames(doc, tag) {
			if have == name {
				return true
			}
		}
	}
	return false
}

// Credentials is one client's credential pair.
//
// It deliberately has no String method and no JSON tags: a credential pair that can
// be formatted is a credential pair that will end up in a log. Callers pass the two
// fields to the digest function and nothing else.
type Credentials struct {
	UUID     string
	Password string
}

// GetCredentials reproduces get_client_credentials.
//
// The Shell returns rc!=0 unless BOTH fields are non-empty, so a client present in
// one inbound only is an error rather than a half-credential. The same rule applies
// here, and for the same reason: a half credential cannot be rendered and must not be
// journalled as if it were complete.
func GetCredentials(doc *Value, name string) (Credentials, error) {
	if doc == nil {
		return Credentials{}, &ValidationError{Code: CodeParseFailed, Detail: "nil document", Err: ErrNotValidated}
	}
	var c Credentials
	// A credential is requested by a NON-EMPTY name. `get_client_credentials ""` on a
	// document whose users are unnamed returns rc=1 (measured), because the Shell's
	// `select(.name == $name)` is a typed comparison: `.name // ""` yields "" for an
	// absent/null name, and a real empty name would match -- so an empty name is refused
	// up front rather than allowed to match an unnamed user and hand out its credential.
	// The earlier version compared StringOrEmpty() == name, which made "" match the
	// unnamed user and return its uuid/password: a credential leak.
	if name == "" {
		return Credentials{}, fmt.Errorf(
			"configengine: client name is empty; refusing to read a credential for it")
	}
	if in := firstInboundWithTag(doc, RealityInboundTag); in != nil {
		if users := in.Get("users"); users.IsArray() {
			for _, u := range users.Items {
				nameVal, _ := u.Get("name").DashSlashDash(emptyString())
				if Equal(nameVal, &Value{Kind: KindString, String: name}) {
					c.UUID = u.Get("uuid").RawText()
					break
				}
			}
		}
	}
	if in := firstInboundWithTag(doc, Hysteria2InboundTag); in != nil {
		if users := in.Get("users"); users.IsArray() {
			for _, u := range users.Items {
				nameVal, _ := u.Get("name").DashSlashDash(emptyString())
				if Equal(nameVal, &Value{Kind: KindString, String: name}) {
					c.Password = u.Get("password").RawText()
					break
				}
			}
		}
	}
	if c.UUID == "" || c.Password == "" {
		return Credentials{}, fmt.Errorf(
			"configengine: client %q is not present in both inbounds with a complete credential",
			redactName(name))
	}
	return c, nil
}

// redactName keeps an error message useful without echoing an arbitrary string.
//
// A name is not a credential, so it is not secret — but it arrives from user input,
// and a value with control characters in it would corrupt a log line. Truncating and
// escaping is cheaper than reasoning about which callers log this.
func redactName(name string) string {
	const maxRunes = 40
	clean := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, name)
	// Truncate by RUNES, not bytes. A byte slice at 40 could split a multi-byte UTF-8
	// sequence and put an invalid fragment into a log line, which is exactly the sort of
	// corruption this function exists to avoid.
	if utf8.RuneCountInString(clean) > maxRunes {
		r := []rune(clean)
		return string(r[:maxRunes]) + "…"
	}
	return clean
}

// firstNonObjectElement returns the index of the first non-object element that is not a
// tolerated null, or -1.
//
// It exists because jq's `.name` on a non-object is a runtime error rather than a null,
// and the Shell audit turns such an error into a FAILED audit. Distinguishing "the
// element is not an object" from "the element has no name" is therefore load-bearing.
//
// A null element is TOLERATED: `.name` on null yields null (measured rc=0), so the Shell
// reports "没有 name 的用户" and the audit still completes. Treating it as a runtime error
// here would refuse a document the Shell accepts -- fail-closed in the wrong direction.
func firstNonObjectElement(users *Value) int {
	for i, u := range users.Items {
		if u.Kind == KindNull {
			continue
		}
		if !u.IsObject() {
			return i
		}
	}
	return -1
}
