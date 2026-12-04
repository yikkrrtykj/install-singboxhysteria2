package configengine

// STAGE 2 — CANDIDATE GENERATION AND PREVIEW.
//
// These functions produce a CANDIDATE: bytes the caller writes to a path of its own
// choosing. They never touch the live configuration, never take config.lock, never
// journal, never reload anything, and never become a second commit engine. The only
// consumer in this stage is the shadow comparison and the tests.
//
// WHAT THE SHELL DOES, AND WHY THESE FUNCTIONS MIRROR IT EXACTLY
//
// cm_add_candidate_planned:
//
//	jq --slurpfile cfg <cfg> --arg name <name> '
//	  . as $cred
//	  | ... shape check ...
//	  | $cfg[0]
//	  | (.inbounds[] | select(.tag == "vless-in") | .users) +=
//	      [{"name": $name, "uuid": $cred.uuid, "flow": "xtls-rprx-vision"}]
//	  | (.inbounds[] | select(.tag == "hy2-in") | .users) +=
//	      [{"name": $name, "password": $cred.password}]
//	'
//
// cm_delete_candidate:
//
//	jq --arg name <name> '
//	  (.inbounds[] | select(.tag == "vless-in") | .users) |=
//	    map(select(.name != $name)) |
//	  (.inbounds[] | select(.tag == "hy2-in") | .users) |=
//	    map(select(.name != $name))
//	'
//
// The observable byte consequences, all of which this file reproduces:
//
//   - the WHOLE document is re-serialised, so a candidate never inherits the live
//     file's original formatting;
//   - `+=` appends at the END of the users array;
//   - the appended object's members are written in the literal order of the jq
//     expression: name, uuid, flow for Reality; name, password for Hysteria2. A
//     different order would be the same JSON and different bytes;
//   - `.field = v` keeps an existing member's POSITION and only appends when the key
//     is new;
//   - `select(.tag == $tag)` matches on the tag string. For an ABSENT or NULL `users`,
//     jq's `+=` SUCCEEDS and creates the array (measured: absent -> `["x"]`, null ->
//     `["x"]`). Only a non-array, non-null value (an object, a string, a number) makes
//     `+=` fail with "object and array cannot be added". An earlier comment here claimed
//     absent was an error; that was wrong, and the code follows the measurement:
//     absent/null are initialised to an empty array and appended to, anything else is
//     refused.
//
// CREDENTIAL HANDLING
//
// The Shell takes elaborate care that credential material never reaches argv, env,
// stdout, stderr, a temp file or the journal: it plans the values into shell memory,
// digests them, and streams them to jq over an anonymous pipe on an inherited FD.
// A Go function receives its arguments in memory by construction, so the equivalent
// care here is different in kind but not absent:
//
//   - GenerateAddCandidate takes a CredentialSource and reads the pair itself, so the
//     pair is never a parameter that a caller might log;
//   - nothing in this package formats a CredentialSource, and Credentials has no
//     String method;
//   - errors name the client, never the uuid or password.
//
// The one thing this package cannot do that the Shell can: it cannot promise the
// values never enter a heap dump. That is a property of the runtime, and it is
// recorded as a difference rather than claimed as parity.

import (
	"errors"
	"fmt"
)

// ErrCandidateNotGenerated is returned when a candidate could not be produced. It is
// distinct from a validation failure: the document may be perfectly consistent and
// the operation still impossible (a name that already exists, a reserved name).
var ErrCandidateNotGenerated = errors.New("configengine: candidate not generated")

// CredentialSource supplies a credential pair for an add.
//
// It is an interface rather than two strings so the pair is created inside the
// generator and handed straight to the transform. A caller that already holds a pair
// (a shadow run replaying a known credential) supplies a closure returning it; a
// production caller would supply the CSPRNG-backed generator, which lives outside this
// stage.
type CredentialSource interface {
	// Credentials returns one pair. Returning an error aborts the add with no
	// candidate produced.
	Credentials() (Credentials, error)
}

// GenerateAddCandidate reproduces cm_add_candidate_planned.
//
// It validates the input document first, because the Shell path always runs
// candidate_problems inside commit_server_config before the candidate can be
// committed, and a candidate built from an inconsistent document would be refused
// there. Refusing here as well is not double work: it makes the failure attributable
// to the add rather than to the commit, which is what the shadow comparison needs.
//
// The document is NOT mutated: the returned bytes are the candidate, and the caller's
// document is unchanged so it can still serve as the "before" side of a comparison.
func GenerateAddCandidate(doc *Value, name string, src CredentialSource) ([]byte, error) {
	if code, ok := AddableClientName(name); !ok {
		return nil, fmt.Errorf("%w: %s", ErrCandidateNotGenerated, code)
	}
	if ok, problems, err := Consistent(doc); err != nil {
		return nil, err
	} else if !ok {
		return nil, fmt.Errorf("%w: the live configuration is inconsistent (%s)",
			ErrCandidateNotGenerated, summarize(problems))
	}
	if NameExists(doc, name) {
		return nil, fmt.Errorf("%w: %s", ErrCandidateNotGenerated, CodeNameExists)
	}
	if src == nil {
		return nil, fmt.Errorf("%w: no credential source", ErrCandidateNotGenerated)
	}
	cred, err := src.Credentials()
	if err != nil {
		return nil, fmt.Errorf("%w: credential generation failed: %v", ErrCandidateNotGenerated, err)
	}
	// The jq shape check rejects an empty or non-string field, so an empty pair must
	// fail here too rather than be written.
	if cred.UUID == "" || cred.Password == "" {
		return nil, fmt.Errorf("%w: the credential source returned an empty value", ErrCandidateNotGenerated)
	}

	out := doc.Clone()
	reality := firstInboundWithTag(out, RealityInboundTag)
	hy2 := firstInboundWithTag(out, Hysteria2InboundTag)
	if reality == nil || hy2 == nil {
		return nil, fmt.Errorf("%w: an inbound is absent", ErrCandidateNotGenerated)
	}
	realityUsers := reality.Get("users")
	hy2Users := hy2.Get("users")
	// jq's `+=` succeeds for an ABSENT or NULL field, creating the array. It fails only
	// for a value that is neither an array nor null (measured: an object users field
	// gives "object and array cannot be added"). Initialise the empty case so the append
	// below reproduces jq rather than refusing a document jq would accept.
	realityUsers, err = arrayOrInit(reality, "users")
	if err != nil {
		return nil, fmt.Errorf("%w: vless-in %v", ErrCandidateNotGenerated, err)
	}
	hy2Users, err = arrayOrInit(hy2, "users")
	if err != nil {
		return nil, fmt.Errorf("%w: hy2-in %v", ErrCandidateNotGenerated, err)
	}

	// Member order is the jq expression's literal order. See the header.
	realityUsers.Items = append(realityUsers.Items, &Value{Kind: KindObject, Members: []Member{
		{Key: "name", Value: &Value{Kind: KindString, String: name}},
		{Key: "uuid", Value: &Value{Kind: KindString, String: cred.UUID}},
		{Key: "flow", Value: &Value{Kind: KindString, String: RequiredFlow}},
	}})
	hy2Users.Items = append(hy2Users.Items, &Value{Kind: KindObject, Members: []Member{
		{Key: "name", Value: &Value{Kind: KindString, String: name}},
		{Key: "password", Value: &Value{Kind: KindString, String: cred.Password}},
	}})

	return Marshal(out), nil
}

// GenerateDeleteCandidate reproduces cm_delete_candidate.
//
// No credential is involved: the transform only removes members. The Shell builds this
// candidate from the live config with `map(select(.name != $name))`, which is a
// multiset filter — every user whose name matches is removed, not just the first. A
// duplicate name would therefore remove both, which is why the commit engine's
// consistency audit refuses a duplicate before this point.
func GenerateDeleteCandidate(doc *Value, name string) ([]byte, error) {
	if code, ok := DeletableClientName(name); !ok {
		return nil, fmt.Errorf("%w: %s", ErrCandidateNotGenerated, code)
	}
	if ok, problems, err := Consistent(doc); err != nil {
		return nil, err
	} else if !ok {
		return nil, fmt.Errorf("%w: the live configuration is inconsistent (%s)",
			ErrCandidateNotGenerated, summarize(problems))
	}
	if !NameExists(doc, name) {
		return nil, fmt.Errorf("%w: %s", ErrCandidateNotGenerated, CodeNameNotFound)
	}

	out := doc.Clone()
	for _, tag := range []string{RealityInboundTag, Hysteria2InboundTag} {
		in := firstInboundWithTag(out, tag)
		if in == nil {
			return nil, fmt.Errorf("%w: inbound %q is absent", ErrCandidateNotGenerated, tag)
		}
		users := in.Get("users")
		if !users.IsArray() {
			return nil, fmt.Errorf("%w: %q users is not an array", ErrCandidateNotGenerated, tag)
		}
		kept := make([]*Value, 0, len(users.Items))
		for _, u := range users.Items {
			if u.Get("name").StringOrEmpty() == name {
				continue
			}
			kept = append(kept, u)
		}
		users.Items = kept
	}
	return Marshal(out), nil
}

// summarize renders a problem list as a stable, credential-free phrase for an error.
//
// Only the codes are used, in order, because the details of a structural problem can
// quote a tag and the error is going into a message; the codes are the part a caller
// classifies on anyway.
func summarize(problems []Problem) string {
	if len(problems) == 0 {
		return "no problems"
	}
	const max = 4
	s := string(problems[0].Code)
	for i := 1; i < len(problems) && i < max; i++ {
		s += "," + string(problems[i].Code)
	}
	if len(problems) > max {
		s += fmt.Sprintf(",+%d more", len(problems)-max)
	}
	return s
}

// arrayOrInit returns the field as an array, creating an empty one when the field is
// absent or null, which is what jq's `+=` does. Any other kind is an error, because jq
// refuses to add an array to it.
func arrayOrInit(obj *Value, field string) (*Value, error) {
	v := obj.Get(field)
	if v == nil || v.Kind == KindNull {
		empty := &Value{Kind: KindArray}
		// SetMember keeps an existing position or appends; an absent field has no
		// position, so it is appended, which is where jq would put it.
		obj.SetMember(field, empty)
		return empty, nil
	}
	if v.Kind != KindArray {
		return nil, fmt.Errorf("%q is %s, not an array", field, v.Kind)
	}
	return v, nil
}
