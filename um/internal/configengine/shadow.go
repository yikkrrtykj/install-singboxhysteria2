package configengine

// STAGE 3 — READ-ONLY SHADOW COMPARISON.
//
// A shadow run replays the SAME input through both engines and compares what each
// produced, so a difference is a fact about the engines rather than an opinion about
// which one looks right. What follows is the design constraint that makes a shadow
// run safe to leave wired in a test job, and the one thing it deliberately cannot do.
//
// WHAT A SHADOW RUN NEVER DOES
//
//   - It never writes the live configuration. Every function here takes a document and
//     returns bytes in memory; no path is opened for writing, and there is no output
//     path parameter to mistakenly supply.
//   - It never takes config.lock. This package does not know that lock exists. Two
//     engines both attempting to hold it would be worse than either alone.
//   - It never journals, reloads, restarts, or rolls back. Those live in
//     commit_server_config and the worker; none is reachable from here.
//   - It never becomes a second commit path. There is no `Commit` function, no
//     candidate file, and no digest that a caller could journal: the digest function
//     exists to compare a value, not to mint one for a ledger.
//
// So a shadow comparison is a pure function of bytes in and bytes out. That property
// is what lets it run against a production document in a test job while the write
// path stays entirely on the Shell side.
//
// THE ONE THING IT CANNOT DO
//
// It cannot compare the two engines' SIDE EFFECTS, because the Go side has none. The
// Shell path's rollback, reload health check and journal phases are the parts of the
// contract that are not migrated yet, which is why this stage is read-only: the
// comparison covers validation, generation, preview and digest, and it establishes
// that the two engines agree about the CONTENT of a candidate before any question
// about committing one is asked.

import (
	"fmt"
)

// Outcome is one side's answer to a shadow comparison.
//
// The zero value is deliberately unusable, so an outcome that was never populated
// cannot be mistaken for a success: a comparison must state which of the four shapes
// it observed.
type Outcome struct {
	// Kind is what happened.
	Kind OutcomeKind
	// Bytes is the candidate or preview when Kind is OutcomeProduced.
	Bytes []byte
	// Code names the refusal when Kind is OutcomeRefused. It is a validation code,
	// never a message, so two engines' wording cannot make a comparison flap.
	Code ErrorCode
	// Detail explains the refusal for a human reader. It is NOT compared, because the
	// Shell emits Chinese sentences and this package emits English ones; comparing
	// prose would report a difference on every refusal.
	Detail string
}

// OutcomeKind is the closed set of answers an engine can give.
type OutcomeKind uint8

const (
	// OutcomeUnset is the zero value and is never produced by a run.
	OutcomeUnset OutcomeKind = iota
	// OutcomeProduced means the engine produced bytes.
	OutcomeProduced
	// OutcomeRefused means the engine refused, with a code.
	OutcomeRefused
	// OutcomeFailed means the engine could not complete: a malformed document, an
	// unparsable input, or a runtime error. It is distinct from a refusal, which is a
	// decision about a well-formed input.
	OutcomeFailed
)

func (k OutcomeKind) String() string {
	switch k {
	case OutcomeProduced:
		return "produced"
	case OutcomeRefused:
		return "refused"
	case OutcomeFailed:
		return "failed"
	default:
		return "unset"
	}
}

// Scenario names one operation to compare.
type Scenario string

const (
	// ScenarioValidate compares the consistency audit.
	ScenarioValidate Scenario = "validate"
	// ScenarioAdd compares an add candidate.
	ScenarioAdd Scenario = "add"
	// ScenarioDelete compares a delete candidate.
	ScenarioDelete Scenario = "delete"
	// ScenarioPreview compares the Mihomo client export.
	ScenarioPreview Scenario = "preview"
	// ScenarioDigest compares the credential digest.
	ScenarioDigest Scenario = "digest"
)

// Divergence is one disagreement between the engines.
type Divergence struct {
	Scenario Scenario
	// Subject identifies what was being compared: a client name, or a document.
	Subject string
	// Shell and Go are the two answers.
	Shell Outcome
	Go    Outcome
	// Note records a known, accepted difference, so it is reported rather than hidden.
	// A divergence with a Note is still a divergence: the caller decides whether to
	// tolerate it, and the report below never pretends the two agreed.
	Note string
}

func (d Divergence) String() string {
	s := fmt.Sprintf("%s/%s: shell=%s", d.Scenario, d.Subject, d.Shell.Kind)
	if d.Shell.Kind == OutcomeRefused {
		s += "(" + string(d.Shell.Code) + ")"
	}
	s += fmt.Sprintf(", go=%s", d.Go.Kind)
	if d.Go.Kind == OutcomeRefused {
		s += "(" + string(d.Go.Code) + ")"
	}
	if d.Note != "" {
		s += " [" + d.Note + "]"
	}
	return s
}

// ShadowReport is the result of a shadow run.
//
// Compared counts the scenarios where both engines answered the SAME WAY — including
// the case where both produced byte-identical output and the case where both refused
// with the same code. Agreed is therefore "compared and identical", and a run that
// compared nothing reports zero rather than passing vacuously.
type ShadowReport struct {
	Compared    int
	Divergences []Divergence
	// Skipped records scenarios that could not be compared and why. A skip is not a
	// pass: a report whose every scenario was skipped proves nothing, and Ok() says so.
	Skipped []string
}

// Ok reports whether the run compared at least one scenario and found no divergence.
func (r ShadowReport) Ok() bool { return r.Compared > 0 && len(r.Divergences) == 0 }

// Summary renders the report as one line plus one line per divergence, so a CI log
// shows the outcome without the caller having to parse a structure.
func (r ShadowReport) Summary() string {
	s := fmt.Sprintf("shadow: compared=%d divergences=%d skipped=%d",
		r.Compared, len(r.Divergences), len(r.Skipped))
	for _, d := range r.Divergences {
		s += "\n  " + d.String()
	}
	for _, k := range r.Skipped {
		s += "\n  skipped: " + k
	}
	return s
}

// CompareOutcomes decides whether two outcomes agree.
//
// Produced bytes must be IDENTICAL. This is the whole point of the stage: the Shell
// path's candidate is a byte sequence that gets committed, so "same JSON value" is not
// agreement. A refusal agrees only when the CODE agrees, because the codes are the
// vocabulary the worker classifies on; the prose is not compared (see Outcome.Detail).
func CompareOutcomes(shell, goSide Outcome) (bool, string) {
	if shell.Kind == OutcomeUnset || goSide.Kind == OutcomeUnset {
		return false, "an outcome was never populated, so nothing was compared"
	}
	if shell.Kind != goSide.Kind {
		return false, fmt.Sprintf("different shapes: shell %s, go %s", shell.Kind, goSide.Kind)
	}
	switch shell.Kind {
	case OutcomeProduced:
		if len(shell.Bytes) != len(goSide.Bytes) {
			return false, fmt.Sprintf("byte length differs: shell %d, go %d",
				len(shell.Bytes), len(goSide.Bytes))
		}
		for i := range shell.Bytes {
			if shell.Bytes[i] != goSide.Bytes[i] {
				return false, fmt.Sprintf("byte %d differs: shell %q, go %q",
					i, shell.Bytes[i], goSide.Bytes[i])
			}
		}
		return true, ""
	case OutcomeRefused, OutcomeFailed:
		if shell.Code != goSide.Code {
			return false, fmt.Sprintf("code differs: shell %s, go %s", shell.Code, goSide.Code)
		}
		return true, ""
	default:
		return false, "unreachable outcome kind"
	}
}

// shadowAdd renders a Go add outcome, mapping every refusal to a code so the caller
// can compare it against the Shell's.
func shadowAdd(doc *Value, name string, cred Credentials) Outcome {
	if code, ok := AddableClientName(name); !ok {
		return Outcome{Kind: OutcomeRefused, Code: code}
	}
	if ok, problems, err := Consistent(doc); err != nil {
		return Outcome{Kind: OutcomeFailed, Code: CodeParseFailed, Detail: err.Error()}
	} else if !ok {
		return Outcome{Kind: OutcomeRefused, Code: problems[0].Code,
			Detail: summarize(problems)}
	}
	if NameExists(doc, name) {
		return Outcome{Kind: OutcomeRefused, Code: CodeNameExists}
	}
	out, err := GenerateAddCandidate(doc, name, FixedCredentials{cred})
	if err != nil {
		// A generation failure after the gates above can only be a shape problem in
		// the document, which the audit should already have reported. Classify it as a
		// failure rather than inventing a code.
		return Outcome{Kind: OutcomeFailed, Code: CodeParseFailed, Detail: err.Error()}
	}
	return Outcome{Kind: OutcomeProduced, Bytes: out}
}

// shadowDelete renders a Go delete outcome.
func shadowDelete(doc *Value, name string) Outcome {
	if code, ok := DeletableClientName(name); !ok {
		return Outcome{Kind: OutcomeRefused, Code: code}
	}
	if ok, problems, err := Consistent(doc); err != nil {
		return Outcome{Kind: OutcomeFailed, Code: CodeParseFailed, Detail: err.Error()}
	} else if !ok {
		return Outcome{Kind: OutcomeRefused, Code: problems[0].Code, Detail: summarize(problems)}
	}
	if !NameExists(doc, name) {
		return Outcome{Kind: OutcomeRefused, Code: CodeNameNotFound}
	}
	out, err := GenerateDeleteCandidate(doc, name)
	if err != nil {
		return Outcome{Kind: OutcomeFailed, Code: CodeParseFailed, Detail: err.Error()}
	}
	return Outcome{Kind: OutcomeProduced, Bytes: out}
}

// shadowValidate renders a Go validation outcome.
func shadowValidate(doc *Value) Outcome {
	if doc == nil {
		return Outcome{Kind: OutcomeFailed, Code: CodeParseFailed, Detail: "nil document"}
	}
	problems, err := CandidateProblems(doc)
	if err != nil {
		return Outcome{Kind: OutcomeFailed, Code: CodeParseFailed, Detail: err.Error()}
	}
	if len(problems) == 0 {
		// No payload. The Shell's audit prints NOTHING when it passes, so inventing a
		// marker here would make the byte comparison fail on a case where both engines
		// actually agree. The verdict for this scenario is the Kind, and the nil Bytes
		// is the honest representation of "and nothing else".
		return Outcome{Kind: OutcomeProduced}
	}
	return Outcome{Kind: OutcomeRefused, Code: problems[0].Code, Detail: summarize(problems)}
}

// shadowDigest renders a Go digest outcome.
func shadowDigest(cred Credentials) Outcome {
	d, err := CredentialDigest(cred.UUID, cred.Password)
	if err != nil {
		return Outcome{Kind: OutcomeFailed, Code: CodeParseFailed, Detail: err.Error()}
	}
	// CredentialDigest returns the bare hex, which is what the digest CONTRACT is
	// (SHA256(uuid + "\n" + password), lowercase hex). The Shell's cm_cred_digest ends
	// with printf '%s\n', so its stdout carries a trailing newline. The newline is
	// transport, not digest, so the comparison trims it rather than this function
	// adding a byte the contract does not define.
	return Outcome{Kind: OutcomeProduced, Bytes: []byte(d)}
}

// FixedCredentials is a CredentialSource returning one fixed pair.
//
// It exists for replay: a shadow run compares two engines on the SAME credential, so
// the pair has to be supplied rather than generated. A production add must NOT use
// this — a fixed pair would make every client share a credential — and the name says
// so at every call site.
type FixedCredentials struct{ Pair Credentials }

// Credentials returns the fixed pair.
func (f FixedCredentials) Credentials() (Credentials, error) { return f.Pair, nil }
