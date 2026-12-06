package journal

// Failure is a sanitised terminal failure: it carries ONE code from the closed
// vocabulary and nothing else. No path, no cursor, no journal content, no
// exception text -- the code is the whole message on purpose, because the reader
// writes it to stderr where journald would store it.
type Failure struct {
	Code string
}

// Error returns the bare code.
func (f *Failure) Error() string { return f.Code }

// Sentinel failures for the reader's fixed outcomes. They are values rather than
// freshly allocated errors so callers can compare with errors.Is.
var (
	errWriterFailed      = &Failure{Code: CodeWriterFailed}
	errSourceUnavailable = &Failure{Code: CodeSourceUnavailable}
	errCursorInvalid     = &Failure{Code: CodeCursorInvalid}
	errStateCorruption   = &Failure{Code: CodeStateCorruption}
	errResetRefused      = &Failure{Code: CodeResetRefused}
	errUnitInvalid       = &Failure{Code: CodeUnitInvalid}
	errTimeUnusable      = &Failure{Code: CodeTimeUnusable}
)

// CrashInjected simulates power loss at a named durability boundary. It is a
// TEST-ONLY signal: production leaves the fault set empty, so nothing ever
// constructs one. It deliberately is NOT a *Failure -- the point of the injection
// is that the process dies at that boundary, not that it reports a code, and the
// caller's sanitisation maps an unrecognised error to a writer failure, which is
// what a real death there would have looked like.
type CrashInjected struct {
	Point string
}

// Error names the boundary for a failing test.
func (c *CrashInjected) Error() string { return "crash injected at " + c.Point }

// FailureCode returns the sanitised code of a failure, or "" when the error is
// not a journal failure. Anything unrecognised is deliberately reported as a
// writer failure: an unexpected error class must not leak its text.
func FailureCode(err error) string {
	if err == nil {
		return ""
	}
	if failure, ok := err.(*Failure); ok {
		return failure.Code
	}
	return CodeWriterFailed
}
