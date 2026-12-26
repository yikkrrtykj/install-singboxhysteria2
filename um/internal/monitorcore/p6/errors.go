package p6

import "errors"

// Code is one closed P6 error code. The vocabulary is the oracle's
// (monitor-v2/web/server.py :: P6_ERROR_HTTP); the values below are the only
// codes this package itself produces. Everything else is the privileged
// helper's business and must pass through unchanged.
type Code string

const (
	// CodeArtifact is p6_artifact.ArtifactError's wire code.
	CodeArtifact Code = "E_P6_ARTIFACT"
	// CodeBundle is p6_bundle.BundleError's wire code.
	CodeBundle Code = "E_P6_BUNDLE"
	// CodeWindowsUnavailable is p6_distribution.DistributionError's wire code.
	CodeWindowsUnavailable Code = "E_P6_WINDOWS_UNAVAILABLE"
	// CodeQualityUnavailable is quality_distribution.QualityUnavailable's
	// wire code.
	CodeQualityUnavailable Code = "E_QUALITY_UNAVAILABLE"
	// CodeUnavailable is the deny answer for a malformed helper envelope.
	CodeUnavailable Code = "E_P6_UNAVAILABLE"
	// CodeSchema is the request-shape refusal. This package uses it only when
	// validating a caller-supplied name/device or attachment parameters.
	CodeSchema Code = "E_P6_SCHEMA"
)

// Error is the only error type this package returns. It carries a closed code
// and deliberately no detail: the oracle never echoes a path, a secret or an
// exception message from these surfaces.
type Error struct {
	Code Code
}

// Error renders the bare code, like the oracle's exception string.
func (e *Error) Error() string { return string(e.Code) }

// Is reports whether err is a *Error with the given code.
func Is(err error, code Code) bool {
	var target *Error
	return errors.As(err, &target) && target.Code == code
}

// CodeOf extracts the closed code from an error, if it is a package error.
func CodeOf(err error) (Code, bool) {
	var target *Error
	if errors.As(err, &target) {
		return target.Code, true
	}
	return "", false
}

func newError(code Code) error { return &Error{Code: code} }

func errArtifact() error { return newError(CodeArtifact) }
func errBundle() error   { return newError(CodeBundle) }
func errWindows() error  { return newError(CodeWindowsUnavailable) }
func errQuality() error  { return newError(CodeQualityUnavailable) }

// Internal sentinels. Validators map these to the closed code above; they exist
// so a test can tell "refused for the expected reason" from "refused for some
// other reason" without inspecting oracle text.
var (
	errDuplicateJSONKey = errors.New("p6: duplicate JSON object key")
	errTrailingJSON     = errors.New("p6: trailing data after JSON value")
	errJSONType         = errors.New("p6: unexpected JSON type")
	errJSONNumber       = errors.New("p6: unrepresentable JSON number")
	errPlatform         = errors.New("p6: platform does not enforce POSIX authority")
	errInsecure         = errors.New("p6: insecure file or directory")
	errTooLarge         = errors.New("p6: bounded read exceeded")
	errSizeMismatch     = errors.New("p6: size or digest mismatch")
)

// HTTPStatus maps a code through the oracle table (server.py :: P6_ERROR_HTTP).
// The boolean is false for a code outside the closed P6 table; the handler must
// then answer the default refusal, never guess.
func HTTPStatus(code Code) (int, bool) {
	status, ok := p6ErrorHTTP[code]
	return status, ok
}

// p6ErrorHTTP is the oracle table for the codes a P6 surface may answer with.
// It is a copy of the authoritative values (not a second opinion): the review
// check is that each entry still matches server.py.
var p6ErrorHTTP = map[Code]int{
	"E_P6_SCHEMA":               400,
	"E_P6_NOT_ENROLLED":         404,
	"E_P6_REVOKED":              409,
	"E_P6_BINDING":              409,
	"E_P6_BINDING_CHANGED":      409,
	"E_P6_DEVICE_EXISTS":        409,
	"E_P6_IDEMPOTENCY_CONFLICT": 409,
	"E_P6_KEY_CHANGED":          409,
	"E_P6_REGISTRY_CHANGED":     409,
	"E_P6_LIVE_UNCONFIRMED":     503,
	"E_P6_CONFIRM_PENDING":      503,
	"E_P6_CAPACITY":             507,
	"E_P6_BUSY":                 423,
	"E_P6_AUTHORITY":            503,
	"E_P6_STATE":                503,
	"E_P6_REGISTRY":             503,
	"E_P6_ARTIFACT":             503,
	"E_P6_UNAVAILABLE":          503,
	"E_AUDIT_UNAVAILABLE":       503,
	"E_P6_BUNDLE":               502,
	"E_P6_WINDOWS_UNAVAILABLE":  503,
	"E_QUALITY_UNAVAILABLE":     503,
}
