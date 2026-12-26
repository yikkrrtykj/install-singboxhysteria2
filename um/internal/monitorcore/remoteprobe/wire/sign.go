package wire

// The frozen P6 signature (monitor-v2/remote_probe/payload.py and
// web/remote_ingest.py):
//
//	p6-v1\nPOST\n/api/v1/remote-probes/ingest\n<probe_id>\n<sent_epoch>\n<run>\n<seq>\n<sha256(raw_body)>
//
// signed with HMAC-SHA256(per_probe_secret, signature_input), lowercase hex.
// sent_epoch and seq are canonical base-10 integer text, so no signed field can
// contain a newline and no ambiguous spacing exists.

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
)

// Header names of the five frozen machine headers (§6).
const (
	HeaderProbeID   = "X-Remote-Probe-Id"
	HeaderSentEpoch = "X-Remote-Probe-Sent-Epoch"
	HeaderRun       = "X-Remote-Probe-Run"
	HeaderSeq       = "X-Remote-Probe-Seq"
	HeaderSignature = "X-Remote-Probe-Signature"
)

// Headers lists the five exact wire headers in their frozen order.
var Headers = []string{HeaderProbeID, HeaderSentEpoch, HeaderRun, HeaderSeq, HeaderSignature}

// ErrInvalidSignatureInput reports a grammar violation while building the
// signing string (the oracle raises ValueError here).
var ErrInvalidSignatureInput = errors.New("wire: invalid signature input")

// SignatureInput builds the exact frozen signing string. Every field is
// grammar-gated so the string cannot be reinterpreted.
func SignatureInput(probeID string, sentEpoch int64, run string, seq int64, rawBody []byte) ([]byte, error) {
	if !ValidProbeID(probeID) {
		return nil, ErrInvalidSignatureInput
	}
	if !ValidRun(run) {
		return nil, ErrInvalidSignatureInput
	}
	if !ValidSeq(seq) {
		return nil, ErrInvalidSignatureInput
	}
	if sentEpoch < 0 {
		return nil, ErrInvalidSignatureInput
	}
	digest := sha256.Sum256(rawBody)
	return []byte(fmt.Sprintf("%s\n%s\n%s\n%s\n%d\n%s\n%d\n%s",
		Protocol, IngestMethod, IngestPath, probeID, sentEpoch, run, seq,
		hex.EncodeToString(digest[:]))), nil
}

// Sign returns HMAC-SHA256 over the frozen input as lowercase hex.
func Sign(secret []byte, probeID string, sentEpoch int64, run string, seq int64, rawBody []byte) (string, error) {
	if len(secret) == 0 {
		return "", ErrInvalidSignatureInput
	}
	message, err := SignatureInput(probeID, sentEpoch, run, seq, rawBody)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(message)
	return hex.EncodeToString(mac.Sum(nil)), nil
}

// VerifySignature is constant-time verification. It never raises: any
// malformed input is a closed false.
func VerifySignature(secret []byte, probeID string, sentEpoch int64, run string, seq int64, rawBody []byte, claimed string) bool {
	if len(secret) == 0 {
		return false
	}
	expected, err := Sign(secret, probeID, sentEpoch, run, seq, rawBody)
	if err != nil {
		return false
	}
	if len(expected) != len(claimed) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(expected), []byte(claimed)) == 1
}

// HeadersFor builds the five frozen machine headers plus Content-Type, the way
// payload.headers() does for the agent half of the contract.
func HeadersFor(probeID string, sentEpoch int64, run string, seq int64, signature string) map[string]string {
	return map[string]string{
		HeaderProbeID:   probeID,
		HeaderSentEpoch: strconv.FormatInt(sentEpoch, 10),
		HeaderRun:       run,
		HeaderSeq:       strconv.FormatInt(seq, 10),
		HeaderSignature: signature,
		"Content-Type":  "application/json",
	}
}

// canonicalIntRE mirrors remote_ingest._INT_RE: digits only, 1..19 characters.
func canonicalIntText(text string) bool {
	if len(text) < 1 || len(text) > 19 {
		return false
	}
	for index := 0; index < len(text); index++ {
		if text[index] < '0' || text[index] > '9' {
			return false
		}
	}
	return true
}

// ParseCanonicalInt parses canonical base-10 header text: digits only, no sign,
// no leading zeros (str(int(text)) == text), within [minimum, maximum].
func ParseCanonicalInt(text string, minimum, maximum int64) (int64, bool) {
	if !canonicalIntText(text) {
		return 0, false
	}
	value, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		return 0, false
	}
	if strconv.FormatInt(value, 10) != text {
		return 0, false
	}
	if value < minimum || value > maximum {
		return 0, false
	}
	return value, true
}
