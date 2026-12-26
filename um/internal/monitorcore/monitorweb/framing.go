package monitorweb

// The framing gate.
//
// This is the check the package doc calls "before every other gate", and it is the
// only one with a side effect on the connection: a request whose declared body cannot
// be trusted closes the connection rather than answering and moving on. That is not
// defensiveness for its own sake -- if the server cannot tell where the body ends, the
// next bytes on that connection are interpreted as a request line, and the client's
// next request is parsed from the wrong offset.
//
// TWO gates live here, and they answer in DIFFERENT vocabularies:
//
//	the browser gate (FramingErrorFor)   -> 400/413 with a sentence message
//	the ingest gate  (IngestFramingError) -> 400/413 with a closed token
//
// The split is the oracle's, and it is preserved rather than tidied. The browser
// surface answers in sentences throughout; the probe wire publishes a closed token
// vocabulary. Unifying them would change what an existing caller parses, and a wire
// response is not a place to improve consistency.
//
// The browser gate's rules, transcribed exactly:
//
//	Transfer-Encoding non-empty          -> 400 "Transfer-Encoding is not supported"
//	Content-Length absent                -> allowed (a bodyless POST is legal)
//	Content-Length not an integer        -> 400 "malformed Content-Length"
//	Content-Length negative              -> 400 "malformed Content-Length"
//	Content-Length > MaxBodyBytes        -> 413 "request body too large"
//
// The ingest gate's rules, transcribed exactly:
//
//	request_version != HTTP/1.1          -> 400 invalid_framing
//	Content-Length absent                -> 400 invalid_framing
//	Content-Length not an integer        -> 400 invalid_framing
//	Content-Length <= 0 OR > 16 KiB      -> 413 payload_too_large
//	Content-Type != application/json     -> 400 unsupported_media_type
//
// The `<= 0` case answering 413 rather than 400 is the oracle's, and it is worth
// stating because it looks like a bug: the route treats "no usable body" as a size
// problem, so an empty sample and an oversized one share an answer. Changing it to
// 400 would be a wire change dressed as a correctness fix.

import (
	"errors"
	"strconv"
	"strings"
)

// FramingError is a refusal from either framing gate. It carries the status and the
// answer text, and nothing else: no header value, no length, no exception text.
type FramingError struct {
	Status int
	// Message is what goes in the response's `error` field. It is a CONSTANT at
	// every call site -- a sentence for the browser gate, a token for the ingest
	// gate -- which is what makes it impossible to echo request content.
	Message string
	// CloseConnection says the body length was not trusted, so the connection
	// must not be reused.
	CloseConnection bool
}

func (f FramingError) Error() string { return f.Message }

// Header is a request header lookup that distinguishes ABSENT from EMPTY.
//
// The distinction is not pedantic and it is not expressible with a plain string
// return: the oracle reads headers with `.get(name)`, which answers `None` when the
// header is absent and `""` when it was sent empty. Both collapse to "" in Go's own
// accessors, and collapsing them here would turn a request that sent
// `Content-Length:` (empty, which `int("")` refuses) into a request that sent no
// header at all (which is allowed). The two requests have different framing
// contracts, so the lookup has to be able to tell them apart.
type Header func(name string) (value string, present bool)

// FramingErrorFor validates the declared body framing of a request: the browser gate.
//
// header is the caller's own lookup rather than a map, so the gate reads the same
// view of the request the rest of the pipeline does.
func FramingErrorFor(method string, header Header) *FramingError {
	if method != "POST" {
		// GET carries no body by contract. A GET with a Content-Length is not
		// refused here because the dashboard's own routes never read one; the
		// body is neither read nor trusted.
		return nil
	}
	if value, present := header("Transfer-Encoding"); present || value != "" {
		// Chunked framing is unsupported, and pretending otherwise would mean
		// reading a body whose length is decided mid-stream by the client.
		//
		// A present-but-empty Transfer-Encoding is ALSO refused, which is
		// deliberately stricter than the oracle: Python's
		// `if headers.get("Transfer-Encoding")` is falsy for `""`, so the oracle
		// admits it. An empty framing declaration is a malformed declaration, and
		// refusing it can only ever reject a request no conforming client sends.
		// See TestEmptyTransferEncodingIsRefused for the recorded divergence.
		return &FramingError{Status: 400, Message: MessageChunkedUnsupported,
			CloseConnection: true}
	}
	raw, present := header("Content-Length")
	if !present {
		// Absent is allowed: a POST with no declared body is a request with an
		// empty body, which several of this surface's routes accept.
		return nil
	}
	length, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil {
		// Includes "" (sent empty), "+" alone, "5x", "0x10" and any value that
		// overflows int64. All of them are the same refusal: the declared length
		// is not a length. This is why the presence flag above matters -- an empty
		// header reaches this branch and a missing header never does.
		return &FramingError{Status: 400, Message: MessageMalformedLength,
			CloseConnection: true}
	}
	if length < 0 {
		return &FramingError{Status: 400, Message: MessageMalformedLength,
			CloseConnection: true}
	}
	if length > MaxBodyBytes {
		// 413 rather than 400: the length IS a length, it is just larger than
		// this surface accepts. The distinction is what lets a client tell "fix
		// your framing" from "send less".
		return &FramingError{Status: 413, Message: MessageBodyTooLarge,
			CloseConnection: true}
	}
	return nil
}

// IngestFramingError applies the machine-ingest route's own contract: the ingest gate.
//
// The order of the checks is the oracle's and it matters: version, then an EXPLICIT
// length, then the length bound, then the content type. A request that is not
// HTTP/1.1 is refused before its headers are believed, because the five wire headers
// this plane authenticates on are an HTTP/1.1 contract.
func IngestFramingError(requestVersion string, header Header) *FramingError {
	if requestVersion != "HTTP/1.1" {
		return &FramingError{Status: 400, Message: ErrBadFraming, CloseConnection: true}
	}
	raw, present := header("Content-Length")
	if !present {
		// Unlike the browser gate, ingest REQUIRES an explicit length: the probe
		// wire has no chunked form, so a sample with no declared length is not a
		// sample this plane can authenticate.
		return &FramingError{Status: 400, Message: ErrBadFraming, CloseConnection: true}
	}
	length, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil {
		return &FramingError{Status: 400, Message: ErrBadFraming, CloseConnection: true}
	}
	if length <= 0 || length > IngestMaxBody {
		// 413 for BOTH ends, which is the oracle's shape: the route treats "no
		// usable body" as a size problem, so an empty sample and an oversized one
		// share an answer. Answering 400 for zero would be a wire change dressed
		// as a correctness fix.
		return &FramingError{Status: 413, Message: ErrPayloadTooLarge,
			CloseConnection: true}
	}
	contentType, contentTypePresent := header("Content-Type")
	if !contentTypePresent ||
		strings.ToLower(strings.TrimSpace(contentType)) != "application/json" {
		// No parameters are accepted: "application/json; charset=utf-8" is not
		// the published contract, and a substring match would admit it. A missing
		// header is refused here rather than treated as an empty one, because the
		// plane's contract is the string, not the absence of a contradiction.
		return &FramingError{Status: 400, Message: ErrUnsupportedMedia,
			CloseConnection: true}
	}
	return nil
}

// ErrNoBodyLength is returned by a body reader when the caller asks for a body that
// the framing gate did not authorise.
var ErrNoBodyLength = errors.New("monitorweb: body length was not authorised")
