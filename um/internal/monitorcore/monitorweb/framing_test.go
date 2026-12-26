package monitorweb

// The framing gates' tests.
//
// Framing is the one gate whose refusal has a side effect on the CONNECTION, so the
// assertions are about three things at once: the status, the answer TEXT, and whether
// the connection may be reused. Getting the first two right and the third wrong leaves
// a server that answers correctly and then reads the next request from the wrong byte
// offset -- which no end-to-end test notices, because the client simply retries.
//
// The two gates answer in different vocabularies, so they are asserted separately. A
// test that accepted either vocabulary would pass on a pipeline that wired the wrong
// gate to the wrong route.

import (
	"strconv"
	"strings"
	"testing"
)

// headers builds a lookup over a literal map, so a test reads like the request it
// describes. Header names are matched case-sensitively here on purpose: the test is
// asserting the gate's logic, not the transport's canonicalisation.
func headers(pairs ...string) Header {
	values := map[string]string{}
	for index := 0; index+1 < len(pairs); index += 2 {
		values[pairs[index]] = pairs[index+1]
	}
	return func(name string) (string, bool) {
		value, present := values[name]
		return value, present
	}
}

// noHeaders is a lookup that answers "absent" to everything.
func noHeaders(string) (string, bool) { return "", false }

// -- the browser gate ---------------------------------------------------------------

// TestAbsentContentLengthIsAllowed pins the one case that is NOT a refusal. A POST
// with no declared body is a POST with an empty body; several routes on this surface
// accept exactly that, and refusing it would make them unreachable.
func TestAbsentContentLengthIsAllowed(t *testing.T) {
	if refusal := FramingErrorFor("POST", noHeaders); refusal != nil {
		t.Fatalf("no Content-Length refused: %+v", refusal)
	}
}

// TestChunkedFramingIsRefused pins that Transfer-Encoding is a refusal even when a
// Content-Length is also present. A request that declares both has an ambiguous body
// length, and picking either one is a smuggling primitive.
func TestChunkedFramingIsRefused(t *testing.T) {
	for _, table := range [][]string{
		{"Transfer-Encoding", "chunked"},
		{"Transfer-Encoding", "chunked", "Content-Length", "5"},
		{"Transfer-Encoding", "identity", "Content-Length", "5"},
	} {
		refusal := FramingErrorFor("POST", headers(table...))
		if refusal == nil {
			t.Fatalf("%v was accepted", table)
		}
		if refusal.Status != 400 || refusal.Message != MessageChunkedUnsupported {
			t.Fatalf("%v -> %d %q", table, refusal.Status, refusal.Message)
		}
		if !refusal.CloseConnection {
			t.Fatalf("%v did not close the connection", table)
		}
	}
}

// TestEmptyTransferEncodingIsRefused records a DELIBERATE divergence from the oracle,
// in the fail-closed direction.
//
// Python's `if headers.get("Transfer-Encoding"):` is falsy for `""`, so a request that
// sent the header empty is admitted by the oracle and framed as if it had not been
// sent. An empty framing declaration is a malformed declaration: the client announced
// a framing and supplied no value. Refusing it can only reject a request no conforming
// client sends, so the divergence is safe and the stricter reading is the correct one.
func TestEmptyTransferEncodingIsRefused(t *testing.T) {
	refusal := FramingErrorFor("POST", headers("Transfer-Encoding", ""))
	if refusal == nil {
		t.Fatal("an empty Transfer-Encoding was treated as an absent one")
	}
	if refusal.Status != 400 || refusal.Message != MessageChunkedUnsupported {
		t.Fatalf("-> %d %q", refusal.Status, refusal.Message)
	}
	if !refusal.CloseConnection {
		t.Fatal("did not close the connection")
	}
}

// TestMalformedContentLengthIsRefused pins every shape that is not a length. They are
// one refusal because none of them lets the server find the body's end.
func TestMalformedContentLengthIsRefused(t *testing.T) {
	for _, raw := range []string{
		"", // sent but empty -- distinct from absent, see below
		"abc", "5x", "0x10", "5.0", "5 5", " ", "+", "１",
		"99999999999999999999999999", // overflows int64
	} {
		refusal := FramingErrorFor("POST", headers("Content-Length", raw))
		if refusal == nil {
			t.Fatalf("Content-Length %q was accepted", raw)
		}
		if refusal.Status != 400 || refusal.Message != MessageMalformedLength {
			t.Fatalf("%q -> %d %q", raw, refusal.Status, refusal.Message)
		}
		if !refusal.CloseConnection {
			t.Fatalf("%q did not close the connection", raw)
		}
	}
}

// TestEmptyContentLengthIsNotAbsentContentLength pins the distinction the Header type
// exists for.
//
// `Content-Length:` with an empty value is a request whose length is not a number, and
// Python's `int("")` raises -- so the oracle answers 400. A lookup that returned only
// strings would collapse that into "no header", which is ALLOWED, and the request would
// be served as bodyless while the client may still be sending bytes.
func TestEmptyContentLengthIsNotAbsentContentLength(t *testing.T) {
	if refusal := FramingErrorFor("POST", noHeaders); refusal != nil {
		t.Fatalf("absent Content-Length refused: %+v", refusal)
	}
	refusal := FramingErrorFor("POST", headers("Content-Length", ""))
	if refusal == nil {
		t.Fatal("an empty Content-Length was treated as an absent one")
	}
	if refusal.Status != 400 || refusal.Message != MessageMalformedLength {
		t.Fatalf("empty Content-Length -> %d %q", refusal.Status, refusal.Message)
	}
}

// TestSignedContentLengthMatchesTheOracle pins the two signed spellings that are
// ACCEPTED, which is the non-obvious half.
//
// The oracle parses with Python's `int()`, so `"+5"` becomes 5 and `"-0"` becomes 0 and
// both pass the `length < 0` test. A "stricter" parser that refused a leading plus
// would refuse a request the deployment's own reviewed monitor serves -- and the
// divergence would show up only when a client that signs its lengths broke.
//
// `"-0"` is the interesting one: it is negative by SPELLING and zero by VALUE, and the
// oracle admits it because it tests the value.
func TestSignedContentLengthMatchesTheOracle(t *testing.T) {
	for _, raw := range []string{"+5", "+0", "-0", " 5", "5 ", "\t5\n"} {
		if refusal := FramingErrorFor("POST",
			headers("Content-Length", raw)); refusal != nil {
			t.Fatalf("Content-Length %q was refused: %+v", raw, refusal)
		}
	}
}

// TestPythonOnlyNumericSpellingsAreRefused records a second DELIBERATE divergence, in
// the fail-closed direction.
//
// Python's `int()` accepts underscore digit separators ("1_0" is 10) and Unicode
// decimal digits ("１" and "٥" are 1 and 5). Go's strconv does not. Both spellings are
// invalid on the HTTP wire -- RFC 9110 defines Content-Length as 1*DIGIT, i.e. ASCII
// 0-9 -- so the oracle's leniency is the defect and the refusal is the correct
// behaviour. The divergence is recorded rather than silently matched because it is
// observable: the Python monitor would serve a request this one refuses with a 400.
func TestPythonOnlyNumericSpellingsAreRefused(t *testing.T) {
	for _, raw := range []string{"1_0", "１", "٥", "1_000"} {
		refusal := FramingErrorFor("POST", headers("Content-Length", raw))
		if refusal == nil {
			t.Fatalf("Content-Length %q was accepted; RFC 9110 allows ASCII digits only", raw)
		}
		if refusal.Message != MessageMalformedLength {
			t.Fatalf("%q -> %q", raw, refusal.Message)
		}
	}
}

// TestNegativeContentLengthIsRefused pins the sign check. "-1" IS an integer, which is
// why an explicit non-negative test is needed on top of the parse -- and why the test
// says "-1" rather than "-0": the latter is negative by spelling and zero by value, and
// the oracle admits it (see TestSignedContentLengthMatchesTheOracle).
func TestNegativeContentLengthIsRefused(t *testing.T) {
	for _, raw := range []string{"-1", "-100", "-999999999999"} {
		refusal := FramingErrorFor("POST", headers("Content-Length", raw))
		if refusal == nil {
			t.Fatalf("Content-Length %q was accepted", raw)
		}
		if refusal.Message != MessageMalformedLength {
			t.Fatalf("%q -> %q", raw, refusal.Message)
		}
	}
}

// TestOversizedBodyIsPayloadTooLarge pins the distinction between "your framing is
// broken" (400) and "send less" (413). A client that gets 400 for an oversized body
// will go looking for a framing bug that does not exist.
func TestOversizedBodyIsPayloadTooLarge(t *testing.T) {
	atLimit := strconv.Itoa(MaxBodyBytes)
	if refusal := FramingErrorFor("POST",
		headers("Content-Length", atLimit)); refusal != nil {
		t.Fatalf("the limit itself was refused: %+v", refusal)
	}
	overLimit := strconv.FormatInt(MaxBodyBytes+1, 10)
	refusal := FramingErrorFor("POST", headers("Content-Length", overLimit))
	if refusal == nil {
		t.Fatal("an oversized body was accepted")
	}
	if refusal.Status != 413 || refusal.Message != MessageBodyTooLarge {
		t.Fatalf("%s -> %d %q", overLimit, refusal.Status, refusal.Message)
	}
	if !refusal.CloseConnection {
		t.Fatal("an oversized body did not close the connection")
	}
}

// TestBodyAtTheLimitIsAccepted pins the boundary from the accepting side. An off-by-one
// that refused the limit would reject a body the contract allows, which is the failure
// that shows up as "the probe occasionally drops the largest sample".
func TestBodyAtTheLimitIsAccepted(t *testing.T) {
	for _, length := range []int{0, 1, 1024, MaxBodyBytes} {
		if refusal := FramingErrorFor("POST",
			headers("Content-Length", strconv.Itoa(length))); refusal != nil {
			t.Fatalf("Content-Length %d refused: %+v", length, refusal)
		}
	}
}

// TestGetIsNeverFramingRefused pins that the browser gate is POST-only. A GET with a
// body is not something this surface reads, and refusing it here would put a body check
// in front of every static asset request.
func TestGetIsNeverFramingRefused(t *testing.T) {
	awkward := headers("Transfer-Encoding", "chunked", "Content-Length", "abc")
	if refusal := FramingErrorFor("GET", awkward); refusal != nil {
		t.Fatalf("a GET was framing-refused: %+v", refusal)
	}
}

// TestBrowserGateAnswersInSentences pins the vocabulary itself. It is the assertion
// that catches a pipeline wiring the ingest gate to a browser route: the tokens and the
// sentences are disjoint, so a caller can tell which gate refused it.
func TestBrowserGateAnswersInSentences(t *testing.T) {
	cases := map[string]string{
		MessageChunkedUnsupported: "Transfer-Encoding is not supported",
		MessageMalformedLength:    "malformed Content-Length",
		MessageBodyTooLarge:       "request body too large",
	}
	for got, want := range cases {
		if got != want {
			t.Fatalf("message %q, want %q", got, want)
		}
		// The browser vocabulary must not overlap the ingest tokens.
		if got == ErrBadFraming || got == ErrPayloadTooLarge ||
			got == ErrUnsupportedMedia {
			t.Fatalf("browser message %q is also an ingest token", got)
		}
	}
}

// -- the ingest gate ----------------------------------------------------------------

// TestIngestRequiresHTTP11 pins the protocol precondition. The five wire headers are an
// HTTP/1.1 contract; a request that declares another version is refused before its
// headers are believed.
func TestIngestRequiresHTTP11(t *testing.T) {
	for _, version := range []string{"HTTP/1.0", "", "HTTP/2.0", "http/1.1"} {
		refusal := IngestFramingError(version,
			headers("Content-Length", "10", "Content-Type", "application/json"))
		if refusal == nil {
			t.Fatalf("version %q was accepted", version)
		}
		if refusal.Status != 400 || refusal.Message != ErrBadFraming {
			t.Fatalf("version %q -> %d %q", version, refusal.Status, refusal.Message)
		}
	}
}

// TestIngestRequiresAnExplicitLength pins the difference from the browser gate: absent
// is a refusal HERE, because a sample with no declared length cannot carry the signature
// the HMAC covers.
func TestIngestRequiresAnExplicitLength(t *testing.T) {
	refusal := IngestFramingError("HTTP/1.1", headers("Content-Type", "application/json"))
	if refusal == nil {
		t.Fatal("a missing length was accepted on the ingest route")
	}
	if refusal.Status != 400 || refusal.Message != ErrBadFraming {
		t.Fatalf("-> %d %q", refusal.Status, refusal.Message)
	}
}

// TestIngestRefusesNonPositiveLengthAsPayloadTooLarge pins the oracle's 413 for a zero
// or negative length, which reads like a bug and is the contract.
//
// The route treats "no usable body" as a size problem, so an empty sample and an
// oversized one share an answer. Answering 400 for zero would be a wire change dressed
// as a correctness fix, and a client that switched on the status would break.
func TestIngestRefusesNonPositiveLengthAsPayloadTooLarge(t *testing.T) {
	for _, raw := range []string{"0", "-1", "-999"} {
		refusal := IngestFramingError("HTTP/1.1",
			headers("Content-Length", raw, "Content-Type", "application/json"))
		if refusal == nil {
			t.Fatalf("length %q was accepted on the ingest route", raw)
		}
		if refusal.Status != 413 || refusal.Message != ErrPayloadTooLarge {
			t.Fatalf("%q -> %d %q, want 413 payload_too_large",
				raw, refusal.Status, refusal.Message)
		}
	}
}

// TestIngestRefusesMalformedLengthAsBadFraming pins that a non-numeric length is the
// 400 branch, distinct from the 413 above. The two must not collapse: one says "this is
// not a number", the other says "this number is not usable".
func TestIngestRefusesMalformedLengthAsBadFraming(t *testing.T) {
	for _, raw := range []string{"abc", "", "5x", "5.0", " "} {
		refusal := IngestFramingError("HTTP/1.1",
			headers("Content-Length", raw, "Content-Type", "application/json"))
		if refusal == nil {
			t.Fatalf("length %q was accepted on the ingest route", raw)
		}
		if refusal.Status != 400 || refusal.Message != ErrBadFraming {
			t.Fatalf("%q -> %d %q, want 400 invalid_framing",
				raw, refusal.Status, refusal.Message)
		}
	}
}

// TestIngestCapsAtSixteenKiB pins the narrower route bound. A sample larger than the
// agent's own encoded-body cap cannot be a sample the agent produced.
func TestIngestCapsAtSixteenKiB(t *testing.T) {
	if IngestMaxBody != 16384 {
		t.Fatalf("IngestMaxBody = %d, want 16384", IngestMaxBody)
	}
	atLimit := strconv.Itoa(IngestMaxBody)
	if refusal := IngestFramingError("HTTP/1.1", headers(
		"Content-Length", atLimit, "Content-Type", "application/json")); refusal != nil {
		t.Fatalf("the ingest limit itself was refused: %+v", refusal)
	}
	overLimit := strconv.Itoa(IngestMaxBody + 1)
	refusal := IngestFramingError("HTTP/1.1", headers(
		"Content-Length", overLimit, "Content-Type", "application/json"))
	if refusal == nil {
		t.Fatal("an oversized sample was accepted")
	}
	if refusal.Status != 413 || refusal.Message != ErrPayloadTooLarge {
		t.Fatalf("%d -> %d %q", IngestMaxBody+1, refusal.Status, refusal.Message)
	}
}

// TestIngestRequiresExactlyApplicationJSON pins the exact media type. No parameters, no
// charset: the published wire contract is one string, and a substring match would admit
// a type the agent never sends.
func TestIngestRequiresExactlyApplicationJSON(t *testing.T) {
	accepted := []string{"application/json", "APPLICATION/JSON", " application/json "}
	for _, value := range accepted {
		if refusal := IngestFramingError("HTTP/1.1", headers(
			"Content-Length", "10", "Content-Type", value)); refusal != nil {
			t.Fatalf("Content-Type %q refused: %+v", value, refusal)
		}
	}
	refused := []string{
		"", "application/json; charset=utf-8", "text/plain",
		"application/json-patch+json", "application/jsonx", "json",
	}
	for _, value := range refused {
		refusal := IngestFramingError("HTTP/1.1", headers(
			"Content-Length", "10", "Content-Type", value))
		if refusal == nil {
			t.Fatalf("Content-Type %q accepted on the ingest route", value)
		}
		if refusal.Status != 400 || refusal.Message != ErrUnsupportedMedia {
			t.Fatalf("Content-Type %q -> %d %q", value, refusal.Status, refusal.Message)
		}
	}
}

// TestIngestRefusesMissingContentType pins that an absent header is not an empty one
// here either. The plane's contract is the string, so the absence of a contradiction is
// not compliance.
func TestIngestRefusesMissingContentType(t *testing.T) {
	refusal := IngestFramingError("HTTP/1.1", headers("Content-Length", "10"))
	if refusal == nil {
		t.Fatal("a missing Content-Type was accepted on the ingest route")
	}
	if refusal.Message != ErrUnsupportedMedia {
		t.Fatalf("-> %q", refusal.Message)
	}
}

// -- both gates ---------------------------------------------------------------------

// TestFramingRefusalsCarryNoValues pins the sanitisation property for both gates: the
// answer text is a constant, so no header value can reach the response. It is asserted
// rather than assumed, because a refusal that echoed the length or the media type would
// put request content into a response.
func TestFramingRefusalsCarryNoValues(t *testing.T) {
	refusals := []*FramingError{
		FramingErrorFor("POST", headers("Content-Length", "abc")),
		FramingErrorFor("POST", headers("Transfer-Encoding", "chunked")),
		IngestFramingError("HTTP/1.1",
			headers("Content-Length", "10", "Content-Type", "text/plain")),
	}
	for _, refusal := range refusals {
		if refusal == nil {
			t.Fatal("expected a refusal")
		}
		if strings.Contains(refusal.Error(), "abc") ||
			strings.Contains(refusal.Error(), "text/plain") {
			t.Fatalf("the refusal echoed a header value: %q", refusal.Error())
		}
		// The message IS the constant, which is what makes leaking impossible.
		if refusal.Error() != refusal.Message {
			t.Fatalf("message %q is not the constant %q",
				refusal.Error(), refusal.Message)
		}
	}
}

// TestEveryFramingRefusalClosesTheConnection pins the connection side effect for both
// gates. A framing refusal that left the connection open would have the server read the
// next request from an offset it cannot justify -- and no end-to-end test would notice,
// because the client simply retries.
func TestEveryFramingRefusalClosesTheConnection(t *testing.T) {
	refusals := []*FramingError{
		FramingErrorFor("POST", headers("Transfer-Encoding", "chunked")),
		FramingErrorFor("POST", headers("Transfer-Encoding", "")),
		FramingErrorFor("POST", headers("Content-Length", "abc")),
		FramingErrorFor("POST", headers("Content-Length", "")),
		FramingErrorFor("POST", headers("Content-Length", "-1")),
		FramingErrorFor("POST", headers("Content-Length", "999999")),
		IngestFramingError("HTTP/1.0", headers("Content-Length", "10",
			"Content-Type", "application/json")),
		IngestFramingError("HTTP/1.1", headers()),
		IngestFramingError("HTTP/1.1", headers("Content-Length", "0",
			"Content-Type", "application/json")),
		IngestFramingError("HTTP/1.1", headers("Content-Length", "10",
			"Content-Type", "text/plain")),
	}
	for index, refusal := range refusals {
		if refusal == nil {
			t.Fatalf("case %d produced no refusal", index)
		}
		if !refusal.CloseConnection {
			t.Fatalf("case %d (%d %q) left the connection reusable",
				index, refusal.Status, refusal.Message)
		}
	}
}
