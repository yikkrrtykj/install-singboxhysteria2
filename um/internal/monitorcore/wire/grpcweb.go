// This file implements the gRPC-Web transport for the sing-box service.api.
//
// sing-box 1.14 service.api is a gRPC server that ALSO accepts gRPC-Web on the
// same TCP listener (service/api/web_bridge.go at tag v1.14.0):
//
//	POST /daemon.StartedService/SubscribeConnections
//	Content-Type: application/grpc-web+proto
//
// Both directions use standard gRPC length-prefixed frames (1 flag byte + 4
// big-endian length bytes + payload). The response is a stream of 0x00 data
// frames followed by one 0x80 trailer frame carrying grpc-status.
//
// Two properties matter more than anything else here:
//
//  1. SILENCE IS HEALTH. The official server skips empty ticker batches, so a
//     healthy but idle stream stays silent for as long as nothing happens. A
//     read that times out must therefore produce an empty heartbeat batch, not
//     an error, and must never reset known counters.
//
//  2. SILENCE MUST NOT DESYNCHRONISE THE STREAM. The Python oracle consumes the
//     5-byte frame header and only then reads the payload, so an idle timeout
//     in between drops the header and the next read misinterprets payload bytes
//     as a header. That is a latent defect, not a contract: this reader keeps
//     the partially-filled header and payload across idle timeouts, which
//     cannot change the output for any stream whose frames arrive intact.
//
// SECURITY: the service is reachable only on the loopback interface.
// ParseAPIURL refuses everything else, fail-closed, so a bearer token can never
// be sent to a non-loopback host by accident.
package wire

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"math"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/tracker"
)

// ServicePath is the fully-qualified gRPC method of the connection event stream.
const ServicePath = "/daemon.StartedService/SubscribeConnections"

// DefaultAPIPort is the sing-box service.api default listener port.
const DefaultAPIPort = 9091

const (
	grpcWebContentType = "application/grpc-web+proto"
	flagData           = 0x00
	flagTrailer        = 0x80
	maxHeaderBytes     = 65536
	recvChunk          = 65536
)

// ErrIdle reports that nothing arrived within the idle allowance. It is not a
// failure: the caller turns it into a heartbeat batch.
var ErrIdle = errors.New("wire: idle")

// ConfigError is a fatal configuration problem (a non-loopback URL, a bad
// scheme). It is distinct from a transport error because retrying it is
// pointless and it must not be reported as a stale stream.
type ConfigError struct{ Reason string }

func (e *ConfigError) Error() string { return "configuration: " + e.Reason }

// StreamError reports a failed event stream: transport, HTTP status, gRPC
// status or decode. The collector treats it as staleness and reconnects.
type StreamError struct{ Reason string }

func (e *StreamError) Error() string { return "stream: " + e.Reason }

func streamErr(format string, args ...any) error {
	return &StreamError{Reason: fmt.Sprintf(format, args...)}
}

// Endpoint is a validated service.api address.
type Endpoint struct {
	Host   string
	Port   int
	Scheme string
}

// Addr is the dialable host:port form.
func (e Endpoint) Addr() string { return net.JoinHostPort(e.Host, strconv.Itoa(e.Port)) }

// loopbackHosts is the exact allow-list the oracle accepts. It is deliberately
// a name list and not an IP-range test: 127.0.0.2 is loopback by range but is
// not in this set, and widening it would widen where a secret can be sent.
var loopbackHosts = map[string]struct{}{
	"127.0.0.1": {},
	"localhost": {},
	"::1":       {},
}

// ParseAPIURL validates a service.api URL. Loopback only, fail-closed.
func ParseAPIURL(raw string) (Endpoint, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return Endpoint{}, &ConfigError{Reason: fmt.Sprintf("service.api URL is not parseable: %v", err)}
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return Endpoint{}, &ConfigError{Reason: fmt.Sprintf(
			"service.api URL scheme must be http(s), got %q", u.Scheme)}
	}
	host := strings.ToLower(u.Hostname())
	if _, ok := loopbackHosts[host]; !ok {
		return Endpoint{}, &ConfigError{Reason: fmt.Sprintf(
			"service.api URL must target the loopback interface (127.0.0.1 / localhost / ::1), "+
				"got host %q. Refusing to send API credentials or queries anywhere else.", host)}
	}
	port := DefaultAPIPort
	if scheme == "https" {
		port = 443
	}
	if p := u.Port(); p != "" {
		parsed, err := strconv.Atoi(p)
		if err != nil || parsed <= 0 || parsed > 65535 {
			return Endpoint{}, &ConfigError{Reason: fmt.Sprintf("invalid service.api port: %q", p)}
		}
		port = parsed
	}
	return Endpoint{Host: host, Port: port, Scheme: scheme}, nil
}

// StreamConfig configures one subscription.
type StreamConfig struct {
	Endpoint       Endpoint
	Interval       float64 // seconds; the UPDATE ticker cadence
	Secret         string
	ConnectTimeout time.Duration
	IdleTimeout    time.Duration
}

// Stream is one long-lived gRPC-Web call.
type Stream struct {
	cfg  StreamConfig
	conn net.Conn

	raw     []byte // undecoded bytes straight from the socket
	body    []byte // decoded body bytes awaiting frame parsing
	chunked bool

	// chunked-transfer state, preserved across idle timeouts
	chunkLeft *int
	chunkTail bool

	eof bool

	// frame state, preserved across idle timeouts so silence cannot desync
	header      []byte
	payload     []byte
	payloadFill int
	payloadLen  int

	Status  int
	Headers map[string]string
}

// IntervalNs converts the ticker cadence to the nanoseconds the request wants.
// The `or 1` matches the oracle: a zero interval would ask the server for an
// unbounded ticker, so the smallest real value is used instead.
func IntervalNs(seconds float64) int64 {
	// Python's round() is half-to-even; math.Round would round half away from
	// zero and send a different interval for values that land exactly on .5 ns.
	ns := int64(math.RoundToEven(seconds * 1e9))
	if ns == 0 {
		return 1
	}
	return ns
}

// Connect opens the stream and validates the response headers.
func Connect(ctx context.Context, cfg StreamConfig) (*Stream, error) {
	if cfg.ConnectTimeout <= 0 {
		cfg.ConnectTimeout = 5 * time.Second
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = 30 * time.Second
	}

	dialer := &net.Dialer{Timeout: cfg.ConnectTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", cfg.Endpoint.Addr())
	if err != nil {
		return nil, streamErr("connect %s: %v", cfg.Endpoint.Addr(), err)
	}
	if cfg.Endpoint.Scheme == "https" {
		tlsConn := tls.Client(conn, &tls.Config{
			ServerName: cfg.Endpoint.Host,
			MinVersion: tls.VersionTLS12,
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			conn.Close()
			return nil, streamErr("tls handshake: %v", err)
		}
		conn = tlsConn
	}

	s := &Stream{cfg: cfg, conn: conn, Headers: map[string]string{}}
	if err := s.writeRequest(); err != nil {
		conn.Close()
		return nil, err
	}
	if err := s.readHeaders(); err != nil {
		conn.Close()
		return nil, err
	}
	return s, nil
}

func (s *Stream) writeRequest() error {
	body := EncodeSubscribeConnectionsRequest(IntervalNs(s.cfg.Interval))
	framed := make([]byte, 0, 5+len(body))
	framed = append(framed, flagData)
	n := len(body)
	framed = append(framed, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	framed = append(framed, body...)

	host := s.cfg.Endpoint.Host
	if strings.Contains(host, ":") {
		// IPv6 literals need brackets in a Host header; the oracle emits
		// "::1:9091" here, which no HTTP parser should accept. Bracket it.
		host = "[" + host + "]"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "POST %s HTTP/1.1\r\n", ServicePath)
	fmt.Fprintf(&b, "Host: %s:%d\r\n", host, s.cfg.Endpoint.Port)
	fmt.Fprintf(&b, "Content-Type: %s\r\n", grpcWebContentType)
	b.WriteString("X-Grpc-Web: 1\r\n")
	b.WriteString("TE: trailers\r\n")
	b.WriteString("Connection: keep-alive\r\n")
	fmt.Fprintf(&b, "Content-Length: %d\r\n", len(framed))
	if s.cfg.Secret != "" {
		// Bearer metadata, matching the official client interceptors. The value
		// is never logged, never serialized and never put in an error string.
		fmt.Fprintf(&b, "Authorization: Bearer %s\r\n", s.cfg.Secret)
	}
	b.WriteString("\r\n")

	if _, err := s.conn.Write(append([]byte(b.String()), framed...)); err != nil {
		return streamErr("send request: %v", redactSecret(err.Error(), s.cfg.Secret))
	}
	return nil
}

func (s *Stream) readHeaders() error {
	deadline := time.Now().Add(s.cfg.ConnectTimeout)
	var head []byte
	buf := make([]byte, recvChunk)
	for {
		if idx := indexHeaderEnd(head); idx >= 0 {
			rest := head[idx+4:]
			s.raw = append(s.raw, rest...)
			head = head[:idx]
			break
		}
		if err := s.conn.SetReadDeadline(deadline); err != nil {
			return streamErr("set deadline: %v", err)
		}
		n, err := s.conn.Read(buf)
		if err != nil {
			if isTimeout(err) {
				return streamErr("service.api header read timed out")
			}
			return streamErr("service.api closed the connection during headers: %v", err)
		}
		if n == 0 {
			return streamErr("service.api closed the connection during headers")
		}
		head = append(head, buf[:n]...)
		if len(head) > maxHeaderBytes {
			return streamErr("service.api response header too large")
		}
	}

	lines := strings.Split(string(head), "\r\n")
	status, err := parseStatusLine(lines[0])
	if err != nil {
		return err
	}
	s.Status = status
	for _, line := range lines[1:] {
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		s.Headers[strings.ToLower(strings.TrimSpace(name))] = strings.TrimSpace(value)
	}
	if s.Status != 200 {
		return streamErr("service.api returned HTTP %d (grpc-status=%s)",
			s.Status, s.Headers["grpc-status"])
	}
	s.chunked = strings.Contains(strings.ToLower(s.Headers["transfer-encoding"]), "chunked")
	return nil
}

func indexHeaderEnd(b []byte) int {
	for i := 0; i+3 < len(b); i++ {
		if b[i] == '\r' && b[i+1] == '\n' && b[i+2] == '\r' && b[i+3] == '\n' {
			return i
		}
	}
	return -1
}

func parseStatusLine(line string) (int, error) {
	parts := strings.SplitN(line, " ", 3)
	if len(parts) < 2 {
		return 0, streamErr("malformed HTTP status line %q", line)
	}
	code, err := strconv.Atoi(strings.TrimSpace(parts[1]))
	if err != nil {
		return 0, streamErr("malformed HTTP status line %q", line)
	}
	return code, nil
}

// Close releases the socket. It is safe to call more than once.
func (s *Stream) Close() error {
	if s.conn == nil {
		return nil
	}
	err := s.conn.Close()
	s.conn = nil
	return err
}

// fillRaw performs one socket read into s.raw.
//
// It returns ErrIdle when nothing arrived within the idle allowance (healthy
// silence), and io.EOF-like nil,false when the peer closed the stream.
func (s *Stream) fillRaw(ctx context.Context) (bool, error) {
	if s.conn == nil {
		return false, streamErr("stream is closed")
	}
	deadline := time.Now().Add(s.cfg.IdleTimeout)
	if err := s.conn.SetReadDeadline(deadline); err != nil {
		return false, streamErr("set deadline: %v", err)
	}

	// Cancellation unblocks the read by expiring the deadline; the error is then
	// classified by looking at ctx rather than by guessing from the message.
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
			_ = s.conn.SetReadDeadline(time.Now())
		case <-stop:
		}
	}()

	buf := make([]byte, recvChunk)
	n, err := s.conn.Read(buf)
	if err != nil {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		if isTimeout(err) {
			return false, ErrIdle
		}
		return false, streamErr("socket error: %v", redactSecret(err.Error(), s.cfg.Secret))
	}
	if n == 0 {
		s.eof = true
		return false, nil
	}
	s.raw = append(s.raw, buf[:n]...)
	return true, nil
}

// pump moves one step of decoded body bytes into s.body. It returns false at
// end-of-body (chunked terminator or EOF).
func (s *Stream) pump(ctx context.Context) (bool, error) {
	if !s.chunked {
		if len(s.raw) == 0 {
			ok, err := s.fillRaw(ctx)
			if err != nil {
				return false, err
			}
			if !ok {
				return false, nil
			}
		}
		s.body = append(s.body, s.raw...)
		s.raw = nil
		return true, nil
	}
	for {
		if s.chunkLeft == nil {
			idx := indexCRLF(s.raw)
			if idx < 0 {
				ok, err := s.fillRaw(ctx)
				if err != nil {
					return false, err
				}
				if !ok {
					return false, streamErr("connection closed inside a chunk header")
				}
				continue
			}
			line := s.raw[:idx]
			s.raw = s.raw[idx+2:]
			if semi := bytes.IndexByte(line, ';'); semi >= 0 {
				line = line[:semi]
			}
			size, err := strconv.ParseInt(strings.TrimSpace(string(line)), 16, 64)
			if err != nil || size < 0 {
				return false, streamErr("bad chunk header %q", clip(line, 32))
			}
			left := int(size)
			s.chunkLeft = &left
			s.chunkTail = false
			continue
		}
		if *s.chunkLeft == 0 && !s.chunkTail {
			// HTTP trailers (if any) are not part of gRPC-Web.
			s.raw = nil
			return false, nil
		}
		if *s.chunkLeft == 0 && s.chunkTail {
			for len(s.raw) < 2 {
				ok, err := s.fillRaw(ctx)
				if err != nil {
					return false, err
				}
				if !ok {
					return false, streamErr("connection closed after chunk data")
				}
			}
			if s.raw[0] != '\r' || s.raw[1] != '\n' {
				return false, streamErr("malformed chunk terminator")
			}
			s.raw = s.raw[2:]
			s.chunkLeft = nil
			s.chunkTail = false
			continue
		}
		if len(s.raw) == 0 {
			ok, err := s.fillRaw(ctx)
			if err != nil {
				return false, err
			}
			if !ok {
				return false, streamErr("connection closed mid-chunk")
			}
			continue
		}
		take := len(s.raw)
		if take > *s.chunkLeft {
			take = *s.chunkLeft
		}
		s.body = append(s.body, s.raw[:take]...)
		s.raw = s.raw[take:]
		*s.chunkLeft -= take
		if *s.chunkLeft == 0 {
			s.chunkTail = true
		}
		return true, nil
	}
}

// readExact fills n bytes of body, resuming across idle timeouts.
func (s *Stream) readExact(ctx context.Context, n int) ([]byte, error) {
	for len(s.body) < n {
		ok, err := s.pump(ctx)
		if err != nil {
			return nil, err
		}
		if !ok {
			if len(s.body) > 0 {
				return nil, streamErr("stream ended mid-frame (%d/%d bytes)", len(s.body), n)
			}
			return nil, ErrStreamEnded
		}
	}
	out := s.body[:n]
	s.body = s.body[n:]
	return out, nil
}

// ErrStreamEnded reports that the server finished the call (a trailer with
// grpc-status 0). It is still a stream failure for the collector: the official
// server holds the subscription open for the life of the process, so an orderly
// end means the subscription is gone and the monitor must reconnect and mark
// itself stale.
var ErrStreamEnded = errors.New("wire: stream ended")

// Next returns the next frame payload.
//
// ErrIdle means the stream was silent for the idle allowance: a healthy idle
// stream, not a failure. ErrStreamEnded means the server finished the call.
func (s *Stream) Next(ctx context.Context) ([]byte, error) {
	// Fill the 5-byte frame header. The partially filled header survives an idle
	// timeout, so silence cannot make the next read treat payload as a header.
	for len(s.header) < 5 {
		chunk, err := s.readExact(ctx, 5-len(s.header))
		if err != nil {
			return nil, err
		}
		s.header = append(s.header, chunk...)
	}
	flags := s.header[0]
	s.payloadLen = int(s.header[1])<<24 | int(s.header[2])<<16 | int(s.header[3])<<8 | int(s.header[4])

	if s.payloadLen > 0 {
		if s.payload == nil {
			s.payload = make([]byte, s.payloadLen)
		}
		for s.payloadFill < s.payloadLen {
			chunk, err := s.readExact(ctx, s.payloadLen-s.payloadFill)
			if err != nil {
				return nil, err
			}
			copy(s.payload[s.payloadFill:], chunk)
			s.payloadFill += len(chunk)
		}
	}

	out := s.payload
	// Reset the frame state only once the whole frame is in hand.
	s.header = nil
	s.payload = nil
	s.payloadFill = 0
	s.payloadLen = 0

	if flags&flagTrailer != 0 {
		status := parseTrailerStatus(out)
		if status != "" && status != "0" {
			return nil, streamErr("grpc-status=%s", status)
		}
		return nil, ErrStreamEnded
	}
	if flags != flagData {
		return nil, streamErr("unknown gRPC-Web frame flags 0x%02x", flags)
	}
	return out, nil
}

// Batch reads the next decoded ConnectionEvents message.
//
// A silent stream yields an empty batch marked as a heartbeat rather than an
// error: the official server sends nothing while there is no traffic, so
// silence is health, not staleness.
func (s *Stream) Batch(ctx context.Context) (tracker.Batch, bool, error) {
	for {
		payload, err := s.Next(ctx)
		if errors.Is(err, ErrIdle) {
			return tracker.Batch{}, true, nil
		}
		if errors.Is(err, ErrStreamEnded) {
			return tracker.Batch{}, false, ErrStreamEnded
		}
		if err != nil {
			return tracker.Batch{}, false, err
		}
		batch, err := DecodeConnectionEvents(payload)
		if err != nil {
			return tracker.Batch{}, false, err
		}
		return batch, false, nil
	}
}

func parseTrailerStatus(payload []byte) string {
	status := ""
	for _, line := range strings.Split(string(payload), "\n") {
		line = strings.TrimSuffix(line, "\r")
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		if strings.ToLower(strings.TrimSpace(name)) == "grpc-status" {
			status = strings.TrimSpace(value)
		}
	}
	return status
}

// redactSecret keeps a bearer token out of every error string. The oracle
// redacts at the collector layer; redacting at the transport layer as well means
// no path can leak it into a log or a snapshot.
func redactSecret(text, secret string) string {
	if secret == "" {
		return text
	}
	return strings.ReplaceAll(text, secret, "[redacted]")
}

func isTimeout(err error) bool {
	var netErr net.Error
	if errors.As(err, &netErr) {
		return netErr.Timeout()
	}
	return false
}

func indexCRLF(b []byte) int {
	for i := 0; i+1 < len(b); i++ {
		if b[i] == '\r' && b[i+1] == '\n' {
			return i
		}
	}
	return -1
}

func clip(b []byte, n int) string {
	if len(b) <= n {
		return string(b)
	}
	return string(b[:n])
}
