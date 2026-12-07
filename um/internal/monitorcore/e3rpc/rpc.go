package e3rpc

// The AF_UNIX client for the privileged sbox-cm execution plane.
//
// Transport contract, transcribed from `monitor-v2/web/e3rpc.py` because it is a wire
// contract and not a convenience:
//
//   - AF_UNIX SOCK_STREAM to the daemon socket (root:sboxweb 0660). This process runs
//     as the unprivileged service identity, so the socket DAC and the daemon's
//     SO_PEERCRED check ARE the authentication; nothing else is sent.
//   - One request per connection: connect -> one framed request -> one framed response
//     -> close. No pipelining, no session state.
//   - frame = 4-byte big-endian unsigned payload length + UTF-8 JSON payload. A bad
//     frame is closed unanswered.
//   - The budget below is the CALLER's wait budget. It never limits what the helper
//     may do: a mutation that outlives it keeps running inside the helper and drives
//     itself to a terminal state, which is why a post-send timeout is reported as an
//     UNCERTAIN outcome rather than a failure.
//
// There is deliberately no retry here: retrying a mutation can double-execute it.

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

const (
	// DefaultSocketPath is the daemon's socket.
	DefaultSocketPath = "/run/sbox-cm/sbox-cm.sock"
	// Version is the RPC envelope version.
	Version = "e3-rpc/1"
	// MaxFrame bounds one frame in either direction.
	MaxFrame = 65536
	// RequestPrefix marks a request id as web-originated.
	RequestPrefix = "web-"
)

// OpBudgets are the caller's wait budgets per operation.
//
// client.list and client.export get 20s because the helper's config.lock wait alone can
// run 15s; mutations get the 120s window the transaction contract allows.
var OpBudgets = map[string]time.Duration{
	"management.status":     5 * time.Second,
	"client.list":           20 * time.Second,
	"client.export":         20 * time.Second,
	"client.bundle":         30 * time.Second,
	"probe.enroll":          30 * time.Second,
	"probe.revoke":          30 * time.Second,
	"probe.list":            20 * time.Second,
	"probe.resume":          30 * time.Second,
	"management.activate":   30 * time.Second,
	"management.deactivate": 30 * time.Second,
	"client.add":            120 * time.Second,
	"client.delete":         120 * time.Second,
}

// Stage names the failure position. The stage decides whether the request MAY have
// been dispatched, which is the only thing a caller may safely conclude.
const (
	StageConnect = "connect" // definitively not dispatched
	StageSend    = "send"    // possibly partially delivered
	StageRead    = "read"    // dispatched; outcome uncertain
	StageFrame   = "frame"   // something answered, but not a valid frame
)

// TransportError is a transport-layer failure. It never carries a helper verdict.
type TransportError struct {
	Stage  string
	Detail string
}

func (e *TransportError) Error() string {
	detail := e.Detail
	if detail == "" {
		detail = e.Stage
	}
	return e.Stage + ": " + detail
}

// Uncertain reports whether the request may have been dispatched.
func (e *TransportError) Uncertain() bool {
	switch e.Stage {
	case StageSend, StageRead, StageFrame:
		return true
	}
	return false
}

// Client is a one-shot framed RPC client.
type Client struct {
	// SocketPath is the daemon socket.
	SocketPath string
	// Budgets overrides OpBudgets per operation.
	Budgets map[string]time.Duration
	// Clock is injectable for tests; nil means time.Now.
	Clock func() time.Time
}

// NewClient builds a client for a socket path.
func NewClient(socketPath string) *Client {
	if socketPath == "" {
		socketPath = DefaultSocketPath
	}
	return &Client{SocketPath: socketPath, Clock: time.Now}
}

// Call performs one RPC attempt.
//
// The returned map is the daemon's parsed ANSWER, which may be `ok:false`: a helper
// verdict is a successful exchange, not a transport error. Only transport failures
// return an error.
func (c *Client) Call(ctx context.Context, op string, payload map[string]any,
	actor map[string]string) (map[string]any, error) {

	clock := c.Clock
	if clock == nil {
		clock = time.Now
	}
	budget := c.budget(op)
	deadline := clock().Add(budget)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}

	requestID, err := newRequestID()
	if err != nil {
		return nil, &TransportError{Stage: StageSend, Detail: "request id"}
	}
	envelope := map[string]any{"v": Version, "request_id": requestID, "op": op}
	for key, value := range payload {
		envelope[key] = value
	}
	if len(actor) > 0 {
		envelope["actor"] = actor
	}
	raw, err := json.Marshal(envelope)
	if err != nil {
		return nil, &TransportError{Stage: StageSend, Detail: "encode"}
	}
	if len(raw) > MaxFrame {
		return nil, &TransportError{Stage: StageSend,
			Detail: "request exceeds the frame limit"}
	}

	dialer := net.Dialer{Deadline: deadline}
	conn, err := dialer.DialContext(ctx, "unix", c.SocketPath)
	if err != nil {
		return nil, &TransportError{Stage: StageConnect, Detail: classifyDial(err)}
	}
	defer conn.Close()

	if err := conn.SetDeadline(deadline); err != nil {
		return nil, &TransportError{Stage: StageConnect, Detail: "deadline"}
	}
	frame := make([]byte, 4+len(raw))
	binary.BigEndian.PutUint32(frame[:4], uint32(len(raw)))
	copy(frame[4:], raw)
	if _, err := conn.Write(frame); err != nil {
		return nil, &TransportError{Stage: StageSend, Detail: "write"}
	}

	header := make([]byte, 4)
	if _, err := io.ReadFull(conn, header); err != nil {
		return nil, &TransportError{Stage: StageRead, Detail: readDetail(err)}
	}
	length := binary.BigEndian.Uint32(header)
	if length == 0 || length > MaxFrame {
		return nil, &TransportError{Stage: StageFrame, Detail: "invalid frame length"}
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(conn, body); err != nil {
		return nil, &TransportError{Stage: StageRead, Detail: readDetail(err)}
	}
	var verdict map[string]any
	if err := json.Unmarshal(body, &verdict); err != nil {
		return nil, &TransportError{Stage: StageFrame, Detail: "response is not a JSON object"}
	}
	if verdict == nil {
		return nil, &TransportError{Stage: StageFrame, Detail: "response is not a JSON object"}
	}
	return verdict, nil
}

func (c *Client) budget(op string) time.Duration {
	if c.Budgets != nil {
		if budget, ok := c.Budgets[op]; ok {
			return budget
		}
	}
	if budget, ok := OpBudgets[op]; ok {
		return budget
	}
	return 30 * time.Second
}

// newRequestID matches the daemon's REQID_RE shape: `web-` + 32 hex characters.
func newRequestID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return RequestPrefix + hex.EncodeToString(buf), nil
}

// classifyDial keeps the socket path out of the error text: it is operator
// configuration, and an error string is a place operator input should not accumulate.
func classifyDial(err error) string {
	var netErr net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "budget exhausted"
	case errors.As(err, &netErr) && netErr.Timeout():
		return "budget exhausted"
	case errors.Is(err, context.Canceled):
		return "cancelled"
	default:
		return "connect failed"
	}
}

func readDetail(err error) string {
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "caller budget exhausted"
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return "peer closed mid-frame"
	}
	return fmt.Sprint("read failed")
}
