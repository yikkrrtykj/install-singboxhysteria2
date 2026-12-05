package wire

// Transport tests against a local peer that speaks the gRPC-Web handshake.
//
// This is a framing conformance test, not a claim about production traffic: it
// exists to prove the reader handles the shapes the official bridge can legally
// produce (data frames, a trailer frame, chunked transfer, silence, silence in
// the MIDDLE of a frame) and rejects the ones it cannot. The real sing-box
// qualification is a separate experiment against the real protocol; nothing here
// stands in for it.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/tracker"
)

// frame builds one gRPC length-prefixed frame.
func frame(flags byte, payload []byte) []byte {
	out := []byte{flags, 0, 0, 0, 0}
	n := len(payload)
	out[1] = byte(n >> 24)
	out[2] = byte(n >> 16)
	out[3] = byte(n >> 8)
	out[4] = byte(n)
	return append(out, payload...)
}

// oneNewBatch builds a ConnectionEvents payload with a single NEW event.
func oneNewBatch(id, user, inbound string, up, down int64) []byte {
	conn := appendField(nil, 1, []byte(id))
	conn = appendField(conn, 2, []byte(inbound))
	conn = appendField(conn, 10, []byte(user))
	conn = appendVarintField(conn, 16, uint64(up))
	conn = appendVarintField(conn, 17, uint64(down))

	event := appendVarintField(nil, 1, 0) // type NEW
	event = appendField(event, 2, []byte(id))
	event = appendField(event, 3, conn)

	return appendField(nil, 1, event)
}

func appendField(buf []byte, number int, payload []byte) []byte {
	buf = appendVarint(buf, uint64(number<<3|wireLen))
	buf = appendVarint(buf, uint64(len(payload)))
	return append(buf, payload...)
}

func appendVarintField(buf []byte, number int, value uint64) []byte {
	buf = appendVarint(buf, uint64(number<<3|wireVarint))
	return appendVarint(buf, value)
}

// peer is a one-connection HTTP/1.1 responder.
type peer struct {
	ln   net.Listener
	addr Endpoint
	done chan struct{}
}

func startPeer(t *testing.T, chunked bool, write func(conn net.Conn)) *peer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	p := &peer{ln: ln, done: make(chan struct{})}
	port := ln.Addr().(*net.TCPAddr).Port
	p.addr = Endpoint{Host: "127.0.0.1", Port: port, Scheme: "http"}

	go func() {
		defer close(p.done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		// Consume the request (headers + body) so the client is not blocked.
		buf := make([]byte, 4096)
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, _ = conn.Read(buf)

		head := "HTTP/1.1 200 OK\r\nContent-Type: application/grpc-web+proto\r\n"
		if chunked {
			head += "Transfer-Encoding: chunked\r\n"
		} else {
			head += "Connection: close\r\n"
		}
		head += "\r\n"
		if _, err := conn.Write([]byte(head)); err != nil {
			return
		}
		write(conn)
	}()
	t.Cleanup(func() {
		ln.Close()
		<-p.done
	})
	return p
}

func dial(t *testing.T, p *peer, idle time.Duration) *Stream {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s, err := Connect(ctx, StreamConfig{
		Endpoint:       p.addr,
		Interval:       2.0,
		ConnectTimeout: 2 * time.Second,
		IdleTimeout:    idle,
	})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestReadsDataFrameThenTrailer(t *testing.T) {
	payload := oneNewBatch("r1", "vmix-01", "vless-in", 1000, 2000)
	p := startPeer(t, false, func(conn net.Conn) {
		conn.Write(frame(flagData, payload))
		conn.Write(frame(flagTrailer, []byte("grpc-status:0\r\n")))
	})
	s := dial(t, p, time.Second)

	ctx := context.Background()
	batch, heartbeat, err := s.Batch(ctx)
	if err != nil {
		t.Fatalf("first batch: %v", err)
	}
	if heartbeat {
		t.Fatal("a data frame was reported as a heartbeat")
	}
	if len(batch.Events) != 1 || batch.Events[0].ID != "r1" {
		t.Fatalf("unexpected batch: %+v", batch.Events)
	}
	if batch.Events[0].Connection == nil || batch.Events[0].Connection.UplinkTotal != 1000 {
		t.Fatalf("connection not decoded: %+v", batch.Events[0].Connection)
	}

	if _, _, err := s.Batch(ctx); !errors.Is(err, ErrStreamEnded) {
		t.Fatalf("after the trailer: %v, want ErrStreamEnded", err)
	}
}

func TestReadsChunkedTransfer(t *testing.T) {
	payload := oneNewBatch("r1", "vmix-01", "vless-in", 7, 9)
	body := append(frame(flagData, payload), frame(flagTrailer, []byte("grpc-status:0\r\n"))...)
	p := startPeer(t, true, func(conn net.Conn) {
		// Deliberately awkward chunk boundaries: 3-byte pieces split the 5-byte
		// frame header across chunks.
		for len(body) > 0 {
			n := 3
			if n > len(body) {
				n = len(body)
			}
			fmt.Fprintf(conn, "%x\r\n", n)
			conn.Write(body[:n])
			conn.Write([]byte("\r\n"))
			body = body[n:]
		}
		conn.Write([]byte("0\r\n\r\n"))
	})
	s := dial(t, p, time.Second)

	batch, _, err := s.Batch(context.Background())
	if err != nil {
		t.Fatalf("batch: %v", err)
	}
	if len(batch.Events) != 1 || batch.Events[0].Connection.DownlinkTotal != 9 {
		t.Fatalf("chunked decode lost data: %+v", batch.Events)
	}
}

func TestSilenceIsAHeartbeatNotAnError(t *testing.T) {
	p := startPeer(t, false, func(conn net.Conn) {
		time.Sleep(300 * time.Millisecond)
		conn.Write(frame(flagTrailer, []byte("grpc-status:0\r\n")))
	})
	s := dial(t, p, 60*time.Millisecond)

	batch, heartbeat, err := s.Batch(context.Background())
	if err != nil {
		t.Fatalf("idle stream must not be an error: %v", err)
	}
	if !heartbeat {
		t.Fatal("silence was not reported as a heartbeat")
	}
	if len(batch.Events) != 0 || batch.Reset {
		t.Fatalf("heartbeat carried data: %+v", batch)
	}
}

// TestSilenceMidFrameDoesNotDesynchronise is the deviation test. The Python
// oracle consumes the 5-byte frame header and only then reads the payload, so an
// idle timeout in between loses the header and the next read parses payload
// bytes as a header. This reader keeps the partial frame, so the same stream
// still yields exactly one correct batch.
func TestSilenceMidFrameDoesNotDesynchronise(t *testing.T) {
	payload := oneNewBatch("r9", "vmix-02", "hy2-in", 42, 43)
	p := startPeer(t, false, func(conn net.Conn) {
		conn.Write(frame(flagData, payload)[:7]) // header + 2 payload bytes
		time.Sleep(200 * time.Millisecond)       // longer than IdleTimeout
		conn.Write(frame(flagData, payload)[7:])
		conn.Write(frame(flagTrailer, []byte("grpc-status:0\r\n")))
	})
	s := dial(t, p, 60*time.Millisecond)

	ctx := context.Background()
	// Silence mid-frame yields heartbeats -- one per idle allowance, because the
	// stream really is silent -- and the frame still completes afterwards.
	heartbeats := 0
	var batch tracker.Batch
	var err error
	for attempt := 0; attempt < 40; attempt++ {
		var heartbeat bool
		batch, heartbeat, err = s.Batch(ctx)
		if err != nil {
			t.Fatalf("resume after mid-frame idle: %v", err)
		}
		if !heartbeat {
			break
		}
		heartbeats++
	}
	if heartbeats == 0 {
		t.Fatal("expected at least one heartbeat while the frame was incomplete")
	}
	if len(batch.Events) != 1 || batch.Events[0].ID != "r9" {
		t.Fatalf("stream desynchronised after mid-frame silence: %+v", batch.Events)
	}
	if got := batch.Events[0].Connection.UplinkTotal; got != 42 {
		t.Fatalf("uplink total = %d, want 42", got)
	}
}

func TestNonZeroGRPCStatusFails(t *testing.T) {
	p := startPeer(t, false, func(conn net.Conn) {
		conn.Write(frame(flagTrailer, []byte("grpc-status:14\r\ngrpc-message:unavailable\r\n")))
	})
	s := dial(t, p, time.Second)
	_, _, err := s.Batch(context.Background())
	if err == nil || !strings.Contains(err.Error(), "grpc-status=14") {
		t.Fatalf("err = %v, want grpc-status=14", err)
	}
}

func TestUnknownFrameFlagsFail(t *testing.T) {
	p := startPeer(t, false, func(conn net.Conn) {
		conn.Write(frame(0x40, []byte("x")))
	})
	s := dial(t, p, time.Second)
	_, _, err := s.Batch(context.Background())
	if err == nil || !strings.Contains(err.Error(), "frame flags") {
		t.Fatalf("err = %v, want an unknown-flags failure", err)
	}
}

func TestNon200Fails(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 4096)
		conn.Read(buf)
		conn.Write([]byte("HTTP/1.1 401 Unauthorized\r\ngrpc-status: 16\r\n\r\n"))
	}()
	addr := Endpoint{Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, Scheme: "http"}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err = Connect(ctx, StreamConfig{Endpoint: addr, Interval: 2.0,
		ConnectTimeout: time.Second, IdleTimeout: time.Second})
	if err == nil || !strings.Contains(err.Error(), "HTTP 401") {
		t.Fatalf("err = %v, want an HTTP 401 failure", err)
	}
}

func TestContextCancellationUnblocksRead(t *testing.T) {
	p := startPeer(t, false, func(conn net.Conn) {
		time.Sleep(2 * time.Second) // never sends anything
	})
	s := dial(t, p, 5*time.Second) // long idle: only cancellation can end it

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(80 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	_, _, err := s.Batch(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("cancellation took %s; the read was not unblocked", elapsed)
	}
}

func TestHeartbeatBatchIsEmptyAndNotReset(t *testing.T) {
	// A guard on the shape the collector depends on: a heartbeat must not look
	// like a reset, or the tracker would count a phantom batch.
	var b tracker.Batch
	if b.Reset || len(b.Events) != 0 {
		t.Fatal("zero batch is not a heartbeat")
	}
}
