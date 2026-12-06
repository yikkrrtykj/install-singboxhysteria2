// Package wire decodes the sing-box 1.14 service.api event stream: protobuf
// messages over gRPC-Web.
//
// Field numbers come from the OFFICIAL proto at tag v1.14.0,
// daemon/started_service.proto. They are not guessed and must not be changed
// here; a wrong field number silently mislabels traffic, which is worse than a
// decode error.
//
//	message SubscribeConnectionsRequest { int64 interval = 1; }  // nanoseconds
//
//	message ConnectionEvents {
//	  repeated ConnectionEvent events = 1;
//	  bool reset = 2;
//	}
//	message ConnectionEvent {
//	  ConnectionEventType type          = 1;  // 0=NEW 1=UPDATE 2=CLOSED
//	  string              id            = 2;
//	  Connection          connection    = 3;
//	  int64               uplinkDelta   = 4;
//	  int64               downlinkDelta = 5;
//	  int64               closedAt      = 6;
//	}
//	message Connection {
//	  string id = 1; string inbound = 2; string inboundType = 3;
//	  int32 ipVersion = 4; string network = 5; string source = 6;
//	  string destination = 7; string domain = 8; string protocol = 9;
//	  string user = 10; string fromOutbound = 11; int64 createdAt = 12;
//	  int64 closedAt = 13; int64 uplink = 14; int64 downlink = 15;
//	  int64 uplinkTotal = 16; int64 downlinkTotal = 17;
//	  ... rule / outbound / chainList / processInfo -- not needed here
//	}
//
// Unknown fields (including the sub-messages this package does not model) are
// skipped by wire type, as protobuf requires. Skipping is not optional: a
// newer sing-box that adds a field must not break the monitor.
package wire

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/tracker"
)

// Protobuf wire types.
const (
	wireVarint  = 0
	wireFixed64 = 1
	wireLen     = 2
	wireFixed32 = 5
)

// DecodeError reports a payload that does not conform to the protobuf wire
// format. It is a distinct type so the collector can classify a decode failure
// differently from a transport failure.
type DecodeError struct{ Reason string }

func (e *DecodeError) Error() string { return "protobuf: " + e.Reason }

func decodeErr(format string, args ...any) error {
	return &DecodeError{Reason: fmt.Sprintf(format, args...)}
}

// maxVarintBytes bounds a varint at 10 bytes. The oracle's shift guard
// (shift > 70) allows the same 10 groups; anything longer is malformed, not a
// large number.
const maxVarintBytes = 10

func decodeVarint(buf []byte, pos int) (uint64, int, error) {
	var result uint64
	var shift uint
	for {
		if pos >= len(buf) {
			return 0, pos, decodeErr("truncated varint")
		}
		b := buf[pos]
		pos++
		result |= uint64(b&0x7F) << shift
		if b&0x80 == 0 {
			return result, pos, nil
		}
		shift += 7
		if shift > 70 {
			return 0, pos, decodeErr("varint too long")
		}
	}
}

// toSigned64 reinterprets a two's-complement varint as int64, which is what
// proto int64 fields require.
func toSigned64(u uint64) int64 { return int64(u) }

// field is one decoded protobuf field: a varint value, or the raw bytes of a
// length-delimited field.
type field struct {
	number int
	wire   int
	num    uint64
	bytes  []byte
}

// walk iterates the fields of one message. It is the single place that knows
// how to advance through the wire format, so every message decoder inherits the
// same truncation and overrun checks.
func walk(buf []byte, visit func(f field) error) error {
	pos := 0
	size := len(buf)
	for pos < size {
		tag, next, err := decodeVarint(buf, pos)
		if err != nil {
			return err
		}
		pos = next
		f := field{number: int(tag >> 3), wire: int(tag & 0x07)}
		// Field number 0 is not valid protobuf, but the oracle skips it rather
		// than rejecting the frame, so a stream the Python monitor accepts
		// must not become a hard failure here. It simply matches no case.
		switch f.wire {
		case wireVarint:
			v, next, err := decodeVarint(buf, pos)
			if err != nil {
				return err
			}
			pos = next
			f.num = v
		case wireLen:
			length, next, err := decodeVarint(buf, pos)
			if err != nil {
				return err
			}
			pos = next
			if length > uint64(size-pos) {
				return decodeErr("length-delimited field overruns buffer")
			}
			f.bytes = buf[pos : pos+int(length)]
			pos += int(length)
		case wireFixed64:
			if pos+8 > size {
				return decodeErr("truncated fixed64")
			}
			f.bytes = buf[pos : pos+8]
			pos += 8
		case wireFixed32:
			if pos+4 > size {
				return decodeErr("truncated fixed32")
			}
			f.bytes = buf[pos : pos+4]
			pos += 4
		default:
			return decodeErr("unsupported wire type %d", f.wire)
		}
		if err := visit(f); err != nil {
			return err
		}
	}
	return nil
}

// truthy reproduces Python's bool() on a decoded field value: a non-zero
// varint, or non-empty bytes. The oracle applies bool() to whatever the field
// decoded to, so a length-delimited `reset` counts as true.
func truthy(f field) bool {
	if f.wire == wireVarint {
		return f.num != 0
	}
	return len(f.bytes) > 0
}

// replaceInvalidUTF8 mirrors Python's bytes.decode("utf-8", errors="replace"):
// every byte that does not start a valid sequence becomes one U+FFFD. Go's
// strings.ToValidUTF8 collapses a whole invalid run into a single replacement,
// which would change the byte length of the JSON we emit.
func replaceInvalidUTF8(b []byte) string {
	if utf8.Valid(b) {
		return string(b)
	}
	var out strings.Builder
	out.Grow(len(b))
	for len(b) > 0 {
		r, size := utf8.DecodeRune(b)
		if r == utf8.RuneError && size == 1 {
			out.WriteRune(utf8.RuneError)
			b = b[1:]
			continue
		}
		out.Write(b[:size])
		b = b[size:]
	}
	return out.String()
}

// DecodeConnection decodes one Connection sub-message.
//
// The HasUplinkTotal / HasDownlinkTotal flags record field PRESENCE, which the
// tracker needs: an absent uplinkTotal and an authoritative uplinkTotal of 0
// are different facts about a lifecycle.
func DecodeConnection(raw []byte) (*tracker.ConnFields, error) {
	c := &tracker.ConnFields{}
	err := walk(raw, func(f field) error {
		switch f.number {
		case 1:
			if f.wire == wireLen {
				c.ID = replaceInvalidUTF8(f.bytes)
			}
		case 2:
			if f.wire == wireLen {
				c.Inbound = replaceInvalidUTF8(f.bytes)
			}
		case 3:
			if f.wire == wireLen {
				c.InboundType = replaceInvalidUTF8(f.bytes)
			}
		case 5:
			if f.wire == wireLen {
				c.Network = replaceInvalidUTF8(f.bytes)
			}
		case 6:
			if f.wire == wireLen {
				c.Source = replaceInvalidUTF8(f.bytes)
			}
		case 7:
			if f.wire == wireLen {
				c.Destination = replaceInvalidUTF8(f.bytes)
			}
		case 10:
			if f.wire == wireLen {
				c.User = replaceInvalidUTF8(f.bytes)
			}
		case 12:
			if f.wire == wireVarint {
				c.CreatedAt = toSigned64(f.num)
			}
		case 13:
			if f.wire == wireVarint {
				c.ClosedAt = toSigned64(f.num)
			}
		case 16:
			if f.wire == wireVarint {
				c.UplinkTotal = toSigned64(f.num)
				c.HasUplinkTotal = true
			}
		case 17:
			if f.wire == wireVarint {
				c.DownlinkTotal = toSigned64(f.num)
				c.HasDownlinkTotal = true
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return c, nil
}

// eventTypeName maps the wire enum to the tracker's event names. An out-of-range
// enum is named, not silently coerced to NEW: the tracker counts it as a skipped
// event, which is the honest outcome for a type this build does not understand.
func eventTypeName(n int64) string {
	switch n {
	case 0:
		return "NEW"
	case 1:
		return "UPDATE"
	case 2:
		return "CLOSED"
	default:
		return fmt.Sprintf("UNKNOWN_%d", n)
	}
}

// DecodeConnectionEvents decodes one ConnectionEvents message into a batch.
func DecodeConnectionEvents(raw []byte) (tracker.Batch, error) {
	var batch tracker.Batch
	var events []tracker.Event

	err := walk(raw, func(f field) error {
		switch f.number {
		case 1:
			if f.wire != wireLen {
				return nil
			}
			ev, err := decodeConnectionEvent(f.bytes)
			if err != nil {
				return err
			}
			events = append(events, ev)
		case 2:
			batch.Reset = truthy(f)
		}
		return nil
	})
	if err != nil {
		return tracker.Batch{}, err
	}
	batch.Events = events
	return batch, nil
}

func decodeConnectionEvent(raw []byte) (tracker.Event, error) {
	ev := tracker.Event{Type: "NEW"}
	var connBytes []byte
	var hasConn bool

	err := walk(raw, func(f field) error {
		switch f.number {
		case 1:
			if f.wire == wireVarint {
				ev.Type = eventTypeName(toSigned64(f.num))
			}
		case 2:
			if f.wire == wireLen {
				ev.ID = replaceInvalidUTF8(f.bytes)
			}
		case 3:
			if f.wire == wireLen {
				connBytes = f.bytes
				hasConn = true
			}
		case 4:
			if f.wire == wireVarint {
				ev.UplinkDelta = toSigned64(f.num)
			}
		case 5:
			if f.wire == wireVarint {
				ev.DownlinkDelta = toSigned64(f.num)
			}
		case 6:
			if f.wire == wireVarint {
				ev.ClosedAt = toSigned64(f.num)
			}
		}
		return nil
	})
	if err != nil {
		return tracker.Event{}, err
	}
	if hasConn {
		conn, err := DecodeConnection(connBytes)
		if err != nil {
			return tracker.Event{}, err
		}
		ev.Connection = conn
	}
	return ev, nil
}

// EncodeSubscribeConnectionsRequest builds SubscribeConnectionsRequest with the
// UPDATE ticker interval in NANOSECONDS.
func EncodeSubscribeConnectionsRequest(intervalNs int64) []byte {
	if intervalNs < 0 {
		intervalNs = 0
	}
	out := []byte{0x08} // field 1, wire type 0
	return appendVarint(out, uint64(intervalNs))
}

// DecodeSubscribeConnectionsRequest exists for diagnostics and tests: it is how
// a test proves the request the collector sends is the request the server
// expects, without a live sing-box.
func DecodeSubscribeConnectionsRequest(raw []byte) (int64, error) {
	var interval int64
	err := walk(raw, func(f field) error {
		if f.number == 1 && f.wire == wireVarint {
			interval = toSigned64(f.num)
		}
		return nil
	})
	return interval, err
}

func appendVarint(buf []byte, v uint64) []byte {
	for v >= 0x80 {
		buf = append(buf, byte(v)|0x80)
		v >>= 7
	}
	return append(buf, byte(v))
}
