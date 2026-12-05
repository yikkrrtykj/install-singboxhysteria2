package journal

import (
	"regexp"
	"strconv"
	"strings"
)

// ClassVersion is the classifier's own version. It travels in the exchange
// header as `cv`, so a change here is a format-visible change.
const ClassVersion = 1

// classRow is one entry of the ordered failure taxonomy. Substring tokens are
// matched against the normalised text; the ORDER is the contract, first match
// wins.
type classRow struct {
	name   string
	tokens []string
}

// classRows is the frozen order: dns, dial_timeout, reset, net_unreachable,
// tls_handshake, quic_error, eof_cancel, then other (fp-keyed).
//
// v3-B2 tightened dial_timeout to TIMEOUT-SPECIFIC tokens: bare "dial " is
// removed, so `dial tcp ...: connect: connection refused` falls through to
// other+fp rather than being mislabelled a timeout.
var classRows = []classRow{
	{"dns", []string{"no such host", "name resolution",
		"temporary failure in name resolution", "lookup ", "dns"}},
	{"dial_timeout", []string{"i/o timeout", "timeout exceeded",
		"deadline exceeded", "timeout waiting for", "timed out"}},
	{"reset", []string{"connection reset by peer", "reset by peer",
		"broken pipe", "forcibly closed"}},
	{"net_unreachable", []string{"network is unreachable", "host is unreachable",
		"no route to host", "cannot assign requested address"}},
	{"tls_handshake", []string{"tls:", "handshake", "certificate", "x509",
		"bad record mac", "alert", "processed invalid"}},
	{"quic_error", []string{"quic", "invalid packet", "connection id",
		"version negotiation"}},
	{"eof_cancel", []string{"unexpected eof", "eof", "context canceled",
		"context cancelled", "use of closed", "connection is closed"}},
}

// dialTimeoutRe is the distance form "dial tcp <addr> ... timeout" without ever
// matching bare "dial ". The bounded gap keeps the scan linear.
var dialTimeoutRe = regexp.MustCompile(`\bdial (?:tcp|udp)[^\n]{0,120}?\btimeout\b`)

// dialAddrRe captures the address token of a dial-style message. Only the port
// digits survive; the host portion is discarded at the byte level and never
// assigned to anything that outlives the match.
var dialAddrRe = regexp.MustCompile(`\bdial (?:tcp|udp) (` + pyNotSpace + `+)`)

// ClassifyFailure returns one of the seven specific class tokens, or "" for the
// `other` class.
func ClassifyFailure(text string) string {
	for _, row := range classRows {
		if row.name == "dial_timeout" && dialTimeoutRe.MatchString(text) {
			return row.name
		}
		for _, token := range row.tokens {
			if strings.Contains(text, token) {
				return row.name
			}
		}
	}
	return ""
}

// Tag rules are authoritative: an explicit inbound/component tag decides
// attribution before any protocol token is consulted. The bare `quic` token is a
// CLASS trigger only and never attributes a protocol.
var tagRules = [][2]string{{"vless-in", "Reality"}, {"hy2-in", "Hysteria2"}}

var tokenRules = [][2]string{
	{"hysteria2", "Hysteria2"}, {"hy2", "Hysteria2"}, {"reality", "Reality"},
}

// AttributeProtocol returns the closed protocol attribution for a message.
func AttributeProtocol(text string) string {
	for _, rule := range tagRules {
		if strings.Contains(text, rule[0]) {
			return rule[1]
		}
	}
	for _, rule := range tokenRules {
		if strings.Contains(text, rule[0]) {
			return rule[1]
		}
	}
	return "OTHER"
}

// portTable maps a destination port to its destination class. 853 is
// DNS-over-TLS, NOT DoH: DoH rides 443 by design and would be indistinguishable
// from ordinary HTTPS.
var portTable = map[int]string{
	443: "https443",
	80:  "http80",
	53:  "dns53",
	853: "dot853",
	25:  "smtpish",
	465: "smtpish",
	587: "smtpish",
}

// ExtractPort returns the destination port from a dial-style address token, or
// 0 with ok=false.
//
// Only digits are kept; the host portion is discarded here and never referenced
// again. The trailing punctuation strip exists because the address token is
// whitespace-delimited and log lines routinely append `,` or `;`.
func ExtractPort(text string) (int, bool) {
	for _, match := range dialAddrRe.FindAllStringSubmatch(text, -1) {
		token := strings.TrimRight(match[1], ":,;")
		idx := strings.LastIndex(token, ":")
		if idx < 0 {
			continue
		}
		digits := token[idx+1:]
		if digits == "" {
			continue
		}
		ascii := true
		for i := 0; i < len(digits); i++ {
			if digits[i] < '0' || digits[i] > '9' {
				ascii = false
				break
			}
		}
		if !ascii {
			continue
		}
		port, err := strconv.Atoi(digits)
		if err != nil {
			continue
		}
		if port >= 1 && port <= 65535 {
			return port, true
		}
	}
	return 0, false
}

// DestClassFor returns the destination class for a port. DCLS is populated only
// when a port was extracted, so a missing port yields "".
func DestClassFor(port int, havePort bool, text string) string {
	if !havePort {
		return ""
	}
	if strings.Contains(text, "quic") {
		return "quic"
	}
	if dcls, ok := portTable[port]; ok {
		return dcls
	}
	return "other"
}

// ClassifyEntry performs the full whitelist extraction for one normalised
// message. `other` plus fp is finalised by the aggregator, not here.
func ClassifyEntry(text string) Decision {
	failure := ClassifyFailure(text)
	proto := AttributeProtocol(text)
	port, havePort := ExtractPort(text)
	dcls := DestClassFor(port, havePort, text)
	return Decision{Cls: failure, Proto: proto, Port: port, HavePort: havePort, Dcls: dcls}
}

// Decision is the classification of one message. An empty Cls means the `other`
// class; the caller decides whether that becomes other+fp (eligible) or a drop.
type Decision struct {
	Cls      string
	Proto    string
	Port     int
	HavePort bool
	Dcls     string
}
