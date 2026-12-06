package probe

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// probeRunner runs one probe for a slot.
type probeRunner interface {
	run(spec any) Slot
}

// defaultWorker returns the production worker for a slot.
func defaultWorker(slot string) workerFunc {
	switch slot {
	case "dns":
		return func(spec any) Slot { return runDNS(spec) }
	case "https":
		return func(spec any) Slot { return runHTTPS(spec) }
	case "udp":
		return func(spec any) Slot { return runUDP(spec) }
	case "egress":
		return func(spec any) Slot { return runEgress(spec) }
	}
	return func(any) Slot { return probeSlot(ErrorUnavailable) }
}

// elapsedMS measures one probe's duration in milliseconds.
func elapsedMS(started time.Time) float64 {
	return float64(time.Since(started)) / float64(time.Millisecond)
}

// classifyClientError maps a transport failure to the closed vocabulary.
//
// The error is consumed for its TYPE only: its message is never inspected,
// formatted or propagated, so no free text can ride it toward a slot. That is the
// difference between a probe that reports `tls_failed` and one that leaks a
// hostname, a certificate subject or a resolver address.
func classifyClientError(err error) string {
	if err == nil {
		return ErrorNone
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return ErrorDNSFailed
	}
	var certErr *tls.CertificateVerificationError
	if errors.As(err, &certErr) {
		return ErrorTLSFailed
	}
	var recordErr tls.RecordHeaderError
	if errors.As(err, &recordErr) {
		return ErrorTLSFailed
	}
	var unknownAuthority x509.UnknownAuthorityError
	if errors.As(err, &unknownAuthority) {
		return ErrorTLSFailed
	}
	var hostnameErr x509.HostnameError
	if errors.As(err, &hostnameErr) {
		return ErrorTLSFailed
	}
	var invalidCert x509.CertificateInvalidError
	if errors.As(err, &invalidCert) {
		return ErrorTLSFailed
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return ErrorTimeout
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return ErrorTimeout
	}
	if isProtocolError(err) {
		return ErrorProtocolFailed
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return ErrorConnectFailed
	}
	if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
		return ErrorProtocolFailed
	}
	return ErrorUnavailable
}

// isProtocolError recognises HTTP framing failures, which are a protocol problem
// rather than a connectivity one.
func isProtocolError(err error) bool {
	text := err.Error()
	// Only the TYPE is used; matching on a small set of framing markers is the
	// cheapest way to keep http's own error values out of the vocabulary without
	// importing an unexported type.
	for _, marker := range []string{
		"malformed HTTP", "unexpected EOF", "http: server closed",
		"unsupported protocol scheme", "invalid header",
	} {
		if strings.Contains(text, marker) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// DNS
// ---------------------------------------------------------------------------

// runDNS probes the system resolver.
//
// The RESOLVED ADDRESSES ARE DISCARDED unexamined: only the fact of success is
// reported, so no resolved address can ever ride toward a persistence boundary
// through this slot.
func runDNS(raw any) Slot {
	spec, ok := raw.(*DnsProbeSpec)
	if !ok || spec == nil {
		return probeSlot(ErrorUnavailable)
	}
	started := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(),
		time.Duration(spec.TimeoutSeconds*float64(time.Second)))
	defer cancel()
	answers, err := net.DefaultResolver.LookupHost(ctx, spec.Hostname)
	if err != nil {
		return finishSlot(elapsedMS(started), classifyClientError(err))
	}
	if len(answers) == 0 {
		return finishSlot(elapsedMS(started), ErrorDNSFailed)
	}
	return finishSlot(elapsedMS(started), ErrorNone)
}

// ---------------------------------------------------------------------------
// HTTPS
// ---------------------------------------------------------------------------

// httpsGet performs one direct-egress GET.
//
// The transport has Proxy explicitly nil: http.client never consults
// HTTP_PROXY/HTTPS_PROXY and neither does this, because a probe that silently rode
// a proxy would be measuring the proxy. TLS verification is structurally on --
// there is no field that can disable it, and Cafile can only replace the trust
// store that is consulted, narrowing what is trusted rather than bypassing it.
func httpsGet(host string, port int, path, serverName, cafile string, timeout float64, readCap int) (int, []byte, error) {
	dialer := &net.Dialer{Timeout: time.Duration(timeout * float64(time.Second))}
	address := net.JoinHostPort(host, strconv.Itoa(port))
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if serverName != "" {
		tlsConfig.ServerName = serverName
	} else {
		tlsConfig.ServerName = host
	}
	if cafile != "" {
		pool := x509.NewCertPool()
		pem, err := readCertFile(cafile)
		if err != nil {
			return 0, nil, err
		}
		if !pool.AppendCertsFromPEM(pem) {
			return 0, nil, errors.New("probe: cafile holds no certificate")
		}
		tlsConfig.RootCAs = pool
	}
	transport := &http.Transport{
		Proxy:               nil,
		DisableKeepAlives:   true,
		TLSClientConfig:     tlsConfig,
		TLSHandshakeTimeout: time.Duration(timeout * float64(time.Second)),
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, address)
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		Timeout:   time.Duration(timeout * float64(time.Second)),
		CheckRedirect: func(*http.Request, []*http.Request) error {
			// A redirect is not the status the contract asked for. Following it
			// would make the observed status depend on where the endpoint points
			// today, which is exactly the kind of drift the frozen 200-only
			// contract exists to prevent.
			return http.ErrUseLastResponse
		},
	}
	request, err := http.NewRequest(http.MethodGet, "https://"+address+path, nil)
	if err != nil {
		return 0, nil, err
	}
	request.Host = host
	response, err := client.Do(request)
	if err != nil {
		return 0, nil, err
	}
	defer response.Body.Close()
	var body []byte
	if readCap >= 0 {
		body, err = io.ReadAll(io.LimitReader(response.Body, int64(readCap)))
		if err != nil {
			return response.StatusCode, nil, err
		}
	}
	return response.StatusCode, body, nil
}

// runHTTPS probes a plain TCP+TLS+HTTPS round trip. No body is read at all: the
// success contract is the status code, so no response byte can travel anywhere.
func runHTTPS(raw any) Slot {
	spec, ok := raw.(*HttpsProbeSpec)
	if !ok || spec == nil {
		return probeSlot(ErrorUnavailable)
	}
	started := time.Now()
	status, _, err := httpsGet(spec.Host, spec.Port, spec.Path, spec.ServerHostname,
		spec.Cafile, spec.TimeoutSeconds, -1)
	if err != nil {
		return finishSlot(elapsedMS(started), classifyClientError(err))
	}
	if _, allowed := spec.AllowedStatus[status]; !allowed {
		return finishSlot(elapsedMS(started), ErrorBadResponse)
	}
	return finishSlot(elapsedMS(started), ErrorNone)
}

// ---------------------------------------------------------------------------
// Egress
// ---------------------------------------------------------------------------

// runEgress probes the public egress address.
func runEgress(raw any) Slot {
	spec, ok := raw.(*EgressProbeSpec)
	if !ok || spec == nil {
		return egressSlot(ErrorUnavailable)
	}
	started := time.Now()
	status, body, err := httpsGet(spec.Host, spec.Port, spec.Path, spec.ServerHostname,
		spec.Cafile, spec.TimeoutSeconds, spec.MaxBodyBytes+1)
	var code string
	var address *string
	switch {
	case err != nil:
		code = classifyClientError(err)
	case !statusAllowed(spec.AllowedStatus, status):
		code = ErrorBadResponse
	case len(body) > spec.MaxBodyBytes:
		// An oversized answer is a transport lie: the endpoint promised one
		// short address and sent more.
		code = ErrorBadResponse
	default:
		address, code = parseEgressAnswer(body)
	}
	slot := finishSlot(elapsedMS(started), code)
	if code == ErrorNone {
		slot.IP = address
	}
	return slot
}

func statusAllowed(allowed map[int]struct{}, status int) bool {
	_, ok := allowed[status]
	return ok
}

// parseEgressAnswer enforces the strict answer contract: decodable text that IS
// exactly one canonical GLOBAL UNICAST literal.
func parseEgressAnswer(body []byte) (*string, string) {
	if !utf8.Valid(body) {
		return nil, ErrorParseFailed
	}
	text := strings.TrimSpace(string(body))
	canonical := canonicalIP(&text)
	if canonical == nil {
		return nil, ErrorParseFailed
	}
	return canonical, ErrorNone
}

// ---------------------------------------------------------------------------
// UDP
// ---------------------------------------------------------------------------

// udpEncodeQuery builds one A/IN query for hostname.
func udpEncodeQuery(hostname string, queryID uint16) ([]byte, bool) {
	if hostname == "" || !isASCII(hostname) {
		return nil, false
	}
	labels := strings.Split(hostname, ".")
	if len(labels) > 126 {
		return nil, false
	}
	var name []byte
	for _, label := range labels {
		if len(label) < 1 || len(label) > 63 {
			return nil, false
		}
		name = append(name, byte(len(label)))
		name = append(name, label...)
	}
	name = append(name, 0)
	packet := make([]byte, 12)
	binary.BigEndian.PutUint16(packet[0:], queryID)
	binary.BigEndian.PutUint16(packet[2:], 0x0100) // RD
	binary.BigEndian.PutUint16(packet[4:], 1)      // QDCOUNT
	packet = append(packet, name...)
	packet = append(packet, 0, 1, 0, 1) // QTYPE=A, QCLASS=IN
	return packet, true
}

// udpClassifyReply returns the closed code for one received datagram. A zero code
// means the round-trip contract is satisfied.
//
// `question` is the exact qname+QTYPE+QCLASS bytes we sent: RFC 1035 echoes the
// question in every reply, so the echo is checked verbatim. An answer to somebody
// else's question is not OUR round trip, however valid it looks.
func udpClassifyReply(data []byte, queryID uint16, maxBytes int, question []byte) string {
	if len(data) > maxBytes {
		return ErrorBadResponse
	}
	if len(data) < 12 {
		return ErrorProtocolFailed
	}
	rid := binary.BigEndian.Uint16(data[0:])
	flags := binary.BigEndian.Uint16(data[2:])
	qd := binary.BigEndian.Uint16(data[4:])
	if rid != queryID || (flags&0x8000) == 0 || qd != 1 {
		return ErrorProtocolFailed
	}
	end := 12 + len(question)
	if len(data) < end || string(data[12:end]) != string(question) {
		return ErrorProtocolFailed
	}
	if flags&0x0200 != 0 {
		// TC: a truncated answer proves nothing.
		return ErrorBadResponse
	}
	if flags&0x000F != 0 {
		// Non-NOERROR: the endpoint contract is broken.
		return ErrorBadResponse
	}
	return ErrorNone
}

// runUDP probes a bounded UDP DNS round trip.
//
// A successful send proves nothing and is never reported as health: silence on the
// return path is exactly this probe's failure mode. The reply is bound to the
// CONFIGURED peer (a connected datagram socket) and to the exact question bytes we
// sent, so neither a stray nor an answer to somebody else's query can score a false
// positive.
func runUDP(raw any) Slot {
	spec, ok := raw.(*UdpProbeSpec)
	if !ok || spec == nil {
		return probeSlot(ErrorUnavailable)
	}
	started := time.Now()
	var idBytes [2]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return finishSlot(elapsedMS(started), ErrorUnavailable)
	}
	queryID := binary.BigEndian.Uint16(idBytes[:])
	packet, ok := udpEncodeQuery(spec.QueryHostname, queryID)
	if !ok {
		return finishSlot(elapsedMS(started), ErrorProtocolFailed)
	}
	question := packet[12:]
	address := net.JoinHostPort(spec.ResolverHost, strconv.Itoa(spec.ResolverPort))
	conn, err := net.Dial("udp", address)
	if err != nil {
		return finishSlot(elapsedMS(started), ErrorConnectFailed)
	}
	defer conn.Close()
	deadline := started.Add(time.Duration(spec.TimeoutSeconds * float64(time.Second)))
	if err := conn.SetDeadline(deadline); err != nil {
		return finishSlot(elapsedMS(started), ErrorUnavailable)
	}
	if _, err := conn.Write(packet); err != nil {
		return finishSlot(elapsedMS(started), classifyClientError(err))
	}
	buf := make([]byte, spec.MaxResponseBytes+1)
	n, err := conn.Read(buf)
	if err != nil {
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			return finishSlot(elapsedMS(started), ErrorTimeout)
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return finishSlot(elapsedMS(started), ErrorTimeout)
		}
		// ICMP port-unreachable against the connected peer: the return path was
		// refused outright.
		if isConnectionRefused(err) {
			return finishSlot(elapsedMS(started), ErrorConnectFailed)
		}
		return finishSlot(elapsedMS(started), classifyClientError(err))
	}
	// STRICT first-reply adjudication: the answer's contract (peer, id, question
	// echo, header shape, flags) is decided on the datagram that arrives, not on a
	// re-listen loop a noisy or hostile peer could use to stall the slot.
	return finishSlot(elapsedMS(started), udpClassifyReply(buf[:n], queryID, spec.MaxResponseBytes, question))
}

// isConnectionRefused recognises the ICMP-refused shape across platforms.
func isConnectionRefused(err error) bool {
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		if opErr.Err != nil && strings.Contains(opErr.Err.Error(), "refused") {
			return true
		}
	}
	return strings.Contains(err.Error(), "refused")
}

func isASCII(text string) bool {
	for i := 0; i < len(text); i++ {
		if text[i] >= 0x80 {
			return false
		}
	}
	return true
}
