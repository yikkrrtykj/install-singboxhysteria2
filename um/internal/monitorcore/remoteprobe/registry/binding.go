package registry

// Frozen server-binding validation and the live proof shared by the
// provisioning lifecycle (sbox-cm/p6_provision.py): an intentionally invalid
// signed ingest request. `invalid_body` proves valid live authentication;
// `unauthorized` proves the retired secret failed authentication. No other
// result is a confirmation.

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/remoteprobe/wire"
)

// readBinding validates p6-server.json and the pinned public certificate.
func (p *Provisioner) readBinding() (Binding, error) {
	raw, err := p.readFile(filepath.Join(p.configDir, "p6-server.json"), 0o600, 0, 4096)
	if err != nil {
		return Binding{}, err
	}
	value, err := decodeJSON(raw)
	if err != nil {
		return Binding{}, provisionError(ErrBinding)
	}
	object, ok := value.(map[string]any)
	if !ok || !sameKeys(object, []string{"v", "server_id", "ingest_url", "certificate_sha256"}) ||
		!numberIsInt(object["v"], 1) {
		return Binding{}, provisionError(ErrBinding)
	}
	serverID, ok := object["server_id"].(string)
	if !ok || !hex32RE.MatchString(serverID) {
		return Binding{}, provisionError(ErrBinding)
	}
	certificatePinValue, ok := object["certificate_sha256"].(string)
	if !ok || !hex64RE.MatchString(certificatePinValue) {
		return Binding{}, provisionError(ErrBinding)
	}
	rawURL, ok := object["ingest_url"].(string)
	if !ok || len(rawURL) > 256 || !printableASCIIText(rawURL) {
		return Binding{}, provisionError(ErrBinding)
	}
	address, err := validateIngestURL(rawURL)
	if err != nil {
		return Binding{}, err
	}
	certificateRaw, err := p.readFile(filepath.Join(p.configDir, "p6-server.pem"), 0o640, p.gid, 32768)
	if err != nil {
		return Binding{}, err
	}
	if !asciiText(certificateRaw) {
		return Binding{}, provisionError(ErrBinding)
	}
	text := string(certificateRaw)
	if strings.Count(text, "-----BEGIN CERTIFICATE-----") != 1 || strings.Contains(text, "PRIVATE KEY") {
		return Binding{}, provisionError(ErrBinding)
	}
	block, _ := pem.Decode(certificateRaw)
	if block == nil || block.Type != "CERTIFICATE" {
		return Binding{}, provisionError(ErrBinding)
	}
	der := block.Bytes
	digest := sha256.Sum256(der)
	if hex.EncodeToString(digest[:]) != certificatePinValue {
		return Binding{}, provisionError(ErrBinding)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return Binding{}, provisionError(ErrBinding)
	}
	now := float64(p.now())
	if now < float64(certificate.NotBefore.Unix()) || now >= float64(certificate.NotAfter.Unix()) {
		return Binding{}, provisionError(ErrBinding)
	}
	matches := false
	for _, ip := range certificate.IPAddresses {
		if candidate, ok := netip.AddrFromSlice(ip); ok && candidate == address {
			matches = true
			break
		}
	}
	if !matches {
		return Binding{}, provisionError(ErrBinding)
	}
	return Binding{V: 1, ServerID: serverID, IngestURL: rawURL, CertificateSHA256: certificatePinValue}, nil
}

func printableASCIIText(value string) bool {
	for _, r := range value {
		if r <= 32 || r >= 127 {
			return false
		}
	}
	return true
}

// asciiText mirrors bytes.decode("ascii", errors="strict").
func asciiText(raw []byte) bool {
	for _, value := range raw {
		if value > 0x7f {
			return false
		}
	}
	return true
}

func validateIngestURL(raw string) (netip.Addr, error) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return netip.Addr{}, provisionError(ErrBinding)
	}
	if parsed.Scheme != "https" || parsed.User != nil || parsed.Path != wire.IngestPath ||
		parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
		return netip.Addr{}, provisionError(ErrBinding)
	}
	portText := parsed.Port()
	if portText == "" {
		return netip.Addr{}, provisionError(ErrBinding)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1024 || port > 65535 {
		return netip.Addr{}, provisionError(ErrBinding)
	}
	host := parsed.Hostname()
	if host == "" {
		return netip.Addr{}, provisionError(ErrBinding)
	}
	// urlsplit's hostname is a literal address; ipaddress refuses names.
	address, err := netip.ParseAddr(host)
	if err != nil || address.IsLoopback() || address.IsUnspecified() || address.IsMulticast() {
		return netip.Addr{}, provisionError(ErrBinding)
	}
	return address, nil
}

// certificatePin returns the SHA-256 pin of a PEM certificate's DER bytes, or
// "" when the document is not exactly one certificate.
func certificatePin(raw []byte) string {
	text := string(raw)
	if strings.Count(text, "-----BEGIN CERTIFICATE-----") != 1 || strings.Contains(text, "PRIVATE KEY") {
		return ""
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		return ""
	}
	digest := sha256.Sum256(block.Bytes)
	return hex.EncodeToString(digest[:])
}

// ProofHeaders builds the frozen proof challenge: an intentionally invalid body
// signed with the identity's live secret.
func ProofHeaders(probeID, secretHex string, now int64) (map[string]string, error) {
	secret, err := hex.DecodeString(secretHex)
	if err != nil || len(secret) != 32 {
		return nil, provisionError(ErrSchema)
	}
	run, err := randomHex(16)
	if err != nil {
		return nil, provisionError(ErrSchema)
	}
	raw := []byte("{}")
	digest := sha256.Sum256(raw)
	message := fmt.Sprintf("%s\n%s\n%s\n%s\n%d\n%s\n1\n%s",
		wire.Protocol, wire.IngestMethod, wire.IngestPath, probeID, now, run,
		hex.EncodeToString(digest[:]))
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(message))
	signature := hex.EncodeToString(mac.Sum(nil))
	return map[string]string{
		wire.HeaderProbeID:   probeID,
		wire.HeaderSentEpoch: strconv.FormatInt(now, 10),
		wire.HeaderRun:       run,
		wire.HeaderSeq:       "1",
		wire.HeaderSignature: signature,
		"Content-Type":       "application/json",
		"Content-Length":     "2",
	}, nil
}

// LiveProof sends the proof challenge to the loopback Monitor and checks the
// exact closed outcome: 400 invalid_body when the identity is live, 401
// unauthorized when the retired secret must fail.
func LiveProof(port int, probeID, secretHex string, active bool) bool {
	if port <= 0 || port > 65535 {
		return false
	}
	headers, err := ProofHeaders(probeID, secretHex, time.Now().Unix())
	if err != nil {
		return false
	}
	raw := []byte("{}")
	request, err := http.NewRequest(wire.IngestMethod,
		fmt.Sprintf("http://127.0.0.1:%d%s", port, wire.IngestPath),
		bytes.NewReader(raw))
	if err != nil {
		return false
	}
	for name, value := range headers {
		if name == "Content-Length" {
			continue
		}
		request.Header.Set(name, value)
	}
	client := &http.Client{Timeout: 3 * time.Second}
	response, err := client.Do(request)
	if err != nil {
		return false
	}
	defer func() { _ = response.Body.Close() }()
	content, err := io.ReadAll(io.LimitReader(response.Body, 257))
	if err != nil || len(content) > 256 {
		return false
	}
	var payload map[string]any
	decoder := json.NewDecoder(bytes.NewReader(content))
	decoder.UseNumber()
	if err := decoder.Decode(&payload); err != nil || len(payload) != 1 {
		return false
	}
	token, _ := payload["error"].(string)
	if active {
		return response.StatusCode == 400 && token == "invalid_body"
	}
	return response.StatusCode == 401 && token == "unauthorized"
}
