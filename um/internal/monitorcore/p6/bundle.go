package p6

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/pyval"
)

const (
	// MaxBundleBytes is the one-response in-memory bundle cap
	// (p6_bundle.py :: MAX_BUNDLE_BYTES).
	MaxBundleBytes int64 = 5 * 1024 * 1024
	// PartsFormat is the closed client-bundle parts document version.
	PartsFormat = "p6-client-bundle-parts/1"
	// MaxYAMLBytes bounds the generated Mihomo YAML.
	MaxYAMLBytes int64 = 32768
	// maxCertificateBytes bounds the packaged server certificate.
	maxCertificateBytes int64 = 16384
)

var (
	clientNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$`)
	yamlNamePattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,31}-mihomo\.yaml$`)
	hex32Pattern      = regexp.MustCompile(`^[0-9a-f]{32}$`)
	probeIDPattern    = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)
	secretPattern     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	printablePattern  = regexp.MustCompile(`^[ -~]{1,64}$`)
	displayKeySet     = []string{"client", "device", "location", "network_path"}
	partsBaseKeySet   = []string{"format", "yaml", "profile", "secret", "certificate", "artifact"}
	agentStringFields = []string{
		"mihomo_url", "reality_node", "hy2_node", "watched_group",
		"dns_host", "https_host", "egress_host", "vps_host",
	}
	agentIntFields = []string{"vps_port", "cadence", "cycle_deadline", "diagnostic_timeout"}
)

// agentKeySet is the closed Agent policy key set: the oracle compares
// canonical(agent) with canonical(expected), so an extra key is a refusal.
var agentKeySet = append(append([]string{}, agentStringFields...), agentIntFields...)

// validClientName is the canonical client/device name pattern shared by every
// Monitor web module (web/canonical_names.py). It is the ONLY source of the
// names that reach a filename or a header.
func validClientName(value string) bool { return clientNamePattern.MatchString(value) }

// ClientBundleYAMLName derives the canonical `<client>-mihomo.yaml` export name.
// The literal separator is deliberate: the pattern refuses every other spelling
// of the name so a caller cannot smuggle a second path or a wrong extension.
func ClientBundleYAMLName(client string) (string, error) {
	if !validClientName(client) {
		return "", errBundle()
	}
	return client + "-mihomo.yaml", nil
}

// ValidYAMLName reports whether name is the canonical `<client>-mihomo.yaml`
// spelling (p6_windows_bundle.py consumes this shape).
func ValidYAMLName(name string) bool { return yamlNamePattern.MatchString(name) }

// bundleReadme is the exact README.txt the oracle embeds. Its wording is part of
// the product contract (it tells the operator the package is sensitive, that the
// generic agent contains no profile/key, and that Windows software is a separate
// signed download); it is not decoration.
const bundleReadme = "客户端设备配置包\n\n" +
	"Sensitive: contains this device's proxy and P6 credentials.\n" +
	"Use only on the selected device. Enroll other devices separately.\n" +
	"Import the Mihomo YAML through your existing client.\n" +
	"The generic Agent zipapp requires Python 3.10+; it contains no profile/key.\n" +
	"Windows software is a separate administrator-published signed download.\n" +
	"Download it from the Monitor device panel; extract and run P6Setup.exe.\n" +
	"Select this device Bundle in the graphical manager. Lab software is test-only.\n" +
	"The Windows installer verifies local controller/node binding\n" +
	"and artifact digest, then import profile.json, ingest.key and server.pem\n" +
	"into native protected storage. Never install server.pem in the system CA store.\n" +
	"Profile defaults: loopback controller 127.0.0.1:9090; canonical Reality/Hysteria2 nodes.\n" +
	"Do not assume these defaults prove your installed Clash controller is configured.\n" +
	"Server TLS private key is deliberately absent.\n"

// AssembleBundle builds the one-response in-memory device bundle. generic must be
// the bytes read from the SAME verified artifact manifest carried by parts; the
// recheck here contains a concurrent artifact upgrade between the artifact read
// and the credential RPC. The result must never be serialised into a JSON/error
// response or a web cache.
func AssembleBundle(name, device string, parts any, generic []byte) ([]byte, error) {
	bundle, err := assembleBundle(name, device, parts, generic)
	if err != nil {
		return nil, errBundle()
	}
	return bundle, nil
}

func assembleBundle(name, device string, parts any, generic []byte) ([]byte, error) {
	if !validClientName(name) || !validClientName(device) {
		return nil, errInsecure
	}
	partsValue, err := valueFromAny(parts)
	if err != nil {
		return nil, err
	}
	partsObject, ok := jsonObject(partsValue)
	if !ok {
		return nil, errInsecure
	}
	hasDisplay := false
	if _, present := objectGet(partsObject, "display"); present {
		hasDisplay = true
	}
	expectedPartsLen := len(partsBaseKeySet)
	if hasDisplay {
		expectedPartsLen++
	}
	if partsObject.Len() != expectedPartsLen {
		return nil, errInsecure
	}
	for _, key := range partsBaseKeySet {
		if _, present := objectGet(partsObject, key); !present {
			return nil, errInsecure
		}
	}
	format, ok := jsonString(partsObject.Get("format"))
	if !ok || format != PartsFormat {
		return nil, errInsecure
	}

	artifactValue, _ := objectGet(partsObject, "artifact")
	manifest, err := manifestFromValue(artifactValue)
	if err != nil {
		return nil, err
	}
	if int64(len(generic)) > maxArtifactBytes ||
		int64(len(generic)) != manifest.Size ||
		sha256Hex(generic) != manifest.SHA256 {
		return nil, errInsecure
	}

	yamlText, ok := jsonString(partsObject.Get("yaml"))
	if !ok || yamlText == "" || int64(len(yamlText)) > MaxYAMLBytes || !utf8.ValidString(yamlText) {
		return nil, errInsecure
	}
	secret, ok := jsonString(partsObject.Get("secret"))
	if !ok || !secretPattern.MatchString(secret) {
		return nil, errInsecure
	}
	certificate, ok := jsonString(partsObject.Get("certificate"))
	if !ok || !isASCII(certificate) || int64(len(certificate)) > maxCertificateBytes ||
		strings.Contains(certificate, "PRIVATE KEY") {
		return nil, errInsecure
	}
	profileValue, _ := objectGet(partsObject, "profile")
	if err := validateProfile(profileValue, certificate); err != nil {
		return nil, err
	}

	metadata := pyval.NewObject()
	metadata.Set("v", pyval.VInt(1))
	metadata.Set("client", pyval.VString(name))
	metadata.Set("device", pyval.VString(device))
	metadata.Set("artifact", manifest.asValue())
	metadata.Set("kind", pyval.VString("source-foundation"))
	if hasDisplay {
		displayValue, _ := objectGet(partsObject, "display")
		display, ok := jsonObject(displayValue)
		if !ok || !hasExactKeys(display, displayKeySet...) {
			return nil, errInsecure
		}
		client, ok := jsonString(display.Get("client"))
		if !ok || client != name {
			return nil, errInsecure
		}
		displayDevice, ok := jsonString(display.Get("device"))
		if !ok || displayDevice != device {
			return nil, errInsecure
		}
		location, ok := jsonString(display.Get("location"))
		if !ok || !printablePattern.MatchString(location) {
			return nil, errInsecure
		}
		networkPath, ok := jsonString(display.Get("network_path"))
		if !ok || !printablePattern.MatchString(networkPath) {
			return nil, errInsecure
		}
		metadata.Set("v", pyval.VInt(2))
		metadata.Set("location", pyval.VString(location))
		metadata.Set("network_path", pyval.VString(networkPath))
	}

	canonicalProfile, err := encodeCanonical(profileValue)
	if err != nil {
		return nil, err
	}
	canonicalManifest, err := encodeCanonical(manifest.asValue())
	if err != nil {
		return nil, err
	}
	canonicalMetadata, err := encodeCanonical(&pyval.Value{Kind: pyval.KindObject, O: metadata})
	if err != nil {
		return nil, err
	}

	files := map[string][]byte{
		name + "-mihomo.yaml": []byte(yamlText),
		"profile.json":        append(canonicalProfile, '\n'),
		"ingest.key":          []byte(secret + "\n"),
		"server.pem":          []byte(certificate),
		"agent/p6-agent.pyz":  generic,
		"agent/artifact.json": append(canonicalManifest, '\n'),
		"bundle.json":         append(canonicalMetadata, '\n'),
		"README.txt":          []byte(bundleReadme),
	}
	names := make([]string, 0, len(files))
	for filename := range files {
		names = append(names, filename)
	}
	sort.Strings(names)
	entries := make([]zipEntry, 0, len(names))
	for _, filename := range names {
		if !isASCII(filename) {
			return nil, errInsecure
		}
		entries = append(entries, zipEntry{
			name:         filename,
			data:         files[filename],
			externalAttr: uint32(0o100600) << 16,
		})
	}
	bundle, err := buildStoredZip(entries)
	if err != nil {
		return nil, err
	}
	if int64(len(bundle)) > MaxBundleBytes {
		return nil, errTooLarge
	}
	return bundle, nil
}

// YAMLFromParts extracts the validated canonical Mihomo YAML from a decoded
// client.bundle parts document. The Windows-bundle and quality paths consume the
// SAME parts; it is re-validated here rather than trusted from the caller.
func YAMLFromParts(parts any) ([]byte, error) {
	partsValue, err := valueFromAny(parts)
	if err != nil {
		return nil, err
	}
	partsObject, ok := jsonObject(partsValue)
	if !ok {
		return nil, errInsecure
	}
	format, ok := jsonString(partsObject.Get("format"))
	if !ok || format != PartsFormat {
		return nil, errInsecure
	}
	yamlText, ok := jsonString(partsObject.Get("yaml"))
	if !ok || yamlText == "" || int64(len(yamlText)) > MaxYAMLBytes || !utf8.ValidString(yamlText) {
		return nil, errInsecure
	}
	return []byte(yamlText), nil
}

// validateProfile mirrors p6_bundle.validate_profile: the closed generated
// profile shape, the canonical Agent policy constants, the embedded certificate
// fingerprint and a real TLS-verifiable certificate. Server packaging
// deliberately does not import the Agent runtime; this is the server-side slice.
func validateProfile(value *pyval.Value, certificate string) error {
	profile, ok := jsonObject(value)
	if !ok || !hasExactKeys(profile, "v", "server_id", "probe_id", "ingest_url", "certificate_sha256", "agent") {
		return errInsecure
	}
	version, ok := jsonInt(profile.Get("v"))
	if !ok || version != 1 {
		return errInsecure
	}
	serverID, ok := jsonString(profile.Get("server_id"))
	if !ok || !hex32Pattern.MatchString(serverID) {
		return errInsecure
	}
	probeID, ok := jsonString(profile.Get("probe_id"))
	if !ok || !probeIDPattern.MatchString(probeID) {
		return errInsecure
	}
	fingerprint, ok := jsonString(profile.Get("certificate_sha256"))
	if !ok || !hex64Pattern.MatchString(fingerprint) {
		return errInsecure
	}
	ingestURL, ok := jsonString(profile.Get("ingest_url"))
	if !ok || len(ingestURL) > 256 || !printableASCII(ingestURL) {
		return errInsecure
	}
	hostname, err := validateIngestURL(ingestURL)
	if err != nil {
		return errInsecure
	}
	agentValue, _ := objectGet(profile, "agent")
	agent, ok := jsonObject(agentValue)
	if !ok || !hasExactKeys(agent, agentKeySet...) {
		return errInsecure
	}
	expectedString := map[string]string{
		"mihomo_url":    "http://127.0.0.1:9090",
		"reality_node":  "Reality",
		"hy2_node":      "Hysteria2",
		"watched_group": "自动选择",
		"dns_host":      "dns.google",
		"https_host":    "www.gstatic.com",
		"egress_host":   "iplark.com",
		"vps_host":      hostname,
	}
	for _, field := range agentStringFields {
		got, ok := jsonString(agent.Get(field))
		if !ok || got != expectedString[field] {
			return errInsecure
		}
	}
	expectedInt := map[string]int64{
		"cadence":            60,
		"cycle_deadline":     20,
		"diagnostic_timeout": 5,
	}
	for _, field := range agentIntFields {
		got, ok := jsonInt(agent.Get(field))
		if !ok {
			return errInsecure
		}
		if field == "vps_port" {
			if got < 1 || got > 65535 {
				return errInsecure
			}
			continue
		}
		if expected, present := expectedInt[field]; !present || got != expected {
			return errInsecure
		}
	}
	if err := validateCertificate(certificate, fingerprint); err != nil {
		return errInsecure
	}
	return nil
}

// validateIngestURL mirrors the oracle's urlsplit + ipaddress gate and returns
// the hostname the Agent policy pins.
func validateIngestURL(raw string) (string, error) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if parsed.Scheme != "https" || parsed.User != nil ||
		parsed.RawQuery != "" || parsed.Fragment != "" ||
		parsed.Path != "/api/v1/remote-probes/ingest" || parsed.RawPath != "" {
		return "", errInsecure
	}
	portText := parsed.Port()
	if portText == "" {
		return "", errInsecure
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1024 || port > 65535 {
		return "", errInsecure
	}
	hostname := parsed.Hostname()
	address := net.ParseIP(hostname)
	if address == nil ||
		address.IsLoopback() || address.IsUnspecified() || address.IsMulticast() {
		return "", errInsecure
	}
	return hostname, nil
}

// validateCertificate mirrors the oracle's three certificate checks: exactly one
// BEGIN marker, SHA-256 over the DER equal to the pinned fingerprint, and a
// certificate whose PEM a TLS context could actually load.
func validateCertificate(certificate, fingerprint string) error {
	if strings.Count(certificate, "-----BEGIN CERTIFICATE-----") != 1 {
		return errInsecure
	}
	block, rest := pem.Decode([]byte(certificate))
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return errInsecure
	}
	if sha256Hex(block.Bytes) != fingerprint {
		return errInsecure
	}
	if _, err := x509.ParseCertificate(block.Bytes); err != nil {
		return errInsecure
	}
	return nil
}

func printableASCII(text string) bool {
	for _, r := range text {
		if r <= 32 || r >= 127 {
			return false
		}
	}
	return true
}
