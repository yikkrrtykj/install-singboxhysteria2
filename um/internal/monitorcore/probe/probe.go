// Package probe is the Go port of the outbound probe engine: four bounded,
// unprivileged, closed-schema checks that answer whether this host's system
// resolver resolves, whether a plain TCP+TLS+HTTPS round trip succeeds, whether a
// verifiable UDP request/response return path exists, and what the current public
// egress address is.
//
// The engine is DARK by default and that is the most important property here. It
// carries NO endpoint of its own: every target must be injected explicitly, and an
// empty target set produces four `unavailable` slots with ZERO network I/O. A
// silent fallback to compiled endpoints would turn a test misconfiguration into
// real public traffic, so there is no fallback to write.
//
// The output is a CLOSED object, never free text. Exception messages, response
// bodies, resolved addresses and peer addresses have no field to travel in:
// `error_code` is a frozen nine-member vocabulary, and the only string an `ok`
// probe may emit beyond that vocabulary is the canonical form of a PUBLIC, GLOBAL
// UNICAST egress address. That judgement lives in exactly one place (canonicalIP),
// which the answer parser, the final normalize gate and the change judgement all
// pass through, so the three cannot disagree about what a public address is.
//
// Nothing here is wired into the production service in G2-A: no caller exists, and
// the HTTP routes that would publish probe health are G2-B's.
package probe

import (
	"net/netip"
	"regexp"
)

// ResultVersion is the closed result schema version.
const ResultVersion = 1

// Statuses.
const (
	StatusOK     = "ok"
	StatusFailed = "failed"
)

// The frozen closed error vocabulary. Nothing outside it can become an
// error_code: every builder passes its value through the gate and coerces
// anything unrecognised to ErrorUnavailable.
const (
	ErrorNone           = "NONE"
	ErrorTimeout        = "timeout"
	ErrorDNSFailed      = "dns_failed"
	ErrorConnectFailed  = "connect_failed"
	ErrorTLSFailed      = "tls_failed"
	ErrorBadResponse    = "bad_response"
	ErrorProtocolFailed = "protocol_failed"
	ErrorParseFailed    = "parse_failed"
	ErrorUnavailable    = "unavailable"
)

// ErrorCodes is the vocabulary as a set.
var ErrorCodes = map[string]struct{}{
	ErrorNone: {}, ErrorTimeout: {}, ErrorDNSFailed: {},
	ErrorConnectFailed: {}, ErrorTLSFailed: {}, ErrorBadResponse: {},
	ErrorProtocolFailed: {}, ErrorParseFailed: {}, ErrorUnavailable: {},
}

// Slots are the four probe slots, in the fixed order the result carries them.
var Slots = []string{"dns", "https", "udp", "egress"}

// Egress-change verdicts.
const (
	ChangeUnchanged = "unchanged"
	ChangeChanged   = "changed"
	ChangeUnknown   = "unknown"
)

// Per-probe budgets, in seconds. These are the probe budgets themselves; the
// production cadence is the scheduler's decision.
const (
	DNSTimeoutSeconds    = 2.0
	HTTPSTimeoutSeconds  = 5.0
	UDPTimeoutSeconds    = 3.0
	EgressTimeoutSeconds = 5.0
	// CycleDeadlineSeconds is the cycle-wide absolute deadline.
	CycleDeadlineSeconds = 12.0
)

// HTTPBodyReadCap bounds a body that the contract does not consume.
const HTTPBodyReadCap = 65536

// UDPDefaultMaxReply is the default reply bound for the DNS round trip.
const UDPDefaultMaxReply = 2048

// cycleIDRe is the ONLY shape a caller-supplied cycle id may have: exactly what
// the engine itself generates. Anything else is replaced, so no caller free text
// can widen the result schema.
var cycleIDRe = regexp.MustCompile(`\A[0-9a-f]{32}\z`)

// Slot is one closed probe observation.
//
// LatencyMS is a pointer because "failed" has no latency and the schema must not
// grow a zero that a consumer could read as a measurement. IP is a pointer for the
// same reason, and it is populated only on the egress slot.
type Slot struct {
	Status    string
	LatencyMS *int64
	ErrorCode string
	IP        *string
}

// Result is the closed cycle result: always all seven top-level keys and one
// complete slot per probe, so a partial "exception text plus half a struct" is
// unconstructible.
type Result struct {
	V       int
	Epoch   float64
	CycleID string
	Slots   map[string]Slot
}

// ---------------------------------------------------------------------------
// spec construction
// ---------------------------------------------------------------------------

// SpecError is a build-time refusal. It is raised by the caller's own
// construction, never by the cycle entry point.
type SpecError struct {
	Field string
}

func (e *SpecError) Error() string { return "probe spec: " + e.Field }

func requirePositiveTimeout(value float64, name string) (float64, error) {
	if !(value > 0 && value < 3600.0) {
		return 0, &SpecError{Field: name + " out of range"}
	}
	return value, nil
}

func requireText(value, name string, maxLen int) error {
	if value == "" || len(value) > maxLen {
		return &SpecError{Field: name + " must be a non-empty short string"}
	}
	return nil
}

func requireInt(value, low, high int, name string) error {
	if value < low || value > high {
		return &SpecError{Field: name + " out of range"}
	}
	return nil
}

// requireIPLiteral enforces a NUMERIC IP literal. No resolver is ever involved:
// the UDP slot must prove the return path for a KNOWN peer, never duplicate the
// system-resolver slot's work.
func requireIPLiteral(value, name string) (string, error) {
	addr, err := netip.ParseAddr(value)
	if err != nil {
		return "", &SpecError{Field: name + " must be a numeric IP literal"}
	}
	return addr.String(), nil
}

func requireStatuses(value map[int]struct{}, name string) (map[int]struct{}, error) {
	if len(value) == 0 {
		return nil, &SpecError{Field: name + " must be a non-empty set of HTTP status ints"}
	}
	for status := range value {
		if status < 100 || status > 599 {
			return nil, &SpecError{Field: name + " must be a non-empty set of HTTP status ints"}
		}
	}
	return value, nil
}

// DnsProbeSpec is a system-resolver probe.
type DnsProbeSpec struct {
	Hostname       string
	TimeoutSeconds float64
}

// NewDnsProbeSpec validates and builds a DNS spec.
func NewDnsProbeSpec(hostname string) (DnsProbeSpec, error) {
	if err := requireText(hostname, "hostname", 253); err != nil {
		return DnsProbeSpec{}, err
	}
	return DnsProbeSpec{Hostname: hostname, TimeoutSeconds: DNSTimeoutSeconds}, nil
}

// HttpsProbeSpec is a direct-egress HTTPS probe. TLS verification is
// structurally on: there is no field that can disable it, and Cafile can only
// REPLACE the trust store (narrowing what is trusted), never bypass it.
type HttpsProbeSpec struct {
	Host           string
	Port           int
	Path           string
	TimeoutSeconds float64
	AllowedStatus  map[int]struct{}
	Cafile         string
	ServerHostname string
}

// NewHttpsProbeSpec validates and builds an HTTPS spec.
func NewHttpsProbeSpec(host string, port int, path string) (HttpsProbeSpec, error) {
	if err := requireText(host, "host", 253); err != nil {
		return HttpsProbeSpec{}, err
	}
	if err := requireInt(port, 1, 65535, "port"); err != nil {
		return HttpsProbeSpec{}, err
	}
	if err := requireText(path, "path", 2048); err != nil {
		return HttpsProbeSpec{}, err
	}
	statuses, err := requireStatuses(map[int]struct{}{200: {}}, "allowed_statuses")
	if err != nil {
		return HttpsProbeSpec{}, err
	}
	return HttpsProbeSpec{
		Host: host, Port: port, Path: path,
		TimeoutSeconds: HTTPSTimeoutSeconds, AllowedStatus: statuses,
	}, nil
}

// UdpProbeSpec is a bounded UDP DNS round trip.
type UdpProbeSpec struct {
	ResolverHost     string
	QueryHostname    string
	ResolverPort     int
	TimeoutSeconds   float64
	MaxResponseBytes int
}

// NewUdpProbeSpec validates and builds a UDP spec.
func NewUdpProbeSpec(resolverHost, queryHostname string, resolverPort int) (UdpProbeSpec, error) {
	canonical, err := requireIPLiteral(resolverHost, "resolver_host")
	if err != nil {
		return UdpProbeSpec{}, err
	}
	if err := requireText(queryHostname, "query_hostname", 253); err != nil {
		return UdpProbeSpec{}, err
	}
	if err := requireInt(resolverPort, 1, 65535, "resolver_port"); err != nil {
		return UdpProbeSpec{}, err
	}
	return UdpProbeSpec{
		ResolverHost: canonical, QueryHostname: queryHostname,
		ResolverPort: resolverPort, TimeoutSeconds: UDPTimeoutSeconds,
		MaxResponseBytes: UDPDefaultMaxReply,
	}, nil
}

// EgressProbeSpec is the public egress address probe: the ONLY slot allowed to
// emit an IP string, and only the canonical form of a PUBLIC, GLOBAL UNICAST
// answer the endpoint gave.
type EgressProbeSpec struct {
	Host           string
	Port           int
	Path           string
	TimeoutSeconds float64
	AllowedStatus  map[int]struct{}
	MaxBodyBytes   int
	Cafile         string
	ServerHostname string
}

// NewEgressProbeSpec validates and builds an egress spec.
func NewEgressProbeSpec(host string, port int, path string) (EgressProbeSpec, error) {
	if err := requireText(host, "host", 253); err != nil {
		return EgressProbeSpec{}, err
	}
	if err := requireInt(port, 1, 65535, "port"); err != nil {
		return EgressProbeSpec{}, err
	}
	if err := requireText(path, "path", 2048); err != nil {
		return EgressProbeSpec{}, err
	}
	statuses, err := requireStatuses(map[int]struct{}{200: {}}, "allowed_statuses")
	if err != nil {
		return EgressProbeSpec{}, err
	}
	return EgressProbeSpec{
		Host: host, Port: port, Path: path,
		TimeoutSeconds: EgressTimeoutSeconds, AllowedStatus: statuses,
		MaxBodyBytes: 64,
	}, nil
}

// Targets is the explicit, injectable endpoint policy. Every slot defaults to
// nil, which is "not configured" and therefore dark.
type Targets struct {
	DNS    *DnsProbeSpec
	HTTPS  *HttpsProbeSpec
	UDP    *UdpProbeSpec
	Egress *EgressProbeSpec
}

// Configured reports whether any slot is armed. An unarmed target set is the dark
// state: four unavailable slots and zero network I/O.
func (t *Targets) Configured() bool {
	if t == nil {
		return false
	}
	return t.DNS != nil || t.HTTPS != nil || t.UDP != nil || t.Egress != nil
}

// ProductionEndpoints is the reviewed endpoint set.
//
// Every slot is a target/status PAIR that can actually produce positive evidence:
//
//   - DNS: one.one.one.one through the system resolver.
//   - HTTPS: https://1.1.1.1/cdn-cgi/trace, which answers 200. The bare root
//     answers 301 and the contract is 200-only, so the root path could never
//     produce evidence -- it failed every cycle with bad_response however healthy
//     the network was. The host stays a numeric literal so this slot never
//     re-tests the resolver (the DNS slot owns that).
//   - UDP: one A/IN query for example.com to 1.1.1.1:53. The engine evidences the
//     round trip ONLY on NOERROR and RFC 6761 requires .invalid to be NXDOMAIN, so
//     the previous query name was deterministically wrong; a resolver that
//     answered it was lying.
//   - Egress: https://api.ipify.org/, 200, one plain-text global unicast address,
//     64-byte body cap.
type ProductionEndpoints struct {
	DNSHostname      string
	HTTPSHost        string
	HTTPSPort        int
	HTTPSPath        string
	UDPResolverIP    string
	UDPResolverPort  int
	UDPQueryHostname string
	EgressHost       string
	EgressPort       int
	EgressPath       string
}

// DefaultProductionEndpoints is the frozen reviewed instance.
func DefaultProductionEndpoints() ProductionEndpoints {
	return ProductionEndpoints{
		DNSHostname:      "one.one.one.one",
		HTTPSHost:        "1.1.1.1",
		HTTPSPort:        443,
		HTTPSPath:        "/cdn-cgi/trace",
		UDPResolverIP:    "1.1.1.1",
		UDPResolverPort:  53,
		UDPQueryHostname: "example.com",
		EgressHost:       "api.ipify.org",
		EgressPort:       443,
		EgressPath:       "/",
	}
}

// ProductionTargets builds the frozen target set. Every spec keeps the engine's
// own per-slot budget constants; this function adds NO timeout policy of its own.
func ProductionTargets(endpoints ProductionEndpoints) (*Targets, error) {
	dns, err := NewDnsProbeSpec(endpoints.DNSHostname)
	if err != nil {
		return nil, err
	}
	https, err := NewHttpsProbeSpec(endpoints.HTTPSHost, endpoints.HTTPSPort, endpoints.HTTPSPath)
	if err != nil {
		return nil, err
	}
	udp, err := NewUdpProbeSpec(endpoints.UDPResolverIP, endpoints.UDPQueryHostname, endpoints.UDPResolverPort)
	if err != nil {
		return nil, err
	}
	egress, err := NewEgressProbeSpec(endpoints.EgressHost, endpoints.EgressPort, endpoints.EgressPath)
	if err != nil {
		return nil, err
	}
	return &Targets{DNS: &dns, HTTPS: &https, UDP: &udp, Egress: &egress}, nil
}

// ---------------------------------------------------------------------------
// slot builders
// ---------------------------------------------------------------------------

// probeSlot is a fully-populated failure slot. Builders start from this and only
// ever replace closed fields, so a torn result is unconstructible.
func probeSlot(errorCode string) Slot {
	if _, ok := ErrorCodes[errorCode]; !ok || errorCode == ErrorNone {
		errorCode = ErrorUnavailable
	}
	return Slot{Status: StatusFailed, ErrorCode: errorCode}
}

// egressSlot is the egress failure shape. It ALWAYS carries a nil IP: the closed
// schema has no half-slot.
func egressSlot(errorCode string) Slot {
	slot := probeSlot(errorCode)
	slot.IP = nil
	return slot
}

// okSlot is the success shape. Latency is clamped at zero and rounded the way the
// oracle's round() does, because a negative measurement is a clock artefact, not
// evidence.
func okSlot(latencyMS float64) Slot {
	rounded := int64(roundHalfEven(latencyMS))
	if rounded < 0 {
		rounded = 0
	}
	return Slot{Status: StatusOK, LatencyMS: &rounded, ErrorCode: ErrorNone}
}

// darkSlots is the all-unavailable result shape.
func darkSlots() map[string]Slot {
	slots := map[string]Slot{}
	for _, slot := range Slots {
		slots[slot] = probeSlot(ErrorUnavailable)
	}
	slots["egress"] = egressSlot(ErrorUnavailable)
	return slots
}

// finishSlot closes one observation into a slot. Latency is emitted only on the
// ok path.
//
// Deadline ownership lies with the cycle engine, not here: a worker that finishes
// late has its whole outcome rejected there, ok or failed alike.
func finishSlot(elapsedMS float64, code string) Slot {
	if code == ErrorNone {
		return okSlot(elapsedMS)
	}
	return probeSlot(code)
}

// normalizeProbe is the final closed-shape gate: only whitelisted values
// survive, so even a hypothetically buggy worker cannot widen the schema.
func normalizeProbe(slot Slot) Slot {
	code := slot.ErrorCode
	if _, ok := ErrorCodes[code]; !ok {
		code = ErrorUnavailable
	}
	if slot.Status == StatusOK && code == ErrorNone {
		latency := int64(0)
		if slot.LatencyMS != nil {
			latency = *slot.LatencyMS
		}
		if latency < 0 {
			latency = 0
		}
		return Slot{Status: StatusOK, LatencyMS: &latency, ErrorCode: ErrorNone}
	}
	if code == ErrorNone {
		code = ErrorUnavailable
	}
	return probeSlot(code)
}

// normalizeEgress keeps ONLY a re-canonicalized global unicast answer on the ok
// path, so the public-address gate is enforced end to end rather than only at
// parse time. Every other shape degrades to failed/parse_failed with no address.
func normalizeEgress(slot Slot) Slot {
	keep := slot.IP
	normalized := normalizeProbe(slot)
	normalized.IP = nil
	if normalized.Status != StatusOK {
		return normalized
	}
	canonical := canonicalIP(keep)
	if canonical == nil {
		return egressSlot(ErrorParseFailed)
	}
	normalized.IP = canonical
	return normalized
}

// ---------------------------------------------------------------------------
// the egress-address gate and the change judgement
// ---------------------------------------------------------------------------

// The not-global address space is NOT transcribed from RFCs. It is the exact set
// of tables CPython's ipaddress consults, read out of the interpreter by
// testdata/gen_probecases.py (which emits them into the corpus, where
// TestGlobalityTablesMatchOracle compares them against the lists below).
// Rebuilding those ranges from memory is how a port ends up silently disagreeing
// with its oracle about one /24 nobody tested: 64:ff9b:1::/48, 2002::/16 and
// 3fff::/20 are all "obviously public" to a human and all non-global to the oracle.
//
// Three tables, because Python uses three:
//
//   - notGlobalPrefixes is _private_networks, i.e. exactly what is_private()
//     reports.
//   - notGlobalExceptions is _private_networks_exceptions: addresses INSIDE a
//     private range that are still judged public (192.0.0.9/.10 are anycast
//     services, 2001:3::/32 and friends are ordinary allocations). Dropping this
//     table makes the gate STRICTER than the oracle and rejects real egress
//     addresses, which is a false-negative on the one thing this gate is for.
//   - sharedAddressSpace is _public_network: RFC 6598 100.64.0.0/10, which
//     is_global subtracts WITHOUT calling it private. It is IPv4-only.
var (
	notGlobalPrefixes   = mustPrefixes(notGlobalRaw...)
	notGlobalExceptions = mustPrefixes(notGlobalExceptionRaw...)
	sharedAddressSpace  = mustPrefixes("100.64.0.0/10")
)

var notGlobalRaw = []string{
	// IPv4 _private_networks.
	"0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.0.0.0/24", "192.0.0.170/31", "192.0.2.0/24",
	"192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
	"203.0.113.0/24", "240.0.0.0/4", "255.255.255.255/32",
	// IPv6 _private_networks. ::ffff:0:0/96 is listed by the oracle AND then
	// overridden by its IPv4-mapped delegation; see isGlobal.
	"::/128", "::1/128", "::ffff:0:0/96", "64:ff9b:1::/48", "100::/64",
	"2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20", "fc00::/7",
	"fe80::/10",
}

var notGlobalExceptionRaw = []string{
	// IPv4 _private_networks_exceptions.
	"192.0.0.9/32", "192.0.0.10/32",
	// IPv6 _private_networks_exceptions.
	"2001:1::1/128", "2001:1::2/128", "2001:3::/32", "2001:4:112::/48",
	"2001:20::/28", "2001:30::/28",
}

func mustPrefixes(raw ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, item := range raw {
		prefix, err := netip.ParsePrefix(item)
		if err != nil {
			panic("probe: bad prefix " + item)
		}
		out = append(out, prefix)
	}
	return out
}

// isGlobal reproduces ipaddress.is_global, including its IPv4-mapped delegation:
// the oracle judges ::ffff:a.b.c.d by the EMBEDDED IPv4 address, so
// ::ffff:10.0.0.1 is not global while ::ffff:1.1.1.1 is.
func isGlobal(addr netip.Addr) bool {
	if addr.Is4In6() {
		return isGlobal(addr.Unmap())
	}
	for _, prefix := range notGlobalExceptions {
		if prefix.Contains(addr) {
			return true
		}
	}
	for _, prefix := range notGlobalPrefixes {
		if prefix.Contains(addr) {
			return false
		}
	}
	if addr.Is4() {
		for _, prefix := range sharedAddressSpace {
			if prefix.Contains(addr) {
				return false
			}
		}
	}
	return true
}

// canonicalIP returns the canonical form of a PUBLIC, GLOBAL UNICAST address, or
// nil.
//
// This is THE egress-IP gate: the answer parser, the normalize gate and the change
// judgement all pass through it, so a non-public address can never survive end to
// end in either channel.
//
// Globality alone is NOT the contract: the oracle scopes 224.0.0.0/4 and ff00::/8
// as global, but a multicast GROUP is a destination, never a host's egress
// address, so the gate says what the review means -- global AND not multicast.
func canonicalIP(value *string) *string {
	if value == nil {
		return nil
	}
	addr, err := netip.ParseAddr(*value)
	if err != nil {
		// A zone is not part of an address literal in Python, so "fe80::1%eth0"
		// is a parse failure there and must be one here.
		return nil
	}
	if addr.Zone() != "" {
		return nil
	}
	if addr.IsMulticast() || !isGlobal(addr) {
		return nil
	}
	// The TEXT keeps the caller's family: the oracle renders ::ffff:1.1.1.1 as
	// itself, never as 1.1.1.1. Unmapping here would make two observations that
	// the oracle calls different compare equal, and the change judgement would
	// report "unchanged" for a real address-family transition.
	canonical := addr.String()
	return &canonical
}

// CanonicalGlobalIP is canonicalIP for callers that hold TEXT rather than a
// pointer, which is what a database row and a persisted column look like.
//
// It is exported so that the history store's DB boundary can re-check a stored
// egress address without reimplementing the globality tables. A second copy of
// those tables is exactly the kind of drift this package exists to prevent: the
// tables are large, they change between CPython minors, and a divergence would
// silently widen what counts as a public address.
func CanonicalGlobalIP(text string) *string {
	return canonicalIP(&text)
}

// ClassifyEgressChange is the pure judgement over two SUCCESSFUL, PUBLIC egress
// answers.
//
// `changed` requires two independently valid global unicast addresses that
// differ; any side that is nil, invalid or not a public host address yields
// `unknown`, so a transition involving a failure can never be surfaced as a change
// event.
func ClassifyEgressChange(previous, current *string) string {
	before := canonicalIP(previous)
	after := canonicalIP(current)
	if before == nil || after == nil {
		return ChangeUnknown
	}
	if *before != *after {
		return ChangeChanged
	}
	return ChangeUnchanged
}

// ---------------------------------------------------------------------------
// target-file resolution (the single opt-in switch)
// ---------------------------------------------------------------------------

// Target sources and startup codes. The vocabulary is closed and carries no path.
const (
	SourceProduction = "production"
	SourceInjected   = "injected"
	SourceDark       = "dark"

	StartupNotConfigured    = "target_file_not_configured"
	StartupFileAbsent       = "target_file_absent"
	StartupInjectionInvalid = "target_injection_invalid"
)

// TargetsEnvVar names the opt-in target document.
//
// The unit supplies the path, the operator supplies the file: while the file is
// absent the scheduler is DARK with zero cycles and zero outbound traffic, even
// though the production endpoint set is compiled in. This is deliberately NOT a
// monitor.conf key, so a CI lane cannot leak into public traffic by forgetting a
// flag.
const TargetsEnvVar = "SINGBOX_MONITOR_PROBE_TARGETS_FILE"

// ResolveTargets turns the opt-in document into a target set, or fails closed.
//
// Probing exists ONLY through this file. It never falls back to the compiled
// production endpoints, because a silent fallback would turn a test
// misconfiguration -- or an unreviewed host -- into real public traffic. Valid
// documents are built through the spec constructors, so endpoint validation lives
// in exactly one place.
func ResolveTargets(path string) (*Targets, string, string) {
	if path == "" {
		return nil, SourceDark, StartupNotConfigured
	}
	raw, err := readTargetFile(path)
	if err != nil {
		if err == errFileAbsent {
			// The packaged unit always names its frozen path, so a host that has
			// not opted in lands here: dark by absence, the ordinary state, not a
			// defect and not an error.
			return nil, SourceDark, StartupFileAbsent
		}
		return nil, SourceDark, StartupInjectionInvalid
	}
	doc, ok := decodeTargetDocument(raw)
	if !ok {
		return nil, SourceDark, StartupInjectionInvalid
	}
	if version, ok := asIntValue(doc["v"]); !ok || version != 1 {
		return nil, SourceDark, StartupInjectionInvalid
	}
	if _, present := doc["source"]; present {
		// The only shape that may name the frozen production set, and it must be
		// EXACTLY that: an extra or missing key is a defect, not a hint to guess.
		source, _ := doc["source"].(string)
		if source != SourceProduction || len(doc) != 2 {
			return nil, SourceDark, StartupInjectionInvalid
		}
		targets, err := ProductionTargets(DefaultProductionEndpoints())
		if err != nil {
			return nil, SourceDark, StartupInjectionInvalid
		}
		return targets, SourceProduction, ""
	}
	for key := range doc {
		switch key {
		case "v", "dns", "https", "udp", "egress":
		default:
			return nil, SourceDark, StartupInjectionInvalid
		}
	}
	targets, ok := buildInjectedTargets(doc)
	if !ok {
		return nil, SourceDark, StartupInjectionInvalid
	}
	return targets, SourceInjected, ""
}

// buildInjectedTargets constructs the four slots from an injected document. A
// document that arms nothing is invalid: "injected but empty" is a
// misconfiguration, not a dark state.
func buildInjectedTargets(doc map[string]any) (*Targets, bool) {
	targets := &Targets{}
	armed := false
	if section, ok := doc["dns"]; ok && section != nil {
		fields, ok := section.(map[string]any)
		if !ok {
			return nil, false
		}
		hostname, ok := fields["hostname"].(string)
		if !ok {
			return nil, false
		}
		spec, err := NewDnsProbeSpec(hostname)
		if err != nil {
			return nil, false
		}
		targets.DNS, armed = &spec, true
	}
	if section, ok := doc["https"]; ok && section != nil {
		fields, ok := section.(map[string]any)
		if !ok {
			return nil, false
		}
		host, _ := fields["host"].(string)
		port, ok := intOr(fields["port"], 443)
		if !ok {
			return nil, false
		}
		path, ok := stringOr(fields["path"], "/")
		if !ok {
			return nil, false
		}
		spec, err := NewHttpsProbeSpec(host, port, path)
		if err != nil {
			return nil, false
		}
		targets.HTTPS, armed = &spec, true
	}
	if section, ok := doc["udp"]; ok && section != nil {
		fields, ok := section.(map[string]any)
		if !ok {
			return nil, false
		}
		resolver, _ := fields["resolver_host"].(string)
		query, _ := fields["query_hostname"].(string)
		port, ok := intOr(fields["resolver_port"], 53)
		if !ok {
			return nil, false
		}
		spec, err := NewUdpProbeSpec(resolver, query, port)
		if err != nil {
			return nil, false
		}
		targets.UDP, armed = &spec, true
	}
	if section, ok := doc["egress"]; ok && section != nil {
		fields, ok := section.(map[string]any)
		if !ok {
			return nil, false
		}
		host, _ := fields["host"].(string)
		port, ok := intOr(fields["port"], 443)
		if !ok {
			return nil, false
		}
		path, ok := stringOr(fields["path"], "/")
		if !ok {
			return nil, false
		}
		spec, err := NewEgressProbeSpec(host, port, path)
		if err != nil {
			return nil, false
		}
		targets.Egress, armed = &spec, true
	}
	if !armed {
		return nil, false
	}
	return targets, true
}

// roundHalfEven reproduces Python's round() for the one place a latency is
// emitted. Go's math.Round is half-away-from-zero, which differs on exact halves
// and would make a millisecond boundary disagree with the oracle.
func roundHalfEven(value float64) float64 {
	return roundToInt(value)
}
