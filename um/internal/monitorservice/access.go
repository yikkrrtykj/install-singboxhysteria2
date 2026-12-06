package monitorservice

// The source-address whitelist.
//
// This is the first gate that decides anything about a CALLER rather than a request,
// and it is the one whose mistakes are least visible: a whitelist that admits too much
// still answers every route correctly, so the only symptom is that someone outside the
// list can read the dashboard.
//
// Three rules are transcribed from `monitor-v2/web/access.py`, and each one exists
// because the naive version is wrong:
//
//  1. LOOPBACK IS ALWAYS ALLOWED, and it is checked by ADDRESS rather than by
//     interface name. A loopback-only listener still needs this gate to work, and an
//     operator debugging from the box itself must not have to whitelist themselves.
//
//  2. IPv4-MAPPED IPv6 IS BOTH FORMS. A connection to a dual-stack listener arrives as
//     `::ffff:127.0.0.1`, and a whitelist entry of `127.0.0.1/8` would not match it if
//     the comparison used only the literal address. The oracle expands the address to
//     both forms and accepts a match on either, which is the only way a `::1` listener
//     and a `127.0.0.1` entry agree.
//
//  3. THE PEER ADDRESS ONLY. No `X-Forwarded-For`, no `Forwarded`, no `X-Real-IP`. A
//     proxy header is caller-controlled, so honouring one would let any client claim
//     any address -- which turns the whitelist into decoration. The deployment this
//     surface serves is a local monitor reached over a VPN, not a service behind a
//     trusted proxy; if that ever changes, the change is a new reviewed decision, not
//     a convenience.
//
// A malformed entry is SKIPPED rather than fatal. The alternative -- refusing to start
// because one line of access.json is wrong -- would take the dashboard away from an
// operator who is already having a bad day, and skipping an unparseable entry is the
// fail-closed direction: it can only ever remove a caller from the allowed set.

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
)

// loopbackAllowed is the address set that never needs a whitelist entry.
var loopbackAllowed = map[netip.Addr]struct{}{
	netip.MustParseAddr("127.0.0.1"): {},
	netip.MustParseAddr("::1"):       {},
}

// AccessPolicy is the persisted whitelist plus the decision.
//
// It holds no lock because it is IMMUTABLE once loaded: the mutations this surface
// performs go through the store and rebuild the policy, which is what keeps a request
// from observing a half-applied edit.
type AccessPolicy struct {
	entries []netip.Prefix
	// updatedAt is the document's own stamp, kept so the status surface can report
	// it without re-reading the file.
	updatedAt string
	// malformed counts entries that could not be parsed. It is a COUNT rather than
	// the entries themselves: a skipped entry is a fact about the document, and
	// repeating its text would put operator input into a response.
	malformed int
	// loaded reports whether a document was read at all. A missing file is not an
	// error -- a loopback deployment has no whitelist -- but the difference between
	// "no file" and "an empty list" matters to the status surface.
	loaded bool
}

// LoadAccessPolicy reads access.json from a data directory.
//
// A missing or unreadable file yields an EMPTY policy with loaded=false, which admits
// loopback only. That is the fail-closed default: an unconfigured whitelist must not
// mean "everyone", and a loopback-only deployment is exactly the case where no file is
// expected.
func LoadAccessPolicy(dataDir string) AccessPolicy {
	raw, err := os.ReadFile(AccessPath(dataDir))
	if err != nil {
		return AccessPolicy{}
	}
	// The document must be a JSON OBJECT, and it is decoded twice to insist on that.
	//
	// A single Unmarshal into the struct would accept `null` -- Go treats it as "no
	// fields set", not as a type error -- so a document of literal `null` would be
	// reported as LOADED with zero entries. That is a different claim from "there is
	// no document", and the status surface shows the difference.
	var shape any
	if err := json.Unmarshal(raw, &shape); err != nil {
		return AccessPolicy{}
	}
	if _, ok := shape.(map[string]any); !ok {
		// An array, a string, a number or null. None of them is an access document,
		// and repairing one silently would replace an operator's access policy.
		return AccessPolicy{}
	}
	var document struct {
		Hosts     []string `json:"hosts"`
		UpdatedAt string   `json:"updated_at"`
	}
	if err := json.Unmarshal(raw, &document); err != nil {
		return AccessPolicy{}
	}
	policy := AccessPolicy{updatedAt: document.UpdatedAt, loaded: true}
	for _, host := range document.Hosts {
		trimmed := strings.TrimSpace(host)
		if trimmed == "" {
			continue
		}
		prefix, err := parseWhitelistEntry(trimmed)
		if err != nil {
			policy.malformed++
			continue
		}
		policy.entries = append(policy.entries, prefix)
	}
	return policy
}

// AccessPath is the whitelist document inside a data directory.
func AccessPath(dataDir string) string { return filepath.Join(dataDir, "access.json") }

// parseWhitelistEntry accepts a bare address or a CIDR, and normalises both to a
// prefix so the decision has ONE comparison rather than two.
//
// The oracle stores entries as strings and runs `ip_network` over them, which requires
// a prefix length -- a bare address is a configuration error there. Accepting both is
// the tolerant direction, and it is safe because a bare address becomes a /32 or /128,
// the narrowest possible grant.
//
// Masked() is deliberately NOT called. `netip.Prefix.Contains` already compares by
// network mask, so a prefix written `10.0.0.5/8` admits exactly the same addresses as
// `10.0.0.0/8` -- verified, not assumed. Masking would only change the prefix's
// STRING form, which this package never exposes (Status reports counts, not entries),
// so it would be a line that looks like it does something and does not. The day a
// surface does render an entry, masking belongs there, next to the rendering.
func parseWhitelistEntry(entry string) (netip.Prefix, error) {
	if strings.Contains(entry, "/") {
		return netip.ParsePrefix(entry)
	}
	address, err := netip.ParseAddr(entry)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(address, address.BitLen()), nil
}

// Allowed is the whitelist decision for a socket peer address.
//
// It answers for the PEER address only: the caller passes `request.RemoteAddr` reduced
// to its host, never a forwarded header. See the file comment for why that is a
// security property rather than a simplification.
func (p AccessPolicy) Allowed(remote string) bool {
	for _, candidate := range addressCandidates(remote) {
		if _, ok := loopbackAllowed[candidate]; ok {
			return true
		}
		for _, prefix := range p.entries {
			if prefix.Contains(candidate) {
				return true
			}
		}
	}
	return false
}

// addressCandidates reduces a peer address to the forms a whitelist may name it by.
//
// There is exactly ONE form, because `netip.Addr.Unmap` already performs the
// expansion the oracle does by hand: a connection to a dual-stack listener arrives as
// `::ffff:10.0.0.5`, and Unmap answers `10.0.0.5`, so a `10.0.0.0/8` entry matches it.
// The oracle has to build both forms explicitly because Python's `ip_address` keeps the
// mapped form; Go's `Unmap` is that step, done once.
//
// This function therefore returns a slice of length one, and it is written as a slice
// rather than as a bare Addr for one reason: it is the seam where a future rule (a
// second representation, a zone-qualified address) would go, and the callers already
// iterate. What it must NOT grow is a "reconstruct the mapped form" branch -- that
// branch is dead the moment Unmap runs, and dead code in an address comparison is how
// a reader comes to believe an address is checked twice.
func addressCandidates(remote string) []netip.Addr {
	address, err := netip.ParseAddr(strings.TrimSpace(remote))
	if err != nil {
		return nil
	}
	return []netip.Addr{address.Unmap()}
}

// Status reports the whitelist as the surface may show it: counts and a stamp, never
// entry text.
func (p AccessPolicy) Status() AccessStatus {
	return AccessStatus{
		Loaded:    p.loaded,
		Entries:   len(p.entries),
		Malformed: p.malformed,
		UpdatedAt: p.updatedAt,
	}
}

// AccessStatus is the closed projection of the whitelist.
type AccessStatus struct {
	Loaded    bool
	Entries   int
	Malformed int
	UpdatedAt string
}

// AccessSource is the function shape the HTTP pipeline takes, so the surface does not
// depend on this package.
func (p AccessPolicy) Source() func(string) bool { return p.Allowed }

// String makes a policy printable in a test failure without exposing entries.
func (p AccessPolicy) String() string {
	return fmt.Sprintf("access[loaded=%v entries=%d malformed=%d]",
		p.loaded, len(p.entries), p.malformed)
}
