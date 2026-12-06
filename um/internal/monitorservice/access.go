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
//  2. IPv4-MAPPED IPv6 IS THE SAME ADDRESS. A connection to a dual-stack listener
//     arrives as `::ffff:127.0.0.1`; Go's Unmap reduces it to `127.0.0.1`, so an entry
//     of `127.0.0.0/8` matches without a second comparison.
//
//  3. THE PEER ADDRESS ONLY. No `X-Forwarded-For`, no `Forwarded`, no `X-Real-IP`. A
//     proxy header is caller-controlled, so honouring one would let any client claim
//     any address -- which turns the whitelist into decoration. The deployment this
//     surface serves is a local monitor reached over a VPN, not a service behind a
//     trusted proxy; if that ever changes, the change is a new reviewed decision, not
//     a convenience.
//
// The document shape is the ORACLE's, not a convenient one: `whitelist` is the array
// key in web/access.py, and a reader that looked for a different key would load zero
// entries from every real deployment and refuse every remote caller. That failure is
// fail-closed rather than open, and it is still a failure: the cutover would be
// impossible. The key, the canonical entry strings and the `updated_at` stamp are
// therefore copied rather than chosen.
//
// A malformed entry is SKIPPED rather than fatal. The alternative -- refusing to start
// because one line of access.json is wrong -- would take the dashboard away from an
// operator who is already having a bad day, and skipping an unparseable entry is the
// fail-closed direction: it can only ever remove a caller from the allowed set.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"net/netip"
)

// AccessVersion is the document version the oracle writes.
const AccessVersion = 1

// loopbackAllowed is the address set that never needs a whitelist entry.
var loopbackAllowed = map[netip.Addr]struct{}{
	netip.MustParseAddr("127.0.0.1"): {},
	netip.MustParseAddr("::1"):       {},
}

// AccessPolicy is the persisted whitelist plus the decision.
//
// A mutation writes the candidate list to disk BEFORE replacing the in-memory list,
// under one lock: a failed write therefore leaves memory and disk coherent, and no
// request can observe a half-applied edit. The storage-first order is the oracle's
// AccessPolicy rule, and it is the one that keeps a 200 from claiming a whitelist the
// file does not have.
type AccessPolicy struct {
	dir string

	mu sync.RWMutex
	// entries holds canonical network strings, sorted, exactly as they are stored.
	entries []string
	// updatedAt is the document's own stamp, echoed by the status surface.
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
func LoadAccessPolicy(dataDir string) *AccessPolicy {
	policy := &AccessPolicy{dir: dataDir}
	raw, err := os.ReadFile(AccessPath(dataDir))
	if err != nil {
		return policy
	}
	// The document must be a JSON OBJECT, and it is decoded twice to insist on that.
	//
	// A single Unmarshal into the struct would accept `null` -- Go treats it as "no
	// fields set", not as a type error -- so a document of literal `null` would be
	// reported as LOADED with zero entries. That is a different claim from "there is
	// no document", and the status surface shows the difference.
	var shape any
	if err := json.Unmarshal(raw, &shape); err != nil {
		return policy
	}
	if _, ok := shape.(map[string]any); !ok {
		// An array, a string, a number or null. None of them is an access document,
		// and repairing one silently would replace an operator's access policy.
		return policy
	}
	var document struct {
		Whitelist []string `json:"whitelist"`
		UpdatedAt string   `json:"updated_at"`
	}
	if err := json.Unmarshal(raw, &document); err != nil {
		return policy
	}
	policy.updatedAt = document.UpdatedAt
	policy.loaded = true
	for _, entry := range document.Whitelist {
		if strings.TrimSpace(entry) == "" {
			// A blank line is a formatting artefact, not an operator's mistake.
			// Counting it as malformed would make the status surface report a
			// defect on a document that is merely untidy.
			continue
		}
		prefix, err := parseWhitelistEntry(entry)
		if err != nil {
			policy.malformed++
			continue
		}
		policy.entries = append(policy.entries, canonicalEntry(prefix))
	}
	sort.Strings(policy.entries)
	return policy
}

// EmptyAccessPolicy is a policy with no document behind it: loopback only.
//
// It exists for the tests and for a caller that has not resolved a data directory yet.
// A mutation on it still needs a directory and will refuse, which is the honest answer:
// there is nowhere to persist the change.
func EmptyAccessPolicy() *AccessPolicy { return &AccessPolicy{} }

// AccessPath is the whitelist document inside a data directory.
func AccessPath(dataDir string) string { return filepath.Join(dataDir, "access.json") }

// parseWhitelistEntry accepts a bare address or a CIDR, and normalises both to a
// prefix so the decision has ONE comparison rather than two.
//
// The oracle runs `ip_network(value, strict=False)` over the entry, which accepts a
// bare address as a /32 or /128 AND masks host bits in a prefix (`10.0.0.5/8` becomes
// `10.0.0.0/8`). This function accepts the same spellings; masking happens where the
// entry is RENDERED, because a decision does not depend on it.
func parseWhitelistEntry(entry string) (netip.Prefix, error) {
	trimmed := strings.TrimSpace(entry)
	if trimmed == "" {
		return netip.Prefix{}, fmt.Errorf("empty whitelist entry")
	}
	if strings.Contains(trimmed, "/") {
		return netip.ParsePrefix(trimmed)
	}
	address, err := netip.ParseAddr(trimmed)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(address, address.BitLen()), nil
}

// canonicalEntry renders a prefix the way ip_network does: masked, with an explicit
// length. This is the STORED form, so two spellings of one network cannot become two
// entries.
func canonicalEntry(prefix netip.Prefix) string {
	return prefix.Masked().String()
}

// ParseEntry validates an entry and returns its canonical stored form.
//
// It exists so a caller can tell a MALFORMED ENTRY (400: the operator typed garbage)
// from a PERSISTENCE FAILURE (500: the entry was fine and the disk refused it). Both
// surface as an error from Add/Remove, and collapsing them would report a full disk as
// a typo.
func ParseEntry(entry string) (string, error) {
	prefix, err := parseWhitelistEntry(entry)
	if err != nil {
		return "", err
	}
	return canonicalEntry(prefix), nil
}

// Allowed is the whitelist decision for a socket peer address.
//
// It answers for the PEER address only: the caller passes `request.RemoteAddr` reduced
// to its host, never a forwarded header.
func (p *AccessPolicy) Allowed(remote string) bool {
	for _, candidate := range addressCandidates(remote) {
		if _, ok := loopbackAllowed[candidate]; ok {
			return true
		}
		p.mu.RLock()
		entries := p.entries
		p.mu.RUnlock()
		for _, entry := range entries {
			prefix, err := netip.ParsePrefix(entry)
			if err != nil {
				continue
			}
			if prefix.Contains(candidate) {
				return true
			}
		}
	}
	return false
}

// addressCandidates reduces a peer address to the forms a whitelist may name it by.
//
// There is exactly ONE form, because `netip.Addr.Unmap` already performs the expansion
// the oracle does by hand: a connection to a dual-stack listener arrives as
// `::ffff:10.0.0.5`, and Unmap answers `10.0.0.5`, so a `10.0.0.0/8` entry matches it.
//
// This function returns a slice of length one, written as a slice rather than a bare
// Addr for one reason: it is the seam where a future rule would go, and the callers
// already iterate. What it must NOT grow is a "reconstruct the mapped form" branch --
// that branch is dead the moment Unmap runs, and dead code in an address comparison is
// how a reader comes to believe an address is checked twice.
func addressCandidates(remote string) []netip.Addr {
	address, err := netip.ParseAddr(strings.TrimSpace(remote))
	if err != nil {
		return nil
	}
	return []netip.Addr{address.Unmap()}
}

// Add canonicalises and appends an entry, persisting first.
//
// It returns the stored form. Adding an entry that is already present is a no-op that
// still answers the canonical string: the caller's intent ("this network may reach the
// dashboard") is already satisfied, and reporting an error would make an idempotent
// retry look like a failure.
func (p *AccessPolicy) Add(entry string) (string, error) {
	prefix, err := parseWhitelistEntry(entry)
	if err != nil {
		return "", err
	}
	canonical := canonicalEntry(prefix)
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, existing := range p.entries {
		if existing == canonical {
			return canonical, nil
		}
	}
	candidate := append(append([]string{}, p.entries...), canonical)
	sort.Strings(candidate)
	if err := p.commitLocked(candidate); err != nil {
		return "", err
	}
	p.entries = candidate
	return canonical, nil
}

// Remove canonicalises and drops an entry, persisting first.
//
// It reports whether anything was removed; an entry that was not present is not an
// error, because the post-condition the caller asked for already holds.
func (p *AccessPolicy) Remove(entry string) (bool, error) {
	prefix, err := parseWhitelistEntry(entry)
	if err != nil {
		return false, err
	}
	canonical := canonicalEntry(prefix)
	p.mu.Lock()
	defer p.mu.Unlock()
	index := -1
	for position, existing := range p.entries {
		if existing == canonical {
			index = position
			break
		}
	}
	if index < 0 {
		return false, nil
	}
	candidate := append([]string{}, p.entries[:index]...)
	candidate = append(candidate, p.entries[index+1:]...)
	if err := p.commitLocked(candidate); err != nil {
		return false, err
	}
	p.entries = candidate
	return true, nil
}

// Entries returns the stored canonical entries, masked and sorted.
func (p *AccessPolicy) Entries() []string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return append([]string{}, p.entries...)
}

// commitLocked persists the candidate list. It is the commit point of every mutation:
// a failure here leaves the in-memory list untouched.
func (p *AccessPolicy) commitLocked(candidate []string) error {
	stamp := time.Now().UTC().Format("2006-01-02T15:04:05.000000+00:00")
	document := map[string]any{
		"version":    AccessVersion,
		"whitelist":  candidate,
		"updated_at": stamp,
	}
	body, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return fmt.Errorf("access document: %w", err)
	}
	body = append(body, '\n')
	if err := writeAccessAtomic(p.dir, body); err != nil {
		return err
	}
	p.updatedAt = stamp
	p.loaded = true
	return nil
}

// writeAccessAtomic writes access.json through a sibling temp file with 0600.
func writeAccessAtomic(dir string, body []byte) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("access directory: %w", err)
	}
	_ = os.Chmod(dir, 0o700)
	handle, err := os.CreateTemp(dir, ".monitor-*.tmp")
	if err != nil {
		return fmt.Errorf("access temp file: %w", err)
	}
	temp := handle.Name()
	if _, err := handle.Write(body); err != nil {
		_ = handle.Close()
		_ = os.Remove(temp)
		return fmt.Errorf("access write: %w", err)
	}
	if err := handle.Sync(); err != nil {
		_ = handle.Close()
		_ = os.Remove(temp)
		return fmt.Errorf("access sync: %w", err)
	}
	if err := handle.Close(); err != nil {
		_ = os.Remove(temp)
		return fmt.Errorf("access close: %w", err)
	}
	if err := os.Rename(temp, AccessPath(dir)); err != nil {
		_ = os.Remove(temp)
		return fmt.Errorf("access rename: %w", err)
	}
	_ = os.Chmod(AccessPath(dir), 0o600)
	return nil
}

// Covers reports whether an entry network contains the peer address.
//
// It is the question the whitelist-remove interlock asks ("would this removal lock
// ME out"), and it is deliberately separate from Allowed: Allowed is the gate, and
// the gate must not have a code path that a mutation also uses.
func (p *AccessPolicy) Covers(entry, remote string) bool {
	prefix, err := parseWhitelistEntry(entry)
	if err != nil {
		return false
	}
	for _, candidate := range addressCandidates(remote) {
		if prefix.Contains(candidate) {
			return true
		}
	}
	return false
}

// Status reports the whitelist as the surface may show it: counts and a stamp, never
// entry text.
func (p *AccessPolicy) Status() AccessStatus {
	p.mu.RLock()
	defer p.mu.RUnlock()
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

// Source is the function shape the HTTP pipeline takes, so the surface does not depend
// on this package.
func (p *AccessPolicy) Source() func(string) bool { return p.Allowed }

// String makes a policy printable in a test failure without exposing entries.
func (p *AccessPolicy) String() string {
	status := p.Status()
	return fmt.Sprintf("access[loaded=%v entries=%d malformed=%d]",
		status.Loaded, status.Entries, status.Malformed)
}
