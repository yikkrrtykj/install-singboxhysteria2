package monitorservice

// The whitelist's tests.
//
// A whitelist that admits too much still answers every route correctly, so the only
// symptom is that someone outside the list can read the dashboard. That is why these
// tests are mostly NEGATIVE: each one names an address that must be refused, and the
// positive cases exist only to prove the negatives are not passing because the policy
// is empty.
//
// The address forms are the interesting part. A dual-stack listener reports
// `::ffff:10.0.0.5` for a connection a `10.0.0.0/8` entry is meant to admit, and the
// oracle expands to both forms for exactly that reason.

import (
	"os"
	"path/filepath"
	"testing"
)

// writeAccess writes an access.json into a fresh directory and loads it.
func writeAccess(t *testing.T, body string) *AccessPolicy {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "access.json"),
		[]byte(body), 0o600); err != nil {
		t.Fatalf("write access.json: %v", err)
	}
	return LoadAccessPolicy(dir)
}

// TestLoopbackIsAlwaysAllowed pins the one grant that needs no entry. An operator
// debugging from the box itself must not have to whitelist themselves, and a
// loopback-only listener still runs this gate.
func TestLoopbackIsAlwaysAllowed(t *testing.T) {
	// An empty policy: no entries at all.
	policy := LoadAccessPolicy(t.TempDir())
	for _, remote := range []string{"127.0.0.1", "::1", "::ffff:127.0.0.1"} {
		if !policy.Allowed(remote) {
			t.Fatalf("loopback %q was refused by an empty policy", remote)
		}
	}
}

// TestEmptyPolicyRefusesEverythingElse pins the fail-closed default. A missing
// whitelist must not mean "everyone".
func TestEmptyPolicyRefusesEverythingElse(t *testing.T) {
	policy := LoadAccessPolicy(t.TempDir())
	for _, remote := range []string{
		"10.0.0.5", "192.168.1.1", "203.0.113.9", "::ffff:10.0.0.5", "2001:db8::1",
	} {
		if policy.Allowed(remote) {
			t.Fatalf("%q was admitted by an empty policy", remote)
		}
	}
}

// TestExactAddressEntry pins the narrowest grant: a bare address becomes a /32.
func TestExactAddressEntry(t *testing.T) {
	policy := writeAccess(t, `{"whitelist": ["10.0.0.5"]}`)
	if !policy.Allowed("10.0.0.5") {
		t.Fatal("the listed address was refused")
	}
	// The neighbours of a /32 are not in it.
	for _, remote := range []string{"10.0.0.4", "10.0.0.6", "10.0.1.5"} {
		if policy.Allowed(remote) {
			t.Fatalf("%q was admitted by a /32 entry for 10.0.0.5", remote)
		}
	}
}

// TestCIDREntryAdmitsItsWholeRange pins the prefix case, including that the range does
// not spill into the next block.
func TestCIDREntryAdmitsItsWholeRange(t *testing.T) {
	policy := writeAccess(t, `{"whitelist": ["10.0.0.0/8"]}`)
	for _, remote := range []string{"10.0.0.1", "10.255.255.255", "10.1.2.3"} {
		if !policy.Allowed(remote) {
			t.Fatalf("%q was refused by 10.0.0.0/8", remote)
		}
	}
	for _, remote := range []string{"11.0.0.1", "9.255.255.255", "192.168.1.1"} {
		if policy.Allowed(remote) {
			t.Fatalf("%q was admitted by 10.0.0.0/8", remote)
		}
	}
}

// TestCIDRWithHostBitsMatchesByNetwork pins a fact that is easy to get wrong in the
// other direction: `10.0.0.5/8` and `10.0.0.0/8` name the SAME network for the purpose
// of a membership test, because Go's netip compares by network mask.
//
// This test exists because the implementation deliberately does NOT call Masked(). An
// earlier version did, and removing it changed nothing observable -- which is the
// definition of a line that looks load-bearing and is not. The assertion below is what
// makes that removal safe: it pins the BEHAVIOUR the masking was believed to provide,
// so a future refactor cannot quietly lose it.
func TestCIDRWithHostBitsMatchesByNetwork(t *testing.T) {
	policy := writeAccess(t, `{"whitelist": ["10.0.0.5/8"]}`)
	// The whole /8 is admitted, not just the /32 the literal address suggests.
	for _, remote := range []string{"10.0.0.1", "10.255.255.255", "10.128.0.1"} {
		if !policy.Allowed(remote) {
			t.Fatalf("%q was refused by 10.0.0.5/8", remote)
		}
	}
	// And it still does not spill into the neighbouring block.
	for _, remote := range []string{"11.0.0.1", "9.255.255.255"} {
		if policy.Allowed(remote) {
			t.Fatalf("%q was admitted by 10.0.0.5/8", remote)
		}
	}
	// The same for a v6 prefix with host bits.
	v6 := writeAccess(t, `{"whitelist": ["2001:db8::dead:beef/32"]}`)
	if !v6.Allowed("2001:db8::1") {
		t.Fatal("a v6 prefix with host bits did not admit its own network")
	}
	if v6.Allowed("2001:db9::1") {
		t.Fatal("a v6 prefix with host bits admitted the neighbouring network")
	}
}

// TestIPv4MappedIPv6MatchesAnIPv4Entry pins the dual-stack expansion.
//
// A connection to a dual-stack listener arrives as `::ffff:10.0.0.5`. Comparing only
// the literal address would refuse every IPv4 client on such a listener while the
// operator's `10.0.0.0/8` entry looked correct -- a failure with no error message.
func TestIPv4MappedIPv6MatchesAnIPv4Entry(t *testing.T) {
	policy := writeAccess(t, `{"whitelist": ["10.0.0.0/8"]}`)
	if !policy.Allowed("::ffff:10.0.0.5") {
		t.Fatal("an IPv4-mapped address was refused by an IPv4 range")
	}
	if !policy.Allowed("::ffff:10.255.0.1") {
		t.Fatal("an IPv4-mapped address at the top of the range was refused")
	}
	// The expansion must not become a bypass: a mapped address outside the range is
	// still outside it.
	if policy.Allowed("::ffff:11.0.0.5") {
		t.Fatal("a mapped address outside the range was admitted")
	}
}

// TestIPv6EntryIsSeparateFromIPv4 pins that a v6 grant does not imply a v4 one. The
// two families are distinct address spaces and a rule that conflated them would admit
// an entire network the operator never named.
func TestIPv6EntryIsSeparateFromIPv4(t *testing.T) {
	policy := writeAccess(t, `{"whitelist": ["2001:db8::/32"]}`)
	if !policy.Allowed("2001:db8::1") {
		t.Fatal("a v6 address in the listed range was refused")
	}
	for _, remote := range []string{"2001:db9::1", "10.0.0.5", "203.0.113.9"} {
		if policy.Allowed(remote) {
			t.Fatalf("%q was admitted by a v6-only entry", remote)
		}
	}
}

// TestMalformedEntriesAreSkippedNotFatal pins the tolerance rule. Refusing to start
// because one line of access.json is wrong would take the dashboard away from an
// operator who is already having a bad day, and skipping an unparseable entry can only
// ever REMOVE a caller from the allowed set.
func TestMalformedEntriesAreSkippedNotFatal(t *testing.T) {
	policy := writeAccess(t,
		`{"whitelist": ["not-an-ip", "10.0.0.5", "10.0.0.0/99", " ", "10.0.0.0/8"]}`)
	// The two good entries still work.
	if !policy.Allowed("10.0.0.5") {
		t.Fatal("a valid entry next to malformed ones was not honoured")
	}
	if !policy.Allowed("10.1.2.3") {
		t.Fatal("a valid range next to malformed ones was not honoured")
	}
	// The malformed ones granted nothing.
	if policy.Allowed("203.0.113.9") {
		t.Fatal("a malformed entry admitted an unrelated address")
	}
	status := policy.Status()
	if status.Malformed != 2 {
		t.Fatalf("malformed = %d, want 2", status.Malformed)
	}
	if status.Entries != 2 {
		t.Fatalf("entries = %d, want 2", status.Entries)
	}
}

// TestMalformedDocumentIsTreatedAsAbsent pins the distinction between a bad DOCUMENT
// and a bad ENTRY. A document that does not parse is treated as absent -- not as
// empty -- because repairing it silently would replace the operator's policy.
func TestMalformedDocumentIsTreatedAsAbsent(t *testing.T) {
	policy := writeAccess(t, `{"whitelist": `) // truncated
	if policy.Status().Loaded {
		t.Fatal("a truncated document was reported as loaded")
	}
	// Absent still admits loopback.
	if !policy.Allowed("127.0.0.1") {
		t.Fatal("loopback was refused after a malformed document")
	}
	if policy.Allowed("10.0.0.5") {
		t.Fatal("a malformed document admitted a non-loopback address")
	}
}

// TestNonObjectDocumentIsTreatedAsAbsent pins the type check. A JSON array is valid
// JSON and not an access document.
func TestNonObjectDocumentIsTreatedAsAbsent(t *testing.T) {
	for _, body := range []string{`[]`, `"whitelist"`, `123`, `null`} {
		policy := writeAccess(t, body)
		if policy.Status().Loaded {
			t.Fatalf("%s was read as an access document", body)
		}
		if policy.Allowed("10.0.0.5") {
			t.Fatalf("%s admitted a non-loopback address", body)
		}
	}
}

// TestPeerAddressOnlyIgnoresForwardedHeaders pins the property that makes the
// whitelist real rather than decorative: the decision is made on the socket peer, and
// nothing in this package reads a proxy header.
//
// The test is a structural one -- Allowed takes a single address string, so there is no
// parameter through which a forwarded header could arrive. It is asserted by signature
// rather than by behaviour because the failure mode is a future change that widens the
// input, not a bug in today's logic.
func TestPeerAddressOnlyIgnoresForwardedHeaders(t *testing.T) {
	policy := writeAccess(t, `{"whitelist": ["10.0.0.0/8"]}`)
	// A caller whose peer address is outside the range stays outside it, whatever it
	// might claim in a header -- there is no argument for the claim.
	if policy.Allowed("203.0.113.9") {
		t.Fatal("an out-of-range peer was admitted")
	}
	// And the address string is the ONLY input: a value that looks like a header list
	// is not an address.
	for _, remote := range []string{
		"203.0.113.9, 10.0.0.5", "10.0.0.5:1234", "for=10.0.0.5",
	} {
		if policy.Allowed(remote) {
			t.Fatalf("%q was parsed as an allowed peer address", remote)
		}
	}
}

// TestUnparseablePeerIsRefused pins the total-function property. A peer address that
// cannot be parsed grants nothing, and does not panic.
func TestUnparseablePeerIsRefused(t *testing.T) {
	policy := writeAccess(t, `{"whitelist": ["0.0.0.0/0"]}`)
	// 0.0.0.0/0 admits every IPv4 address, which makes this the strongest test of
	// the parse path: only a value that is not an address at all can be refused.
	for _, remote := range []string{"", "not-an-ip", "10.0.0.5:1234", " ", "[::1"} {
		if policy.Allowed(remote) {
			t.Fatalf("%q was admitted", remote)
		}
	}
	if !policy.Allowed("10.0.0.5") {
		t.Fatal("0.0.0.0/0 refused a real address")
	}
}

// TestStatusNeverCarriesEntryText pins the closed projection. A status that echoed an
// entry would put operator configuration into a response.
func TestStatusNeverCarriesEntryText(t *testing.T) {
	policy := writeAccess(t, `{"whitelist": ["10.0.0.0/8"], "updated_at": "2026-01-01T00:00:00Z"}`)
	status := policy.Status()
	if status.UpdatedAt != "2026-01-01T00:00:00Z" {
		t.Fatalf("updated_at = %q", status.UpdatedAt)
	}
	if status.Entries != 1 || status.Malformed != 0 || !status.Loaded {
		t.Fatalf("status = %+v", status)
	}
	// The projection has no field an entry could occupy: it is counts and a stamp.
	// Asserting the rendered form contains no address is the behavioural version.
	rendered := policy.String()
	if containsAddress(rendered) {
		t.Fatalf("the printable form carries an address: %q", rendered)
	}
}

// containsAddress reports whether text looks like it carries a network address.
func containsAddress(text string) bool {
	for index := 0; index+1 < len(text); index++ {
		// A dotted quad: digit '.' digit.
		if text[index] >= '0' && text[index] <= '9' && text[index+1] == '.' {
			return true
		}
	}
	return false
}

// TestAccessPathIsTheExistingDeploymentFile pins the file name. The cutover must read
// the document the Python deployment already wrote, so the name is not a choice.
func TestAccessPathIsTheExistingDeploymentFile(t *testing.T) {
	if got := AccessPath("/var/lib/singbox-monitor"); got !=
		filepath.Join("/var/lib/singbox-monitor", "access.json") {
		t.Fatalf("AccessPath = %q", got)
	}
	// The two spellings must agree, or the remote gate would read a different file
	// than the policy.
	store := NewAccessStore("/var/lib/singbox-monitor")
	if store.AccessPath() != AccessPath("/var/lib/singbox-monitor") {
		t.Fatalf("the store and the policy disagree about the path: %q vs %q",
			store.AccessPath(), AccessPath("/var/lib/singbox-monitor"))
	}
}
