package configengine

// Tests for the two READ paths added in the UM-G1 cutover: the merged inventory and the
// state-file scan. The parity suite (tests/test-config-engine-reads.sh) compares these
// against the real Shell on a fixture; these tests pin the properties that fixture cannot
// reach -- the ones where the Shell's behaviour is surprising rather than representative.

import (
	"strings"
	"testing"
)

func mustParseForList(t *testing.T, src string) *Value {
	t.Helper()
	doc, err := Parse([]byte(src))
	if err != nil {
		t.Fatalf("parsing the fixture: %v", err)
	}
	return doc
}

// ---------------------------------------------------------------- inventory --

func TestListClientsMergesBothInbounds(t *testing.T) {
	doc := mustParseForList(t, `{"inbounds":[
		{"tag":"vless-in","users":[{"name":"b","uuid":"u1"},{"name":"a","uuid":"u2"}]},
		{"tag":"hy2-in","users":[{"name":"b","password":"p1"},{"name":"c","password":"p2"}]}
	]}`)
	got := ListClients(doc, "legacy")

	if len(got.Clients) != 3 {
		t.Fatalf("got %d clients, want 3: %+v", len(got.Clients), got.Clients)
	}
	// Byte order: a, b, c.
	if names := []string{got.Clients[0].Name, got.Clients[1].Name, got.Clients[2].Name}; names[0] != "a" || names[1] != "b" || names[2] != "c" {
		t.Fatalf("names are not in byte order: %v", names)
	}
	// b is in both inbounds; a and c are in one each.
	if p := got.Clients[1].Protocols; len(p) != 2 || p[0] != "reality" || p[1] != "hy2" {
		t.Fatalf("b should carry both protocols in order, got %v", p)
	}
	if p := got.Clients[0].Protocols; len(p) != 1 || p[0] != "reality" {
		t.Fatalf("a should be reality only, got %v", p)
	}
	if p := got.Clients[2].Protocols; len(p) != 1 || p[0] != "hy2" {
		t.Fatalf("c should be hy2 only, got %v", p)
	}
}

// The Shell drops empty names with `sed '/^$/d'`, so an unnamed user is NOT an inventory
// row. Keeping it would add a nameless client that no add/delete/export could address.
func TestListClientsDropsUnnamedUsers(t *testing.T) {
	doc := mustParseForList(t, `{"inbounds":[
		{"tag":"vless-in","users":[{"uuid":"u1"},{"name":"named","uuid":"u2"}]},
		{"tag":"hy2-in","users":[{"password":"p1"},{"name":"named","password":"p2"}]}
	]}`)
	got := ListClients(doc, "legacy")
	if len(got.Clients) != 1 || got.Clients[0].Name != "named" {
		t.Fatalf("got %+v, want exactly the named client", got.Clients)
	}
}

// A TAB inside a name would forge a column in the TSV the Shell builds, so the Shell
// strips TABs. Two users whose names differ only by TABs therefore merge into one.
func TestListClientsStripsTabsSoTheMergeIsHonest(t *testing.T) {
	doc := mustParseForList(t, `{"inbounds":[
		{"tag":"vless-in","users":[{"name":"a\tb","uuid":"u1"}]},
		{"tag":"hy2-in","users":[{"name":"ab","password":"p1"}]}
	]}`)
	got := ListClients(doc, "legacy")
	if len(got.Clients) != 1 {
		t.Fatalf("got %d entries, want 1: %+v", len(got.Clients), got.Clients)
	}
	if got.Clients[0].Name != "ab" {
		t.Fatalf("got name %q, want %q", got.Clients[0].Name, "ab")
	}
	if len(got.Clients[0].Protocols) != 2 {
		t.Fatalf("the two should have merged into one entry with both protocols, got %v", got.Clients[0].Protocols)
	}
}

// The reserved name is passed in, not assumed: it is listed (it is exportable) but is
// reported as immutable.
func TestListClientsMarksTheReservedNameImmutable(t *testing.T) {
	doc := mustParseForList(t, `{"inbounds":[
		{"tag":"vless-in","users":[{"name":"legacy","uuid":"u1"}]},
		{"tag":"hy2-in","users":[{"name":"legacy","password":"p1"}]}
	]}`)
	got := ListClients(doc, "shared")
	if len(got.Clients) != 1 {
		t.Fatalf("got %d entries", len(got.Clients))
	}
	// "legacy" is not the reserved name here, so it is mutable.
	if got.Clients[0].Reserved || !got.Clients[0].Mutable {
		t.Fatalf("with reserved=shared, legacy must be mutable: %+v", got.Clients[0])
	}
	if got := ListClients(doc, "legacy"); !got.Clients[0].Reserved || got.Clients[0].Mutable {
		t.Fatalf("with reserved=legacy it must be reserved and immutable: %+v", got.Clients[0])
	}
}

func TestListClientsCapsAndReportsTruncation(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"inbounds":[{"tag":"vless-in","users":[`)
	for i := 0; i < MaxListedClients+5; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		// Zero-padded so byte order is also numeric order, which makes the count
		// assertion meaningful rather than accidental.
		b.WriteString(`{"name":"c`)
		for _, d := range []byte(strings.Repeat("0", 4)) {
			_ = d
		}
		b.WriteString(pad4(i))
		b.WriteString(`","uuid":"u"}`)
	}
	b.WriteString(`]},{"tag":"hy2-in","users":[]}]}`)
	doc := mustParseForList(t, b.String())

	got := ListClients(doc, "legacy")
	if len(got.Clients) != MaxListedClients {
		t.Fatalf("got %d entries, want the cap %d", len(got.Clients), MaxListedClients)
	}
	if !got.Truncated {
		t.Fatal("truncation was not reported, so a consumer cannot tell 1000 from 1005")
	}
}

func pad4(n int) string {
	const digits = "0123456789"
	return string([]byte{
		digits[(n/1000)%10], digits[(n/100)%10], digits[(n/10)%10], digits[n%10],
	})
}

func TestListClientsIsNotTruncatedAtExactlyTheCap(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"inbounds":[{"tag":"vless-in","users":[`)
	for i := 0; i < MaxListedClients; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`{"name":"c` + pad4(i) + `","uuid":"u"}`)
	}
	b.WriteString(`]},{"tag":"hy2-in","users":[]}]}`)
	got := ListClients(mustParseForList(t, b.String()), "legacy")
	if len(got.Clients) != MaxListedClients {
		t.Fatalf("got %d entries", len(got.Clients))
	}
	// Exactly the cap is not truncation: nothing was cut.
	if got.Truncated {
		t.Fatal("exactly 1000 names must not report truncation")
	}
}

// ------------------------------------------------------------- state scanning --

func TestParseStateValuesReadsTheInstallerFormat(t *testing.T) {
	got := ParseStateValues([]byte("SERVER_IP='203.0.113.7'\n" +
		"PUBLIC_KEY='PK123'\n" +
		"HY_SERVER_NAME='www.example.com'\n" +
		"HY_HOPPING=TRUE\n" +
		"HY_HOPPING_START=20000\n" +
		"HY_HOPPING_END=30000\n"))
	if got.ServerIP != "203.0.113.7" || got.PublicKey != "PK123" ||
		got.Hysteria2Name != "www.example.com" || got.Hopping != "TRUE" ||
		got.HoppingStart != "20000" || got.HoppingEnd != "30000" {
		t.Fatalf("got %+v", got)
	}
}

// A missing key is EMPTY, never a plausible substitute: the renderer refuses on an empty
// value, whereas a invented "false" would render a config that loads and is wrong.
func TestParseStateValuesLeavesMissingKeysEmpty(t *testing.T) {
	got := ParseStateValues([]byte("SERVER_IP='203.0.113.7'\n"))
	if got.PublicKey != "" || got.Hysteria2Name != "" || got.Hopping != "" {
		t.Fatalf("a missing key was invented: %+v", got)
	}
}

// `grep -o "KEY='[^']*'"` matches anywhere on the line, including inside a comment, and
// takes the first match. Reproducing that means reproducing the surprise: the first
// occurrence wins even when a human would call the second one authoritative.
func TestParseStateValuesTakesTheFirstQuotedOccurrence(t *testing.T) {
	got := ParseStateValues([]byte("# SERVER_IP='9.9.9.9' in a comment\nSERVER_IP='1.1.1.1'\n"))
	if got.ServerIP != "9.9.9.9" {
		t.Fatalf("got %q; the Shell's grep takes the first match, comment or not", got.ServerIP)
	}
}

// An unterminated quote is not a match: `[^']*` cannot cross the end of the line.
func TestParseStateValuesIgnoresAnUnterminatedQuote(t *testing.T) {
	got := ParseStateValues([]byte("SERVER_IP='203.0.113.7\nPUBLIC_KEY='PK'\n"))
	if got.ServerIP != "" {
		t.Fatalf("got %q; an unterminated value is not a value", got.ServerIP)
	}
	if got.PublicKey != "PK" {
		t.Fatalf("the following line must still be read, got %q", got.PublicKey)
	}
}

// `cut -d'=' -f2` keeps only the head, so a value containing '=' loses its tail. This is
// the Shell's behaviour and the renderer's `sni:` line depends on it, so it is pinned
// rather than "fixed".
func TestParseStateValuesBareKeysCutAtTheFirstEquals(t *testing.T) {
	got := ParseStateValues([]byte("HY_HOPPING=a=b\n"))
	// `cut -d'=' -f2` yields "a": the second '=' starts field 3, which is discarded.
	if got.Hopping != "a" {
		t.Fatalf("got %q; cut -d= -f2 keeps only field 2", got.Hopping)
	}
	// Quoted keys are different: the value between the quotes is taken whole, because
	// `grep -o "KEY='[^']*'"` has no notion of fields.
	got = ParseStateValues([]byte("HY_SERVER_NAME='a=b.example'\n"))
	if got.Hysteria2Name != "a=b.example" {
		t.Fatalf("got %q; a quoted value keeps its '='s", got.Hysteria2Name)
	}
}

func TestParseStateValuesAcceptsCRLF(t *testing.T) {
	got := ParseStateValues([]byte("SERVER_IP='203.0.113.7'\r\nHY_HOPPING=TRUE\r\n"))
	// The CR is part of a bare value on a CRLF file (`cut` does not strip it), so it
	// stays; what must not happen is the quoted read swallowing it.
	if got.ServerIP != "203.0.113.7" {
		t.Fatalf("got %q", got.ServerIP)
	}
}

// A bare key must match at the START of a line: `grep '^HY_HOPPING='`.
func TestParseStateValuesBareKeyIsLineAnchored(t *testing.T) {
	got := ParseStateValues([]byte("#HY_HOPPING=TRUE\nHY_HOPPING=FALSE\n"))
	if got.Hopping != "FALSE" {
		t.Fatalf("got %q; an unanchored match would take the commented line", got.Hopping)
	}
}

// ------------------------------------------------------------ render input --

func TestBuildMihomoInputMapsEachValueToItsSource(t *testing.T) {
	doc := mustParseForList(t, `{"inbounds":[
		{"tag":"vless-in","listen_port":8443,
		 "users":[{"name":"a","uuid":"uuid-a","flow":"xtls-rprx-vision"}],
		 "tls":{"server_name":"sni.example.com","reality":{"short_id":["abcd1234","ef"]}}},
		{"tag":"hy2-in","listen_port":8444,
		 "users":[{"name":"a","password":"pass-a"}],"tls":{}}
	]}`)
	state := StateValues{
		ServerIP: "203.0.113.7", PublicKey: "PK", Hysteria2Name: "hy.example.com",
		Hopping: "TRUE", HoppingStart: "1", HoppingEnd: "2",
	}
	got, err := BuildMihomoInput(doc, state, "a")
	if err != nil {
		t.Fatalf("BuildMihomoInput: %v", err)
	}
	if got.RealityPort != "8443" {
		t.Fatalf("reality port: got %q; a NUMBER must render as its digits, not as JSON", got.RealityPort)
	}
	if got.Hysteria2Port != "8444" {
		t.Fatalf("hy2 port: got %q", got.Hysteria2Port)
	}
	if got.RealityServerName != "sni.example.com" {
		t.Fatalf("reality sni: got %q", got.RealityServerName)
	}
	// `short_id[0]`, not the whole array.
	if got.ShortID != "abcd1234" {
		t.Fatalf("short id: got %q; only element [0] belongs in the YAML", got.ShortID)
	}
	if got.Credentials.UUID != "uuid-a" || got.Credentials.Password != "pass-a" {
		t.Fatalf("credentials were not read from the document: %+v", got.Credentials)
	}
	// The state values pass through untouched.
	if got.State.ServerIP != "203.0.113.7" || got.State.HoppingStart != "1" {
		t.Fatalf("state values were altered: %+v", got.State)
	}
}

func TestBuildMihomoInputRefusesAMissingInbound(t *testing.T) {
	doc := mustParseForList(t, `{"inbounds":[
		{"tag":"vless-in","listen_port":1,"users":[{"name":"a","uuid":"u"}],"tls":{}}
	]}`)
	if _, err := BuildMihomoInput(doc, StateValues{}, "a"); err == nil {
		t.Fatal("a document without the hy2 inbound was accepted")
	}
}

// short_id may be absent, a string, or an empty array. Only an array with elements has a
// [0]; everything else is "no answer", which the renderer then refuses on.
func TestBuildMihomoInputTreatsANonArrayShortIDAsAbsent(t *testing.T) {
	for _, variant := range []string{
		`"short_id":"not-an-array"`,
		`"short_id":[]`,
		`"reality":{}`,
	} {
		src := `{"inbounds":[
			{"tag":"vless-in","listen_port":1,"users":[{"name":"a","uuid":"u"}],
			 "tls":{"server_name":"s","reality":{` + variant + `}}},
			{"tag":"hy2-in","listen_port":2,"users":[{"name":"a","password":"p"}],"tls":{}}
		]}`
		got, err := BuildMihomoInput(mustParseForList(t, src), StateValues{}, "a")
		if err != nil {
			t.Fatalf("%s: %v", variant, err)
		}
		if got.ShortID != "" {
			t.Fatalf("%s: got short id %q, want empty", variant, got.ShortID)
		}
	}
}
