package configengine

// CLIENT INVENTORY AND THE STATE FILE.
//
// This file reproduces the two READ paths the worker and the installer share:
// `_list_locked` in sbox-cm-ops, and the `grep -o "KEY='...'"` reads of
// /root/sbox/config that feed the Mihomo renderer.
//
// Neither is a "new" behaviour: both already exist in Shell, and the point of moving
// them here is that a second implementation would be a second definition. So the Shell
// semantics are reproduced literally, including the parts that look accidental:
//
//   - `_list_locked` drops every empty name (`sed '/^$/d'`), so an unnamed user is
//     absent from the inventory rather than listed with an empty name.
//   - It strips TAB from names (`tr -d '\011'`), because the inventory is a TSV stream
//     internally and a TAB inside a name would forge a protocol column.
//   - It sorts the TSV lines with `sort` under LC_ALL=C, i.e. BYTE order, then merges
//     adjacent equal names. Byte order is not a detail to be "improved" into a
//     locale-aware collation: the worker's environment is LC_ALL=C, and a different
//     order would reorder the inventory a caller may be diffing.
//   - The cap is 1000 MERGED names, and `truncated` reports whether it bit.
//
// `ClientNames` already exists for the raw per-inbound list (and is pinned against
// `jq -r`). ListClients is the merged view, and it is built on ClientNames so the two
// cannot disagree about what a name is.

import (
	"sort"
	"strings"
)

// ClientEntry is one inventory row, in the member order the worker's jq emits.
type ClientEntry struct {
	Name      string
	Protocols []string
	Reserved  bool
	Mutable   bool
	Source    string
}

// ClientList is the whole inventory payload.
type ClientList struct {
	Clients []ClientEntry
	// Truncated reports that more than MaxListedClients merged names were found and the
	// list was cut. The Shell reports the cap rather than silently shortening, so a
	// consumer can tell "there are exactly 1000" from "there are at least 1000".
	Truncated bool
}

// MaxListedClients is the inventory cap. It matches `_list_locked`'s literal.
const MaxListedClients = 1000

// ListClients reproduces `_list_locked`'s merged inventory.
//
// The reserved name is passed in rather than assumed: the Shell reads
// RESERVED_CLIENT_NAME, and hard-coding "legacy" here would be a second definition of
// which account is protected. A reserved entry is reported as immutable and is still
// listed -- it is exportable, and the inventory is how a client finds it.
func ListClients(doc *Value, reserved string) ClientList {
	// isReality[name] / isHy2[name], keyed by the name AFTER the Shell's transformations
	// (TAB stripped, empty dropped).
	isReality := make(map[string]bool, 8)
	isHy2 := make(map[string]bool, 8)
	order := make([]string, 0, 8)
	seen := make(map[string]bool, 8)

	add := func(names []string, reality bool) {
		for _, raw := range names {
			name := strings.ReplaceAll(raw, "\t", "")
			// `sed '/^$/d'`: an unnamed user is not an inventory row.
			if name == "" {
				continue
			}
			if reality {
				isReality[name] = true
			} else {
				isHy2[name] = true
			}
			if !seen[name] {
				seen[name] = true
				order = append(order, name)
			}
		}
	}
	add(ClientNames(doc, RealityInboundTag), true)
	add(ClientNames(doc, Hysteria2InboundTag), false)

	// Byte order, matching `sort` under LC_ALL=C.
	sort.Slice(order, func(i, j int) bool { return order[i] < order[j] })

	out := ClientList{Clients: make([]ClientEntry, 0, len(order))}
	for i, name := range order {
		if i >= MaxListedClients {
			out.Truncated = true
			break
		}
		protocols := make([]string, 0, 2)
		if isReality[name] {
			protocols = append(protocols, "reality")
		}
		if isHy2[name] {
			protocols = append(protocols, "hy2")
		}
		out.Clients = append(out.Clients, ClientEntry{
			Name:      name,
			Protocols: protocols,
			Reserved:  name == reserved,
			Mutable:   name != reserved,
			// The worker never guesses provenance: every row is "untracked" until a
			// ledger exists to say otherwise.
			Source: "untracked",
		})
	}
	return out
}

// StateValues is the parsed form of /root/sbox/config.
//
// The format is deliberately dumb -- one KEY='value' per line, written once by the
// installer -- so this is a scan, not a parser. Reading it with a real parser would
// invent an escape syntax the file does not have, and the Shell's `grep -o` would then
// disagree with this on inputs neither of them was designed for.
type StateValues struct {
	ServerIP      string
	PublicKey     string
	Hysteria2Name string
	Hopping       string
	HoppingStart  string
	HoppingEnd    string
}

// quotedKeys are read with `grep -o "KEY='...'"`: the value is single-quoted and may
// appear anywhere on the line, so the first occurrence wins (which is what the Shell's
// `awk -F"'" '{print $2}'` does for the first match).
var quotedKeys = []string{"SERVER_IP", "PUBLIC_KEY", "HY_SERVER_NAME"}

// bareKeys are read with `grep '^KEY=' | cut -d'=' -f2`: line-anchored, unquoted, and
// cut at the FIRST '=' so a value containing '=' keeps only its head.
var bareKeys = []string{"HY_HOPPING", "HY_HOPPING_START", "HY_HOPPING_END"}

// ParseStateValues reads the installer's state file.
//
// A missing key is the empty string, never a guess: `grep` finds nothing and the Shell's
// command substitution yields "", which the renderer treats as "not available" and
// refuses on. Returning "false" or "0" here would turn a missing value into a plausible
// one.
func ParseStateValues(data []byte) StateValues {
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	var v StateValues

	quoted := map[string]string{}
	for _, key := range quotedKeys {
		quoted[key] = firstQuotedValue(text, key)
	}
	v.ServerIP = quoted["SERVER_IP"]
	v.PublicKey = quoted["PUBLIC_KEY"]
	v.Hysteria2Name = quoted["HY_SERVER_NAME"]

	bare := map[string]string{}
	for _, key := range bareKeys {
		bare[key] = firstBareValue(text, key)
	}
	v.Hopping = bare["HY_HOPPING"]
	v.HoppingStart = bare["HY_HOPPING_START"]
	v.HoppingEnd = bare["HY_HOPPING_END"]

	return v
}

// firstQuotedValue finds the first `KEY='...'` and returns the text between the quotes.
// It stops at the closing quote, exactly as the character class does -- an unterminated
// quote is therefore "not found" rather than "everything to the end of the file".
func firstQuotedValue(text, key string) string {
	needle := key + "='"
	i := strings.Index(text, needle)
	if i < 0 {
		return ""
	}
	rest := text[i+len(needle):]
	// `[^']*` cannot cross a newline in grep -o's per-line matching, so a value that
	// runs to the end of its line without a closing quote is not a match.
	if nl := strings.IndexByte(rest, '\n'); nl >= 0 {
		rest = rest[:nl]
	}
	if end := strings.IndexByte(rest, '\''); end >= 0 {
		return rest[:end]
	}
	return ""
}

// firstBareValue finds the first line beginning `KEY=` and returns field 2 of a
// `cut -d'='` split, i.e. the text after the FIRST '=' up to the NEXT one.
//
// That truncation is the Shell's behaviour, not a simplification: `cut -d'=' -f2` on
// `HY_HOPPING=a=b` yields "a", and the renderer builds the `ports:` line from whatever
// this returns. Keeping "a=b" here would make the Go engine render a range the Shell
// never could -- a difference in the OUTPUT, on a line a client's proxy reads.
func firstBareValue(text, key string) string {
	prefix := key + "="
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, prefix) {
			value := line[len(prefix):]
			if eq := strings.IndexByte(value, '='); eq >= 0 {
				return value[:eq]
			}
			return value
		}
	}
	return ""
}
