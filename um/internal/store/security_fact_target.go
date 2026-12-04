//go:build linux || windows || darwin

package store

// VERSIONED SECURITY-FACT TARGETS (contract gate E5.7).
//
// The ledger is the authority across a restore, so the identity a replay needs must live IN
// the ledger record. The record format is frozen (one JSON object per line, fixed fields,
// hash chain), so the identity has to travel in `Target`, which is a free string.
//
// TWO GENERATIONS EXIST AND BOTH MUST BE READABLE:
//
//	v1  (historical)  Target is a bare id: the node id for `key_revoked`, the event id for
//	                  `enroll_token_revoked`. The key/token identity was only ever recorded
//	                  as a one-way hash in `detail_sha256`, so it CANNOT be recovered. Those
//	                  facts are still recognised, and replay refuses them — it must not
//	                  substitute "the node" for "the key" and revoke credentials the ledger
//	                  never revoked.
//
//	v2  (this file)   Target is `v2|node=<id>|key=<id>` (or `v2|event=<id>|token=<id>`),
//	                  so replay can act on exactly the object the fact names.
//
// A v1 fact is never upgraded in place: rewriting history to make it replayable would be
// fabricating recovery evidence, which is precisely what this gate forbids.

import (
	"fmt"
	"sort"
	"strings"
)

// securityFactTargetVersion is the tag that distinguishes a precise target from a bare id.
const securityFactTargetVersion = "v2"

// SecurityFactTarget is a parsed fact target.
//
// Version is "v2" for a precise target and "v1" for a bare id, where Subject is the id and
// the object-specific fields are empty. A v1 target is NOT an error: it is a fact that can
// be checked but not precisely replayed.
type SecurityFactTarget struct {
	Version string
	Node    string
	Key     string
	Event   string
	Token   string
	Account string
	// Subject is the bare id a v1 record carries (and the human-facing subject a v2 record
	// describes). It is what the operator UI shows and what `security_ledger.subject`
	// stores.
	Subject string
}

// Precise reports whether the target names the exact object the fact is about.
func (t SecurityFactTarget) Precise() bool {
	switch t.Version {
	case securityFactTargetVersion:
		return t.Node != "" || t.Event != "" || t.Account != ""
	}
	return false
}

// String renders a target for operator display without losing the precise identity.
func (t SecurityFactTarget) String() string {
	if t.Version != securityFactTargetVersion {
		return t.Subject
	}
	var parts []string
	for _, field := range []struct{ name, value string }{
		{"node", t.Node}, {"key", t.Key}, {"event", t.Event},
		{"token", t.Token}, {"account", t.Account},
	} {
		if field.value != "" {
			parts = append(parts, field.name+" "+field.value)
		}
	}
	return strings.Join(parts, " / ")
}

// factTarget encodes a precise v2 target.
//
// The component values are validated rather than escaped: an id containing the separator
// would make the encoding ambiguous, and an ambiguous authority record is worse than a
// refused one. Every id this package produces is a UUID, a `key-<hex>` or a hex digest, so
// the rejection can only fire on a programming error — and it fires loudly.
func factTarget(fields map[string]string) (string, error) {
	names := make([]string, 0, len(fields))
	for name := range fields {
		names = append(names, name)
	}
	sort.Strings(names)
	var b strings.Builder
	b.WriteString(securityFactTargetVersion)
	for _, name := range names {
		value := fields[name]
		if value == "" {
			continue
		}
		if strings.ContainsAny(value, "|=") {
			return "", fmt.Errorf("store: security fact target component %q contains a reserved separator", name)
		}
		b.WriteString("|")
		b.WriteString(name)
		b.WriteString("=")
		b.WriteString(value)
	}
	return b.String(), nil
}

// factTargetNodeKey is the v2 target for `key_revoked`: the NODE and the exact KEY.
func factTargetNodeKey(nodeID, keyID string) string {
	encoded, err := factTarget(map[string]string{"node": nodeID, "key": keyID})
	if err != nil {
		// A key revocation must never be recorded with an unusable target. Falling back to
		// the bare node id keeps the fact durable and makes it a v1 fact — checkable but
		// not precisely replayable — which is strictly better than dropping the record.
		return nodeID
	}
	return encoded
}

// factTargetEventToken is the v2 target for `enroll_token_revoked`: the EVENT and the exact
// TOKEN digest.
func factTargetEventToken(eventID, tokenHash string) string {
	encoded, err := factTarget(map[string]string{"event": eventID, "token": tokenHash})
	if err != nil {
		return eventID
	}
	return encoded
}

// ParseSecurityFactTarget reads either generation.
//
// An unrecognised `v2`-looking value is returned as v1 with the raw string as its subject:
// that is the fail-closed reading, because a target the codec cannot understand can be
// compared for equality but must never be acted on.
func ParseSecurityFactTarget(raw string) SecurityFactTarget {
	trimmed := strings.TrimSpace(raw)
	if !strings.HasPrefix(trimmed, securityFactTargetVersion+"|") {
		return SecurityFactTarget{Version: "v1", Subject: trimmed}
	}
	target := SecurityFactTarget{Version: securityFactTargetVersion}
	for _, part := range strings.Split(trimmed, "|")[1:] {
		name, value, ok := strings.Cut(part, "=")
		if !ok {
			return SecurityFactTarget{Version: "v1", Subject: trimmed}
		}
		switch name {
		case "node":
			target.Node = value
		case "key":
			target.Key = value
		case "event":
			target.Event = value
		case "token":
			target.Token = value
		case "account":
			target.Account = value
		default:
			// An unknown field means a newer writer than this reader. Do not guess.
			return SecurityFactTarget{Version: "v1", Subject: trimmed}
		}
	}
	switch {
	case target.Node != "":
		target.Subject = target.Node
	case target.Event != "":
		target.Subject = target.Event
	case target.Account != "":
		target.Subject = target.Account
	default:
		return SecurityFactTarget{Version: "v1", Subject: trimmed}
	}
	return target
}
