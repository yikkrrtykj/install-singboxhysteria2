package journal

import (
	"regexp"
	"unicode/utf8"
)

// CursorMaxBytes bounds an opaque journal cursor. systemd declares the format
// private, so the value is never parsed -- only length- and character-checked.
// The bound is generous (4096 UTF-8 bytes, more than 10x observed) so that
// correctness is never coupled to today's format.
const CursorMaxBytes = 4096

// Two framings are accepted for `journalctl --show-cursor` output. The first is
// the REAL one printed by every supported baseline (v249 journalctl.c:2782,
// v255:1928, main journalctl-show.c:512): the literal line `-- cursor: <opaque>`.
// The second is the fixture framing used by in-process fakes; the live gate
// asserts the real form against the installed binary, so accepting the fixture
// form here cannot mask a regression.
var (
	showCursorRealRe    = regexp.MustCompile(`(?m)^-- cursor: (` + pyNotSpace + `+)$`)
	showCursorFixtureRe = regexp.MustCompile(`(?m)^cursor: (` + pyNotSpace + `+)$`)
)

// ValidateCursor reports whether value is a usable opaque cursor.
//
// Control characters are rejected not for aesthetics but because they can never
// appear in a real cursor while enabling argv and log spoofing: the cursor is
// passed as a direct list-form argv element, so a newline in it would be
// harmless, but a cursor that reaches a log line unescaped would not be.
func ValidateCursor(value string) bool {
	if value == "" {
		return false
	}
	if !utf8.ValidString(value) {
		return false
	}
	if n := len(value); n < 1 || n > CursorMaxBytes {
		return false
	}
	for _, r := range value {
		if r < 0x21 || (r >= 0x7F && r <= 0x9F) {
			return false
		}
	}
	return true
}

// ParseShowCursor extracts the cursor from `journalctl --show-cursor` output.
//
// Only the two fixed framings are stripped -- whole line, single token -- and
// the captured value then runs through the SAME validator as every other cursor
// path. Anything else (trailing text, other prefixes, multiple fields) yields
// ok=false. Nothing here is ever logged.
func ParseShowCursor(stdout string) (string, bool) {
	for _, rx := range []*regexp.Regexp{showCursorRealRe, showCursorFixtureRe} {
		match := rx.FindStringSubmatch(stdout)
		if match == nil {
			continue
		}
		if ValidateCursor(match[1]) {
			return match[1], true
		}
		return "", false
	}
	return "", false
}
