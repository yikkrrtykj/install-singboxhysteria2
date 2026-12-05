package journal

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxMessageChars caps the normalised text before classification. It is a
// matching input only, never an output: the exchange schema has no text field.
const MaxMessageChars = 4096

// prefixRes are the leading timestamp/prefix noise forms seen across the
// supported baselines: ISO-8601 (space or T, optional fraction and zone), slash
// dates, bracketed monotonic/pid prefixes, and systemd's own `t=...` form.
//
// They are applied REPEATEDLY, all four per pass, until a pass strips nothing:
// a date and a time can be two separate tokens, and a pid prefix can precede an
// ISO stamp.
var prefixRes = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\A\p{Nd}{4}-\p{Nd}{2}-\p{Nd}{2}[ t]\p{Nd}{2}:\p{Nd}{2}:\p{Nd}{2}(\.\p{Nd}+)?(z|[+-]\p{Nd}{2}:?\p{Nd}{2})?` + pySpace + `+`),
	regexp.MustCompile(`\A\p{Nd}{4}/\p{Nd}{2}/\p{Nd}{2} \p{Nd}{1,2}:\p{Nd}{2}:\p{Nd}{2}` + pySpace + `+`),
	regexp.MustCompile(`\A\[` + pySpace + `*\p{Nd}{1,7}\]` + pySpace + `+`),
	regexp.MustCompile(`(?i)\At=\p{Nd}{4}-\p{Nd}{2}-\p{Nd}{2}t\p{Nd}{2}:\p{Nd}{2}:\p{Nd}{2}[tz][\p{Nd}:+-]*` + pySpace + `+`),
}

// levelTokens is ordered: "warning" must be tried before "warn", exactly as the
// oracle's alternation is ordered.
var levelTokens = []string{"error", "warning", "warn", "info", "debug"}

var levelMap = map[string]string{
	"error": "error", "warn": "warn", "warning": "warn",
	"info": "info", "debug": "debug",
}

// DecodeMessage renders a raw MESSAGE value as text.
//
// Decoding is lossy on purpose: replacement characters can only ever REDUCE
// matches, never invent secrets, and nothing text-shaped crosses the boundary
// anyway. journalctl -o json emits a string; some variants emit a byte array,
// which is what the []any branch handles.
func DecodeMessage(raw any) string {
	switch value := raw.(type) {
	case string:
		return value
	case []byte:
		return strings.ToValidUTF8(string(value), "\uFFFD")
	case []any:
		// Some json output variants expose MESSAGE as a byte array. An
		// out-of-range element makes the conversion impossible, and the
		// oracle answers "" rather than guessing a byte.
		buf := make([]byte, 0, len(value))
		for _, item := range value {
			n, ok := asInt(item)
			if !ok || n < 0 || n > 255 {
				return ""
			}
			buf = append(buf, byte(n))
		}
		return strings.ToValidUTF8(string(buf), "\uFFFD")
	}
	return ""
}

// NormalizeMessage lowercases, strips prefix noise and one leading level token,
// and caps the result. It returns the matching text and the detected level
// ("" when there was none).
func NormalizeMessage(raw any) (string, string) {
	text := pyLower(DecodeMessage(raw))
	for {
		stripped := false
		for _, rx := range prefixRes {
			loc := rx.FindStringIndex(text)
			if loc == nil {
				continue
			}
			text = text[loc[1]:]
			stripped = true
		}
		if !stripped {
			break
		}
	}
	level := ""
	if token, rest, ok := matchLevel(text); ok {
		level = levelMap[token]
		text = strings.TrimLeft(rest, " \t:;,")
	}
	if utf8.RuneCountInString(text) > MaxMessageChars {
		runes := []rune(text)
		text = string(runes[:MaxMessageChars])
	}
	return text, level
}

// matchLevel reproduces `\A(error|warning|warn|info|debug)(?=$|[\s:,;\[])`.
//
// Go's regexp has no lookahead, so the boundary is checked by hand. The check is
// exactly the oracle's: end of text, or one of whitespace / ':' / ',' / ';' /
// '['. It is NOT "any non-letter", which would accept `error_code` as a level.
func matchLevel(text string) (token, rest string, ok bool) {
	for _, candidate := range levelTokens {
		if !strings.HasPrefix(text, candidate) {
			continue
		}
		after := text[len(candidate):]
		if after == "" {
			return candidate, after, true
		}
		if strings.ContainsRune(":,;[", rune(after[0])) {
			return candidate, after, true
		}
		if r, _ := utf8.DecodeRuneInString(after); isPySpace(r) {
			return candidate, after, true
		}
		// A longer token can still match at this position (e.g. "warn" fails
		// the boundary but "warning" would not have been reached because it is
		// tried first). Continue so the next candidate gets its chance.
	}
	return "", text, false
}

// isPySpace mirrors Python's str whitespace predicate for the one character the
// level boundary looks at.
func isPySpace(r rune) bool {
	switch r {
	case 0x1c, 0x1d, 0x1e, 0x1f:
		// Python's Py_UNICODE_ISSPACE accepts the ASCII file/group/record/
		// unit separators; unicode.IsSpace does not.
		return true
	}
	return unicode.IsSpace(r)
}

// pyLower applies Python's str.lower().
//
// The one place Python's lowercase mapping is not rune-for-rune is U+0130
// (LATIN CAPITAL LETTER I WITH DOT ABOVE), which expands to "i" + U+0307. Go's
// strings.ToLower maps it to plain "i", which would silently change the length
// of a message and therefore the byte offsets of everything classified after
// it. The special case is handled explicitly; every other mapping agrees.
func pyLower(text string) string {
	if !strings.ContainsRune(text, 0x130) {
		return strings.ToLower(text)
	}
	var b strings.Builder
	b.Grow(len(text) + 8)
	for _, r := range text {
		if r == 0x130 {
			b.WriteString("i\u0307")
			continue
		}
		b.WriteRune(unicode.ToLower(r))
	}
	return b.String()
}
