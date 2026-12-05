package journal

import (
	"errors"
	"os"
	"path/filepath"
	"sort"
	"unicode/utf8"
)

// ErrExchangeDirUnreadable is the B7-B distinction, as an error value the caller
// can test for.
//
// An exchange directory that cannot be enumerated at all -- missing, not
// searchable for this identity, not a directory -- is NOT "empty". The two must
// never collapse into the same answer, or a permission break freezes ingest at
// its current terminal while looking exactly like a healthy pass.
var ErrExchangeDirUnreadable = errors.New("journal exchange directory is not enumerable")

// ScanExchangeDir returns seq -> filename for every file matching the strict
// grammar.
//
// Symlinks and non-regular files are excluded here by shape only; the regular-file
// check is repeated at open, because the gap between the two is where a race
// lives.
func ScanExchangeDir(outDir string) (map[int64]string, error) {
	entries, err := os.ReadDir(outDir)
	if err != nil {
		return nil, ErrExchangeDirUnreadable
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	sort.Strings(names)
	found := map[int64]string{}
	for _, name := range names {
		match := FilenameRe.FindStringSubmatch(name)
		if match == nil {
			continue
		}
		seq, ok := parseSeq(match[1])
		if !ok {
			continue
		}
		found[seq] = name
	}
	return found, nil
}

// ReadAndValidate loads and validates one exchange file. It returns the body and
// its event records, or a sanitised code. Fail-closed per file: an extra key, a
// missing key, a wrong type or an out-of-range value invalidates the WHOLE file.
func ReadAndValidate(outDir, name string, filenameSeq int64) (string, []map[string]any, string) {
	path := filepath.Join(outDir, name)
	info, err := os.Lstat(path)
	if err != nil {
		return "", nil, "exchange_unreadable"
	}
	if !FilenameRe.MatchString(name) {
		return "", nil, "exchange_bad_name"
	}
	if !info.Mode().IsRegular() {
		return "", nil, "exchange_not_regular"
	}
	if info.Size() > MaxFileBytes {
		return "", nil, "exchange_too_large"
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", nil, "exchange_unreadable"
	}
	if len(raw) > MaxFileBytes {
		return "", nil, "exchange_too_large"
	}
	// The oracle opens the file in TEXT mode, so undecodable bytes raise before
	// any sanitised code can be returned; the Monitor contains that and files it
	// under the closed vocabulary as exchange_unreadable. Doing it here keeps the
	// vocabulary identical without letting a decode error escape.
	if !utf8.Valid(raw) {
		return "", nil, "exchange_unreadable"
	}
	body := string(raw)
	if code := ParseExchangeText(body, filenameSeq); code != "" {
		return "", nil, code
	}
	records := make([]map[string]any, 0, 8)
	for _, line := range splitLines(body) {
		if line == "" {
			continue
		}
		obj, ok := DecodeJSONObject(line)
		if !ok {
			// Unreachable: ParseExchangeText already proved every line parses.
			return "", nil, "exchange_bad_json"
		}
		if kind, _ := obj["t"].(string); kind == "e" {
			records = append(records, obj)
		}
	}
	return body, records, ""
}

// ApplyFunc persists one file's aggregates AND the terminal advance as ONE atomic
// storage transaction.
//
// Returning nil means committed; returning an error means nothing settled and the
// sequence is retried next pass, which is safe because re-encountering a seq at or
// below the terminal is a no-op.
type ApplyFunc func(header map[string]any, records []map[string]any, seq int64) error

// SettleHooks are the storage callbacks.
//
// The pure contract in the oracle counts gaps and rejections; the Monitor
// persists them. Rather than have two loops that can drift, the loop is shared and
// these callbacks are where the storage side attaches. A nil callback means
// "count only", which is exactly what the contract's own settle() does.
type SettleHooks struct {
	// Apply is required for valid files.
	Apply ApplyFunc
	// Gap persists the skipped interval [fromSeq, toSeq) BEFORE the next file is
	// read. A failure blocks settlement at fromSeq.
	Gap func(fromSeq, toSeq int64) error
	// Rejected persists the terminal rejection of one file. A failure blocks
	// settlement at seq.
	Rejected func(seq int64, code string) error
}

// SettleResult is one ingest pass.
type SettleResult struct {
	Terminal      int64
	Gaps          int64
	Rejected      int64
	Consumed      int64
	LastConsumed  *int64
	BlockedAt     *int64
	RejectedCodes map[int64]string
}

// Settle runs one ingest pass over outDir from the stored terminal sequence.
//
// Policies, all frozen:
//   - journal_terminal_seq is the SOLE continuity authority.
//   - Files settle STRICTLY ascending from terminal+1 -- no leapfrogging. A
//     failed apply settles nothing and blocks higher sequences for the cycle.
//   - A terminally rejected (schema-invalid) file advances the terminal exactly
//     once and bumps the rejected counter once, so a 10-second forever-reject loop
//     is impossible; a later valid file around it records NO gap.
//   - A missing file that a higher arrival leaps over counts the gap exactly once
//     at discovery; a late-arriving skipped sequence is then ignored by the
//     seq<=terminal rule and never re-counted or retracted.
//
// An unreadable exchange directory returns ErrExchangeDirUnreadable BEFORE
// anything settles: storage that was never read is never reported as a clean pass.
func Settle(outDir string, terminalSeq int64, hooks SettleHooks) (SettleResult, error) {
	files, err := ScanExchangeDir(outDir)
	if err != nil {
		return SettleResult{}, err
	}
	result := SettleResult{
		Terminal:      terminalSeq,
		RejectedCodes: map[int64]string{},
	}
	seq := terminalSeq + 1
	for {
		_, present := files[seq]
		if !present && !anyAtOrAbove(files, seq) {
			break
		}
		if !present {
			// Discovery-time gap settlement: count the whole skipped interval
			// ONCE, move the terminal to seq-1, continue.
			next, ok := nextAtOrAbove(files, seq)
			if !ok {
				break
			}
			if hooks.Gap != nil {
				if err := hooks.Gap(seq, next); err != nil {
					blocked := seq
					result.BlockedAt = &blocked
					break
				}
			}
			result.Gaps += next - seq
			result.Terminal = next - 1
			seq = next
		}
		body, records, code := ReadAndValidate(outDir, files[seq], seq)
		if code != "" {
			// Terminally rejected: settles once, is never re-read, and later
			// sequences continue -- no forever-reject loop, no gap.
			if hooks.Rejected != nil {
				if err := hooks.Rejected(seq, code); err != nil {
					blocked := seq
					result.BlockedAt = &blocked
					break
				}
			}
			result.Terminal = seq
			result.Rejected++
			result.RejectedCodes[seq] = code
			seq++
			continue
		}
		header, ok := DecodeJSONObject(firstLine(body))
		if !ok {
			// Unreachable: ParseExchangeText proved line 0 is a valid header.
			result.BlockedAt = &seq
			break
		}
		if hooks.Apply == nil {
			blocked := seq
			result.BlockedAt = &blocked
			break
		}
		if err := hooks.Apply(header, records, seq); err != nil {
			// NOT terminal: no counters, no advance, and higher sequences do NOT
			// leapfrog a file that merely failed to settle.
			blocked := seq
			result.BlockedAt = &blocked
			break
		}
		result.Terminal = seq
		consumed := seq
		result.LastConsumed = &consumed
		result.Consumed++
		seq++
	}
	return result, nil
}

func firstLine(body string) string {
	for i := 0; i < len(body); i++ {
		if body[i] == '\n' {
			return body[:i]
		}
	}
	return body
}

func splitLines(body string) []string {
	lines := []string{}
	start := 0
	for i := 0; i < len(body); i++ {
		if body[i] == '\n' {
			lines = append(lines, body[start:i])
			start = i + 1
		}
	}
	lines = append(lines, body[start:])
	return lines
}

func anyAtOrAbove(files map[int64]string, seq int64) bool {
	for candidate := range files {
		if candidate >= seq {
			return true
		}
	}
	return false
}

func nextAtOrAbove(files map[int64]string, seq int64) (int64, bool) {
	var best int64
	found := false
	for candidate := range files {
		if candidate >= seq && (!found || candidate < best) {
			best, found = candidate, true
		}
	}
	return best, found
}
