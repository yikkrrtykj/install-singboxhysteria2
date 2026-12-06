package journal

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

// KeyFilename is the reader-local HMAC key. It lives in the state directory,
// mode 0600, owned by the reader identity, and never leaves the process: it is
// not in the exchange, not in the database, not in a log line.
const KeyFilename = "hmac.key"

// FPHexLen is the truncated fingerprint length in hex characters.
const FPHexLen = 16

// MaxTemplateTokens bounds the hashed template, so a long message cannot
// produce an unbounded amount of hashed material.
const MaxTemplateTokens = 24

// ErrKeyUnavailable is the sanitised key failure. It never carries a path.
var ErrKeyUnavailable = errors.New("hmac_key_unavailable")

var quotedRes = []*regexp.Regexp{
	regexp.MustCompile(`"[^"]*"`),
	regexp.MustCompile(`'[^']*'`),
}

// dropTokenRes are the privacy drop rules. A token matching ANY of them never
// reaches the hash.
//
// Note the fourth rule: `\A[0-9a-f:]{2,}\z` is an IPv6-ish shape, and because it
// is anchored and accepts any a-f run it also rejects ordinary short words made
// only of a-f letters ("add", "face", "dead"). That is the oracle's behaviour,
// not an accident of this port, and it is reproduced exactly: a template that
// dropped such a word is a different hash input, so "fixing" it here would
// silently change every fingerprint the Monitor has ever stored.
var dropTokenRes = []*regexp.Regexp{
	regexp.MustCompile(`\A[a-z0-9._-]+\.[a-z]{2,}\z`),
	regexp.MustCompile(`[a-z0-9._-]*\p{Nd}[a-z0-9._-]*\.[a-z]{2,}`),
	regexp.MustCompile(`\A\p{Nd}{1,3}(\.\p{Nd}{1,3}){3}\z`),
	regexp.MustCompile(`\A[0-9a-f:]{2,}\z`),
	regexp.MustCompile(`/`),
	regexp.MustCompile(`@`),
	regexp.MustCompile(`\A[a-z0-9+/=_-]{16,}\z`),
}

// keptRe is the only shape that survives: 1-12 lowercase ASCII letters.
var keptRe = regexp.MustCompile(`\A[a-z]{1,12}\z`)

// residualRes is the defense-in-depth check applied to the JOINED template. The
// oracle builds it as "every drop rule except the kept rule", which here is all
// of them.
var residualRes = dropTokenRes

// BuildTemplate privacy-tokenises a normalised message into the hashed template:
// only lowercase alphabetic words of at most 12 characters, at most 24 of them,
// space-joined. Hostnames, paths, credentials, quoted spans, digits and hex runs
// are dropped BY CONSTRUCTION, so there is nothing to redact afterwards.
func BuildTemplate(normalizedText string) string {
	text := normalizedText
	for _, rx := range quotedRes {
		text = rx.ReplaceAllString(text, " ")
	}
	kept := make([]string, 0, MaxTemplateTokens)
	for _, token := range strings.Fields(text) {
		if !keptRe.MatchString(token) {
			continue
		}
		drop := false
		for _, rx := range dropTokenRes {
			if rx.MatchString(token) {
				drop = true
				break
			}
		}
		if drop {
			continue
		}
		kept = append(kept, token)
		if len(kept) >= MaxTemplateTokens {
			break
		}
	}
	return strings.Join(kept, " ")
}

// ResidualUnsafe is the R4 defense-in-depth check: a template that still matches
// a drop-rule shape must not be hashed at all. The caller folds it to fp=null
// and counts it as `limited`.
func ResidualUnsafe(template string) bool {
	for _, rx := range residualRes {
		if rx.MatchString(template) {
			return true
		}
	}
	return false
}

// Fingerprint is HMAC-SHA256(key, template) truncated to 16 hex characters. An
// unsalted hash of lightly-normalised text would be reversible by dictionary
// attack; the reader-local key is what makes it not.
func Fingerprint(key []byte, template string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(template))
	return hex.EncodeToString(mac.Sum(nil))[:FPHexLen]
}

// LoadOrCreateKey returns the reader-local key, creating it on first start.
//
// Creation is O_EXCL so a concurrent start cannot half-write a key; an existing
// file is read through the strict loader and never repaired. Every successful
// load fsyncs the containing directory, because an existing key whose creation
// run died before the directory fsync has not been proven durable and must not
// launder its way into first use.
func LoadOrCreateKey(stateDir string) ([]byte, error) {
	path := filepath.Join(stateDir, KeyFilename)
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		// Never follow a symlink key: the whole point of the key is that it
		// is not attacker-influenced.
		return nil, ErrKeyUnavailable
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	switch {
	case err == nil:
		key := make([]byte, 32)
		if _, readErr := rand.Read(key); readErr != nil {
			file.Close()
			_ = os.Remove(path)
			return nil, ErrKeyUnavailable
		}
		if _, writeErr := file.Write(key); writeErr != nil {
			file.Close()
			_ = os.Remove(path)
			return nil, ErrKeyUnavailable
		}
		if syncErr := file.Sync(); syncErr != nil {
			file.Close()
			_ = os.Remove(path)
			return nil, ErrKeyUnavailable
		}
		if closeErr := file.Close(); closeErr != nil {
			_ = os.Remove(path)
			return nil, ErrKeyUnavailable
		}
		// Defeat umask, same recipe as the exchange writer.
		if chmodErr := os.Chmod(path, 0o600); chmodErr != nil {
			_ = os.Remove(path)
			return nil, ErrKeyUnavailable
		}
	case os.IsExist(err):
		// Fall through to the strict loader.
	default:
		return nil, ErrKeyUnavailable
	}
	key, err := safeReadKey(path)
	if err != nil {
		return nil, err
	}
	if err := fsyncDir(stateDir); err != nil {
		return nil, ErrKeyUnavailable
	}
	return key, nil
}

// safeReadKey is THE loader: regular file only, mode exactly 0600 on POSIX,
// exactly 32 content bytes. Any deviation is a failure -- never a silent
// re-create.
func safeReadKey(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, ErrKeyUnavailable
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, ErrKeyUnavailable
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		return nil, ErrKeyUnavailable
	}
	// Read 33 bytes: one more than the contract, so a longer file is detected
	// rather than silently truncated.
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, ErrKeyUnavailable
	}
	if len(raw) != 32 {
		return nil, ErrKeyUnavailable
	}
	return raw, nil
}
