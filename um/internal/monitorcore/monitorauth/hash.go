package monitorauth

// Password and recovery-key hashing, ported from web/auth.py.
//
// The record format is a wire contract in both directions: this package must verify
// hashes the Python Manager wrote at setup time, and must write hashes the Python
// rollback path can verify. So the field names, the base64 alphabet (standard, padded)
// and the scrypt parameters are copied rather than chosen.

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"unicode/utf8"

	"golang.org/x/crypto/scrypt"
)

const (
	// ScryptN, ScryptR, ScryptP and ScryptDKLEN are the oracle's cost parameters.
	// They are recorded in every hash, so a record always carries the parameters
	// needed to verify it -- changing these constants never invalidates an old hash.
	ScryptN     = 1 << 14
	ScryptR     = 8
	ScryptP     = 1
	ScryptDKLEN = 32
	SaltBytes   = 16

	// MinPasswordLength is the oracle's boundary, counted in characters rather than
	// bytes because Python counts code points.
	MinPasswordLength = 8
)

// HashRecord is one stored scrypt hash. The JSON tags are the oracle's.
type HashRecord struct {
	Algorithm string `json:"algorithm"`
	N         int    `json:"n"`
	R         int    `json:"r"`
	P         int    `json:"p"`
	Salt      string `json:"salt"`
	Hash      string `json:"hash"`
}

// HashSecret hashes a password or recovery key exactly as AuthStore does.
func HashSecret(secret string) (HashRecord, error) {
	salt := make([]byte, SaltBytes)
	if _, err := rand.Read(salt); err != nil {
		return HashRecord{}, fmt.Errorf("monitorauth: salt: %w", err)
	}
	digest, err := scrypt.Key([]byte(secret), salt, ScryptN, ScryptR, ScryptP,
		ScryptDKLEN)
	if err != nil {
		return HashRecord{}, fmt.Errorf("monitorauth: scrypt: %w", err)
	}
	return HashRecord{
		Algorithm: "scrypt",
		N:         ScryptN,
		R:         ScryptR,
		P:         ScryptP,
		Salt:      base64.StdEncoding.EncodeToString(salt),
		Hash:      base64.StdEncoding.EncodeToString(digest),
	}, nil
}

// VerifySecret checks a secret against a record in constant time.
//
// The expected digest's LENGTH is what decides dklen, exactly as the oracle does:
// a record whose hash is 16 bytes is verified with a 16-byte derivation, so a
// hand-written record still verifies. Every malformed shape answers false rather
// than an error, because the caller's only two answers are "authentic" and "not".
func VerifySecret(secret string, record HashRecord) bool {
	if record.Algorithm != "scrypt" {
		return false
	}
	if record.N <= 0 || record.R <= 0 || record.P <= 0 {
		return false
	}
	salt, err := base64.StdEncoding.DecodeString(record.Salt)
	if err != nil {
		return false
	}
	expected, err := base64.StdEncoding.DecodeString(record.Hash)
	if err != nil || len(expected) == 0 {
		return false
	}
	digest, err := scrypt.Key([]byte(secret), salt, record.N, record.R,
		record.P, len(expected))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(digest, expected) == 1
}

// ValidatePassword enforces the oracle's only password rule.
//
// The length is counted in code points, matching Python's len(): a seven-character
// password is refused whether or not it is ASCII.
func ValidatePassword(password string) error {
	if utf8.RuneCountInString(password) < MinPasswordLength {
		return errors.New("password must be a string of at least " +
			fmt.Sprint(MinPasswordLength) + " characters")
	}
	return nil
}
