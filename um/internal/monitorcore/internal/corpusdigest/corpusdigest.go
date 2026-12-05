// Package corpusdigest owns the ONE rule by which a differential corpus names the
// Python source it was generated from.
//
// Why this is not just sha256.Sum256(os.ReadFile(path)):
//
// The corpora are generated on a developer machine and verified on CI. A checkout
// can rewrite line endings -- `core.autocrlf=true` on Windows turns the committed
// LF blob into a CRLF working tree -- so the same commit produces different bytes
// in two working trees. Hashing the raw bytes would make the recorded digest a
// property of the developer's git configuration instead of a property of the
// oracle, and the mismatch only shows up on CI, as a "the source changed" failure
// for a file nobody touched.
//
// The digest therefore covers the LOGICAL file: CRLF is folded to LF before
// hashing. `gen_*cases.py` and `testdata/oracle.py` apply the identical rule, and
// every differential package must call this function rather than hashing on its
// own, so the generator and the verifier cannot drift apart.
package corpusdigest

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
)

// SourceDigest returns the hex SHA-256 of an oracle source file with CRLF folded
// to LF.
func SourceDigest(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return BytesDigest(raw), nil
}

// BytesDigest applies the same canonicalisation to bytes already in memory.
func BytesDigest(raw []byte) string {
	canonical := make([]byte, 0, len(raw))
	for index := 0; index < len(raw); index++ {
		if raw[index] == '\r' && index+1 < len(raw) && raw[index+1] == '\n' {
			continue
		}
		canonical = append(canonical, raw[index])
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:])
}
