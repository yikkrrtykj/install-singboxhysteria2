package corpusdigest

import (
	"os"
	"path/filepath"
	"testing"
)

// TestBytesDigestFoldsOnlyCRLF pins the canonicalisation rule against the Python
// side, which is `raw.replace(b"\r\n", b"\n")`. A lone CR is content, not a line
// ending, and must survive: folding it would let a source that differs by one byte
// hash the same as another.
func TestBytesDigestFoldsOnlyCRLF(t *testing.T) {
	cases := []struct {
		name string
		a    string
		b    string
		same bool
	}{
		{"crlf equals lf", "a\r\nb\r\n", "a\nb\n", true},
		{"lone cr is content", "a\rb\n", "a\nb\n", false},
		{"empty equals empty", "", "", true},
		{"no trailing newline still folds", "x\r\n", "x\n", true},
		{"folded text differs from text", "a\r\nb\n", "a\nb\nc\n", false},
	}
	for _, item := range cases {
		t.Run(item.name, func(t *testing.T) {
			got := BytesDigest([]byte(item.a)) == BytesDigest([]byte(item.b))
			if got != item.same {
				t.Fatalf("digest equality = %v, want %v", got, item.same)
			}
		})
	}
}

// TestSourceDigestReadsTheFile keeps the file-reading wrapper honest: it must hash
// the file's content, not its name or its size.
func TestSourceDigestReadsTheFile(t *testing.T) {
	dir := t.TempDir()
	first := filepath.Join(dir, "one.py")
	second := filepath.Join(dir, "two.py")
	if err := os.WriteFile(first, []byte("x = 1\r\n"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := os.WriteFile(second, []byte("x = 1\n"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	one, err := SourceDigest(first)
	if err != nil {
		t.Fatalf("digest: %v", err)
	}
	two, err := SourceDigest(second)
	if err != nil {
		t.Fatalf("digest: %v", err)
	}
	if one != two {
		t.Fatalf("a CRLF checkout and an LF checkout of the same source hashed differently")
	}
	if _, err := SourceDigest(filepath.Join(dir, "absent.py")); err == nil {
		t.Fatal("a missing source was digested instead of reported")
	}
}
