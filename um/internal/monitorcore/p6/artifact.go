package p6

import (
	"crypto/sha256"
	"encoding/hex"
	"io"

	"regexp"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/pyval"
)

const (
	// ArtifactDir is the installed generic Agent artifact directory
	// (p6_artifact.py :: ARTIFACT_DIR). It is public/read-only: the root-only
	// helper tree is intentionally not traversable by the web user and must
	// never become an artifact parent.
	ArtifactDir = "/usr/local/share/sbox-p6-artifact"
	// MaxArtifactBytes bounds the generic Agent zipapp.
	MaxArtifactBytes int64 = 4 * 1024 * 1024
	// maxArtifactBytes is the oracle's MAX_ARTIFACT_BYTES.
	maxArtifactBytes = MaxArtifactBytes
	// maxArtifactManifestBytes bounds artifact.json (the oracle reads 2048+1).
	maxArtifactManifestBytes int64 = 2048
)

var (
	artifactVersionPattern = regexp.MustCompile(`^p6-agent-source-1-[0-9a-f]{16}$`)
	hex64Pattern           = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Manifest is the verified generic Agent manifest
// (p6_artifact.py :: MANIFEST_KEYS). It is the closed record a bundle embeds.
type Manifest struct {
	V       int64
	Version string
	SHA256  string
	Size    int64
}

// asValue renders the manifest as the canonical JSON object the bundle embeds.
func (m Manifest) asValue() *pyval.Value {
	return valueOf(
		"v", pyval.VInt(m.V),
		"version", pyval.VString(m.Version),
		"sha256", pyval.VString(m.SHA256),
		"size", pyval.VInt(m.Size),
	)
}

// manifestFromValue validates a decoded manifest value, mirroring
// p6_artifact.validate_manifest exactly (closed key set, exact types, version
// derived from the digest prefix, bounded size).
func manifestFromValue(value *pyval.Value) (Manifest, error) {
	object, ok := jsonObject(value)
	if !ok || !hasExactKeys(object, "v", "version", "sha256", "size") {
		return Manifest{}, errArtifact()
	}
	versionNumber, ok := jsonInt(object.Get("v"))
	if !ok || versionNumber != 1 {
		return Manifest{}, errArtifact()
	}
	version, ok := jsonString(object.Get("version"))
	if !ok || !artifactVersionPattern.MatchString(version) {
		return Manifest{}, errArtifact()
	}
	digest, ok := jsonString(object.Get("sha256"))
	if !ok || !hex64Pattern.MatchString(digest) {
		return Manifest{}, errArtifact()
	}
	size, ok := jsonInt(object.Get("size"))
	if !ok || size <= 0 || size > maxArtifactBytes {
		return Manifest{}, errArtifact()
	}
	if version != "p6-agent-source-1-"+digest[:16] {
		return Manifest{}, errArtifact()
	}
	return Manifest{V: 1, Version: version, SHA256: digest, Size: size}, nil
}

// ParseManifest decodes and validates a manifest document (artifact.json).
func ParseManifest(raw []byte) (Manifest, error) {
	value, err := decodeStrictJSON(raw)
	if err != nil {
		return Manifest{}, errArtifact()
	}
	return manifestFromValue(value)
}

// validateManifest re-validates a Manifest value that came in as a struct (the
// bundle's parts and the distribution's artifact record). The oracle calls
// validate_manifest on the parsed dict; reconstructing the closed value gives the
// same guarantees against a caller that built the struct by hand.
func validateManifest(manifest Manifest) (Manifest, error) {
	return manifestFromValue(manifest.asValue())
}

// ArtifactStore is the read-side port for the installed generic artifact. The
// HTTP surface holds one of these; Production wires NewArtifactStore. Nothing in
// this package accepts a caller-supplied directory from a request.
type ArtifactStore interface {
	ReadArtifact() (Manifest, []byte, error)
}

type artifactStore struct{ directory string }

// NewArtifactStore returns a store rooted at directory. The directory is
// constructor/test wiring -- the oracle says the same: "Directory override is
// constructor/test wiring, never HTTP/RPC input."
func NewArtifactStore(directory string) ArtifactStore { return artifactStore{directory: directory} }

func (s artifactStore) ReadArtifact() (Manifest, []byte, error) {
	return ReadArtifact(s.directory)
}

// ReadArtifact reads and verifies the installed generic Agent artifact.
func ReadArtifact(directory string) (Manifest, []byte, error) {
	return readArtifact(defaultFS, directory)
}

func readArtifact(fs fileSystem, directory string) (Manifest, []byte, error) {
	fail := func() (Manifest, []byte, error) { return Manifest{}, nil, errArtifact() }
	if !fs.Posix() {
		return fail()
	}
	root, err := fs.Abs(directory)
	if err != nil {
		return fail()
	}
	if err := checkArtifactAuthority(fs, root); err != nil {
		return fail()
	}
	manifestRaw, err := readSecureFile(fs, fs.Join(root, "artifact.json"), maxArtifactManifestBytes)
	if err != nil {
		return fail()
	}
	manifest, err := ParseManifest(manifestRaw)
	if err != nil {
		return fail()
	}
	raw, err := readSecureFile(fs, fs.Join(root, "p6-agent.pyz"), maxArtifactBytes)
	if err != nil {
		return fail()
	}
	if int64(len(raw)) != manifest.Size || sha256Hex(raw) != manifest.SHA256 {
		return fail()
	}
	return manifest, raw, nil
}

// checkArtifactAuthority mirrors p6_artifact.read_artifact's walk: every ancestor
// of the artifact directory (including it) must be a root-owned directory that
// is not group/other writable and is other-executable; the artifact directory
// itself must additionally be exactly 0:0 0755. Without the world-execute bit
// the unprivileged web process could not traverse the very file it is trusted to
// read, so the layout is refused even when root can read it.
func checkArtifactAuthority(fs fileSystem, root string) error {
	path := root
	for {
		meta, err := fs.Lstat(path)
		if err != nil {
			return err
		}
		if !meta.Mode.IsDir() || meta.UID != 0 || meta.perm()&0o022 != 0 || meta.perm()&0o001 == 0 {
			return errInsecure
		}
		if path == root && (meta.GID != 0 || meta.perm() != 0o755) {
			return errInsecure
		}
		parent := fs.Dir(path)
		if parent == path {
			return nil
		}
		path = parent
	}
}

// readSecureFile is p6_artifact._read: lstat before, O_NOFOLLOW open, fstat,
// lstat after -- all three must describe the same 0:0 0644 single-link regular
// file -- then a bounded read whose length must equal the fstat size.
func readSecureFile(fs fileSystem, path string, limit int64) ([]byte, error) {
	before, err := fs.Lstat(path)
	if err != nil {
		return nil, err
	}
	handle, err := fs.OpenNoFollow(path)
	if err != nil {
		return nil, err
	}
	defer handle.Close()
	opened, err := handle.Stat()
	if err != nil {
		return nil, err
	}
	after, err := fs.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !opened.Mode.IsRegular() ||
		opened.Nlink != 1 ||
		opened.UID != 0 || opened.GID != 0 || opened.perm() != 0o644 ||
		before.Dev != opened.Dev || before.Ino != opened.Ino ||
		after.Dev != opened.Dev || after.Ino != opened.Ino {
		return nil, errInsecure
	}
	raw, err := io.ReadAll(io.LimitReader(handle, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, errTooLarge
	}
	final, err := handle.Stat()
	if err != nil {
		return nil, err
	}
	if final.Size != int64(len(raw)) {
		return nil, errSizeMismatch
	}
	return raw, nil
}

func sha256Hex(raw []byte) string {
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}
