package p6

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"

	"regexp"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/pyval"
)

const (
	// DistributionDir is the root-admitted Windows distribution directory
	// (p6_distribution.py :: DISTRIBUTION_DIR).
	DistributionDir = "/usr/local/share/sbox-p6-windows"
	// MaxArchiveBytes bounds one Windows installer archive.
	MaxArchiveBytes int64 = 64 * 1024 * 1024
	// MaxManifestBytes bounds release.json / current.json / artifact.json.
	MaxManifestBytes int64 = 32768
	// MaxDistributionFiles is the oracle's MAX_FILES.
	MaxDistributionFiles = 68
	// DistributionKind is the closed release kind.
	DistributionKind = "p6-windows-distribution/1"
	// DistributionRuntime is the one packaged CPython runtime identity.
	DistributionRuntime = "cpython-3.13.16-amd64"
	// DistributionPointerMaxBytes bounds current.json (the oracle reads 256+1).
	distributionPointerMaxBytes int64 = 256
)

var (
	publisherPattern        = regexp.MustCompile(`^[0-9A-F]{40}$`)
	installationPattern     = regexp.MustCompile(`^(?:P6RemoteProbe|P6InstallerFixture[0-9a-f]{32})$`)
	distributionFilePattern = regexp.MustCompile(
		`^(?:P6Setup\.exe|Setup\.ps1|payload\.cat|payload/release\.json|` +
			`payload/p6-(?:agent|installer)\.pyz|payload/runtime/[A-Za-z0-9_.-]+)$`)
	distributionKeySet = []string{
		"v", "kind", "scope", "publisher", "installation", "timestamped",
		"release", "artifact", "archive", "files",
	}
	requiredDistributionFiles = []string{
		"P6Setup.exe", "Setup.ps1", "payload.cat", "payload/release.json",
		"payload/p6-agent.pyz", "payload/p6-installer.pyz",
		"payload/runtime/python.exe", "payload/runtime/pythonw.exe",
		"payload/runtime/python313.dll", "payload/runtime/python313._pth",
		"payload/runtime/python313.zip",
	}
	// smallDistributionFiles are the entries the installer executes or reads
	// before the runtime is trusted; each is capped at 4 MiB.
	smallDistributionFiles = map[string]struct{}{
		"P6Setup.exe": {}, "Setup.ps1": {}, "payload.cat": {},
		"payload/p6-installer.pyz": {}, "payload/p6-agent.pyz": {},
	}
	pythonPathFile = "python313.zip\n.\n../p6-agent.pyz\n../p6-installer.pyz\n"
)

// FileRecord is the closed {sha256,size} digest record the oracle uses both for
// the whole archive and for each member.
type FileRecord struct {
	SHA256 string
	Size   int64
}

func (r FileRecord) asValue() *pyval.Value {
	return valueOf("sha256", pyval.VString(r.SHA256), "size", pyval.VInt(r.Size))
}

// DistributionManifest is one validated p6-windows-distribution/1 release
// record. Files is keyed by the exact archive member name.
type DistributionManifest struct {
	V            int64
	Kind         string
	Scope        string
	Publisher    string
	Installation string
	Timestamped  bool
	Release      string
	Artifact     Manifest
	Archive      FileRecord
	Files        map[string]FileRecord
}

func (m DistributionManifest) asValue() *pyval.Value {
	files := pyval.NewObject()
	for name, record := range m.Files {
		files.Set(name, record.asValue())
	}
	return valueOf(
		"v", pyval.VInt(m.V),
		"kind", pyval.VString(m.Kind),
		"scope", pyval.VString(m.Scope),
		"publisher", pyval.VString(m.Publisher),
		"installation", pyval.VString(m.Installation),
		"timestamped", pyval.VBool(m.Timestamped),
		"release", pyval.VString(m.Release),
		"artifact", m.Artifact.asValue(),
		"archive", m.Archive.asValue(),
		"files", &pyval.Value{Kind: pyval.KindObject, O: files},
	)
}

// ParseDistributionManifest decodes and validates a release record document.
func ParseDistributionManifest(raw []byte) (DistributionManifest, error) {
	value, err := decodeStrictJSON(raw)
	if err != nil {
		return DistributionManifest{}, errWindows()
	}
	manifest, err := distributionManifestFromValue(value)
	if err != nil {
		return DistributionManifest{}, errWindows()
	}
	return manifest, nil
}

func distributionManifestFromValue(value *pyval.Value) (DistributionManifest, error) {
	object, ok := jsonObject(value)
	if !ok || !hasExactKeys(object, distributionKeySet...) {
		return DistributionManifest{}, errInsecure
	}
	version, ok := jsonInt(object.Get("v"))
	if !ok || version != 1 {
		return DistributionManifest{}, errInsecure
	}
	kind, ok := jsonString(object.Get("kind"))
	if !ok || kind != DistributionKind {
		return DistributionManifest{}, errInsecure
	}
	scope, ok := jsonString(object.Get("scope"))
	if !ok || (scope != "production" && scope != "lab") {
		return DistributionManifest{}, errInsecure
	}
	publisher, ok := jsonString(object.Get("publisher"))
	if !ok || !publisherPattern.MatchString(publisher) {
		return DistributionManifest{}, errInsecure
	}
	timestamped, ok := jsonBool(object.Get("timestamped"))
	if !ok || (scope == "production" && !timestamped) {
		return DistributionManifest{}, errInsecure
	}
	release, ok := jsonString(object.Get("release"))
	if !ok || !hex64Pattern.MatchString(release) {
		return DistributionManifest{}, errInsecure
	}
	installation, ok := jsonString(object.Get("installation"))
	if !ok || !installationPattern.MatchString(installation) {
		return DistributionManifest{}, errInsecure
	}
	if scope == "production" && installation != "P6RemoteProbe" {
		return DistributionManifest{}, errInsecure
	}
	artifact, err := manifestFromValue(object.Get("artifact"))
	if err != nil {
		return DistributionManifest{}, errInsecure
	}
	archive, err := fileRecordFromValue(object.Get("archive"))
	if err != nil {
		return DistributionManifest{}, errInsecure
	}
	filesObject, ok := jsonObject(object.Get("files"))
	if !ok {
		return DistributionManifest{}, errInsecure
	}
	files := make(map[string]FileRecord, filesObject.Len())
	for _, name := range filesObject.Keys() {
		record, err := fileRecordFromValue(filesObject.Get(name))
		if err != nil {
			return DistributionManifest{}, errInsecure
		}
		files[name] = record
	}
	if len(files) < 8 || len(files) > MaxDistributionFiles {
		return DistributionManifest{}, errInsecure
	}
	for _, required := range requiredDistributionFiles {
		if _, present := files[required]; !present {
			return DistributionManifest{}, errInsecure
		}
	}
	var total int64
	for name, record := range files {
		if !distributionFilePattern.MatchString(name) {
			return DistributionManifest{}, errInsecure
		}
		if _, capped := smallDistributionFiles[name]; capped && record.Size > 4*1024*1024 {
			return DistributionManifest{}, errInsecure
		}
		if name == "payload/release.json" && record.Size > MaxManifestBytes {
			return DistributionManifest{}, errInsecure
		}
		total += record.Size
		if total > MaxArchiveBytes {
			return DistributionManifest{}, errInsecure
		}
	}
	return DistributionManifest{
		V: version, Kind: kind, Scope: scope, Publisher: publisher,
		Installation: installation, Timestamped: timestamped, Release: release,
		Artifact: artifact, Archive: archive, Files: files,
	}, nil
}

func fileRecordFromValue(value *pyval.Value) (FileRecord, error) {
	object, ok := jsonObject(value)
	if !ok || !hasExactKeys(object, "sha256", "size") {
		return FileRecord{}, errInsecure
	}
	digest, ok := jsonString(object.Get("sha256"))
	if !ok || !hex64Pattern.MatchString(digest) {
		return FileRecord{}, errInsecure
	}
	size, ok := jsonInt(object.Get("size"))
	if !ok || size <= 0 || size > MaxArchiveBytes {
		return FileRecord{}, errInsecure
	}
	return FileRecord{SHA256: digest, Size: size}, nil
}

// VerifyArchive proves the held software archive against its manifest: the
// pointer digest, the end-of-central-directory bounds (before ZipFile constructs
// entries), the stored/unflagged/regular inventory, every member digest, and the
// payload/release.json agreement with the manifest. The stream is left at 0.
func VerifyArchive(stream io.ReadSeeker, manifest DistributionManifest) error {
	if err := verifyArchive(stream, manifest); err != nil {
		return errWindows()
	}
	return nil
}

func verifyArchive(stream io.ReadSeeker, manifest DistributionManifest) error {
	size, err := readSeekerSize(stream)
	if err != nil {
		return err
	}
	if size != manifest.Archive.Size || size < 22 || size > MaxArchiveBytes {
		return errInsecure
	}
	if _, err := stream.Seek(size-22, io.SeekStart); err != nil {
		return err
	}
	var end [22]byte
	if _, err := io.ReadFull(stream, end[:]); err != nil {
		return err
	}
	if binary.LittleEndian.Uint32(end[0:]) != 0x06054b50 {
		return errInsecure
	}
	diskNumber := binary.LittleEndian.Uint16(end[4:])
	centralDisk := binary.LittleEndian.Uint16(end[6:])
	entriesHere := binary.LittleEndian.Uint16(end[8:])
	entriesTotal := binary.LittleEndian.Uint16(end[10:])
	centralSize := binary.LittleEndian.Uint32(end[12:])
	centralOffset := binary.LittleEndian.Uint32(end[16:])
	commentLength := binary.LittleEndian.Uint16(end[20:])
	if diskNumber != 0 || centralDisk != 0 || entriesHere != entriesTotal ||
		entriesTotal < 8 || entriesTotal > MaxDistributionFiles ||
		centralSize > 65536 ||
		uint64(centralOffset)+uint64(centralSize) != uint64(size-22) ||
		commentLength != 0 {
		return errInsecure
	}
	if _, err := stream.Seek(0, io.SeekStart); err != nil {
		return err
	}
	digest := sha256.New()
	if _, err := io.Copy(digest, stream); err != nil {
		return err
	}
	if hex.EncodeToString(digest.Sum(nil)) != manifest.Archive.SHA256 {
		return errInsecure
	}
	if _, err := stream.Seek(0, io.SeekStart); err != nil {
		return err
	}
	archive, err := zip.NewReader(readSeekerAt{stream: stream}, size)
	if err != nil {
		return errInsecure
	}
	rows := archive.File
	if len(rows) != len(manifest.Files) {
		return errInsecure
	}
	seen := make(map[string]struct{}, len(rows))
	for _, row := range rows {
		if _, duplicate := seen[row.Name]; duplicate {
			return errInsecure
		}
		seen[row.Name] = struct{}{}
		if _, expected := manifest.Files[row.Name]; !expected {
			return errInsecure
		}
	}
	for name := range manifest.Files {
		if _, present := seen[name]; !present {
			return errInsecure
		}
	}
	for _, row := range rows {
		record := manifest.Files[row.Name]
		if row.Method != zip.Store || row.Flags&1 != 0 || len(row.Extra) != 0 || len(row.Comment) != 0 ||
			row.UncompressedSize64 != uint64(record.Size) ||
			row.CompressedSize64 != row.UncompressedSize64 ||
			(row.ExternalAttrs>>16)&0xF000 != 0x8000 {
			return errInsecure
		}
		memberDigest := sha256.New()
		reader, err := row.Open()
		if err != nil {
			return errInsecure
		}
		_, copyErr := io.Copy(memberDigest, reader)
		closeErr := reader.Close()
		if copyErr != nil || closeErr != nil {
			return errInsecure
		}
		if hex.EncodeToString(memberDigest.Sum(nil)) != record.SHA256 {
			return errInsecure
		}
	}
	metaRaw, err := readZipEntryBounded(archive, "payload/release.json", MaxManifestBytes)
	if err != nil {
		return err
	}
	metaValue, err := decodeStrictJSON(metaRaw)
	if err != nil {
		return errInsecure
	}
	meta, ok := jsonObject(metaValue)
	if !ok || !hasExactKeys(meta, "v", "entry", "release", "runtime", "artifact", "files") {
		return errInsecure
	}
	metaVersion, ok := jsonInt(meta.Get("v"))
	if !ok || metaVersion != 1 {
		return errInsecure
	}
	entry, ok := jsonString(meta.Get("entry"))
	if !ok || (entry != "gui-v1" && entry != "gui-v2") {
		return errInsecure
	}
	runtimeName, ok := jsonString(meta.Get("runtime"))
	if !ok || runtimeName != DistributionRuntime {
		return errInsecure
	}
	metaRelease, ok := jsonString(meta.Get("release"))
	if !ok || metaRelease != manifest.Release {
		return errInsecure
	}
	metaArtifact, ok := objectGet(meta, "artifact")
	if !ok || !valuesEqual(metaArtifact, manifest.Artifact.asValue()) {
		return errInsecure
	}
	// The release digest is SHA-256 over the canonical record with the release
	// field removed. A hand-assembled archive cannot forge it without the
	// publisher's exact manifest bytes.
	withoutRelease := pyval.NewObject()
	for _, key := range meta.Keys() {
		if key == "release" {
			continue
		}
		withoutRelease.Set(key, meta.Get(key))
	}
	canonical, err := encodeCanonical(&pyval.Value{Kind: pyval.KindObject, O: withoutRelease})
	if err != nil {
		return errInsecure
	}
	if sha256Hex(canonical) != manifest.Release {
		return errInsecure
	}
	metaFiles, ok := jsonObject(meta.Get("files"))
	if !ok {
		return errInsecure
	}
	expectedPayload := make(map[string]struct{})
	for name := range manifest.Files {
		switch name {
		case "P6Setup.exe", "Setup.ps1", "payload.cat", "payload/release.json":
			continue
		}
		expectedPayload[name] = struct{}{}
	}
	if metaFiles.Len() != len(expectedPayload) {
		return errInsecure
	}
	for _, name := range metaFiles.Keys() {
		record, present := manifest.Files["payload/"+name]
		if !present {
			return errInsecure
		}
		if !valuesEqual(metaFiles.Get(name), record.asValue()) {
			return errInsecure
		}
	}
	pathFile, err := readZipEntryBounded(archive, "payload/runtime/python313._pth", 4096)
	if err != nil {
		return errInsecure
	}
	if string(pathFile) != pythonPathFile {
		return errInsecure
	}
	agentRecord := manifest.Files["payload/p6-agent.pyz"]
	if agentRecord.SHA256 != manifest.Artifact.SHA256 || agentRecord.Size != manifest.Artifact.Size {
		return errInsecure
	}
	if _, err := stream.Seek(0, io.SeekStart); err != nil {
		return err
	}
	return nil
}

// readSeekerAt adapts an io.ReadSeeker to the io.ReaderAt the zip reader needs,
// with the same absolute offsets. It is not safe for concurrent use; one reader
// owns one archive.
type readSeekerAt struct {
	stream io.ReadSeeker
}

func (r readSeekerAt) ReadAt(buffer []byte, offset int64) (int, error) {
	if _, err := r.stream.Seek(offset, io.SeekStart); err != nil {
		return 0, err
	}
	read, err := io.ReadFull(r.stream, buffer)
	if err == io.ErrUnexpectedEOF {
		err = io.EOF
	}
	return read, err
}

func readSeekerSize(stream io.ReadSeeker) (int64, error) {
	size, err := stream.Seek(0, io.SeekEnd)
	if err != nil {
		return 0, err
	}
	return size, nil
}

func readZipEntryBounded(archive *zip.Reader, name string, maximum int64) ([]byte, error) {
	for _, row := range archive.File {
		if row.Name != name {
			continue
		}
		reader, err := row.Open()
		if err != nil {
			return nil, errInsecure
		}
		defer reader.Close()
		raw, err := io.ReadAll(io.LimitReader(reader, maximum+1))
		if err != nil {
			return nil, errInsecure
		}
		if int64(len(raw)) > maximum {
			return nil, errTooLarge
		}
		return raw, nil
	}
	return nil, errInsecure
}

// checkDistributionDirectory is p6_distribution.directory: every ancestor must
// be a root-owned directory with no group/other write bit and with the
// world-execute bit; the original directory itself (when exact) must be exactly
// 0:0 0755.
func checkDistributionDirectory(fs fileSystem, path string, exact bool) error {
	root, err := fs.Abs(path)
	if err != nil {
		return err
	}
	current := root
	for {
		meta, err := fs.Lstat(current)
		if err != nil {
			return err
		}
		if !meta.Mode.IsDir() || meta.UID != 0 || meta.perm()&0o022 != 0 || meta.perm()&0o001 == 0 {
			return errInsecure
		}
		if current == root && exact && (meta.GID != 0 || meta.perm() != 0o755) {
			return errInsecure
		}
		parent := fs.Dir(current)
		if parent == current {
			return nil
		}
		current = parent
	}
}

// openedFile is p6_distribution.opened: a held, identity-checked archive file.
type openedFile struct {
	handle fileHandle
	meta   fileMeta
}

func openDistributionFile(fs fileSystem, path string, maximum int64) (*openedFile, error) {
	before, err := fs.Lstat(path)
	if err != nil {
		return nil, err
	}
	handle, err := fs.OpenNoFollow(path)
	if err != nil {
		return nil, err
	}
	opened, err := handle.Stat()
	if err != nil {
		handle.Close()
		return nil, err
	}
	after, err := fs.Lstat(path)
	if err != nil {
		handle.Close()
		return nil, err
	}
	if !opened.Mode.IsRegular() ||
		opened.UID != 0 || opened.GID != 0 || opened.perm() != 0o644 || opened.Nlink != 1 ||
		opened.Size <= 0 || opened.Size > maximum ||
		before.Dev != opened.Dev || before.Ino != opened.Ino ||
		after.Dev != opened.Dev || after.Ino != opened.Ino {
		handle.Close()
		return nil, errInsecure
	}
	return &openedFile{handle: handle, meta: opened}, nil
}

// Release is one held, fully verified immutable release. While it is open the
// caller streams the verified archive bytes and nothing else: no re-read path
// exists, so a publication switch cannot swap the bytes under a response.
type Release struct {
	manifest DistributionManifest
	file     *openedFile
	closed   bool
}

// Manifest returns the verified release record.
func (r *Release) Manifest() DistributionManifest { return r.manifest }

// Size is the archive size the caller must transmit.
func (r *Release) Size() int64 { return r.manifest.Archive.Size }

// Read reads from the verified archive (the caller normally starts at 0).
func (r *Release) Read(buffer []byte) (int, error) {
	if r.closed {
		return 0, errWindows()
	}
	return r.file.handle.Read(buffer)
}

// Seek repositions the verified archive.
func (r *Release) Seek(offset int64, whence int) (int64, error) {
	if r.closed {
		return 0, errWindows()
	}
	return r.file.handle.Seek(offset, whence)
}

// CopyTo streams exactly the archive bytes (bounded by the manifest size) to w.
// A short or over-long read is refused; the caller never sees partial data as a
// success.
func (r *Release) CopyTo(w io.Writer) (int64, error) {
	if r.closed {
		return 0, errWindows()
	}
	if _, err := r.file.handle.Seek(0, io.SeekStart); err != nil {
		return 0, errWindows()
	}
	remaining := r.manifest.Archive.Size
	var written int64
	buffer := make([]byte, chunkBytes)
	for remaining > 0 {
		want := int64(len(buffer))
		if remaining < want {
			want = remaining
		}
		read, err := io.ReadFull(r.file.handle, buffer[:want])
		if err != nil {
			return written, errWindows()
		}
		if read == 0 {
			return written, errWindows()
		}
		count, err := w.Write(buffer[:read])
		written += int64(count)
		if err != nil || count != read {
			return written, errWindows()
		}
		remaining -= int64(read)
	}
	return written, nil
}

// Close releases the held file. The bytes already streamed remain valid; the
// publication itself may then be retired safely (the oracle's held-reader rule).
func (r *Release) Close() error {
	if r.closed {
		return nil
	}
	r.closed = true
	return r.file.handle.Close()
}

// DistributionStore is the read-side port for the Windows distribution. The
// HTTP surface holds one of these; production wires NewDistributionStore.
type DistributionStore interface {
	OpenRelease(expectedArtifact *Manifest) (*Release, error)
}

type distributionStore struct{ root string }

// NewDistributionStore returns a store rooted at root (constructor/test wiring).
func NewDistributionStore(root string) DistributionStore {
	return distributionStore{root: root}
}

func (s distributionStore) OpenRelease(expectedArtifact *Manifest) (*Release, error) {
	return OpenRelease(expectedArtifact, s.root)
}

// OpenRelease reads current.json -> the immutable 64-hex release directory and
// proves the release record and archive before holding the stream.
func OpenRelease(expectedArtifact *Manifest, root string) (*Release, error) {
	release, err := openRelease(defaultFS, expectedArtifact, root)
	if err != nil {
		return nil, errWindows()
	}
	return release, nil
}

func openRelease(fs fileSystem, expectedArtifact *Manifest, root string) (*Release, error) {
	if !fs.Posix() {
		return nil, errPlatform
	}
	absRoot, err := fs.Abs(root)
	if err != nil {
		return nil, err
	}
	if err := checkDistributionDirectory(fs, absRoot, true); err != nil {
		return nil, err
	}
	pointerRaw, err := readSecureFile(fs, fs.Join(absRoot, "current.json"), distributionPointerMaxBytes)
	if err != nil {
		return nil, err
	}
	pointerValue, err := decodeStrictJSON(pointerRaw)
	if err != nil {
		return nil, errInsecure
	}
	pointer, ok := jsonObject(pointerValue)
	if !ok || !hasExactKeys(pointer, "v", "archive_sha256") {
		return nil, errInsecure
	}
	pointerVersion, ok := jsonInt(pointer.Get("v"))
	if !ok || pointerVersion != 1 {
		return nil, errInsecure
	}
	archiveDigest, ok := jsonString(pointer.Get("archive_sha256"))
	if !ok || !hex64Pattern.MatchString(archiveDigest) {
		return nil, errInsecure
	}
	releaseDir := fs.Join(absRoot, archiveDigest)
	if err := checkDistributionDirectory(fs, releaseDir, true); err != nil {
		return nil, err
	}
	names, err := fs.ReadDir(releaseDir)
	if err != nil {
		return nil, err
	}
	if !sameStringSet(names, []string{"release.json", "windows-installer.zip"}) {
		return nil, errInsecure
	}
	manifestRaw, err := readSecureFile(fs, fs.Join(releaseDir, "release.json"), MaxManifestBytes)
	if err != nil {
		return nil, err
	}
	manifestValue, err := decodeStrictJSON(manifestRaw)
	if err != nil {
		return nil, errInsecure
	}
	manifest, err := distributionManifestFromValue(manifestValue)
	if err != nil {
		return nil, err
	}
	if expectedArtifact != nil && (manifest.Artifact.V != expectedArtifact.V ||
		manifest.Artifact.Version != expectedArtifact.Version ||
		manifest.Artifact.SHA256 != expectedArtifact.SHA256 ||
		manifest.Artifact.Size != expectedArtifact.Size) {
		return nil, errInsecure
	}
	if manifest.Archive.SHA256 != archiveDigest {
		return nil, errInsecure
	}
	held, err := openDistributionFile(fs, fs.Join(releaseDir, "windows-installer.zip"), MaxArchiveBytes)
	if err != nil {
		return nil, err
	}
	if err := verifyArchive(held.handle, manifest); err != nil {
		held.handle.Close()
		return nil, err
	}
	// Atomic snapshot: the size and timestamps must not have moved across the
	// verification, so the bytes about to be streamed are the verified ones.
	snapshot, err := held.handle.Stat()
	if err != nil {
		held.handle.Close()
		return nil, err
	}
	if snapshot.Size != held.meta.Size ||
		snapshot.MtimeNs != held.meta.MtimeNs ||
		snapshot.CtimeNs != held.meta.CtimeNs {
		held.handle.Close()
		return nil, errInsecure
	}
	return &Release{manifest: manifest, file: held}, nil
}

func sameStringSet(actual []string, expected []string) bool {
	if len(actual) != len(expected) {
		return false
	}
	set := make(map[string]struct{}, len(actual))
	for _, name := range actual {
		if _, duplicate := set[name]; duplicate {
			return false
		}
		set[name] = struct{}{}
	}
	for _, name := range expected {
		if _, present := set[name]; !present {
			return false
		}
	}
	return true
}
