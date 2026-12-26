package p6

import (
	"archive/zip"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	pathpkg "path"
	"sort"
	"strings"
	"testing"
	"time"
)

// memClean/memDir/memBase give the synthetic backend POSIX ('/' only) path
// syntax, matching the oracle's abspath/parent walk on every host platform.
func memClean(value string) string { return pathpkg.Clean(value) }
func memDir(value string) string   { return pathpkg.Dir(value) }
func memBase(value string) string  { return pathpkg.Base(value) }

func (f *memFS) Abs(value string) (string, error) {
	// POSIX abspath for the synthetic backend. Fixtures always pass absolute
	// slash paths, but a relative path is still rooted instead of escaping.
	if pathpkg.IsAbs(value) {
		return pathpkg.Clean(value), nil
	}
	return pathpkg.Join("/", value), nil
}
func (f *memFS) Join(elem ...string) string { return pathpkg.Join(elem...) }
func (f *memFS) Dir(value string) string    { return pathpkg.Dir(value) }

// -- deterministic sha helpers -------------------------------------------------

func testSHA256(raw []byte) string {
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}

func mustCanonical(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := CanonicalJSON(value)
	if err != nil {
		t.Fatalf("CanonicalJSON: %v", err)
	}
	return raw
}

// cloneAny deep-copies a JSON-ish value so a subtest can mutate one field.
func cloneAny(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		copied := make(map[string]any, len(typed))
		for key, member := range typed {
			copied[key] = cloneAny(member)
		}
		return copied
	case []any:
		copied := make([]any, len(typed))
		for index, member := range typed {
			copied[index] = cloneAny(member)
		}
		return copied
	case []byte:
		return append([]byte(nil), typed...)
	default:
		return typed
	}
}

// -- synthetic POSIX filesystem ---------------------------------------------------
//
// The production backend cannot prove owner/mode/link rules on Windows, and the
// POSIX rules need root-owned ancestors that a test cannot create portably. The
// synthetic backend therefore supplies the stat fields directly while the byte
// content still flows through a real io.ReadSeeker; every production check runs
// unchanged against it.

type memNode struct {
	meta     fileMeta
	data     []byte
	children []string
	openErr  error
	readErr  error
	// openStats, when set, is consumed by successive Stat() calls on handles
	// opened from this node. It models a file that changes across the
	// before/open/after (TOCTOU) window.
	openStats []fileMeta
}

type memFS struct {
	nodes map[string]*memNode
	posix bool
	ino   uint64
}

func newMemFS() *memFS {
	fs := &memFS{nodes: make(map[string]*memNode), posix: true}
	fs.nodes["/"] = &memNode{meta: fs.newMeta(os.ModeDir | 0o755)}
	return fs
}

func (f *memFS) newMeta(mode os.FileMode) fileMeta {
	f.ino++
	return fileMeta{Mode: mode, UID: 0, GID: 0, Nlink: 1, Dev: 1, Ino: f.ino}
}

func (f *memFS) Posix() bool { return f.posix }

func (f *memFS) ensureDir(path string) *memNode {
	clean := memClean(path)
	if clean == "/" {
		return f.nodes["/"]
	}
	if node, present := f.nodes[clean]; present {
		return node
	}
	parent := f.ensureDir(memDir(clean))
	node := &memNode{meta: f.newMeta(os.ModeDir | 0o755)}
	node.meta.Size = 0
	f.nodes[clean] = node
	parent.children = append(parent.children, memBase(clean))
	return node
}

func (f *memFS) addDir(path string, uid, gid uint32, perm os.FileMode) *memNode {
	node := f.ensureDir(path)
	node.meta.UID = uid
	node.meta.GID = gid
	node.meta.Mode = os.ModeDir | perm
	return node
}

func (f *memFS) addFile(path string, raw []byte, uid, gid uint32, perm os.FileMode) *memNode {
	parent := f.ensureDir(memDir(memClean(path)))
	node := &memNode{meta: f.newMeta(perm), data: raw}
	node.meta.UID = uid
	node.meta.GID = gid
	node.meta.Size = int64(len(raw))
	f.nodes[memClean(path)] = node
	parent.children = append(parent.children, memBase(memClean(path)))
	return node
}

func (f *memFS) file(path string, raw []byte) *memNode {
	return f.addFile(path, raw, 0, 0, 0o644)
}

func (f *memFS) dir(path string) *memNode { return f.addDir(path, 0, 0, 0o755) }

func (f *memFS) symlink(path string) *memNode {
	parent := f.ensureDir(memDir(memClean(path)))
	node := &memNode{meta: f.newMeta(os.ModeSymlink | 0o777)}
	f.nodes[memClean(path)] = node
	parent.children = append(parent.children, memBase(memClean(path)))
	return node
}

func (f *memFS) node(t *testing.T, path string) *memNode {
	t.Helper()
	node, present := f.nodes[memClean(path)]
	if !present {
		t.Fatalf("memFS: no node at %q", path)
	}
	return node
}

func (f *memFS) Lstat(path string) (fileMeta, error) {
	node, present := f.nodes[memClean(path)]
	if !present {
		return fileMeta{}, os.ErrNotExist
	}
	return node.meta, nil
}

func (f *memFS) OpenNoFollow(path string) (fileHandle, error) {
	node, present := f.nodes[memClean(path)]
	if !present {
		return nil, os.ErrNotExist
	}
	if node.openErr != nil {
		return nil, node.openErr
	}
	if node.meta.Mode&os.ModeSymlink != 0 {
		return nil, os.ErrInvalid
	}
	return &memHandle{reader: bytes.NewReader(node.data), node: node}, nil
}

func (f *memFS) ReadDir(path string) ([]string, error) {
	node, present := f.nodes[memClean(path)]
	if !present {
		return nil, os.ErrNotExist
	}
	if !node.meta.Mode.IsDir() {
		return nil, os.ErrInvalid
	}
	return append([]string(nil), node.children...), nil
}

type memHandle struct {
	reader    *bytes.Reader
	node      *memNode
	statCount int
}

func (h *memHandle) Read(buffer []byte) (int, error) {
	if h.node.readErr != nil {
		return 0, h.node.readErr
	}
	return h.reader.Read(buffer)
}

func (h *memHandle) Seek(offset int64, whence int) (int64, error) {
	return h.reader.Seek(offset, whence)
}

func (h *memHandle) Stat() (fileMeta, error) {
	if len(h.node.openStats) > 0 {
		index := h.statCount
		if index >= len(h.node.openStats) {
			index = len(h.node.openStats) - 1
		}
		h.statCount++
		return h.node.openStats[index], nil
	}
	return h.node.meta, nil
}

func (h *memHandle) Close() error { return nil }

func withFileSystem(t *testing.T, fs fileSystem) {
	t.Helper()
	previous := defaultFS
	defaultFS = fs
	t.Cleanup(func() { defaultFS = previous })
}

func withGroupID(t *testing.T, gid uint32) {
	t.Helper()
	previous := groupIDLookup
	groupIDLookup = func(string) (uint32, error) { return gid, nil }
	t.Cleanup(func() { groupIDLookup = previous })
}

// -- certificates ------------------------------------------------------------------

// testCertificate creates a real self-signed CA certificate for the fixture IP and
// returns its PEM plus the SHA-256 over the DER (the value a profile pins).
func testCertificate(t *testing.T, ip string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "p6 test certificate"},
		NotBefore:             time.Unix(0, 0),
		NotAfter:              time.Unix(4102444800, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP(ip)},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	pemText := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	return pemText, testSHA256(der)
}

// -- generic artifact fixture -------------------------------------------------------

// artifactFixture builds the manifest/bytes pair the bundle embeds. The bytes are
// the real input shape (a STORED zipapp); the reader only hashes and measures it.
func artifactFixture(t *testing.T) (Manifest, []byte) {
	t.Helper()
	entries := []zipEntry{
		{name: "__main__.py", data: []byte("from remote_probe.production import main\n"), externalAttr: 0o100644 << 16},
		{name: "remote_probe/agent.py", data: []byte("# fixture agent source\n"), externalAttr: 0o100644 << 16},
	}
	raw, err := buildStoredZip(entries)
	if err != nil {
		t.Fatalf("build artifact fixture: %v", err)
	}
	digest := testSHA256(raw)
	return Manifest{
		V:       1,
		Version: "p6-agent-source-1-" + digest[:16],
		SHA256:  digest,
		Size:    int64(len(raw)),
	}, raw
}

func manifestMap(manifest Manifest) map[string]any {
	return map[string]any{
		"v":       manifest.V,
		"version": manifest.Version,
		"sha256":  manifest.SHA256,
		"size":    manifest.Size,
	}
}

func installArtifact(fs *memFS, directory string, manifest Manifest, raw []byte) {
	fs.dir(directory)
	fs.file(pathpkg.Join(directory, "artifact.json"), mustCanonicalRaw(manifestMap(manifest)))
	fs.file(pathpkg.Join(directory, "p6-agent.pyz"), raw)
}

func mustCanonicalRaw(value any) []byte {
	raw, err := CanonicalJSON(value)
	if err != nil {
		panic(err)
	}
	return raw
}

// -- bundle parts fixture -------------------------------------------------------------

type bundleFixture struct {
	manifest    Manifest
	generic     []byte
	certificate string
	fingerprint string
	parts       map[string]any
}

func newBundleFixture(t *testing.T) *bundleFixture {
	t.Helper()
	manifest, generic := artifactFixture(t)
	certificate, fingerprint := testCertificate(t, "192.0.2.10")
	profile := map[string]any{
		"v":                  1,
		"server_id":          strings.Repeat("a", 32),
		"probe_id":           "p6-device-one",
		"ingest_url":         "https://192.0.2.10:38443/api/v1/remote-probes/ingest",
		"certificate_sha256": fingerprint,
		"agent": map[string]any{
			"mihomo_url":         "http://127.0.0.1:9090",
			"reality_node":       "Reality",
			"hy2_node":           "Hysteria2",
			"watched_group":      "自动选择",
			"dns_host":           "dns.google",
			"https_host":         "www.gstatic.com",
			"egress_host":        "iplark.com",
			"vps_host":           "192.0.2.10",
			"vps_port":           443,
			"cadence":            60,
			"cycle_deadline":     20,
			"diagnostic_timeout": 5,
		},
	}
	parts := map[string]any{
		"format":      PartsFormat,
		"yaml":        "canonical YAML\n\n",
		"profile":     profile,
		"secret":      strings.Repeat("b", 64),
		"certificate": certificate,
		"artifact":    manifestMap(manifest),
		"display": map[string]any{
			"client": "event-pc", "device": "laptop-01",
			"location": "office", "network_path": "path",
		},
	}
	return &bundleFixture{
		manifest: manifest, generic: generic,
		certificate: certificate, fingerprint: fingerprint, parts: parts,
	}
}

// -- Windows distribution fixture ------------------------------------------------------

type distFixtureOptions struct {
	agent        []byte
	setup        []byte
	publisher    string
	entry        string
	scope        string
	timestamped  bool
	installation string
	pathFile     []byte
}

// distFixture mirrors tests/remote-production/test_distribution.py :: fixture: a
// real p6-windows-distribution/1 record plus the exact STORED archive it names.
func distFixture(t *testing.T, options distFixtureOptions) (DistributionManifest, []byte) {
	t.Helper()
	value, archive := distFixtureValue(t, options)
	parsed, err := ParseDistributionManifest(mustCanonical(t, value))
	if err != nil {
		t.Fatalf("ParseDistributionManifest(fixture): %v", err)
	}
	return parsed, archive
}

// distFixtureValue builds the raw manifest document, without validating it, so a
// negative test can prove the validator refuses a shape the builder could produce.
func distFixtureValue(t *testing.T, options distFixtureOptions) (map[string]any, []byte) {
	t.Helper()
	if options.agent == nil {
		options.agent = []byte("FORMAT FIXTURE, NOT SIGNED")
	}
	if options.setup == nil {
		options.setup = []byte("FORMAT FIXTURE, NOT PE")
	}
	if options.publisher == "" {
		options.publisher = strings.Repeat("A", 40)
	}
	if options.entry == "" {
		options.entry = "gui-v2"
	}
	if options.scope == "" {
		options.scope = "lab"
	}
	if options.installation == "" {
		options.installation = "P6RemoteProbe"
	}
	if options.pathFile == nil {
		options.pathFile = []byte(pythonPathFile)
	}
	artifact := map[string]any{
		"v":       1,
		"version": "p6-agent-source-1-" + testSHA256(options.agent)[:16],
		"sha256":  testSHA256(options.agent),
		"size":    len(options.agent),
	}
	payload := map[string][]byte{
		"p6-agent.pyz":           options.agent,
		"p6-installer.pyz":       []byte("fixture installer"),
		"runtime/python.exe":     []byte("fixture python"),
		"runtime/pythonw.exe":    []byte("fixture pythonw"),
		"runtime/python313.dll":  []byte("fixture dll"),
		"runtime/python313.zip":  []byte("fixture stdlib"),
		"runtime/python313._pth": options.pathFile,
	}
	metaFiles := make(map[string]any, len(payload))
	for name, raw := range payload {
		metaFiles[name] = map[string]any{"sha256": testSHA256(raw), "size": len(raw)}
	}
	meta := map[string]any{
		"v":        1,
		"entry":    options.entry,
		"runtime":  DistributionRuntime,
		"artifact": artifact,
		"files":    metaFiles,
	}
	release := testSHA256(mustCanonical(t, meta))
	meta["release"] = release
	files := map[string][]byte{
		"P6Setup.exe":          options.setup,
		"Setup.ps1":            []byte("fixture script"),
		"payload.cat":          []byte("fixture catalog"),
		"payload/release.json": mustCanonical(t, meta),
	}
	for name, raw := range payload {
		files["payload/"+name] = raw
	}
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	entries := make([]zipEntry, 0, len(names))
	for _, name := range names {
		entries = append(entries, zipEntry{name: name, data: files[name], externalAttr: 0o100644 << 16})
	}
	archive, err := buildStoredZip(entries)
	if err != nil {
		t.Fatalf("build distribution archive: %v", err)
	}
	records := make(map[string]any, len(files))
	for name, raw := range files {
		records[name] = map[string]any{"sha256": testSHA256(raw), "size": len(raw)}
	}
	manifest := map[string]any{
		"v":            1,
		"kind":         DistributionKind,
		"scope":        options.scope,
		"publisher":    options.publisher,
		"installation": options.installation,
		"timestamped":  options.timestamped,
		"release":      release,
		"artifact":     artifact,
		"archive":      map[string]any{"sha256": testSHA256(archive), "size": len(archive)},
		"files":        records,
	}
	return manifest, archive
}

func fixtureManifestValue(t *testing.T, manifest DistributionManifest) map[string]any {
	t.Helper()
	files := make(map[string]any, len(manifest.Files))
	for name, record := range manifest.Files {
		files[name] = map[string]any{"sha256": record.SHA256, "size": record.Size}
	}
	return map[string]any{
		"v":            manifest.V,
		"kind":         manifest.Kind,
		"scope":        manifest.Scope,
		"publisher":    manifest.Publisher,
		"installation": manifest.Installation,
		"timestamped":  manifest.Timestamped,
		"release":      manifest.Release,
		"artifact":     manifestMap(manifest.Artifact),
		"archive":      map[string]any{"sha256": manifest.Archive.SHA256, "size": manifest.Archive.Size},
		"files":        files,
	}
}

// -- quality publication fixture ------------------------------------------------------

type qualityFixture struct {
	name        string
	device      string
	ident       string
	certificate string
	pair        map[string]any
	software    []byte
	notices     []byte
	root        string
	release     string
	releaseRaw  []byte
	sboxwebGID  uint32
}

func newQualityFixture(t *testing.T, name, device string) *qualityFixture {
	t.Helper()
	certificate, _ := testCertificate(t, "192.0.2.20")
	ident, err := BindingID(name, device)
	if err != nil {
		t.Fatalf("BindingID: %v", err)
	}
	pair := map[string]any{
		"v":      1,
		"name":   name,
		"device": device,
		"info": map[string]any{
			"v":                  1,
			"endpoint":           "https://192.0.2.20:8443",
			"token":              strings.Repeat("c", 64),
			"certificate_sha256": testSHA256([]byte(certificate)),
		},
		"certificate": certificate,
	}
	return &qualityFixture{
		name: name, device: device, ident: ident, certificate: certificate, pair: pair,
		software:   []byte("synthetic signed executable fixture, not an Authenticode claim"),
		notices:    []byte("synthetic licenses"),
		root:       "/quality",
		sboxwebGID: 4242,
	}
}

// install writes the quality publication tree into fs in the real on-disk layout:
// current.json -> releases/<sha>/release.json + clients/<ident>.json (0:gid 0640)
// + notices.txt + quality.exe.
func (fixture *qualityFixture) install(t *testing.T, fs *memFS) {
	t.Helper()
	pairRaw := mustCanonical(t, fixture.pair)
	clients := map[string]any{fixture.ident: map[string]any{"sha256": testSHA256(pairRaw), "size": len(pairRaw)}}
	manifest := map[string]any{
		"v":         1,
		"publisher": QualityPublisher,
		"software":  map[string]any{"sha256": testSHA256(fixture.software), "size": len(fixture.software)},
		"notices":   map[string]any{"sha256": testSHA256(fixture.notices), "size": len(fixture.notices)},
		"clients":   clients,
	}
	fixture.releaseRaw = mustCanonical(t, manifest)
	fixture.release = testSHA256(fixture.releaseRaw)
	releaseDir := fixture.root + "/releases/" + fixture.release

	fs.addDir(fixture.root, 0, 0, 0o755)
	fs.file(fixture.root+"/current.json", mustCanonical(t, map[string]any{"v": 1, "release": fixture.release}))
	fs.addDir(fixture.root+"/releases", 0, 0, 0o755)
	fs.addDir(releaseDir, 0, 0, 0o755)
	fs.file(releaseDir+"/release.json", fixture.releaseRaw)
	fs.file(releaseDir+"/notices.txt", fixture.notices)
	fs.file(releaseDir+"/quality.exe", fixture.software)
	fs.addDir(releaseDir+"/clients", 0, fixture.sboxwebGID, 0o750)
	fs.addFile(releaseDir+"/clients/"+fixture.ident+".json", pairRaw, 0, fixture.sboxwebGID, 0o640)
}

// -- ZIP inspection -------------------------------------------------------------------

type inspectedZipEntry struct {
	name         string
	method       uint16
	flags        uint16
	externalAttr uint32
	uncompressed uint64
	compressed   uint64
	modified     time.Time
	data         []byte
}

func inspectZip(t *testing.T, raw []byte) map[string]inspectedZipEntry {
	t.Helper()
	reader, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatalf("zip.NewReader: %v", err)
	}
	result := make(map[string]inspectedZipEntry, len(reader.File))
	for _, file := range reader.File {
		source, err := file.Open()
		if err != nil {
			t.Fatalf("open %q: %v", file.Name, err)
		}
		data, err := io.ReadAll(source)
		if err != nil {
			t.Fatalf("read %q: %v", file.Name, err)
		}
		source.Close()
		result[file.Name] = inspectedZipEntry{
			name: file.Name, method: file.Method, flags: file.Flags,
			externalAttr: file.ExternalAttrs, uncompressed: file.UncompressedSize64,
			compressed: file.CompressedSize64, modified: file.Modified, data: data,
		}
	}
	return result
}

func zipNames(t *testing.T, raw []byte) []string {
	t.Helper()
	reader, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatalf("zip.NewReader: %v", err)
	}
	names := make([]string, 0, len(reader.File))
	for _, file := range reader.File {
		names = append(names, file.Name)
	}
	return names
}

// localHeaderFlags returns the flags field of each local file header, parsed from
// the raw bytes (Go's zip reader only exposes the central value).
func localHeaderFlags(t *testing.T, raw []byte) map[string]uint16 {
	t.Helper()
	result := make(map[string]uint16)
	offset := 0
	for offset+30 <= len(raw) {
		signature := uint32(raw[offset]) | uint32(raw[offset+1])<<8 | uint32(raw[offset+2])<<16 | uint32(raw[offset+3])<<24
		if signature != 0x04034b50 {
			break
		}
		flags := uint16(raw[offset+6]) | uint16(raw[offset+7])<<8
		nameLength := int(uint16(raw[offset+26]) | uint16(raw[offset+27])<<8)
		size := int(uint32(raw[offset+18]) | uint32(raw[offset+19])<<8 | uint32(raw[offset+20])<<16 | uint32(raw[offset+21])<<24)
		name := string(raw[offset+30 : offset+30+nameLength])
		result[name] = flags
		offset += 30 + nameLength + size
	}
	return result
}
