package p6

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net"
	"net/url"
	"os"
	"os/user"

	"strconv"
	"unicode/utf8"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/pyval"
)

const (
	// QualityRoot is the root-published quality distribution directory
	// (quality_distribution.py :: ROOT).
	QualityRoot = "/var/lib/singbox-quality-distribution"
	// QualityPublisher is the one accepted software publisher thumbprint.
	QualityPublisher = "92E0176599764946F7E5AB332A5CEF150355BE9B"
	// MaxQualitySoftwareBytes bounds quality.exe.
	MaxQualitySoftwareBytes int64 = 16 * 1024 * 1024
	// MaxQualityNoticesBytes bounds notices.txt.
	MaxQualityNoticesBytes int64 = 65536
	// MaxQualityPairBytes bounds one per-device pair document.
	MaxQualityPairBytes int64 = 32768
	// MaxQualityArchiveBytes bounds the assembled private package.
	MaxQualityArchiveBytes int64 = 17 * 1024 * 1024
	// MaxQualityClients is the oracle's "two prepared devices" publication cap.
	MaxQualityClients = 2
	// qualityCurrentMaxBytes bounds current.json.
	qualityCurrentMaxBytes int64 = 1024
	// qualityReleaseMaxBytes bounds release.json.
	qualityReleaseMaxBytes int64 = 16384
	// qualityPrivateGIDName is the group that may read a per-device pair.
	qualityPrivateGIDName = "sboxweb"
)

// groupIDLookup resolves the private pair's group id. It is a variable only so a
// synthetic test backend can name a gid without a system group database;
// production uses the real group database, exactly like grp.getgrnam.
var groupIDLookup = lookupGroupID

func lookupGroupID(name string) (uint32, error) {
	group, err := user.LookupGroup(name)
	if err != nil {
		return 0, err
	}
	value, err := strconv.ParseUint(group.Gid, 10, 32)
	if err != nil {
		return 0, err
	}
	return uint32(value), nil
}

// BindingID is the recipient binding: SHA-256(name NUL device), hex. The
// canonical name shape is validated here because the identity is also the
// on-disk directory name and the RPC authorization value.
func BindingID(name, device string) (string, error) {
	if !validClientName(name) || !validClientName(device) {
		return "", errQuality()
	}
	return sha256Hex([]byte(name + "\x00" + device)), nil
}

// PairInfo is the closed receiver information a prepared device receives.
type PairInfo struct {
	V                 int64
	Endpoint          string
	Token             string
	CertificateSHA256 string
}

func (i PairInfo) asValue() *pyval.Value {
	return valueOf(
		"v", pyval.VInt(i.V),
		"endpoint", pyval.VString(i.Endpoint),
		"token", pyval.VString(i.Token),
		"certificate_sha256", pyval.VString(i.CertificateSHA256),
	)
}

// Pair is one prepared device's receiver binding. Certificate is the exact PEM
// bytes whose SHA-256 the pair pins.
type Pair struct {
	V           int64
	Name        string
	Device      string
	Info        PairInfo
	Certificate []byte
	// infoValue preserves the document's member order so the emitted
	// receiver-info.json is byte-compatible with the Python oracle, which
	// re-dumps the parsed dict with json.dumps' default (insertion) order.
	infoValue *pyval.Value
}

func (p Pair) asValue() *pyval.Value {
	return valueOf(
		"v", pyval.VInt(p.V),
		"name", pyval.VString(p.Name),
		"device", pyval.VString(p.Device),
		"info", p.infoDocument(),
		"certificate", pyval.VString(string(p.Certificate)),
	)
}

// infoDocument keeps the document's member order when the pair came from a
// published pair.json, so receiver-info.json is byte-compatible with Python.
func (p Pair) infoDocument() *pyval.Value {
	if p.infoValue != nil {
		return p.infoValue
	}
	return p.Info.asValue()
}

// QualityRecipient is one held, verified private device preparation. It holds
// the software file open (the oracle's "hold software before dispatching a
// private YAML export"); Close must be called on every path.
type QualityRecipient struct {
	Pair     Pair
	Notices  []byte
	software *qualityHeldFile
	sha256   string
	size     int64
	closed   bool
}

// SoftwareSize is the verified quality.exe size.
func (r *QualityRecipient) SoftwareSize() int64 { return r.size }

// SoftwareSHA256 is the verified quality.exe digest.
func (r *QualityRecipient) SoftwareSHA256() string { return r.sha256 }

// Close releases the held software file.
func (r *QualityRecipient) Close() error {
	if r.closed || r.software == nil {
		r.closed = true
		return nil
	}
	r.closed = true
	return r.software.handle.Close()
}

// QualityStore is the read-side port for the quality distribution.
type QualityStore interface {
	OpenRecipient(name, device string) (*QualityRecipient, error)
}

type qualityStore struct{ root string }

// NewQualityStore returns a store rooted at root (constructor/test wiring).
func NewQualityStore(root string) QualityStore { return qualityStore{root: root} }

func (s qualityStore) OpenRecipient(name, device string) (*QualityRecipient, error) {
	return OpenRecipient(name, device, s.root)
}

// OpenRecipient holds and verifies the root-published quality software and the
// requested device's binding BEFORE any credential export is dispatched.
func OpenRecipient(name, device, root string) (*QualityRecipient, error) {
	recipient, err := openRecipient(defaultFS, name, device, root)
	if err != nil {
		return nil, errQuality()
	}
	return recipient, nil
}

type qualityHeldFile struct {
	handle fileHandle
	meta   fileMeta
}

type qualityManifest struct {
	V         int64
	Publisher string
	Software  FileRecord
	Notices   FileRecord
	Clients   map[string]FileRecord
}

func openRecipient(fs fileSystem, name, device, root string) (*QualityRecipient, error) {
	if !fs.Posix() {
		return nil, errPlatform
	}
	ident, err := bindingID(name, device)
	if err != nil {
		return nil, err
	}
	absRoot, err := fs.Abs(root)
	if err != nil {
		return nil, err
	}
	currentRaw, err := readQualityFile(fs, fs.Join(absRoot, "current.json"), qualityCurrentMaxBytes, false)
	if err != nil {
		return nil, err
	}
	currentValue, err := decodeStrictJSON(currentRaw)
	if err != nil {
		return nil, errInsecure
	}
	current, ok := jsonObject(currentValue)
	if !ok || !hasExactKeys(current, "v", "release") {
		return nil, errInsecure
	}
	currentVersion, ok := jsonInt(current.Get("v"))
	if !ok || currentVersion != 1 {
		return nil, errInsecure
	}
	release, ok := jsonString(current.Get("release"))
	if !ok || !hex64Pattern.MatchString(release) {
		return nil, errInsecure
	}
	releaseDir := fs.Join(absRoot, "releases", release)
	releaseRaw, err := readQualityFile(fs, fs.Join(releaseDir, "release.json"), qualityReleaseMaxBytes, false)
	if err != nil {
		return nil, err
	}
	if sha256Hex(releaseRaw) != release {
		return nil, errInsecure
	}
	manifestValue, err := decodeStrictJSON(releaseRaw)
	if err != nil {
		return nil, errInsecure
	}
	manifest, err := qualityManifestFromValue(manifestValue)
	if err != nil {
		return nil, err
	}
	expected, present := manifest.Clients[ident]
	if !present {
		return nil, errInsecure
	}
	pairRaw, err := readQualityFile(fs, fs.Join(releaseDir, "clients", ident+".json"), MaxQualityPairBytes, true)
	if err != nil {
		return nil, err
	}
	if int64(len(pairRaw)) != expected.Size || sha256Hex(pairRaw) != expected.SHA256 {
		return nil, errInsecure
	}
	pairValue, err := decodeStrictJSON(pairRaw)
	if err != nil {
		return nil, errInsecure
	}
	pair, _, err := checkQualityPair(pairValue, name, device)
	if err != nil {
		return nil, err
	}
	notices, err := readQualityFile(fs, fs.Join(releaseDir, "notices.txt"), MaxQualityNoticesBytes, false)
	if err != nil {
		return nil, err
	}
	if int64(len(notices)) != manifest.Notices.Size || sha256Hex(notices) != manifest.Notices.SHA256 {
		return nil, errInsecure
	}
	software, err := holdQualityFile(fs, fs.Join(releaseDir, "quality.exe"), MaxQualitySoftwareBytes, false)
	if err != nil {
		return nil, err
	}
	digest, size, err := digestQualitySoftware(software.handle)
	if err != nil {
		software.handle.Close()
		return nil, err
	}
	if size != manifest.Software.Size || digest != manifest.Software.SHA256 {
		software.handle.Close()
		return nil, errInsecure
	}
	if _, err := software.handle.Seek(0, io.SeekStart); err != nil {
		software.handle.Close()
		return nil, err
	}
	return &QualityRecipient{
		Pair:     pair,
		Notices:  notices,
		software: software,
		sha256:   manifest.Software.SHA256,
		size:     manifest.Software.Size,
	}, nil
}

func bindingID(name, device string) (string, error) {
	if !validClientName(name) || !validClientName(device) {
		return "", errInsecure
	}
	return sha256Hex([]byte(name + "\x00" + device)), nil
}

func qualityManifestFromValue(value *pyval.Value) (qualityManifest, error) {
	object, ok := jsonObject(value)
	if !ok || !hasExactKeys(object, "v", "publisher", "software", "notices", "clients") {
		return qualityManifest{}, errInsecure
	}
	version, ok := jsonInt(object.Get("v"))
	if !ok || version != 1 {
		return qualityManifest{}, errInsecure
	}
	publisher, ok := jsonString(object.Get("publisher"))
	if !ok || publisher != QualityPublisher {
		return qualityManifest{}, errInsecure
	}
	software, err := qualityRecord(object.Get("software"), MaxQualitySoftwareBytes)
	if err != nil {
		return qualityManifest{}, err
	}
	notices, err := qualityRecord(object.Get("notices"), MaxQualityNoticesBytes)
	if err != nil {
		return qualityManifest{}, err
	}
	clientsObject, ok := jsonObject(object.Get("clients"))
	if !ok || clientsObject.Len() < 1 || clientsObject.Len() > MaxQualityClients {
		return qualityManifest{}, errInsecure
	}
	clients := make(map[string]FileRecord, clientsObject.Len())
	for _, ident := range clientsObject.Keys() {
		if !hex64Pattern.MatchString(ident) {
			return qualityManifest{}, errInsecure
		}
		record, err := qualityRecord(clientsObject.Get(ident), MaxQualityPairBytes)
		if err != nil {
			return qualityManifest{}, err
		}
		clients[ident] = record
	}
	return qualityManifest{V: version, Publisher: publisher, Software: software, Notices: notices, Clients: clients}, nil
}

// qualityRecord mirrors record_checked: exact {sha256,size}, no extras, exact
// types, a positive bounded size.
func qualityRecord(value *pyval.Value, maximum int64) (FileRecord, error) {
	object, ok := jsonObject(value)
	if !ok || !hasExactKeys(object, "sha256", "size") {
		return FileRecord{}, errInsecure
	}
	digest, ok := jsonString(object.Get("sha256"))
	if !ok || !hex64Pattern.MatchString(digest) {
		return FileRecord{}, errInsecure
	}
	size, ok := jsonInt(object.Get("size"))
	if !ok || size <= 0 || size > maximum {
		return FileRecord{}, errInsecure
	}
	return FileRecord{SHA256: digest, Size: size}, nil
}

// checkQualityPair mirrors pair_checked: the closed pair/info shapes, the
// canonical name/device binding, the certificate fingerprint over the exact PEM
// bytes, and an https receiver endpoint that is an address literal.
func checkQualityPair(value *pyval.Value, name, device string) (Pair, []byte, error) {
	object, ok := jsonObject(value)
	if !ok || !hasExactKeys(object, "v", "name", "device", "info", "certificate") {
		return Pair{}, nil, errInsecure
	}
	version, ok := jsonInt(object.Get("v"))
	if !ok || version != 1 {
		return Pair{}, nil, errInsecure
	}
	pairName, ok := jsonString(object.Get("name"))
	if !ok || pairName != name {
		return Pair{}, nil, errInsecure
	}
	pairDevice, ok := jsonString(object.Get("device"))
	if !ok || pairDevice != device {
		return Pair{}, nil, errInsecure
	}
	infoValue, _ := objectGet(object, "info")
	info, ok := jsonObject(infoValue)
	if !ok || !hasExactKeys(info, "v", "endpoint", "token", "certificate_sha256") {
		return Pair{}, nil, errInsecure
	}
	infoVersion, ok := jsonInt(info.Get("v"))
	if !ok || infoVersion != 1 {
		return Pair{}, nil, errInsecure
	}
	endpoint, ok := jsonString(info.Get("endpoint"))
	if !ok {
		return Pair{}, nil, errInsecure
	}
	token, ok := jsonString(info.Get("token"))
	if !ok || !hex64Pattern.MatchString(token) {
		return Pair{}, nil, errInsecure
	}
	certificateSHA256, ok := jsonString(info.Get("certificate_sha256"))
	if !ok || !hex64Pattern.MatchString(certificateSHA256) {
		return Pair{}, nil, errInsecure
	}
	certificate, ok := jsonString(object.Get("certificate"))
	if !ok || !isASCII(certificate) || len(certificate) < 1 || int64(len(certificate)) > maxCertificateBytes {
		return Pair{}, nil, errInsecure
	}
	certificateBytes := []byte(certificate)
	if sha256Hex(certificateBytes) != certificateSHA256 {
		return Pair{}, nil, errInsecure
	}
	if err := validateQualityEndpoint(endpoint); err != nil {
		return Pair{}, nil, err
	}
	return Pair{
		V:           version,
		Name:        pairName,
		Device:      pairDevice,
		Info:        PairInfo{V: infoVersion, Endpoint: endpoint, Token: token, CertificateSHA256: certificateSHA256},
		Certificate: certificateBytes,
		infoValue:   infoValue,
	}, certificateBytes, nil
}

func validateQualityEndpoint(raw string) error {
	if raw == "" || !printableASCII(raw) {
		return errInsecure
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return errInsecure
	}
	if parsed.Scheme != "https" || parsed.User != nil ||
		parsed.RawQuery != "" || parsed.Fragment != "" ||
		(parsed.Path != "" && parsed.Path != "/") || parsed.RawPath != "" {
		return errInsecure
	}
	portText := parsed.Port()
	if portText == "" {
		return errInsecure
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1024 || port > 65535 {
		return errInsecure
	}
	hostname := parsed.Hostname()
	address := net.ParseIP(hostname)
	if address == nil || address.IsUnspecified() || address.IsMulticast() {
		return errInsecure
	}
	return nil
}

// checkQualityAuthority is quality_distribution.authority_directory: every
// component from the path's parent up to "/" must be a root-owned directory
// without group/other write bits. (It deliberately has no world-execute or exact
// mode rule: the private clients/ directory is 0:gid 0750.)
func checkQualityAuthority(fs fileSystem, path string) error {
	current, err := fs.Abs(path)
	if err != nil {
		return err
	}
	for {
		meta, err := fs.Lstat(current)
		if err != nil {
			return err
		}
		if !meta.Mode.IsDir() || meta.UID != 0 || meta.perm()&0o022 != 0 {
			return errInsecure
		}
		parent := fs.Dir(current)
		if parent == current {
			return nil
		}
		current = parent
	}
}

func holdQualityFile(fs fileSystem, path string, maximum int64, private bool) (*qualityHeldFile, error) {
	if err := checkQualityAuthority(fs, fs.Dir(path)); err != nil {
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
	link, err := fs.Lstat(path)
	if err != nil {
		handle.Close()
		return nil, err
	}
	expectedGID := uint32(0)
	expectedMode := os.FileMode(0o644)
	if private {
		expectedGID, err = groupIDLookup(qualityPrivateGIDName)
		if err != nil {
			handle.Close()
			return nil, err
		}
		expectedMode = 0o640
	}
	if !opened.Mode.IsRegular() ||
		opened.UID != 0 || opened.GID != expectedGID || opened.perm() != expectedMode ||
		opened.Nlink != 1 ||
		opened.Size <= 0 || opened.Size > maximum ||
		opened.Dev != link.Dev || opened.Ino != link.Ino {
		handle.Close()
		return nil, errInsecure
	}
	return &qualityHeldFile{handle: handle, meta: opened}, nil
}

func readQualityFile(fs fileSystem, path string, maximum int64, private bool) ([]byte, error) {
	held, err := holdQualityFile(fs, path, maximum, private)
	if err != nil {
		return nil, err
	}
	defer held.handle.Close()
	raw, err := io.ReadAll(io.LimitReader(held.handle, maximum+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maximum {
		return nil, errTooLarge
	}
	return raw, nil
}

func digestQualitySoftware(handle fileHandle) (string, int64, error) {
	digest := sha256.New()
	buffer := make([]byte, chunkBytes)
	var size int64
	for {
		read, err := handle.Read(buffer)
		if read > 0 {
			size += int64(read)
			if size > MaxQualitySoftwareBytes {
				return "", 0, errTooLarge
			}
			digest.Write(buffer[:read])
		}
		if err != nil {
			if err == io.EOF {
				break
			}
			return "", 0, err
		}
		if read == 0 {
			break
		}
	}
	return hex.EncodeToString(digest.Sum(nil)), size, nil
}

// PackageQuality assembles the private quality ZIP from the held recipient, the
// validated YAML and the verifier's notices. It re-proves the software digest
// while copying, so a publication that changed after the hold cannot be
// packaged as verified bytes.
func PackageQuality(recipient *QualityRecipient, yamlText string) ([]byte, error) {
	archive, err := packageQuality(recipient, yamlText)
	if err != nil {
		return nil, errQuality()
	}
	return archive, nil
}

func packageQuality(recipient *QualityRecipient, yamlText string) ([]byte, error) {
	if recipient == nil || recipient.closed || recipient.software == nil {
		return nil, errInsecure
	}
	name, device := recipient.Pair.Name, recipient.Pair.Device
	if _, err := bindingID(name, device); err != nil {
		return nil, err
	}
	if _, _, err := checkQualityPair(recipient.Pair.asValue(), name, device); err != nil {
		return nil, err
	}
	if !utf8.ValidString(yamlText) || yamlText == "" || int64(len(yamlText)) > MaxYAMLBytes {
		return nil, errInsecure
	}
	yamlBytes := []byte(yamlText)

	infoJSON, err := encodePythonDefault(recipient.Pair.infoDocument())
	if err != nil {
		return nil, err
	}
	files := []struct {
		name string
		raw  []byte
	}{
		{name: name + "-mihomo.yaml", raw: yamlBytes},
		{name: "receiver-info.json", raw: infoJSON},
		{name: "receiver-ca.pem", raw: recipient.Pair.Certificate},
	}
	fileDigests := pyval.NewObject()
	for _, file := range files {
		fileDigests.Set(file.name, pyval.VString(sha256Hex(file.raw)))
	}
	descriptor := valueOf(
		"v", pyval.VInt(1),
		"client", pyval.VString(name),
		"files", &pyval.Value{Kind: pyval.KindObject, O: fileDigests},
	)
	descriptorJSON, err := encodePythonDefault(descriptor)
	if err != nil {
		return nil, err
	}
	readme := []byte("质量切换（两台设备试用）\n\n完整解压，打开“质量切换.exe”，点“开启质量切换”。\n" +
		"首次按提示导入生成的配置，全局模式选“质量自动选择”，再点开启。\n" +
		"请保持 Clash 和本窗口运行；关闭窗口即停止质量控制。无需安装后台服务。\n" +
		"本包仅供 " + name + " / " + device + " 使用，包含私密配置，不要分享或上传 GitHub。\n")

	if _, err := recipient.software.handle.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	softwareBytes, err := io.ReadAll(io.LimitReader(recipient.software.handle, MaxQualitySoftwareBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(softwareBytes)) > MaxQualitySoftwareBytes {
		return nil, errTooLarge
	}
	if int64(len(softwareBytes)) != recipient.size || sha256Hex(softwareBytes) != recipient.sha256 {
		return nil, errInsecure
	}

	const externalAttr = uint32(0o600) << 16
	entries := make([]zipEntry, 0, len(files)+4)
	entries = append(entries, zipEntry{name: "质量切换.exe", data: softwareBytes, externalAttr: externalAttr})
	for _, file := range files {
		entries = append(entries, zipEntry{name: file.name, data: file.raw, externalAttr: externalAttr})
	}
	entries = append(entries,
		zipEntry{name: "quality-package.json", data: descriptorJSON, externalAttr: externalAttr},
		zipEntry{name: "先看这里.txt", data: readme, externalAttr: externalAttr},
		zipEntry{name: "第三方许可.txt", data: recipient.Notices, externalAttr: externalAttr},
	)
	archive, err := buildStoredZip(entries)
	if err != nil {
		return nil, err
	}
	if int64(len(archive)) > MaxQualityArchiveBytes {
		return nil, errTooLarge
	}
	return archive, nil
}
