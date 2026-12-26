package p6

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"hash/crc32"
	"io"
	"sort"
	"strings"
)

// Bounds for the combined Windows client package (p6_windows_bundle.py).
const (
	// MaxClientPackageBytes is MAX_CLIENT_PACKAGE: the combined ZIP cap.
	MaxClientPackageBytes int64 = 70 * 1024 * 1024
	// MaxClientPackageCentralBytes is the central-directory cap.
	MaxClientPackageCentralBytes = 65536
	// MaxClientPackageEntries is the entry cap (the software inventory plus the
	// three generated entries).
	MaxClientPackageEntries = 71
)

// maxClientPackageBytes is the enforced combined-ZIP cap. It is a var only so a
// test can prove the cap without building a 70 MiB fixture; production never
// assigns it.
var maxClientPackageBytes = MaxClientPackageBytes

// windowsClientReadme is the exact README-client.txt the oracle adds to the
// combined package. The lab warning is a product contract (a lab build must say
// it is test-only), so it is part of the layout rather than caller text.
const windowsClientReadme = "Windows 客户端包\n\n" +
	"1. 完整解压本包，保留同目录文件。\n" +
	"2. 先将 %s 导入并启用现有 Clash 客户端；按配置要求启用本机 API。\n" +
	"3. 双击 P6Setup.exe 打开客户端管理；核对识别的设备后点击安装 / 更新。\n" +
	"4. 关闭管理窗口后，后台服务继续采样和上传。\n\n" +
	"本包包含此设备的密钥和代理配置，请私密保管，仅用于该设备。\n" +
	"其他设备请分别登记并下载。不要将服务器证书安装到系统信任库。\n" +
	"安装程序签名和文件完整性仍由 Windows 原生验证。\n"

// labScopeWarning is prepended to README-client.txt for a lab publication.
const labScopeWarning = "受控测试版，不能用于正式发布。\n"

// RequireClientPackage proves the held, already-verified publication carries the
// gui-v2 capability marker that permits a combined Bundle v2 export. Old signed
// gui-v1 software remains valid for the legacy software-only download and is
// refused here BEFORE any credential RPC. The stream is left at 0.
func RequireClientPackage(stream io.ReadSeeker, manifest DistributionManifest) error {
	if err := requireClientPackage(stream, manifest); err != nil {
		return errWindows()
	}
	return nil
}

func requireClientPackage(stream io.ReadSeeker, manifest DistributionManifest) (err error) {
	defer func() {
		if _, seekErr := stream.Seek(0, io.SeekStart); seekErr != nil && err == nil {
			err = seekErr
		}
	}()
	size, err := readSeekerSize(stream)
	if err != nil {
		return err
	}
	archive, err := zip.NewReader(readSeekerAt{stream: stream}, size)
	if err != nil {
		return errInsecure
	}
	var metadataRow *zip.File
	for _, row := range archive.File {
		if row.Name == "payload/release.json" {
			metadataRow = row
			break
		}
	}
	if metadataRow == nil {
		return errInsecure
	}
	if metadataRow.UncompressedSize64 > uint64(MaxManifestBytes) {
		return errInsecure
	}
	raw, err := readZipFileBounded(metadataRow, MaxManifestBytes)
	if err != nil {
		return err
	}
	metaValue, err := decodeStrictJSON(raw)
	if err != nil {
		return errInsecure
	}
	meta, ok := jsonObject(metaValue)
	if !ok {
		return errInsecure
	}
	entry, _ := jsonString(meta.Get("entry"))
	if entry != "gui-v2" {
		return errInsecure
	}
	release, _ := jsonString(meta.Get("release"))
	if release != manifest.Release {
		return errInsecure
	}
	return nil
}

func readZipFileBounded(row *zip.File, maximum int64) ([]byte, error) {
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

// WindowsClientPackage is the bounded streaming combined package. It never
// extracts a file, never modifies signatures, never persists a secret and never
// buffers the generic runtime archive.
//
// The caller holds the already validated publication stream (a *Release) for the
// whole transmission; this type never closes it.
type WindowsClientPackage struct {
	manifest DistributionManifest
	stream   io.ReadSeeker
	entries  []windowsClientEntry
	central  []byte
	end      []byte
	size     int64
	used     bool
}

type windowsClientEntry struct {
	name string
	size uint64
	crc  uint32
	row  *zip.File // software member; nil for a generated entry
	raw  []byte    // generated entry bytes
}

// NewWindowsClientPackage validates the held publication, the private bundle and
// the YAML, then precomputes the exact ZIP layout without emitting anything.
func NewWindowsClientPackage(stream io.ReadSeeker, manifest DistributionManifest, bundle []byte, yamlName string, yaml []byte) (*WindowsClientPackage, error) {
	pkg, err := newWindowsClientPackage(stream, manifest, bundle, yamlName, yaml)
	if err != nil {
		return nil, errWindows()
	}
	return pkg, nil
}

func newWindowsClientPackage(stream io.ReadSeeker, manifest DistributionManifest, bundle []byte, yamlName string, yaml []byte) (*WindowsClientPackage, error) {
	if _, err := distributionManifestFromValue(manifest.asValue()); err != nil {
		return nil, err
	}
	if err := requireClientPackage(stream, manifest); err != nil {
		return nil, err
	}
	if len(bundle) == 0 || int64(len(bundle)) > MaxBundleBytes {
		return nil, errInsecure
	}
	if !ValidYAMLName(yamlName) {
		return nil, errInsecure
	}
	if len(yaml) == 0 || int64(len(yaml)) > MaxYAMLBytes {
		return nil, errInsecure
	}
	size, err := readSeekerSize(stream)
	if err != nil {
		return nil, err
	}
	archive, err := zip.NewReader(readSeekerAt{stream: stream}, size)
	if err != nil {
		return nil, errInsecure
	}
	rows := archive.File
	if len(rows) > MaxDistributionFiles || len(rows) != len(manifest.Files) {
		return nil, errInsecure
	}
	seen := make(map[string]struct{}, len(rows))
	for _, row := range rows {
		if _, duplicate := seen[row.Name]; duplicate {
			return nil, errInsecure
		}
		seen[row.Name] = struct{}{}
		if _, expected := manifest.Files[row.Name]; !expected {
			return nil, errInsecure
		}
	}
	for name := range manifest.Files {
		if _, present := seen[name]; !present {
			return nil, errInsecure
		}
	}
	ordered := make([]*zip.File, len(rows))
	copy(ordered, rows)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Name < ordered[j].Name })
	entries := make([]windowsClientEntry, 0, len(ordered)+3)
	for _, row := range ordered {
		record := manifest.Files[row.Name]
		if row.Method != zip.Store || row.Flags&1 != 0 || row.UncompressedSize64 != uint64(record.Size) {
			return nil, errInsecure
		}
		entries = append(entries, windowsClientEntry{
			name: row.Name,
			size: row.UncompressedSize64,
			crc:  row.CRC32,
			row:  row,
		})
	}
	scope := ""
	if manifest.Scope == "lab" {
		scope = labScopeWarning
	}
	readme := []byte(scope + strings.Replace(windowsClientReadme, "%s", yamlName, 1))
	for _, generated := range []windowsClientEntry{
		{name: "device-bundle.zip", size: uint64(len(bundle)), crc: crc32.ChecksumIEEE(bundle), raw: bundle},
		{name: yamlName, size: uint64(len(yaml)), crc: crc32.ChecksumIEEE(yaml), raw: yaml},
		{name: "README-client.txt", size: uint64(len(readme)), crc: crc32.ChecksumIEEE(readme), raw: readme},
	} {
		if !isASCII(generated.name) {
			return nil, errInsecure
		}
		entries = append(entries, generated)
	}
	if len(entries) > MaxClientPackageEntries {
		return nil, errInsecure
	}
	const externalAttr = uint32(0o100600) << 16
	central := make([]byte, 0, 65536)
	var offset uint64
	for _, entry := range entries {
		header, err := zipCentralHeaderWith(entry.name, entry.crc, entry.size, externalAttr, offset)
		if err != nil {
			return nil, err
		}
		central = append(central, header...)
		offset += 30 + uint64(len(entry.name)) + entry.size
	}
	if len(central) > MaxClientPackageCentralBytes {
		return nil, errInsecure
	}
	end, err := zipEndRecord(len(entries), uint64(len(central)), offset)
	if err != nil {
		return nil, err
	}
	total := int64(offset) + int64(len(central)) + int64(len(end))
	if total > maxClientPackageBytes {
		return nil, errTooLarge
	}
	return &WindowsClientPackage{
		manifest: manifest,
		stream:   stream,
		entries:  entries,
		central:  central,
		end:      end,
		size:     total,
	}, nil
}

// Size is the exact Content-Length the response must send.
func (p *WindowsClientPackage) Size() int64 { return p.size }

// Manifest is the verified release this package is composed from.
func (p *WindowsClientPackage) Manifest() DistributionManifest { return p.manifest }

// Close exists so a handler can defer it symmetrically with the oracle's
// package.close(). It never closes the caller-owned publication stream.
func (p *WindowsClientPackage) Close() {}

// WriteTo emits the package once. Each write is at most chunkBytes, and every
// software member's SHA-256 is re-proven while it streams: a publication that
// changed under the response aborts the transfer instead of completing it with
// unverified bytes.
func (p *WindowsClientPackage) WriteTo(w io.Writer) (int64, error) {
	written, err := p.writeTo(w)
	if err != nil {
		return written, errWindows()
	}
	return written, nil
}

func (p *WindowsClientPackage) writeTo(w io.Writer) (int64, error) {
	if p.used {
		return 0, errInsecure
	}
	p.used = true
	var written int64
	write := func(raw []byte) error {
		count, err := w.Write(raw)
		written += int64(count)
		if err != nil {
			return err
		}
		if count != len(raw) {
			return io.ErrShortWrite
		}
		return nil
	}
	for _, entry := range p.entries {
		header, err := zipLocalHeaderWith(entry.name, entry.crc, entry.size)
		if err != nil {
			return written, err
		}
		if err := write(header); err != nil {
			return written, err
		}
		if entry.row == nil {
			if err := write(entry.raw); err != nil {
				return written, err
			}
			continue
		}
		reader, err := entry.row.Open()
		if err != nil {
			return written, errInsecure
		}
		digest := sha256.New()
		remaining := entry.size
		buffer := make([]byte, chunkBytes)
		for remaining > 0 {
			want := uint64(len(buffer))
			if remaining < want {
				want = remaining
			}
			read, readErr := reader.Read(buffer[:want])
			if read > 0 {
				digest.Write(buffer[:read])
				if err := write(buffer[:read]); err != nil {
					reader.Close()
					return written, err
				}
				remaining -= uint64(read)
			}
			if readErr != nil {
				if readErr == io.EOF && remaining == 0 {
					break
				}
				reader.Close()
				return written, errInsecure
			}
			if read == 0 {
				reader.Close()
				return written, errInsecure
			}
		}
		extra := make([]byte, 1)
		extraRead, extraErr := reader.Read(extra)
		closeErr := reader.Close()
		if extraRead != 0 || (extraErr != nil && extraErr != io.EOF) || closeErr != nil {
			return written, errInsecure
		}
		if hex.EncodeToString(digest.Sum(nil)) != p.manifest.Files[entry.name].SHA256 {
			return written, errInsecure
		}
	}
	if err := write(p.central); err != nil {
		return written, err
	}
	if err := write(p.end); err != nil {
		return written, err
	}
	if written != p.size {
		return written, errInsecure
	}
	return written, nil
}
