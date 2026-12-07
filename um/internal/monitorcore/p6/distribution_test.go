package p6

import (
	"archive/zip"
	"bytes"
	"io"
	"strings"
	"testing"
)

func mustVerify(t *testing.T, raw []byte, manifest DistributionManifest) {
	t.Helper()
	stream := bytes.NewReader(raw)
	if err := VerifyArchive(stream, manifest); err != nil {
		t.Fatalf("VerifyArchive: %v", err)
	}
	if stream.Len() != len(raw) {
		t.Fatalf("VerifyArchive left the stream at %d, want 0", len(raw)-stream.Len())
	}
}

func TestDistributionManifestValidation(t *testing.T) {
	lab, _ := distFixture(t, distFixtureOptions{})
	if lab.Scope != "lab" || lab.Timestamped || lab.Kind != DistributionKind {
		t.Fatalf("lab fixture = %+v", lab)
	}
	production, _ := distFixture(t, distFixtureOptions{scope: "production", timestamped: true})
	if production.Scope != "production" {
		t.Fatalf("production fixture = %+v", production)
	}
	for name, options := range map[string]distFixtureOptions{
		"production without timestamp": {scope: "production"},
		"production fixture install":   {scope: "production", timestamped: true, installation: "P6InstallerFixture" + strings.Repeat("a", 32)},
	} {
		t.Run(name, func(t *testing.T) {
			value, _ := distFixtureValue(t, options)
			if _, err := ParseDistributionManifest(mustCanonical(t, value)); !Is(err, CodeWindowsUnavailable) {
				t.Fatalf("invalid production shape accepted: %v", err)
			}
		})
	}
}

func TestDistributionManifestRejectsClosedShape(t *testing.T) {
	manifest, _ := distFixture(t, distFixtureOptions{})
	mutations := map[string]func(value map[string]any){
		"bool v":              func(value map[string]any) { value["v"] = true },
		"wrong kind":          func(value map[string]any) { value["kind"] = "other/1" },
		"scope other":         func(value map[string]any) { value["scope"] = "other" },
		"lowercase publisher": func(value map[string]any) { value["publisher"] = strings.Repeat("a", 40) },
		"timestamped int":     func(value map[string]any) { value["timestamped"] = 1 },
		"extra key":           func(value map[string]any) { value["extra"] = 1 },
		"missing artifact":    func(value map[string]any) { delete(value, "artifact") },
		"bad release":         func(value map[string]any) { value["release"] = "not-a-digest" },
		"bad installation":    func(value map[string]any) { value["installation"] = "OtherInstall" },
		"files not object":    func(value map[string]any) { value["files"] = []any{} },
		"archive bool size":   func(value map[string]any) { value["archive"].(map[string]any)["size"] = true },
		"archive zero size":   func(value map[string]any) { value["archive"].(map[string]any)["size"] = 0 },
		"file uppercase sha": func(value map[string]any) {
			value["files"].(map[string]any)["P6Setup.exe"].(map[string]any)["sha256"] = strings.Repeat("B", 64)
		},
		"unexpected credential": func(value map[string]any) {
			value["files"].(map[string]any)["ingest.key"] = map[string]any{"sha256": strings.Repeat("c", 64), "size": 4}
		},
		"bad member name": func(value map[string]any) {
			value["files"].(map[string]any)["payload/runtime/../evil.dll"] = map[string]any{"sha256": strings.Repeat("c", 64), "size": 4}
		},
		"missing runtime member": func(value map[string]any) {
			delete(value["files"].(map[string]any), "payload/runtime/pythonw.exe")
		},
		"oversized small member": func(value map[string]any) {
			value["files"].(map[string]any)["P6Setup.exe"].(map[string]any)["size"] = 4*1024*1024 + 1
		},
		"oversized release record": func(value map[string]any) {
			value["files"].(map[string]any)["payload/release.json"].(map[string]any)["size"] = MaxManifestBytes + 1
		},
		"sum over cap": func(value map[string]any) {
			files := value["files"].(map[string]any)
			files["payload/runtime/python.exe"].(map[string]any)["size"] = MaxArchiveBytes
			files["payload/runtime/pythonw.exe"].(map[string]any)["size"] = MaxArchiveBytes
		},
		"too many files": func(value map[string]any) {
			files := value["files"].(map[string]any)
			for index := 0; len(files) <= MaxDistributionFiles; index++ {
				files["payload/runtime/extra"+string(rune('a'+index))+".dll"] = map[string]any{"sha256": strings.Repeat("d", 64), "size": 1}
			}
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			value := cloneAny(fixtureManifestValue(t, manifest)).(map[string]any)
			mutate(value)
			if _, err := ParseDistributionManifest(mustCanonical(t, value)); !Is(err, CodeWindowsUnavailable) {
				t.Fatalf("invalid manifest accepted: %v", err)
			}
		})
	}
	if _, err := ParseDistributionManifest([]byte(`{"v":1,"v":1}`)); !Is(err, CodeWindowsUnavailable) {
		t.Fatalf("duplicate manifest keys accepted: %v", err)
	}
}

func TestVerifyArchiveSuccess(t *testing.T) {
	manifest, raw := distFixture(t, distFixtureOptions{})
	mustVerify(t, raw, manifest)
	stream := bytes.NewReader(raw)
	if err := VerifyArchive(stream, manifest); err != nil {
		t.Fatalf("VerifyArchive: %v", err)
	}
}

func TestVerifyArchiveRejectsArchiveTampering(t *testing.T) {
	manifest, raw := distFixture(t, distFixtureOptions{})

	truncated := raw[:len(raw)-1]
	if err := VerifyArchive(bytes.NewReader(truncated), manifest); !Is(err, CodeWindowsUnavailable) {
		t.Fatalf("truncated archive accepted: %v", err)
	}
	wrongSize := manifest
	wrongSize.Archive.Size--
	if err := VerifyArchive(bytes.NewReader(raw), wrongSize); !Is(err, CodeWindowsUnavailable) {
		t.Fatalf("wrong archive size accepted: %v", err)
	}
	wrongDigest := manifest
	wrongDigest.Archive.SHA256 = strings.Repeat("b", 64)
	if err := VerifyArchive(bytes.NewReader(raw), wrongDigest); !Is(err, CodeWindowsUnavailable) {
		t.Fatalf("wrong archive digest accepted: %v", err)
	}
	wrongMember := manifest
	wrongMember.Files = cloneFileRecords(manifest.Files)
	record := wrongMember.Files["P6Setup.exe"]
	record.SHA256 = strings.Repeat("b", 64)
	wrongMember.Files["P6Setup.exe"] = record
	if err := VerifyArchive(bytes.NewReader(raw), wrongMember); !Is(err, CodeWindowsUnavailable) {
		t.Fatalf("tampered member digest accepted: %v", err)
	}
	extraMember := manifest
	extraMember.Files = cloneFileRecords(manifest.Files)
	extraMember.Files["payload/runtime/unexpected.dll"] = FileRecord{SHA256: strings.Repeat("e", 64), Size: 4}
	if err := VerifyArchive(bytes.NewReader(raw), extraMember); !Is(err, CodeWindowsUnavailable) {
		t.Fatalf("unexpected inventory accepted: %v", err)
	}
}

func TestVerifyArchiveRejectsZIPAttributeSmuggling(t *testing.T) {
	manifest, raw := distFixture(t, distFixtureOptions{})
	for name, rebuilt := range map[string][]byte{
		"deflated member": rebuildZip(t, raw, func(file *zip.File, data []byte) zip.FileHeader {
			header := file.FileHeader
			header.Method = zip.Deflate
			return header
		}, nil),
		"archive comment": rebuildZip(t, raw, func(file *zip.File, data []byte) zip.FileHeader {
			return file.FileHeader
		}, []byte("comment")),
	} {
		t.Run(name, func(t *testing.T) {
			changed := manifest
			changed.Archive = FileRecord{SHA256: testSHA256(rebuilt), Size: int64(len(rebuilt))}
			if err := VerifyArchive(bytes.NewReader(rebuilt), changed); !Is(err, CodeWindowsUnavailable) {
				t.Fatalf("smuggled ZIP attribute accepted: %v", err)
			}
		})
	}
}

func TestVerifyArchiveRejectsEOCDPrecheck(t *testing.T) {
	manifest, raw := distFixture(t, distFixtureOptions{})
	patched := append([]byte(nil), raw...)
	// EOCD total-entries field: report a different count before the zip reader
	// ever constructs entries.
	patched[len(patched)-22+10] ^= 0x01
	changed := manifest
	changed.Archive = FileRecord{SHA256: testSHA256(patched), Size: int64(len(patched))}
	if err := VerifyArchive(bytes.NewReader(patched), changed); !Is(err, CodeWindowsUnavailable) {
		t.Fatalf("EOCD mismatch accepted: %v", err)
	}
}

func TestVerifyArchiveRejectsDisagreements(t *testing.T) {
	manifest, raw := distFixture(t, distFixtureOptions{})

	// Wrong CPython path file: the archive is internally consistent (the fixture
	// builder recomputes release/records) but the fixed runtime layout is not.
	pathManifest, pathRaw := distFixture(t, distFixtureOptions{pathFile: []byte("python313.zip\n.\n")})
	if err := VerifyArchive(bytes.NewReader(pathRaw), pathManifest); !Is(err, CodeWindowsUnavailable) {
		t.Fatalf("wrong _pth accepted: %v", err)
	}
	// Artifact record in the manifest no longer matches the payload's manifest.
	wrongArtifact := manifest
	wrongArtifact.Artifact.SHA256 = strings.Repeat("f", 64)
	if err := VerifyArchive(bytes.NewReader(raw), wrongArtifact); !Is(err, CodeWindowsUnavailable) {
		t.Fatalf("mixed artifact accepted: %v", err)
	}
	// The release digest must be SHA-256 over the canonical record minus release.
	brokenRelease := manifest
	brokenRelease.Release = strings.Repeat("a", 64)
	if err := VerifyArchive(bytes.NewReader(raw), brokenRelease); !Is(err, CodeWindowsUnavailable) {
		t.Fatalf("forged release accepted: %v", err)
	}
}

func TestRequireClientPackage(t *testing.T) {
	manifest, raw := distFixture(t, distFixtureOptions{})
	stream := bytes.NewReader(raw)
	if err := RequireClientPackage(stream, manifest); err != nil {
		t.Fatalf("gui-v2 package refused: %v", err)
	}
	if stream.Len() != len(raw) {
		t.Fatal("RequireClientPackage did not restore the stream to 0")
	}
	oldManifest, oldRaw := distFixture(t, distFixtureOptions{entry: "gui-v1"})
	if err := RequireClientPackage(bytes.NewReader(oldRaw), oldManifest); !Is(err, CodeWindowsUnavailable) {
		t.Fatalf("gui-v1 package accepted for a combined export: %v", err)
	}
	wrongRelease := manifest
	wrongRelease.Release = strings.Repeat("a", 64)
	if err := RequireClientPackage(bytes.NewReader(raw), wrongRelease); !Is(err, CodeWindowsUnavailable) {
		t.Fatalf("release disagreement accepted: %v", err)
	}
	if err := RequireClientPackage(bytes.NewReader([]byte("not a zip")), manifest); !Is(err, CodeWindowsUnavailable) {
		t.Fatalf("non-zip stream accepted: %v", err)
	}
	noMetadata := rebuildZip(t, raw, func(file *zip.File, data []byte) zip.FileHeader {
		header := file.FileHeader
		return header
	}, nil, "payload/release.json")
	if err := RequireClientPackage(bytes.NewReader(noMetadata), manifest); !Is(err, CodeWindowsUnavailable) {
		t.Fatalf("package without payload/release.json accepted: %v", err)
	}
}

func TestParseManifestRecordRoundTrip(t *testing.T) {
	manifest, _ := distFixture(t, distFixtureOptions{})
	parsed, err := ParseDistributionManifest(mustCanonical(t, fixtureManifestValue(t, manifest)))
	if err != nil {
		t.Fatalf("ParseDistributionManifest: %v", err)
	}
	if parsed.Archive != manifest.Archive || parsed.Release != manifest.Release ||
		parsed.Publisher != manifest.Publisher || len(parsed.Files) != len(manifest.Files) {
		t.Fatalf("parsed manifest drifted from fixture: %+v", parsed)
	}
}

func cloneFileRecords(records map[string]FileRecord) map[string]FileRecord {
	copied := make(map[string]FileRecord, len(records))
	for name, record := range records {
		copied[name] = record
	}
	return copied
}

// rebuildZip re-writes every entry of source, optionally changing per-entry
// headers, and optionally omitting one entry or adding a zip comment. The
// resulting archive is a legitimate ZIP; tests use it to isolate one oracle rule.
func rebuildZip(t *testing.T, source []byte, transform func(file *zip.File, data []byte) zip.FileHeader, comment []byte, omit ...string) []byte {
	t.Helper()
	reader, err := zip.NewReader(bytes.NewReader(source), int64(len(source)))
	if err != nil {
		t.Fatalf("rebuildZip: %v", err)
	}
	var buffer bytes.Buffer
	writer := zip.NewWriter(&buffer)
	writer.SetComment(string(comment))
	for _, file := range reader.File {
		skip := false
		for _, omitted := range omit {
			if file.Name == omitted {
				skip = true
			}
		}
		if skip {
			continue
		}
		data, err := io.ReadAll(mustOpen(file))
		if err != nil {
			t.Fatalf("rebuildZip read %q: %v", file.Name, err)
		}
		header := transform(file, data)
		writerFile, err := writer.CreateHeader(&header)
		if err != nil {
			t.Fatalf("rebuildZip header %q: %v", file.Name, err)
		}
		if _, err := writerFile.Write(data); err != nil {
			t.Fatalf("rebuildZip write %q: %v", file.Name, err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("rebuildZip close: %v", err)
	}
	return buffer.Bytes()
}

func mustOpen(file *zip.File) io.ReadCloser {
	reader, err := file.Open()
	if err != nil {
		panic(err)
	}
	return reader
}
