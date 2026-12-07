package p6

import (
	"bytes"
	"strings"
	"testing"
)

type recordingWriter struct {
	buffer bytes.Buffer
	sizes  []int
}

func (w *recordingWriter) Write(raw []byte) (int, error) {
	w.sizes = append(w.sizes, len(raw))
	return w.buffer.Write(raw)
}

func windowsBundleFixture(t *testing.T) (*bundleFixture, string, []byte) {
	t.Helper()
	fixture := newBundleFixture(t)
	bundle := assembleFixture(t, fixture)
	yamlName, err := ClientBundleYAMLName(fixtureName)
	if err != nil {
		t.Fatalf("ClientBundleYAMLName: %v", err)
	}
	return fixture, yamlName, bundle
}

func TestWindowsClientPackageSuccess(t *testing.T) {
	fixture, yamlName, bundle := windowsBundleFixture(t)
	manifest, software := distFixture(t, distFixtureOptions{agent: fixture.generic})
	packageFile, err := NewWindowsClientPackage(bytes.NewReader(software), manifest, bundle, yamlName, []byte("canonical YAML\n"))
	if err != nil {
		t.Fatalf("NewWindowsClientPackage: %v", err)
	}
	writer := &recordingWriter{}
	written, err := packageFile.WriteTo(writer)
	if err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	if written != packageFile.Size() || writer.buffer.Len() != int(packageFile.Size()) {
		t.Fatalf("written = %d, size = %d, buffer = %d", written, packageFile.Size(), writer.buffer.Len())
	}
	packageRaw := writer.buffer.Bytes()
	entries := inspectZip(t, packageRaw)
	sourceEntries := inspectZip(t, software)
	for name, source := range sourceEntries {
		combined, present := entries[name]
		if !present {
			t.Fatalf("combined package lost %q", name)
		}
		if !bytes.Equal(combined.data, source.data) {
			t.Fatalf("combined package changed the bytes of %q", name)
		}
	}
	if !bytes.Equal(entries["device-bundle.zip"].data, bundle) {
		t.Fatal("device-bundle.zip is not the assembled bundle")
	}
	if string(entries[yamlName].data) != "canonical YAML\n" {
		t.Fatal("YAML entry bytes changed")
	}
	readme := string(entries["README-client.txt"].data)
	if !strings.Contains(readme, labScopeWarning) {
		t.Fatal("lab package README does not warn that it is test-only")
	}
	if !strings.Contains(readme, yamlName) {
		t.Fatalf("README does not name the YAML: %q", readme)
	}
	for name, combined := range entries {
		const external = uint32(0o100600) << 16
		if combined.externalAttr != external {
			t.Fatalf("%s external attr = %#x, want %#x", name, combined.externalAttr, external)
		}
		if combined.method != 0 {
			t.Fatalf("%s is not STORED", name)
		}
	}
	for name, flags := range localHeaderFlags(t, packageRaw) {
		if flags != 0 {
			t.Fatalf("%s local flags = %#x, want 0", name, flags)
		}
	}
	// Single use.
	if _, err := packageFile.WriteTo(&recordingWriter{}); !Is(err, CodeWindowsUnavailable) {
		t.Fatalf("second WriteTo accepted: %v", err)
	}
}

func TestWindowsClientPackageStreamsBoundedChunks(t *testing.T) {
	fixture := newBundleFixture(t)
	large := bytes.Repeat([]byte("x"), 2*1024*1024)
	manifest, software := distFixture(t, distFixtureOptions{agent: large})
	packageFile, err := NewWindowsClientPackage(bytes.NewReader(software), manifest, fixture.generic, "event-pc-mihomo.yaml", []byte("yaml\n"))
	if err != nil {
		t.Fatalf("NewWindowsClientPackage: %v", err)
	}
	writer := &recordingWriter{}
	if _, err := packageFile.WriteTo(writer); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	if len(writer.sizes) <= 32 {
		t.Fatalf("large software streamed in only %d writes", len(writer.sizes))
	}
	for _, size := range writer.sizes {
		if size > chunkBytes {
			t.Fatalf("one write was %d bytes, cap is %d", size, chunkBytes)
		}
	}
}

func TestWindowsClientPackageRejectsClosedInputs(t *testing.T) {
	fixture, yamlName, bundle := windowsBundleFixture(t)
	manifest, software := distFixture(t, distFixtureOptions{agent: fixture.generic})

	for name, run := range map[string]func() error{
		"bad yaml name": func() error {
			_, err := NewWindowsClientPackage(bytes.NewReader(software), manifest, bundle, "../bad", []byte("y"))
			return err
		},
		"empty yaml": func() error {
			_, err := NewWindowsClientPackage(bytes.NewReader(software), manifest, bundle, yamlName, nil)
			return err
		},
		"oversized yaml": func() error {
			_, err := NewWindowsClientPackage(bytes.NewReader(software), manifest, bundle, yamlName, make([]byte, MaxYAMLBytes+1))
			return err
		},
		"empty bundle": func() error {
			_, err := NewWindowsClientPackage(bytes.NewReader(software), manifest, nil, yamlName, []byte("y"))
			return err
		},
		"oversized bundle": func() error {
			_, err := NewWindowsClientPackage(bytes.NewReader(software), manifest, make([]byte, MaxBundleBytes+1), yamlName, []byte("y"))
			return err
		},
		"gui-v1 software": func() error {
			oldManifest, oldSoftware := distFixture(t, distFixtureOptions{agent: fixture.generic, entry: "gui-v1"})
			_, err := NewWindowsClientPackage(bytes.NewReader(oldSoftware), oldManifest, bundle, yamlName, []byte("y"))
			return err
		},
		"inventory mismatch": func() error {
			changed := manifest
			changed.Files = cloneFileRecords(manifest.Files)
			changed.Files["payload/runtime/unexpected.dll"] = FileRecord{SHA256: strings.Repeat("e", 64), Size: 1}
			_, err := NewWindowsClientPackage(bytes.NewReader(software), changed, bundle, yamlName, []byte("y"))
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := run(); !Is(err, CodeWindowsUnavailable) {
				t.Fatalf("closed input accepted: %v", err)
			}
		})
	}
}

func TestWindowsClientPackageCapacityCap(t *testing.T) {
	fixture := newBundleFixture(t)
	manifest, software := distFixture(t, distFixtureOptions{agent: fixture.generic})
	previous := maxClientPackageBytes
	maxClientPackageBytes = 100
	t.Cleanup(func() { maxClientPackageBytes = previous })
	if _, err := NewWindowsClientPackage(bytes.NewReader(software), manifest, fixture.generic, "event-pc-mihomo.yaml", []byte("yaml\n")); !Is(err, CodeWindowsUnavailable) {
		t.Fatalf("over-capacity package accepted: %v", err)
	}
}

func TestWindowsClientPackageAbortsOnSoftwareMutation(t *testing.T) {
	fixture := newBundleFixture(t)
	manifest, software := distFixture(t, distFixtureOptions{agent: fixture.generic})
	source := append([]byte(nil), software...)
	packageFile, err := NewWindowsClientPackage(bytes.NewReader(source), manifest, fixture.generic, "event-pc-mihomo.yaml", []byte("yaml\n"))
	if err != nil {
		t.Fatalf("NewWindowsClientPackage: %v", err)
	}
	marker := []byte("FORMAT FIXTURE, NOT PE")
	offset := bytes.Index(source, marker)
	if offset < 0 {
		t.Fatal("fixture marker not found")
	}
	source[offset] ^= 0xff
	if _, err := packageFile.WriteTo(&recordingWriter{}); !Is(err, CodeWindowsUnavailable) {
		t.Fatalf("mutated software streamed as verified: %v", err)
	}
}

func TestWindowsClientPackageDoesNotOwnCallerStream(t *testing.T) {
	fixture := newBundleFixture(t)
	manifest, software := distFixture(t, distFixtureOptions{agent: fixture.generic})
	stream := &trackedReadSeeker{reader: bytes.NewReader(software)}
	packageFile, err := NewWindowsClientPackage(stream, manifest, fixture.generic, "event-pc-mihomo.yaml", []byte("yaml\n"))
	if err != nil {
		t.Fatalf("NewWindowsClientPackage: %v", err)
	}
	packageFile.Close()
	if stream.closed {
		t.Fatal("package.Close closed the caller-owned publication stream")
	}
	if _, err := packageFile.WriteTo(&recordingWriter{}); err != nil {
		t.Fatalf("WriteTo after Close: %v", err)
	}
}

type trackedReadSeeker struct {
	reader *bytes.Reader
	closed bool
}

func (s *trackedReadSeeker) Read(buffer []byte) (int, error) { return s.reader.Read(buffer) }

func (s *trackedReadSeeker) Seek(offset int64, whence int) (int64, error) {
	return s.reader.Seek(offset, whence)
}

func (s *trackedReadSeeker) Close() error {
	s.closed = true
	return nil
}
