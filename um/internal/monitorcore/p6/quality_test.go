package p6

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func qualityFS(t *testing.T) (*memFS, *qualityFixture) {
	t.Helper()
	fixture := newQualityFixture(t, "event-pc", "laptop-01")
	fs := newMemFS()
	fixture.install(t, fs)
	withFileSystem(t, fs)
	withGroupID(t, fixture.sboxwebGID)
	return fs, fixture
}

func TestBindingID(t *testing.T) {
	ident, err := BindingID("event-pc", "laptop-01")
	if err != nil {
		t.Fatalf("BindingID: %v", err)
	}
	if ident != testSHA256([]byte("event-pc\x00laptop-01")) {
		t.Fatalf("BindingID = %s", ident)
	}
	for _, bad := range [][2]string{{"", "laptop-01"}, {"event-pc", "../escape"}, {"event pc", "laptop-01"}} {
		if _, err := BindingID(bad[0], bad[1]); !Is(err, CodeQualityUnavailable) {
			t.Fatalf("bad binding %v accepted", bad)
		}
	}
}

func TestOpenRecipientSuccess(t *testing.T) {
	_, fixture := qualityFS(t)
	recipient, err := OpenRecipient(fixture.name, fixture.device, fixture.root)
	if err != nil {
		t.Fatalf("OpenRecipient: %v", err)
	}
	defer recipient.Close()
	if recipient.Pair.Name != fixture.name || recipient.Pair.Device != fixture.device {
		t.Fatalf("recipient pair = %+v", recipient.Pair)
	}
	if recipient.Pair.Info.Endpoint != "https://192.0.2.20:8443" {
		t.Fatalf("endpoint = %q", recipient.Pair.Info.Endpoint)
	}
	if string(recipient.Pair.Certificate) != fixture.certificate {
		t.Fatal("certificate bytes changed")
	}
	if string(recipient.Notices) != string(fixture.notices) {
		t.Fatal("notices bytes changed")
	}
	if recipient.SoftwareSize() != int64(len(fixture.software)) {
		t.Fatalf("software size = %d", recipient.SoftwareSize())
	}
	if recipient.SoftwareSHA256() != testSHA256(fixture.software) {
		t.Fatal("software digest changed")
	}
}

func TestPackageQualitySuccess(t *testing.T) {
	_, fixture := qualityFS(t)
	recipient, err := OpenRecipient(fixture.name, fixture.device, fixture.root)
	if err != nil {
		t.Fatalf("OpenRecipient: %v", err)
	}
	defer recipient.Close()
	archive, err := PackageQuality(recipient, "canonical YAML\n")
	if err != nil {
		t.Fatalf("PackageQuality: %v", err)
	}
	if int64(len(archive)) > MaxQualityArchiveBytes {
		t.Fatalf("quality archive is %d bytes", len(archive))
	}
	commentsDir := mustInspectZip(t, archive)
	expectedOrder := []string{
		"质量切换.exe", "event-pc-mihomo.yaml", "receiver-info.json",
		"receiver-ca.pem", "quality-package.json", "先看这里.txt", "第三方许可.txt",
	}
	names := zipNames(t, archive)
	if strings.Join(names, ",") != strings.Join(expectedOrder, ",") {
		t.Fatalf("quality entries = %v, want %v", names, expectedOrder)
	}
	if string(commentsDir["质量切换.exe"].data) != string(fixture.software) {
		t.Fatal("quality.exe bytes changed")
	}
	if string(commentsDir["receiver-ca.pem"].data) != fixture.certificate {
		t.Fatal("receiver-ca.pem bytes changed")
	}
	if string(commentsDir["第三方许可.txt"].data) != string(fixture.notices) {
		t.Fatal("notices bytes changed")
	}
	if string(commentsDir["event-pc-mihomo.yaml"].data) != "canonical YAML\n" {
		t.Fatal("YAML bytes changed")
	}
	readme := string(commentsDir["先看这里.txt"].data)
	if !strings.Contains(readme, "event-pc") || !strings.Contains(readme, "laptop-01") {
		t.Fatalf("README does not bind the recipient: %q", readme)
	}
	// receiver-info.json is Python's json.dumps(info) with DEFAULT separators and
	// the pair document's member order.
	wantInfo := `{"certificate_sha256": "` + testSHA256([]byte(fixture.certificate)) +
		`", "endpoint": "https://192.0.2.20:8443", "token": "` + strings.Repeat("c", 64) + `", "v": 1}`
	if got := string(commentsDir["receiver-info.json"].data); got != wantInfo {
		t.Fatalf("receiver-info.json = %s, want %s", got, wantInfo)
	}
	var descriptor struct {
		V      int               `json:"v"`
		Client string            `json:"client"`
		Files  map[string]string `json:"files"`
	}
	if err := json.Unmarshal(commentsDir["quality-package.json"].data, &descriptor); err != nil {
		t.Fatalf("quality-package.json: %v", err)
	}
	if descriptor.V != 1 || descriptor.Client != fixture.name || len(descriptor.Files) != 3 {
		t.Fatalf("descriptor = %+v", descriptor)
	}
	for name, digest := range descriptor.Files {
		entry, present := commentsDir[name]
		if !present {
			t.Fatalf("descriptor names missing entry %q", name)
		}
		if digest != testSHA256(entry.data) {
			t.Fatalf("descriptor digest for %q is wrong", name)
		}
	}
	const external = uint32(0o600) << 16
	for name, entry := range commentsDir {
		if entry.externalAttr != external {
			t.Fatalf("%s external attr = %#x, want %#x", name, entry.externalAttr, external)
		}
		if entry.method != 0 {
			t.Fatalf("%s is not STORED", name)
		}
	}
	flags := localHeaderFlags(t, archive)
	if flags["质量切换.exe"] != 0x800 {
		t.Fatalf("non-ASCII entry flags = %#x, want UTF-8 bit", flags["质量切换.exe"])
	}
	second, err := PackageQuality(recipient, "canonical YAML\n")
	if err != nil {
		t.Fatalf("repeat PackageQuality: %v", err)
	}
	if string(second) != string(archive) {
		t.Fatal("repeat quality package differs")
	}
}

func mustInspectZip(t *testing.T, raw []byte) map[string]inspectedZipEntry {
	t.Helper()
	return inspectZip(t, raw)
}

func TestOpenRecipientRejectsWrongRecipient(t *testing.T) {
	_, fixture := qualityFS(t)
	if _, err := OpenRecipient(fixture.name, "not-prepared", fixture.root); !Is(err, CodeQualityUnavailable) {
		t.Fatalf("unprepared device accepted: %v", err)
	}
	if _, err := OpenRecipient("other-pc", fixture.device, fixture.root); !Is(err, CodeQualityUnavailable) {
		t.Fatalf("wrong client accepted: %v", err)
	}
}

func TestOpenRecipientRejectsPublicationTampering(t *testing.T) {
	type mutation func(t *testing.T, fs *memFS, fixture *qualityFixture, releaseDir string)
	cases := map[string]mutation{
		"stale pointer": func(t *testing.T, fs *memFS, fixture *qualityFixture, _ string) {
			fs.file(fixture.root+"/current.json", mustCanonical(t, map[string]any{"v": 1, "release": strings.Repeat("f", 64)}))
		},
		"release digest mismatch": func(t *testing.T, fs *memFS, fixture *qualityFixture, releaseDir string) {
			fs.file(releaseDir+"/release.json", append(append([]byte(nil), fixture.releaseRaw...), '\n'))
		},
		"wrong publisher": func(t *testing.T, fs *memFS, fixture *qualityFixture, releaseDir string) {
			var manifest map[string]any
			if err := json.Unmarshal(fixture.releaseRaw, &manifest); err != nil {
				t.Fatalf("release json: %v", err)
			}
			manifest["publisher"] = strings.Repeat("A", 40)
			raw := mustCanonical(t, manifest)
			rewriteRelease(t, fs, fixture, releaseDir, raw)
		},
		"pair file tampered": func(t *testing.T, fs *memFS, fixture *qualityFixture, releaseDir string) {
			path := releaseDir + "/clients/" + fixture.ident + ".json"
			fs.node(t, path).data = append(append([]byte(nil), fs.node(t, path).data...), ' ')
		},
		"notices tampered": func(t *testing.T, fs *memFS, fixture *qualityFixture, releaseDir string) {
			fs.node(t, releaseDir+"/notices.txt").data = []byte("other notices")
		},
		"software tampered": func(t *testing.T, fs *memFS, fixture *qualityFixture, releaseDir string) {
			fs.node(t, releaseDir+"/quality.exe").data = []byte("tampered executable")
		},
		"root mode 0777": func(t *testing.T, fs *memFS, fixture *qualityFixture, _ string) {
			fs.node(t, fixture.root).meta.Mode = os.ModeDir | 0o777
		},
		"clients group writable": func(t *testing.T, fs *memFS, fixture *qualityFixture, releaseDir string) {
			fs.node(t, releaseDir+"/clients").meta.Mode = os.ModeDir | 0o775
		},
		"pair world readable mode": func(t *testing.T, fs *memFS, fixture *qualityFixture, releaseDir string) {
			node := fs.node(t, releaseDir+"/clients/"+fixture.ident+".json")
			node.meta.Mode = 0o644
		},
		"pair wrong owner": func(t *testing.T, fs *memFS, fixture *qualityFixture, releaseDir string) {
			fs.node(t, releaseDir+"/clients/"+fixture.ident+".json").meta.UID = 1000
		},
		"pair hardlink": func(t *testing.T, fs *memFS, fixture *qualityFixture, releaseDir string) {
			fs.node(t, releaseDir+"/clients/"+fixture.ident+".json").meta.Nlink = 2
		},
		"pair symlink": func(t *testing.T, fs *memFS, fixture *qualityFixture, releaseDir string) {
			path := releaseDir + "/clients/" + fixture.ident + ".json"
			fs.symlink(path + ".link")
			fs.nodes[path] = fs.nodes[path+".link"]
		},
		"current json world writable": func(t *testing.T, fs *memFS, fixture *qualityFixture, _ string) {
			fs.node(t, fixture.root+"/current.json").meta.Mode = 0o666
		},
		"duplicate current json keys": func(t *testing.T, fs *memFS, fixture *qualityFixture, _ string) {
			fs.file(fixture.root+"/current.json", []byte(`{"v":1,"v":2,"release":"`+fixture.release+`"}`))
		},
		"missing notices": func(t *testing.T, fs *memFS, fixture *qualityFixture, releaseDir string) {
			delete(fs.nodes, releaseDir+"/notices.txt")
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			fs, fixture := qualityFS(t)
			releaseDir := fixture.root + "/releases/" + fixture.release
			mutate(t, fs, fixture, releaseDir)
			if _, err := OpenRecipient(fixture.name, fixture.device, fixture.root); !Is(err, CodeQualityUnavailable) {
				t.Fatalf("tampered publication accepted: %v", err)
			}
		})
	}
}

// rewriteRelease re-signs a modified release.json so the release digest matches:
// used by tests that need one *specific* later check to fire.
func rewriteRelease(t *testing.T, fs *memFS, fixture *qualityFixture, releaseDir string, raw []byte) {
	t.Helper()
	fs.file(releaseDir+"/release.json", raw)
	release := testSHA256(raw)
	fs.file(fixture.root+"/current.json", mustCanonical(t, map[string]any{"v": 1, "release": release}))
	// The clients/ directory is nested under the old release directory; move it.
	oldClients := releaseDir + "/clients/" + fixture.ident + ".json"
	node := fs.nodes[oldClients]
	newReleaseDir := fixture.root + "/releases/" + release
	fs.addDir(newReleaseDir, 0, 0, 0o755)
	fs.addDir(newReleaseDir+"/clients", 0, fixture.sboxwebGID, 0o750)
	fs.nodes[newReleaseDir+"/clients/"+fixture.ident+".json"] = node
	fs.file(newReleaseDir+"/notices.txt", fixture.notices)
	fs.file(newReleaseDir+"/quality.exe", fixture.software)
}

func TestCheckQualityPairRejectsClosedShapes(t *testing.T) {
	_, fixture := qualityFS(t)
	valid := func() map[string]any {
		return cloneAny(fixture.pair).(map[string]any)
	}
	pairMutations := map[string]func(pair map[string]any){
		"extra key":       func(pair map[string]any) { pair["extra"] = 1 },
		"version 2":       func(pair map[string]any) { pair["v"] = 2 },
		"wrong name":      func(pair map[string]any) { pair["name"] = "other-pc" },
		"wrong device":    func(pair map[string]any) { pair["device"] = "other-device" },
		"info extra":      func(pair map[string]any) { pair["info"].(map[string]any)["extra"] = 1 },
		"wrong info v":    func(pair map[string]any) { pair["info"].(map[string]any)["v"] = 2 },
		"uppercase token": func(pair map[string]any) { pair["info"].(map[string]any)["token"] = strings.Repeat("C", 64) },
		"short token":     func(pair map[string]any) { pair["info"].(map[string]any)["token"] = "abc" },
		"http endpoint":   func(pair map[string]any) { pair["info"].(map[string]any)["endpoint"] = "http://192.0.2.20:8443" },
		"missing port":    func(pair map[string]any) { pair["info"].(map[string]any)["endpoint"] = "https://192.0.2.20" },
		"low port":        func(pair map[string]any) { pair["info"].(map[string]any)["endpoint"] = "https://192.0.2.20:80" },
		"userinfo":        func(pair map[string]any) { pair["info"].(map[string]any)["endpoint"] = "https://u@192.0.2.20:8443" },
		"query":           func(pair map[string]any) { pair["info"].(map[string]any)["endpoint"] = "https://192.0.2.20:8443?x=1" },
		"fragment":        func(pair map[string]any) { pair["info"].(map[string]any)["endpoint"] = "https://192.0.2.20:8443#x" },
		"path": func(pair map[string]any) {
			pair["info"].(map[string]any)["endpoint"] = "https://192.0.2.20:8443/ingest"
		},
		"hostname": func(pair map[string]any) {
			pair["info"].(map[string]any)["endpoint"] = "https://probe.example.com:8443"
		},
		"unspecified": func(pair map[string]any) { pair["info"].(map[string]any)["endpoint"] = "https://0.0.0.0:8443" },
		"multicast":   func(pair map[string]any) { pair["info"].(map[string]any)["endpoint"] = "https://224.0.0.1:8443" },
		"certificate fingerprint": func(pair map[string]any) {
			pair["info"].(map[string]any)["certificate_sha256"] = strings.Repeat("0", 64)
		},
		"certificate non ascii": func(pair map[string]any) {
			pair["certificate"] = fixture.certificate + "é"
		},
		"certificate oversized": func(pair map[string]any) {
			pair["certificate"] = strings.Repeat("A", int(maxCertificateBytes)+1)
		},
		"certificate missing": func(pair map[string]any) { delete(pair, "certificate") },
		"duplicate marker":    func(pair map[string]any) { pair["certificate"] = fixture.certificate + "x" },
	}
	for name, mutate := range pairMutations {
		t.Run(name, func(t *testing.T) {
			object := valid()
			mutate(object)
			value, err := valueFromAny(object)
			if err != nil {
				t.Fatalf("valueFromAny: %v", err)
			}
			if _, _, err := checkQualityPair(value, fixture.name, fixture.device); err == nil {
				t.Fatalf("invalid pair accepted: %v", object)
			}
		})
	}
	// Loopback is explicitly allowed (only unspecified/multicast are refused).
	loopback := valid()
	loopback["info"].(map[string]any)["endpoint"] = "https://127.0.0.1:8443"
	value, err := valueFromAny(loopback)
	if err != nil {
		t.Fatalf("valueFromAny: %v", err)
	}
	if _, _, err := checkQualityPair(value, fixture.name, fixture.device); err != nil {
		t.Fatalf("loopback quality endpoint refused: %v", err)
	}
}

func TestPackageQualityRejectsInvalidYAML(t *testing.T) {
	_, fixture := qualityFS(t)
	recipient, err := OpenRecipient(fixture.name, fixture.device, fixture.root)
	if err != nil {
		t.Fatalf("OpenRecipient: %v", err)
	}
	defer recipient.Close()
	if _, err := PackageQuality(recipient, ""); !Is(err, CodeQualityUnavailable) {
		t.Fatalf("empty YAML accepted: %v", err)
	}
	if _, err := PackageQuality(recipient, strings.Repeat("y", int(MaxYAMLBytes)+1)); !Is(err, CodeQualityUnavailable) {
		t.Fatalf("oversized YAML accepted: %v", err)
	}
}

func TestPackageQualityAbortsOnSoftwareChange(t *testing.T) {
	_, fixture := qualityFS(t)
	recipient, err := OpenRecipient(fixture.name, fixture.device, fixture.root)
	if err != nil {
		t.Fatalf("OpenRecipient: %v", err)
	}
	defer recipient.Close()
	fixture.software[0] ^= 0xff
	if _, err := PackageQuality(recipient, "yaml\n"); !Is(err, CodeQualityUnavailable) {
		t.Fatalf("changed software packaged as verified: %v", err)
	}
}

func TestQualityRecipientCloseIsIdempotentAndBlocksPackaging(t *testing.T) {
	_, fixture := qualityFS(t)
	recipient, err := OpenRecipient(fixture.name, fixture.device, fixture.root)
	if err != nil {
		t.Fatalf("OpenRecipient: %v", err)
	}
	if err := recipient.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := recipient.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if _, err := PackageQuality(recipient, "yaml\n"); !Is(err, CodeQualityUnavailable) {
		t.Fatalf("closed recipient packaged: %v", err)
	}
}

func TestQualityStoreWiring(t *testing.T) {
	_, fixture := qualityFS(t)
	store := NewQualityStore(fixture.root)
	recipient, err := store.OpenRecipient(fixture.name, fixture.device)
	if err != nil {
		t.Fatalf("store open: %v", err)
	}
	recipient.Close()
}

func TestOpenRecipientRefusesOnPlatformWithoutPosixAuthority(t *testing.T) {
	fs, fixture := qualityFS(t)
	fs.posix = false
	if _, err := OpenRecipient(fixture.name, fixture.device, fixture.root); !Is(err, CodeQualityUnavailable) {
		t.Fatalf("non-POSIX quality read did not refuse: %v", err)
	}
}
