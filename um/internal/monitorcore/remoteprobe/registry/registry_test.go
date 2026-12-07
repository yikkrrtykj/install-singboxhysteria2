package registry

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// permissiveAuthority relaxes the POSIX owner/group/mode gate for fixtures on a
// host where the test process cannot be root:sboxweb. The production gate
// itself is asserted separately.
func permissiveAuthority(t *testing.T) {
	t.Helper()
	if !posixHost {
		return
	}
	previous := authorityCheck
	authorityCheck = func(os.FileInfo, os.FileMode) error { return nil }
	t.Cleanup(func() { authorityCheck = previous })
}

type registryFixture struct {
	root       string
	configPath string
	keyDir     string
}

func writeRegistryFixture(t *testing.T, config []byte, keys map[string][]byte) registryFixture {
	t.Helper()
	permissiveAuthority(t)
	root := t.TempDir()
	keyDir := filepath.Join(root, "remote-probes.d")
	if err := os.Mkdir(keyDir, 0o750); err != nil {
		t.Fatalf("key dir: %v", err)
	}
	for name, raw := range keys {
		if err := os.WriteFile(filepath.Join(keyDir, name), raw, 0o640); err != nil {
			t.Fatalf("key file %s: %v", name, err)
		}
	}
	configPath := filepath.Join(root, "remote-probes.json")
	if err := os.WriteFile(configPath, config, 0o640); err != nil {
		t.Fatalf("config: %v", err)
	}
	return registryFixture{root: root, configPath: configPath, keyDir: keyDir}
}

func validRegistryConfig(probes ...map[string]any) []byte {
	document := map[string]any{"v": 1, "probes": probes}
	encoded, _ := json.Marshal(document)
	return encoded
}

func probeEntry(probeID string, enabled bool, keyFile string) map[string]any {
	return map[string]any{
		"probe_id":   probeID,
		"enabled":    enabled,
		"site_label": "site-a",
		"path_label": "isp-a",
		"key_file":   keyFile,
	}
}

const testKeyHex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func testKeyBytes() []byte {
	raw, err := hex.DecodeString(testKeyHex)
	if err != nil {
		panic(err)
	}
	return raw
}

func TestParseSecretKey(t *testing.T) {
	var keyHex strings.Builder
	for index := 0; index < 4; index++ {
		keyHex.WriteString("0123456789abcdef")
	}
	decoded := ParseSecretKey([]byte(keyHex.String() + "\n"))
	if string(decoded) != string(mustHex(t, keyHex.String())) {
		t.Fatalf("decoded key mismatch: %x vs %x", decoded, mustHex(t, keyHex.String()))
	}
	if len(decoded) != 32 {
		t.Fatalf("decoded key length = %d", len(decoded))
	}
	cases := map[string][]byte{
		"uppercase":     []byte(strings.ToUpper(keyHex.String())),
		"short":         []byte(keyHex.String()[:63]),
		"long":          []byte(keyHex.String() + "0"),
		"nonhex":        []byte(strings.Repeat("z", 64)),
		"empty":         {},
		"binary":        []byte(strings.Repeat("\xff", 64)),
		"internal-tab":  []byte(keyHex.String()[:32] + "\t" + keyHex.String()[32:]),
		"oversized-raw": append([]byte(keyHex.String()), []byte(strings.Repeat(" ", 5000))...),
	}
	for name, raw := range cases {
		if ParseSecretKey(raw) != nil {
			t.Errorf("%s key accepted", name)
		}
	}
}

func mustHex(t *testing.T, text string) []byte {
	t.Helper()
	key, err := hex.DecodeString(text)
	if err != nil {
		t.Fatalf("hex: %v", err)
	}
	return key
}

func TestAbsentConfigIsNotConfigured(t *testing.T) {
	r := NewRegistry(filepath.Join(t.TempDir(), "absent.json"), filepath.Join(t.TempDir(), "absent-keys"))
	if state, subcode := r.Health(); state != StateNotConfigured || subcode != "" {
		t.Fatalf("health = %q/%q", state, subcode)
	}
	if r.Configured() {
		t.Fatal("absent config reported configured")
	}
	if r.Lookup("office-sg-isp-a") != nil {
		t.Fatal("absent config produced an identity")
	}
}

func TestValidRegistryIsReady(t *testing.T) {
	key := testKeyBytes()
	fixture := writeRegistryFixture(t, validRegistryConfig(probeEntry("office-sg-isp-a", true, "a.key")),
		map[string][]byte{"a.key": append([]byte(testKeyHex), '\n')})
	registry := NewRegistry(fixture.configPath, fixture.keyDir)
	if state, subcode := registry.Health(); state != StateReady || subcode != "" {
		t.Fatalf("health = %q/%q", state, subcode)
	}
	entry := registry.Lookup("office-sg-isp-a")
	if entry == nil || !entry.Enabled || entry.SiteLabel != "site-a" ||
		entry.PathLabel != "isp-a" || entry.KeyFile != "a.key" || string(entry.Key) != string(key) {
		t.Fatalf("entry = %+v", entry)
	}
	if !registry.Configured() {
		t.Fatal("configured config reported DARK")
	}
	if len(registry.Entries()) != 1 || len(registry.IdentityProblems()) != 0 {
		t.Fatalf("entries/problems = %d/%d", len(registry.Entries()), len(registry.IdentityProblems()))
	}
}

func TestMalformedConfigDegradesWholePlane(t *testing.T) {
	validProbe := probeEntry("office-sg-isp-a", true, "a.key")
	cases := map[string][]byte{
		"not-json":          []byte("{not json"),
		"array-root":        []byte("[]"),
		"empty-object":      []byte("{}"),
		"extra-key":         []byte(`{"v":1,"probes":[],"extra":true}`),
		"version-zero":      []byte(`{"v":0,"probes":[]}`),
		"version-string":    []byte(`{"v":"1","probes":[]}`),
		"probes-object":     []byte(`{"v":1,"probes":{}}`),
		"entry-missing-key": []byte(`{"v":1,"probes":[{"probe_id":"office-sg-isp-a","enabled":true}]}`),
		"probe-uppercase":   validRegistryConfig(probeEntry("Office-Probe", true, "a.key")),
		"enabled-string": func() []byte {
			entry := probeEntry("office-sg-isp-a", true, "a.key")
			entry["enabled"] = "true"
			return validRegistryConfig(entry)
		}(),
		"label-newline": func() []byte {
			entry := probeEntry("office-sg-isp-a", true, "a.key")
			entry["site_label"] = "site\n"
			return validRegistryConfig(entry)
		}(),
		"label-too-long": func() []byte {
			entry := probeEntry("office-sg-isp-a", true, "a.key")
			entry["site_label"] = strings.Repeat("a", 65)
			return validRegistryConfig(entry)
		}(),
		"key-file-traversal": validRegistryConfig(probeEntry("office-sg-isp-a", true, "../a.key")),
		"key-file-uppercase": validRegistryConfig(probeEntry("office-sg-isp-a", true, "A.key")),
		"key-file-absolute":  validRegistryConfig(probeEntry("office-sg-isp-a", true, "/etc/passwd")),
		"duplicate-probe":    validRegistryConfig(validProbe, validProbe),
	}
	for name, config := range cases {
		t.Run(name, func(t *testing.T) {
			fixture := writeRegistryFixture(t, config, map[string][]byte{"a.key": []byte(testKeyHex + "\n")})
			registry := NewRegistry(fixture.configPath, fixture.keyDir)
			if state, subcode := registry.Health(); state != StateDegraded || subcode != SubcodeConfigInvalid {
				t.Fatalf("health = %q/%q", state, subcode)
			}
			if registry.Lookup("office-sg-isp-a") != nil {
				t.Fatal("degraded registry authenticated an identity")
			}
		})
	}
}

func TestTooManyProbesDegrades(t *testing.T) {
	permissiveAuthority(t)
	root := t.TempDir()
	keyDir := filepath.Join(root, "remote-probes.d")
	if err := os.Mkdir(keyDir, 0o750); err != nil {
		t.Fatalf("key dir: %v", err)
	}
	entries := make([]map[string]any, 0, MaxProbes+1)
	for index := 0; index <= MaxProbes; index++ {
		probeID := fmt.Sprintf("probe-%02d", index)
		entries = append(entries, probeEntry(probeID, true, probeID+".key"))
		if err := os.WriteFile(filepath.Join(keyDir, probeID+".key"), []byte(testKeyHex+"\n"), 0o640); err != nil {
			t.Fatalf("key: %v", err)
		}
	}
	configPath := filepath.Join(root, "remote-probes.json")
	if err := os.WriteFile(configPath, validRegistryConfig(entries...), 0o640); err != nil {
		t.Fatalf("config: %v", err)
	}
	registry := NewRegistry(configPath, keyDir)
	if state, _ := registry.Health(); state != StateDegraded {
		t.Fatalf("health = %q", state)
	}
}

func TestConfigTooLargeDegrades(t *testing.T) {
	fixture := writeRegistryFixture(t, validRegistryConfig(probeEntry("office-sg-isp-a", true, "a.key")),
		map[string][]byte{"a.key": []byte(testKeyHex + "\n")})
	padded := append([]byte{}, validRegistryConfig()...)
	padded = append(padded, []byte(strings.Repeat(" ", maxConfigBytes))...)
	if err := os.WriteFile(fixture.configPath, padded, 0o640); err != nil {
		t.Fatalf("write padded config: %v", err)
	}
	registry := NewRegistry(fixture.configPath, fixture.keyDir)
	if state, _ := registry.Health(); state != StateDegraded {
		t.Fatalf("health = %q", state)
	}
}

func TestWeakKeyDisablesOnlyThatIdentity(t *testing.T) {
	permissiveAuthority(t)
	root := t.TempDir()
	keyDir := filepath.Join(root, "remote-probes.d")
	if err := os.Mkdir(keyDir, 0o750); err != nil {
		t.Fatalf("key dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(keyDir, "a.key"), []byte(testKeyHex+"\n"), 0o640); err != nil {
		t.Fatalf("key a: %v", err)
	}
	// The broken identity's key is uppercase: refused, not normalised.
	if err := os.WriteFile(filepath.Join(keyDir, "b.key"), []byte(strings.ToUpper(testKeyHex)+"\n"), 0o640); err != nil {
		t.Fatalf("key b: %v", err)
	}
	configPath := filepath.Join(root, "remote-probes.json")
	if err := os.WriteFile(configPath, validRegistryConfig(
		probeEntry("office-sg-isp-a", true, "a.key"),
		probeEntry("office-hy2-isp-b", true, "b.key")), 0o640); err != nil {
		t.Fatalf("config: %v", err)
	}
	registry := NewRegistry(configPath, keyDir)
	if registry.Lookup("office-sg-isp-a") == nil {
		t.Fatal("valid identity disabled")
	}
	if registry.Lookup("office-hy2-isp-b") != nil {
		t.Fatal("weak-key identity authenticated")
	}
	if state, subcode := registry.Health(); state != StateDegraded || subcode != SubcodeConfigInvalid {
		t.Fatalf("health = %q/%q", state, subcode)
	}
	problems := registry.IdentityProblems()
	if problems["office-hy2-isp-b"] != SubcodeConfigInvalid {
		t.Fatalf("identity problems = %v", problems)
	}
}

func TestMissingKeyDirDisablesIdentities(t *testing.T) {
	permissiveAuthority(t)
	root := t.TempDir()
	configPath := filepath.Join(root, "remote-probes.json")
	if err := os.WriteFile(configPath, validRegistryConfig(probeEntry("office-sg-isp-a", true, "a.key")), 0o640); err != nil {
		t.Fatalf("config: %v", err)
	}
	registry := NewRegistry(configPath, filepath.Join(root, "missing-keys"))
	if state, _ := registry.Health(); state != StateDegraded {
		t.Fatalf("health = %q", state)
	}
	if len(registry.Entries()) != 0 || len(registry.IdentityProblems()) != 1 {
		t.Fatalf("entries/problems = %d/%d", len(registry.Entries()), len(registry.IdentityProblems()))
	}
}

func TestKeyFileSymlinkRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation is privileged on Windows")
	}
	permissiveAuthority(t)
	root := t.TempDir()
	keyDir := filepath.Join(root, "remote-probes.d")
	if err := os.Mkdir(keyDir, 0o750); err != nil {
		t.Fatalf("key dir: %v", err)
	}
	realPath := filepath.Join(keyDir, "real.key")
	if err := os.WriteFile(realPath, []byte(testKeyHex+"\n"), 0o640); err != nil {
		t.Fatalf("key: %v", err)
	}
	if err := os.Symlink(realPath, filepath.Join(keyDir, "a.key")); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	configPath := filepath.Join(root, "remote-probes.json")
	if err := os.WriteFile(configPath, validRegistryConfig(probeEntry("office-sg-isp-a", true, "a.key")), 0o640); err != nil {
		t.Fatalf("config: %v", err)
	}
	registry := NewRegistry(configPath, keyDir)
	if registry.Lookup("office-sg-isp-a") != nil {
		t.Fatal("symlinked key authenticated")
	}
}

func TestConfigPathIsDirectoryDegrades(t *testing.T) {
	permissiveAuthority(t)
	root := t.TempDir()
	configPath := filepath.Join(root, "remote-probes.json")
	if err := os.Mkdir(configPath, 0o750); err != nil {
		t.Fatalf("dir config: %v", err)
	}
	registry := NewRegistry(configPath, filepath.Join(root, "keys"))
	if state, _ := registry.Health(); state != StateDegraded {
		t.Fatalf("health = %q", state)
	}
}
