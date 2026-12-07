package p6

import (
	"bytes"
	"encoding/json"
	"sort"
	"strings"
	"testing"
	"time"
)

const (
	fixtureName   = "event-pc"
	fixtureDevice = "laptop-01"
)

func assembleFixture(t *testing.T, fixture *bundleFixture) []byte {
	t.Helper()
	bundle, err := AssembleBundle(fixtureName, fixtureDevice, fixture.parts, fixture.generic)
	if err != nil {
		t.Fatalf("AssembleBundle: %v", err)
	}
	return bundle
}

func TestAssembleBundleSuccess(t *testing.T) {
	fixture := newBundleFixture(t)
	bundle := assembleFixture(t, fixture)
	if int64(len(bundle)) > MaxBundleBytes {
		t.Fatalf("bundle is %d bytes", len(bundle))
	}
	expectedNames := []string{
		"README.txt", "agent/artifact.json", "agent/p6-agent.pyz", "bundle.json",
		"event-pc-mihomo.yaml", "ingest.key", "profile.json", "server.pem",
	}
	names := zipNames(t, bundle)
	sortedNames := append([]string(nil), names...)
	sort.Strings(sortedNames)
	if strings.Join(names, ",") != strings.Join(sortedNames, ",") {
		t.Fatalf("bundle entries are not sorted: %v", names)
	}
	if len(names) != len(expectedNames) {
		t.Fatalf("bundle entries = %v, want %v", names, expectedNames)
	}
	entries := inspectZip(t, bundle)
	for _, name := range expectedNames {
		entry, present := entries[name]
		if !present {
			t.Fatalf("missing entry %q", name)
		}
		if entry.method != 0 { // ZIP_STORED
			t.Fatalf("%s is not STORED", name)
		}
		if entry.flags&1 != 0 {
			t.Fatalf("%s is encrypted", name)
		}
		const external = uint32(0o100600) << 16
		if entry.externalAttr != external {
			t.Fatalf("%s external attr = %#x, want %#x", name, entry.externalAttr, external)
		}
		if entry.modified.Year() != 1980 || entry.modified.Month() != time.January || entry.modified.Day() != 1 {
			t.Fatalf("%s timestamp = %v, want 1980-01-01", name, entry.modified)
		}
	}
	for name, flags := range localHeaderFlags(t, bundle) {
		if flags != 0 {
			t.Fatalf("%s local header flags = %#x, want 0 (no data descriptor)", name, flags)
		}
	}
	secret := fixture.parts["secret"].(string)
	if string(entries["ingest.key"].data) != secret+"\n" {
		t.Fatal("ingest.key does not carry the secret exactly once")
	}
	if string(entries["event-pc-mihomo.yaml"].data) != fixture.parts["yaml"] {
		t.Fatal("YAML bytes changed")
	}
	if !bytes.Equal(entries["server.pem"].data, []byte(fixture.certificate)) {
		t.Fatal("certificate bytes changed")
	}
	if !bytes.Equal(entries["agent/p6-agent.pyz"].data, fixture.generic) {
		t.Fatal("generic artifact bytes changed")
	}
	wantProfile := append(mustCanonical(t, fixture.parts["profile"]), '\n')
	if !bytes.Equal(entries["profile.json"].data, wantProfile) {
		t.Fatalf("profile.json = %s, want %s", entries["profile.json"].data, wantProfile)
	}
	wantManifest := append(mustCanonical(t, fixture.parts["artifact"]), '\n')
	if !bytes.Equal(entries["agent/artifact.json"].data, wantManifest) {
		t.Fatal("artifact.json is not the canonical manifest")
	}
	var metadata map[string]any
	if err := json.Unmarshal(entries["bundle.json"].data, &metadata); err != nil {
		t.Fatalf("bundle.json: %v", err)
	}
	if metadata["v"] != float64(2) || metadata["client"] != fixtureName ||
		metadata["device"] != fixtureDevice || metadata["kind"] != "source-foundation" ||
		metadata["location"] != "office" || metadata["network_path"] != "path" {
		t.Fatalf("bundle.json metadata = %v", metadata)
	}
	readme := string(entries["README.txt"].data)
	for _, marker := range []string{"Sensitive: contains this device's proxy", "P6Setup.exe", "Server TLS private key is deliberately absent."} {
		if !strings.Contains(readme, marker) {
			t.Fatalf("README.txt is missing %q", marker)
		}
	}
	// Deterministic: a repeat export must not rotate the secret or add a timestamp.
	if second := assembleFixture(t, fixture); !bytes.Equal(bundle, second) {
		t.Fatal("repeat bundle differs")
	}
}

func TestAssembleBundleWithoutDisplayUsesBundleV1(t *testing.T) {
	fixture := newBundleFixture(t)
	delete(fixture.parts, "display")
	bundle := assembleFixture(t, fixture)
	entries := inspectZip(t, bundle)
	var metadata map[string]any
	if err := json.Unmarshal(entries["bundle.json"].data, &metadata); err != nil {
		t.Fatalf("bundle.json: %v", err)
	}
	if metadata["v"] != float64(1) || metadata["kind"] != "source-foundation" {
		t.Fatalf("Bundle v1 metadata = %v", metadata)
	}
	if _, present := metadata["location"]; present {
		t.Fatal("v1 metadata grew a location")
	}
}

func TestAssembleBundleRejectsInvalidNames(t *testing.T) {
	fixture := newBundleFixture(t)
	for _, name := range []string{"", "../escape", "name\r\nInjected: true", strings.Repeat("a", 33), "a/b", "a b"} {
		t.Run(name, func(t *testing.T) {
			if _, err := AssembleBundle(name, fixtureDevice, fixture.parts, fixture.generic); !Is(err, CodeBundle) {
				t.Fatalf("invalid name %q accepted: %v", name, err)
			}
			if _, err := AssembleBundle(fixtureName, name, fixture.parts, fixture.generic); !Is(err, CodeBundle) {
				t.Fatalf("invalid device %q accepted: %v", name, err)
			}
		})
	}
}

func TestAssembleBundleRejectsClosedPartsShape(t *testing.T) {
	fixture := newBundleFixture(t)
	mutations := map[string]func(parts map[string]any){
		"wrong format":     func(parts map[string]any) { parts["format"] = "unknown" },
		"extra key":        func(parts map[string]any) { parts["extra"] = "unexpected" },
		"missing artifact": func(parts map[string]any) { delete(parts, "artifact") },
		"nil display":      func(parts map[string]any) { parts["display"] = nil },
		"display extra":    func(parts map[string]any) { parts["display"].(map[string]any)["extra"] = "x" },
		"display wrong client": func(parts map[string]any) {
			parts["display"].(map[string]any)["client"] = "other-pc"
		},
		"display wrong device": func(parts map[string]any) {
			parts["display"].(map[string]any)["device"] = "other-device"
		},
		"display non printable": func(parts map[string]any) {
			parts["display"].(map[string]any)["location"] = "office\tlab"
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			parts := cloneAny(fixture.parts).(map[string]any)
			mutate(parts)
			if _, err := AssembleBundle(fixtureName, fixtureDevice, parts, fixture.generic); !Is(err, CodeBundle) {
				t.Fatalf("mutated parts accepted: %v", err)
			}
		})
	}
}

func TestAssembleBundleRejectsGenericMismatch(t *testing.T) {
	fixture := newBundleFixture(t)
	tampered := append([]byte(nil), fixture.generic...)
	tampered = append(tampered, 'x')
	if _, err := AssembleBundle(fixtureName, fixtureDevice, fixture.parts, tampered); !Is(err, CodeBundle) {
		t.Fatalf("tampered generic bytes accepted: %v", err)
	}
	short := fixture.generic[:len(fixture.generic)-1]
	if _, err := AssembleBundle(fixtureName, fixtureDevice, fixture.parts, short); !Is(err, CodeBundle) {
		t.Fatalf("short generic bytes accepted: %v", err)
	}
	changed := cloneAny(fixture.parts).(map[string]any)
	changed["artifact"] = cloneAny(fixture.parts["artifact"]).(map[string]any)
	changed["artifact"].(map[string]any)["size"] = len(fixture.generic) + 1
	if _, err := AssembleBundle(fixtureName, fixtureDevice, changed, fixture.generic); !Is(err, CodeBundle) {
		t.Fatalf("size-mismatched manifest accepted: %v", err)
	}
}

func TestAssembleBundleBounds(t *testing.T) {
	fixture := newBundleFixture(t)
	mutations := map[string]func(parts map[string]any){
		"oversized yaml":   func(parts map[string]any) { parts["yaml"] = strings.Repeat("x", int(MaxYAMLBytes)+1) },
		"empty yaml":       func(parts map[string]any) { parts["yaml"] = "" },
		"short secret":     func(parts map[string]any) { parts["secret"] = strings.Repeat("b", 63) },
		"uppercase secret": func(parts map[string]any) { parts["secret"] = strings.Repeat("B", 64) },
		"private key":      func(parts map[string]any) { parts["certificate"] = "PRIVATE KEY" },
		"non ascii cert":   func(parts map[string]any) { parts["certificate"] = fixture.certificate + "é" },
		"oversized cert":   func(parts map[string]any) { parts["certificate"] = strings.Repeat("A", int(maxCertificateBytes)+1) },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			parts := cloneAny(fixture.parts).(map[string]any)
			mutate(parts)
			if _, err := AssembleBundle(fixtureName, fixtureDevice, parts, fixture.generic); !Is(err, CodeBundle) {
				t.Fatalf("out-of-bounds part accepted: %v", err)
			}
		})
	}
}

func TestAssembleBundleProfileValidation(t *testing.T) {
	fixture := newBundleFixture(t)
	profileMutations := map[string]func(profile, agent map[string]any){
		"v 2":              func(profile, _ map[string]any) { profile["v"] = 2 },
		"bool v":           func(profile, _ map[string]any) { profile["v"] = true },
		"uppercase server": func(profile, _ map[string]any) { profile["server_id"] = strings.Repeat("A", 32) },
		"short server":     func(profile, _ map[string]any) { profile["server_id"] = "abc" },
		"uppercase probe":  func(profile, _ map[string]any) { profile["probe_id"] = "P6-DEVICE" },
		"bad fingerprint":  func(profile, _ map[string]any) { profile["certificate_sha256"] = strings.Repeat("0", 64) },
		"http scheme": func(profile, _ map[string]any) {
			profile["ingest_url"] = "http://192.0.2.10:38443/api/v1/remote-probes/ingest"
		},
		"wrong path": func(profile, _ map[string]any) { profile["ingest_url"] = "https://192.0.2.10:38443/api/v1/ingest" },
		"query": func(profile, _ map[string]any) {
			profile["ingest_url"] = "https://192.0.2.10:38443/api/v1/remote-probes/ingest?x=1"
		},
		"fragment": func(profile, _ map[string]any) {
			profile["ingest_url"] = "https://192.0.2.10:38443/api/v1/remote-probes/ingest#x"
		},
		"userinfo": func(profile, _ map[string]any) {
			profile["ingest_url"] = "https://user@192.0.2.10:38443/api/v1/remote-probes/ingest"
		},
		"loopback": func(profile, _ map[string]any) {
			profile["ingest_url"] = "https://127.0.0.1:38443/api/v1/remote-probes/ingest"
		},
		"unspecified": func(profile, _ map[string]any) {
			profile["ingest_url"] = "https://0.0.0.0:38443/api/v1/remote-probes/ingest"
		},
		"multicast": func(profile, _ map[string]any) {
			profile["ingest_url"] = "https://224.0.0.1:38443/api/v1/remote-probes/ingest"
		},
		"dns hostname": func(profile, _ map[string]any) {
			profile["ingest_url"] = "https://probe.example.com:38443/api/v1/remote-probes/ingest"
		},
		"low port": func(profile, _ map[string]any) {
			profile["ingest_url"] = "https://192.0.2.10:80/api/v1/remote-probes/ingest"
		},
		"missing port": func(profile, _ map[string]any) {
			profile["ingest_url"] = "https://192.0.2.10/api/v1/remote-probes/ingest"
		},
		"agent extra key":         func(_, agent map[string]any) { agent["extra"] = 1 },
		"agent missing key":       func(_, agent map[string]any) { delete(agent, "cadence") },
		"agent remote controller": func(_, agent map[string]any) { agent["mihomo_url"] = "http://192.0.2.11:9090" },
		"agent vps host":          func(_, agent map[string]any) { agent["vps_host"] = "192.0.2.11" },
		"agent reality node":      func(_, agent map[string]any) { agent["reality_node"] = "HK-Reality" },
		"agent cadence":           func(_, agent map[string]any) { agent["cadence"] = 1 },
		"agent deadline":          func(_, agent map[string]any) { agent["cycle_deadline"] = 60 },
		"agent port zero":         func(_, agent map[string]any) { agent["vps_port"] = 0 },
		"agent port high":         func(_, agent map[string]any) { agent["vps_port"] = 70000 },
	}
	for name, mutate := range profileMutations {
		t.Run(name, func(t *testing.T) {
			parts := cloneAny(fixture.parts).(map[string]any)
			profile := cloneAny(parts["profile"]).(map[string]any)
			agent := profile["agent"].(map[string]any)
			mutate(profile, agent)
			parts["profile"] = profile
			if _, err := AssembleBundle(fixtureName, fixtureDevice, parts, fixture.generic); !Is(err, CodeBundle) {
				t.Fatalf("mutated profile accepted: %v", err)
			}
		})
	}
}

func TestAssembleBundleCertificateChecks(t *testing.T) {
	fixture := newBundleFixture(t)
	certificate := fixture.certificate
	mutations := map[string]string{
		"two markers":   certificate + certificate,
		"wrong pin":     fixture.certificate,
		"invalid pem":   "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
		"trailing junk": certificate + "junk",
	}
	for name, cert := range mutations {
		t.Run(name, func(t *testing.T) {
			parts := cloneAny(fixture.parts).(map[string]any)
			parts["certificate"] = cert
			if name == "wrong pin" {
				profile := cloneAny(parts["profile"]).(map[string]any)
				profile["certificate_sha256"] = strings.Repeat("0", 64)
				parts["profile"] = profile
			}
			if _, err := AssembleBundle(fixtureName, fixtureDevice, parts, fixture.generic); !Is(err, CodeBundle) {
				t.Fatalf("mutated certificate accepted: %v", err)
			}
		})
	}
}

func TestAssembleBundleErrorNeverEchoesSecret(t *testing.T) {
	fixture := newBundleFixture(t)
	parts := cloneAny(fixture.parts).(map[string]any)
	parts["secret"] = strings.Repeat("B", 64)
	_, err := AssembleBundle(fixtureName, fixtureDevice, parts, fixture.generic)
	if err == nil {
		t.Fatal("accepted a bad secret")
	}
	if err.Error() != "E_P6_BUNDLE" {
		t.Fatalf("error text = %q, want the bare code", err.Error())
	}
	if strings.Contains(err.Error(), fixture.parts["secret"].(string)) {
		t.Fatal("error echoed the secret")
	}
}

func TestYAMLFromParts(t *testing.T) {
	fixture := newBundleFixture(t)
	yamlBytes, err := YAMLFromParts(fixture.parts)
	if err != nil || string(yamlBytes) != fixture.parts["yaml"] {
		t.Fatalf("YAMLFromParts = %q, %v", yamlBytes, err)
	}
	for name, mutation := range map[string]func(parts map[string]any){
		"wrong format": func(parts map[string]any) { parts["format"] = "other/1" },
		"empty yaml":   func(parts map[string]any) { parts["yaml"] = "" },
		"yaml type":    func(parts map[string]any) { parts["yaml"] = 1 },
		"oversized":    func(parts map[string]any) { parts["yaml"] = strings.Repeat("y", int(MaxYAMLBytes)+1) },
	} {
		t.Run(name, func(t *testing.T) {
			parts := cloneAny(fixture.parts).(map[string]any)
			mutation(parts)
			if _, err := YAMLFromParts(parts); err == nil {
				t.Fatal("mutated parts accepted")
			}
		})
	}
}

func TestClientBundleYAMLName(t *testing.T) {
	name, err := ClientBundleYAMLName("event-pc")
	if err != nil || name != "event-pc-mihomo.yaml" {
		t.Fatalf("ClientBundleYAMLName = %q, %v", name, err)
	}
	for _, bad := range []string{"", "../x", "x/y", "a b"} {
		if _, err := ClientBundleYAMLName(bad); !Is(err, CodeBundle) {
			t.Fatalf("bad client name %q accepted", bad)
		}
	}
	if ValidYAMLName("client-mihomoXyaml") {
		t.Fatal("wrong separator accepted as canonical YAML name")
	}
}
