//go:build linux

package p6

import (
	"os"
	"path/filepath"
	"testing"
)

// The native Linux fixtures exercise the REAL filesystem metadata the production
// backend reads. They need a root-owned 0755 authority tree, which only uid 0 can
// create, so the success cases skip for an unprivileged test runner; the refusal
// cases that do not need root still run.

func chmod(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

func writeFile(t *testing.T, path string, raw []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, raw, mode); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	chmod(t, path, mode)
}

func newRootAuthorityDir(t *testing.T) string {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("requires root to create a 0:0 0755 authority tree")
	}
	base, err := os.MkdirTemp("/usr/local/share", "p6-native-fixture-")
	if err != nil {
		t.Skipf("no writable root-owned staging directory: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatalf("chmod base: %v", err)
	}
	return base
}

func TestNativeArtifactReadSuccessAndRefusals(t *testing.T) {
	manifest, generic := artifactFixture(t)
	base := newRootAuthorityDir(t)
	directory := filepath.Join(base, "artifact")
	if err := os.Mkdir(directory, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	chmod(t, directory, 0o755)
	writeFile(t, filepath.Join(directory, "artifact.json"), mustCanonicalRaw(manifestMap(manifest)), 0o644)
	agentPath := filepath.Join(directory, "p6-agent.pyz")
	writeFile(t, agentPath, generic, 0o644)

	gotManifest, gotRaw, err := ReadArtifact(directory)
	if err != nil || gotManifest != manifest || len(gotRaw) != len(generic) {
		t.Fatalf("native artifact read = %+v/%d, err %v", gotManifest, len(gotRaw), err)
	}

	// Wrong mode.
	chmod(t, agentPath, 0o666)
	if _, _, err := ReadArtifact(directory); !Is(err, CodeArtifact) {
		t.Fatalf("writable artifact accepted: %v", err)
	}
	chmod(t, agentPath, 0o644)

	// Hardlink.
	linkPath := filepath.Join(base, "hardlink.pyz")
	if err := os.Link(agentPath, linkPath); err != nil {
		t.Fatalf("hardlink: %v", err)
	}
	if _, _, err := ReadArtifact(directory); !Is(err, CodeArtifact) {
		t.Fatalf("hardlinked artifact accepted: %v", err)
	}
	if err := os.Remove(linkPath); err != nil {
		t.Fatalf("remove hardlink: %v", err)
	}

	// Symlink at the final component.
	if err := os.Rename(agentPath, agentPath+".real"); err != nil {
		t.Fatalf("rename: %v", err)
	}
	if err := os.Symlink(agentPath+".real", agentPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, _, err := ReadArtifact(directory); !Is(err, CodeArtifact) {
		t.Fatalf("symlinked artifact accepted: %v", err)
	}
	if err := os.Remove(agentPath); err != nil {
		t.Fatalf("remove symlink: %v", err)
	}
	if err := os.Rename(agentPath+".real", agentPath); err != nil {
		t.Fatalf("restore: %v", err)
	}

	// Wrong owner: root can chown the file away from 0.
	if err := os.Chown(agentPath, 1, 0); err != nil {
		t.Fatalf("chown: %v", err)
	}
	if _, _, err := ReadArtifact(directory); !Is(err, CodeArtifact) {
		t.Fatalf("foreign-owned artifact accepted: %v", err)
	}
	if err := os.Chown(agentPath, 0, 0); err != nil {
		t.Fatalf("restore chown: %v", err)
	}
}

func TestNativeWritableAncestorRefused(t *testing.T) {
	// /tmp is world-writable (sticky) on a normal Linux host; the oracle refuses
	// the entire layout without needing to observe the leaf file at all.
	info, err := os.Lstat("/tmp")
	if err != nil || !info.IsDir() || info.Mode().Perm()&0o022 == 0 {
		t.Skip("no world-writable /tmp on this host")
	}
	base, err := os.MkdirTemp("/tmp", "p6-native-negative-")
	if err != nil {
		t.Fatalf("mkdtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if _, _, err := ReadArtifact(base); !Is(err, CodeArtifact) {
		t.Fatalf("artifact under a writable ancestor accepted: %v", err)
	}
}
