package p6

import (
	"bytes"
	"os"
	"strconv"
	"strings"
	"testing"
)

func artifactReadFixture(t *testing.T) (*memFS, Manifest, []byte) {
	t.Helper()
	fs := newMemFS()
	manifest, generic := artifactFixture(t)
	installArtifact(fs, "/artifact", manifest, generic)
	return fs, manifest, generic
}

func TestReadArtifactSuccess(t *testing.T) {
	fs, manifest, generic := artifactReadFixture(t)
	withFileSystem(t, fs)
	gotManifest, gotRaw, err := ReadArtifact("/artifact")
	if err != nil {
		t.Fatalf("ReadArtifact: %v", err)
	}
	if gotManifest != manifest {
		t.Fatalf("manifest = %+v, want %+v", gotManifest, manifest)
	}
	if !bytes.Equal(gotRaw, generic) {
		t.Fatal("artifact bytes changed")
	}
}

func TestArtifactManifestValidation(t *testing.T) {
	manifest, _ := artifactFixture(t)
	if parsed, err := ParseManifest(mustCanonical(t, manifestMap(manifest))); err != nil || parsed != manifest {
		t.Fatalf("valid manifest refused: %v", err)
	}
	mutations := map[string]func(map[string]any){
		"extra key":       func(m map[string]any) { m["extra"] = 1 },
		"missing version": func(m map[string]any) { delete(m, "version") },
		"bool version":    func(m map[string]any) { m["v"] = true },
		"version mismatch": func(m map[string]any) {
			m["version"] = "p6-agent-source-1-" + strings.Repeat("0", 16)
		},
		"uppercase digest": func(m map[string]any) { m["sha256"] = strings.Repeat("A", 64) },
		"zero size":        func(m map[string]any) { m["size"] = 0 },
		"negative size":    func(m map[string]any) { m["size"] = -1 },
		"oversized":        func(m map[string]any) { m["size"] = MaxArtifactBytes + 1 },
		"bool size":        func(m map[string]any) { m["size"] = true },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			changed := cloneAny(manifestMap(manifest)).(map[string]any)
			mutate(changed)
			if _, err := ParseManifest(mustCanonical(t, changed)); !Is(err, CodeArtifact) {
				t.Fatalf("mutated manifest accepted: %v", err)
			}
		})
	}
	// Python distinguishes an integer literal from a float literal; the Go JSON
	// layer would collapse 1.0 to 1 through a map, so these documents are spelled
	// as raw bytes.
	for name, raw := range map[string]string{
		"float v":    `{"v":1.0,"version":"p6-agent-source-1-` + manifest.SHA256[:16] + `","sha256":"` + manifest.SHA256 + `","size":` + strconv.FormatInt(manifest.Size, 10) + `}`,
		"float size": `{"v":1,"version":"p6-agent-source-1-` + manifest.SHA256[:16] + `","sha256":"` + manifest.SHA256 + `","size":1.0}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseManifest([]byte(raw)); !Is(err, CodeArtifact) {
				t.Fatalf("float-typed manifest field accepted: %s", raw)
			}
		})
	}
	if _, err := ParseManifest([]byte(`{"v":1,"v":1}`)); !Is(err, CodeArtifact) {
		t.Fatalf("duplicate manifest keys accepted: %v", err)
	}
}

func TestReadArtifactRejectsUnsafeAuthorityDirectories(t *testing.T) {
	cases := map[string]func(fs *memFS){
		"root mode 0777":          func(fs *memFS) { fs.node(t, "/artifact").meta.Mode = os.ModeDir | 0o777 },
		"root mode 0700":          func(fs *memFS) { fs.node(t, "/artifact").meta.Mode = os.ModeDir | 0o700 },
		"root mode 0750":          func(fs *memFS) { fs.node(t, "/artifact").meta.Mode = os.ModeDir | 0o750 },
		"root wrong gid":          func(fs *memFS) { fs.node(t, "/artifact").meta.GID = 1 },
		"root wrong uid":          func(fs *memFS) { fs.node(t, "/artifact").meta.UID = 1000 },
		"ancestor world-writable": func(fs *memFS) { fs.node(t, "/").meta.Mode = os.ModeDir | 0o777 },
		"ancestor not executable": func(fs *memFS) { fs.node(t, "/").meta.Mode = os.ModeDir | 0o700 },
		"ancestor uid":            func(fs *memFS) { fs.node(t, "/").meta.UID = 1000 },
		"ancestor symlink": func(fs *memFS) {
			fs.symlink("/artifact/p6-agent.pyz")
			fs.node(t, "/artifact/p6-agent.pyz").meta.Mode = os.ModeSymlink | 0o777
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			fs, _, _ := artifactReadFixture(t)
			mutate(fs)
			withFileSystem(t, fs)
			if _, _, err := ReadArtifact("/artifact"); !Is(err, CodeArtifact) {
				t.Fatalf("unsafe artifact layout accepted: %v", err)
			}
		})
	}
}

func TestReadArtifactRejectsUnsafeFileDAC(t *testing.T) {
	cases := map[string]func(t *testing.T, fs *memFS){
		"wrong uid": func(t *testing.T, fs *memFS) {
			fs.node(t, "/artifact/p6-agent.pyz").meta.UID = 1
		},
		"wrong gid": func(t *testing.T, fs *memFS) {
			fs.node(t, "/artifact/p6-agent.pyz").meta.GID = 1
		},
		"world writable mode": func(t *testing.T, fs *memFS) {
			fs.node(t, "/artifact/p6-agent.pyz").meta.Mode = 0o666
		},
		"non 0644 mode": func(t *testing.T, fs *memFS) {
			fs.node(t, "/artifact/p6-agent.pyz").meta.Mode = 0o600
		},
		"hardlink": func(t *testing.T, fs *memFS) {
			fs.node(t, "/artifact/p6-agent.pyz").meta.Nlink = 2
		},
		"symlink": func(t *testing.T, fs *memFS) {
			fs.symlink("/artifact/link.pyz")
			fs.nodes["/artifact/p6-agent.pyz"] = fs.nodes["/artifact/link.pyz"]
		},
		"manifest wrong mode": func(t *testing.T, fs *memFS) {
			fs.node(t, "/artifact/artifact.json").meta.Mode = 0o640
		},
		"manifest hardlink": func(t *testing.T, fs *memFS) {
			fs.node(t, "/artifact/artifact.json").meta.Nlink = 3
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			fs, _, _ := artifactReadFixture(t)
			mutate(t, fs)
			withFileSystem(t, fs)
			if _, _, err := ReadArtifact("/artifact"); !Is(err, CodeArtifact) {
				t.Fatalf("unsafe artifact file accepted: %v", err)
			}
		})
	}
}

func TestReadArtifactRejectsTOCTOU(t *testing.T) {
	fs, _, generic := artifactReadFixture(t)
	node := fs.node(t, "/artifact/p6-agent.pyz")
	changed := node.meta
	changed.Size = int64(len(generic)) + 1
	// before/open/after are equal but the post-read fstat reports a different
	// size: the bounded read and the size proof disagree.
	node.openStats = []fileMeta{node.meta, changed}
	withFileSystem(t, fs)
	if _, _, err := ReadArtifact("/artifact"); !Is(err, CodeArtifact) {
		t.Fatalf("size change during read accepted: %v", err)
	}

	fs, _, _ = artifactReadFixture(t)
	node = fs.node(t, "/artifact/p6-agent.pyz")
	replaced := node.meta
	replaced.Ino++
	node.openStats = []fileMeta{replaced}
	withFileSystem(t, fs)
	if _, _, err := ReadArtifact("/artifact"); !Is(err, CodeArtifact) {
		t.Fatalf("inode change at open accepted: %v", err)
	}
}

func TestReadArtifactRejectsTamperedContent(t *testing.T) {
	fs, manifest, generic := artifactReadFixture(t)
	tampered := append([]byte(nil), generic...)
	tampered[0] ^= 0xff
	fs.file("/artifact/p6-agent.pyz", tampered)
	withFileSystem(t, fs)
	_ = manifest
	if _, _, err := ReadArtifact("/artifact"); !Is(err, CodeArtifact) {
		t.Fatalf("tampered artifact accepted: %v", err)
	}
}

func TestReadArtifactRejectsOversizedDocumentsAndMissingFiles(t *testing.T) {
	fs, _, _ := artifactReadFixture(t)
	withFileSystem(t, fs)
	fs.file("/artifact/p6-agent.pyz", bytes.Repeat([]byte("x"), int(MaxArtifactBytes)+1))
	if _, _, err := ReadArtifact("/artifact"); !Is(err, CodeArtifact) {
		t.Fatalf("oversized artifact accepted: %v", err)
	}

	fs, _, _ = artifactReadFixture(t)
	fs.file("/artifact/artifact.json", bytes.Repeat([]byte(" "), 2049))
	withFileSystem(t, fs)
	if _, _, err := ReadArtifact("/artifact"); !Is(err, CodeArtifact) {
		t.Fatalf("oversized manifest accepted: %v", err)
	}

	fs, _, _ = artifactReadFixture(t)
	delete(fs.nodes, "/artifact/p6-agent.pyz")
	withFileSystem(t, fs)
	if _, _, err := ReadArtifact("/artifact"); !Is(err, CodeArtifact) {
		t.Fatalf("missing artifact accepted: %v", err)
	}
}

func TestReadArtifactRefusesOnPlatformWithoutPosixAuthority(t *testing.T) {
	fs, _, _ := artifactReadFixture(t)
	fs.posix = false
	withFileSystem(t, fs)
	_, _, err := ReadArtifact("/artifact")
	if !Is(err, CodeArtifact) {
		t.Fatalf("non-POSIX backend did not refuse closed: %v", err)
	}
}

func TestArtifactStoreWiring(t *testing.T) {
	fs, manifest, generic := artifactReadFixture(t)
	withFileSystem(t, fs)
	store := NewArtifactStore("/artifact")
	gotManifest, gotRaw, err := store.ReadArtifact()
	if err != nil || gotManifest != manifest || !bytes.Equal(gotRaw, generic) {
		t.Fatalf("store read = %+v/%v, err %v", gotManifest, len(gotRaw), err)
	}
}

func TestReadArtifactDirectoryOverrideIsConstructorWiringNotRequest(t *testing.T) {
	// A traversal-looking directory argument is normalised like os.path.abspath;
	// it can never escape the authority walk, and an unowned target is refused.
	fs, manifest, _ := artifactReadFixture(t)
	withFileSystem(t, fs)
	got, _, err := ReadArtifact("/artifact/../artifact")
	if err != nil || got != manifest {
		t.Fatalf("lexically normalised override refused: %v", err)
	}
	fs.ensureDir("/elsewhere")
	if _, _, err := ReadArtifact("/artifact/../elsewhere"); !Is(err, CodeArtifact) {
		t.Fatalf("traversal into a non-artifact directory accepted: %v", err)
	}
}
