package monitorservice

// Static assets for the dashboard shell.
//
// The shell is the EXISTING monitor-v2 files, served byte-for-byte: the migration does
// not rewrite the frontend, so the service reads the files the release already ships
// rather than embedding a copy that would drift. They are loaded once at startup and
// held in memory, which is also the traversal defence: a request name is a MAP KEY from
// the closed route inventory, never a path derived from the request.

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/monitorcore/monitorweb"
)

// staticAssetNames is the closed set of files the shell needs.
//
// It is derived from the two route maps in monitorweb, so a newly reviewed asset cannot
// be added to a route without also being required at startup.
func staticAssetNames() []string {
	names := map[string]struct{}{}
	for _, name := range monitorweb.StaticRoutes {
		names[name] = struct{}{}
	}
	for _, name := range monitorweb.RecoveryStaticRoutes {
		names[name] = struct{}{}
	}
	ordered := make([]string, 0, len(names))
	for name := range names {
		ordered = append(ordered, name)
	}
	return ordered
}

// StaticFromDir loads every asset the shell needs from a directory.
//
// A missing file is a refused start rather than a 404 at request time: a service that
// starts with no dashboard and reports healthy is exactly the silent degradation the
// packaging gates exist to prevent.
func StaticFromDir(dir string) (StaticSource, error) {
	if dir == "" {
		return nil, fmt.Errorf("monitorservice: static directory is empty")
	}
	files := map[string][]byte{}
	for _, name := range staticAssetNames() {
		body, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, fmt.Errorf("monitorservice: static asset %q: %w", name, err)
		}
		files[name] = body
	}
	return mapStaticSource{files: files}, nil
}

// mapStaticSource is an in-memory StaticSource.
type mapStaticSource struct{ files map[string][]byte }

func (m mapStaticSource) Open(name string) ([]byte, error) {
	body, ok := m.files[name]
	if !ok {
		return nil, os.ErrNotExist
	}
	return body, nil
}
