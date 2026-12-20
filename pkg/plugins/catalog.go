package plugins

import (
	"embed"
	"fmt"
	"io/fs"
	"sort"
	"strings"

	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
)

//go:embed embedded/*/plugin.yaml
var embeddedManifestsFS embed.FS

func LoadEmbeddedEntries() ([]*CatalogEntry, error) {
	paths, err := fs.Glob(embeddedManifestsFS, "embedded/*/plugin.yaml")
	if err != nil {
		return nil, fmt.Errorf("glob embedded plugin manifests: %w", err)
	}
	sort.Strings(paths)
	out := make([]*CatalogEntry, 0, len(paths))
	for _, p := range paths {
		raw, readErr := embeddedManifestsFS.ReadFile(p)
		if readErr != nil {
			return nil, fmt.Errorf("read embedded %s: %w", p, readErr)
		}
		entry, parseErr := ParseCatalogEntryYAML(raw)
		if parseErr != nil {
			return nil, fmt.Errorf("parse embedded %s: %w", p, parseErr)
		}
		out = append(out, entry)
	}
	return out, nil
}

func LoadEmbeddedCatalog(store *cache.Store) ([]*CatalogEntry, error) {
	entries, err := LoadEmbeddedEntries()
	if err != nil {
		return nil, err
	}
	registerCatalogEntries(entries, store)
	return entries, nil
}

func LoadCatalog(store *cache.Store, overlayDir string) ([]*CatalogEntry, error) {
	byID := make(map[string]*CatalogEntry)
	embedded, err := LoadEmbeddedEntries()
	if err != nil {
		return nil, err
	}
	for _, entry := range embedded {
		byID[entry.Manifest.Id] = entry
	}
	if trimmed := strings.TrimSpace(overlayDir); trimmed != "" {
		overlays, scanErr := ScanCatalogDir(trimmed)
		if scanErr != nil {
			return nil, scanErr
		}
		for _, entry := range overlays {
			byID[entry.Manifest.Id] = entry
		}
	}
	ids := make([]string, 0, len(byID))
	for id := range byID {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]*CatalogEntry, 0, len(ids))
	for _, id := range ids {
		out = append(out, byID[id])
	}
	registerCatalogEntries(out, store)
	return out, nil
}
