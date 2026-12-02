package ocx

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Store keeps evidence under Root/<component>/<version>/<resource>/<tool>.<file>, each with a
// <file>.meta.json sidecar. A built component stays untouched: nothing is attached to it.
type Store struct {
	Root string
	Now  func() time.Time // default time.Now
}

// Meta is the sidecar: what the evidence is about and when it stops being valid.
type Meta struct {
	Component string            `json:"component"`
	Version   string            `json:"version"`
	Resource  map[string]string `json:"resource"`
	Digest    string            `json:"digest,omitempty"`
	Tool      string            `json:"tool"`
	Image     string            `json:"image"`
	Key       string            `json:"key"` // hash of everything that determines the result: tool, image, args, inputs
	Kind      string            `json:"kind"`
	Profile   string            `json:"profile,omitempty"` // what a BOM lists: sbom, cbom
	Format    string            `json:"format"`
	File      string            `json:"file"` // the stored file name
	Created   time.Time         `json:"created"`
	Expires   *time.Time        `json:"expires,omitempty"` // nil: never
	Derived   bool              `json:"derived,omitempty"` // computed from other evidence, never an input of a transformer
	Inputs    []string          `json:"inputs,omitempty"`  // for derived evidence: the keys of the evidence it was computed from
}

// isKind matches "bom" against any BOM and "bom:sbom" only against BOMs with that profile.
func (m Meta) isKind(kind string) bool {
	k, p, _ := strings.Cut(kind, ":")
	return m.Kind == k && (p == "" || m.Profile == p)
}

// Entry is a stored file with its sidecar.
type Entry struct {
	Meta
	Path string
}

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Expired reports whether m is no longer valid at t.
func (m Meta) Expired(t time.Time) bool { return m.Expires != nil && !t.Before(*m.Expires) }

func (s *Store) dir(r *Resource) string {
	return filepath.Join(s.Root, filepath.FromSlash(r.Component), r.Version, r.Dir())
}

// Put checks that src parses as m.Format and stores it with its sidecar. A bad file never replaces good evidence.
func (s *Store) Put(r *Resource, m Meta, src string) error {
	m.Kind, m.Profile, _ = strings.Cut(m.Kind, ":") // "bom:sbom" is kind bom, profile sbom
	data, err := os.ReadFile(src)
	if err != nil {
		return fmt.Errorf("no output %s: %w", filepath.Base(src), err)
	}
	if err := Check(data, m.Format); err != nil {
		return fmt.Errorf("%s: %w", filepath.Base(src), err)
	}
	dir := s.dir(r)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	m.Component, m.Version, m.Resource, m.Digest = r.Component, r.Version, r.Identity, r.Digest
	meta, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(dir, m.File), data); err != nil {
		return err
	}
	return writeAtomic(filepath.Join(dir, m.File+".meta.json"), meta)
}

func writeAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (s *Store) meta(path string) (Meta, bool) {
	data, err := os.ReadFile(path + ".meta.json")
	var m Meta
	if err != nil || json.Unmarshal(data, &m) != nil {
		return Meta{}, false
	}
	return m, true
}

// Fresh reports whether file holds a valid result for key: same inputs, not expired, and younger than maxAge (if set).
func (s *Store) Fresh(r *Resource, file, key string, maxAge time.Duration) bool {
	m, ok := s.meta(filepath.Join(s.dir(r), file))
	now := s.now()
	return ok && m.Key == key && !m.Expired(now) && (maxAge == 0 || now.Sub(m.Created) < maxAge)
}

// Find returns the newest valid evidence of kind for r, preferring formats in the given order.
func (s *Store) Find(r *Resource, kind string, formats []string) (Entry, bool) {
	return s.FindFrom(r, "", kind, formats)
}

// FindFrom is Find restricted to the files the named tool wrote ("" means any tool).
func (s *Store) FindFrom(r *Resource, tool, kind string, formats []string) (Entry, bool) {
	entries, _ := s.list(s.dir(r))
	var best Entry
	bestRank := len(formats)
	now := s.now()
	for _, e := range entries {
		rank := slices.Index(formats, e.Format)
		if !e.isKind(kind) || rank < 0 || e.Expired(now) || (tool != "" && e.Tool != tool) {
			continue
		}
		if rank < bestRank || (rank == bestRank && e.Created.After(best.Created)) {
			best, bestRank = e, rank
		}
	}
	return best, best.Path != ""
}

// FindAll returns, per tool, the newest valid non-derived evidence of kind in one of formats.
func (s *Store) FindAll(r *Resource, kind string, formats []string) []Entry {
	entries, _ := s.list(s.dir(r))
	newest := map[string]Entry{}
	now := s.now()
	for _, e := range entries {
		if !e.isKind(kind) || e.Derived || !slices.Contains(formats, e.Format) || e.Expired(now) {
			continue
		}
		if cur, ok := newest[e.Tool]; !ok || e.Created.After(cur.Created) {
			newest[e.Tool] = e
		}
	}
	return slices.SortedFunc(maps.Values(newest), func(a, b Entry) int { return strings.Compare(a.Tool, b.Tool) }) // stable: the order is part of a run's cache key
}

// List returns everything stored, sorted by path.
func (s *Store) List() ([]Entry, error) { return s.list(s.Root) }

func (s *Store) list(root string) ([]Entry, error) {
	var out []Entry
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(p, ".meta.json") {
			return nil
		}
		file := strings.TrimSuffix(p, ".meta.json")
		if m, ok := s.meta(file); ok {
			out = append(out, Entry{Meta: m, Path: file})
		}
		return nil
	})
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return out, err
}

// Check fails unless data is a JSON document carrying format's marker.
// shortcut: marker fields only, no schema validation; add it if tools produce near-misses.
func Check(data []byte, format string) error {
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("not %s: %w", format, err)
	}
	str := func(k string) string { s, _ := doc[k].(string); return s }
	var ok bool
	switch format {
	case CycloneDX:
		ok = doc["bomFormat"] == "CycloneDX"
	case SPDX:
		ok = strings.HasPrefix(str("spdxVersion"), "SPDX-")
	case SARIF:
		_, runs := doc["runs"].([]any)
		ok = doc["version"] == "2.1.0" && runs
	case OpenVEX:
		ok = strings.HasPrefix(str("@context"), "https://openvex.dev/ns")
	default:
		return fmt.Errorf("unknown format %q", format)
	}
	if !ok {
		return fmt.Errorf("not %s", format)
	}
	return nil
}

// ReadMeta reads the sidecar of a stored file, for transformers that need to know which tool wrote it.
func ReadMeta(path string) (Meta, bool) { return (&Store{}).meta(path) }
