package ocx

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStore_FindPrefersFormatThenNewest(t *testing.T) {
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	s := &Store{Root: t.TempDir(), Now: func() time.Time { return now }}
	r := &Resource{Component: "acme.org/app", Version: "1", Name: "image", Identity: map[string]string{"name": "image"}}
	put := func(file, format, doc string, created time.Time, exp *time.Time) {
		src := filepath.Join(t.TempDir(), "f")
		require.NoError(t, os.WriteFile(src, []byte(doc), 0o644))
		require.NoError(t, s.Put(r, Meta{Tool: "t", Kind: KindSBOM, Format: format, File: file, Created: created, Expires: exp}, src))
	}
	spdx := `{"spdxVersion":"SPDX-2.3"}`
	put("a.spdx.json", SPDX, spdx, now, nil)
	put("old.cdx.json", CycloneDX, bomDoc, now.Add(-time.Hour), nil)
	put("new.cdx.json", CycloneDX, bomDoc, now, nil)

	e, ok := s.Find(r, KindSBOM, []string{CycloneDX, SPDX})
	require.True(t, ok)
	assert.Equal(t, "new.cdx.json", filepath.Base(e.Path), "first format in the list wins, then the newest")
	e, _ = s.Find(r, KindSBOM, []string{SPDX, CycloneDX})
	assert.Equal(t, "a.spdx.json", filepath.Base(e.Path))
	_, ok = s.Find(r, KindFindings, []string{SARIF})
	assert.False(t, ok)

	past := now.Add(-time.Minute)
	put("gone.cdx.json", CycloneDX, bomDoc, now.Add(time.Hour), &past)
	e, _ = s.Find(r, KindSBOM, []string{CycloneDX})
	assert.Equal(t, "new.cdx.json", filepath.Base(e.Path), "expired evidence is never found")

	all, err := s.List()
	require.NoError(t, err)
	assert.Len(t, all, 4)
}

func TestStore_PutRejectsWrongFormat(t *testing.T) {
	s := &Store{Root: t.TempDir()}
	r := &Resource{Component: "c", Version: "1", Name: "image"}
	src := filepath.Join(t.TempDir(), "f")
	require.NoError(t, os.WriteFile(src, []byte(`{"hello":"world"}`), 0o644))
	assert.ErrorContains(t, s.Put(r, Meta{Kind: KindSBOM, Format: CycloneDX, File: "x"}, src), "not cyclonedx")
	assert.ErrorContains(t, s.Put(r, Meta{Kind: KindSBOM, Format: CycloneDX, File: "x"}, src+".missing"), "no output")
}

func TestResourceDir(t *testing.T) {
	r := &Resource{Name: "cli", Identity: map[string]string{"name": "cli", "os": "linux", "architecture": "arm64"}}
	assert.Equal(t, "cli-architecture=arm64-os=linux", r.Dir())
}

func TestStore_FindAllIsNewestPerToolAndSkipsDerived(t *testing.T) {
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	s := &Store{Root: t.TempDir(), Now: func() time.Time { return now }}
	r := &Resource{Component: "c", Version: "1", Name: "image", Identity: map[string]string{"name": "image"}}
	put := func(tool, file string, created time.Time, derived bool) {
		src := filepath.Join(t.TempDir(), "f")
		require.NoError(t, os.WriteFile(src, []byte(sarifDoc), 0o644))
		require.NoError(t, s.Put(r, Meta{Tool: tool, Kind: KindFindings, Format: SARIF, File: file, Created: created, Derived: derived}, src))
	}
	put("trivy", "trivy.old.sarif", now.Add(-time.Hour), false)
	put("trivy", "trivy.new.sarif", now, false)
	put("osv-scanner", "osv.sarif", now, false)
	put("merge-findings", "merge.sarif", now, true)

	var files []string
	for _, e := range s.FindAll(r, KindFindings, []string{SARIF}) {
		files = append(files, filepath.Base(e.Path))
	}
	assert.Equal(t, []string{"osv.sarif", "trivy.new.sarif"}, files, "sorted by tool: the order is part of a run's cache key")
}

func TestCheck_OpenVEX(t *testing.T) {
	assert.NoError(t, Check([]byte(`{"@context":"https://openvex.dev/ns/v0.2.0","statements":[]}`), OpenVEX))
	assert.ErrorContains(t, Check([]byte(`{"@context":"x"}`), OpenVEX), "not openvex")
}

func TestStore_FindFromNamesTheTool(t *testing.T) {
	s := &Store{Root: t.TempDir()}
	r := &Resource{Component: "c", Version: "1", Name: "image", Identity: map[string]string{"name": "image"}}
	put := func(tool string) {
		src := filepath.Join(t.TempDir(), "f")
		require.NoError(t, os.WriteFile(src, []byte(bomDoc), 0o644))
		require.NoError(t, s.Put(r, Meta{Tool: tool, Kind: KindSBOM, Format: CycloneDX, File: tool + ".sbom.json"}, src))
	}
	put("syft")
	put("gardener-sbom")
	e, ok := s.FindFrom(r, "gardener-sbom", KindSBOM, []string{CycloneDX})
	require.True(t, ok)
	assert.Equal(t, "gardener-sbom", e.Tool)
	_, ok = s.FindFrom(r, "trivy", KindSBOM, []string{CycloneDX})
	assert.False(t, ok, "evidence of another tool is never picked")
}

func TestStore_BOMKindMatchesByProfile(t *testing.T) {
	s := &Store{Root: t.TempDir()}
	r := &Resource{Component: "c", Version: "1", Name: "chart", Identity: map[string]string{"name": "chart"}}
	src := filepath.Join(t.TempDir(), "f")
	require.NoError(t, os.WriteFile(src, []byte(bomDoc), 0o644))
	require.NoError(t, s.Put(r, Meta{Tool: "cbomkit-theia", Kind: KindCBOM, Format: CycloneDX, File: "c.cdx.json"}, src))

	e, ok := s.Find(r, KindBOM, []string{CycloneDX})
	require.True(t, ok, "any BOM")
	assert.Equal(t, "bom", e.Kind)
	assert.Equal(t, "cbom", e.Profile)
	_, ok = s.Find(r, KindSBOM, []string{CycloneDX})
	assert.False(t, ok, "a crypto BOM is never handed to a tool that needs software packages")
}
