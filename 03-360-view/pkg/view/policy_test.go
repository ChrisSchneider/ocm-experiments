package view

import (
	"testing"
	"time"
)

func testView(t *testing.T) *View {
	t.Helper()
	c, err := LoadControls("../../controls")
	if err != nil {
		t.Fatal(err)
	}
	p, err := LoadPolicies("../../policies", c)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	return &View{Policies: p, Now: func() time.Time { return now },
		Support: []Support{{Component: "github.com/gardener/x", Minor: "v1", End: "2026-06-01T00:00:00Z"}}}
}

func state(rs []Result, id string) Result {
	for _, r := range rs {
		if r.ID == id {
			return r
		}
	}
	return Result{}
}

func TestPolicies(t *testing.T) {
	v := testView(t)
	bom := map[string]any{"bom": map[string]any{"count": int64(1)}}
	finding := func(sev, firstSeen string) map[string]any {
		return map[string]any{"kind": "vulnerability", "key": "CVE-1", "package": "p", "severity": sev, "resource": "r", "first_seen": firstSeen}
	}
	pkg := func(l string) map[string]any { return map[string]any{"purl": "pkg:x", "license": l} }
	for _, c := range []struct {
		name, policy, want string
		n                  Node
		d                  *descr
	}{
		{"no scan is not checked, never ok", "vulnerability-deadlines", NotChecked, Node{Component: "c", Version: "v1", Evidence: bom}, nil},
		{"overdue high (30d) fails", "vulnerability-deadlines", Failing, Node{Component: "c", Version: "v1", Evidence: map[string]any{"findings": true},
			Findings: []map[string]any{finding("high", "2026-10-01T00:00:00Z")}}, nil},
		{"inside its deadline is ok", "vulnerability-deadlines", OK, Node{Component: "c", Version: "v1", Evidence: map[string]any{"findings": true},
			Findings: []map[string]any{finding("high", "2026-11-20T00:00:00Z")}}, nil},
		{"unknown severity uses the medium deadline", "vulnerability-deadlines", Failing, Node{Component: "c", Version: "v1", Evidence: map[string]any{"findings": true},
			Findings: []map[string]any{finding("unknown", "2026-08-01T00:00:00Z")}}, nil},
		{"disallowed license fails", "allowed-licenses", Failing, Node{Component: "c", Version: "v1", Evidence: bom, Packages: []map[string]any{pkg("GPL-3.0-only")}}, nil},
		{"only NOASSERTION is inconclusive", "allowed-licenses", NotChecked, Node{Component: "c", Version: "v1", Evidence: bom, Packages: []map[string]any{pkg("NOASSERTION"), pkg("MIT")}}, nil},
		{"allowed license is ok", "allowed-licenses", OK, Node{Component: "c", Version: "v1", Evidence: bom, Packages: []map[string]any{pkg("MIT")}}, nil},
		{"no descriptor: not checked", "sbom-per-image", NotChecked, Node{Component: "c", Version: "v1", Evidence: bom}, &descr{Err: "down"}},
		{"image without sbom fails", "sbom-per-image", Failing, Node{Component: "c", Version: "v1", Evidence: bom, ResKinds: map[string]map[string]any{}},
			&descr{Resources: []Resource{{"app", "ociImage", "app"}}}},
		{"sibling sbom resource counts for the image", "sbom-per-image", OK, Node{Component: "c", Version: "v1", Evidence: bom,
			ResKinds: map[string]map[string]any{"app-sbom-format=cyclonedx": {"bom": true}}}, &descr{Resources: []Resource{{"app", "ociImage", "app"}}}},
		{"other component: n/a", "supported-version", NA, Node{Component: "example.org/y", Version: "v1"}, nil},
		{"no window: not checked", "supported-version", NotChecked, Node{Component: "github.com/gardener/y", Version: "v1.2.3"}, nil},
		{"window ended: fails", "supported-version", Failing, Node{Component: "github.com/gardener/x", Version: "v1.2.3"}, nil},
	} {
		if got := state(v.evaluate(&c.n, c.d).Results, c.policy); got.State != c.want {
			t.Errorf("%s: %s = %s (%s %v), want %s", c.name, c.policy, got.State, got.Reason, got.Offenders, c.want)
		}
	}
}
