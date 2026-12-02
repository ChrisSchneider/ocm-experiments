package tools

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"ocm.software/ocm-proofpack/01-ocx-tools/pkg/ocx"
)

// evidence is a Finder with a fixed set of kinds present.
type evidence map[string]bool

func (e evidence) Find(_ *ocx.Resource, kind string, _ []string) (ocx.Entry, bool) {
	return ocx.Entry{Path: "/e/" + kind + ".json"}, e[kind]
}

func (e evidence) FindFrom(r *ocx.Resource, _, kind string, f []string) (ocx.Entry, bool) {
	return e.Find(r, kind, f)
}

func (e evidence) FindAll(r *ocx.Resource, kind string, f []string) []ocx.Entry {
	if en, ok := e.Find(r, kind, f); ok {
		return []ocx.Entry{en}
	}
	return nil
}

func res(typ string, have ...string) *ocx.Resource {
	ev := evidence{}
	for _, k := range have {
		ev[k] = true
	}
	r := &ocx.Resource{Name: typ, Type: typ, Identity: map[string]string{"name": typ}, Evidence: ev}
	if typ == "ociImage" {
		r.OCIRef = "ghcr.io/acme/app:1"
	}
	return r
}

func plan(t *testing.T, tool ocx.Tool, r *ocx.Resource, flags ...string) (ocx.Run, error) {
	t.Helper()
	fs := pflag.NewFlagSet(tool.Name(), pflag.ContinueOnError)
	tool.Flags(fs)
	require.NoError(t, fs.Parse(flags))
	return tool.Plan(r, ocx.Params{Flags: fs})
}

func TestTrivy(t *testing.T) {
	// an SBOM is used for vuln and license scans, and the placeholder is the last argument
	r := res("ociImage", ocx.KindSBOM)
	run, err := plan(t, Trivy{}, r, "--scanners", "vuln,license")
	require.NoError(t, err)
	assert.Equal(t, "sbom", run.Args[0])
	assert.Equal(t, "${in:0}", run.Args[len(run.Args)-1])
	assert.Contains(t, run.Args, "vuln,license")
	assert.True(t, run.Network)
	assert.NotZero(t, run.Outputs[0].ValidFor, "a CVE scan expires")

	// misconfigurations and secrets are not in an SBOM: back to the image
	run, err = plan(t, Trivy{}, res("ociImage", ocx.KindSBOM), "--scanners", "vuln,misconfig")
	require.NoError(t, err)
	assert.Equal(t, "image", run.Args[0])
	assert.Equal(t, "ghcr.io/acme/app:1", run.Args[len(run.Args)-1])

	// no SBOM: the image, and plain HTTP registries get --insecure
	r = res("ociImage")
	r.PlainHTTP = true
	run, err = plan(t, Trivy{}, r)
	require.NoError(t, err)
	assert.Equal(t, "image", run.Args[0])
	assert.Contains(t, run.Args, "--insecure")

	// charts, sources and directories: fs on the unpacked tree; an executable: rootfs on the blob
	for _, typ := range []string{"helmChart", "source", "directory"} {
		run, err = plan(t, Trivy{}, res(typ), "--scanners", "secret,misconfig")
		require.NoError(t, err, typ)
		assert.Equal(t, []string{"fs"}, run.Args[:1], typ)
		assert.Equal(t, "${tree}", run.Args[len(run.Args)-1], typ)
	}
	run, err = plan(t, Trivy{}, res("executable"))
	require.NoError(t, err)
	assert.Equal(t, []string{"rootfs"}, run.Args[:1])
	assert.Equal(t, "${blob}", run.Args[len(run.Args)-1])

	_, err = plan(t, Trivy{}, res("somethingElse"))
	assert.ErrorIs(t, err, ocx.ErrNotApplicable)
}

func TestSyftAndGrype(t *testing.T) {
	r := res("ociImage")
	r.PlainHTTP = true
	run, err := plan(t, Syft{}, r)
	require.NoError(t, err)
	assert.Contains(t, run.Args, "registry:ghcr.io/acme/app:1")
	assert.Equal(t, "true", run.Env["SYFT_REGISTRY_INSECURE_USE_HTTP"])
	assert.Zero(t, run.Outputs[0].ValidFor, "an SBOM never expires")
	_, err = plan(t, Syft{}, res("helmChart"))
	assert.ErrorIs(t, err, ocx.ErrNotApplicable)

	run, err = plan(t, Grype{}, res("ociImage", ocx.KindSBOM))
	require.NoError(t, err)
	assert.Equal(t, "sbom:${in:0}", run.Args[0], "a stored SBOM needs no image pull")
	run, err = plan(t, Grype{}, res("ociImage"))
	require.NoError(t, err)
	assert.Equal(t, "registry:ghcr.io/acme/app:1", run.Args[0])
	_, err = plan(t, Grype{}, res("blob"))
	assert.ErrorIs(t, err, ocx.ErrNotApplicable)
}

func TestOSVScanner(t *testing.T) {
	run, err := plan(t, OSVScanner{}, res("ociImage", ocx.KindSBOM))
	require.NoError(t, err)
	assert.Equal(t, []string{"-L", "${in:0}"}, run.Args[len(run.Args)-2:])
	assert.Equal(t, []int{0, 1}, run.OKExit, "exit 1 means found")

	run, err = plan(t, OSVScanner{}, res("source"))
	require.NoError(t, err)
	assert.Equal(t, []string{"-r", "${tree}"}, run.Args[len(run.Args)-2:])

	_, err = plan(t, OSVScanner{}, res("ociImage"))
	assert.ErrorIs(t, err, ocx.ErrNotApplicable, "without an SBOM there is nothing to scan")
}

func TestHelmChartTools(t *testing.T) {
	run, err := plan(t, KubeLinter{}, res("helmChart"))
	require.NoError(t, err)
	assert.Equal(t, []string{"lint", "${tree}"}, run.Args[:2])
	assert.Equal(t, []int{0, 1}, run.OKExit)
	assert.False(t, run.Network)

	run, err = plan(t, Kubescape{}, res("helmChart"))
	require.NoError(t, err)
	assert.Equal(t, "scan", run.Args[0])

	for _, tool := range []ocx.Tool{KubeLinter{}, Kubescape{}} {
		_, err = plan(t, tool, res("ociImage"))
		assert.ErrorIs(t, err, ocx.ErrNotApplicable, tool.Name()+" is for helm charts only")
	}
}

func TestSBOMTools(t *testing.T) {
	run, err := plan(t, CycloneDXGomod{}, res("source"), "--main", "./cmd/app")
	require.NoError(t, err)
	assert.Contains(t, run.Args, "./cmd/app")
	assert.Equal(t, "/tmp/go", run.Env["GOPATH"], "the image's GOPATH is on a read-only root")
	_, err = plan(t, CycloneDXGomod{}, res("ociImage"))
	assert.ErrorIs(t, err, ocx.ErrNotApplicable)

	// merge: the image's own SBOM plus the SBOMs of its sources
	image := res("ociImage", ocx.KindSBOM)
	_, err = plan(t, MergeCycloneDX{}, image)
	assert.ErrorIs(t, err, ocx.ErrNotApplicable, "one SBOM is nothing to merge")
	image.AddSource(res("source", ocx.KindSBOM))
	run, err = plan(t, MergeCycloneDX{}, image)
	require.NoError(t, err)
	// the first plan registered ${in:0}; the sources share the registry of the image they were built into
	assert.Equal(t, []string{"merge", "--input-files", "${in:1}", "${in:2}"}, run.Args[:4], "placeholders are shared with the sources")
	assert.True(t, run.Derived)
}

func TestGardenerSBOM(t *testing.T) {
	content := func() (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(`{"bomFormat":"CycloneDX"}`)), nil
	}
	sibling := func(name, format string, extra map[string]string) *ocx.Resource {
		id := map[string]string{"name": name, "version": "1.0.0", "sbom-format": format}
		for k, v := range extra {
			id[k] = v
		}
		return &ocx.Resource{Name: name, Type: "application/vnd.cyclonedx+json", Identity: id, Digest: "sha256:aa", Content: content}
	}
	image := res("ociImage")
	image.Name, image.Identity = "app", map[string]string{"name": "app", "version": "1.0.0", "os": "linux", "architecture": "amd64"}
	image.Siblings = []*ocx.Resource{
		sibling("app", "cyclonedx-1.6", map[string]string{"os": "linux", "architecture": "amd64"}),
		sibling("app", "cyclonedx-1.6", map[string]string{"os": "linux", "architecture": "arm64"}), // another platform
		sibling("other", "spdx-2.3", nil), // another image
	}
	run, err := plan(t, GardenerSBOM{}, image)
	require.NoError(t, err)
	require.Len(t, run.Outputs, 1, "only the SBOM of this image and platform")
	assert.Equal(t, ocx.CycloneDX, run.Outputs[0].Format)
	assert.Zero(t, run.Outputs[0].ValidFor)
	assert.Equal(t, []string{"sbom.cdx.json=sha256:aa"}, run.Args, "the SBOM's digest is part of the cache key")

	out := t.TempDir()
	require.NoError(t, run.Go(run.Args, out))
	data, err := os.ReadFile(filepath.Join(out, "sbom.cdx.json"))
	require.NoError(t, err)
	assert.JSONEq(t, `{"bomFormat":"CycloneDX"}`, string(data))

	image.Siblings = nil
	_, err = plan(t, GardenerSBOM{}, image)
	assert.ErrorIs(t, err, ocx.ErrNotApplicable)
	_, err = plan(t, GardenerSBOM{}, res("helmChart"))
	assert.ErrorIs(t, err, ocx.ErrNotApplicable)
}

func TestExtrasTools(t *testing.T) {
	run, err := plan(t, Govulncheck{}, res("executable"))
	require.NoError(t, err)
	assert.Equal(t, ExtrasImage, run.Image)
	assert.Equal(t, []string{"govulncheck", "-mode=binary", "-format", "openvex", "${blob}"}, run.Args)
	assert.Equal(t, "vex.json", run.Stdout)
	assert.Equal(t, ocx.KindVEX, run.Outputs[0].Kind)

	_, err = plan(t, Vexctl{}, res("ociImage", ocx.KindFindings, ocx.KindVEX))
	assert.ErrorContains(t, err, "--findings <tool> and --vex <tool>", "nothing is picked implicitly")
	_, err = plan(t, Vexctl{}, res("ociImage", ocx.KindFindings), "--findings", "trivy", "--vex", "govulncheck")
	assert.ErrorIs(t, err, ocx.ErrNotApplicable, "vexctl needs the named findings and the named VEX")
	run, err = plan(t, Vexctl{}, res("ociImage", ocx.KindFindings, ocx.KindVEX), "--findings", "trivy", "--vex", "govulncheck")
	require.NoError(t, err)
	assert.Equal(t, []string{"vexctl", "filter", "${in:0}", "${in:1}"}, run.Args)
	assert.True(t, run.Derived)

	run, err = plan(t, CbomkitTheia{}, res("directory"))
	require.NoError(t, err)
	assert.Equal(t, []string{"cbomkit-theia", "dir", "${tree}"}, run.Args)
	assert.Equal(t, ocx.KindCBOM, run.Outputs[0].Kind)
}

const trivySARIF = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Trivy","rules":[{"id":"CVE-2020-8203"},{"id":"CVE-2021-23337"}]}},"results":[
 {"ruleId":"CVE-2020-8203","level":"error","message":{"text":"Package: lodash\nInstalled Version: 4.17.15\nVulnerability CVE-2020-8203\nSeverity: HIGH"}},
 {"ruleId":"CVE-2021-23337","level":"error","message":{"text":"Package: lodash\nInstalled Version: 4.17.15\nVulnerability CVE-2021-23337"}}]}]}`

const osvSARIF = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"osv-scanner","rules":[
 {"id":"CVE-2020-8203","deprecatedIds":["CVE-2020-8203","GHSA-p6mc-m468-83gw"]},{"id":"GHSA-35jh-r3h4-6jhm"},{"id":"CVE-2099-0001"}]}},"results":[
 {"ruleId":"CVE-2020-8203","level":"warning","message":{"text":"Package 'lodash@4.17.15' is vulnerable to 'CVE-2020-8203' (also known as 'GHSA-p6mc-m468-83gw')."}},
 {"ruleId":"GHSA-35jh-r3h4-6jhm","level":"warning","message":{"text":"Package 'lodash@4.17.15' is vulnerable to 'GHSA-35jh-r3h4-6jhm' (also known as 'CVE-2021-23337')."}},
 {"ruleId":"CVE-2099-0001","level":"warning","message":{"text":"Package 'left-pad@1.3.0' is vulnerable to 'CVE-2099-0001'."}}]}]}`

func TestMergeFindings(t *testing.T) {
	store := &ocx.Store{Root: t.TempDir()}
	r := &ocx.Resource{Component: "acme.org/app", Version: "1", Name: "image", Type: "ociImage", Identity: map[string]string{"name": "image"}, Evidence: store}
	put := func(tool, doc string) {
		src := filepath.Join(t.TempDir(), "f")
		require.NoError(t, os.WriteFile(src, []byte(doc), 0o644))
		require.NoError(t, store.Put(r, ocx.Meta{Tool: tool, Kind: ocx.KindFindings, Format: ocx.SARIF, File: tool + ".findings.sarif"}, src))
	}
	_, err := plan(t, MergeFindings{}, r)
	assert.ErrorIs(t, err, ocx.ErrNotApplicable, "nothing to merge yet")
	put("trivy", trivySARIF)
	put("osv-scanner", osvSARIF)

	run, err := plan(t, MergeFindings{}, r)
	require.NoError(t, err)
	assert.True(t, run.Derived)
	require.NotNil(t, run.Go)

	var paths []string
	for _, e := range store.FindAll(r, ocx.KindFindings, []string{ocx.SARIF}) {
		paths = append(paths, e.Path)
	}
	out := t.TempDir()
	require.NoError(t, mergeFindings(paths, out))

	data, err := os.ReadFile(filepath.Join(out, "findings.sarif"))
	require.NoError(t, err)
	require.NoError(t, ocx.Check(data, ocx.SARIF))
	var doc struct {
		Runs []struct {
			Results []struct {
				RuleID     string         `json:"ruleId"`
				Level      string         `json:"level"`
				Properties map[string]any `json:"properties"`
			}
		}
	}
	require.NoError(t, json.Unmarshal(data, &doc))
	byID := map[string]map[string]any{}
	levels := map[string]string{}
	for _, res := range doc.Runs[0].Results {
		byID[res.RuleID] = res.Properties
		levels[res.RuleID] = res.Level
	}
	assert.Len(t, doc.Runs[0].Results, 3, "CVE-2020-8203 and the GHSA/CVE pair are each reported once")
	assert.ElementsMatch(t, []any{"trivy", "osv-scanner"}, byID["CVE-2020-8203"]["tools"])
	assert.ElementsMatch(t, []any{"trivy", "osv-scanner"}, byID["CVE-2021-23337"]["tools"], "a GHSA report meets the CVE of its alias group")
	assert.Contains(t, byID["CVE-2021-23337"]["aliases"], "GHSA-35jh-r3h4-6jhm")
	assert.Equal(t, []any{"osv-scanner"}, byID["CVE-2099-0001"]["tools"])
	assert.Equal(t, "lodash@4.17.15", byID["CVE-2020-8203"]["package"])
	assert.Equal(t, "error", levels["CVE-2020-8203"], "the highest level wins")
}

// twoVerbs is a tool with two verbs: two entries with one Name.
type twoVerbs struct{ verb string }

func (twoVerbs) Name() string         { return "cosign" }
func (v twoVerbs) Verb() string       { return v.verb }
func (twoVerbs) Help() string         { return "" }
func (twoVerbs) Flags(*pflag.FlagSet) {}
func (twoVerbs) Plan(*ocx.Resource, ocx.Params) (ocx.Run, error) {
	return ocx.Run{}, ocx.ErrNotApplicable
}

func TestGet(t *testing.T) {
	tool, err := Get("trivy", "scan")
	require.NoError(t, err)
	assert.Equal(t, "trivy", tool.Name())
	tool, err = Get("trivy", "") // a tool with one verb: the verb can be left out
	require.NoError(t, err)
	assert.Equal(t, "scan", tool.Verb())
	_, err = Get("trivy", "convert")
	assert.ErrorContains(t, err, `no verb "convert" (have scan)`)
	_, err = Get("nope", "scan")
	assert.ErrorContains(t, err, "unknown tool")
	assert.Contains(t, Names(), "sarif")

	// a tool with several verbs: each is asked for by name, and leaving the verb out is an error
	all := []ocx.Tool{Trivy{}, twoVerbs{"attest"}, twoVerbs{"verify"}}
	tool, err = lookup(all, "cosign", "verify")
	require.NoError(t, err)
	assert.Equal(t, "verify", tool.Verb())
	_, err = lookup(all, "cosign", "")
	assert.ErrorContains(t, err, "several verbs (attest, verify)")
	assert.Equal(t, "trivy, cosign", names(all), "one name per tool, not per verb")

	// every built-in is reachable as `ocx <tool> <verb>`, and no two entries collide
	seen := map[string]bool{}
	for _, tl := range All() {
		key := tl.Name() + " " + tl.Verb()
		assert.False(t, seen[key], key)
		seen[key] = true
	}
}
