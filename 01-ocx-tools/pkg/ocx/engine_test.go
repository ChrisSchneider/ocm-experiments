package ocx

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const sarifDoc = `{"version":"2.1.0","runs":[]}`
const bomDoc = `{"bomFormat":"CycloneDX","components":[]}`

// fakeRunner records jobs and writes files into /out, like a tool would.
type fakeRunner struct {
	jobs   []Job
	write  map[string]string
	stdout string // written to the job's Stdout file
	err    error
	check  func(Job) error // runs before anything is written, e.g. to look at the mounts
}

func (f *fakeRunner) Command(j Job) []string { return []string{"fake", j.Image} }
func (f *fakeRunner) Run(_ context.Context, j Job, _ io.Writer) error {
	f.jobs = append(f.jobs, j)
	if f.check != nil {
		if err := f.check(j); err != nil {
			return err
		}
	}
	if j.Stdout != "" {
		if err := os.WriteFile(j.Stdout, []byte(f.stdout), 0o644); err != nil {
			return err
		}
	}
	for name, content := range f.write {
		if err := os.WriteFile(filepath.Join(j.Out, name), []byte(content), 0o644); err != nil {
			return err
		}
	}
	return f.err
}

// planTool is a Tool whose plan is a function.
type planTool struct {
	name string
	plan func(r *Resource, p Params) (Run, error)
}

func (t planTool) Verb() string                            { return "run" }
func (t planTool) Name() string                            { return t.name }
func (t planTool) Help() string                            { return "" }
func (t planTool) Flags(*pflag.FlagSet)                    {}
func (t planTool) Plan(r *Resource, p Params) (Run, error) { return t.plan(r, p) }

var findings = []Output{{File: "findings.sarif", Kind: KindFindings, Format: SARIF, ValidFor: 24 * time.Hour}}

type fixture struct {
	eng   *Engine
	run   *fakeRunner
	clock *time.Time
	res   *Resource
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	f := &fixture{run: &fakeRunner{write: map[string]string{"findings.sarif": sarifDoc}}, clock: &now}
	dir := t.TempDir()
	store := &Store{Root: filepath.Join(dir, "evidence"), Now: func() time.Time { return *f.clock }}
	f.eng = &Engine{Dir: dir, Store: store, Runner: f.run}
	f.res = &Resource{Component: "acme.org/app", Version: "1.0.0", Name: "image", Type: "ociImage",
		Identity: map[string]string{"name": "image"}, OCIRef: "ghcr.io/acme/app:1.0.0", Digest: "sha256:abc", Evidence: store}
	return f
}

func scan(args ...string) planTool {
	return planTool{name: "scan", plan: func(*Resource, Params) (Run, error) {
		return Run{Image: "scanner:1", Args: args, Outputs: findings}, nil
	}}
}

func TestEngine_RunCacheExpiry(t *testing.T) {
	f := newFixture(t)
	do := func(o Options) Result {
		res, err := f.eng.Do(context.Background(), scan("image"), Params{}, f.res, o)
		require.NoError(t, err)
		return res
	}

	assert.Equal(t, Ran, do(Options{}).Status)
	assert.Equal(t, Cached, do(Options{}).Status, "same inputs, still valid")
	assert.Len(t, f.run.jobs, 1)

	*f.clock = f.clock.Add(23 * time.Hour)
	assert.Equal(t, Cached, do(Options{}).Status)

	*f.clock = f.clock.Add(2 * time.Hour) // 25h after the first run
	assert.Equal(t, Ran, do(Options{}).Status, "a CVE scan is valid for 1 day")

	*f.clock = f.clock.Add(30 * time.Minute)
	assert.Equal(t, Cached, do(Options{}).Status)
	assert.Equal(t, Ran, do(Options{MaxAge: 10 * time.Minute}).Status, "--max-age shortens the validity")
	assert.Equal(t, Ran, do(Options{Force: true}).Status)
}

func TestEngine_NewArgsNewRun(t *testing.T) {
	f := newFixture(t)
	for _, extra := range [][]string{nil, {"--severity", "HIGH"}, {"--severity", "HIGH"}} {
		_, err := f.eng.Do(context.Background(), scan("image"), Params{Extra: extra}, f.res, Options{})
		require.NoError(t, err)
	}
	require.Len(t, f.run.jobs, 2, "different pass-through flags are a different run; the repeat is cached")
	assert.Equal(t, []string{"image", "--severity", "HIGH"}, f.run.jobs[1].Args, "everything after -- is appended unchanged")
}

func TestEngine_NotApplicableAndDryRun(t *testing.T) {
	f := newFixture(t)
	na := planTool{name: "scan", plan: func(*Resource, Params) (Run, error) { return Run{}, ErrNotApplicable }}
	res, err := f.eng.Do(context.Background(), na, Params{}, f.res, Options{})
	require.NoError(t, err)
	assert.Equal(t, Skipped, res.Status)

	res, err = f.eng.Do(context.Background(), scan("image"), Params{}, f.res, Options{DryRun: true})
	require.NoError(t, err)
	assert.Equal(t, "fake scanner:1", res.Note)
	assert.Empty(t, f.run.jobs, "a dry run runs nothing")
}

func TestEngine_StagesOnlyUsedPlaceholders(t *testing.T) {
	f := newFixture(t)
	sbom := filepath.Join(t.TempDir(), "sbom.cdx.json")
	require.NoError(t, os.WriteFile(sbom, []byte(bomDoc), 0o644))
	require.NoError(t, f.eng.Store.Put(f.res, Meta{Tool: "syft", Kind: KindSBOM, Format: CycloneDX, File: "syft.sbom.cdx.json"}, sbom))

	tool := planTool{name: "scan", plan: func(r *Resource, _ Params) (Run, error) {
		args := []string{"image", r.OCIRef}
		if r.HasSBOM(CycloneDX, SPDX) {
			args = []string{"sbom", r.SBOM(CycloneDX, SPDX)}
		} else if r.Type == "blob" {
			args = []string{"rootfs", r.Blob()} // never taken: nothing is downloaded
		}
		return Run{Image: "scanner:1", Args: args, Outputs: findings}, nil
	}}
	res, err := f.eng.Do(context.Background(), tool, Params{}, f.res, Options{})
	require.NoError(t, err)
	assert.Contains(t, res.Note, "from stored sbom")
	job := f.run.jobs[0]
	assert.Equal(t, []string{"sbom", "/in/sbom.cdx.json"}, job.Args)
	require.Len(t, job.In, 1)
	for host, ctr := range job.In {
		assert.Equal(t, "/in/sbom.cdx.json", ctr)
		assert.True(t, strings.HasSuffix(host, "syft.sbom.cdx.json"))
	}

	// a new SBOM for the same resource is new input: the scan runs again
	require.NoError(t, os.WriteFile(sbom, []byte(`{"bomFormat":"CycloneDX","components":[{"name":"x"}]}`), 0o644))
	require.NoError(t, f.eng.Store.Put(f.res, Meta{Tool: "syft", Kind: KindSBOM, Format: CycloneDX, File: "syft.sbom.cdx.json"}, sbom))
	res, err = f.eng.Do(context.Background(), tool, Params{}, f.res, Options{})
	require.NoError(t, err)
	assert.Equal(t, Ran, res.Status)
}

func tgz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, content := range files {
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(content)), Typeflag: tar.TypeReg}))
		_, err := tw.Write([]byte(content))
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())
	return buf.Bytes()
}

func TestEngine_StagesBlobAndTree(t *testing.T) {
	f := newFixture(t)
	archive := tgz(t, map[string]string{"chart/Chart.yaml": "name: demo\n"})
	downloads := 0
	f.res.Content = func() (io.ReadCloser, error) { downloads++; return io.NopCloser(bytes.NewReader(archive)), nil }
	f.res.Digest = "sha256:chart"

	treeTool := planTool{name: "lint", plan: func(r *Resource, _ Params) (Run, error) {
		return Run{Image: "linter:1", Args: []string{"lint", r.Tree()}, Outputs: findings}, nil
	}}
	// the fake runner checks what the container would see
	f.run.check = func(j Job) error {
		for host, ctr := range j.In {
			if ctr == "/in/tree" {
				_, err := os.Stat(filepath.Join(host, "chart", "Chart.yaml"))
				return err
			}
		}
		return errors.New("no tree mounted")
	}
	res, err := f.eng.Do(context.Background(), treeTool, Params{}, f.res, Options{})
	require.NoError(t, err)
	assert.Equal(t, Ran, res.Status)
	assert.Equal(t, []string{"lint", "/in/tree"}, f.run.jobs[0].Args)

	downloads = 0
	res, err = f.eng.Do(context.Background(), treeTool, Params{}, f.res, Options{})
	require.NoError(t, err)
	assert.Equal(t, Cached, res.Status)
	assert.Zero(t, downloads, "a cached run downloads nothing: the descriptor digest is the fingerprint")

	blobTool := planTool{name: "bin", plan: func(r *Resource, _ Params) (Run, error) {
		return Run{Image: "x:1", Args: []string{r.Blob()}, Outputs: findings}, nil
	}}
	f.run.check = nil
	f.res.Content = nil
	_, err = f.eng.Do(context.Background(), blobTool, Params{}, f.res, Options{})
	assert.ErrorContains(t, err, "has no local blob")
}

func TestExtractTar_RejectsPathsOutsideTheTarget(t *testing.T) {
	err := extractTar(filepath.Join(t.TempDir(), "x"), bytes.NewReader(tgz(t, map[string]string{"../evil": "x"})))
	assert.ErrorContains(t, err, "leaves the target dir")
}

func TestEngine_ExitCodesStdoutAndTransformer(t *testing.T) {
	f := newFixture(t)
	exit1 := exec.Command("sh", "-c", "exit 1").Run() // an *exec.ExitError with code 1
	f.run.err = exit1
	tool := func(ok []int) planTool {
		return planTool{name: "scan", plan: func(*Resource, Params) (Run, error) {
			return Run{Image: "scanner:1", Args: []string{"x"}, OKExit: ok, Outputs: findings}, nil
		}}
	}
	_, err := f.eng.Do(context.Background(), tool(nil), Params{}, f.res, Options{})
	var runErr *RunError
	require.ErrorAs(t, err, &runErr, "exit 1 fails a tool that did not declare it")
	res, err := f.eng.Do(context.Background(), tool([]int{0, 1}), Params{}, f.res, Options{})
	require.NoError(t, err)
	assert.Equal(t, Ran, res.Status, "exit 1 means 'found' for a tool that declared it")

	// stdout goes to a file in /out
	f2 := newFixture(t)
	f2.run.write = nil
	f2.run.stdout = sarifDoc
	stdout := planTool{name: "vex", plan: func(*Resource, Params) (Run, error) {
		return Run{Image: "v:1", Args: []string{"filter"}, Stdout: "findings.sarif", Outputs: findings}, nil
	}}
	res, err = f2.eng.Do(context.Background(), stdout, Params{}, f2.res, Options{})
	require.NoError(t, err)
	assert.Equal(t, Ran, res.Status)

	// an in-process transformer runs without a runner and its outputs are stored as derived evidence
	f3 := newFixture(t)
	f3.run.write = nil
	merge := planTool{name: "merge", plan: func(*Resource, Params) (Run, error) {
		return Run{Image: "builtin:merge/1", Derived: true, Outputs: findings,
			Go: func(_ []string, out string) error {
				return os.WriteFile(filepath.Join(out, "findings.sarif"), []byte(sarifDoc), 0o644)
			}}, nil
	}}
	res, err = f3.eng.Do(context.Background(), merge, Params{}, f3.res, Options{})
	require.NoError(t, err)
	assert.Equal(t, Ran, res.Status)
	assert.Empty(t, f3.run.jobs)
	assert.Empty(t, f3.eng.Store.FindAll(f3.res, KindFindings, []string{SARIF}), "derived evidence is not an input of transformers")
	_, ok := f3.eng.Store.Find(f3.res, KindFindings, []string{SARIF})
	assert.True(t, ok)
}

func TestEngine_FailedRunKeepsEvidence(t *testing.T) {
	f := newFixture(t)
	_, err := f.eng.Do(context.Background(), scan("image"), Params{}, f.res, Options{})
	require.NoError(t, err)

	for name, tc := range map[string]*fakeRunner{
		"exit code":     {err: errors.New("exit status 2")},
		"no output":     {},
		"wrong content": {write: map[string]string{"findings.sarif": `{"bomFormat":"CycloneDX"}`}},
	} {
		t.Run(name, func(t *testing.T) {
			f.eng.Runner = tc
			_, err := f.eng.Do(context.Background(), scan("image"), Params{}, f.res, Options{Force: true})
			var runErr *RunError
			require.ErrorAs(t, err, &runErr)
		})
	}
	_, ok := f.eng.Store.Find(f.res, KindFindings, []string{SARIF})
	assert.True(t, ok, "a failed run never replaces good evidence")
}

func TestExcerptKeepsStartAndEnd(t *testing.T) {
	out := []byte("FATAL unknown flag\n" + strings.Repeat("usage line\n", 500) + "last line")
	got := excerpt(out, 100)
	assert.Contains(t, got, "FATAL unknown flag", "the cause may come before a long usage text")
	assert.Contains(t, got, "last line", "or after it")
	assert.Contains(t, got, "bytes left out")
	assert.Less(t, len(got), 300)
	assert.Equal(t, "short", excerpt([]byte("short"), 100))
}
