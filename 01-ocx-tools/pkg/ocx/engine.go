package ocx

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Log is ocx's own progress log (stderr); -v lowers its level to debug. The OCM libraries keep slog's default.
var Log = slog.Default()

// Status is what happened to one resource.
type Status string

const (
	Ran     Status = "ran"
	Cached  Status = "cached"
	Skipped Status = "skipped"
)

// Options are the per-invocation switches shared by all tools.
type Options struct {
	Force  bool          // run even if valid evidence exists
	MaxAge time.Duration // treat evidence older than this as expired (0: use the tool's own validity)
	DryRun bool          // print the container command, run nothing
}

// Result is the outcome for one resource and tool.
type Result struct {
	Status Status
	Note   string // why skipped, from what input, or the dry-run command
}

// RunError is a tool failure: an unexpected exit code, a missing output or one that isn't its format.
// Evidence is left untouched, so a failed run never looks like "nothing found".
type RunError struct {
	Tool, Resource string
	Err            error
	Output         string
}

func (e *RunError) Error() string {
	return fmt.Sprintf("tool %s on %s: %v\n%s", e.Tool, e.Resource, e.Err, e.Output)
}
func (e *RunError) Unwrap() error { return e.Err }

// Engine plans, stages, runs and stores. Dir is the scope dir (.ocx), used for scratch space.
type Engine struct {
	Dir    string
	Store  *Store
	Runner Runner
}

// tokenRe matches the placeholders a plan can put into Args.
var tokenRe = regexp.MustCompile(`\$\{(?:in:(\d+)|blob|tree)\}`)

// Do runs tool t on r with params p.
func (e *Engine) Do(ctx context.Context, t Tool, p Params, r *Resource, o Options) (Result, error) {
	run, err := t.Plan(r, p)
	if errors.Is(err, ErrNotApplicable) {
		return Result{Status: Skipped, Note: "nothing to scan (not applicable)"}, nil
	}
	if err != nil {
		return Result{}, err
	}
	run.Args = append(run.Args, p.Extra...) // everything after `--` goes to the tool unchanged

	used := usedTokens(run.Args)
	hashes, err := e.fingerprint(r, used)
	if err != nil {
		return Result{}, err
	}
	key, err := cacheKey(t.Name(), run, r, hashes)
	if err != nil {
		return Result{}, err
	}
	fresh := !o.Force
	for _, out := range run.Outputs {
		fresh = fresh && e.Store.Fresh(r, t.Name()+"."+out.File, key, o.MaxAge)
	}
	if fresh {
		return Result{Status: Cached, Note: "valid evidence exists"}, nil
	}

	scratch, err := filepath.Abs(filepath.Join(e.Dir, "tmp")) // docker takes absolute host paths only
	if err != nil {
		return Result{}, err
	}
	if err := os.MkdirAll(scratch, 0o755); err != nil {
		return Result{}, err
	}
	work, err := os.MkdirTemp(scratch, "run-")
	if err != nil {
		return Result{}, err
	}
	defer os.RemoveAll(work)
	outDir := filepath.Join(work, "out")
	if err := os.Mkdir(outDir, 0o755); err != nil {
		return Result{}, err
	}

	st, err := e.stage(r, run, used, filepath.Join(work, "in"), o.DryRun)
	if err != nil {
		return Result{}, err
	}
	fail := func(err error, output []byte) error {
		return &RunError{Tool: t.Name(), Resource: r.Dir(), Err: err, Output: excerpt(output, 1024)}
	}
	var log bytes.Buffer
	switch {
	case run.Go != nil:
		if o.DryRun {
			return Result{Status: Skipped, Note: "built-in " + run.Image}, nil
		}
		Log.Info("running", "tool", t.Name(), "resource", r.Dir(), "image", run.Image)
		if err := run.Go(st.args, outDir); err != nil {
			return Result{}, fail(err, nil)
		}
	default:
		job := Job{Tool: t.Name(), Image: run.Image, Entrypoint: run.Entrypoint, Args: st.args, Env: run.Env,
			Network: run.Network, In: st.mounts, Out: outDir}
		if run.Stdout != "" {
			job.Stdout = filepath.Join(outDir, run.Stdout)
		}
		if o.DryRun {
			return Result{Status: Skipped, Note: strings.Join(e.Runner.Command(job), " ")}, nil
		}
		Log.Info("running", "tool", t.Name(), "resource", r.Dir(), "image", run.Image)
		Log.Debug("command", "cmd", strings.Join(e.Runner.Command(job), " "))
		if err := e.Runner.Run(ctx, job, &log); err != nil && !exitOK(err, run.OKExit) {
			return Result{}, fail(err, log.Bytes())
		}
	}
	// Check every output before storing any, so a half-successful run stores nothing.
	for _, out := range run.Outputs {
		data, err := os.ReadFile(filepath.Join(outDir, out.File))
		if err == nil {
			err = Check(data, out.Format)
		}
		if err != nil {
			return Result{}, fail(fmt.Errorf("output %s: %w", out.File, err), log.Bytes())
		}
	}
	now := e.Store.now()
	for _, out := range run.Outputs {
		m := Meta{Tool: t.Name(), Image: run.Image, Key: key, Kind: out.Kind, Format: out.Format,
			File: t.Name() + "." + out.File, Created: now, Derived: run.Derived, Inputs: st.inputKeys}
		if out.ValidFor > 0 {
			exp := now.Add(out.ValidFor)
			m.Expires = &exp
		}
		if err := e.Store.Put(r, m, filepath.Join(outDir, out.File)); err != nil {
			return Result{}, err
		}
	}
	return Result{Status: Ran, Note: st.note}, nil
}

// exitOK reports whether err is a container exit code the tool declared as fine.
func exitOK(err error, ok []int) bool {
	var ee *exec.ExitError
	return errors.As(err, &ee) && slices.Contains(ok, ee.ExitCode())
}

// usedTokens lists the distinct placeholders in args, in order of first use.
func usedTokens(args []string) []string {
	var toks []string
	for _, a := range args {
		for _, m := range tokenRe.FindAllString(a, -1) {
			if !slices.Contains(toks, m) {
				toks = append(toks, m)
			}
		}
	}
	return toks
}

func (r *Resource) lookup(tok string) (input, error) {
	n, _ := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(tok, "${in:"), "}"))
	if r.inputs == nil || n >= len(r.inputs.list) {
		return input{}, fmt.Errorf("resource %s: unknown input %s", r.Dir(), tok)
	}
	in := r.inputs.list[n]
	if !in.ok {
		return in, fmt.Errorf("resource %s: the plan uses stored %s evidence but none is valid", r.Dir(), in.kind)
	}
	return in, nil
}

// fingerprint hashes the content of every used input without staging it: stored files by content,
// blobs by the descriptor digest (downloaded only if there is none). A cached run downloads nothing.
func (e *Engine) fingerprint(r *Resource, toks []string) (map[string]string, error) {
	out := map[string]string{}
	for _, tok := range toks {
		switch tok {
		case blobRef, treeRef:
			if r.Content == nil {
				return nil, fmt.Errorf("resource %s has no local blob to stage", r.Dir())
			}
			h := r.Digest
			if h == "" {
				rc, err := r.Content()
				if err != nil {
					return nil, err
				}
				sum := sha256.New()
				_, err = io.Copy(sum, rc)
				rc.Close()
				if err != nil {
					return nil, err
				}
				h = hex.EncodeToString(sum.Sum(nil))
			}
			out[tok] = h
		default:
			in, err := r.lookup(tok)
			if err != nil {
				return nil, err
			}
			data, err := os.ReadFile(in.entry.Path)
			if err != nil {
				return nil, err
			}
			sum := sha256.Sum256(data)
			out[tok] = hex.EncodeToString(sum[:])
		}
	}
	return out, nil
}

type staging struct {
	args      []string
	mounts    map[string]string // host path -> container path, read-only
	note      string
	inputKeys []string // keys of the stored evidence used, for derived evidence
}

var extOf = map[string]string{CycloneDX: ".cdx.json", SPDX: ".spdx.json", SARIF: ".sarif", OpenVEX: ".vex.json"}

// stage resolves the placeholders that are used: stored evidence and blobs are mounted read-only
// under /in (a tree is the blob unpacked), nothing is staged for a placeholder the plan does not use.
// An in-process transformer gets host paths instead and cannot use blob or tree.
func (e *Engine) stage(r *Resource, run Run, toks []string, dir string, dry bool) (staging, error) {
	st := staging{mounts: map[string]string{}}
	repl := map[string]string{}
	names := map[string]int{}
	var from []string
	for _, tok := range toks {
		switch tok {
		case blobRef, treeRef:
			if run.Go != nil {
				return st, fmt.Errorf("resource %s: an in-process transformer cannot use %s", r.Dir(), tok)
			}
			host := filepath.Join(dir, strings.Trim(tok, "${}"))
			if dry { // print the command without downloading the content
				repl[tok] = "/in/" + strings.Trim(tok, "${}")
				st.mounts[host] = repl[tok]
				continue
			}
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return st, err
			}
			rc, err := r.Content()
			if err != nil {
				return st, err
			}
			if tok == blobRef {
				mode := os.FileMode(0o644)
				if r.Type == "executable" { // tools such as trivy only look at files that are executable
					mode = 0o755
				}
				err = copyFile(host, rc, mode)
			} else {
				err = extractTar(host, rc)
			}
			rc.Close()
			if err != nil {
				return st, fmt.Errorf("resource %s: staging %s: %w", r.Dir(), tok, err)
			}
			repl[tok] = "/in/" + strings.Trim(tok, "${}")
			st.mounts[host] = repl[tok]
		default:
			in, err := r.lookup(tok)
			if err != nil {
				return st, err
			}
			from = append(from, in.name()+" "+filepath.Base(in.entry.Path))
			st.inputKeys = append(st.inputKeys, in.entry.Tool+":"+in.entry.Key)
			if run.Go != nil {
				repl[tok] = in.entry.Path
				continue
			}
			base := in.name() + extOf[in.entry.Format]
			if extOf[in.entry.Format] == "" {
				base = in.name() + ".json"
			}
			if n := names[base]; n > 0 {
				base = fmt.Sprintf("%s-%d%s", in.name(), n+1, extOf[in.entry.Format])
			}
			names[in.name()+extOf[in.entry.Format]]++
			abs, err := filepath.Abs(in.entry.Path)
			if err != nil {
				return st, err
			}
			repl[tok] = "/in/" + base
			st.mounts[abs] = repl[tok]
		}
	}
	for _, a := range run.Args {
		st.args = append(st.args, tokenRe.ReplaceAllStringFunc(a, func(m string) string { return repl[m] }))
	}
	if len(from) > 0 {
		st.note = "from stored " + strings.Join(from, ", ")
	}
	return st, nil
}

func copyFile(dst string, src io.Reader, mode os.FileMode) error {
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, src)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// extractTar unpacks a tar archive, gzip-compressed or not, into dst. Only regular files and
// directories are extracted, and nothing can leave dst.
// shortcut: no size limit and symlinks are skipped; add both if archives come from untrusted sources.
func extractTar(dst string, src io.Reader) error {
	br := bufio.NewReader(src)
	if magic, _ := br.Peek(2); len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		gz, err := gzip.NewReader(br)
		if err != nil {
			return err
		}
		defer gz.Close()
		src = gz
	} else {
		src = br
	}
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return err
	}
	tr := tar.NewReader(src)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		target := filepath.Join(dst, filepath.FromSlash(h.Name))
		if rel, err := filepath.Rel(dst, target); err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return fmt.Errorf("archive entry %q leaves the target dir", h.Name)
		}
		switch h.Typeflag {
		case tar.TypeDir:
			err = os.MkdirAll(target, 0o755)
		case tar.TypeReg:
			if err = os.MkdirAll(filepath.Dir(target), 0o755); err == nil {
				f, ferr := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.FileMode(h.Mode&0o777)|0o644)
				if ferr != nil {
					return ferr
				}
				_, err = io.Copy(f, tr)
				if cerr := f.Close(); err == nil {
					err = cerr
				}
			}
		}
		if err != nil {
			return err
		}
	}
}

// cacheKey hashes everything that determines the result, including the content of the inputs,
// so a new SBOM re-scans and an identical run is skipped.
func cacheKey(tool string, run Run, r *Resource, hashes map[string]string) (string, error) {
	b, err := json.Marshal(struct {
		Tool, Image, Entrypoint, Digest, OCIRef string
		Args                                    []string
		Env                                     map[string]string
		Inputs                                  map[string]string
	}{tool, run.Image, run.Entrypoint, r.Digest, r.OCIRef, run.Args, run.Env, hashes}) // json sorts map keys
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// excerpt is what a failed run shows of the tool's output: the start and the end, because a tool's stdout and stderr
// arrive on two pipes, so the line that says what went wrong can come before a long usage text as well as after it.
func excerpt(b []byte, n int) string {
	if len(b) <= 2*n {
		return string(b)
	}
	return string(b[:n]) + "\n[… " + strconv.Itoa(len(b)-2*n) + " bytes left out …]\n" + string(b[len(b)-n:])
}
