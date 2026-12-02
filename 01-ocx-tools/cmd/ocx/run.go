package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	descriptor "ocm.software/open-component-model/bindings/go/descriptor/runtime"
	httpv1alpha1 "ocm.software/open-component-model/bindings/go/http/spec/config/v1alpha1"
	newoci "ocm.software/open-component-model/bindings/go/oci"

	"ocm.software/ocm-proofpack/01-ocx-tools/pkg/ocm"
	"ocm.software/ocm-proofpack/01-ocx-tools/pkg/ocx"
	"ocm.software/ocm-proofpack/01-ocx-tools/pkg/ocx/tools"
)

// common are the switches every tool command has.
type common struct {
	resources []string
	force     bool
	dryRun    bool
	maxAge    time.Duration
}

func (c *common) bind(cmd *cobra.Command) {
	f := cmd.Flags()
	f.StringArrayVar(&c.resources, "resource", nil, "only resources with this identity, e.g. name=image,os=linux (repeatable)")
	f.BoolVar(&c.force, "force", false, "run even if valid evidence exists")
	f.DurationVar(&c.maxAge, "max-age", 0, "treat evidence older than this as expired, e.g. 6h")
	f.BoolVar(&c.dryRun, "dry-run", false, "print the container commands, run nothing")
}

// step is one tool with its flags, to run on one resource.
type step struct {
	tool   ocx.Tool
	params ocx.Params
}

// toolCmd is `ocx <tool> <verb> [<cv>] [flags] [-- <flags for the tool>]`.
func toolCmd(t ocx.Tool) *cobra.Command {
	var c common
	cmd := &cobra.Command{
		Use:   t.Verb() + " [<repo>//<component>:<version>] [flags] [-- <flags passed to " + t.Name() + ">]",
		Short: t.Help(),
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			pos, extra := args, []string(nil)
			if d := cmd.ArgsLenAtDash(); d >= 0 {
				pos, extra = args[:d], args[d:]
			}
			if len(pos) > 1 {
				return fmt.Errorf("want at most one component version, got %d", len(pos))
			}
			refs, err := refsOrScope(pos)
			if err != nil {
				return err
			}
			p := ocx.Params{Flags: cmd.Flags(), Extra: extra}
			return execute(cmd, refs, c, func(*descriptor.Resource) ([]step, error) { return []step{{t, p}}, nil })
		},
	}
	t.Flags(cmd.Flags())
	c.bind(cmd)
	return cmd
}

// runCmd runs what each resource's tools.ocm.software/run label declares.
func runCmd() *cobra.Command {
	var c common
	cmd := &cobra.Command{
		Use:   "run [<repo>//<component>:<version>]",
		Short: "Run the tools each resource declares in its " + ocx.RunLabel + " label",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			refs, err := refsOrScope(args)
			if err != nil {
				return err
			}
			total := 0
			err = execute(cmd, refs, c, func(r *descriptor.Resource) ([]step, error) {
				s, err := labelSteps(r)
				total += len(s)
				return s, err
			})
			if err == nil && total == 0 {
				return fmt.Errorf("no %s label on the selected resources: nothing to do", ocx.RunLabel)
			}
			return err
		},
	}
	c.bind(cmd)
	return cmd
}

// labelSteps turns a resource's run label into steps; a label param is a flag of its tool.
func labelSteps(r *descriptor.Resource) ([]step, error) {
	if r == nil { // a source has no run label
		return nil, nil
	}
	var out []step
	for _, l := range r.Labels {
		if l.Name != ocx.RunLabel {
			continue
		}
		entries, err := ocx.ParseLabel(l.Value)
		if err != nil {
			return nil, fmt.Errorf("resource %s: %w", r.Name, err)
		}
		for _, e := range entries {
			t, err := tools.Get(e.Tool, e.Verb)
			if err != nil {
				return nil, fmt.Errorf("resource %s: %w", r.Name, err)
			}
			fs := pflag.NewFlagSet(e.Tool, pflag.ContinueOnError)
			t.Flags(fs)
			for k, vs := range e.Flags {
				for _, v := range vs {
					if err := fs.Set(k, v); err != nil {
						return nil, fmt.Errorf("resource %s: label param %s of tool %s: %w", r.Name, k, e.Tool, err)
					}
				}
			}
			out = append(out, step{t, ocx.Params{Flags: fs}})
		}
	}
	return out, nil
}

// element is a resource or a source of a component version, as the tools see it.
type element struct {
	res  *ocx.Resource
	desc *descriptor.Resource // nil for a source
}

// elementsOf are the resources of a component version, then its sources (as resources of type "source").
// A resource's srcRefs link it to the sources it was built from, so a plan can use their evidence too.
func elementsOf(ctx context.Context, repo *newoci.Repository, desc *descriptor.Descriptor, httpCfg *httpv1alpha1.Config, store *ocx.Store) []*element {
	c := &desc.Component
	var sources []*element
	for i := range c.Sources {
		s := &c.Sources[i]
		id := s.ToIdentity()
		sources = append(sources, &element{res: &ocx.Resource{
			Component: c.Name, Version: c.Version, Name: s.Name, Type: "source", Identity: id, Evidence: store,
			Content: func() (io.ReadCloser, error) {
				b, _, err := repo.GetLocalSource(ctx, c.Name, c.Version, id)
				if err != nil {
					return nil, err
				}
				return b.ReadCloser()
			},
		}})
	}
	var out []*element
	for i := range c.Resources {
		dr := &c.Resources[i]
		res := toResource(ctx, repo, desc, dr, httpCfg, store)
		for _, ref := range dr.SourceRefs {
			for _, s := range sources {
				if matches(s.res.Identity, ref.IdentitySelector) {
					cp := *s.res // its own copy: the placeholders it hands out belong to this resource's plan
					res.AddSource(&cp)
				}
			}
		}
		out = append(out, &element{res: res, desc: dr})
	}
	for _, el := range out { // what a pipeline stored next to a resource: Gardener's SBOM resources
		for _, other := range out {
			if other != el {
				el.res.Siblings = append(el.res.Siblings, other.res)
			}
		}
	}
	return append(out, sources...)
}

// execute runs the steps for every selected resource of every ref and prints one line per run.
// A failed run is reported and the rest continue; the command fails at the end.
func execute(cmd *cobra.Command, refs []string, c common, steps func(*descriptor.Resource) ([]step, error)) error {
	httpCfg, err := ocm.LoadHTTPConfig("")
	if err != nil {
		return err
	}
	store := &ocx.Store{Root: filepath.Join(dir, "evidence"), Now: clock()}
	eng := &ocx.Engine{Dir: dir, Store: store, Runner: ocx.DockerFromEnv()}
	opts := ocx.Options{Force: c.force, MaxAge: c.maxAge, DryRun: c.dryRun}

	w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
	var failures []error
	n, total := 0, 0
	for _, ref := range refs {
		repo, desc, err := ocm.Open(cmd.Context(), ref, httpCfg)
		if err != nil {
			return err
		}
		selected, err := selectElements(elementsOf(cmd.Context(), repo, desc, httpCfg, store), c.resources, desc.Component.Name+":"+desc.Component.Version)
		if err != nil {
			return err
		}
		total += len(selected)
		for _, el := range selected {
			n++
			ss, err := steps(el.desc)
			if err != nil {
				return err
			}
			for _, s := range ss {
				start := time.Now()
				result, err := eng.Do(cmd.Context(), s.tool, s.params, el.res, opts)
				status, note := string(result.Status), result.Note
				if err != nil {
					status, note = "failed", firstLine(err.Error())
					failures = append(failures, err)
				}
				lvl := slog.LevelDebug // skipped and cached are only shown with -v
				if status == "ran" || status == "failed" {
					lvl = slog.LevelInfo
				}
				ocx.Log.Log(cmd.Context(), lvl, status, "n", fmt.Sprintf("%d/%d", n, total), "tool", s.tool.Name(),
					"resource", desc.Component.Name+":"+desc.Component.Version+"/"+el.res.Dir(), "took", time.Since(start).Round(time.Millisecond), "note", note)
				fmt.Fprintf(w, "%s:%s\t%s\t%s\t%s\t%s\n", desc.Component.Name, desc.Component.Version, el.res.Dir(), s.tool.Name(), status, note)
			}
		}
	}
	w.Flush()
	for _, f := range failures {
		fmt.Fprintln(os.Stderr, "error:", f)
	}
	if len(failures) > 0 {
		return fmt.Errorf("%d of the runs failed", len(failures))
	}
	return nil
}

// toResource is what a planner sees of a descriptor resource. Its content is the local blob.
func toResource(ctx context.Context, repo *newoci.Repository, desc *descriptor.Descriptor, r *descriptor.Resource, httpCfg *httpv1alpha1.Config, store *ocx.Store) *ocx.Resource {
	ref := ocm.OciRef(r)
	host, _, _ := strings.Cut(ref, "/")
	c := &desc.Component
	id := r.ToIdentity()
	labels := map[string]json.RawMessage{}
	for _, l := range r.Labels {
		labels[l.Name] = json.RawMessage(l.Value)
	}
	res := &ocx.Resource{
		Component: c.Name, Version: c.Version, Labels: labels,
		Name: r.Name, Type: r.Type, Identity: id,
		OCIRef: ref, PlainHTTP: ocm.PlainHTTP(httpCfg, host), Evidence: store,
		Content: func() (io.ReadCloser, error) {
			b, _, err := repo.GetLocalResource(ctx, c.Name, c.Version, id)
			if err != nil { // not a local blob: let the repository resolve the access
				var derr error
				if b, derr = repo.DownloadResource(ctx, r); derr != nil {
					return nil, fmt.Errorf("%w (and %v)", err, derr)
				}
			}
			return b.ReadCloser()
		},
	}
	if r.Digest != nil {
		res.Digest = strings.ToLower(r.Digest.HashAlgorithm) + ":" + r.Digest.Value
	}
	return res
}

func firstLine(s string) string { l, _, _ := strings.Cut(s, "\n"); return l }
