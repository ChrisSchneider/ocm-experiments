// Package ocx runs unmodified upstream tools on OCM resources. A Tool plans the command for one
// resource; the Engine stages the inputs, runs it in the tool's container image and stores what
// it wrote to /out as evidence. CGO is disabled throughout.
package ocx

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/spf13/pflag"
)

// Evidence kinds and formats.
const (
	// A BOM is any CycloneDX or SPDX document: one kind, whatever it lists. A kind may carry a profile after ":"
	// ("bom:sbom", "bom:cbom") to say what the BOM lists: "bom" matches all of them, so a consumer that needs
	// software packages asks for "bom:sbom" and is never handed a crypto BOM.
	KindBOM      = "bom"
	KindSBOM     = KindBOM + ":sbom"
	KindCBOM     = KindBOM + ":cbom"
	KindFindings = "findings"
	KindVEX      = "vex"

	CycloneDX = "cyclonedx"
	SPDX      = "spdx"
	SARIF     = "sarif"
	OpenVEX   = "openvex"
)

// Placeholders a planner puts into Args; the Engine stages only those that are used.
const (
	blobRef = "${blob}" // the resource's local blob, at /in/blob
	treeRef = "${tree}" // the blob unpacked as an archive, at /in/tree
)

// ErrNotApplicable is returned by Plan when the tool has nothing to do for a resource.
var ErrNotApplicable = errors.New("not applicable")

// Tool adapts one upstream tool: flags for the few options that matter to OCM, and a plan.
// Everything else goes to the tool unchanged, after `--`.
type Tool interface {
	Name() string // the tool, as in `ocx <tool> <verb>`; also names its evidence files
	Verb() string // what it does, e.g. scan, lint, merge
	Help() string
	Flags(fs *pflag.FlagSet)
	// Plan returns the command for r. It never runs anything and must return an argv list, not a shell string.
	Plan(r *Resource, p Params) (Run, error)
}

// Params are the parsed flags of a tool and everything after `--`.
type Params struct {
	Flags *pflag.FlagSet
	Extra []string
}

func (p Params) String(name string) string { s, _ := p.Flags.GetString(name); return s }

func (p Params) Strings(name string) []string { s, _ := p.Flags.GetStringSlice(name); return s }

// Run is a planned command: the upstream image and its arguments (the image's entrypoint is the tool).
type Run struct {
	Image      string
	Entrypoint string // overrides the image's entrypoint (kubescape's image starts a server)
	Args       []string
	Env        map[string]string
	Network    bool   // false: no network (the default); registry pulls and DB updates need true
	OKExit     []int  // exit codes that mean "ran fine", e.g. 1 for "found" (default: 0)
	Stdout     string // a file in /out that receives the tool's stdout, for tools without an output flag
	Outputs    []Output

	// Go runs in-process instead of a container (Image names the built-in, e.g. "builtin:merge-findings/1"):
	// a data transformation over stored evidence. It gets the resolved Args (host paths) and the dir to write the outputs to.
	Go      func(args []string, out string) error
	Derived bool // the outputs are computed from other evidence: stored, but never an input of a transformer
}

// Output is a file the tool writes to /out. It is stored as evidence if it parses as Format.
type Output struct {
	File     string        // name inside /out, e.g. findings.sarif
	Kind     string        // KindBOM (or KindSBOM, KindCBOM), KindFindings, KindVEX
	Format   string        // CycloneDX, SPDX, SARIF, OpenVEX
	ValidFor time.Duration // 0: never expires (an SBOM depends only on digest and tool version)
}

// Finder looks up stored evidence for a resource.
type Finder interface {
	// Find returns the newest valid file of kind, preferring formats in the given order.
	Find(r *Resource, kind string, formats []string) (Entry, bool)
	// FindFrom is Find restricted to the files one tool wrote.
	FindFrom(r *Resource, tool, kind string, formats []string) (Entry, bool)
	// FindAll returns the newest valid, non-derived file of kind per tool.
	FindAll(r *Resource, kind string, formats []string) []Entry
}

// Resource is what a planner sees.
type Resource struct {
	Component, Version string
	Name, Type         string
	Identity           map[string]string // name plus extraIdentity
	OCIRef             string            // registry reference, "" for resources without one
	PlainHTTP          bool              // the registry of OCIRef speaks plain HTTP
	Digest             string            // algorithm:value from the descriptor, "" if none
	Evidence           Finder
	Content            func() (io.ReadCloser, error) // the local blob of the resource, nil if it has none
	Sources            []*Resource                   // what the resource's srcRefs point at, with their own evidence
	Siblings           []*Resource                   // the other resources of the component version, for tools that import what a pipeline stored next to a resource
	Labels             map[string]json.RawMessage    // the resource's labels, by name

	inputs *inputs
}

// inputs are the stored files a plan asked for. A placeholder ${in:N} stands for entry N.
type inputs struct{ list []input }

type input struct {
	kind  string
	entry Entry
	ok    bool
}

// name is the staged file's base name: the profile if the kind has one ("sbom" for "bom:sbom").
func (i input) name() string {
	_, p, ok := strings.Cut(i.kind, ":")
	if !ok {
		return i.kind
	}
	return p
}

func (r *Resource) reg() *inputs {
	if r.inputs == nil {
		r.inputs = &inputs{}
	}
	return r.inputs
}

func (r *Resource) placeholder(i input) string {
	reg := r.reg()
	reg.list = append(reg.list, i)
	return fmt.Sprintf("${in:%d}", len(reg.list)-1)
}

// AddSource links a source (a resource of type "source") the resource was built from; their
// placeholders share one registry, so a plan can use the sources' evidence too.
func (r *Resource) AddSource(s *Resource) {
	s.inputs = r.reg()
	r.Sources = append(r.Sources, s)
}

// Dir names the resource's evidence dir: its name plus -k=v per extra identity key (not name and version), sorted.
func (r *Resource) Dir() string {
	parts := []string{r.Name}
	for _, k := range slices.Sorted(maps.Keys(r.Identity)) {
		if k != "name" && k != "version" { // the version is the component version's, already in the evidence path
			parts = append(parts, k+"="+r.Identity[k])
		}
	}
	return strings.Join(parts, "-")
}

// Has reports whether valid evidence of kind in one of formats is stored. It costs nothing, so planners use it to decide.
func (r *Resource) Has(kind string, formats ...string) bool {
	if r.Evidence == nil {
		return false
	}
	_, ok := r.Evidence.Find(r, kind, formats)
	return ok
}

// Input is a placeholder for the newest stored file of kind (formats in order of preference), staged read-only
// only if it ends up in Args. Check Has first: without evidence the run fails when staging.
func (r *Resource) Input(kind string, formats ...string) string {
	var i input
	i.kind = kind
	if r.Evidence != nil {
		i.entry, i.ok = r.Evidence.Find(r, kind, formats)
	}
	return r.placeholder(i)
}

// HasFrom reports whether valid evidence of kind that the named tool wrote is stored.
func (r *Resource) HasFrom(tool, kind string, formats ...string) bool {
	if r.Evidence == nil {
		return false
	}
	_, ok := r.Evidence.FindFrom(r, tool, kind, formats)
	return ok
}

// InputFrom is Input restricted to the files one tool wrote: the caller names the source, nothing is picked implicitly.
func (r *Resource) InputFrom(tool, kind string, formats ...string) string {
	i := input{kind: kind}
	if r.Evidence != nil {
		i.entry, i.ok = r.Evidence.FindFrom(r, tool, kind, formats)
	}
	return r.placeholder(i)
}

// Inputs is one placeholder per tool that has valid, non-derived evidence of kind (the newest each).
func (r *Resource) Inputs(kind string, formats ...string) []string {
	if r.Evidence == nil {
		return nil
	}
	var out []string
	for _, e := range r.Evidence.FindAll(r, kind, formats) {
		out = append(out, r.placeholder(input{kind: kind, entry: e, ok: true}))
	}
	return out
}

// HasSBOM reports whether a valid SBOM in one of formats is stored.
func (r *Resource) HasSBOM(formats ...string) bool { return r.Has(KindSBOM, formats...) }

// SBOM is a placeholder for the stored SBOM (formats in order of preference).
func (r *Resource) SBOM(formats ...string) string { return r.Input(KindSBOM, formats...) }

// Blob is a placeholder for the downloaded resource, staged only if it ends up in Args.
func (r *Resource) Blob() string { return blobRef }

// Tree is a placeholder for the downloaded resource unpacked as a tar(.gz) archive into a directory.
func (r *Resource) Tree() string { return treeRef }
