package tools

import (
	"github.com/spf13/pflag"

	"ocm.software/ocm-proofpack/01-ocx-tools/pkg/ocx"
)

const gomodImage = "cyclonedx/cyclonedx-gomod:v1.12.0"

// CycloneDXGomod writes the SBOM of a Go module from its sources.
type CycloneDXGomod struct{}

func (CycloneDXGomod) Name() string { return "cyclonedx-gomod" }
func (CycloneDXGomod) Verb() string { return "sbom" }
func (CycloneDXGomod) Help() string { return "SBOM of a Go module's sources (CycloneDX)" }
func (CycloneDXGomod) Flags(fs *pflag.FlagSet) {
	fs.String("main", ".", "the main package, relative to the module root")
}

func (CycloneDXGomod) Plan(r *ocx.Resource, p ocx.Params) (ocx.Run, error) {
	if r.Type != "source" && r.Type != "directory" {
		return ocx.Run{}, ocx.ErrNotApplicable
	}
	return ocx.Run{
		Image: gomodImage,
		Args:  []string{"app", "-json", "-main", p.String("main"), "-output", "/out/sbom.cdx.json", r.Tree()},
		// the image's GOPATH is on its read-only root: point Go's writable dirs to the tmpfs
		Env:     map[string]string{"GOPATH": "/tmp/go", "GOCACHE": "/tmp/gocache", "GOFLAGS": "-buildvcs=false"},
		Network: true, // module downloads
		Outputs: []ocx.Output{{File: "sbom.cdx.json", Kind: ocx.KindSBOM, Format: ocx.CycloneDX}},
	}, nil
}
