package tools

import (
	"github.com/spf13/pflag"

	"ocm.software/ocm-proofpack/01-ocx-tools/pkg/ocx"
)

const cdxCLI = "cyclonedx/cyclonedx-cli:0.33.1"

// MergeCycloneDX merges the SBOMs of a resource and of the sources it was built from into one.
type MergeCycloneDX struct{}

func (MergeCycloneDX) Name() string { return "cyclonedx" }
func (MergeCycloneDX) Verb() string { return "merge" }
func (MergeCycloneDX) Help() string {
	return "merge the SBOMs of a resource and its sources into one (CycloneDX)"
}
func (MergeCycloneDX) Flags(fs *pflag.FlagSet) {}

func (MergeCycloneDX) Plan(r *ocx.Resource, _ ocx.Params) (ocx.Run, error) {
	files := r.Inputs(ocx.KindSBOM, ocx.CycloneDX)
	for _, s := range r.Sources {
		files = append(files, s.Inputs(ocx.KindSBOM, ocx.CycloneDX)...)
	}
	if len(files) < 2 {
		return ocx.Run{}, ocx.ErrNotApplicable
	}
	args := append([]string{"merge", "--input-files"}, files...)
	return ocx.Run{
		Image:   cdxCLI,
		Args:    append(args, "--output-file", "/out/sbom.cdx.json", "--output-format", "json", "--output-version", "v1_6"),
		Env:     map[string]string{"DOTNET_SYSTEM_GLOBALIZATION_INVARIANT": "1"},
		Derived: true,
		Outputs: []ocx.Output{{File: "sbom.cdx.json", Kind: ocx.KindSBOM, Format: ocx.CycloneDX}},
	}, nil
}
