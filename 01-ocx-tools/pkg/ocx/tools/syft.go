package tools

import (
	"github.com/spf13/pflag"

	"ocm.software/ocm-proofpack/01-ocx-tools/pkg/ocx"
)

const syftImage = "anchore/syft:v1.57.2"

// Syft writes a CycloneDX SBOM. An SBOM depends only on the digest and the tool version, so it never expires.
type Syft struct{}

func (Syft) Name() string            { return "syft" }
func (Syft) Verb() string            { return "sbom" }
func (Syft) Help() string            { return "SBOM of an image (CycloneDX), stored once and scanned repeatedly" }
func (Syft) Flags(fs *pflag.FlagSet) {}

func (Syft) Plan(r *ocx.Resource, _ ocx.Params) (ocx.Run, error) {
	if r.Type != "ociImage" || r.OCIRef == "" {
		return ocx.Run{}, ocx.ErrNotApplicable
	}
	env := map[string]string{"SYFT_CHECK_FOR_APP_UPDATE": "false"}
	for k, v := range envIf(r.PlainHTTP, "SYFT_REGISTRY_INSECURE_USE_HTTP", "true") {
		env[k] = v
	}
	return ocx.Run{
		Image:   syftImage,
		Args:    []string{"scan", "registry:" + r.OCIRef, "-o", "cyclonedx-json=/out/sbom.cdx.json"},
		Env:     env,
		Network: true,
		Outputs: []ocx.Output{{File: "sbom.cdx.json", Kind: ocx.KindSBOM, Format: ocx.CycloneDX}},
	}, nil
}
