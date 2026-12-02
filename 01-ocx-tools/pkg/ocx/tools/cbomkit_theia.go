package tools

import (
	"github.com/spf13/pflag"

	"ocm.software/ocm-proofpack/01-ocx-tools/pkg/ocx"
)

// CbomkitTheia lists the cryptographic assets in files: certificates, keys, TLS and java.security settings.
type CbomkitTheia struct{}

func (CbomkitTheia) Name() string { return "cbomkit-theia" }
func (CbomkitTheia) Verb() string { return "cbom" }
func (CbomkitTheia) Help() string {
	return "cryptographic bill of materials of unpacked files (CycloneDX 1.6 CBOM)"
}
func (CbomkitTheia) Flags(fs *pflag.FlagSet) {}

func (CbomkitTheia) Plan(r *ocx.Resource, _ ocx.Params) (ocx.Run, error) {
	if !isTree(r) {
		return ocx.Run{}, ocx.ErrNotApplicable
	}
	return ocx.Run{
		Image:   ExtrasImage,
		Args:    []string{"cbomkit-theia", "dir", r.Tree()},
		Stdout:  "cbom.cdx.json",
		Outputs: []ocx.Output{{File: "cbom.cdx.json", Kind: ocx.KindCBOM, Format: ocx.CycloneDX}},
	}, nil
}
