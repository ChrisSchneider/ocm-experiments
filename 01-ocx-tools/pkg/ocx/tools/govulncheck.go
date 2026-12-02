package tools

import (
	"time"

	"github.com/spf13/pflag"

	"ocm.software/ocm-proofpack/01-ocx-tools/pkg/ocx"
)

// Govulncheck finds the Go vulnerabilities a binary is actually affected by, as OpenVEX.
type Govulncheck struct{}

func (Govulncheck) Name() string { return "govulncheck" }
func (Govulncheck) Verb() string { return "vex" }
func (Govulncheck) Help() string {
	return "which Go vulnerabilities a binary is affected by (OpenVEX, binary mode)"
}
func (Govulncheck) Flags(fs *pflag.FlagSet) {}

func (Govulncheck) Plan(r *ocx.Resource, _ ocx.Params) (ocx.Run, error) {
	if r.Type != "executable" {
		return ocx.Run{}, ocx.ErrNotApplicable
	}
	return ocx.Run{
		Image:   ExtrasImage,
		Args:    []string{"govulncheck", "-mode=binary", "-format", "openvex", r.Blob()},
		Stdout:  "vex.json",
		OKExit:  []int{0, 3}, // 3: vulnerabilities found
		Network: true,        // the Go vulnerability database
		Outputs: []ocx.Output{{File: "vex.json", Kind: ocx.KindVEX, Format: ocx.OpenVEX, ValidFor: 24 * time.Hour}},
	}, nil
}
