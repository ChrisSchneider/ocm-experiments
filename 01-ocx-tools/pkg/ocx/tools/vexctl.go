package tools

import (
	"errors"
	"time"

	"github.com/spf13/pflag"

	"ocm.software/ocm-proofpack/01-ocx-tools/pkg/ocx"
)

// Vexctl removes the findings a VEX document says do not affect the resource.
type Vexctl struct{}

func (Vexctl) Name() string { return "vexctl" }
func (Vexctl) Verb() string { return "filter" }
func (Vexctl) Help() string {
	return "apply the VEX statements one tool wrote to the findings another tool wrote (SARIF): --findings <tool> --vex <tool>"
}

func (Vexctl) Flags(fs *pflag.FlagSet) {
	fs.String("findings", "", "the tool whose stored findings to filter, e.g. trivy (required)")
	fs.String("vex", "", "the tool whose stored VEX statements to apply, e.g. govulncheck (required)")
}

func (Vexctl) Plan(r *ocx.Resource, p ocx.Params) (ocx.Run, error) {
	findings, vex := p.String("findings"), p.String("vex")
	if findings == "" || vex == "" {
		// nothing is picked implicitly: a VEX decides what counts as a finding, so say where it comes from
		return ocx.Run{}, errors.New("vexctl needs --findings <tool> and --vex <tool>: whose stored findings to filter and whose VEX statements to apply (see `ocx ls`)")
	}
	if !r.HasFrom(findings, ocx.KindFindings, ocx.SARIF) || !r.HasFrom(vex, ocx.KindVEX, ocx.OpenVEX) {
		return ocx.Run{}, ocx.ErrNotApplicable
	}
	return ocx.Run{
		Image:   ExtrasImage,
		Args:    []string{"vexctl", "filter", r.InputFrom(findings, ocx.KindFindings, ocx.SARIF), r.InputFrom(vex, ocx.KindVEX, ocx.OpenVEX)},
		Stdout:  "findings.sarif",
		Derived: true,
		Outputs: []ocx.Output{{File: "findings.sarif", Kind: ocx.KindFindings, Format: ocx.SARIF, ValidFor: 24 * time.Hour}},
	}, nil
}
