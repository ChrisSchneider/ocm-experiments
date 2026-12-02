package tools

import (
	"time"

	"github.com/spf13/pflag"

	"ocm.software/ocm-proofpack/01-ocx-tools/pkg/ocx"
)

const kubescapeImage = "quay.io/kubescape/kubescape-cli:v4.0.21"

// Kubescape checks a helm chart against its control frameworks.
type Kubescape struct{}

func (Kubescape) Name() string            { return "kubescape" }
func (Kubescape) Verb() string            { return "scan" }
func (Kubescape) Help() string            { return "security controls on a helm chart (SARIF)" }
func (Kubescape) Flags(fs *pflag.FlagSet) {}

func (Kubescape) Plan(r *ocx.Resource, _ ocx.Params) (ocx.Run, error) {
	if r.Type != "helmChart" {
		return ocx.Run{}, ocx.ErrNotApplicable
	}
	return ocx.Run{
		Image:   kubescapeImage,
		Args:    []string{"scan", r.Tree(), "--format", "sarif", "--output", "/out/findings.sarif"},
		Network: true, // downloads the control frameworks
		Outputs: []ocx.Output{{File: "findings.sarif", Kind: ocx.KindFindings, Format: ocx.SARIF, ValidFor: 24 * time.Hour}},
	}, nil
}
