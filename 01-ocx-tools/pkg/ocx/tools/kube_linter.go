package tools

import (
	"github.com/spf13/pflag"

	"ocm.software/ocm-proofpack/01-ocx-tools/pkg/ocx"
)

const kubeLinterImage = "stackrox/kube-linter:v0.8.3"

// KubeLinter checks the Kubernetes manifests of a helm chart.
type KubeLinter struct{}

func (KubeLinter) Name() string            { return "kube-linter" }
func (KubeLinter) Verb() string            { return "lint" }
func (KubeLinter) Help() string            { return "misconfigurations in a helm chart (SARIF)" }
func (KubeLinter) Flags(fs *pflag.FlagSet) {}

func (KubeLinter) Plan(r *ocx.Resource, _ ocx.Params) (ocx.Run, error) {
	if r.Type != "helmChart" {
		return ocx.Run{}, ocx.ErrNotApplicable
	}
	return ocx.Run{
		Image:  kubeLinterImage,
		Args:   []string{"lint", r.Tree(), "--format", "sarif", "--output", "/out/findings.sarif"},
		OKExit: []int{0, 1}, // 1 means "found"
		// no network and no expiry: the checks ship with the tool version
		Outputs: []ocx.Output{{File: "findings.sarif", Kind: ocx.KindFindings, Format: ocx.SARIF}},
	}, nil
}
