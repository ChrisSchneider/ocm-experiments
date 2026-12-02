package tools

import (
	"time"

	"github.com/spf13/pflag"

	"ocm.software/ocm-proofpack/01-ocx-tools/pkg/ocx"
)

const grypeImage = "anchore/grype:v0.122.1"

// Grype finds vulnerabilities, preferably in a stored SBOM (no image pull).
type Grype struct{}

func (Grype) Name() string            { return "grype" }
func (Grype) Verb() string            { return "scan" }
func (Grype) Help() string            { return "vulnerabilities (SARIF); scans a stored SBOM when there is one" }
func (Grype) Flags(fs *pflag.FlagSet) {}

func (Grype) Plan(r *ocx.Resource, _ ocx.Params) (ocx.Run, error) {
	run := ocx.Run{Image: grypeImage, Network: true, // the vuln DB update needs it
		Env:     map[string]string{"GRYPE_CHECK_FOR_APP_UPDATE": "false"},
		Outputs: []ocx.Output{{File: "findings.sarif", Kind: ocx.KindFindings, Format: ocx.SARIF, ValidFor: 24 * time.Hour}}}
	common := []string{"--by-cve", "-o", "sarif", "--file", "/out/findings.sarif"}
	switch {
	case r.HasSBOM(ocx.CycloneDX, ocx.SPDX):
		run.Args = append([]string{"sbom:" + r.SBOM(ocx.CycloneDX, ocx.SPDX)}, common...)
	case r.Type == "ociImage" && r.OCIRef != "":
		run.Args = append([]string{"registry:" + r.OCIRef}, common...)
		for k, v := range envIf(r.PlainHTTP, "GRYPE_REGISTRY_INSECURE_USE_HTTP", "true") {
			run.Env[k] = v
		}
	default:
		return ocx.Run{}, ocx.ErrNotApplicable
	}
	return run, nil
}
