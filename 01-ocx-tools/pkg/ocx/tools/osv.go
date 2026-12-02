package tools

import (
	"time"

	"github.com/spf13/pflag"

	"ocm.software/ocm-proofpack/01-ocx-tools/pkg/ocx"
)

const osvImage = "ghcr.io/google/osv-scanner:v2.7.1"

// OSVScanner finds vulnerabilities with the OSV database, in a stored SBOM or in unpacked sources.
type OSVScanner struct{}

func (OSVScanner) Name() string { return "osv-scanner" }
func (OSVScanner) Verb() string { return "scan" }
func (OSVScanner) Help() string {
	return "vulnerabilities from OSV (SARIF): scans a stored SBOM, or unpacked sources"
}
func (OSVScanner) Flags(fs *pflag.FlagSet) {}

func (OSVScanner) Plan(r *ocx.Resource, _ ocx.Params) (ocx.Run, error) {
	common := []string{"scan", "source", "--format", "sarif", "--output-file", "/out/findings.sarif"}
	run := ocx.Run{Image: osvImage, Network: true, // the OSV API
		OKExit:  []int{0, 1}, // 1 means "found"
		Outputs: []ocx.Output{{File: "findings.sarif", Kind: ocx.KindFindings, Format: ocx.SARIF, ValidFor: 24 * time.Hour}}}
	switch {
	case r.HasSBOM(ocx.CycloneDX, ocx.SPDX): // the file name has to say what it is: sbom.cdx.json
		run.Args = append(common, "-L", r.SBOM(ocx.CycloneDX, ocx.SPDX))
	case isTree(r):
		run.Args = append(common, "-r", r.Tree())
	default:
		return ocx.Run{}, ocx.ErrNotApplicable
	}
	return run, nil
}
