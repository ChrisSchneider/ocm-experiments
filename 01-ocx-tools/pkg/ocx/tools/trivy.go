package tools

import (
	"strings"
	"time"

	"github.com/spf13/pflag"

	"ocm.software/ocm-proofpack/01-ocx-tools/pkg/ocx"
)

const trivyImage = "aquasec/trivy:0.72.0"

// Trivy finds vulnerabilities, misconfigurations, secrets and licenses.
type Trivy struct{}

func (Trivy) Name() string { return "trivy" }
func (Trivy) Verb() string { return "scan" }
func (Trivy) Help() string {
	return "vulnerabilities, misconfigurations, secrets and licenses (SARIF); uses a stored SBOM when it can"
}
func (Trivy) Flags(fs *pflag.FlagSet) {
	fs.StringSlice("scanners", []string{"vuln"}, "what trivy looks for: vuln, misconfig, secret, license")
}

func (Trivy) Plan(r *ocx.Resource, p ocx.Params) (ocx.Run, error) {
	scanners := p.Strings("scanners")
	common := []string{"--scanners", strings.Join(scanners, ","), "--format", "sarif", "--output", "/out/findings.sarif"}
	run := ocx.Run{Image: trivyImage, Network: true, // registry pull and DB update
		Outputs: []ocx.Output{{File: "findings.sarif", Kind: ocx.KindFindings, Format: ocx.SARIF, ValidFor: 24 * time.Hour}}}
	switch {
	// `trivy sbom` cannot find misconfigurations or secrets, so those scanners need the image.
	case r.HasSBOM(ocx.CycloneDX, ocx.SPDX) && only(scanners, "vuln", "license"):
		run.Args = append(append([]string{"sbom"}, common...), r.SBOM(ocx.CycloneDX, ocx.SPDX))
	case r.Type == "ociImage" && r.OCIRef != "":
		args := append([]string{"image"}, common...)
		if r.PlainHTTP {
			args = append(args, "--insecure")
		}
		run.Args = append(args, r.OCIRef)
	case isTree(r):
		// charts, sources and directories: every scanner works on the unpacked files
		run.Args = append(append([]string{"fs"}, common...), r.Tree())
	case r.Type == "executable" || r.Type == "blob":
		// no registry reference: scan the downloaded file
		run.Args = append(append([]string{"rootfs"}, common...), r.Blob())
	default:
		return ocx.Run{}, ocx.ErrNotApplicable
	}
	return run, nil
}

func only(have []string, allowed ...string) bool {
	for _, h := range have {
		ok := false
		for _, a := range allowed {
			ok = ok || h == a
		}
		if !ok {
			return false
		}
	}
	return true
}
