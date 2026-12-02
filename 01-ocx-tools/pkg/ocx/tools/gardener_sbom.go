package tools

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/pflag"

	"ocm.software/ocm-proofpack/01-ocx-tools/pkg/ocx"
)

// GardenerSBOM imports the SBOM that Gardener's pipeline (cc-utils, sbom/README.md) stored as a sibling
// resource of an image: same name, extraIdentity sbom-format "cyclonedx-1.6" or "spdx-2.3", plus the image's
// platform keys. Its labels (gardener.cloud/sbom/*) only record where it came from. Nothing runs: the document
// is copied into the evidence store, so grype and trivy scan it instead of pulling the image.
// shortcut: SBOMs stored as OCI referrers only (no sibling resource) are not found; add a referrers lookup for them.
type GardenerSBOM struct{}

func (GardenerSBOM) Name() string { return "gardener" }
func (GardenerSBOM) Verb() string { return "import" }
func (GardenerSBOM) Help() string {
	return "import the SBOM Gardener's pipeline stored as a sibling resource of an image (CycloneDX or SPDX)"
}
func (GardenerSBOM) Flags(fs *pflag.FlagSet) {}

// bomFormats maps Gardener's extraIdentity sbom-format to the format and file name ocx stores.
var bomFormats = []struct{ prefix, format, file string }{
	{"cyclonedx", ocx.CycloneDX, "sbom.cdx.json"},
	{"spdx", ocx.SPDX, "sbom.spdx.json"},
}

func (GardenerSBOM) Plan(r *ocx.Resource, _ ocx.Params) (ocx.Run, error) {
	if !isImage(r) {
		return ocx.Run{}, ocx.ErrNotApplicable
	}
	found := map[string]*ocx.Resource{} // file -> the sibling resource holding it
	var outputs []ocx.Output
	var ids []string
	for _, bf := range bomFormats {
		for _, s := range r.Siblings {
			if !isSBOMOf(s, r) || !strings.HasPrefix(s.Identity["sbom-format"], bf.prefix) || s.Content == nil {
				continue
			}
			found[bf.file] = s
			outputs = append(outputs, ocx.Output{File: bf.file, Kind: ocx.KindSBOM, Format: bf.format}) // an SBOM never expires
			ids = append(ids, bf.file+"="+cmpDigest(s))                                                 // part of the run's cache key: a replaced SBOM is imported again
			break
		}
	}
	if len(outputs) == 0 {
		return ocx.Run{}, ocx.ErrNotApplicable
	}
	return ocx.Run{
		Image:   "builtin:gardener-sbom/1",
		Args:    ids,
		Outputs: outputs,
		Go: func(_ []string, out string) error {
			for file, s := range found {
				rc, err := s.Content()
				if err != nil {
					return fmt.Errorf("reading the SBOM resource %s: %w", s.Dir(), err)
				}
				f, err := os.Create(filepath.Join(out, file))
				if err == nil {
					_, err = io.Copy(f, rc)
					if cerr := f.Close(); err == nil {
						err = cerr
					}
				}
				rc.Close()
				if err != nil {
					return err
				}
			}
			return nil
		},
	}, nil
}

// isSBOMOf reports whether s is an SBOM resource of image: the same name, an sbom-format, and every platform key of the image.
func isSBOMOf(s, image *ocx.Resource) bool {
	if s == image || s.Name != image.Name || s.Identity["sbom-format"] == "" {
		return false
	}
	for k, v := range image.Identity {
		if k == "version" || k == "sbom-format" || k == "cbom-format" {
			continue
		}
		if s.Identity[k] != v {
			return false
		}
	}
	return true
}

func cmpDigest(s *ocx.Resource) string {
	if s.Digest != "" {
		return s.Digest
	}
	return "no-digest"
}
