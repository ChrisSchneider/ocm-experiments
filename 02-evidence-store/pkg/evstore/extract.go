package evstore

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

type pkg struct{ PURL, Name, Version, License string }

// extractPackages lists what a CycloneDX or SPDX document says is inside a subject.
func extractPackages(body []byte, format string) ([]pkg, error) {
	var out []pkg
	switch format {
	case "cyclonedx":
		var d struct {
			Components []struct {
				Name, Version, PURL string
				Licenses            []struct{ License struct{ ID, Name string } }
			}
		}
		if err := json.Unmarshal(body, &d); err != nil {
			return nil, err
		}
		for _, c := range d.Components {
			l := ""
			if len(c.Licenses) > 0 {
				l = c.Licenses[0].License.ID + c.Licenses[0].License.Name
			}
			out = append(out, pkg{c.PURL, c.Name, c.Version, l})
		}
	case "spdx":
		var d struct {
			Packages []struct {
				Name, VersionInfo, LicenseConcluded string
				ExternalRefs                        []struct{ ReferenceType, ReferenceLocator string }
			}
		}
		if err := json.Unmarshal(body, &d); err != nil {
			return nil, err
		}
		for _, p := range d.Packages {
			purl := ""
			for _, r := range p.ExternalRefs {
				if r.ReferenceType == "purl" {
					purl = r.ReferenceLocator
				}
			}
			out = append(out, pkg{purl, p.Name, p.VersionInfo, p.LicenseConcluded})
		}
	default:
		return nil, fmt.Errorf("no packages in %s", format)
	}
	return out, nil
}

type finding struct{ Kind, Key, Severity, Package, Title string }

var (
	pkgRe  = regexp.MustCompile(`(?i)\bpackage: ([^,\s]+)`) // trivy: "Package: openssl", grype: "deb package: openssl, version 3.0.1"
	vulnRe = regexp.MustCompile(`^(CVE|GHSA|GO|OSV|PYSEC|RUSTSEC)-`)
)

// extractFindings reads SARIF results. shortcut: kind is "vulnerability" for advisory ids and "other" for the rest;
// per-tool rule mapping (secret, misconfig, license, eol) comes when a second kind is needed in the model.
func extractFindings(body []byte) ([]finding, error) {
	var d struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID         string
						Properties map[string]any
					}
				}
			}
			Results []struct {
				RuleID    string `json:"ruleId"`
				Level     string
				Message   struct{ Text string }
				Locations []struct {
					PhysicalLocation struct{ ArtifactLocation struct{ URI string } }
				}
			}
		}
	}
	if err := json.Unmarshal(body, &d); err != nil {
		return nil, err
	}
	var out []finding
	for _, run := range d.Runs {
		sev := map[string]string{}
		for _, r := range run.Tool.Driver.Rules {
			sev[r.ID] = ruleSeverity(r.Properties)
		}
		for _, r := range run.Results {
			f := finding{Kind: "other", Key: r.RuleID, Severity: sev[r.RuleID], Title: strings.SplitN(strings.TrimSpace(r.Message.Text), "\n", 2)[0]}
			if vulnRe.MatchString(r.RuleID) {
				f.Kind = "vulnerability"
			}
			if f.Severity == "" {
				f.Severity = map[string]string{"error": "high", "warning": "medium"}[r.Level]
				if f.Severity == "" {
					f.Severity = "low"
				}
			}
			if m := pkgRe.FindStringSubmatch(r.Message.Text); m != nil {
				f.Package = normPackage(m[1])
			} else if len(r.Locations) > 0 {
				f.Package = normPackage(r.Locations[0].PhysicalLocation.ArtifactLocation.URI)
			}
			out = append(out, f)
		}
	}
	return out, nil
}

func ruleSeverity(p map[string]any) string {
	var score float64
	switch s := p["security-severity"].(type) {
	case string:
		score, _ = strconv.ParseFloat(s, 64)
	case float64:
		score = s
	}
	switch {
	case score >= 9:
		return "critical"
	case score >= 7:
		return "high"
	case score >= 4:
		return "medium"
	case score > 0:
		return "low"
	}
	if tags, ok := p["tags"].([]any); ok {
		for _, t := range tags {
			if s := strings.ToLower(fmt.Sprint(t)); s == "critical" || s == "high" || s == "medium" || s == "low" {
				return s
			}
		}
	}
	return ""
}

// normPackage reduces a package reference to its lower-case name, so the same package reported by two tools is one finding:
// "pkg:deb/debian/OpenSSL@3.0.1?arch=amd64" and "openssl@3.0.1" both become "openssl".
func normPackage(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if strings.HasPrefix(s, "pkg:") {
		s = s[strings.LastIndex(s, "/")+1:]
	}
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndex(s, "@"); i > 0 {
		s = s[:i]
	}
	return s
}
