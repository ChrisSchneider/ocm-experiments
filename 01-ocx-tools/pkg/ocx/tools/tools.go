// Package tools holds the adapters: one small planner per upstream tool.
// A planner only decides the command; it never runs anything.
package tools

import (
	"fmt"
	"slices"
	"strings"

	"ocm.software/ocm-proofpack/01-ocx-tools/pkg/ocx"
)

// ExtrasImage holds the tools that have no official image (govulncheck, vexctl, cbomkit-theia).
// It is built from images/extras.Dockerfile: `make images`. It has no entrypoint, so a plan starts with the tool name.
const ExtrasImage = "ocx-extras:1"

// All is every built-in tool.
func All() []ocx.Tool {
	return []ocx.Tool{Trivy{}, Syft{}, Grype{}, OSVScanner{}, CycloneDXGomod{}, MergeCycloneDX{}, KubeLinter{}, Kubescape{},
		Govulncheck{}, Vexctl{}, CbomkitTheia{}, GardenerSBOM{}, MergeFindings{}}
}

// Get returns the tool that does verb. An empty verb means the tool's only verb (as in a run label entry).
// A tool can have several verbs: each is its own entry in All with the same Name, and they share one `ocx <tool>` command.
func Get(name, verb string) (ocx.Tool, error) { return lookup(All(), name, verb) }

func lookup(all []ocx.Tool, name, verb string) (ocx.Tool, error) {
	var have []ocx.Tool
	var verbs []string
	for _, t := range all {
		if t.Name() == name {
			have = append(have, t)
			verbs = append(verbs, t.Verb())
		}
	}
	switch {
	case len(have) == 0:
		return nil, fmt.Errorf("unknown tool %q (have %s)", name, names(all))
	case verb == "" && len(have) == 1:
		return have[0], nil
	case verb == "":
		return nil, fmt.Errorf("tool %s has several verbs (%s): name one", name, strings.Join(verbs, ", "))
	}
	for _, t := range have {
		if t.Verb() == verb {
			return t, nil
		}
	}
	return nil, fmt.Errorf("tool %s has no verb %q (have %s)", name, verb, strings.Join(verbs, ", "))
}

// Names lists the distinct tool names, for error messages.
func Names() string { return names(All()) }

func names(all []ocx.Tool) string {
	var n []string
	for _, t := range all {
		if !slices.Contains(n, t.Name()) {
			n = append(n, t.Name())
		}
	}
	return strings.Join(n, ", ")
}

// Resource types ocx knows how to unpack (a tar or tar.gz blob) into a directory.
var treeTypes = []string{"helmChart", "directory", "source"}

func isTree(r *ocx.Resource) bool { return slices.Contains(treeTypes, r.Type) }

func isImage(r *ocx.Resource) bool { return r.Type == "ociImage" && r.OCIRef != "" }

// envIf is the env map with one entry if cond holds, for HTTP registries (local tests) that need a switch per tool.
func envIf(cond bool, k, v string) map[string]string {
	if !cond {
		return nil
	}
	return map[string]string{k: v}
}
