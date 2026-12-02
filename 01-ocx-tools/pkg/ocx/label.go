package ocx

import (
	"encoding/json"
	"fmt"
	"slices"
)

// RunLabel declares on a resource which tools to run for it.
const RunLabel = "tools.ocm.software/run"

// LabelEntry is one label entry: {tool: trivy, verb: scan, scanners: [vuln, license]}. Every key except tool and
// verb is a flag of that tool; the verb can be left out for a tool that has only one.
type LabelEntry struct {
	Tool, Verb string
	Flags      map[string][]string
}

// reserved keys of a later slice: chaining entries with $ref.
var reserved = []string{"id", "input", "from"}

// ParseLabel reads a run label value: a list of entries with flat params.
func ParseLabel(value []byte) ([]LabelEntry, error) {
	var raw []map[string]any
	if err := json.Unmarshal(value, &raw); err != nil {
		return nil, fmt.Errorf("label %s: want a list of {tool: …, <flag>: …}: %w", RunLabel, err)
	}
	var out []LabelEntry
	for _, m := range raw {
		tool, _ := m["tool"].(string)
		if tool == "" {
			return nil, fmt.Errorf("label %s: an entry without a tool", RunLabel)
		}
		e := LabelEntry{Tool: tool, Flags: map[string][]string{}}
		for k, v := range m {
			if k == "tool" {
				continue
			}
			if k == "verb" {
				e.Verb, _ = v.(string)
				continue
			}
			if slices.Contains(reserved, k) {
				return nil, fmt.Errorf("label %s: tool %s: %q (chaining with $ref) is not supported yet", RunLabel, tool, k)
			}
			switch v := v.(type) {
			case []any:
				for _, x := range v {
					e.Flags[k] = append(e.Flags[k], fmt.Sprint(x))
				}
			case map[string]any:
				return nil, fmt.Errorf("label %s: tool %s: flag %s must be a scalar or a list", RunLabel, tool, k)
			default:
				e.Flags[k] = []string{fmt.Sprint(v)}
			}
		}
		out = append(out, e)
	}
	return out, nil
}
