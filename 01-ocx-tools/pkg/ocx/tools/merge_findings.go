package tools

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/spf13/pflag"

	"ocm.software/ocm-proofpack/01-ocx-tools/pkg/ocx"
)

// MergeFindings is the one built-in transformer: it reads the stored findings of every tool for a
// resource and writes a new, de-duplicated SARIF. The raw evidence stays as it is. A finding is the
// same finding when its vulnerability id (the CVE of an alias group) and its package are the same;
// each merged result lists the tools that reported it.
// shortcut: packages are read from the messages of trivy, osv-scanner and grype, not from purls; add
// an extractor per tool when another scanner joins, or key on purls once the tools write them.
type MergeFindings struct{}

func (MergeFindings) Name() string { return "sarif" }
func (MergeFindings) Verb() string { return "merge" }
func (MergeFindings) Help() string {
	return "de-duplicate the stored findings of all tools into one SARIF (the raw evidence is kept)"
}
func (MergeFindings) Flags(fs *pflag.FlagSet) {}

func (MergeFindings) Plan(r *ocx.Resource, _ ocx.Params) (ocx.Run, error) {
	files := r.Inputs(ocx.KindFindings, ocx.SARIF)
	if len(files) < 2 {
		return ocx.Run{}, ocx.ErrNotApplicable
	}
	return ocx.Run{
		Image:   "builtin:merge-findings/1",
		Args:    files,
		Go:      mergeFindings,
		Derived: true,
		Outputs: []ocx.Output{{File: "findings.sarif", Kind: ocx.KindFindings, Format: ocx.SARIF, ValidFor: 24 * time.Hour}},
	}, nil
}

var (
	pkgRes = []*regexp.Regexp{
		regexp.MustCompile(`Package: (\S+)\s+Installed Version: (\S+)`),      // trivy
		regexp.MustCompile(`Package '([^'@]+)@([^']+)'`),                     // osv-scanner
		regexp.MustCompile(`package: ([^,\s]+), version ([^\s]+) was found`), // grype
	}
	idRe = regexp.MustCompile(`CVE-\d{4}-\d+|GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}|GO-\d{4}-\d+`)
	rank = map[string]int{"none": 0, "note": 1, "warning": 2, "error": 3}
)

type finding struct {
	result  map[string]any
	rule    map[string]any
	tools   []string
	aliases []string
	pkg     string
}

func mergeFindings(files []string, out string) error {
	var order []string
	byKey := map[string]*finding{}
	for _, path := range files {
		tool := filepath.Base(path)
		if m, ok := ocx.ReadMeta(path); ok {
			tool = m.Tool
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var doc struct {
			Runs []struct {
				Tool struct {
					Driver struct {
						Rules []map[string]any `json:"rules"`
					} `json:"driver"`
				} `json:"tool"`
				Results []map[string]any `json:"results"`
			} `json:"runs"`
		}
		if err := json.Unmarshal(data, &doc); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		for _, run := range doc.Runs {
			rules := map[string]map[string]any{}
			for _, rule := range run.Tool.Driver.Rules {
				id, _ := rule["id"].(string)
				rules[id] = rule
			}
			for _, res := range run.Results {
				id, _ := res["ruleId"].(string)
				msg := messageOf(res)
				pkg := packageOf(msg)
				aliases := aliasesOf(id, msg, rules[id])
				canon := canonical(id, aliases)
				key := canon + "|" + strings.ToLower(pkg)
				f := byKey[key]
				if f == nil {
					f = &finding{result: res, rule: rules[id], pkg: pkg}
					byKey[key] = f
					order = append(order, key)
				}
				if !slices.Contains(f.tools, tool) {
					f.tools = append(f.tools, tool)
				}
				for _, a := range append(aliases, id) {
					if a != canon && !slices.Contains(f.aliases, a) {
						f.aliases = append(f.aliases, a)
					}
				}
				if rank[levelOf(res)] > rank[levelOf(f.result)] {
					f.result["level"] = levelOf(res)
				}
			}
		}
	}

	var results, rules []any
	seenRule := map[string]bool{}
	for _, key := range order {
		f := byKey[key]
		canon, _, _ := strings.Cut(key, "|")
		res := clone(f.result)
		res["ruleId"] = canon
		delete(res, "ruleIndex") // the rule list is rebuilt below
		props, _ := res["properties"].(map[string]any)
		if props == nil {
			props = map[string]any{}
		}
		props["tools"], props["aliases"], props["package"] = f.tools, f.aliases, f.pkg
		res["properties"] = props
		results = append(results, res)
		if !seenRule[canon] && f.rule != nil {
			rule := clone(f.rule)
			rule["id"] = canon
			rules = append(rules, rule)
			seenRule[canon] = true
		}
	}
	merged := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []any{map[string]any{
			"tool":    map[string]any{"driver": map[string]any{"name": "ocx merge-findings", "rules": rules}},
			"results": results,
		}},
	}
	b, err := json.MarshalIndent(merged, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(out, "findings.sarif"), b, 0o644)
}

func clone(m map[string]any) map[string]any {
	c := make(map[string]any, len(m))
	for k, v := range m {
		c[k] = v
	}
	return c
}

func messageOf(res map[string]any) string {
	m, _ := res["message"].(map[string]any)
	s, _ := m["text"].(string)
	return s
}

func levelOf(res map[string]any) string {
	if l, _ := res["level"].(string); l != "" {
		return l
	}
	return "warning"
}

func packageOf(msg string) string {
	for _, re := range pkgRes {
		if m := re.FindStringSubmatch(msg); m != nil {
			return m[1] + "@" + m[2]
		}
	}
	return ""
}

// aliasesOf are the other ids of the same vulnerability: those named in the message and in the rule.
func aliasesOf(id, msg string, rule map[string]any) []string {
	var out []string
	add := func(a string) {
		if a != id && !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	for _, a := range idRe.FindAllString(msg, -1) {
		add(a)
	}
	if ids, ok := rule["deprecatedIds"].([]any); ok {
		for _, a := range ids {
			if s, ok := a.(string); ok {
				add(s)
			}
		}
	}
	return out
}

// canonical prefers the CVE of an alias group, so GHSA and CVE reports of one vulnerability meet.
func canonical(id string, aliases []string) string {
	if strings.HasPrefix(id, "CVE-") {
		return id
	}
	for _, a := range aliases {
		if strings.HasPrefix(a, "CVE-") {
			return a
		}
	}
	return id
}
