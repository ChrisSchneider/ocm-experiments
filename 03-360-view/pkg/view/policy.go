package view

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"sigs.k8s.io/yaml"
)

// A Policy is a CEL condition that returns the offending items (empty list = ok). Title, statement and params come from the OSCAL control it names.
//
//	control: software-vulnerabilities   # OSCAL control id in controls/
//	applies: 'true'                     # CEL over `component`
//	requires: [evidence.findings]       # valid evidence of a kind, or an input (resources, support), that must exist: else "not checked"
//	condition: findings.filter(...)     # CEL over component, findings, packages, resources, evidence, support, params, now
//	inconclusive: packages.filter(...)  # optional: items that could not be evaluated; if nothing offends but some are left, the result is "not checked"
type Policy struct {
	ID           string   `json:"id"`
	Control      string   `json:"control"`
	Title        string   `json:"title"`
	Applies      string   `json:"applies"`
	Requires     []string `json:"requires"`
	Condition    string   `json:"condition"`
	Inconclusive string   `json:"inconclusive"`

	statement string
	params    map[string]any
	applies   cel.Program
	cond      cel.Program
	incon     cel.Program
}

// Control is the part of an OSCAL catalog control the view needs.
type Control struct {
	ID, Title, Statement string
	Params               map[string]any
}

type catalog struct {
	Catalog struct {
		Controls []struct {
			ID     string `json:"id"`
			Title  string `json:"title"`
			Params []struct {
				ID     string   `json:"id"`
				Values []string `json:"values"`
			} `json:"params"`
			Parts []struct {
				Name  string `json:"name"`
				Prose string `json:"prose"`
			} `json:"parts"`
		} `json:"controls"`
	} `json:"catalog"`
}

// LoadControls reads every *.oscal.yaml in dir.
func LoadControls(dir string) (map[string]Control, error) {
	files, _ := filepath.Glob(filepath.Join(dir, "*.oscal.yaml"))
	out := map[string]Control{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		var c catalog
		if err := yaml.Unmarshal(b, &c); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		for _, ct := range c.Catalog.Controls {
			k := Control{ID: ct.ID, Title: ct.Title, Params: map[string]any{}}
			for _, p := range ct.Parts {
				if p.Name == "statement" {
					k.Statement = strings.Join(strings.Fields(p.Prose), " ")
				}
			}
			for _, p := range ct.Params {
				k.Params[strings.ReplaceAll(p.ID, "-", "_")] = paramValue(p.Values)
			}
			out[ct.ID] = k
		}
	}
	return out, nil
}

// paramValue: ["LOW=120", ...] is a map (keys lower-cased, like 02's severities), a single number is a number, else a list.
func paramValue(vs []string) any {
	if len(vs) > 0 && strings.Contains(vs[0], "=") {
		m := map[string]any{}
		for _, v := range vs {
			k, val, _ := strings.Cut(v, "=")
			m[strings.ToLower(k)] = num(val)
		}
		return m
	}
	if len(vs) == 1 {
		if n, err := strconv.ParseInt(vs[0], 10, 64); err == nil {
			return n
		}
	}
	l := make([]any, len(vs))
	for i, v := range vs {
		l[i] = v
	}
	return l
}

func num(s string) any {
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		return n
	}
	return s
}

var env = func() *cel.Env {
	e, err := cel.NewEnv(
		cel.Variable("component", cel.DynType), cel.Variable("findings", cel.DynType), cel.Variable("packages", cel.DynType),
		cel.Variable("resources", cel.DynType), cel.Variable("evidence", cel.DynType), cel.Variable("support", cel.DynType),
		cel.Variable("params", cel.DynType), cel.Variable("now", cel.TimestampType),
		cel.Function("days", cel.Overload("days_int", []*cel.Type{cel.IntType}, cel.DurationType,
			cel.UnaryBinding(func(a ref.Val) ref.Val {
				return types.Duration{Duration: time.Duration(a.(types.Int)) * 24 * time.Hour}
			}))))
	if err != nil {
		panic(err)
	}
	return e
}()

func compile(expr string) (cel.Program, error) {
	ast, iss := env.Compile(expr)
	if iss.Err() != nil {
		return nil, iss.Err()
	}
	return env.Program(ast)
}

// LoadPolicies reads policies/*.yaml and compiles them; a broken expression or an unknown control fails loudly at start-up.
func LoadPolicies(dir string, controls map[string]Control) ([]*Policy, error) {
	files, _ := filepath.Glob(filepath.Join(dir, "*.yaml"))
	slices.Sort(files)
	var out []*Policy
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		p := &Policy{}
		if err := yaml.Unmarshal(b, p); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		p.ID = strings.TrimSuffix(filepath.Base(f), ".yaml")
		if p.Control != "" {
			c, ok := controls[p.Control]
			if !ok {
				return nil, fmt.Errorf("%s: control %q not found in the OSCAL catalogs", f, p.Control)
			}
			if p.Title == "" {
				p.Title = c.Title
			}
			p.statement, p.params = c.Statement, c.Params
		}
		if p.Applies == "" {
			p.Applies = "true"
		}
		if p.applies, err = compile(p.Applies); err != nil {
			return nil, fmt.Errorf("%s: applies: %w", f, err)
		}
		if p.cond, err = compile(p.Condition); err != nil {
			return nil, fmt.Errorf("%s: condition: %w", f, err)
		}
		if p.Inconclusive != "" {
			if p.incon, err = compile(p.Inconclusive); err != nil {
				return nil, fmt.Errorf("%s: inconclusive: %w", f, err)
			}
		}
		out = append(out, p)
	}
	return out, nil
}

// States. NotChecked is a first-class result: missing evidence never reads as OK.
const (
	OK         = "ok"
	Failing    = "failing"
	NotChecked = "not-checked"
	NA         = "n/a"
)

type Result struct {
	ID, Title, Statement string
	State                string
	Offenders            []string `json:",omitempty"`
	Unknown              []string `json:",omitempty"`
	Reason               string   `json:",omitempty"`
}

func (p *Policy) eval(in map[string]any) Result {
	r := Result{ID: p.ID, Title: p.Title, Statement: p.statement}
	in["params"] = p.params
	if out, _, err := p.applies.Eval(in); err != nil || out.Value() != true {
		if err != nil {
			r.State, r.Reason = NotChecked, short(err.Error())
			return r
		}
		r.State = NA
		return r
	}
	for _, need := range p.Requires {
		if kind, ok := strings.CutPrefix(need, "evidence."); ok { // valid evidence of this kind exists
			if ev, _ := in["evidence"].(map[string]any); ev[kind] != nil {
				continue
			}
		} else if in[need] != nil { // an input that is only there if it could be read (resources, support)
			continue
		}
		r.State, r.Reason = NotChecked, "no valid "+strings.TrimPrefix(need, "evidence.")+" evidence"
		return r
	}
	out, _, err := p.cond.Eval(in)
	if err != nil {
		r.State, r.Reason = NotChecked, short(err.Error()) // a missing input is an evaluation error: inconclusive, never ok
		return r
	}
	var ok bool
	if r.Offenders, ok = strList(out); !ok {
		r.State, r.Reason = NotChecked, "condition must return a list of offenders"
		return r
	}
	if p.incon != nil {
		if out, _, err := p.incon.Eval(in); err != nil {
			r.State, r.Reason = NotChecked, short(err.Error())
			return r
		} else {
			r.Unknown, _ = strList(out)
		}
	}
	switch {
	case len(r.Offenders) > 0:
		r.State = Failing
	case len(r.Unknown) > 0:
		r.State, r.Reason = NotChecked, fmt.Sprintf("%d items could not be evaluated", len(r.Unknown))
	default:
		r.State = OK
	}
	return r
}

func short(s string) string {
	if len(s) > 120 {
		return s[:120]
	}
	return s
}

func strList(v ref.Val) ([]string, bool) {
	l, err := v.ConvertToNative(reflect.TypeOf([]any{}))
	if err != nil {
		return nil, false
	}
	var out []string
	for _, x := range l.([]any) {
		out = append(out, fmt.Sprint(x))
	}
	return out, true
}
