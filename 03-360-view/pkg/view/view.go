// Package view is the 360 view over 02: it reads evidence and resolutions from the store, the reference tree from the
// registry (surfaced, never stored) and evaluates CEL policies. It keeps no data of its own.
package view

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"sigs.k8s.io/yaml"

	httpv1alpha1 "ocm.software/open-component-model/bindings/go/http/spec/config/v1alpha1"

	"ocm.software/ocm-proofpack/01-ocx-tools/pkg/ocm"
	"ocm.software/ocm-proofpack/01-ocx-tools/pkg/ocx"
	"ocm.software/ocm-proofpack/02-evidence-store/pkg/evstore"
)

type View struct {
	Store    *evstore.Client
	Registry string // repo part of an OCM reference ("host/path"); "" = no reference tree
	Policies []*Policy
	Support  []Support
	ViewsDir string // optional folder with views that replace or add to the embedded ones
	Now      func() time.Time

	http *httpv1alpha1.Config
	mu   sync.Mutex
	snap *snapshot
	desc map[string]*descr // component:version -> descriptor facts, immutable so cached for good
}

// Support is a support window, from support.yaml: `minor` is a version prefix ("v1.154" covers v1.154.x).
type Support struct {
	Component string `json:"component"`
	Minor     string `json:"minor"`
	End       string `json:"end"`
}

func New(store *evstore.Client, registry string, pol []*Policy, supportFile []byte) (*View, error) {
	v := &View{Store: store, Registry: strings.TrimSuffix(registry, "/"), Policies: pol, Now: time.Now, desc: map[string]*descr{}}
	if len(supportFile) > 0 {
		if err := yaml.Unmarshal(supportFile, &v.Support); err != nil {
			return nil, fmt.Errorf("support.yaml: %w", err)
		}
	}
	var err error
	v.http, err = ocm.LoadHTTPConfig("")
	return v, err
}

// Node is one component version with what the store holds for it.
type Node struct {
	Component, Version string
	Findings, Packages []map[string]any
	Evidence           map[string]any            // kind -> {tool, tools, created, count}; only valid evidence
	ResKinds           map[string]map[string]any // resource dir -> kinds it has evidence of
}

func (n *Node) key() string { return n.Component + ":" + n.Version }

type snapshot struct {
	at          time.Time
	nodes       map[string]*Node
	order       []string
	acceptedFor map[string]int64 // component -> findings covered by a resolution
}

const snapTTL = 30 * time.Second
const all = 10_000_000

// load reads everything the store knows with four queries and caches it for snapTTL (a decision invalidates it).
// shortcut: whole store in memory, fine for the Gardener example; for 100,000s of findings ask 02 per component version instead.
func (v *View) load(ctx context.Context) (*snapshot, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.snap != nil && time.Since(v.snap.at) < snapTTL {
		return v.snap, nil
	}
	s := &snapshot{at: time.Now(), nodes: map[string]*Node{}, acceptedFor: map[string]int64{}}
	node := func(c, ver string) *Node {
		k := c + ":" + ver
		if s.nodes[k] == nil {
			s.nodes[k] = &Node{Component: c, Version: ver, Evidence: map[string]any{}, ResKinds: map[string]map[string]any{}}
			s.order = append(s.order, k)
		}
		return s.nodes[k]
	}
	q := func(name string) ([]map[string]any, error) {
		r, err := v.Store.Query(ctx, name, "", "", "", all)
		return rows(r), err
	}
	docs, err := q("documents")
	if err != nil {
		return nil, err
	}
	for _, d := range docs {
		n := node(str(d["component"]), str(d["version"]))
		kind := str(d["kind"])
		e, _ := n.Evidence[kind].(map[string]any)
		if e == nil {
			e = map[string]any{"count": int64(0), "tools": []any{}}
			n.Evidence[kind] = e
		}
		e["count"] = e["count"].(int64) + 1
		e["tools"] = append(e["tools"].([]any), d["tool"])
		if c := str(d["created"]); c > str(e["created"]) {
			e["created"] = c
		}
		rk := n.ResKinds[str(d["resource"])]
		if rk == nil {
			rk = map[string]any{}
			n.ResKinds[str(d["resource"])] = rk
		}
		rk[kind] = true
	}
	open, err := q("open")
	if err != nil {
		return nil, err
	}
	for _, f := range open {
		n := node(str(f["component"]), str(f["version"]))
		n.Findings = append(n.Findings, f)
	}
	pk, err := q("packages")
	if err != nil {
		return nil, err
	}
	for _, p := range pk {
		n := node(str(p["component"]), str(p["version"]))
		n.Packages = append(n.Packages, p)
	}
	res, err := q("resolutions")
	if err != nil {
		return nil, err
	}
	for _, r := range res {
		if m, ok := r["matches"].(float64); ok {
			s.acceptedFor[str(r["component"])] += int64(m)
		}
	}
	slices.Sort(s.order)
	v.snap = s
	return s, nil
}

func (v *View) invalidate() { v.mu.Lock(); v.snap = nil; v.mu.Unlock() }

func rows(r evstore.Result) []map[string]any {
	out := make([]map[string]any, len(r.Rows))
	for i, row := range r.Rows {
		m := make(map[string]any, len(row))
		for j, c := range r.Cols {
			m[c] = row[j]
		}
		out[i] = m
	}
	return out
}

func str(x any) string { s, _ := x.(string); return s }

// descr is what the view needs from a component descriptor: the references and the resources.
type descr struct {
	Refs      [][2]string // component, version
	Resources []Resource
	Err       string
}

type Resource struct{ Name, Type, Dir string }

// descriptor reads a component descriptor from the registry; it is cached because a published version never changes.
func (v *View) descriptor(ctx context.Context, c, ver string) *descr {
	k := c + ":" + ver
	v.mu.Lock()
	d := v.desc[k]
	v.mu.Unlock()
	if d != nil {
		return d
	}
	d = &descr{}
	if v.Registry == "" {
		d.Err = "no registry configured"
	} else if _, desc, err := ocm.Open(ctx, v.Registry+"//"+c+":"+ver, v.http); err != nil {
		d.Err = short(err.Error())
	} else {
		for _, r := range desc.Component.References {
			d.Refs = append(d.Refs, [2]string{r.Component, r.Version})
		}
		for _, r := range desc.Component.Resources {
			id := map[string]string{"name": r.Name}
			for a, b := range r.ExtraIdentity {
				id[a] = b
			}
			d.Resources = append(d.Resources, Resource{r.Name, r.Type, (&ocx.Resource{Name: r.Name, Identity: id}).Dir()})
		}
	}
	if d.Err == "" { // a failed lookup is retried next time
		v.mu.Lock()
		v.desc[k] = d
		v.mu.Unlock()
	}
	return d
}

// NodeResult is one component version with the policy results.
type NodeResult struct {
	Component, Version string
	Depth              int
	Open               int
	Results            []Result
	Worst              string
	RegistryNote       string `json:",omitempty"`
}

// evaluate runs every policy on one node. d may carry an error: then `resources` is missing and its policies are not checked.
func (v *View) evaluate(n *Node, d *descr) NodeResult {
	in := map[string]any{
		"component": map[string]any{"name": n.Component, "version": n.Version},
		"findings":  anySlice(n.Findings), "packages": anySlice(n.Packages),
		"evidence": n.Evidence, "now": v.Now(),
	}
	if d != nil && d.Err == "" {
		var rs []any
		for _, r := range d.Resources {
			kinds := map[string]any{}
			for dir, ks := range n.ResKinds {
				if dir == r.Dir || strings.HasPrefix(dir, r.Name+"-") { // sibling SBOM resources are stored under the image's name
					for k := range ks {
						kinds[k] = true
					}
				}
			}
			ks := []any{}
			for k := range kinds {
				ks = append(ks, k)
			}
			rs = append(rs, map[string]any{"name": r.Name, "type": r.Type, "kinds": ks})
		}
		in["resources"] = rs
	}
	for _, s := range v.Support {
		if s.Component == n.Component && (n.Version == s.Minor || strings.HasPrefix(n.Version, s.Minor+".")) {
			in["support"] = map[string]any{"end": s.End, "minor": s.Minor}
		}
	}
	nr := NodeResult{Component: n.Component, Version: n.Version, Open: len(n.Findings), Worst: OK}
	if d != nil && d.Err != "" {
		nr.RegistryNote = d.Err
	}
	for _, p := range v.Policies {
		r := p.eval(in)
		nr.Results = append(nr.Results, r)
		nr.Worst = worse(nr.Worst, r.State)
	}
	return nr
}

func anySlice(m []map[string]any) []any {
	out := make([]any, len(m))
	for i := range m {
		out[i] = m[i]
	}
	return out
}

// worse orders failing > not-checked > ok; n/a never counts.
func worse(a, b string) string {
	rank := map[string]int{NA: 0, OK: 1, NotChecked: 2, Failing: 3}
	if rank[b] > rank[a] {
		return b
	}
	return a
}

// Row is one line of the overview.
type Row struct {
	Component, Version string
	Open               int
	Results            []Result
	Worst              string
}

func (v *View) Overview(ctx context.Context) ([]Row, error) {
	s, err := v.load(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Row, len(s.order))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for i, k := range s.order {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			n := s.nodes[k]
			nr := v.evaluate(n, v.descriptor(ctx, n.Component, n.Version))
			out[i] = Row{n.Component, n.Version, nr.Open, nr.Results, nr.Worst}
		}()
	}
	wg.Wait()
	return out, nil
}

// Component is the 360 of one component version: its tree with policy results per node, and ranked next actions over the whole tree.
type Component struct {
	Component, Version string
	Nodes              []NodeResult
	Actions            []Action
	Accepted           int64
	Items              map[string][]map[string]any // node key -> open findings
}

func (v *View) Component(ctx context.Context, c, ver string) (*Component, error) {
	s, err := v.load(ctx)
	if err != nil {
		return nil, err
	}
	if s.nodes[c+":"+ver] == nil {
		return nil, fmt.Errorf("%w: no evidence for %s:%s", evstore.ErrInvalid, c, ver)
	}
	v.prefetch(ctx, c, ver)
	out := &Component{Component: c, Version: ver, Items: map[string][]map[string]any{}, Accepted: s.acceptedFor[c]}
	seen := map[string]bool{}
	var walk func(c, ver string, depth int)
	walk = func(c, ver string, depth int) {
		if seen[c+":"+ver] {
			return
		}
		seen[c+":"+ver] = true
		d := v.descriptor(ctx, c, ver)
		n := s.nodes[c+":"+ver]
		if n == nil { // referenced but nothing stored for it: shown, with every policy not checked
			n = &Node{Component: c, Version: ver, Evidence: map[string]any{}}
		}
		nr := v.evaluate(n, d)
		nr.Depth = depth
		out.Nodes = append(out.Nodes, nr)
		out.Items[n.key()] = n.Findings
		for _, r := range d.Refs {
			walk(r[0], r[1], depth+1)
		}
	}
	walk(c, ver, 0)
	out.Actions = actions(out.Items, v.Now(), 10)
	return out, nil
}

// Check evaluates a component version and its tree; it is the same verdict as the page.
func (v *View) Check(ctx context.Context, c, ver string) (*Component, error) {
	return v.Component(ctx, c, ver)
}

// Decide stores a decision in 02; scope "version" binds it to this version, "component" carries it over to every version.
func (v *View) Decide(ctx context.Context, r evstore.Resolution, scope, expires string) (matched int64, err error) {
	if scope != "version" {
		r.Version = ""
	}
	_, matched, err = v.Store.Resolve(ctx, r, expires)
	v.invalidate()
	return
}

// prefetch reads the descriptors of the whole tree level by level, each level in parallel; the walk then hits the cache.
func (v *View) prefetch(ctx context.Context, c, ver string) {
	seen := map[string]bool{c + ":" + ver: true}
	level := [][2]string{{c, ver}}
	for len(level) > 0 {
		ds := make([]*descr, len(level))
		var wg sync.WaitGroup
		sem := make(chan struct{}, 8)
		for i, n := range level {
			wg.Add(1)
			go func() {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				ds[i] = v.descriptor(ctx, n[0], n[1])
			}()
		}
		wg.Wait()
		level = nil
		for _, d := range ds {
			for _, r := range d.Refs {
				if k := r[0] + ":" + r[1]; !seen[k] {
					seen[k] = true
					level = append(level, r)
				}
			}
		}
	}
}
