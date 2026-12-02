package view

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"html/template"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"ocm.software/ocm-proofpack/02-evidence-store/pkg/evstore"
)

//go:embed all:views static
var assets embed.FS

// A view is a Go template, views/<name>.html, served at /v/<name>. The embedded ones are the defaults; a file with the
// same name in ViewsDir replaces one, a new name adds a view (it shows up in the navigation). Files starting with "_"
// are fragments and the layout: not in the navigation. Templates are read on every request, so edits show on reload.
// A view fetches its data with the functions below, e.g. {{range overview}} or {{component .Q.component .Q.version}}.

type req struct {
	Q    map[string]string // the query string
	Name string
}

func (v *View) templates(ctx context.Context, name string, q map[string]string) (*template.Template, []string, error) {
	src := map[string]string{}
	add := func(fsys fs.FS, dir string) {
		es, _ := fs.ReadDir(fsys, dir)
		for _, e := range es {
			if b, err := fs.ReadFile(fsys, filepath.ToSlash(filepath.Join(dir, e.Name()))); err == nil && strings.HasSuffix(e.Name(), ".html") {
				src[strings.TrimSuffix(e.Name(), ".html")] = string(b)
			}
		}
	}
	add(assets, "views")
	if v.ViewsDir != "" {
		add(os.DirFS(v.ViewsDir), ".")
	}
	root := template.New("")
	root.Funcs(template.FuncMap{
		"overview":  func() ([]Row, error) { return v.Overview(ctx) },
		"component": func(c, ver string) (*Component, error) { return v.Component(ctx, c, ver) },
		"selected":  selected,
		"add":       func(a, b int) int { return a + b },
		"mul":       func(a, b int) int { return a * b },
		"items": func(c *Component, n NodeResult) []map[string]any {
			return head(c.Items[n.Component+":"+n.Version], 300)
		},
		"chip": func(state string) template.HTML {
			return template.HTML(`<span class="chip ` + html.EscapeString(state) + `">` + html.EscapeString(state) + `</span>`)
		},
		"date": func(x any) string { s, _ := x.(string); return s[:min(10, len(s))] },
		"join": func(l []string, sep string) string { return strings.Join(l, sep) },
		"head": func(l []string, n int) []string { return head(l, n) },
		"view": func(name string, data any) (template.HTML, error) {
			var b bytes.Buffer
			err := root.ExecuteTemplate(&b, name, data)
			return template.HTML(b.String()), err
		},
	})
	var nav []string
	for n, s := range src {
		if _, err := root.New(n).Parse(s); err != nil {
			return nil, nil, fmt.Errorf("view %s: %w", n, err)
		}
		if !strings.HasPrefix(n, "_") {
			nav = append(nav, n)
		}
	}
	slices.Sort(nav)
	return root, nav, nil
}

func head[T any](l []T, n int) []T { return l[:min(n, len(l))] }

// selected is the node of c with the given key (component:version), the root if empty.
func selected(c *Component, key string) NodeResult {
	for _, n := range c.Nodes {
		if n.Component+":"+n.Version == key {
			return n
		}
	}
	return c.Nodes[0]
}

// Handler serves the views, the htmx script, a decision endpoint and the same data as JSON.
func (v *View) Handler() http.Handler {
	mux := http.NewServeMux()
	page := func(w http.ResponseWriter, r *http.Request, name string) {
		q := map[string]string{}
		for k := range r.URL.Query() {
			q[k] = r.URL.Query().Get(k)
		}
		root, nav, err := v.templates(r.Context(), name, q)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if root.Lookup(name) == nil {
			http.NotFound(w, r)
			return
		}
		var body bytes.Buffer
		data := req{Q: q, Name: name}
		if err := root.ExecuteTemplate(&body, name, data); err != nil {
			fmt.Fprintf(&body, `<p class="chip failing">%s</p>`, html.EscapeString(err.Error()))
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		// htmx asks for a fragment; a plain load or a history restore gets the whole page
		if r.Header.Get("HX-Request") == "true" && r.Header.Get("HX-History-Restore-Request") != "true" {
			w.Write(body.Bytes())
			return
		}
		var out bytes.Buffer
		if err := root.ExecuteTemplate(&out, "_layout", map[string]any{"Body": template.HTML(body.String()), "Nav": nav, "Name": name}); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Write(out.Bytes())
	}
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) { page(w, r, "overview") })
	mux.HandleFunc("GET /v/{name}", func(w http.ResponseWriter, r *http.Request) { page(w, r, r.PathValue("name")) })
	mux.Handle("GET /static/", http.FileServerFS(assets))
	mux.HandleFunc("GET /api/overview", func(w http.ResponseWriter, r *http.Request) {
		rows, err := v.Overview(r.Context())
		reply(w, rows, err)
	})
	mux.HandleFunc("GET /api/component", func(w http.ResponseWriter, r *http.Request) {
		c, err := v.Component(r.Context(), r.URL.Query().Get("component"), r.URL.Query().Get("version"))
		reply(w, c, err)
	})
	// POST /decide: form fields pick=component|version|resource|kind|key (many), effect, reason, author, scope (version|component|resource), expires (date)
	mux.HandleFunc("POST /decide", func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		if err := r.ParseForm(); err != nil || len(r.Form["pick"]) == 0 {
			fmt.Fprint(w, `<span class="chip failing">pick at least one finding</span>`)
			return
		}
		var covered int64
		for _, p := range r.Form["pick"] {
			f := strings.SplitN(p, "|", 5)
			if len(f) != 5 {
				continue
			}
			res := evstore.Resolution{Component: f[0], Version: f[1], Resource: f[2], Kind: f[3], Key: f[4],
				Effect: r.FormValue("effect"), Reason: r.FormValue("reason"), Author: r.FormValue("author")}
			if r.FormValue("scope") != "resource" {
				res.Resource = ""
			}
			exp := ""
			if d := r.FormValue("expires"); d != "" {
				t, err := time.Parse("2006-01-02", d)
				if err != nil {
					fmt.Fprint(w, `<span class="chip failing">bad date</span>`)
					return
				}
				exp = t.UTC().Format(time.RFC3339)
			}
			n, err := v.Decide(r.Context(), res, r.FormValue("scope"), exp)
			if err != nil {
				fmt.Fprintf(w, `<span class="chip failing">%s</span>`, html.EscapeString(err.Error()))
				return
			}
			covered += n
		}
		w.Header().Set("HX-Trigger", "decided")
		fmt.Fprintf(w, `<span class="chip ok">saved: %d findings covered</span>`, covered)
	})
	return mux
}

func reply(w http.ResponseWriter, v any, err error) {
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		code := http.StatusBadGateway
		if errors.Is(err, evstore.ErrInvalid) {
			code = http.StatusBadRequest
		}
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	json.NewEncoder(w).Encode(v)
}
