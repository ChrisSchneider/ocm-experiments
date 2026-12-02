package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"ocm.software/ocm-proofpack/01-ocx-tools/pkg/ocm"
)

type scope struct {
	Components []string `json:"components"`
}

func scopePath() string { return filepath.Join(dir, "scope.json") }

func loadScope() (scope, error) {
	var s scope
	data, err := os.ReadFile(scopePath())
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	return s, json.Unmarshal(data, &s)
}

func (s scope) save() error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(scopePath(), data, 0o644)
}

// refsOrScope is the component versions to work on: the one given, else everything added to the scope.
func refsOrScope(given []string) ([]string, error) {
	if len(given) > 0 {
		return given, nil
	}
	s, err := loadScope()
	if err != nil {
		return nil, err
	}
	if len(s.Components) == 0 {
		return nil, fmt.Errorf("no component version given and the scope is empty: pass one, or `ocx add <repo>//<component>:<version>`")
	}
	return s.Components, nil
}

func addCmd() *cobra.Command {
	var recursive bool
	cmd := &cobra.Command{
		Use:   "add <repo>//<component>:<version>",
		Short: "Add a component version to the scope (--recursive: and the components it references)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			httpCfg, err := ocm.LoadHTTPConfig("")
			if err != nil {
				return err
			}
			s, err := loadScope()
			if err != nil {
				return err
			}
			queue := []string{args[0]}
			for len(queue) > 0 {
				ref := queue[0]
				queue = queue[1:]
				if slices.Contains(s.Components, ref) { // also stops cycles and shared references
					continue
				}
				_, desc, err := ocm.Open(cmd.Context(), ref, httpCfg)
				if err != nil {
					return err
				}
				s.Components = append(s.Components, ref)
				fmt.Fprintf(cmd.OutOrStdout(), "added %s (%d resources)\n", ref, len(desc.Component.Resources))
				if recursive {
					for _, r := range desc.Component.References {
						queue = append(queue, registryOf(ref)+"//"+r.Component+":"+r.Version)
					}
				}
			}
			return s.save()
		},
	}
	cmd.Flags().BoolVar(&recursive, "recursive", false, "also add the referenced components")
	return cmd
}

// registryOf is the part of an OCM reference before "//" (a URL scheme's "//" does not count).
func registryOf(ref string) string {
	start := 0
	if i := strings.Index(ref, "://"); i >= 0 {
		start = i + len("://")
	}
	if i := strings.Index(ref[start:], "//"); i >= 0 {
		return ref[:start+i]
	}
	return ref
}

// matches reports whether id has every key=value of sel.
func matches(id, sel map[string]string) bool {
	for k, v := range sel {
		if id[k] != v {
			return false
		}
	}
	return true
}

// selectElements returns the elements matching any selector (all keys equal), or all.
func selectElements(els []*element, selectors []string, cv string) ([]*element, error) {
	if len(selectors) == 0 {
		return els, nil
	}
	var out []*element
	for _, sel := range selectors {
		want := map[string]string{}
		for kv := range strings.SplitSeq(sel, ",") {
			k, v, ok := strings.Cut(kv, "=")
			if !ok {
				return nil, fmt.Errorf("--resource %q: want k=v[,k=v…]", sel)
			}
			want[k] = v
		}
		n := len(out)
		for _, el := range els {
			if matches(el.res.Identity, want) {
				out = append(out, el)
			}
		}
		if len(out) == n {
			return nil, fmt.Errorf("no resource matches %s in %s", sel, cv)
		}
	}
	return out, nil
}
