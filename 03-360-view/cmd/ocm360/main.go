// ocm360 is the 360-degree view of OCM components over the evidence store: serve the page, or check a component version in CI.
package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"ocm.software/ocm-proofpack/02-evidence-store/pkg/evstore"
	"ocm.software/ocm-proofpack/03-360-view/pkg/view"
)

func main() {
	var server, token, registry, dir string
	build := func() (*view.View, error) {
		controls, err := view.LoadControls(filepath.Join(dir, "controls"))
		if err != nil {
			return nil, err
		}
		pol, err := view.LoadPolicies(filepath.Join(dir, "policies"), controls)
		if err != nil {
			return nil, err
		}
		support, _ := os.ReadFile(filepath.Join(dir, "support.yaml"))
		v, err := view.New(&evstore.Client{URL: strings.TrimSuffix(server, "/"), Token: token}, registry, pol, support)
		if v != nil {
			v.ViewsDir = filepath.Join(dir, "views")
		}
		return v, err
	}
	root := &cobra.Command{Use: "ocm360", SilenceUsage: true}
	f := root.PersistentFlags()
	f.StringVar(&server, "server", env("OCM_EVIDENCE_SERVER", "http://localhost:8080"), "evidence store (02) URL")
	f.StringVar(&token, "token", os.Getenv("OCM_EVIDENCE_TOKEN"), "bearer token for the store")
	f.StringVar(&registry, "registry", os.Getenv("OCM360_REGISTRY"), "OCM repository (host/path) to read component descriptors from: the reference tree and resources")
	f.StringVar(&dir, "config", ".", "folder with controls/, policies/, views/ and support.yaml")

	var addr string
	serve := &cobra.Command{Use: "serve", Short: "run the web page", RunE: func(cmd *cobra.Command, _ []string) error {
		v, err := build()
		if err != nil {
			return err
		}
		ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt)
		defer stop()
		srv := &http.Server{Addr: addr, Handler: v.Handler(), ReadHeaderTimeout: 10 * time.Second}
		go func() { <-ctx.Done(); srv.Shutdown(context.Background()) }()
		fmt.Fprintln(os.Stderr, "listening on", addr)
		if err := srv.ListenAndServe(); err != http.ErrServerClosed {
			return err
		}
		return nil
	}}
	serve.Flags().StringVar(&addr, "addr", "localhost:8090", "listen address")

	check := &cobra.Command{Use: "check <component> <version>", Short: "evaluate the policies on a component version and its tree; exit 1 if any fails, 2 if any is not checked", Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			v, err := build()
			if err != nil {
				return err
			}
			c, err := v.Check(cmd.Context(), args[0], args[1])
			if err != nil {
				return err
			}
			w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
			worst := view.OK
			for _, n := range c.Nodes {
				for _, r := range n.Results {
					if r.State == view.NA {
						continue
					}
					detail := r.Reason
					if len(r.Offenders) > 0 {
						detail = fmt.Sprintf("%d offenders, e.g. %s", len(r.Offenders), r.Offenders[0])
					}
					fmt.Fprintf(w, "%s:%s\t%s\t%s\t%s\n", n.Component, n.Version, r.ID, r.State, detail)
				}
				worst = worse(worst, n.Worst)
			}
			w.Flush()
			switch worst {
			case view.Failing:
				os.Exit(1)
			case view.NotChecked:
				os.Exit(2)
			}
			return nil
		}}
	root.AddCommand(serve, check)
	if err := root.Execute(); err != nil {
		os.Exit(1)
	}
}

func worse(a, b string) string {
	rank := map[string]int{view.NA: 0, view.OK: 1, view.NotChecked: 2, view.Failing: 3}
	if rank[b] > rank[a] {
		return b
	}
	return a
}

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
