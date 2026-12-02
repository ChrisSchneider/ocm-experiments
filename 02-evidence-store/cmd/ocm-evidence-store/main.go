// ocm-evidence-store is an HTTP server (serve) and a thin client for it (upload, download, query, resolve, rebuild).
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"ocm.software/ocm-proofpack/01-ocx-tools/pkg/ocx"
	"ocm.software/ocm-proofpack/02-evidence-store/pkg/evstore"
)

func main() {
	var server, token string
	client := func() *evstore.Client { return &evstore.Client{URL: strings.TrimSuffix(server, "/"), Token: token} }
	root := &cobra.Command{Use: "ocm-evidence-store", SilenceUsage: true}
	root.PersistentFlags().StringVar(&server, "server", env("OCM_EVIDENCE_SERVER", "http://localhost:8080"), "store URL")
	root.PersistentFlags().StringVar(&token, "token", os.Getenv("OCM_EVIDENCE_TOKEN"), "bearer token (serve: required from clients)")

	var db, addr string
	serve := &cobra.Command{Use: "serve", Short: "run the HTTP API", RunE: func(cmd *cobra.Command, _ []string) error {
		ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt)
		defer stop()
		s, err := evstore.Open(ctx, db)
		if err != nil {
			return err
		}
		defer s.Close()
		srv := &http.Server{Addr: addr, Handler: s.Handler(token), ReadHeaderTimeout: 10 * time.Second}
		go func() { <-ctx.Done(); srv.Shutdown(context.Background()) }()
		fmt.Fprintln(os.Stderr, "listening on", addr)
		if err := srv.ListenAndServe(); err != http.ErrServerClosed {
			return err
		}
		return nil
	}}
	serve.Flags().StringVar(&db, "db", os.Getenv("OCM_EVIDENCE_DB"), "Postgres connection string")
	serve.Flags().StringVar(&addr, "addr", ":8080", "listen address")

	upload := &cobra.Command{Use: "upload <.ocx dir>", Short: "push everything ocx stored", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		entries, err := (&ocx.Store{Root: args[0]}).List()
		if err != nil {
			return err
		}
		var added, known int
		for _, e := range entries {
			body, err := os.ReadFile(e.Path)
			if err != nil {
				return err
			}
			isNew, err := client().Upload(cmd.Context(), evstore.Doc{Meta: e.Meta, Body: body})
			if err != nil {
				return fmt.Errorf("%s: %w", e.Path, err)
			}
			if isNew {
				added++
			} else {
				known++
			}
		}
		fmt.Printf("uploaded %d, already known %d\n", added, known)
		return nil
	}}

	var kind, out string
	download := &cobra.Command{Use: "download <component> [version]", Short: "write stored evidence back as an .ocx folder", Args: cobra.RangeArgs(1, 2), RunE: func(cmd *cobra.Command, args []string) error {
		version := ""
		if len(args) > 1 {
			version = args[1]
		}
		docs, err := client().Download(cmd.Context(), args[0], version, kind)
		if err != nil {
			return err
		}
		for _, d := range docs {
			dir := filepath.Join(out, filepath.FromSlash(d.Meta.Component), d.Meta.Version, evstore.ResourceDir(d.Meta))
			if !filepath.IsLocal(filepath.Join(d.Meta.Component, d.Meta.Version, evstore.ResourceDir(d.Meta), d.Meta.File)) {
				return fmt.Errorf("refusing path of %s/%s", d.Meta.Component, d.Meta.File) // the server is not trusted to name paths
			}
			meta, _ := json.MarshalIndent(d.Meta, "", "  ")
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(dir, d.Meta.File), d.Body, 0o644); err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(dir, d.Meta.File+".meta.json"), meta, 0o644); err != nil {
				return err
			}
		}
		fmt.Printf("wrote %d documents to %s\n", len(docs), out)
		return nil
	}}
	download.Flags().StringVar(&kind, "kind", "", "bom, bom:sbom, findings, vex")
	download.Flags().StringVar(&out, "out", ".ocx/evidence", "target folder")

	var component, version, q string
	var limit int
	query := &cobra.Command{Use: "query <open|stale|packages|documents|resolutions>", Short: "ask the live view", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		r, err := client().Query(cmd.Context(), args[0], component, version, q, limit)
		if err != nil {
			return err
		}
		w := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
		fmt.Fprintln(w, strings.ToUpper(strings.Join(r.Cols, "\t")))
		for _, row := range r.Rows {
			cells := make([]string, len(row))
			for i, c := range row {
				cells[i] = fmt.Sprint(c)
			}
			fmt.Fprintln(w, strings.Join(cells, "\t"))
		}
		return w.Flush()
	}}
	query.Flags().IntVar(&limit, "limit", 1000, "most rows")
	query.Flags().StringVar(&component, "component", "", "component name")
	query.Flags().StringVar(&version, "version", "", "component version")
	query.Flags().StringVarP(&q, "q", "q", "", "open: finding key; packages: name or purl; documents: kind")

	var r evstore.Resolution
	var expires string
	resolve := &cobra.Command{Use: "resolve", Short: "triage findings within a scope", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		id, n, err := client().Resolve(cmd.Context(), r, expires)
		if err != nil {
			return err
		}
		fmt.Printf("resolution %d covers %d findings now\n", id, n)
		return nil
	}}
	f := resolve.Flags()
	f.StringVar(&r.Component, "component", "", "component (required)")
	f.StringVar(&r.Resource, "resource", "", "one resource, as stored (name, plus extraIdentity)")
	f.StringVar(&r.Version, "version", "", "one component version")
	f.StringVar(&r.Kind, "kind", "", "finding kind, e.g. vulnerability")
	f.StringVar(&r.Key, "key", "", "the finding, e.g. CVE-2025-1234")
	f.StringVar(&r.Expr, "when", "", "optional CEL rule on top of the scope")
	f.StringVar(&r.Effect, "effect", "not_affected", "not_affected, false_positive or accepted")
	f.StringVar(&r.Reason, "reason", "", "why (required)")
	f.StringVar(&r.Author, "author", os.Getenv("USER"), "who decided")
	f.StringVar(&r.PinnedDigest, "pin", "", "only for this resource digest; default survives a re-push")
	f.StringVar(&expires, "expires", "", "RFC 3339; default never")

	rebuild := &cobra.Command{Use: "rebuild", Short: "derive the live view again from the audit trail", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		return client().Rebuild(cmd.Context())
	}}

	root.AddCommand(serve, upload, download, query, resolve, rebuild)
	if err := root.ExecuteContext(context.Background()); err != nil {
		os.Exit(1)
	}
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
