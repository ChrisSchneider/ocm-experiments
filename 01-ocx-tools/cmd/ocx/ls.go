package main

import (
	"fmt"
	"path/filepath"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"ocm.software/ocm-proofpack/01-ocx-tools/pkg/ocx"
	"ocm.software/ocm-proofpack/01-ocx-tools/pkg/ocx/tools"
)

func lsCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "ls",
		Short: "List the stored evidence, keyed by component, version and resource; expired evidence is marked",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			store := &ocx.Store{Root: filepath.Join(dir, "evidence"), Now: clock()}
			entries, err := store.List()
			if err != nil {
				return err
			}
			w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			defer w.Flush()
			fmt.Fprintln(w, "COMPONENT\tRESOURCE\tTOOL\tKIND\tFORMAT\tAGE\tSTATE")
			now := clock()()
			for _, e := range entries {
				res := ocx.Resource{Name: e.Resource["name"], Identity: e.Resource}
				state := "valid"
				if e.Expired(now) {
					state = "expired " + e.Expires.Format(time.DateTime)
				}
				fmt.Fprintf(w, "%s:%s\t%s\t%s\t%s\t%s\t%s\t%s\n", e.Component, e.Version, res.Dir(), e.Tool, e.Kind, e.Format,
					now.Sub(e.Created).Round(time.Second), state)
			}
			return nil
		},
	}
}

func toolsCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "tools",
		Short: "List the built-in tools",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			defer w.Flush()
			for _, t := range tools.All() {
				fmt.Fprintf(w, "%s %s\t%s\n", t.Name(), t.Verb(), t.Help())
			}
		},
	}
}
