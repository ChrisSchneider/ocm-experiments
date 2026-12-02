// Command ocx runs the tools you already use (trivy, syft, grype, …) on OCM components: npx for OCM.
// CGO is disabled throughout.
package main

import (
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"ocm.software/ocm-proofpack/01-ocx-tools/pkg/ocx"
	"ocm.software/ocm-proofpack/01-ocx-tools/pkg/ocx/tools"
)

var version = "dev"

// dir is the scope: the component versions added to it and the evidence of every run.
const dir = ".ocx"

func main() {
	if err := root().Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func root() *cobra.Command {
	cmd := &cobra.Command{
		Use:           "ocx",
		Short:         "Run the tools you already use on OCM components (npx for OCM)",
		Version:       version,
		SilenceErrors: true,
		SilenceUsage:  true,
	}
	cmd.PersistentFlags().BoolP("verbose", "v", false, "also log the container commands and the skipped and cached runs")
	cmd.PersistentPreRun = func(c *cobra.Command, _ []string) {
		lvl := slog.LevelInfo
		if v, _ := c.Flags().GetBool("verbose"); v {
			lvl = slog.LevelDebug
		}
		ocx.Log = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))
	}
	cmd.AddCommand(addCmd(), lsCmd(), toolsCmd(), runCmd())
	// `ocx <tool> <verb>`: one command per tool, one subcommand per verb
	groups := map[string]*cobra.Command{}
	for _, t := range tools.All() {
		g := groups[t.Name()]
		if g == nil {
			g = &cobra.Command{
				Use:   t.Name() + " <verb>",
				Short: "Run " + t.Name() + " on OCM components (see `ocx tools`)",
				RunE: func(cmd *cobra.Command, args []string) error {
					if len(args) > 0 { // cobra shows help for an unknown subcommand and exits 0
						return fmt.Errorf("unknown verb %q for %s (have %s)", args[0], cmd.Name(), strings.Join(verbsOf(cmd), ", "))
					}
					return cmd.Help()
				},
			}
			groups[t.Name()] = g
			cmd.AddCommand(g)
		}
		g.AddCommand(toolCmd(t))
	}
	return cmd
}

func verbsOf(cmd *cobra.Command) []string {
	var v []string
	for _, c := range cmd.Commands() {
		v = append(v, c.Name())
	}
	return v
}

// clock is time.Now, or the fixed OCX_NOW (RFC 3339): tests set it to see evidence expire.
func clock() func() time.Time {
	if v := os.Getenv("OCX_NOW"); v != "" {
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			return func() time.Time { return t }
		}
	}
	return time.Now
}
