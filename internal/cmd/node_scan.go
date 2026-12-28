package cmd

import (
	"github.com/spf13/cobra"

	"github.com/h0tak88r/AutoAR/internal/api"
)

// nodeScanCmd is what AutoAR starts on a scan node. It is no command for people.
var nodeScanCmd = &cobra.Command{
	Use:    "node-scan",
	Short:  "Run one scan for another AutoAR (used by scan nodes)",
	Hidden: true,
	Args:   cobra.NoArgs,
	// The job brings the database login, if there is one.
	PersistentPreRunE: func(*cobra.Command, []string) error { return nil },
	SilenceUsage:      true,
	RunE:              func(*cobra.Command, []string) error { return api.NodeWorkerMain() },
}

func init() { rootCmd.AddCommand(nodeScanCmd) }
