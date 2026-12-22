package cmd

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/h0tak88r/AutoAR/internal/bbcatalog"
	"github.com/spf13/cobra"
)

// catalogSyncCmd runs one bbcatalog.Sync() pass over a source and prints the
// summary as JSON. The API server runs it as a disposable child process per
// source (bbcatalog.RunSyncChild / SyncAsync), so that a source that hangs or
// dies costs the server and the other sources nothing.
var catalogSyncCmd = &cobra.Command{
	Use:   "catalog-sync",
	Short: "Run one program-catalog sync pass (child-process safe)",
	// The parent logs the tail of this output: keep the error as the last line.
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		source, _ := cmd.Flags().GetString("source")
		res, err := bbcatalog.Sync(source)
		if err != nil {
			res.Errors = append(res.Errors, err.Error())
		}
		out, _ := json.Marshal(res)
		if path, _ := cmd.Flags().GetString("out"); path != "" {
			if werr := os.WriteFile(path, out, 0o600); werr != nil && err == nil {
				err = werr
			}
		} else {
			fmt.Println(string(out))
		}
		return err
	},
}

func init() {
	catalogSyncCmd.Flags().String("source", "", "sync only this source: as93, sa, it, ywh, bc or h1 (default: all)")
	catalogSyncCmd.Flags().String("out", "", "write the JSON summary to this file instead of stdout")
	rootCmd.AddCommand(catalogSyncCmd)
}
