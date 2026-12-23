package cmd

import (
	"os"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/observability"
	"github.com/h0tak88r/AutoAR/internal/utils"
	"github.com/h0tak88r/AutoAR/internal/version"
	"github.com/spf13/cobra"
)

var rootCmd = &cobra.Command{
	Use:   "autoar",
	Short: "AutoAR - Autonomous Attack Reconnaissance & Security Scanner",
	Long: `AutoAR is a powerful, automated security scanning and reconnaissance tool 
designed for advanced attack surface discovery and vulnerability detection.`,
	Version: version.Version,
	// A scan without its database would lose what it finds.
	PersistentPreRunE: func(*cobra.Command, []string) error { return db.CheckType() },
}

// Execute adds all child commands to the root command and sets flags appropriately.
func Execute() {
	err := rootCmd.Execute()
	if err != nil {
		os.Exit(1)
	}
}

func init() {
	// Initialize global flags and configuration here
	rootCmd.PersistentFlags().StringP("log-level", "l", "info", "Set log level (debug, info, warn, error)")

	cobra.OnInitialize(func() {
		logLevel, _ := rootCmd.PersistentFlags().GetString("log-level")
		observability.Init()
		setupLogger(logLevel)
	})
}

func setupLogger(level string) {
	config := utils.LogConfigFromEnv("autoar.log")
	config.Level = level
	if err := utils.InitLogger(config); err != nil {
		observability.Logger.Error().Err(err).Msg("Failed to initialize logger")
	}
}
