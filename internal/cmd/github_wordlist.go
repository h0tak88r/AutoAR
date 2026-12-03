package cmd

import (
	"fmt"

	"github.com/h0tak88r/AutoAR/internal/apikeys"
	githubwordlist "github.com/h0tak88r/AutoAR/internal/scanner/github-wordlist"
	"github.com/h0tak88r/AutoAR/internal/utils"
	"github.com/spf13/cobra"
)

// githubWordlistCmd builds a fuzzing wordlist from the ignore files across a
// GitHub org's repositories. The scanner package has existed since the feature
// was written but nothing ever reached it: no CLI command registered it and no
// API handler called it, so GenerateWordlist was unreachable from every entry
// point while the README documented it as `autoar github-wordlist scan`.
var githubWordlistCmd = &cobra.Command{
	Use:   "github-wordlist",
	Short: "Build a fuzzing wordlist from a GitHub org's ignore files",
	Long: `Walks the first 20 repositories of a GitHub organization, collects their
ignore files (.gitignore, .eslintignore, .dockerignore, ...) and turns the paths
inside them into a target-specific fuzzing wordlist.

Needs a GitHub token: the GITHUB_TOKEN setting (Settings page) or the
GITHUB_TOKEN environment variable.

Output: <results-dir>/github-<org>/wordlists/{github-patterns.txt,github-wordlist.txt}`,
	RunE: func(cmd *cobra.Command, args []string) error {
		org, _ := cmd.Flags().GetString("org")
		if org == "" {
			return fmt.Errorf("org is required")
		}
		// Resolve the token the same way the rest of the platform does
		// (Settings table first, environment as fallback) instead of leaving
		// the scanner's bare os.Getenv fallback to find it, so a token stored
		// only in the dashboard works here too.
		ensureDB()
		return githubwordlist.GenerateWordlist(org, apikeys.Get("GITHUB_TOKEN"), utils.GetResultsDir())
	},
}

func init() {
	githubWordlistCmd.Flags().StringP("org", "o", "", "GitHub organization")
	_ = githubWordlistCmd.MarkFlagRequired("org")
	rootCmd.AddCommand(githubWordlistCmd)
}
