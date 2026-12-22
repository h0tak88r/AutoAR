package server

import "os"

// privateDataDirs are the data subdirectories only the server process reads:
// Norma's transcripts and the noa compression archives. They hold whole
// conversations (prompts, model output, tool results), and Norma creates the
// directories below them 0755 and the files 0644 (LockDownPrivateDataDirs).
var privateDataDirs = []string{"transcripts", "noa"}

// disableNormaRipgrepInstall stops Norma's Grep from installing ripgrep: with no
// rg on PATH it runs an unpinned `npm install -g @vscode/ripgrep`, install
// scripts included, unless NORMA_RIPGREP_NO_INSTALL is non-empty. ARTEX's own
// Grep never starts ripgrep. The variable is set to "1" whatever its value: an
// empty value, which Norma reads as unset, cannot re-enable the install, and no
// value is meant to.
func disableNormaRipgrepInstall() {
	_ = os.Setenv("NORMA_RIPGREP_NO_INSTALL", "1")
}
