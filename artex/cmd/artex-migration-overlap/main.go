// Command artex-migration-overlap reads "label<TAB>path" lines and exits
// non-zero when two of those files take the same migration version.
// path may be a JSON string, which is how a filename keeps an embedded newline.
package main

import (
	"fmt"
	"io"
	"os"

	"github.com/Autumn-27/artex/db"
)

func main() {
	var in io.Reader = os.Stdin
	if len(os.Args) == 2 {
		f, err := os.Open(os.Args[1])
		if err != nil {
			fmt.Fprintf(os.Stderr, "migration overlap: %v\n", err)
			os.Exit(2)
		}
		defer f.Close()
		in = f
	} else if len(os.Args) > 2 {
		fmt.Fprintln(os.Stderr, "usage: artex-migration-overlap [claims.txt]")
		os.Exit(2)
	}
	raw, err := io.ReadAll(in)
	if err != nil {
		fmt.Fprintf(os.Stderr, "migration overlap: %v\n", err)
		os.Exit(2)
	}
	lines := splitLines(string(raw))
	if err := db.MigrationOverlap(db.MigrationOverlapFocus, lines); err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
}

func splitLines(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}
