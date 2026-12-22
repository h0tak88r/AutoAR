// artex-evidence-verify checks a findings Markdown ZIP (md-zip export) offline.
//
// It needs only the ZIP: no database, no running ARTEX, no credentials and no
// network. It reads the archive in place and never extracts it.
//
// Exit status:
//
//	0  every binding present is consistent, or the export binds no traffic
//	   (the result line then reads "no-bound-traffic")
//	1  a check failed, the SHA-256 did not match, or the input was refused
//	   (unreadable, not a supported ZIP, over a limit)
//	2  usage error
//	3  -require-bindings was set and the export binds no traffic
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"github.com/Autumn-27/artex/internal/clihelp"
	"io"
	"os"

	"github.com/Autumn-27/artex/evidence/exportverify"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	limits := exportverify.DefaultLimits()
	fs := flag.NewFlagSet("artex-evidence-verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	expected := fs.String("sha256", "", clihelp.T("SHA-256 of the ZIP the sender gave you through a channel you trust", "SHA-256 dari ZIP yang diberikan pengirim melalui kanal yang Anda percayai"))
	asJSON := fs.Bool("json", false, clihelp.T("print the result as JSON", "cetak hasil sebagai JSON"))
	requireBindings := fs.Bool("require-bindings", false, clihelp.T("exit 3 when the export binds no traffic", "keluar dengan kode 3 jika ekspor tidak mengikat trafik apa pun"))
	fs.Int64Var(&limits.MaxArchiveBytes, "max-archive-bytes", limits.MaxArchiveBytes, clihelp.T("refuse a ZIP file larger than this", "tolak berkas ZIP yang lebih besar dari nilai ini"))
	fs.IntVar(&limits.MaxEntries, "max-entries", limits.MaxEntries, fmt.Sprintf(clihelp.T("refuse a ZIP with more entries than this (at most %d)", "tolak ZIP dengan entri lebih banyak dari nilai ini (maksimum %d)"), exportverify.MaxEntriesCeiling))
	fs.Int64Var(&limits.MaxManifestBytes, "max-manifest-bytes", limits.MaxManifestBytes, clihelp.T("fail a binding whose manifest.json is larger than this", "gagalkan binding dengan manifest.json lebih besar dari nilai ini"))
	fs.Int64Var(&limits.MaxExpandedBytes, "max-expanded-bytes", limits.MaxExpandedBytes, clihelp.T("refuse a ZIP whose entries expand past this in total", "tolak ZIP yang total ukuran entri setelah ekspansi melebihi nilai ini"))
	fs.Usage = func() {
		fmt.Fprintln(stderr, clihelp.T("usage: artex-evidence-verify [flags] findings.zip", "penggunaan: artex-evidence-verify [flags] findings.zip"))
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return 2
	}
	if _, err := exportverify.ParsePin(*expected); err != nil {
		fmt.Fprintln(stderr, "artex-evidence-verify: -sha256:", err)
		return 2
	}

	res := exportverify.VerifyFile(fs.Arg(0), *expected, limits)
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
	} else {
		printText(stdout, res)
	}
	switch res.Outcome {
	case exportverify.OutcomePass:
		return 0
	case exportverify.OutcomeNoBoundTraffic:
		if *requireBindings {
			return 3
		}
		return 0
	}
	return 1
}

func printText(w io.Writer, res exportverify.Result) {
	if res.Outcome == exportverify.OutcomeRefused {
		fmt.Fprintf(w, "refused: %s\n", res.Refusal)
	}
	if res.SHA256 != "" {
		fmt.Fprintf(w, "archive sha256: %s (%d bytes)\n", res.SHA256, res.ArchiveBytes)
		switch res.Pin {
		case exportverify.PinMatched:
			fmt.Fprintln(w, "independent digest: matched; these are the bytes the supplied SHA-256 names")
		case exportverify.PinMismatched:
			fmt.Fprintln(w, "independent digest: MISMATCHED; this is not the file the supplied SHA-256 names")
		default:
			fmt.Fprintln(w, "independent digest: absent; no -sha256 was given, so nothing ties this file to the sender's copy")
		}
	}
	if res.Outcome != exportverify.OutcomeRefused {
		fmt.Fprintf(w, "entries: %d (%d outside evidence/, read for ZIP integrity only)\n", res.Entries, res.OtherEntries)
		fmt.Fprintf(w, "bindings checked: %d, consistent with their manifest: %d\n", res.BindingsChecked, res.BindingsConsistent)
		if res.IdentityNotRecomputed > 0 {
			fmt.Fprintf(w, "snapshot identity not recomputed for %d binding(s): the snapshot has fields this version does not know\n", res.IdentityNotRecomputed)
		}
		for _, f := range res.Failures {
			fmt.Fprintf(w, "FAIL %s\n", f)
		}
		if res.FailuresOmitted > 0 {
			fmt.Fprintf(w, "FAIL %d further reason(s) not shown\n", res.FailuresOmitted)
		}
	}
	fmt.Fprintf(w, "result: %s\n", res.Outcome)
	switch res.Outcome {
	case exportverify.OutcomePass:
		fmt.Fprintln(w, "note: a pass covers the bindings present. It cannot show that a finding or binding was left out, that the capture is authentic, or that the finding is correct.")
	case exportverify.OutcomeNoBoundTraffic:
		fmt.Fprintln(w, "note: this export binds no traffic, so no traffic was checked.")
	}
}
