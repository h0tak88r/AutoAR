package server

import (
	"archive/zip"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/report"
)

func writeFindingsEvidenceZip(out io.Writer, findings []*db.DBFinding, stage string, now time.Time, mask ...*textMasker) error {
	zw := zip.NewWriter(out)
	if err := writeFindingsZipEntries(zw, findings, stage, now, mask...); err != nil {
		zw.Close()
		return err
	}
	return zw.Close()
}

func writeFindingsZipEntries(zw *zip.Writer, findings []*db.DBFinding, stage string, now time.Time, mask ...*textMasker) error {
	store := evidence.New(nil, nil, stage) // private export copy; not subject to GC
	used, start := map[string]int{}, time.Now()
	for _, f := range findings {
		base := report.FindingFilename(f)
		name := base
		if n := used[base]; n > 0 {
			name = fmt.Sprintf("%s-%d.md", strings.TrimSuffix(base, ".md"), n+1)
		}
		used[base]++
		w, err := zw.Create(name)
		if err != nil {
			return err
		}
		if _, err = io.WriteString(w, report.SingleFindingMarkdown(f, now)); err != nil {
			return err
		}
		for _, b := range f.TrafficBindings {
			prefix := fmt.Sprintf("evidence/%d/%d/", f.ID, b.ID)
			w, err := zw.Create(prefix + "manifest.json")
			if err != nil {
				return err
			}
			if err = json.NewEncoder(w).Encode(b); err != nil {
				return err
			}
			for _, side := range []string{"request", "response"} {
				if err := func() error {
					stored, _, err := store.OpenBody(b.Snapshot, side)
					if err != nil {
						return err
					}
					defer stored.Close()
					head, body, err := cmp.Or(mask...).file(evidenceHead(b.Snapshot, side), stored, start)
					if err != nil {
						return err
					}
					w, err := zw.Create(prefix + side + ".http")
					if err != nil {
						return err
					}
					if _, err = io.WriteString(w, strings.TrimRight(head, "\r\n")+"\n\n"); err != nil {
						return err
					}
					if _, err = io.Copy(w, body); err != nil {
						return err
					}
					if _, err = body.Seek(0, io.SeekStart); err != nil {
						return err
					}
					w, err = zw.Create(prefix + side + ".bin")
					if err != nil {
						return err
					}
					_, err = io.Copy(w, body)
					return err
				}(); err != nil {
					return err
				}
			}
		}
		if len(f.TrafficBindings) > 0 {
			if err := writeFindingPoCZipEntries(zw, f, store, fmt.Sprintf("poc/%d/", f.ID), now, mask...); err != nil {
				return err
			}
		}
	}
	return nil
}

func writeFindingPoCZipEntries(zw *zip.Writer, f *db.DBFinding, store *evidence.Store, prefix string, now time.Time, mask ...*textMasker) error {
	bundle, err := evidence.BuildPoCBundle(f, store, now)
	if err != nil {
		return err
	}
	cmp.Or(mask...).proof(bundle, f.TrafficBindings) // AutoAR
	pocJSON, err := evidence.MarshalPoCBundleJSON(bundle)
	if err != nil {
		return err
	}
	for _, entry := range []struct {
		name string
		data []byte
	}{
		{prefix + "poc.json", pocJSON},
		{prefix + "repro.py", []byte(evidence.RenderReproPython(bundle))},
		{prefix + "repro.sh", []byte(evidence.RenderReproShell(bundle))},
	} {
		w, err := zw.Create(entry.name)
		if err != nil {
			return err
		}
		if _, err := w.Write(entry.data); err != nil {
			return err
		}
	}
	return nil
}

func buildSingleFindingPoCZip(path string, f *db.DBFinding, stage string, now time.Time, mask ...*textMasker) error {
	out, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	writeErr := func() error {
		zw, start := zip.NewWriter(out), time.Now()
		store := evidence.New(nil, nil, stage)
		w, err := zw.Create("finding.md")
		if err != nil {
			zw.Close()
			return err
		}
		if _, err := io.WriteString(w, report.SingleFindingMarkdown(f, now)); err != nil {
			zw.Close()
			return err
		}
		if err := writeFindingPoCZipEntries(zw, f, store, "", now, mask...); err != nil {
			zw.Close()
			return err
		}
		for _, b := range f.TrafficBindings {
			prefix := fmt.Sprintf("evidence/%d/%d/", f.ID, b.ID)
			w, err := zw.Create(prefix + "manifest.json")
			if err != nil {
				zw.Close()
				return err
			}
			if err = json.NewEncoder(w).Encode(b); err != nil {
				zw.Close()
				return err
			}
			for _, side := range []string{"request", "response"} {
				if err := func() error {
					stored, _, err := store.OpenBody(b.Snapshot, side)
					if err != nil {
						return err
					}
					defer stored.Close()
					head, body, err := cmp.Or(mask...).file(evidenceHead(b.Snapshot, side), stored, start) // AutoAR
					if err != nil {
						return err
					}
					w, err := zw.Create(prefix + side + ".http")
					if err != nil {
						return err
					}
					if _, err = io.WriteString(w, strings.TrimRight(head, "\r\n")+"\n\n"); err != nil {
						return err
					}
					if _, err = io.Copy(w, body); err != nil {
						return err
					}
					if _, err = body.Seek(0, io.SeekStart); err != nil {
						return err
					}
					w, err = zw.Create(prefix + side + ".bin")
					if err != nil {
						return err
					}
					_, err = io.Copy(w, body)
					return err
				}(); err != nil {
					zw.Close()
					return err
				}
			}
		}
		return zw.Close()
	}()
	syncErr := out.Sync()
	closeErr := out.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		return err
	}
	archive, err := zip.OpenReader(path)
	if err != nil {
		return err
	}
	defer archive.Close()
	for _, entry := range archive.File {
		r, err := entry.Open()
		if err != nil {
			return err
		}
		_, readErr := io.Copy(io.Discard, r)
		if err := errors.Join(readErr, r.Close()); err != nil {
			return err
		}
	}
	return nil
}

func buildFindingsEvidenceZip(path string, findings []*db.DBFinding, stage string, now time.Time, mask ...*textMasker) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	writeErr := writeFindingsEvidenceZip(f, findings, stage, now, mask...)
	syncErr := f.Sync()
	closeErr := f.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		return err
	}
	// Re-read every compressed entry to validate the finished ZIP, including CRCs,
	// before the caller starts an HTTP download response.
	archive, err := zip.OpenReader(path)
	if err != nil {
		return err
	}
	defer archive.Close()
	for _, entry := range archive.File {
		r, err := entry.Open()
		if err != nil {
			return err
		}
		_, readErr := io.Copy(io.Discard, r)
		if err := errors.Join(readErr, r.Close()); err != nil {
			return err
		}
	}
	return nil
}
