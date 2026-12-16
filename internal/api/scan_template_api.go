package api

// The nuclei template(s) a scan ran. Every way of running nuclei across the
// corpus records its template in the scan's command ("inprocess:nuclei
// target=… template=<path or id>"): a pasted YAML is saved as
// <results>/global-subdomains/templates/<scan>.yaml, a race pass and the
// template watcher stage a directory, and a bundled template is referenced by
// path or id. This resolves that reference back to the YAML so the scan page,
// the MCP scan_detail tool and the AI agent can show what actually ran.
//
// Reads are confined to the bundled template tree and the results dir, as in
// nuclei_template_lookup.go, so a crafted command can't read other files.

import (
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/gin-gonic/gin"
	"gopkg.in/yaml.v3"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

const (
	scanTemplateFileMax  = 256 << 10 // per template file
	scanTemplateMaxFiles = 50        // a staged watcher dir can hold many
)

// scanTemplateFile is one template as the scan page shows it.
type scanTemplateFile struct {
	File      string `json:"file"`
	ID        string `json:"id,omitempty"`
	Name      string `json:"name,omitempty"`
	Severity  string `json:"severity,omitempty"`
	Size      int64  `json:"size"`
	Truncated bool   `json:"truncated,omitempty"`
	YAML      string `json:"yaml"`
}

// scanTemplateInfo is the template part of a scan.
type scanTemplateInfo struct {
	Ref   string             `json:"ref"`            // what the command recorded
	Files []scanTemplateFile `json:"files"`          // resolved YAML, possibly empty
	More  int                `json:"more,omitempty"` // files past scanTemplateMaxFiles
	Note  string             `json:"note,omitempty"` // why nothing resolved
}

// scanTemplateRef is the template a nuclei scan's command recorded: the first
// field after " template=" (a targeted run appends " targeted=true hosts=N").
func scanTemplateRef(command string) string {
	t := commandTemplate(command)
	if f := strings.Fields(t); len(f) > 0 {
		return f[0]
	}
	return ""
}

func readTemplateFile(p string) (scanTemplateFile, bool) {
	// Lstat: a symlink is not followed out of the allowed folders.
	st, err := os.Lstat(p)
	if err != nil || !st.Mode().IsRegular() {
		return scanTemplateFile{}, false
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return scanTemplateFile{}, false
	}
	out := scanTemplateFile{File: filepath.Base(p), Size: st.Size()}
	if len(raw) > scanTemplateFileMax {
		raw, out.Truncated = raw[:scanTemplateFileMax], true
	}
	out.YAML = string(raw)
	var meta struct {
		ID   string `yaml:"id"`
		Info struct {
			Name     string `yaml:"name"`
			Severity string `yaml:"severity"`
		} `yaml:"info"`
	}
	if yaml.Unmarshal(raw, &meta) == nil {
		out.ID, out.Name, out.Severity = meta.ID, meta.Info.Name, strings.ToLower(meta.Info.Severity)
	} else if m := tplIDLineRE.FindStringSubmatch(out.YAML); m != nil {
		out.ID = m[1]
	}
	return out, true
}

func isTemplateFile(name string) bool {
	n := strings.ToLower(name)
	return strings.HasSuffix(n, ".yaml") || strings.HasSuffix(n, ".yml")
}

// resolveScanTemplate finds the YAML behind a scan's template reference.
func resolveScanTemplate(rec *db.ScanRecord) *scanTemplateInfo {
	if rec == nil || !strings.Contains(rec.Command, " template=") {
		return nil
	}
	ref := scanTemplateRef(rec.Command)
	if ref == "" {
		return nil
	}
	info := &scanTemplateInfo{Ref: ref, Files: []scanTemplateFile{}}
	bundled := filepath.Join(utils.GetRootDir(), "nuclei_templates")
	roots := []string{bundled, utils.GetResultsDir()}

	path := ref
	if !filepath.IsAbs(path) {
		path = filepath.Join(bundled, ref)
	}
	if !withinAny(path, roots...) {
		info.Note = "the template sits outside the template and results folders, so it is not shown"
		return info
	}
	st, err := os.Stat(path)
	switch {
	case err == nil && !st.IsDir():
		if f, ok := readTemplateFile(path); ok {
			info.Files = append(info.Files, f)
		}
	case err == nil && st.IsDir():
		var paths []string
		_ = filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() && isTemplateFile(d.Name()) {
				paths = append(paths, p)
			}
			return nil
		})
		sort.Strings(paths)
		if len(paths) > scanTemplateMaxFiles {
			info.More = len(paths) - scanTemplateMaxFiles
			paths = paths[:scanTemplateMaxFiles]
		}
		for _, p := range paths {
			if f, ok := readTemplateFile(p); ok {
				info.Files = append(info.Files, f)
			}
		}
	case filepath.IsAbs(ref):
		info.Note = "the template file is no longer on disk"
	default:
		// A bundled template referenced by id rather than path.
		if _, p := templateByID(bundled, ref, ""); p != "" {
			if f, ok := readTemplateFile(p); ok {
				info.Files = append(info.Files, f)
			}
		}
	}
	if len(info.Files) == 0 && info.Note == "" {
		info.Note = "no template file was found for this reference"
	}
	return info
}

// scanDetailView is a scan record with its private flag and template.
type scanDetailView struct {
	*db.ScanRecord
	Template *scanTemplateInfo `json:"template,omitempty"`
	Queue    *scanQueueInfo    `json:"queue,omitempty"` // set while the scan waits for a slot
}

// mcpScanDetail is the scan_detail tool's answer.
func mcpScanDetail(rec *db.ScanRecord) scanDetailView {
	rec.Private = db.IsScanPrivate(rec.ScanID)
	return scanDetailView{ScanRecord: rec, Template: resolveScanTemplate(rec), Queue: scanQueueState(rec)}
}

// apiScanTemplate (GET /api/scans/:id/template) — the template(s) a nuclei
// scan ran. 404 when the scan ran no template.
func apiScanTemplate(c *gin.Context) {
	rec, err := db.GetScan(strings.TrimSpace(c.Param("id")))
	if err != nil || rec == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "scan not found"})
		return
	}
	info := resolveScanTemplate(rec)
	if info == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "this scan did not run a nuclei template"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"scan_id": rec.ScanID, "template": info})
}
