package db

// The nuclei template saved on a CVE: one a person pasted or changed on the CVE
// Radar page, or one an agent sent over MCP. It belongs to the CVE, not to a
// run: it shows whenever the CVE is opened, and every run of the CVE uses it
// instead of looking for one. Saving never starts a scan.

import (
	"errors"
	"strings"
	"time"
)

// CVETemplate is the template saved on one CVE.
type CVETemplate struct {
	CVEID      string `json:"cve_id"`
	Source     string `json:"source"` // edited (a person's) | agent
	TemplateID string `json:"template_id"`
	Body       string `json:"body"`
	SavedBy    string `json:"saved_by"`
	SavedAt    int64  `json:"saved_at"`
}

var cveTemplateReady lazyTables

func cveTemplateDB() (triageConn, error) {
	return cveTemplateReady.open("cve_templates", []string{`CREATE TABLE IF NOT EXISTS cve_templates (
		cve_id TEXT PRIMARY KEY,
		source TEXT NOT NULL DEFAULT '',
		template_id TEXT NOT NULL DEFAULT '',
		body TEXT NOT NULL,
		saved_by TEXT NOT NULL DEFAULT '',
		saved_at BIGINT NOT NULL DEFAULT 0
	)`})
}

// SaveCVETemplate saves t on its CVE, in place of the one it had.
func SaveCVETemplate(t CVETemplate) error {
	if t.CVEID = normCVEID(t.CVEID); t.CVEID == "" || strings.TrimSpace(t.Body) == "" {
		return errors.New("a CVE id and a template are required")
	}
	c, err := cveTemplateDB()
	if err != nil {
		return err
	}
	return c.exec(`INSERT INTO cve_templates (cve_id, source, template_id, body, saved_by, saved_at) VALUES (?,?,?,?,?,?)
		ON CONFLICT (cve_id) DO UPDATE SET source = excluded.source, template_id = excluded.template_id,
			body = excluded.body, saved_by = excluded.saved_by, saved_at = excluded.saved_at`,
		t.CVEID, t.Source, t.TemplateID, t.Body, truncateRunes(strings.TrimSpace(t.SavedBy), 60), time.Now().UTC().Unix())
}

// GetCVETemplate returns the template saved on a CVE; (nil, nil) without one.
func GetCVETemplate(cveID string) (*CVETemplate, error) {
	c, err := cveTemplateDB()
	if err != nil {
		return nil, err
	}
	var out *CVETemplate
	err = c.query(`SELECT cve_id, source, template_id, body, saved_by, saved_at FROM cve_templates WHERE cve_id = ?`, func(r rowScanner) error {
		out = &CVETemplate{}
		return r.Scan(&out.CVEID, &out.Source, &out.TemplateID, &out.Body, &out.SavedBy, &out.SavedAt)
	}, normCVEID(cveID))
	return out, err
}

// DeleteCVETemplate takes the saved template off a CVE.
func DeleteCVETemplate(cveID string) error {
	c, err := cveTemplateDB()
	if err != nil {
		return err
	}
	return c.exec(`DELETE FROM cve_templates WHERE cve_id = ?`, normCVEID(cveID))
}

// CVETemplateSources says which of the CVEs have a saved template: CVE id → source.
func CVETemplateSources(ids []string) (map[string]string, error) {
	out := map[string]string{}
	if len(ids) == 0 {
		return out, nil
	}
	c, err := cveTemplateDB()
	if err != nil {
		return nil, err
	}
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = normCVEID(id)
	}
	err = c.query(`SELECT cve_id, source FROM cve_templates WHERE cve_id IN (?`+strings.Repeat(",?", len(ids)-1)+`)`, func(r rowScanner) error {
		var id, source string
		if err := r.Scan(&id, &source); err != nil {
			return err
		}
		out[id] = source
		return nil
	}, args...)
	return out, err
}
