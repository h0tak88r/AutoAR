package api

// Keyhack catalog seeding.
//
// keyhack_templates has had an upsert on both DB backends since the feature
// landed and no caller anywhere, so the table was always empty: GET
// /api/keyhacks returned [], the dashboard Keyhacks page showed nothing, and
// the key patterns in ui/pages/keyhacks.js could name a leaked key's provider
// but never say how to prove it was live.
//
// The bundled catalog in keyhack_templates.json fixes that. It is upserted on
// keyname at boot, so edits to the file ship with a release while any template
// the operator adds under a different name is left alone.

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"log"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/db"
)

//go:embed keyhack_templates.json
var keyhackCatalogJSON []byte

// keyhackTemplate mirrors one entry of keyhack_templates.json.
type keyhackTemplate struct {
	Keyname         string `json:"keyname"`
	Method          string `json:"method"`
	URL             string `json:"url"`
	Header          string `json:"header"`
	Body            string `json:"body"`
	CommandTemplate string `json:"command_template"`
	Description     string `json:"description"`
	Notes           string `json:"notes"`
}

// keyhackCatalog parses the bundled catalog.
func keyhackCatalog() ([]keyhackTemplate, error) {
	var out []keyhackTemplate
	if err := json.Unmarshal(keyhackCatalogJSON, &out); err != nil {
		return nil, fmt.Errorf("keyhack_templates.json: %w", err)
	}
	for i, t := range out {
		if strings.TrimSpace(t.Keyname) == "" {
			return nil, fmt.Errorf("keyhack_templates.json: entry %d has no keyname", i)
		}
		if strings.TrimSpace(t.CommandTemplate) == "" {
			return nil, fmt.Errorf("keyhack_templates.json: %q has no command_template", t.Keyname)
		}
	}
	return out, nil
}

// SeedKeyhackTemplates upserts the bundled catalog into the database. Called at
// API start-up; safe to call repeatedly.
func SeedKeyhackTemplates() {
	cat, err := keyhackCatalog()
	if err != nil {
		log.Printf("[keyhack] bundled catalog is unreadable: %v", err)
		return
	}
	seeded := 0
	for _, t := range cat {
		if err := db.InsertKeyhackTemplate(t.Keyname, t.CommandTemplate, t.Method, t.URL, t.Header, t.Body, t.Notes, t.Description); err != nil {
			log.Printf("[keyhack] seeding %q failed: %v", t.Keyname, err)
			continue
		}
		seeded++
	}
	log.Printf("[keyhack] catalog ready: %d/%d validation template(s)", seeded, len(cat))
}

// renderKeyhackCommand substitutes a key into a template's command, URL and
// header. The placeholder is {{KEY}}; a template that carries none gets the key
// appended as a comment rather than silently producing a command that does not
// use it.
func renderKeyhackCommand(tpl db.KeyhackTemplate, key string) string {
	cmd := tpl.CommandTemplate
	if strings.Contains(cmd, "{{KEY}}") {
		return strings.ReplaceAll(cmd, "{{KEY}}", key)
	}
	return cmd + "   # key: " + key
}
