package nuclei

import (
	"path/filepath"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// Scan steps: each template pass of a nuclei scan is one step on the scan
// page's pipeline (custom vulns, public HTTP, CVEs, ...). runNucleiScan
// records the mode's passes as pending before the first one runs, and
// runNucleiCommand moves each to running and then completed or failed. A pass
// the plan did not list still shows up when it starts, and a planned pass
// that never ran is marked skipped when the scan ends, so the plan below can
// never hide or invent a pass.

type plannedPass struct {
	dir string // template folder, relative to the root
	out string // result file name
}

// plannedPasses mirrors the passes runFullScan and the mode scans run.
func plannedPasses(mode ScanMode, root string) []plannedPass {
	// dirExists, not templatesPresent: the run itself warns about a missing
	// folder, once.
	present := func(rel string) bool { return dirExists(filepath.Join(root, rel)) }
	var passes []plannedPass
	add := func(rel, out string, when bool) {
		if when && present(rel) {
			passes = append(passes, plannedPass{dir: rel, out: out})
		}
	}
	switch mode {
	case ModeFull:
		add("nuclei_templates/vulns", "nuclei-custom-others.json", true)
		publicHTTP := present("nuclei-templates/http")
		add("nuclei-templates/http", "nuclei-public-http.json", true)
		add("nuclei-templates/http/technologies", "nuclei-technologies.json", !publicHTTP)
		for _, cat := range []string{"network", "ssl", "dns"} {
			add("nuclei-templates/"+cat, "nuclei-public-"+cat+".json", true)
		}
		add("nuclei_templates/cves", "nuclei-custom-cves.json", true)
		add("nuclei-templates/http/cves", "nuclei-public-cves.json", !publicHTTP)
		add("nuclei_templates/panels", "nuclei-custom-panels.json", true)
		add("nuclei-templates/http/exposed-panels", "nuclei-public-panels.json", !publicHTTP)
	case ModeCVEs:
		add("nuclei_templates/cves", "nuclei-custom-cves.json", true)
		add("nuclei-templates/http/cves", "nuclei-public-cves.json", true)
	case ModePanels:
		add("nuclei_templates/panels", "nuclei-custom-panels.json", true)
		add("nuclei-templates/http/exposed-panels", "nuclei-public-panels.json", true)
	case ModeDefaultLogins:
		add("nuclei_templates/default-logins", "nuclei-custom-default-logins.json", true)
		add("nuclei-templates/http/default-logins", "nuclei-public-default-logins.json", true)
	case ModeVulnerabilities:
		add("nuclei_templates/vulns", "nuclei-custom-vulnerabilities.json", true)
		add("nuclei-templates/http/vulnerabilities", "nuclei-public-vulnerabilities.json", true)
		add("nuclei-templates/dast/vulnerabilities", "nuclei-dast-vulnerabilities.json", true)
	}
	return passes
}

// passStepKey is a pass's step key: its result file name without ".json".
func passStepKey(outputFile string) string {
	return strings.TrimSuffix(filepath.Base(outputFile), ".json")
}

// passLabel names a template folder for the pipeline: "Custom vulns",
// "Public HTTP", "Public CVEs".
func passLabel(dir string) string {
	dir = filepath.ToSlash(dir)
	if root := filepath.ToSlash(utils.GetRootDir()); root != "" {
		dir = strings.TrimPrefix(strings.TrimPrefix(dir, root), "/")
	}
	origin := "Public"
	if strings.HasPrefix(dir, "nuclei_templates") {
		origin = "Custom"
	}
	parts := strings.Split(dir, "/")
	last := parts[len(parts)-1]
	switch last {
	case "http":
		last = "HTTP"
	case "cves":
		last = "CVEs"
	case "dns":
		last = "DNS"
	case "ssl":
		last = "SSL"
	case "vulns":
		last = "vulns"
	default:
		last = strings.ReplaceAll(last, "-", " ")
	}
	if len(parts) > 2 && parts[1] == "dast" {
		last = "DAST " + last
	}
	return origin + " " + last
}

// planScanSteps records the mode's passes as pending steps of the scan.
func planScanSteps(scanID string, mode ScanMode, root string) {
	if scanID == "" {
		return
	}
	for i, p := range plannedPasses(mode, root) {
		_ = db.UpsertScanStep(scanID, db.ScanStep{
			Key:    passStepKey(p.out),
			Label:  passLabel(p.dir),
			Status: "pending",
			Source: p.out,
			Ord:    i + 1,
		})
	}
}

// markPassStep records a pass's state; a pass the plan missed is added
// after the last step.
func markPassStep(scanID, templateDir, outputFile, status string) {
	if scanID == "" {
		return
	}
	key := passStepKey(outputFile)
	step := db.ScanStep{Key: key, Label: passLabel(templateDir), Status: status, Source: filepath.Base(outputFile)}
	now := time.Now().Unix()
	if status == "running" {
		step.StartedAt = now
	} else {
		step.FinishedAt = now
	}
	if steps, err := db.ListScanSteps(scanID); err == nil {
		known := false
		for _, s := range steps {
			if s.Key == key {
				known, step.Ord = true, s.Ord
				break
			}
		}
		if !known {
			step.Ord, _ = db.NextScanStepOrd(scanID)
		}
	}
	_ = db.UpsertScanStep(scanID, step)
}

// finishScanSteps marks planned passes that never started as skipped.
func finishScanSteps(scanID string) {
	if scanID == "" {
		return
	}
	steps, err := db.ListScanSteps(scanID)
	if err != nil {
		return
	}
	for _, s := range steps {
		if s.Status == "pending" || s.Status == "running" {
			status := "skipped"
			if s.Status == "running" {
				status = "failed"
			}
			_ = db.UpsertScanStep(scanID, db.ScanStep{Key: s.Key, Status: status, FinishedAt: time.Now().Unix()})
		}
	}
}
