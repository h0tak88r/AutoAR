package api

// Scan → Findings ingestion: a scan's vulnerability hits become findings, one
// per hit across scans. findings_import.go says when.
//
// Only confirmed-vulnerability modules feed Findings: nuclei, zerodays,
// misconfig, DNS takeover/dangling, secrets/exposure, dalfox/sqlmap,
// dependency confusion, backups, AEM, exposed MCP servers, open buckets and
// Firebase. Candidate lists (GF patterns, kxss/reflection, client-side sinks,
// ffuf, CSP gadget-chain hosts) are leads to test, not vulnerabilities, and
// stay on the scan page.

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/r2storage"
	"github.com/h0tak88r/AutoAR/internal/triage"
)

const (
	maxNucleiHitsPerScan  = 50000 // read, after the severity filter
	maxNewFindingsPerScan = 2000
)

// ingestableVulnFile reports whether a non-nuclei result file holds
// confirmed findings (as opposed to candidates to test).
func ingestableVulnFile(name string) bool {
	n := strings.ToLower(filepath.Base(name))
	for _, skip := range []string{"nuclei", "gf-", "kxss", "reflection", "js-clientside", "ffuf", "fuzz", "csp-gadget"} {
		if strings.Contains(n, skip) {
			return false
		}
	}
	for _, ok := range []string{"zeroday", "misconfig", "takeover", "dangling", "dnsreap", "cf1016", "cf-1016",
		"exposure", "secret", "dalfox", "sqlmap", "depconf", "confusion", "backup", "aem", "mcp-server",
		"mcp_discovery", "aws-", "azure-", "gcp-", "bucket", "s3-", "firebase"} {
		if strings.Contains(n, ok) {
			return true
		}
	}
	return false
}

var slugRe = regexp.MustCompile(`[^a-z0-9]+`)

func slugify(s string, max int) string {
	s = strings.Trim(slugRe.ReplaceAllString(strings.ToLower(s), "-"), "-")
	if len(s) > max {
		s = strings.Trim(s[:max], "-")
	}
	return s
}

// moduleOf names the module a result file came from.
func moduleOf(file, module string) string {
	n := strings.ToLower(filepath.Base(file))
	switch {
	case strings.Contains(n, "zeroday"):
		return "zerodays"
	case strings.Contains(n, "misconfig"):
		return "misconfig"
	case strings.Contains(n, "takeover"), strings.Contains(n, "dangling"), strings.Contains(n, "dnsreap"),
		strings.Contains(n, "cf1016"), strings.Contains(n, "cf-1016"):
		return "dns-takeover"
	case strings.Contains(n, "secret"), strings.Contains(n, "exposure"):
		return "exposure"
	case strings.Contains(n, "dalfox"):
		return "dalfox"
	case strings.Contains(n, "sqlmap"):
		return "sqlmap"
	case strings.Contains(n, "depconf"), strings.Contains(n, "confusion"):
		return "depconf"
	case strings.Contains(n, "mcp"):
		return "mcp-server"
	case strings.Contains(n, "bucket"), strings.Contains(n, "s3-"), strings.Contains(n, "aws-"),
		strings.Contains(n, "azure-"), strings.Contains(n, "gcp-"):
		return "buckets"
	case strings.Contains(n, "firebase"):
		return "firebase"
	case strings.Contains(n, "backup"):
		return "backup"
	case strings.Contains(n, "aem"):
		return "aem"
	}
	if m := strings.TrimSpace(module); m != "" && m != "autoar" {
		return m
	}
	return strings.TrimSuffix(n, filepath.Ext(n))
}

// findingFromRow turns one parsed (non-nuclei) result row into a scanner hit.
// ok is false for rows with nothing to identify.
func findingFromRow(scanID string, r parsedFinding) (triage.Finding, bool) {
	title := strings.TrimSpace(firstNonEmptyStr(r.Finding, r.CategoryName))
	target := strings.TrimSpace(firstNonEmptyStr(r.Target, r.Path))
	if title == "" && target == "" {
		return triage.Finding{}, false
	}
	module := moduleOf(r.File, r.Module)
	if title == "" {
		title = module + " finding"
	}
	sev := triage.NormalizeSeverity(r.Severity)
	if sev == "unknown" || sev == "" {
		sev = "medium" // confirmed-vuln modules rarely grade themselves
	}
	f := triage.Finding{
		ScanID: scanID, TemplateID: module + ":" + slugify(title, 80), Name: clipStr(title, 200),
		Severity: sev, Host: db.HostOf(target), MatchedAt: target, Type: module,
		Description: clipStr(strings.TrimSpace(r.Context), 2000), Matcher: clipStr(r.MatcherValue, 300),
	}
	if v := strings.TrimSpace(r.Value); v != "" {
		f.Extracted = []string{clipStr(v, 500)}
	}
	if len(r.Raw) > 0 {
		if b, err := json.Marshal(r.Raw); err == nil {
			f.Response = clipStr(string(b), 6000) // the module's own record is the evidence
		}
	}
	if cve := db.FirstCVE(title, r.Context, r.Value); cve != "" {
		f.CVE = []string{cve}
	}
	return f, true
}

func isNucleiResultFile(a *db.ScanArtifact) bool {
	name := strings.ToLower(filepath.Base(a.FileName))
	if !strings.HasSuffix(name, ".json") && !strings.HasSuffix(name, ".jsonl") {
		return false
	}
	return strings.Contains(name, "nuclei") || strings.EqualFold(a.Module, "nuclei")
}

// openArtifact returns a reader for an indexed result file: the local copy
// when present, else the R2 object (size-capped).
func openArtifact(scanID string, a *db.ScanArtifact) (io.ReadCloser, error) {
	for _, p := range []string{a.LocalPath, filepath.Join(getScanResultsDir(scanID), filepath.Base(a.FileName))} {
		if p == "" {
			continue
		}
		if f, err := os.Open(p); err == nil {
			return f, nil
		}
	}
	if a.R2Key == "" || !r2storage.IsEnabled() {
		return nil, fmt.Errorf("%s: not available locally or in R2", a.FileName)
	}
	if a.SizeBytes > 512<<20 {
		return nil, fmt.Errorf("%s: too large to read from R2 (%d bytes)", a.FileName, a.SizeBytes)
	}
	b, err := r2storage.GetObjectBytes(a.R2Key)
	if err != nil {
		return nil, err
	}
	return io.NopCloser(bytes.NewReader(b)), nil
}

// collectScanFindings streams a scan's nuclei result files (JSONL or a JSON
// array) and returns the findings at or above minSeverity.
func collectScanFindings(scanID, minSeverity string) ([]triage.Finding, error) {
	arts, err := db.ListScanArtifacts(scanID)
	if err != nil {
		return nil, err
	}
	minRank := triage.SeverityRank(minSeverity)
	seen := map[string]bool{}
	var out []triage.Finding
	keep := func(line []byte) {
		f, ok := triage.ParseNucleiLine(line, scanID)
		if !ok || triage.SeverityRank(f.Severity) < minRank || seen[f.Key()] || len(out) >= maxNucleiHitsPerScan {
			return
		}
		seen[f.Key()] = true
		out = append(out, f)
	}
	files := map[string]bool{}
	for _, a := range arts {
		if a == nil || !isNucleiResultFile(a) || files[filepath.Base(a.FileName)] {
			continue
		}
		files[filepath.Base(a.FileName)] = true
		rc, err := openArtifact(scanID, a)
		if err != nil {
			log.Printf("[findings] %s: %v", scanID, err)
			continue
		}
		br := bufio.NewReaderSize(rc, 64<<10)
		if first, _ := br.Peek(1); len(first) == 1 && first[0] == '[' {
			var arr []json.RawMessage
			if json.NewDecoder(io.LimitReader(br, 512<<20)).Decode(&arr) == nil {
				for _, item := range arr {
					keep(item)
				}
			}
		} else {
			sc := bufio.NewScanner(br)
			sc.Buffer(make([]byte, 64<<10), 16<<20)
			for sc.Scan() {
				if line := bytes.TrimSpace(sc.Bytes()); len(line) > 0 {
					keep(line)
				}
			}
		}
		rc.Close()
	}
	return out, nil
}

// ingestScanFindings records a scan's vulnerability hits as findings and returns
// how many it holds and how many of them are new. includeInfo also takes
// info-level nuclei detections, which are skipped by default.
func ingestScanFindings(scanID string, includeInfo bool) (hits, created int) {
	minSev := "low"
	if includeInfo {
		minSev = "info"
	}
	var all []triage.Finding
	seen := map[string]bool{}
	add := func(f triage.Finding) {
		if k := f.Key(); !seen[k] {
			seen[k] = true
			all = append(all, f)
		}
	}
	nucleiHits, err := collectScanFindings(scanID, minSev)
	if err != nil {
		log.Printf("[findings] %s: nuclei results: %v", scanID, err)
	}
	for _, f := range nucleiHits {
		add(f)
	}
	rows, err := collectParsedRows(scanID, "vulnerability", 20000)
	if err != nil {
		log.Printf("[findings] %s: parsed results: %v", scanID, err)
	}
	for _, r := range rows {
		if !ingestableVulnFile(r.File) {
			continue
		}
		if f, ok := findingFromRow(scanID, r); ok && triage.SeverityRank(f.Severity) >= triage.SeverityRank(minSev) {
			add(f)
		}
	}

	for _, f := range all {
		if created >= maxNewFindingsPerScan {
			break
		}
		host := db.HostOf(firstNonEmptyStr(f.Host, f.MatchedAt))
		hp := resolveHostProgramCached(host)
		module := f.Type
		if module == "" || module == "http" || module == "dns" || module == "network" || module == "ssl" {
			module = "nuclei"
		}
		ev, _ := json.Marshal(f)
		rec := &db.Finding{
			Title: clipStr(f.Title(), 300), CVE: db.FirstCVE(strings.Join(f.CVE, " "), f.TemplateID, f.Name),
			Host: host, Program: hp.Program, Platform: hp.Platform, ProgramMatch: hp.Match, Severity: f.Severity,
			Source: "scan:" + scanID, Status: "discovered",
			FKey: f.Key(), ScanID: scanID, Module: module, TemplateID: f.TemplateID, MatchedAt: f.MatchedAt,
			Evidence: string(ev),
		}
		isNew, err := db.RecordScanFinding(rec)
		if err != nil {
			log.Printf("[findings] %s: record %s: %v", scanID, f.TemplateID, err)
			continue
		}
		if isNew {
			created++
		}
		hits++
	}
	return hits, created
}

func firstNonEmptyStr(v ...string) string {
	for _, s := range v {
		if strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}

func clipStr(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}
