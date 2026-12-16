package dockerhunt

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/utils"
)

const moduleName = "docker-exposure"

// Output files in the scan folder. The inventory is recon (not counted as
// findings); the other three are findings.
const (
	fileInventory = "docker-inventory.json"
	fileHistory   = "docker-build-history-findings.json"
	fileSecrets   = "docker-layer-secrets.json"
	fileInfra     = "docker-exposed-infra.json"
)

type finding struct {
	Target      string   `json:"target"`
	Finding     string   `json:"finding"`
	Severity    string   `json:"severity"`
	Type        string   `json:"type"`
	Module      string   `json:"module"`
	URL         string   `json:"url,omitempty"`
	Image       string   `json:"image,omitempty"`
	Step        int      `json:"step,omitempty"`
	Rule        string   `json:"rule,omitempty"`
	Instruction string   `json:"instruction,omitempty"`
	Items       []string `json:"items,omitempty"`
	Description string   `json:"description"`
}

// hubTagURL links to a tag's page on Docker Hub ("ns/repo:tag").
func hubTagURL(ref string) string {
	repo, tag, _ := strings.Cut(ref, ":")
	if tag == "" {
		tag = "latest"
	}
	return fmt.Sprintf("https://hub.docker.com/r/%s/tags?name=%s", repo, tag)
}

// hubLayersURL links to an image's layer view, which shows every build step.
func hubLayersURL(ref, digest string) string {
	repo, tag, _ := strings.Cut(ref, ":")
	if digest == "" {
		return hubTagURL(ref)
	}
	return fmt.Sprintf("https://hub.docker.com/layers/%s/%s/images/%s", repo, tag, strings.Replace(digest, ":", "-", 1))
}

func writeOutputs(res *Result) {
	scanID := utils.GetCurrentScanID()
	if scanID == "" {
		return
	}
	target := firstNonEmpty(res.RootDomain, res.Target)

	var inventoryInfra []InfraExposure
	var infra []finding
	for _, e := range res.Exposures {
		if !e.Actionable() {
			inventoryInfra = append(inventoryInfra, e)
			continue
		}
		infra = append(infra, finding{Target: target, Finding: e.Detail, Severity: e.Severity,
			Type: "docker-" + e.Kind, Module: moduleName, URL: e.URL, Items: e.Items, Description: e.Detail})
	}

	inv := map[string]any{
		"target":       res.Target,
		"root_domain":  res.RootDomain,
		"namespaces":   res.Namespaces,
		"deep_scanned": res.DeepScanned,
		"deep_skipped": res.DeepSkipped,
		"pull_budget":  res.PullBudget,
		"infra_seen":   inventoryInfra,
	}
	if err := utils.WriteJSONToScanDir(scanID, fileInventory, inv); err != nil {
		warnf("[DOCKER] Writing %s failed: %v", fileInventory, err)
	}

	var hist []finding
	for _, h := range res.HistoryHits {
		hist = append(hist, finding{Target: target, Severity: h.Severity, Type: "docker-build-secret", Module: moduleName,
			Finding: fmt.Sprintf("%s build step %d: %s", h.Image, h.Step, h.Rule),
			URL:     hubLayersURL(h.Image, h.Digest),
			Image:   h.Image, Step: h.Step, Rule: h.Rule, Instruction: h.Instruction,
			Description: "Image build history copies a credential file or carries a secret inline; the file stays in that layer even if a later step deletes it. Pull the layer to confirm (secret values masked here)."})
	}
	if len(hist) > 0 {
		if err := utils.WriteJSONToScanDir(scanID, fileHistory, hist); err != nil {
			warnf("[DOCKER] Writing %s failed: %v", fileHistory, err)
		}
	}

	if len(res.Secrets) > 0 {
		objs := make([]map[string]any, 0, len(res.Secrets))
		for _, line := range res.Secrets {
			var m map[string]any
			if json.Unmarshal([]byte(line), &m) != nil {
				continue
			}
			if img := dockerSourceImage(m); img != "" {
				m["image_url"] = hubTagURL(strings.TrimPrefix(img, "docker.io/"))
			}
			objs = append(objs, m)
		}
		if err := utils.WriteJSONToScanDir(scanID, fileSecrets, objs); err != nil {
			warnf("[DOCKER] Writing %s failed: %v", fileSecrets, err)
		}
	}

	if len(infra) > 0 {
		if err := utils.WriteJSONToScanDir(scanID, fileInfra, infra); err != nil {
			warnf("[DOCKER] Writing %s failed: %v", fileInfra, err)
		}
	}

	if len(hist) == 0 && len(res.Secrets) == 0 && len(infra) == 0 {
		_ = utils.WriteNoFindingsJSON(scanID, target, moduleName, "docker-exposure-findings.json")
	}
}

// dockerSourceImage reads "image:tag" from a TruffleHog docker finding.
func dockerSourceImage(m map[string]any) string {
	sm, _ := m["SourceMetadata"].(map[string]any)
	data, _ := sm["Data"].(map[string]any)
	d, _ := data["Docker"].(map[string]any)
	img, _ := d["image"].(string)
	if img == "" {
		return ""
	}
	if tag, _ := d["tag"].(string); tag != "" && !strings.Contains(img, ":") {
		img += ":" + tag
	}
	return img
}
