package dockerhunt

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/utils"
)

const moduleName = "docker-exposure"

// Output files in the scan folder. The inventory is recon (not counted as
// findings); keys that work and exposed services are findings.
const (
	fileInventory = "docker-inventory.json"
	// Build steps that handle a key or a password: mostly placeholders and examples, so
	// they are to look through too. Their images are scanned first.
	fileHistory = "docker-inventory-build-steps.json"
	fileSecrets = "docker-layer-secrets.json"
	// Keys that no provider confirmed, or that nobody tested: to look through, no findings.
	fileUnconfirmed = "docker-inventory-unconfirmed-keys.json"
	fileInfra       = "docker-exposed-infra.json"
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
	infra, inventoryInfra := infraRows(res)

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

	hist := historyRows(res)
	if len(hist) > 0 {
		if err := utils.WriteJSONToScanDir(scanID, fileHistory, hist); err != nil {
			warnf("[DOCKER] Writing %s failed: %v", fileHistory, err)
		}
	}

	confirmed, unconfirmed := secretRows(res)
	for file, rows := range map[string][]map[string]any{fileSecrets: confirmed, fileUnconfirmed: unconfirmed} {
		if len(rows) == 0 {
			continue
		}
		if err := utils.WriteJSONToScanDir(scanID, file, rows); err != nil {
			warnf("[DOCKER] Writing %s failed: %v", file, err)
		}
	}

	if len(infra) > 0 {
		if err := utils.WriteJSONToScanDir(scanID, fileInfra, infra); err != nil {
			warnf("[DOCKER] Writing %s failed: %v", fileInfra, err)
		}
	}

	if len(confirmed) == 0 && len(infra) == 0 {
		_ = utils.WriteNoFindingsJSON(scanID, target, moduleName, "docker-exposure-findings.json")
	}
}

// infraRows are the exposed services that are findings, and those that are inventory.
func infraRows(res *Result) (rows []finding, inventory []InfraExposure) {
	target := firstNonEmpty(res.RootDomain, res.Target)
	for _, e := range res.Exposures {
		if !e.Actionable() {
			inventory = append(inventory, e)
			continue
		}
		rows = append(rows, finding{Target: target, Finding: e.Detail, Severity: e.Severity,
			Type: "docker-" + e.Kind, Module: moduleName, URL: e.URL, Items: e.Items, Description: e.Detail})
	}
	return rows, inventory
}

// historyRows are the risky build steps as findings.
func historyRows(res *Result) (rows []finding) {
	for _, h := range res.HistoryHits {
		rows = append(rows, finding{Target: firstNonEmpty(res.RootDomain, res.Target), Severity: h.Severity, Type: "docker-build-secret", Module: moduleName,
			Finding: fmt.Sprintf("%s build step %d: %s", h.Image, h.Step, h.Rule),
			URL:     layersURL(h.Image, h.Digest),
			Image:   h.Image, Step: h.Step, Rule: h.Rule, Instruction: h.Instruction,
			Description: "Image build history copies a credential file or carries a secret inline; the file stays in that layer even if a later step deletes it. Pull the layer to confirm (secret values masked here)."})
	}
	return rows
}

// TargetKey names, in a row of TruffleHog, the domain whose image it is: the row itself
// only knows the registry.
const TargetKey = "docker_target"

// secretRows are the layer secrets as TruffleHog told them, with their image and target:
// those that their provider confirmed, which are findings, and the others. A key is one
// finding, however many files and layers hold it. One that works but is in an installed
// package is among the others: libraries ship public keys of their own.
func secretRows(res *Result) (confirmed, unconfirmed []map[string]any) {
	first := map[string]map[string]any{}
	for _, line := range res.Secrets {
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) != nil {
			continue
		}
		if img := dockerSourceImage(m); img != "" {
			m["image_url"] = ImageURL(img)
		}
		if res.RootDomain != "" {
			m[TargetKey] = res.RootDomain
		}
		verified, inPackage := keyPlace(line)
		if !verified || inPackage {
			if verified {
				m["note"] = "it works, but it is in a file of an installed package: most likely that software's public key"
			}
			unconfirmed = append(unconfirmed, m)
			continue
		}
		id := textOf(m[keyID])
		if seen := first[id]; id != "" && seen != nil {
			if also, _ := seen["also_in"].([]string); len(also) < maxPlaces {
				seen["also_in"] = append(also, dockerPlace(m))
			}
			continue
		}
		first[id] = m
		confirmed = append(confirmed, m)
	}
	return confirmed, unconfirmed
}

// maxPlaces caps the other places that a key's finding lists.
const maxPlaces = 50

// dockerPlace is the image and the file of a TruffleHog row.
func dockerPlace(m map[string]any) string {
	sm, _ := m["SourceMetadata"].(map[string]any)
	data, _ := sm["Data"].(map[string]any)
	d, _ := data["Docker"].(map[string]any)
	return strings.TrimSpace(dockerSourceImage(m) + " " + textOf(d["file"]))
}

// SweepEntry is what a sweep keeps of one domain that has no finding file.
type SweepEntry struct {
	Target     string           `json:"target"`
	Program    string           `json:"program,omitempty"`
	Namespaces []SweepNamespace `json:"namespaces,omitempty"`
	Scanned    []string         `json:"deep_scanned,omitempty"`
	Skipped    []string         `json:"deep_skipped,omitempty"`
	Infra      []InfraExposure  `json:"infra_seen,omitempty"`
	Findings   int              `json:"findings,omitempty"`
	BuildSteps []finding        `json:"build_steps,omitempty"`
	// Unverified are keys that no provider confirmed, or that nobody tested.
	Unverified      []map[string]any `json:"unverified,omitempty"`
	UnverifiedTotal int              `json:"unverified_total,omitempty"`
	NotProbed       string           `json:"not_probed,omitempty"`
	Error           string           `json:"error,omitempty"`
}

// SweepNamespace is a registry namespace with the company's name.
type SweepNamespace struct {
	Registry   string   `json:"registry"`
	Name       string   `json:"namespace"`
	Confidence string   `json:"confidence"`
	Evidence   []string `json:"evidence,omitempty"`
	Repos      int      `json:"repos"`
}

// maxUnverified caps the unconfirmed keys kept of one domain: an image full of test data
// can hold thousands.
const maxUnverified = 100

// WriteSweepFindings writes the findings of one domain of a sweep into the scan's folder
// and returns what the sweep keeps of the rest. n numbers the domain's files; its name stays out of them,
// because AutoAR tells by words in a file's name what is in it.
func WriteSweepFindings(scanID string, n int, res *Result) (SweepEntry, error) {
	e := SweepEntry{Target: firstNonEmpty(res.RootDomain, res.Target), Scanned: res.DeepScanned, Skipped: res.DeepSkipped, NotProbed: res.NotProbed}
	for _, ns := range res.Namespaces {
		if ns.Confidence != ConfLow {
			e.Namespaces = append(e.Namespaces, SweepNamespace{Registry: ns.Registry, Name: ns.Name, Confidence: ns.Confidence, Evidence: ns.Evidence, Repos: ns.RepoCount})
		}
	}
	var infra []finding
	infra, e.Infra = infraRows(res)
	confirmed, unconfirmed := secretRows(res)
	e.UnverifiedTotal = len(unconfirmed)
	e.Unverified = unconfirmed[:min(len(unconfirmed), maxUnverified)]
	e.BuildSteps = historyRows(res)
	var errs []error
	write := func(file string, count int, rows any) {
		if count == 0 {
			return
		}
		name := fmt.Sprintf("%s-%05d.json", strings.TrimSuffix(file, ".json"), n)
		if err := utils.WriteJSONToScanDir(scanID, name, rows); err != nil {
			errs = append(errs, err)
			return
		}
		e.Findings += count
	}
	write(fileSecrets, len(confirmed), confirmed)
	write(fileInfra, len(infra), infra)
	return e, errors.Join(errs...)
}

// WriteSweepInventory writes what a sweep saw besides its findings.
func WriteSweepInventory(scanID, target string, entries []SweepEntry) error {
	var unverified []map[string]any
	var steps []finding
	found, listed := 0, make([]SweepEntry, 0, len(entries))
	for _, e := range entries {
		found += e.Findings
		unverified = append(unverified, e.Unverified...)
		steps = append(steps, e.BuildSteps...)
		e.Unverified, e.BuildSteps = nil, nil
		if len(e.Namespaces)+len(e.Infra)+e.Findings > 0 || e.Error != "" || e.NotProbed != "" {
			listed = append(listed, e)
		}
	}
	err := utils.WriteJSONToScanDir(scanID, fileInventory, map[string]any{"target": target, "domains_checked": len(entries), "domains": listed})
	if len(steps) > 0 {
		err = errors.Join(err, utils.WriteJSONToScanDir(scanID, fileHistory, steps))
	}
	if len(unverified) > 0 {
		err = errors.Join(err, utils.WriteJSONToScanDir(scanID, fileUnconfirmed, unverified))
	}
	if found == 0 {
		err = errors.Join(err, utils.WriteNoFindingsJSON(scanID, target, moduleName, "docker-exposure-findings.json"))
	}
	return err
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
