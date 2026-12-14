package api

// Imported programs: programs added by hand (or by an agent over MCP) with
// their scope and policy — private invites, VDPs, self-hosted programs, or a
// platform scope export (HackerOne "scopes_for_…csv"). They live under the
// platform key "manual" so no platform sync ever marks their scope removed;
// the real platform is kept as ExternalPlatform. Their scope goes to the scope
// inventory (drawer, MCP program info, scope_check) and their policy to the
// policy store.

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
)

const (
	importedPlatform        = "manual"
	importedProgramsKey     = "imported_programs"
	importedMaxPrograms     = 1000
	importedMaxPerCall      = 200
	importedMaxAssets       = 5000
	importedMaxPolicyBytes  = 256 * 1024
	importedMaxScopeCSVSize = 2 * 1024 * 1024
)

type importedProgram struct {
	Handle      string `json:"handle"`
	Name        string `json:"name"`
	Platform    string `json:"platform,omitempty"` // real platform label, e.g. HackerOne, Self-hosted
	URL         string `json:"url,omitempty"`
	Bounty      bool   `json:"bounty"`
	InScope     int    `json:"in_scope"`
	OutOfScope  int    `json:"out_of_scope"`
	HasPolicy   bool   `json:"has_policy"`
	LatestAsset string `json:"latest_asset,omitempty"`
	ImportedAt  int64  `json:"imported_at"`
	UpdatedAt   int64  `json:"updated_at"`
	ImportedBy  string `json:"imported_by,omitempty"`
}

var importedMu sync.Mutex

var importedSlugRE = regexp.MustCompile(`[^a-z0-9_-]+`)

func importedSlug(s string) string {
	s = importedSlugRE.ReplaceAllString(strings.ToLower(strings.TrimSpace(s)), "_")
	s = strings.Trim(s, "_-")
	if len(s) > 80 {
		s = s[:80]
	}
	return s
}

func loadImportedPrograms() []importedProgram {
	var list []importedProgram
	if raw, _ := db.GetSetting(importedProgramsKey); strings.TrimSpace(raw) != "" {
		_ = json.Unmarshal([]byte(raw), &list)
	}
	return list
}

func saveImportedPrograms(list []importedProgram) error {
	sort.SliceStable(list, func(i, j int) bool { return list[i].UpdatedAt > list[j].UpdatedAt })
	b, err := json.Marshal(list)
	if err != nil {
		return err
	}
	return db.SetSetting(importedProgramsKey, string(b))
}

// importedProgramSummaries turns the imported list into Programs-page rows.
func importedProgramSummaries() []ProgramSummary {
	var out []ProgramSummary
	for _, p := range loadImportedPrograms() {
		out = append(out, ProgramSummary{
			ID: importedPlatform + ":" + p.Handle, Platform: importedPlatform, Handle: p.Handle, Name: p.Name,
			URL: p.URL, State: "imported", SubmissionState: "open", OffersBounties: p.Bounty,
			ScopeTargets: p.InScope, LatestTarget: p.LatestAsset, ExternalPlatform: p.Platform,
			UpdatedAt: time.Unix(p.UpdatedAt, 0).UTC().Format(time.RFC3339),
		})
	}
	return out
}

// withImportedPrograms appends imported rows for an "all"/"manual" listing.
func withImportedPrograms(programs []ProgramSummary, platform string) []ProgramSummary {
	switch platform {
	case "", "all", importedPlatform, "imported":
	default:
		return programs
	}
	seen := map[string]bool{}
	for _, p := range programs {
		seen[p.Platform+"|"+strings.ToLower(p.Handle)] = true
	}
	for _, p := range importedProgramSummaries() {
		if !seen[p.Platform+"|"+p.Handle] {
			programs = append(programs, p)
		}
	}
	return programs
}

// importScopeInput is one asset in an import.
type importScopeInput struct {
	Asset   string `json:"asset"`
	Type    string `json:"type"`
	InScope *bool  `json:"in_scope"`
}

type importProgramInput struct {
	Name     string             `json:"name"`
	Handle   string             `json:"handle"`
	Platform string             `json:"platform"`
	URL      string             `json:"url"`
	Bounty   *bool              `json:"bounty"`
	Policy   string             `json:"policy"`
	Scope    []importScopeInput `json:"scope"`
	ScopeCSV string             `json:"scope_csv"`
}

// parseScopeCSV reads a platform scope export. Columns are matched by name:
// HackerOne (identifier, asset_type, eligible_for_submission), Bugcrowd /
// generic (target|asset|endpoint|url, type|category, in_scope).
func parseScopeCSV(text string) ([]importScopeInput, error) {
	if len(text) > importedMaxScopeCSVSize {
		return nil, fmt.Errorf("scope_csv is larger than %d bytes", importedMaxScopeCSVSize)
	}
	r := csv.NewReader(strings.NewReader(strings.TrimPrefix(text, "\ufeff")))
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	header, err := r.Read()
	if err != nil {
		return nil, fmt.Errorf("scope_csv: %v", err)
	}
	col := map[string]int{}
	for i, h := range header {
		col[strings.ToLower(strings.TrimSpace(h))] = i
	}
	pick := func(names ...string) int {
		for _, n := range names {
			if i, ok := col[n]; ok {
				return i
			}
		}
		return -1
	}
	assetCol := pick("identifier", "asset", "target", "endpoint", "url", "domain", "name")
	typeCol := pick("asset_type", "type", "category")
	inCol := pick("eligible_for_submission", "in_scope", "inscope", "scope")
	if assetCol < 0 {
		return nil, fmt.Errorf("scope_csv: no identifier/asset/target column in header %v", header)
	}
	var out []importScopeInput
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("scope_csv: %v", err)
		}
		get := func(i int) string {
			if i >= 0 && i < len(rec) {
				return strings.TrimSpace(rec[i])
			}
			return ""
		}
		a := importScopeInput{Asset: get(assetCol), Type: get(typeCol)}
		if a.Asset == "" {
			continue
		}
		if v := strings.ToLower(get(inCol)); v != "" {
			in := v == "true" || v == "yes" || v == "1" || v == "in" || v == "in scope" || v == "in_scope"
			a.InScope = &in
		}
		out = append(out, a)
	}
	return out, nil
}

type importResult struct {
	Handle     string `json:"handle"`
	Name       string `json:"name"`
	Created    bool   `json:"created"`
	InScope    int    `json:"in_scope"`
	OutOfScope int    `json:"out_of_scope"`
	Policy     bool   `json:"policy_saved"`
	Error      string `json:"error,omitempty"`
}

// importPrograms validates and stores each program; one bad program does not
// stop the others.
func importPrograms(in []importProgramInput, actor string) ([]importResult, error) {
	if len(in) == 0 {
		return nil, fmt.Errorf("programs is empty")
	}
	if len(in) > importedMaxPerCall {
		return nil, fmt.Errorf("at most %d programs per call", importedMaxPerCall)
	}
	importedMu.Lock()
	defer importedMu.Unlock()
	list := loadImportedPrograms()
	idx := map[string]int{}
	for i, p := range list {
		idx[p.Handle] = i
	}
	now := time.Now().Unix()
	results := make([]importResult, 0, len(in))
	for _, p := range in {
		res, rec, err := importOne(p, now, actor)
		if err != nil {
			res.Error = err.Error()
			results = append(results, res)
			continue
		}
		if i, ok := idx[rec.Handle]; ok {
			rec.ImportedAt, rec.ImportedBy = list[i].ImportedAt, list[i].ImportedBy
			list[i] = rec
		} else {
			if len(list) >= importedMaxPrograms {
				res.Error = fmt.Sprintf("import limit reached (%d programs)", importedMaxPrograms)
				results = append(results, res)
				continue
			}
			res.Created = true
			idx[rec.Handle] = len(list)
			list = append(list, rec)
		}
		results = append(results, res)
		auditActor(actor, "program.import", importedPlatform+":"+rec.Handle,
			fmt.Sprintf("%d in scope, %d out of scope, policy=%v", rec.InScope, rec.OutOfScope, rec.HasPolicy))
	}
	if err := saveImportedPrograms(list); err != nil {
		return results, err
	}
	return results, nil
}

func importOne(p importProgramInput, now int64, actor string) (importResult, importedProgram, error) {
	name := strings.Join(strings.Fields(p.Name), " ")
	if r := []rune(name); len(r) > 200 {
		name = string(r[:200])
	}
	handle := importedSlug(p.Handle)
	if handle == "" {
		handle = importedSlug(name)
	}
	res := importResult{Handle: handle, Name: name}
	if name == "" && handle == "" {
		return res, importedProgram{}, fmt.Errorf("name or handle is required")
	}
	if name == "" {
		name = handle
		res.Name = name
	}
	if !validProgramHandle(handle) {
		return res, importedProgram{}, fmt.Errorf("invalid handle %q", handle)
	}
	url := strings.TrimSpace(p.URL)
	if url != "" && !strings.HasPrefix(url, "https://") && !strings.HasPrefix(url, "http://") {
		return res, importedProgram{}, fmt.Errorf("url must be http(s)")
	}
	if len(url) > 500 {
		return res, importedProgram{}, fmt.Errorf("url is too long")
	}
	if len(p.Policy) > importedMaxPolicyBytes {
		return res, importedProgram{}, fmt.Errorf("policy is larger than %d bytes", importedMaxPolicyBytes)
	}
	scope := append([]importScopeInput(nil), p.Scope...)
	if strings.TrimSpace(p.ScopeCSV) != "" {
		rows, err := parseScopeCSV(p.ScopeCSV)
		if err != nil {
			return res, importedProgram{}, err
		}
		scope = append(scope, rows...)
	}
	if len(scope) > importedMaxAssets {
		return res, importedProgram{}, fmt.Errorf("at most %d assets per program", importedMaxAssets)
	}
	platformLabel := strings.Join(strings.Fields(p.Platform), " ")
	if r := []rune(platformLabel); len(r) > 40 {
		platformLabel = string(r[:40])
	}
	rec := importedProgram{Handle: handle, Name: name, Platform: platformLabel, URL: url, Bounty: p.Bounty == nil || *p.Bounty,
		ImportedAt: now, UpdatedAt: now, ImportedBy: actor}

	var assets []db.ProgramScopeAsset
	seen := map[string]bool{}
	for _, a := range scope {
		asset := strings.TrimSpace(a.Asset)
		if asset == "" || len(asset) > 1000 || strings.ContainsAny(asset, "\r\n\t") {
			continue
		}
		in := a.InScope == nil || *a.InScope
		key := strings.ToLower(asset)
		if seen[key] {
			continue
		}
		seen[key] = true
		typ := strings.TrimSpace(a.Type)
		if typ == "" {
			typ = "WILDCARD"
			if !strings.HasPrefix(asset, "*") {
				typ = "URL"
			}
		}
		assets = append(assets, db.ProgramScopeAsset{Platform: importedPlatform, Handle: handle, ProgramName: name,
			ProgramURL: url, Asset: asset, AssetType: typ, InScope: in, Accounts: []string{"imported"}})
		if in {
			rec.InScope++
			if rec.LatestAsset == "" {
				rec.LatestAsset = asset
			}
		} else {
			rec.OutOfScope++
		}
	}
	// Only replace the scope when the call carried one, so a policy-only
	// update does not wipe the stored assets.
	if len(scope) > 0 {
		if err := db.ReplaceProgramScopeFor(importedPlatform, handle, assets); err != nil {
			return res, rec, fmt.Errorf("save scope: %v", err)
		}
	} else if inv, err := db.ListProgramInScopeAssets(importedPlatform, handle); err == nil {
		rec.InScope = len(inv)
		if len(inv) > 0 {
			rec.LatestAsset = inv[0].Asset
		}
	}
	if strings.TrimSpace(p.Policy) != "" {
		if _, err := db.SaveProgramPolicies([]db.ProgramPolicy{{Platform: importedPlatform, Handle: handle, Policy: p.Policy}}); err != nil {
			return res, rec, fmt.Errorf("save policy: %v", err)
		}
		res.Policy = true
	}
	if pol, ok, _ := db.GetProgramPolicy(importedPlatform, handle); ok && strings.TrimSpace(pol.Policy) != "" {
		rec.HasPolicy = true
	}
	res.InScope, res.OutOfScope = rec.InScope, rec.OutOfScope
	return res, rec, nil
}

// deleteImportedProgram removes a program from the list and marks its scope
// removed (history kept, like a platform removal).
func deleteImportedProgram(handle, actor string) (bool, error) {
	handle = importedSlug(handle)
	importedMu.Lock()
	defer importedMu.Unlock()
	list := loadImportedPrograms()
	out := list[:0:0]
	found := false
	for _, p := range list {
		if p.Handle == handle {
			found = true
			continue
		}
		out = append(out, p)
	}
	if !found {
		return false, nil
	}
	if err := db.ReplaceProgramScopeFor(importedPlatform, handle, nil); err != nil {
		return false, err
	}
	if err := saveImportedPrograms(out); err != nil {
		return false, err
	}
	auditActor(actor, "program.import.delete", importedPlatform+":"+handle, "")
	return true, nil
}

// ── MCP ──────────────────────────────────────────────────────────────────────

var mcpProgramImportTool = mcpTool{
	Name: "program_import",
	Description: "Add programs by hand with their scope and policy (private invites, VDPs, self-hosted programs, or a platform scope export). " +
		"Imported programs appear on the Programs page under \"Imported\" (platform key \"manual\"), their scope feeds the program drawer, programs info and scope_check, and their policy the policy view. " +
		"action: list | import (programs: [{name, handle?, platform? (label, e.g. HackerOne), url?, bounty?, policy?, scope?: [{asset, type?, in_scope?}], scope_csv?: the platform's scope CSV export text}]; " +
		"re-importing a handle replaces its scope when scope/scope_csv is given and updates the rest) | delete (handle). import and delete need the admin token.",
	InputSchema: obj(map[string]any{
		"action": strProp("list | import | delete"),
		"programs": map[string]any{"type": "array", "description": "import: up to 200 programs",
			"items": map[string]any{"type": "object", "properties": map[string]any{
				"name":     strProp("program name"),
				"handle":   strProp("short id (default: slug of the name)"),
				"platform": strProp("where the program runs, e.g. HackerOne, Bugcrowd, Self-hosted"),
				"url":      strProp("program page URL"),
				"bounty":   boolProp("pays bounties (default true)"),
				"policy":   strProp("policy / rules text"),
				"scope": map[string]any{"type": "array", "items": map[string]any{"type": "object", "properties": map[string]any{
					"asset": strProp("domain, wildcard, URL, app id, CIDR…"), "type": strProp("WILDCARD | URL | CIDR | APPLE_STORE_APP_ID | GOOGLE_PLAY_APP_ID | SOURCE_CODE | OTHER…"),
					"in_scope": boolProp("default true"),
				}}},
				"scope_csv": strProp("scope export CSV (HackerOne identifier/asset_type/eligible_for_submission, or target/type/in_scope columns)"),
			}}},
		"handle": strProp("delete: the imported program's handle"),
	}, "action"),
}

func init() {
	mcpTools = append(mcpTools, mcpProgramImportTool)
	mcpMemberTools["program_import"] = true
	mcpRoleTools["program_import"] = mcpProgramImport
}

func mcpProgramImport(role, actor, _ string, args map[string]any) map[string]any {
	act, _ := args["action"].(string)
	switch strings.ToLower(strings.TrimSpace(act)) {
	case "list":
		list := loadImportedPrograms()
		if list == nil {
			list = []importedProgram{}
		}
		return mcpText(mcpJSON(map[string]any{"programs": list, "total": len(list)}))
	case "import":
		if role != mcpRoleAdmin {
			return mcpErr(fmt.Errorf("program_import action=import is not available to this MCP token (member access)"))
		}
		raw, err := json.Marshal(args["programs"])
		if err != nil {
			return mcpErr(err)
		}
		var in []importProgramInput
		if err := json.Unmarshal(raw, &in); err != nil {
			return mcpErr(fmt.Errorf("programs must be an array of program objects: %v", err))
		}
		results, err := importPrograms(in, actor)
		if err != nil && len(results) == 0 {
			return mcpErr(err)
		}
		out := map[string]any{"results": results}
		if err != nil {
			out["error"] = err.Error()
		}
		return mcpText(mcpJSON(out))
	case "delete":
		if role != mcpRoleAdmin {
			return mcpErr(fmt.Errorf("program_import action=delete is not available to this MCP token (member access)"))
		}
		h, _ := args["handle"].(string)
		ok, err := deleteImportedProgram(h, actor)
		if err != nil {
			return mcpErr(err)
		}
		if !ok {
			return mcpErr(fmt.Errorf("no imported program %q", h))
		}
		return mcpText("imported program " + importedSlug(h) + " deleted (its scope is marked removed)")
	default:
		return mcpErr(fmt.Errorf("action must be list, import or delete"))
	}
}
