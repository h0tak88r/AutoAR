package bbsa

// Notion reader for the operator's bugbounty.sa program database.
//
// Credentials live where every other provider key does: resolved DB-first with
// an env fallback (internal/apikeys), entered from Settings, never in code.
// Two settings:
//
//	NOTION_TOKEN           a Notion internal-integration token (ntn_…)
//	BBSA_NOTION_DATABASE_ID the database the programs are in
//
// One query per refresh, paginated at Notion's 100-row page size. Read-only —
// nothing here writes to Notion.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/apikeys"
)

const (
	// notionAPIBase is Notion's REST root.
	notionAPIBase = "https://api.notion.com/v1"
	// notionVersion is the API version these response shapes were read
	// against. Notion requires the header and pins behaviour to it, so it is
	// explicit rather than "latest".
	notionVersion = "2022-06-28"
	// notionPageSize is Notion's maximum.
	notionPageSize = 100
	// notionMaxPages caps a refresh at 1000 rows — far above the operator's
	// database and a guard against a cursor loop.
	notionMaxPages = 10

	// TokenEnvKey and DatabaseEnvKey are the setting names (Settings ▸
	// Platforms & Keys), persisted to the DB and re-hydrated into the env.
	TokenEnvKey    = "NOTION_TOKEN"
	DatabaseEnvKey = "BBSA_NOTION_DATABASE_ID"
)

// Token returns the configured Notion integration token, DB value first.
func Token() string { return strings.TrimSpace(apikeys.Get(TokenEnvKey)) }

// DatabaseID returns the configured database id in the undashed form the API
// path takes.
func DatabaseID() string { return normalizeDatabaseID(apikeys.Get(DatabaseEnvKey)) }

// notionIDRe matches a Notion object id, dashed or not.
var notionIDRe = regexp.MustCompile(`(?i)([0-9a-f]{8})-?([0-9a-f]{4})-?([0-9a-f]{4})-?([0-9a-f]{4})-?([0-9a-f]{12})`)

// normalizeDatabaseID accepts what an operator is likely to paste — the bare
// id, the dashed id, or the whole Notion link — and returns the 32-hex form.
// The query string is cut first because a database link carries the VIEW id
// after it (?v=…), and that is not the database.
func normalizeDatabaseID(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		s = s[:i]
	}
	if m := notionIDRe.FindStringSubmatch(s); m != nil {
		return strings.ToLower(m[1] + m[2] + m[3] + m[4] + m[5])
	}
	// Not id-shaped: hand it back undashed and let Notion reject it with a
	// message the operator can act on, rather than silently sending "".
	return strings.ToLower(strings.ReplaceAll(s, "-", ""))
}

// Configured reports whether both settings are present.
func Configured() bool { return Token() != "" && DatabaseID() != "" }

// ErrNotConfigured is returned when a fetch is attempted with no token or no
// database id — the normal state on a deployment that does not use the
// platform, so callers treat it as "nothing to fetch", not a failure.
var ErrNotConfigured = fmt.Errorf("bugbounty.sa: set %s and %s in Settings ▸ Platforms & Keys", TokenEnvKey, DatabaseEnvKey)

// notionClient is the HTTP client for one fetch.
var notionClient = &http.Client{Timeout: 30 * time.Second}

// notionRichText is Notion's rich-text array element; only the flattened text
// is of interest here.
type notionRichText struct {
	PlainText string `json:"plain_text"`
}

func plainText(rt []notionRichText) string {
	var b strings.Builder
	for _, t := range rt {
		b.WriteString(t.PlainText)
	}
	return strings.TrimSpace(b.String())
}

// notionProperty covers every property type this database uses. Notion sends
// one key per type, so the unused ones stay nil.
type notionProperty struct {
	Type        string           `json:"type"`
	Title       []notionRichText `json:"title"`
	RichText    []notionRichText `json:"rich_text"`
	URL         *string          `json:"url"`
	Number      *float64         `json:"number"`
	Select      *notionOption    `json:"select"`
	Status      *notionOption    `json:"status"`
	MultiSelect []notionOption   `json:"multi_select"`
	Date        *notionDate      `json:"date"`
}

type notionOption struct {
	Name string `json:"name"`
}

type notionDate struct {
	Start string `json:"start"`
}

type notionPage struct {
	ID             string                    `json:"id"`
	LastEditedTime string                    `json:"last_edited_time"`
	Properties     map[string]notionProperty `json:"properties"`
}

type notionQueryResponse struct {
	Results    []notionPage `json:"results"`
	HasMore    bool         `json:"has_more"`
	NextCursor *string      `json:"next_cursor"`
	// Error shape (Notion returns 4xx with these set).
	Object  string `json:"object"`
	Status  int    `json:"status"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// text reads a property as a string, whatever its type.
func (p notionProperty) text() string {
	switch p.Type {
	case "title":
		return plainText(p.Title)
	case "rich_text":
		return plainText(p.RichText)
	case "url":
		if p.URL != nil {
			return strings.TrimSpace(*p.URL)
		}
	case "select":
		if p.Select != nil {
			return strings.TrimSpace(p.Select.Name)
		}
	case "status":
		if p.Status != nil {
			return strings.TrimSpace(p.Status.Name)
		}
	case "date":
		if p.Date != nil {
			return strings.TrimSpace(p.Date.Start)
		}
	}
	return ""
}

func (p notionProperty) names() []string {
	out := make([]string, 0, len(p.MultiSelect))
	for _, o := range p.MultiSelect {
		if n := strings.TrimSpace(o.Name); n != "" {
			out = append(out, n)
		}
	}
	return out
}

func (p notionProperty) number() float64 {
	if p.Number != nil {
		return *p.Number
	}
	return 0
}

// Notion property names, as the operator's database spells them. A renamed
// column simply reads empty — the importer never guesses an alternative.
const (
	propName          = "Name"
	propPlatform      = "Platform"
	propCompany       = "Company"
	propProgramURL    = "Program URL"
	propScope         = "Scope"
	propAssetTypes    = "Asset Types"
	propMinSeverity   = "Min Severity"
	propMaxBounty     = "Max Bounty (SAR)"
	propCriticalRange = "Critical Range (SAR)"
	propStatus        = "status"
	propEnds          = "Ends"
	propFirstScan     = "First Scan"
	propScanNotes     = "Scan Notes"
)

// bountyCurrency is read off the "Max Bounty (SAR)" column name: the database
// records Saudi riyals.
const bountyCurrency = "SAR"

// FetchPrograms reads every bugbounty.sa row out of the Notion database.
//
// Rows whose "Platform" is not bugbounty.sa are skipped: the same database
// also tracks HackerOne/YesWeHack/Bugcrowd/Intigriti programs, which AutoAR
// fetches from those platforms' own APIs, and rows with no platform at all.
// skipped says how many were left out, so a refresh can report it honestly.
func FetchPrograms(ctx context.Context) (programs []Program, skipped int, err error) {
	token, dbID := Token(), DatabaseID()
	if token == "" || dbID == "" {
		return nil, 0, ErrNotConfigured
	}

	var cursor string
	seenHandle := map[string]bool{}
	for page := 0; page < notionMaxPages; page++ {
		body := map[string]any{"page_size": notionPageSize}
		if cursor != "" {
			body["start_cursor"] = cursor
		}
		raw, merr := json.Marshal(body)
		if merr != nil {
			return nil, skipped, merr
		}
		req, rerr := http.NewRequestWithContext(ctx, http.MethodPost,
			notionAPIBase+"/databases/"+dbID+"/query", bytes.NewReader(raw))
		if rerr != nil {
			return nil, skipped, rerr
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Notion-Version", notionVersion)
		req.Header.Set("Content-Type", "application/json")

		resp, derr := notionClient.Do(req)
		if derr != nil {
			return nil, skipped, fmt.Errorf("notion query: %w", derr)
		}
		var parsed notionQueryResponse
		decErr := json.NewDecoder(resp.Body).Decode(&parsed)
		status := resp.StatusCode
		resp.Body.Close()
		if status != http.StatusOK {
			msg := strings.TrimSpace(parsed.Message)
			if msg == "" {
				msg = fmt.Sprintf("HTTP %d", status)
			}
			switch status {
			case http.StatusUnauthorized:
				return nil, skipped, fmt.Errorf("notion rejected the token (401) — re-issue %s: %s", TokenEnvKey, msg)
			case http.StatusNotFound:
				return nil, skipped, fmt.Errorf("notion database %s not found (404) — share the database with the integration: %s", dbID, msg)
			default:
				return nil, skipped, fmt.Errorf("notion query HTTP %d: %s", status, msg)
			}
		}
		if decErr != nil {
			return nil, skipped, fmt.Errorf("notion query decode: %w", decErr)
		}

		for _, row := range parsed.Results {
			p, ok := programFromRow(row)
			if !ok {
				skipped++
				continue
			}
			// Two rows with the same name would collide on one catalog key;
			// keep the first and count the rest as skipped rather than letting
			// the second silently overwrite the first's scope.
			if seenHandle[p.Handle] {
				skipped++
				continue
			}
			seenHandle[p.Handle] = true
			programs = append(programs, p)
		}
		if !parsed.HasMore || parsed.NextCursor == nil || *parsed.NextCursor == "" {
			break
		}
		cursor = *parsed.NextCursor
	}
	return programs, skipped, nil
}

// programFromRow turns one Notion row into a Program. ok is false when the row
// is not a bugbounty.sa program or carries no usable name.
func programFromRow(row notionPage) (Program, bool) {
	props := row.Properties
	if !strings.EqualFold(props[propPlatform].text(), NotionPlatformValue) {
		return Program{}, false
	}
	name := props[propName].text()
	handle := Slugify(name)
	if handle == "" {
		return Program{}, false
	}
	p := Program{
		Handle:        handle,
		Name:          name,
		LastEditedAt:  strings.TrimSpace(row.LastEditedTime),
		Company:       props[propCompany].text(),
		URL:           props[propProgramURL].text(),
		NotionPageID:  row.ID,
		AssetTypes:    props[propAssetTypes].names(),
		MinSeverity:   props[propMinSeverity].text(),
		MaxBounty:     props[propMaxBounty].number(),
		CriticalRange: props[propCriticalRange].text(),
		Status:        props[propStatus].text(),
		EndsAt:        props[propEnds].text(),
		FirstScanAt:   props[propFirstScan].text(),
		Notes:         props[propScanNotes].text(),
	}
	if p.MaxBounty > 0 {
		p.Currency = bountyCurrency
	}
	if p.Company == "" {
		p.Company = name
	}
	p.Assets(ParseScope(props[propScope].text()))
	return p, true
}
