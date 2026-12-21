// Package intigriti fetches a researcher's Intigriti programs and their scope
// through the external researcher API, replacing bbscope's client — which
// filtered the list by a stale `statusId=3` (so it returned almost nothing),
// parsed the program URL by splitting on "=" (panics on the current format),
// and called log.Fatal on any error (crashing the catalog-sync child).
//
// The token is the same one the Settings account check validates against
// GET /external/researcher/v1/programs.
package intigriti

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/sw33tLie/bbscope/pkg/scope"
	"github.com/tidwall/gjson"
)

// Seams for tests.
var (
	APIBase                     = "https://api.intigriti.com"
	Transport http.RoundTripper = http.DefaultTransport
	// Scope lookups run concurrently; Intigriti rate-limits, so keep it modest.
	scopeWorkers = 4
)

// ProgramWithStatus wraps a bbscope ProgramData with the platform status.
type ProgramWithStatus struct {
	scope.ProgramData
	Status string // active, paused, closed, draft
}

// intigritiStatus maps the API's statusId to a human-readable status.
func intigritiStatus(rec gjson.Result) string {
	if v := rec.Get("status.value"); v.Exists() {
		switch strings.ToLower(v.String()) {
		case "open", "running":
			return "active"
		case "suspended", "paused":
			return "paused"
		case "closed":
			return "closed"
		case "draft":
			return "draft"
		}
	}
	switch rec.Get("statusId").Int() {
	case 1:
		return "draft"
	case 2:
		return "active"
	case 3:
		return "paused"
	case 4:
		return "closed"
	}
	return "active"
}

// ProgramsWithStatus returns programs with their platform status.
func ProgramsWithStatus(token string) ([]ProgramWithStatus, error) {
	pds, statuses, err := programsInternal(token)
	if err != nil {
		return nil, err
	}
	out := make([]ProgramWithStatus, len(pds))
	for i, pd := range pds {
		out[i] = ProgramWithStatus{ProgramData: pd, Status: statuses[i]}
	}
	return out, nil
}

// Programs returns every program the token can see (bounty and VDP), each with
// its in/out-of-scope assets.
func Programs(token string) ([]scope.ProgramData, error) {
	pds, _, err := programsInternal(token)
	return pds, err
}

func programsInternal(token string) ([]scope.ProgramData, []string, error) {
	if strings.TrimSpace(token) == "" {
		return nil, nil, errors.New("intigriti: empty token")
	}
	client := &http.Client{Timeout: 30 * time.Second, Transport: Transport}

	// 1. The program list, paginated (no status filter — the account check
	// uses the same unfiltered endpoint).
	type prog struct{ id, url, status string }
	var progs []prog
	offset, limit := 0, 500
	for {
		body, httpStatus, err := get(client, token, fmt.Sprintf("%s/external/researcher/v1/programs?limit=%d&offset=%d", APIBase, limit, offset))
		if err != nil {
			return nil, nil, err
		}
		if httpStatus == http.StatusUnauthorized {
			return nil, nil, errors.New("intigriti: token rejected (401)")
		}
		if httpStatus != http.StatusOK {
			return nil, nil, fmt.Errorf("intigriti programs list: HTTP %d", httpStatus)
		}
		total := int(gjson.Get(body, "maxCount").Int())
		recs := gjson.Get(body, "records").Array()
		if len(recs) == 0 {
			break
		}
		for _, r := range recs {
			if id := r.Get("id").String(); id != "" {
				progs = append(progs, prog{id: id, url: programURL(r), status: intigritiStatus(r)})
			}
		}
		offset += len(recs)
		if total <= 0 || offset >= total {
			break
		}
	}

	// 2. Scope per program, with bounded concurrency.
	out := make([]scope.ProgramData, len(progs))
	sem := make(chan struct{}, scopeWorkers)
	var wg sync.WaitGroup
	var firstErr error
	var mu sync.Mutex
	for i, p := range progs {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, p prog) {
			defer wg.Done()
			defer func() { <-sem }()
			pd, err := programScope(client, token, p.id)
			if err != nil {
				mu.Lock()
				if firstErr == nil {
					firstErr = err
				}
				mu.Unlock()
				return
			}
			pd.Url = p.url
			out[i] = pd
		}(i, p)
	}
	wg.Wait()

	// Keep only the programs whose scope resolved; a few failures don't sink
	// the whole sync (the list already succeeded).
	var result []scope.ProgramData
	var statuses []string
	for i, pd := range out {
		if pd.Url != "" {
			result = append(result, pd)
			statuses = append(statuses, progs[i].status)
		}
	}
	if len(result) == 0 && firstErr != nil {
		return nil, nil, firstErr
	}
	return result, statuses, nil
}

// programScope fetches one program's in/out-of-scope assets.
func programScope(client *http.Client, token, id string) (scope.ProgramData, error) {
	var pd scope.ProgramData
	for attempt := range 3 {
		body, status, err := get(client, token, APIBase+"/external/researcher/v1/programs/"+id)
		if err != nil {
			return pd, err
		}
		if status == http.StatusTooManyRequests || strings.Contains(body, "Request blocked") {
			time.Sleep(time.Duration(attempt+1) * 2 * time.Second)
			continue
		}
		if status != http.StatusOK {
			return pd, fmt.Errorf("intigriti program %s: HTTP %d", id, status)
		}
		gjson.Get(body, "domains.content").ForEach(func(_, v gjson.Result) bool {
			el := scope.ScopeElement{
				Target:      v.Get("endpoint").String(),
				Description: strings.ReplaceAll(v.Get("description").String(), "\n", "  "),
				Category:    v.Get("type.value").String(),
			}
			if el.Target == "" {
				return true
			}
			// tier 5 = out of scope; every other tier is in scope (bounty and
			// no-reward tiers both, so VDP assets are kept).
			if v.Get("tier.id").Int() == 5 {
				pd.OutOfScope = append(pd.OutOfScope, el)
			} else {
				pd.InScope = append(pd.InScope, el)
			}
			return true
		})
		return pd, nil
	}
	return pd, fmt.Errorf("intigriti program %s: rate limited", id)
}

// programURL resolves a record's program page URL from webLinks.detail, which
// may be a full URL or a "/programs/..." path (optionally behind a "?x=" query).
func programURL(rec gjson.Result) string {
	d := strings.TrimSpace(rec.Get("webLinks.detail").String())
	if d == "" {
		return ""
	}
	if strings.HasPrefix(d, "http://") || strings.HasPrefix(d, "https://") {
		return d
	}
	if i := strings.Index(d, "/programs/"); i >= 0 {
		return "https://app.intigriti.com/researcher" + d[i:]
	}
	return "https://app.intigriti.com/researcher" + d
}

func get(client *http.Client, token, url string) (body string, status int, err error) {
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return string(raw), resp.StatusCode, nil
}
