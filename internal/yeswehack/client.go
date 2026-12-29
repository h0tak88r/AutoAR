// Package yeswehack reads the programs a YesWeHack account sees
// (api.yeswehack.com). It is a client of our own because bbscope's calls
// log.Fatal on any HTTP error, which ends the whole process.
package yeswehack

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/tidwall/gjson"
)

// APIBase is a seam for tests.
var APIBase = "https://api.yeswehack.com"

// Error is an answer other than 200.
type Error struct{ Status int }

func (e *Error) Error() string {
	if e.Status == http.StatusUnauthorized {
		return "YesWeHack API: invalid or expired token (401)"
	}
	return fmt.Sprintf("YesWeHack API returned %d", e.Status)
}

// ErrFirewall is a page of a firewall in front of the API: it wants no requests at all.
var ErrFirewall = errors.New("a firewall page answered instead of the YesWeHack API")

// Program is one entry of the program list.
type Program struct {
	Slug        string `json:"slug"`
	Title       string `json:"title"`
	Bounty      bool   `json:"bounty"`
	Disabled    bool   `json:"disabled"`
	Archived    bool   `json:"archived"`
	Public      bool   `json:"public"`
	Status      string `json:"status"`
	ScopesCount int    `json:"scopes_count"`
	LastUpdate  string `json:"last_update_at"`
}

// State is "active", "paused" for a program that is switched off for now, or "closed".
func (p Program) State() string {
	switch {
	case p.Archived:
		return "closed"
	case p.Disabled:
		return "paused"
	case p.Status != "" && p.Status != "V": // V is validated: it runs
		return "closed"
	}
	return "active"
}

// Programs lists every program the token sees, also those that take no reports now (see
// State). With an error it returns the pages read before it.
func Programs(token string) ([]Program, error) {
	var out []Program
	for page, last := 1, 1; page <= last; page++ {
		body, err := get(token, fmt.Sprintf("/programs?page=%d", page))
		if err != nil {
			return out, err
		}
		var list struct {
			Items      []Program `json:"items"`
			Pagination struct {
				NbPages int `json:"nb_pages"`
			} `json:"pagination"`
		}
		if err := json.Unmarshal(body, &list); err != nil {
			return out, fmt.Errorf("YesWeHack parse: %w", err)
		}
		last = max(last, list.Pagination.NbPages)
		if list.Items == nil || len(list.Items) == 0 && page < last {
			return out, fmt.Errorf("YesWeHack returned no programs on page %d of %d", page, last)
		}
		for _, p := range list.Items {
			if p.Slug != "" {
				out = append(out, p)
			}
		}
	}
	return out, nil
}

// Scope is one entry of a program's scope.
type Scope struct {
	Scope      string `json:"scope"`
	ScopeType  string `json:"scope_type"`
	AssetValue string `json:"asset_value"`
}

// Scopes reads one program: what is in its scope, what is out of it, a host name or a
// sentence each, and the whole answer (rules, rewards), which comes with an error too
// when only the scope is missing in it.
func Scopes(token, slug string) (in []Scope, out []string, body []byte, err error) {
	if body, err = get(token, "/programs/"+url.PathEscape(slug)); err != nil {
		return nil, nil, nil, err
	}
	var program struct {
		Scopes *[]Scope `json:"scopes"`
	}
	if err := json.Unmarshal(body, &program); err != nil {
		return nil, nil, nil, fmt.Errorf("YesWeHack parse: %w", err)
	}
	if program.Scopes == nil {
		return nil, nil, body, errors.New("YesWeHack did not return the program's scope")
	}
	for _, e := range gjson.GetBytes(body, "out_of_scope").Array() {
		out = append(out, cmp.Or(e.Get("scope").Str, e.String()))
	}
	return *program.Scopes, out, body, nil
}

func get(token, path string) ([]byte, error) {
	req, err := http.NewRequest(http.MethodGet, APIBase+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	switch {
	case resp.StatusCode == http.StatusForbidden && !json.Valid(body):
		return nil, ErrFirewall
	case resp.StatusCode != http.StatusOK:
		return nil, &Error{Status: resp.StatusCode}
	}
	return body, err
}
