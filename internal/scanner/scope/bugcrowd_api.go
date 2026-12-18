package scope

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/sw33tLie/bbscope/pkg/platforms/bugcrowd"
	"github.com/sw33tLie/bbscope/pkg/scope"

	bcapi "github.com/h0tak88r/AutoAR/internal/bugcrowd"
)

// bugcrowdAPIScope reads every visible engagement's scope through the
// Bugcrowd Hacker API, in bbscope's shape (Url = the engagement's brief URL,
// as bbscope builds it) so catalog rows keep their keys. The API lists only
// running engagements and has no public/private flag, so PvtOnly is ignored.
func bugcrowdAPIScope(opts Options) ([]scope.ProgramData, error) {
	engs, err := bcapi.ListEngagements(opts.Token)
	if err != nil && len(engs) == 0 {
		return nil, fmt.Errorf("Bugcrowd API: %s", bcapi.APIErrorHint(err))
	}
	var want map[string]bool
	if c := strings.TrimSpace(opts.Categories); c != "" && !strings.EqualFold(c, "all") {
		cats, err := bugcrowd.GetCategories(c)
		if err != nil {
			return nil, err
		}
		want = map[string]bool{}
		for _, x := range cats {
			want[x] = true
		}
	}
	keep := func(t bcapi.ScopeTarget) bool {
		v := strings.TrimSpace(t.Value)
		return v != "" && v != "REDACTED" && (want == nil || want[strings.ToLower(t.Type)])
	}
	var out []scope.ProgramData
	for _, e := range engs {
		if e.IsDemo || (opts.BBPOnly && !e.OffersBounty) {
			continue
		}
		s, err := bcapi.EngagementScope(opts.Token, e.ID)
		if err != nil {
			var ae *bcapi.APIError
			if errors.As(err, &ae) && (ae.Status == http.StatusUnauthorized || ae.Status == http.StatusTooManyRequests) {
				return out, fmt.Errorf("Bugcrowd API: %s", bcapi.APIErrorHint(err))
			}
			continue // one engagement's scope failed: keep the rest
		}
		pd := scope.ProgramData{Url: e.BriefURL}
		for _, t := range s.InScope {
			if keep(t) {
				pd.InScope = append(pd.InScope, scope.ScopeElement{Target: t.Value, Description: t.Description, Category: t.Type})
			}
		}
		if len(pd.InScope) == 0 {
			continue // as bbscope: programs without an in-scope target are left out
		}
		if opts.IncludeOOS {
			for _, t := range s.OutOfScope {
				if keep(t) {
					pd.OutOfScope = append(pd.OutOfScope, scope.ScopeElement{Target: t.Value, Description: t.Description, Category: t.Type})
				}
			}
		}
		out = append(out, pd)
	}
	return out, nil
}
