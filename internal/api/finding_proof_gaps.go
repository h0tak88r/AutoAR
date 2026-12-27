package api

import (
	"context"
	"errors"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
	"github.com/h0tak88r/AutoAR/internal/writeup"
)

// What a report lacks: the hunt often sent the request and did not attach it to its finding.
// AutoAR looks for it in what the hunt recorded, and asks the hunt for the rest.

const gapRows = 200 // recorded requests of one address that are looked at

type recordedRequest struct {
	ID     string     `json:"id"`
	Method string     `json:"method"`
	URL    string     `json:"url"`
	Status int        `json:"status"`
	TS     engineTime `json:"ts"`
}

func reads(method string) bool {
	return method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions
}

// trafficBefore tells whether a traffic id is of an earlier request than another: the time in it,
// then the number.
func trafficBefore(a, b string) bool {
	read := func(s string) (at, n int64) {
		first, second, _ := strings.Cut(s, "-")
		at, _ = strconv.ParseInt(first, 10, 64)
		n, _ = strconv.ParseInt(second, 10, 64)
		return at, n
	}
	at, n := read(a)
	bt, m := read(b)
	return at < bt || at == bt && n < m
}

func trafficIDOf(e writeup.Exchange) string {
	for _, ref := range strings.Fields(e.Ref) {
		if id, ok := strings.CutPrefix(ref, "traffic:"); ok {
			return id
		}
	}
	return ""
}

func samePath(a, b string) bool {
	x, err := url.Parse(a)
	y, err2 := url.Parse(b)
	return err == nil && err2 == nil && strings.EqualFold(x.Host, y.Host) && x.EscapedPath() == y.EscapedPath()
}

// edgePage are the words of a page that a firewall in front of the application answers with:
// it refuses everybody, so it shows no boundary.
var edgePage = regexp.MustCompile(`(?i)<html[\s\S]*(?:cloudflare|attention required|captcha|access denied|reference\s*(?:&#35;|#)|request (?:was )?blocked|incapsula|akamai|datadome|perimeterx)`)

// recordedProof finds, among all that the hunt recorded, the last read of the same address
// before the change and a refusal of the same request, when the finding has none.
func recordedProof(ctx context.Context, cl *huntengine.Client, task int64, have []writeup.Exchange) ([]writeup.Exchange, error) {
	at := slices.IndexFunc(have, func(e writeup.Exchange) bool { return e.Kind == writeup.KindExploit && trafficIDOf(e) != "" })
	if task <= 0 || at < 0 {
		return nil, nil
	}
	if i := slices.IndexFunc(have, func(e writeup.Exchange) bool {
		return e.Kind == writeup.KindExploit && trafficIDOf(e) != "" && !reads(e.Method) && e.Status < 300
	}); i >= 0 {
		at = i
	}
	proof := have[at]
	u, err := url.Parse(proof.URL)
	if err != nil || u.Host == "" {
		return nil, nil
	}
	search := func(filter url.Values) ([]recordedRequest, error) {
		var out struct {
			Exchanges []recordedRequest `json:"exchanges"`
		}
		filter.Set("task_id", strconv.FormatInt(task, 10))
		filter.Set("host", u.Hostname())
		filter.Set("q", u.EscapedPath())
		filter.Set("size", strconv.Itoa(gapRows))
		err := cl.JSONAs(ctx, "autoar", huntengine.RoleAdmin, http.MethodGet, "/api/traffic?"+filter.Encode(), nil, &out)
		return slices.DeleteFunc(out.Exchanges, func(r recordedRequest) bool { return !samePath(r.URL, proof.URL) }), err
	}
	var found []writeup.Exchange
	take := func(rows []recordedRequest, kind, shows string, good func(writeup.Exchange) bool) error {
		for _, r := range rows[:min(len(rows), 3)] {
			list, err := addedExchanges(ctx, cl, []writeupTraffic{{ID: r.ID, Kind: kind, Shows: shows}}, have)
			if err != nil {
				return err
			}
			if len(list) == 1 && good(list[0]) {
				found = append(found, list[0])
				return nil
			}
		}
		return nil
	}
	earlier := func(e writeup.Exchange) bool {
		return e.Kind == writeup.KindBefore || reads(e.Method) && e.Status == http.StatusOK && samePath(e.URL, proof.URL) && trafficIDOf(e) != "" && trafficBefore(trafficIDOf(e), trafficIDOf(proof))
	}
	if !reads(proof.Method) && !slices.ContainsFunc(have, earlier) {
		filter := url.Values{"method": {http.MethodGet}, "status": {"200"}}
		if proof.At > 0 {
			filter.Set("until", time.Unix(proof.At, 0).UTC().Format(time.RFC3339))
		}
		rows, err := search(filter)
		if err != nil {
			return nil, err
		}
		rows = slices.DeleteFunc(rows, func(r recordedRequest) bool { return !trafficBefore(r.ID, trafficIDOf(proof)) })
		if err := take(rows, writeup.KindBefore, "The same address, read before the change", func(writeup.Exchange) bool { return true }); err != nil {
			return nil, err
		}
	}
	if !slices.ContainsFunc(have, func(e writeup.Exchange) bool { return e.Kind == writeup.KindControl }) {
		rows, err := search(url.Values{"status": {"4xx"}})
		if err != nil {
			return nil, err
		}
		rows = slices.DeleteFunc(rows, func(r recordedRequest) bool {
			return r.Status != http.StatusUnauthorized && r.Status != http.StatusForbidden || r.Method != proof.Method && r.Method != http.MethodGet
		})
		slices.SortStableFunc(rows, func(a, b recordedRequest) int { // the same method first
			if (a.Method == proof.Method) == (b.Method == proof.Method) {
				return 0
			} else if a.Method == proof.Method {
				return -1
			}
			return 1
		})
		if err := take(rows, writeup.KindControl, "The same address refused a request", func(e writeup.Exchange) bool { return !edgePage.MatchString(e.RespBody) }); err != nil {
			return nil, err
		}
	}
	return found, nil
}

// The proof a report can lack. Each is asked for once.
const (
	gapProof    = "proof"
	gapControl  = "control"
	gapBefore   = "before"
	gapReadback = "readback"
)

var gapQuestions = map[string]string{
	gapProof:    "Which recorded request shows the bug itself? The report has none with its full answer.",
	gapControl:  "Is the same request refused without a session, or for an account that has no right to it? The report has no recorded refusal.",
	gapBefore:   "What did the object look like before the change? The report has no recorded read of it from before.",
	gapReadback: "Does the owner see the change when they read the object again? The report has no recorded read after it.",
}

var (
	saysBefore   = regexp.MustCompile(`(?i)\b(?:before|prior to|preceding)\b[^.]{0,60}\b(?:change|write|update|request|patch|put|post|delet\w*|modif\w*|overwrit\w*|attack|exploit)\b|\b(?:original|initial|previous|prior|baseline|pre-?change)\s+(?:state|value|content|read)\b|\bstate before\b`)
	saysReadback = regexp.MustCompile(`(?i)\bread-?back\b|\b(?:after|following)\s+the\s+(?:change|write|update|request|patch|put|delet\w*|overwrit\w*)\b|\bpersist\w*\b`)
	saysControl  = regexp.MustCompile(`(?i)\bcontrols?\b|\bdenials?\b|\bdenied\b|\brefus(?:al|ed|es)\b|\b40[13]\b|\bwithout (?:a |any )?(?:session|sign-?in|right|role|permission)\b`)
)

// reportGaps are the proofs that the check of a report misses and only another request brings.
func reportGaps(res writeup.Result) []string {
	var out []string
	add := func(gap string) {
		if !slices.Contains(out, gap) {
			out = append(out, gap)
		}
	}
	if res.Verdict != writeup.NeedsFix {
		return nil
	}
	gate := map[string]bool{}
	for _, p := range res.Points {
		if gate[p.Fix] = true; p.Key != "requests" || p.OK || p.By != "operator" {
			continue
		}
		if strings.Contains(p.Fix, "control") {
			add(gapControl)
		} else {
			add(gapProof)
		}
	}
	for _, i := range slices.Concat(res.Critical, res.Major) {
		if i.By != "operator" || gate[i.Issue] {
			continue
		}
		switch text := i.Issue + " " + i.Fix; {
		case saysBefore.MatchString(text):
			add(gapBefore)
		case saysControl.MatchString(text):
			add(gapControl)
		case saysReadback.MatchString(text):
			add(gapReadback)
		}
	}
	return out
}

// askHuntForGaps asks the hunt for what the check of its report misses, while it runs. A
// question is asked once; one that found no running hunt is not counted.
func askHuntForGaps(ctx context.Context, f *db.Finding, link db.HuntEngineFinding, res writeup.Result) error {
	var open []string
	for _, gap := range reportGaps(res) {
		asked, err := db.HuntGapAsked(link.EngineID, link.EngineCreated, gap)
		if err != nil {
			return err
		}
		if !asked {
			open = append(open, gap)
		}
	}
	if len(open) == 0 {
		return nil
	}
	cl, err := huntengine.NewClient()
	if errors.Is(err, huntengine.ErrOff) {
		return nil
	}
	if err != nil {
		return err
	}
	var questions []string
	for _, gap := range open {
		questions = append(questions, gapQuestions[gap])
	}
	err = cl.JSON(ctx, http.MethodPost, "/api/autoar/finding-question",
		map[string]any{"finding": link.EngineID, "created": link.EngineCreated, "question": strings.Join(questions, " ")}, nil)
	if ae := (*huntengine.APIError)(nil); errors.As(err, &ae) && (ae.Status == http.StatusConflict || ae.Status == http.StatusNotFound) {
		return nil // the hunt does not run
	}
	if err != nil {
		return err
	}
	log.Printf("[reports] finding %d: asked its hunt for: %s", f.ID, strings.Join(open, ", "))
	return db.SetHuntGapsAsked(link.EngineID, link.EngineCreated, open)
}
