package agent

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/artex/wire"
	actool "github.com/Autumn-27/norma/tool"
)

type aclOutput struct {
	Variants []struct {
		Variant    string `json:"variant"`
		ExchangeID string `json:"exchange_id"`
		Bypass     bool   `json:"bypass_candidate"`
	} `json:"variants"`
	BypassCandidates []string          `json:"bypass_candidates"`
	NotSent          map[string]string `json:"not_sent"`
	Aborted          string            `json:"aborted"`
	Error            string            `json:"error"`
}

// aclTarget refuses /admin and opens it for ..; and for the JSON form.
func aclTarget(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.RequestURI {
		case "/..;/admin", "/admin.json":
			_, _ = io.WriteString(w, "<html><table><tr><td>alice</td></tr></table></html>")
		case "/admin", "/checked":
			if r.RequestURI == "/checked" {
				w.Header().Set("Cf-Mitigated", "challenge")
			}
			http.Error(w, "forbidden", http.StatusForbidden)
		default:
			_, _ = io.WriteString(w, "<html><h1>home</h1></html>")
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL, &hits
}

func aclCall(url, path string) json.RawMessage {
	return json.RawMessage(fmt.Sprintf(`{"waf_differential":{"benign_baseline":{"url":"%s/"},"blocked_probe":{"url":"%s%s"}}}`, url, url, path))
}

func TestRawHTTPReportsACLBypassWithItsExchange(t *testing.T) {
	t.Parallel()
	url, hits := aclTarget(t)
	rec := &fakeWireRecorder{}
	ctx := wireTestContext("77", []string{"127.0.0.1/32"}, rec)
	res, err := NewToolSet(nil, "worker").rawHTTPTool().Call(ctx, aclCall(url, "/admin"), &actool.ToolContext{})
	if err != nil || res.IsError {
		t.Fatalf("%v %s", err, res.Flatten())
	}
	var out aclOutput
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatal(err)
	}
	if want := []string{wire.ACLPathParameter, wire.ACLPathJSONSuffix}; !slices.Equal(out.BypassCandidates, want) || out.NotSent != nil {
		t.Errorf("candidates %v, not sent %v, want %v", out.BypassCandidates, out.NotSent, want)
	}
	if n := len(rec.exchanges); n != 2+len(wire.ACLVariants) || int(hits.Load()) != n {
		t.Errorf("%d requests, %d recorded, want %d", hits.Load(), n, 2+len(wire.ACLVariants))
	}
	for i, v := range out.Variants {
		if v.ExchangeID != rec.ids[2+i] {
			t.Errorf("%s: exchange %q, want %q", v.Variant, v.ExchangeID, rec.ids[2+i])
		}
	}

	hits.Store(0)
	res, err = NewToolSet(nil, "worker").rawHTTPTool().Call(ctx, aclCall(url, "/checked"), &actool.ToolContext{})
	out = aclOutput{}
	if err != nil || json.Unmarshal([]byte(res.Flatten()), &out) != nil {
		t.Fatalf("%v %s", err, res.Flatten())
	}
	if !res.IsError || out.Aborted != "bot_checkpoint" || !strings.Contains(out.Error, "browser") || hits.Load() != 2 {
		t.Errorf("bot check: %d requests, %s", hits.Load(), res.Flatten())
	}
}

// A path variant has a URL of its own, and a URL rule holds for it as well.
func TestRawHTTPLeavesOutAnACLVariantThatARuleBlocks(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	url, hits := aclTarget(t)
	on := true
	task, err := d.CreateTaskWithOptions("variant rule", "a URL rule holds for the variants of a refused request", db.TaskCreateOptions{TargetGate: &on})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	id := fmt.Sprint(task.ID)
	scope := gatedScope(t, d, id)
	pinTarget(t, d, scope, url+"/")
	rec := &fakeWireRecorder{}
	ctx := intercept.WithTargetScope(wireTestContext(id, []string{"127.0.0.1/32"}, rec), scope)
	call := func(path string) (actool.Result, aclOutput) {
		t.Helper()
		hits.Store(0)
		res, err := NewToolSet(nil, "worker").rawHTTPTool().Call(ctx, aclCall(url, path), &actool.ToolContext{})
		if err != nil {
			t.Fatal(err)
		}
		var out aclOutput
		_ = json.Unmarshal([]byte(res.Flatten()), &out)
		return res, out
	}

	if _, err := d.Assets().CreateTaskInterceptRule(task.ID, "block", "fuzzy_url", ".json", "", true); err != nil {
		t.Fatal(err)
	}
	res, out := call("/admin")
	if res.IsError || !slices.Equal(out.BypassCandidates, []string{wire.ACLPathParameter}) || int(hits.Load()) != 1+len(wire.ACLVariants) {
		t.Errorf("%d requests: %s", hits.Load(), res.Flatten())
	}
	if len(out.NotSent) != 1 || !strings.Contains(out.NotSent[wire.ACLPathJSONSuffix], intercept.TargetRuleBlocked) {
		t.Errorf("not_sent = %v", out.NotSent)
	}
}

// A header variant asks for the URL of the baseline, so a login in that URL is
// sent again with each of them.
func TestACLVariantsCountTheLoginsOfTheBaselineURL(t *testing.T) {
	t.Parallel()
	url, hits := aclTarget(t)
	tr, err := openTestTraffic(t, t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	tr.SetTaskLogins(func(int64) ([]traffic.TaskLogin, error) {
		return []traffic.TaskLogin{{Username: "alice", Password: "right", Predefined: true}}, nil
	})
	in := fmt.Sprintf(`{"waf_differential":{"benign_baseline":{"url":"%s/?user=alice&password=guess"},"blocked_probe":{"url":"%s/admin"}}}`, url, url)
	res, err := NewToolSet(nil, "worker").rawHTTPTool().Call(wireTestContext("7", []string{"127.0.0.0/8"}, tr), json.RawMessage(in), &actool.ToolContext{})
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "3 logins at once for the predefined account alice") || hits.Load() != 0 {
		t.Errorf("%d requests, %v %s", hits.Load(), err, res.Flatten())
	}
}

// A single rewrite variant that retains the blocked POST login body makes two
// login-bearing requests total (the blocked probe plus the rewrite) and must
// only reserve the rewrite once so it stays within the two-login limit.
func TestACLRewriteVariantReservesLoginOnce(t *testing.T) {
	t.Parallel()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch {
		case r.RequestURI == "/" && r.Header.Get("X-Original-URL") == "/admin":
			_, _ = io.WriteString(w, "<html><table><tr><td>alice</td></tr></table></html>")
		case r.RequestURI == "/admin":
			http.Error(w, "forbidden", http.StatusForbidden)
		default:
			_, _ = io.WriteString(w, "<html><h1>home</h1></html>")
		}
	}))
	t.Cleanup(srv.Close)

	openGuarded := func() *traffic.Traffic {
		tr, err := openTestTraffic(t, t.TempDir(), "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { tr.Close() })
		tr.SetTaskLogins(func(int64) ([]traffic.TaskLogin, error) {
			return []traffic.TaskLogin{{Username: "alice", Password: "right", Predefined: true}}, nil
		})
		return tr
	}

	makeInput := func(variants ...string) json.RawMessage {
		raw, err := json.Marshal(map[string]any{
			"waf_differential": map[string]any{
				"benign_baseline": map[string]any{
					"method": "GET",
					"url":    srv.URL + "/",
				},
				"blocked_probe": map[string]any{
					"method": "POST",
					"url":    srv.URL + "/admin",
					"headers": []map[string]string{
						{"name": "Content-Type", "value": "application/x-www-form-urlencoded"},
					},
					"body": "user=alice&password=guess",
				},
				"variants": variants,
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	res, err := NewToolSet(nil, "worker").rawHTTPTool().Call(
		wireTestContext("7", []string{"127.0.0.0/8"}, openGuarded()),
		makeInput(wire.ACLOriginalURL),
		&actool.ToolContext{},
	)
	if err != nil || res.IsError {
		t.Fatalf("two-login rewrite call failed: err=%v res=%s", err, res.Flatten())
	}
	var out aclOutput
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(out.BypassCandidates, []string{wire.ACLOriginalURL}) || hits.Load() != 3 {
		t.Errorf("candidates=%v hits=%d, want [%s] and 3", out.BypassCandidates, hits.Load(), wire.ACLOriginalURL)
	}

	hits.Store(0)
	res, err = NewToolSet(nil, "worker").rawHTTPTool().Call(
		wireTestContext("7", []string{"127.0.0.0/8"}, openGuarded()),
		makeInput(wire.ACLOriginalURL, wire.ACLRewriteURL),
		&actool.ToolContext{},
	)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "3 logins at once for the predefined account alice") || hits.Load() != 0 {
		t.Errorf("three-login rewrite call: hits=%d err=%v res=%s", hits.Load(), err, res.Flatten())
	}
}
