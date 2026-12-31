package traffic

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/intercept"
)

// WebFetch uses a client of its own, on which no header can be set. The recording
// proxy knows its hunt or chat from the proxy URL, and puts on the request what the
// program demands.
func TestIdentityOfAnOwnedProxyURL(t *testing.T) {
	var seen []http.Header
	target := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { seen = append(seen, r.Header.Clone()) })
	plain, secure := httptest.NewServer(target), httptest.NewTLSServer(target)
	defer plain.Close()
	defer secure.Close()
	tr, _, proxyURL := startProxy(t)
	proxyURL = tr.PanelProxyURL()
	intercept.SetIdentify(func(_ context.Context, task string, chat int64, h http.Header) error {
		if task == "9" {
			return errors.New("rate limit: wait")
		}
		intercept.Identity{Headers: []intercept.IdentityHeader{{Name: "X-Bug-Bounty", Value: "hunter " + task + strconv.FormatInt(chat, 10)}}, UserAgent: "acme/1"}.Apply(h)
		return nil
	})
	defer intercept.SetIdentify(nil)
	get := func(proxy, address string) (int, string) {
		t.Helper()
		c := proxyClient(t, tr, proxy)
		req, _ := http.NewRequest("GET", address, nil)
		req.Header.Set("User-Agent", "norma")
		req.Header.Set("X-Bug-Bounty", "invented")
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	for i, address := range []string{plain.URL, strings.Replace(secure.URL, "127.0.0.1", "localhost", 1)} {
		// With the signed mark of its task, the exchange is recorded for the task too.
		signed := egress.OwnerProxyURL(tr.TaskProxyURL(proxyURL, "8", false), "8", 0)
		for proxy, want := range map[string]string{egress.OwnerProxyURL(proxyURL, "7", 0): "hunter 70", egress.OwnerProxyURL(proxyURL, "", 12): "hunter 12", signed: "hunter 80", proxyURL: "invented"} {
			seen = nil
			agent := "norma acme/1"
			if want == "invented" { // no hunt: nothing is touched
				agent = "norma"
			}
			if code, _ := get(proxy, address); code != 200 || len(seen) != 1 || seen[0].Get("X-Bug-Bounty") != want || seen[0].Get("User-Agent") != agent || seen[0].Get("Proxy-Authorization") != "" {
				t.Errorf("%s through %s: %d, the target saw %v", address, proxy, code, seen)
			}
		}
		if _, n, err := tr.Page(PageQuery{TaskID: "8", RespMin: -1, RespMax: -1}, 0, 10); err != nil || n != i+1 {
			t.Errorf("%s: %d exchanges are recorded for the task, %v", address, n, err)
		}
		seen = nil
		if code, body := get(egress.OwnerProxyURL(proxyURL, "9", 0), address); code != 429 || !strings.Contains(body, "rate limit") || len(seen) != 0 {
			t.Errorf("%s: %d %q, the target saw %v", address, code, body, seen)
		}
	}
}
