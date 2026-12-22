package traffic

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func TestTrafficSurfaceAggregatesRoutesAndOmitsValues(t *testing.T) {
	tr, _ := openTraffic(t)
	fixtures := []ExternalExchange{
		{
			Method:          "GET",
			URL:             "https://api.example.test/v1/orders/101?expand=items&cursor=secret-cursor-val",
			RequestHeaders:  map[string]string{"Authorization": "Bearer super-secret-jwt-1"},
			Status:          200,
			ResponseHeaders: map[string]string{"content-type": "application/json; charset=utf-8"},
			ResponseBody:    `{"id":101}`,
		},
		{
			Method:          "GET",
			URL:             "https://api.example.test/v1/orders/202?expand=customer",
			RequestHeaders:  map[string]string{"Cookie": "sid=super-secret-cookie-2"},
			Status:          403,
			ResponseHeaders: map[string]string{"content-type": "application/json"},
			ResponseBody:    `{"error":"forbidden"}`,
		},
		{
			Method:          "POST",
			URL:             "https://api.example.test/v1/orders",
			RequestHeaders:  map[string]string{"Content-Type": "application/json", "X-API-Key": "super-secret-key-3"},
			RequestBody:     `{"amount":99,"coupon":"SECRET-COUPON"}`,
			Status:          201,
			ResponseHeaders: map[string]string{"content-type": "application/json"},
			ResponseBody:    `{"created":true}`,
		},
		{
			Method:          "POST",
			URL:             "https://api.example.test/login",
			RequestHeaders:  map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
			RequestBody:     "username=alice&password=SUPER-SECRET-PASSWORD",
			Status:          302,
			ResponseHeaders: map[string]string{"content-type": "text/html"},
		},
		{
			Method:          "GET",
			URL:             "https://other.example.test/v1/ignored",
			Status:          200,
			ResponseHeaders: map[string]string{"content-type": "application/json"},
		},
	}
	for _, f := range fixtures {
		if err := tr.RecordExternal(f); err != nil {
			t.Fatal(err)
		}
	}

	got, err := tr.Surface(context.Background(), "https://api.example.test/anything", 50)
	if err != nil {
		t.Fatal(err)
	}
	if got.Host != "api.example.test" || got.Scanned != 4 || got.RouteCount != 3 || len(got.Routes) != 3 {
		t.Fatalf("unexpected summary header: %+v", got)
	}
	// Highest-count route comes first (/v1/orders/{id} with 2 hits).
	top := got.Routes[0]
	if top.Method != "GET" || top.Count != 2 || top.SampleID == "" {
		t.Fatalf("unexpected top route: %+v", top)
	}
	if !slices.Equal(top.Statuses, []int{200, 403}) {
		t.Fatalf("unexpected statuses: %v", top.Statuses)
	}
	if !slices.Equal(top.QueryParams, []string{"cursor", "expand"}) {
		t.Fatalf("unexpected query params: %v", top.QueryParams)
	}
	if !slices.Equal(top.AuthHeaders, []string{"authorization", "cookie"}) {
		t.Fatalf("unexpected auth headers: %v", top.AuthHeaders)
	}
	if !slices.Equal(top.ContentTypes, []string{"application/json"}) {
		t.Fatalf("unexpected content types: %v", top.ContentTypes)
	}

	var sawJSONBody, sawFormBody bool
	for _, r := range got.Routes {
		if r.Method == "POST" && strings.Contains(r.Template, "/v1/orders") {
			sawJSONBody = slices.Equal(r.BodyParams, []string{"amount", "coupon"}) && slices.Equal(r.AuthHeaders, []string{"x-api-key"})
		}
		if r.Method == "POST" && strings.Contains(r.Template, "/login") {
			sawFormBody = slices.Equal(r.BodyParams, []string{"password", "username"})
		}
	}
	if !sawJSONBody || !sawFormBody {
		t.Fatalf("missing JSON/form body param extraction in routes: %+v", got.Routes)
	}

	raw, _ := json.Marshal(got)
	for _, secret := range []string{"secret-cursor-val", "super-secret-jwt-1", "super-secret-cookie-2", "super-secret-key-3", "SECRET-COUPON", "SUPER-SECRET-PASSWORD", "other.example.test"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("surface output leaked value or unrelated host %q: %s", secret, raw)
		}
	}

	// Limit truncation works deterministically.
	limited, err := tr.Surface(context.Background(), "api.example.test", 1)
	if err != nil || !limited.RouteTruncated || limited.RouteCount != 3 || len(limited.Routes) != 1 {
		t.Fatalf("unexpected limited summary: %+v err=%v", limited, err)
	}
}

func TestTrafficSurfaceToolContract(t *testing.T) {
	tr, _ := openTraffic(t)
	var tool actool.CoreTool
	for _, candidate := range tr.Tools() {
		if candidate.Name() == "traffic_surface" {
			tool = candidate
		}
	}
	if tool == nil {
		t.Fatal("traffic_surface missing from Traffic.Tools()")
	}
	if !tool.IsReadOnly(nil) {
		t.Fatal("traffic_surface must be read-only")
	}
	res, err := tool.Call(context.Background(), json.RawMessage(`{"host":""}`), nil)
	if err != nil || !res.IsError {
		t.Fatalf("empty host must fail cleanly: res=%v err=%v", res, err)
	}
	res, err = tool.Call(context.Background(), json.RawMessage(`{"host":"empty.example.test"}`), nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "No recorded traffic") {
		t.Fatalf("empty host result mismatch: res=%v err=%v", res, err)
	}
}
