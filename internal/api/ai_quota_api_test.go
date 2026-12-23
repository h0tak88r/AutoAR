package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/brain"
	"github.com/h0tak88r/AutoAR/internal/db"
)

func TestAIQuotaTellsWhatIsLeftForEveryKey(t *testing.T) {
	setupUsersTestDB(t)
	t.Setenv("COMMANDCODE_API_KEY", "quota-key-aaaa,quota-key-bbbb")
	t.Setenv("GEMINI_API_KEY", "quota-key-gggg")
	t.Setenv("ZHIPU_API_KEY", "")
	was := readQuota
	forget := func() { quotas.Lock(); clear(quotas.by); quotas.Unlock() }
	forget()
	t.Cleanup(func() { readQuota = was; forget() })
	var mu sync.Mutex
	asked := map[string]int{}
	readQuota = func(_ context.Context, p brain.Provider) (*brain.Quota, error) {
		mu.Lock()
		defer mu.Unlock()
		asked[p.Key()]++
		switch p.Key() {
		case "quota-key-aaaa":
			return &brain.Quota{Plan: "pro", At: 5, Parts: []brain.QuotaPart{{Name: "Credits", Text: "$3.20 left"}}}, nil
		case "quota-key-bbbb":
			return nil, errors.New("HTTP 401: the key quota-key-bbbb is wrong")
		}
		return nil, brain.ErrNoQuotaAPI
	}
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/api/ai/quota", apiAIQuota)
	get := func(query string) (string, int) {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/ai/quota?"+query, nil))
		return w.Body.String(), w.Code
	}

	body, code := get("provider=commandcode")
	var got struct {
		Keys []struct {
			N     int
			Mask  string
			InUse bool `json:"in_use"`
			Plan  string
			Parts []brain.QuotaPart
			Error string
		}
		Today *db.AIUsageTotals
	}
	if err := json.Unmarshal([]byte(body), &got); err != nil || code != http.StatusOK || len(got.Keys) != 2 {
		t.Fatalf("%d %s (%v)", code, body, err)
	}
	a, b := got.Keys[0], got.Keys[1]
	if a.N != 1 || !a.InUse || !strings.HasSuffix(a.Mask, "aaaa") || a.Plan != "pro" || len(a.Parts) != 1 || a.Parts[0].Text != "$3.20 left" || a.Error != "" {
		t.Errorf("key 1: %+v", a)
	}
	if b.N != 2 || b.InUse || !strings.Contains(b.Error, "HTTP 401") || b.Parts != nil || got.Today != nil {
		t.Errorf("key 2: %+v, today %v", b, got.Today)
	}
	if strings.Contains(body, "quota-key") {
		t.Errorf("a key is in the answer: %s", body)
	}

	// A minute long nobody is asked again, unless the user wants it.
	get("provider=commandcode")
	if asked["quota-key-aaaa"] != 1 || asked["quota-key-bbbb"] != 1 {
		t.Errorf("asked again: %v", asked)
	}
	get("provider=commandcode&refresh=1")
	if asked["quota-key-aaaa"] != 2 || asked["quota-key-bbbb"] != 2 {
		t.Errorf("not asked again: %v", asked)
	}

	// One that does not tell: what AutoAR used there today.
	for _, u := range []struct {
		provider string
		ts       int64
	}{{"gemini", time.Now().Unix()}, {"gemini", time.Now().Unix() - 3*86400}, {"commandcode", time.Now().Unix()}} {
		if err := db.InsertAIUsage(db.AIUsageRow{TS: u.ts, Provider: u.provider, Model: "m", Feature: "test", PromptTokens: 100, CompletionTokens: 11, OK: true}); err != nil {
			t.Fatal(err)
		}
	}
	got.Keys, got.Today = nil, nil
	body, _ = get("provider=gemini")
	if err := json.Unmarshal([]byte(body), &got); err != nil || len(got.Keys) != 1 || !strings.Contains(body, `"none":true`) || got.Today == nil || got.Today.Calls != 1 || got.Today.PromptTokens != 100 {
		t.Errorf("gemini: %s (%v)", body, err)
	}
	if body, code = get("provider=zai"); code != http.StatusOK || !strings.Contains(body, `"keys":[]`) {
		t.Errorf("no key: %d %s", code, body)
	}
	if body, code = get("provider=bogus"); code != http.StatusBadRequest {
		t.Errorf("unknown provider: %d %s", code, body)
	}
}

// A page that is closed too early is no answer of the provider.
func TestQuotaIsNotKeptWhenThePageIsGone(t *testing.T) {
	was := readQuota
	t.Cleanup(func() { readQuota = was })
	readQuota = func(ctx context.Context, _ brain.Provider) (*brain.Quota, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return &brain.Quota{Parts: []brain.QuotaPart{{Name: "Balance"}}}, nil
	}
	p, _ := brain.ProviderByID("deepseek")
	p = p.WithKey("quota-key-gone")
	gone, leave := context.WithCancel(context.Background())
	leave()
	if a := quotaOf(gone, p); a.Error == "" {
		t.Fatalf("%+v", a)
	}
	if a := quotaOf(context.Background(), p); a.Error != "" || a.Quota == nil {
		t.Errorf("%+v", a)
	}
}
