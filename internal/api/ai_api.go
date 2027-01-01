package api

import (
	"context"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/brain"
	"github.com/h0tak88r/AutoAR/internal/huntllm"
)

// aiProviderView is one row of the Settings ▸ AI Providers panel. Keys are never
// returned — only whether each is set.
type aiProviderView struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	KeySet        bool   `json:"key_set"`
	Model         string `json:"model"`
	DefaultModel  string `json:"default_model"`
	KeyURL        string `json:"key_url"`
	KeyEnv        string `json:"key_env"`
	ListsModels   bool   `json:"lists_models"`
	Active        bool   `json:"active"`
	Fallback      bool   `json:"fallback"` // listed in AI_FALLBACK
	DefaultChoice bool   `json:"default_choice"`
	AdminOnly     bool   `json:"admin_only"`     // serves only AI calls an admin starts
	Free          bool   `json:"free"`           // switches between the others' free models
	MOAT          *bool  `json:"moat,omitempty"` // whether its MOAT API is asked, nil when it has none

	Keys []aiKeyView `json:"keys,omitempty"`

	HuntOutage *huntllm.Outage `json:"hunt_outage,omitempty"` // why hunts leave it alone
}

// aiKeyView is one saved key of a provider, masked.
type aiKeyView struct {
	N     int         `json:"n"`
	Mask  string      `json:"mask"`
	InUse bool        `json:"in_use"`
	Rest  *brain.Rest `json:"rest,omitempty"` // why it is left alone for now
}

func aiKeys(p brain.Provider) []aiKeyView {
	var out []aiKeyView
	now := p.Key()
	for i, k := range p.Keys() {
		v := aiKeyView{N: i + 1, Mask: maskSecret(k), InUse: k == now}
		if r, ok := p.Resting(k); ok {
			r.Reason = p.Scrub(r.Reason)
			v.Rest = &r
		}
		out = append(out, v)
	}
	return out
}

// huntModelView is one model of the hunt engine in the same panel, or the limit
// on planning calls, which is shown the same way.
type huntModelView struct {
	Field        string `json:"field"` // its name in POST /api/settings
	Model        string `json:"model"`
	DefaultModel string `json:"default_model"`
}

// GET /api/ai/providers — the provider registry with live status.
func apiAIProviders(c *gin.Context) {
	active := brain.Active()
	list := brain.Providers()
	fallbacks := brain.Fallbacks()
	isFallback := map[string]bool{}
	fallbackIDs := make([]string, 0, len(fallbacks))
	for _, p := range fallbacks {
		isFallback[p.ID] = true
		fallbackIDs = append(fallbackIDs, p.ID)
	}
	out := make([]aiProviderView, 0, len(list))
	outages := map[string]huntllm.Outage{}
	if gw := huntLLM.Load(); gw != nil {
		outages = gw.Outages()
	}
	for _, p := range list {
		out = append(out, aiProviderView{
			ID:            p.ID,
			Name:          p.Name,
			KeySet:        p.Configured(),
			Model:         p.Model(),
			DefaultModel:  p.DefaultModel,
			KeyURL:        p.KeyURL,
			KeyEnv:        p.KeyEnv,
			ListsModels:   p.SupportsModelList(),
			Active:        p.ID == active.ID,
			Fallback:      isFallback[p.ID] && !brain.OnlyActive(),
			DefaultChoice: p.ID == brain.DefaultProviderID,
			AdminOnly:     p.AdminOnly(),
			Free:          p.Free(),
			Keys:          aiKeys(p),
		})
		if p.HasMOAT() {
			on := brain.UsesMOAT()
			out[len(out)-1].MOAT = &on
		}
		if o, ok := outages[p.ID]; ok {
			out[len(out)-1].HuntOutage = &o
		}
	}
	planner, brainstorm, worker := huntllm.Models()
	c.JSON(http.StatusOK, gin.H{
		"hunt_models": []huntModelView{
			{"hunt_planner_model", planner, huntllm.DefaultPlannerModel},
			{"hunt_brainstorm_model", brainstorm, huntllm.DefaultBrainstormModel},
			{"hunt_worker_model", worker, huntllm.DefaultWorkerModel},
			{"hunt_planner_max_calls", strconv.Itoa(huntllm.PlanMaxCalls()), strconv.Itoa(huntllm.DefaultPlanMaxCalls)},
		},
		"hunt_opencode_go": huntllm.UsesOpenCodeGo(),
		"hunt_commandcode": huntllm.UsesCommandCode(),
		"hunt_vercel":      huntllm.UsesVercel(),
		"hunt_millionseek": huntllm.UsesMillionSeek(),
		"active":           active.ID,
		"available":        active.Configured(),
		"chain_available":  brain.Available(),
		"fallback":         strings.Join(fallbackIDs, ","),
		"only_active":      brain.OnlyActive(),
		"active_runs":      active.TakesChat(), // it can answer AutoAi's agents
		"providers":        out,
	})
}

// providerFromRequest resolves ?provider= / {"provider":...}, defaulting to the
// active provider. The bool is false (and a 400 written) for an unknown ID.
func providerFromRequest(c *gin.Context, id string) (brain.Provider, bool) {
	if strings.TrimSpace(id) == "" {
		return brain.Active(), true
	}
	p, ok := brain.ProviderByID(id)
	if !ok {
		c.JSON(http.StatusBadRequest, gin.H{"error": "unknown provider"})
	}
	return p, ok
}

// providerModel is the model AI features ask provider id for.
func providerModel(id string) string {
	p, _ := brain.ProviderByID(id)
	return p.Model()
}

// aiKeyTest is what one of several keys answered to a test.
type aiKeyTest struct {
	N     int    `json:"n"`
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

// testKeys tests every key of the provider. One that answers is enough for err to be
// nil; keys says which ones do, and is nil when there is only one.
func testKeys(ctx context.Context, p brain.Provider) (res brain.TestResult, err error, keys []aiKeyTest) {
	saved := p.Keys()
	if len(saved) < 2 {
		res, err = p.Test(ctx)
		return res, err, nil
	}
	results, errs := make([]brain.TestResult, len(saved)), make([]error, len(saved))
	var wg sync.WaitGroup
	for i, k := range saved {
		wg.Go(func() { results[i], errs[i] = p.WithKey(k).Test(ctx) })
	}
	wg.Wait()
	res, err = results[0], errs[0]
	for i, e := range errs {
		t := aiKeyTest{N: i + 1, OK: e == nil}
		if e != nil {
			t.Error = p.Scrub(e.Error())
		} else if err != nil {
			res, err = results[i], nil
		}
		keys = append(keys, t)
	}
	return res, err, keys
}

var aiKeysMu sync.Mutex

// POST /api/ai/keys adds keys to a provider ("add", one or several) or removes
// one: "remove" is its number and "mask" what the page showed for it, so a list that
// changed meanwhile does not lose another key.
func apiAIKeys(c *gin.Context) {
	var body struct {
		Provider string `json:"provider"`
		Add      string `json:"add"`
		Remove   int    `json:"remove"`
		Mask     string `json:"mask"`
	}
	bad := func(msg string) { c.JSON(http.StatusBadRequest, gin.H{"error": msg}) }
	p, ok := brain.Provider{}, false
	if c.ShouldBindJSON(&body) == nil {
		p, ok = brain.ProviderByID(body.Provider)
	}
	if !ok || p.AdminOnly() || p.Free() {
		bad("unknown provider")
		return
	}
	if p.ID == "anthropic" && body.Remove == 0 { // a key saved here before can still be removed
		bad("the keys of the Claude API are a list of their own: add it with /api/anthropic-keys")
		return
	}
	aiKeysMu.Lock()
	defer aiKeysMu.Unlock()
	keys := p.Keys()
	action := "ai.key.add"
	if body.Remove != 0 {
		n := body.Remove - 1
		if n < 0 || n >= len(keys) || maskSecret(keys[n]) != body.Mask {
			c.JSON(http.StatusConflict, gin.H{"error": "the keys have changed, reload the page"})
			return
		}
		keys, action = slices.Delete(keys, n, n+1), "ai.key.remove"
	} else {
		had := len(keys)
		for _, k := range brain.SplitKeys(body.Add) {
			if strings.ContainsFunc(k, func(r rune) bool { return r <= ' ' || r > '~' || r == '"' }) {
				bad("this is not an API key")
				return
			}
			if countTokenPrefixes(k) > 1 {
				bad("this looks like two keys pasted together: put a comma between them")
				return
			}
			if !slices.Contains(keys, k) {
				keys = append(keys, k)
			}
		}
		if len(keys) == had {
			bad("no new key: it is empty or saved already")
			return
		}
	}
	saveEnvSetting(p.KeyEnv, strings.Join(keys, ","))
	brain.WakeFree()
	audit(c, action, p.ID, strconv.Itoa(len(keys))+" saved now")
	if body.Remove == 0 {
		go huntsGoOn() // those that wait for a model try the new key at once
	}
	c.JSON(http.StatusOK, gin.H{"provider": p.ID, "keys": aiKeys(p)})
}

// moatSwitched follows a save of the switch for the MOAT API; used is what it was before.
// The calls are paid from elsewhere now, so what a key was refused for need not hold any
// more: every key is asked again, by the hunts too.
func moatSwitched(used bool) {
	if brain.UsesMOAT() == used {
		return
	}
	for _, p := range brain.Providers() {
		if !p.HasMOAT() {
			continue
		}
		p.WakeKeys()
		if gw := huntLLM.Load(); gw != nil {
			gw.Unpause(p.ID)
		}
	}
	go huntsGoOn()
}

// POST /api/ai/test — sends a one-word prompt to prove key + model work.
func apiAITest(c *gin.Context) {
	var body struct {
		Provider string `json:"provider"`
	}
	_ = c.ShouldBindJSON(&body) // empty body = test the active provider
	p, ok := providerFromRequest(c, body.Provider)
	if !ok {
		return
	}
	res, err, keys := testKeys(c.Request.Context(), p)
	out := gin.H{"ok": err == nil, "result": res}
	if keys != nil {
		out["keys"] = keys
	}
	if err != nil {
		out["error"] = err.Error()
	}
	if gw := huntLLM.Load(); gw != nil {
		// The hunts' workers have a model of their own at this provider: it decides
		// whether the hunts go on.
		switch model, herr := gw.Test(c.Request.Context(), p.ID); {
		case model == "" && err == nil:
			gw.Retry(p.ID)
		case model != "" && herr == nil:
			out["hunts"] = gin.H{"ok": true, "model": model}
		case model != "":
			out["hunts"] = gin.H{"ok": false, "model": model, "error": herr.Error()}
		}
	}
	c.JSON(http.StatusOK, out)
}

// GET /api/ai/free: the free models in the order they are asked, which one is
// next and why others rest.
func apiAIFree(c *gin.Context) {
	models := brain.FreeModels(c.Request.Context())
	if models == nil {
		models = []brain.FreeModel{}
	}
	c.JSON(http.StatusOK, gin.H{"training": brain.FreeTraining(), "models": models})
}

// GET /api/ai/models?provider=ID — model IDs the provider offers.
func apiAIModels(c *gin.Context) {
	p, ok := providerFromRequest(c, c.Query("provider"))
	if !ok {
		return
	}
	models, err := p.ListModels(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"provider": p.ID, "models": models})
}
