package api

import (
	"net/http"
	"strconv"
	"strings"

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
	AdminOnly     bool   `json:"admin_only"` // serves only AI calls an admin starts

	HuntOutage *huntllm.Outage `json:"hunt_outage,omitempty"` // why hunts leave it alone
}

// huntModelView is one model of the hunt engine in the same panel, or the limit
// on planning calls, which is shown the same way.
type huntModelView struct {
	Field        string `json:"field"` // its name in POST /api/settings
	Model        string `json:"model"`
	DefaultModel string `json:"default_model"`
}

// GET /api/ai/providers (admin) — the provider registry with live status.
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
			Fallback:      isFallback[p.ID],
			DefaultChoice: p.ID == brain.DefaultProviderID,
			AdminOnly:     p.AdminOnly(),
		})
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
		"active":           active.ID,
		"available":        active.Configured(),
		"chain_available":  brain.Available(),
		"fallback":         strings.Join(fallbackIDs, ","),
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

// POST /api/ai/test (admin) — sends a one-word prompt to prove key + model work.
func apiAITest(c *gin.Context) {
	var body struct {
		Provider string `json:"provider"`
	}
	_ = c.ShouldBindJSON(&body) // empty body = test the active provider
	p, ok := providerFromRequest(c, body.Provider)
	if !ok {
		return
	}
	res, err := p.Test(c.Request.Context())
	out := gin.H{"ok": err == nil, "result": res}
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

// GET /api/ai/models?provider=ID (admin) — model IDs the provider offers.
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
