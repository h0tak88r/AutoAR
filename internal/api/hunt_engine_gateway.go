package api

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
	"github.com/h0tak88r/AutoAR/internal/huntllm"
)

const (
	huntModelNotifKind = "hunt_model"
	huntOutagesKey     = "hunt_engine.outages"
	// huntOutageQuiet keeps an account that is empty again and again, and the short
	// windows of the Claude plan, from filling the bell.
	huntOutageQuiet = 12 * time.Hour
)

// huntLLM is the gateway of this process. Settings and the hunts page ask it which
// models are out.
var huntLLM atomic.Pointer[huntllm.Gateway]

// registerHuntGatewayRoutes serves the engine's model gateway. The engine's own
// token is the only way in; the dashboard login does not work here.
func registerHuntGatewayRoutes(r *gin.Engine) {
	gw := huntllm.New()
	gw.Notify, gw.Tell, gw.Recovered = notifyHuntModel, tellHuntOutage, huntModelBack
	gw.Only = quickHuntModel
	changeHuntOutages(func(told map[string]huntOutage) bool {
		for k, o := range told {
			if path.Dir(k) == huntllm.Workers && o.on() {
				gw.StillOut()
			}
		}
		return false
	})
	huntLLM.Store(gw)
	g := r.Group(huntengine.GatewayPath, huntEngineTokenOnly)
	g.POST("/chat/completions", gin.WrapF(gw.ChatCompletions))
	g.GET("/models", gin.WrapF(gw.Models))
}

func huntEngineTokenOnly(c *gin.Context) {
	scheme, tok, _ := strings.Cut(c.GetHeader("Authorization"), " ")
	if !strings.EqualFold(scheme, "Bearer") || !huntengine.IsEngineToken(strings.TrimSpace(tok)) {
		huntllm.WriteError(c.Writer, http.StatusUnauthorized, "this endpoint needs the hunt engine's token")
		c.Abort()
		return
	}
	c.Next()
}

// notifyHuntModel adds the "planner runs on the worker model" notice. The gateway
// limits it to one an hour; the look at the stored ones covers a restart.
func notifyHuntModel(title, body string) {
	list, _, err := db.ListNotifications(200)
	if err != nil {
		log.Printf("[hunt-llm] notification not saved: %v", err)
		return
	}
	for _, n := range list {
		if n.Kind == huntModelNotifKind && time.Since(time.Unix(n.CreatedAt, 0)) < time.Hour {
			return
		}
	}
	if err := db.CreateNotification(db.Notification{Kind: huntModelNotifKind, Title: title, Body: body, Link: "/hunts"}); err != nil {
		log.Printf("[hunt-llm] notification not saved: %v", err)
	}
}

// huntOutage is the last notice about one outage of a model provider.
type huntOutage struct {
	At    int64 `json:"at"`
	Over  bool  `json:"over"`            // the provider answered since
	Quiet bool  `json:"quiet,omitempty"` // and is out again, too soon for another notice
}

func (o huntOutage) on() bool { return !o.Over || o.Quiet }

var huntOutagesMu sync.Mutex

// changeHuntOutages stores what change does to the notices sent so far. They are
// kept in the database: a restart must not tell an outage again.
func changeHuntOutages(change func(told map[string]huntOutage) bool) bool {
	huntOutagesMu.Lock()
	defer huntOutagesMu.Unlock()
	saved, err := db.GetSetting(huntOutagesKey)
	if err != nil {
		log.Printf("[hunt-llm] outages not read: %v", err)
		return false
	}
	told := map[string]huntOutage{}
	_ = json.Unmarshal([]byte(saved), &told)
	if !change(told) {
		return false
	}
	raw, _ := json.Marshal(told)
	if err := db.SetSetting(huntOutagesKey, string(raw)); err != nil {
		log.Printf("[hunt-llm] outages not saved: %v", err)
		return false
	}
	return true
}

// tellHuntOutage tells once that a model provider is out: the admins in the app, and
// the channel of the hunts without the provider. False: too soon after the last notice
// about it.
func tellHuntOutage(key, title, body string) bool {
	var known, fresh bool
	saved := changeHuntOutages(func(told map[string]huntOutage) bool {
		o, seen := told[key]
		known = seen && !o.Over
		fresh = !seen || o.Over && time.Since(time.Unix(o.At, 0)) >= huntOutageQuiet
		switch {
		case fresh:
			o = huntOutage{At: time.Now().Unix()}
		case known || o.Quiet:
			return false
		default:
			o.Quiet = true
		}
		told[key] = o
		return true
	})
	if fresh = fresh && saved; fresh {
		link := "/hunts"
		if strings.Contains(body, "Settings") {
			link = "/settings"
		}
		// The channel can take a while, and a model call waits for this.
		go huntTell("hunts_runs", db.Notification{Kind: huntModelNotifKind, Title: title, Body: body, Link: link})
	}
	return fresh || known
}

// huntModelBack notes that a provider answers again: its next outage is news. After
// an outage of all of them it wakes the hunts, which else try only every half hour.
func huntModelBack(id string) {
	if id == huntllm.Workers {
		go huntsGoOn()
	}
	changeHuntOutages(func(told map[string]huntOutage) (changed bool) {
		for k, o := range told {
			if path.Dir(k) == id && o.on() {
				o.Over, o.Quiet = true, false
				told[k], changed = o, true
			}
		}
		return changed
	})
}

func huntsGoOn() {
	cl, err := huntengine.NewClient()
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := cl.JSON(ctx, http.MethodPost, "/api/autoar/models-back", map[string]any{}, nil); err != nil {
		log.Printf("[hunt-llm] waiting hunts not woken: %v", err)
	}
}
