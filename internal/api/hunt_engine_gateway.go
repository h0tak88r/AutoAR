package api

import (
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
	"github.com/h0tak88r/AutoAR/internal/huntllm"
)

const huntModelNotifKind = "hunt_model"

// registerHuntGatewayRoutes serves the engine's model gateway. The engine's own
// token is the only way in; the dashboard login does not work here.
func registerHuntGatewayRoutes(r *gin.Engine) {
	gw := huntllm.New()
	gw.Notify = notifyHuntModel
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
