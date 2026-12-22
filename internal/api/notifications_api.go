package api

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// GET /api/notifications?limit=50 — the in-app notification feed + unread count.
// A member's leaves out what is the admin's.
func apiListNotifications(c *gin.Context) {
	_ = db.Init()
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "50"))
	view, err := notificationsFor(c.GetString("auth_role") == roleAdmin)
	var list []db.Notification
	var unread int
	if err == nil {
		list, unread, err = view.List(limit)
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"notifications": list, "unread": unread})
}

// POST /api/notifications/read {id} | {all:true} — mark read. The mark is shared,
// so a member reaches only what they see.
func apiReadNotifications(c *gin.Context) {
	_ = db.Init()
	var b struct {
		ID  int64 `json:"id"`
		All bool  `json:"all"`
	}
	_ = c.ShouldBindJSON(&b)
	if !b.All && b.ID <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "id or all required"})
		return
	}
	view, err := notificationsFor(c.GetString("auth_role") == roleAdmin)
	found := true
	switch {
	case err != nil:
	case b.All:
		err = view.MarkAllRead()
	default:
		found, err = view.MarkRead(b.ID)
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if !found {
		c.JSON(http.StatusNotFound, gin.H{"error": "notification not found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "ok"})
}

// notificationTestPurposes gates the accepted channel names so an arbitrary
// purpose can't be smuggled into the webhook resolver.
var notificationTestPurposes = map[string]bool{
	"scans": true, "new_scopes": true, "monitoring": true, "findings": true, "credentials": true,
}

// POST /api/notifications/test {purpose} — "send test" for a Settings ▸
// Notifications channel. Posts a one-off message to the purpose's resolved
// Discord webhook so the operator can confirm the channel is wired without
// waiting for a real event. It BYPASSES the mute gate on purpose (see
// utils.SendPurposeWebhookTest): a muted channel should still prove reachable
// when explicitly tested, and the response flags that normal events stay muted.
func apiNotificationsTest(c *gin.Context) {
	var body struct {
		Purpose string `json:"purpose"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	purpose := strings.ToLower(strings.TrimSpace(body.Purpose))
	if purpose == "scope" {
		purpose = "new_scopes" // alias
	}
	if !notificationTestPurposes[purpose] {
		c.JSON(http.StatusBadRequest, gin.H{"error": "unknown notification channel"})
		return
	}
	msg := fmt.Sprintf("[OK] **AutoAR notification test** — the `%s` channel is reachable. Sent at %s.",
		purpose, time.Now().UTC().Format("2006-01-02 15:04 MST"))
	used, muted, err := utils.SendPurposeWebhookTest(purpose, msg)
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	audit(c, "notifications.test", purpose, used)
	c.JSON(http.StatusOK, gin.H{"ok": true, "used": used, "muted": muted})
}
