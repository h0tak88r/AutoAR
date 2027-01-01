package api

import (
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/db"
)

// GET /api/notifications?limit=50 — the in-app notification feed + unread count.
// It leaves out what is for others (notificationsFor).
func apiListNotifications(c *gin.Context) {
	_ = db.Init()
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "50"))
	view, err := notificationsFor(c.GetString("auth_sub"), c.GetString("auth_role") == roleAdmin)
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

// POST /api/notifications/read {id} | {all:true} — mark read, for the one who asks.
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
	view, err := notificationsFor(c.GetString("auth_sub"), c.GetString("auth_role") == roleAdmin)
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
