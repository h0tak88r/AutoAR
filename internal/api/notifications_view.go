package api

import (
	"strconv"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// notificationsFor is the notification feed of one person, for the bell and for MCP, and
// everybody has read marks of their own. A member's feed has no news of reports, no money
// notices and none about findings from private scans, nor about a deleted finding: nothing
// says any more whether that one was private.
func notificationsFor(who string, admin bool) (db.NotificationView, error) {
	users, err := db.ListUsers()
	if err != nil {
		return db.NotificationView{}, err
	}
	v := db.NotificationView{Reader: who}
	found := false
	for _, u := range users {
		// The label of a token may have other capitals than the username.
		if who != "" && !u.Disabled && (u.Username == who || !found && strings.EqualFold(u.Username, who)) {
			found, v.Reader = true, u.Username
		}
	}
	if admin {
		return v, nil
	}
	v.HideKinds = memberHiddenNotificationKinds
	links, err := db.NotificationLinks()
	if err != nil {
		return v, err
	}
	byLink := map[string]int64{}
	var ids []int64
	for _, l := range links {
		if m := notifFindingLinkRE.FindStringSubmatch(l); m != nil {
			if id, err := strconv.ParseInt(m[1], 10, 64); err == nil {
				byLink[l] = id
				ids = append(ids, id)
			}
		}
	}
	shared, err := db.SharedFindingIDs(ids)
	for l, id := range byLink {
		if err != nil || !shared[id] {
			v.HideLinks = append(v.HideLinks, l)
		}
	}
	return v, nil
}

// mcpReader is the user a token reads the bell as: the one a member token is named after,
// and for the admin token the admin, as long as AutoAR has one.
func mcpReader(role, actor string) string {
	return strings.TrimPrefix(announcementReader(role, actor), "mcp-member:")
}
