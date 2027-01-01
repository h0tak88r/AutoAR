package api

import (
	"cmp"
	"slices"
	"strconv"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// notificationsFor is the notification feed of one person, for the bell and for MCP. The
// news of a report goes to the people on it (reportNewsHidden), and everybody has read
// marks of their own. A member's feed has no money notices and none about findings from
// private scans, nor about a deleted finding: nothing says any more whether that one was
// private.
func notificationsFor(who string, admin bool) (db.NotificationView, error) {
	users, err := db.ListUsers()
	if err != nil {
		return db.NotificationView{}, err
	}
	v := db.NotificationView{Reader: who}
	var me *db.User
	for i, u := range users {
		// The label of a token may have other capitals than the username.
		if who != "" && !u.Disabled && (u.Username == who || me == nil && strings.EqualFold(u.Username, who)) {
			me, v.Reader = &users[i], u.Username
		}
	}
	// Without a user there is nobody to choose for: an admin sees the news of every report.
	if me != nil || !admin {
		reports, err := db.NotificationReports()
		if err != nil {
			return v, err
		}
		v.HideReports = reportNewsHidden(reports, users, me, admin)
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

// reportNewsHidden are the reports whose news is not for me: those without one of my names
// among the people on them. The reports read with an account that is no user's are the
// admins', so that no news gets lost.
func reportNewsHidden(reports map[string]db.ReportPeople, users []db.User, me *db.User, admin bool) []string {
	goesBy := func(u db.User, name string) bool {
		same := func(n string) bool { return strings.EqualFold(n, name) }
		return name != "" && (same(u.Username) || slices.ContainsFunc(u.PlatformNames, same))
	}
	var hidden []string
	for key, p := range reports {
		ours := cmp.Or(p.Me, p.Reporter)
		if admin && !slices.ContainsFunc(users, func(u db.User) bool { return !u.Disabled && goesBy(u, ours) }) {
			continue
		}
		if me == nil || !slices.ContainsFunc(append([]string{p.Me, p.Reporter}, p.People...), func(n string) bool { return goesBy(*me, n) }) {
			hidden = append(hidden, key)
		}
	}
	return hidden
}

// mcpReader is the user a token reads the bell as: the one a member token is named after,
// and for the admin token the admin, as long as AutoAR has one.
func mcpReader(role, actor string) string {
	return strings.TrimPrefix(announcementReader(role, actor), "mcp-member:")
}
