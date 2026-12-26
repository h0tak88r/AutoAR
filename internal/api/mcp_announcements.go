package api

// The announcements tool: the Announcements tab of the Assets page over MCP.

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/db"
)

var mcpAnnouncementsTool = mcpTool{
	Name: "announcements",
	Description: "What the Bugcrowd programs announce: scope changes, bonuses, notes to hunters. action=list (newest first, with the number of unread ones; optional unread=true, q, program, limit, offset) | " +
		"read (mark ids[] as read, or all=true) | sync (look for new ones now, in the background) | status (is a sync running, when was the last one, which accounts it reads).",
	InputSchema: obj(map[string]any{
		"action":  strProp("list | read | sync | status"),
		"unread":  boolProp("only unread ones (list)"),
		"q":       strProp("words to look for (list)"),
		"program": strProp("program handle (list)"),
		"limit":   intProp("most to return (list; default 20, max 200)"),
		"offset":  intProp("how many to skip (list)"),
		"ids":     map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "announcement ids, at most 200 (read)"},
		"all":     boolProp("every one (read)"),
		"up_to":   intProp("with all: the list's `newest`, so that what came later stays unread (read)"),
	}, "action"),
}

func init() {
	mcpTools = append(mcpTools, mcpAnnouncementsTool)
	mcpMemberTools["announcements"] = true
	mcpRoleTools["announcements"] = mcpAnnouncements
}

// announcementReader is whose read marks a token sets. The admin token's are the ones the
// admin sees on the page, as long as AutoAR has one admin. Any other token has its own.
func announcementReader(role, actor string) string {
	if role != mcpRoleAdmin {
		return actor
	}
	users, err := db.ListUsers()
	if err != nil {
		return actor
	}
	admin := ""
	for _, u := range users {
		if u.Role != roleAdmin || u.Disabled {
			continue
		}
		if admin != "" {
			return actor
		}
		admin = u.Username
	}
	return firstNonEmptyStr(admin, actor)
}

func mcpAnnouncements(role, actor, _ string, args map[string]any) map[string]any {
	call := mcpPageCall{Actor: announcementReader(role, actor)}
	switch act := strings.ToLower(strings.TrimSpace(mcpStrArg(args["action"]))); act {
	case "list":
		call.Query = url.Values{
			"q": {mcpStrArg(args["q"])}, "program": {mcpStrArg(args["program"])}, "unread": {strconv.FormatBool(argBool(args, "unread"))},
			"limit": {strconv.Itoa(argInt(args, "limit", 20))}, "offset": {strconv.Itoa(argInt(args, "offset", 0))},
		}
		out, err := mcpPage(role, apiListAnnouncements, call)
		if err != nil {
			return mcpErr(err)
		}
		delete(out, "programs") // the page's filter
		return mcpText(mcpJSON(out))
	case "read":
		call.Body = map[string]any{"ids": mcpIDs(args["ids"]), "all": argBool(args, "all"), "up_to": argInt(args, "up_to", 0)}
		return mcpPageText(role, apiReadAnnouncements, call)
	case "sync":
		call.Body = map[string]any{}
		return mcpPageText(role, apiSyncAnnouncements, call)
	case "status":
		return mcpPageText(role, apiAnnouncementsStatus, call)
	}
	return mcpErr(fmt.Errorf("announcements: action must be one of list | read | sync | status"))
}
