package api

// A reminder on a finding: at a day and time, once or again and again, its card goes to
// the findings channel on Discord and a line to the bell. For example to ask for news on
// a report, or for a CVE that a program only accepts 30-90 days after publication.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/logger"
	"github.com/h0tak88r/AutoAR/internal/triage"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

const (
	remindMaxDays = 365
	remindRetry   = 24 * time.Hour // how long a reminder that Discord refuses is sent again
)

// remindRepeats says how often a reminder comes again.
var remindRepeats = map[string]string{
	"daily": "every day", "weekly": "every week", "biweekly": "every 2 weeks",
	"monthly": "every month", "quarterly": "every 3 months", "yearly": "every year",
}

// findingRemind is when to remind: that many days from now, or at a day ("2026-12-26",
// at 09:00), a day and time, or a time ("09:00", the next one). Nothing of it clears.
type findingRemind struct {
	Days     int    `json:"days"`
	At       string `json:"at"`
	Timezone string `json:"timezone"`
	Repeat   string `json:"repeat"`
}

func (w findingRemind) reminder(now time.Time) (r db.FindingReminder, err error) {
	at, repeat := strings.TrimSpace(w.At), strings.ToLower(strings.TrimSpace(w.Repeat))
	if repeat == "once" {
		repeat = ""
	}
	switch {
	case repeat != "" && remindRepeats[repeat] == "":
		return r, errors.New("repeat must be once, daily, weekly, biweekly, monthly, quarterly or yearly")
	case at != "" && w.Days > 0:
		return r, errors.New("give at or days, not both")
	case at == "" && w.Days <= 0 && repeat != "":
		return r, errors.New("say when it comes first: at or days")
	case at == "" && w.Days <= 0:
		return r, nil
	}
	loc, err := scheduleZone(w.Timezone)
	if err != nil {
		return r, err
	}
	if at == "" {
		at = now.Add(time.Duration(min(w.Days, remindMaxDays)) * 24 * time.Hour).In(loc).Format(scheduleTimeLayout)
	} else if _, err := time.Parse(time.DateOnly, at); err == nil {
		at += "T09:00"
	}
	start, zone, err := scheduleStart(at, w.Timezone, now)
	if err != nil {
		return r, errors.New(strings.ReplaceAll(err.Error(), "03:00", "09:00"))
	}
	r = db.FindingReminder{Repeat: repeat, Start: start, Zone: zone}
	if r.At, err = remindNext(r, now); err == nil && r.At == 0 {
		err = errors.New("that time has passed")
	}
	return r, err
}

// remindNext returns the first time of r after a moment, 0 when there is none.
func remindNext(r db.FindingReminder, after time.Time) (int64, error) {
	loc, err := scheduleZone(r.Zone)
	if err != nil {
		return 0, err
	}
	first, err := time.ParseInLocation(scheduleTimeLayout, r.Start, loc)
	switch {
	case err != nil:
		return 0, err
	case first.After(after):
		return first.Unix(), nil
	case remindRepeats[r.Repeat] == "":
		return 0, nil
	}
	return repeatNext(first, r.Repeat, after).Unix(), nil
}

// remindWhen says when r comes: "26 Dec 2026 09:00 (Africa/Cairo), every week".
func remindWhen(r db.FindingReminder) string {
	loc, err := scheduleZone(r.Zone)
	if err != nil {
		loc = time.UTC
	}
	text := fmt.Sprintf("%s (%s)", time.Unix(r.At, 0).In(loc).Format("2 Jan 2006 15:04"), loc)
	if often := remindRepeats[r.Repeat]; often != "" {
		text += ", " + often
	}
	return text
}

// POST /api/findings/:id/remind (findingRemind) sets the finding's reminder, or clears it.
func apiFindingRemind(c *gin.Context) {
	f, ok := findingFromParam(c)
	if !ok {
		return
	}
	var body findingRemind
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	r, err := body.reminder(time.Now())
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := db.SetFindingReminder(f.ID, r); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	detail := "cleared"
	if r.At > 0 {
		detail = remindWhen(r)
	}
	audit(c, "finding.remind", fmt.Sprintf("#%d", f.ID), detail)
	c.JSON(http.StatusOK, gin.H{"id": f.ID, "remind_at": r.At, "remind_repeat": r.Repeat, "remind_start": r.Start, "remind_zone": r.Zone})
}

// mcpRemind is the MCP tool set_finding_reminder.
func mcpRemind(args map[string]any) (string, error) {
	id := int64(argInt(args, "id", 0))
	str := func(k string) string { v, _ := args[k].(string); return v }
	when := findingRemind{Days: argInt(args, "days", -1), At: str("at"), Timezone: str("timezone"), Repeat: str("repeat")}
	if when.Days < 0 && strings.TrimSpace(when.At) == "" {
		return "", errors.New("say when: at (a day, or a day and time) or days; days=0 clears the reminder")
	}
	r, err := when.reminder(time.Now())
	if err != nil {
		return "", err
	}
	if _, err := db.GetFinding(id); err != nil {
		return "", err
	}
	if err := db.SetFindingReminder(id, r); err != nil {
		return "", err
	}
	if r.At == 0 {
		return fmt.Sprintf("reminder cleared for finding #%d", id), nil
	}
	return fmt.Sprintf("reminder set for finding #%d: %s", id, remindWhen(r)), nil
}

// StartFindingReminders sends the reminders that are due, every minute.
func StartFindingReminders() {
	utils.SafeGo("findings:reminders", func() {
		time.Sleep(2 * time.Minute)
		for {
			wait := time.Minute
			if !fireDueReminders(time.Now()) {
				wait = 10 * time.Minute
			}
			time.Sleep(wait)
		}
	})
}

// fireDueReminders sends each due reminder once, however late it is, and moves it on to
// its next time. False means that Discord refused one: it stays due.
func fireDueReminders(now time.Time) bool {
	rows, err := db.DueFindingReminders(now.Unix(), 100)
	if err != nil {
		logger.GetLogger().Warnf("[reminders] the due ones cannot be read: %v", err)
		return false
	}
	ok, sent := true, 0
	for _, f := range rows {
		r := db.FindingReminder{Repeat: f.RemindRepeat, Start: f.RemindStart, Zone: f.RemindZone}
		next := int64(0)
		if r.Repeat != "" {
			if next, err = remindNext(r, now); err != nil {
				logger.GetLogger().Warnf("[reminders] finding %d does not repeat: %v", f.ID, err)
			}
		}
		card := triage.FindingCard(f)
		card.Title = "Reminder: " + card.Title
		if r.At = next; next > 0 {
			card.Fields = append(card.Fields, utils.DiscordField{Name: "Next reminder", Value: remindWhen(r)})
		}
		if utils.DiscordConfigured("findings") {
			if err := utils.SendDiscord(context.Background(), "findings", card); err != nil {
				logger.GetLogger().Warnf("[reminders] finding %d: Discord: %v", f.ID, err)
				if now.Unix()-f.RemindAt < int64(remindRetry.Seconds()) {
					ok = false
					continue
				}
			}
		}
		var about []string
		for _, s := range []string{f.Title, firstNonEmptyStr(f.Host, raceHostOf(f.MatchedAt)), f.CVE} {
			if s != "" {
				about = append(about, s)
			}
		}
		if err := db.CreateNotification(db.Notification{
			Kind: "reminder", Title: fmt.Sprintf("Reminder: finding #%d", f.ID),
			Body: clipRunes(strings.Join(about, " · "), 300), Link: fmt.Sprintf("/findings?id=%d", f.ID),
		}); err != nil {
			logger.GetLogger().Warnf("[reminders] finding %d: notification failed: %v", f.ID, err)
		}
		if err := db.FindingReminded(f, next); err != nil {
			logger.GetLogger().Warnf("[reminders] finding %d is not moved on: %v", f.ID, err)
			ok = false
		}
		sent++
	}
	if sent > 0 {
		logger.GetLogger().Infof("[reminders] sent %d reminder(s)", sent)
	}
	return ok
}
