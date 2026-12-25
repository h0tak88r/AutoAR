package triage

import (
	"context"
	"fmt"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// FindingCard is the card of one finding. What comes from a target or a template
// is escaped, so a hostile page can't put mentions or masked links into the channel.
func FindingCard(f *db.Finding) utils.DiscordCard {
	severity, program := f.Severity, ""
	if f.AI != nil && f.AI.Severity != "" && f.AI.Severity != "unknown" {
		severity = f.AI.Severity // a review's goes first, as on the Findings page
	}
	if f.Program != "" {
		program = strings.TrimSpace(f.Platform + " " + f.Program)
	}
	c := utils.DiscordCard{Title: utils.DiscordEscapeTrunc(f.Title, 150), URL: fmt.Sprintf("/findings?id=%d", f.ID), Level: severity}
	for _, l := range []struct {
		name, text string
		max        int
	}{
		{"Severity", severity, 20},
		{"Host", f.Host, 200},
		{"Program", program, 120},
		{"Address", f.MatchedAt, 300},
		{"Template", f.TemplateID, 120},
	} {
		if l.text != "" {
			c.Fields = append(c.Fields, utils.DiscordField{Name: l.name, Value: utils.DiscordEscapeTrunc(l.text, l.max)})
		}
	}
	return c
}

// ScanCard is the card of a finished scan: how many findings of medium severity
// and up are new, and the worst of them, one per line. It is always one message,
// so a sweep with many hits lists what fits and counts the rest. base is AutoAR's
// own address for the links ("" = not known).
func ScanCard(scan *db.ScanRecord, total int, worst []*db.Finding, base string) utils.DiscordCard {
	name := scan.Name
	if name == "" {
		name = scan.ScanType + " " + scan.Target
	}
	word := "findings"
	if total == 1 {
		word = "finding"
	}
	c := utils.DiscordCard{Title: fmt.Sprintf("%d new %s, medium and up", total, word), URL: "/scans/" + scan.ScanID,
		Fields: []utils.DiscordField{{Name: "Scan", Value: utils.DiscordEscapeTrunc(name, 100)}}}
	if len(worst) > 0 {
		c.Level = worst[0].Severity
	}
	var list strings.Builder
	listed := 0
	for _, f := range worst {
		title := utils.DiscordEscapeTrunc(f.Title, 100)
		if base != "" {
			title = fmt.Sprintf("[%s](%s/findings?id=%d)", title, base, f.ID)
		}
		line := fmt.Sprintf("**%s** %s · %s\n", f.Severity, title, utils.DiscordEscapeTrunc(f.Host, 100))
		if list.Len()+len(line) > maxScanList {
			break
		}
		list.WriteString(line)
		listed++
	}
	if total > listed {
		fmt.Fprintf(&list, "and %d more\n", total-listed)
	}
	c.Text = strings.TrimSpace(list.String())
	return c
}

// maxScanList keeps the list of ScanCard, with its "and N more", in one message.
const maxScanList = 3000

// NotifyDiscord posts a finding to the channel of the findings, with its report
// as a file when it has one.
func NotifyDiscord(ctx context.Context, f *db.Finding, report string) error {
	c := FindingCard(f)
	if report = strings.TrimSpace(report); report != "" {
		c.File = &utils.DiscordFile{Name: fmt.Sprintf("report-%d.md", f.ID), Body: []byte(report)}
	}
	return utils.SendDiscord(ctx, "findings", c)
}
