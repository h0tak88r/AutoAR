package triage

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// DiscordMessage is the text for one finding. base is AutoAR's own address for
// the link ("" = not known). What comes from a target or a template is escaped,
// so a hostile page can't put mentions or masked links into the channel.
func DiscordMessage(f *db.Finding, report bool, base string) string {
	severity, program := f.Severity, ""
	if f.AI != nil && f.AI.Severity != "" && f.AI.Severity != "unknown" {
		severity = f.AI.Severity // a review's goes first, as on the Findings page
	}
	if f.Program != "" {
		program = strings.TrimSpace(f.Platform + " " + f.Program)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "**%s**\n", utils.DiscordEscapeTrunc(f.Title, 150))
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
			fmt.Fprintf(&b, "%s: %s\n", l.name, utils.DiscordEscapeTrunc(l.text, l.max))
		}
	}
	if base != "" {
		b.WriteString(findingLink(f, base) + "\n")
	}
	if report {
		b.WriteString("Report attached.")
	}
	return b.String()
}

// ScanMessage is the text for a finished scan: how many findings of medium
// severity and up are new, and the worst of them, one per line. It is always one
// message, so a sweep with many hits lists what fits and counts the rest.
func ScanMessage(scan *db.ScanRecord, total int, worst []*db.Finding, base string) string {
	name := scan.Name
	if name == "" {
		name = scan.ScanType + " " + scan.Target
	}
	word, end := "findings", ""
	if total == 1 {
		word = "finding"
	}
	head := fmt.Sprintf("**%d new %s, medium and up:** %s\n", total, word, utils.DiscordEscapeTrunc(name, 100))
	if base != "" {
		end = fmt.Sprintf("Scan: <%s/scans/%s>", base, scan.ScanID)
	}
	var list strings.Builder
	listed := 0
	for _, f := range worst {
		line := fmt.Sprintf("• %s: %s, %s", f.Severity, utils.DiscordEscapeTrunc(f.Title, 100), utils.DiscordEscapeTrunc(f.Host, 100))
		if base != "" {
			line += " " + findingLink(f, base)
		}
		if len(head)+list.Len()+len(line)+len(end) > maxScanMessage {
			break
		}
		list.WriteString(line + "\n")
		listed++
	}
	if total > listed {
		fmt.Fprintf(&list, "and %d more\n", total-listed)
	}
	return head + list.String() + end
}

// maxScanMessage keeps ScanMessage, with its "and N more", under the length at
// which utils splits a message.
const maxScanMessage = 1800

// findingLink is a finding's page in AutoAR; the brackets keep Discord from
// adding a preview.
func findingLink(f *db.Finding, base string) string {
	return fmt.Sprintf("<%s/findings?id=%d>", base, f.ID)
}

// PostDiscord sends content plus an optional file attachment to a webhook,
// with mentions disabled and one retry on rate limiting.
func PostDiscord(ctx context.Context, webhookURL, content, fileName string, file []byte) error {
	if strings.TrimSpace(webhookURL) == "" {
		return fmt.Errorf("no findings webhook configured (Settings ▸ Notifications)")
	}
	payload, _ := json.Marshal(map[string]any{
		"content":          content,
		"allowed_mentions": map[string]any{"parse": []string{}},
	})
	for attempt := 0; attempt < 2; attempt++ {
		var body bytes.Buffer
		mw := multipart.NewWriter(&body)
		_ = mw.WriteField("payload_json", string(payload))
		if len(file) > 0 {
			fw, err := mw.CreateFormFile("files[0]", fileName)
			if err != nil {
				return err
			}
			_, _ = fw.Write(file)
		}
		_ = mw.Close()

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, webhookURL, &body)
		if err != nil {
			return fmt.Errorf("invalid webhook URL")
		}
		req.Header.Set("Content-Type", mw.FormDataContentType())
		resp, err := discordClient.Do(req)
		if err != nil {
			// *url.Error embeds the webhook URL (and its token) — don't surface it.
			return fmt.Errorf("discord request failed")
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests && attempt == 0 {
			wait := 2 * time.Second
			var rl struct {
				RetryAfter float64 `json:"retry_after"`
			}
			if json.Unmarshal(raw, &rl) == nil && rl.RetryAfter > 0 && rl.RetryAfter < 30 {
				wait = time.Duration(rl.RetryAfter*1000) * time.Millisecond
			} else if s, err := strconv.ParseFloat(resp.Header.Get("Retry-After"), 64); err == nil && s > 0 && s < 30 {
				wait = time.Duration(s*1000) * time.Millisecond
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(wait):
			}
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			return fmt.Errorf("discord returned HTTP %d: %.200s", resp.StatusCode, strings.TrimSpace(string(raw)))
		}
		return nil
	}
	return fmt.Errorf("discord rate limited")
}

var discordClient = &http.Client{Timeout: 30 * time.Second}

// NotifyDiscord posts a finding to the findings channel (WEBHOOK_FINDINGS,
// falling back to the monitor webhook), with its report as a file when it has one.
func NotifyDiscord(ctx context.Context, f *db.Finding, report, base string) error {
	report = strings.TrimSpace(report)
	return PostDiscord(ctx, utils.PurposeWebhookURL("findings"), DiscordMessage(f, report != "", base),
		fmt.Sprintf("report-%d.md", f.ID), []byte(report))
}
