package api

// A nuclei template scan and a swagger scan can have a webhook of their own:
// their messages (started, hits, finished) go there instead of the channel for
// scans. A resume, a restart and a rescan keep it. When it does not work they go
// where all others go.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/output"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

const (
	scanWebhookMax = 2000 // characters

	// perTemplateWebhookBudget is how many hits of one template a scan tells of.
	perTemplateWebhookBudget = 25
)

func init() {
	var known, told sync.Map // the last message of a scan can come after somebody deleted it
	utils.ScanWebhook = func(scanID string) string {
		if scanID == "" {
			return ""
		}
		if hook, ok := known.Load(scanID); ok {
			return hook.(string)
		}
		hook, err := db.ScanWebhook(scanID)
		if err != nil {
			log.Printf("[scan-webhook] %s: %v", scanID, err)
		}
		if hook != "" {
			known.Store(scanID, hook)
		}
		return hook
	}
	utils.ScanWebhookFailed = func(scanID string, err error, kept bool) {
		if _, again := told.LoadOrStore(scanID, true); again {
			return
		}
		where := "the alerts it does not take go to the usual channel"
		if !kept {
			where = "there is no other channel for scans, so the alerts it does not take are lost"
		}
		stdLog(scanID, "[WARN] This scan's own webhook does not work (%v): %s", err, where)
	}
}

// readScanWebhook checks the webhook given for a scan; "" is none.
func readScanWebhook(raw string) (string, error) {
	hook := strings.TrimSpace(raw)
	if hook == "" {
		return "", nil
	}
	if len(hook) > scanWebhookMax || strings.Contains(hook, "[redacted]") {
		return "", errors.New("give the whole address of the scan's webhook")
	}
	if err := validateWebhookURL(hook); err != nil {
		// Members read this too: not what a name on the server's network resolves to.
		return "", errors.New("the scan's webhook must be a public https address that resolves")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if err := utils.DiscordWebhookGone(ctx, hook); err != nil {
		return "", fmt.Errorf("the scan's webhook: %w", err)
	}
	return hook, nil
}

// setScanWebhook stores the webhook of a scan that is about to start.
func setScanWebhook(scanID, hook string) error {
	if hook == "" {
		return nil
	}
	if err := db.SetScanWebhook(scanID, hook); err != nil {
		return fmt.Errorf("the scan's webhook could not be saved: %w", err)
	}
	return nil
}

// copyScanWebhook gives a rescan the webhook of the scan it repeats.
func copyScanWebhook(from, to string) error {
	hook, err := db.ScanWebhook(from)
	if err != nil {
		return err
	}
	return setScanWebhook(to, hook)
}

func noteScanWebhook(scanID string) {
	if hook := utils.ScanWebhook(scanID); hook != "" {
		stdLog(scanID, "[INFO] The alerts of this scan go to its own webhook: %s", utils.MaskWebhook(hook))
	}
}

var errNoWebhook = errors.New("webhook is only for type=nuclei with a template and for type=swagger")

// takesWebhook tells which run_scan types can have a webhook of their own.
func takesWebhook(typ, template string) bool {
	return typ == swaggerScan || typ == "nuclei" && strings.TrimSpace(template) != ""
}

// webhookOfArgs reads the webhook option of run_scan and of a schedule made by
// an agent.
func webhookOfArgs(typ, template string, args map[string]any) (string, error) {
	raw, _ := args["webhook"].(string)
	if strings.TrimSpace(raw) == "" {
		return "", nil
	}
	if !takesWebhook(typ, template) {
		return "", errNoWebhook
	}
	return readScanWebhook(raw)
}

// nucleiHitText is the message about one hit.
func nucleiHitText(event *output.ResultEvent, matched, severity, scanID, scope string) string {
	msg := fmt.Sprintf(" **Global Nuclei Hit!**\n**Template:** %s (%s)\n**Matched-At:** %s\n**Severity:** `%s`\n**Scan:** `%s`",
		discordCode(event.TemplateID, 120), utils.DiscordEscapeTrunc(event.Info.Name, 150), discordCode(matched, 400), severity, scanID)
	if event.Host != "" && event.Host != matched {
		msg += fmt.Sprintf("\n**Target:** %s", discordCode(event.Host, 200))
	}
	if scope != "" {
		msg += "\n**Scope:** " + scope
	}
	// Reproduction command straight from the match, trimmed for chat limits.
	if cc := strings.TrimSpace(event.CURLCommand); cc != "" {
		msg += "\n**curl:** " + discordCode(cc, 220)
	}
	// First reference link (advisory/NVD) so the alert is actionable
	// without opening the dashboard; the full template is embedded in
	// the scan's nuclei JSONL output (template-encoded).
	if event.Info.Reference != nil {
		if refs := event.Info.Reference.ToSlice(); len(refs) > 0 {
			msg += fmt.Sprintf("\n**Ref:** %s", utils.DiscordEscapeTrunc(refs[0], 200))
		}
	}
	return msg
}

// nucleiMatchedAt is the address that matched: the full request URL, or for
// events that leave it empty (flow steps, other protocols) the target.
func nucleiMatchedAt(event *output.ResultEvent) string {
	return firstNonEmptyStr(event.Matched, event.URL, event.Host)
}

// ownWebhookHits returns what tells a scan's own webhook about the hits of a
// pass over chosen hosts, which has no alerts otherwise; nil without one.
func ownWebhookHits(scanID string) func(*output.ResultEvent) {
	if utils.ScanWebhook(scanID) == "" {
		return nil
	}
	var sent atomic.Int64
	return func(event *output.ResultEvent) {
		sev := strings.ToLower(event.Info.SeverityHolder.Severity.String())
		if sev == "info" || sev == "unknown" || falseHost(event.TemplateID, nucleiMatchedAt(event)) || sent.Add(1) > perTemplateWebhookBudget {
			return
		}
		scope := ""
		if h := raceHostOf(event.Host); h != "" {
			scope = raceScopeTag(raceProgramsForHost(h))
		}
		tellHit(scanID, event, nucleiHitText(event, nucleiMatchedAt(event), sev, scanID, scope), func(c utils.DiscordCard) { utils.QueueScanDiscord(scanID, "scans", c) })
	}
}

// ── schedules ────────────────────────────────────────────────────────────────

// scheduleWebhook returns the webhook in the stored settings of a schedule.
func scheduleWebhook(body json.RawMessage) string {
	var b struct {
		Webhook string `json:"webhook"`
	}
	_ = json.Unmarshal(body, &b)
	return strings.TrimSpace(b.Webhook)
}

// withScheduleWebhook returns the settings with another webhook, "" = without.
func withScheduleWebhook(body json.RawMessage, hook string) json.RawMessage {
	m := map[string]json.RawMessage{}
	if json.Unmarshal(body, &m) != nil {
		return body
	}
	for k := range m {
		if strings.EqualFold(k, "webhook") { // as the reader takes it
			delete(m, k)
		}
	}
	if hook != "" {
		m["webhook"], _ = json.Marshal(hook)
	}
	out, err := json.Marshal(m)
	if err != nil {
		return body
	}
	return out
}

// keepScheduleWebhook puts the stored webhook back where an edit brings the
// masked one the page was shown.
func keepScheduleWebhook(old, edited json.RawMessage) json.RawMessage {
	if was, is := scheduleWebhook(old), scheduleWebhook(edited); was != "" && is == utils.MaskWebhook(was) {
		return withScheduleWebhook(edited, was)
	}
	return edited
}
