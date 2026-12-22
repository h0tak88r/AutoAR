package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// teamsChannel implements Microsoft Teams through Workflows (Power Automate)
// webhooks, the replacement for the retired Office 365 connector webhooks.
//
// Platform traits:
//   - The webhook URL is the entire credential: its sig query parameter is a
//     signature that lets whoever holds the URL start the flow and post.
//   - Each URL belongs to one flow, created in Teams from a channel's or chat's
//     Workflows menu ("Send webhook alerts to a channel" / "... to a chat"), and
//     the flow decides where the card is posted. The payload cannot pick the
//     destination, so several destinations mean several channel instances.
//   - The trigger answers 202 Accepted once it has taken the request; a flow
//     that fails afterwards (for example, its owner left) is not reported back.
//   - Teams documents about 28 KB per message and about 4 requests per second.
//   - Old Office 365 connector URLs (*.webhook.office.com) and the
//     logic.azure.com Workflows URLs that Microsoft migrated in 2025 are not
//     accepted.
type teamsChannel struct{}

// teamsHostSuffixes are the host suffixes a Workflows webhook may use: each
// Power Platform environment gets its own subdomain, so the host is matched on
// a label boundary rather than exactly. Commercial cloud only. Restricting the
// host keeps a typo or a pasted look-alike URL from sending findings elsewhere.
var teamsHostSuffixes = []string{".environment.api.powerplatform.com"}

// teamsExtraHosts are exact hosts also accepted. It is empty outside tests,
// which add the host of their fake receiver.
var teamsExtraHosts = map[string]bool{}

// teamsInsecureHosts may be reached over plain http and on any port. It is
// empty outside tests, whose httptest receivers do not speak TLS.
var teamsInsecureHosts = map[string]bool{}

// teamsLegacyHostSuffixes are the hosts of webhook URLs Teams no longer issues;
// they get a message that says what to create instead.
var teamsLegacyHostSuffixes = []string{".webhook.office.com", ".logic.azure.com"}

// teamsWebhookPath is the shape of a Workflows webhook path. Some environments
// add segments (such as cu/08) between direct/ and workflows/.
var teamsWebhookPath = regexp.MustCompile(`^/powerautomate/automations/direct/([A-Za-z0-9]+/)*workflows/[A-Za-z0-9]+/triggers/manual/paths/invoke$`)

// teamsQueryKeys are the only query keys a Workflows webhook carries.
var teamsQueryKeys = map[string]bool{"api-version": true, "sp": true, "sv": true, "sig": true}

func (teamsChannel) Kind() string { return KindTeams }

func (teamsChannel) DefaultRatePerMin() int { return 60 }

// The whole URL is the credential and also the destination, like Slack.
func (teamsChannel) SecretKeys() []string { return []string{"webhook"} }

func (teamsChannel) DestinationKeys() []string { return []string{"webhook"} }

func teamsHostAllowed(host string) bool {
	if teamsExtraHosts[host] {
		return true
	}
	for _, s := range teamsHostSuffixes {
		prefix, ok := strings.CutSuffix(host, s)
		if !ok || prefix == "" || strings.HasPrefix(prefix, ".") || strings.HasSuffix(prefix, ".") || strings.Contains(prefix, "..") {
			continue
		}
		return true
	}
	return false
}

func teamsLegacyHost(host string) bool {
	for _, s := range teamsLegacyHostSuffixes {
		if strings.HasSuffix(host, s) {
			return true
		}
	}
	return false
}

// Validate checks the webhook address. Error messages never echo the URL: its
// query holds the secret.
func (teamsChannel) Validate(cfg map[string]any) error {
	hook := cfgString(cfg, "webhook")
	if hook == "" {
		return errors.New("missing Webhook address")
	}
	u, err := url.Parse(hook)
	if err != nil || u.Host == "" {
		return errors.New("invalid Webhook address: it should look like https://….environment.api.powerplatform.com/powerautomate/...")
	}
	host := strings.ToLower(u.Hostname())
	if strings.ContainsFunc(hook, unicode.IsSpace) {
		return errors.New("invalid Webhook address: it contains whitespace, copy it again from the Teams workflow")
	}
	if u.User != nil {
		return errors.New("invalid Webhook address: user info is not allowed")
	}
	insecure := teamsInsecureHosts[host]
	if u.Scheme != "https" && !(u.Scheme == "http" && insecure) {
		return errors.New("invalid Webhook address: https is required")
	}
	if teamsLegacyHost(host) {
		return errors.New("invalid Webhook address: this is an old-style Teams webhook URL; in Teams, create a Workflows webhook (channel or chat ⋯ → Workflows → \"Send webhook alerts to a channel\") and paste its URL")
	}
	if !teamsHostAllowed(host) {
		return fmt.Errorf("invalid Webhook address: host %q is not a Teams Workflows webhook host (….environment.api.powerplatform.com)", host)
	}
	if p := u.Port(); p != "" && p != "443" && !insecure {
		return errors.New("invalid Webhook address: only port 443 is allowed")
	}
	if u.Fragment != "" || strings.Contains(hook, "#") {
		return errors.New("invalid Webhook address: it should not have a fragment")
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return errors.New("invalid Webhook address: the query cannot be parsed, copy it again from the Teams workflow")
	}
	for k := range q {
		if !teamsQueryKeys[k] {
			return errors.New("invalid Webhook address: the query has an unexpected parameter; only api-version, sp, sv and sig are allowed")
		}
	}
	if strings.TrimSpace(q.Get("sig")) == "" {
		return errors.New("invalid Webhook address: the sig parameter is missing, copy the full URL from the Teams workflow")
	}
	if !teamsWebhookPath.MatchString(u.EscapedPath()) {
		return errors.New("invalid Webhook address: the path should look like /powerautomate/automations/direct/workflows/…/triggers/manual/paths/invoke")
	}
	if err := validateHTTPURL(hook); err != nil {
		return fmt.Errorf("invalid Webhook address: %w", err)
	}
	return nil
}

func (c teamsChannel) Send(ctx context.Context, cfg map[string]any, m Message) (int, error) {
	if err := c.Validate(cfg); err != nil {
		return 0, Permanent(err)
	}
	card, kept := teamsCard(m)
	// A Workflows trigger answers 202 Accepted with an empty body; failures
	// carry a meaningful status (400 for a card it cannot read, 401/404 for a
	// revoked or deleted flow, 429 when throttled), which doJSON already
	// classifies as retryable or permanent. Its errors show only the host:
	// the sig secret in the query never reaches last_error.
	if _, err := doJSON(ctx, "POST", cfgString(cfg, "webhook"), nil, teamsPayload(card)); err != nil {
		return 0, err
	}
	return kept, nil
}

// teamsCardBudget is the most bytes the JSON request body may take. Teams
// documents about 28 KB per message; the budget leaves headroom for the
// envelope Teams and the flow add around the card.
const teamsCardBudget = 24 * 1024

// teamsCard renders the Adaptive Card and returns it together with the number
// of items actually written (see Channel.Send).
//
// Every piece of dynamic text, trusted or not, is a TextRun inside a
// RichTextBlock. Teams parses Markdown in TextBlock and Fact text and documents
// no way to escape it, while TextRun text is documented as never parsed as
// Markdown. So finding text (titles, summaries, assets: target and model
// output) is shown as written and cannot form a link, bold text that passes for
// a field label, or a list. It is also single-lined, as in Slack, so a digest
// cannot show forged entries. Links come only from ARTEX's own link-back
// setting and are buttons, never text.
func teamsCard(m Message) (map[string]any, int) {
	lim := m.limits()
	var body []any
	var values []map[string]any // runs of untrusted text, which the size guard may shorten
	var actions []any
	kept := 0
	if m.Batch {
		if m.HomeURL != "" {
			actions = append(actions, teamsOpenURL("View all on the platform", m.HomeURL))
		}
		entry := func(it Item, idx int) map[string]any {
			return teamsPlainRun(slackBatchLine(it, idx+1, lim))
		}
		// The title states the batch total; how many items follow it depends
		// on the packing, so the reserve is measured with the longest form.
		probe := teamsBuild([]any{teamsTitle(slackBatchTitle(m, m.Items[:0], len(m.Items)))}, actions)
		reserve := teamsJSONSize(teamsPayload(probe)) + 80
		// Entries are measured as they will be sent: JSON-encoded, plus the
		// comma between array elements.
		kept = packItemCount(m.Items, teamsCardBudget, reserve, "", byteSize, func(it Item, idx int) string {
			raw, _ := json.Marshal(teamsBlock(entry(it, idx)))
			return string(raw) + ","
		})
		items := m.Items[:kept]
		body = append(body, teamsTitle(slackBatchTitle(m, items, len(m.Items))))
		for i, it := range items {
			run := entry(it, i)
			values = append(values, run)
			body = append(body, teamsBlock(run))
		}
	} else {
		title := teamsTitle(markdownTitle(m))
		// The title holds the finding's name, which is untrusted and
		// uncapped, so the size guard may shorten it too.
		values = append(values, title["inlines"].([]any)[0].(map[string]any))
		body = append(body, title)
		if len(m.Items) > 0 {
			kept = 1
			it := m.Items[0]
			field := func(label, value string) {
				run := teamsPlainRun(value)
				values = append(values, run)
				body = append(body, teamsBlock(map[string]any{"type": "TextRun", "text": label + ": ", "weight": "bolder"}, run))
			}
			if it.IsStatusChange() {
				field("Status change", StatusLabel(it.FromStatus)+" → "+StatusLabel(it.ToStatus))
			}
			if vc := OneLine(it.VulnClass, 0); vc != "" && vc != OneLine(it.Title(), 0) {
				field("Type", vc)
			}
			if a := assetLine(it.Assets, lim.AssetsShown); OneLine(a, 0) != "" {
				field("Assets", a)
			}
			if s := OneLine(it.Summary, lim.SummaryRunes); s != "" {
				field("Summary", s)
			}
			if it.DetailURL != "" {
				actions = append(actions, teamsOpenURL("View details", it.DetailURL))
			}
		}
	}
	card := teamsBuild(body, actions)
	teamsShrink(card, values)
	return card, kept
}

// teamsShrink is the final size guard: with the summary and asset limits set
// to 0 ("no limit"), a single field can outgrow the budget on its own. It
// halves the longest untrusted run until the request fits. Digest packing
// already keeps a digest under the budget, except a first entry that is too
// long by itself, which this also covers.
func teamsShrink(card map[string]any, values []map[string]any) {
	for teamsJSONSize(teamsPayload(card)) > teamsCardBudget {
		var longest map[string]any
		n := 0
		for _, r := range values {
			if l := utf8.RuneCountInString(r["text"].(string)); l > n {
				longest, n = r, l
			}
		}
		if longest == nil || n <= 1 {
			// Every shortenable run is down to one character; what is left is
			// fixed wording, far below the budget. Sending is still safe: a
			// card Teams rejects fails permanently and visibly.
			return
		}
		longest["text"] = TruncateRunes(longest["text"].(string), n/2)
	}
}

// teamsPayload wraps a card in the message envelope Workflows webhooks expect.
func teamsPayload(card map[string]any) map[string]any {
	return map[string]any{
		"type": "message",
		"attachments": []any{map[string]any{
			"contentType": "application/vnd.microsoft.card.adaptive",
			"contentUrl":  nil,
			"content":     card,
		}},
	}
}

func teamsBuild(body, actions []any) map[string]any {
	card := map[string]any{
		"type":    "AdaptiveCard",
		"version": "1.4",
		"msteams": map[string]any{"width": "Full"},
		"body":    body,
	}
	if len(actions) > 0 {
		card["actions"] = actions
	}
	return card
}

// teamsTitle is the bold first line; its text is trusted wording around
// single-lined finding text, and it is a TextRun like everything else.
func teamsTitle(text string) map[string]any {
	return teamsBlock(map[string]any{"type": "TextRun", "text": OneLine(text, 0), "weight": "bolder", "size": "medium"})
}

// teamsPlainRun is a run of untrusted text, single-lined.
func teamsPlainRun(text string) map[string]any {
	return map[string]any{"type": "TextRun", "text": OneLine(text, 0)}
}

func teamsBlock(runs ...map[string]any) map[string]any {
	inlines := make([]any, len(runs))
	for i, r := range runs {
		inlines[i] = r
	}
	return map[string]any{"type": "RichTextBlock", "inlines": inlines}
}

func teamsOpenURL(title, u string) map[string]any {
	return map[string]any{"type": "Action.OpenUrl", "title": title, "url": u}
}

// teamsJSONSize measures v as doJSON will send it (encoding/json, with its
// HTML escaping of <, > and &, which can grow text six-fold).
func teamsJSONSize(v any) int {
	raw, err := json.Marshal(v)
	if err != nil {
		return 0
	}
	return len(raw)
}
