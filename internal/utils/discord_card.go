package utils

import (
	"cmp"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// DiscordCard is a notification as Discord shows it: a title that leads to the
// page in AutoAR, a text, short facts side by side, and a colour.
//
// Title, Text and Fields are Discord's markdown: whoever fills in words of
// others escapes them (DiscordEscape).
type DiscordCard struct {
	Title string
	URL   string // where the title leads; one that starts with / is a page of AutoAR
	Text  string
	Level string // the colour: a severity, ok, warn or bad; "" takes the category's
	// Facts with a short value stand side by side.
	Fields []DiscordField
	File   *DiscordFile
}

type DiscordField struct{ Name, Value string }

func (c DiscordCard) empty() bool {
	return strings.TrimSpace(c.Title+c.Text) == "" && len(c.Fields) == 0
}

// DiscordBase tells AutoAR's own address ("" = not known); the API sets it.
var DiscordBase func() string

func discordBase() string {
	if DiscordBase == nil {
		return ""
	}
	return strings.TrimRight(DiscordBase(), "/")
}

var discordLevels = map[string]int{
	"critical": 0xB91C1C, "high": 0xF97316, "medium": 0xF5B83D, "low": 0x3B82F6, "info": 0x94A3B8,
	"ok": 0x22C55E, "warn": 0xF59E0B, "bad": 0xDC2626,
}

// Discord's limits, with some room: a title has 256 characters, a text 4096, a
// fact 1024, and all of a message together 6000. What is counted here are
// bytes, which are never fewer.
const (
	discordTitleMax  = 250
	discordTextMax   = 3500
	discordFieldMax  = 1000
	discordFieldsMax = 1500 // all of them together
	discordInlineMax = 42   // a longer value takes the whole line
)

// messages builds what is sent: one message, or several when the text is long.
//
// allowed_mentions {"parse": []} switches every mention off: alerts hold words
// of others (template names, program names), and an "@everyone" in any of them
// must never ring for the whole channel.
func (c DiscordCard) messages(category DiscordCategory, base string) []map[string]any {
	if c.empty() {
		return nil
	}
	color, ok := discordLevels[strings.ToLower(c.Level)]
	if !ok {
		color = category.color
	}
	link := c.URL
	if link == "" {
		link = category.page
	}
	if strings.HasPrefix(link, "/") {
		if base == "" {
			link = ""
		} else {
			link = base + link
		}
	}
	text := c.Text
	fields := []map[string]any{}
	size := 0
	for _, f := range c.Fields {
		name, value := strings.TrimSpace(f.Name), strings.TrimSpace(f.Value)
		if name == "" || value == "" {
			continue
		}
		size += len(name) + len(value)
		if len(value) > discordFieldMax || size > discordFieldsMax || len(fields) == 25 {
			text = strings.TrimLeft(text+"\n**"+name+":** "+value, "\n")
			continue
		}
		fields = append(fields, map[string]any{"name": name, "value": value, "inline": utf8.RuneCountInString(value) <= discordInlineMax})
	}
	parts := chunkDiscordText(text, discordTextMax)
	if len(parts) == 0 {
		parts = []string{""}
	}
	now := time.Now().UTC().Format(time.RFC3339)
	out := make([]map[string]any, 0, len(parts))
	for i, part := range parts {
		footer := "AutoAR"
		if len(parts) > 1 {
			footer = fmt.Sprintf("AutoAR · %d of %d", i+1, len(parts))
		}
		embed := map[string]any{"color": color, "footer": map[string]any{"text": footer}, "timestamp": now}
		if part != "" {
			embed["description"] = part
		}
		if i == 0 {
			embed["author"] = map[string]any{"name": cmp.Or(category.area, category.Name)}
			if t := cutDiscordTitle(c.Title); t != "" {
				embed["title"] = t
				if link != "" {
					embed["url"] = link
				}
			}
			if len(fields) > 0 {
				embed["fields"] = fields
			}
		}
		out = append(out, map[string]any{"embeds": []any{embed}, "allowed_mentions": map[string]any{"parse": []string{}}})
	}
	return out
}

// plainDiscord is a message of messages() as text, without a card.
func plainDiscord(msg map[string]any) []map[string]any {
	embed := msg["embeds"].([]any)[0].(map[string]any)
	text := ""
	if t, _ := embed["title"].(string); t != "" {
		text = "**" + t + "**\n"
	}
	if t, _ := embed["description"].(string); t != "" {
		text += t + "\n"
	}
	fields, _ := embed["fields"].([]map[string]any)
	for _, f := range fields {
		text += fmt.Sprintf("%s: %s\n", f["name"], f["value"])
	}
	if u, _ := embed["url"].(string); u != "" {
		text += "<" + u + ">"
	}
	var out []map[string]any
	for _, part := range chunkDiscordText(text, 1900) {
		out = append(out, map[string]any{"content": part, "allowed_mentions": msg["allowed_mentions"]})
	}
	return out
}

func cutDiscordTitle(s string) string {
	s = strings.TrimSpace(s)
	if len(s) <= discordTitleMax {
		return s
	}
	cut := discordTitleMax - 3
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return strings.TrimRight(s[:cut], `\ `) + "…" // half of an escape would undo the next character
}

// ── Cards out of plain messages ──────────────────────────────────────────────

// Most messages are written as text:
//
//	[WARNING] **Title** — more of it
//	**Target:** example.com
//	• a list
//	https://example.com/its-page
//
// DiscordCardFrom makes the card: the bold start becomes the title, lines with
// a name and a value become facts, an address on a line of its own is where the
// title leads, and the mark in front chooses the colour.

var (
	discordTagRE    = regexp.MustCompile(`^\s*\[([A-Z][A-Z0-9 /_-]*)\]\s*`)
	discordBoldRE   = regexp.MustCompile(`^\*\*(.+?)\*\*\s*(.*)$`)
	discordDashRE   = regexp.MustCompile(`^(?:[—–:·-]\s*)+`)
	discordRatedRE  = regexp.MustCompile(`(?i)[\[(]\s*(critical|high|medium|low|info)\s*[\])]`)
	discordURLRE    = regexp.MustCompile(`^<?(https?://[^\s<>|*()\[\]\x60]+)>?$`)
	discordBulletRE = regexp.MustCompile(`^\s*[•*-]\s+`)
	// **Name:** value, **Name**: value, **Name: value**
	discordFactRE = regexp.MustCompile(`(?s)^(?:\*\*([^*:]{1,30}):\*\*\s*(.+)|\*\*([^*:]{1,30})\*\*:\s*(.+)|\*\*([^*:]{1,30}): ([^*]+)\*\*)$`)
	// Name: value. One word with a capital, or one of those that are known.
	discordPlainRE = regexp.MustCompile(`^([A-Z][A-Za-z]{1,14}|Scan ID|Targets left|New roots|Matches so far|Latest asset|Report ID): (.+)$`)
	discordScanRE  = regexp.MustCompile(`^[A-Za-z0-9_-]{8,80}$`)
	// the same in the middle of a line of several
	discordPartRE = regexp.MustCompile(`^([A-Za-z][A-Za-z ]{0,24}): (.+)$`)
)

var discordTagLevels = map[string]string{
	"WARNING": "warn", "AUTH": "warn", "SUSPECT": "warn", "MUTED": "warn", "PAUSED": "warn", "BUDGET": "warn", "APPROVE": "warn", "ERROR": "bad", "FAILED": "bad",
	"HEALTH": "warn", "MONEY": "warn", "CONFIRMED": "bad", "MATCH": "bad", "OK": "ok", "DONE": "ok", "RESUMED": "ok", "CLAIMED": "ok", "READY": "ok",
}

func discordFact(line string, plain *regexp.Regexp) (DiscordField, bool) {
	if m := discordFactRE.FindStringSubmatch(line); m != nil {
		for i := 1; i < len(m); i += 2 {
			if m[i] != "" {
				return DiscordField{m[i], m[i+1]}, true
			}
		}
	}
	if m := plain.FindStringSubmatch(line); m != nil && !strings.HasPrefix(m[2], "//") {
		return DiscordField{m[1], m[2]}, true
	}
	return DiscordField{}, false
}

// discordFacts reads a line of one fact, or of several with " · " between them.
func discordFacts(line string) []DiscordField {
	line = discordBulletRE.ReplaceAllString(strings.TrimSpace(line), "")
	if parts := strings.Split(line, " · "); len(parts) > 1 {
		var out []DiscordField
		for _, p := range parts {
			f, ok := discordFact(strings.TrimSpace(p), discordPartRE)
			if !ok {
				out = nil
				break
			}
			out = append(out, f)
		}
		if out != nil {
			return out
		}
	}
	if f, ok := discordFact(line, discordPlainRE); ok {
		return []DiscordField{f}
	}
	return nil
}

// discordLines splits a message, a block of code stays in one piece.
func discordLines(msg string) []string {
	var out []string
	open := false
	for _, line := range strings.Split(msg, "\n") {
		if open {
			out[len(out)-1] += "\n" + line
		} else {
			out = append(out, line)
		}
		if strings.Count(line, "```")%2 == 1 {
			open = !open
		}
	}
	return out
}

func DiscordCardFrom(msg string) DiscordCard {
	var c DiscordCard
	msg = strings.TrimSpace(msg)
	if m := discordTagRE.FindStringSubmatch(msg); m != nil {
		c.Level = discordTagLevels[m[1]]
		msg = msg[len(m[0]):]
	}
	lines := discordLines(msg)
	if m := discordRatedRE.FindStringSubmatch(lines[0]); m != nil && c.Level == "" {
		c.Level = strings.ToLower(m[1])
	}
	if m := discordBoldRE.FindStringSubmatch(lines[0]); m != nil {
		c.Title = strings.TrimSuffix(strings.TrimSpace(m[1]), ":")
		lines[0] = discordDashRE.ReplaceAllString(m[2], "")
		if lines[0] == "" || discordRatedRE.FindString(lines[0]) == lines[0] {
			lines = lines[1:]
		}
	}
	// An address alone on the last line is where the title leads.
	if n := len(lines); c.Title != "" && n > 0 {
		if m := discordURLRE.FindStringSubmatch(strings.TrimSpace(lines[n-1])); m != nil {
			c.URL = m[1]
			lines = lines[:n-1]
		}
	}
	// Discord shows the facts below the text. Where a list comes after a fact, or a
	// name comes again, that would tear the message apart: it keeps its lines then.
	var text []string
	seen := map[string]bool{}
	for i, line := range lines {
		var facts []DiscordField
		if i > 0 || c.Title != "" {
			facts = discordFacts(line)
		}
		list := facts == nil && len(c.Fields) > 0 && (discordBulletRE.MatchString(line) || strings.HasPrefix(line, "**"))
		for _, f := range facts {
			list = list || seen[f.Name]
		}
		if list {
			c.Fields, text = nil, lines
			break
		}
		if facts == nil {
			text = append(text, line)
			continue
		}
		for _, f := range facts {
			seen[f.Name] = true
			c.Fields = append(c.Fields, f)
			if id := strings.Trim(f.Value, "`"); (f.Name == "Scan ID" || f.Name == "Scan") && c.URL == "" && discordScanRE.MatchString(id) {
				c.URL = "/scans/" + id
			}
			if f.Name == "Severity" && c.Level == "" {
				c.Level = strings.ToLower(strings.Trim(f.Value, "`* "))
			}
		}
	}
	c.Text = strings.TrimSpace(strings.Join(text, "\n"))
	return c
}

// chunkDiscordText splits text into pieces no larger than max, breaking on
// line boundaries where possible (a single over-long line is hard-split).
func chunkDiscordText(msg string, max int) []string {
	msg = strings.TrimRight(msg, "\n")
	if msg == "" {
		return nil
	}
	if len(msg) <= max {
		return []string{msg}
	}
	var chunks []string
	var b strings.Builder
	flush := func() {
		if b.Len() > 0 {
			chunks = append(chunks, b.String())
			b.Reset()
		}
	}
	for _, line := range strings.Split(msg, "\n") {
		// Hard-split any single line longer than max (on a rune boundary, so a
		// multi-byte character is never cut into invalid UTF-8).
		for len(line) > max {
			flush()
			cut := max
			for cut > 1 && !utf8.RuneStart(line[cut]) {
				cut--
			}
			chunks = append(chunks, line[:cut])
			line = line[cut:]
		}
		need := len(line)
		if b.Len() > 0 {
			need++ // for the joining newline
		}
		if b.Len()+need > max {
			flush()
		}
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(line)
	}
	flush()
	return chunks
}

// SendScanNotification tells that a scan has started or ended.
func SendScanNotification(event, scanID, target, scanType, status string, findings int) {
	c := DiscordCard{URL: "/scans/" + scanID, Text: "`" + strings.ReplaceAll(target, "`", "'") + "`",
		Fields: []DiscordField{{"Type", DiscordEscape(scanType)}}}
	switch event {
	case "start":
		c.Title = "Scan started"
	case "finish", "complete": // scan_runner.go emits "complete"; both mean the scan ended
		c.Title, c.Level = "Scan finished", "ok"
		if status != "" && status != "done" && status != "completed" {
			c.Title, c.Level = "Scan ended: "+DiscordEscape(status), "warn"
		}
		if findings > 0 {
			c.Fields = append(c.Fields, DiscordField{"Findings", fmt.Sprint(findings)})
		} else {
			c.Fields = append(c.Fields, DiscordField{"Findings", "none"})
		}
	default:
		return
	}
	QueueScanDiscord(scanID, "scan_runs", c)
}
