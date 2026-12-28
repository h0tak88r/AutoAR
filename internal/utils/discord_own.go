package utils

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

// A scan can have a webhook of its own: its messages go there instead of the
// channel of their category, muted or not.

// ScanWebhook answers the webhook a scan was started with ("" = none), and
// ScanWebhookFailed hears of a message it did not take; kept says whether the
// message went to the usual channel instead. The api package sets both: this
// one knows no database.
var (
	ScanWebhook       = func(scanID string) string { return "" }
	ScanWebhookFailed = func(scanID string, err error, kept bool) {}
)

// ownWebhookClient reaches public addresses only, at the time it connects too:
// whoever may start a scan gives the webhook. It follows no redirect.
var ownWebhookClient = &http.Client{Timeout: 15 * time.Second, Transport: NewPublicTransport(),
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

const (
	ownWebhookPatience = 45 * time.Second // for one message, with the waits Discord asks for
	ownWebhookTries    = 3                // messages in a row an address may refuse
	ownWebhookRest     = 10 * time.Minute // how long it is then left alone
)

type ownDiscordMessage struct {
	scanID string
	discordQueued
}

// ownSender sends the messages for one address, one after the other. Each
// address has its own, so one that is slow or dead holds up nobody else.
type ownSender struct {
	hook    string
	pending []ownDiscordMessage
	running bool

	// Only the one who sends uses these.
	failed int       // messages in a row it did not take
	until  time.Time // it is left alone till then
	why    error
}

var (
	ownSendersMu sync.Mutex
	ownSenders   = map[string]*ownSender{}
)

// QueueScanDiscord is QueueDiscord for a message about one scan.
func QueueScanDiscord(scanID, category string, card DiscordCard) {
	if r := relay.Load(); r != nil {
		if !card.empty() {
			_ = r.Discord(true, category, card)
		}
		return
	}
	hook := ScanWebhook(scanID)
	if hook == "" {
		QueueDiscord(category, card)
		return
	}
	if card.empty() {
		return
	}
	ownSendersMu.Lock()
	defer ownSendersMu.Unlock()
	s := ownSenders[hook]
	if s == nil {
		s = &ownSender{hook: hook}
		ownSenders[hook] = s
	}
	if len(s.pending) >= discordQueueSize {
		QueueDiscord(category, card)
		return
	}
	s.pending = append(s.pending, ownDiscordMessage{scanID, discordQueued{category, card}})
	if !s.running {
		s.running = true
		go s.run()
	}
}

func (s *ownSender) run() {
	for {
		ownSendersMu.Lock()
		if len(s.pending) == 0 {
			s.running = false
			if s.failed == 0 {
				delete(ownSenders, s.hook)
			}
			ownSendersMu.Unlock()
			return
		}
		m := s.pending[0]
		s.pending = s.pending[1:]
		ownSendersMu.Unlock()
		GuardedRun("discord:own-sender", func() { s.send(m) })
	}
}

// QueueScanDiscordText is QueueScanDiscord for a plain message.
func QueueScanDiscordText(scanID, category, msg string) {
	QueueScanDiscord(scanID, category, DiscordCardFrom(msg))
}

func (s *ownSender) send(m ownDiscordMessage) {
	if !time.Now().Before(s.until) {
		ctx, cancel := context.WithTimeout(context.Background(), ownWebhookPatience)
		defer cancel()
		_, err := sendDiscordTo(ctx, []discordTarget{{webhook: s.hook, of: "scan", own: true}}, m.category, m.card)
		if err == nil {
			s.failed = 0
			return
		}
		var no discordRefusal
		if s.failed++; s.failed >= ownWebhookTries || errors.As(err, &no) && no.gone() {
			s.until = time.Now().Add(ownWebhookRest)
		}
		s.why = ownWebhookReason(err)
	}
	ScanWebhookFailed(m.scanID, s.why, DiscordConfigured(m.category))
	TellDiscord(m.category, m.card)
}

// ownWebhookReason is what may be told about a failure: everybody who sees the
// scan reads it, so nothing of the address, nor of the answer, which can repeat it.
func ownWebhookReason(err error) error {
	var no discordRefusal
	var u *url.Error
	switch {
	case errors.As(err, &no):
		no.detail = ""
		return no
	case errors.Is(err, context.DeadlineExceeded) || errors.As(err, &u) && u.Timeout():
		return errors.New("it did not answer in time")
	case u != nil:
		return u.Err
	}
	return errors.New("the message could not be sent")
}

// discordWebhookRE is what Discord's own webhook addresses look like.
var discordWebhookRE = regexp.MustCompile(`(?i)^https://(?:[a-z0-9-]+\.)?discord(?:app)?\.com/api/(?:v[0-9]+/)?webhooks/[0-9]+/[a-z0-9_-]+(?:[/?][^\s]*)?$`)

// DiscordWebhookGone asks Discord whether it knows a webhook and returns why it
// does not. Another service's address, or no answer, is no reason.
func DiscordWebhookGone(ctx context.Context, hook string) error {
	if !isDiscordWebhook(hook) {
		return nil
	}
	if !discordWebhookRE.MatchString(hook) {
		return errors.New("it is not a webhook address of Discord")
	}
	_, err := discordCallBy(ctx, ownWebhookClient, http.MethodGet, hook, "", nil, "")
	var no discordRefusal
	if errors.As(err, &no) && no.gone() {
		return no
	}
	return nil
}

func isDiscordWebhook(hook string) bool {
	u, err := url.Parse(hook)
	if err != nil {
		return false
	}
	h := strings.ToLower(u.Hostname())
	return (h == "discord.com" || strings.HasSuffix(h, ".discord.com") || h == "discordapp.com") && strings.HasPrefix(u.Path, "/api/")
}

// MaskWebhook shows which webhook it is without the part that lets one post there.
func MaskWebhook(hook string) string {
	if hook == "" {
		return ""
	}
	if s := RedactWebhookURL(hook); s != hook && isDiscordWebhook(hook) {
		return s
	}
	u, err := url.Parse(hook)
	if err != nil || u.Host == "" {
		return "[redacted]"
	}
	return fmt.Sprintf("%s://%s/[redacted]", u.Scheme, u.Host)
}
