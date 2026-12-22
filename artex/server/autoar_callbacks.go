package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/scopeguard"
	actool "github.com/Autumn-27/norma/tool"
)

// Callback addresses of AutoAR's own. AutoAR is reached from the internet, so while
// no DNSLog server is configured it is the platform behind the dnslog tool. AutoAR
// keeps the addresses and what arrives (internal/api/hunt_callbacks.go).

const (
	callbacksPath       = "/internal/hunt/callbacks"
	ownHitHeader        = "X-Autoar-Own-Hit"
	callbackHostSetting = "autoar_callback_host" // the host of the addresses
	callbackIDLen       = 24                     // longer than an id of a DNSLog server
	callbackWait        = 15 * time.Second

	// callbackUsage is what differs from the domain a DNSLog server gives.
	callbackUsage = "This platform gives an address with a path instead of a domain of its own. Put the url into the payload (a path or a query may follow), or for blind XSS the script. It sees HTTP(S) requests, no DNS lookups."
)

var (
	callbackPath = regexp.MustCompile(`(?i)^/c/([a-z2-7]{24})`)

	callbackClient = &http.Client{Transport: &http.Transport{}, // no proxy: AutoAR is next door
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
)

type callback struct {
	ID        string        `json:"id"`
	Note      string        `json:"note"`
	URL       string        `json:"url"`
	Script    string        `json:"script"`
	ExpiresAt int64         `json:"expires_at"`
	Hits      []callbackHit `json:"hits"` // what proves most first
}

type callbackHit struct {
	At        int64    `json:"at"`
	Kind      string   `json:"kind"` // request, script (loaded) or page (it ran there)
	Own       bool     `json:"own"`  // sent by this engine
	Source    string   `json:"source"`
	Method    string   `json:"method"`
	Path      string   `json:"path"`
	Page      string   `json:"page"`
	UserAgent string   `json:"user_agent"`
	Headers   []string `json:"headers"`
	Body      string   `json:"body"`
}

// event is the hit as an interaction of a DNSLog server.
func (h callbackHit) event(id string) json.RawMessage {
	lines := []string{h.Method + " " + h.Path}
	switch h.Kind {
	case "script":
		lines[0] = "The script was loaded"
	case "page":
		lines[0] = "The script ran on " + h.Page
	}
	if h.Own {
		lines = append([]string{"Sent by this run itself, not by the target"}, lines...)
	}
	if h.UserAgent != "" {
		lines = append(lines, "User-Agent: "+h.UserAgent)
	}
	lines = append(lines, h.Headers...)
	if h.Body != "" {
		lines = append(lines, "", h.Body)
	}
	raw, _ := json.Marshal(map[string]string{"protocol": "http", "unique-id": id, "remote-address": h.Source,
		"timestamp": time.Unix(h.At, 0).UTC().Format(time.RFC3339), "raw-request": strings.Join(lines, "\n")})
	return raw
}

func (c callback) events(own bool) (out []json.RawMessage) {
	for _, h := range c.Hits {
		if own || !h.Own {
			out = append(out, h.event(c.ID))
		}
	}
	return out
}

func (a *autoarMode) mac(text string) string {
	m := hmac.New(sha256.New, a.secret)
	m.Write([]byte(text))
	return hex.EncodeToString(m.Sum(nil))
}

// callAutoAR asks AutoAR with the engine's token.
func (a *autoarMode) callAutoAR(ctx context.Context, wait time.Duration, method, path string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(a.origin.String(), "/")+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer ahe_"+a.mac("autoar-hunt/engine-token/v1"))
	resp, err := callbackClient.Do(r)
	if err != nil {
		log.Printf("[autoar] no answer: %v", err)
		return errors.New("AutoAR does not answer right now")
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	var failed struct {
		Error string `json:"error"`
	}
	if _ = json.Unmarshal(raw, &failed); failed.Error != "" {
		return errors.New(strings.TrimRight(failed.Error, "."))
	}
	if err == nil && resp.StatusCode/100 == 2 {
		err = json.Unmarshal(raw, out)
	}
	if err != nil || resp.StatusCode/100 != 2 {
		return fmt.Errorf("AutoAR answered HTTP %d", resp.StatusCode)
	}
	return nil
}

// callbackOwner names the hunt or chat an address belongs to. A retest uses those of
// its hunt, so a hit links to the hunt. The time it was created is part of the name: a
// new database starts the numbers again.
func (s *Server) callbackOwner(o scopeguard.Owner) (string, error) {
	if id := s.huntOf(o); id > 0 {
		if t, ok := s.m.Task(strconv.FormatInt(id, 10)); ok {
			return fmt.Sprintf("task:%d@%d", id, t.CreatedAt), nil
		}
	}
	if o.ConversationID > 0 {
		c, err := s.m.pg.GetConversation(o.ConversationID)
		if err != nil {
			return "", errors.New("the chat cannot be read right now")
		}
		if c != nil {
			return fmt.Sprintf("chat:conv-%d@%d", o.ConversationID, c.CreatedAt.Unix()), nil
		}
	}
	return "", errors.New("it requires task or conversation context")
}

// autoarCallbacks reports whether the dnslog tool works with AutoAR: while no
// DNSLog server is set, and later for the addresses that came from here.
func (s *Server) autoarCallbacks(cfg dnslogConfigValue, id string) bool {
	return s.autoar != nil && s.autoar.origin != nil && (!cfg.Enabled || len(id) == callbackIDLen)
}

// callbackTool is the dnslog tool on AutoAR's addresses.
func (s *Server) callbackTool(ctx context.Context, action, id string, attr dnslogAttribution) (actool.Result, error) {
	owner, err := s.callbackOwner(guardOwner(agent.RunInfoFrom(ctx)))
	if err != nil {
		return actool.Errorf("DNSLog is unavailable: " + err.Error()), nil
	}
	if id = strings.ToLower(strings.TrimSpace(id)); (action == "poll" || action == "close") && len(id) != callbackIDLen {
		return actool.Errorf("DNSLog allocation is unavailable or expired"), nil // as the original says it
	}
	var cb callback
	switch action {
	case "create":
		attr = normalizeDNSLogAttribution(attr)
		err = s.autoar.callAutoAR(ctx, callbackWait, http.MethodPost, callbacksPath, map[string]string{"owner": owner, "note": callbackNote(attr)}, &cb)
	case "poll":
		err = s.autoar.callAutoAR(ctx, callbackWait, http.MethodGet, callbacksPath+"/"+url.PathEscape(id)+"?owner="+url.QueryEscape(owner), nil, &cb)
	case "close": // the address stays open: a late hit still counts
		return jsonResult(map[string]bool{"closed": true})
	default:
		return actool.Errorf("DNSLog action must be create, poll or close"), nil
	}
	if err != nil {
		return actool.Errorf("DNSLog is unavailable: " + err.Error() + "; do not use a public service"), nil
	}
	s.learnCallbackHost(cb.URL)
	if action == "poll" {
		return jsonResult(dnslogPollSummary(cb.events(true)))
	}
	s.autoar.callbackAttrs.Store(cb.ID, attr)
	_, domain, _ := strings.Cut(cb.URL, "://")
	return jsonResult(struct {
		dnslogAllocation
		URL    string `json:"url"`
		Script string `json:"script"`
		Usage  string `json:"usage"`
	}{dnslogAllocation{ID: cb.ID, Domain: domain, Expires: time.Unix(cb.ExpiresAt, 0).UTC(), Target: attr.Target, Param: attr.Param,
		PayloadClass: attr.PayloadClass, Note: attr.Note}, cb.URL, `<script src="` + cb.Script + `"></script>`, callbackUsage})
}

// callbackNote is what the owner reads about an address when it is hit.
func callbackNote(a dnslogAttribution) string {
	var parts []string
	for _, p := range []string{a.PayloadClass, a.Target, a.Param, a.Note} {
		if p != "" {
			parts = append(parts, p)
		}
	}
	return strings.Join(parts, ", ")
}

// pollCallbacks is pollDNSLogOnce for AutoAR's addresses: what has arrived since the
// last look becomes a fact of its hunt and wakes the planner.
func (s *Server) pollCallbacks(ctx context.Context) {
	if s.autoar == nil || s.autoar.origin == nil || s.m == nil {
		return
	}
	for _, t := range s.m.List() {
		id, err := strconv.ParseInt(t.ID, 10, 64)
		if ctx.Err() != nil || err != nil || !s.dnslogTaskActive(t) {
			continue
		}
		owner, err := s.callbackOwner(scopeguard.Owner{TaskID: id})
		if err != nil {
			continue
		}
		var out struct {
			Callbacks []callback `json:"callbacks"`
		}
		if err := s.autoar.callAutoAR(ctx, callbackWait, http.MethodGet, callbacksPath+"?owner="+url.QueryEscape(owner), nil, &out); err != nil {
			continue // callAutoAR logged it; the hits stay unread
		}
		for _, cb := range out.Callbacks {
			attr := dnslogAttribution{TaskID: id, Note: cb.Note} // after a restart
			if a, ok := s.autoar.callbackAttrs.Load(cb.ID); ok {
				attr = a.(dnslogAttribution)
			}
			if events := cb.events(false); len(events) > 0 && attr.TaskID == id {
				s.recordDNSLogOOBHits(ctx, t, dnslogSessionHandle{ID: cb.ID, Owner: fmt.Sprintf("task:%d", id), Domain: cb.URL, Attr: attr}, events)
			}
		}
	}
}

// learnCallbackHost remembers where the addresses are, also for after a restart:
// markOwnHit has to know them.
func (s *Server) learnCallbackHost(raw string) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return
	}
	host := strings.ToLower(u.Hostname())
	if old := s.autoar.callbackHost.Swap(&host); old != nil && *old == host {
		return
	}
	if err := s.m.pg.SetSetting(callbackHostSetting, host); err != nil {
		log.Printf("[autoar] remember the host of the callbacks: %v", err)
	}
}

// markOwnHit marks what a browser of the engine loads from a callback address.
// AutoAR cannot tell by the source alone when a proxy or a CDN is in between.
func (a *autoarMode) markOwnHit(r *http.Request) {
	if a == nil {
		return
	}
	host, m := a.callbackHost.Load(), callbackPath.FindStringSubmatch(r.URL.Path)
	if host != nil && m != nil && strings.EqualFold((&url.URL{Host: r.Host}).Hostname(), *host) {
		r.Header.Set(ownHitHeader, a.mac("autoar-hunt/own-hit/v1 "+strings.ToLower(m[1])))
	}
}
