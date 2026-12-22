package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// DNSLogPollIntervalEnv configures the background OOB callback poll interval
// for active task DNSLog allocations (Go duration, e.g. "15s"). Set to "0" or
// "off" to disable background polling. Unset uses dnslogDefaultPollInterval.
const DNSLogPollIntervalEnv = "ARTEX_DNSLOG_POLL_INTERVAL"

const (
	dnslogDefaultPollInterval = 15 * time.Second
	dnslogMinPollInterval     = 2 * time.Second
	dnslogPollTimeout         = 10 * time.Second
	dnslogMaxOOBSnippet       = 512
)

func dnslogPollInterval() (time.Duration, bool) {
	raw := strings.TrimSpace(os.Getenv(DNSLogPollIntervalEnv))
	if raw == "" {
		return dnslogDefaultPollInterval, true
	}
	switch strings.ToLower(raw) {
	case "0", "off", "false", "disabled":
		return 0, false
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return dnslogDefaultPollInterval, true
	}
	if d < dnslogMinPollInterval {
		return dnslogMinPollInterval, true
	}
	return d, true
}

// startDNSLogWatcher polls active task DNSLog allocations in the background so
// delayed OOB callbacks (blind SSRF, blind XXE, second-order webhooks) that
// arrive after a worker exits are attributed, recorded as observed facts, and
// immediately wake the task's planner.
func (s *Server) startDNSLogWatcher() {
	interval, enabled := dnslogPollInterval()
	if !enabled || s == nil || s.ctx == nil {
		return
	}
	serviceCtx := s.ctx
	s.dnslogWG.Add(1)
	go func() {
		defer s.dnslogWG.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-serviceCtx.Done():
				return
			case <-ticker.C:
				s.pollDNSLogOnce(serviceCtx)
				s.pollCallbacks(serviceCtx)
			}
		}
	}()
}

func (s *Server) dnslogTaskActive(t *Task) bool {
	if t == nil {
		return false
	}
	if s.m != nil {
		if cur, ok := s.m.Task(t.ID); !ok || cur != t {
			return false
		}
	}
	state := t.lifecycleSnapshot()
	if state.Paused || state.Queued || state.Status == "paused" || isTerminalStatus(state.Status) {
		return false
	}
	if s.engine != nil && (s.engine.IsPaused(t.ID) || s.engine.IsDeleting(t.ID)) {
		return false
	}
	return true
}

func dnslogHandleMatchesTask(task *Task, handle dnslogSessionHandle) (int64, bool) {
	if task == nil || handle.Attr.TaskID <= 0 {
		return 0, false
	}
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil || taskID <= 0 || strconv.FormatInt(taskID, 10) != task.ID {
		return 0, false
	}
	if taskID != handle.Attr.TaskID || !dnslogTaskOwnerMatches(handle.Owner, taskID) {
		return 0, false
	}
	return taskID, true
}

// pollDNSLogOnce checks all live task-owned DNSLog allocations for active tasks.
// It makes zero network calls when no active task holds an allocation or when
// DNSLog is disabled.
func (s *Server) pollDNSLogOnce(ctx context.Context) int {
	if s == nil || s.m == nil || ctx.Err() != nil {
		return 0
	}
	sessions := s.dnslogService.ActiveTaskSessions()
	if len(sessions) == 0 {
		return 0
	}
	type pollTarget struct {
		sess dnslogSessionHandle
		task *Task
	}
	targets := make([]pollTarget, 0, len(sessions))
	for _, sess := range sessions {
		taskIDStr := strconv.FormatInt(sess.Attr.TaskID, 10)
		task, ok := s.m.Task(taskIDStr)
		if !ok || !s.dnslogTaskActive(task) {
			continue
		}
		if _, ok := dnslogHandleMatchesTask(task, sess); !ok {
			continue
		}
		targets = append(targets, pollTarget{sess: sess, task: task})
	}
	if len(targets) == 0 {
		return 0
	}
	readCfg := s.dnslogConfig
	if s.dnslogCfgFn != nil {
		readCfg = s.dnslogCfgFn
	}
	cfg, err := readCfg()
	if err != nil || !cfg.Enabled {
		return 0
	}
	woke := 0
	for _, target := range targets {
		if ctx.Err() != nil {
			break
		}
		if !s.dnslogTaskActive(target.task) {
			continue
		}
		pollCtx, cancel := context.WithTimeout(ctx, dnslogPollTimeout)
		handle, novel, err := s.dnslogService.PollBackground(pollCtx, target.sess.Owner, target.sess.ID, cfg)
		cancel()
		if err != nil || len(novel) == 0 {
			continue
		}
		if s.recordDNSLogOOBHits(ctx, target.task, handle, novel) {
			woke++
		}
	}
	return woke
}

type dnslogParsedEvent struct {
	Protocol      string `json:"protocol"`
	UniqueID      string `json:"unique_id,omitempty"`
	FullID        string `json:"full_id,omitempty"`
	QType         string `json:"q_type,omitempty"`
	RemoteAddress string `json:"remote_address,omitempty"`
	Timestamp     string `json:"timestamp,omitempty"`
	RawRequest    string `json:"raw_request,omitempty"`
}

func stripNUL(s string) string {
	return strings.ReplaceAll(s, "\x00", "")
}

func parseDNSLogEvent(raw json.RawMessage) dnslogParsedEvent {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return dnslogParsedEvent{}
	}
	readStr := func(key string, limit int) string {
		var v string
		if json.Unmarshal(fields[key], &v) != nil {
			return ""
		}
		v = strings.TrimSpace(stripNUL(v))
		return truncateDNSLogUTF8(v, limit)
	}
	return dnslogParsedEvent{
		Protocol:      strings.ToLower(readStr("protocol", 32)),
		UniqueID:      readStr("unique-id", 128),
		FullID:        strings.ToLower(readStr("full-id", 256)),
		QType:         strings.ToUpper(readStr("q-type", 32)),
		RemoteAddress: readStr("remote-address", 128),
		Timestamp:     readStr("timestamp", 64),
		RawRequest:    readStr("raw-request", dnslogMaxOOBSnippet),
	}
}

func dnslogInteractionDedupeKey(raw json.RawMessage) string {
	ev := parseDNSLogEvent(raw)
	proto := ev.Protocol
	if proto == "" {
		proto = "unknown"
	}
	return proto + "|" + ev.RemoteAddress + "|" + ev.FullID + "|" + ev.UniqueID + "|" + ev.QType
}

func formatDNSLogAttribution(handle dnslogSessionHandle) string {
	var parts []string
	parts = append(parts, "domain="+handle.Domain)
	if handle.Attr.IntentID > 0 {
		parts = append(parts, fmt.Sprintf("intent=#%d", handle.Attr.IntentID))
	}
	if handle.Attr.PayloadClass != "" {
		parts = append(parts, "class="+handle.Attr.PayloadClass)
	}
	if handle.Attr.Target != "" {
		parts = append(parts, "target="+handle.Attr.Target)
	}
	if handle.Attr.Param != "" {
		parts = append(parts, "param="+handle.Attr.Param)
	}
	if handle.Attr.Note != "" {
		parts = append(parts, "note="+handle.Attr.Note)
	}
	return strings.Join(parts, " ")
}

func (s *Server) recordDNSLogOOBHits(ctx context.Context, task *Task, handle dnslogSessionHandle, events []json.RawMessage) bool {
	if task == nil || len(events) == 0 {
		return false
	}
	taskID, ok := dnslogHandleMatchesTask(task, handle)
	if !ok {
		return false
	}
	if s.engine != nil {
		if !s.engine.beginTaskOperation(task.ID) {
			return false
		}
		defer s.engine.decInflight(task.ID)
	}
	opCtx := ctx
	if opCtx == nil {
		opCtx = context.Background()
	}
	if s.engine != nil {
		base := context.Background()
		if s.ctx != nil && s.ctx.Err() == nil {
			base = s.ctx
		}
		execCtx := s.engine.execContextFor(base, task.ID)
		var cancelOp context.CancelFunc
		opCtx, cancelOp = context.WithCancel(execCtx)
		defer cancelOp()
		if ctx != nil {
			stop := context.AfterFunc(ctx, cancelOp)
			defer stop()
		}
	}
	if opCtx.Err() != nil || !s.dnslogTaskActive(task) {
		return false
	}
	parsed := make([]dnslogParsedEvent, 0, len(events))
	protos := make([]string, 0, len(events))
	seenProto := map[string]bool{}
	var evidenceLines []string
	for i, raw := range events {
		ev := parseDNSLogEvent(raw)
		parsed = append(parsed, ev)
		p := ev.Protocol
		if p == "" {
			p = "oob"
		}
		if !seenProto[p] {
			seenProto[p] = true
			protos = append(protos, p)
		}
		if i < 4 {
			line := fmt.Sprintf("dnslog_oob protocol=%s remote=%s unique_id=%s", p, ev.RemoteAddress, ev.UniqueID)
			if ev.FullID != "" && ev.FullID != ev.UniqueID {
				line += " full_id=" + ev.FullID
			}
			if ev.QType != "" {
				line += " qtype=" + ev.QType
			}
			if ev.Timestamp != "" {
				line += " ts=" + ev.Timestamp
			}
			evidenceLines = append(evidenceLines, line)
		}
	}

	attrText := formatDNSLogAttribution(handle)
	summary := stripNUL(fmt.Sprintf("OOB DNSLog callback (%s, %d hit(s)) on %s", strings.Join(protos, "/"), len(events), handle.Domain))
	if handle.Attr.PayloadClass != "" || handle.Attr.Target != "" {
		summary += " [" + stripNUL(attrText) + "]"
	}
	evidence := stripNUL(strings.Join(evidenceLines, "\n"))
	detail := summary + "\n" + evidence
	if firstReq := parsed[0].RawRequest; firstReq != "" {
		detail += "\nraw_request_preview: " + stripNUL(preview(firstReq, 240))
	}
	if handle.UnreadDropped > 0 || handle.NotifiedCapped {
		detail += fmt.Sprintf("\n[dnslog buffer/dedupe cap reached: unread_dropped=%d notified_capped=%v]", handle.UnreadDropped, handle.NotifiedCapped)
	}

	act := db.Activity{
		Worker:   "dnslog",
		Kind:     "oob_callback",
		Tool:     "dnslog",
		Summary:  summary,
		Detail:   detail,
		Metadata: json.RawMessage(`{"source":"target_response","oob_callback":true}`),
	}
	if handle.Attr.IntentID > 0 {
		iid := handle.Attr.IntentID
		act.NodeID = &iid
	}

	if task.Store != nil {
		payload := map[string]any{
			"summary":       summary,
			"evidence":      evidence,
			"confidence":    "observed",
			"source":        "target_response",
			"allocation_id": handle.ID,
			"domain":        handle.Domain,
			"interactions":  parsed,
		}
		if handle.Attr.IntentID > 0 {
			payload["intent_id"] = handle.Attr.IntentID
		}
		if handle.Attr.Target != "" {
			payload["target"] = handle.Attr.Target
		}
		if handle.Attr.Param != "" {
			payload["param"] = handle.Attr.Param
		}
		if handle.Attr.PayloadClass != "" {
			payload["payload_class"] = handle.Attr.PayloadClass
		}
		if handle.Attr.Note != "" {
			payload["note"] = handle.Attr.Note
		}
		commitFn := func(actID, factID int64, txCommit func() error) (bool, error) {
			if s.engine != nil {
				s.engine.deleteMu.RLock()
				defer s.engine.deleteMu.RUnlock()
				s.engine.execMu.Lock()
				defer s.engine.execMu.Unlock()
			}
			if opCtx.Err() != nil || !s.dnslogTaskActive(task) {
				return false, nil
			}
			if err := txCommit(); err != nil {
				return false, err
			}
			if s.engine != nil {
				recorded := act
				recorded.ID = actID
				if recorded.CreatedAt.IsZero() {
					recorded.CreatedAt = time.Now()
				}
				if s.engine.bc != nil {
					s.engine.bc.Publish(task.ID, recorded)
				}
				s.engine.touch(task.ID)
			}
			triggerDetail := detail
			if factID > 0 {
				triggerDetail = fmt.Sprintf("fact #%d: %s", factID, detail)
			}
			task.NotifyOOB(handle.Attr.IntentID, triggerDetail)
			return true, nil
		}
		_, _, committed, err := task.Store.RecordDNSLogOOBTx(opCtx, taskID, act, payload, handle.Attr.IntentID, commitFn)
		if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
			log.Printf("[dnslog] task %s record OOB hit failed: %v", task.ID, err)
		}
		return committed
	}

	if s.engine != nil {
		s.engine.deleteMu.RLock()
		defer s.engine.deleteMu.RUnlock()
		s.engine.execMu.Lock()
		defer s.engine.execMu.Unlock()
	}
	if opCtx.Err() != nil || !s.dnslogTaskActive(task) {
		return false
	}
	task.NotifyOOB(handle.Attr.IntentID, detail)
	return true
}
