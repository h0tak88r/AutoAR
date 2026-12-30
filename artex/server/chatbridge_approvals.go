package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/chatbridge"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// Remote approvals of the chat bridges (issue #5, part 3). A pending
// interception request of a task is pushed to every chat that selected the
// task, with Allow and Block buttons. A press goes through the same
// Interceptor.Decide as the web UI's buttons, with the chat user recorded as
// the approver.
//
// The buttons carry a one-time nonce: 16 random bytes, of which only the
// SHA-256 is stored (chat_bridge_approvals). A press counts once, from the
// chat and message the buttons were sent to, before they expire, and only
// for a sender the Router let through (an allowed chat, and in a group an
// allowed user). The nonce is spent in the same statement that checks it, so
// two presses, or a press and the request being decided in ARTEX, cannot
// both act. Buttons whose request was decided elsewhere, or that expired, are
// removed from the message by the same loop that pushes.

const (
	// chatBridgeApprovalTTL is how long the buttons of a push work.
	chatBridgeApprovalTTL = 30 * time.Minute
	// chatBridgeApprovalTick is how often pending requests are looked for.
	chatBridgeApprovalTick = 3 * time.Second
	// chatBridgeApprovalBatch caps the pushes and closes of one tick.
	chatBridgeApprovalBatch = 20
	// chatBridgeApprovalExcerpt caps the request excerpt (share_text only).
	chatBridgeApprovalExcerpt = 300
	// callback data: "ap:<nonce>:<a|d>"
	approvalDataPrefix = "ap"
)

// runChatBridgeApprovals pushes and closes approval messages until ctx ends.
func (s *Server) runChatBridgeApprovals(ctx context.Context) {
	t := time.NewTicker(chatBridgeApprovalTick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		for _, kind := range chatbridge.Kinds() {
			s.chatBridgeApprovalTick(ctx, kind)
		}
	}
}

// chatBridgeApprovalTick runs one round for a bridge: close what stopped
// being actionable, then push what is new.
func (s *Server) chatBridgeApprovalTick(ctx context.Context, kind string) {
	tr, cfg, b, err := s.chatBridges.openBridge(ctx, kind)
	if err != nil {
		return // off, not configured, or unreadable: the poller reports it
	}
	s.closeChatBridgeApprovals(ctx, kind, tr, cfg)
	s.pushChatBridgeApprovals(ctx, kind, tr, cfg, b)
}

func (s *Server) pushChatBridgeApprovals(ctx context.Context, kind string, tr chatbridge.Transport, cfg map[string]any, b *db.ChatBridge) {
	tag := chatBridgeLogTag(kind)
	// Push only where someone can press: an allowed chat, and for a group
	// (or a chat of unknown type) only when at least one user is allowed.
	pushes, err := s.m.PG().ChatBridgeApprovalsToPush(ctx, kind, b.AllowedChats, len(b.AllowedUsers) > 0, chatBridgeApprovalBatch)
	if err != nil {
		log.Printf("%s list approval requests to push: %v", tag, err)
		return
	}
	for _, p := range pushes {
		nonce, err := newApprovalNonce()
		if err != nil {
			log.Printf("%s approval nonce: %v", tag, err)
			return
		}
		text, allowOK := s.approvalMessageForTransport(tr, p, b.ShareText)
		nonceHash := approvalNonceHash(nonce)
		rows := [][]chatbridge.Button{{
			{Text: "Allow", Data: approvalData(nonce, true)},
			{Text: "Block", Data: approvalData(nonce, false)},
		}}
		if !allowOK {
			// Domain-separate block-only nonces so a forged ":a" callback can
			// never approve a push that withheld the Allow button.
			nonceHash = approvalBlockOnlyNonceHash(nonce)
			rows = [][]chatbridge.Button{{
				{Text: "Block", Data: approvalData(nonce, false)},
			}}
		}
		id, created, err := s.m.PG().CreateChatBridgeApproval(ctx, kind, p.ChatID, p.PendingID, nonceHash, text, time.Now().Add(chatBridgeApprovalTTL))
		if err != nil {
			log.Printf("%s record approval push of request %d: %v", tag, p.PendingID, err)
			continue
		}
		if !created {
			continue // pushed by someone else in the meantime
		}
		sendCtx, cancel := context.WithTimeout(ctx, chatBridgeSendWait)
		msgID, err := tr.SendButtons(sendCtx, cfg, p.ChatID, text, rows)
		cancel()
		if err != nil {
			log.Printf("%s approval request %d to chat %s not sent: %v", tag, p.PendingID, p.ChatID, err)
			_, _ = s.m.PG().CloseChatBridgeApproval(ctx, id, "send-failed")
			continue
		}
		if err := s.m.PG().SetChatBridgeApprovalMessage(ctx, id, msgID); err != nil {
			log.Printf("%s store message of approval request %d: %v", tag, p.PendingID, err)
			continue
		}
		log.Printf("%s approval request %d of task %s sent to chat %s", tag, p.PendingID, p.TaskID, p.ChatID)
	}
}

func (s *Server) closeChatBridgeApprovals(ctx context.Context, kind string, tr chatbridge.Transport, cfg map[string]any) {
	tag := chatBridgeLogTag(kind)
	rows, err := s.m.PG().ChatBridgeApprovalsToClose(ctx, kind, chatBridgeApprovalBatch)
	if err != nil {
		log.Printf("%s list approval messages to close: %v", tag, err)
		return
	}
	for _, a := range rows {
		reason, outcome := "expired", "The buttons expired. Decide in ARTEX."
		switch {
		case a.MessageID == "":
			reason, outcome = "send-failed", ""
		case a.PendingStatus != "pending":
			reason, outcome = "decided", "Decided in ARTEX: "+approvalStatusWord(a.PendingStatus)+"."
		}
		closed, err := s.m.PG().CloseChatBridgeApproval(ctx, a.ID, reason)
		if err != nil || !closed || outcome == "" {
			continue // a press was first, or there is no message to edit
		}
		sendCtx, cancel := context.WithTimeout(ctx, chatBridgeSendWait)
		if err := tr.EditText(sendCtx, cfg, a.ChatID, a.MessageID, a.MessageText+"\n\n"+outcome); err != nil {
			log.Printf("%s close approval message %s in chat %s: %v", tag, a.MessageID, a.ChatID, err)
		}
		cancel()
	}
}

// bridgeApprovalPress handles a press on Allow or Block.
func (s *Server) bridgeApprovalPress(ctx context.Context, req chatbridge.Request) chatbridge.CallbackReply {
	tag := chatBridgeLogTag(req.Kind)
	nonce, allow, ok := parseApprovalData(req.Args)
	if !ok || s.m.interceptor == nil {
		return chatbridge.CallbackReply{Toast: "This button is not recognized."}
	}
	// The poller authorized this batch with the allowlist it read at the time.
	// Re-read the bridge before spending the button: a member removed, a chat
	// unlisted, or the bridge disabled since that snapshot must not count. The
	// consume statement below also requires this exact config_version, so a
	// save between this read and the press is refused instead of raced.
	b, err := s.m.PG().ChatBridgeByKind(ctx, req.Kind)
	if err != nil || !b.Enabled || !stillAllowed(b, req) {
		log.Printf("%s refused approval press in chat %s from user %s: bridge access changed", tag, req.ChatID, req.UserID)
		return chatbridge.CallbackReply{Toast: "This button no longer works. Decide in ARTEX."}
	}
	by := bridgeApprover(req)
	var a *db.ChatBridgeApproval
	if allow {
		a, err = s.m.PG().UseChatBridgeApproval(ctx, req.Kind, req.ChatID, req.MessageID, approvalNonceHash(nonce), by, b.ConfigVersion)
	} else {
		hashes := []string{approvalBlockOnlyNonceHash(nonce), approvalNonceHash(nonce)}
		a, err = s.m.PG().UseChatBridgeApprovalHashes(ctx, req.Kind, req.ChatID, req.MessageID, hashes, by, b.ConfigVersion)
	}
	if err != nil {
		log.Printf("%s check approval button in chat %s: %v", tag, req.ChatID, err)
		return chatbridge.CallbackReply{Toast: "Could not check the button. Try again."}
	}
	if a == nil {
		// Unknown, used, expired, or pressed in another chat or message.
		return chatbridge.CallbackReply{Toast: "This button no longer works. Decide in ARTEX."}
	}
	verb := map[bool]string{true: "Allowed", false: "Blocked"}[allow]
	var outcome string
	err = s.m.interceptor.Decide(a.PendingID, allow, by, "chat "+req.Kind+":"+req.ChatID)
	switch {
	case err == nil:
		outcome = verb + " by " + bridgeUserLabel(req) + "."
		log.Printf("%s user %s in chat %s %s approval request %d", tag, req.UserID, req.ChatID, strings.ToLower(verb), a.PendingID)
	case errors.Is(err, intercept.ErrAlreadyDecided):
		outcome = "Already decided in ARTEX."
	case errors.Is(err, db.ErrTargetPinEmpty):
		outcome = "Could not allow: the request lists no resolved address. Decide in ARTEX."
	default:
		log.Printf("%s decide approval request %d from chat %s: %v", tag, a.PendingID, req.ChatID, err)
		outcome = "Could not record the decision. Decide in ARTEX."
	}
	return chatbridge.CallbackReply{Toast: outcome, Edit: a.MessageText + "\n\n" + outcome}
}

// approvalMessage builds the text of a push and reports whether offering an
// Allow button is safe. Free-form request arguments and reasons are only sent
// with share_text enabled, after decoding and filtering. Target pinning
// addresses and address-change warnings are fixed-format metadata (not
// evidence) and are always shown for target requests. Whenever the operator
// cannot see the full decision basis (excerpts off for a command or merged
// request, missing target pin details, any redaction/omission/truncation in
// the excerpt, or the assembled message exceeding the transport text limit),
// Allow is withheld and only Block is offered.
func (s *Server) approvalMessage(p db.ChatBridgePush, share bool) (string, bool) {
	return s.approvalMessageForLimit(p, share, chatbridge.DefaultTextLimit)
}

func (s *Server) approvalMessageForTransport(tr chatbridge.Transport, p db.ChatBridgePush, share bool) (string, bool) {
	return s.approvalMessageForLimit(p, share, chatbridge.TextLimit(tr))
}

func (s *Server) approvalMessageForLimit(p db.ChatBridgePush, share bool, limit int) (string, bool) {
	var secrets []db.TaskSecret
	if share && s != nil && s.m != nil && s.m.PG() != nil {
		secrets = s.bridgeTaskSecrets(p.TaskID)
	}
	return s.approvalMessageWithSecretsLimit(p, share, secrets, limit)
}

func (s *Server) approvalMessageWithSecrets(p db.ChatBridgePush, share bool, secrets []db.TaskSecret) (string, bool) {
	return s.approvalMessageWithSecretsLimit(p, share, secrets, chatbridge.DefaultTextLimit)
}

func (s *Server) approvalMessageWithSecretsLimit(p db.ChatBridgePush, share bool, secrets []db.TaskSecret, limit int) (string, bool) {
	return formatApprovalMessage(p, share, secrets, s.bridgeApprovalsLink(), limit)
}

func formatApprovalMessage(p db.ChatBridgePush, share bool, secrets []db.TaskSecret, link string, limit int) (string, bool) {
	if limit <= 0 {
		limit = chatbridge.DefaultTextLimit
	}
	var body strings.Builder
	fmt.Fprintf(&body, "Approval needed · task #%s\nTool: %s", p.TaskID, oneLine(p.ToolName))
	if p.AgentName != "" {
		fmt.Fprintf(&body, " · %s", oneLine(p.AgentName))
	}
	hasPinDetails := false
	if p.TargetKey != "" {
		fmt.Fprintf(&body, "\nTarget: %s", oneLine(p.TargetKey))
		hasPinDetails = appendApprovalTargets(&body, p.Audit)
	}
	risk := intercept.ScoreRisk(p.ToolName, p.ToolInput)
	fmt.Fprintf(&body, "\nRisk: %s (%d)", risk.Level, risk.Score)

	allowOK := true
	blockOnlyNote := ""
	if p.TargetKey != "" {
		if !hasPinDetails {
			allowOK = false
			blockOnlyNote = "Target pinning addresses are unavailable here. Review and decide in ARTEX."
		} else if !share && p.Audit != nil && p.Audit.MergedAsk {
			allowOK = false
			blockOnlyNote = "This request also requires reviewing the tool command (hidden while excerpts are off). Review and decide in ARTEX."
		}
	} else if !share {
		allowOK = false
		blockOnlyNote = "Request details are hidden while excerpts are off. Review and decide in ARTEX."
	}

	if share {
		input, inputChanged := approvalInputExcerpt(p.ToolInput, secrets)
		if input != "" {
			fmt.Fprintf(&body, "\nRequest: %s", input)
		}
		reason, reasonChanged := approvalReasonExcerptCheck(p, secrets)
		if reason != "" {
			fmt.Fprintf(&body, "\nReason: %s", reason)
		}
		if inputChanged || reasonChanged {
			allowOK = false
			redactNote := "Part of the request was redacted, omitted, or truncated. Review and decide in ARTEX."
			if blockOnlyNote == "" {
				blockOnlyNote = redactNote
			} else {
				blockOnlyNote = blockOnlyNote + "\n" + redactNote
			}
		}
	}

	buildFooter := func(allow bool, note string) string {
		var f strings.Builder
		if note != "" {
			fmt.Fprintf(&f, "\n%s", note)
		}
		if link != "" {
			fmt.Fprintf(&f, "\nDetails: %s", link)
		}
		if allow {
			fmt.Fprintf(&f, "\nThe buttons work once and expire in %d minutes.", int(chatBridgeApprovalTTL/time.Minute))
		} else {
			fmt.Fprintf(&f, "\nOnly Block is available here; the button works once and expires in %d minutes.", int(chatBridgeApprovalTTL/time.Minute))
		}
		return f.String()
	}

	bodyText := body.String()
	full := bodyText + buildFooter(allowOK, blockOnlyNote)
	if chatbridge.UTF16Len(full) <= limit {
		return full, allowOK
	}

	// The complete message exceeds the transport text budget: withhold Allow
	// and truncate the decision body so pinning warnings, the review notice,
	// the details link, and the Block-only footer stay visible.
	allowOK = false
	var warnings []string
	if p.TargetKey != "" {
		if approvalAuditHasExemptVoid(p.Audit) {
			warnings = append(warnings, "Warning: stored exemption ignored because host resolved to a non-public address.")
		}
		if approvalAuditHasRebind(p.Audit) {
			warnings = append(warnings, "Warning: pinned host now resolves to different address(es).")
		}
	}
	truncNote := "Message exceeded the chat length limit and was truncated. Review and decide in ARTEX."
	notes := make([]string, 0, len(warnings)+2)
	notes = append(notes, warnings...)
	if blockOnlyNote != "" {
		notes = append(notes, blockOnlyNote)
	}
	notes = append(notes, truncNote)

	footer := buildFooter(false, strings.Join(notes, "\n"))
	footerUnits := chatbridge.UTF16Len(footer)
	if footerUnits >= limit && blockOnlyNote != "" {
		essential := append(append([]string(nil), warnings...), truncNote)
		footer = buildFooter(false, strings.Join(essential, "\n"))
		footerUnits = chatbridge.UTF16Len(footer)
	}
	if footerUnits >= limit {
		footer = buildFooter(false, truncNote)
		footerUnits = chatbridge.UTF16Len(footer)
	}
	if footerUnits >= limit {
		return chatbridge.TruncateUTF16(strings.TrimPrefix(footer, "\n"), limit), false
	}
	bodyBudget := limit - footerUnits
	return chatbridge.TruncateUTF16(bodyText, bodyBudget) + footer, false
}

func approvalAuditHasRebind(audit *db.InterceptAudit) bool {
	if audit == nil {
		return false
	}
	for _, t := range audit.Targets {
		if t.Reason == "new_ip" || len(t.PinnedIPs) > 0 {
			return true
		}
	}
	return false
}

func approvalAuditHasExemptVoid(audit *db.InterceptAudit) bool {
	if audit == nil {
		return false
	}
	for _, t := range audit.Targets {
		if t.ExemptVoid {
			return true
		}
	}
	return false
}

// appendApprovalTargets writes fixed-format target pinning metadata (addresses
// to be pinned, proxy name-only mode, redirect origin, and pin-change warnings)
// regardless of share_text. It reports whether every target entry has enough
// pinning detail for an informed remote decision.
func appendApprovalTargets(b *strings.Builder, audit *db.InterceptAudit) bool {
	if audit == nil || len(audit.Targets) == 0 {
		return false
	}
	allActionable := true
	multi := len(audit.Targets) > 1
	for _, t := range audit.Targets {
		if multi {
			label := oneLine(t.Host)
			if t.Port > 0 {
				label = net.JoinHostPort(label, strconv.Itoa(t.Port))
			}
			fmt.Fprintf(b, "\nTarget entry: %s", label)
		}
		if len(t.ResolvedIPs) > 0 {
			fmt.Fprintf(b, "\nAddresses to pin: %s", oneLine(strings.Join(t.ResolvedIPs, ", ")))
		} else {
			b.WriteString("\nAddresses to pin: none resolved (will resolve on approval)")
			if !t.NameOnlyEffective {
				allActionable = false
			}
		}
		if t.NameOnlyEffective {
			b.WriteString("\nPin mode: name-only (traffic goes through a proxy)")
		}
		if t.RedirectFrom != "" {
			fmt.Fprintf(b, "\nRedirect from: %s", oneLine(t.RedirectFrom))
		}
		if t.ExemptVoid {
			b.WriteString("\nWarning: stored exemption ignored because host resolved to a non-public address.")
		}
		if t.Reason == "new_ip" || len(t.PinnedIPs) > 0 {
			prev := oneLine(strings.Join(t.PinnedIPs, ", "))
			if prev == "" {
				prev = "previous pin"
			}
			next := oneLine(strings.Join(t.ResolvedIPs, ", "))
			if next == "" {
				next = "unresolved"
			}
			fmt.Fprintf(b, "\nWarning: pinned host now resolves to different address(es): %s -> %s", prev, next)
		} else if t.Reason == "revoked" {
			b.WriteString("\nNote: previous pin for this target was revoked.")
		}
	}
	return allActionable
}

// approvalInputExcerpt decodes JSON tool input, filters each decoded string
// value through chatbridge.SafeTextCheck (avoiding JSON backslash-quote
// escaping blind spots), masks fields whose keys name credentials, and renders
// a single-line summary capped at chatBridgeApprovalExcerpt runes. changed is
// true whenever any value was redacted, omitted, truncated, or unparseable.
func approvalInputExcerpt(raw json.RawMessage, secrets []db.TaskSecret) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("{}")) || bytes.Equal(trimmed, []byte("null")) {
		return "", false
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var val any
	if err := dec.Decode(&val); err != nil {
		out, _ := chatbridge.SafeTextCheck(oneLine(string(trimmed)), secrets, chatBridgeApprovalExcerpt)
		return out, true
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		out, _ := chatbridge.SafeTextCheck(oneLine(string(trimmed)), secrets, chatBridgeApprovalExcerpt)
		return out, true
	}
	rendered, changed := formatApprovalValue(val, secrets, false, true)
	longSecrets := make([]db.TaskSecret, 0, len(secrets))
	for _, s := range secrets {
		if s.Value = strings.TrimSpace(s.Value); utf8.RuneCountInString(s.Value) >= 4 {
			longSecrets = append(longSecrets, s)
		}
	}
	if masked := chatbridge.MaskSecrets(rendered, longSecrets); masked != rendered {
		changed = true
		rendered = masked
	}
	if trimmedRendered := strings.TrimSpace(rendered); trimmedRendered != rendered {
		changed = true
		rendered = trimmedRendered
	}
	if utf8.RuneCountInString(rendered) > chatBridgeApprovalExcerpt {
		changed = true
		r := []rune(rendered)
		rendered = strings.TrimSpace(string(r[:chatBridgeApprovalExcerpt-1])) + "…"
	}
	return rendered, changed
}

func formatApprovalValue(val any, secrets []db.TaskSecret, forceMask, topLevel bool) (string, bool) {
	switch v := val.(type) {
	case nil:
		return "null", false
	case bool:
		if forceMask {
			return chatbridge.Redacted, true
		}
		return strconv.FormatBool(v), false
	case json.Number:
		if forceMask && v.String() != "" {
			return chatbridge.Redacted, true
		}
		return v.String(), false
	case string:
		if forceMask {
			if v == "" {
				return `""`, false
			}
			return chatbridge.Redacted, true
		}
		if v == "" {
			return `""`, false
		}
		out, changed := chatbridge.SafeTextCheck(v, secrets, 0)
		// Keep single-line structure without collapsing line breaks into
		// spaces (which could visually hide commands behind a '#' comment).
		out = approvalInlineString(out)
		return out, changed
	case []any:
		if len(v) == 0 {
			return "[]", false
		}
		parts := make([]string, 0, len(v))
		changed := false
		for _, item := range v {
			s, ch := formatApprovalValue(item, secrets, forceMask, false)
			if ch {
				changed = true
			}
			parts = append(parts, s)
		}
		return "[" + strings.Join(parts, ", ") + "]", changed
	case map[string]any:
		if len(v) == 0 {
			return "{}", false
		}
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		changed := false
		for _, k := range keys {
			sk, kCh := chatbridge.SafeTextCheck(k, secrets, 0)
			sk = approvalInlineString(sk)
			secretField := forceMask || chatbridge.IsSecretFieldName(k)
			sv, vCh := formatApprovalValue(v[k], secrets, secretField, false)
			if kCh || vCh {
				changed = true
			}
			parts = append(parts, sk+": "+sv)
		}
		if topLevel {
			return strings.Join(parts, "; "), changed
		}
		return "{" + strings.Join(parts, ", ") + "}", changed
	default:
		out, changed := chatbridge.SafeTextCheck(fmt.Sprint(v), secrets, 0)
		return approvalInlineString(out), changed
	}
}

func approvalInlineString(s string) string {
	r := strings.NewReplacer("\r\n", `\n`, "\n", `\n`, "\r", `\r`, "\t", `\t`)
	return r.Replace(s)
}

func approvalReasonExcerpt(p db.ChatBridgePush, secrets []db.TaskSecret) string {
	out, _ := approvalReasonExcerptCheck(p, secrets)
	return out
}

func approvalReasonExcerptCheck(p db.ChatBridgePush, secrets []db.TaskSecret) (string, bool) {
	if p.TargetKey == "" {
		return chatbridge.SafeTextCheck(oneLine(p.Reason), secrets, chatBridgeApprovalExcerpt)
	}
	lines := strings.Split(p.Reason, "\n")
	if len(lines) >= 6 &&
		strings.HasPrefix(lines[0], "Title: ") &&
		strings.HasPrefix(lines[1], "Action: ") &&
		strings.HasPrefix(lines[2], "Destination: ") &&
		strings.HasPrefix(lines[3], "Flagged value: ") &&
		strings.HasPrefix(lines[4], "Location: ") &&
		strings.HasPrefix(lines[5], "Reason: ") {
		lines = lines[5:]
	} else if len(lines) > 0 && strings.HasPrefix(lines[0], "Title: ") {
		for _, line := range lines {
			if strings.HasPrefix(line, "Reason: ") {
				return chatbridge.SafeTextCheck(oneLine(line), secrets, chatBridgeApprovalExcerpt)
			}
		}
		return "", strings.TrimSpace(p.Reason) != ""
	}
	return chatbridge.SafeTextCheck(oneLine(strings.Join(lines, "\n")), secrets, chatBridgeApprovalExcerpt)
}

func (s *Server) bridgeApprovalsLink() string {
	if s == nil || s.m == nil || s.m.PG() == nil {
		return ""
	}
	base := trimTrailingSlash(notifyPublicBaseURL(s.m.PG()))
	if base == "" {
		return ""
	}
	return base + "/system/intercept/approvals"
}

// bridgeApprover is the approver recorded with the decision, next to the
// web UI's account name: the chat app and the user's stable id.
func bridgeApprover(req chatbridge.Request) string {
	return req.Kind + ":" + req.UserID
}

func bridgeUserLabel(req chatbridge.Request) string {
	if req.UserName != "" {
		return "@" + req.UserName
	}
	return "user " + req.UserID
}

func approvalStatusWord(status string) string {
	switch status {
	case "allowed":
		return "allowed"
	case "denied":
		return "blocked"
	case "timeout":
		return "timed out"
	default:
		return strings.ReplaceAll(status, "_", " ")
	}
}

func newApprovalNonce() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

func approvalNonceHash(nonce string) string {
	sum := sha256.Sum256([]byte(nonce))
	return hex.EncodeToString(sum[:])
}

func approvalBlockOnlyNonceHash(nonce string) string {
	sum := sha256.Sum256([]byte("d:" + nonce))
	return hex.EncodeToString(sum[:])
}

func approvalData(nonce string, allow bool) string {
	return approvalDataPrefix + ":" + nonce + ":" + map[bool]string{true: "a", false: "d"}[allow]
}

func parseApprovalData(data string) (nonce string, allow, ok bool) {
	parts := strings.Split(data, ":")
	if len(parts) != 3 || parts[0] != approvalDataPrefix || len(parts[1]) != 22 {
		return "", false, false
	}
	switch parts[2] {
	case "a":
		return parts[1], true, true
	case "d":
		return parts[1], false, true
	}
	return "", false, false
}
