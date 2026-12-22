package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

// What the engine's workers tested goes into AutoAR's Coverage, the secrets
// targets leaked into Found Secrets, and a hunt that waits for a person says so.

const (
	huntCoverageCursorKey = "hunt_engine.coverage_after"
	huntSecretsCursorKey  = "hunt_engine.secrets_after"
	huntWaitingKey        = "hunt_engine.waiting"
	huntUpdatePagesMax    = 20
	huntCoverageSource    = "autoar-hunt"
)

type huntCoverageUpdate struct {
	ID       int64    `json:"id"`
	TaskID   int64    `json:"task_id"`
	Surface  string   `json:"surface"`
	RiskArea string   `json:"risk_area"`
	Actor    string   `json:"actor"`
	Outcome  string   `json:"outcome"`
	Evidence string   `json:"evidence"`
	Reason   string   `json:"reason"`
	Methods  string   `json:"methods"` // sent to the route by the whole hunt
	Missing  string   `json:"missing"` // known for it and never sent
	Accounts int      `json:"accounts"`
	Hosts    []string `json:"hosts"`
}

type huntLeakedSecret struct {
	ID       int64  `json:"id"`
	TaskID   int64  `json:"task_id"`
	Kind     string `json:"kind"`
	Name     string `json:"name"`
	Location string `json:"location"`
	Login    string `json:"login"`
	Secret   string `json:"secret"`
	Note     string `json:"note"`
	Reach    string `json:"reach"`
	Opened   string `json:"opened"`
}

type huntQuestion struct {
	ID       string `json:"id"`
	TaskID   int64  `json:"task_id"`
	Task     string `json:"task"`
	IntentID int64  `json:"intent_id"`
	Question string `json:"question"`
}

// syncHuntUpdates copies the coverage and the leaked secrets recorded since the
// last round and tells about new questions and approvals.
func syncHuntUpdates(ctx context.Context, cl *huntengine.Client) error {
	hide, err := huntAccountMask()
	if err != nil {
		return err
	}
	saved, err := db.GetSetting(huntCoverageCursorKey)
	if err != nil {
		return err
	}
	after, _ := strconv.ParseInt(saved, 10, 64)
	if saved, err = db.GetSetting(huntSecretsCursorKey); err != nil {
		return err
	}
	secretsAfter, _ := strconv.ParseInt(saved, 10, 64)
	programs := map[int64]*huntProgram{}
	var questions []huntQuestion
	var opened []*db.FoundSecret
	// Also when the round fails later on: the next one finds these keys known.
	defer func() { notifyHuntKeys(opened, hide) }()
	// A row that could not be stored comes again with the next round. Who waits
	// for an answer is told all the same.
	var failed error
pages:
	for range huntUpdatePagesMax {
		var out struct {
			Coverage  []huntCoverageUpdate `json:"coverage"`
			Next      int64                `json:"coverage_next"`
			Secrets   []huntLeakedSecret   `json:"secrets"`
			SecretsTo int64                `json:"secrets_next"`
			More      bool                 `json:"more"`
			Questions []huntQuestion       `json:"questions"`
		}
		if err := cl.JSON(ctx, http.MethodGet, fmt.Sprintf("/api/autoar/updates?coverage_after=%d&secrets_after=%d", after, secretsAfter), nil, &out); err != nil {
			return err
		}
		questions = out.Questions
		for _, u := range out.Coverage {
			cell, ok := huntCoverageCell(u, huntTaskProgram(programs, u.TaskID), hide)
			if !ok {
				log.Printf("[hunt-engine] coverage %d of task %d names no host or class, left out", u.ID, u.TaskID)
				continue
			}
			if err := recordHuntCell(cell); err != nil {
				failed = fmt.Errorf("coverage %d: %w", u.ID, err)
				break pages
			}
		}
		if out.Next != after {
			after = out.Next
			if err := db.SetSetting(huntCoverageCursorKey, strconv.FormatInt(after, 10)); err != nil {
				return err
			}
		}
		for _, l := range out.Secrets {
			key, err := storeHuntSecret(l, huntTaskProgram(programs, l.TaskID))
			if key != nil {
				opened = append(opened, key)
			}
			if err != nil {
				failed = fmt.Errorf("leaked secret %d: %w", l.ID, err)
				break pages
			}
		}
		if out.SecretsTo != secretsAfter {
			secretsAfter = out.SecretsTo
			if err := db.SetSetting(huntSecretsCursorKey, strconv.FormatInt(secretsAfter, 10)); err != nil {
				return err
			}
		}
		if !out.More {
			break
		}
	}
	return errors.Join(failed, notifyHuntWaiting(ctx, cl, questions, hide))
}

// What the sync writes where the access of a leaked value belongs.
const (
	huntReachUnknown = "Not known: the hunt did not try what it opens."
	huntReachRefused = "Tried by the hunt, it was refused."
	huntReachPublic  = "A public client key: it opens only what the page itself shows."
)

// huntReachOwn reports whether nobody but the sync said what a key opens.
func huntReachOwn(access string) bool {
	return access == "" || access == huntReachUnknown || access == huntReachRefused || access == huntReachPublic
}

// storeHuntSecret puts a leaked value into Found Secrets, which only the admin
// reads. One that Found Secrets never takes is left out; any other failure is
// returned, so that the next round brings it again. The log never holds the value.
// opens is the key when this was the first to show that it opens something.
func storeHuntSecret(l huntLeakedSecret, p *huntProgram) (opens *db.FoundSecret, err error) {
	if strings.TrimSpace(l.Secret) == "" || strings.TrimSpace(l.Name) == "" || len(strings.TrimSpace(l.Secret)) > 16000 ||
		strings.ContainsRune(l.Secret, 0) { // Postgres takes no NUL byte in a text
		log.Printf("[hunt-engine] leaked secret %d of task %d has no name or no usable value, left out", l.ID, l.TaskID)
		return nil, nil
	}
	host, _ := huntSurface(l.Location, nil, p)
	in := db.FoundSecret{Kind: l.Kind, Name: l.Name, Host: host, Location: l.Location, Login: l.Login, Secret: l.Secret, Note: l.Note,
		Source: huntCoverageSource, Agent: "AutoAR Hunt", Session: huntCoverageSession(l.TaskID)}
	if host != "" {
		in.Platform, in.Program = huntCellProgram(host, p)
	} else if p != nil {
		in.Platform, in.Program = p.id.Platform, p.id.Handle
	}
	switch l.Reach {
	case "opens":
		in.Status, in.Access = db.SecretValid, l.Opened
	case "refused":
		in.Status, in.Access = db.SecretInvalid, huntReachRefused
	case "public":
		in.Status, in.Access = db.SecretInvalid, huntReachPublic
	default:
		in.Access = huntReachUnknown
	}
	// Workers name the same value differently. One row per value and host.
	same, err := db.FoundSecretOnHost(in.Host, in.Secret)
	if err != nil {
		return nil, err
	}
	known, err := db.FoundSecretOpens(in.Secret)
	if err != nil {
		return nil, err
	}
	var edit db.FoundSecretEdit
	if same != nil {
		in.Kind, in.Login, in.Name = same.Kind, same.Login, same.Name
		// What was shown, or a person's words, stay.
		if in.Access != huntReachUnknown && same.Access == huntReachUnknown || l.Reach == "opens" && huntReachOwn(same.Access) {
			edit.Access = &in.Access
			if l.Reach == "opens" && (same.Status == db.SecretInvalid || same.Status == db.SecretRevoked) {
				edit.Status = &in.Status // it opens something after all
			}
		}
	}
	id, created, err := db.AddFoundSecret(in)
	if err != nil {
		return nil, err
	}
	if created {
		auditActor("autoar-hunt", "found_secret.add", strconv.FormatInt(id, 10), "hunt "+strconv.FormatInt(l.TaskID, 10))
	}
	now := same == nil || same.Status == db.SecretUnverified
	if edit.Access != nil {
		if err = db.UpdateFoundSecret(id, edit); err == nil && edit.Status != nil {
			now = true
		}
	}
	if now && !known && in.Status == db.SecretValid {
		in.ID, opens = id, &in
	}
	return opens, err
}

const leakedKeyNotifKind = "leaked_key"

// notifyHuntKeys tells once, in one message, about the keys that turned out to
// open something. Their values stay in AutoAR.
func notifyHuntKeys(keys []*db.FoundSecret, hide *strings.Replacer) {
	if len(keys) == 0 {
		return
	}
	n := db.Notification{Kind: leakedKeyNotifKind, Title: "AutoAR Hunt found a key that opens something", Link: huntPagePrefix}
	if len(keys) > 1 {
		n.Title = fmt.Sprintf("AutoAR Hunt found %d keys that open something", len(keys))
	}
	// The hunt that found them. Keys of several hunts lead to the list of hunts.
	if !slices.ContainsFunc(keys, func(k *db.FoundSecret) bool { return k.Session != keys[0].Session }) {
		n.Link += huntTaskPath(strings.TrimPrefix(keys[0].Session, "hunt "))
	}
	var lines []string
	for i, k := range keys {
		if i == 5 {
			lines = append(lines, fmt.Sprintf("and %d more", len(keys)-i))
			break
		}
		row := redactFoundSecret(k)
		line := clipRunes(row.Name, 100) + " on " + firstNonEmptyStr(row.Host, "an unknown host")
		if row.Access != "" {
			line += ": " + clipRunes(row.Access, 200)
		}
		lines = append(lines, redactHuntText(hide.Replace(line)))
	}
	n.Body = strings.Join(lines, "\n")
	huntTell(n)
}

// huntTell puts a notice into the app and onto the monitoring channel.
func huntTell(n db.Notification) {
	if err := db.CreateNotification(n); err != nil {
		log.Printf("[hunt-engine] notification failed: %v", err)
	}
	if n.Kind == huntModelNotifKind { // members can read the channel
		n.Body = "An admin sees more in Settings, AI Providers."
	}
	msg := "**" + n.Title + "**\n" + n.Body
	if base := strings.TrimRight(os.Getenv("AUTOAR_PUBLIC_URL"), "/"); base != "" {
		msg += "\n" + base + n.Link
	}
	huntNotifyChannel(msg)
}

// huntTaskProgram is the program a task was started for, or nil.
func huntTaskProgram(seen map[int64]*huntProgram, taskID int64) *huntProgram {
	p, ok := seen[taskID]
	if !ok {
		if t, found, err := db.GetHuntEngineTask(taskID); err == nil && found {
			p, _ = loadHuntProgram(t.Platform, t.Handle)
		}
		seen[taskID] = p
	}
	return p
}

// recordHuntCell stores a cell. A test that found nothing does not clear a bug an
// earlier one reported: only a dismissed finding does.
func recordHuntCell(cell db.HuntCoverage) error {
	if cell.Result == db.CoverageClean {
		list, _, err := db.ListHuntCoverage(db.HuntCoverageFilter{Host: cell.Host, Class: cell.Class, Result: db.CoverageFinding, Limit: 500})
		if err != nil {
			return err
		}
		if slices.ContainsFunc(list, func(c *db.HuntCoverage) bool { return c.Area == cell.Area }) {
			return nil
		}
	}
	_, _, err := db.RecordHuntCoverage(cell)
	return err
}

func huntCoverageCell(u huntCoverageUpdate, p *huntProgram, hide *strings.Replacer) (db.HuntCoverage, bool) {
	host, area := huntSurface(hide.Replace(u.Surface), u.Hosts, p)
	cell := db.HuntCoverage{Host: host, Area: area, Class: huntClass(u.RiskArea),
		Source: huntCoverageSource, Agent: "AutoAR Hunt", Session: huntCoverageSession(u.TaskID)}
	if cell.Host == "" || cell.Class == "" {
		return cell, false
	}
	detail := []string{strings.TrimSpace(u.Reason)}
	switch u.Outcome {
	case "reported":
		cell.Result = db.CoverageFinding
	case "no_issue_found", "ruled_out":
		cell.Result = db.CoverageClean
		if strings.TrimSpace(u.Evidence+u.Reason) == "" {
			cell.Result = db.CoveragePartial
			detail = append(detail, "Said to be clean, without evidence.")
		}
	case "not_applicable":
		cell.Result = db.CoverageSkipped
		detail = []string{"Does not apply. " + detail[0]}
	default:
		cell.Result = db.CoveragePartial
	}
	if e := strings.TrimSpace(u.Evidence); e != "" {
		detail = append(detail, "Evidence: "+e)
	}
	cell.Methods = strings.Join(strings.Fields(u.Methods), " ")
	if huntNeedsWrites(cell.Class) {
		cell.Missing = strings.Join(huntWrites(u.Missing), " ")
	}
	if cell.Methods != "" {
		sent := "Sent: " + strings.ReplaceAll(cell.Methods, " ", ", ")
		if u.Accounts == 1 {
			sent += ", by one account"
		} else if u.Accounts > 1 {
			sent += fmt.Sprintf(", by %d accounts", u.Accounts)
		}
		if cell.Missing != "" {
			sent += ". Never sent: " + strings.ReplaceAll(cell.Missing, " ", ", ")
		}
		detail = append(detail, sent+".")
	}
	if a := strings.TrimSpace(u.Actor); a != "" && !strings.EqualFold(a, "unspecified") {
		detail = append(detail, "Tested as: "+a)
	}
	cell.Detail = redactHuntText(hide.Replace(strings.TrimSpace(strings.Join(detail, "\n"))))
	cell.Platform, cell.Program = huntCellProgram(host, p)
	return cell, true
}

// huntNeedsWrites reports whether reading alone cannot show that a route is clean
// for class.
func huntNeedsWrites(class string) bool {
	switch class {
	case "idor", huntWideClass, "mass-assignment", "csrf":
		return true
	}
	return false
}

func huntWrites(methods string) []string {
	return slices.DeleteFunc(strings.Fields(methods), func(m string) bool {
		return m != http.MethodPost && m != http.MethodPut && m != http.MethodPatch && m != http.MethodDelete
	})
}

func huntCoverageSession(taskID int64) string { return "hunt " + strconv.FormatInt(taskID, 10) }

func huntCellProgram(host string, p *huntProgram) (platform, handle string) {
	if p != nil && p.verdict(host) == "in" {
		return p.id.Platform, p.id.Handle
	}
	m := resolveHostProgramCached(host)
	return m.Platform, m.Program
}

// huntSurface reads the host and the path of what a worker wrote as the tested
// surface: a full URL, "GET /api/orders/{id}", or a host with a path. A bare path
// belongs to the one host its intent, or else the program, has.
func huntSurface(s string, hosts []string, p *huntProgram) (host, area string) {
	path := ""
	for _, w := range strings.Fields(s) {
		w = strings.Trim(w, "`\"'(),;")
		if _, rest, ok := strings.Cut(w, "://"); ok {
			w = rest
		} else if !strings.HasPrefix(w, "/") && !strings.Contains(w, ".") {
			continue
		}
		h, rest, _ := strings.Cut(w, "/")
		if h != "" {
			if path != "" {
				break
			}
			host = huntCoverageHost(h)
		}
		if host != "" || h == "" {
			// "shop.example /api/orders": the path is the next word.
			if path = "/" + rest; path != "/" {
				break
			}
		}
	}
	if host == "" {
		var found []string
		for _, h := range hosts {
			if h = huntCoverageHost(h); h != "" {
				found = appendUniqueStr(found, h)
			}
		}
		if len(found) == 0 && p != nil {
			for _, a := range p.In {
				if !huntAssetIsWeb(a) {
					continue
				}
				h, _, wild, mid := huntAssetHost(a.Asset)
				if wild || mid {
					return "", ""
				}
				if h != "" {
					found = appendUniqueStr(found, h)
				}
			}
		}
		if len(found) != 1 {
			return "", ""
		}
		host = found[0]
	}
	if path == "" {
		return host, clipRunes(strings.TrimSpace(s), 300)
	}
	return host, huntCoverageArea(path)
}

func huntCoverageHost(s string) string {
	s = db.HostOf(s)
	if _, err := netip.ParseAddr(s); err == nil {
		return s
	}
	return db.NormalizeCatalogHost(s)
}

var huntPathID = regexp.MustCompile(`(?i)^(?:[0-9]+|[0-9a-f]{8}-[0-9a-f-]{27}|[0-9a-f]{24,64}|\{[^}]*\}|:[a-z_]+|<[^>]*>)$`)

// huntCoverageArea is the path of an endpoint without its query, with every id
// written the same way, so two workers land in the same cell.
func huntCoverageArea(path string) string {
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	if p, err := url.PathUnescape(path); err == nil {
		path = p
	}
	parts := strings.Split(strings.TrimRight(path, "/"), "/")
	for i, s := range parts {
		if huntPathID.MatchString(s) {
			parts[i] = "{id}"
		}
	}
	return strings.Join(parts, "/")
}

// huntFindingCoverage records the endpoint of a finding as tested, and as clean
// once the finding turned out to be a false positive.
func huntFindingCoverage(f huntFinding, rec *db.Finding) {
	if f.dismissed() && (f.Status == "duplicate" || strings.HasPrefix(f.VerifyNote, huntDuplicateStart)) {
		return // the finding it repeats says what is there
	}
	u, err := url.Parse(rec.MatchedAt)
	if rec.Host == "" || err != nil {
		return
	}
	taskID, _ := strconv.ParseInt(f.TaskID, 10, 64)
	cell := db.HuntCoverage{Host: rec.Host, Area: huntCoverageArea(u.EscapedPath()), Class: huntClass(f.Class), Result: db.CoverageFinding,
		Detail: clipRunes(rec.Title, 300), Platform: rec.Platform, Program: rec.Program,
		Source: huntCoverageSource, Agent: "AutoAR Hunt", Session: huntCoverageSession(taskID)}
	if u.Host == "" {
		cell.Area = ""
	}
	// Its verdict is about this request, not about the whole route.
	if m := huntMethodNote.FindStringSubmatch(rec.Notes); m != nil {
		cell.Methods = m[1]
	}
	if f.Status == "false_positive" || f.Verification == "false_positive" {
		if other, err := huntOtherFindingAt(cell, rec.FKey); err != nil || other {
			if err != nil {
				log.Printf("[hunt-engine] coverage of finding %d: %v", f.id(), err)
			}
			return
		}
		cell.Result, cell.Detail = db.CoverageClean, "Reported, then found to be a false positive: "+cell.Detail
	}
	if _, _, err := db.RecordHuntCoverage(cell); err != nil && db.NormalizeCoverageClass(f.Class) != "" {
		log.Printf("[hunt-engine] coverage of finding %d: %v", f.id(), err)
	}
}

// huntOtherFindingAt reports whether an open finding other than the one with fkey
// belongs in the cell.
func huntOtherFindingAt(cell db.HuntCoverage, fkey string) (bool, error) {
	list, err := db.FindingsOnHost(cell.Host)
	if err != nil {
		return false, err
	}
	for _, o := range list {
		u, err := url.Parse(o.MatchedAt)
		if err != nil || u.Host == "" || huntCoverageArea(u.EscapedPath()) != cell.Area || !huntSameClass(cell.Class, o) {
			continue
		}
		full, err := db.GetFinding(o.ID)
		if errors.Is(err, db.ErrFindingNotFound) {
			continue
		}
		if err != nil {
			return false, err
		}
		if full.FKey != fkey && huntEntryRank(full) != huntRankClosed {
			return true, nil
		}
	}
	return false, nil
}

// ── A hunt that waits ────────────────────────────────────────────────────────

// notifyHuntWaiting tells the team once about each question and each approval a
// hunt waits for, in the app and on the monitoring channel. What the command or
// request is stays in the hunt: it can hold a password.
func notifyHuntWaiting(ctx context.Context, cl *huntengine.Client, questions []huntQuestion, hide *strings.Replacer) error {
	var pending struct {
		Pending []struct {
			ID huntID `json:"id"`
		} `json:"pending"`
	}
	if err := cl.JSON(ctx, http.MethodGet, "/api/intercept/pending", nil, &pending); err != nil {
		return err
	}
	saved, err := db.GetSetting(huntWaitingKey)
	if err != nil {
		return err
	}
	var told, now []string
	_ = json.Unmarshal([]byte(saved), &told)
	var send []db.Notification
	for _, q := range questions {
		key := "q" + q.ID
		if now = append(now, key); slices.Contains(told, key) {
			continue
		}
		session := "intent:" + strconv.FormatInt(q.IntentID, 10) // the worker's own session, where it is answered
		if q.IntentID == 0 {
			session = "main:0" // the hunt itself waits, its planner reads the answer
		}
		send = append(send, db.Notification{Kind: "hunt_operator", Title: "AutoAR Hunt needs you",
			Body: clipRunes(q.Task, 100) + ": " + clipRunes(redactHuntText(hide.Replace(q.Question)), 400),
			Link: huntPagePrefix + huntTaskPath(strconv.FormatInt(q.TaskID, 10)) + "&tab=sessions&session=" + session})
	}
	fresh := 0
	for _, a := range pending.Pending {
		key := "a" + strconv.FormatInt(int64(a.ID), 10)
		if now = append(now, key); !slices.Contains(told, key) {
			fresh++
		}
	}
	if fresh > 0 {
		send = append(send, db.Notification{Kind: "hunt_operator", Title: "AutoAR Hunt waits for an approval",
			Body: fmt.Sprintf("%d new, %d open. The agents stand still until you allow or refuse.", fresh, len(pending.Pending)),
			Link: huntPagePrefix + "/system/intercept/"})
	}
	if slices.Equal(told, now) {
		return nil
	}
	raw, _ := json.Marshal(now)
	if err := db.SetSetting(huntWaitingKey, string(raw)); err != nil {
		return err
	}
	for _, n := range send {
		huntTell(n)
	}
	return nil
}
