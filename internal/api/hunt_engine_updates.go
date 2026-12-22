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
	"unicode"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

// What the engine's workers tested goes into AutoAR's Coverage, the credentials they
// wrote on the assets of a target into Found Secrets, the accounts they registered into
// Test accounts, and a hunt that waits for a person says so.

const (
	huntCoverageCursorKey = "hunt_engine.coverage_after"
	huntSecretsCursorKey  = "hunt_engine.secrets_after"
	huntAccountsCursorKey = "hunt_engine.accounts_after"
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
	Hosts    []string `json:"hosts"`
	Unproven bool     `json:"unproven"` // nothing the hunt recorded shows the result
}

type huntLeakedSecret struct {
	TaskID   int64  `json:"task_id"`
	Kind     string `json:"kind"`     // in the agent's own words
	Location string `json:"location"` // the asset it is written on
	Login    string `json:"login"`
	Secret   string `json:"secret"`
}

type huntSavedAccount struct {
	TaskID   int64  `json:"task_id"`
	Domain   string `json:"domain"` // in the agent's own words
	Username string `json:"username"`
	Password string `json:"password"`
	Note     string `json:"note"`
	Again    bool   `json:"again"` // the hunt had this password before
	At       int64  `json:"at"`    // microseconds since 1970
}

type huntQuestion struct {
	ID       string `json:"id"`
	TaskID   int64  `json:"task_id"`
	Task     string `json:"task"`
	IntentID int64  `json:"intent_id"`
	Question string `json:"question"`
}

// syncHuntUpdates copies the coverage, the leaked secrets and the accounts recorded since
// the last round and tells about new secrets, questions and approvals.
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
	if saved, err = db.GetSetting(huntAccountsCursorKey); err != nil {
		return err
	}
	accountsAfter, _ := strconv.ParseInt(saved, 10, 64)
	programs := map[int64]*huntProgram{}
	var questions []huntQuestion
	var found []*db.FoundSecret
	// Also when the round fails later on: the next one finds these stored.
	defer func() { notifyHuntSecrets(found, hide) }()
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
			Accounts  []huntSavedAccount   `json:"accounts"`
			AccountTo int64                `json:"accounts_next"`
			More      bool                 `json:"more"`
			Questions []huntQuestion       `json:"questions"`
		}
		if err := cl.JSON(ctx, http.MethodGet, fmt.Sprintf("/api/autoar/updates?coverage_after=%d&secrets_after=%d&accounts_after=%d", after, secretsAfter, accountsAfter), nil, &out); err != nil {
			return err
		}
		questions = out.Questions
		for _, a := range out.Accounts {
			if err := storeHuntAccount(a, huntTaskProgram(programs, a.TaskID)); err != nil {
				failed = fmt.Errorf("test account of task %d: %w", a.TaskID, err)
				break pages
			}
		}
		if len(out.Accounts) > 0 { // what comes with them can quote their passwords
			if hide, err = huntAccountMask(); err != nil {
				return err
			}
		}
		if out.AccountTo > accountsAfter {
			accountsAfter = out.AccountTo
			if err := db.SetSetting(huntAccountsCursorKey, strconv.FormatInt(accountsAfter, 10)); err != nil {
				return err
			}
		}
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
			s, err := storeHuntSecret(l, huntTaskProgram(programs, l.TaskID))
			if err != nil {
				failed = fmt.Errorf("leaked secret of task %d: %w", l.TaskID, err)
				break pages
			}
			if s != nil {
				found = append(found, s)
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

// storeHuntSecret puts a leaked value into Found Secrets, which only the admin
// reads, and returns the row when it is new. The engine sends the values of an asset
// again whenever the asset is seen again. One that Found Secrets never takes is left
// out; any other failure is returned, so that the next round brings it again. The log
// never holds the value.
func storeHuntSecret(l huntLeakedSecret, p *huntProgram) (*db.FoundSecret, error) {
	if l.Secret = strings.TrimSpace(l.Secret); l.Secret == "" || len(l.Secret) > 16000 {
		log.Printf("[hunt-engine] a leaked secret of task %d has no usable value, left out", l.TaskID)
		return nil, nil
	}
	host, _ := huntSurface(l.Location, nil, p)
	if same, err := db.FoundSecretOnHost(host, l.Secret); err != nil || same != nil {
		return nil, err
	}
	in := db.FoundSecret{Kind: l.Kind, Name: firstNonEmptyStr(strings.TrimSpace(l.Kind), "credential"), Host: host, Location: l.Location, Login: l.Login,
		Secret: l.Secret, Source: huntCoverageSource, Agent: "AutoAR Hunt", Session: huntCoverageSession(l.TaskID)}
	if host != "" {
		in.Platform, in.Program = huntCellProgram(host, p)
	} else if p != nil {
		in.Platform, in.Program = p.id.Platform, p.id.Handle
	}
	id, _, err := db.AddFoundSecret(in)
	if err != nil {
		return nil, err
	}
	auditActor("autoar-hunt", "found_secret.add", strconv.FormatInt(id, 10), "hunt "+strconv.FormatInt(l.TaskID, 10))
	in.ID = id
	return &in, nil
}

// storeHuntAccount puts an account that an agent saved in its hunt into the test accounts.
// There it stays when the hunt is deleted, so that a person can sign in later and show what
// the hunt made. One that can never be stored is left out; any other failure is returned, so
// that the next round brings it again. Neither the log nor the audit holds the password. p is
// the hunt's program, when AutoAR has its scope.
func storeHuntAccount(a huntSavedAccount, p *huntProgram) error {
	in := db.TargetTestAccount{Host: huntAccountPlace(a.Domain), Login: a.Username, Secret: a.Password, Note: a.Note, Role: huntAccountRole(a.Username + " " + a.Note),
		Source: huntCoverageSource, Agent: "AutoAR Hunt", Session: huntCoverageSession(a.TaskID)}
	if u, err := url.Parse(in.Host); err == nil && (u.Scheme == "http" || u.Scheme == "https") && len(u.Path) > 1 {
		in.LoginURL = bareURL(u)
	}
	if err := in.Clean(); err != nil {
		log.Printf("[hunt-engine] a test account of task %d cannot be stored, left out: %v", a.TaskID, err)
		return nil
	}
	t, ok, err := db.GetHuntEngineTask(a.TaskID)
	if err != nil {
		return err
	}
	names := []string{t.Handle}
	if p != nil {
		names = append(names, p.Name)
	}
	if in.Platform, in.Program = t.Platform, t.Handle; !ok {
		m := resolveHostProgramCached(in.Host)
		in.Platform, in.Program, names = m.Platform, m.Program, nil
	}
	id, created, changed, err := db.CopyTargetTestAccount(in, a.At, a.Again, names...)
	if err != nil || !changed {
		return err
	}
	action := "test_account.update"
	if created {
		action = "test_account.add"
	}
	if row, err := db.GetTargetTestAccount(id); err == nil {
		in = *row
	}
	auditActor("autoar-hunt", action, testAccountAuditTarget(&in), huntCoverageSession(a.TaskID))
	return nil
}

// huntAccountRole is the side of a two-account test an account is for, when the agent's
// words name one and not both.
func huntAccountRole(words string) string {
	role := ""
	for _, w := range strings.FieldsFunc(strings.ToLower(words), func(r rune) bool { return !unicode.IsLetter(r) }) {
		if w != "attacker" && w != "victim" || w == role {
			continue
		}
		if role != "" {
			return ""
		}
		role = w
	}
	return role
}

const leakedKeyNotifKind = "leaked_key"

// notifyHuntSecrets tells once, in one message, about the secrets that were found.
// Their values stay in AutoAR.
func notifyHuntSecrets(found []*db.FoundSecret, hide *strings.Replacer) {
	if len(found) == 0 {
		return
	}
	n := db.Notification{Kind: leakedKeyNotifKind, Title: "AutoAR Hunt found a leaked secret", Link: huntPagePrefix}
	if len(found) > 1 {
		n.Title = fmt.Sprintf("AutoAR Hunt found %d leaked secrets", len(found))
	}
	// The hunt that found them. Those of several hunts lead to the list of hunts.
	if !slices.ContainsFunc(found, func(s *db.FoundSecret) bool { return s.Session != found[0].Session }) {
		n.Link += huntTaskPath(strings.TrimPrefix(found[0].Session, "hunt "))
	}
	var lines []string
	for i, s := range found {
		if i == 5 {
			lines = append(lines, fmt.Sprintf("and %d more", len(found)-i))
			break
		}
		row := redactFoundSecret(s)
		lines = append(lines, redactHuntText(hide.Replace(clipRunes(row.Name, 100)+" on "+firstNonEmptyStr(row.Host, "an unknown host"))))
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
	if u.Unproven && cell.Result != db.CoveragePartial {
		cell.Result = db.CoveragePartial
		detail = append(detail, "Nothing the hunt recorded shows this result yet.")
	}
	if e := strings.TrimSpace(u.Evidence); e != "" {
		detail = append(detail, "Evidence: "+e)
	}
	if a := strings.TrimSpace(u.Actor); a != "" && !strings.EqualFold(a, "unspecified") {
		detail = append(detail, "Tested as: "+a)
	}
	cell.Detail = redactHuntText(hide.Replace(strings.TrimSpace(strings.Join(detail, "\n"))))
	cell.Platform, cell.Program = huntCellProgram(host, p)
	return cell, true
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
	if f.Status == "duplicate" {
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
