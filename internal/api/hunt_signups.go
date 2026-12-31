package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/gmail"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

// Sign-ups of a hunt with the connected Gmail accounts. A target can write mails with any text,
// and an agent can be talked into things, so a hunt can do two things and nothing else:
// get a fresh address for a sign-up on a host in its scope, db.HuntSignupsFirst times and more
// often only when the admin allows it, and read the mails to such an address. Which mails
// those are is decided here and in internal/gmail, never by what an agent asks.
//
// An admin can open all mail to these hunts with a switch. Then they also read the mails to
// any address and search with words, except mails of the bounty platforms and Google.

const (
	huntAuditActor  = "autoar-hunt"
	huntSignupsWait = 40 * time.Second // the engine waits a little longer (artex/server/autoar_signup.go)
	huntMailsMax    = 24000            // bytes: the engine cuts what an agent sees at 30000, in the middle of a mail

	// huntSignupsText is what a hunt that may sign up is told.
	huntSignupsText = "This hunt may sign up with the target's own form, at most %d accounts unless the operator allows more: the tool signup_mail gives an address for each and shows the mails that come to it, and every account is saved with save_task_credential. " +
		"Fill in the form in the browser and really send it. A site key, a CAPTCHA field or its script in the code is no block: only a challenge that is really shown, or an answer that really refuses the form, is one. " +
		"Such a CAPTCHA or a phone check is for the operator: ask with ask_operator, and the operator takes over the browser. Write down what was sent and what came back, word for word."
	huntSignupsAlias = " Its addresses are made of %s, the operator's researcher address on the program's platform, as programs ask for on test accounts."
	huntSignupsAll   = " It may also read all mail in the mailboxes of the operator: signup_mail with action=mails takes any address, and action=search finds mails by words. " +
		"So when the target mails a code or a link to an account of the operator, look there before you ask."

	// A hunt that has had all its addresses is told so, and what it can do then.
	huntSignupsUsed = "This hunt has had its %d addresses."
	huntSignupsHas  = " Use the accounts it already has first, list_task_credentials shows them."
	huntSignupsAsk  = " When a check cannot do without another one, tell the operator with ask_operator that the sign-ups are used up and what the account is for: the operator can allow %d more."

	// huntMailAllEnv is the setting of the switch, "on" or empty. Only a person changes it.
	huntMailAllEnv = "HUNT_MAIL_ALL"
	huntMailAllOff = `This hunt reads only the mails to addresses it was given, because "AutoAi runs may read all mail" is switched off in AutoAR's Settings, Integrations, on the Gmail card. Ask with ask_operator for a code or a link from another mailbox and name its address, or ask for that switch.`
)

// huntReadsAllMail is asked at each look, so that the switch holds for running hunts too.
func huntReadsAllMail() bool { return os.Getenv(huntMailAllEnv) == "on" }

// huntSignupsMissing is what keeps the admin from letting a hunt sign up now: the switch on the
// server, a mailbox, or both.
func huntSignupsMissing() []string {
	missing := []string{}
	if !huntSensitiveAllowed() {
		missing = append(missing, "server")
	}
	if l, err := loadGmail(); err != nil || len(l.live()) == 0 {
		missing = append(missing, "mailbox")
	}
	return missing
}

// checkHuntSignups refuses a new hunt with sign-ups when they would not work.
func checkHuntSignups(ctx context.Context) *huntError {
	if !huntSensitiveAllowed() {
		return huntRefuse(http.StatusConflict, "The AutoAi run was not started: sign-ups need %s=1 in AutoAR's environment.", allowSensitiveEnv)
	}
	if _, err := gmailMailbox(ctx, nil); err != nil {
		log.Printf("[hunt-signups] check: %v", err)
		return huntRefuse(http.StatusConflict, "The AutoAi run was not started, because it could not sign up: %s", gmailWords(err))
	}
	return nil
}

func registerHuntSignupRoutes(r *gin.Engine, auth gin.HandlerFunc) {
	// For the New hunt form, which offers sign-ups only when they work.
	r.GET("/api/hunt/engine/signups", auth, func(c *gin.Context) {
		missing := huntSignupsMissing()
		out := gin.H{"available": len(missing) == 0, "missing": missing}
		if l, err := loadGmail(); err == nil && len(missing) == 0 {
			mailboxes := []string{}
			for _, b := range l.Boxes {
				if !b.Ended {
					mailboxes = append(mailboxes, b.Address)
				}
			}
			out["mailboxes"] = mailboxes
			out["all_mail"] = huntReadsAllMail()
			task := c.Query("task")
			if task == "" {
				task = c.Query("id")
			}
			platform, handle := c.Query("platform"), c.Query("handle")
			if platform == "" && handle == "" && task != "" {
				if id, err := strconv.ParseInt(task, 10, 64); err == nil && id > 0 {
					if t, ok, err := db.GetHuntEngineTask(id); err == nil && ok {
						platform, handle = t.Platform, t.Handle
					}
				}
			}
			home := huntProgramIDOf(platform, handle).home()
			out["address"], out["addresses"] = huntAliasFor(home, ""), huntAliasesFor(home)
		}
		c.JSON(http.StatusOK, out)
	})
	// How many addresses one hunt was given, and 5 more for it.
	r.GET("/api/hunt/engine/signups/:task", auth, huntSignupsLeft)
	r.POST("/api/hunt/engine/signups/:task/more", auth, huntSignupsMore)
	g := r.Group(huntengine.SignupsPath, huntEngineTokenOnly)
	g.POST("/address", huntSignupAddress)
	g.POST("/given", huntSignupsGiven)
	g.POST("/mails", huntSignupMails)
	g.POST("/search", huntSignupSearch)
}

// huntSignupsOf is the permission of the hunt :task, for the admin.
func huntSignupsOf(c *gin.Context) (s db.HuntSignups, herr *huntError) {
	task, _ := strconv.ParseInt(c.Param("task"), 10, 64)
	s, ok, err := db.HuntSignupsOf(task)
	if err != nil {
		log.Printf("[hunt-signups] read: %v", err)
		return s, huntRefuse(http.StatusInternalServerError, "The sign-ups of the AutoAi run could not be read.")
	}
	none := huntRefuse(http.StatusNotFound, "This hunt may not sign up.")
	if !ok {
		return s, none
	}
	cl, err := huntengine.NewClient()
	if err != nil {
		return s, huntRefuse(http.StatusServiceUnavailable, "The AutoAi engine is not set up.")
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), huntAccountsWait)
	defer cancel()
	var hunt huntEngineTask
	if err := cl.JSON(ctx, http.MethodGet, "/api/tasks/"+strconv.FormatInt(task, 10), nil, &hunt); err != nil {
		return s, huntEngineFailure("The AutoAi run could not be read", err, true)
	}
	if time.Unix(hunt.Created, 0).After(s.At.Add(huntCreateBudget)) {
		return s, none // with a new database the engine counts from 1 again: this is another hunt
	}
	return s, nil
}

func huntSignupsCount(n db.HuntSignupCount) gin.H {
	return gin.H{"used": n.Used, "limit": n.Limit, "max": db.HuntSignupsMax}
}

// huntSignupsLeft tells the admin how many addresses the hunt was given, and how many it may have.
func huntSignupsLeft(c *gin.Context) {
	s, herr := huntSignupsOf(c)
	if herr != nil {
		huntAnswer(c, 0, nil, herr)
		return
	}
	n, err := db.CountHuntSignups(s.ID)
	if err != nil {
		log.Printf("[hunt-signups] count: %v", err)
		herr = huntRefuse(http.StatusInternalServerError, "The sign-ups of the AutoAi run could not be read.")
	}
	huntAnswer(c, http.StatusOK, huntSignupsCount(n), herr)
}

// huntSignupsMore lets the hunt have 5 more, each time the admin asks for it.
func huntSignupsMore(c *gin.Context) {
	s, herr := huntSignupsOf(c)
	if herr != nil {
		huntAnswer(c, 0, nil, herr)
		return
	}
	n, err := db.AllowMoreHuntSignups(s.ID)
	switch {
	case errors.Is(err, db.ErrHuntSignupsMax):
		herr = huntRefuse(http.StatusConflict, "This AutoAi run may already make %d accounts. A run cannot get more.", db.HuntSignupsMax)
	case err != nil:
		log.Printf("[hunt-signups] allow more: %v", err)
		herr = huntRefuse(http.StatusInternalServerError, "The sign-ups could not be saved.")
	default:
		auditActor(firstNonEmptyStr(currentUsername(c), "admin"), "hunt.signups.more", "hunt "+strconv.FormatInt(s.TaskID, 10), fmt.Sprintf("at most %d accounts", n.Limit))
	}
	huntAnswer(c, http.StatusOK, huntSignupsCount(n), herr)
}

type huntSignupAsk struct {
	Grant   string `json:"grant"` // the permission AutoAR gave the hunt
	Task    int64  `json:"task"`  // the hunt's number
	Host    string `json:"host"`
	Address string `json:"address"`
	Query   string `json:"query"`
}

// allowedSignups reads a request of the engine and the permission it shows.
func allowedSignups(c *gin.Context) (in huntSignupAsk, s db.HuntSignups, ok bool) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 1<<16)
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "The request is not valid."})
		return in, s, false
	}
	s, found, err := db.GetHuntSignups(in.Grant, in.Task)
	switch {
	case err != nil:
		log.Printf("[hunt-signups] read: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "AutoAR could not check whether this hunt may sign up."})
	case !found:
		c.JSON(http.StatusForbidden, gin.H{"error": "This hunt may not sign up."})
	case !huntSensitiveAllowed():
		refuseSignup(c, s, http.StatusForbidden, "Sign-ups are turned off on AutoAR's server.")
	default:
		return in, s, true
	}
	return in, s, false
}

func auditSignups(s db.HuntSignups, action, detail string) {
	auditActor(huntAuditActor, "hunt.signups."+action, "hunt "+strconv.FormatInt(s.TaskID, 10), detail)
}

func refuseSignup(c *gin.Context, s db.HuntSignups, status int, why string) {
	auditSignups(s, "refused", why)
	c.JSON(status, gin.H{"error": why})
}

// reaches reports whether host is one a hunt connects to. An app, or a page on a site of many
// such as github.com, is in scope only as it is listed and opens no host.
func (p *huntProgram) reaches(host string) bool { return p.verdict("https://"+host) == "in" }

// huntSignupAddress gives a hunt an address for a sign-up on a host.
func huntSignupAddress(c *gin.Context) {
	in, s, ok := allowedSignups(c)
	if !ok {
		return
	}
	host, _, wild, mid := huntAssetHost(in.Host)
	first, last, numeric := huntAssetRange(in.Host)
	if host == "" || wild || mid || numeric && first != last || len(in.Host) > 2000 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Name the one host the sign-up is on."})
		return
	}
	host = clipRunes(hitText(host), 253)
	p, err := loadHuntProgram(s.Platform, s.Handle)
	if err != nil {
		log.Printf("[hunt-signups] scope of %s %s: %v", s.Platform, s.Handle, err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "AutoAR could not read the scope of the program."})
		return
	}
	if p.Inactive != "" {
		refuseSignup(c, s, http.StatusForbidden, fmt.Sprintf("The program is %s right now.", p.Inactive))
		return
	}
	if p.verdict(in.Host) != "in" || !numeric && !p.reaches(host) {
		refuseSignup(c, s, http.StatusForbidden, host+" is not in the scope of this hunt.")
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), huntSignupsWait)
	defer cancel()
	given, err := db.HuntSignupAddresses(s.ID)
	if err != nil {
		log.Printf("[hunt-signups] read: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "AutoAR could not read the addresses of this hunt."})
		return
	}
	mailbox, err := gmailMailbox(ctx, given) // an address nobody can read is of no use
	if err != nil {
		log.Printf("[hunt-signups] gmail: %v", err)
		refuseSignup(c, s, http.StatusConflict, gmailWords(err))
		return
	}
	address := gmail.NewAlias(firstNonEmptyStr(huntAliasFor(p.id.home(), s.Address), mailbox))
	n, err := db.AddHuntSignup(s.ID, address, host, time.Now())
	if errors.Is(err, db.ErrHuntSignupsUsed) {
		why := fmt.Sprintf(huntSignupsUsed, n.Limit)
		auditSignups(s, "refused", why)
		why += huntSignupsHas
		if n.Limit < db.HuntSignupsMax {
			why += fmt.Sprintf(huntSignupsAsk, db.HuntSignupsMore)
		}
		c.JSON(http.StatusConflict, gin.H{"error": why})
		return
	}
	if err != nil {
		log.Printf("[hunt-signups] save: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "AutoAR could not save the address."})
		return
	}
	auditSignups(s, "address", address+" for "+host)
	c.JSON(http.StatusCreated, gin.H{"address": address, "host": host, "left": n.Left()})
}

// huntSignupsGiven tells the engine which addresses a hunt has: their accounts are its own.
func huntSignupsGiven(c *gin.Context) {
	_, s, ok := allowedSignups(c)
	if !ok {
		return
	}
	given, err := db.HuntSignupAddresses(s.ID)
	if err != nil {
		log.Printf("[hunt-signups] read: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "AutoAR could not read the addresses of this hunt."})
		return
	}
	c.JSON(http.StatusOK, gin.H{"addresses": append([]string{}, given...)})
}

// huntSignupMails shows a hunt the mails to an address it was given, or to any other one when
// it may read all mail.
func huntSignupMails(c *gin.Context) {
	in, s, ok := allowedSignups(c)
	if !ok {
		return
	}
	if address := strings.TrimSpace(in.Address); huntShowGiven(c, s, address) {
		return
	} else if !huntReadsAllMail() {
		auditSignups(s, "refused", "asked for the mails to "+clipRunes(hitText(in.Address), 100))
		c.JSON(http.StatusNotFound, gin.H{"error": huntMailAllOff})
	} else if find, err := gmail.To(address); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Name the one address the mails went to."})
	} else {
		huntShowMails(c, s, find)
	}
}

// huntShowGiven shows a hunt the mails to an address it was given. It answers nothing, and says
// so, when the hunt was not given this one.
func huntShowGiven(c *gin.Context, s db.HuntSignups, address string) bool {
	given, found, err := db.GetHuntSignup(s.ID, address)
	if err != nil {
		log.Printf("[hunt-signups] read: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "AutoAR could not read the address."})
		return true
	}
	if !found {
		return false
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), huntSignupsWait)
	defer cancel()
	mails, err := gmailMails(ctx, given.Address, given.At)
	if err != nil {
		log.Printf("[hunt-signups] mails: %v", err)
		refuseSignup(c, s, http.StatusConflict, gmailWords(err))
		return true
	}
	auditSignups(s, "mails", fmt.Sprintf("%s: %d", given.Address, len(mails)))
	markHuntLinks(s, mails)
	c.PureJSON(http.StatusOK, gin.H{"mails": mails}) // an agent copies the links: & stays &
	return true
}

// huntSignupSearch shows a hunt that may read all mail the newest ones with some words, or
// simply the newest. Any hunt can search for an address it was given, as it can read its mails.
func huntSignupSearch(c *gin.Context) {
	in, s, ok := allowedSignups(c)
	if !ok {
		return
	}
	given, err := db.HuntSignupAddresses(s.ID)
	if err != nil {
		log.Printf("[hunt-signups] read: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "AutoAR could not read the addresses of this hunt."})
		return
	}
	all, query := huntReadsAllMail(), strings.ToLower(strings.TrimSpace(in.Query))
	i := slices.IndexFunc(given, func(a string) bool {
		a = strings.ToLower(a)
		return query == a || !all && strings.Contains(query, a) // other words find more where all mail is open
	})
	if i >= 0 && huntShowGiven(c, s, given[i]) {
		return
	}
	if !all {
		refuseSignup(c, s, http.StatusForbidden, huntMailAllOff)
		return
	}
	huntShowMails(c, s, gmail.Words(in.Query))
}

// huntShowMails looks in all mailboxes.
func huntShowMails(c *gin.Context, s db.HuntSignups, find gmail.Find) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), huntSignupsWait)
	defer cancel()
	found, unread, err := gmailSearch(ctx, find)
	if err != nil {
		log.Printf("[hunt-signups] mails: %v", err)
		refuseSignup(c, s, http.StatusConflict, gmailWords(err))
		return
	}
	markHuntLinks(s, found.Mails)
	fit := mailsThatFit(found.Mails)
	auditSignups(s, "all_mail", fmt.Sprintf("%s: %d", find, len(fit)))
	out := gin.H{"mails": append([]gmail.Mail{}, fit...), "left_out": found.Hidden}
	if rest := len(found.Mails) - len(fit); rest > 0 {
		out["did_not_fit"] = rest
	}
	if unread > 0 {
		out["mailboxes_not_read"] = unread
	}
	c.PureJSON(http.StatusOK, out)
}

// mailsThatFit are the newest of the mails, as many as an agent sees whole, at least one.
func mailsThatFit(mails []gmail.Mail) []gmail.Mail {
	var b bytes.Buffer
	as := json.NewEncoder(&b)
	as.SetEscapeHTML(false) // as they are sent
	for i, m := range mails {
		if _ = as.Encode(m); b.Len() > huntMailsMax && i > 0 {
			return mails[:i]
		}
	}
	return mails
}

func markHuntLinks(s db.HuntSignups, mails []gmail.Mail) {
	p, err := loadHuntProgram(s.Platform, s.Handle)
	if err != nil {
		log.Printf("[hunt-signups] scope of %s %s: %v", s.Platform, s.Handle, err)
		return
	}
	p.markLinks(mails)
}

// markLinks tells the agent which links the scope guard does not let it open.
func (p *huntProgram) markLinks(mails []gmail.Mail) {
	reached := map[string]bool{}
	for _, m := range mails {
		for i := range m.Links {
			l := &m.Links[i]
			host, _, _, _ := huntAssetHost(l.URL)
			if _, asked := reached[host]; !asked {
				reached[host] = p.reaches(host)
			}
			l.OutOfScope = !reached[host] || p.judge(l.URL, false) == "out"
		}
	}
}
