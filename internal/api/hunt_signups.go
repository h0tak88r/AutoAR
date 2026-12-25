package api

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/gmail"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

// Sign-ups of a hunt with the connected Gmail accounts. A target can write mails with any text,
// and an agent can be talked into things, so a hunt can do two things and nothing else:
// get a fresh address for a sign-up on a host in its scope, at most db.HuntSignupsMax
// times, and read the mails to such an address. Which mails those are is decided here
// and in internal/gmail, never by what an agent asks.

const (
	huntAuditActor  = "autoar-hunt"
	huntSignupsWait = 40 * time.Second // the engine waits a little longer (artex/server/autoar_signup.go)

	// huntSignupsText is what a hunt that may sign up is told.
	huntSignupsText = "This hunt may sign up with the target's own form, at most %d accounts: the tool signup_mail gives an address for each and shows the mails that come to it, and every account is saved with save_task_credential. " +
		"A CAPTCHA or a phone check is for the operator: ask with ask_operator, and the operator takes over the browser."
	huntSignupsAlias = " Its addresses are made of %s, the operator's researcher address on the program's platform, as programs ask for on test accounts."
)

// huntSignupsReady reports whether the admin can let a hunt sign up now.
func huntSignupsReady() bool {
	l, err := loadGmail()
	return err == nil && len(l.live()) > 0 && huntSensitiveAllowed()
}

// checkHuntSignups refuses a new hunt with sign-ups when they would not work.
func checkHuntSignups(ctx context.Context) *huntError {
	if !huntSensitiveAllowed() {
		return huntRefuse(http.StatusConflict, "The hunt was not started: sign-ups need %s=1 in AutoAR's environment.", allowSensitiveEnv)
	}
	if _, err := gmailMailbox(ctx, nil); err != nil {
		log.Printf("[hunt-signups] check: %v", err)
		return huntRefuse(http.StatusConflict, "The hunt was not started, because it could not sign up: %s", gmailWords(err))
	}
	return nil
}

func registerHuntSignupRoutes(r *gin.Engine, auth gin.HandlerFunc) {
	// For the New hunt form, which offers sign-ups only when they work.
	r.GET("/api/hunt/engine/signups", auth, requireAdmin(), func(c *gin.Context) {
		out := gin.H{"available": huntSignupsReady()}
		if l, err := loadGmail(); err == nil && out["available"] == true {
			mailboxes := []string{}
			for _, b := range l.Boxes {
				if !b.Ended {
					mailboxes = append(mailboxes, b.Address)
				}
			}
			out["mailboxes"] = mailboxes
			out["address"] = huntAliasFor(huntProgramIDOf(c.Query("platform"), "").own())
		}
		c.JSON(http.StatusOK, out)
	})
	g := r.Group(huntengine.SignupsPath, huntEngineTokenOnly)
	g.POST("/address", huntSignupAddress)
	g.POST("/mails", huntSignupMails)
}

type huntSignupAsk struct {
	Grant   string `json:"grant"` // the permission AutoAR gave the hunt
	Task    int64  `json:"task"`  // the hunt's number
	Host    string `json:"host"`
	Address string `json:"address"`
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
	address := gmail.NewAlias(firstNonEmptyStr(huntAliasFor(p.id.own()), mailbox))
	left, err := db.AddHuntSignup(s.ID, address, host, time.Now())
	if errors.Is(err, db.ErrHuntSignupsUsed) {
		refuseSignup(c, s, http.StatusConflict, fmt.Sprintf("This hunt has had its %d addresses.", db.HuntSignupsMax))
		return
	}
	if err != nil {
		log.Printf("[hunt-signups] save: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "AutoAR could not save the address."})
		return
	}
	auditSignups(s, "address", address+" for "+host)
	c.JSON(http.StatusCreated, gin.H{"address": address, "host": host, "left": left})
}

// huntSignupMails shows a hunt the mails to an address it was given.
func huntSignupMails(c *gin.Context) {
	in, s, ok := allowedSignups(c)
	if !ok {
		return
	}
	given, found, err := db.GetHuntSignup(s.ID, in.Address)
	if err != nil {
		log.Printf("[hunt-signups] read: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "AutoAR could not read the address."})
		return
	}
	if !found {
		auditSignups(s, "refused", "asked for the mails to "+clipRunes(hitText(in.Address), 100))
		c.JSON(http.StatusNotFound, gin.H{"error": "This hunt was not given that address."})
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), huntSignupsWait)
	defer cancel()
	mails, err := gmailMails(ctx, given.Address, given.At)
	if err != nil {
		log.Printf("[hunt-signups] mails: %v", err)
		refuseSignup(c, s, http.StatusConflict, gmailWords(err))
		return
	}
	auditSignups(s, "mails", fmt.Sprintf("%s: %d", given.Address, len(mails)))
	if p, err := loadHuntProgram(s.Platform, s.Handle); err == nil {
		p.markLinks(mails)
	} else {
		log.Printf("[hunt-signups] scope of %s %s: %v", s.Platform, s.Handle, err)
	}
	c.PureJSON(http.StatusOK, gin.H{"mails": mails}) // an agent copies the links: & stays &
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
