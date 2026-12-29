package traffic

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// fewOwnerExchanges lets a reading of the guard have n requests only.
func fewOwnerExchanges(t *testing.T, n int) {
	t.Helper()
	was := maxOwnerExchanges
	maxOwnerExchanges = n
	t.Cleanup(func() { maxOwnerExchanges = was })
}

// askGuard is what the guard says to a request of hunt 1.
func askGuard(t *testing.T, tr *Traffic, line string) string {
	t.Helper()
	method, u, h, body := corpusRequest(t, line)
	return tr.CheckRequest("1", method, u, h, body)
}

// caughtUp waits until the guard reads nothing in the background.
func caughtUp(t *testing.T, tr *Traffic) {
	t.Helper()
	for range 500 {
		tr.deletes.mu.Lock()
		n := len(tr.deletes.reading)
		tr.deletes.mu.Unlock()
		if n == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the guard still reads, or it failed")
}

// A hunt that made a ticket early and sent many requests after that may still delete it. What
// it did not make stays refused, however long ago an answer showed that.
func TestGuardRemembersWhatAHuntMade(t *testing.T) {
	fewOwnerExchanges(t, 6)
	tr, _ := openTraffic(t)
	tr.SetDeleteHooks(DeleteHooks{Logins: func(string) []string { return []string{"tester@example.com"} }})
	busy := func(n int) {
		t.Helper()
		for i := range n {
			playHistory(t, tr, "1", fmt.Sprintf(`
	GET /api/pages?page=%d
	200 [{"id":%d,"title":"page"}]`, i, 9000+i))
		}
	}
	playHistory(t, tr, "1", `
	GET /api/tickets
	200 [{"id":7,"title":"Printer"},{"id":60,"title":"Scanner","reporter":{"id":9,"email":"victim@example.com"}}]
	POST /api/tickets {"title":"first"}
	201 {"id":31}
	POST /api/tickets {"title":"Printer"}
	200 {"id":7,"title":"Printer"}
	POST /api/tickets {"title":"second"}
	201 {"id":32}
	DELETE /api/tickets/32
	204
	POST /api/register {"email":"hunter+a1@example.com","password":"x","company":"hunt 7f3a"}
	201 {"id":70}`)
	busy(20)

	if why := askGuard(t, tr, `DELETE /api/tickets/40`); !strings.Contains(why, "still reading") {
		t.Errorf("before the guard has read everything: %q", why)
	}
	caughtUp(t, tr)
	stands := func(when string) {
		t.Helper()
		if why := askGuard(t, tr, `DELETE /api/tickets/31`); why != "" {
			t.Errorf("%s: its own ticket: %s", when, why)
		}
		for id, says := range map[string]string{"31": "", "7": "nothing that this hunt created", "32": "deleted it already", "33": "nothing that this hunt created", "70": "nothing that this hunt created"} {
			if why := askGuard(t, tr, `DELETE /api/tickets/`+id); why != "" {
				t.Errorf("%s: ticket %s: %q", when, id, why)
			}
			if why := corpusRefusal(t, tr, "1", `DELETE /api/tickets/`+id); !strings.Contains(why, says) || (why == "") != (says == "") {
				t.Errorf("%s: what is known of ticket %s: %q", when, id, why)
			}
		}
		if why := askGuard(t, tr, `DELETE /api/tickets/60`); !strings.Contains(why, `"60" belongs to somebody`) || strings.Contains(why, "still reading") {
			t.Errorf("%s: a stranger's ticket: %q", when, why)
		}
	}
	stands("after the first reading")
	if why := askGuard(t, tr, `DELETE /api/users/70`); why == "" {
		t.Error("the account that its company began with may be deleted")
	}

	// The next time only what came since then is missing. An old number that comes back in an
	// answer is no new ticket.
	playHistory(t, tr, "1", `
	POST /api/tickets {"title":"third"}
	201 {"id":34}`)
	busy(20)
	forget := func() {
		tr.deletes.mu.Lock()
		defer tr.deletes.mu.Unlock()
		tr.deletes.read = nil
	}
	forget()
	askGuard(t, tr, `DELETE /api/tickets/34`)
	caughtUp(t, tr)
	stands("later")
	if why := askGuard(t, tr, `DELETE /api/tickets/34`); why != "" {
		t.Errorf("the third ticket: %s", why)
	}

	// Another hunt made none of them, and what is kept outlives the recorded traffic.
	if corpusRefusal(t, tr, "2", `DELETE /api/tickets/31`) == "" {
		t.Error("another hunt has the ticket as its own")
	}
	if _, _, err := tr.DeleteAll(); err != nil {
		t.Fatal(err)
	}
	forget()
	stands("without the traffic")
}

// The state of a thing goes on after the request that made it is no longer read again.
func TestGuardRemembersWhatBecameOfIt(t *testing.T) {
	fewOwnerExchanges(t, 6)
	tr, _ := openTraffic(t)
	tr.SetDeleteHooks(DeleteHooks{Logins: func(string) []string { return []string{"tester@example.com"} }})
	playHistory(t, tr, "1", `
	POST /api/projects {"name":"hunt 7f3a"}
	201 {"project":{"id":12,"name":"hunt 7f3a"}}`)
	if why := askGuard(t, tr, `POST /api/projects/12/archive`); why != "" {
		t.Fatal(why)
	}
	playHistory(t, tr, "1", `
	POST /api/projects/12/transfer {"owner_email":"victim@example.com"}
	200 {"ok":true}`)
	for i := range 20 {
		playHistory(t, tr, "1", fmt.Sprintf("\n\tGET /api/pages?page=%d\n\t200 []", i))
	}
	for i := range 2 { // while it reads, and after that
		tr.deletes.mu.Lock()
		tr.deletes.read = nil
		tr.deletes.mu.Unlock()
		why := askGuard(t, tr, `POST /api/projects/12/archive`)
		if caughtUp(t, tr); why == "" || i == 1 && !strings.Contains(why, `"12" belongs to somebody`) {
			t.Errorf("a project that was given away: %q", why)
		}
	}
}

// Action routes are judged by the object they name, and the accounts that the hunt was given
// addresses for are its own.
func TestGuardKnowsOwnTestObjectsOnActionRoutes(t *testing.T) {
	tr, _ := openTraffic(t)
	tr.SetDeleteHooks(DeleteHooks{Logins: func(string) []string { return []string{"tester@example.com"} }})
	invited := me + `
	POST /api/v1/companies/9/invitations {"email":"hunter+a1@example.com","role":"traveler"}
	201 {"id":55,"email":"hunter+a1@example.com"}
	GET /api/v1/users/7
	200 {"id":7,"email":"hunter+a1@example.com","role":"traveler"}`
	for i, c := range []struct {
		name, seen, request string
		says                string // "" when it may go to the target
	}{
		{"a second user that the hunt invited", invited, `POST /api/v1/users/7/archive/`, ""},
		{"the same, switched off by a field", invited, `PATCH /api/v1/users/7 {"status":"disabled"}`, ""},
		{"another user", invited, `POST /api/v1/users/8/archive/`, `"8" is nothing`},
		{"the operator's own account", invited, `POST /api/v1/users/1/archive/`, `"1" is nothing`},
		{"the invited user, deleted", invited, `DELETE /api/v1/users/7`, `"7" is nothing`},
		{"the number of the invited user in another company", invited, `POST /api/companies/10/users/7/archive`, `"7" is nothing`},
		{"the invited user, in a company that nobody knows", invited, `POST /api/v1/users/7/archive [X-Company-Id: 10]`, `"7" is nothing`},
		{"an invited administrator", me + `
	POST /api/companies/9/invitations {"email":"hunter+a1@example.com","role":"admin"}
	201 {"id":55}
	GET /api/users/7
	200 {"id":7,"email":"hunter+a1@example.com"}`, `POST /api/users/7/archive`, `"7" is nothing`},
		{"an invited user who is an administrator now", invited + `
	GET /api/v1/users/7
	200 {"id":7,"email":"hunter+a1@example.com","is_admin":true}`, `POST /api/v1/users/7/archive`, `"7" is nothing`},
		{"the account that a company began with", `
	POST /api/register {"email":"hunter+a1@example.com","password":"x","company":"hunt 7f3a"}
	201 {"id":7,"email":"hunter+a1@example.com"}
	GET /api/users/7
	200 {"id":7,"email":"hunter+a1@example.com"}`, `POST /api/users/7/archive`, `"7" is the account that a test company began with`},
		{"the same, deleted right after the sign-up", `
	POST /api/register {"email":"hunter+a1@example.com","password":"x","company_name":"hunt 7f3a"}
	201 {"user":{"id":7,"email":"hunter+a1@example.com"}}`, `POST /api/users/delete {"user_id":7}`, `"7" is the account that a test company began with`},
		{"an account signed up into no company", `
	POST /api/register {"email":"hunter+a1@example.com","password":"x"}
	201 {"id":7,"email":"hunter+a1@example.com"}
	GET /api/users/7
	200 {"id":7,"email":"hunter+a1@example.com"}`, `POST /api/users/7/archive`, ""},
		{"an invited stranger", me + `
	POST /api/companies/9/invitations {"email":"victim@example.com"}
	201 {"id":55}
	GET /api/users/7
	200 {"id":7,"email":"victim@example.com"}`, `POST /api/users/7/archive`, `"7" is nothing`},
		{"an order of an account the hunt signed up", `
	GET /api/orders/41
	200 {"id":41,"user":{"id":7,"email":"hunter+a1@example.com"}}`, `POST /api/orders/41/cancel`, ""},
		{"an order of the same mailbox with a tag that nobody gave it", `
	GET /api/orders/41
	200 {"id":41,"user":{"id":7,"email":"hunter+b2@example.com"}}`, `POST /api/orders/41/cancel`, `"41" is nothing`},
		{"a feature of an own company", `
	GET /api/orgs/9
	200 {"id":9,"your_role":"owner"}`, `POST /api/orgs/9/disable-chat/`, ""},
		{"a feature of another company", `
	GET /api/orgs/9
	200 {"id":9,"your_role":"owner"}`, `POST /api/orgs/10/disable-chat/`, `"10" is nothing`},
		{"a feature of an own company, in another one", `
	GET /api/orgs/9
	200 {"id":9,"your_role":"owner"}`, `POST /api/resellers/10/orgs/9/disable-chat`, `"9" is nothing`},
		{"all users of an own company", `
	GET /api/orgs/9
	200 {"id":9,"your_role":"owner"}`, `POST /api/orgs/9/disable-users`, `"disable-users" is nothing`},
		{"an own company itself", `
	GET /api/orgs/9
	200 {"id":9,"your_role":"owner"}`, `POST /api/orgs/9/disable`, `"9" is nothing`},
		{"a search for what is archived", ``, `POST /api/identity/user-search/ {"state":"archived","company_id":9}`, ""},
		{"a saved search that ends", ``, `POST /api/saved-search/5 {"state":"archived"}`, `"5" is nothing`},
		{"a change of all that a search finds", ``, `POST /api/users/update-by-query {"company_id":9,"status":"disabled"}`, `"9"`},
		{"a user that a search found", `
	POST /api/user-search {"q":"vic"}
	200 {"users":[{"id":7,"name":"Victor","created_at":"NOW"}]}`, `DELETE /api/users/7`, `"7" is nothing`},
	} {
		t.Run(c.name, func(t *testing.T) {
			task := fmt.Sprint(i + 1)
			if err := tr.AddSignupLogin(int64(i+1), " Hunter+a1@example.com"); err != nil {
				t.Fatal(err)
			}
			host := "app" + task + ".example"
			playHistory(t, tr, task, relativeRe.ReplaceAllString(c.seen, "${1}http://"+host+"/"))
			why := corpusRefusal(t, tr, task, relativeRe.ReplaceAllString(c.request, "${1}http://"+host+"/"))
			if (why == "") != (c.says == "") || !strings.Contains(why, c.says) {
				t.Errorf("%s\n\t%q, want %q", c.request, why, c.says)
			}
		})
	}
}

// What the guard once saw to be somebody else's does not become the hunt's when the answer that
// showed it is no longer read again.
func TestGuardKeepsWhatItOnceSaw(t *testing.T) {
	fewOwnerExchanges(t, 6)
	tr, _ := openTraffic(t)
	tr.SetDeleteHooks(DeleteHooks{Logins: func(string) []string { return []string{"tester@example.com"} }})
	refused := func(when string) {
		t.Helper()
		tr.deletes.mu.Lock()
		tr.deletes.read = nil
		tr.deletes.mu.Unlock()
		askGuard(t, tr, `DELETE /api/tickets/7`)
		caughtUp(t, tr)
		if why := corpusRefusal(t, tr, "1", `DELETE /api/tickets/7`); !strings.Contains(why, "nothing that this hunt created") {
			t.Errorf("%s: %q", when, why)
		}
	}
	playHistory(t, tr, "1", `
	GET /api/tickets
	200 [{"id":7,"title":"Printer"}]
	POST /api/tickets {"title":"Printer"}
	200 {"id":7,"title":"Printer"}`)
	refused("with the list")
	for i := range 5 {
		playHistory(t, tr, "1", fmt.Sprintf("\n\tGET /api/pages?page=%d\n\t200 []", i))
	}
	refused("without the list")
	for i := range 20 {
		playHistory(t, tr, "1", fmt.Sprintf("\n\tGET /api/pages?page=%d\n\t200 []", 10+i))
	}
	refused("much later")
}
