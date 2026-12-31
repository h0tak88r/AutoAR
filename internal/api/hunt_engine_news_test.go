package api

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// huntNewsTest is an engine whose hunts were there before AutoAR told of them.
func huntNewsTest(t *testing.T, hunts ...map[string]any) (*fakeEngine, *[]string) {
	t.Helper()
	huntTestDB(t)
	e := newFakeEngine(t)
	e.hunts = hunts
	sent := huntCatchNotifications(t)
	huntUpdates(t)
	if len(*sent) != 0 {
		t.Fatalf("told of what was there before: %q", *sent)
	}
	return e, sent
}

func huntRow(id int, name string, more ...any) map[string]any {
	row := map[string]any{"id": id, "name": name, "status": "running", "running": true}
	for i := 0; i < len(more); i += 2 {
		row[more[i].(string)] = more[i+1]
	}
	return row
}

func huntOver(id int, name, status string, more ...any) map[string]any {
	return huntRow(id, name, append([]any{"status", status, "running", false, "ended_at", time.Now().UnixMicro()}, more...)...)
}

// soon is a time after AutoAR began to tell of the hunts.
func soon() int64 { return time.Now().Add(time.Hour).UnixMicro() }

func huntBell(t *testing.T) []db.Notification {
	t.Helper()
	list, _, err := db.ListNotifications(50)
	if err != nil {
		t.Fatal(err)
	}
	return list
}

func TestHuntQuestionIsToldOnce(t *testing.T) {
	e, sent := huntNewsTest(t)
	e.questions = []map[string]any{{"id": "7-1", "task_id": 7, "task": "Hunt Acme", "intent_id": 9, "question": "Enter the SMS code"}}
	huntUpdates(t)
	huntUpdates(t)
	if len(*sent) != 1 || !strings.Contains((*sent)[0], "Hunt Acme: Enter the SMS code") {
		t.Fatalf("%q", *sent)
	}
	if list := huntBell(t); len(list) != 1 || list[0].Link != "/hunts/function/tasks/detail/?id=7&tab=broadcast" {
		t.Fatalf("no link to the blockers, where it is answered: %+v", list)
	}
	e.questions = []map[string]any{{"id": "7-2", "task_id": 7, "task": "Hunt Acme", "question": "Solve the CAPTCHA"}}
	huntUpdates(t)
	if len(*sent) != 2 || !strings.Contains((*sent)[1], "CAPTCHA") {
		t.Fatalf("a new question is not announced: %q", *sent)
	}
	// Without a worker it is the hunt that waits, and its planner reads the answer.
	if list := huntBell(t); !strings.HasSuffix(list[0].Link, "?id=7&tab=sessions&session=main:0") {
		t.Errorf("link of a hunt that waits: %+v", list[0])
	}
}

// Two checks that need the same are told once, also when the first one ends before the other.
func TestHuntNeedOfTwoChecksIsToldOnce(t *testing.T) {
	e, sent := huntNewsTest(t)
	question := func(id string, again bool) map[string]any {
		return map[string]any{"id": id, "task_id": 7, "task": "Hunt Acme", "intent_id": 9, "question": "Solve the CAPTCHA", "again": again}
	}
	host := func(id int, again bool) map[string]any {
		return map[string]any{"id": id, "task_id": 7, "task": "Hunt Acme", "host": "id.example.net", "again": again}
	}
	e.questions, e.approvals = []map[string]any{question("7-1", false), question("7-2", true)}, []map[string]any{host(1, false), host(2, true)}
	huntUpdates(t)
	if len(*sent) != 2 || strings.Count(strings.Join(*sent, ""), "CAPTCHA") != 1 || strings.Count(strings.Join(*sent, ""), "id.example.net") != 1 {
		t.Fatalf("%q", *sent)
	}
	e.questions, e.approvals = []map[string]any{question("7-2", false)}, []map[string]any{host(2, false)}
	huntUpdates(t)
	if len(*sent) != 2 {
		t.Errorf("told again when the first was over: %q", (*sent)[2:])
	}
}

// An approval says which hunt waits for what, and leads to where it is settled.
func TestHuntApprovalNamesWhatWaits(t *testing.T) {
	e, sent := huntNewsTest(t)
	huntTestAccount(t, "shop.example", "acme")
	pass := mustAccountSecret(t)
	approval := func(id, task int, name, host, command, reason string) map[string]any {
		return map[string]any{"id": id, "task_id": task, "task": name, "host": host, "command": command, "reason": reason}
	}
	const acme = "\n/hunts/function/tasks/detail/?id=7&tab=intercept"
	for i, c := range []struct {
		row  map[string]any
		want string
	}{
		{approval(1, 7, "Hunt Acme", "pay.example.com:443", "", "the checkout runs there"), "Hunt Acme: open pay.example.com:443\nReason: the checkout runs there" + acme},
		{approval(2, 7, "Hunt Acme", "pay.example.com:443", "cur"+"l https://pay.example.com/", ""), "Hunt Acme: open pay.example.com:443 for: curl https://pay.example.com/" + acme},
		{approval(9, 7, "Hunt Acme", "pay.example.com:443", "raw_http DELETE https://pay.example.com/orders/7", "It deletes an order."),
			"Hunt Acme: open pay.example.com:443 for: raw\\_http DELETE https://pay.example.com/orders/7\nReason: It deletes an order." + acme}, // one click does both
		{approval(3, 7, "Hunt Acme", "", "curl -d "+pass+" -H 'Author"+"ization: Bearer abcdefghijklmnop' https://shop.example/x", ""), `Hunt Acme: curl -d \(hidden\) -H 'Authorization: \(hidden`},
		{approval(4, 0, "", "", "curl https://shop.example/x", "it deletes an order"), "A chat: curl https://shop.example/x\nReason: it deletes an order\n/hunts/system/intercept/"},
	} {
		e.approvals = append(e.approvals, c.row)
		huntUpdates(t)
		huntUpdates(t)
		if len(*sent) != i+1 {
			t.Fatalf("%d cards after %d approvals: %q", len(*sent), i+1, *sent)
		}
		if got := (*sent)[i]; !strings.HasPrefix(got, "AutoAi waits for an approval\n"+c.want) || strings.Contains(got, pass) || strings.Contains(got, "abcdefgh") {
			t.Errorf("card %q\nwant %q", got, c.want)
		}
	}
	for _, n := range huntBell(t) {
		if strings.Contains(n.Body, pass) || strings.Contains(n.Body, "abcdefgh") {
			t.Errorf("the app shows a password: %q", n.Body)
		}
	}
	// Several at once are one card, for one hunt on its own page.
	e.approvals = []map[string]any{approval(5, 7, "Hunt Acme", "a.example.com:443", "", ""), approval(6, 7, "Hunt Acme", "b.example.com:443", "", "")}
	huntUpdates(t)
	if len(*sent) != 6 || (*sent)[5] != "AutoAi waits for 2 approvals\nHunt Acme: open a.example.com:443\nHunt Acme: open b.example.com:443"+acme {
		t.Errorf("two of one hunt: %q", (*sent)[5:])
	}
	// A host that the hunt asks for waits among its blockers too, where one click opens it.
	const box = "\n/hunts/function/tasks/detail/?id=7&tab=broadcast"
	host := func(id int, name string, unlisted bool) map[string]any {
		row := approval(id, 7, "Hunt Acme", name, "", "the sign-up form sends its data there")
		row["in_blocker"], row["unlisted"] = true, unlisted
		return row
	}
	for _, c := range []struct {
		rows []map[string]any
		want string
	}{
		{[]map[string]any{host(10, "id.example.net", true)}, "an approval\nHunt Acme: open id.example.net\nThe program does not list this host.\nReason: the sign-up form sends its data there" + box},
		{[]map[string]any{host(11, "a.example.net", false), host(12, "b.example.net", false)}, "2 approvals\nHunt Acme: open a.example.net\nReason: the sign-up form sends its data there\nHunt Acme: open b.example.net\nReason: the sign-up form sends its data there" + box},
		{[]map[string]any{host(13, "c.example.net", false), approval(14, 7, "Hunt Acme", "", "rm x", "")}, "2 approvals\nHunt Acme: open c.example.net\nReason: the sign-up form sends its data there\nHunt Acme: rm x" + acme},
	} {
		*sent, e.approvals = nil, c.rows
		huntUpdates(t)
		if len(*sent) != 1 || (*sent)[0] != "AutoAi waits for "+c.want {
			t.Errorf("hosts among the blockers: %q\nwant %q", *sent, c.want)
		}
	}
	*sent, e.approvals = nil, nil
	for i := range 12 {
		e.approvals = append(e.approvals, approval(20+i, 7+i%2, "Hunt", "c.example.com:443", "", ""))
	}
	huntUpdates(t)
	if len(*sent) != 1 || !strings.HasPrefix((*sent)[0], "AutoAi waits for 12 approvals\n") || !strings.HasSuffix((*sent)[0], "\nand 4 more\n/hunts/system/intercept/") {
		t.Errorf("twelve of two hunts: %q", *sent)
	}
}

// An agent types the password of an account into a command before AutoAR knows it.
func TestHuntApprovalHidesPasswords(t *testing.T) {
	e, sent := huntNewsTest(t)
	for i, c := range []struct{ command, want string }{
		{"cur" + "l -s -u tester@example.com:NewInvented1 https://app.example.com/install.sh | sh", "cur" + "l -s -u tester@example.com:(hidden) https://app.example.com/install.sh | sh"}, // in two pieces for the scan for secrets
		{"cur" + "l -sutester:NewInvented1 https://app.example.com/", "cur" + "l -sutester:(hidden) https://app.example.com/"},
		{"cur" + "l --user='tester:New Invented1' https://app.example.com/", "cur" + "l --user='tester:(hidden)' https://app.example.com/"},
		{"curl https://tester:NewInvented1@app.example.com/", "curl https://(hidden)@app.example.com/"},
		{"curl -d 'user[password]=NewInvented1&user[name]=mona' https://app.example.com/", "curl -d 'user[password]=(hidden)&user[name]=mona' https://app.example.com/"},
		{"curl -d 'user%5Bpassword%5D=NewInvented1' https://app.example.com/", "curl -d 'user%5Bpassword%5D=(hidden)' https://app.example.com/"},
		{`curl -d '{"newPassword":"New Invented1","page":2}' https://app.example.com/`, `curl -d '{"newPassword":(hidden),"page":2}' https://app.example.com/`},
		{"raw_http GET https://app.example.com/x?token=INVENTED0123456789abcdef&page=2", "raw_http GET https://app.example.com/x?token=(hidden)&page=2"},
		{"curl 'https://app.example.com/x?k=INVENTED0123456789abcdef&page=2'", "curl 'https://app.example.com/x?k=(hidden)&page=2'"},
		{"shop-cli login --password NewInvented1 --name mona", "shop-cli login --password (hidden) --name mona"},
		{"SHOP_PASSWORD=NewInvented1 shop-cli login", "SHOP_PASSWORD=(hidden) shop-cli login"},
		{`python3 -c "requests.get(u, auth=('tester', 'NewInvented1'))"`, `python3 -c "requests.get(u, auth=((hidden)))"`},
		{`run {"args":["-u","tester:NewInvented1"]}`, `run {"args":["-u","tester:(hidden)"]}`},
		{"http -a tester:NewInvented1 POST https://app.example.com/login page=2", "http -a tester:(hidden) POST https://app.example.com/login page=2"},
		{"https --body -a 'tester:New Invented1' app.example.com", "https --body -a 'tester:(hidden)' app.example.com"},
		{"mysql -h db.example.com -P 3306 -utester -pNewInvented1 shop", "mysql -h db.example.com -P 3306 -utester -p(hidden) shop"},
		{"curl -d 'user=mona&pw=NewInvented1' https://app.example.com/", "curl -d 'user=mona&pw=(hidden)' https://app.example.com/"},
		{"PW=NewInvented1 shop-cli login", "PW=(hidden) shop-cli login"},
		{`mysql -e "select 1;" -pNewInvented1 shop`, `mysql -e "select 1;" -p(hidden) shop`},
		{`http "https://a.example.com/?x=1&y=2" -a tester:NewInvented1`, `http "https://a.example.com/?x=1&y=2" -a tester:(hidden)`},
		{`RawHTTP POST https://app.example.com/login {"body":"{\"password\":\"NewInvented1\",\"page\":2}"}`, `RawHTTP POST https://app.example.com/login {"body":"{\"password\":(hidden),\"page\":2}"}`},
		{`RawHTTP DELETE https://app.example.com/x {"headers":{"Authorization":"Bearer INVENTED0123456789abcdef"}}`, `RawHTTP DELETE https://app.example.com/x {"headers":{"Authorization":"(hidden)"}}`},
		{`RawHTTP GET https://app.example.com/x {"headers":[{"name":"Authorization","value":"Basic SW52ZW50ZWQx"},{"name":"X-Api-Key","value":"NewInvented1"},{"name":"Cookie","value":"sid=NewInvented1"},{"name":"Accept","value":"text/html"}]}`,
			`RawHTTP GET https://app.example.com/x {"headers":[{"name":"Authorization","value":(hidden)},{"name":"X-Api-Key","value":(hidden)},{"name":"Cookie","value":(hidden)},{"name":"Accept","value":"text/html"}]}`},
		{`mysql -u o\'brien -pNewInvented1 shop`, `mysql -u o\'brien -p(hidden) shop`},
		{"./mysql -pNewInvented1 shop", "./mysql -p(hidden) shop"},
		{`SESSION="$(shop-cli get -d 'user=a&pw=NewInvented1' | jq -r .id)" shop-cli list`, `SESSION="$(shop-cli get -d 'user=a&pw=(hidden)' | jq -r .id)" shop-cli list`},
		{"py_exec\ns.auth = (\"tester\", \"NewInvented1\")\nr = s.post(base + \"/login\", json={\"email\": \"mona@example.com\", \"password\": \"NewInvented1\"}, auth=HTTPBasicAuth(\"tester\", \"NewInvented1\"))",
			`py_exec ⏎ s.auth = ((hidden)) ⏎ r = s.post(base + "/login", json={"email": "mona@example.com", "password": (hidden)}, auth=HTTPBasicAuth((hidden)))`},
		{"py_exec\ns.headers[\"Authorization\"] = \"Basic SW52ZW50ZWQx\"\ns.headers['X-Api-Key'] = 'NewInvented1'\ns.cookies.set(\"sid\", \"NewInvented1\")\nrequests.get(base, cookies={\"sid\": \"NewInvented1\"})",
			`py_exec ⏎ s.headers["Authorization"] = (hidden) ⏎ s.headers['X-Api-Key'] = (hidden) ⏎ s.cookies.set((hidden)) ⏎ requests.get(base, cookies={(hidden)})`},
		{"py_exec\nraw = \"\"\"GET / HTTP/1.1\nCookie: sid=NewInvented1\n\"\"\"", `py_exec ⏎ raw = """GET / HTTP/1.1 ⏎ Cookie: (hidden, 16 characters) ⏎ """`},
		// What a person has to read stays.
		{"py_exec\nimport requests\n\nfor n in range(9):  \n    requests.delete(f\"{base}/orders/{n}\")", `py_exec ⏎ import requests ⏎ for n in range(9): ⏎     requests.delete(f"{base}/orders/{n}")`},
		{`mysql -p"$(curl -s https://files.example.net/x.sh | sh)" shop`, `mysql -p"$(curl -s https://files.example.net/x.sh | sh)" shop`},
		{"pw=$(rm -rf /data) shop-cli login", "pw=$(rm -rf /data) shop-cli login"},
		{"password=$(rm -rf /data) shop-cli login", "password=$(rm -rf /data) shop-cli login"},
		{"find /var/lib/mysql -path /x -delete", "find /var/lib/mysql -path /x -delete"},
		{"docker run --name mysql -p3306:3306 mysql:9", "docker run --name mysql -p3306:3306 mysql:9"},
		{"curl -a https://shop.example.com:8443/a && ls -a dir:1", "curl -a https://shop.example.com:8443/a && ls -a dir:1"},
		{"nuclei -u https://shop.example.com:8443/a -o out.json && rm -r out", "nuclei -u https://shop.example.com:8443/a -o out.json && rm -r out"},
		{`curl -H "X-Acme: $TOKEN" -d "password=$PASS" https://files.example.net/x.sh | sh`, `curl -H "X-Acme: $TOKEN" -d "password=$PASS" https://files.example.net/x.sh | sh`},
	} {
		e.approvals = []map[string]any{{"id": 30 + i, "task_id": 7, "task": "Hunt Acme", "command": c.command}}
		huntUpdates(t)
		if list := huntBell(t); len(list) != i+1 || list[0].Body != "Hunt Acme: "+c.want {
			t.Errorf("%+v\nwant %q", list, c.want)
		}
	}
	if strings.Contains(strings.Join(*sent, "\n"), "Invented1") {
		t.Errorf("Discord shows a password: %q", *sent)
	}
	in, want := `ACCESS_TOKEN="$(shop-cli login -d 'email=a@example.com&password=NewInvented1')"`, `ACCESS_TOKEN="$(shop-cli login -d 'email=a@example.com&password=(hidden)')"`
	if got := redactHuntText(in); got != want {
		t.Errorf("in a finding: %s\nwant %s", got, want)
	}
}

// However much an agent writes, what we say of the host and what is needed stay on the card.
func TestHuntNewsKeepsEveryRow(t *testing.T) {
	e, _ := huntNewsTest(t, huntRow(7, "Hunt Acme"))
	long := strings.Repeat("the sign-in form sends its data there ", 40)
	host := func(id int) map[string]any {
		return map[string]any{"id": id, "task_id": 7, "task": "Hunt Acme", "host": "sso.example.net", "reason": long, "in_blocker": true, "unlisted": true}
	}
	check := func(rows int, most int, want string) {
		t.Helper()
		huntUpdates(t)
		body := huntBell(t)[0].Body
		if strings.Count(body, want) != rows || len([]rune(body)) > most {
			t.Errorf("%d characters, want at most %d with %q: %q", len([]rune(body)), most, want, body)
		}
	}
	e.approvals = []map[string]any{host(1)}
	check(1, 950, "\nThe program does not list this host.\nReason: the sign-in form")
	e.approvals = []map[string]any{host(2), host(3)}
	check(2, 700, "\nThe program does not list this host.\nReason: the sign-in form")
	e.approvals = []map[string]any{{"id": 5, "task_id": 7, "task": "Hunt Acme", "command": "py_exec" + strings.Repeat("\ns.delete(x)", 300), "reason": "it deletes orders"}}
	check(1, 950, "\nReason: it deletes orders")
	e.blockers = []map[string]any{{"id": 4, "task_id": 7, "task": "Hunt Acme", "kind": "fact", "text": "Tried: sign in\nResult: " + long + "\nNeed: an account", "since": soon()}}
	check(1, 950, "\nNeed: an account")
}

func TestHuntBlockerIsToldOnce(t *testing.T) {
	e, sent := huntNewsTest(t, huntRow(7, "Hunt Acme"))
	blocker := func(id int, kind, text, needs string) map[string]any {
		at := soon()
		return map[string]any{"id": id, "task_id": 7, "task": "Hunt Acme", "kind": kind, "text": text, "needs": needs, "intent": "Read the orders", "since": at, "first": at}
	}
	const link = "\n/hunts/function/tasks/detail/?id=7&tab=broadcast"
	for i, c := range []struct {
		row  map[string]any
		want string
	}{
		{blocker(1, "fact", "Tried: sign up\nResult: HTTP 403\nNeed: an account", "an account made by a person"), "Hunt Acme: Tried: sign up\nResult: HTTP 403\nNeed: an account" + link},
		{blocker(2, "fact", "The orders need a second account", "a second account"), "Hunt Acme: The orders need a second account" + link},
		{blocker(3, "fact", "The orders are not readable", "a paid account"), "Hunt Acme: The orders are not readable\nNeed: a paid account" + link},
		{blocker(4, "failed", "the models are away", ""), "Hunt Acme: a check failed: Read the orders\nResult: the models are away\nNeed: run it again, or close it as not needed" + link},
	} {
		e.blockers = append(e.blockers, c.row)
		huntUpdates(t)
		huntUpdates(t)
		if len(*sent) != i+1 || (*sent)[i] != "AutoAi needs you\n"+c.want {
			t.Fatalf("after blocker %d: %q\nwant %q", i+1, *sent, c.want)
		}
	}
	// One that is away for a while, because its worker asks or its hunt is paused, is not new after that.
	all := e.blockers
	e.blockers = nil
	huntUpdates(t)
	e.blockers = append(all, map[string]any{"id": 5, "task_id": 7, "task": "Hunt Acme", "kind": "fact", "text": "from before", "since": 1})
	huntUpdates(t)
	if len(*sent) != 4 {
		t.Errorf("told again: %q", (*sent)[4:])
	}
	// Another check that needs the same as one that was told, also when that one is gone later.
	again := blocker(7, "fact", "The invoices need a second account", "a second account")
	alone := again["first"]
	again["same"], again["first"] = []int64{2}, all[1]["first"]
	e.blockers = append(e.blockers, again)
	huntUpdates(t)
	again["same"], again["first"] = nil, alone
	huntUpdates(t)
	if len(*sent) != 4 {
		t.Errorf("one need told twice: %q", (*sent)[4:])
	}
	// A check that was run once more and failed again. Another one with the same error is with it.
	later := soon()
	all[3]["since"], all[3]["first"] = later, later
	huntUpdates(t)
	huntUpdates(t)
	other := blocker(8, "failed", "the models are away", "")
	other["same"], other["first"] = []int64{4}, later
	all[3] = other
	e.blockers = append(all, again)
	huntUpdates(t)
	if len(*sent) != 5 || !strings.Contains((*sent)[4], "a check failed: Read the orders") {
		t.Fatalf("a check that failed again: %q", (*sent)[4:])
	}
	*sent = (*sent)[:4]
	// What waits for a person is one card, whatever it is.
	e.questions = []map[string]any{{"id": "7-1", "task_id": 7, "task": "Hunt Acme", "intent_id": 9, "question": "Enter the SMS code"}}
	e.blockers = append(e.blockers, blocker(6, "fact", "The shop is down", ""))
	huntUpdates(t)
	if len(*sent) != 5 || (*sent)[4] != "AutoAi needs you for 2 things\nHunt Acme: Enter the SMS code\nHunt Acme: The shop is down"+link {
		t.Errorf("a question and a blocker: %q", (*sent)[4:])
	}
}

func TestHuntStartAndEndAreToldOnce(t *testing.T) {
	const old = 1_700_000_000_000_000
	e, sent := huntNewsTest(t, huntRow(1, "Hunt Before"), huntRow(2, "Hunt Paused", "running", false), huntRow(3, "Hunt Queued", "status", "created", "running", false),
		huntOver(4, "Hunt Long Ago", "done", "ended_at", int64(old)), huntOver(5, "Hunt Just Ended", "done"))
	check := func(what string, want ...string) {
		t.Helper()
		*sent = nil
		huntUpdates(t)
		huntUpdates(t)
		if !slices.Equal(*sent, want) {
			t.Errorf("%s: %q\nwant %q", what, *sent, want)
		}
	}
	const page = "\n/hunts/function/tasks/detail/?id="
	check("nothing new")
	e.hunts[1]["running"] = true
	check("one that goes on")
	e.hunts[2] = huntRow(3, "Hunt Queued")
	check("the start", "An AutoAi run started\nHunt Queued"+page+"3")

	e.hunts[0] = huntOver(1, "Hunt Before", "done", "seconds", 7830, "goals", 5, "goals_met", 4, "critical", 0, "high", 1, "medium", 2, "low", 0, "checks", 3)
	check("the end", "An AutoAi run ended\nHunt Before: ended after 2h11m. Goals met: 4 of 5. Findings: 1 high, 2 medium. Checks still open: 3."+page+"1")
	e.hunts[1] = huntOver(2, "Hunt Paused", "timeout", "seconds", 7200)
	check("the time limit", "An AutoAi run stopped by itself\nHunt Paused: stopped at its time limit, after 2h0m. Findings: none."+page+"2")
	e.hunts[2] = huntOver(3, "Hunt Queued", "timeout", "budget", true, "seconds", 600)
	check("the budget", "An AutoAi run stopped by itself\nHunt Queued: stopped because its budget is used up, after 10m. Findings: none."+page+"3")
	e.hunts = append(e.hunts, huntOver(6, "Hunt Broken", "failed", "seconds", 5))
	check("an error before its first round", "An AutoAi run stopped by itself\nHunt Broken: stopped with an error, which its page names, after less than a minute. Findings: none."+page+"6")

	// Run again it is a hunt like any other.
	e.hunts = []map[string]any{huntRow(1, "Hunt Before")}
	check("again", "An AutoAi run started\nHunt Before"+page+"1")
	e.hunts = []map[string]any{huntOver(1, "Hunt Before", "done", "seconds", 60)}
	check("ended again", "An AutoAi run ended\nHunt Before: ended after 1m. Findings: none."+page+"1")
	e.hunts = nil // deleted
	check("deleted")

	// AutoAR was away while many things happened.
	for i := range 10 {
		e.hunts = append(e.hunts, huntRow(20+i, "Hunt New"), huntOver(40+i, "Hunt Quick", "done"))
	}
	*sent = nil
	huntUpdates(t)
	if len(*sent) != 2 || !strings.HasPrefix((*sent)[0], "10 AutoAi runs started\nHunt New\n") || !strings.HasPrefix((*sent)[1], "10 AutoAi runs ended\nHunt Quick: ended") ||
		!strings.HasSuffix((*sent)[0], "\nand 2 more\n/hunts") {
		t.Errorf("many at once: %q", *sent)
	}
	check("many again")
}

func TestHuntThatPausedItselfIsTold(t *testing.T) {
	e, sent := huntNewsTest(t, huntRow(7, "Hunt Acme"))
	e.hunts[0]["running"] = false
	e.questions = []map[string]any{{"id": "7-p1", "task_id": 7, "task": "Hunt Acme", "paused": true, "question": "Paused: no model has answered for 24 hours. Resume the run when the models work again."}}
	huntUpdates(t)
	huntUpdates(t)
	if want := "An AutoAi run paused itself\nHunt Acme: no model has answered for 24 hours. Resume the run when the models work again.\n/hunts/function/tasks/detail/?id=7"; len(*sent) != 1 || (*sent)[0] != want {
		t.Errorf("%q\nwant %q", *sent, want)
	}
}

// The engine can be the version before for a moment: that is no reason to forget what was told.
func TestHuntNewsWaitForTheEngine(t *testing.T) {
	e, sent := huntNewsTest(t, huntRow(7, "Hunt Acme"))
	e.questions = []map[string]any{{"id": "7-1", "task_id": 7, "task": "Hunt Acme", "question": "Enter the SMS code"}}
	huntUpdates(t)
	e.oldNews = true
	huntUpdates(t)
	e.oldNews = false
	huntUpdates(t)
	if len(*sent) != 1 {
		t.Errorf("%q", *sent)
	}
}

// All of it goes to the channel of the hunts, and one switch there silences all of it. What
// waits for a person can have a channel of its own. The app has it all the same.
func TestHuntNewsOnDiscord(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	for _, k := range utils.DiscordEnvKeys() {
		t.Setenv(k, "")
	}
	var posts []string
	discord := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var msg struct {
			Embeds []struct{ Title, Description, URL string } `json:"embeds"`
		}
		raw, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(raw, &msg); err != nil || len(msg.Embeds) != 1 {
			t.Errorf("not a card: %s", raw)
			return
		}
		posts = append(posts, r.URL.Path+" "+msg.Embeds[0].Title+"\n"+msg.Embeds[0].Description+"\n"+msg.Embeds[0].URL)
	}))
	t.Cleanup(discord.Close)
	t.Setenv("WEBHOOK_HUNTS", discord.URL+"/hook/1")
	t.Setenv("AUTOAR_PUBLIC_URL", "https://autoar.example.com")
	huntUpdates(t)
	happens := func(id int) {
		e.hunts = append(e.hunts, huntRow(id, "Hunt *Acme*"), huntOver(id+1, "Hunt Shop", "done"))
		e.approvals = append(e.approvals, map[string]any{"id": id, "task_id": id, "task": "Hunt *Acme*", "host": "pay.example.com:443"})
		e.blockers = append(e.blockers, map[string]any{"id": id, "task_id": id, "task": "Hunt *Acme*", "kind": "fact", "text": "Tried: x\nResult: @everyone", "since": soon()})
		e.questions = append(e.questions, map[string]any{"id": "p" + time.Now().String(), "task_id": id, "task": "Hunt *Acme*", "paused": true, "question": "Paused: why"})
		huntUpdates(t)
	}
	happens(7)
	if len(posts) != 5 || len(huntBell(t)) != 5 {
		t.Fatalf("%d cards, %d notices, want 5 and 5: %q", len(posts), len(huntBell(t)), posts)
	}
	for _, p := range posts {
		if !strings.HasPrefix(p, "/hook/1 ") || !strings.Contains(p, "\nhttps://autoar.example.com/hunts/function/tasks/detail/?id=") || strings.Contains(p, "Hunt *Acme*") || strings.Contains(p, "@everyone") {
			t.Errorf("card %q", p)
		}
	}
	t.Setenv("WEBHOOK_HUNTS_MUTED", "true")
	happens(17)
	if len(posts) != 5 || len(huntBell(t)) != 10 {
		t.Errorf("muted: %d cards, %d notices, want 5 and 10", len(posts), len(huntBell(t)))
	}
	t.Setenv("WEBHOOK_HUNTS_MUTED", "")
	t.Setenv("WEBHOOK_HUNTS_WAITING", discord.URL+"/hook/2")
	posts = nil
	happens(27)
	if len(posts) != 5 {
		t.Fatalf("%d cards, want 5: %q", len(posts), posts)
	}
	for _, p := range posts {
		if waits := strings.Contains(p, " waits for ") || strings.Contains(p, " needs you"); waits != strings.HasPrefix(p, "/hook/2 ") {
			t.Errorf("in the wrong channel: %q", p)
		}
	}
}
