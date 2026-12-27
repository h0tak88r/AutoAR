package server

import (
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/intercept"
)

// linkedSignIns knows the sign-ins of linked browsers that agents were given, by hunt and
// account, as hashes. The delete check asks which account a recorded request was sent as: the
// operator linked it to have it tested, so the hunt may change what is its own. After a restart it is
// known again as soon as an agent asks for the sign-in.
type linkedSignIns struct {
	mu     sync.Mutex
	byTask map[int64]map[string]map[[sha256.Size]byte]bool
}

// linkedValuesMax is for each account. A sign-in that is renewed has new values every time.
const linkedValuesMax = 5000

func cookieSum(pair string) [sha256.Size]byte {
	return sha256.Sum256([]byte("cookie " + strings.TrimSpace(pair)))
}

func bearerSum(value string) [sha256.Size]byte {
	return sha256.Sum256([]byte("authorization " + strings.TrimSpace(value)))
}

// keep notes an answer of AutoAR to browser_session.
func (l *linkedSignIns) keep(taskID int64, answer json.RawMessage) {
	var out struct {
		Sessions []struct {
			Account string `json:"account"`
			Cookies []struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			} `json:"cookies"`
			Authorization string `json:"authorization"`
		} `json:"sessions"`
	}
	if json.Unmarshal(answer, &out) != nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, one := range out.Sessions {
		if l.byTask == nil {
			l.byTask = map[int64]map[string]map[[sha256.Size]byte]bool{}
		}
		if l.byTask[taskID] == nil {
			l.byTask[taskID] = map[string]map[[sha256.Size]byte]bool{}
		}
		sums := l.byTask[taskID][one.Account]
		if sums == nil || len(sums) > linkedValuesMax {
			sums = map[[sha256.Size]byte]bool{}
			l.byTask[taskID][one.Account] = sums
		}
		for _, k := range one.Cookies {
			pair := k.Name + "=" + k.Value
			if k.Name == "" {
				pair = k.Value
			}
			sums[cookieSum(pair)] = true
		}
		if one.Authorization != "" {
			sums[bearerSum(one.Authorization)] = true
		}
	}
}

// plainHeaderRe names the headers that say nothing about who asks. With any other one, such
// as X-Uid, an answer may be about somebody else.
var plainHeaderRe = regexp.MustCompile(`(?i)^(?:host|user-agent|accept(?:-[a-z]+)?|sec-(?:ch-ua.*|fetch-[a-z]+|gpc)|referer|origin|content-(?:type|length|encoding|language)|` +
	`cache-control|pragma|connection|proxy-connection|keep-alive|te|priority|dnt|upgrade-insecure-requests|if-none-match|if-modified-since|x-requested-with|(?:x-)?(?:csrf|xsrf)-?token)$`)

// account names the linked browser whose sign-in, and nothing else that can say who asks, is
// in h. A cookie that the browser did not have counts as something else. program is what the
// program demands of every request.
func (l *linkedSignIns) account(taskID string, h http.Header, program intercept.Identity) string {
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil {
		return ""
	}
	var sums [][sha256.Size]byte
	signsIn := false
	for name, values := range h {
		switch strings.ToLower(name) {
		case "cookie":
			for _, v := range values {
				signsIn = signsIn || len(headerSecrets(name, v)) > 0
				for pair := range strings.SplitSeq(v, ";") {
					if strings.TrimSpace(pair) != "" {
						sums = append(sums, cookieSum(pair))
					}
				}
			}
		case "authorization":
			for _, v := range values {
				signsIn = true
				sums = append(sums, bearerSum(v))
			}
		default:
			if !plainHeaderRe.MatchString(name) && !slices.ContainsFunc(program.Headers, func(e intercept.IdentityHeader) bool {
				return strings.EqualFold(e.Name, name) && slices.Equal(values, []string{e.Value})
			}) {
				return ""
			}
		}
	}
	if !signsIn {
		return ""
	}
	l.mu.Lock()
	defer l.mu.Unlock()
next:
	for account, known := range l.byTask[id] {
		for _, sum := range sums {
			if !known[sum] {
				continue next
			}
		}
		return account
	}
	return ""
}
