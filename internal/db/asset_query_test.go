package db

import (
	"errors"
	"strings"
	"testing"
)

func TestAssetSearchSaysWhatIsWrongAndWhere(t *testing.T) {
	deep := strings.Repeat("(", assetSearchDepth+1) + "a" + strings.Repeat(")", assetSearchDepth+1)
	for _, c := range []struct {
		q, message string
		at         int
	}{
		{`foo=bar`, `There is no field foo`, 0},
		{`status==200 AND foo=bar`, `There is no field foo`, 16},
		{`status=2xx`, `status needs a number`, 7},
		{`port=-1`, `port needs a number`, 5},
		{`port==99999999999`, `port needs a number`, 6},
		{`status=`, `A value is missing after status=`, 7},
		{`status>= AND port=1`, `status needs a number`, 9},
		{`title>5`, `> is only for status and port`, 5},
		{`live=maybe`, `live is true or false`, 5},
		{`live>=true`, `>= is only for status and port`, 4},
		{`=200`, `A field is missing before =`, 0},
		{`a AND`, `The search ends where a term is missing`, 5},
		{`AND a`, `A term is missing before AND`, 0},
		{`a or OR b`, `A term is missing before OR`, 5},
		{`a b`, `Write AND or OR before this, or put the words in quotes`, 2},
		{`(a b)`, `Write AND or OR before this`, 3},
		{`(a OR b`, `This bracket is not closed`, 0},
		{`a OR ()`, `A term is missing before this bracket`, 6},
		{`a)`, `This bracket was never opened`, 1},
		{`title="login`, `This quote is not closed`, 6},
		{`a OR ""`, `There is nothing between the quotes`, 5},
		{"é \x00", `This character cannot be searched for`, 2},
		{deep, `Too many brackets inside each other`, assetSearchDepth},
		{strings.Repeat("a", assetSearchLen+1), `The search is too long`, assetSearchLen},
	} {
		_, err := NewAssetSearch("subdomains", c.q, false, true)
		var bad *AssetSearchError
		if !errors.As(err, &bad) {
			t.Errorf("%q: %v, want %q", c.q, err, c.message)
		} else if !strings.HasPrefix(bad.Message, c.message) || bad.At != c.at {
			t.Errorf("%q: %q at %d, want %q at %d", c.q, bad.Message, bad.At, c.message, c.at)
		}
	}
	for _, q := range []string{"", "  ", "a", `"a b"`, `"and"`, "a and b", "( a )", "((a)OR(b))", "status >= 200 AND Status_Code<300", "https://example.com/?a=b", `title==""`, strings.Repeat("a", assetSearchLen),
		strings.Repeat("(", assetSearchDepth) + "a" + strings.Repeat(")", assetSearchDepth),
		// The examples of the README and of the skill for agents.
		"tech=nginx AND status>=200 AND status<300", "(domain==example.com OR program==acme) AND live=true",
		"root_domain==example.com AND status>=200 AND status<300 AND tech=nginx", "program==acme AND param==redirect_uri"} {
		if _, err := NewAssetSearch("subdomains", q, false, true); err != nil {
			t.Errorf("%q: %v", q, err)
		}
	}
	if _, err := NewAssetSearch("secrets", "", false, true); err == nil {
		t.Error("a list that does not exist is searched")
	}
}

// Whatever is searched for, the SQL is made of our own text: the value only goes into the arguments.
func TestAssetSearchKeepsValuesOutOfTheSQL(t *testing.T) {
	const value = `zq'); DROP TABLE x;--{zq}[zq]?$1`
	for _, tab := range AssetTabs {
		searches := []string{`"` + value + `"`}
		for field := range assetFields {
			if field != "live" && assetFields[field] != "status" && field != "port" {
				searches = append(searches, field+`="`+value+`"`, field+`=="`+value+`"`, field+`!="`+value+`"`)
			}
		}
		for _, q := range searches {
			s, err := NewAssetSearch(tab, q, true, false)
			if err != nil {
				t.Fatalf("%s %s: %v", tab, q, err)
			}
			if strings.Contains(strings.ToLower(s.where), "zq") || strings.Contains(s.where, "DROP") {
				t.Errorf("%s %s: the value is in the SQL: %s", tab, q, s.where)
			}
			if n := strings.Count(s.where, "?"); n != len(s.args) {
				t.Errorf("%s %s: %d places for %d arguments", tab, q, n, len(s.args))
			}
			for _, a := range s.args {
				if !strings.Contains(a.(string), "zq") {
					t.Errorf("%s %s: an argument without the value: %v", tab, q, a)
				}
			}
		}
	}
}

// The number of a search is kept under its key, so two searches that find different rows need two keys.
func TestAssetSearchKeysAreNotShared(t *testing.T) {
	seen := map[string]string{}
	for _, tab := range AssetTabs {
		for _, q := range []string{"", "a", "port==55296", "port==55297", "port>=55296", "status==55296", `domain="a"`, `domain=="a"`, `root_domain=="a"`} {
			s, err := NewAssetSearch(tab, q, false, true)
			if err != nil {
				t.Fatal(err)
			}
			name := tab + " " + q
			if len(s.Key()) > 32 {
				t.Fatalf("%s: a key of %d characters", name, len(s.Key()))
			}
			if other, taken := seen[s.Key()]; taken && len(s.Ignored) == 0 && !(tab == "domains" && strings.Contains(q, "domain==")) {
				t.Errorf("%s and %s share a key", other, name)
			}
			seen[s.Key()] = name
		}
	}
	key := func(tab, q string, private bool) string {
		s, err := NewAssetSearch(tab, q, false, private)
		if err != nil {
			t.Fatal(err)
		}
		return s.Key()
	}
	for _, tab := range []string{"endpoints", "js"} {
		if key(tab, "a", true) == key(tab, "a", false) {
			t.Errorf("%s: members get the number of the admins", tab)
		}
	}
	for range 20 {
		if key("ports", "service=http", true) != key("ports", "service=http", true) {
			t.Fatal("the same search has two keys")
		}
	}
}
