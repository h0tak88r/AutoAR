package intercept

import (
	"encoding/json"
	"strings"
	"testing"
)

// An explicit method option whose value only exists at run time
// (curl -X $METHOD, --request=$METHOD) sends whatever the shell expands
// it to, so the guard cannot read it as read-only: no baseline gate and
// no mutation lease would apply to a POST the variable happened to hold.
// wget --method and curl --expand-request already fail closed on an
// unknown value; the plain curl spellings did not.
func TestClassifyHTTPActionExpandedMethodOption(t *testing.T) {
	cases := []struct {
		command  string
		mutating bool
	}{
		{`curl -X $METHOD https://target.lab.local/api`, true},
		{`curl -X$METHOD https://target.lab.local/api`, true},
		{`curl -sX $METHOD https://target.lab.local/api`, true},
		{`curl -X P"$M" https://target.lab.local/api`, true},
		{`curl --request $METHOD https://target.lab.local/api`, true},
		{`curl --request=$METHOD https://target.lab.local/api`, true},
		{`curl --request P"$M" https://target.lab.local/api`, true},
		{`curl --req $METHOD https://target.lab.local/api`, true},
		{`curlie -X $METHOD https://target.lab.local/api`, true},
		{`curl -X"$METHOD" https://target.lab.local/api`, true},
		{`find /tmp -exec curl -X $METHOD https://target.lab.local/api \;`, true},
		// Unparseable shell falls back to the command text and fails closed.
		{`curl -X $METHOD https://target.lab.local/api '`, true},
		{`curl --request=$METHOD https://target.lab.local/api '`, true},
		{`wget -qO- --method $METHOD https://target.lab.local/api`, true},
		{`curl -H "X-HTTP-Method-Override: $METHOD" https://target.lab.local/api`, true},
		// Literal read-only methods stay read-only in every spelling.
		{`curl -X GET https://target.lab.local/`, false},
		{`curl -XGET https://target.lab.local/`, false},
		{`curl -sX HEAD https://target.lab.local/`, false},
		{`curl --request GET https://target.lab.local/`, false},
		{`curl --request=GET https://target.lab.local/`, false},
		{`curl --req GET https://target.lab.local/`, false},
		// A method spelling consumed as another option's value, placed
		// after --, or carried as header text sends no method.
		{`curl -o -X https://target.lab.local/`, false},
		{`curl --output -X https://target.lab.local/`, false},
		{`curl -- -X $METHOD https://target.lab.local/`, false},
		{`curl -H 'X-Note: -X $METHOD' https://target.lab.local/`, false},
		{`grep -X $METHOD https://target.lab.local/ /tmp/notes`, false},
		// CodeRabbit round on #2378: the script-payload and
		// unparseable-text fallbacks read option boundaries too, so a
		// method spelling inside a header value is data, while an
		// actual expanded method option still fails closed in every
		// spelling the parsed path recognises: literal-prefixed
		// (-XP"$M", --request=P$M), positional (--request=$1) and
		// command substitution. Literal read-only methods stay
		// read-only in the fallback as well.
		{`python3 -c 'import os; os.system("curl -H \"X-Note: -X $METHOD\" https://target.lab.local/")'`, false},
		{`python3 -c 'import os; os.system("curl -X $METHOD https://target.lab.local/api")'`, true},
		{`python3 -c 'import os; os.system("curl --request=$1 https://target.lab.local/api")'`, true},
		{`curl -H 'X-Note: -X $METHOD' https://target.lab.local/ '`, false},
		{`curl -XP"$M" https://target.lab.local/api '`, true},
		{`curl --request=P$M https://target.lab.local/api '`, true},
		{`curl --request=$1 https://target.lab.local/api '`, true},
		{`curl -X $1 https://target.lab.local/api '`, true},
		{"curl -X `printf POST` https://target.lab.local/api '", true},
		{`curl --request=GET https://target.lab.local/ '`, false},
		{`curl -XGET https://target.lab.local/ '`, false},
		{`curl --request GET https://target.lab.local/ '`, false},
		// A method override header value that only exists at run time
		// is unknown however the expansion is spelled: command
		// substitution, backticks, a positional parameter or a
		// literal prefix in front of the expansion. Literal
		// read-only overrides stay read-only.
		{`curl -H "X-HTTP-Method-Override: $(printf POST)" https://target.lab.local/api`, true},
		{"curl -H \"X-HTTP-Method-Override: `printf POST`\" https://target.lab.local/api", true},
		{`curl -H "X-HTTP-Method-Override: $1" https://target.lab.local/api`, true},
		{`curl -H 'X-HTTP-Method-Override: P'"$M" https://target.lab.local/api`, true},
		{`curl -H "X-HTTP-Method-Override: P$M" https://target.lab.local/api`, true},
		{`curl -H 'X-HTTP-Method-Override: GET' https://target.lab.local/`, false},
		{`curl -H 'X-HTTP-Method-Override: HEAD' https://target.lab.local/`, false},
		{`curl -H 'X-HTTP-Method-Override: OPTIONS' https://target.lab.local/`, false},
		{`curl -H 'X-HTTP-Method-Override: DELETE' https://target.lab.local/api`, true},
		{`python3 -c 'import os; os.system("curl -H \"X-HTTP-Method-Override: $(printf POST)\" https://target.lab.local/api")'`, true},
		{`curl -H 'X-HTTP-Method-Override: GET' -H 'X-Note: $M' https://target.lab.local/`, false},
		{`python3 -c 'import os; os.system("curl -H \"X-HTTP-Method-Override: DELETE\" https://target.lab.local/api")'`, true},
		// A raw request written with escaped line endings ends the
		// override value at the escape, so a POST override is seen
		// and a GET override stays read-only.
		{`printf 'GET / HTTP/1.1\r\nHost: target.lab.local\r\nX-HTTP-Method-Override: POST\r\n\r\n' | openssl s_client -quiet -connect target.lab.local:443`, true},
		{`printf 'GET / HTTP/1.1\r\nHost: target.lab.local\r\nX-HTTP-Method-Override: GET\r\n\r\n' | openssl s_client -quiet -connect target.lab.local:443`, false},
		{`printf 'GET / HTTP/1.1\nHost: target.lab.local\nX-HTTP-Method-Override: DELETE\n\n' | openssl s_client -quiet -connect target.lab.local:443`, true},
		// Adjacent quoted and unquoted segments are one shell word,
		// so the complete override value is classified: an
		// expansion in a later segment is unknown, a literal method
		// split across segments still counts, and a split literal
		// read-only method stays read-only.
		{`curl -H "X-HTTP-Method-Override: ""$METHOD" https://target.lab.local/api`, true},
		{`curl -H "X-HTTP-Method-Override: "P"$M" https://target.lab.local/api`, true},
		{`curl -H "X-HTTP-Method-Override: ""POST" https://target.lab.local/api`, true},
		{`curl -H "X-HTTP-Method-Override: "PO"ST" https://target.lab.local/api`, true},
		{`curl -H "X-HTTP-Method-Override: "G"ET" https://target.lab.local/`, false},
		// An unquoted glob in a method value expands to whatever
		// filenames match, so it is unknown in the text fallback
		// exactly as in the parsed path. A quoted glob is literal
		// text and a literal read-only method stays read-only.
		{`curl -X P* https://target.lab.local/api '`, true},
		{`curl -X P? https://target.lab.local/api '`, true},
		{`curl --request=P* https://target.lab.local/api '`, true},
		{`curl -X 'P*' https://target.lab.local/api '`, false},
		{`curl -H X-HTTP-Method-Override:P* https://target.lab.local/api`, true},
		{`curl -H "X-HTTP-Method-Override: P*" https://target.lab.local/api`, false},
		// CodeRabbit round on #2378: the quote that encloses the
		// header name also encloses the start of its value, so a
		// closing header quote is not an opening value quote that
		// swallows the URL. Both spellings pass a literal POST
		// override; the literal GET forms stay read-only.
		{`curl -H "X-HTTP-Method-Override: "POST https://target.lab.local/api`, true},
		{`curl -H 'X-HTTP-Method-Override: POST'"" https://target.lab.local/api`, true},
		{`curl -H "X-HTTP-Method-Override: "GET https://target.lab.local/`, false},
		{`curl -H 'X-HTTP-Method-Override: GET'"" https://target.lab.local/`, false},
		// An unquoted bracket glob expands like * and ? do, in the
		// override value and in a method word in the text
		// fallback. A quoted bracket glob is literal text, and a
		// JSON argv array still reads as the command it names.
		{`curl -H X-HTTP-Method-Override:P[O]ST https://target.lab.local/api`, true},
		{`curl -X P[O]ST https://target.lab.local/api '`, true},
		{`curl -X 'P[O]ST' https://target.lab.local/api '`, false},
		{`python3 -c 'import subprocess; subprocess.run(["curl", "-X", "POST", "https://target.lab.local/api"])'`, true},
		{`python3 -c 'import subprocess; subprocess.run(["curl", "-X", "GET", "https://target.lab.local/"])'`, false},
		// A curl word consumed as a wget option value is a file
		// name, not a command, so the text fallback must not scan
		// it as one. A curl behind a wrapper option still counts.
		{`wget -O curl -X "$DIR" https://target.lab.local/ '`, false},
		{`xargs -I{} curl -X $M https://target.lab.local/api`, true},
		{`xargs -I{} curl -X $M https://target.lab.local/api '`, true},
		// A quoted glob after a value prefix is literal text; the
		// unquoted spelling stays unknown.
		{`curl --request=G"*" https://target.lab.local/ '`, false},
		{`curl --request=G* https://target.lab.local/api '`, true},
		// A Python headers dict value ends at its closing quote:
		// the neighboring entry is not part of the override, with
		// or without a space after the comma.
		{`python3 -c 'import requests; requests.get("https://target.lab.local/",headers={"X-HTTP-Method-Override":"GET","X-Note":"$M"})'`, false},
		{`python3 -c 'import requests; requests.get("https://target.lab.local/",headers={"X-HTTP-Method-Override":"POST","X-Note":"$M"})'`, true},
		// The enclosing-quote reading also sees an unquoted glob
		// segment after the closing header quote, while a quoted
		// bracket glob in the override or the method stays
		// literal.
		{`curl -H "X-HTTP-Method-Override: "P* https://target.lab.local/api`, true},
		{`curl -H 'X-HTTP-Method-Override: P[O]ST' https://target.lab.local/ '`, false},
		{`curl --request='P[O]ST' https://target.lab.local/ '`, false},
		// Consumption works through a long option and in the
		// other direction too. An expansion that may be empty
		// leaves the curl word reachable as an option position,
		// so it stays a candidate and fails closed.
		{`wget --output-document curl -X "$DIR" https://target.lab.local/ '`, false},
		{`curl -o wget --method "$M" https://target.lab.local/ '`, false},
		{`wget -O"$OUT" curl -X $M https://target.lab.local/api '`, true},
		// A quoted header name alone is shell concatenation, not a
		// dict entry: "X-HTTP-Method-Override":"$METHOD" passes the
		// expanded value, so it is unknown. The literal GET and
		// POST spellings classify by their value, and a real dict
		// entry after a neighboring entry keeps its boundary.
		{`curl -H "X-HTTP-Method-Override":"$METHOD" https://target.lab.local/api`, true},
		{`curl -H 'X-HTTP-Method-Override':"$METHOD" https://target.lab.local/api`, true},
		{`curl -H "X-HTTP-Method-Override":"GET" https://target.lab.local/`, false},
		{`curl -H "X-HTTP-Method-Override":"POST" https://target.lab.local/api`, true},
		{`python3 -c 'import requests; requests.get("https://target.lab.local/",headers={"X-Note":"$M","X-HTTP-Method-Override":"GET"})'`, false},
		{`python3 -c 'import requests; requests.get("https://target.lab.local/",headers={"X-Note":"$M","X-HTTP-Method-Override":"POST"})'`, true},
		{`python3 -c 'import requests; requests.get("https://target.lab.local/api",headers={"X-HTTP-Method-Override":METHOD})'`, true},
		// A URL operand ending in /curl or /wget is a download
		// target, not a client command, so the other client's
		// options after it are not read as its method. An
		// executable path still counts as the client.
		{`python3 -c 'import os; os.system("wget https://target.lab.local/curl -X $DIR")'`, false},
		{`python3 -c 'import os; os.system("curl https://target.lab.local/wget --method $M")'`, false},
		{`/usr/bin/curl -X $METHOD https://target.lab.local/api`, true},
		{`/usr/bin/wget --method $M https://target.lab.local/api`, true},
		// A bracket glob with a comma expands in the shell like
		// any other class, in the text fallback and in a script
		// payload. A JSON argv array and a comma list literal
		// still delimit their elements.
		{`curl -X P[O,]ST https://target.lab.local/api '`, true},
		{`python3 -c 'import os; os.system("curl -X P[O,]ST https://target.lab.local/api")'`, true},
		{`python3 -c 'import subprocess; x=[1,2]; subprocess.run(["curl","-X","GET","https://target.lab.local/"])'`, false},
		// A bracket class longer than the scan bound is unknown,
		// not a literal: the shell can still expand it to POST,
		// in the override value and in a method word. A quoted
		// long class stays literal.
		{`curl -H X-HTTP-Method-Override:P[` + strings.Repeat("A", 300) + `O]ST https://target.lab.local/api`, true},
		{`curl -X P[` + strings.Repeat("A", 300) + `O]ST https://target.lab.local/api '`, true},
		{`curl -X 'P[` + strings.Repeat("A", 300) + `O]ST' https://target.lab.local/ '`, false},
		// CodeRabbit round on #2378: a brace group after -H is
		// shell brace expansion building header words, not a
		// dict, so the expanded override value is unknown in
		// both spellings. The literal GET expansion stays
		// read-only, and the neighboring alternative is not
		// part of the override value.
		{`curl -H {"X-HTTP-Method-Override":"$METHOD",unused} https://target.lab.local/api`, true},
		{`curl -H {"X-HTTP-Method-Override":"$METHOD","X-Note":"x"} https://target.lab.local/api`, true},
		{`curl -H {"X-HTTP-Method-Override":"GET","X-Note":"$M"} https://target.lab.local/`, false},
		{`curl -H {unused,"X-HTTP-Method-Override":"$METHOD"} https://target.lab.local/api`, true},
		// Standalone shell concatenation stays on the shell
		// path: the header value is the literal prefix word.
		{`curl -H "X-HTTP-Method-Override":"P" + https://target.lab.local/`, false},
		// A double-slash executable path is still the client in
		// the text fallback, while a protocol-relative or
		// scheme URL ending in /curl is a download target.
		{`//usr/bin/curl -X "$M" https://target.lab.local/api '`, true},
		{`wget //target.lab.local/curl -X $DIR https://target.lab.local/ '`, false},
		{`wget //usr/bin/curl -X $DIR https://target.lab.local/ '`, false},
		// A length expansion is not a comment: the method option
		// after it still counts in the text fallback.
		{`curl ${#A} -X POST https://target.lab.local/api '`, true},
		// Adjacent bracket globs are one shell word that can
		// expand to POST, in the text fallback and parsed. A
		// JSON argv array still delimits its elements.
		{`curl -X [P,][O,][S,][T,] https://target.lab.local/api '`, true},
		{`curl -X [P,][O,][S,][T,] https://target.lab.local/api`, true},
		{`curl -X '[P,][O,][S,][T,]' https://target.lab.local/ '`, false},
	}
	for _, c := range cases {
		input, _ := json.Marshal(map[string]string{"command": c.command})
		hosts, mutating := ClassifyHTTPAction("Bash", input, "", "")
		if len(hosts) != 1 || hosts[0] != "target.lab.local" {
			t.Errorf("%s: hosts = %v, want [target.lab.local]", c.command, hosts)
		}
		if mutating != c.mutating {
			t.Errorf("%s: mutating = %v, want %v", c.command, mutating, c.mutating)
		}
	}
}

// The py_exec path reads the decoded code, so a headers dict there
// gets the same value boundary: a literal GET override followed
// immediately by a neighboring header carrying $M stays read-only,
// and a literal POST override still mutates.
func TestClassifyHTTPActionPyExecOverrideDict(t *testing.T) {
	cases := []struct {
		code     string
		mutating bool
	}{
		{"import requests\nrequests.get(\"https://target.lab.local/\",headers={\"X-HTTP-Method-Override\":\"GET\",\"X-Note\":\"$M\"})", false},
		{"import requests\nrequests.get(\"https://target.lab.local/\",headers={\"X-HTTP-Method-Override\":\"POST\",\"X-Note\":\"$M\"})", true},
		// Concatenated string segments are still the one dict
		// value, and an f-string interpolation is unknown.
		{"import requests\nrequests.get(\"https://target.lab.local/\",headers={\"X-HTTP-Method-Override\":\"PO\"\"ST\"})", true},
		{"import requests\nrequests.get(\"https://target.lab.local/\",headers={'X-HTTP-Method-Override':f\"{M}\",\"X-Note\":\"x\"})", true},
		{"import requests\nrequests.get(\"https://target.lab.local/\",headers={'X-HTTP-Method-Override':'GET','X-Note':'$M'})", false},
		// CodeRabbit round on #2378: punctuation inside a
		// neighboring string is not mapping syntax, so a
		// semicolon or brace there does not change the
		// override classification.
		{"import requests\nrequests.get(\"https://target.lab.local/api\",headers={\"X-Note\":\";\",\"X-HTTP-Method-Override\":\"PO\" \"ST\"})", true},
		{"import requests\nrequests.get(\"https://target.lab.local/api\",headers={\"X-Note\":\"}\",\"X-HTTP-Method-Override\":\"PO\" \"ST\"})", true},
		{"import requests\nrequests.get(\"https://target.lab.local/\",headers={\"X-Note\":\"{\",\"X-HTTP-Method-Override\":\"GET\"})", false},
		// A dict value expression that is not a plain string
		// is unknown and fails closed, even though it does
		// not end at an entry terminator.
		{"import requests\nsuffix = \"OST\"\nrequests.get(\"https://target.lab.local/api\",headers={\"X-HTTP-Method-Override\":\"P\" + suffix})", true},
		// Comment text is not a command: a commented-out
		// expanded method after a GET stays read-only.
		{"import requests\nrequests.get(\"https://target.lab.local/\")\n# curl -X $METHOD https://target.lab.local/api", false},
		{"import requests\nrequests.get(\"https://target.lab.local/\") # curl -X $METHOD", false},
		// A comment between a dict value and its terminator
		// does not turn the literal value into an expression.
		{"import requests\nrequests.get(\"https://target.lab.local/\",headers={\"X-HTTP-Method-Override\":\"GET\" # note\n,\"X-Note\":\"$M\"})", false},
		{"import requests\nrequests.get(\"https://target.lab.local/\",headers = {\"X-HTTP-Method-Override\": \"GET\", \"X-Note\": \"$M\"})", false},
	}
	for _, c := range cases {
		input, _ := json.Marshal(map[string]string{"code": c.code})
		hosts, mutating := ClassifyHTTPAction("py_exec", input, "", "")
		if len(hosts) != 1 || hosts[0] != "target.lab.local" {
			t.Errorf("%s: hosts = %v, want [target.lab.local]", c.code, hosts)
		}
		if mutating != c.mutating {
			t.Errorf("%s: mutating = %v, want %v", c.code, mutating, c.mutating)
		}
	}
}

// Repeated override headers with an unmatched parenthesis must not
// rescan the remaining suffix for every match. The value never
// terminates within the scan bound, so it is unknown and fails
// closed instead of costing quadratic time during classification.
func TestMethodOverrideMutatingRepeatedUnmatchedParen(t *testing.T) {
	text := strings.Repeat("X-HTTP-Method-Override: ( ", 10000)
	if !methodOverrideMutating(text) {
		t.Errorf("repeated unmatched override value: mutating = false, want true (unknown value fails closed)")
	}
	if methodOverrideMutating(strings.Repeat("X-HTTP-Method-Override: GET ", 10000)) {
		t.Errorf("repeated literal GET override: mutating = true, want false")
	}
}

// The dict fallback value scan is bounded the same way: repeated
// quoted header names with a value that never terminates must not
// rescan the remaining suffix for every match, and the unterminated
// value is unknown, so it fails closed.
func TestMethodOverrideMutatingRepeatedDictFallback(t *testing.T) {
	text := strings.Repeat(`"X-HTTP-Method-Override":X`, 10000)
	if !methodOverrideMutating(text) {
		t.Errorf("repeated unterminated dict override value: mutating = false, want true (unknown value fails closed)")
	}
}
