package intercept

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// curl reads options from a config file, and the file can carry the method
// and the body (request = "POST" plus data = "x=1"), so a command line that
// only names the file sends a mutation the flag patterns never see. curl
// also accepts unambiguous abbreviations of its long options (--conf, --jso,
// --upload) and, since 8.3, --expand- forms of the body and method options
// (--expand-data, --expand-json, --expand-request). None of those spellings
// matched the literal --config, --json, --upload-file or --data patterns, so
// they classified as read-only: no baseline gate, no mutation lease, and the
// mutation itself was recorded as the baseline. wget has the same two
// channels: --config names a wgetrc that can set post_data, -e/--execute
// sets one wgetrc command inline, and its long options abbreviate too
// (--post-d, --meth=POST).
func TestClassifyHTTPActionCurlConfigAndAbbreviatedOptions(t *testing.T) {
	t.Parallel()
	cases := []struct {
		command  string
		mutating bool
	}{
		// Config file, every spelling curl accepts.
		{`curl -K /tmp/cfg https://target.lab.local/api`, true},
		{`curl --config /tmp/cfg https://target.lab.local/api`, true},
		{`curl --config=/tmp/cfg https://target.lab.local/api`, true},
		{`curl --conf /tmp/cfg https://target.lab.local/api`, true},
		{`curl --confi /tmp/cfg https://target.lab.local/api`, true},
		{`curl -K/tmp/cfg https://target.lab.local/api`, true},
		{`curl -sK /tmp/cfg https://target.lab.local/api`, true},
		{`curl -sK/tmp/cfg https://target.lab.local/api`, true},
		{`curl -aK /tmp/cfg https://target.lab.local/api`, true},
		{`curlie -K /tmp/cfg https://target.lab.local/api`, true},
		{`curl -K "$CFG" https://target.lab.local/api`, true},
		{`curl --config "$CFG" https://target.lab.local/api`, true},
		{`curl --expand-config /tmp/cfg https://target.lab.local/api`, true},
		// Abbreviated body options.
		{`curl --js '{"x":1}' https://target.lab.local/api`, true},
		{`curl --jso '{"x":1}' https://target.lab.local/api`, true},
		{`curl --up /tmp/payload https://target.lab.local/upload`, true},
		{`curl --upload /tmp/payload https://target.lab.local/upload`, true},
		{`curl --upload-f /tmp/payload https://target.lab.local/upload`, true},
		// Expand forms of the body and method options.
		{`curl --expand-data 'x=1' https://target.lab.local/api`, true},
		{`curl --expand-data-binary 'x=1' https://target.lab.local/api`, true},
		{`curl --expand-data-urlencode 'x=1' https://target.lab.local/api`, true},
		{`curl --expand-json '{"x":1}' https://target.lab.local/api`, true},
		{`curl --expand-form 'f=v' https://target.lab.local/api`, true},
		{`curl --expand-form-string 'f=v' https://target.lab.local/api`, true},
		{`curl --expand-upload-file /tmp/payload https://target.lab.local/upload`, true},
		{`curl --expand-request POST https://target.lab.local/api`, true},
		{`curl -K- https://target.lab.local/api`, true},
		{`curl --config="$CFG" https://target.lab.local/api`, true},
		// wget: config file, inline wgetrc command, abbreviated options.
		{`wget -qO- --config=/tmp/wgetrc https://target.lab.local/api`, true},
		{`wget -qO- --config /tmp/wgetrc https://target.lab.local/api`, true},
		{`wget -qO- --conf=/tmp/wgetrc https://target.lab.local/api`, true},
		{`wget -qO- -e 'post_data = x=1' https://target.lab.local/api`, true},
		{`wget -qO- --execute 'method = POST' https://target.lab.local/api`, true},
		{`wget -qO- --exec 'post_file = /tmp/payload' https://target.lab.local/api`, true},
		{`wget -qO- --post-d 'x=1' https://target.lab.local/api`, true},
		{`wget -qO- --post-f=/tmp/payload https://target.lab.local/api`, true},
		{`wget -qO- --method=POST --body-d 'x=1' https://target.lab.local/api`, true},
		{`wget -qO- --me=POST https://target.lab.local/api`, true},
		{`wget -qO- --meth=POST https://target.lab.local/api`, true},
		{`wget -qO- -epost_data=x=1 https://target.lab.local/api`, true},
		{`wget -qe 'post_data = x=1' -O- https://target.lab.local/api`, true},
		// Read-only forms stay read-only.
		{`curl -s https://target.lab.local/`, false},
		{`curl -s --trace-config time https://target.lab.local/`, false},
		{`curl -s -H 'X-Note: --config' https://target.lab.local/`, false},
		{`curl -s https://target.lab.local/--config`, false},
		{`curl -s -- --config /tmp/cfg https://target.lab.local/`, false},
		{`curl -oK https://target.lab.local/`, false},
		{`curl -s --expand-url https://target.lab.local/`, false},
		{`curl -s --expand-header 'X-A: b' https://target.lab.local/`, false},
		// Ambiguous abbreviations are rejected by curl and send nothing:
		// --con could be --connect-timeout, --j could be
		// --junk-session-cookies.
		{`curl --con /tmp/cfg https://target.lab.local/`, false},
		{`curl --j '{"x":1}' https://target.lab.local/`, false},
		{`wget -qO- https://target.lab.local/`, false},
		{`wget -qO- -e robots=off https://target.lab.local/`, false},
		{`wget -qO- --execute 'method = GET' https://target.lab.local/`, false},
		{`curl -s --expand-request GET https://target.lab.local/`, false},
		{`wget -qO- --me=GET https://target.lab.local/`, false},
		// CodeRabbit round on #2282: attached values that still need
		// expansion are unknown, not the literal prefix.
		{`M=OST; wget -qO- --meth=P"$M" https://target.lab.local/api`, true},
		{`K=data; wget -qO- --execute="post_$K=x=1" https://target.lab.local/api`, true},
		{`M=OST; wget -qO- -e"method = P$M" https://target.lab.local/api`, true},
		{`wget -qO- --execute='robots=off' https://target.lab.local/`, false},
		// curl variables expand inside --expand-request values.
		{`curl --variable m=POST --expand-request '{{m}}' https://target.lab.local/api`, true},
		{`curl --variable m=GET --expand-request '{{m}}' https://target.lab.local/`, true},
		// Option values are consumed by arity: a value that looks like a
		// config option is a filename, and a real config option after a
		// consumed value (including a consumed --) is still detected.
		{`curl -o -K https://target.lab.local/`, false},
		{`curl --output -K https://target.lab.local/`, false},
		{`wget -O --config https://target.lab.local/`, false},
		{`curl -o -- -K /tmp/cfg https://target.lab.local/api`, true},
		{`wget -O -- --config=/tmp/wgetrc https://target.lab.local/api`, true},
		{`curl -o /tmp/out -K /tmp/cfg https://target.lab.local/api`, true},
		{`wget -O /tmp/out --config=/tmp/wgetrc https://target.lab.local/api`, true},
		// wget no-value bundle flags d, r and x precede -e.
		{`wget -de 'post_data=x=1' https://target.lab.local/api`, true},
		{`wget -xe 'post_data=x=1' https://target.lab.local/api`, true},
		{`wget -re 'method=POST' https://target.lab.local/api`, true},
		// wgetrc command names ignore hyphens and underscores.
		{`wget -qO- -e postdata=x=1 https://target.lab.local/api`, true},
		{`wget -qO- -e post-data=x=1 https://target.lab.local/api`, true},
		{`wget -qO- -e postfile=/tmp/payload https://target.lab.local/api`, true},
		{`wget -qO- -e bodydata=x=1 https://target.lab.local/api`, true},
		{`wget -qO- -e body-file=/tmp/payload https://target.lab.local/api`, true},
		{`wget -qO- -e me-thod=POST https://target.lab.local/api`, true},
		{`wget -qO- -e method=GET https://target.lab.local/`, false},
		// An attached expansion is the option value, so the next word is
		// still an option, not the value: -o"$OUT" must not swallow -K,
		// and -e"$COMMAND" is an unknown wgetrc command.
		{`curl -o"$OUT" -K /tmp/cfg https://target.lab.local/api`, true},
		{`wget -O"$OUT" --config /tmp/cfg https://target.lab.local/api`, true},
		{`wget -e"$COMMAND" --config /tmp/cfg https://target.lab.local/api`, true},
		{`wget -qe"$COMMAND" https://target.lab.local/api`, true},
		{`curl -o"$OUT" https://target.lab.local/`, false},
		{`wget -O"$OUT" https://target.lab.local/`, false},
		// The same attached expansion after a long option name
		// (--output"$OUT" with OUT set to "=/tmp/out") must not
		// swallow the next word either.
		{`curl --output"$OUT" -K /tmp/cfg https://target.lab.local/api`, true},
		{`wget --output-document"$OUT" --config /tmp/cfg https://target.lab.local/api`, true},
		{`wget --execute"$COMMAND" https://target.lab.local/api`, true},
		// An attached expansion can also be empty, and then the option
		// consumes the next word instead: with OUT empty, -o takes --
		// as its filename and -K is an option again. Both arities
		// have to be scanned, including mixed ones where only the
		// second of two expansions is empty.
		{`curl -o"$OUT" -- -K /tmp/cfg https://target.lab.local/api`, true},
		{`curl --output"$OUT" -- -K /tmp/cfg https://target.lab.local/api`, true},
		{`wget -O"$OUT" -- --config=/tmp/wgetrc https://target.lab.local/api`, true},
		{`wget --output-document"$OUT" -- --config=/tmp/wgetrc https://target.lab.local/api`, true},
		{`curl -H"$HDR" -- -K /tmp/cfg https://target.lab.local/api`, true},
		{`curl -o"$A" -H"$B" -- -K /tmp/cfg https://target.lab.local/api`, true},
		{`curl -o"$OUT" -- https://target.lab.local/`, false},
		{`wget -O"$OUT" -- https://target.lab.local/`, false},
		{`curl -o"$OUT" -- -s https://target.lab.local/`, false},
		{`wget -O"$OUT" -- -e robots=off https://target.lab.local/`, false},
		// A literal suffix after the expansion keeps the attached
		// value nonempty, so -- still ends the options.
		{`curl -o"$OUT"x -- -K /tmp/cfg https://target.lab.local/`, false},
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

// The same spellings reached through a script argv list, a find -exec child
// and an unparseable command still fail closed, while --config on a program
// that is not an HTTP client sends nothing.
func TestClassifyHTTPActionCurlConfigThroughWrappers(t *testing.T) {
	t.Parallel()
	cases := []struct {
		command  string
		mutating bool
	}{
		{`python3 -c 'import subprocess; subprocess.run(["curl", "-K", "/tmp/cfg", "https://target.lab.local/api"])'`, true},
		{`find /tmp -exec curl -K /tmp/cfg https://target.lab.local/api \;`, true},
		{`grep --config https://target.lab.local/ /tmp/notes`, false},
		// Unparseable shell falls back to the command text and fails closed.
		{`curl -K /tmp/cfg https://target.lab.local/api '`, true},
		// The text fallback matches a bundled -e behind no-value flags,
		// for body and method commands alike, but in -Oe the e is the
		// output filename.
		{`wget -qe post_data=x https://target.lab.local/api '`, true},
		{`wget -qe method=POST https://target.lab.local/api '`, true},
		{`wget -Oe post_data=x https://target.lab.local/ '`, false},
		{`wget -qe robots=off https://target.lab.local/ '`, false},
		// wgetrc keys in the text fallback ignore case and leading,
		// internal and trailing hyphens or underscores, as the argv
		// path does.
		{`wget -e _postdata=x https://target.lab.local/api '`, true},
		{`wget -e postdata_=x https://target.lab.local/api '`, true},
		{`wget -e Post_Data=x https://target.lab.local/api '`, true},
		{`wget -e POSTDATA=x https://target.lab.local/api '`, true},
		{`wget -e Method=POST https://target.lab.local/api '`, true},
		{`wget -e _method_=POST https://target.lab.local/api '`, true},
		{`wget -e Method=GET https://target.lab.local/ '`, false},
		{`wget -e robots=off https://target.lab.local/ '`, false},
		// Option-like text inside a quoted option value is data, not
		// an option, and neither is a consumed filename or an
		// operand after --. A real bundled -e after the header, and
		// one nested in a script string, still count.
		{`python3 -c 'import os; os.system("wget --header=\"X-Note: -qe Post_Data=x\" https://target.lab.local/api")'`, false},
		{`wget --header="X-Note: -qe Post_Data=x" https://target.lab.local/ '`, false},
		{`wget --header "X-Note: -qe Post_Data=x" https://target.lab.local/ '`, false},
		{`wget -O -qe post_data=x https://target.lab.local/ '`, false},
		{`wget -- -qe post_data=x https://target.lab.local/ '`, false},
		{`python3 -c 'import os; os.system("wget -qe post_data=x https://target.lab.local/api")'`, true},
		{`python3 -c 'import os; os.system("wget --header=\"X-Note: hi\" -qe post_data=x https://target.lab.local/api")'`, true},
		// An expanded execute value is unknown in the text fallback
		// too, in every spelling, while literal read-only commands
		// stay read-only.
		{`wget -e"$COMMAND" https://target.lab.local/api '`, true},
		{`wget -e "$COMMAND" https://target.lab.local/api '`, true},
		{`wget --execute="$COMMAND" https://target.lab.local/api '`, true},
		{`wget --execute "$COMMAND" https://target.lab.local/api '`, true},
		{`wget -qe"$COMMAND" https://target.lab.local/api '`, true},
		{`wget --execute="method=GET" https://target.lab.local/ '`, false},
		{`wget --execute="robots=off" https://target.lab.local/ '`, false},
	}
	for _, c := range cases {
		input, _ := json.Marshal(map[string]string{"command": c.command})
		_, mutating := ClassifyHTTPAction("Bash", input, "", "")
		if mutating != c.mutating {
			t.Errorf("%s: mutating = %v, want %v", c.command, mutating, c.mutating)
		}
	}
}

// The wget text fallback reads words, not raw spellings: a command in
// an assignment, in backticks or in JSON text counts, and a quoted
// execute value keeps its spaces.
func TestWgetConfigTextMutating(t *testing.T) {
	t.Parallel()
	cases := []struct {
		text     string
		mutating bool
	}{
		{`CMD='wget -qe post_data=x https://target.lab.local/api'`, true},
		{"`wget -qe post_data=x https://target.lab.local/api`", true},
		{"`wget -e robots=off https://target.lab.local/`", false},
		{`{"command":"wget -qe post_data=x https://target.lab.local/api"}`, true},
		{`wget -e "method = POST" https://target.lab.local/api`, true},
		{`wget -e "method = GET" https://target.lab.local/`, false},
		{`wget --config=/tmp/wgetrc https://target.lab.local/api`, true},
		{`wget --post-d x https://target.lab.local/api`, true},
		{`wget --meth=POST https://target.lab.local/api`, true},
		{`wget --meth=GET https://target.lab.local/`, false},
		{`grep wget /tmp/notes`, false},
		{`wget -Oe post_data=x https://target.lab.local/`, false},
		// A backslash inside a single-quoted option value is literal
		// text, so the next quote closes the value and the option
		// after it is still an option. Escaped quotes that open a
		// nested command string keep their current handling.
		{`wget --header 'X: a\' --config cfg https://target.lab.local/api`, true},
		{`wget --header='X: a\' --config cfg https://target.lab.local/api`, true},
		{`wget --header 'X: a\' https://target.lab.local/`, false},
		{`wget --header "X: a" --config cfg https://target.lab.local/api`, true},
		{`os.system(\'wget -qe post_data=x https://target.lab.local/api\')`, true},
		{`os.system(\'wget -e robots=off https://target.lab.local/\')`, false},
		// Each wget word in a segment is a candidate, option values
		// are consumed by arity, and a separator ends the segment.
		{`wget wget wget --config cfg https://target.lab.local/api`, true},
		{`wget -O wget --config cfg https://target.lab.local/api`, true},
		{`wget --header --config https://target.lab.local/`, false},
		{`wget -O --config https://target.lab.local/; echo done`, false},
		{`wget -O x; wget https://target.lab.local/`, false},
		{`wget -O"$OUT" -- --config=cfg https://target.lab.local/api`, true},
		// A wget word after an unconsumed -- is an operand, not a new
		// command candidate, so its --config is an operand too. A --
		// consumed as an option value does not end the options.
		{`wget -- wget --config cfg https://target.lab.local/`, false},
		{`wget -- x wget --config cfg https://target.lab.local/`, false},
		{`wget -O -- wget --config cfg https://target.lab.local/api`, true},
		{`wget --header -- wget --config cfg https://target.lab.local/api`, true},
		// An ordinary assignment holding a read-only command stays
		// read-only.
		{`CMD='wget -e robots=off https://target.lab.local/'`, false},
		// The curl text form reads the same option boundaries: a
		// method spelling inside a header value is data, an actual
		// expanded method option fails closed, and a command held
		// in an assignment counts.
		{`curl -H "X-Note: -X $METHOD" https://target.lab.local/`, false},
		{`curl -X $METHOD https://target.lab.local/api`, true},
		{`curl -XP"$M" https://target.lab.local/api`, true},
		{`curl --request=$1 https://target.lab.local/api`, true},
		{`curl --request=GET https://target.lab.local/`, false},
		{`CMD='curl -K /tmp/cfg https://target.lab.local/api'`, true},
		{`CMD='curl -s https://target.lab.local/'`, false},
		// Adjacent comma bracket globs are one shell word that
		// can expand to POST, not four list literals. A JSON
		// argv array still delimits its elements.
		{`curl -X [P,][O,][S,][T,] https://target.lab.local/api`, true},
		{`subprocess.run(["curl", "-X", "GET", "https://target.lab.local/"])`, false},
		// Comment text is not a command candidate, and a
		// length expansion does not hide the options after it.
		{"curl https://target.lab.local/\n# curl -X $METHOD https://target.lab.local/api", false},
		{`curl ${#A} -X POST https://target.lab.local/api`, true},
		// A double-slash executable path is still the client;
		// a protocol-relative download target is not.
		{`//usr/bin/curl -X "$M" https://target.lab.local/api`, true},
		{`wget //target.lab.local/curl -X $DIR https://target.lab.local/`, false},
		{"# curl -X $METHOD\ncurl -X POST https://target.lab.local/api", true},
		{`curl ${#A} https://target.lab.local/ # curl -X $METHOD`, false},
		{`x=[[1,2],[3,4]]; curl -X GET https://target.lab.local/`, false},
	}
	for _, c := range cases {
		if got := configFileTextMutating(c.text); got != c.mutating {
			t.Errorf("%s: mutating = %v, want %v", c.text, got, c.mutating)
		}
	}
}

// Repeated wget words in one segment share one scan of the segment:
// copying and rescanning the suffix after every wget word is quadratic
// in script text such as print("wget wget ...").
func TestWgetConfigTextMutatingRepeatedWgetWords(t *testing.T) {
	text := strings.Repeat("wget ", 2000)
	if configFileTextMutating(text) {
		t.Fatal("repeated wget words with no options classified mutating")
	}
	allocs := testing.AllocsPerRun(1, func() {
		configFileTextMutating(text)
	})
	// One shared segment scan allocates a small constant per word
	// (the tokenizer's token text and the step continuation); a
	// suffix copy and rescan per wget word allocates per word pair.
	if allocs > 3*2000 {
		t.Fatalf("configFileTextMutating on 2000 wget words allocated %.0f times, want one shared segment scan", allocs)
	}
}

// Nested assignments are read only to a small depth: a token such as
// a=a=...=wget would otherwise retokenize a suffix one name= shorter at
// each level, quadratic in the token length. Past the bound the text
// fails closed.
func TestWgetConfigTextMutatingDeepNestedAssignment(t *testing.T) {
	t.Parallel()
	text := strings.Repeat("a=", 64) + "wget"
	if !configFileTextMutating(text) {
		t.Fatal("deeply nested assignment classified read-only, want fail closed")
	}
}

// A long --expand-expand- chain is an operand after -- and stays
// read-only, and repeated expand- prefixes still resolve to the plain
// option when they are options.
func TestWgetConfigTextMutatingLongExpandChain(t *testing.T) {
	t.Parallel()
	chain := "--" + strings.Repeat("expand-", 2000) + "request"
	if configFileTextMutating("wget -- " + chain + " https://target.lab.local/") {
		t.Fatal("long expand chain after -- classified mutating")
	}
	if !longOptionTakesValue(curlOptions, strings.Repeat("expand-", 2000)+"request") {
		t.Fatal("repeated expand- prefixes no longer resolve to request")
	}
	if !longOptionTakesValue(curlOptions, strings.Repeat("expand-", 2000)+"data") {
		t.Fatal("repeated expand- prefixes no longer resolve to data")
	}
	if longOptionTakesValue(wgetOptions, strings.Repeat("expand-", 2000)+"quiet") {
		t.Fatal("repeated expand- prefixes resolved a flag as a value option")
	}
}

// A config-file POST is refused for a missing baseline instead of being
// recorded as the read-only baseline for the host.
func TestStatefulGuardRefusesCurlConfigWithoutBaseline(t *testing.T) {
	t.Parallel()
	g := NewStatefulTargetGuard()
	ctx := WithStatefulActor(WithStatefulGuard(context.Background(), g), "task-1", 1)
	input := json.RawMessage(`{"command":"curl -K /tmp/cfg https://target.lab.local/api"}`)
	if err := CheckStatefulTool(ctx, "Bash", input, "", ""); err == nil {
		t.Fatal("a curl config-file request was allowed with no baseline")
	}
	RecordStatefulReadOnly(ctx, "Bash", input, "", "")
	if g.HasBaseline("task-1", "target.lab.local") {
		t.Fatal("a curl config-file request was recorded as the read-only baseline")
	}
}
