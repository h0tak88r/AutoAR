package intercept

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// The dynamic loader runs the program named after its options, under
// whichever of its names the path carries: ld.so, ld-linux-x86-64.so.2,
// ld-musl-x86_64.so.1 and the rest. The always-allow denylist already
// normalises those names, but the mutation classification never
// stepped past the loader, so a mutating request behind one was
// classified read-only: it needed no baseline, took no mutation
// lease, and its completion could be recorded as the read-only
// baseline for the host.
func TestClassifyHTTPActionDynamicLoader(t *testing.T) {
	cases := []struct {
		name    string
		command string
		want    bool
	}{
		{"ld.so post", `ld.so curl -X POST https://api.example.test/x`, true},
		{"ld-linux path post", `/lib64/ld-linux-x86-64.so.2 curl -X POST https://api.example.test/x`, true},
		{"ld-musl path post", `/lib/ld-musl-x86_64.so.1 curl -d a=1 https://api.example.test/x`, true},
		{"ld.so versioned post", `/lib/ld-2.39.so curl -X DELETE https://api.example.test/x`, true},
		{"library path option post", `ld.so --library-path /tmp/libs curl -X PUT https://api.example.test/x`, true},
		{"library path attached post", `ld.so --library-path=/tmp/libs curl -X PATCH https://api.example.test/x`, true},
		{"preload option post", `ld.so --preload /tmp/hook.so curl -X POST https://api.example.test/x`, true},
		{"argv0 option post", `ld.so --argv0 curl curl -X POST https://api.example.test/x`, true},
		{"inhibit cache post", `ld.so --inhibit-cache curl -X POST https://api.example.test/x`, true},
		{"audit option post", `ld.so --audit /tmp/audit.so curl -d a=1 https://api.example.test/x`, true},
		{"loader shell payload post", `ld.so sh -c 'curl -X POST https://api.example.test/x'`, true},
		{"loader behind a wrapper", `sudo /lib64/ld-linux-x86-64.so.2 curl -X POST https://api.example.test/x`, true},
		{"loader inside a shell payload", `sh -c '/lib64/ld-linux-x86-64.so.2 curl -X POST https://api.example.test/x'`, true},
		{"loader as a find child", `find . -exec /lib64/ld-linux-x86-64.so.2 curl -X POST https://api.example.test/x \;`, true},
		{"loader as a parallel child", `parallel /lib64/ld-linux-x86-64.so.2 curl -X POST https://api.example.test/x ::: a`, true},
		{"loader in a python argv list post", `python3 -c 'import subprocess; subprocess.run(["ld-linux-x86-64.so.2", "curl", "-X", "POST", "https://api.example.test/x"])'`, true},
		{"loader path in a python argv list post", `python3 -c 'import subprocess; subprocess.run(["/lib64/ld-linux-x86-64.so.2", "curl", "-X", "POST", "https://api.example.test/x"])'`, true},
		{"loader in a python argv list read-only", `python3 -c 'import subprocess; subprocess.run(["ld-linux-x86-64.so.2", "curl", "https://api.example.test/x"])'`, false},
		{"ld.so read-only command", `ld.so curl https://api.example.test/x`, false},
		{"ld-linux read-only command", `/lib64/ld-linux-x86-64.so.2 curl https://api.example.test/x`, false},
		{"ld.so list runs no program", `ld.so --list curl -X POST https://api.example.test/x`, false},
		{"ld.so verify runs no program", `ld.so --verify curl -X POST https://api.example.test/x`, false},
		{"ld.so help", `ld.so --help`, false},
		{"loader printed payload", `ld.so echo curl -X POST https://api.example.test/x`, false},
		{"loader mentioned as text", `echo 'ld.so curl -X POST https://api.example.test/x'`, false},
		{"loader without a program", `ld.so --library-path /tmp/libs`, false},
		{"argv0 value is not a client flag", `/lib64/ld-linux-x86-64.so.2 --argv0 --data=foo curl https://api.example.test/x`, false},
		{"argv0 value in a python argv list is not a client flag", `python3 -c 'import subprocess; subprocess.run(["ld-linux-x86-64.so.2", "--argv0", "--data=foo", "curl", "https://api.example.test/x"])'`, false},
		{"wrapper option value is not a client flag", `env NOTE=--data=foo curl https://api.example.test/x`, false},
		{"argv0 with a genuine child body", `ld.so --argv0 worker curl -d body https://api.example.test/x`, true},
		{"argv0 in a python argv list with a genuine child body", `python3 -c 'import subprocess; subprocess.run(["ld-linux-x86-64.so.2", "--argv0", "worker", "curl", "-d", "body", "https://api.example.test/x"])'`, true},
		{"concatenated script flag text still mutates", `python3 -c 'import subprocess; subprocess.run("curl " + "-X POST https://api.example.test/x", shell=True)'`, true},
		{"raw request line in the statement still mutates", `ld.so --argv0 'POST /x HTTP/1.1' curl https://api.example.test/x`, true},
		// A method value that only exists at run time stays unknown
		// when a wrapper sits between the exec wrapper and the
		// client: rendering the unwrapped child must not quote the
		// expansion into a literal method.
		{"wrapped find child expanded method", `find /dev/null -exec sudo curl -X "$METHOD" https://api.example.test/x \;`, true},
		{"loader find child expanded method", `find /dev/null -exec /lib64/ld-linux-x86-64.so.2 curl -X "$METHOD" https://api.example.test/x \;`, true},
		{"wrapped parallel child expanded method", `parallel sudo curl -X "$METHOD" https://api.example.test/x ::: a`, true},
		{"loader parallel child expanded method", `parallel ld.so curl -X "$METHOD" https://api.example.test/x ::: a`, true},
		{"wrapper outside find expanded method", `sudo find /dev/null -exec curl -X "$METHOD" https://api.example.test/x \;`, true},
		{"wrapper outside parallel expanded method", `sudo parallel curl -X "$METHOD" https://api.example.test/x ::: a`, true},
		{"wrapped find child attached expanded method", `find /dev/null -exec sudo curl -X"$METHOD" https://api.example.test/x \;`, true},
		{"wrapped parallel child attached expanded method", `parallel sudo curl --request="$METHOD" https://api.example.test/x ::: a`, true},
		{"wrapped find child glob method", `find /dev/null -exec sudo curl -X P* https://api.example.test/x \;`, true},
		{"wrapped parallel child glob method", `parallel sudo curl -X P* https://api.example.test/x ::: a`, true},
		{"wrapped find child literal method text", `find /dev/null -exec sudo curl -X '$METHOD' https://api.example.test/x \;`, false},
		{"wrapped find child quoted glob method", `find /dev/null -exec sudo curl -X 'P*' https://api.example.test/x \;`, false},
		{"wrapped parallel child read-only", `parallel sudo curl https://api.example.test/x ::: a`, false},
		{"argv0 value in a find child is not a client flag", `find /dev/null -exec ld.so --argv0 --data=foo curl https://api.example.test/x \;`, false},
		// Brace expansion builds the body flag as its own word:
		// {{a},-d=1} expands to {a} and -d=1, {-d,x=1} to -d and
		// x=1. The check must see each expanded word, in a find or
		// parallel child and on the direct path alike. A brace
		// group bash does not expand ({a},-d=1, {}) stays literal.
		{"find child nested brace body", `find . -exec curl {{a},-d=1} https://api.example.test/x \;`, true},
		{"parallel child nested brace body", `parallel curl {{a},-d=1} https://api.example.test/x ::: a`, true},
		{"find child flat brace body", `find . -exec curl {-d,x=1} https://api.example.test/x \;`, true},
		{"parallel child flat brace body", `parallel curl {-d,x=1} https://api.example.test/x ::: a`, true},
		{"direct flat brace body", `curl {-d,x=1} https://api.example.test/x`, true},
		{"direct nested brace body", `curl {{a},-d=1} https://api.example.test/x`, true},
		{"find child unexpanded brace group", `find . -exec curl {a},-d=1 https://api.example.test/x \;`, false},
		{"direct unexpanded brace group", `curl {a},-d=1 https://api.example.test/x`, false},
		{"find child literal empty braces", `find . -exec curl {} https://api.example.test/x \;`, false},
		{"direct literal empty braces", `curl {} https://api.example.test/x`, false},
		// GNU parallel without -q runs its child through a shell
		// that expands the words again, so a quoted glob method
		// is unknown there. With -q the word stays literal.
		{"parallel child quoted glob method second expansion", `parallel sudo curl -X 'P*' https://api.example.test/x ::: a`, true},
		{"parallel quoted child quoted glob method", `parallel -q sudo curl -X 'P*' https://api.example.test/x ::: a`, false},
		{"parallel long quote child quoted glob method", `parallel --quote sudo curl -X 'P*' https://api.example.test/x ::: a`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hosts, mutating := ClassifyHTTPAction("Bash", json.RawMessage(`{}`), tc.command, "")
			if mutating != tc.want {
				t.Fatalf("mutating = %v, want %v for %q", mutating, tc.want, tc.command)
			}
			if tc.want && !slices.Contains(hosts, "api.example.test") {
				t.Fatalf("hosts = %v, want api.example.test for %q", hosts, tc.command)
			}
		})
	}
}

// Brace expansion is bounded per word, so the words past the bound
// are unknown, not absent: a body item or body flag in the remainder
// must not let the retained prefix pass as a complete read-only argv.
// The same completeness rule covers a quoted space inside a brace
// group in a rendered child, which the decoded text alone reparses
// as two words, and a runtime expansion among the expanded words,
// which stays unknown until the shell settles it. Quoted literal
// spellings, an explicit read-only method and offline mode keep
// their read-only verdicts.
func TestClassifyHTTPActionBraceExpansionCompleteness(t *testing.T) {
	q15 := strings.Repeat("q==1,", 15)
	q16 := strings.Repeat("q==1,", 16)
	s15 := strings.Repeat("-s,", 15)
	s16 := strings.Repeat("-s,", 16)
	cases := []struct {
		name    string
		command string
		want    bool
	}{
		{"httpie body past brace bound", `http https://api.example.test/x {` + q16 + `body=1}`, true},
		{"httpie brace bound exactly complete", `http https://api.example.test/x {` + strings.TrimSuffix(q16, ",") + `}`, false},
		{"curl body past brace bound", `curl {` + s16 + `-d=1} https://api.example.test/x`, true},
		{"find child httpie body past brace bound", `find . -exec http https://api.example.test/x {` + q16 + `body=1} \;`, true},
		{"parallel child httpie body past brace bound", `parallel http https://api.example.test/x {` + q16 + `body=1} ::: a`, true},
		// The omitted suffix can hold --no-offline after the
		// retained --offline, so local-only mode is unproven
		// here, in a child as on the direct path.
		{"httpie offline body past brace bound", `http --offline https://api.example.test/x {` + q16 + `body=1}`, true},
		{"find child quoted space brace body", `find . -exec curl {a" b",-d=1} https://api.example.test/x \;`, true},
		{"parallel child quoted space brace body", `parallel curl {a" b",-d=1} https://api.example.test/x ::: a`, true},
		{"direct quoted space brace body", `curl {a" b",-d=1} https://api.example.test/x`, true},
		{"find child single quoted space brace body", `find . -exec curl {'a b',-d=1} https://api.example.test/x \;`, true},
		{"find child escaped space brace body", `find . -exec curl {a\ b,-d=1} https://api.example.test/x \;`, true},
		{"find child quoted space brace read-only", `find . -exec curl {a" b",-s} https://api.example.test/x \;`, false},
		{"httpie expanded item in brace group", `ITEM=body=1; http https://api.example.test/x {q==1,$ITEM}`, true},
		{"find child httpie expanded item in brace group", `find . -exec http https://api.example.test/x {q==1,$ITEM} \;`, true},
		{"parallel child httpie expanded item in brace group", `parallel http https://api.example.test/x {q==1,$ITEM} ::: a`, true},
		{"httpie literal item in brace group", `http https://api.example.test/x {q==1,body=1}`, true},
		{"httpie quoted literal item in brace group", `http https://api.example.test/x {q==1,'$ITEM'}`, false},
		{"find child httpie quoted literal item in brace group", `find . -exec http https://api.example.test/x {q==1,'$ITEM'} \;`, false},
		{"httpie explicit get expanded item in brace group", `http GET https://api.example.test/x {q==1,$ITEM}`, false},
		{"httpie offline expanded item in brace group", `http --offline https://api.example.test/x {q==1,$ITEM}`, false},
		{"parallel second expansion brace body", `parallel http https://api.example.test/x '{q==1,body=1}' ::: a`, true},
		{"parallel second expansion expanded item", `parallel http https://api.example.test/x '{q==1,$ITEM}' ::: a`, true},
		{"parallel quoted brace body stays literal", `parallel -q http https://api.example.test/x '{q==1,body=1}' ::: a`, false},
		{"brace program body", `{curl,-d=1} https://api.example.test/x`, true},
		{"brace program echo prints request", `{echo,curl} -d a=1 https://api.example.test/x`, false},
		{"brace program truncated", `{curl,` + s16 + `-s} https://api.example.test/x`, true},
		{"brace program echo truncated prints request", `{echo,` + s16 + `-s} curl -d a=1 https://api.example.test/x`, false},
		{"brace wrapper program post", `{sudo,env} curl -X POST https://api.example.test/x`, true},
		{"curl truncated operands after end of options", `curl -- https://api.example.test/x {` + s16 + `-d=1}`, false},
		{"find child httpie offline truncated", `find . -exec http --offline https://api.example.test/x {` + q16 + `body=1} \;`, true},
		{"parallel child httpie offline truncated", `parallel http --offline https://api.example.test/x {` + q16 + `body=1} ::: a`, true},
		{"httpie offline built by brace group", `http {--offline,q==1} https://api.example.test/x body=1`, false},
		{"xh curl mode truncated", `xh --curl https://api.example.test/x {` + q16 + `body=1}`, true},
		// An option that consumes the truncation marker as its
		// value does not consume the omitted words: the suffix
		// after the value can still hold a body item.
		{"httpie auth consumes truncation marker", `http --ignore-stdin https://api.example.test/x {` + q15 + `--auth,user:pass,body=1}`, true},
		{"find child httpie auth consumes truncation marker", `find . -exec http --ignore-stdin https://api.example.test/x {` + q15 + `--auth,user:pass,body=1} \;`, true},
		{"parallel child httpie auth consumes truncation marker", `parallel http --ignore-stdin https://api.example.test/x {` + q15 + `--auth,user:pass,body=1} ::: a`, true},
		{"httpie short auth consumes truncation marker", `http --ignore-stdin https://api.example.test/x {` + q15 + `-a,user:pass,body=1}`, true},
		{"httpie explicit get auth consumes truncation marker", `http GET https://api.example.test/x {` + q15 + `--auth,user:pass,body=1}`, false},
		// Local-only mode built inside the group is unproven
		// when the omitted suffix can reset it. It stays proven
		// when the suffix cannot: after -- the omitted words
		// are items, and for xh a reset before a later
		// --offline does not cancel it, while HTTPie applies
		// --no-offline wherever it sits.
		{"httpie offline reset past brace bound", `http --ignore-stdin https://api.example.test/x {--offline,` + q15 + `--no-offline,body=1}`, true},
		{"find child httpie offline reset past brace bound", `find . -exec http --ignore-stdin https://api.example.test/x {--offline,` + q15 + `--no-offline,body=1} \;`, true},
		{"parallel child httpie offline reset past brace bound", `parallel http --ignore-stdin https://api.example.test/x {--offline,` + q15 + `--no-offline,body=1} ::: a`, true},
		{"httpie offline marker after end of options", `http --offline -- https://api.example.test/x {` + q16 + `body=1}`, false},
		{"xh offline after truncation marker", `xh https://api.example.test/x {` + q16 + `body=1} --offline`, false},
		{"httpie offline after truncation marker", `http https://api.example.test/x {` + q16 + `body=1} --offline`, true},
		// A brace group in a wrapper's arguments expands before
		// the wrapper runs, so its words are wrapper options
		// and the wrapped command, not one command candidate.
		{"sudo brace options post", `sudo {-u,root,curl} -X POST https://api.example.test/x`, true},
		{"loader brace options post", `/lib64/ld-linux-x86-64.so.2 {--argv0,x,/usr/bin/curl} -X POST https://api.example.test/x`, true},
		{"sudo brace options read-only", `sudo {-u,root,curl} https://api.example.test/x`, false},
		{"sudo brace options echo prints request", `sudo {-u,root,echo} curl -d a=1 https://api.example.test/x`, false},
		// Wrapper stripping that consumes the marker as an
		// option value leaves the wrapped command itself among
		// the omitted words.
		{"sudo truncated brace program", `{sudo,` + strings.Repeat("-n,", 14) + `-u,root,curl} -d a=1 https://api.example.test/x`, true},
		{"loader truncated brace program", `{/lib64/ld-linux-x86-64.so.2,` + strings.Repeat("--inhibit-cache,", 14) + `--argv0,x,/usr/bin/curl} -d a=1 https://api.example.test/x`, true},
		{"curl brace product past bound", `curl {-s,-v}{a,b,c,d,e,f,g,h,i} https://api.example.test/x`, true},
		{"httpie glob query item in brace group", `http https://api.example.test/x {q==*,x==1}`, false},
		{"httpie glob header item in brace group", `http https://api.example.test/x {Authorization:Bearer*,q==1}`, false},
		// An unquoted expansion word-splits, so the words after
		// the first carry no fixed prefix: a token value with a
		// space in it can add a body item and infer a POST. A
		// quoted expansion stays one word behind its prefix.
		{"httpie expanded header item in brace group", `http https://api.example.test/x {Authorization:Bearer$TOKEN,q==1}`, true},
		{"httpie quoted expanded header item in brace group", `http https://api.example.test/x {Authorization:Bearer"$TOKEN",q==1}`, false},
		{"httpie command substitution header item in brace group", "http https://api.example.test/x {Authorization:Bearer$(cat),q==1}", true},
		{"httpie arithmetic query item in brace group", `http https://api.example.test/x {q==$((1+1)),x==1}`, true},
		{"find child httpie expanded header item in brace group", `find . -exec http https://api.example.test/x {Authorization:Bearer$TOKEN,q==1} \;`, true},
		{"parallel child httpie expanded header item in brace group", `parallel http https://api.example.test/x '{Authorization:Bearer$TOKEN,q==1}' ::: a`, true},
		{"parallel child httpie quoted header item", `parallel http https://api.example.test/x 'Authorization:"Bearer $TOKEN"' ::: a`, false},
		{"sudo httpie expanded header item", `sudo http https://api.example.test/x Authorization:Bearer$TOKEN`, true},
		{"sudo httpie quoted header item", `sudo http https://api.example.test/x Authorization:"Bearer $TOKEN"`, false},
		// An implicit empty brace alternative produces no word at
		// all: curl -X {,POST} is curl -X POST, so the empty
		// result must not consume the -X value slot. An explicitly
		// quoted empty alternative stays a word and does consume
		// it, leaving POST as an operand.
		{"curl implicit empty brace method", `curl -X {,POST} https://api.example.test/x`, true},
		{"sudo curl implicit empty brace method", `sudo curl -X {,POST} https://api.example.test/x`, true},
		{"find child curl implicit empty brace method", `find . -exec curl -X {,POST} https://api.example.test/x \;`, true},
		{"parallel curl implicit empty brace method", `parallel curl -X {,POST} https://api.example.test/x ::: a`, true},
		{"parallel quoted curl implicit empty brace method", `parallel -q curl -X {,POST} https://api.example.test/x ::: a`, true},
		{"curl many implicit empty brace alternatives", `curl -X {` + strings.Repeat(",", 20) + `POST} https://api.example.test/x`, true},
		{"brace implicit empty program", `{,curl} -d a=1 https://api.example.test/x`, true},
		{"vanishing brace word before program", `{,} curl -d a=1 https://api.example.test/x`, true},
		{"vanishing brace word before read-only program", `{,} curl https://api.example.test/x`, false},
		{"httpie implicit empty brace method", `http --ignore-stdin {,POST} https://api.example.test/x`, true},
		{"curl quoted empty brace method value", `curl -X {"",POST} https://api.example.test/x`, false},
		{"curl implicit empty brace get", `curl -X {,GET} https://api.example.test/x`, false},
		{"curl implicit empty brace flag", `curl {,-s} https://api.example.test/x`, false},
		// A quoted $@ or ${a[@]} still expands to several words,
		// so only the first keeps the fixed query prefix and a
		// later word can be a body item inferring a POST. A
		// quoted scalar, $*, ${a[*]}, a single element and a
		// length stay one word behind the prefix.
		{"httpie quoted positional query item in brace group", `http --ignore-stdin https://api.example.test/x {q=="$@",x==1}`, true},
		{"httpie quoted array query item in brace group", `http --ignore-stdin https://api.example.test/x {q=="${a[@]}",x==1}`, true},
		{"httpie quoted positional query item", `http --ignore-stdin https://api.example.test/x q=="$@"`, true},
		{"httpie quoted array query item", `http --ignore-stdin https://api.example.test/x q=="${a[@]}"`, true},
		{"httpie quoted positional header item", `http --ignore-stdin https://api.example.test/x Authorization:Bearer"$@"`, true},
		{"sudo httpie quoted positional query item in brace group", `sudo http --ignore-stdin https://api.example.test/x {q=="$@",x==1}`, true},
		{"find child httpie quoted positional query item in brace group", `find . -exec http --ignore-stdin https://api.example.test/x {q=="$@",x==1} \;`, true},
		{"parallel httpie quoted positional query item in brace group", `parallel http --ignore-stdin https://api.example.test/x {q=="$@",x==1} ::: a`, true},
		{"parallel quoted httpie quoted positional query item in brace group", `parallel -q http --ignore-stdin https://api.example.test/x {q=="$@",x==1} ::: a`, true},
		{"parallel second expansion quoted positional query item", `parallel http --ignore-stdin https://api.example.test/x '{q=="$@",x==1}' ::: a`, true},
		{"parallel second expansion quoted array query item", `parallel http --ignore-stdin https://api.example.test/x '{q=="${a[@]}",x==1}' ::: a`, true},
		{"httpie quoted scalar query item in brace group", `http --ignore-stdin https://api.example.test/x {q=="$QUERY",x==1}`, false},
		{"httpie quoted star query item in brace group", `http --ignore-stdin https://api.example.test/x {q=="$*",x==1}`, false},
		{"httpie quoted array star query item in brace group", `http --ignore-stdin https://api.example.test/x {q=="${a[*]}",x==1}`, false},
		{"httpie quoted array element query item in brace group", `http --ignore-stdin https://api.example.test/x {q=="${a[0]}",x==1}`, false},
		{"httpie quoted array length query item in brace group", `http --ignore-stdin https://api.example.test/x {q=="${#a[@]}",x==1}`, false},
		{"parallel second expansion quoted scalar query item", `parallel http --ignore-stdin https://api.example.test/x '{q=="$QUERY",x==1}' ::: a`, false},
		{"parallel second expansion quoted star query item", `parallel http --ignore-stdin https://api.example.test/x '{q=="$*",x==1}' ::: a`, false},
		// A scalar replacement stays one word even when its
		// pattern or replacement text holds $@: bash joins the
		// positional parameters into the replacement text, and
		// the result keeps the fixed query prefix. The same
		// holds for the other operators whose word is a
		// pattern, an assigned value or an error message, and
		// for a multi-word expansion nested inside one of
		// those words. Only a default or alternate word is
		// returned as its own words, and an alternate word
		// replaces a multi-word base instead of adding to it.
		{"httpie quoted scalar replacement query item", `http --ignore-stdin https://api.example.test/x q=="${x/foo/$@}"`, false},
		{"httpie quoted scalar replacement pattern query item", `http --ignore-stdin https://api.example.test/x q=="${x/$@/foo}"`, false},
		{"httpie quoted scalar replacement query item in brace group", `http --ignore-stdin https://api.example.test/x {q=="${x/foo/$@}",x==1}`, false},
		{"sudo httpie quoted scalar replacement query item", `sudo http --ignore-stdin https://api.example.test/x q=="${x/foo/$@}"`, false},
		{"find child httpie quoted scalar replacement query item", `find . -exec http --ignore-stdin https://api.example.test/x q=="${x/foo/$@}" \;`, false},
		{"parallel quoted httpie quoted scalar replacement query item", `parallel -q http --ignore-stdin https://api.example.test/x q=="${x/foo/$@}" ::: a`, false},
		{"parallel second expansion quoted scalar replacement query item", `parallel http --ignore-stdin https://api.example.test/x 'q=="${x/foo/$@}"' ::: a`, false},
		{"parallel second expansion quoted scalar replacement pattern query item", `parallel http --ignore-stdin https://api.example.test/x 'q=="${x/$@/foo}"' ::: a`, false},
		{"httpie quoted nested default in replacement query item", `http --ignore-stdin https://api.example.test/x q=="${x/foo/${unset:-$@}}"`, false},
		{"httpie quoted scalar replacement in default query item", `http --ignore-stdin https://api.example.test/x q=="${unset:-${x/foo/$@}}"`, false},
		{"httpie quoted assign positional query item", `http --ignore-stdin https://api.example.test/x q=="${newvar:=$@}"`, false},
		{"httpie quoted error positional query item", `http --ignore-stdin https://api.example.test/x q=="${x:?$@}"`, false},
		{"httpie quoted prefix removal positional query item", `http --ignore-stdin https://api.example.test/x q=="${x#$@}"`, false},
		{"httpie quoted suffix removal positional query item", `http --ignore-stdin https://api.example.test/x q=="${x%$@}"`, false},
		{"httpie quoted default positional query item", `http --ignore-stdin https://api.example.test/x q=="${unset:-$@}"`, true},
		{"httpie quoted alternate positional query item", `http --ignore-stdin https://api.example.test/x q=="${x:+$@}"`, true},
		{"httpie quoted array alternate query item", `http --ignore-stdin https://api.example.test/x q=="${a[@]:+alt}"`, false},
		{"httpie quoted array replacement query item", `http --ignore-stdin https://api.example.test/x q=="${a[@]/foo/bar}"`, true},
		{"httpie quoted positional replacement query item", `http --ignore-stdin https://api.example.test/x q=="${@/foo/bar}"`, true},
		// An unresolved indirect reference can name an array
		// element list or the positional parameters
		// (ref='a[@]' or ref='@'), so ${!ref} reaches the
		// program as several words and only the first keeps
		// the fixed query prefix. A length, the joined keys
		// and the joined matching names stay one word.
		{"httpie quoted indirect query item", `http --ignore-stdin https://api.example.test/x q=="${!ref}"`, true},
		{"httpie quoted indirect query item in brace group", `http --ignore-stdin https://api.example.test/x {q=="${!ref}",x==1}`, true},
		{"sudo httpie quoted indirect query item", `sudo http --ignore-stdin https://api.example.test/x q=="${!ref}"`, true},
		{"find child httpie quoted indirect query item", `find . -exec http --ignore-stdin https://api.example.test/x q=="${!ref}" \;`, true},
		{"parallel quoted httpie quoted indirect query item", `parallel -q http --ignore-stdin https://api.example.test/x q=="${!ref}" ::: a`, true},
		{"parallel second expansion quoted indirect query item", `parallel http --ignore-stdin https://api.example.test/x 'q=="${!ref}"' ::: a`, true},
		{"httpie quoted indirect default query item", `http --ignore-stdin https://api.example.test/x q=="${!ref:-fallback}"`, true},
		{"httpie quoted indirect replacement query item", `http --ignore-stdin https://api.example.test/x q=="${!ref/foo/bar}"`, true},
		{"httpie quoted indirect in default query item", `http --ignore-stdin https://api.example.test/x q=="${unset:-${!ref}}"`, true},
		{"httpie quoted indirect alternate query item", `http --ignore-stdin https://api.example.test/x q=="${!ref:+alt}"`, false},
		{"httpie quoted indirect length query item", `http --ignore-stdin https://api.example.test/x q=="${#ref}"`, false},
		{"httpie quoted keys query item", `http --ignore-stdin https://api.example.test/x q=="${!a[@]}"`, true},
		{"httpie quoted joined keys query item", `http --ignore-stdin https://api.example.test/x q=="${!a[*]}"`, false},
		{"httpie quoted matching names query item", `http --ignore-stdin https://api.example.test/x q=="${!prefix@}"`, true},
		{"httpie quoted joined matching names query item", `http --ignore-stdin https://api.example.test/x q=="${!prefix*}"`, false},
		{"httpie raw built by brace group", `http {--raw,q==1} https://api.example.test/x`, true},
		{"parallel truncated options", `parallel {-k,` + s16 + `-s} curl -s https://api.example.test/x ::: a`, true},
		{"find truncated predicate area", `find . {-name,` + strings.Repeat("x,", 16) + `y} -exec curl -s https://api.example.test/x \;`, true},
		// An indexed indirect reference still resolves through
		// the name ref holds: with ref='a[@]' or ref='@',
		// ${!ref[0]} expands to several words even in double
		// quotes, so only the first keeps the fixed query
		// prefix. The joined keys, one element, a length and
		// an alternate word stay one word.
		{"httpie quoted indexed indirect query item", `http --ignore-stdin https://api.example.test/x q=="${!ref[0]}"`, true},
		{"httpie quoted indexed indirect query item in brace group", `http --ignore-stdin https://api.example.test/x {q=="${!ref[0]}",x==1}`, true},
		{"sudo httpie quoted indexed indirect query item", `sudo http --ignore-stdin https://api.example.test/x q=="${!ref[0]}"`, true},
		{"find child httpie quoted indexed indirect query item", `find . -exec http --ignore-stdin https://api.example.test/x q=="${!ref[0]}" \;`, true},
		{"parallel quoted httpie quoted indexed indirect query item", `parallel -q http --ignore-stdin https://api.example.test/x q=="${!ref[0]}" ::: a`, true},
		{"parallel second expansion quoted indexed indirect query item", `parallel http --ignore-stdin https://api.example.test/x 'q=="${!ref[0]}"' ::: a`, true},
		{"httpie quoted indexed indirect default query item", `http --ignore-stdin https://api.example.test/x q=="${!ref[0]:-fallback}"`, true},
		{"httpie quoted indexed indirect alternate query item", `http --ignore-stdin https://api.example.test/x q=="${!ref[0]:+alt}"`, false},
		{"httpie quoted indexed indirect length query item", `http --ignore-stdin https://api.example.test/x q=="${#ref[0]}"`, false},
		// A -- that an option consumes as its value is not the
		// end-of-options delimiter: curl --user-agent -- still
		// reads options after it, so a truncated brace group
		// there can hold the mutating method in its omitted
		// suffix. A genuine delimiter after a supplied value
		// keeps the omitted words as operands.
		{"curl user agent value is end of options spelling", `curl --user-agent -- -X {GET,` + s15 + `-X,POST} https://api.example.test/x`, true},
		{"sudo curl user agent value is end of options spelling", `sudo curl --user-agent -- -X {GET,` + s15 + `-X,POST} https://api.example.test/x`, true},
		{"find child curl user agent value is end of options spelling", `find . -exec curl --user-agent -- -X {GET,` + s15 + `-X,POST} https://api.example.test/x \;`, true},
		{"parallel curl user agent value is end of options spelling", `parallel curl --user-agent -- -X {GET,` + s15 + `-X,POST} https://api.example.test/x ::: a`, true},
		{"curl short user agent value is end of options spelling", `curl -A -- -X {GET,` + s15 + `-X,POST} https://api.example.test/x`, true},
		{"curl bundled short user agent value is end of options spelling", `curl -sA -- -X {GET,` + s15 + `-X,POST} https://api.example.test/x`, true},
		{"curl attached user agent expansion before end of options spelling", `curl --user-agent"$UA" -- -X {GET,` + s15 + `-X,POST} https://api.example.test/x`, true},
		// The same attached expansion in a rendered child: the
		// decoded word must keep its fixed option prefix and
		// possibly-empty value, or the scan misses the option
		// and the -- it consumes stops the walk before the
		// truncation marker.
		{"find child curl attached user agent expansion before end of options spelling", `UA=; find /dev/null -exec curl --user-agent"$UA" -- -X {GET,` + s15 + `-X,POST} https://api.example.test/x \;`, true},
		{"parallel quoted curl attached user agent expansion before end of options spelling", `UA=; parallel -q curl --user-agent"$UA" -- -X {GET,` + s15 + `-X,POST} https://api.example.test/x ::: a`, true},
		{"parallel second expansion curl attached user agent expansion before end of options spelling", `parallel curl '--user-agent"$UA"' -- -X {GET,` + s15 + `-X,POST} https://api.example.test/x ::: a`, true},
		{"find child curl short attached user agent expansion before end of options spelling", `find . -exec curl -A"$UA" -- -X {GET,` + s15 + `-X,POST} https://api.example.test/x \;`, true},
		{"find child curl unquoted attached user agent expansion before end of options spelling", `find . -exec curl --user-agent$UA -- -X {GET,` + s15 + `-X,POST} https://api.example.test/x \;`, true},
		{"find child wget attached user agent expansion before end of options spelling", `find . -exec wget --user-agent"$UA" -- {` + s16 + `--post-data=body} https://api.example.test/x \;`, true},
		{"wget user agent value is end of options spelling", `wget --user-agent -- {` + s16 + `--post-data=body} https://api.example.test/x`, true},
		{"curl user agent supplied value truncated options", `curl --user-agent xx -X {GET,` + s15 + `-X,POST} https://api.example.test/x`, true},
		{"curl genuine end of options after user agent value", `curl --user-agent xx -- -X {GET,` + s15 + `-X,POST} https://api.example.test/x`, false},
		{"curl genuine end of options after attached user agent value", `curl -Axx -- -X {GET,` + s15 + `-X,POST} https://api.example.test/x`, false},
		{"curl genuine end of options after attached long user agent value", `curl --user-agent=xx -- -X {GET,` + s15 + `-X,POST} https://api.example.test/x`, false},
		{"find child curl genuine end of options after user agent value", `find . -exec curl --user-agent xx -- -X {GET,` + s15 + `-X,POST} https://api.example.test/x \;`, false},
		{"parallel quoted curl genuine end of options after user agent value", `parallel -q curl --user-agent xx -- -X {GET,` + s15 + `-X,POST} https://api.example.test/x ::: a`, false},
		{"find child curl genuine end of options after attached expansion suffix", `find . -exec curl --user-agent"$UA"x -- -X {GET,` + s15 + `-X,POST} https://api.example.test/x \;`, false},
		{"parallel quoted curl genuine end of options after attached expansion suffix", `parallel -q curl --user-agent"$UA"x -- -X {GET,` + s15 + `-X,POST} https://api.example.test/x ::: a`, false},
		{"find child curl genuine end of options after quoted literal user agent value", `find . -exec curl --user-agent'$UA' -- -X {GET,` + s15 + `-X,POST} https://api.example.test/x \;`, false},
		// A launcher option that consumes the truncation marker
		// as its operand does not consume the omitted words:
		// they hold the rest of the option list and the real
		// child, so the visible suffix after the marker is not
		// a complete reading, however read-only it looks. The
		// same holds for the other command suppliers that
		// strip their own options before the child.
		{"bwrap chdir consumes truncation marker", `{bwrap,--ro-bind,/,/,` + strings.Repeat("--die-with-parent,", 11) + `--chdir,/,sh,-c,'curl -X POST https://api.example.test/x'} xh --offline https://api.example.test/x`, true},
		{"bwrap chdir supplied value offline child", `bwrap --ro-bind / / --chdir / xh --offline https://api.example.test/x`, false},
		{"tmux session name consumes truncation marker", `{tmux,new-session,-d,` + strings.Repeat("-e,A=1,", 6) + `-s,name,'curl -X POST https://api.example.test/x'} xh --offline https://api.example.test/x`, true},
		{"env split string consumes truncation marker", `{env,--argv0,x,` + strings.Repeat("--chdir=/,", 12) + `-S,'curl -X POST https://api.example.test/x'} xh --offline https://api.example.test/x`, true},
		{"watch interval consumes truncation marker", `{watch,` + strings.Repeat("-n,1,", 7) + `-n,1,xh} --offline https://api.example.test/x`, true},
		{"su command consumes truncation marker", `{su,` + strings.Repeat("-s,/bin/sh,", 7) + `-c,'curl -X POST https://api.example.test/x'} xh --offline https://api.example.test/x`, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			input, _ := json.Marshal(map[string]string{"command": tc.command})
			hosts, mutating := ClassifyHTTPAction("Bash", input, tc.command, "")
			if mutating != tc.want {
				t.Fatalf("mutating = %v, want %v for %q", mutating, tc.want, tc.command)
			}
			if tc.want && !slices.Contains(hosts, "api.example.test") {
				t.Fatalf("hosts = %v, want api.example.test for %q", hosts, tc.command)
			}
			ctx := WithStatefulActor(WithStatefulGuard(context.Background(), NewStatefulTargetGuard()), "task-1", 7)
			err := CheckStatefulTool(ctx, "Bash", input, tc.command, "")
			if tc.want && (err == nil || !strings.Contains(err.Error(), "pre-mutation baseline required")) {
				t.Fatalf("CheckStatefulTool err = %v, want a missing baseline for %q", err, tc.command)
			}
			if !tc.want && err != nil {
				t.Fatalf("CheckStatefulTool err = %v, want nil for a read %q", err, tc.command)
			}
		})
	}
}
