package intercept

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// TestClassifyHTTPActionLanguageOneLinerMutations pins the mutation lease for
// the language one-liners whose HTTP client is neither curl, wget nor HTTPie.
// Each command here sends a mutating request, so a read-only classification let
// it run beside another intent's mutation of the same stateful host.
func TestClassifyHTTPActionLanguageOneLinerMutations(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name      string
		command   string
		wantMut   bool
		wantHosts []string
	}{
		{
			name:      "php_custom_request_delete",
			command:   `php -r '$c=curl_init("https://target.lab.local/api");curl_setopt($c,CURLOPT_CUSTOMREQUEST,"DELETE");curl_exec($c);'`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "php_custom_request_put_attached",
			command:   `php -r '$c=curl_init("https://target.lab.local/api");curl_setopt($c,CURLOPT_CUSTOMREQUEST,"PUT");'`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "php_post_flag",
			command:   `php -r '$c=curl_init("https://target.lab.local/api");curl_setopt($c,CURLOPT_POST,1);'`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "php_postfields",
			command:   `php -r '$c=curl_init("https://target.lab.local/api");curl_setopt($c,CURLOPT_POSTFIELDS,"a=1");'`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "php_upload",
			command:   `php -r '$c=curl_init("https://target.lab.local/up");curl_setopt($c,CURLOPT_UPLOAD,1);'`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "ruby_net_http_post",
			command:   `ruby -e 'require "net/http";Net::HTTP::Post.new(URI("https://target.lab.local/api"))'`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "ruby_net_http_delete",
			command:   `ruby -e 'Net::HTTP::Delete.new(URI("https://target.lab.local/api"))'`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "perl_http_request_post",
			command:   `perl -MLWP::UserAgent -e '$ua->request(HTTP::Request->new(POST=>"https://target.lab.local/api"))'`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// A custom request that carries a read method stays a read: the
			// lease must not be taken for it.
			name:      "php_custom_request_get",
			command:   `php -r '$c=curl_init("https://target.lab.local/api");curl_setopt($c,CURLOPT_CUSTOMREQUEST,"GET");'`,
			wantMut:   false,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "ruby_net_http_get",
			command:   `ruby -e 'Net::HTTP::Get.new(URI("https://target.lab.local/api"))'`,
			wantMut:   false,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "perl_http_request_get",
			command:   `perl -MLWP::UserAgent -e '$ua->request(HTTP::Request->new(GET=>"https://target.lab.local/api"))'`,
			wantMut:   false,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// curl_setopt($c, CURLOPT_POST, false) leaves the request a GET.
			name:      "php_post_flag_false",
			command:   `php -r '$c=curl_init("https://target.lab.local/api");curl_setopt($c,CURLOPT_POST,false);'`,
			wantMut:   false,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "php_post_flag_true",
			command:   `php -r '$c=curl_init("https://target.lab.local/api");curl_setopt($c,CURLOPT_POST,true);'`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "perl_http_request_quoted_post",
			command:   `perl -MLWP::UserAgent -e '$ua->request(HTTP::Request->new("POST", "https://target.lab.local/api"))'`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "perl_http_request_single_quoted_put",
			command:   `perl -e 'HTTP::Request->new('"'"'PUT'"'"', "https://target.lab.local/api")'`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "perl_http_request_quoted_get",
			command:   `perl -e 'HTTP::Request->new("GET", "https://target.lab.local/api")'`,
			wantMut:   false,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// One-liners that only print documentation are reads: the option
			// and class names are text inside a literal, not a call.
			name:      "php_echo_documentation",
			command:   `php -r 'echo "CURLOPT_POSTFIELDS, the body flag";'`,
			wantMut:   false,
			wantHosts: nil,
		},
		{
			name:      "php_echo_post_flag_documentation",
			command:   `php -r 'echo "CURLOPT_POST, true turns the method on";'`,
			wantMut:   false,
			wantHosts: nil,
		},
		{
			name:      "perl_print_documentation",
			command:   `perl -e 'print "HTTP::Request->new(POST => \$url)\n";'`,
			wantMut:   false,
			wantHosts: nil,
		},
		{
			name:      "ruby_puts_documentation",
			command:   `ruby -e 'puts "Net::HTTP::Post and Net::HTTP::Put"'`,
			wantMut:   false,
			wantHosts: nil,
		},
		{
			// Ruby interpolation is code inside a double quoted string: the
			// POST class there is a real request, not printed text.
			name:      "ruby_interpolated_post",
			command:   `ruby -e 'require "net/http";u=URI("https://target.lab.local/api");Net::HTTP.start(u.host,u.port,use_ssl:true){|h|puts "#{h.request(Net::HTTP::Post.new(u.request_uri)).code}"}'`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// An apostrophe inside one literal must not hide a later call.
			name:      "php_apostrophe_then_post",
			command:   `php -r '$note="it's";$c=curl_init("https://target.lab.local/api");curl_setopt($c,CURLOPT_POST,true);curl_exec($c);'`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// A URL that merely contains "echo" is not a print keyword.
			name:      "php_url_contains_echo_post",
			command:   `php -r 'curl_setopt(curl_init("https://target.lab.local/echo"), CURLOPT_POST, true);'`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// PHP statements end on ';', so a newline before the option is not
			// the end of the curl_setopt call.
			name:      "php_multiline_post",
			command:   "php -r '$c=curl_init(\"https://target.lab.local/api\");curl_setopt($c,\nCURLOPT_POST, true);'",
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// PHP allows a newline between the function name and its
			// argument list, so curl_setopt on the previous line is
			// still the call the option belongs to.
			name:      "php_curl_setopt_newline_before_paren_post",
			command:   "php <<'EOF'\n<?php $c = curl_init(\"https://target.lab.local/api\");\ncurl_setopt\n($c, CURLOPT_POST, true);\ncurl_exec($c);\nEOF",
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// Net::HTTP::Post::new and a newline before the call are both valid.
			name:      "ruby_double_colon_new_post",
			command:   `ruby -e 'Net::HTTP::Post::new(URI("https://target.lab.local/api"))'`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// curl_setopt_array takes the options as an array with =>.
			name:      "php_setopt_array_post",
			command:   `php -r '$c=curl_init("https://target.lab.local/api");curl_setopt_array($c, [CURLOPT_POST => true]);'`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// The option name in a string literal is not a curl_setopt call.
			name:      "php_option_name_in_literal",
			command:   `php -r 'echo "CURLOPT_POSTFIELDS";'`,
			wantMut:   false,
			wantHosts: nil,
		},
		{
			// An escaped quote does not close the printed literal, so the call
			// after the literal is code.
			name:      "php_escaped_quote_then_post",
			command:   `php -r '$c=curl_init("https://target.lab.local/api"); echo "a\"b" . curl_setopt($c, CURLOPT_POST, true);'`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "perl_escaped_quote_then_post",
			command:   `perl -e 'print "a\"b", HTTP::Request->new(POST => "https://target.lab.local/api")'`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "ruby_escaped_quote_then_post",
			command:   `ruby -e 'puts "a\"b", Net::HTTP::Post.new(URI("https://target.lab.local/api"))'`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "php_ansi_c_escaped_quote_then_post",
			command:   `php -r $'$c=curl_init("https://target.lab.local/api"); echo "a\\\"b" . curl_setopt($c, CURLOPT_POST, true);'`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "php_heredoc_escaped_quote_then_post",
			command:   "php <<'EOF'\n<?php $c=curl_init(\"https://target.lab.local/api\"); echo \"a\\\"b\" . curl_setopt($c, CURLOPT_POST, true);\nEOF",
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// A quote of another kind inside a literal is text.
			name:      "php_other_quote_kind_then_post",
			command:   `php -r '$c=curl_init("https://target.lab.local/api"); echo '\''a"b'\'' . curl_setopt($c, CURLOPT_POST, true);'`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "perl_apostrophe_in_printed_literal_then_post",
			command:   `perl -e 'print "it'"'"'s", HTTP::Request->new(POST => "https://target.lab.local/api")'`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// Quotes inside a regex literal do not open a string.
			name:      "ruby_regex_with_quotes_then_post",
			command:   "ruby <<'EOF'\nu=URI(\"https://target.lab.local/api\"); puts /[\"'][\"']/.source, Net::HTTP::Post.new(u)\nEOF",
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// Quotes inside a Perl quote operator do not open a string.
			name:      "perl_quote_operator_mixed_quotes_then_post",
			command:   "perl <<'EOF'\nprint q('\"'\"), HTTP::Request->new(POST => \"https://target.lab.local/api\")\nEOF",
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// Quotes in a heredoc body pair up across kinds.
			name:      "ruby_heredoc_mixed_quotes_then_post",
			command:   "ruby <<'EOF'\nputs <<T\n\"a'b\"'\nT\nputs Net::HTTP::Post.new(URI('https://target.lab.local/api'))\nEOF",
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// A variable named like a Perl quote operator is not one.
			name:      "ruby_print_variable_and_documentation",
			command:   `ruby -e 's="note";puts s, "Net::HTTP::Post.new(1)"'`,
			wantMut:   false,
			wantHosts: nil,
		},
		{
			// A conditional that only selects printed text stays a read.
			name:      "perl_print_conditional_documentation",
			command:   `perl -e 'print $ok ? "HTTP::Request->new(POST => 1)" : "no"'`,
			wantMut:   false,
			wantHosts: nil,
		},
		{
			// The shell does not parse, so the raw text is scanned with its
			// quotes still escaped.
			name:      "php_unparsed_shell_escaped_quotes_post",
			command:   `echo $(( ; php -r "\$c=curl_init(\"https://target.lab.local/api\"); echo \"ok\" . curl_setopt(\$c, CURLOPT_POST, true);"`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// A hash inside a Ruby regex literal is regex text, not a
			// comment: it must not hide the statement break and the
			// mutating call that follow the regex.
			name:      "ruby_regex_hash_then_post",
			command:   "ruby <<'EOF'\nu=URI(\"http://target.lab.local/api\");h=Net::HTTP.new(u.host,u.port);puts(/ #;\"/.source);h.request(Net::HTTP::Post.new(u.request_uri))\nEOF",
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// The same regex in the printed statement itself: its hash
			// and quote are regex text, so the POST class after it is a
			// call argument, not printed documentation.
			name:      "ruby_regex_hash_in_puts_then_post",
			command:   "ruby <<'EOF'\nu=URI(\"http://target.lab.local/api\");puts(/ #\"/.source, Net::HTTP::Post.new(u.request_uri))\nEOF",
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// A division slash after a value is not a regex opener, so
			// the printed literal after it stays documentation.
			name:      "ruby_puts_division_documentation",
			command:   `ruby -e 'a=4;b=2;puts a / b, "Net::HTTP::Post.new(1)"'`,
			wantMut:   false,
			wantHosts: nil,
		},
		{
			// Interpolation inside a regex literal is code, not regex
			// text: the POST built inside #{...} is sent even though
			// the statement starts with puts and the regex body holds
			// a brace and a quote before the interpolation.
			name:      "ruby_regex_interpolation_post",
			command:   "ruby <<'EOF'\nputs /}\"#{h.request(Net::HTTP::Post.new(u.request_uri)).code}/\nEOF",
			wantMut:   true,
			wantHosts: nil,
		},
		{
			// The same class named in plain regex body text is
			// documentation: no interpolation makes it a call.
			name:      "ruby_regex_body_post_documentation",
			command:   "ruby <<'EOF'\nputs /Net::HTTP::Post/\nEOF",
			wantMut:   false,
			wantHosts: nil,
		},
		{
			// No HTTP client in the one-liner: nothing to lease, and a bare host
			// name is not a declared target.
			name:      "php_no_http",
			command:   `php -r 'echo "target.lab.local";'`,
			wantMut:   false,
			wantHosts: nil,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			input, _ := json.Marshal(map[string]string{"command": tc.command})
			hosts, mut := ClassifyHTTPAction("Bash", input, tc.command, "")
			if mut != tc.wantMut {
				t.Fatalf("ClassifyHTTPAction(%q): mutating = %v, want %v (hosts=%v)", tc.command, mut, tc.wantMut, hosts)
			}
			if len(hosts) != len(tc.wantHosts) {
				t.Fatalf("ClassifyHTTPAction(%q): hosts = %v, want %v", tc.command, hosts, tc.wantHosts)
			}
			for i, want := range tc.wantHosts {
				if hosts[i] != want {
					t.Fatalf("ClassifyHTTPAction(%q): hosts[%d] = %q, want %q (all=%v)", tc.command, i, hosts[i], want, hosts)
				}
			}
		})
	}
}

// TestOneLinerScanBlankLinePrefixLinear pins the statement scan against
// a long blank-line prefix: looking ahead for a parenthesis at every
// newline rescans the remaining whitespace each time, which is
// quadratic in the prefix. The PHP newline-before-parenthesis form
// after the prefix must still classify as the call it belongs to.
func TestOneLinerScanBlankLinePrefixLinear(t *testing.T) {
	text := strings.Repeat("\n", 131072) + "curl_setopt\n($c, CURLOPT_POST, true);"
	idx := newStatementIndex(text)
	start := time.Now()
	if !oneLinerNamesMutatingCallWithIndex(text, idx) {
		t.Fatalf("oneLinerNamesMutatingCall(blank-line prefix) = false, want true")
	}
	if maxSteps := 2 * len(text); idx.buildSteps > maxSteps || idx.scanSteps > maxSteps {
		t.Fatalf("oneLinerNamesMutatingCall(blank-line prefix) non-linear scan: buildSteps=%d scanSteps=%d (len=%d, want <= %d)",
			idx.buildSteps, idx.scanSteps, len(text), maxSteps)
	}
	if elapsed := time.Since(start); elapsed > 15*time.Second {
		t.Fatalf("oneLinerNamesMutatingCall(blank-line prefix) took %v, want linear scan", elapsed)
	}
}

// TestOneLinerScanRepeatedNotesLinear pins the statement scan against
// repeated printed notes: restarting the statement-start search from
// offset 0 for every match is quadratic in the note count. Every note
// here is printed documentation, so the scan must also stay a read.
func TestOneLinerScanRepeatedNotesLinear(t *testing.T) {
	text := strings.Repeat(`print "Net::HTTP::Post.new(1)";`, 16384)
	idx := newStatementIndex(text)
	start := time.Now()
	if oneLinerNamesMutatingCallWithIndex(text, idx) {
		t.Fatalf("oneLinerNamesMutatingCall(repeated notes) = true, want false")
	}
	if maxSteps := 2 * len(text); idx.buildSteps > maxSteps || idx.scanSteps > maxSteps {
		t.Fatalf("oneLinerNamesMutatingCall(repeated notes) non-linear scan: buildSteps=%d scanSteps=%d (len=%d, want <= %d)",
			idx.buildSteps, idx.scanSteps, len(text), maxSteps)
	}
	if elapsed := time.Since(start); elapsed > 15*time.Second {
		t.Fatalf("oneLinerNamesMutatingCall(repeated notes) took %v, want linear scan", elapsed)
	}
}

// TestOneLinerScanSingleStatementLinear pins the printed check against
// many matches inside one printed statement: rescanning the statement
// prefix for every match is quadratic in the match count, even though
// the statement index already found the start once. Every match here
// is printed documentation, so the scan must stay a read.
func TestOneLinerScanSingleStatementLinear(t *testing.T) {
	text := `puts "` + strings.Repeat(`Net::HTTP::Post.new(1); `, 16384) + `"`
	idx := newStatementIndex(text)
	start := time.Now()
	if oneLinerNamesMutatingCallWithIndex(text, idx) {
		t.Fatalf("oneLinerNamesMutatingCall(single printed statement) = true, want false")
	}
	if maxSteps := 2 * len(text); idx.buildSteps > maxSteps || idx.scanSteps > maxSteps {
		t.Fatalf("oneLinerNamesMutatingCall(single printed statement) non-linear scan: buildSteps=%d scanSteps=%d (len=%d, want <= %d)",
			idx.buildSteps, idx.scanSteps, len(text), maxSteps)
	}
	if elapsed := time.Since(start); elapsed > 15*time.Second {
		t.Fatalf("oneLinerNamesMutatingCall(single printed statement) took %v, want linear scan", elapsed)
	}
}

// TestOneLinerScanPrintedRegexLinear pins the printed check against
// many matches inside one printed regex literal: rescanning the regex
// body from its opening slash for every match, to judge interpolation,
// is quadratic in the match count. Every match here is plain regex
// body text, so the scan must stay a read.
func TestOneLinerScanPrintedRegexLinear(t *testing.T) {
	text := `puts /` + strings.Repeat(`Net::HTTP::Post.new(1); `, 16384) + `/`
	idx := newStatementIndex(text)
	start := time.Now()
	if oneLinerNamesMutatingCallWithIndex(text, idx) {
		t.Fatalf("oneLinerNamesMutatingCall(printed regex) = true, want false")
	}
	if maxSteps := 2 * len(text); idx.buildSteps > maxSteps || idx.scanSteps > maxSteps || idx.interpSteps > maxSteps {
		t.Fatalf("oneLinerNamesMutatingCall(printed regex) non-linear scan: buildSteps=%d scanSteps=%d interpSteps=%d (len=%d, want <= %d)",
			idx.buildSteps, idx.scanSteps, idx.interpSteps, len(text), maxSteps)
	}
	if elapsed := time.Since(start); elapsed > 15*time.Second {
		t.Fatalf("oneLinerNamesMutatingCall(printed regex) took %v, want linear scan", elapsed)
	}
}

// TestOneLinerScanFailedRegexLinear pins failed regex detection against
// a Perl quote literal full of slash-bracket pairs: each slash can open
// a regex whose character class never closes, so rescanning the suffix
// after every failed lookahead is quadratic. The mutating request after
// the literal must still classify as the call it is.
func TestOneLinerScanFailedRegexLinear(t *testing.T) {
	text := "print q{" + strings.Repeat("/[", 65536) + `}; HTTP::Request->new(POST => "https://target.lab.local/api")`
	idx := newStatementIndex(text)
	start := time.Now()
	if !oneLinerNamesMutatingCallWithIndex(text, idx) {
		t.Fatalf("oneLinerNamesMutatingCall(failed regex prefix) = false, want true")
	}
	if maxBuild, maxRegex := 2*len(text), 4*regexStateCount*len(text); idx.buildSteps > maxBuild || idx.regexSteps > maxRegex {
		t.Fatalf("oneLinerNamesMutatingCall(failed regex prefix) non-linear scan: buildSteps=%d (max %d) regexSteps=%d (max %d)",
			idx.buildSteps, maxBuild, idx.regexSteps, maxRegex)
	}
	if elapsed := time.Since(start); elapsed > 15*time.Second {
		t.Fatalf("oneLinerNamesMutatingCall(failed regex prefix) took %v, want linear scan", elapsed)
	}
}
