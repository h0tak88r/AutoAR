package intercept

import (
	"encoding/json"
	"testing"
)

// TestClassifyHTTPActionLanguageOneLinerMutations pins the mutation lease for
// the language one-liners whose HTTP client is neither curl, wget nor HTTPie.
// Each command here sends a mutating request, so a read-only classification let
// it run beside another intent's mutation of the same stateful host.
func TestClassifyHTTPActionLanguageOneLinerMutations(t *testing.T) {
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
