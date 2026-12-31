package intercept

import (
	"encoding/json"
	"testing"
)

// TestClassifyHTTPActionPerlLWPMutations pins the mutation lease for
// libwww-perl's command-line clients. POST/PUT/DELETE send that method by
// definition, and lwp-request takes it from -m/--method, so none of them ever
// reached the curl-style -X/--request flag and all were classified read-only.
func TestClassifyHTTPActionPerlLWPMutations(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name      string
		command   string
		wantMut   bool
		wantHosts []string
	}{
		{
			name:      "post_program",
			command:   `POST https://target.lab.local/api a=1`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "put_program",
			command:   `PUT https://target.lab.local/api @payload.json`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "delete_program",
			command:   `DELETE https://target.lab.local/api`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "lwp_request_method_post",
			command:   `lwp-request -m POST https://target.lab.local/api`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "lwp_request_method_delete",
			command:   `lwp-request -m DELETE https://target.lab.local/api`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "lwp_request_long_method_put",
			command:   `lwp-request --method=PUT https://target.lab.local/api`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// Read methods stay reads: the lease must not be taken for them.
			name:      "lwp_request_method_get",
			command:   `lwp-request -m GET https://target.lab.local/api`,
			wantMut:   false,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "lwp_request_plain",
			command:   `lwp-request https://target.lab.local/api`,
			wantMut:   false,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// lwp-request registers its method option as m, so --m is the same
			// option as --method and takes the next word.
			name:      "lwp_request_double_dash_m_post",
			command:   `lwp-request --m POST https://target.lab.local/api`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "lwp_request_double_dash_m_attached_post",
			command:   `lwp-request --m=POST https://target.lab.local/api`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// A value-taking option's value is unrelated to the method, so an
			// explicit GET survives it.
			name:      "lwp_request_value_option_keeps_get",
			command:   `lwp-request -m GET --H 'X-Note: test' https://target.lab.local/api`,
			wantMut:   false,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// --C is the double-dash spelling of -C, which takes a value, so
			// -mGET here is that value and the POST program keeps its method.
			name:      "post_program_double_dash_value_option",
			command:   `POST --C -mGET https://target.lab.local/api`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// With a real value for --C the -mGET after it is the method.
			name:      "lwp_request_double_dash_value_option_then_method",
			command:   `lwp-request --C utf-8 -mGET https://target.lab.local/api`,
			wantMut:   false,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// The method value needs runtime expansion, so the method is
			// unknown: fail closed as a mutation.
			name:      "lwp_request_method_variable",
			command:   `M=POST; lwp-request -m "$M" https://target.lab.local/api`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "lwp_request_bundled_method_variable",
			command:   `M=POST; lwp-request -um "$M" https://target.lab.local/api`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// The attached spelling of the same unknown method: the literal
			// prefix reaches -m, so it fails closed like the separate form.
			name:      "lwp_request_method_attached_variable",
			command:   `M=POST; lwp-request -m"$M" https://target.lab.local/api`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "lwp_request_bundled_method_attached_variable",
			command:   `M=POST; lwp-request -um"$M" https://target.lab.local/api`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// A literal suffix after the expansion is still part of the
			// unknown attached value.
			name:      "lwp_request_method_attached_variable_suffix",
			command:   `M=POST; lwp-request -m"$M"=x https://target.lab.local/api`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// The long attached spelling carries the same unknown value.
			name:      "lwp_request_long_method_attached_variable",
			command:   `M=POST; lwp-request --method="$M" https://target.lab.local/api`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// -t takes a value, so it consumes the rest of the token as its
			// timeout and the m after it is not the method option.
			name:      "lwp_request_value_short_before_attached_m",
			command:   `M=POST; lwp-request -tm"$M" https://target.lab.local/api`,
			wantMut:   false,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// A later literal read method still wins over an earlier unknown
			// attached one, because the client keeps one scalar.
			name:      "lwp_request_attached_variable_then_get",
			command:   `M=POST; lwp-request -m"$M" -mGET https://target.lab.local/api`,
			wantMut:   false,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// Quoted literal attached values keep resolving as reads.
			name:      "lwp_request_method_attached_quoted_get",
			command:   `lwp-request -m"GET" https://target.lab.local/api`,
			wantMut:   false,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// Getopt::Long bundling: -um POST sets the method.
			name:      "lwp_request_bundled_method",
			command:   `lwp-request -um POST https://target.lab.local/api`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "lwp_request_bundled_method_attached",
			command:   `lwp-request -umPOST https://target.lab.local/api`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// The client keeps one scalar option, so the last -m wins.
			name:      "lwp_request_last_method_wins",
			command:   `DELETE -m GET -m DELETE https://target.lab.local/api`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// -- ends the options: the trailing -m GET is a URL argument.
			name:      "lwp_request_double_dash_ends_options",
			command:   `DELETE -- https://target.lab.local/api -m GET`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "lwp_request_bundled_read_method",
			command:   `lwp-request -um GET https://target.lab.local/api`,
			wantMut:   false,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// The method option is read from the arguments: a header value that
			// merely contains "-m POST" does not make this GET a mutation.
			name:      "lwp_request_header_mentioning_method",
			command:   `lwp-request -H 'X-Note: -m POST' https://target.lab.local/api`,
			wantMut:   false,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// An explicit read method on a named program wins.
			name:      "post_program_method_get",
			command:   `POST -m GET https://target.lab.local/api`,
			wantMut:   false,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "lwp_request_method_attached",
			command:   `lwp-request -mPOST https://target.lab.local/api`,
			wantMut:   true,
			wantHosts: []string{"target.lab.local"},
		},
		{
			// A word that merely looks like the program is not the program: the
			// segment's own program is grep.
			name:      "grep_mentioning_post",
			command:   `grep -rn "POST https://target.lab.local/api" docs/`,
			wantMut:   false,
			wantHosts: []string{"target.lab.local"},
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
