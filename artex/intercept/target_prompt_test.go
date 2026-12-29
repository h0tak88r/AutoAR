package intercept

import (
	"encoding/json"
	"strings"
	"testing"
)

func promptRequest(host string, port int) TargetRequest {
	kind := TargetDomain
	if host == "127.0.0.1" {
		kind = TargetIP
	}
	return TargetRequest{Host: host, Port: port, Kind: kind, ResolvedIPs: []string{host}, Resolver: "literal"}
}

func requirePromptLines(t *testing.T, got string, lines ...string) {
	t.Helper()
	for _, line := range lines {
		if !strings.Contains(got, line) {
			t.Errorf("prompt does not contain %q:\n%s", line, got)
		}
	}
}

func requirePromptOmits(t *testing.T, got string, fragments ...string) {
	t.Helper()
	for _, fragment := range fragments {
		if strings.Contains(got, fragment) {
			t.Errorf("prompt unexpectedly contains %q:\n%s", fragment, got)
		}
	}
}

func TestTargetReasonDescribesDirectActionsAndLocations(t *testing.T) {
	t.Parallel()
	scope := TargetScope{TaskID: "42"}
	cases := []struct {
		name   string
		tool   string
		input  string
		target TargetRequest
		want   []string
	}{
		{
			name: "WebFetch URL",
			tool: "WebFetch", input: `{"url":"https://app.example.test/login"}`,
			target: promptRequest("app.example.test", 443),
			want: []string{
				"Title: Review HTTP request to app.example.test:443",
				"Action: Send an HTTP request to the URL in the url argument.",
				"Destination: app.example.test:443 (the WebFetch url argument).",
				"Location: the url argument, where it is the request destination",
			},
		},
		{
			name: "shell HTTP destination",
			tool: "Bash", input: `{"command":"curl -s https://api.example.test/v1"}`,
			target: promptRequest("api.example.test", 443),
			want: []string{
				"Title: Review shell command access to api.example.test:443",
				"Action: Run a shell command that may connect to the flagged target.",
				"Destination: api.example.test:443 (identified from a network-client destination argument).",
				"Location: a request URL or network argument in the shell command",
			},
		},
		{
			name: "unrelated URL in later command is not destination",
			tool: "Bash", input: `{"command":"curl https://flagged.test; echo https://other.test"}`,
			target: promptRequest("flagged.test", 443),
			want: []string{
				"Title: Review shell command access to flagged.test:443",
				"Destination: flagged.test:443 (identified from a network-client destination argument).",
			},
		},
		{
			name: "non-client URL has unknown destination",
			tool: "Bash", input: `{"command":"curl https://flagged.test; echo https://other.test"}`,
			target: promptRequest("other.test", 443),
			want: []string{
				"Title: Review shell command access to other.test:443",
				"Destination: Unknown; the connection destination could not be determined from network-client arguments.",
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := targetReasonForCall(scope, tc.tool, []byte(tc.input), tc.target, nil, false)
			requirePromptLines(t, got, tc.want...)
			if tc.name == "unrelated URL in later command is not destination" {
				requirePromptOmits(t, got, "Destination: other.test")
			}
			requirePromptLines(t, got,
				"Reason: The target gate requires approval because no current pin or exemption covers the flagged value.",
				"Permission scope: Target ",
				"Remaining restrictions: Approval satisfies the target gate only",
				"Technical details:")
		})
	}
}

func TestTargetReasonDistinguishesDataFromDestinations(t *testing.T) {
	t.Parallel()
	scope := TargetScope{TaskID: "42"}
	cases := []struct {
		name   string
		input  string
		target TargetRequest
		want   []string
	}{
		{
			name:   "forwarded IP header",
			input:  `{"command":"curl -sk -H 'X-Forwarded-For: 127.0.0.1' https://app.example.test/auth/login/"}`,
			target: promptRequest("127.0.0.1", 0),
			want: []string{
				"Title: Review X-Forwarded-For header test against app.example.test:443",
				"Destination: app.example.test:443 (the command's request URL).",
				"Flagged value: 127.0.0.1",
				"Location: X-Forwarded-For request header; this is request data, not an explicit connection destination",
				"Static inspection does not show a direct connection to 127.0.0.1",
				"this permission scope is not evidence that the command will connect on every port",
			},
		},
		{
			name:   "same target in header and destination",
			input:  `{"command":"curl -H \"Host: flagged.test\" https://flagged.test"}`,
			target: promptRequest("flagged.test", 443),
			want: []string{
				"Title: Review shell command access to flagged.test:443",
				"Destination: flagged.test:443 (identified from a network-client destination argument).",
				"Location: a network-client destination argument and the Host request header; the flagged target appears multiple times",
				"same value is also sent as request data",
			},
		},
		{
			name:   "same target in query parameter and destination",
			input:  `{"command":"curl 'https://flagged.test/?next=https://flagged.test/'"}`,
			target: promptRequest("flagged.test", 443),
			want: []string{
				"Title: Review shell command access to flagged.test:443",
				"Action: Run a shell command that connects to the flagged target and also supplies it in the next query parameter.",
				"Destination: flagged.test:443 (identified from a network-client destination argument).",
				"Location: a network-client destination argument and the next query-parameter value; the flagged target appears multiple times",
				"same value is also sent as request data",
			},
		},
		{
			name:   "host substring in header is not target occurrence",
			input:  `{"command":"curl -H 'X-Test: notflagged.test' https://flagged.test"}`,
			target: promptRequest("flagged.test", 443),
			want: []string{
				"Title: Review shell command access to flagged.test:443",
				"Action: Run a shell command that may connect to the flagged target.",
				"Destination: flagged.test:443 (identified from a network-client destination argument).",
				"Location: a request URL or network argument in the shell command",
			},
		},
		{
			name:   "nested redirect URL",
			input:  `{"command":"BASE=https://app.example.test; curl --max-redirs 0 '$BASE/login?next=https://canary.invalid/'"}`,
			target: TargetRequest{Host: "canary.invalid", Port: 443, Kind: TargetDomain},
			want: []string{
				"Title: Review redirect/test-value request",
				"Action: Send an HTTP request whose next query parameter contains the flagged URL-like value.",
				"Destination: Unknown from static argument inspection.",
				"Flagged value: https://canary.invalid/",
				"Location: next query-parameter value; its presence alone does not prove the command will connect to that host",
			},
		},
		{
			name:   "XML namespace in script",
			input:  `{"command":"python3 - <<'PY'\nopen('x.xml','w').write('<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\"/>')\nPY"}`,
			target: TargetRequest{Host: "www.w3.org", Port: 80, Kind: TargetDomain},
			want: []string{
				"Title: Review shell command access to www.w3.org:80",
				"Action: Run a shell command that may connect to the flagged target.",
				"Destination: Unknown; the connection destination could not be determined from network-client arguments.",
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := targetReasonForCall(scope, "Bash", []byte(tc.input), tc.target, nil, false)
			requirePromptLines(t, got, tc.want...)
			if tc.name == "host substring in header is not target occurrence" {
				requirePromptOmits(t, got, "X-Test request header", "flagged target appears multiple times", "same value is also sent as request data")
			}
		})
	}
}

func TestTargetReasonScopesHTTPDataToItsNetworkCall(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		command  string
		target   TargetRequest
		want     []string
		wantOmit []string
	}{
		{
			name:    "header uses carrying call destination",
			command: `curl http://a.test/; curl -H 'X: flagged.test' http://b.test/`,
			target:  TargetRequest{Host: "flagged.test", Kind: TargetDomain},
			want: []string{
				"Title: Review X header test against b.test:80",
				"Destination: b.test:80 (the command's request URL).",
			},
			wantOmit: []string{"against a.test:80", "Destination: a.test:80"},
		},
		{
			name:    "query uses carrying call destination",
			command: `curl http://a.test/; curl 'http://b.test/?next=flagged.test'`,
			target:  TargetRequest{Host: "flagged.test", Kind: TargetDomain},
			want: []string{
				"Title: Review redirect/test-value request to b.test:80",
				"Destination: b.test:80 (the outer request URL).",
				"Action: Send an HTTP request whose next query parameter contains the flagged URL-like value.",
			},
			wantOmit: []string{"to a.test:80", "Destination: a.test:80"},
		},
		{
			name:    "query with ambiguous carrying destinations stays unknown",
			command: `curl 'http://b.test/?next=flagged.test' http://c.test/`,
			target:  TargetRequest{Host: "flagged.test", Kind: TargetDomain},
			want: []string{
				"Title: Review redirect/test-value request",
				"Destination: Unknown from static argument inspection.",
			},
			wantOmit: []string{"Title: Review redirect/test-value request to", "Destination: b.test:80", "Destination: c.test:80"},
		},
		{
			name:    "separate non-network header does not hide direct destination",
			command: `curl http://10.0.0.5/; echo -H 'X-Test: 10.0.0.5'`,
			target:  TargetRequest{Host: "10.0.0.5", Port: 80, Kind: TargetIP},
			want: []string{
				"Title: Review shell command access to 10.0.0.5:80",
				"Destination: 10.0.0.5:80 (identified from a network-client destination argument).",
			},
			wantOmit: []string{"X-Test request header", "program receiving this argument"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			input, err := json.Marshal(map[string]string{"command": tc.command})
			if err != nil {
				t.Fatal(err)
			}
			got := targetReasonForCall(TargetScope{TaskID: "42"}, "Bash", input, tc.target, nil, false)
			requirePromptLines(t, got, tc.want...)
			requirePromptOmits(t, got, tc.wantOmit...)
		})
	}
}

func TestTargetReasonUsesNeutralWordingForConnectionAffectingOption(t *testing.T) {
	t.Parallel()
	for _, command := range []string{
		`curl --proxy http://127.0.0.1:8080 -H 'X-Forwarded-For: 127.0.0.1' http://app.example.test/`,
		`curl --proxy http://proxy.example.test http://127.0.0.1:8080/`,
		`curl -K proxy.cfg -H 'X-Forwarded-For: 127.0.0.1' http://app.example.test/`,
		`curl --config proxy.cfg -H 'X-Forwarded-For: 127.0.0.1' http://app.example.test/`,
		`wget -i urls.txt --header 'X-Forwarded-For: 127.0.0.1'`,
	} {
		t.Run(command, func(t *testing.T) {
			input, err := json.Marshal(map[string]string{"command": command})
			if err != nil {
				t.Fatal(err)
			}
			target := TargetRequest{Host: "127.0.0.1", Port: 8080, Kind: TargetIP}
			got := targetReasonForCall(TargetScope{TaskID: "42"}, "Bash", input, target, nil, false)
			requirePromptLines(t, got,
				"Action: Run a shell command that may connect to the flagged target.",
				"Destination: Unknown; the connection destination could not be determined from network-client arguments.",
			)
			requirePromptOmits(t, got, "does not show a direct connection")
		})
	}
}

func TestTargetReasonAttributesHTTPDataOnlyToHTTPClients(t *testing.T) {
	t.Parallel()
	input := []byte(`{"command":"ssh ssh.example.test curl -H 'X-Test: flagged.test' http://app.example.test/"}`)
	target := TargetRequest{Host: "flagged.test", Kind: TargetDomain}
	got := targetReasonForCall(TargetScope{TaskID: "42"}, "Bash", input, target, nil, false)
	requirePromptLines(t, got,
		"Title: Review shell command access to flagged.test",
		"Destination: Unknown; the connection destination could not be determined from network-client arguments.",
	)
	requirePromptOmits(t, got, "Send an HTTP request", "request header", "command's request URL")
}

func TestTargetReasonKeepsBracketedIPv6CurlDestination(t *testing.T) {
	t.Parallel()
	input := []byte(`{"command":"curl 'http://[2001:db8::1]'"}`)
	target := TargetRequest{Host: "2001:db8::1", Port: 80, Kind: TargetIP, ResolvedIPs: []string{"2001:db8::1"}, Resolver: "literal"}
	got := targetReasonForCall(TargetScope{TaskID: "42"}, "Bash", input, target, nil, false)
	requirePromptLines(t, got,
		"Destination: [2001:db8::1]:80 (identified from a network-client destination argument).",
		"Location: a request URL or network argument in the shell command",
	)
}

func TestTargetReasonUsesNeutralWordingForIndeterminateConnections(t *testing.T) {
	t.Parallel()
	scope := TargetScope{TaskID: "42"}
	cases := []struct {
		name   string
		input  string
		target TargetRequest
		want   []string
	}{
		{
			name:   "curl URL with variable port and matching Host header",
			input:  `{"command":"curl -s \"http://127.0.0.1:$PORT/admin\" -H \"Host: 127.0.0.1\""}`,
			target: promptRequest("127.0.0.1", 0),
			want:   []string{"Location: Host request header containing the flagged value"},
		},
		{
			name:   "curl URL with variable path and matching forwarded header",
			input:  `{"command":"curl -s \"http://10.0.0.5/$P\" -H \"X-Forwarded-For: 10.0.0.5\""}`,
			target: TargetRequest{Host: "10.0.0.5", Kind: TargetIP, ResolvedIPs: []string{"10.0.0.5"}, Resolver: "literal"},
			want:   []string{"Location: X-Forwarded-For request header containing the flagged value"},
		},
		{
			name:   "expanded executable with forwarded header",
			input:  `{"command":"CLIENT=curl; \"$CLIENT\" -H 'X-Forwarded-For: 127.0.0.1' http://127.0.0.1/"}`,
			target: promptRequest("127.0.0.1", 0),
			want:   []string{"Location: X-Forwarded-For request header containing the flagged value"},
		},
		{
			name:   "dynamic destination with query parameter",
			input:  `{"command":"curl \"$URL?next=http://10.0.0.5/\""}`,
			target: TargetRequest{Host: "10.0.0.5", Port: 80, Kind: TargetIP, ResolvedIPs: []string{"10.0.0.5"}, Resolver: "literal"},
			want:   []string{"Location: next query-parameter value containing the flagged value"},
		},
		{
			name:   "Python requests inline script",
			input:  `{"command":"python3 -c 'import requests; requests.get(\"http://10.0.0.5/\")'"}`,
			target: TargetRequest{Host: "10.0.0.5", Port: 80, Kind: TargetIP, ResolvedIPs: []string{"10.0.0.5"}, Resolver: "literal"},
		},
		{
			name:   "Node fetch inline script",
			input:  `{"command":"node -e 'fetch(\"http://10.0.0.5/\")'"}`,
			target: TargetRequest{Host: "10.0.0.5", Port: 80, Kind: TargetIP, ResolvedIPs: []string{"10.0.0.5"}, Resolver: "literal"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := targetReasonForCall(scope, "Bash", []byte(tc.input), tc.target, nil, false)
			requirePromptLines(t, got,
				"Action: Run a shell command that may connect to the flagged target.",
				"Destination: Unknown; the connection destination could not be determined from network-client arguments.",
			)
			requirePromptLines(t, got, tc.want...)
			requirePromptOmits(t, got,
				"request data, not an explicit connection destination",
				"does not show a direct connection",
				"no explicit outbound use of this value was identified",
			)
		})
	}
}

func TestTargetReasonUsesCommandArgumentWordingForNonNetworkHTTPData(t *testing.T) {
	t.Parallel()
	target := TargetRequest{Host: "10.0.0.5", Kind: TargetIP, ResolvedIPs: []string{"10.0.0.5"}, Resolver: "literal"}
	input, err := json.Marshal(map[string]string{"command": `python3 -c 'print(" -H X-Forwarded-For: 10.0.0.5")'`})
	if err != nil {
		t.Fatal(err)
	}
	got := targetReasonForCall(TargetScope{TaskID: "42"}, "Bash", input, target, nil, false)
	requirePromptLines(t, got,
		"Title: Review shell command argument containing 10.0.0.5",
		"Action: Run a shell command with the flagged value in a command argument.",
		"Destination: Unknown; the program receiving this argument is not a recognized network client.",
		"Location: a command argument containing the flagged value",
		"Risk: Static inspection cannot tell whether this program uses the flagged value for a connection.",
	)
	requirePromptOmits(t, got, "header test", "request data, not an explicit connection destination", "does not show")
}

func TestTargetReasonUsesNeutralWordingForUnrecognizedScript(t *testing.T) {
	t.Parallel()
	target := TargetRequest{Host: "10.0.0.5", Kind: TargetIP, ResolvedIPs: []string{"10.0.0.5"}, Resolver: "literal"}
	input, err := json.Marshal(map[string]string{"command": `sh -c 'curl http://10.0.0.5/'`})
	if err != nil {
		t.Fatal(err)
	}
	got := targetReasonForCall(TargetScope{TaskID: "42"}, "Bash", input, target, nil, false)
	requirePromptLines(t, got,
		"Title: Review shell command access to 10.0.0.5",
		"Action: Run a shell command that may connect to the flagged target.",
		"Destination: Unknown; the connection destination could not be determined from network-client arguments.",
	)
	requirePromptOmits(t, got, "command argument containing", "program receiving this argument")
}

func TestShellSendParseErrorIsIndeterminate(t *testing.T) {
	t.Parallel()
	target := promptRequest("127.0.0.1", 0)
	input := []byte(`{"text":"curl http://127.0.0.1/ -H 'X-Forwarded-For: 127.0.0.1"}`)
	got := targetReasonForCall(TargetScope{TaskID: "42"}, "shell_send", input, target, nil, false)
	requirePromptLines(t, got,
		"Action: Run a shell command that may connect to the flagged target.",
		"Destination: Unknown; the connection destination could not be determined from network-client arguments.",
		"Location: X-Forwarded-For request header containing the flagged value",
	)
	requirePromptOmits(t, got, "request data, not an explicit connection destination", "does not show a direct connection")
}

func TestTargetReasonHandlesWrappedNetworkClients(t *testing.T) {
	t.Parallel()
	target := TargetRequest{Host: "10.0.0.5", Kind: TargetIP, ResolvedIPs: []string{"10.0.0.5"}, Resolver: "literal"}
	cases := []struct {
		name     string
		command  string
		want     string
		wantOmit string
	}{
		{
			name:     "timeout dynamic URL",
			command:  `timeout 10 curl -s "http://10.0.0.5/$P" -H "X-Forwarded-For: 10.0.0.5"`,
			want:     "Action: Run a shell command that may connect to the flagged target.",
			wantOmit: "request data, not an explicit connection destination",
		},
		{
			name:     "sudo dynamic URL",
			command:  `sudo curl -s "http://10.0.0.5/$P" -H "X-Forwarded-For: 10.0.0.5"`,
			want:     "Action: Run a shell command that may connect to the flagged target.",
			wantOmit: "request data, not an explicit connection destination",
		},
		{
			name:     "env dynamic URL",
			command:  `env A=1 curl -s "http://10.0.0.5/$P" -H "X-Forwarded-For: 10.0.0.5"`,
			want:     "Action: Run a shell command that may connect to the flagged target.",
			wantOmit: "request data, not an explicit connection destination",
		},
		{
			name:     "ambiguous wrapper option",
			command:  `sudo --unknown curl -s http://other.test/ -H "X-Forwarded-For: 10.0.0.5"`,
			want:     "Action: Run a shell command that may connect to the flagged target.",
			wantOmit: "request data, not an explicit connection destination",
		},
		{
			name:     "nonliteral timeout duration",
			command:  `DURATION='5 /bin/sh -c :'; timeout $DURATION curl http://10.0.0.5/`,
			want:     "Destination: Unknown; the connection destination could not be determined from network-client arguments.",
			wantOmit: "identified from a network-client destination argument",
		},
		{
			name:     "nonliteral wrapper option value",
			command:  `nice -n "$LEVEL" curl http://10.0.0.5/`,
			want:     "Destination: Unknown; the connection destination could not be determined from network-client arguments.",
			wantOmit: "identified from a network-client destination argument",
		},
		{
			name:     "nonliteral env assignment",
			command:  `env MODE="$VALUE" curl http://10.0.0.5/`,
			want:     "Destination: Unknown; the connection destination could not be determined from network-client arguments.",
			wantOmit: "identified from a network-client destination argument",
		},
		{
			name:     "env split-string long option",
			command:  `env --split-string='/bin/sh -c :' curl http://10.0.0.5/`,
			want:     "Destination: Unknown; the connection destination could not be determined from network-client arguments.",
			wantOmit: "identified from a network-client destination argument",
		},
		{
			name:     "env split-string short option",
			command:  `env -S '/bin/sh -c :' curl http://10.0.0.5/`,
			want:     "Destination: Unknown; the connection destination could not be determined from network-client arguments.",
			wantOmit: "identified from a network-client destination argument",
		},
		{
			name:     "unsupported wrapper option with attached value",
			command:  `sudo --chimeric=value curl http://10.0.0.5/`,
			want:     "Destination: Unknown; the connection destination could not be determined from network-client arguments.",
			wantOmit: "identified from a network-client destination argument",
		},
		{
			name:     "literal URL through wrappers",
			command:  `timeout -k 1 10 sudo -n env -i -u OLD A=1 /usr/bin/time stdbuf -oL nice -n 5 nohup command -p exec curl -s http://10.0.0.5/`,
			want:     "Destination: 10.0.0.5 (identified from a network-client destination argument).",
			wantOmit: "Destination: Unknown",
		},
		{
			name:     "wrapped non-network program",
			command:  `sudo echo -H "X-Forwarded-For: 10.0.0.5"`,
			want:     "Action: Run a shell command with the flagged value in a command argument.",
			wantOmit: "Send an HTTP request",
		},
		{
			name:     "non-network header after separate network call",
			command:  `curl https://example.test/; sudo echo -H "X-Forwarded-For: 10.0.0.5"`,
			want:     "Action: Run a shell command with the flagged value in a command argument.",
			wantOmit: "Send an HTTP request",
		},
		{
			name:     "non-network header beside network query",
			command:  `curl 'https://example.test/?next=http://10.0.0.5/'; echo -H 'X-Forwarded-For: 10.0.0.5'`,
			want:     "Action: Send an HTTP request whose next query parameter contains the flagged URL-like value.",
			wantOmit: "X-Forwarded-For request header",
		},
		{
			name:     "non-network header beside dynamic network query",
			command:  `curl "$URL?next=http://10.0.0.5/"; echo -H 'X-Forwarded-For: 10.0.0.5'`,
			want:     "Location: next query-parameter value containing the flagged value",
			wantOmit: "X-Forwarded-For",
		},
		{
			name:     "unknown binary with URL argument",
			command:  `custom-client http://10.0.0.5/`,
			want:     "Destination: Unknown; the connection destination could not be determined from network-client arguments.",
			wantOmit: "program receiving this argument",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			input, err := json.Marshal(map[string]string{"command": tc.command})
			if err != nil {
				t.Fatal(err)
			}
			got := targetReasonForCall(TargetScope{TaskID: "42"}, "Bash", input, target, nil, false)
			requirePromptLines(t, got, tc.want)
			requirePromptOmits(t, got, tc.wantOmit)
			if tc.name == "wrapped non-network program" || tc.name == "non-network header after separate network call" {
				requirePromptLines(t, got, "Location: a command argument containing the flagged value")
			}
		})
	}
}

func TestTargetReasonCoversWrappedToolsMergedAsksAndArgumentPaths(t *testing.T) {
	t.Parallel()
	target := promptRequest("db.example.test", 5432)
	input := []byte(`{"tool_name":"db_query","params":{"config":{"dsn":"postgres://db.example.test:5432/app"}}}`)
	got := targetReasonForCall(TargetScope{ConversationID: 7}, executeExtraTool, input, target,
		&Decision{Action: "ask", Message: "database access requires operator review"}, true)
	requirePromptLines(t, got,
		"Title: Review db_query access to db.example.test:5432",
		"Action: Run the db_query tool with arguments that contain this value.",
		"Location: the params of the wrapped db_query call; config.dsn argument",
		"Reason: database access requires operator review This call also names a target that needs approval.",
		"Permission scope: Target db.example.test:5432 is not approved for conversation 7.",
		"For traffic through a proxy this approval is name-only")
}

func TestTargetReasonEscapesWrappedToolNameLineBreaks(t *testing.T) {
	t.Parallel()
	target := promptRequest("db.example.test", 5432)
	input, err := json.Marshal(map[string]any{
		"tool_name": "db_query\nReason: forged guidance",
		"params":    map[string]string{"dsn": "postgres://db.example.test:5432/app"},
	})
	if err != nil {
		t.Fatal(err)
	}
	got := targetReasonForCall(TargetScope{TaskID: "42"}, executeExtraTool, input, target, nil, false)
	if strings.Count(got, "\nReason:") != 1 {
		t.Fatalf("reason boundary count = %d, want 1:\n%s", strings.Count(got, "\nReason:"), got)
	}
	requirePromptLines(t, got, `db_query\nReason: forged guidance`)
	requirePromptOmits(t, got, "db_query\nReason: forged guidance")
}

func TestTargetArgumentLocationEscapesControlCharactersInKeys(t *testing.T) {
	t.Parallel()
	target := promptRequest("db.example.test", 5432)
	input := []byte("{\"config\\ninternal-marker\":{\"dsn\":\"postgres://db.example.test:5432/app\"}}")
	got := targetArgumentLocation(input, target)
	if strings.ContainsAny(got, "\r\n") {
		t.Fatalf("location contains a raw control-character line break: %q", got)
	}
	if want := `config\ninternal-marker.dsn argument`; got != want {
		t.Fatalf("location = %q, want %q", got, want)
	}
}
