package api

import "testing"

func TestTemplateVersionOnlyReason(t *testing.T) {
	cases := []struct {
		name       string
		raw        string
		wantReject bool
	}{
		{
			name: "compare_versions dsl is version-only",
			raw: `id: CVE-2026-0001
info:
  name: Acme < 1.2.3
  severity: high
http:
  - method: GET
    path:
      - "{{BaseURL}}/api/version"
    extractors:
      - type: regex
        part: body
        regex:
          - '"version":"([0-9.]+)"'
    matchers:
      - type: dsl
        dsl:
          - compare_versions(version, '< 1.2.3')
`,
			wantReject: true,
		},
		{
			name: "Server header word is banner-only",
			raw: `id: CVE-2026-0002
info:
  name: Apache banner
  severity: high
http:
  - method: GET
    path:
      - "{{BaseURL}}"
    matchers:
      - type: word
        part: header
        words:
          - "Server: Apache/2.4.49"
`,
			wantReject: true,
		},
		{
			name: "X-Powered-By regex is banner-only",
			raw: `id: CVE-2026-0003
info:
  name: PHP banner
  severity: medium
requests:
  - method: GET
    path:
      - "{{BaseURL}}"
    matchers:
      - type: regex
        part: header
        regex:
          - 'X-Powered-By: PHP/5\.[0-9.]+'
`,
			wantReject: true,
		},
		{
			name: "generator meta is banner-only",
			raw: `id: CVE-2026-0004
info:
  name: WP generator
  severity: high
http:
  - method: GET
    path:
      - "{{BaseURL}}"
    matchers:
      - type: regex
        part: body
        regex:
          - '<meta name="generator" content="WordPress 5\.'
`,
			wantReject: true,
		},
		{
			name: "LFI payload is kept",
			raw: `id: CVE-2026-0010
info:
  name: Path traversal
  severity: high
http:
  - method: GET
    path:
      - "{{BaseURL}}/download?file=../../../../etc/passwd"
    matchers:
      - type: regex
        part: body
        regex:
          - "root:.*:0:0:"
`,
			wantReject: false,
		},
		{
			name: "SSTI payload is kept",
			raw: `id: CVE-2026-0011
info:
  name: SSTI
  severity: critical
http:
  - method: GET
    path:
      - "{{BaseURL}}/render?tpl={{7*7}}"
    matchers:
      - type: word
        part: body
        words:
          - "49"
`,
			wantReject: false,
		},
		{
			name: "SQLi time-based is kept",
			raw: `id: CVE-2026-0012
info:
  name: SQLi
  severity: critical
http:
  - method: GET
    path:
      - "{{BaseURL}}/item?id=1 AND sleep(5)"
    matchers:
      - type: dsl
        dsl:
          - "duration>=5"
`,
			wantReject: false,
		},
		{
			name: "interactsh RCE is kept",
			raw: `id: CVE-2026-0013
info:
  name: RCE OOB
  severity: critical
http:
  - raw:
      - |
        POST /run HTTP/1.1
        Host: {{Hostname}}

        cmd=nslookup {{interactsh-url}}
    matchers:
      - type: word
        part: interactsh_protocol
        words:
          - "dns"
`,
			wantReject: false,
		},
		{
			name: "POST auth bypass body check is kept",
			raw: `id: CVE-2026-0014
info:
  name: Auth bypass
  severity: high
http:
  - method: POST
    path:
      - "{{BaseURL}}/admin"
    body: "user=admin&bypass=1"
    matchers:
      - type: word
        part: body
        words:
          - "Admin Dashboard"
`,
			wantReject: false,
		},
		{
			name: "body content oracle (no banner) is kept",
			raw: `id: CVE-2026-0015
info:
  name: Sensitive file exposure
  severity: high
http:
  - method: GET
    path:
      - "{{BaseURL}}/.env"
    matchers:
      - type: word
        part: body
        words:
          - "DB_PASSWORD="
`,
			wantReject: false,
		},
		{
			name: "status-only is not version-only",
			raw: `id: CVE-2026-0016
info:
  name: Panel exists
  severity: low
http:
  - method: GET
    path:
      - "{{BaseURL}}/admin"
    matchers:
      - type: status
        status:
          - 200
`,
			wantReject: false,
		},
		{
			name:       "empty raw is kept",
			raw:        "",
			wantReject: false,
		},
		{
			name: "compare_versions alongside an exploit oracle is kept",
			raw: `id: CVE-2026-0017
info:
  name: Hybrid
  severity: critical
http:
  - method: GET
    path:
      - "{{BaseURL}}/x?f=../../../../etc/passwd"
    matchers:
      - type: dsl
        dsl:
          - compare_versions(version, '< 2.0.0')
      - type: regex
        part: body
        regex:
          - "root:.*:0:0:"
`,
			wantReject: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := templateVersionOnlyReason(tc.raw)
			if tc.wantReject && got == "" {
				t.Errorf("expected version-only rejection, got keep")
			}
			if !tc.wantReject && got != "" {
				t.Errorf("expected keep, got rejected: %q", got)
			}
		})
	}
}
