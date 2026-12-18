package utils

import "testing"

// The DNS takeover scanner's NS and CNAME lines must land as findings of the
// right type, with the delegated zone or host as the target.
func TestParseDNSTakeoverLineTakeoverChecks(t *testing.T) {
	cases := []struct{ line, typ, target, status string }{
		{"[VULNERABLE] [SUBDOMAIN:dead.example.com] [NS:ns1.linode.com, ns2.linode.com] [PROVIDER:Linode] [STATUS:Vulnerable]", "ns-takeover", "dead.example.com", "Vulnerable"},
		{"[CANDIDATE] [SUBDOMAIN:odd.example.com] [NS:ns1.unknown-dns.example] [PROVIDER:unlisted] [STATUS:lame delegation]", "ns-takeover", "odd.example.com", "lame delegation"},
		{"[VULNERABLE] [SUBDOMAIN:files.example.com] [CNAME:gone.s3.amazonaws.com] [SERVICE:AWS/S3] [STATUS:page fingerprint, https 404] [LIST:Vulnerable]", "dns-takeover", "files.example.com", "page fingerprint, https 404"},
		{"[CANDIDATE] [SUBDOMAIN:blog.example.com] [CNAME:victim.github.io] [SERVICE:Github] [STATUS:page fingerprint, https 404] [LIST:Edge case]", "dns-candidate", "blog.example.com", "page fingerprint, https 404"},
	}
	for _, c := range cases {
		f := parseDNSTakeoverLine(c.line)
		if f == nil || f.Type != c.typ || f.Target != c.target || f.Status != c.status {
			t.Errorf("%s\n got %+v\nwant type=%s target=%s status=%s", c.line, f, c.typ, c.target, c.status)
		}
	}
}
