package config

import (
	"strings"
	"testing"
)

// sslpassword (the passphrase of an encrypted client key) is as secret as
// password, and an upper-case keyword or query key names the same parameter.
func TestRedactSSLPasswordAndUpperCase(t *testing.T) {
	keyword := []struct{ name, in, want string }{
		{"sslpassword keyword", `host=h sslmode=verify-full sslpassword=keypass dbname=d`, `host=h sslmode=verify-full sslpassword=**** dbname=d`},
		{"quoted sslpassword keyword", `sslpassword='key pass' host=h`, `sslpassword=**** host=h`},
		{"upper-case PASSWORD keyword", `host=h PASSWORD=secret dbname=d`, `host=h password=**** dbname=d`},
		{"upper-case SSLPASSWORD keyword", `host=h SSLPASSWORD = keypass`, `host=h sslpassword=****`},
		{"both keywords", `password=one sslpassword=two host=h`, `password=**** sslpassword=**** host=h`},
		{"sslpassword after a parse failure", `postgres://u:pa%zz@h/d sslpassword=keypass`, `postgres://[redacted]`},
	}
	for _, tc := range keyword {
		t.Run(tc.name, func(t *testing.T) {
			if got := Redact(tc.in); got != tc.want {
				t.Fatalf("Redact(%q) = %q; want %q", tc.in, got, tc.want)
			}
		})
	}
	url := []struct{ name, in, secret, keep string }{
		{"sslpassword query", "postgres://u@h:5432/d?sslmode=verify-full&sslpassword=keypass", "keypass", "sslmode=verify-full"},
		{"upper-case PASSWORD query", "postgresql://u@h/d?PASSWORD=secret&sslmode=require", "secret", "sslmode=require"},
		{"upper-case SSLPASSWORD query", "postgres://u@h/d?SSLPASSWORD=keypass", "keypass", "SSLPASSWORD="},
		{"userinfo and sslpassword query", "postgres://u:userpass@h/d?sslpassword=keypass", "userpass", "sslpassword=%2A%2A%2A%2A"},
	}
	for _, tc := range url {
		t.Run(tc.name, func(t *testing.T) {
			got := Redact(tc.in)
			if strings.Contains(got, tc.secret) || !strings.Contains(got, tc.keep) {
				t.Fatalf("Redact(%q) = %q; want %q masked and %q kept", tc.in, got, tc.secret, tc.keep)
			}
		})
	}
}

func TestRedactEscapedAndMalformedPasswords(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{"quoted apostrophe", `host=localhost password='pa\'ss' dbname=d`, `host=localhost password=**** dbname=d`},
		{"unquoted space", `host=localhost password=pa\ ss dbname=d`, `host=localhost password=**** dbname=d`},
		{"escaped backslash", `password='pa\\ss' host=localhost`, `password=**** host=localhost`},
		{"escaped quote", `password="pa\"ss" host=localhost`, `password=**** host=localhost`},
		{"unterminated quoted password", `password='pa ss dbname=d`, `password=****`},
		{"trailing escape", `password=pa\`, `password=****`},
		{"multiple passwords", `password='one\'suffix' password=two\ suffix host=h`, `password=**** password=**** host=h`},
		{"opaque URL", `postgres:user:secret@host`, `postgres:[redacted]`},
		{"opaque URL query", `postgresql:user:secret@host?password=more`, `postgresql:[redacted]`},
		{"malformed url bad percent escape", `postgres://artex:p%ssSecret@db:5432/artex`, `postgres://[redacted]`},
		{"malformed postgresql url bad port", `postgresql://artex:TopSecret!@db:badport/artex`, `postgres://[redacted]`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Redact(tc.in); got != tc.want {
				t.Fatalf("Redact(%q) = %q; want %q", tc.in, got, tc.want)
			}
		})
	}
}

// A userinfo without a password, a secret in the fragment, and the pgpassword,
// passwd and auth keys are masked; host, port, database and the other
// parameters stay readable.
func TestRedactTokenUserinfoFragmentAndKeys(t *testing.T) {
	exact := []struct{ name, in, want string }{
		{"token-only userinfo", "postgres://s3cr3ttoken@db.example:5432/app?sslmode=require", "postgres://%2A%2A%2A%2A@db.example:5432/app?sslmode=require"},
		{"plain user name", "postgres://postgres@db.example/app", "postgres://%2A%2A%2A%2A@db.example/app"},
		{"token-only userinfo, https", "https://ghp_xxx@github.com/x", "https://%2A%2A%2A%2A@github.com/x"},
		{"token-only userinfo, unparseable", "https://tok%zz@git.example/x", "https://****@git.example/x"},
		{"malformed url bad port secret query", "https://api.example.com:badport/v1?api_key=sk_live_SECRET123&mode=test", "https://api.example.com:badport/v1?api_key=****&mode=test"},
		{"malformed url bad escape secret fragment", "https://app.example/cb%ZZ#access_token=tok_SECRET123&token_type=bearer", "https://app.example/cb%ZZ#access_token=****&token_type=bearer"},
		{"malformed url token userinfo with query at-sign fails closed", "https://tok%zz@git.example/x?email=a@b.com&api_key=sec1#refresh_token=sec2", "https://[redacted]"},
		{"malformed url user pass with bad port and secret query", "https://user:pass@host:badport/path?api_key=sec", "https://user:****@host:badport/path?api_key=****"},
		{"malformed url bad port with query at-sign fails closed", "https://host:badport/path?email=a@b.com&api_key=sec", "https://[redacted]"},
		{"malformed url bad port with fragment at-sign fails closed", "https://host:badport/path#email=a@b.com&access_token=sec", "https://[redacted]"},
		{"malformed url split password fails closed", "https://user:p?w#1@host/path?api_key=sec#token=t", "https://[redacted]"},
		{"malformed url split token userinfo fails closed", "https://tok%zz?x@host/path?api_key=sec", "https://[redacted]"},
		{"malformed url password with at-sign then slash fails closed", "https://user:pa@ss/w%zzrd@db.example/x", "https://[redacted]"},
		{"malformed url password with at-sign then query mark fails closed", "https://user:pa@ss:badport?w0rd@db.example/x?api_key=sec", "https://[redacted]"},
		{"malformed url password with at-sign then hash fails closed", "https://user:pa@ss#w%zzrd@db.example/x", "https://[redacted]"},
		{"malformed url email username with split password fails closed", "https://alice@corp.com:SuperSecret/Part2@db.example/app", "https://[redacted]"},
		{"malformed url leading at-sign with split password fails closed", "https://@user:SuperSecret/Part2@db.example/app", "https://[redacted]"},
		{"malformed url followed by second url with credentials fails closed", "https://tok%zz@a.example/x https://user:SuperSecret@b.example/y", "https://[redacted]"},
		{"keyword secret before a url that fails closed", "host=db.example password=hunter2 application_name=https://app.example#u=a@b.com&access_token=tok", "host=db.example password=**** application_name=https://[redacted]"},
		{"keyword secret before a split password that fails closed", "sslpassword=hunter2 https://user:p/w@db.example", "sslpassword=**** https://[redacted]"},
		{"user name kept beside a password", "postgres://u:pw@db.example/app", "postgres://u:%2A%2A%2A%2A@db.example/app"},
		{"access_token fragment", "https://app.example/cb#access_token=abc123&token_type=bearer", "https://app.example/cb#access_token=****&token_type=bearer"},
		{"semicolon fragment", "https://app.example/cb#a=1;access_token=abc123", "https://app.example/cb#a=1;access_token=****"},
		{"token fragment", "postgres://db.example/app?sslmode=require#token=t0k", "postgres://db.example/app?sslmode=require#token=****"},
		{"plain fragment", "https://app.example/docs#section-2", "https://app.example/docs#section-2"},
		{"pgpassword keyword", "host=db.example port=5432 dbname=app pgpassword=pgsecret", "host=db.example port=5432 dbname=app pgpassword=****"},
		{"PASSWD keyword", "host=db.example PASSWD='p w' dbname=app", "host=db.example passwd=**** dbname=app"},
		{"auth keyword", "host=db.example auth=tok3n dbname=app", "host=db.example auth=**** dbname=app"},
		{"no secret keyword", "host=db.example oauth_client=web dbname=app", "host=db.example oauth_client=web dbname=app"},
	}
	for _, tc := range exact {
		t.Run(tc.name, func(t *testing.T) {
			got := Redact(tc.in)
			if got != tc.want {
				t.Errorf("Redact(%q) = %q; want %q", tc.in, got, tc.want)
			}
			if strings.HasSuffix(tc.want, "[redacted]") {
				if twice := Redact(got); twice != got {
					t.Errorf("Redact(Redact(%q)) = %q; want idempotent %q", tc.in, twice, got)
				}
			}
		})
	}
	query := []struct {
		name, in, secret string
		keep             []string
	}{
		{"PGPASSWORD query", "postgres://db.example:5432/app?PGPASSWORD=pgsecret&application_name=api", "pgsecret", []string{"db.example:5432/app", "application_name=api"}},
		{"passwd and auth query", "postgresql://db.example/app?passwd=pw1&auth=tok2&sslmode=disable", "pw1", []string{"db.example/app", "sslmode=disable"}},
		{"auth query", "postgresql://db.example/app?Auth=tok2", "tok2", []string{"db.example/app", "Auth="}},
	}
	for _, tc := range query {
		t.Run(tc.name, func(t *testing.T) {
			got := Redact(tc.in)
			if strings.Contains(got, tc.secret) {
				t.Fatalf("Redact(%q) = %q; want %q masked", tc.in, got, tc.secret)
			}
			for _, k := range tc.keep {
				if !strings.Contains(got, k) {
					t.Fatalf("Redact(%q) = %q; want %q kept", tc.in, got, k)
				}
			}
		})
	}
}
