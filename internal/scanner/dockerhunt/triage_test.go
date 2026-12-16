package dockerhunt

import (
	"strings"
	"testing"
)

func TestTriageInstruction(t *testing.T) {
	cases := []struct {
		instr string
		rule  string // "" = no rule should match
	}{
		{"COPY deploy_rsa /root/.ssh/id_rsa # buildkit", "ssh-private-key-copied"},
		{"ADD deploy_key /tmp/key", "ssh-private-key-copied"},
		{"COPY credentials /root/.aws/credentials", "cloud-credentials-copied"},
		{"COPY .npmrc /app/.npmrc", "package-registry-token-copied"},
		{"COPY .env /app/.env", "secret-file-copied"},
		{"COPY certs/server.key /etc/ssl/server.key", "secret-file-copied"},
		{"ENV AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY", "secret-in-env-or-arg"},
		{`ARG NPM_TOKEN="npm_abcdef123456"`, "secret-in-env-or-arg"},
		{"RUN git clone https://deploy:s3cretpass@gitlab.example.com/app.git", "credentials-in-url"},
		{"RUN npm config set //registry.npmjs.org/:_authToken=abcd1234efgh", "token-on-command-line"},
		{"RUN echo $KEY > /root/.ssh/id_rsa", "private-key-written"},
		// Benign steps.
		{"COPY . /app", ""},
		{"ENV PATH=/usr/local/bin:$PATH", ""},
		{"ARG NPM_TOKEN", ""},
		{"ENV API_KEY=$API_KEY", ""},
		{"RUN apt-get update && apt-get install -y openssh-client", ""},
		{"COPY package.json yarn.lock ./", ""},
	}
	for _, c := range cases {
		got := TriageInstruction(c.instr)
		if c.rule == "" {
			if len(got) != 0 {
				t.Errorf("%q: want no rule, got %q", c.instr, got[0].name)
			}
			continue
		}
		found := false
		for _, r := range got {
			if r.name == c.rule {
				found = true
			}
		}
		if !found {
			names := []string{}
			for _, r := range got {
				names = append(names, r.name)
			}
			t.Errorf("%q: want %s, got %v", c.instr, c.rule, names)
		}
	}
}

// fakeSecret builds a dummy secret-shaped value at runtime, so the source
// holds no literal the repository's secret scanner would flag.
func fakeSecret(prefix string, n int) string {
	return prefix + strings.Repeat("Xq7", n/3+1)[:n]
}

func TestMaskInstructionHidesSecrets(t *testing.T) {
	awsSecret := fakeSecret("", 40)
	ghToken := fakeSecret("gh"+"p_", 36)
	for _, c := range []struct{ in, secret string }{
		{"ENV AWS_SECRET_ACCESS_KEY=" + awsSecret, awsSecret},
		{"RUN git clone https://deploy:s3cretpassword@gitlab.example.com/app.git", "s3cretpassword"},
		{"RUN npm config set //registry.npmjs.org/:_authToken=abcd1234efgh5678", "abcd1234efgh5678"},
		{"RUN curl -H 'Authorization: Bearer " + ghToken + "' x", ghToken},
	} {
		got := MaskInstruction(c.in)
		if strings.Contains(got, c.secret) {
			t.Errorf("secret left in %q", got)
		}
	}
	// Digests and paths survive.
	keep := "COPY file:4c7a0f8e1b2d3c4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6a7b8c9d0e1f2a3 in /usr/local/lib/python3.12/site-packages"
	if got := MaskInstruction(keep); got != keep {
		t.Errorf("benign step changed: %q", got)
	}
}
