package notify

import "github.com/Autumn-27/artex/sourceintel"

// Sanitize returns a copy of m whose free text carries no credential.
//
// A pushed message leaves the deployment: it is rendered into a Slack or Feishu
// card, an SMTP body, or a webhook template and stored by a third party that
// this deployment does not control. The summary of a finding is captured target
// text, so it can hold an Authorization header, a session cookie, a token in a
// query string, or a key pasted into a response body. Those must be scrubbed
// before rendering, not after: the renderers truncate to the channel's length
// limit, and a credential cut in half is still a credential.
func Sanitize(m Message) Message {
	out := m
	if len(m.Items) > 0 {
		out.Items = make([]Item, len(m.Items))
		for i, it := range m.Items {
			it.Name = sourceintel.RedactSecrets(it.Name)
			it.VulnClass = sourceintel.RedactSecrets(it.VulnClass)
			it.Summary = sourceintel.RedactSecrets(it.Summary)
			// Severity is free text from the model and an unknown value is echoed
			// as the label, so it reaches both the Markdown title and the webhook
			// payload as written.
			it.Severity = sourceintel.RedactSecrets(it.Severity)
			if len(it.Assets) > 0 {
				assets := make([]string, len(it.Assets))
				for j, a := range it.Assets {
					assets[j] = sourceintel.RedactSecrets(a)
				}
				it.Assets = assets
			}
			out.Items[i] = it
		}
	}
	return out
}
