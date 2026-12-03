package api

import "testing"

// Covers the model-reply shapes that broke the old first-{/last-} slice:
// trailing prose (with apostrophes), a brace group before the real object, and
// code fences. See parsePocdayDraft / extractJSONObjects.
func TestParsePocdayDraft(t *testing.T) {
	cases := []struct {
		name     string
		reply    string
		wantErr  bool
		wantTmpl string
		wantAct  bool
	}{
		{
			name:     "clean object",
			reply:    `{"actionable": true, "reason": "ok", "template": "id: x"}`,
			wantTmpl: "id: x",
			wantAct:  true,
		},
		{
			name:    "trailing prose with apostrophe",
			reply:   `{"actionable": false, "reason": "no proof"}  Note: it's not auto-detectable.`,
			wantAct: false,
		},
		{
			name:     "leading prose then object",
			reply:    "Here's the result:\n{\"actionable\": true, \"template\": \"id: y\"}",
			wantTmpl: "id: y",
			wantAct:  true,
		},
		{
			name:     "fenced object",
			reply:    "```json\n{\"actionable\": true, \"template\": \"id: z\"}\n```",
			wantTmpl: "id: z",
			wantAct:  true,
		},
		{
			name:     "incidental brace group before the real object",
			reply:    `prefix {not json} then {"actionable": true, "template": "id: w"}`,
			wantTmpl: "id: w",
			wantAct:  true,
		},
		{
			name:     "object wrapped in an extra brace pair",
			reply:    `{ {"actionable": true, "template": "id: q"} }`,
			wantTmpl: "id: q",
			wantAct:  true,
		},
		{
			name:    "no object",
			reply:   `sorry, I cannot produce that`,
			wantErr: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, err := parsePocdayDraft(tc.reply)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %+v", d)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if d.Template != tc.wantTmpl {
				t.Fatalf("template = %q, want %q", d.Template, tc.wantTmpl)
			}
			if d.Actionable != tc.wantAct {
				t.Fatalf("actionable = %v, want %v", d.Actionable, tc.wantAct)
			}
		})
	}
}
