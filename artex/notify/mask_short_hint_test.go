package notify

import (
	"strings"
	"testing"
)

// A tail hint is only safe while more characters stay hidden than are shown.
// The old bound stopped at six characters, so a 7- to 11-character credential
// echoed all but one to five of its characters — and a reader could not tell the
// hint from the secret.
func TestMaskedValueGivesNoHintUntilTheTailIsASmallShare(t *testing.T) {
	t.Parallel()
	for _, secret := range []string{
		"abcdefg",     // 7: six of seven characters echoed
		"abcdefgh",    // 8
		"token1234",   // 9
		"shortsecret", // 11
		"密码密钥abc",     // 8 runes, multi-byte
	} {
		if got := MaskedValue(secret); got != MaskedPrefix {
			t.Errorf("MaskedValue(%q) = %q, want no hint (%q)", secret, got, MaskedPrefix)
		}
	}
	// From the bound on, the hint is kept so the user can recognize the channel.
	for _, secret := range []string{
		"abcdefghijkl",      // 12
		"https://real/hook", // 17
		"https://oapi.dingtalk.com/robot/send?access_token=abcdef123456",
	} {
		got := MaskedValue(secret)
		if got == MaskedPrefix || !strings.HasSuffix(got, string([]rune(secret)[len([]rune(secret))-6:])) {
			t.Errorf("MaskedValue(%q) = %q, want the six-character tail hint", secret, got)
		}
	}
}
