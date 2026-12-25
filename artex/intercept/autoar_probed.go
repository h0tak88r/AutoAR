package intercept

import (
	"encoding/json"
	"strings"
)

// addProbed reads the target of AuthMatrix and the probe tools: the address of the request
// they probe. The rest of their input is what they send there, payloads and headers, and a
// host in it is no target. A recorded exchange has no address here. Each of these tools
// checks the address of every request once more before it sends it (GateRenderedURL).
func (l *targetList) addProbed(input []byte) {
	var in struct {
		Request struct {
			URL string `json:"url"`
		} `json:"request"`
	}
	_ = json.Unmarshal(input, &in) // a field of another type is skipped, the others are kept
	if t, ok := NormalizeTarget(in.Request.URL); ok {
		l.add(t)
		l.urls = append(l.urls, strings.TrimSpace(in.Request.URL))
	}
}
