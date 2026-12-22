package traffic

import (
	"encoding/base64"
	"strconv"
)

// chainMarker is the Basic credentials of the capture marker a sandbox egress
// proxy sends to tr: the port of its direct leg and tr's capture token.
func chainMarker(tr *Traffic, port int) string {
	return base64.StdEncoding.EncodeToString([]byte(CaptureMarkerUser + ":" + strconv.Itoa(port) + ":" + tr.CaptureToken()))
}
