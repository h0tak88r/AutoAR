package api

import (
	"net/http"
	"sync"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/scanner/chaos"
)

// pdKeyCheck is a seam for tests.
var pdKeyCheck = chaos.CheckKey

// apiTestPDKeys checks every configured ProjectDiscovery key against Chaos and
// reports each one by its last four characters: valid, invalid, rate limited
// or unreachable. The keys themselves never leave the server.
func apiTestPDKeys(c *gin.Context) {
	keys := chaos.Keys()
	type result struct {
		Key    string `json:"key"`
		Status string `json:"status"`
		Code   int    `json:"code,omitempty"`
		Error  string `json:"error,omitempty"`
	}
	out := make([]result, len(keys))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)
	for i, k := range keys {
		wg.Add(1)
		go func(i int, k string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			r := result{Key: chaos.Mask(k)}
			code, err := pdKeyCheck(k)
			r.Code = code
			switch {
			case err != nil:
				r.Status, r.Error = "unreachable", err.Error()
			case code == http.StatusOK || code == http.StatusNotFound:
				r.Status = "valid"
			case code == http.StatusUnauthorized || code == http.StatusForbidden:
				r.Status = "invalid"
			case code == http.StatusTooManyRequests:
				r.Status = "rate_limited"
			default:
				r.Status = "error"
			}
			out[i] = r
		}(i, k)
	}
	wg.Wait()
	valid := 0
	for _, r := range out {
		if r.Status == "valid" {
			valid++
		}
	}
	c.JSON(http.StatusOK, gin.H{"keys": out, "total": len(out), "valid": valid})
}
