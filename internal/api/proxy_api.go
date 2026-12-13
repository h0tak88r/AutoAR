package api

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

func listProxies(c *gin.Context) {
	proxies, err := db.ListProxies()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if proxies == nil {
		proxies = []db.Proxy{}
	}
	c.JSON(http.StatusOK, proxies)
}

func createProxy(c *gin.Context) {
	var body struct {
		Label   string `json:"label"`
		URL     string `json:"url"`
		Region  string `json:"region"`
		Enabled *bool  `json:"enabled"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON"})
		return
	}
	body.URL = strings.TrimSpace(body.URL)
	if body.URL == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "url is required"})
		return
	}
	if _, err := url.Parse(body.URL); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid proxy URL"})
		return
	}
	enabled := true
	if body.Enabled != nil {
		enabled = *body.Enabled
	}
	p := &db.Proxy{
		Label:   strings.TrimSpace(body.Label),
		URL:     body.URL,
		Region:  strings.TrimSpace(strings.ToLower(body.Region)),
		Enabled: enabled,
		Status:  "unknown",
	}
	if err := db.SaveProxy(p); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	reloadProxyPool()
	c.JSON(http.StatusOK, p)
}

func updateProxy(c *gin.Context) {
	id := c.Param("id")
	var body struct {
		Label   *string `json:"label"`
		URL     *string `json:"url"`
		Region  *string `json:"region"`
		Enabled *bool   `json:"enabled"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON"})
		return
	}
	proxies, err := db.ListProxies()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	var found *db.Proxy
	for i := range proxies {
		if proxies[i].ID == id {
			found = &proxies[i]
			break
		}
	}
	if found == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "proxy not found"})
		return
	}
	if body.Label != nil {
		found.Label = strings.TrimSpace(*body.Label)
	}
	if body.URL != nil {
		u := strings.TrimSpace(*body.URL)
		if u == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "url cannot be empty"})
			return
		}
		found.URL = u
	}
	if body.Region != nil {
		found.Region = strings.TrimSpace(strings.ToLower(*body.Region))
	}
	if body.Enabled != nil {
		found.Enabled = *body.Enabled
	}
	if err := db.SaveProxy(found); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	reloadProxyPool()
	c.JSON(http.StatusOK, found)
}

func deleteProxy(c *gin.Context) {
	id := c.Param("id")
	if err := db.DeleteProxy(id); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	reloadProxyPool()
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func testProxy(c *gin.Context) {
	id := c.Param("id")
	proxies, err := db.ListProxies()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	var found *db.Proxy
	for i := range proxies {
		if proxies[i].ID == id {
			found = &proxies[i]
			break
		}
	}
	if found == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "proxy not found"})
		return
	}

	status, latency, testErr := probeProxy(found.URL)
	_ = db.UpdateProxyHealth(id, status, latency)
	reloadProxyPool()

	resp := gin.H{"status": status, "latency_ms": latency}
	if testErr != nil {
		resp["error"] = testErr.Error()
	}
	c.JSON(http.StatusOK, resp)
}

func probeProxy(proxyURL string) (string, int, error) {
	u, err := url.Parse(proxyURL)
	if err != nil {
		return "dead", 0, err
	}
	start := time.Now()
	conn, err := net.DialTimeout("tcp", u.Host, 5*time.Second)
	if err != nil {
		return "dead", 0, fmt.Errorf("connect: %w", err)
	}
	conn.Close()
	latency := int(time.Since(start).Milliseconds())

	client, err := utils.NewProxiedClient(proxyURL, 10*time.Second)
	if err != nil {
		return "error", latency, err
	}
	resp, err := client.Get("https://httpbin.org/ip")
	if err != nil {
		return "error", latency, fmt.Errorf("http: %w", err)
	}
	resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		return "healthy", latency, nil
	}
	return "error", latency, fmt.Errorf("status %d", resp.StatusCode)
}

func reloadProxyPool() {
	proxies, err := db.ListEnabledProxies()
	if err != nil {
		return
	}
	entries := make([]utils.ProxyEntry, len(proxies))
	for i, p := range proxies {
		entries[i] = utils.ProxyEntry{ID: p.ID, URL: p.URL, Region: p.Region}
	}
	utils.SetProxies(entries)
}

func startProxyHealthChecker() {
	go func() {
		for {
			time.Sleep(5 * time.Minute)
			checkAllProxies()
		}
	}()
}

func checkAllProxies() {
	proxies, err := db.ListProxies()
	if err != nil {
		return
	}
	deadCount := 0
	for _, p := range proxies {
		if !p.Enabled {
			continue
		}
		status, latency, _ := probeProxy(p.URL)
		_ = db.UpdateProxyHealth(p.ID, status, latency)
		if status == "dead" {
			deadCount++
		}
	}
	reloadProxyPool()
	enabledCount := 0
	for _, p := range proxies {
		if p.Enabled {
			enabledCount++
		}
	}
	if deadCount > 0 && deadCount == enabledCount {
		utils.SendPurposeWebhookErr("monitoring", fmt.Sprintf("Proxy pool exhausted: all %d enabled proxies are dead", deadCount))
	}
}
