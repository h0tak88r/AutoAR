// Command panel is the AutoAR hosting control panel: an operator-only web UI to
// create / suspend / remove per-person AutoAR instances (via cloud/tenantctl.sh),
// manage the users inside each one, and see their status. No billing.
//
// Run:
//
//	PANEL_ADMIN_PASSWORD=... go run ./cloud/panel \
//	  -tenantctl /usr/local/bin/tenantctl -cloud-dir /opt/autoar-cloud
package main

import (
	"crypto/rand"
	"encoding/hex"
	"flag"
	"log"
	"net/http"
	"os"
	"strings"
	"time"
)

func env(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func main() {
	addr := flag.String("addr", env("PANEL_ADDR", ":9000"), "listen address")
	tenantctl := flag.String("tenantctl", env("PANEL_TENANTCTL", "/usr/local/bin/tenantctl"), "path to tenantctl.sh")
	cloudDir := flag.String("cloud-dir", env("PANEL_CLOUD_DIR", "/opt/autoar-cloud"), "AUTOAR_CLOUD_DIR (registry + per-tenant env files)")
	baseDom := flag.String("base-domain", env("PANEL_BASE_DOMAIN", "autoar.app"), "base domain for instance URLs")
	secure := flag.Bool("secure-cookies", env("PANEL_SECURE_COOKIES", "") == "true", "set Secure on the session cookie (behind HTTPS)")
	flag.Parse()

	pw := os.Getenv("PANEL_ADMIN_PASSWORD")
	if pw == "" {
		log.Fatal("PANEL_ADMIN_PASSWORD is required")
	}
	secret := env("PANEL_SESSION_SECRET", "")
	if secret == "" {
		b := make([]byte, 32)
		_, _ = rand.Read(b)
		secret = hex.EncodeToString(b)
		log.Printf("PANEL_SESSION_SECRET not set — using a random one (sessions reset on restart)")
	}

	auth := NewAuth(pw, secret, 12*time.Hour)
	tm := &ExecManager{Tenantctl: *tenantctl, CloudDir: *cloudDir, Timeout: 10 * time.Minute}
	api := NewHTTPTenantAPI(NewFileEnvResolver(*cloudDir))
	srv := NewServer(auth, tm, api, *baseDom, *secure)

	httpServer := &http.Server{Addr: *addr, Handler: srv.Routes(), ReadHeaderTimeout: 10 * time.Second}
	log.Printf("AutoAR panel on %s (tenantctl=%s, cloud-dir=%s)", *addr, *tenantctl, *cloudDir)
	log.Fatal(httpServer.ListenAndServe())
}
