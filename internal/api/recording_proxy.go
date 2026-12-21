package api

// Wiring for the recording proxy (internal/recproxy): an operator-local HTTP(S)
// proxy that records every exchange it forwards into the captured_traffic store,
// tagged with the program/platform the host resolves to.
//
// It is OFF by default and starts only when the operator sets
// AUTOAR_RECORDING_PROXY_ADDR. HTTPS recording needs the operator-local CA
// (AUTOAR_RECPROXY_CA_CERT / _KEY) installed as trusted on the machine whose
// traffic is routed through the proxy; without it, HTTPS is blind-tunnelled and
// only plain HTTP is recorded. This records the operator's own routed testing
// of in-scope targets and adds no stealth or evasion behaviour.

import (
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/recproxy"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

const (
	recProxyAddrEnv = "AUTOAR_RECORDING_PROXY_ADDR"
	recProxyCACert  = "AUTOAR_RECPROXY_CA_CERT"
	recProxyCAKey   = "AUTOAR_RECPROXY_CA_KEY"
)

// recordExchange persists one proxied exchange, resolving its program/platform
// from the host so captured traffic lines up with the rest of a hunt.
func recordExchange(ex recproxy.Exchange) {
	e := db.CapturedExchange{
		Source:      "proxy",
		Method:      ex.Method,
		URL:         ex.URL,
		Host:        ex.Host,
		ReqHeaders:  ex.ReqHeaders,
		ReqBody:     string(ex.ReqBody),
		Status:      ex.Status,
		RespHeaders: ex.RespHeaders,
		RespBody:    string(ex.RespBody),
		DurationMS:  ex.Duration.Milliseconds(),
	}
	if ex.Host != "" {
		if hp := resolveHostProgramCached(db.HostOf(ex.Host)); hp.Program != "" {
			e.Program, e.Platform = hp.Program, hp.Platform
		}
	}
	if _, err := db.AddCapturedExchange(e); err != nil {
		log.Printf("[recproxy] store exchange: %v", err)
	}
}

// StartRecordingProxy starts the recording proxy when AUTOAR_RECORDING_PROXY_ADDR
// is set; otherwise it is a no-op.
func StartRecordingProxy() {
	addr := strings.TrimSpace(os.Getenv(recProxyAddrEnv))
	if addr == "" {
		return
	}
	var ca *recproxy.CA
	certPath := strings.TrimSpace(os.Getenv(recProxyCACert))
	keyPath := strings.TrimSpace(os.Getenv(recProxyCAKey))
	if certPath != "" && keyPath != "" {
		c, created, err := recproxy.LoadOrCreateCA(certPath, keyPath)
		if err != nil {
			log.Printf("[recproxy] CA load/create failed, HTTPS will be blind-tunnelled: %v", err)
		} else {
			ca = c
			if created {
				log.Printf("[recproxy] generated operator-local CA at %s — install it as a trusted root on the machine whose traffic you route through the proxy", certPath)
			}
			log.Printf("[recproxy] HTTPS MITM recording enabled (CA: %s)", certPath)
		}
	} else {
		log.Printf("[recproxy] no CA configured (set %s and %s to record HTTPS); HTTPS will be blind-tunnelled, HTTP recorded", recProxyCACert, recProxyCAKey)
	}

	proxy := recproxy.New(recordExchange, ca)
	srv := &http.Server{
		Addr:              addr,
		Handler:           proxy,
		ReadHeaderTimeout: 30 * time.Second,
	}
	utils.SafeGo("recproxy:listen", func() {
		log.Printf("[recproxy] recording proxy listening on %s", addr)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Printf("[recproxy] listen error: %v", err)
		}
	})
}
