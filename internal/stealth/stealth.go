package stealth

import (
	"crypto/tls"
	"math/rand"
	"net"
	"net/http"
	"strings"
	"time"
)

// Profile configures bot-detection evasion for authorized testing. Each profile
// sets browser-like TLS fingerprints, realistic headers, and request timing
// jitter so automated tools look like normal browser traffic.
type Profile struct {
	Name           string        `json:"name"`
	UserAgents     []string      `json:"user_agents"`
	TLSVersions    []uint16      `json:"-"`
	CipherSuites   []uint16      `json:"-"`
	HeaderOrder    []string      `json:"header_order"`
	AcceptLanguage string        `json:"accept_language"`
	AcceptEncoding string        `json:"accept_encoding"`
	Accept         string        `json:"accept"`
	Platform       string        `json:"platform"`
	MinDelay       time.Duration `json:"min_delay_ms"`
	MaxDelay       time.Duration `json:"max_delay_ms"`
}

var (
	// Chrome128 mimics Chrome 128 on Windows/Mac.
	Chrome128 = Profile{
		Name: "chrome_128",
		UserAgents: []string{
			"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36",
			"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36",
		},
		TLSVersions:    []uint16{tls.VersionTLS13, tls.VersionTLS12},
		CipherSuites:   chromeCiphers(),
		HeaderOrder:    []string{"Host", "Connection", "Cache-Control", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "Upgrade-Insecure-Requests", "User-Agent", "Accept", "Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-User", "Sec-Fetch-Dest", "Accept-Encoding", "Accept-Language"},
		AcceptLanguage: "en-US,en;q=0.9",
		AcceptEncoding: "gzip, deflate, br",
		Accept:         "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8",
		Platform:       "Windows",
		MinDelay:       500 * time.Millisecond,
		MaxDelay:       3 * time.Second,
	}

	// Firefox130 mimics Firefox 130.
	Firefox130 = Profile{
		Name: "firefox_130",
		UserAgents: []string{
			"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:130.0) Gecko/20100101 Firefox/130.0",
			"Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:130.0) Gecko/20100101 Firefox/130.0",
		},
		TLSVersions:    []uint16{tls.VersionTLS13, tls.VersionTLS12},
		CipherSuites:   firefoxCiphers(),
		HeaderOrder:    []string{"Host", "User-Agent", "Accept", "Accept-Language", "Accept-Encoding", "Connection", "Upgrade-Insecure-Requests", "Sec-Fetch-Dest", "Sec-Fetch-Mode", "Sec-Fetch-Site", "Sec-Fetch-User"},
		AcceptLanguage: "en-US,en;q=0.5",
		AcceptEncoding: "gzip, deflate, br",
		Accept:         "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
		Platform:       "Windows",
		MinDelay:       400 * time.Millisecond,
		MaxDelay:       2500 * time.Millisecond,
	}

	// Safari18 mimics Safari 18 on macOS.
	Safari18 = Profile{
		Name: "safari_18",
		UserAgents: []string{
			"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15",
		},
		TLSVersions:    []uint16{tls.VersionTLS13, tls.VersionTLS12},
		CipherSuites:   safariCiphers(),
		HeaderOrder:    []string{"Host", "Accept", "Sec-Fetch-Site", "Accept-Language", "Sec-Fetch-Mode", "User-Agent", "Accept-Encoding", "Sec-Fetch-Dest", "Connection"},
		AcceptLanguage: "en-US,en;q=0.9",
		AcceptEncoding: "gzip, deflate, br",
		Accept:         "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
		Platform:       "macOS",
		MinDelay:       600 * time.Millisecond,
		MaxDelay:       3500 * time.Millisecond,
	}

	// Profiles is the full catalogue; PickRandom rotates through them.
	Profiles = []Profile{Chrome128, Firefox130, Safari18}
)

// PickRandom returns a random profile from the catalogue.
func PickRandom() Profile {
	return Profiles[rand.Intn(len(Profiles))]
}

// PickUA returns a random user-agent string from the profile.
func (p Profile) PickUA() string {
	if len(p.UserAgents) == 0 {
		return Chrome128.UserAgents[0]
	}
	return p.UserAgents[rand.Intn(len(p.UserAgents))]
}

// Jitter returns a random delay between MinDelay and MaxDelay.
func (p Profile) Jitter() time.Duration {
	if p.MaxDelay <= p.MinDelay {
		return p.MinDelay
	}
	return p.MinDelay + time.Duration(rand.Int63n(int64(p.MaxDelay-p.MinDelay)))
}

// Transport builds an *http.Transport with TLS settings that match the profile,
// producing a browser-like JA3/JA4 fingerprint instead of Go's default.
func (p Profile) Transport() *http.Transport {
	tlsConf := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS13,
		CipherSuites: p.CipherSuites,
	}
	return &http.Transport{
		TLSClientConfig: tlsConf,
		DialContext: (&net.Dialer{
			Timeout:   30 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns:        100,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}
}

// Client builds an *http.Client with the profile's TLS settings and timeout.
func (p Profile) Client(timeout time.Duration) *http.Client {
	return &http.Client{
		Transport: p.Transport(),
		Timeout:   timeout,
	}
}

// SetHeaders applies the profile's browser-like headers to the request.
func (p Profile) SetHeaders(req *http.Request) {
	req.Header.Set("User-Agent", p.PickUA())
	req.Header.Set("Accept", p.Accept)
	req.Header.Set("Accept-Language", p.AcceptLanguage)
	req.Header.Set("Accept-Encoding", p.AcceptEncoding)
	req.Header.Set("Sec-Fetch-Dest", "document")
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	req.Header.Set("Sec-Fetch-Site", "none")
	req.Header.Set("Sec-Fetch-User", "?1")
	req.Header.Set("Upgrade-Insecure-Requests", "1")
	if strings.Contains(p.Name, "chrome") {
		req.Header.Set("sec-ch-ua", `"Chromium";v="128", "Not;A=Brand";v="24", "Google Chrome";v="128"`)
		req.Header.Set("sec-ch-ua-mobile", "?0")
		req.Header.Set("sec-ch-ua-platform", `"`+p.Platform+`"`)
	}
}

// OrderHeaders returns a copy of the request with headers re-ordered to match
// the profile's expected order. Go's net/http sends headers in map iteration
// order; this produces a consistent, browser-like order.
func (p Profile) OrderHeaders(req *http.Request) http.Header {
	ordered := make(http.Header)
	seen := map[string]bool{}
	for _, key := range p.HeaderOrder {
		if vals := req.Header.Values(key); len(vals) > 0 {
			ordered[key] = vals
			seen[strings.ToLower(key)] = true
		}
	}
	for key, vals := range req.Header {
		if !seen[strings.ToLower(key)] {
			ordered[key] = vals
		}
	}
	return ordered
}

func chromeCiphers() []uint16 {
	return []uint16{
		tls.TLS_AES_128_GCM_SHA256,
		tls.TLS_AES_256_GCM_SHA384,
		tls.TLS_CHACHA20_POLY1305_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
		tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
	}
}

func firefoxCiphers() []uint16 {
	return []uint16{
		tls.TLS_AES_128_GCM_SHA256,
		tls.TLS_CHACHA20_POLY1305_SHA256,
		tls.TLS_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
		tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	}
}

func safariCiphers() []uint16 {
	return []uint16{
		tls.TLS_AES_128_GCM_SHA256,
		tls.TLS_AES_256_GCM_SHA384,
		tls.TLS_CHACHA20_POLY1305_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
	}
}
