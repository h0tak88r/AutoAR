package utils

import (
	"math/rand"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"time"
)

type ProxyEntry struct {
	ID     string
	URL    string
	Region string
}

type ProxyPool struct {
	mu      sync.RWMutex
	proxies []ProxyEntry
	idx     atomic.Uint64
}

var globalPool ProxyPool

func SetProxies(entries []ProxyEntry) {
	globalPool.mu.Lock()
	globalPool.proxies = entries
	globalPool.mu.Unlock()
}

func GetProxies() []ProxyEntry {
	globalPool.mu.RLock()
	defer globalPool.mu.RUnlock()
	out := make([]ProxyEntry, len(globalPool.proxies))
	copy(out, globalPool.proxies)
	return out
}

func PickProxy(region string) string {
	globalPool.mu.RLock()
	defer globalPool.mu.RUnlock()
	if len(globalPool.proxies) == 0 {
		return ""
	}
	candidates := globalPool.proxies
	if region != "" {
		var filtered []ProxyEntry
		for _, p := range globalPool.proxies {
			if p.Region == region {
				filtered = append(filtered, p)
			}
		}
		if len(filtered) > 0 {
			candidates = filtered
		}
	}
	if len(candidates) == 0 {
		return ""
	}
	if len(candidates) == 1 {
		return candidates[0].URL
	}
	i := globalPool.idx.Add(1)
	return candidates[i%uint64(len(candidates))].URL
}

func PickRandomProxy() string {
	globalPool.mu.RLock()
	defer globalPool.mu.RUnlock()
	if len(globalPool.proxies) == 0 {
		return ""
	}
	return globalPool.proxies[rand.Intn(len(globalPool.proxies))].URL
}

func NewProxiedTransport(proxyRaw string) (http.RoundTripper, error) {
	if proxyRaw == "" {
		return WrapWithBBHeader(NewPublicTransport()), nil
	}
	u, err := url.Parse(proxyRaw)
	if err != nil {
		return nil, err
	}
	tr := NewPublicTransport()
	tr.Proxy = http.ProxyURL(u)
	return WrapWithBBHeader(tr), nil
}

func NewProxiedClient(proxyRaw string, timeout time.Duration) (*http.Client, error) {
	if proxyRaw == "" {
		return NewPublicHTTPClient(timeout), nil
	}
	rt, err := NewProxiedTransport(proxyRaw)
	if err != nil {
		return nil, err
	}
	return &http.Client{
		Transport: rt,
		Timeout:   timeout,
	}, nil
}
