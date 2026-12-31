package server

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

// cdpProxy is the server-owned authenticated CDP endpoint exposed to
// playwright-mcp. Every agent run receives an ephemeral 256-bit random token
// that is revoked when the run finishes. Unauthenticated callers (such as an
// agent Bash process scanning loopback ports) receive 401 Unauthorized, and
// requests while the operator holds control or another holder owns the lease
// receive 403 Forbidden.
//
// Residual risk: because playwright-mcp runs under the same executor UID as
// agent Bash, its --cdp-endpoint argv token is readable via /proc/<pid>/cmdline
// by same-UID agent processes while that run is active. Mitigations: Chromium
// itself exposes no TCP port on Unix (--remote-debugging-pipe), tokens are
// revoked immediately when the run ends, and this proxy re-checks token
// validity, operator hold (operatorActiveLocked), and active lease on every
// HTTP request and every WebSocket message so operator take-over cannot be
// bypassed even if the token is read.
type cdpProxy struct {
	b        *sharedBrowser
	ln       net.Listener
	srv      *http.Server
	addr     string
	upgrader websocket.Upgrader

	mu     sync.Mutex
	tokens map[string]string // token -> holder
	active map[*websocket.Conn]cdpClient
	epoch  uint64 // invalidates upgrades in progress during an operator takeover

	harvest *cdpHarvest // reads which requests the pages made, nil when off
}

type cdpClient struct {
	token  string
	cancel context.CancelFunc
}

func newCDPProxy(b *sharedBrowser) (*cdpProxy, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("cdp proxy listen: %w", err)
	}
	p := &cdpProxy{
		b:      b,
		ln:     ln,
		addr:   ln.Addr().String(),
		tokens: map[string]string{},
		active: make(map[*websocket.Conn]cdpClient),
		upgrader: websocket.Upgrader{
			ReadBufferSize:  1 << 16,
			WriteBufferSize: 1 << 16,
			CheckOrigin: func(r *http.Request) bool {
				origins := r.Header.Values("Origin")
				return len(origins) == 0 || len(origins) == 1 && originMatchesRequest(r)
			},
		},
	}
	p.srv = &http.Server{
		Handler:           p,
		ReadHeaderTimeout: 10 * time.Second,
	}
	p.harvest = newCDPHarvest(b.parent, b.cfg.Harvest, b.now)
	go func() { _ = p.srv.Serve(ln) }()
	return p, nil
}

func (p *cdpProxy) Close() {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.tokens = map[string]string{}
	p.disconnectLocked("")
	p.mu.Unlock()
	_ = p.srv.Close()
	p.harvest.close()
}

func (p *cdpProxy) IssueToken(holder string) (token string, endpoint string, revoke func()) {
	var raw [32]byte
	_, _ = rand.Read(raw[:])
	token = hex.EncodeToString(raw[:])
	p.mu.Lock()
	p.tokens[token] = holder
	p.mu.Unlock()
	endpoint = fmt.Sprintf("ws://%s/cdp/%s/devtools/browser", p.addr, token)
	return token, endpoint, func() { p.RevokeToken(token) }
}

func (p *cdpProxy) RevokeToken(token string) {
	if p == nil || token == "" {
		return
	}
	p.mu.Lock()
	delete(p.tokens, token)
	p.disconnectLocked(token)
	p.mu.Unlock()
}

// Upgraded sockets are not closed by http.Server.Close. Cancel in-flight
// requests as well as closing each socket, including idle readers.
func (p *cdpProxy) disconnectLocked(token string) {
	if token == "" {
		p.epoch++
	}
	for ws, client := range p.active {
		if token == "" || token == client.token {
			delete(p.active, ws)
			client.cancel()
			_ = ws.Close()
		}
	}
}

func (p *cdpProxy) disconnectAll() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.disconnectLocked("")
}

// authenticate extracts the bearer token from Authorization header or
// /cdp/<token>/... path prefix and matches it in constant time.
func (p *cdpProxy) authenticate(r *http.Request) (token, holder, restPath string, ok bool) {
	path := r.URL.Path
	if trimmed, hasPrefix := strings.CutPrefix(path, "/cdp/"); hasPrefix {
		if idx := strings.IndexByte(trimmed, '/'); idx >= 0 {
			token = trimmed[:idx]
			restPath = trimmed[idx:]
		} else {
			token = trimmed
			restPath = "/"
		}
	} else if tok := parseBearerToken(r.Header.Get("Authorization")); tok != "" {
		token = tok
		restPath = path
	}
	if token == "" {
		return "", "", "", false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	var matchedHolder string
	matched := false
	for k, h := range p.tokens {
		if len(k) == len(token) && subtle.ConstantTimeCompare([]byte(k), []byte(token)) == 1 {
			matchedHolder = h
			matched = true
		}
	}
	if !matched {
		return "", "", "", false
	}
	return token, matchedHolder, restPath, true
}

func (p *cdpProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	token, holder, rest, ok := p.authenticate(r)
	if !ok {
		http.Error(w, "unauthorized: valid per-run CDP token required", http.StatusUnauthorized)
		return
	}
	// Enforce operator lock and active lease at the CDP proxy layer too so
	// even a leaked per-run token cannot bypass operator control.
	p.b.mu.Lock()
	now := p.b.now()
	conn := p.b.conn
	p.mu.Lock()
	epoch := p.epoch
	p.mu.Unlock()
	opActive := p.b.operatorActiveLocked(now)
	leaseBlocked := p.b.lease.holder != "" && p.b.lease.holder != holder && p.b.lease.activeLocked(now)
	p.b.mu.Unlock()
	if opActive {
		http.Error(w, "forbidden: human operator holds control of the shared browser", http.StatusForbidden)
		return
	}
	if leaseBlocked {
		http.Error(w, "forbidden: shared browser lease held by another run", http.StatusForbidden)
		return
	}
	if conn == nil {
		http.Error(w, "shared browser is not running", http.StatusServiceUnavailable)
		return
	}

	if websocket.IsWebSocketUpgrade(r) {
		p.handleWS(w, r, token, holder, conn, epoch)
		return
	}

	switch rest {
	case "/json/version":
		wsURL := fmt.Sprintf("ws://%s/cdp/%s/devtools/browser", p.addr, token)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Browser":              "ARTEX-Shared-Browser",
			"Protocol-Version":     "1.3",
			"webSocketDebuggerUrl": wsURL,
		})
	case "/json", "/json/list":
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode([]any{})
	default:
		http.NotFound(w, r)
	}
}

// A dedicated flattened browser target gives each socket its own auto-attach
// events. The shared connection also carries unrelated panel and run sessions.
func (p *cdpProxy) handleWS(w http.ResponseWriter, r *http.Request, token, holder string, conn *cdpConn, epoch uint64) {
	ws, err := p.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer ws.Close()
	ws.SetReadLimit(32 << 20)
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	p.mu.Lock()
	if _, ok := p.tokens[token]; !ok || p.epoch != epoch {
		p.mu.Unlock()
		return
	}
	p.active[ws] = cdpClient{token, cancel}
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		delete(p.active, ws)
		p.mu.Unlock()
	}()

	authorized := func(event bool) bool {
		p.b.mu.Lock()
		defer p.b.mu.Unlock()
		now := p.b.now()
		lease := p.b.lease
		if ctx.Err() != nil || p.b.conn != conn || p.b.operatorActiveLocked(now) {
			return false
		}
		if lease.activeLocked(now) {
			return lease.holder == holder
		}
		// Initial browser RPCs can precede the first tool call. Never stream
		// events without an active lease.
		return !event
	}

	_, msg, err := ws.ReadMessage()
	if err != nil || !authorized(false) {
		return
	}
	result, err := conn.Call(ctx, "", "Target.attachToBrowserTarget", nil)
	var root cdpMessage
	if err != nil || json.Unmarshal(result, &root) != nil || root.SessionID == "" {
		return
	}
	defer conn.Send("", "Target.detachFromTarget", map[string]string{"sessionId": root.SessionID})
	evCh, unsub := conn.SubscribeRawEvents()
	defer unsub()

	var mu sync.Mutex
	sessions := map[string]bool{root.SessionID: true}
	taskID := cdpHarvestTask(holder)
	// Serialize event and reply delivery, restoring the browser session to
	// the unscoped form expected by the client.
	deliver := func(raw []byte, command string) error {
		mu.Lock()
		defer mu.Unlock()
		if !authorized(command == "") {
			return errCDPClosed
		}
		var frame cdpMessage
		if err := json.Unmarshal(raw, &frame); err != nil {
			return err
		}
		if command == "" {
			if !sessions[frame.SessionID] || frame.Method == "Page.screencastFrame" {
				return nil
			}
			p.harvest.offer(taskID, frame.Method, frame.Params)
			if frame.Method == "Target.attachedToTarget" || frame.Method == "Target.detachedFromTarget" {
				var child cdpMessage
				if json.Unmarshal(frame.Params, &child) != nil || child.SessionID == "" {
					return nil
				}
				if frame.Method == "Target.attachedToTarget" {
					sessions[child.SessionID] = true
				} else {
					delete(sessions, child.SessionID)
				}
			}
		} else if command == "Target.attachToTarget" || command == "Target.attachToBrowserTarget" {
			var child cdpMessage
			if json.Unmarshal(frame.Result, &child) == nil && child.SessionID != "" {
				sessions[child.SessionID] = true
			}
		}
		if frame.SessionID == root.SessionID {
			var envelope map[string]json.RawMessage
			if err := json.Unmarshal(raw, &envelope); err != nil {
				return err
			}
			delete(envelope, "sessionId")
			raw, _ = json.Marshal(envelope)
		}
		return ws.WriteMessage(websocket.TextMessage, raw)
	}
	go func() {
		defer cancel()
		defer ws.Close()
		for {
			select {
			case <-ctx.Done():
				return
			case <-conn.Done():
				return
			case ev, ok := <-evCh:
				if !ok || deliver(ev, "") != nil {
					return
				}
			}
		}
	}()

	for authorized(false) {
		var req cdpMessage
		if json.Unmarshal(msg, &req) != nil || req.Method == "" {
			return
		}
		if req.SessionID == "" {
			var envelope map[string]json.RawMessage
			if json.Unmarshal(msg, &envelope) != nil {
				return
			}
			envelope["sessionId"], _ = json.Marshal(root.SessionID)
			msg, _ = json.Marshal(envelope)
		} else {
			mu.Lock()
			allowed := sessions[req.SessionID]
			mu.Unlock()
			if !allowed {
				return
			}
		}
		reply, err := conn.ForwardRaw(ctx, msg)
		if err != nil || len(reply) > 0 && deliver(reply, req.Method) != nil {
			return
		}
		_, msg, err = ws.ReadMessage()
		if err != nil {
			return
		}
	}
}
