// Package traffic implements the request-recording subsystem (docs §10): an
// embedded go-mitmproxy proxy whose addon writes every target HTTP exchange into
// a human-browsable file tree, with a sidecar SQLite index for paged queries.
// Full capture, plaintext (no redaction), target HTTP only.
package traffic

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/internal/proxyguard"
	"github.com/Autumn-27/artex/oob"
	"github.com/Autumn-27/artex/traffic/rewrite"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/lqqyt2423/go-mitmproxy/cert"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
	_ "modernc.org/sqlite"
)

const indexSchema = `
CREATE TABLE IF NOT EXISTS exchanges (
  id           TEXT PRIMARY KEY,
  ts           INTEGER,
  host         TEXT,
  method       TEXT,
  url_template TEXT,
  url          TEXT,
  status       INTEGER,
  content_type TEXT,
  req_len      INTEGER,
  resp_len     INTEGER,
  path         TEXT,
  task_id      TEXT NOT NULL DEFAULT '',
  duration_ms  INTEGER NOT NULL DEFAULT 0,
  incomplete   INTEGER NOT NULL DEFAULT 0,
  wire_error   TEXT NOT NULL DEFAULT '',
  ordinal      INTEGER NOT NULL DEFAULT 0, -- order inside one second, see ordinal.go
  ordinal_backfilled INTEGER NOT NULL DEFAULT 0 -- 1: the ordinal comes from an upgrade
);
-- Replaces idx_ex_host(host): host lists skip the ts sort and Hosts() reads only the index.
CREATE INDEX IF NOT EXISTS idx_ex_host_ts ON exchanges(host, ts);
CREATE INDEX IF NOT EXISTS idx_ex_host_lower_ts ON exchanges(lower(host), ts);
DROP INDEX IF EXISTS idx_ex_host;
CREATE INDEX IF NOT EXISTS idx_ex_tmpl ON exchanges(host, url_template);
CREATE INDEX IF NOT EXISTS idx_ex_status ON exchanges(status);
CREATE INDEX IF NOT EXISTS idx_ex_resp   ON exchanges(resp_len);

CREATE TABLE IF NOT EXISTS exchange_bodies (
  id        TEXT PRIMARY KEY,
  req_head  TEXT NOT NULL DEFAULT '',
  req_body  BLOB,
  req_blob  TEXT,
  resp_head TEXT NOT NULL DEFAULT '',
  resp_body BLOB,
  resp_blob TEXT
);

CREATE TABLE IF NOT EXISTS blob_refs (
  hash        TEXT NOT NULL,
  exchange_id TEXT NOT NULL,
  PRIMARY KEY (hash, exchange_id)
);
CREATE INDEX IF NOT EXISTS idx_blob_refs_ex ON blob_refs(exchange_id);

-- WebSocket messages and SSE events of a stream exchange, in arrival order.
CREATE TABLE IF NOT EXISTS stream_messages (
  exchange_id  TEXT NOT NULL,
  seq          INTEGER NOT NULL,
  ts           INTEGER NOT NULL,            -- unix seconds, like exchanges.ts
  direction    TEXT NOT NULL,               -- 'c2s' | 's2c' | 'meta'
  kind         INTEGER NOT NULL,            -- WebSocket opcode (1 text, 2 binary), 0 for SSE and meta
  event        TEXT NOT NULL DEFAULT '',
  event_id     TEXT NOT NULL DEFAULT '',
  retry        INTEGER NOT NULL DEFAULT 0,
  size         INTEGER NOT NULL,            -- original payload size
  payload      BLOB,                        -- inline payload, or a preview when spilled
  payload_blob TEXT,                        -- sha256 of the spilled payload
  truncated    INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (exchange_id, seq)
);
CREATE INDEX IF NOT EXISTS idx_stream_messages_ex ON stream_messages(exchange_id, seq);

-- Rewrite-rule trace of an exchange, in order. The exchange row keeps what the
-- client sent and what the target answered; these rows say what the rules
-- changed on the way. An exchange is rewritten when it has an 'applied' row.
CREATE TABLE IF NOT EXISTS exchange_rewrites (
  exchange_id   TEXT NOT NULL,
  seq           INTEGER NOT NULL,
  phase         TEXT NOT NULL,              -- 'request' | 'response'
  source_kind   TEXT NOT NULL DEFAULT 'rule', -- 'rule' | 'hook'
  rule_id       INTEGER,                    -- NULL on a global or hook line
  hook_id       INTEGER,                    -- NULL on a rule or global line
  hook_version  INTEGER,                    -- NULL on a rule or global line
  rule_snapshot TEXT,                       -- JSON, no sensitive action value
  action        TEXT,
  field         TEXT,                       -- 'method' | 'url' | 'header:<Name>' | 'body' | 'status'
  outcome       TEXT NOT NULL,              -- 'applied' | 'skipped' | 'error'
  reason        TEXT NOT NULL DEFAULT '',
  before_hash   TEXT,
  after_hash    TEXT,
  after_inline  BLOB,
  after_blob    TEXT,
  PRIMARY KEY (exchange_id, seq)
);

-- Raw TCP streams relayed through the opt-in SOCKS5 CONNECT listener (P4.1a).
-- Stored separately from HTTP exchanges: a raw TCP stream never creates a row
-- in exchanges. Oversized directional payloads spill to _blobs/sha256 and
-- register their hashes in blob_refs under the stream's tcp-* id.
CREATE TABLE IF NOT EXISTS raw_tcp_streams (
  id          TEXT PRIMARY KEY,
  protocol    TEXT NOT NULL DEFAULT 'tcp',
  host        TEXT NOT NULL,
  port        INTEGER NOT NULL,
  started_at  INTEGER NOT NULL,             -- unix milliseconds
  ended_at    INTEGER NOT NULL,             -- unix milliseconds
  duration_ms INTEGER NOT NULL,
  c2s_bytes   INTEGER NOT NULL DEFAULT 0,
  s2c_bytes   INTEGER NOT NULL DEFAULT 0,
  truncated   INTEGER NOT NULL DEFAULT 0,
  c2s_preview BLOB,
  c2s_blob    TEXT,
  s2c_preview BLOB,
  s2c_blob    TEXT
);
CREATE INDEX IF NOT EXISTS idx_raw_tcp_host    ON raw_tcp_streams(host);
CREATE INDEX IF NOT EXISTS idx_raw_tcp_started ON raw_tcp_streams(started_at DESC, id DESC);

-- Raw UDP datagrams relayed through opt-in SOCKS5 UDP ASSOCIATE (P4.1c).
-- Stored separately from HTTP exchanges: a UDP datagram never creates a row
-- in exchanges. No fragmentation reassembly is performed: each forwarded
-- datagram is recorded individually as it arrives. Oversized payloads spill
-- atomically to _blobs/sha256 and register their hashes in blob_refs under
-- the datagram's udp-* id.
CREATE TABLE IF NOT EXISTS raw_udp_datagrams (
  id             TEXT PRIMARY KEY,
  association_id TEXT NOT NULL,
  protocol       TEXT NOT NULL DEFAULT 'udp',
  host           TEXT NOT NULL,
  port           INTEGER NOT NULL,
  direction      TEXT NOT NULL,              -- 'c2s' | 's2c'
  ts             INTEGER NOT NULL,           -- unix milliseconds
  size           INTEGER NOT NULL DEFAULT 0, -- datagram payload bytes
  preview        BLOB,
  blob           TEXT
);
CREATE INDEX IF NOT EXISTS idx_raw_udp_assoc ON raw_udp_datagrams(association_id, ts);
CREATE INDEX IF NOT EXISTS idx_raw_udp_host  ON raw_udp_datagrams(host);
CREATE INDEX IF NOT EXISTS idx_raw_udp_ts    ON raw_udp_datagrams(ts DESC, id DESC);
`

// ftsSchema is applied separately from indexSchema: a driver build without FTS5
// must degrade to "no full-text search" rather than take the whole recorder down.
// trigram (not the default unicode61) is required for two reasons this subsystem
// depends on: it matches arbitrary substrings — "ssw0r" finds "P@ssw0rd" — and it
// handles CJK, which unicode61 does not tokenize. Contentless (content=”) keeps
// only the index, since the text itself lives in exchange_bodies; contentless_delete
// lets rows be deleted without replaying the original text back in.
const ftsSchema = `CREATE VIRTUAL TABLE IF NOT EXISTS ex_fts USING fts5(
  content, tokenize='trigram', content='', contentless_delete=1
);`

const (
	// maxInlineBody is the cutoff between a body stored inline (SQLite column) and
	// one spilled to the content-addressed blob store.
	maxInlineBody = 256 * 1024
	// maxStreamPayload is how much of one WebSocket message or SSE event is kept.
	// A longer payload keeps its prefix, with truncated=1 and its original size.
	maxStreamPayload = 1024 * 1024
	// maxStreamMessages and maxStreamBytes bound one stream exchange (bytes as
	// stored, after truncation). Past either, storing stops and a single 'meta'
	// row records how many messages and bytes were dropped.
	maxStreamMessages = 10000
	maxStreamBytes    = 32 * 1024 * 1024
	// blobPreview is how much of a spilled body stays inline so readers can tell
	// what it is (JSON shape, SQL dump header, ZIP magic) without fetching it.
	blobPreview = 8 * 1024
	// maxIndexBody caps a single body's contribution to the full-text index. Text
	// is indexed in full below this; binary never reaches the index at all.
	maxIndexBody = 4 * 1024 * 1024
	// minTrigram is the shortest term the trigram tokenizer can match; shorter
	// queries fall back to metadata LIKE.
	minTrigram = 3
	// maxBlobRead caps one traffic_blob read so paging through a large body never
	// floods the agent's context.
	maxBlobRead = 8 * 1024
	// autoVacuumIncremental is SQLite's numeric value for auto_vacuum=incremental.
	autoVacuumIncremental = 2
	// reclaimChunkPages bounds how much index space one locked step returns to the
	// filesystem (pages are 4KiB, so ~32MB). Reclamation holds the write lock, and
	// record() runs before go-mitmproxy replies to the client, so an unbounded
	// pass would stall the very requests being recorded.
	reclaimChunkPages = 8192
	// reclaimMergePages bounds the full-text merge done alongside each chunk.
	// Deleting from a contentless_delete index only writes tombstones; merging is
	// what discards them, and left undone the index grows on every deletion.
	reclaimMergePages = 256
	// reclaimMergeSteps bounds how many merges one reclamation performs. fts5
	// offers no way to ask whether an index has settled — its special INSERT
	// registers a row change of its own, so change counting cannot tell a real
	// merge from a no-op — so the budget is simply spent down, and whatever is
	// left over falls to the next deletion.
	reclaimMergeSteps = 16
	// reclaimMaxSteps backstops the loop. Both merging and incremental_vacuum are
	// documented to stop making progress eventually, but a reclamation that cannot
	// converge must give up rather than spin holding the write lock.
	reclaimMaxSteps = 512
	// reclaimBudget caps one background reclamation. Deleting a busy host can free
	// gigabytes, and the next deletion resumes wherever this one stopped.
	reclaimBudget = 5 * time.Minute
)

// TrafficSearchDescription is persisted into the tool catalog for new and
// upgraded installations. Keep it in the traffic package so the runtime tool
// and the catalog migration cannot drift apart.
const TrafficSearchDescription = "Query the target traffic the recording proxy has captured (host is required; accepts a bare host, host:port, or full URL, optionally filtered further by URL substring or body keyword). When a port is specified, only that service's traffic is returned, avoiding cross-talk between different ports on the same IP. body_contains runs a full-text search over the captured request/response headers and bodies, supporting any substring including Chinese (at least 3 characters). Returns only an ultra-light index (id/method/url/status/resp_len) with no response content; once results are non-empty, use traffic_get to verify the request/response of each one, then hand the IDs that actually support the current vulnerability to bind_finding_traffic. Returns 3 by default, at most 10 per page; use page to paginate when there are more results."

// TrafficGetDescription is the traffic_get description, kept here for the same
// reason as TrafficSearchDescription.
const TrafficGetDescription = "Fetch the raw request/response of one captured traffic record by id (truncated when too large). Use together with traffic_search to avoid re-curling. A WebSocket (status 101) or SSE (text/event-stream) record shows only its handshake here; read its messages with traffic_messages. When proxy rewrite rules changed the exchange, the result starts with a REWRITTEN line naming the rule ids, and shows the request as the client sent it and the response as the target sent it. traffic_search searches only these original values: it never finds a value a rewrite rule wrote."

// Traffic runs the recording proxy and owns the file tree + index.
type Traffic struct {
	dir                string
	addr               string
	db                 *sql.DB
	wmu                writeLock // serializes record() vs DeleteHost (incl. blob GC)
	sigCacheMu         sync.Mutex
	sigCacheGen        uint64
	sigCache           map[string]signalCacheEntry
	sigScanBeforeCache func() // test-only hook invoked after SQLite scan, before caching
	seq                atomic.Int64
	lastOrdinal        atomic.Int64 // see nextOrdinal
	proxy              *mproxy.Proxy
	// fts reports whether the full-text index is available. False on a driver
	// build without FTS5: recording and metadata search still work, body search
	// degrades to unsupported rather than erroring.
	fts bool
	// hiddenRows is for the searches of members (autoar_search.go).
	hiddenRows hiddenRows
	// ftsq writes the full-text index off the request path (fts_queue.go). Nil
	// when fts is off, and on a zero value, where recording indexes inline.
	ftsq *ftsQueue
	// reaping tracks background reclamation of legacy trees and index space, so
	// shutdown and tests can wait for it instead of racing it.
	reaping sync.WaitGroup
	// incrementalVacuum reports whether the index can return freed pages to the
	// filesystem on its own. False on a database created before this was the
	// default: PRAGMA incremental_vacuum is a silent no-op there, so deletions
	// reclaim nothing until an explicit full compaction converts the file.
	incrementalVacuum bool
	// reclaiming keeps a single background reclamation in flight. Concurrent ones
	// would only contend for wmu, never finish sooner.
	reclaiming atomic.Bool
	// closed is shut by Close so a reclamation abandons its remaining budget
	// instead of holding shutdown open for minutes. Nil on the zero value, which
	// stopping() treats as "not closing".
	closed    chan struct{}
	closeOnce sync.Once
	// pass is the set of hosts whose MITM interception failed for a proxy/protocol
	// reason; connections to them are tunneled transparently (fail-open) so the
	// request still reaches the target, unrecorded, instead of being killed.
	// The value is the time the mark expires. After that, interception is tried again.
	pass sync.Map // hostname(string) -> time.Time
	// upstream is the global egress proxy every captured request is forwarded
	// through (nil = dial targets directly). Both the intercepted and the
	// transparent-passthrough paths honor it (go-mitmproxy's getUpstreamConn),
	// so no host escapes it. Hot-swappable at runtime via SetUpstreamProxy.
	upstream atomic.Pointer[url.URL]
	// Upstream routes of the client connections (capture.go). conns maps the
	// peer address of each live client connection to its ClientConn.Id, and
	// routes maps that id to the connection's *upstreamRoute once its first
	// request decided it. pinned holds the route PinUpstream registered for
	// a connection that has not sent a request yet, by the same address, and
	// pinTickets the upstreamPin of each pin by its ticket.
	conns      sync.Map
	routes     sync.Map
	pinned     sync.Map
	pinTickets sync.Map
	// tunnels counts the client connections that hold a CONNECT tunnel, and
	// tunnelConns maps the ClientConn.Id of each to the release of its slot.
	// pinTunnels counts the tunnels of the pinned leg.
	tunnels, pinTunnels proxyguard.Slots
	tunnelConns         sync.Map
	// verifyFingerprintTLS is nil in production, where x509.Certificate.Verify
	// uses system roots. Tests may replace only the verifier, not route behavior.
	verifyFingerprintTLS func(*x509.Certificate, x509.VerifyOptions) error
	// flowTasks keeps the task and optional Bash call attribution captured at
	// request time, so a response recorded after the client connection closed
	// still carries it.
	flowTasks        sync.Map // flowKey -> flowAttribution
	flowStarts       sync.Map // flowKey -> time.Time
	fingerprintFlows sync.Map // flowKey -> *upstreamRoute
	// fingerprintReqs keeps the context of the request a fingerprint client
	// connection has in flight, and originClosed the client connections whose
	// upstream connection closed while that request was still live. fpMu
	// serializes updates against connClosed so an upstream-close mark cannot be
	// recreated after connection cleanup.
	fpMu            sync.Mutex
	fingerprintReqs sync.Map // ClientConn.Id -> context.Context
	originClosed    sync.Map // ClientConn.Id -> struct{}
	// captureToken authenticates the capture marker of a sandbox egress
	// proxy (CaptureToken).
	captureToken string
	// oob, when set, correlates active task OOB tokens found in outgoing
	// request URL/headers/body with the recorded exchange id and contributes
	// callback signals to passive scans.
	oob atomic.Pointer[oob.Store]
	// taskAuthKey signs per-task local attribution credentials (TaskProxyURL),
	// kept distinct from captureToken so local Bash cannot forge artex-capture
	// chains or another task's task_id.
	taskAuthKey []byte
	// requireAuth enforces authenticated credentials even for loopback clients
	// (non-loopback peers and unknown/forged credentials are always refused).
	requireAuth atomic.Bool
	// The loopback leg of PinUpstream, started on first use.
	pinLegOnce sync.Once
	pinLegAddr string
	pinLegErr  error
	// The loopback relay used for https:// global egress proxies so proxy TLS
	// verification stays independent of target-side SslInsecure.
	upstreamLegOnce   sync.Once
	upstreamLegAddr   string
	upstreamLegTicket string
	upstreamLegErr    error
	upstreamTunnels   proxyguard.Slots
	upstreamTLSConfig atomic.Pointer[tls.Config]
	// wsUpgrades records ClientConn.Id values transitioning through a WSS
	// upgrade so ServerConnected can wrap the upstream socket with a read cap.
	wsUpgrades sync.Map
	// rewriteRules is the compiled snapshot of the rewrite rules, replaced as a
	// whole by SetRewriteRules and applied by the sink (rewrite_flow.go).
	rewriteRules atomic.Pointer[rewrite.Set]
	// tamperHooks is the compiled snapshot of enabled Go tampering hooks (P4.2),
	// replaced by SetTamperHooks. Nil when ARTEX_TAMPER_HOOKS_ENABLED is off or
	// no hooks are enabled.
	tamperHooks atomic.Pointer[HookSet]
	// deletes checks what deletes something, connected by deleteHooks (deletes.go).
	deletes     *deleteGuard
	deleteHooks atomic.Pointer[DeleteHooks]
	// linkedLogins are the addresses of the accounts of linked browsers (delete_linked.go).
	linkedLogins sync.Map
	ownerCheck   atomic.Pointer[OwnerCheck] // SetOwnerCheck
	// observer receives each exchange recorded for a task (observer.go). Nil
	// when nobody observes.
	observer atomic.Pointer[func(Observed)]
	// extraObservers are additional observers (e.g. the stagnation detector)
	// called after observer. Protected by observerMu.
	observerMu     sync.Mutex
	extraObservers []func(Observed)
	// transportObservers receive task-attributed transport failures that
	// produced no HTTP response (wire tool dial/read errors). Protected by
	// observerMu.
	transportObservers []func(Observed)
	// causal is the passive causal signal analyzer fed from observed traffic.
	causal atomic.Pointer[CausalAnalyzer]
	// causalGen advances when recorded traffic is deleted; causalPublishMu
	// serializes causal observation publication with that invalidation.
	causalGen       atomic.Uint64
	causalPublishMu sync.Mutex
	// snaps keeps the original of each request a rule rewrote until its
	// exchange is recorded (rewrite_flow.go). Nil on the zero value.
	snaps *snapTable
	// sweeping tracks the snapshot sweeper, which runs until Close. It is kept
	// apart from reaping, which only ever holds work that finishes on its own.
	sweeping sync.WaitGroup
	// socks holds the opt-in SOCKS5 CONNECT listener when started via StartSOCKS5.
	socksMu sync.Mutex
	socks   *socks5Server
	// transparent holds the opt-in Linux transparent TCP listener when started
	// via StartTransparentTCP (P4.1b).
	transparentMu sync.Mutex
	transparent   *transparentServer
	// bashLoop tracks active Bash calls and preempts stagnant proxy loops.
	bashLoopOnce sync.Once
	bashLoop     atomic.Pointer[BashLoopGuard]
	// logins keeps predefined accounts from being locked (login_guard.go), and
	// loginFlows the login each proxied flow carries.
	logins     atomic.Pointer[loginGuard]
	loginFlows sync.Map // flowKey -> *loginAttempt
	// policyStart captures the task's committed constraint policy snapshot at
	// outbound request start; policyStarts remembers each recorded exchange's
	// start provenance in a bounded FIFO ring for clean-room replay.
	policyStart   atomic.Pointer[PolicyStartFunc]
	policyStartMu sync.Mutex
	policyStarts  map[string]db.ConstraintPolicySnapshot
	policyRing    []string
	policyRingPos int
	walls         wallGuard // AutoAR: hosts that refuse everything (autoar_wall.go)
	// synced commits with synchronous=FULL. Deletes and archive imports use it: once
	// they return, blobs, staged trees, the staging journal or the archive package
	// are removed for good, so a power loss must not undo them.
	synced *sql.DB
	// writes batches the commits of concurrent recorders (write_batch.go).
	writes writeQueue
	// recon and backoff read the answers of the target (recon.go).
	recon   *reconTracker
	backoff *egress.Backoff
	// relaxed names the tasks whose Bash loops and not-found runs stop nothing.
	relaxed atomic.Pointer[func(taskID string) bool]
	// hints points an intent to RawHTTP and RaceHTTP (wire_hints.go).
	hints *hintTracker
	// leads keeps the parsed exchanges that the planner reads (observer_state.go).
	leads *leadStore
	// sessions holds RAM-only live browser session jars (session_vault.go).
	// Never persisted to SQLite, PostgreSQL, archives, or HAR exports.
	sessionsOnce sync.Once
	sessions     *SessionVault
}

// Sessions returns the RAM-only browser session vault for this Traffic store.
func (t *Traffic) Sessions() *SessionVault {
	if t == nil {
		return nil
	}
	t.sessionsOnce.Do(func() {
		if t.sessions == nil {
			t.sessions = NewSessionVault()
		}
	})
	return t.sessions
}

// SessionCredentialsForURL resolves live browser session credentials for label
// and rawURL from RAM.
func (t *Traffic) SessionCredentialsForURL(label, rawURL string) ([]HARHeader, error) {
	if t == nil {
		return nil, ErrSessionNotFound
	}
	return t.Sessions().CredentialsForURL(label, rawURL)
}

// SessionSummaries returns metadata summaries of all live browser sessions.
func (t *Traffic) SessionSummaries() []SessionSummary {
	if t == nil {
		return []SessionSummary{}
	}
	return t.Sessions().List()
}

// RedactSessionHead scrubs credential headers and remembered session secrets
// from a raw HTTP request or response head.
func (t *Traffic) RedactSessionHead(raw []byte) []byte {
	if t == nil {
		return append([]byte(nil), raw...)
	}
	return t.Sessions().RedactHead(raw)
}

// RedactSessionBytes scrubs remembered session secrets from raw bytes.
func (t *Traffic) RedactSessionBytes(raw []byte) []byte {
	if t == nil {
		return append([]byte(nil), raw...)
	}
	return t.Sessions().RedactBytes(raw)
}

// SetRelaxedTasks sets which tasks are exempt from the stop of repeating Bash calls
// and from the not-found storm. Their traffic is recorded, scoped and rate limited
// like any other.
func (t *Traffic) SetRelaxedTasks(fn func(taskID string) bool) { t.relaxed.Store(&fn) }

func (t *Traffic) relaxedTask(taskID string) bool {
	fn := t.relaxed.Load()
	return fn != nil && *fn != nil && taskID != "" && (*fn)(taskID)
}

// Open initializes the traffic tree, blob store and SQLite index under dir.
func Open(dir, addr string) (*Traffic, error) {
	// A symlinked dir or _ca, or a symlinked or hard-linked CA file, would lead
	// the writes below and go-mitmproxy's own out of dir: refuse it before anything
	// is created (cakey_unix.go).
	if err := checkCATree(dir); err != nil {
		return nil, fmt.Errorf("check the MITM CA directory: %w", err)
	}
	for _, d := range []string{dir, filepath.Join(dir, "_ca")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return nil, err
		}
	}
	if err := prepareIndex(dir); err != nil {
		return nil, fmt.Errorf("protect traffic index: %w", err)
	}
	blobsRoot := filepath.Join(dir, "_blobs")
	if err := os.MkdirAll(blobsRoot, 0o700); err != nil {
		return nil, err
	}
	if err := resetStaging(dir); err != nil {
		return nil, fmt.Errorf("prepare the blob staging directory: %w", err)
	}
	tightenBlobPerms(blobsRoot)
	// busy_timeout is a per-connection setting, so it belongs in the DSN rather
	// than in a one-off Exec: the pool opens connections on demand, and an Exec
	// only configures whichever one happened to serve it — leaving every other
	// connection to fail instantly the moment a writer holds the database.
	// The driver splits the DSN at the first '?', so a data directory containing
	// one would silently name a different file; that path falls back to a bare
	// DSN, where initIndex still applies the pragmas to its own connection.
	//
	// synchronous=NORMAL syncs the log at checkpoints instead of at each commit,
	// which the proxy waited for once per exchange. A killed process loses nothing.
	// A power loss can lose the exchanges since the last sync, and the index stays
	// consistent.
	index := filepath.Join(dir, "_index", "index.sqlite")
	dsn, syncedDSN := index, index
	if !strings.ContainsRune(index, '?') {
		pragmas := "file:" + index + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous"
		dsn, syncedDSN = pragmas+"(NORMAL)", pragmas+"(FULL)"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	t := &Traffic{dir: dir, addr: addr, db: db, closed: make(chan struct{}), snaps: newSnapTable(), captureToken: rand.Text(), taskAuthKey: []byte(rand.Text())}
	t.requireAuth.Store(recordingProxyRequireAuthDefault())
	var seqSeed [2]byte
	if _, rerr := rand.Read(seqSeed[:]); rerr == nil {
		t.seq.Store(int64(binary.BigEndian.Uint16(seqSeed[:]) % 10000))
	}
	if err := t.initIndex(); err != nil {
		db.Close()
		return nil, err
	}
	t.recon, t.backoff = newReconTracker(NotFoundStorm()), egress.NewBackoff()
	t.hints = newHintTracker()
	t.leads = newLeadStore(t)
	t.sessions = NewSessionVault()
	if t.fts {
		t.ftsq = newFTSQueue(t)
		t.ftsq.resume()
	}

	// Again just before the CA is loaded or created.
	if err := checkCATree(dir); err != nil {
		db.Close()
		return nil, fmt.Errorf("check the MITM CA directory: %w", err)
	}
	// The CA is created (if missing) and loaded here, under a verified root, never
	// by go-mitmproxy: it would write the files by path, following a symlink or a
	// hard link planted while it generates the key (ca.go).
	ca, err := loadCA(dir)
	if err != nil {
		db.Close()
		return nil, fmt.Errorf("load the MITM CA: %w", err)
	}
	// Cancellation during teardown is not a proxy failure; without this the
	// library's error branch would print a goroutine stack per cancelled
	// request to stderr / the host's docker logs (proxy_log_quiet.go).
	installProxyLogFilter()
	p, err := mproxy.NewProxy(&mproxy.Options{
		Addr:        addr,
		SslInsecure: true,
		NewCaFunc:   func() (cert.CA, error) { return ca, nil },
	})
	if err != nil {
		db.Close()
		return nil, err
	}
	// Older versions let go-mitmproxy write the CA private key with os.Create
	// (0666 less the umask), readable by every local user, the agents' executor
	// included. Only the proxy in this process needs it. The certificate beside it
	// (CACertPath) stays readable: the agents' tools trust it. The key is checked
	// through a descriptor under dir and never chmodded by path or in place
	// (cakey_unix.go).
	if err := restrictCAKey(dir); err != nil {
		db.Close()
		return nil, fmt.Errorf("restrict the MITM CA key: %w", err)
	}
	// Upstream selection. By default (no global egress proxy set) targets are
	// dialed DIRECTLY: go-mitmproxy's own default upstream uses
	// http.ProxyFromEnvironment, so an HTTP_PROXY/HTTPS_PROXY in the environment
	// (a VPN/system proxy) would make it forward target requests through that
	// external proxy — which can't reach the target → 502. Returning nil forces
	// a direct dial. When a global egress proxy IS configured (SetUpstreamProxy),
	// every captured request — intercepted AND transparently tunneled — is
	// forwarded through it instead, so no host leaks the real source IP.
	//
	// A connection from a sandbox egress proxy, or one a panel tool pinned
	// (capture.go), goes through its leg instead: the target is then dialled
	// under the task policy. The egress proxy dials it from the sandbox,
	// whatever the global proxy; a pin opens the address its policy approved
	// from here, through the global proxy when one is set (openUpstream). The
	// route is decided by admit on the connection's first request, which is
	// also where a capture marker without the capture token is refused.
	p.SetAuthProxy(t.admit)
	p.SetUpstreamProxy(func(req *http.Request) (*url.URL, error) {
		route, err := t.route(req)
		if err != nil {
			return nil, err
		}
		if route.leg != nil {
			return route.legFor(req), nil
		}
		u := t.upstream.Load()
		if u != nil && strings.EqualFold(u.Scheme, "https") {
			return t.upstreamLeg()
		}
		return u, nil
	})
	// MITM every host by default. Target-triggered automatic fail-open
	// passthrough is disabled so a target cannot suppress its own recording;
	// only explicit entries in t.pass tunnel unrecorded (with a warning).
	// A connection of the scope guard is never tunneled: nothing could check its
	// requests then.
	p.SetShouldInterceptRule(func(req *http.Request) bool {
		route, err := t.route(req)
		if err != nil || route.verifyTargetTLS || route.admit != nil || route.part != nil {
			// Fingerprints must remain visible to the recorder. An undecided route
			// also stays intercepted rather than falling into a raw TLS tunnel.
			return true
		}
		if t.tunneling(req.Host) || t.tunneling(hostOnly(req.Host)) {
			slog.Warn("[traffic] bypassing MITM recording for explicitly marked passthrough host", "host", req.Host)
			return false
		}
		return true
	})
	p.AddAddon(&sink{t: t})
	p.AddAddon(&requestGuard{t: t})
	t.deletes = &deleteGuard{t: t}
	p.AddAddon(t.deletes) // after the sink: it sees what the rewrite rules leave
	p.AddAddon(&lastAnswer{})
	// Last, so that no error path above has to close it: it connects on first use.
	if t.synced, err = sql.Open("sqlite", syncedDSN); err != nil {
		db.Close()
		return nil, err
	}
	t.proxy = p
	t.causal.Store(NewCausalAnalyzer())
	t.sweeping.Go(t.sweepSnapshots) // stops on t.closed; Close waits for it
	return t, nil
}

// initIndex applies the schema on a single pinned connection. Pinning is what
// makes auto_vacuum reliable: it can only be set while the database still holds
// no tables, and only the VACUUM that follows writes it into the file header —
// two steps a pooled *sql.DB is free to route to different connections, which
// would silently drop the setting.
//
// auto_vacuum=incremental is what lets a deletion hand freed pages back to the
// filesystem. Without it SQLite merely chains them onto its freelist, so the
// index file never shrinks no matter how much traffic is deleted — and since
// every body below maxInlineBody lives in that file, plus a trigram index
// roughly twice the size of the text it covers, a capture-heavy install ends up
// holding gigabytes for traffic it no longer has. On a database that already has
// tables the pragma is a documented no-op, so installs created before this keep
// auto_vacuum=0 until a full compaction converts the file; incrementalVacuum
// records that so reclaim can say so instead of pretending to reclaim.
func (t *Traffic) initIndex() error {
	ctx := context.Background()
	conn, err := t.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	// Re-applied rather than left to the DSN so the bare-DSN fallback in Open is
	// still correct: journal_mode persists in the file header, which is what every
	// later connection reads.
	for _, p := range []string{`PRAGMA journal_mode=WAL`, `PRAGMA busy_timeout=5000`} {
		if _, err := conn.ExecContext(ctx, p); err != nil {
			return err
		}
	}
	var tables int
	if err := conn.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type='table'`).Scan(&tables); err != nil {
		return err
	}
	if tables == 0 {
		for _, p := range []string{`PRAGMA auto_vacuum=incremental`, `VACUUM`} {
			if _, err := conn.ExecContext(ctx, p); err != nil {
				return err
			}
		}
	}
	var mode int
	if err := conn.QueryRowContext(ctx, `PRAGMA auto_vacuum`).Scan(&mode); err != nil {
		return err
	}
	t.incrementalVacuum = mode == autoVacuumIncremental
	if !t.incrementalVacuum {
		slog.Warn("[traffic] index database does not have incremental vacuum enabled: deleting traffic will not shrink index.sqlite; run one storage compaction to convert it", "auto_vacuum", mode)
	}
	if _, err := conn.ExecContext(ctx, indexSchema); err != nil {
		return err
	}
	if err := ensureExchangesTaskIDColumn(ctx, conn); err != nil {
		return err
	}
	if err := ensureExchangesDurationColumn(ctx, conn); err != nil {
		return err
	}
	if err := ensureExchangesWireStateColumns(ctx, conn); err != nil {
		return err
	}
	if err := ensureExchangesOrdinal(ctx, conn); err != nil {
		return err
	}
	if err := ensureExchangeRewritesHookColumns(ctx, conn); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, recordedSchema+madeSchema); err != nil { // AutoAR
		return err
	}
	if _, err := conn.ExecContext(ctx, ftsSchema); err != nil {
		slog.Warn("[traffic] full-text index unavailable; body search will be disabled", "err", err)
		return nil
	}
	if _, err := conn.ExecContext(ctx, ftsPendingSchema); err != nil {
		return err
	}
	t.fts = true
	return nil
}

// SetTamperHooks atomically swaps the compiled tampering-hook snapshot used by
// the capture proxy. Passing nil disables hook execution (baseline fast path).
func (t *Traffic) SetTamperHooks(hs *HookSet) {
	if t == nil {
		return
	}
	t.tamperHooks.Store(hs)
}

// TamperHooks returns the currently active HookSet, or nil when disabled.
func (t *Traffic) TamperHooks() *HookSet {
	if t == nil {
		return nil
	}
	return t.tamperHooks.Load()
}

func ensureExchangeRewritesHookColumns(ctx context.Context, conn *sql.Conn) error {
	rows, err := conn.QueryContext(ctx, `PRAGMA table_info(exchange_rewrites)`)
	if err != nil {
		return err
	}
	existing := map[string]bool{}
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull int
		var dflt any
		var pk int
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			rows.Close()
			return err
		}
		existing[name] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, col := range []struct{ name, ddl string }{
		{"source_kind", `ALTER TABLE exchange_rewrites ADD COLUMN source_kind TEXT NOT NULL DEFAULT 'rule'`},
		{"hook_id", `ALTER TABLE exchange_rewrites ADD COLUMN hook_id INTEGER`},
		{"hook_version", `ALTER TABLE exchange_rewrites ADD COLUMN hook_version INTEGER`},
	} {
		if existing[col.name] {
			continue
		}
		if _, err := conn.ExecContext(ctx, col.ddl); err != nil {
			return err
		}
	}
	return nil
}

// ensureExchangesTaskIDColumn adds the task_id column to indexes created
// before worker-recorded traffic carried task attribution and creates its
// (task_id, ts) index. Panel-captured exchanges keep the empty default;
// capture-chain exchanges name the task the egress proxy recorded for.
func ensureExchangesTaskIDColumn(ctx context.Context, conn *sql.Conn) error {
	rows, err := conn.QueryContext(ctx, `PRAGMA table_info(exchanges)`)
	if err != nil {
		return err
	}
	has := false
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull int
		var dflt any
		var pk int
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			rows.Close()
			return err
		}
		if name == "task_id" {
			has = true
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if !has {
		if _, err := conn.ExecContext(ctx, `ALTER TABLE exchanges ADD COLUMN task_id TEXT NOT NULL DEFAULT ''`); err != nil {
			return err
		}
	}
	if _, err := conn.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS idx_ex_task_ts ON exchanges(task_id, ts)`); err != nil {
		return err
	}
	return nil
}

// ensureExchangesDurationColumn adds the duration_ms column to indexes created
// before HTTP round-trip latency was recorded. Existing rows keep 0.
func ensureExchangesDurationColumn(ctx context.Context, conn *sql.Conn) error {
	rows, err := conn.QueryContext(ctx, `PRAGMA table_info(exchanges)`)
	if err != nil {
		return err
	}
	has := false
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull int
		var dflt any
		var pk int
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			rows.Close()
			return err
		}
		if name == "duration_ms" {
			has = true
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if !has {
		if _, err := conn.ExecContext(ctx, `ALTER TABLE exchanges ADD COLUMN duration_ms INTEGER NOT NULL DEFAULT 0`); err != nil {
			return err
		}
	}
	return nil
}

// ensureExchangesWireStateColumns adds the incompleteness/error columns used
// by raw wire exchanges to indexes created before them. Existing rows are
// complete captures and keep the default 0/” values.
func ensureExchangesWireStateColumns(ctx context.Context, conn *sql.Conn) error {
	rows, err := conn.QueryContext(ctx, `PRAGMA table_info(exchanges)`)
	if err != nil {
		return err
	}
	hasIncomplete, hasError := false, false
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull int
		var dflt any
		var pk int
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			rows.Close()
			return err
		}
		switch name {
		case "incomplete":
			hasIncomplete = true
		case "wire_error":
			hasError = true
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if !hasIncomplete {
		if _, err := conn.ExecContext(ctx, `ALTER TABLE exchanges ADD COLUMN incomplete INTEGER NOT NULL DEFAULT 0`); err != nil {
			return err
		}
	}
	if !hasError {
		if _, err := conn.ExecContext(ctx, `ALTER TABLE exchanges ADD COLUMN wire_error TEXT NOT NULL DEFAULT ''`); err != nil {
			return err
		}
	}
	return nil
}

// hostOnly strips an optional :port, so passthrough keys match whether the host
// arrives as "example.com:443" (CONNECT) or "example.com" (request URL).
func hostOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return hostport
}

// ProxyAddr returns the address workers should set as HTTP(S)_PROXY. A bare
// ":port" means "bind all interfaces" (legacy default), so map it to loopback.
func (t *Traffic) ProxyAddr() string {
	if strings.HasPrefix(t.addr, ":") {
		return "http://127.0.0.1" + t.addr
	}
	return "http://" + t.addr
}

// SetUpstreamProxy points every captured request at a global egress proxy
// (http/https/socks5, optional user:pass in the URL). An empty raw string clears
// it, restoring direct dialing. The change is atomic and takes effect on the next
// connection — no restart, no proxy rebuild. go-mitmproxy dials all three schemes
// itself, so socks5 works uniformly here regardless of the target tool.
func (t *Traffic) SetUpstreamProxy(raw string) error {
	if strings.TrimSpace(raw) == "" {
		t.upstream.Store(nil)
		return nil
	}
	u, err := ValidateProxyURL(raw)
	if err != nil {
		return err
	}
	t.upstream.Store(u)
	return nil
}

// UsesUpstreamProxy reports whether the recorder's effective upstream is the
// supplied setting. It compares normalized URLs without exposing credentials.
func (t *Traffic) UsesUpstreamProxy(raw string) bool {
	if t == nil {
		return false
	}
	if strings.TrimSpace(raw) == "" {
		return t.upstream.Load() == nil
	}
	want, err := ValidateProxyURL(raw)
	if err != nil {
		return false
	}
	got := t.upstream.Load()
	return got != nil && got.String() == want.String()
}

// SetRewriteRules publishes a compiled snapshot of the rewrite rules. The swap
// is atomic; nil clears the rules. A flow already rewritten keeps the snapshot
// its request saw for its response as well.
func (t *Traffic) SetRewriteRules(s *rewrite.Set) { t.rewriteRules.Store(s) }

// RewriteRules returns the snapshot last published, nil when there is none.
func (t *Traffic) RewriteRules() *rewrite.Set { return t.rewriteRules.Load() }

// ValidateProxyURL parses and checks a proxy URL (http/https/socks5, optional
// user:pass), returning the parsed URL. Exposed so callers can validate a global
// proxy before persisting it even when the traffic proxy itself is disabled.
// Errors never quote the address (nor the url.Parse error, which does): it may
// carry a password, and callers return them to the client.
func ValidateProxyURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("proxy address is not a valid URL")
	}
	switch u.Scheme {
	case "http", "https", "socks5":
	case "":
		return nil, errors.New("proxy address is missing a scheme (use http://, https://, or socks5://)")
	default:
		return nil, errors.New("unsupported proxy scheme (use http, https, or socks5)")
	}
	if u.Host == "" {
		return nil, errors.New("proxy address is missing a host")
	}
	if u.Port() == "" {
		port := map[string]string{"http": "80", "https": "443", "socks5": "1080"}[u.Scheme]
		u.Host = net.JoinHostPort(u.Hostname(), port)
	}
	return u, nil
}

// CACertPath returns the PEM CA cert clients must trust to verify HTTPS through
// the MITM proxy (loadCA writes it here on first start).
func (t *Traffic) CACertPath() string {
	return filepath.Join(t.dir, "_ca", "mitmproxy-ca-cert.pem")
}

// Start runs the proxy and returns http.ErrServerClosed when Close stops it.
func (t *Traffic) Start() error { return t.proxy.Start() }

// Close stops the listeners and waits for background tree reclamation before
// closing the index, so shutdown never leaves a goroutine unlinking files out
// from under a removed data directory. Index-space reclamation is signalled first:
// it holds a whole minutes-long budget, and finishing it is never worth delaying
// shutdown for — the next deletion resumes it.
func (t *Traffic) Close() error {
	if t.closed != nil {
		t.closeOnce.Do(func() { close(t.closed) })
	}
	var proxyErr error
	if t.proxy != nil {
		proxyErr = t.proxy.Close()
	}
	t.socksMu.Lock()
	srv := t.socks
	t.socks = nil
	t.socksMu.Unlock()
	if srv != nil {
		_ = srv.Close()
	}
	t.transparentMu.Lock()
	tsrv := t.transparent
	t.transparent = nil
	t.transparentMu.Unlock()
	if tsrv != nil {
		_ = tsrv.Close()
	}
	t.leads.close()
	t.reaping.Wait()
	t.sweeping.Wait()
	if t.ftsq != nil {
		t.ftsq.close()
	}
	return errors.Join(proxyErr, t.synced.Close(), t.db.Close())
}

// stopping reports whether Close has been called. A nil channel (the zero value)
// is never ready, so this reads as "not closing" without a separate guard.
func (t *Traffic) stopping() bool {
	select {
	case <-t.closed:
		return true
	default:
		return false
	}
}
func (t *Traffic) DB() *sql.DB { return t.db }

// sink is the go-mitmproxy addon that records completed exchanges, and paces
// the requests of client connections marked for pacing (see pace.go).
type sink struct {
	mproxy.BaseAddon
	t       *Traffic
	paced   sync.Map // ClientConn.Id of a marked connection -> struct{}
	owners  sync.Map // ClientConn.Id of a WebFetch connection -> its hunt or chat (egress.OwnerOf)
	streams sync.Map // *mproxy.Flow of a live WebSocket/SSE stream -> *streamState (stream.go)
	bypass  sync.Map // flowKey of a replay flow bypassing rewrite rules -> struct{}
}

// errOriginClosed stands in for the cancellation a fingerprint request gets when
// the origin closed its connection without an answer (upstreamClosed).
var errOriginClosed = fmt.Errorf("target closed the connection before it answered: %w", io.ErrUnexpectedEOF)

// reportFingerprintOriginFailure preserves a transport failure that
// go-mitmproxy will turn into its own 502. The fingerprint caller can then
// distinguish that synthetic response from a real 502 returned by the origin.
// Client cancellation and deadline errors are not origin failures.
func (t *Traffic) reportFingerprintOriginFailure(f *mproxy.Flow, err error) bool {
	if t == nil || f == nil {
		return false
	}
	v, ok := t.fingerprintFlows.Load(keyOf(f))
	if !ok {
		return false
	}
	route := v.(*upstreamRoute)
	if errors.Is(err, context.Canceled) {
		if c := flowClientConn(f); c != nil {
			t.fpMu.Lock()
			_, closed := t.originClosed.Load(c.Id)
			t.fpMu.Unlock()
			if closed {
				err = errOriginClosed
			}
		}
	}
	if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) && route.reportOriginFailure != nil {
		route.reportOriginFailure(err)
	}
	return true
}

// TlsEstablishedServer authenticates the origin for fingerprint pins after
// go-mitmproxy's route-specific upstream handshake and before it sends the HTTP
// request. go-mitmproxy exposes SslInsecure only proxy-wide, so ordinary
// recorder traffic keeps that setting while this one route verifies explicitly.
func (s *sink) TlsEstablishedServer(c *mproxy.ConnContext) {
	if s == nil || s.t == nil || c == nil || c.ClientConn == nil || c.ServerConn == nil {
		return
	}
	v, ok := s.t.routes.Load(c.ClientConn.Id)
	if !ok {
		return
	}
	route := v.(*upstreamRoute)
	if !route.verifyTargetTLS {
		return
	}
	fail := func(err error) {
		route.setTLSVerificationError(err)
		if c.ServerConn.Conn != nil {
			_ = c.ServerConn.Conn.Close()
		}
		if route.reportTLSFailure != nil {
			route.reportTLSFailure(err)
		}
	}
	state := c.ServerConn.TlsState()
	if state == nil || len(state.PeerCertificates) == 0 {
		fail(errors.New("target fingerprint: origin TLS peer sent no certificate"))
		return
	}
	intermediates := x509.NewCertPool()
	for _, cert := range state.PeerCertificates[1:] {
		intermediates.AddCert(cert)
	}
	opts := x509.VerifyOptions{
		DNSName:       hostOnly(c.ServerConn.Address),
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	var err error
	if s.t.verifyFingerprintTLS != nil {
		err = s.t.verifyFingerprintTLS(state.PeerCertificates[0], opts)
	} else {
		_, err = state.PeerCertificates[0].Verify(opts)
	}
	if err != nil {
		fail(fmt.Errorf("target fingerprint: origin TLS verification failed: %w", err))
	}
}

// maybePassthrough marks a host in t.pass. Automatic runtime invocation from
// sink.RequestError is intentionally disabled so a tested target cannot send a
// malformed HTTP/TLS/H2 response to suppress recording of its own traffic.
func (t *Traffic) maybePassthrough(f *mproxy.Flow, err error) {
	if err == nil || f == nil || f.Request == nil || f.Request.URL == nil || !proxyCausedErr(err) || upstreamProxyFailed(err) {
		return
	}
	host := f.Request.URL.Hostname()
	if host == "" {
		return
	}
	if t.tunneling(host) {
		return
	}
	until := time.Now().Add(passthroughTTL)
	if _, loaded := t.pass.LoadOrStore(host, until); !loaded {
		slog.Warn("[traffic] MITM failed, falling back to passthrough", "host", host, "ttl", passthroughTTL, "err", err)
	}
}

// passthroughTTL is how long a host stays tunneled after a proxy-caused MITM
// failure. A host whose interception always fails pays one lost request per
// window: one per host per minute, where a mark that never expired cost one
// per process. The window is what lets a stale bypass end.
const passthroughTTL = time.Minute

// tunneling reports whether host is inside an unexpired passthrough mark.
// An expired mark is removed so the next connection tries interception again.
func (t *Traffic) tunneling(host string) bool {
	v, ok := t.pass.Load(host)
	if !ok {
		return false
	}
	until, ok := v.(time.Time)
	if !ok || !time.Now().Before(until) {
		t.pass.CompareAndDelete(host, v)
		return false
	}
	return true
}

// proxyCausedErr reports whether err indicates the interception layer (not the
// target) is at fault — HTTP/2 handling, HEAD-with-body, or a protocol violation.
func proxyCausedErr(err error) bool {
	s := strings.ToLower(err.Error())
	for _, p := range []string{"head request", "http2", "http/2", "protocol error", "protocol_error", "malformed"} {
		if strings.Contains(s, p) {
			return true
		}
	}
	return false
}

// applyRequestRedaction masks configured custom-tool secret headers, body, and
// any URL userinfo on a requestView copy before persistence or FTS indexing.
// The live request forwarded to the target is untouched.
func applyRequestRedaction(rq requestView, r customToolRedaction) requestView {
	if !r.active() {
		return rq
	}
	if len(r.headers) > 0 && rq.header != nil {
		cloned := make(http.Header, len(rq.header))
		for k, vs := range rq.header {
			if _, secret := r.headers[http.CanonicalHeaderKey(k)]; secret {
				cloned[k] = []string{CustomToolRedactedValue}
				continue
			}
			cp := make([]string, len(vs))
			copy(cp, vs)
			cloned[k] = cp
		}
		rq.header = cloned
	}
	if r.body && len(rq.body) > 0 {
		rq.body = []byte(CustomToolRedactedValue)
	}
	if rq.url != nil && rq.url.User != nil {
		u := *rq.url
		u.User = url.User(CustomToolRedactedValue)
		rq.url = &u
	}
	return rq
}

// redactRewriteTrace removes secret request header/body values from request-phase
// rewrite trace lines when a custom-tool redaction policy is active.
func redactRewriteTrace(lines []rewrite.TraceLine, r customToolRedaction) []rewrite.TraceLine {
	if !r.active() || len(lines) == 0 {
		return lines
	}
	out := make([]rewrite.TraceLine, len(lines))
	copy(out, lines)
	for i := range out {
		if out[i].Phase != rewrite.PhaseRequest {
			continue
		}
		if r.body && out[i].Field == "body" && len(out[i].After) > 0 {
			out[i].After = []byte(CustomToolRedactedValue)
			continue
		}
		if name, ok := strings.CutPrefix(out[i].Field, "header:"); ok {
			if _, secret := r.headers[http.CanonicalHeaderKey(strings.TrimSpace(name))]; secret && len(out[i].After) > 0 {
				out[i].After = []byte(CustomToolRedactedValue)
			}
		}
	}
	return out
}

// record persists one exchange entirely in SQLite: metadata, bodies and the
// full-text index. Nothing is written to a per-request directory — only bodies
// above maxInlineBody spill to the content-addressed blob store.
func (t *Traffic) record(f *mproxy.Flow) {
	attr := t.takeFlowAttribution(f)
	rq := applyRequestRedaction(flowRequestView(f.Request), attr.redaction)
	t.recordViewsWithPolicy(rq, flowResponseView(f.Response), nil, attr.taskID, attr.bashCallToken, t.takeFlowDurationMs(f), attr.policyStart)
}

// flowClientConn is the client connection of a flow, nil when unknown.
func flowClientConn(f *mproxy.Flow) *mproxy.ClientConn {
	if f == nil || f.ConnContext == nil {
		return nil
	}
	return f.ConnContext.ClientConn
}

// requestView is the request an exchange records: what the client sent, which
// is not the flow's request once a rule rewrote it.
type requestView struct {
	method string
	url    *url.URL // nil when the original request is unavailable and Raw() is nil
	proto  string
	header http.Header
	// rawHost is the client's Host header (Raw().Host), "" when unknown.
	rawHost string
	body    []byte
	// unavailable marks a request rewritten by a rule whose original was not
	// kept: only its method, URL and Host are known.
	unavailable bool
}

// responseView is the response an exchange records: what the target answered.
type responseView struct {
	status int
	header http.Header
	body   []byte
}

func flowRequestView(r *mproxy.Request) requestView {
	v := requestView{method: r.Method, url: r.URL, proto: r.Proto, header: r.Header, body: r.Body}
	if raw := r.Raw(); raw != nil {
		v.rawHost = raw.Host
	}
	return v
}

func flowResponseView(r *mproxy.Response) responseView {
	return responseView{status: r.StatusCode, header: r.Header, body: r.Body}
}

// unavailableMarker stands for the headers and body of a request whose
// original was not kept (see rewrite_flow.go).
const unavailableMarker = "[original request unavailable]\n"

// recordViews writes one exchange from explicit views, with its rewrite trace,
// in one transaction: the exchange row, its bodies, blob references, the trace
// and the full-text text of the views only, which waits in ex_fts_pending for
// the background indexer (fts_queue.go). A failure rolls everything back, so
// there is never a rewritten exchange without its trace.
func (t *Traffic) recordViews(rq requestView, rs responseView, lines []rewrite.TraceLine, taskID string, durationMs int64) {
	t.recordViewsWithCall(rq, rs, lines, taskID, "", durationMs)
}

func (t *Traffic) recordViewsWithCall(rq requestView, rs responseView, lines []rewrite.TraceLine, taskID, callToken string, durationMs int64) {
	t.recordViewsWithPolicy(rq, rs, lines, taskID, callToken, durationMs, db.ConstraintPolicySnapshot{})
}

func (t *Traffic) recordViewsWithPolicy(rq requestView, rs responseView, lines []rewrite.TraceLine, taskID, callToken string, durationMs int64, policyStart db.ConstraintPolicySnapshot) {
	t.observeLimits(taskID, callToken, rq, rs)
	if rq.url != nil { // AutoAR
		t.walls.observe(taskID, boundedOneLine(egress.HostKey(rq.url), 120), rq.method, rs.status, func() []byte { return observedBody(rs.header, rs.body) })
	}
	job, id, causalGen := t.writeViews(rq, rs, lines, taskID, durationMs)
	if id != "" {
		t.recordPolicyStart(id, policyStart)
	}
	if job != nil {
		t.ftsq.add(*job)
	}
	if g := t.bashLoopGuardIfSet(); g != nil && id != "" && taskID != "" && callToken != "" {
		g.addOwn(id, taskID, callToken, rq, rs.status) // AutoAR
		if rewritten, _ := appliedRules(lines); rewritten {
			g.ResetEndpoint(taskID, callToken, rq.method, rq.url)
		} else if !t.relaxedTask(taskID) {
			g.observeRecorded(id, taskID, callToken, rq, rs, durationMs)
		}
	}
	if rewritten, _ := appliedRules(lines); id != "" && !rewritten {
		t.observeRecon(taskID, callToken, rq, rs)
		t.observeHints(id, taskID, callToken, rq, rs)
	}
	t.observeForIntent(id, taskID, t.bashLoopGuardIfSet().IntentOf(taskID, callToken), rq, rs, lines, durationMs, causalGen)
}

// writeViews returns the full-text job of the exchange, nil when there is
// none, the id it was recorded under ("" when it was not recorded), and the
// causal generation captured under the traffic write lock.
func (t *Traffic) writeViews(rq requestView, rs responseView, lines []rewrite.TraceLine, taskID string, durationMs int64) (*ftsJob, string, uint64) {
	// Decoding a compressed body is CPU work on up to maxIndexBody bytes each;
	// it runs before the write lock so concurrent records do not wait on it.
	reqIdx, reqDecoded := indexBody(rq.header, rq.body)
	respIdx, respDecoded := indexBody(rs.header, rs.body)
	var host, tmpl, url, uri string
	if rq.url != nil {
		host = rq.url.Hostname()
		tmpl = db.TemplatePath(rq.url.EscapedPath())
		url = rq.url.String()
		uri = rq.url.RequestURI()
	}
	method := rq.method
	ct := rs.header.Get("Content-Type")
	reqHead := requestHead(rq, uri)
	respHead := fmt.Sprintf("HTTP %d\n%s", rs.status, headerLines(rs.header))
	if durationMs < 0 {
		durationMs = 0
	}
	reqStaged, respStaged := t.stageBlob(rq.body), t.stageBlob(rs.body)
	defer reqStaged.discard()
	defer respStaged.discard()

	// A rewritten exchange is logged by host, step and rule ids only: its URL
	// and the error text may carry a value a rule wrote.
	rewritten, ruleIDs := appliedRules(lines)
	fail := func(step string, err error) {
		if rewritten {
			slog.Error("[traffic] failed to record rewritten exchange", "host", host, "step", step, "rules", ruleIDs)
			return
		}
		slog.Error("[traffic] failed to record exchange", "url", url, "step", step, "err", err)
	}

	var (
		now         time.Time
		id          string
		ordinal     int64
		reqB, respB storedBody
		trace       []storedBody
		job         *ftsJob
	)
	// The write lock covers blob + index writes, so DeleteHost (and its blob GC)
	// can run under the same lock without racing a concurrent record.
	causalGen, err := t.write(func() {
		now = time.Now()
		id, ordinal = t.newExchangeID(now), t.nextOrdinal(now)
		reqB = t.spillStaged(rq.body, rq.header.Get("Content-Type"), maxInlineBody, reqStaged)
		respB = t.spillStaged(rs.body, ct, maxInlineBody, respStaged)
		if reqDecoded {
			reqB.index = reqIdx
		}
		if respDecoded {
			respB.index = respIdx
		}
		trace = t.spillTrace(lines)
	}, func(tx *sql.Tx) error {
		// An id can repeat (seconds plus a rolling counter); remove every
		// dependent row of the exchange it replaces — including its ex_fts and
		// ex_fts_pending rows — before INSERT OR REPLACE assigns a new rowid.
		if err := clearReplacedExchange(tx, id, t.fts); err != nil {
			return err
		}
		// path stays empty for db-resident exchanges; a non-empty path marks a legacy
		// row whose bodies still live in the old on-disk tree (see Get).
		res, err := tx.Exec(`INSERT OR REPLACE INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,task_id,duration_ms,ordinal)
VALUES(?,?,?,?,?,?,?,?,?,?,'',?,?,?)`,
			id, now.Unix(), host, method, tmpl, url, rs.status, ct,
			len(rq.body), len(rs.body), taskID, durationMs, ordinal)
		if err != nil {
			return &recordError{"writing index", err}
		}
		rowid, err := res.LastInsertId()
		if err != nil {
			return &recordError{"fetching rowid", err}
		}

		if _, err := tx.Exec(`INSERT OR REPLACE INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob)
VALUES(?,?,?,?,?,?,?)`,
			id, reqHead, reqB.inline, nullIfEmpty(reqB.hash), respHead, respB.inline, nullIfEmpty(respB.hash)); err != nil {
			return &recordError{"writing body", err}
		}

		for _, h := range []string{reqB.hash, respB.hash} {
			if h == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)`, h, id); err != nil {
				return &recordError{"registering blob reference", err}
			}
		}

		if err := writeTrace(tx, id, lines, trace); err != nil {
			return err
		}

		if t.fts {
			// The index is fed from memory, so a body that spilled to _blobs is still
			// fully searchable even though only its preview is stored inline. Only the
			// recorded views are indexed, never a value a rule wrote.
			idx := strings.Join([]string{url, reqHead, reqB.index, respHead, respB.index}, "\n")
			if t.ftsq != nil {
				if _, err := tx.Exec(`INSERT OR REPLACE INTO ex_fts_pending(rowid,id,content) VALUES(?,?,?)`, rowid, id, idx); err != nil {
					return &recordError{"queueing full-text index", err}
				}
				job = &ftsJob{rowid: rowid, id: id, size: len(idx)}
			} else if _, err := tx.Exec(`INSERT INTO ex_fts(rowid,content) VALUES(?,?)`, rowid, idx); err != nil {
				return &recordError{"writing full-text index", err}
			}
		}
		return nil
	})
	if err != nil {
		var re *recordError
		errors.As(err, &re)
		fail(re.step, re.err)
		return nil, "", 0
	}
	return job, id, causalGen
}

// appliedRules reports whether a trace rewrote its exchange, with the ids of
// the rules that did, in order of first appearance.
func appliedRules(lines []rewrite.TraceLine) (bool, []int64) {
	rewritten := false
	var ids []int64
	for _, l := range lines {
		if l.Outcome != rewrite.OutcomeApplied {
			continue
		}
		rewritten = true
		if l.RuleID != 0 && !slices.Contains(ids, l.RuleID) {
			ids = append(ids, l.RuleID)
		}
	}
	return rewritten, ids
}

// clearReplacedExchange removes every dependent row of an existing exchange
// holding id — including its contentless ex_fts and ex_fts_pending rows —
// before INSERT OR REPLACE INTO exchanges deletes the old row and assigns a
// new rowid. Without this cleanup, the old rowid would remain orphaned in
// ex_fts / ex_fts_pending even after DeleteAll.
func clearReplacedExchange(tx *sql.Tx, id string, fts bool) error {
	if fts {
		if _, err := tx.Exec(`DELETE FROM ex_fts WHERE rowid IN (SELECT rowid FROM exchanges WHERE id=?)`, id); err != nil {
			return &recordError{"clearing replaced full-text index", err}
		}
		if _, err := tx.Exec(`DELETE FROM ex_fts_pending WHERE rowid IN (SELECT rowid FROM exchanges WHERE id=?) OR id=?`, id, id); err != nil {
			return &recordError{"clearing replaced pending full-text index", err}
		}
	}
	if _, err := tx.Exec(`DELETE FROM exchange_rewrites WHERE exchange_id=?`, id); err != nil {
		return &recordError{"clearing rewrite trace", err}
	}
	if _, err := tx.Exec(`DELETE FROM stream_messages WHERE exchange_id=?`, id); err != nil {
		return &recordError{"clearing stream messages", err}
	}
	if _, err := tx.Exec(`DELETE FROM blob_refs WHERE exchange_id=?`, id); err != nil {
		return &recordError{"clearing blob references", err}
	}
	return nil
}

// newExchangeID names a recorded exchange: unix seconds plus a rolling sequence.
func (t *Traffic) newExchangeID(now time.Time) string {
	n := t.seq.Add(1)
	mod := ((n % 10000) + 10000) % 10000
	return fmt.Sprintf("%d-%04d", now.Unix(), mod)
}

// storedBody is one body after the inline/spill decision: inline is what goes in
// the SQLite column (the whole body, or a preview when spilled), hash names the
// blob when it spilled, and index is the text handed to FTS (empty for binary).
type storedBody struct {
	inline []byte
	hash   string
	index  string
	err    error
}

// spill decides where one body lives. Small bodies stay inline. Large ones are
// written to the content-addressed store and keep a readable preview inline so a
// reader can identify them without fetching the blob. Either way, text bodies
// are handed to the full-text index in full (up to maxIndexBody) — indexing is
// independent of where the bytes end up.
// tightenBlobPerms restricts existing spilled blob directories to 0700 and
// regular blob files to 0600 on startup so pre-existing 0755/0644 artifacts
// from earlier versions do not stay world-readable.
func tightenBlobPerms(root string) {
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if info.Mode().Perm() != 0o700 {
				if err := os.Chmod(path, 0o700); err != nil {
					slog.Error("[traffic] failed to restrict blob directory", "path", path, "err", err)
				}
			}
			return nil
		}
		if info.Mode().IsRegular() && info.Mode().Perm() != 0o600 {
			if err := os.Chmod(path, 0o600); err != nil {
				slog.Error("[traffic] failed to restrict blob", "path", path, "err", err)
			}
		}
		return nil
	})
}

func (t *Traffic) spill(body []byte, contentType string) storedBody {
	return t.spillAt(body, contentType, maxInlineBody)
}

// spillAt is spill with the inline threshold as a parameter: bodies up to
// maxInline stay inline. Stream messages use a much lower one (maxStreamInline).
func (t *Traffic) spillAt(body []byte, contentType string, maxInline int) storedBody {
	return t.spillStaged(body, contentType, maxInline, nil)
}

// spillStaged is spillAt for a body that stageBlob may have written already.
func (t *Traffic) spillStaged(body []byte, contentType string, maxInline int, staged *stagedBlob) storedBody {
	if len(body) == 0 {
		return storedBody{}
	}
	text := !isBinaryBody(contentType, body)
	indexText := func() string {
		if !text {
			return ""
		}
		return string(clipBytes(body, maxIndexBody))
	}
	if len(body) <= maxInline {
		return storedBody{inline: body, index: indexText()}
	}

	var h string
	if staged != nil {
		h = staged.hash
	} else {
		sum := sha256.Sum256(body)
		h = hex.EncodeToString(sum[:])
	}
	// One bucket level (256 buckets) is enough to keep any single directory small;
	// the store only ever holds bodies above maxInlineBody, deduplicated by hash.
	blobDir := filepath.Join(t.dir, "_blobs", "sha256", h[:2])
	if err := os.MkdirAll(blobDir, 0o700); err != nil {
		slog.Error("[traffic] failed to create blob directory", "err", err)
		return storedBody{inline: clipBytes(body, blobPreview), index: indexText(), err: err}
	}
	if err := os.Chmod(blobDir, 0o700); err != nil {
		slog.Error("[traffic] failed to restrict blob directory", "err", err)
	}
	blobPath := filepath.Join(blobDir, h+".bin")
	if !staged.place(blobPath) && !blobMatches(blobPath, body) {
		if err := writeBlobAtomic(blobDir, blobPath, h, body); err != nil {
			slog.Error("[traffic] failed to write blob", "hash", h, "err", err)
			return storedBody{inline: clipBytes(body, blobPreview), index: indexText(), err: err}
		}
	}
	if err := os.Chmod(blobPath, 0o600); err != nil {
		slog.Error("[traffic] failed to restrict blob", "hash", h, "err", err)
	}
	sb := storedBody{hash: h, index: indexText()}
	if text {
		sb.inline = []byte(truncateUTF8(body, blobPreview))
	} else {
		sb.inline = []byte(binaryTag(contentType, body))
	}
	return sb
}

// blobMatches reports whether path is a regular file holding exactly body.
// A truncated or stale file left by an interrupted write is not reusable.
func blobMatches(path string, body []byte) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() != int64(len(body)) {
		return false
	}
	buf := make([]byte, 64*1024)
	for off := 0; off < len(body); {
		n := len(buf)
		if n > len(body)-off {
			n = len(body) - off
		}
		if _, err := io.ReadFull(f, buf[:n]); err != nil {
			return false
		}
		if !bytes.Equal(buf[:n], body[off:off+n]) {
			return false
		}
		off += n
	}
	return true
}

// binaryTypes are content-type prefixes whose bodies are never worth indexing or
// previewing as text. Anything not listed is treated as text (with a NUL-byte
// check as backstop), so unusual-but-searchable types like application/sql or a
// bare text/* are not silently dropped from the index.
var binaryTypes = []string{
	"image/", "audio/", "video/", "font/",
	"application/octet-stream", "application/zip", "application/gzip",
	"application/x-gzip", "application/x-tar", "application/x-7z-compressed",
	"application/x-rar", "application/pdf", "application/x-msdownload",
	"application/vnd.android.package-archive", "application/java-archive",
	"application/wasm", "application/x-shockwave-flash",
}

func isBinaryBody(contentType string, body []byte) bool {
	ct := strings.ToLower(strings.TrimSpace(contentType))
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = strings.TrimSpace(ct[:i])
	}
	for _, p := range binaryTypes {
		if strings.HasPrefix(ct, p) {
			return true
		}
	}
	// Backstop for mislabeled or absent content types: real text does not carry
	// NUL bytes, so a NUL in the head of the body means binary regardless.
	return bytes.IndexByte(clipBytes(body, 512), 0) >= 0
}

// binaryTag describes a spilled binary body in one line, including the leading
// magic bytes so a reader can recognize the format without downloading it.
func binaryTag(contentType string, body []byte) string {
	ct := strings.TrimSpace(contentType)
	if ct == "" {
		ct = "application/octet-stream"
	}
	magic := hex.EncodeToString(clipBytes(body, 4))
	return fmt.Sprintf("[binary %s, %d bytes, magic=%s]", ct, len(body), magic)
}

func clipBytes(b []byte, n int) []byte {
	if len(b) <= n {
		return b
	}
	return b[:n]
}

// truncateUTF8 cuts b to at most n bytes without splitting a multi-byte rune,
// so a preview never ends in half a CJK character.
func truncateUTF8(b []byte, n int) string {
	if len(b) <= n {
		return string(b)
	}
	b = b[:n]
	// A rune is at most 4 bytes, so backing off 3 bytes always finds the boundary
	// (unless the input was already invalid UTF-8, in which case we keep the cut).
	for i := 0; i < utf8.UTFMax-1 && len(b) > 0; i++ {
		if r, size := utf8.DecodeLastRune(b); r != utf8.RuneError || size != 1 {
			break
		}
		b = b[:len(b)-1]
	}
	return string(b)
}

func nullIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func headerLines(h map[string][]string) string {
	var b strings.Builder
	for k, vs := range h {
		for _, v := range vs {
			b.WriteString(k)
			b.WriteString(": ")
			b.WriteString(v)
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// requestHeaderLines is requestHeaderLinesOf for a flow's request.
func requestHeaderLines(req *mproxy.Request) string {
	v := flowRequestView(req)
	return requestHeaderLinesOf(v.header, req.URL.Host, v.rawHost)
}

// requestHead is the head an exchange records for a request view: request
// line and headers, or only the Host when the original request is unavailable.
func requestHead(rq requestView, target string) string {
	urlHost := ""
	if rq.url != nil {
		urlHost = rq.url.Host
	}
	if rq.unavailable {
		return fmt.Sprintf("%s %s %s\n%s%s", rq.method, target, rq.proto, requestHeaderLinesOf(nil, urlHost, rq.rawHost), unavailableMarker)
	}
	return fmt.Sprintf("%s %s %s\n%s", rq.method, target, rq.proto, requestHeaderLinesOf(rq.header, urlHost, rq.rawHost))
}

// requestHeaderLinesOf restores the HTTP Host header, which net/http stores on
// Request.Host rather than in Header. Keeping it in request.http makes the raw
// capture complete and directly replayable. rawHost is the client's Host
// header (Raw().Host); urlHost stands in when it is empty.
func requestHeaderLinesOf(header http.Header, urlHost, rawHost string) string {
	headers := header.Clone()
	headers.Del("Host")
	host := urlHost
	if strings.TrimSpace(rawHost) != "" {
		host = rawHost
	}
	var b strings.Builder
	if host = strings.TrimSpace(host); host != "" {
		b.WriteString("Host: ")
		b.WriteString(host)
		b.WriteByte('\n')
	}
	b.WriteString(headerLines(headers))
	return b.String()
}

func sanitize(s string) string {
	r := strings.NewReplacer("/", "_", "\\", "_", ":", "_", "?", "_", "*", "_", "\"", "_", "<", "_", ">", "_", "|", "_")
	out := r.Replace(s)
	if out == "" || out == "_" {
		return "root"
	}
	if len(out) > 120 {
		out = out[:120]
	}
	return out
}

// storeDir reports whether name is one of the traffic store's own directories.
// Host trees never use these names. DeleteAll skips every underscore-prefixed
// entry for the same reason.
func storeDir(name string) bool {
	switch strings.ToLower(name) {
	case "_index", "_blobs", "_ca", hostDeleteStageParent:
		return true
	default:
		return false
	}
}

// hostDir is the legacy on-disk tree for one recorded host. A sanitized name
// that is the store itself, one of its own directories, or a path outside the
// traffic root is not a host tree. Callers still delete the host's index rows.
func hostDir(root, host string) (string, bool) {
	name := sanitize(host)
	if !validHostTreeName(name) {
		return "", false
	}
	return filepath.Join(root, name), true
}

func validHostTreeName(name string) bool {
	// Windows treats trailing periods and spaces as aliases.
	trimmed := strings.TrimRight(name, ". ")
	return trimmed != "" && filepath.IsLocal(name) && filepath.Base(name) == name && !storeDir(trimmed)
}

var errBlobMissing = errors.New("does not exist")

var blobHashRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// blobPath locates a stored blob. Current writes use one bucket level; blobs
// written before that change used two, so both layouts are probed rather than
// migrated.
func (t *Traffic) blobPath(hash string) (string, error) {
	hash = strings.ToLower(strings.TrimSpace(hash))
	// Validated as pure hex before touching the filesystem, so a crafted hash can
	// never traverse out of the blob directory.
	if !blobHashRe.MatchString(hash) {
		return "", fmt.Errorf("invalid blob hash")
	}
	for _, p := range []string{
		filepath.Join(t.dir, "_blobs", "sha256", hash[:2], hash+".bin"),
		filepath.Join(t.dir, "_blobs", "sha256", hash[:2], hash[2:4], hash+".bin"),
	} {
		st, err := os.Stat(p)
		if err == nil && !st.IsDir() {
			return p, nil
		}
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return "", fmt.Errorf("blob %s: %w", hash, err)
		}
	}
	return "", fmt.Errorf("blob %s %w", hash, errBlobMissing)
}

// Blob opens a spilled body for streaming; the caller must close the file.
// Streaming matters here: the driver exposes no incremental BLOB API, so keeping
// large bodies on disk is what lets them be served without loading them whole.
func (t *Traffic) Blob(hash string) (*os.File, int64, error) {
	p, err := t.blobPath(hash)
	if err != nil {
		return nil, 0, err
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, 0, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, 0, err
	}
	return f, st.Size(), nil
}

// BlobRange reads at most length bytes of a blob from offset, and reports the
// blob's total size. Used by the agent tool to page through a large body without
// pulling all of it into the model's context.
func (t *Traffic) BlobRange(hash string, offset, length int64) (data []byte, total int64, err error) {
	f, size, err := t.Blob(hash)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	offset, length, empty := clampBlobRange(offset, length, size)
	if empty {
		return nil, size, nil
	}
	buf := make([]byte, length)
	n, err := f.ReadAt(buf, offset)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, size, err
	}
	return buf[:n], size, nil
}

// clampBlobRange returns a safe (offset, length) for a blob of size bytes.
// length > size-offset is used instead of offset+length > size so a huge
// length cannot wrap int64 and skip the cap.
func clampBlobRange(offset, length, size int64) (off, n int64, empty bool) {
	if offset < 0 {
		offset = 0
	}
	if size <= 0 || offset >= size {
		return offset, 0, true
	}
	remain := size - offset
	if length <= 0 || length > remain {
		length = remain
	}
	return offset, length, false
}

// ExchangeMeta is one row of the index (returned by Search and Page).
type ExchangeMeta struct {
	ID          string `json:"id"`
	TS          int64  `json:"ts"`
	Host        string `json:"host"`
	Method      string `json:"method"`
	URLTemplate string `json:"url_template"`
	URL         string `json:"url"`
	Status      int    `json:"status"`
	ContentType string `json:"content_type"`
	RespLen     int    `json:"resp_len"`
	Path        string `json:"path"`
	// TaskID names the sandbox task the capture chain recorded the exchange
	// for; empty for panel traffic.
	TaskID    string `json:"task_id,omitempty"`
	Rewritten bool   `json:"rewritten"`
}

const rewrittenExistsSQL = `EXISTS(SELECT 1 FROM exchange_rewrites r WHERE r.exchange_id=exchanges.id AND r.outcome='applied')`

// Search returns paged exchange metadata (never bodies).
func (t *Traffic) Search(host string, page, size int) ([]ExchangeMeta, error) {
	if size <= 0 || size > 500 {
		size = 100
	}
	q := `SELECT id,ts,host,method,url_template,url,status,content_type,resp_len,path,` + rewrittenExistsSQL + ` FROM exchanges`
	args := []any{}
	if host != "" {
		q += ` WHERE host=?`
		args = append(args, host)
	}
	q += ` ORDER BY ts DESC, ordinal DESC, id DESC LIMIT ? OFFSET ?`
	args = append(args, size, page*size)
	rows, err := t.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ExchangeMeta
	for rows.Next() {
		var m ExchangeMeta
		if err := rows.Scan(&m.ID, &m.TS, &m.Host, &m.Method, &m.URLTemplate, &m.URL, &m.Status, &m.ContentType, &m.RespLen, &m.Path, &m.Rewritten); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// ResponseContaining reports the newest capture recorded in [fromTS,toTS]
// (unix seconds) whose response side contains one of lines. Request-side matches
// are ignored after the index lookup: what classifies a fact is what came back
// from the target. ok is false when no capture matches, when this build has no
// full-text index, or when the store is unavailable; callers keep the
// activity-only classification in that case.
func (t *Traffic) ResponseContaining(lines []string, fromTS, toTS int64) (id string, ok bool, err error) {
	if t == nil || len(lines) == 0 {
		return "", false, nil
	}
	for _, line := range lines {
		cond, arg, hasFTS := t.ftsFilter(line)
		if !hasFTS {
			return "", false, nil
		}
		rows, qerr := t.db.Query(`SELECT id FROM exchanges
WHERE ts>=? AND ts<=? AND `+cond+`
ORDER BY ts DESC LIMIT 8`, fromTS, toTS, arg)
		if qerr != nil {
			return "", false, qerr
		}
		ids := make([]string, 0, 8)
		for rows.Next() {
			var cand string
			if serr := rows.Scan(&cand); serr != nil {
				rows.Close()
				return "", false, serr
			}
			ids = append(ids, cand)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return "", false, err
		}
		for _, cand := range ids {
			_, resp, gerr := t.Get(cand)
			if gerr != nil {
				continue
			}
			if strings.Contains(resp, line) || t.decodedResponseContains(cand, line) || t.spilledResponseContains(cand, line) {
				return cand, true, nil
			}
		}
	}
	return "", false, nil
}

// decodedResponseContains reports whether the decoded body of a compressed
// response contains line. Get returns the body as recorded, which for a
// Content-Encoding response is the compressed bytes.
func (t *Traffic) decodedResponseContains(id, line string) bool {
	_, dec, ok := t.decodedResponse(id)
	return ok && strings.Contains(string(dec), line)
}

// spilledResponseContains reports whether the spilled body of a response
// contains line, within the first maxIndexBody bytes the index covers. Get
// returns only the inline preview of a body that went to the blob store, so a
// line past the preview is found by the index but missed by the check on Get.
// A compressed body holds encoded bytes here; decodedResponseContains covers it.
func (t *Traffic) spilledResponseContains(id, line string) bool {
	var respBlob sql.NullString
	if err := t.db.QueryRow(`SELECT resp_blob FROM exchange_bodies WHERE id=?`, id).Scan(&respBlob); err != nil ||
		!respBlob.Valid || respBlob.String == "" {
		return false
	}
	f, _, err := t.Blob(respBlob.String)
	if err != nil {
		return false
	}
	defer f.Close()
	body, err := io.ReadAll(io.LimitReader(f, maxIndexBody))
	return err == nil && bytes.Contains(body, []byte(line))
}

// decodedResponse returns the stored head and the decoded body of a compressed
// text response. ok is false when the body is not one decodeBody handles or
// when it is binary, judged as indexBody judges it. The head is checked before
// the spilled body is read, so an exchange with nothing to decode costs one
// row lookup.
func (t *Traffic) decodedResponse(id string) (head string, body []byte, ok bool) {
	head, body, _, ok = t.decodedResponseFull(id)
	return head, body, ok
}

// decodedResponseFull also reports whether body is the complete body.
func (t *Traffic) decodedResponseFull(id string) (head string, body []byte, complete, ok bool) {
	var respHead string
	var respBody []byte
	var respBlob sql.NullString
	if err := t.db.QueryRow(`SELECT resp_head,resp_body,resp_blob FROM exchange_bodies WHERE id=?`, id).
		Scan(&respHead, &respBody, &respBlob); err != nil {
		return "", nil, false, false
	}
	_, _, headers := parseStoredResponseHead(respHead)
	h := http.Header{}
	for _, hdr := range headers {
		if strings.EqualFold(strings.TrimSpace(hdr.Name), "Content-Encoding") {
			h.Add("Content-Encoding", hdr.Value)
		}
	}
	ct := findHeaderValue(headers, "Content-Type")
	if len(h.Values("Content-Encoding")) == 0 || isBinaryBody(ct, nil) {
		return "", nil, false, false
	}
	var src io.Reader = bytes.NewReader(respBody)
	if respBlob.Valid && respBlob.String != "" {
		f, _, err := t.Blob(respBlob.String)
		if err != nil {
			return "", nil, false, false
		}
		defer f.Close()
		src = f // read only as far as the decoded limit needs
	}
	dec, complete, ok := decodeBodyFull(h, src, maxIndexBody)
	if !ok || isBinaryBody(ct, dec) {
		return "", nil, false, false
	}
	return respHead, dec, complete, true
}

// DecodedResponse returns the raw text of a response with its compressed body
// decoded, for display. ok is false when there is nothing to decode and the
// text from Get is the one to show.
func (t *Traffic) DecodedResponse(id string) (raw string, ok bool) {
	head, body, complete, ok := t.decodedResponseFull(id)
	if !ok {
		return "", false
	}
	raw = assembleRaw(head, body, sql.NullString{}, 0)
	if !complete {
		raw += "\n…[truncated]"
	}
	return raw, true
}

// ftsFilter builds the SQL condition restricting rows to those whose indexed
// text matches term. ok is false when full-text search cannot serve the term —
// no FTS index on this build, or fewer than three characters, which the trigram
// tokenizer cannot match — leaving callers to fall back to metadata matching.
func (t *Traffic) ftsFilter(term string) (cond string, arg any, ok bool) {
	term = strings.TrimSpace(term)
	if !t.fts || utf8.RuneCountInString(term) < minTrigram {
		return "", nil, false
	}
	if t.ftsq != nil {
		t.ftsq.wait()
	}
	return `rowid IN (SELECT rowid FROM ex_fts WHERE ex_fts MATCH ?)`, ftsQuote(term), true
}

// ftsQuote wraps a term as an FTS5 string literal so that punctuation and query
// operators inside it (quotes, AND/OR/NEAR, *, ^) are matched literally instead
// of being parsed as query syntax.
func ftsQuote(s string) string {
	return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
}

const (
	RewriteFilterAll       = "all"
	RewriteFilterRewritten = "rewritten"
	RewriteFilterOriginal  = "original"
)

// PageQuery bundles the optional filters and sort order for Page. Every filter
// is combined with AND; an empty string skips that filter, and RespMin/RespMax
// of -1 skip the response-size bounds. An empty Sort/Order defaults to
// newest-first by timestamp.
type PageQuery struct {
	Host      string   // host substring
	Hosts     []string // exact host allowlist (company scope); empty = no filter
	MatchNone bool     // force an empty result (a company that owns no host yet)
	TaskID    string   // exact capture-chain task id; empty = any origin
	Method    string   // exact method (case-insensitive)
	Query     string   // broad search box: metadata columns OR captured text
	Body      string   // content box: captured request/response text only (full-text)
	Path      string   // url_template substring — the vulnerability's path
	Status    string   // exact code ("404") or class bucket ("4xx")
	Rewritten string   // all (default) | rewritten (or true) | original (or false)
	RespMin   int64    // minimum resp_len, or -1 when unset
	RespMax   int64    // maximum resp_len, or -1 when unset
	Since     *int64   // inclusive minimum ts (Unix seconds), nil when unset
	Until     *int64   // inclusive maximum ts (Unix seconds), nil when unset
	Sort      string   // ts | status | resp_len (default ts)
	Order     string   // asc | desc (default desc)

	Hidden *db.Hidden // what a member is not shown; see shownWhere
}

// rewriteFilterSQL turns a rewritten filter token into a SQL condition over
// exchange_rewrites. Empty, "all", or unrecognized values default to no filter.
func rewriteFilterSQL(s string) (cond string, ok bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case RewriteFilterRewritten, "true", "1":
		return rewrittenExistsSQL, true
	case RewriteFilterOriginal, "false", "0":
		return "NOT " + rewrittenExistsSQL, true
	default:
		return "", false
	}
}

// sortColumns whitelists the columns Page may order by, so the caller-supplied
// Sort can never reach the SQL as anything but one of these fixed names.
var sortColumns = map[string]string{"ts": "ts", "status": "status", "resp_len": "resp_len"}

// statusFilter turns a status token into a SQL condition: an exact code ("404")
// matches that status, an "Nxx" class ("4xx") matches the whole hundreds band.
// ok is false for an empty or unrecognized token.
func statusFilter(s string) (cond string, args []any, ok bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return "", nil, false
	}
	if len(s) == 3 && s[0] >= '1' && s[0] <= '5' && s[1] == 'x' && s[2] == 'x' {
		base := int(s[0]-'0') * 100
		return "status>=? AND status<?", []any{base, base + 100}, true
	}
	if n, err := strconv.Atoi(s); err == nil {
		return "status=?", []any{n}, true
	}
	return "", nil, false
}

// likeContains turns s into a LIKE pattern matching it as a literal substring,
// for use with ESCAPE '\', so % and _ in a filter are not wildcards.
func likeContains(s string) string {
	return "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s) + "%"
}

// pageWhere builds the SQL WHERE clause and bound arguments for PageQuery.
// Page and ExportHAR share this so list queries and HAR exports honor the exact
// same filter semantics.
func (t *Traffic) pageWhere(f PageQuery) (where string, args []any) {
	add := func(cond string, vs ...any) {
		if where == "" {
			where = " WHERE "
		} else {
			where += " AND "
		}
		where += cond
		args = append(args, vs...)
	}
	if h := strings.TrimSpace(f.Host); h != "" {
		add(`host LIKE ? ESCAPE '\'`, likeContains(h))
	}
	if f.MatchNone {
		add("1=0")
	}
	if len(f.Hosts) > 0 {
		raw, err := json.Marshal(f.Hosts)
		if err != nil {
			add("1=0")
		} else {
			add("host IN (SELECT value FROM json_each(?))", string(raw))
		}
	}
	if id := strings.TrimSpace(f.TaskID); id != "" {
		cond, vs := t.pageTaskSQL(id) // AutoAR
		add(cond, vs...)
	}
	if m := strings.TrimSpace(f.Method); m != "" {
		add("method=?", strings.ToUpper(m))
	}
	if p := strings.TrimSpace(f.Path); p != "" {
		add(`url_template LIKE ? ESCAPE '\'`, likeContains(p))
	}
	if cond, sargs, ok := statusFilter(f.Status); ok {
		add(cond, sargs...)
	}
	if cond, ok := rewriteFilterSQL(f.Rewritten); ok {
		add(cond)
	}
	if f.RespMin >= 0 {
		add("resp_len>=?", f.RespMin)
	}
	if f.RespMax >= 0 {
		add("resp_len<=?", f.RespMax)
	}
	if f.Since != nil {
		add("ts>=?", *f.Since)
	}
	if f.Until != nil {
		add("ts<=?", *f.Until)
	}
	if s := strings.TrimSpace(f.Query); s != "" {
		like := likeContains(s)
		const meta = `host LIKE ? ESCAPE '\' OR url LIKE ? ESCAPE '\' OR url_template LIKE ? ESCAPE '\' OR method LIKE ? ESCAPE '\' OR content_type LIKE ? ESCAPE '\' OR CAST(status AS TEXT) LIKE ? ESCAPE '\'`
		// Metadata match OR full-text match: one search box, widest recall. Terms
		// too short for trigram silently fall back to metadata only.
		if cond, arg, ok := t.ftsFilter(s); ok {
			add("(("+meta+") OR "+cond+")", like, like, like, like, like, like, arg)
		} else {
			add("("+meta+")", like, like, like, like, like, like)
		}
	}
	// Body is the dedicated content box: it only searches captured request/response
	// text, so it goes straight to the full-text index with no metadata fallback. A
	// term too short for the trigram tokenizer cannot be served and is skipped
	// rather than guessed at — the UI hints at the three-character minimum.
	if b := strings.TrimSpace(f.Body); b != "" {
		if cond, arg, ok := t.ftsFilter(b); ok {
			add(cond, arg)
		}
	}
	return where, args
}

// DefaultPageSize is the page size a list request gets when it asks for none,
// and MaxPageSize the largest one it may ask for.
const (
	DefaultPageSize = 100
	MaxPageSize     = 500
)

// Page returns one page of exchange metadata for the traffic list, filtered by
// the criteria in f (all optional, combined with AND) and ordered by the
// requested column. Query is the broad search box (metadata columns OR, when the
// term is long enough for the trigram index, captured request/response text);
// Body narrows to exchanges whose captured text matches, via that same index.
// Also returns the total number of rows matching the filter (for the UI's
// pagination). Bodies are never included in the rows.
func (t *Traffic) Page(f PageQuery, page, size int) (rows []ExchangeMeta, total int, err error) {
	if size <= 0 || size > MaxPageSize {
		size = DefaultPageSize
	}
	if page < 0 {
		page = 0
	}
	// page*size is the row offset. A page large enough to wrap it negative would
	// reach SQLite as a negative OFFSET, which it reads as zero, so the caller
	// would be handed the first page as if it were the one it asked for.
	if page > math.MaxInt/size {
		return nil, 0, fmt.Errorf("page %d with size %d is out of range", page, size)
	}
	where, args, err := t.shownWhere(f)
	if err != nil {
		return nil, 0, err
	}
	if err = t.db.QueryRow(`SELECT COUNT(*) FROM exchanges`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	col := sortColumns[strings.ToLower(strings.TrimSpace(f.Sort))]
	if col == "" {
		col = "ts"
	}
	dir := "DESC"
	if strings.EqualFold(strings.TrimSpace(f.Order), "asc") {
		dir = "ASC"
	}
	// ts has a resolution of one second, so ordinal keeps the order inside it, and
	// a list sorted by time reads in the requested direction there too. Rows that
	// tie in another column go by ordinal, newest first. The id makes every
	// key unique, which keeps pagination stable. No index has that order, and one
	// term more would double the time SQLite takes to sort, so there the two are one.
	order := col + ` ` + dir + `, printf('%019d ',ordinal)||id DESC`
	if col == "ts" {
		order = `ts ` + dir + `, ordinal ` + dir + `, id ` + dir
	}
	sel := `SELECT id,ts,host,method,url_template,url,status,content_type,resp_len,path,task_id,` + rewrittenExistsSQL + ` FROM exchanges` +
		where + ` ORDER BY ` + order + ` LIMIT ? OFFSET ?`
	qargs := append(append([]any{}, args...), size, page*size)
	rs, err := t.db.Query(sel, qargs...)
	if err != nil {
		return nil, 0, err
	}
	defer rs.Close()
	for rs.Next() {
		var m ExchangeMeta
		if err := rs.Scan(&m.ID, &m.TS, &m.Host, &m.Method, &m.URLTemplate, &m.URL, &m.Status, &m.ContentType, &m.RespLen, &m.Path, &m.TaskID, &m.Rewritten); err != nil {
			return nil, 0, err
		}
		rows = append(rows, m)
	}
	return rows, total, rs.Err()
}

// Meta returns the metadata row of one exchange — its id, capture time, request
// line, status and sizes — without the bodies. Consumers that receive the body
// text from Get still need these fields to identify which exchange they got and
// when it was captured.
func (t *Traffic) Meta(id string) (ExchangeMeta, error) {
	var m ExchangeMeta
	err := t.db.QueryRow(`SELECT id,ts,host,method,url_template,url,status,content_type,resp_len,path,task_id,`+rewrittenExistsSQL+` FROM exchanges WHERE id=?`, id).
		Scan(&m.ID, &m.TS, &m.Host, &m.Method, &m.URLTemplate, &m.URL, &m.Status, &m.ContentType, &m.RespLen, &m.Path, &m.TaskID, &m.Rewritten)
	if err != nil {
		return ExchangeMeta{}, err
	}
	return m, nil
}

// Get returns the full request/response text of one exchange. Bodies come from
// the database; rows recorded before bodies moved into SQLite carry a non-empty
// path and are read from the legacy on-disk tree instead, so history stays
// readable without being migrated.
func (t *Traffic) Get(id string) (req, resp string, err error) {
	var reqHead, respHead string
	var reqBody, respBody []byte
	var reqBlob, respBlob sql.NullString
	var reqLen, respLen int
	err = t.db.QueryRow(`SELECT b.req_head,b.req_body,b.req_blob,b.resp_head,b.resp_body,b.resp_blob,e.req_len,e.resp_len
FROM exchange_bodies b JOIN exchanges e ON e.id=b.id WHERE b.id=?`, id).
		Scan(&reqHead, &reqBody, &reqBlob, &respHead, &respBody, &respBlob, &reqLen, &respLen)
	if err == nil {
		return assembleRaw(reqHead, reqBody, reqBlob, reqLen), assembleRaw(respHead, respBody, respBlob, respLen), nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", "", err
	}

	var rel string
	if err = t.db.QueryRow(`SELECT path FROM exchanges WHERE id=?`, id).Scan(&rel); err != nil {
		return "", "", err
	}
	if strings.TrimSpace(rel) == "" {
		return "", "", fmt.Errorf("exchange %s has no body record", id)
	}
	rb, _ := os.ReadFile(filepath.Join(t.dir, rel, "request.http"))
	pb, _ := os.ReadFile(filepath.Join(t.dir, rel, "response.http"))
	return string(rb), string(pb), nil
}

// assembleRaw rebuilds one side's raw HTTP text: head, blank line, body. A body
// that spilled to the blob store shows its inline preview followed by the blob
// pointer, so the reader can see what it is and fetch the rest by hash.
func assembleRaw(head string, body []byte, blob sql.NullString, total int) string {
	var b strings.Builder
	b.WriteString(head)
	if !strings.HasSuffix(head, "\r\n\r\n") && !strings.HasSuffix(head, "\n\n") {
		b.WriteByte('\n')
	}
	b.Write(body)
	if blob.Valid && blob.String != "" {
		fmt.Fprintf(&b, "\n…[truncated] @blob sha256:%s (len=%d)", blob.String, total)
	}
	return b.String()
}

// HostCount is one distinct recorded host plus its exchange count.
type HostCount struct {
	Host  string `json:"host"`
	Count int    `json:"count"`
}

// Hosts returns distinct recorded hosts with exchange counts, most recent
// activity first — powers the page's target picker.
func (t *Traffic) Hosts() ([]HostCount, error) {
	rows, err := t.db.Query(`SELECT host, COUNT(*) AS n, MAX(ts) AS last FROM exchanges GROUP BY host ORDER BY last DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []HostCount
	for rows.Next() {
		var h HostCount
		var last int64
		if err := rows.Scan(&h.Host, &h.Count, &last); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// Count returns total recorded exchanges.
func (t *Traffic) Count() (int, error) {
	var n int
	err := t.db.QueryRow(`SELECT COUNT(*) FROM exchanges`).Scan(&n)
	return n, err
}

// DeleteHost removes every recorded exchange whose host contains the given
// substring — mirroring the UI's host filter, so what you filtered is what gets
// deleted. Everything lives in SQLite, so the deletion is one transaction across
// the index, bodies, full-text index and blob references. Content-addressed
// blobs are shared across hosts and so are garbage-collected afterwards rather
// than deleted by host. Returns rows deleted.
func (t *Traffic) DeleteHost(host string) (int64, error) {
	like := likeContains(host)
	t.wmu.Lock()
	defer t.wmu.Unlock()
	// Resolved before the rows go away: with a substring match, the index is the
	// only record of which host directories the filter actually hit.
	legacy, err := t.hostTrees(`host LIKE ? ESCAPE '\'`, like)
	if err != nil {
		return 0, err
	}
	tx, err := t.synced.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed
	n, err := t.deleteWhere(tx, `host LIKE ? ESCAPE '\'`, like)
	if err != nil {
		return 0, err
	}
	// Staged before the commit so a filesystem failure can still abort the whole
	// deletion, and before gcBlobs so reference collection sees the correct live
	// set — a staged tree is invisible to it.
	stageDir, moves, err := t.stageTrees(legacy)
	if err != nil {
		return 0, errors.Join(err, t.restoreTrees(stageDir, moves))
	}
	if err := tx.Commit(); err != nil {
		return 0, errors.Join(fmt.Errorf("commit traffic index deletion: %w", err), t.restoreTrees(stageDir, moves))
	}
	t.clearSignalCache()
	if n > 0 {
		t.invalidateCausalState()
	}
	t.reapStage(stageDir)
	if n > 0 {
		t.reclaim()
		if err := t.gcBlobs(); err != nil {
			return n, err
		}
	}
	return n, nil
}

// DeleteOlderThan removes every recorded exchange with ts < cutoffUnix (Unix
// seconds) — the retention sweep. Bound finding evidence is unaffected: those
// bodies were copied into the evidence store when they were bound. Returns the
// number of exchange rows deleted.
func (t *Traffic) DeleteOlderThan(cutoffUnix int64) (int64, error) {
	if cutoffUnix <= 0 {
		return 0, errors.New("traffic retention cutoff must be positive")
	}
	t.wmu.Lock()
	defer t.wmu.Unlock()
	// Only a host whose every exchange is expired may have its legacy tree
	// staged: a directory shared with a retained row still holds its bodies.
	legacy, err := t.hostTrees(`ts < ? AND host NOT IN (SELECT host FROM exchanges WHERE ts >= ?)`, cutoffUnix, cutoffUnix)
	if err != nil {
		return 0, err
	}
	tx, err := t.synced.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed
	n, err := t.deleteWhere(tx, `ts < ?`, cutoffUnix)
	if err != nil {
		return 0, err
	}
	stageDir, moves, err := t.stageTrees(legacy)
	if err != nil {
		return 0, errors.Join(err, t.restoreTrees(stageDir, moves))
	}
	if err := tx.Commit(); err != nil {
		return 0, errors.Join(fmt.Errorf("commit traffic retention deletion: %w", err), t.restoreTrees(stageDir, moves))
	}
	t.clearSignalCache()
	if n > 0 {
		t.invalidateCausalState()
	}
	t.reapStage(stageDir)
	if n > 0 {
		t.reclaim()
		if err := t.gcBlobs(); err != nil {
			return n, err
		}
	}
	return n, nil
}

// DeleteAll removes every recorded exchange — the page's clear-everything
// action. It differs from the host-scoped deletions in two ways. It sweeps host
// directories without consulting the index, because "clear everything" should
// leave nothing behind and a directory whose rows are already gone would
// otherwise survive. And it ends with a full compaction: VACUUM costs what it
// keeps, so an emptied index is the one moment it is free, and it is also the
// only way to switch on auto_vacuum for a database created without it.
//
// Evidence already bound to a finding is untouched. Those bodies were copied
// into the evidence store when they were bound, precisely so that disposable
// traffic could be cleared without taking proof with it.
//
// Returns the number of exchanges deleted and how many bytes of index the
// compaction handed back.
func (t *Traffic) DeleteAll() (deleted int64, reclaimed int64, err error) {
	t.wmu.Lock()
	defer t.wmu.Unlock()
	before := t.indexBytes()
	trees, err := t.allHostTrees()
	if err != nil {
		return 0, 0, err
	}
	tx, err := t.synced.Begin()
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed
	if deleted, err = t.deleteWhere(tx, `1=1`); err != nil {
		return 0, 0, err
	}
	// Staged before the commit so a filesystem failure can still abort the whole
	// deletion, exactly as in DeleteHost.
	stageDir, moves, err := t.stageTrees(trees)
	if err != nil {
		return 0, 0, errors.Join(err, t.restoreTrees(stageDir, moves))
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, errors.Join(fmt.Errorf("commit traffic index deletion: %w", err), t.restoreTrees(stageDir, moves))
	}
	t.clearSignalCache()
	t.invalidateCausalState()
	t.reapStage(stageDir)
	if err := t.gcBlobs(); err != nil {
		return deleted, 0, err
	}
	if err := t.compactIndex(); err != nil {
		// The deletion is already durable; compaction is disk space, not
		// correctness, so it must not turn a completed purge into a failed one.
		slog.Error("[traffic] failed to compact index", "err", err)
		return deleted, 0, nil
	}
	return deleted, before - t.indexBytes(), nil
}

// allHostTrees lists every host directory left by the pre-SQLite layout. Unlike
// hostTrees it does not go through the index, so it also finds directories whose
// rows are already gone. Underscore-prefixed entries are the store's own
// (_index, _blobs, _ca, _delete_staging) and are never hosts.
func (t *Traffic) allHostTrees() ([]string, error) {
	entries, err := os.ReadDir(t.dir)
	if err != nil {
		return nil, err
	}
	var dirs []string
	for _, e := range entries {
		if e.IsDir() && !strings.HasPrefix(e.Name(), "_") {
			dirs = append(dirs, filepath.Join(t.dir, e.Name()))
		}
	}
	return dirs, nil
}

// compactIndex rewrites the index into a fresh file, which is what actually
// returns its pages to the filesystem. VACUUM's runtime and temporary space
// scale with the content it keeps, so this is only reached right after DeleteAll
// has emptied the index — never as a routine step. It doubles as the conversion
// path for a database created before auto_vacuum=incremental: that pragma only
// takes effect through the VACUUM that follows it, and both must run on the same
// connection. Callers must hold wmu.
func (t *Traffic) compactIndex() error {
	ctx := context.Background()
	conn, err := t.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if t.fts {
		// A full merge, not the bounded one reclaim uses: with the index emptied
		// there is nothing left to merge, so this only discards the tombstones.
		if _, err := conn.ExecContext(ctx, `INSERT INTO ex_fts(ex_fts) VALUES('optimize')`); err != nil {
			return fmt.Errorf("merge full-text index: %w", err)
		}
	}
	if _, err := conn.ExecContext(ctx, `PRAGMA auto_vacuum=incremental`); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, `VACUUM`); err != nil {
		return fmt.Errorf("compact index: %w", err)
	}
	var mode int
	if err := conn.QueryRowContext(ctx, `PRAGMA auto_vacuum`).Scan(&mode); err != nil {
		return err
	}
	// A legacy database has just been converted, so later deletions can reclaim
	// space on their own instead of waiting for another purge.
	t.incrementalVacuum = mode == autoVacuumIncremental
	if _, err := conn.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		return fmt.Errorf("truncate WAL: %w", err)
	}
	return nil
}

// deleteWhere removes every trace of the exchanges matching the condition:
// full-text index rows, bodies, blob references, and finally the index rows.
// Order matters — each sub-select reads exchanges, so that table is emptied last.
func (t *Traffic) deleteWhere(tx *sql.Tx, where string, args ...any) (int64, error) {
	if t.fts {
		// ex_fts is contentless and addressed by rowid, hence the rowid sub-select.
		if _, err := tx.Exec(`DELETE FROM ex_fts WHERE rowid IN (SELECT rowid FROM exchanges WHERE `+where+`)`, args...); err != nil {
			return 0, fmt.Errorf("delete full-text index: %w", err)
		}
		pendingArgs := make([]any, 0, len(args)*2)
		pendingArgs = append(pendingArgs, args...)
		pendingArgs = append(pendingArgs, args...)
		if _, err := tx.Exec(`DELETE FROM ex_fts_pending WHERE rowid IN (SELECT rowid FROM exchanges WHERE `+where+`) OR id IN (SELECT id FROM exchanges WHERE `+where+`)`, pendingArgs...); err != nil {
			return 0, fmt.Errorf("delete pending full-text index: %w", err)
		}
	}
	if _, err := tx.Exec(`DELETE FROM exchange_bodies WHERE id IN (SELECT id FROM exchanges WHERE `+where+`)`, args...); err != nil {
		return 0, fmt.Errorf("delete bodies: %w", err)
	}
	if _, err := tx.Exec(`DELETE FROM stream_messages WHERE exchange_id IN (SELECT id FROM exchanges WHERE `+where+`)`, args...); err != nil {
		return 0, fmt.Errorf("delete stream messages: %w", err)
	}
	if _, err := tx.Exec(`DELETE FROM exchange_rewrites WHERE exchange_id IN (SELECT id FROM exchanges WHERE `+where+`)`, args...); err != nil {
		return 0, fmt.Errorf("delete rewrite trace: %w", err)
	}
	if _, err := tx.Exec(`DELETE FROM blob_refs WHERE exchange_id IN (SELECT id FROM exchanges WHERE `+where+`)`, args...); err != nil {
		return 0, fmt.Errorf("delete blob references: %w", err)
	}
	res, err := tx.Exec(`DELETE FROM exchanges WHERE `+where, args...)
	if err != nil {
		return 0, fmt.Errorf("delete index rows: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// hostTrees returns the on-disk directory of every host matching the condition.
// Exchanges recorded since bodies moved into SQLite have no directory at all, so
// most of these paths simply will not exist — staging skips those. The lookup is
// deliberately not restricted to rows with a path: a host whose index rows are
// already gone can still have an orphaned directory, and deleting the host should
// take that with it.
func (t *Traffic) hostTrees(where string, args ...any) ([]string, error) {
	rows, err := t.db.Query(`SELECT DISTINCT host FROM exchanges WHERE `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var dirs []string
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			return nil, err
		}
		if dir, ok := hostDir(t.dir, h); ok {
			dirs = append(dirs, dir)
		}
	}
	return dirs, rows.Err()
}

type stagedTrafficPath struct {
	source string
	staged string
}

type hostDeleteStageJournal struct {
	Version   int                   `json:"version"`
	ArchiveID int64                 `json:"archive_id,omitempty"`
	TaskID    int64                 `json:"task_id,omitempty"`
	Hosts     []string              `json:"hosts,omitempty"`
	Moves     []hostDeleteStageMove `json:"moves"`
}

type hostDeleteStageMove struct {
	Source string `json:"source"`
	Staged string `json:"staged"`
}

const (
	hostDeleteStageParent      = "_delete_staging"
	hostDeleteStageJournalName = "journal.json"
)

func stagedTreeName(index int, hostTree string) string {
	return fmt.Sprintf("%d-%s", index, hostTree)
}

// stageTrees moves host directories aside onto the same filesystem. The rename is
// atomic and instant, which buys two things the unlink cannot: the deletion stays
// reversible until the transaction commits, and the tree stops being visible to
// blob reference collection right away (legacyBlobRefs skips underscore-prefixed
// directories, so anything under _delete_staging is already out of the live set).
// An empty stageDir is returned when there was nothing to stage.
func (t *Traffic) stageTrees(dirs []string) (stageDir string, moves []stagedTrafficPath, err error) {
	return t.stageTreesForArchive(dirs, nil, 0, 0)
}

func (t *Traffic) stageTreesForArchive(dirs, hosts []string, archiveID, taskID int64) (stageDir string, moves []stagedTrafficPath, err error) {
	seen := make(map[string]struct{}, len(dirs))
	planned := make([]stagedTrafficPath, 0, len(dirs))
	for _, source := range dirs {
		if _, dup := seen[source]; dup {
			continue
		}
		seen[source] = struct{}{}
		info, err := os.Lstat(source)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return stageDir, moves, fmt.Errorf("inspect legacy traffic directory %s: %w", source, err)
		}
		if !info.IsDir() || !validHostTreeName(filepath.Base(source)) {
			return "", nil, fmt.Errorf("invalid legacy traffic directory %s", source)
		}
		planned = append(planned, stagedTrafficPath{source: source})
	}
	// The archive path must leave a journal behind even when there is not a single legacy host directory (a fresh install's traffic lands only in SQLite + _blobs):
	// if the crash lands between the PostgreSQL commit and the SQLite commit, the SQLite transaction is rolled back on restart,
	// and only this journal lets recovery finish deleting the host rows. Without it,
	// traffic exclusively owned by already-cold tasks would stay in the hot store forever.
	uniqueHosts := uniqueArchiveHosts(hosts)
	if len(planned) == 0 && len(uniqueHosts) == 0 {
		return "", nil, nil
	}
	parent := filepath.Join(t.dir, hostDeleteStageParent)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return "", nil, fmt.Errorf("create traffic staging directory: %w", err)
	}
	if info, err := os.Lstat(parent); err != nil || !info.IsDir() {
		return "", nil, fmt.Errorf("invalid traffic staging directory %s", parent)
	}
	if stageDir, err = os.MkdirTemp(parent, "hosts-"); err != nil {
		return "", nil, fmt.Errorf("create traffic staging directory: %w", err)
	}
	journal := hostDeleteStageJournal{Version: 1, ArchiveID: archiveID, TaskID: taskID, Hosts: uniqueHosts}
	for i := range planned {
		planned[i].staged = filepath.Join(stageDir, stagedTreeName(i, filepath.Base(planned[i].source)))
		journal.Moves = append(journal.Moves, hostDeleteStageMove{Source: planned[i].source, Staged: planned[i].staged})
	}
	if err := writeHostDeleteStageJournal(filepath.Join(stageDir, hostDeleteStageJournalName), journal); err != nil {
		_ = os.RemoveAll(stageDir)
		return "", nil, err
	}
	for _, move := range planned {
		source, staged := move.source, move.staged
		if err := os.Rename(source, staged); err != nil {
			return stageDir, moves, fmt.Errorf("move out legacy traffic directory %s: %w", source, err)
		}
		moves = append(moves, stagedTrafficPath{source: source, staged: staged})
	}
	return stageDir, moves, nil
}

func writeHostDeleteStageJournal(path string, journal hostDeleteStageJournal) error {
	raw, err := json.Marshal(journal)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := file.Write(raw); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}

// restoreTrees puts staged directories back where they came from, newest move
// first, and drops the staging directory once everything is home.
func (t *Traffic) restoreTrees(stageDir string, moves []stagedTrafficPath) error {
	if stageDir == "" {
		return nil
	}
	root, err := openDataDir(t.dir)
	if err != nil {
		return err
	}
	defer root.Close()
	stage := filepath.Join(hostDeleteStageParent, filepath.Base(stageDir))
	var errs []error
	for _, move := range slices.Backward(moves) {
		dest := filepath.Base(move.source)
		if _, err := root.Lstat(dest); err == nil {
			errs = append(errs, fmt.Errorf("restore destination already exists: %s", move.source))
			continue
		} else if !os.IsNotExist(err) {
			errs = append(errs, fmt.Errorf("inspect restore destination %s: %w", move.source, err))
			continue
		}
		if err := root.Rename(filepath.Join(stage, filepath.Base(move.staged)), dest); err != nil {
			errs = append(errs, fmt.Errorf("restore %s: %w", move.source, err))
		}
	}
	if len(errs) == 0 {
		if err := root.RemoveAll(stage); err != nil {
			errs = append(errs, fmt.Errorf("remove traffic stage: %w", err))
		}
	}
	return errors.Join(errs...)
}

// reapStage unlinks a committed staging directory in the background. This is the
// step that used to stall the recorder: a legacy tree mirrors the URL path per
// request and can hold hundreds of thousands of small files, and the whole unlink
// ran while the write lock was held. The rows are already gone by now, so losing
// this to a shutdown leaves garbage under _delete_staging, never inconsistent
// state.
func (t *Traffic) reapStage(stageDir string) {
	if stageDir == "" {
		return
	}
	t.reaping.Go(func() {
		if err := os.RemoveAll(stageDir); err != nil {
			slog.Error("[traffic] failed to clean up legacy traffic directory", "dir", stageDir, "err", err)
		}
	})
}

// DeleteHostsExact removes recorded exchanges for a set of EXACT hosts (the
// batch path for the page's multi-select delete): index rows + each host's file
// tree, then one blob-GC pass. Exact match — unlike DeleteHost's substring —
// so picking "api.example.com" never sweeps "api.example.com.cn". Returns rows
// deleted. Duplicate hosts are harmless (idempotent deletes, single tree pass).
func (t *Traffic) DeleteHostsExact(hosts []string) (int64, error) {
	stage, err := t.StageDeleteHostsExact(hosts)
	if err != nil {
		return 0, err
	}
	deleted := stage.Deleted()
	if err := stage.Commit(); err != nil {
		return deleted, err
	}
	return deleted, nil
}

// HostDeleteStage keeps the SQLite delete transaction open so a task deletion
// can be coordinated with PostgreSQL: the traffic side is staged here and only
// committed once the caller's own transaction has succeeded. The Traffic write
// lock is held until Commit or Rollback, so no recorder can add rows or a blob
// reference for a host that is mid-deletion. Rollback undoes the SQLite
// transaction and restores any legacy host directories moved into staging.
type HostDeleteStage struct {
	traffic  *Traffic
	tx       *sql.Tx
	stageDir string
	moves    []stagedTrafficPath
	deleted  int64
	done     bool
}

// Deleted reports the number of exchange rows selected by this stage.
func (s *HostDeleteStage) Deleted() int64 {
	if s == nil {
		return 0
	}
	return s.deleted
}

// StageDeleteHostsExact prepares a reversible exact-host deletion. Callers must
// finish every successful stage with Commit or Rollback.
func (t *Traffic) StageDeleteHostsExact(hosts []string) (*HostDeleteStage, error) {
	return t.stageDeleteHostsExact(hosts, 0, 0)
}

// StageDeleteHostsExactForArchive ties the reversible traffic deletion to a
// persistent task archive. Startup recovery uses archiveCommitted to decide
// whether an interrupted stage must be completed or rolled back.
func (t *Traffic) StageDeleteHostsExactForArchive(hosts []string, archiveID, taskID int64) (*HostDeleteStage, error) {
	if archiveID <= 0 || taskID <= 0 {
		return nil, errors.New("archive and task ids must be positive")
	}
	return t.stageDeleteHostsExact(hosts, archiveID, taskID)
}

func (t *Traffic) stageDeleteHostsExact(hosts []string, archiveID, taskID int64) (*HostDeleteStage, error) {
	t.wmu.Lock()
	stage := &HostDeleteStage{traffic: t}
	fail := func(cause error) (*HostDeleteStage, error) {
		if rollbackErr := stage.rollbackLocked(); rollbackErr != nil {
			return nil, errors.Join(cause, fmt.Errorf("roll back traffic deletion: %w", rollbackErr))
		}
		return nil, cause
	}
	abort := func(cause error) (*HostDeleteStage, error) {
		t.wmu.Unlock()
		stage.done = true
		return nil, cause
	}

	unique := make([]string, 0, len(hosts))
	seen := make(map[string]struct{}, len(hosts))
	for _, host := range hosts {
		if _, ok := seen[host]; ok {
			continue
		}
		seen[host] = struct{}{}
		unique = append(unique, host)
	}

	// Exact hosts are known up front, so their directories are derived directly
	// rather than looked up: a host whose index rows are already gone can still
	// own an orphaned directory that this deletion should take with it.
	legacy := make([]string, 0, len(unique))
	for _, h := range unique {
		if dir, ok := hostDir(t.dir, h); ok {
			legacy = append(legacy, dir)
		}
	}

	tx, err := t.synced.Begin()
	if err != nil {
		return abort(err)
	}
	stage.tx = tx
	for _, h := range unique {
		n, err := t.deleteWhere(tx, `host=?`, h)
		if err != nil {
			return fail(err)
		}
		stage.deleted += n
	}

	stage.stageDir, stage.moves, err = t.stageTreesForArchive(legacy, unique, archiveID, taskID)
	if err != nil {
		return fail(err)
	}
	return stage, nil
}

// RecoverHostDeleteStages resolves filesystem moves left by a process exit.
// SQLite rolls open transactions back on restart, while the supplied callback
// identifies task archives whose PostgreSQL compaction already committed.
func (t *Traffic) RecoverHostDeleteStages(archiveCommitted func(int64, int64) (bool, error)) error {
	if t == nil {
		return nil
	}
	t.wmu.Lock()
	defer t.wmu.Unlock()
	root, err := openDataDir(t.dir)
	if err != nil {
		return err
	}
	defer root.Close()
	parent, err := OpenRealDir(root, hostDeleteStageParent)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer parent.Close()
	entries, err := fs.ReadDir(parent.FS(), ".")
	if err != nil {
		return err
	}
	var errs []error
	needsGC := false
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		stageDir := filepath.Join(t.dir, hostDeleteStageParent, entry.Name())
		stage, err := OpenRealDir(parent, entry.Name())
		if err != nil {
			errs = append(errs, err)
			continue
		}
		journal, err := readDeleteJournal(stage)
		if errors.Is(err, os.ErrNotExist) {
			// Older versions did not persist enough information for lossless
			// recovery. Keep the directory for manual inspection.
			stage.Close()
			continue
		}
		var moves []stagedTrafficPath
		if err == nil {
			moves, err = t.recoverableMoves(stage, stageDir, journal)
		}
		stage.Close()
		if err != nil {
			errs = append(errs, fmt.Errorf("read traffic staging journal %s: %w", stageDir, err))
			continue
		}
		committed := false
		if journal.ArchiveID > 0 {
			if archiveCommitted == nil {
				errs = append(errs, fmt.Errorf("no state resolver for traffic archive %d", journal.ArchiveID))
				continue
			}
			committed, err = archiveCommitted(journal.ArchiveID, journal.TaskID)
			if err != nil {
				errs = append(errs, err)
				continue
			}
		} else if len(journal.Hosts) > 0 {
			committed, err = t.hostsHaveNoExchanges(journal.Hosts)
			if err != nil {
				errs = append(errs, err)
				continue
			}
		}
		if !committed {
			if err := t.restoreTrees(stageDir, moves); err != nil {
				errs = append(errs, err)
			}
			continue
		}
		if err := t.deleteArchivedHosts(journal.Hosts); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := parent.RemoveAll(entry.Name()); err != nil {
			errs = append(errs, err)
			continue
		}
		needsGC = true
	}
	if needsGC {
		t.reclaim()
		if err := t.gcBlobs(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (t *Traffic) hostsHaveNoExchanges(hosts []string) (bool, error) {
	for _, host := range hosts {
		var count int
		if err := t.db.QueryRow(`SELECT count(*) FROM exchanges WHERE host=?`, host).Scan(&count); err != nil {
			return false, err
		}
		if count > 0 {
			return false, nil
		}
	}
	return true, nil
}

func (t *Traffic) deleteArchivedHosts(hosts []string) error {
	tx, err := t.synced.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	for _, host := range hosts {
		if _, err := t.deleteWhere(tx, `host=?`, host); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	t.clearSignalCache()
	t.invalidateCausalState()
	return nil
}

// Rollback discards the staged deletion, leaving the traffic store untouched.
func (s *HostDeleteStage) Rollback() error {
	if s == nil || s.done {
		return nil
	}
	return s.rollbackLocked()
}

func (s *HostDeleteStage) rollbackLocked() error {
	if s == nil || s.done {
		return nil
	}
	var errs []error
	if s.tx != nil {
		if err := s.tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			errs = append(errs, fmt.Errorf("roll back traffic index: %w", err))
		}
	}
	if err := s.traffic.restoreTrees(s.stageDir, s.moves); err != nil {
		errs = append(errs, err)
	}
	s.done = true
	s.traffic.wmu.Unlock()
	return errors.Join(errs...)
}

// Commit makes the staged deletion permanent. SQLite is committed only after
// the caller has committed its PostgreSQL task deletion.
func (s *HostDeleteStage) Commit() error {
	if s == nil || s.done {
		return nil
	}
	if err := s.tx.Commit(); err != nil {
		// A failed SQLite commit normally rolls the transaction back. Restore the
		// trees so the traffic store remains internally consistent and recoverable.
		restoreErr := s.traffic.restoreTrees(s.stageDir, s.moves)
		s.done = true
		s.traffic.wmu.Unlock()
		return errors.Join(fmt.Errorf("commit traffic index deletion: %w", err), restoreErr)
	}
	// Unlinking the staged trees is what used to hold the write lock for hours;
	// it now runs in the background, while collection below only needs them to be
	// out of the live tree — which the staging rename already guaranteed.
	s.traffic.clearSignalCache()
	s.traffic.invalidateCausalState()
	s.traffic.reapStage(s.stageDir)
	s.traffic.reclaim()
	var errs []error
	if err := s.traffic.gcBlobs(); err != nil {
		errs = append(errs, fmt.Errorf("reclaim traffic blob: %w", err))
	}
	s.done = true
	s.traffic.wmu.Unlock()
	return errors.Join(errs...)
}

// indexBytes is the index's real footprint on disk: the database plus its
// write-ahead log and shared-memory file, since those are what an operator sees
// the data directory holding.
func (t *Traffic) indexBytes() int64 {
	base := filepath.Join(t.dir, "_index", "index.sqlite")
	var total int64
	for _, p := range []string{base, base + "-wal", base + "-shm"} {
		if st, err := os.Stat(p); err == nil {
			total += st.Size()
		}
	}
	return total
}

// reclaim hands space freed by a deletion back to the filesystem. Deleting rows
// only makes them invisible: SQLite chains their pages onto a freelist, and
// deleting from the contentless_delete full-text index writes tombstones rather
// than removing the postings they hide. Neither shrinks a single byte on disk,
// and since bodies below maxInlineBody live in that same file, an install that
// captures heavily ends up holding far more than the traffic it still has.
//
// The work is done in the background, in bounded steps that drop the write lock
// between them, because it is proportional to what was deleted — freeing several
// gigabytes under one lock would stall record(), which go-mitmproxy calls before
// it replies to the client, and so would stall the requests being recorded.
// Safe to call with wmu held: the background pass simply waits for it.
//
// Best-effort throughout. Failing to reclaim costs disk space, never
// correctness, so errors are logged and the next deletion resumes the work.
func (t *Traffic) reclaim() {
	if !t.reclaiming.CompareAndSwap(false, true) {
		return // one pass at a time; a second would only contend for the lock
	}
	t.reaping.Go(func() {
		defer t.reclaiming.Store(false)
		// One pinned connection for the whole pass: a long reclamation issues
		// hundreds of statements, and letting the pool hand each one a different
		// connection would both churn connections and split the freelist readings
		// that decide when to stop away from the vacuum they measure.
		ctx := context.Background()
		conn, err := t.db.Conn(ctx)
		if err != nil {
			slog.Error("[traffic] failed to reclaim index space", "step", "get connection", "err", err)
			return
		}
		defer conn.Close()
		deadline := time.Now().Add(reclaimBudget)
		merges := reclaimMergeSteps
		for step := 0; ; step++ {
			t.wmu.Lock()
			progressed, err := t.reclaimChunk(ctx, conn, &merges)
			t.wmu.Unlock()
			if err != nil {
				slog.Error("[traffic] failed to reclaim index space", "err", err)
				return
			}
			if !progressed {
				break
			}
			if t.stopping() {
				return // shutdown must not wait out the remaining budget
			}
			if step+1 >= reclaimMaxSteps {
				slog.Info("[traffic] index space reclamation unfinished, will continue on the next deletion", "reason", "step limit", "max_steps", reclaimMaxSteps)
				return
			}
			if time.Now().After(deadline) {
				slog.Info("[traffic] index space reclamation unfinished, will continue on the next deletion", "reason", "time budget", "budget", reclaimBudget)
				return
			}
		}
		// Truncating the log is what makes the reclamation visible on disk: in WAL
		// mode the freed pages are recorded there first, and a PASSIVE checkpoint
		// would leave the log itself sitting at its high-water mark.
		t.wmu.Lock()
		defer t.wmu.Unlock()
		if _, err := conn.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
			slog.Error("[traffic] failed to truncate WAL", "err", err)
		}
	})
}

// reclaimChunk does one bounded step and reports whether it made progress, which
// is what the caller loops on. merges carries the remaining full-text merge
// budget and is spent down here. Callers must hold wmu.
func (t *Traffic) reclaimChunk(ctx context.Context, conn *sql.Conn, merges *int) (bool, error) {
	progressed := false
	if t.fts && *merges > 0 {
		// A negative rank is fts5's page budget for one incremental merge.
		if _, err := conn.ExecContext(ctx, `INSERT INTO ex_fts(ex_fts, rank) VALUES('merge', ?)`, -reclaimMergePages); err != nil {
			return false, fmt.Errorf("merge full-text index: %w", err)
		}
		*merges--
		progressed = true
	}
	if !t.incrementalVacuum {
		// incremental_vacuum is a silent no-op on a database created with
		// auto_vacuum=0; only a full compaction can convert one. Merging the
		// full-text index above still pays off, so stop here rather than earlier.
		return progressed, nil
	}
	var before, after int
	if err := conn.QueryRowContext(ctx, `PRAGMA freelist_count`).Scan(&before); err != nil {
		return false, err
	}
	if before == 0 {
		return progressed, nil
	}
	// The budget is a constant and PRAGMA arguments cannot be bound as parameters.
	if _, err := conn.ExecContext(ctx, fmt.Sprintf(`PRAGMA incremental_vacuum(%d)`, reclaimChunkPages)); err != nil {
		return false, fmt.Errorf("reclaim free index pages: %w", err)
	}
	if err := conn.QueryRowContext(ctx, `PRAGMA freelist_count`).Scan(&after); err != nil {
		return false, err
	}
	// Progress, not an empty freelist, is the right stopping condition:
	// incremental_vacuum can only release pages it manages to move to the end of
	// the file, so a residual freelist it cannot shrink is a normal outcome.
	return progressed || after < before, nil
}

// gcBlobs removes blobs that no remaining exchange references. Live references
// come from blob_refs, so collection is one query plus a sweep of the blob
// directory — no exchange body is ever read. Emptied bucket directories are
// removed as well; the previous file-scanning collector deleted only files and
// left the buckets behind permanently. Best-effort: walk errors only skip the
// affected entries. Callers must hold wmu so this never races a concurrent
// record() writing a fresh blob + reference.
func (t *Traffic) gcBlobs() error {
	refs := make(map[string]struct{})
	rows, err := t.db.Query(`SELECT DISTINCT hash FROM blob_refs`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			rows.Close()
			return err
		}
		refs[h] = struct{}{}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if err := t.legacyBlobRefs(refs); err != nil {
		return err
	}

	root := filepath.Join(t.dir, "_blobs", "sha256")
	var buckets []string
	if err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d == nil {
			return nil
		}
		if d.IsDir() {
			if p != root {
				buckets = append(buckets, p)
			}
			return nil
		}
		h := strings.TrimSuffix(d.Name(), ".bin")
		if _, ok := refs[h]; !ok {
			os.Remove(p)
		}
		return nil
	}); err != nil {
		return err
	}
	// Deepest first, so a two-level bucket left by the old layout collapses fully.
	// Remove fails harmlessly on a non-empty directory — exactly the guard needed
	// to avoid deleting a bucket that still holds live blobs.
	sort.Slice(buckets, func(i, j int) bool { return len(buckets[i]) > len(buckets[j]) })
	for _, b := range buckets {
		os.Remove(b)
	}
	return nil
}

// legacyBlobRefs adds hashes referenced by pre-SQLite exchanges, whose bodies are
// still .http files on disk holding "@blob sha256:<hex>" pointers. Without this
// the first collection after the upgrade would delete blobs that history still
// points at. Skipped entirely once no legacy rows remain — the steady state — so
// the tree walk is transitional rather than a permanent cost.
func (t *Traffic) legacyBlobRefs(refs map[string]struct{}) error {
	var n int
	if err := t.db.QueryRow(`SELECT COUNT(*) FROM exchanges WHERE path<>''`).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return nil
	}
	blobRe := regexp.MustCompile(`@blob sha256:([0-9a-f]{64})`)
	return filepath.WalkDir(t.dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d == nil {
			return nil // skip unreadable entries
		}
		if d.IsDir() {
			// _blobs/_index/_ca never contain references; skip their subtrees.
			if p != t.dir && strings.HasPrefix(d.Name(), "_") {
				return filepath.SkipDir
			}
			return nil
		}
		if nm := d.Name(); nm != "request.http" && nm != "response.http" {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		for _, m := range blobRe.FindAllSubmatch(b, -1) {
			refs[string(m[1])] = struct{}{}
		}
		return nil
	})
}

// Recorded rows historically store URL.Hostname() (without the port),
// so constrain the original URL authority as a compatibility fallback.
// New and old captures therefore share the same search contract.
func authorityFilter(col, hostName, port string) (string, []any) {
	authority := net.JoinHostPort(hostName, port)
	var prefixes []string
	// Anchored per scheme, so a URL quoted in the query string (an
	// open-redirect or SSRF probe) can't match.
	for _, scheme := range []string{"http", "https", "ws", "wss"} {
		prefixes = append(prefixes, scheme+"://"+authority)
	}
	// Clients leave a default port out of the Host header, so a capture
	// of https://host:443 is recorded as https://host, and a WebSocket
	// over it as wss://host.
	bare := strings.TrimSuffix(authority, ":"+port)
	switch port {
	case "80":
		prefixes = append(prefixes, "http://"+bare, "ws://"+bare)
	case "443":
		prefixes = append(prefixes, "https://"+bare, "wss://"+bare)
	}
	var conds []string
	var args []any
	for _, p := range prefixes {
		conds = append(conds, col+` LIKE ? OR `+col+` LIKE ? OR `+col+` LIKE ?`)
		args = append(args, p+"/%", p+"?%", p)
	}
	return `(` + strings.Join(conds, ` OR `) + `)`, args
}

// query returns one page of exchange metadata filtered by host and/or a url
// substring. Default page size is intentionally small (3) to keep tool results
// lightweight and capped at 10; page is 0-based (page*limit offset).
func (t *Traffic) query(host, contains, bodyContains string, page, limit int) ([]ExchangeMeta, error) {
	return t.queryForTasks(host, contains, bodyContains, page, limit, nil)
}

// queryForTasks is query restricted to exchanges captured by taskIDs. An empty
// taskIDs slice is the internal unscoped path; agent tools pass a non-empty
// scope and fail closed before reaching it.
func (t *Traffic) queryForTasks(host, contains, bodyContains string, page, limit int, taskIDs []int64) ([]ExchangeMeta, error) {
	if limit <= 0 {
		limit = 3
	}
	if limit > 10 {
		limit = 10
	}
	if page < 0 {
		page = 0
	}
	q := `SELECT id,ts,host,method,url_template,url,status,content_type,resp_len,path FROM exchanges WHERE 1=1`
	args := []any{}
	if host != "" {
		hostName, port, err := normalizeSearchHost(host)
		if err != nil {
			return nil, err
		}
		// Recorded hosts keep the client's case; hostName is already lowercase.
		q += ` AND lower(host)=?`
		args = append(args, hostName)
		if port != "" {
			cond, condArgs := authorityFilter("url", hostName, port)
			q += ` AND ` + cond
			args = append(args, condArgs...)
		}
	}
	if contains != "" {
		q += ` AND (url LIKE ? ESCAPE '\' OR url_template LIKE ? ESCAPE '\')`
		args = append(args, likeContains(contains), likeContains(contains))
	}
	if b := strings.TrimSpace(bodyContains); b != "" {
		cond, arg, ok := t.ftsFilter(b)
		if !ok {
			if !t.fts {
				return nil, fmt.Errorf("the current instance has no full-text index; body search is unavailable")
			}
			return nil, fmt.Errorf("body search keyword needs at least %d characters (currently %d)", minTrigram, utf8.RuneCountInString(b))
		}
		q += ` AND ` + cond
		args = append(args, arg)
	}
	if cond, taskArgs := readFilterSQL("id", "task_id", taskIDs); cond != "" { // AutoAR
		q += cond
		args = append(args, taskArgs...)
	}
	q += ` ORDER BY ts DESC, ordinal DESC, id DESC LIMIT ? OFFSET ?`
	args = append(args, limit, page*limit)
	rows, err := t.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ExchangeMeta
	for rows.Next() {
		var m ExchangeMeta
		if err := rows.Scan(&m.ID, &m.TS, &m.Host, &m.Method, &m.URLTemplate, &m.URL, &m.Status, &m.ContentType, &m.RespLen, &m.Path); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// normalizeSearchHost accepts the forms agents commonly have at hand while
// keeping the stored host (URL.Hostname()) as the canonical host key. A port,
// when supplied, is applied to the URL authority so captures from different
// services on the same IP cannot be mixed.
func normalizeSearchHost(raw string) (host, port string, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", errors.New("host is a required parameter")
	}
	if strings.Contains(raw, "://") {
		u, parseErr := url.Parse(raw)
		if parseErr != nil || u.Host == "" {
			return "", "", fmt.Errorf("cannot parse host: %q", raw)
		}
		host, port = u.Hostname(), u.Port()
	} else if h, p, splitErr := net.SplitHostPort(raw); splitErr == nil {
		host, port = h, p
	} else if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
		host = strings.TrimSuffix(strings.TrimPrefix(raw, "["), "]")
	} else {
		host = raw
	}
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if host == "" {
		return "", "", fmt.Errorf("cannot parse host: %q", raw)
	}
	if port != "" {
		p, parseErr := strconv.Atoi(port)
		if parseErr != nil || p < 1 || p > 65535 {
			return "", "", fmt.Errorf("invalid port: %q", port)
		}
		port = strconv.Itoa(p)
	}
	return strings.ToLower(host), port, nil
}

// Tools exposes unscoped traffic lookup tools for catalog seeding and
// low-level tests. Agent runs must receive ScopedTools so every read is bounded
// to the caller's task ids.
func (t *Traffic) Tools() []actool.CoreTool { return t.tools(nil) }

// ScopedTools exposes the traffic tools with every lookup restricted to the
// task ids scope returns for the tool call's context. A context without a task
// fails closed.
func (t *Traffic) ScopedTools(scope TaskScope) []actool.CoreTool { return t.tools(scope) }

func (t *Traffic) tools(scope TaskScope) []actool.CoreTool {
	allow := func(context.Context, json.RawMessage, permission.Context) permission.Decision {
		return permission.Allowed()
	}
	ro := func(json.RawMessage) bool { return true }

	search := actool.Build(actool.Spec{
		Name:        "traffic_search",
		Description: TrafficSearchDescription,
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"host":          map[string]any{"type": "string", "description": "Filter by host (required; e.g. '192.0.2.10', '192.0.2.10:8082', or 'http://192.0.2.10:8082/path')"},
				"contains":      map[string]any{"type": "string", "description": "URL substring filter (optional, e.g. 'api' / 'login')"},
				"body_contains": map[string]any{"type": "string", "description": "Full-text body search (optional, at least 3 characters); matches request/response headers and bodies, e.g. 'password' / 'root:x:0' / 'internal test'"},
				"limit":         map[string]any{"type": "integer", "description": "Page size, default 3, max 10"},
				"page":          map[string]any{"type": "integer", "description": "Page number starting at 0, default 0 (paginated by ts descending)"},
			},
			"required": []any{"host"},
		},
		ReadOnly:    ro,
		Permissions: allow,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				Host, Contains string
				BodyContains   string `json:"body_contains"`
				Limit          int
				Page           int
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.Host) == "" {
				return actool.Errorf("host is a required parameter: specify a bare host, host:port, or full URL to avoid a full-database scan."), nil
			}
			taskIDs, err := t.scopeTaskIDs(scope, ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			rows, err := t.queryForTasks(a.Host, a.Contains, a.BodyContains, a.Page, a.Limit, taskIDs)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if len(rows) == 0 {
				return actool.Text("No matching traffic."), nil
			}
			// Trimmed to a minimal index: only the fields needed to locate records + status/length, with no response content.
			type liteRow struct {
				ID      string `json:"id"`
				Method  string `json:"method"`
				URL     string `json:"url"`
				Status  int    `json:"status"`
				RespLen int    `json:"resp_len"`
			}
			lite := make([]liteRow, 0, len(rows))
			for _, r := range rows {
				lite = append(lite, liteRow{ID: r.ID, Method: r.Method, URL: r.URL, Status: r.Status, RespLen: r.RespLen})
			}
			b, _ := json.Marshal(lite)
			return actool.Text(string(b)), nil
		},
	})

	get := actool.Build(actool.Spec{
		Name:        "traffic_get",
		Description: TrafficGetDescription,
		Schema: map[string]any{
			"type":       "object",
			"properties": map[string]any{"id": map[string]any{"type": "string", "description": "the id returned by traffic_search"}},
			"required":   []any{"id"},
		},
		ReadOnly:    ro,
		Permissions: allow,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct{ ID string }
			_ = json.Unmarshal(in, &a)
			id, part := splitExchangePart(a.ID) // AutoAR
			a.ID = id
			taskIDs, err := t.scopeTaskIDs(scope, ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if err := t.checkExchangeTask(ctx, a.ID, taskIDs); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			req, resp, err := t.Get(a.ID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			rewritten, ruleIDs, err := t.RewriteInfo(a.ID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			head := ""
			if rewritten {
				head = fmt.Sprintf("=== REWRITTEN === rewrite rules %v changed this exchange in the proxy. Shown below: the request as the client sent it and the response as the target sent it, not the rewritten values.\n\n", ruleIDs)
			}
			respTitle := "=== RESPONSE ==="
			if respHead, dec, ok := t.decodedResponse(a.ID); ok {
				// Body search matches the decoded text, so show that text rather
				// than the compressed bytes.
				respTitle = "=== RESPONSE (body decoded from its Content-Encoding) ==="
				resp = respHead + "\n" + string(dec)
			}
			return actool.Text(head + showExchange(ctx, a.ID, part, req, respTitle, resp)), nil // AutoAR: showExchange
		},
	})

	blob := actool.Build(actool.Spec{
		Name:        "traffic_blob",
		Description: "Read oversized request/response bodies in segments. Anything traffic_get shows as '…[truncated] @blob sha256:<hash>' lives here; pass that hash in to fetch the full content. Returns at most 8KB per call; use offset to keep reading further (the result reports the total length). Suited to browsing backup files, source-code leaks, large JSON exports, and other responses beyond the inline threshold.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"hash":   map[string]any{"type": "string", "description": "the 64-character hex value after @blob sha256: in traffic_get"},
				"offset": map[string]any{"type": "integer", "description": "starting byte offset, default 0"},
				"length": map[string]any{"type": "integer", "description": "bytes to read this call, default and max 8192"},
			},
			"required": []any{"hash"},
		},
		ReadOnly:    ro,
		Permissions: allow,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				Hash   string
				Offset int64
				Length int64
			}
			_ = json.Unmarshal(in, &a)
			if a.Length <= 0 || a.Length > maxBlobRead {
				a.Length = maxBlobRead
			}
			a.Hash = strings.ToLower(strings.TrimSpace(a.Hash))
			taskIDs, err := t.scopeTaskIDs(scope, ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if err := t.checkBlobTask(ctx, a.Hash, taskIDs); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			data, total, err := t.BlobRange(a.Hash, a.Offset, a.Length)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if len(data) == 0 {
				return actool.Text(fmt.Sprintf("Offset %d is beyond the content length (total %d bytes).", a.Offset, total)), nil
			}
			head := fmt.Sprintf("[offset=%d chunk=%d total=%d]\n", a.Offset, len(data), total)
			if isBinaryBody("", data) {
				return actool.Text(head + "Binary content; first 512 bytes shown as hex:\n" + hex.EncodeToString(clipBytes(data, 512))), nil
			}
			return actool.Text(head + truncateUTF8(data, len(data))), nil
		},
	})

	messages := actool.Build(actool.Spec{
		Name:        "traffic_messages",
		Description: "List the messages of one captured WebSocket or SSE (Server-Sent Events) record in order: direction (c2s client→server, s2c server→client), type (text/binary/event, or meta when the recorder dropped messages past its limits), size and a preview of at most 1KB (binary as hex). A payload stored as a blob carries its hash; read the rest with traffic_blob. Set direction to c2s or s2c to list only one side of the conversation (the meta row is kept). Returns 20 messages by default, at most 50; use offset to page.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"id":        map[string]any{"type": "string", "description": "the record id from traffic_search (a WebSocket status-101 or SSE record)"},
				"direction": map[string]any{"type": "string", "enum": []any{"c2s", "s2c"}, "description": "only messages in this direction: c2s (client→server) or s2c (server→client); omit for both"},
				"offset":    map[string]any{"type": "integer", "description": "number of messages to skip within the (filtered) list, default 0"},
				"limit":     map[string]any{"type": "integer", "description": "messages to return, default 20, max 50"},
			},
			"required": []any{"id"},
		},
		ReadOnly:    ro,
		Permissions: allow,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				ID        string
				Direction string
				Offset    int
				Limit     int
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.ID) == "" {
				return actool.Errorf("id is a required parameter"), nil
			}
			taskIDs, err := t.scopeTaskIDs(scope, ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if err := t.checkExchangeTask(ctx, a.ID, taskIDs); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if a.Limit <= 0 {
				a.Limit = 20
			}
			if a.Limit > 50 {
				a.Limit = 50
			}
			if a.Offset < 0 {
				a.Offset = 0
			}
			a.Direction = strings.ToLower(strings.TrimSpace(a.Direction))
			msgs, total, err := t.StreamMessagesByDirection(a.ID, a.Direction, a.Offset, a.Limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if total == 0 {
				if a.Direction != "" {
					return actool.Text(fmt.Sprintf("No %s stream messages recorded for this id (not a WebSocket/SSE record, or no message was sent in that direction).", a.Direction)), nil
				}
				return actool.Text("No stream messages recorded for this id (not a WebSocket/SSE record, or no message was exchanged)."), nil
			}
			type liteMsg struct {
				Seq       int64  `json:"seq"`
				Direction string `json:"direction"`
				Type      string `json:"type"`
				Event     string `json:"event,omitempty"`
				Size      int    `json:"size"`
				Preview   string `json:"preview"`
				Blob      string `json:"blob,omitempty"`
				Truncated bool   `json:"truncated,omitempty"`
			}
			lite := make([]liteMsg, 0, len(msgs))
			for _, m := range msgs {
				l := liteMsg{Seq: m.Seq, Direction: m.Direction, Type: m.Type, Event: m.Event, Size: m.Size, Preview: streamToolPreview(m), Truncated: m.Truncated}
				if m.Blob != "" {
					l.Blob = "@blob sha256:" + m.Blob
				}
				lite = append(lite, l)
			}
			b, _ := json.Marshal(lite)
			return actool.Text(fmt.Sprintf("[messages %d-%d of %d]\n", a.Offset+1, a.Offset+len(msgs), total) + string(b)), nil
		},
	})

	return []actool.CoreTool{search, get, blob, messages, t.identityDiffTool(scope), t.surfaceTool(scope), t.objectFlowTool(scope), t.blindDiffTool(scope), t.aiSurfaceTool(scope), t.signalsTool(scope), t.stateTwinTool(scope)}
}

// SeedToolMetas returns the traffic tools built on a ZERO receiver, for seeding the
// tools catalog (metadata only — Name/Description/InputSchema). The handlers close
// over the nil receiver but are never invoked on this instance, so it is safe.
func SeedToolMetas() []actool.CoreTool { return (&Traffic{}).Tools() }

// blobPointerRe matches the pointer assembleRaw appends to a side whose body
// spilled to the blob store.
var blobPointerRe = regexp.MustCompile(`\n…\[truncated\] @blob sha256:[0-9a-f]{64} \(len=\d+\)$`)

// clipRaw clips one side of an exchange as Get assembled it. A side whose body
// spilled ends with its blob pointer, the only handle traffic_blob takes, so
// the pointer is kept after the clipped preview instead of being cut off.
func clipRaw(s string, max int) string {
	loc := blobPointerRe.FindStringIndex(s)
	if loc == nil {
		return clip(s, max)
	}
	preview, ptr := s[:loc[0]], s[loc[0]:]
	preview = strings.ToValidUTF8(preview, "\uFFFD")
	if len(preview) <= max {
		return preview + ptr
	}
	return truncateUTF8([]byte(preview), max) + "\n... [preview truncated; read the full body with traffic_blob] ..." + ptr
}

func clip(s string, max int) string {
	display := strings.ToValidUTF8(s, "\uFFFD")
	if len(display) <= max {
		return display
	}
	return truncateUTF8([]byte(display), max) + fmt.Sprintf("\n... [truncated, %d bytes total; full content in the traffic file tree] ...", len(s))
}
