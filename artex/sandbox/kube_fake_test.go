package sandbox

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/gorilla/websocket"
)

// fakeKubeAPI is an in-memory stand-in for the parts of the Kubernetes API the
// sandbox client and backend use: pods, services, networkpolicies (CRUD +
// label-selector list) and the pods/exec WebSocket.
type fakeKubeAPI struct {
	t     *testing.T
	ns    string
	token string

	mu    sync.Mutex
	objs  map[string]map[string]map[string]any // kind -> name -> object
	ops   []string                             // "create pods/artex-w-..." in order
	execs [][]string                           // argv of every exec
	// container of every exec, parallel to execs
	execContainers []string
	nextIP         int
	svcCreated     string            // creationTimestamp of new Services; default: second nextIP
	podMode        map[string]string // pod name -> "ready" (default) | "pull-error" | "pending"

	// execFn answers an exec; default echoes argv to stdout with exit 0. denyFn
	// answers the isolation deny probes; default reports them blocked.
	execFn, denyFn func(pod string, argv []string) (stdout, stderr string, exit int)
	// failPing makes pod list return 403.
	failPing    atomic.Bool
	partialPods atomic.Bool

	rv           int            // resourceVersion / uid counter
	podLinger    int            // GETs a deleted pod stays visible (terminating)
	terminating  map[string]int // pod name -> remaining GETs
	afterPodList func()         // one-shot hook after a successful pod-list response
	failDelete   map[string]bool
	subprotocols []string // exec subprotocols the server offers
	preFrames    [][]byte // raw exec frames sent before stdout
}

func newFakeKubeAPI(t *testing.T) (*fakeKubeAPI, *httptest.Server) {
	f := &fakeKubeAPI{
		t:       t,
		ns:      "artex",
		token:   "test-sa-token",
		objs:    map[string]map[string]map[string]any{"pods": {}, "services": {}, "networkpolicies": {}},
		podMode: map[string]string{},
		nextIP:  10,

		terminating:  map[string]int{},
		failDelete:   map[string]bool{},
		subprotocols: []string{"v5.channel.k8s.io", "v4.channel.k8s.io"},
	}
	srv := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(srv.Close)
	return f, srv
}

var fakeKubePathRE = regexp.MustCompile(`^/(?:api/v1|apis/networking\.k8s\.io/v1)/namespaces/([^/]+)/(pods|services|networkpolicies)(?:/([^/]+))?(?:/(exec))?$`)

func (f *fakeKubeAPI) serve(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+f.token {
		http.Error(w, `{"reason":"Unauthorized"}`, http.StatusUnauthorized)
		return
	}
	m := fakeKubePathRE.FindStringSubmatch(r.URL.Path)
	if m == nil {
		http.Error(w, "no route "+r.URL.Path, http.StatusNotFound)
		return
	}
	ns, kind, name, sub := m[1], m[2], m[3], m[4]
	if ns != f.ns {
		http.Error(w, "forbidden namespace "+ns, http.StatusForbidden)
		return
	}
	if sub == "exec" {
		f.serveExec(w, r, name)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	store := f.objs[kind]
	switch {
	case r.Method == http.MethodGet && name == "":
		if kind == "pods" && f.failPing.Load() {
			http.Error(w, `{"reason":"Forbidden"}`, http.StatusForbidden)
			return
		}
		if kind == "pods" && f.partialPods.Load() {
			writeJSON(w, map[string]any{"metadata": map[string]string{"continue": "next"}, "items": []any{}})
			return
		}
		sel := r.URL.Query().Get("labelSelector")
		items := []any{}
		for _, o := range store {
			if matchSelector(o, sel) {
				items = append(items, o)
			}
		}
		writeJSON(w, map[string]any{"items": items})
		if kind == "pods" && f.afterPodList != nil {
			hook := f.afterPodList
			f.afterPodList = nil
			hook()
		}
	case r.Method == http.MethodGet:
		o, ok := store[name]
		if n, term := f.terminating[name]; ok && kind == "pods" && term {
			if f.terminating[name] = n - 1; n <= 0 {
				delete(store, name)
				delete(f.terminating, name)
				f.ops = append(f.ops, "gone pods/"+name)
				ok = false
			}
		}
		if !ok {
			http.Error(w, `{"reason":"NotFound"}`, http.StatusNotFound)
			return
		}
		writeJSON(w, o)
	case r.Method == http.MethodPost:
		var o map[string]any
		if err := json.NewDecoder(r.Body).Decode(&o); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		meta := o["metadata"].(map[string]any)
		n := meta["name"].(string)
		if !dnsLabelRE.MatchString(n) {
			http.Error(w, "invalid name "+n, http.StatusUnprocessableEntity)
			return
		}
		if _, exists := store[n]; exists {
			http.Error(w, `{"reason":"AlreadyExists"}`, http.StatusConflict)
			return
		}
		f.finalize(kind, n, o)
		f.rv++
		meta["uid"], meta["resourceVersion"] = fmt.Sprintf("uid-%d", f.rv), strconv.Itoa(f.rv)
		store[n] = o
		f.ops = append(f.ops, "create "+kind+"/"+n)
		writeJSON(w, o)
	case r.Method == http.MethodPut:
		var o map[string]any
		if err := json.NewDecoder(r.Body).Decode(&o); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		cur, exists := store[name]
		if !exists {
			http.Error(w, `{"reason":"NotFound"}`, http.StatusNotFound)
			return
		}
		// Like the API server: an update must carry the current resourceVersion.
		meta := o["metadata"].(map[string]any)
		switch meta["resourceVersion"] {
		case nil, "":
			http.Error(w, `{"reason":"Invalid","message":"metadata.resourceVersion: must be specified for an update"}`, http.StatusUnprocessableEntity)
			return
		case dig(cur, "metadata", "resourceVersion"):
		default:
			http.Error(w, `{"reason":"Conflict"}`, http.StatusConflict)
			return
		}
		f.rv++
		meta["uid"], meta["resourceVersion"] = dig(cur, "metadata", "uid"), strconv.Itoa(f.rv)
		store[name] = o
		f.ops = append(f.ops, "update "+kind+"/"+name)
		writeJSON(w, o)
	case r.Method == http.MethodDelete:
		o, ok := store[name]
		if !ok {
			http.Error(w, `{"reason":"NotFound"}`, http.StatusNotFound)
			return
		}
		var opts map[string]any
		_ = json.NewDecoder(r.Body).Decode(&opts)
		if uid := dig(opts, "preconditions", "uid"); uid != nil && uid != dig(o, "metadata", "uid") {
			http.Error(w, `{"reason":"Conflict"}`, http.StatusConflict)
			return
		}
		if kind == "pods" && dig(opts, "gracePeriodSeconds") == float64(0) {
			f.t.Errorf("pod %s force-deleted (grace 0): its containers may outlive the API object", name)
		}
		if f.failDelete[name] {
			http.Error(w, `{"reason":"InternalError","message":"etcd says no to `+name+`"}`, http.StatusInternalServerError)
			return
		}
		f.ops = append(f.ops, "delete "+kind+"/"+name)
		if _, term := f.terminating[name]; kind == "pods" && f.podLinger > 0 {
			if !term {
				f.terminating[name] = f.podLinger
				o["metadata"].(map[string]any)["deletionTimestamp"] = "now"
			}
			writeJSON(w, map[string]any{"status": "Success"})
			return
		}
		delete(store, name)
		writeJSON(w, map[string]any{"status": "Success"})
	default:
		http.Error(w, "method", http.StatusMethodNotAllowed)
	}
}

// finalize fills in server-side fields (pod status, service ClusterIP).
func (f *fakeKubeAPI) finalize(kind, name string, o map[string]any) {
	switch kind {
	case "services":
		f.nextIP++
		o["spec"].(map[string]any)["clusterIP"] = fmt.Sprintf("10.43.0.%d", f.nextIP)
		created := fmt.Sprintf("2026-12-21T10:00:%02dZ", f.nextIP)
		if f.svcCreated != "" {
			created = f.svcCreated
		}
		o["metadata"].(map[string]any)["creationTimestamp"] = created
	case "pods":
		switch f.podMode[name[:max(0, len(name)-7)]] { // keyed by name without the generation
		case "pull-error":
			o["status"] = map[string]any{"phase": "Pending", "containerStatuses": []any{map[string]any{
				"ready": false, "state": map[string]any{"waiting": map[string]any{"reason": "ImagePullBackOff", "message": "pull access denied"}},
			}}}
		case "pending":
			o["status"] = map[string]any{"phase": "Pending"}
		default:
			o["status"] = map[string]any{"phase": "Running", "containerStatuses": []any{map[string]any{"ready": true, "state": map[string]any{}}}}
		}
	}
}

func (f *fakeKubeAPI) setPodPhase(name, phase string, ready bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if p := f.objs["pods"][name]; p != nil {
		p["status"] = map[string]any{"phase": phase, "containerStatuses": []any{map[string]any{"ready": ready, "state": map[string]any{}}}}
	}
}

func (f *fakeKubeAPI) serveExec(w http.ResponseWriter, r *http.Request, pod string) {
	f.mu.Lock()
	_, ok := f.objs["pods"][pod]
	f.mu.Unlock()
	if !ok {
		http.Error(w, `{"reason":"NotFound"}`, http.StatusNotFound)
		return
	}
	q := r.URL.Query()
	if c := q.Get("container"); c != kubeWorkerName && c != kubeProxyName {
		http.Error(w, "unexpected container "+c, http.StatusBadRequest)
		return
	}
	if q.Get("stdout") != "true" || q.Get("stderr") != "true" || q.Has("stdin") || q.Has("tty") {
		http.Error(w, "unexpected exec query "+r.URL.RawQuery, http.StatusBadRequest)
		return
	}
	argv := q["command"]
	f.mu.Lock()
	f.execs = append(f.execs, argv)
	f.execContainers = append(f.execContainers, q.Get("container"))
	fn, pre := f.execFn, f.preFrames
	if strings.Contains(strings.Join(argv, " "), kubeProbeBlocked) {
		fn = f.denyFn
		if fn == nil {
			fn = func(string, []string) (string, string, int) { return kubeProbeBlocked + "\n", "", 0 }
		}
	}
	up := websocket.Upgrader{Subprotocols: f.subprotocols}
	f.mu.Unlock()
	conn, err := up.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()
	for _, fr := range pre {
		if conn.WriteMessage(websocket.BinaryMessage, fr) != nil {
			return
		}
	}
	stdout, stderr, exit := strings.Join(argv, " "), "", 0
	if fn != nil {
		stdout, stderr, exit = fn(pod, argv)
	}
	send := func(ch byte, data string) {
		// Split large payloads into frames like the API server does.
		for len(data) > 0 {
			n := min(len(data), 32*1024)
			_ = conn.WriteMessage(websocket.BinaryMessage, append([]byte{ch}, data[:n]...))
			data = data[n:]
		}
	}
	send(1, stdout)
	send(2, stderr)
	var st map[string]any
	switch {
	case exit == 0:
		st = map[string]any{"status": "Success"}
	case exit < 0:
		st = map[string]any{"status": "Failure", "reason": "InternalError", "message": "container not found"}
	default:
		st = map[string]any{"status": "Failure", "reason": "NonZeroExitCode", "message": "command terminated with non-zero exit code",
			"details": map[string]any{"causes": []any{map[string]any{"reason": "ExitCode", "message": strconv.Itoa(exit)}}}}
	}
	raw, _ := json.Marshal(st)
	_ = conn.WriteMessage(websocket.BinaryMessage, append([]byte{3}, raw...))
	_ = conn.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""))
}

var dnsLabelRE = regexp.MustCompile(`^[a-z]([-a-z0-9]{0,61}[a-z0-9])?$`)

func matchSelector(o map[string]any, sel string) bool {
	if sel == "" {
		return true
	}
	labels, _ := o["metadata"].(map[string]any)["labels"].(map[string]any)
	for _, term := range strings.Split(sel, ",") {
		k, v, _ := strings.Cut(term, "=")
		if labels[k] != v {
			return false
		}
	}
	return true
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func (f *fakeKubeAPI) obj(kind, name string) map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.objs[kind][name]
}

func (f *fakeKubeAPI) count(kind string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.objs[kind])
}

func (f *fakeKubeAPI) opsSnapshot() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.ops...)
}

func (f *fakeKubeAPI) lastExec() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.execs) == 0 {
		return nil
	}
	return f.execs[len(f.execs)-1]
}

// dig walks nested map/slice JSON values: dig(o, "spec", "containers", 0, "name").
func dig(v any, path ...any) any {
	for _, p := range path {
		switch k := p.(type) {
		case string:
			m, ok := v.(map[string]any)
			if !ok {
				return nil
			}
			v = m[k]
		case int:
			s, ok := v.([]any)
			if !ok || k >= len(s) {
				return nil
			}
			v = s[k]
		}
	}
	return v
}

func envOf(container any) map[string]string {
	out := map[string]string{}
	for _, e := range dig(container, "env").([]any) {
		out[e.(map[string]any)["name"].(string)] = e.(map[string]any)["value"].(string)
	}
	return out
}
