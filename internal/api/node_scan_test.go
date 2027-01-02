package api

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"golang.org/x/crypto/ssh"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/db/dbtest"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
	"github.com/h0tak88r/AutoAR/internal/scanner/nuclei"
	"github.com/h0tak88r/AutoAR/internal/scanner/subdomains"
	"github.com/h0tak88r/AutoAR/internal/scannode"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// These tests run scans on a "node" that is an SSH server in this process. Where a real one
// starts AutoAR's image it starts this test binary as `autoar node-scan`: everything between
// the two processes is the real thing, the tunnel to the database included.

const testWorkerEnv = "AUTOAR_TEST_NODE_WORKER"

func testWorkerMain() {
	scanRouteHandlers["node-test"] = nodeTestHandler
	runNucleiHere = func(_ context.Context, targets, tpl, _ string, threads int, onResult func(*output.ResultEvent)) error {
		raw, err := os.ReadFile(targets)
		if err != nil {
			return err
		}
		if _, err := os.Stat(tpl); err != nil {
			return err
		}
		for _, host := range strings.Fields(string(raw)) {
			if strings.HasPrefix(host, "broken") {
				return errors.New("the engine broke")
			}
			if strings.HasPrefix(host, "toobig") || strings.HasPrefix(host, "heavy") && threads > 2 {
				os.Exit(137) // the node is out of memory
			}
			id := "t" + strconv.Itoa(threads)
			if strings.HasPrefix(host, "same") {
				id = "t"
			}
			onResult(&output.ResultEvent{TemplateID: id, Template: tpl, TemplatePath: tpl, Host: host, Matched: host, MatcherStatus: true,
				Info: model.Info{Name: "x", SeverityHolder: severity.Holder{Severity: severity.Critical}}})
		}
		return nil
	}
	if err := NodeWorkerMain(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// nodeTestHandler is a scan type that does what scans do, or goes wrong in one way.
func nodeTestHandler(c *gin.Context) {
	var req struct {
		Domain string `json:"domain"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "domain required"})
		return
	}
	id, how := generateScanID(c), strings.Split(req.Domain, ".")[0]
	go RunScanInProcess(id, "node-test", req.Domain, func() error {
		if workingForNode.Load() == nil {
			return errors.New("ran on the main server")
		}
		dir := filepath.Join(utils.GetResultsDir(), id)
		utils.GetLogger().Infof("hello from %s", how)
		switch how {
		case "fails":
			return errors.New("nothing answered")
		case "panics":
			panic("boom")
		case "crashes":
			go func() { panic("deep inside") }()
			time.Sleep(time.Minute)
		case "killed":
			os.Exit(137)
		case "waits":
			if err := listed(id, filepath.Join(dir, "early.txt"), "early\n"); err != nil {
				return err
			}
			<-scanContext(id).Done()
			return os.WriteFile(filepath.Join(dir, "late.txt"), []byte("late\n"), 0o644)
		}

		if err := db.BatchInsertSubdomains("example.com", []string{"from-the-node.example.com"}, true); err != nil {
			return err
		}
		threads, _ := db.GetSetting("threads_nuclei")
		token, _ := db.GetSetting("H1_TOKEN")
		before, _ := os.ReadFile(filepath.Join(dir, "before.txt"))
		if err := db.SetSetting(subdomains.SourceStatsSettingKey, "from the node"); err != nil {
			return err
		}
		said := fmt.Sprintf("threads=%s token=%q env=%q shodan=%q scope=%v before=%q\n", threads, token, os.Getenv("H1_TOKEN"),
			os.Getenv("SHODAN_API_KEY"), triageScopeFor("app.acme.example"), strings.TrimSpace(string(before)))
		if err := listed(id, filepath.Join(dir, "said.txt"), said); err != nil {
			return err
		}
		if err := utils.WriteFile(filepath.Join(dir, "unlisted.txt"), []byte("found at the end\n")); err != nil {
			return err
		}
		gone := filepath.Join(utils.GetResultsDir(), req.Domain, "tmp.txt")
		if err := listed(id, gone, "in between\n"); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(utils.GetResultsDir(), "not-mine.txt"), []byte("x"), 0o644); err != nil {
			return err
		}
		if err := os.Remove(gone); err != nil {
			return err
		}
		return addFinding(&db.Finding{Title: "found on the node", Host: "app.acme.example", ScanID: "another-scan", Status: "submitted", Severity: "high"})
	})
	okStarted(c, id, "started")
}

// listed writes a file and lists it with the scan, as the scanners do.
func listed(id, path, text string) error {
	if err := utils.WriteFile(path, []byte(text)); err != nil {
		return err
	}
	_, err := utils.IndexExistingResultFile(id, path)
	return err
}

type testNode struct {
	cfg  *ssh.ServerConfig
	addr *net.TCPAddr
	key  string // the client's
	dir  string // where its workers run

	mu       sync.Mutex
	images   map[string]bool
	commands []string
	running  map[string]*os.Process
	wrong    string   // what docker says instead of answering
	web      string   // where its -L leads; "": it forwards nothing
	asked    []string // the addresses it was asked for
	real     bool     // runs the commands, with the docker of this computer
}

func startTestNode(t *testing.T) *testNode {
	t.Helper()
	signer := func() (ssh.Signer, string) {
		_, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		block, err := ssh.MarshalPrivateKey(priv, "")
		if err != nil {
			t.Fatal(err)
		}
		s, err := ssh.NewSignerFromKey(priv)
		if err != nil {
			t.Fatal(err)
		}
		return s, string(pem.EncodeToMemory(block))
	}
	host, _ := signer()
	client, key := signer()
	n := &testNode{key: key, dir: t.TempDir(), images: map[string]bool{}, running: map[string]*os.Process{}}
	n.cfg = &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if string(k.Marshal()) != string(client.PublicKey().Marshal()) {
			return nil, errors.New("unknown key")
		}
		return nil, nil
	}}
	n.cfg.AddHostKey(host)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	n.addr = ln.Addr().(*net.TCPAddr)
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go n.serve(c)
		}
	}()
	return n
}

func (n *testNode) serve(c net.Conn) {
	conn, chans, reqs, err := ssh.NewServerConn(c, n.cfg)
	if err != nil {
		return
	}
	defer conn.Close()
	go n.forward(conn, reqs)
	for nc := range chans {
		if nc.ChannelType() == "direct-tcpip" {
			go n.connect(nc)
			continue
		}
		if nc.ChannelType() != "session" {
			nc.Reject(ssh.UnknownChannelType, "")
			continue
		}
		ch, rs, err := nc.Accept()
		if err != nil {
			return
		}
		go func() {
			for r := range rs {
				var m struct{ Command string }
				ok := r.Type == "exec" && ssh.Unmarshal(r.Payload, &m) == nil
				r.Reply(ok, nil)
				if ok {
					go func() {
						code := n.command(m.Command, ch)
						ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{uint32(code)}))
						ch.Close()
					}()
				}
			}
		}()
	}
}

// connect is the -L of an SSH server. Every name leads to the server at n.web.
func (n *testNode) connect(nc ssh.NewChannel) {
	var to struct {
		Host       string
		Port       uint32
		OriginAddr string
		OriginPort uint32
	}
	n.mu.Lock()
	web := n.web
	n.mu.Unlock()
	if ssh.Unmarshal(nc.ExtraData(), &to) != nil || web == "" {
		nc.Reject(ssh.Prohibited, "administratively prohibited")
		return
	}
	c, err := net.Dial("tcp", web)
	if err != nil {
		nc.Reject(ssh.ConnectionFailed, err.Error())
		return
	}
	n.mu.Lock()
	n.asked = append(n.asked, net.JoinHostPort(to.Host, strconv.Itoa(int(to.Port))))
	n.mu.Unlock()
	ch, rs, err := nc.Accept()
	if err != nil {
		c.Close()
		return
	}
	go ssh.DiscardRequests(rs)
	go func() { io.Copy(c, ch); c.Close() }()
	io.Copy(ch, c)
	ch.Close()
}

// forward is the -R of an SSH server.
func (n *testNode) forward(conn *ssh.ServerConn, reqs <-chan *ssh.Request) {
	for r := range reqs {
		var m struct {
			Addr string
			Port uint32
		}
		if r.Type != "tcpip-forward" || ssh.Unmarshal(r.Payload, &m) != nil {
			r.Reply(strings.HasPrefix(r.Type, "keepalive"), nil)
			continue
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			r.Reply(false, nil)
			continue
		}
		port := uint32(ln.Addr().(*net.TCPAddr).Port)
		r.Reply(true, ssh.Marshal(struct{ Port uint32 }{port}))
		go func() { conn.Wait(); ln.Close() }()
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				ch, rs, err := conn.OpenChannel("forwarded-tcpip", ssh.Marshal(struct {
					Addr       string
					Port       uint32
					OriginAddr string
					OriginPort uint32
				}{m.Addr, port, "127.0.0.1", 1}))
				if err != nil {
					c.Close()
					continue
				}
				go ssh.DiscardRequests(rs)
				go func() { io.Copy(ch, c); ch.CloseWrite() }()
				go func() { io.Copy(c, ch); c.Close() }()
			}
		}()
	}
}

func (n *testNode) command(line string, ch ssh.Channel) int {
	f := strings.Fields(line)
	last := f[len(f)-1]
	n.mu.Lock()
	n.commands = append(n.commands, line)
	wrong, has := n.wrong, n.images[last]
	n.mu.Unlock()
	switch {
	case n.real:
		return n.run(exec.Command("sh", "-c", line), "", ch)
	case wrong != "":
		io.WriteString(ch.Stderr(), wrong+"\n")
		return 127
	case strings.HasPrefix(line, "docker version "):
		io.WriteString(ch, "29.0.0\n")
	case strings.HasPrefix(line, "docker image inspect "):
		if !has {
			io.WriteString(ch.Stderr(), "Error: No such image\n")
			return 1
		}
	case strings.HasPrefix(line, "docker pull "):
		n.mu.Lock()
		n.images[last] = true
		n.mu.Unlock()
	case strings.HasPrefix(line, "docker image rm "):
		n.mu.Lock()
		delete(n.images, last)
		n.mu.Unlock()
	case strings.HasPrefix(line, "docker kill "):
		n.mu.Lock()
		p := n.running[last]
		n.mu.Unlock()
		if p != nil {
			p.Kill()
		}
	case strings.HasPrefix(line, "exec docker run "):
		return n.worker(f[slices.Index(f, "--name")+1], ch)
	default:
		io.WriteString(ch.Stderr(), "unexpected: "+line+"\n")
		return 126
	}
	return 0
}

func (n *testNode) worker(name string, ch ssh.Channel) int {
	cmd := exec.Command(os.Args[0])
	cmd.Env = []string{testWorkerEnv + "=1", "PATH=" + os.Getenv("PATH"), "HOME=" + n.dir, "TMPDIR=" + n.dir}
	return n.run(cmd, name, ch)
}

func (n *testNode) run(cmd *exec.Cmd, name string, ch ssh.Channel) int {
	cmd.Dir, cmd.Stdout, cmd.Stderr = n.dir, ch, ch.Stderr()
	in, err := cmd.StdinPipe()
	if err != nil || cmd.Start() != nil {
		return 125
	}
	if name != "" {
		n.mu.Lock()
		n.running[name] = cmd.Process
		n.mu.Unlock()
	}
	go func() { io.Copy(in, ch); in.Close() }()
	cmd.Wait()
	n.mu.Lock()
	delete(n.running, name)
	n.mu.Unlock()
	return cmd.ProcessState.ExitCode()
}

func (n *testNode) workers() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.running)
}

func (n *testNode) ran(prefix string) (count int) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, c := range n.commands {
		if strings.HasPrefix(c, prefix) {
			count++
		}
	}
	return count
}

// add stores the node as the settings page does, already checked.
func (n *testNode) add(t *testing.T, label string) int64 {
	t.Helper()
	keys, err := huntengine.Keys()
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := keys.Seal(scannode.SealLabel(label), n.key)
	if err != nil {
		t.Fatal(err)
	}
	id, err := db.InsertScanNode(db.ScanNode{Label: label, Host: "127.0.0.1", Port: n.addr.Port, User: "root", SSHKey: sealed, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

const testNodeImage = "registry.example.com/autoar:test"

func withTestNodes(t *testing.T) {
	t.Helper()
	withTestDB(t)
	t.Setenv(huntengine.SecretEnv, strings.Repeat("s", 40))
	t.Setenv(nodeImageEnv, testNodeImage)
	t.Setenv("H1_TOKEN", "not for nodes")
	scanRouteHandlers["node-test"] = nodeTestHandler
	saved := nodePoll
	nodePoll = 20 * time.Millisecond
	t.Cleanup(func() { delete(scanRouteHandlers, "node-test"); nodePoll = saved })
}

func launchNodeTest(t *testing.T, domain string) string {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"domain": domain})
	id, _, err := invokeScanHandler(nodeTestHandler, body, "admin", &pendingLaunch{kind: scanLaunchKindRoute, name: "node-test", body: string(body)}, "")
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func endOfScan(t *testing.T, id string) (status, logText string) {
	t.Helper()
	waitFor(t, "the end of "+id, func() bool { return !scanWasLive(&db.ScanRecord{Status: scanStatus(id)}) && scanRunIdle(id) })
	utils.FlushPhaseLogBuffer(id, utils.ScanLogKey)
	for _, f := range mustGlob(t, filepath.Join(utils.GetResultsDir(), id, "phase-logs", "*")) {
		raw, _ := os.ReadFile(f)
		logText += string(raw)
	}
	return scanStatus(id), logText
}

func mustGlob(t *testing.T, pattern string) []string {
	t.Helper()
	m, err := filepath.Glob(pattern)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func resultFile(id, name string) string {
	raw, err := os.ReadFile(filepath.Join(utils.GetResultsDir(), id, name))
	if err != nil {
		return "(" + err.Error() + ")"
	}
	return string(raw)
}

func TestAWholeScanOnANode(t *testing.T) {
	withTestNodes(t)
	n := startTestNode(t)
	node := n.add(t, "one")
	for k, v := range map[string]string{"threads_nuclei": "7", "H1_TOKEN": "not for nodes", "SHODAN_API_KEY": "for scans"} {
		if err := db.SetSetting(k, v); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("SHODAN_API_KEY", "for scans")
	if err := db.ReplaceProgramScopeFor("h1", "acme", []db.ProgramScopeAsset{{Asset: "*.acme.example", AssetType: "wildcard", InScope: true}}); err != nil {
		t.Fatal(err)
	}
	want := triageScopeFor("app.acme.example")
	if want.Status != "in" {
		t.Fatalf("the test's program is not in scope: %+v", want)
	}

	id := launchNodeTest(t, "ok.example.com")
	status, logText := endOfScan(t, id)
	if status != "completed" {
		t.Fatalf("%s\n%s", status, logText)
	}
	for _, s := range []string{"Running on scan node one", "hello from ok"} {
		if !strings.Contains(logText, s) {
			t.Errorf("the log misses %q:\n%s", s, logText)
		}
	}
	if got, want := resultFile(id, "said.txt"), fmt.Sprintf("threads=7 token=\"\" env=\"\" shodan=\"for scans\" scope=%v before=\"\"\n", want); got != want {
		t.Errorf("the scan saw %q, want %q", got, want)
	}
	if subs, err := db.ListSubdomains("example.com"); err != nil || !slices.Contains(subs, "from-the-node.example.com") {
		t.Errorf("subdomains %v, %v", subs, err)
	}
	if v, _ := db.GetSetting(subdomains.SourceStatsSettingKey); v != "from the node" {
		t.Errorf("the statistics of the sources: %q", v)
	}
	arts, err := db.ListScanArtifacts(id)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(arts, func(a *db.ScanArtifact) bool { return a.FileName == "said.txt" }) {
		t.Errorf("said.txt is not among the scan's %d files", len(arts))
	}
	if got := resultFile(id, "unlisted.txt"); got != "found at the end\n" {
		t.Errorf("a file that no list names: %s", got)
	}
	if _, err := os.Stat(filepath.Join(utils.GetResultsDir(), "ok.example.com", "tmp.txt")); err == nil {
		t.Error("a file the scan deleted is still here")
	}
	if _, err := os.Stat(filepath.Join(utils.GetResultsDir(), "not-mine.txt")); err == nil {
		t.Error("a file that is not the scan's came back")
	}

	// The finding belongs to this scan, whatever the node says.
	found, _, err := db.ListFindings(db.FindingFilter{Limit: 10})
	if err != nil || len(found) != 1 || found[0].ScanID != id || found[0].Status == "submitted" {
		t.Errorf("findings %+v, %v", found, err)
	}

	if n.ran("docker pull") != 1 || n.ran("exec docker run") != 1 {
		t.Errorf("commands: %q", n.commands)
	}
	got, err := db.GetScanNode(node)
	if err != nil || !got.Healthy || got.HostKey == "" || got.PulledImage != testNodeImage {
		t.Errorf("node %+v, %v", got, err)
	}
	roles := 0
	if err := dbtestRoles(t, &roles); err != nil || roles != 0 {
		t.Errorf("%d database logins are left, %v", roles, err)
	}
}

func dbtestRoles(t *testing.T, n *int) error {
	return dbtest.SQL(t).QueryRow(`SELECT COUNT(*) FROM pg_roles r WHERE rolname LIKE 'autoar\_node\_%' AND has_table_privilege(r.oid, 'scans', 'SELECT')`).Scan(n)
}

// However a scan ends on a node, it never looks like one that found nothing.
func TestAScanThatGoesWrongOnANode(t *testing.T) {
	withTestNodes(t)
	n := startTestNode(t)
	n.add(t, "one")
	for domain, why := range map[string]string{
		"fails.example.com":   "nothing answered",
		"panics.example.com":  "boom",
		"crashes.example.com": "deep inside",
		"killed.example.com":  "ran out of memory",
	} {
		status, logText := endOfScan(t, launchNodeTest(t, domain))
		if status != "failed" || !strings.Contains(logText, why) {
			t.Errorf("%s: %s\n%s", domain, status, logText)
		}
	}
	if got := n.ran("exec docker run"); got != 4 {
		t.Errorf("%d runs for 4 scans", got)
	}
}

func TestACancelStopsTheScanOnTheNode(t *testing.T) {
	withTestNodes(t)
	n := startTestNode(t)
	n.add(t, "one")
	id := launchNodeTest(t, "waits.example.com")
	waitFor(t, "the first file", func() bool { return resultFile(id, "early.txt") == "early\n" })
	if err := CancelScanByID(id); err != nil {
		t.Fatal(err)
	}
	if status, logText := endOfScan(t, id); status != "cancelled" {
		t.Errorf("%s\n%s", status, logText)
	}
	waitFor(t, "the scan on the node to end", func() bool { return n.workers() == 0 })
	if got := resultFile(id, "late.txt"); got != "late\n" {
		t.Errorf("what it had found: %s", got)
	}
}

// While a node is on nothing runs here, however broken the nodes are.
func TestNoScanFallsBackToThisServer(t *testing.T) {
	withTestNodes(t)
	n := startTestNode(t)
	n.wrong = "sh: docker: command not found"
	n.add(t, "no docker")
	dead := startTestNode(t)
	dead.addr = &net.TCPAddr{Port: 1}
	dead.add(t, "dead")

	status, logText := endOfScan(t, launchNodeTest(t, "ok.example.com"))
	if status != "failed" || !strings.Contains(logText, "Docker is not installed") || !strings.Contains(logText, "dead: ") || strings.Contains(logText, "ran on the main server") {
		t.Errorf("%s\n%s", status, logText)
	}
	err := nucleiTemplateRun(context.Background(), writeTemp(t, "a.example.com\n"), writeTemp(t, "id: x\n"), filepath.Join(utils.GetResultsDir(), "out"), 5, nil)
	if err == nil || !strings.Contains(err.Error(), "no scan node") {
		t.Errorf("a sweep: %v", err)
	}

	// One that works is enough.
	good := startTestNode(t)
	good.add(t, "good")
	if status, logText := endOfScan(t, launchNodeTest(t, "ok.example.com")); status != "completed" || good.ran("exec docker run") != 1 {
		t.Errorf("with a good node: %s\n%s", status, logText)
	}

	// With all of them off, scans run here as they always did.
	nodes, err := db.ListScanNodes()
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range nodes {
		if err := db.SetScanNodeEnabled(x.ID, false); err != nil {
			t.Fatal(err)
		}
	}
	if _, logText := endOfScan(t, launchNodeTest(t, "ok.example.com")); !strings.Contains(logText, "ran on the main server") {
		t.Errorf("without nodes:\n%s", logText)
	}
}

func writeTemp(t *testing.T, text string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "file.yaml")
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// A sweep stays here and sends its batches: its file grows batch by batch, and every hit is
// the same as if nuclei had run here.
func TestSweepBatchesOnANode(t *testing.T) {
	withTestNodes(t)
	startTestNode(t).add(t, "one")
	tpl, out := writeTemp(t, "id: x\n"), filepath.Join(utils.GetResultsDir(), "sweep", "out.json")
	var got []*output.ResultEvent
	for _, hosts := range []string{"a.example.com\nb.example.com\n", "c.example.com\n"} {
		if err := nucleiTemplateRun(context.Background(), writeTemp(t, hosts), tpl, out, 7, func(e *output.ResultEvent) { got = append(got, e) }); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(got) != 3 || len(lines) != 3 {
		t.Fatalf("%d hits, %d lines:\n%s", len(got), len(lines), raw)
	}
	for i, host := range []string{"a.example.com", "b.example.com", "c.example.com"} {
		e, err := nuclei.ReadEventLine([]byte(lines[i]))
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range []*output.ResultEvent{e, got[i]} {
			if e.Host != host || e.TemplateID != "t7" || e.TemplatePath != tpl || e.Template != tpl || e.Info.SeverityHolder.Severity != severity.Critical {
				t.Errorf("hit %d: %+v", i, e)
			}
		}
	}
	err = nucleiTemplateRun(context.Background(), writeTemp(t, "broken.example.com\n"), tpl, out, 7, nil)
	if err == nil || !strings.Contains(err.Error(), "the engine broke") {
		t.Errorf("a batch that broke: %v", err)
	}
	outside := filepath.Join(utils.GetResultsDir(), "..", "out.json")
	if err := nucleiTemplateRun(context.Background(), writeTemp(t, "a.example.com\n"), tpl, outside, 7, nil); err == nil {
		t.Error("hits were written outside the results folder")
	}
	if _, err := os.Stat(outside); err == nil {
		t.Error("a file outside the results folder")
	}
}

// A batch that the node kills for its memory runs again with fewer hosts at once, and its
// hits count once. One that is killed every time ends the scan and says why.
func TestABatchThatNeedsTooMuchMemory(t *testing.T) {
	withTestNodes(t)
	startTestNode(t).add(t, "one")
	tpl, out := writeTemp(t, "id: x\n"), filepath.Join(utils.GetResultsDir(), "sweep", "out.json")
	var got []string
	hit := func(e *output.ResultEvent) { got = append(got, e.TemplateID+" "+e.Host) }
	if err := nucleiTemplateRun(context.Background(), writeTemp(t, "same.example.com\nheavy.example.com\n"), tpl, out, 7, hit); err != nil {
		t.Fatal(err)
	}
	if want := []string{"t same.example.com", "t1 heavy.example.com"}; !slices.Equal(got, want) {
		t.Errorf("hits %q, want %q", got, want)
	}
	if raw, err := os.ReadFile(out); err != nil || strings.Count(string(raw), "\n") != 2 {
		t.Errorf("%v, written:\n%s", err, raw)
	}
	err := nucleiTemplateRun(context.Background(), writeTemp(t, "toobig.example.com\n"), tpl, out, 7, hit)
	if err == nil || !strings.Contains(err.Error(), "scan node one: ") || !strings.Contains(err.Error(), "ran out of memory") {
		t.Errorf("a batch that is always killed: %v", err)
	}
}

// The real image, started by a real docker. It needs both on this computer, so it runs only
// where AUTOAR_TEST_NODE_IMAGE names the image. AUTOAR_TEST_NODE_ADDRESS is a public address
// of this computer: nuclei sends nothing to private ones.
func TestNodeWithDocker(t *testing.T) {
	image := os.Getenv("AUTOAR_TEST_NODE_IMAGE")
	if image == "" {
		t.Skip("AUTOAR_TEST_NODE_IMAGE is not set")
	}
	withTestNodes(t)
	t.Setenv(nodeImageEnv, image)
	n := startTestNode(t)
	n.real = true
	n.add(t, "docker")

	ln, err := net.Listen("tcp", net.JoinHostPort(os.Getenv("AUTOAR_TEST_NODE_ADDRESS"), "0"))
	if err != nil {
		t.Fatal(err)
	}
	site := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "a page of the test") }))
	site.Listener.Close()
	site.Listener = ln
	site.Start()
	defer site.Close()
	tpl := writeTemp(t, "id: node-test\ninfo:\n  name: Test\n  author: test\n  severity: high\nhttp:\n  - method: GET\n    path: [\"{{BaseURL}}\"]\n    matchers:\n      - type: word\n        words: [a page of the test]\n")
	hits := 0
	if err := nucleiTemplateRun(context.Background(), writeTemp(t, site.URL+"\n"), tpl, filepath.Join(utils.GetResultsDir(), "out.json"), 5, func(*output.ResultEvent) { hits++ }); err != nil || hits != 1 {
		t.Errorf("nuclei: %d hits, %v", hits, err)
	}

	// One DNS question, and the answer goes through the tunnel into the database.
	if err := db.BatchInsertSubdomains("github.com", []string{"www.github.com"}, true); err != nil {
		t.Fatal(err)
	}
	body := `{"domain":"github.com"}`
	id, _, err := invokeScanHandler(scanRouteHandlers["cnames"], []byte(body), "admin", &pendingLaunch{kind: scanLaunchKindRoute, name: "cnames", body: body}, "")
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Minute)
	for scanWasLive(&db.ScanRecord{Status: scanStatus(id)}) && time.Now().Before(deadline) {
		time.Sleep(200 * time.Millisecond)
	}
	status, logText := endOfScan(t, id)
	if status != "completed" || !strings.Contains(logText, "Running on scan node docker") {
		t.Errorf("the scan did not run on the node: %s\n%s", status, logText)
	}
	if subs, err := db.ListSubdomainsWithStatus("github.com"); err != nil || len(subs) != 1 || !strings.Contains(subs[0].CNAMEs, "github.com") {
		t.Errorf("%+v, %v\n%s", subs, err, logText)
	}
}

func TestANodeTakesOnlyAFewScansAtOnce(t *testing.T) {
	withTestNodes(t)
	id := startTestNode(t).add(t, "one")
	for range 2 { // one full scan and one other
		if n, err := takeNode(context.Background(), "", false, nil); err != nil || n.ID != id {
			t.Fatal(n, err)
		}
	}
	short, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if n, err := takeNode(short, "", false, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("one more than allowed: %v, %v", n, err)
	}
	giveNodeBack(id, false)
	if _, err := takeNode(context.Background(), "", false, nil); err != nil {
		t.Error(err)
	}
	for range 2 { // one full scan and one other
		giveNodeBack(id, false)
	}
	if len(nodeLoad) != 0 {
		t.Errorf("left %v", nodeLoad)
	}
}

// Another server under the node's address gets neither a login nor a scan.
func TestAnotherServerUnderTheNodesAddress(t *testing.T) {
	withTestNodes(t)
	n := startTestNode(t)
	id := n.add(t, "one")
	node, err := db.GetScanNode(id)
	if err != nil {
		t.Fatal(err)
	}
	checkScanNode(node)
	other := startTestNode(t)
	node, err = db.GetScanNode(id)
	if err != nil || !node.Healthy {
		t.Fatal(node, err)
	}
	node.Port = other.addr.Port
	checkScanNode(node)
	if node, err = db.GetScanNode(id); err != nil || node.Healthy || !strings.Contains(node.LastCheckError, "host key") {
		t.Errorf("%+v, %v", node, err)
	}
}

// What a node sends can only become part of its own scan.
func TestWhatANodeMaySend(t *testing.T) {
	r := &nodeResults{scanID: "s1", folders: nodeFolders("s1", "urls", "example.com")}
	for name, want := range map[string]bool{
		"results/s1/a.txt": true, "results/example.com/urls/all.txt": true, "results/global/scan_s1.json": true,
		"results/s2/a.txt": false, "results/other.example/urls/all.txt": false, "results/s1/templates/x.yaml": false, "results/all.txt": false,
	} {
		if got := r.mine(name); got != want {
			t.Errorf("%s: %v", name, got)
		}
	}
	for _, fr := range []scannode.Frame{
		{T: scannode.FrameSetting, Name: "HUNT_MAIL_ALL", Text: "1"},
		{T: scannode.FrameSetting, Name: "threads_nuclei", Text: "250"},
		{T: scannode.FrameEvent, Data: []byte(`{}`)},
	} {
		if err := r.frame(fr); err == nil {
			t.Errorf("%s %s was accepted", fr.T, fr.Name)
		}
	}
	for _, k := range []string{"H1_TOKEN", "DISCORD_BOT_TOKEN", "ANTHROPIC_API_KEY", huntengine.SecretEnv, "DB_HOST", "DB_PASSWORD",
		"JWT_SECRET", "R2_SECRET_KEY", "CAPTCHA_SOLVER_API_KEY", "GMAIL_TOKEN", "YWH_PASSWORD", "INTIGRITI_TOKEN", "BUGCROWD_TOKEN", "AWS_SECRET_ACCESS_KEY"} {
		if nodeKey(k) {
			t.Errorf("%s goes to nodes", k)
		}
	}
}

// Every scan type of the Scans page can be built again on a node from what goes there.
func TestEveryScanTypeStartsOnANode(t *testing.T) {
	withTestDB(t)
	in, w := io.Pipe()
	go io.WriteString(w, `{"Kind":"scan","ScanID":"s1"}`+"\n")
	link, _, _, err := scannode.Accept(in, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { workingForNode.Store(nil) })
	start := func(rec *db.ScanRecord, spec *db.ScanLaunchSpec) error {
		rec.ScanID = "s1"
		nw := &nodeWorker{link: link, job: scannode.Job{Kind: scannode.KindScan, ScanID: "s1", Record: rec, Launch: spec, Roots: []string{"example.com"}},
			run: make(chan func() error, 1)}
		workingForNode.Store(nw)
		fn, err := nw.scan()
		if err == nil && fn == nil {
			err = errors.New("no work")
		}
		return err
	}
	body := map[string]any{"domain": "example.com", "subdomain": "www.example.com", "url": "https://example.com/", "target": "https://example.com/FUZZ",
		"bucket": "example-bucket", "repo": "example/repo", "org": "example", "urls": []string{"https://example.com/openapi.json"}, "dns_type": "takeover"}
	only := map[string][]string{"nuclei": {"domain"}, "ffuf": {"target"}}
	for _, name := range scanRouteNames() {
		b := body
		if keep := only[name]; keep != nil {
			b = map[string]any{}
			for _, k := range keep {
				b[k] = body[k]
			}
		}
		raw, _ := json.Marshal(b)
		if err := start(&db.ScanRecord{ScanType: name, Target: "example.com"}, &db.ScanLaunchSpec{ScanID: "s1", Kind: scanLaunchKindRoute, Name: name, Body: string(raw)}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, rec := range []db.ScanRecord{
		{ScanType: "subdomains", Target: "example.com", Command: "inprocess:discover root=example.com threads=30"},
		{ScanType: "ports", Target: "example.com", Command: "inprocess:ports target=example.com"},
		{ScanType: "mcp-discovery", Target: "https://example.com", Command: "inprocess:mcp-discovery target=https://example.com"},
	} {
		if err := start(&rec, nil); err != nil {
			t.Errorf("%s: %v", rec.Command, err)
		}
	}
	for _, name := range []string{"pipeline", "collect"} {
		raw, _ := json.Marshal(RootPipelineReq{CollectOnly: name == "collect"})
		if err := start(&db.ScanRecord{ScanType: name, Target: "root-" + name}, &db.ScanLaunchSpec{ScanID: "s1", Kind: scanLaunchKindPipeline, Name: name, Body: string(raw)}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestANewNodeUsesTheKeyOfTheLastOne(t *testing.T) {
	withTestNodes(t)
	if _, err := addScanNode("tester", "one", "127.0.0.1", 0, "", ""); err == nil || !strings.Contains(err.Error(), "first node") {
		t.Fatalf("a first node without a key: %v", err)
	}
	n := startTestNode(t)
	oneID := n.add(t, "one")
	id, err := addScanNode("tester", "two", "127.0.0.1", n.addr.Port, "", "")
	if err != nil {
		t.Fatal(err)
	}
	var node *db.ScanNode
	waitFor(t, "the check of the new node", func() bool {
		node, err = db.GetScanNode(id)
		return err == nil && node.LastCheckAt != nil
	})
	if !node.Healthy || node.User != "root" {
		t.Errorf("healthy %v, user %q, error %q", node.Healthy, node.User, node.LastCheckError)
	}
	one, err := db.GetScanNode(oneID)
	if err != nil {
		t.Fatal(err)
	}
	if one.SSHKey == node.SSHKey {
		t.Error("the key must be sealed for its own node")
	}
}

// Sweeps spread over nodes by the full scans each may run, whatever else runs there.
func TestABigNodeTakesMoreFullScans(t *testing.T) {
	withTestNodes(t)
	var ids []int64
	for _, label := range []string{"small", "big"} {
		id, err := db.InsertScanNode(db.ScanNode{Label: label, Host: "127.0.0.1", Port: 22, User: "root", SSHKey: "x", Enabled: true})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	big, err := db.GetScanNode(ids[1])
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{0, 5} {
		if err := setScanNodeFullScans("tester", big, n); err == nil {
			t.Errorf("%d full scans were taken", n)
		}
	}
	if err := setScanNodeFullScans("tester", big, 4); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sweepSlots.SetLimit(1) })
	if sizeSweepSlots(); sweepSlots.Limit() != 5 {
		t.Errorf("%d places for full scans, not 5", sweepSlots.Limit())
	}
	got := map[int64]int{}
	take := func(batch bool) {
		t.Helper()
		short, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		n, err := takeNode(short, "", batch, nil)
		if err != nil {
			t.Fatal(err)
		}
		got[n.ID]++
		t.Cleanup(func() { giveNodeBack(n.ID, batch) })
	}
	for range 5 {
		take(true)
	}
	if got[ids[0]] != 1 || got[ids[1]] != 4 {
		t.Errorf("small %d, big %d", got[ids[0]], got[ids[1]])
	}
	// Each keeps a place for another scan.
	take(false)
	take(false)
	if got[ids[0]] != 2 || got[ids[1]] != 5 {
		t.Errorf("with two more scans: small %d, big %d", got[ids[0]], got[ids[1]])
	}
}
