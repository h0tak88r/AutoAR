package api

// Scans on scan nodes (Settings ▸ Scan Nodes). With at least one node switched on, no scan
// of the Scans page sends traffic from this server: a scan runs as a whole on a node, and a
// nuclei sweep, which keeps its place, alerts and checkpoints here, sends every batch there.
// If no node can take it the scan fails and says why; it never falls back to this server.
// The hunts' own passive look-ups stay here.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"maps"
	"net"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/scanner/apidocs"
	"github.com/h0tak88r/AutoAR/internal/scanner/nuclei"
	"github.com/h0tak88r/AutoAR/internal/scanner/subdomains"
	"github.com/h0tak88r/AutoAR/internal/scannode"
	"github.com/h0tak88r/AutoAR/internal/utils"
	"github.com/h0tak88r/AutoAR/internal/version"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
)

const (
	maxFullScans   = 4 // full scans one node may be set to run at once
	nodeImageEnv   = "AUTOAR_NODE_IMAGE"
	apiTestsFolder = "global-subdomains/api-tests"

	// What goes to a node with a scan from the results folder.
	nodeFileLimit  = 64 << 20
	nodeFilesLimit = 1 << 30

	nodeCardLimit    = 300 // Discord messages of one scan
	nodeFindingLimit = 500
	nodeLogLineLimit = 16 << 10
)

// nodePoll is how often a scan that waits for a free node looks again.
var nodePoll = 3 * time.Second

// nodeImage is the image nodes run: that of this very version.
func nodeImage() string {
	if v := strings.TrimSpace(os.Getenv(nodeImageEnv)); v != "" {
		return v
	}
	return "ghcr.io/h0tak88r/autoar:v" + strings.TrimPrefix(version.Version, "v")
}

func enabledScanNodes() ([]db.ScanNode, error) {
	if workingForNode.Load() != nil {
		return nil, nil
	}
	nodes, err := db.ListScanNodes()
	if err != nil {
		return nil, fmt.Errorf("the scan nodes could not be read: %w", err)
	}
	return slices.DeleteFunc(nodes, func(n db.ScanNode) bool { return !n.Enabled }), nil
}

// onScanNode is the work of a scan: on a node when there are any, else fn.
func onScanNode(info *ScanInfo, resume bool, fn func() error) func() error {
	return func() error {
		if strings.EqualFold(info.ScanType, "nuclei") || commandFlag(info.Command, "passive") || strings.EqualFold(info.ScanType, dockerScanType) {
			return fn() // they send what goes to targets to a node by themselves
		}
		nodes, err := enabledScanNodes()
		if err != nil {
			return err
		}
		if len(nodes) == 0 {
			return fn()
		}
		return scanOnNode(info, resume)
	}
}

func scanOnNode(info *ScanInfo, resume bool) error {
	id := info.ScanID
	rec, err := db.GetScan(id)
	if err != nil {
		return err
	}
	if rec == nil {
		return errors.New("the scan is gone")
	}
	spec, err := db.GetScanLaunchSpec(id)
	if err != nil {
		return err
	}
	job := scannode.Job{Kind: scannode.KindScan, ScanID: id, Record: rec, Launch: spec, Resume: resume}
	folders := nodeFolders(id, info.ScanType, info.Target)
	files := map[string]string{}
	for _, f := range folders {
		files[path.Join(scannode.InResults, f)] = filepath.Join(utils.GetResultsDir(), filepath.FromSlash(f))
	}
	if spec != nil && spec.Kind == scanLaunchKindPipeline {
		if job.Roots = gatherAllPlatformRoots(); len(job.Roots) == 0 {
			return errNoPipelineRoots
		}
		var req RootPipelineReq
		if err := json.Unmarshal([]byte(spec.Body), &req); err != nil {
			return err
		}
		if !req.CollectOnly {
			tpl, cleanup, _, err := resolvePipelineTemplate(req.Template)
			if err != nil {
				return err
			}
			defer cleanup()
			if err := addNodeTemplate(&job, files, tpl); err != nil {
				return err
			}
		}
	}
	noteScanWebhook(id)
	take := &nodeResults{scanID: id, scanType: info.ScanType, folders: folders}
	err = runNodeJob(info.Ctx, &job, files, take)
	if info.Ctx.Err() != nil {
		// Stopped: the runner has listed the files already, and these came after that.
		if rec, _ := db.GetScan(id); rec != nil {
			indexScanArtifacts(id, info.ScanType, info.Target, info.StartedAt)
		}
		return info.Ctx.Err()
	}
	return err
}

// runNucleiHere is a seam for tests.
var runNucleiHere = nuclei.RunGlobalTemplate

// nucleiTemplateRun is nuclei.RunGlobalTemplate, on a node when there are any.
func nucleiTemplateRun(ctx context.Context, targetFile, templatePath, outPath string, threads int, onResult func(*output.ResultEvent)) error {
	nodes, err := enabledScanNodes()
	if err != nil {
		return err
	}
	if len(nodes) == 0 {
		return runNucleiHere(ctx, targetFile, templatePath, outPath, threads, onResult)
	}
	id := utils.GetCurrentScanID()
	job := scannode.Job{Kind: scannode.KindNuclei, ScanID: id, Threads: threads}
	files := map[string]string{scannode.TargetsName: targetFile}
	if err := addNodeTemplate(&job, files, templatePath); err != nil {
		return err
	}
	out, err := appendToResult(outPath)
	if err != nil {
		return err
	}
	defer out.Close()
	var before, now map[string]bool // the hits of the tries before, and of this one
	take := &nodeResults{scanID: id, onEvent: func(line []byte) error {
		event, err := nuclei.ReadEventLine(line)
		if err != nil {
			return fmt.Errorf("unreadable hit from the node: %w", err)
		}
		hit := strings.Join([]string{event.TemplateID, event.MatcherName, event.ExtractorName, event.Matched}, "\n")
		if before[hit] {
			return nil
		}
		now[hit] = true
		if _, err := out.Write(append(line, '\n')); err != nil {
			return err
		}
		if onResult != nil {
			onResult(event)
		}
		return nil
	}}
	for try := 1; ; try++ {
		before, now = now, maps.Clone(now)
		if now == nil {
			now = map[string]bool{}
		}
		err := runNodeJob(ctx, &job, files, take)
		if !errors.Is(err, scannode.ErrKilled) || try == batchTries || ctx.Err() != nil {
			return err
		}
		job.Threads = max(1, job.Threads/2) // so fewer answers are in memory at once
		nodeSay(id, "[WARN] %v. This batch runs again with %d hosts at once", err, job.Threads)
	}
}

// batchTries is how often a batch runs that the node kills for its memory.
const batchTries = 4

// appendToResult opens a file of the results folder to add to it. The path cannot lead out of
// that folder, whatever is in it.
func appendToResult(file string) (*os.File, error) {
	dir := utils.GetResultsDir()
	name, err := filepath.Rel(dir, file)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	if err := root.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		return nil, err
	}
	return root.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
}

// addNodeTemplate sends a template, or a folder of them, with a job. One that is not on the
// disk is an id or a path of the library, which the node has too.
func addNodeTemplate(job *scannode.Job, files map[string]string, tpl string) error {
	at, err := filepath.EvalSymlinks(tpl)
	if errors.Is(err, fs.ErrNotExist) {
		job.Template = tpl
		return nil
	}
	if err != nil {
		return err
	}
	job.Template, job.TemplateAs = scannode.TemplateName, tpl
	files[path.Join(scannode.TemplateName, filepath.Base(tpl))] = at
	return nil
}

func init() {
	apidocs.Elsewhere = func(templateID, docURL string) (bool, error) {
		nodes, err := enabledScanNodes()
		if err != nil || len(nodes) == 0 {
			return false, err
		}
		job := scannode.Job{Kind: scannode.KindAPIDoc, Template: templateID, URL: docURL}
		return true, runNodeJob(context.Background(), &job, nil, &nodeResults{folders: []string{apiTestsFolder}})
	}
}

// nodeFolders are the folders below the results folder a scan reads and writes.
func nodeFolders(scanID, scanType, target string) []string {
	root := utils.GetResultsDir()
	dirs := append(artifactIndexRoots(root, scanType, target), artifactIndexRoots(root, "domain_run", target)...)
	out := []string{scanID}
	for _, d := range dirs {
		rel, err := filepath.Rel(root, d)
		if err != nil || rel == "." || !filepath.IsLocal(rel) {
			continue
		}
		if rel = filepath.ToSlash(rel); !slices.Contains(out, rel) {
			out = append(out, rel)
		}
	}
	return out
}

// ── The keys and settings a node gets ────────────────────────────────────────

// nodeKeys are the settings and environment a scan reads. Everything else, such as platform
// tokens, webhooks and AI keys, stays here.
var nodeKeys = func() map[string]bool {
	keys := map[string]bool{
		"SHODAN_API_KEY": true, "SHODAN_API_KEYS": true, "INTELX_HOST": true, "PDCP_API_KEY": true, "CHAOS_API_KEY": true,
		"SECURITYTRAILS_API_KEY": true, "VIRUSTOTAL_API_KEY": true, "URLSCAN_API_KEY": true, "CERTSPOTTER_API_KEY": true,
		"OTX_API_KEY": true, "GITHUB_TOKEN": true, "DOCKERHUB_USERNAME": true, "DOCKERHUB_TOKEN": true,
		"AUTOAR_SCAN_USER_AGENT": true, "BB_HUNTER_ID": true, "JS_SCAN_MAX_FILES": true, "SAVE_TO_DB": true,
		"AUTOAR_ROOT_CONCURRENCY": true, "AUTOAR_APIDOCS_UNSAFE_METHODS": true, "ASSET_ADDRESSES": true,
	}
	for k := range subdomains.ProviderMap() {
		keys[k] = true
	}
	for k := range nodeWritableKeys {
		keys[k] = true
	}
	return keys
}()

// nodeWritableKeys are the settings a scan writes itself.
// ponytail: the last scan to finish wins over one that ran beside it; these are statistics.
var nodeWritableKeys = map[string]bool{
	subdomains.SourceStatsSettingKey: true, subdomains.SourceChecksSettingKey: true, apidocs.SeenSettingKey: true,
}

func nodeKey(name string) bool {
	if nodeKeys[name] {
		return true
	}
	for _, p := range []string{"threads_", "timeout_", "AUTOAR_THREADS_", "AUTOAR_TIMEOUT_", "API_DOCS_"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// nodeConfig picks the settings and environment for a job.
func nodeConfig(job *scannode.Job) error {
	all, err := db.GetAllSettings()
	if err != nil {
		return err
	}
	// Only the bucket checks sign with the AWS keys.
	aws := job.Record != nil && slices.Contains([]string{"s3", "domain_run", "subdomain_run"}, strings.ToLower(job.Record.ScanType))
	job.Settings, job.Env = map[string]string{}, map[string]string{}
	for k, v := range all {
		if nodeKey(k) && v != "" {
			job.Settings[k] = v
		}
	}
	for _, kv := range os.Environ() {
		k, v, _ := strings.Cut(kv, "=")
		if v != "" && (nodeKey(k) || aws && strings.HasPrefix(k, "AWS_")) {
			job.Env[k] = v
		}
	}
	return nil
}

// ── Finding a node and running the job there ─────────────────────────────────

var (
	nodeLoadMu  sync.Mutex
	nodeLoad    = map[int64]int{} // jobs per node
	nodeBatches = map[int64]int{} // of these, batches of nuclei sweeps
)

// nodePlaces is how many jobs a node takes: its full scans and one other scan.
func nodePlaces(n *db.ScanNode) int { return n.FullScans + 1 }

// betterNode says whether a job goes to a rather than to b: to one that works, for a batch
// of a sweep to one with room for another full scan, then to the one with more free room.
func betterNode(a, b *db.ScanNode, batch bool) bool {
	if a.Healthy != b.Healthy {
		return a.Healthy
	}
	if batch {
		roomA, roomB := nodeBatches[a.ID] < a.FullScans, nodeBatches[b.ID] < b.FullScans
		if roomA != roomB {
			return roomA
		}
	}
	return nodeLoad[a.ID]*nodePlaces(b) < nodeLoad[b.ID]*nodePlaces(a)
}

// takeNode waits for a free place on a node that was not tried yet. batch: the job is a
// batch of a nuclei sweep.
func takeNode(ctx context.Context, scanID string, batch bool, tried map[int64]error) (*db.ScanNode, error) {
	over := 0 // a scan that goes first does not wait for a place
	if scanRunsFirst(scanID) {
		over = runFirstExtra
	}
	for told := false; ; {
		nodes, err := enabledScanNodes()
		if err != nil {
			return nil, err
		}
		var best *db.ScanNode
		left := 0
		nodeLoadMu.Lock()
		for i := range nodes {
			n := &nodes[i]
			if tried[n.ID] != nil {
				continue
			}
			left++
			if nodeLoad[n.ID] >= nodePlaces(n)+over {
				continue
			}
			if best == nil || betterNode(n, best, batch) {
				best = n
			}
		}
		if best != nil {
			nodeLoad[best.ID]++
			if batch {
				nodeBatches[best.ID]++
			}
		}
		nodeLoadMu.Unlock()
		if best != nil {
			return best, nil
		}
		if left == 0 {
			return nil, noNode(nodes, tried)
		}
		if !told {
			told = true
			nodeSay(scanID, "[INFO] Every scan node is busy: waiting for a free place")
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(nodePoll):
		}
	}
}

func noNode(nodes []db.ScanNode, tried map[int64]error) error {
	if len(nodes) == 0 {
		return errors.New("the scan nodes were switched off meanwhile: start the scan again")
	}
	var why []string
	for _, n := range nodes {
		why = append(why, fmt.Sprintf("%s: %v", n.Label, tried[n.ID]))
	}
	return fmt.Errorf("no scan node can take this scan (%s). It did not run on this server either", strings.Join(why, "; "))
}

func giveNodeBack(id int64, batch bool) {
	nodeLoadMu.Lock()
	defer nodeLoadMu.Unlock()
	if batch {
		if nodeBatches[id]--; nodeBatches[id] <= 0 {
			delete(nodeBatches, id)
		}
	}
	if nodeLoad[id]--; nodeLoad[id] <= 0 {
		delete(nodeLoad, id)
	}
}

func nodeSay(scanID, format string, args ...any) {
	if scanID == "" {
		log.Printf(format, args...)
		return
	}
	stdLog(scanID, format, args...)
}

// runNodeJob runs a job on the first node that takes it. A job that began and broke off is
// not started again elsewhere: it has sent traffic and results.
func runNodeJob(ctx context.Context, job *scannode.Job, files map[string]string, take *nodeResults) error {
	if err := nodeConfig(job); err != nil {
		return err
	}
	packed, err := packForNode(job.ScanID, files)
	if err != nil {
		return err
	}
	defer func() { packed.Close(); os.Remove(packed.Name()) }()
	if job.FilesSize, err = packed.Seek(0, io.SeekEnd); err != nil {
		return err
	}
	tried := map[int64]error{}
	batch := job.Kind == scannode.KindNuclei
	for {
		node, err := takeNode(ctx, job.ScanID, batch, tried)
		if err != nil {
			return err
		}
		if _, err := packed.Seek(0, io.SeekStart); err != nil {
			giveNodeBack(node.ID, batch)
			return err
		}
		began, err := runOnNode(ctx, node, *job, packed, take)
		giveNodeBack(node.ID, batch)
		if err == nil || began || ctx.Err() != nil {
			return err
		}
		if batch && errors.Is(err, scannode.ErrKilled) {
			return fmt.Errorf("scan node %s: %w", node.Label, err)
		}
		tried[node.ID] = err
		nodeSay(job.ScanID, "[WARN] Scan node %s cannot take it: %v", node.Label, err)
	}
}

func runOnNode(ctx context.Context, node *db.ScanNode, job scannode.Job, files io.Reader, take *nodeResults) (began bool, err error) {
	client, err := readyNode(ctx, node, func(what string) { nodeSay(job.ScanID, "[INFO] Scan node %s: %s", node.Label, what) })
	if err != nil {
		return false, err
	}
	defer client.Close()
	job.Share = node.FullScans
	run := scannode.Run{Image: nodeImage(), Job: job, Files: files, Ask: take.answer,
		On: func(fr scannode.Frame) error { began = true; return take.frame(fr) }}
	if job.Kind == scannode.KindScan {
		var drop func()
		if run.Job.DB, run.DB, drop, err = nodeDBLogin(ctx); err != nil {
			return false, err
		}
		defer drop()
	}
	defer take.close()
	nodeSay(job.ScanID, "[INFO] Running on scan node %s", node.Label)
	end, err := run.Do(ctx, client)
	if err != nil {
		if began {
			err = fmt.Errorf("scan node %s: %w", node.Label, err)
		}
		return began, err
	}
	if n := len(take.refused); n > 0 {
		nodeSay(job.ScanID, "[WARN] %d file(s) of the node do not belong to this scan and were left out", n)
	}
	switch end.Level {
	case scannode.EndOK:
		return true, nil
	case scannode.EndPaused:
		return true, ErrScanPaused
	}
	return true, errors.New(firstNonEmptyStr(end.Text, "the scan failed on the node"))
}

// nodeDBLogin makes the login of one scan.
func nodeDBLogin(ctx context.Context) (login *scannode.DBLogin, addr string, drop func(), err error) {
	info, err := db.PostgresConnInfo()
	if err != nil {
		return nil, "", nil, err
	}
	if strings.HasPrefix(info.Host, "/") {
		return nil, "", nil, errors.New("scans on nodes need a database with a network address, not a local socket")
	}
	until, ok := ctx.Deadline()
	if !ok {
		until = time.Now().Add(24 * time.Hour)
	}
	l, err := db.NewNodeLogin(until.Add(time.Hour))
	if err != nil {
		return nil, "", nil, err
	}
	mode := info.SSLMode
	if strings.HasPrefix(mode, "verify-") { // the name on the certificate is not the tunnel's
		mode = "require"
	}
	drop = func() {
		if err := db.DropNodeLogin(l.User); err != nil {
			log.Printf("[scan-nodes] database login %s was not dropped, the next start does it: %v", l.User, err)
		}
	}
	return &scannode.DBLogin{User: l.User, Password: l.Password, Name: l.Database, SSLMode: mode}, net.JoinHostPort(info.Host, info.Port), drop, nil
}

// packForNode writes the files of a job into a temporary archive.
func packForNode(scanID string, files map[string]string) (*os.File, error) {
	f, err := os.CreateTemp("", "autoar-node-*.tar.gz")
	if err != nil {
		return nil, err
	}
	var total int64
	left := 0
	err = scannode.Pack(f, files, func(name string, info fs.FileInfo) bool {
		if !strings.HasPrefix(name, scannode.InResults+"/") {
			return true // the scan cannot do without
		}
		if info.Size() > nodeFileLimit || total+info.Size() > nodeFilesLimit {
			left++
			return false
		}
		total += info.Size()
		return true
	})
	if err != nil {
		f.Close()
		os.Remove(f.Name())
		return nil, err
	}
	if left > 0 {
		nodeSay(scanID, "[WARN] %d earlier result file(s) are too large to go to the scan node", left)
	}
	return f, nil
}

// ── What comes back ──────────────────────────────────────────────────────────

// nodeResults takes in what a job sends. All of it was written on another server, so it can
// only become lines, files, hits and findings of this one scan.
type nodeResults struct {
	scanID   string
	scanType string
	folders  []string // below the results folder
	onEvent  func(line []byte) error

	pipe     *io.PipeWriter
	unpacked chan unpackedFiles
	got      map[string]bool
	refused  []string
	cards    int

	mu       sync.Mutex
	findings int
}

type unpackedFiles struct {
	names, skipped []string
	err            error
}

func (t *nodeResults) frame(fr scannode.Frame) error {
	switch fr.T {
	case scannode.FrameLog:
		if t.scanID == "" {
			return nil
		}
		msg := fr.Text
		if len(msg) > nodeLogLineLimit {
			msg = strings.ToValidUTF8(msg[:nodeLogLineLimit], "") + "…"
		}
		var fields map[string]any
		if len(fr.Data) > 0 {
			_ = json.Unmarshal(fr.Data, &fields)
		}
		utils.RelayedScanLog(t.scanID, fr.Phase, fr.Level, msg, fields)
	case scannode.FrameLive:
		utils.EmitLiveResult(t.scanID, fr.Name, fr.Data)
	case scannode.FrameEvent:
		if t.onEvent == nil {
			return errors.New("the node sent hits nobody asked for")
		}
		return t.onEvent(fr.Data)
	case scannode.FrameFile:
		if t.pipe == nil {
			t.open()
		}
		_, err := t.pipe.Write(fr.Data)
		return err
	case scannode.FrameFileEnd:
		return t.filesDone(fr.Name == scannode.FilesList)
	case scannode.FrameGone:
		if !t.got[fr.Name] {
			return nil
		}
		root, err := os.OpenRoot(utils.GetResultsDir())
		if err != nil {
			return err
		}
		defer root.Close()
		_ = root.Remove(strings.TrimPrefix(fr.Name, scannode.InResults+"/"))
	case scannode.FrameSetting:
		if !nodeWritableKeys[fr.Name] {
			return fmt.Errorf("the node wants to change the setting %q", fr.Name)
		}
		return db.SetSetting(fr.Name, fr.Text)
	case scannode.FrameDiscord:
		return t.card(fr)
	}
	return nil
}

func (t *nodeResults) open() {
	r, w := io.Pipe()
	t.pipe, t.unpacked = w, make(chan unpackedFiles, 1)
	go func() {
		var u unpackedFiles
		u.names, u.skipped, u.err = scannode.Unpack(r, map[string]string{scannode.InResults: utils.GetResultsDir()}, t.mine)
		if u.err == nil {
			_, u.err = io.Copy(io.Discard, r)
		}
		r.CloseWithError(u.err)
		t.unpacked <- u
	}()
}

func (t *nodeResults) filesDone(list bool) error {
	if t.pipe == nil {
		return nil
	}
	t.pipe.Close()
	u := <-t.unpacked
	t.pipe = nil
	if u.err != nil {
		return u.err
	}
	if t.got == nil {
		t.got = map[string]bool{}
	}
	t.refused = append(t.refused, u.skipped...)
	for _, name := range u.names {
		t.got[name] = true
		if !list || t.scanID == "" {
			continue
		}
		p := filepath.Join(utils.GetResultsDir(), filepath.FromSlash(strings.TrimPrefix(name, scannode.InResults+"/")))
		if _, err := utils.IndexExistingResultFile(t.scanID, p); err != nil {
			nodeSay(t.scanID, "[WARN] result file %s was not saved to the scan: %v", path.Base(name), err)
		}
	}
	return nil
}

// close ends an archive that broke off.
func (t *nodeResults) close() {
	if t.pipe != nil {
		t.pipe.CloseWithError(scannode.ErrNoEnd)
		<-t.unpacked
		t.pipe = nil
	}
}

// mine reports whether a file is one this scan may write: in its folders, or named after it.
func (t *nodeResults) mine(name string) bool {
	rel := strings.TrimPrefix(name, scannode.InResults+"/")
	if strings.Contains("/"+rel, "/templates/") {
		return false
	}
	if t.scanID != "" && strings.Contains(path.Base(rel), t.scanID) {
		return true
	}
	return slices.ContainsFunc(t.folders, func(dir string) bool { return strings.HasPrefix(rel, dir+"/") })
}

func (t *nodeResults) card(fr scannode.Frame) error {
	if _, ok := utils.DiscordCategoryByID(fr.Name); !ok {
		return nil
	}
	if t.cards++; t.cards > nodeCardLimit {
		if t.cards == nodeCardLimit+1 {
			nodeSay(t.scanID, "[WARN] More than %d Discord messages from one scan: the rest are not sent", nodeCardLimit)
		}
		return nil
	}
	var card utils.DiscordCard
	if err := json.Unmarshal(fr.Data, &card); err != nil {
		return fmt.Errorf("unreadable message from the node: %w", err)
	}
	send := func(c utils.DiscordCard) { utils.QueueDiscord(fr.Name, c) }
	if fr.Level == "scan" && t.scanID != "" {
		send = func(c utils.DiscordCard) { utils.QueueScanDiscord(t.scanID, fr.Name, c) }
	}
	if hit, ok := nodeHit(t.scanID, &card); ok && t.scanID != "" {
		go sendReviewed(t.scanID, hit, card, send)
		return nil
	}
	send(card)
	return nil
}

// answer answers what a scan asks from the node.
func (t *nodeResults) answer(name string, question []byte) (any, error) {
	switch name {
	case askScope, askPrograms:
		var host string
		if err := json.Unmarshal(question, &host); err != nil {
			return nil, err
		}
		if name == askScope {
			return triageScopeFor(host), nil
		}
		return raceProgramsForHost(host), nil
	case askFinding:
		var f db.Finding
		if err := json.Unmarshal(question, &f); err != nil {
			return nil, err
		}
		t.mu.Lock()
		t.findings++
		n := t.findings
		t.mu.Unlock()
		if t.scanID == "" || n > nodeFindingLimit {
			return nil, errors.New("no more findings from this scan")
		}
		return nil, db.CreateFinding(&db.Finding{
			Title: f.Title, CVE: f.CVE, Host: f.Host, Severity: f.Severity, CVSS: f.CVSS, Source: "scan:" + t.scanID,
			Status: "validated", Notes: f.Notes, FKey: f.FKey, ScanID: t.scanID, Module: f.Module, TemplateID: f.TemplateID,
			MatchedAt: f.MatchedAt, ReportMD: f.ReportMD,
		})
	}
	return nil, fmt.Errorf("unknown question %q", name)
}

// ── Checking nodes ───────────────────────────────────────────────────────────

// nodeNow is what is being done on a node at the moment, for the settings page.
var nodeNow sync.Map // id → text

func nodeActivity(id int64) string {
	v, _ := nodeNow.Load(id)
	s, _ := v.(string)
	return s
}

// readyNode connects to a node, makes sure it can run scans of this version and saves the
// outcome with the node.
func readyNode(ctx context.Context, node *db.ScanNode, say func(string)) (*ssh.Client, error) {
	client, err := scannode.Dial(ctx, node)
	pulled := false
	if err == nil {
		err = scannode.Ready(ctx, client, nodeImage(), func(what string) {
			pulled = true
			nodeNow.Store(node.ID, what)
			if say != nil {
				say(what)
			}
		})
		if pulled {
			nodeNow.Delete(node.ID)
		}
	}
	if err != nil {
		if client != nil {
			client.Close()
		}
		if ctx.Err() == nil {
			_ = db.SetScanNodeHealth(node.ID, false, "", err.Error())
		}
		return nil, err
	}
	_ = db.SetScanNodeHealth(node.ID, true, version.Version, "")
	if pulled {
		if old := node.PulledImage; old != "" && old != nodeImage() {
			if err := scannode.DropImage(ctx, client, old); err != nil {
				log.Printf("[scan-nodes] %s: the old image %s stays: %v", node.Label, old, err)
			}
		}
		_ = db.SetScanNodeImage(node.ID, nodeImage())
	}
	return client, nil
}

func checkScanNode(node *db.ScanNode) {
	nodeNow.Store(node.ID, "checking")
	defer nodeNow.Delete(node.ID)
	client, err := readyNode(context.Background(), node, nil)
	if err != nil {
		log.Printf("[scan-nodes] %s: %v", node.Label, err)
		return
	}
	client.Close()
}

// StartScanNodes clears what an AutoAR that was stopped left behind and gets the nodes
// ready for this version, so that the first scan does not wait for the download.
func StartScanNodes() {
	if err := db.DropNodeLogins(); err != nil {
		log.Printf("[scan-nodes] old database logins were not dropped: %v", err)
	}
	nodes, err := enabledScanNodes()
	if err != nil {
		log.Printf("[scan-nodes] %v", err)
		return
	}
	for i := range nodes {
		utils.SafeGo("scan-nodes:check", func() { checkScanNode(&nodes[i]) })
	}
}
