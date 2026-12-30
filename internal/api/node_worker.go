package api

// The far side of scan nodes: `autoar node-scan`, which AutoAR starts on a node in its own
// image. It gets one job on its standard input, runs it with the same code as here, and
// sends the results back as it goes (internal/scannode). It keeps nothing.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/scanner/apidocs"
	"github.com/h0tak88r/AutoAR/internal/scanner/nuclei"
	"github.com/h0tak88r/AutoAR/internal/scannode"
	"github.com/h0tak88r/AutoAR/internal/triage"
	"github.com/h0tak88r/AutoAR/internal/utils"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"golang.org/x/sys/unix"
)

const (
	nodeStopGrace   = 10 * time.Second // a stopped scan's time to return
	nodeLaunchGrace = 5 * time.Minute  // from the launch to the scan's own work
	nodeAuditGrace  = 30 * time.Minute // for the API documents a scan found
)

type nodeWorker struct {
	link  *scannode.Link
	job   scannode.Job
	temp  string
	since time.Time
	run   chan func() error

	mu   sync.Mutex
	sent map[string]string // result files sent so far: name → path
}

// workingForNode is set in a node's worker.
var workingForNode atomic.Pointer[nodeWorker]

// NodeWorkerMain is the whole process of `autoar node-scan`.
func NodeWorkerMain() error {
	// Standard output belongs to the results. Whatever else prints goes to standard error.
	fd, err := unix.FcntlInt(os.Stdout.Fd(), unix.F_DUPFD_CLOEXEC, 3)
	if err != nil {
		return err
	}
	out := os.NewFile(uintptr(fd), "results")
	defer out.Close()
	if err := unix.Dup2(int(os.Stderr.Fd()), int(os.Stdout.Fd())); err != nil {
		return err
	}
	return runNodeWorker(os.Stdin, out)
}

// runNodeWorker does the job on in and answers on out.
func runNodeWorker(in io.Reader, out io.Writer) error {
	link, job, files, err := scannode.Accept(in, out)
	if err != nil {
		return err
	}
	temp, err := os.MkdirTemp("", "autoar-node-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(temp)
	if limit := memoryLimit(job.Share); limit > 0 {
		debug.SetMemoryLimit(limit)
	}
	w := &nodeWorker{link: link, job: job, temp: temp, run: make(chan func() error, 1), sent: map[string]string{}}
	err = w.prepare(files)
	if err == nil {
		workingForNode.Store(w)
		defer workingForNode.Store(nil)
		err = w.work()
	}
	end := scannode.Frame{T: scannode.FrameEnd, Level: scannode.EndOK}
	if errors.Is(err, ErrScanPaused) {
		end.Level = scannode.EndPaused
	} else if err != nil {
		end.Level, end.Text = scannode.EndFailed, err.Error()
	}
	return link.Send(end)
}

func (w *nodeWorker) prepare(files io.Reader) error {
	for k, v := range w.job.Env {
		if err := os.Setenv(k, v); err != nil {
			return err
		}
	}
	db.WorkForNode(w.job.Settings, func(key, value string) {
		_ = w.link.Send(scannode.Frame{T: scannode.FrameSetting, Name: key, Text: value})
	})
	if l := w.job.DB; l != nil {
		dsn := url.URL{Scheme: "postgresql", User: url.UserPassword(l.User, l.Password), Path: "/" + l.Name,
			Host: net.JoinHostPort("127.0.0.1", strconv.Itoa(l.Port)), RawQuery: url.Values{"sslmode": {l.SSLMode}}.Encode()}
		if err := os.Setenv("DB_HOST", dsn.String()); err != nil {
			return err
		}
	}
	if w.job.FilesSize > 0 {
		dirs := map[string]string{scannode.InResults: utils.GetResultsDir(), scannode.InTemp: w.temp}
		if _, _, err := scannode.Unpack(files, dirs, nil); err != nil {
			return err
		}
		if _, err := io.Copy(io.Discard, files); err != nil {
			return err
		}
	}
	w.link.Listen()
	w.since = time.Now()
	return nil
}

// work runs the job as a scan of this process, so that its code finds its context, its log
// and a stop where it always does.
func (w *nodeWorker) work() error {
	id := w.job.ScanID
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	info := &ScanInfo{ScanID: id, Status: "running", StartedAt: time.Now(), Ctx: ctx, CancelFunc: cancel}
	if r := w.job.Record; r != nil {
		info.ScanType, info.Target, info.Command = r.ScanType, r.Target, r.Command
	}
	ScansMutex.Lock()
	ActiveScans[id] = info
	ScansMutex.Unlock()
	defer func() {
		ScansMutex.Lock()
		delete(ActiveScans, id)
		ScansMutex.Unlock()
	}()
	go func() {
		select {
		case <-w.link.Gone():
			ScansMutex.Lock()
			info.CancelRequested = true
			ScansMutex.Unlock()
			cancel()
		case <-ctx.Done():
		}
	}()

	utils.SetRelay(&utils.Relay{ScanID: id, Log: w.log, File: w.file, Discord: w.discord})
	defer utils.SetRelay(nil)
	utils.SetLiveResultSink(func(_, source string, line []byte) {
		_ = w.link.Send(scannode.Frame{T: scannode.FrameLive, Name: source, Data: line})
	})
	defer utils.SetLiveResultSink(nil)
	utils.InstallScanLogCapture()

	fn, err := w.task(ctx)
	if err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() {
		utils.SetGoroutineScanID(id)
		defer utils.ClearGoroutineScanID()
		done <- utils.SafeCall(fn)
	}()
	select {
	case err = <-done:
		if err == nil {
			wait, stop := context.WithTimeout(ctx, nodeAuditGrace)
			apidocs.Drain(wait)
			stop()
		}
	case <-ctx.Done():
		select {
		case <-done:
		case <-time.After(nodeStopGrace):
		}
		err = ErrScanCancelled
	}
	if sendErr := w.sendRest(); err == nil && sendErr != nil {
		err = fmt.Errorf("the result files could not be sent back: %w", sendErr)
	}
	return err
}

// task is the work of the job.
func (w *nodeWorker) task(ctx context.Context) (func() error, error) {
	switch w.job.Kind {
	case scannode.KindNuclei:
		return func() error { return w.nuclei(ctx) }, nil
	case scannode.KindAPIDoc:
		return func() error { return apidocs.Test(w.job.Template, w.job.URL) }, nil
	case scannode.KindScan:
		return w.scan()
	}
	return nil, fmt.Errorf("this AutoAR does not know the job %q", w.job.Kind)
}

// scan builds a scan's work again from how it was launched, as after a restart.
func (w *nodeWorker) scan() (func() error, error) {
	rec := w.job.Record
	if rec == nil || rec.ScanID != w.job.ScanID {
		return nil, errors.New("the job has no scan")
	}
	if w.job.Resume {
		fn, why := checkpointedScanResume(rec)
		if fn == nil {
			return nil, errors.New(why)
		}
		return fn, nil
	}
	err := relaunchScan(rec, w.job.Launch)
	if errors.Is(err, errNoLaunch) && runInProcessRescan(rec.ScanID, rec.ScanType, rec.Target, rec.Command) {
		err = nil
	}
	if err != nil {
		return nil, fmt.Errorf("the scan could not be started on the node: %w", err)
	}
	select {
	case fn := <-w.run:
		return fn, nil
	case <-w.link.Gone():
		return nil, ErrScanCancelled
	case <-time.After(nodeLaunchGrace):
		return nil, errors.New("the scan did not start on the node")
	}
}

// take gets the work of the scan that relaunchScan started.
func (w *nodeWorker) take(scanID string, fn func() error) {
	if scanID != w.job.ScanID {
		return
	}
	select {
	case w.run <- fn:
	default:
	}
}

// template is where the job's template is here.
func (w *nodeWorker) template() string {
	if w.job.Template == scannode.TemplateName {
		return filepath.Join(w.temp, path.Base(scannode.TemplateName), filepath.Base(w.job.TemplateAs))
	}
	return w.job.Template
}

func (w *nodeWorker) nuclei(ctx context.Context) error {
	from := w.template()
	var sendErr atomic.Pointer[error]
	err := runNucleiHere(ctx, filepath.Join(w.temp, path.Base(scannode.TargetsName)), from,
		filepath.Join(w.temp, "hits.json"), w.job.Threads, func(event *output.ResultEvent) {
			if from != w.job.Template { // results name the template as the sender knows it
				event.Template = strings.Replace(event.Template, from, w.job.TemplateAs, 1)
				event.TemplatePath = strings.Replace(event.TemplatePath, from, w.job.TemplateAs, 1)
			}
			line, err := nuclei.EventLine(event)
			if err == nil {
				err = w.link.Send(scannode.Frame{T: scannode.FrameEvent, Data: line})
			}
			if err != nil {
				sendErr.Store(&err)
			}
		})
	if p := sendErr.Load(); err == nil && p != nil {
		err = fmt.Errorf("a hit could not be sent back: %w", *p)
	}
	return err
}

func (w *nodeWorker) log(phase, level, msg string, fields map[string]any) {
	fr := scannode.Frame{T: scannode.FrameLog, Phase: phase, Level: level, Text: msg}
	if len(fields) > 0 {
		plain := make(map[string]any, len(fields))
		for k, v := range fields {
			if err, ok := v.(error); ok {
				v = err.Error()
			}
			plain[k] = v
		}
		fr.Data, _ = json.Marshal(plain)
	}
	_ = w.link.Send(fr)
}

func (w *nodeWorker) discord(ofScan bool, category string, card utils.DiscordCard) error {
	raw, err := json.Marshal(card)
	if err != nil {
		return err
	}
	fr := scannode.Frame{T: scannode.FrameDiscord, Name: category, Data: raw}
	if ofScan {
		fr.Level = "scan"
	}
	return w.link.Send(fr)
}

// file sends a result file that belongs in the scan's list now.
func (w *nodeWorker) file(p string) {
	name, abs, ok := resultName(p)
	if !ok {
		return
	}
	err := w.link.SendFiles(scannode.FilesList, func(to io.Writer) error {
		return scannode.Pack(to, map[string]string{name: abs}, nil)
	})
	if err != nil {
		w.log("", "warning", fmt.Sprintf("[WARN] result file %s could not be sent back: %v", filepath.Base(p), err), nil)
		return
	}
	w.mu.Lock()
	w.sent[name] = abs
	w.mu.Unlock()
}

// resultName is the name in an archive of a file in the results folder.
func resultName(p string) (name, abs string, ok bool) {
	root, err := filepath.Abs(utils.GetResultsDir())
	if err != nil {
		return "", "", false
	}
	if abs, err = filepath.Abs(p); err != nil {
		return "", "", false
	}
	rel, err := filepath.Rel(root, abs)
	if err != nil || !filepath.IsLocal(rel) || rel == "." {
		return "", "", false
	}
	return path.Join(scannode.InResults, filepath.ToSlash(rel)), abs, true
}

// sendRest sends every result file the scan wrote and still has, and tells which of those
// sent before are gone: a workflow cleans up behind itself.
func (w *nodeWorker) sendRest() error {
	folders := map[string]string{}
	for _, dir := range w.folders() {
		if name, abs, ok := resultName(filepath.Join(utils.GetResultsDir(), dir)); ok {
			folders[name] = abs
		}
	}
	err := w.link.SendFiles("", func(to io.Writer) error {
		return scannode.Pack(to, folders, func(_ string, info fs.FileInfo) bool { return info.ModTime().After(w.since) })
	})
	w.mu.Lock()
	defer w.mu.Unlock()
	for name, p := range w.sent {
		if _, statErr := os.Stat(p); errors.Is(statErr, fs.ErrNotExist) {
			_ = w.link.Send(scannode.Frame{T: scannode.FrameGone, Name: name})
		}
	}
	return err
}

func (w *nodeWorker) folders() []string {
	switch w.job.Kind {
	case scannode.KindScan:
		return nodeFolders(w.job.ScanID, w.job.Record.ScanType, w.job.Record.Target)
	case scannode.KindAPIDoc:
		return []string{apiTestsFolder}
	}
	return nil
}

// ── What a scan must ask the AutoAR that sent it ─────────────────────────────

const (
	askScope    = "scope"
	askPrograms = "programs"
	askFinding  = "finding"
)

func (w *nodeWorker) scopeFor(host string) triage.Scope {
	var sc triage.Scope
	if err := w.link.Ask(askScope, host, &sc); err != nil {
		return triage.Scope{Status: "unknown"}
	}
	return sc
}

func (w *nodeWorker) programsFor(host string) []db.CatalogDomainMatch {
	var out []db.CatalogDomainMatch
	_ = w.link.Ask(askPrograms, host, &out)
	return out
}

// addFinding stores a finding of a scan, here or through the AutoAR that sent the scan.
func addFinding(f *db.Finding) error {
	if w := workingForNode.Load(); w != nil {
		return w.link.Ask(askFinding, f, nil)
	}
	return db.CreateFinding(f)
}
