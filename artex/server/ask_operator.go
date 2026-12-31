package server

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	actool "github.com/Autumn-27/norma/tool"
)

const askOperatorMaxImage = 10 << 20

// askOperatorTurboReply is the whole answer of ask_operator on a task in Turbo
// mode. Turbo runs unattended, as for the loop guards of the engine: nobody is
// there to answer, and a paused intent would only come back at the planner's
// next heartbeat. The worker keeps running and records the block instead.
const askOperatorTurboReply = "No operator is attending this task (Turbo mode): the question was not delivered and this intent is not paused. Do not call ask_operator again in this run, and do not try to work around the block. Record it with record_fact: outcome blocked, the evidence of the block, and a revisit_condition that names exactly what an operator would have to provide. Then go on with the steps that do not depend on it, or finish with what you have."

var askOperatorImageExt = map[string]bool{".png": true, ".jpg": true, ".jpeg": true, ".webp": true, ".gif": true}

// toolAskOperator lets a worker formally request operator input (captcha, OTP,
// 2FA, a decision): the question and an optional screenshot land in the intent's
// transcript as a user-role turn with an attachment card, and the intent pauses.
// The operator replies through the existing message-to-worker flow; the reply
// resumes the run with the answer as the next input (#41).
func (s *Server) toolAskOperator() actool.CoreTool {
	return wrTool("ask_operator",
		"Ask the human operator for input you cannot obtain yourself (a captcha solution, an email/SMS OTP code, a 2FA answer, a decision, or an action only they can perform). The question appears in this intent's chat for the operator, optionally with a screenshot, and this intent then pauses; the operator's reply resumes this run with the answer as your next input. Ask precisely, and only when you are genuinely blocked. When the block is environmental (a sandboxed or filtered network path, a missing binary or key, a proxy or TLS failure this runtime cannot fix), do not retry or work around it: include in the question the exact single command the operator should run in their own terminal, as one copy-pastable line, plus what to paste back, then wait. On a task in Turbo mode nobody is attending: the tool says so, nothing pauses, and you record the block as a fact instead.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"question": map[string]any{
					"type":        "string",
					"description": "What you need from the operator, precisely (e.g. 'enter the 6-digit code sent to x@y', 'solve the captcha in the attached screenshot'). For environmental blocks: the exact single command they should run in their own terminal (one line, copy-pastable) and what to paste back.",
				},
				"image_path": map[string]any{
					"type":        "string",
					"description": "Optional path to a screenshot (png/jpg/jpeg/webp/gif, max 10MB) in your run directory, e.g. the browser_take_screenshot output. A relative path resolves from the run directory; an absolute path must be inside it. It is copied into the task uploads and shown to the operator.",
				},
			},
			"required": []any{"question"},
		},
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var req struct {
				Question  string `json:"question"`
				ImagePath string `json:"image_path"`
			}
			_ = json.Unmarshal(in, &req)
			q := strings.TrimSpace(req.Question)
			if q == "" {
				return actool.Errorf("Error: question is required"), nil
			}
			ri := agent.RunInfoFrom(ctx)
			if ri.TaskID == 0 || ri.IntentID == 0 {
				return actool.Errorf("Error: ask_operator can only be used inside a worker intent run"), nil
			}
			taskID := fmt.Sprintf("%d", ri.TaskID)
			t := s.m.ResolveTask(taskID)
			if t == nil {
				return actool.Errorf("Error: task not found"), nil
			}
			// AutoAR: a hunt whose program allows no accounts refuses a question for one.
			if s.noAccountsAsk(t, ri, q) {
				return actool.Text(noAccountsReply), nil
			}
			if t.turbo.Load() {
				// Before anything else: no image is staged, no question is shown,
				// and the CAPTCHA block of the run's browser tools stays in place.
				// AutoAR: what only a person can settle is delivered all the same.
				if reply := s.turboAsk(t, ri, q); reply != "" {
					return actool.Text(reply), nil
				}
			}
			att, err := stageAskOperatorImage(s.m.dir, ri.TaskID, ri.IntentID, req.ImagePath)
			if err != nil {
				return actool.Errorf("Error: " + err.Error()), nil
			}
			text := "OPERATOR INPUT REQUESTED: " + q + " (this intent is pausing; reply here to resume it with your answer)"
			if s.browser != nil {
				// The question releases the CAPTCHA block of this run's browser tools, and
				// a run that was driving the shared browser points the operator at it.
				holder, _ := browserRunHolder(ri, "worker")
				if s.browser.UsedRecentlyBy(holder) {
					text += " — the page is open in the shared browser: Function → Browser, Take over, then Hand back when done"
				}
				s.browser.NoteAsk(holder)
			}
			if holder, _ := browserRunHolder(ri, "worker"); runBrowserAsks(holder) {
				text += fmt.Sprintf(" — its browser stays open for %.0f minutes: on the page Browser, Take over, then Hand back when done", browserAskLimit.Minutes())
			}
			act := askOperatorActivity(text, att, targetDerivedHosts(q, goalTargets(t.Goal)))
			node := ri.IntentID
			act.NodeID = &node
			s.engine.emitActivity(t, act)
			// The control call runs on a detached context: pausing may cancel the
			// run's context, and the pause bookkeeping itself must complete.
			if _, err := s.applyIntentControl(context.Background(), t, ri.IntentID, "pause_handoff", firstLine(q, 120), ""); err != nil {
				return actool.Errorf("Error: question delivered but pausing the intent failed: " + err.Error()), nil
			}
			t.Notify() // AutoAR: a worker is free, and the rest of the hunt goes on
			return actool.Text("Question delivered to the operator. This intent is pausing now: finish your current step, record everything you already know as facts, and stop. The operator's reply will resume this run and arrive as your next input."), nil
		})
}

// commandTargets reads the network targets of a free text with the gate's
// command-string rules (intercept.ExtractTargets on a Bash command): URLs with a
// scheme, IP literals, IP:port, host:port and CIDR. A bare host name is not read.
func commandTargets(s string) []intercept.Target {
	in, _ := json.Marshal(map[string]string{"command": s})
	return intercept.ExtractTargets("Bash", in)
}

// goalTargets returns the goal targets a question is compared against: the
// commandTargets of the goal plus the bare host names the goal gate accepts
// (goalDomainRE), which commandTargets does not read. A goalDomainRE match
// covers two labels only (app.example.com matches as app.example), so each match
// is widened to its whole dotted name; port and path are left out and the name
// is lowercased.
func goalTargets(goal string) []intercept.Target {
	out := commandTargets(goal)
	end := 0
	for _, m := range goalDomainRE.FindAllStringIndex(goal, -1) {
		if m[0] < end {
			continue // inside a name already taken
		}
		start := m[0]
		for start > 0 && isHostByte(goal[start-1]) {
			start--
		}
		end = m[0]
		for end < len(goal) && isHostByte(goal[end]) {
			end++
		}
		if h := strings.ToLower(strings.Trim(goal[start:end], ".-")); h != "" {
			out = append(out, intercept.Target{Kind: intercept.TargetDomain, Host: h})
		}
	}
	return out
}

func isHostByte(c byte) bool {
	return c == '.' || c == '-' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// targetDerivedHosts returns the hosts an ask_operator question names that are
// not among the goal targets, without duplicates, in order of appearance (audit
// F12). Such a host came from somewhere other than the operator's goal, most
// likely from target content the worker read. Hosts are compared without the
// port. An empty goal list makes every named host count.
func targetDerivedHosts(question string, goal []intercept.Target) []string {
	inGoal := map[string]bool{}
	for _, g := range goal {
		inGoal[g.Host] = true
	}
	var out []string
	seen := map[string]bool{}
	for _, t := range commandTargets(question) {
		if !inGoal[t.Host] && !seen[t.Host] {
			seen[t.Host] = true
			out = append(out, t.Host)
		}
	}
	return out
}

// askOperatorActivity builds the transcript turn of a request. derived lists the
// hosts of targetDerivedHosts: when there are any, they are stored as a field of
// the Detail payload for the operator UI, which tags the request with them. The
// text is unchanged, and the request is delivered and paused the same way.
func askOperatorActivity(text string, att []chatAttachment, derived []string) db.Activity {
	a := userActivityWithAttachments("worker", text, att)
	if len(derived) > 0 {
		if att == nil {
			att = []chatAttachment{} // the UI reads the JSON form only with an attachments array
		}
		blob, _ := json.Marshal(map[string]any{"text": text, "attachments": att, "target_derived_hosts": derived})
		a.Detail = string(blob)
	}
	return a
}

// askOperatorImageRel maps image_path onto a path relative to the task root.
// Relative paths resolve from runName, the run directory of the agent that asks
// (i<intentID>, or main). An absolute path must be inside that run directory.
// ".." segments, paths outside the run directory and non-images are refused.
func askOperatorImageRel(taskDir, runName, src string) (string, error) {
	src = strings.TrimSpace(src)
	ext := strings.ToLower(filepath.Ext(src))
	if !askOperatorImageExt[ext] {
		return "", fmt.Errorf("image_path must be a png/jpg/jpeg/webp/gif file, got %q", filepath.Base(src))
	}
	if slices.Contains(strings.Split(filepath.ToSlash(src), "/"), "..") {
		return "", fmt.Errorf("image_path must stay inside the run directory")
	}
	var rel string
	if filepath.IsAbs(src) {
		r, err := filepath.Rel(taskDir, filepath.Clean(src))
		if err != nil {
			return "", fmt.Errorf("image_path must stay inside the run directory")
		}
		rel = r
	} else {
		rel = filepath.Join(runName, src)
	}
	if !filepath.IsLocal(rel) || (rel != runName && !strings.HasPrefix(rel, runName+string(filepath.Separator))) {
		return "", fmt.Errorf("image_path must stay inside the run directory")
	}
	return rel, nil
}

// askOperatorRejectSymlinks refuses a symlink in any component of rel below the
// task root. os.Root follows links that stay inside the root, so a link from the
// run directory to a sibling would otherwise be read.
func askOperatorRejectSymlinks(root *os.Root, rel string) error {
	parts := strings.Split(rel, string(filepath.Separator))
	prefix := parts[0]
	for i, part := range parts {
		if i > 0 {
			prefix = filepath.Join(prefix, part)
		}
		info, err := root.Lstat(prefix)
		if err != nil {
			return fmt.Errorf("image not readable")
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("image_path must stay inside the run directory")
		}
		if i < len(parts)-1 && !info.IsDir() {
			return fmt.Errorf("image not readable")
		}
	}
	return nil
}

// openAskOperatorImage opens rel under the task root and requires the opened file
// to be the regular file lst describes. The root refuses a path outside the task
// and a symlink that leaves it; Lstat does not follow the last component.
func openAskOperatorImage(root *os.Root, rel string, lst os.FileInfo) (*os.File, error) {
	if !lst.Mode().IsRegular() {
		return nil, fmt.Errorf("image_path must be a regular file")
	}
	f, err := root.Open(rel)
	if err != nil {
		return nil, fmt.Errorf("image not readable")
	}
	if st, err := f.Stat(); err != nil || !os.SameFile(lst, st) {
		f.Close()
		return nil, fmt.Errorf("image changed while it was read")
	}
	return f, nil
}

// askOperatorUploadsRoot returns tasks/<id>/uploads as a root anchored at the
// task directory. A symlink or anything else that is not a directory is refused:
// the copy would be written through it.
func askOperatorUploadsRoot(taskRoot *os.Root) (*os.Root, error) {
	if err := taskRoot.Mkdir("uploads", 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, err
	}
	fi, err := taskRoot.Lstat("uploads")
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return nil, fmt.Errorf("the task uploads directory is not a directory")
	}
	uploads, err := taskRoot.OpenRoot("uploads")
	if err != nil {
		return nil, fmt.Errorf("the task uploads directory is not a directory")
	}
	return uploads, nil
}

// askOperatorStageTries bounds the names tried for one staged copy.
const askOperatorStageTries = 5

// askOperatorStageName returns the file name of a staged copy. It cannot be
// predicted, so it cannot be prepared in uploads/ ahead of the copy. A variable for
// the tests.
var askOperatorStageName = func(ext string) string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("ask-operator-%d-%x%s", time.Now().UnixNano(), b, ext)
}

// stageAskOperatorImage copies the referenced image into the task's uploads dir
// (tasks/<id>/uploads, where the transcript attachment card resolves) and returns
// the attachment descriptor. The image is read from the run directory of the agent
// that asks: tasks/<id>/i<intentID> for a worker, tasks/<id>/main without an intent.
// The copy is a new file, mode 0640: an existing name is never opened or replaced.
// Empty src returns no attachment.
func stageAskOperatorImage(dataDir string, taskID, intentID int64, src string) ([]chatAttachment, error) {
	src = strings.TrimSpace(src)
	if src == "" {
		return nil, nil
	}
	taskRel := filepath.Join("tasks", strconv.FormatInt(taskID, 10))
	runName := "main"
	if intentID > 0 {
		runName = "i" + strconv.FormatInt(intentID, 10)
	}
	// Every lookup is anchored at the task directory: a run directory or an
	// intermediate directory swapped for a symlink cannot leave the task.
	dataRoot, err := os.OpenRoot(dataDir)
	if err != nil {
		return nil, fmt.Errorf("image not readable")
	}
	defer dataRoot.Close()
	taskRoot, err := dataRoot.OpenRoot(taskRel)
	if err != nil {
		return nil, fmt.Errorf("image not readable")
	}
	defer taskRoot.Close()
	runInfo, err := taskRoot.Lstat(runName)
	if err != nil || runInfo.Mode()&os.ModeSymlink != 0 || !runInfo.IsDir() {
		return nil, fmt.Errorf("image_path must stay inside the run directory")
	}
	rel, err := askOperatorImageRel(filepath.Join(dataDir, taskRel), runName, src)
	if err != nil {
		return nil, err
	}
	if err := askOperatorRejectSymlinks(taskRoot, rel); err != nil {
		return nil, err
	}
	st, err := taskRoot.Lstat(rel)
	if err != nil || !st.Mode().IsRegular() {
		return nil, fmt.Errorf("image not readable")
	}
	if st.Size() > askOperatorMaxImage {
		return nil, fmt.Errorf("image too large (%s, max 10MB)", humanBytes(st.Size()))
	}
	in, err := openAskOperatorImage(taskRoot, rel, st)
	if err != nil {
		return nil, err
	}
	defer in.Close()
	uploads, err := askOperatorUploadsRoot(taskRoot)
	if err != nil {
		return nil, err
	}
	defer uploads.Close()
	ext := strings.ToLower(filepath.Ext(rel))
	var name string
	var out *os.File
	for try := 1; ; try++ {
		name = askOperatorStageName(ext)
		out, err = uploads.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640)
		if err == nil {
			break
		}
		if !errors.Is(err, fs.ErrExist) || try == askOperatorStageTries {
			return nil, err
		}
	}
	committed := false
	defer func() {
		if !committed {
			_ = out.Close()
			_ = uploads.Remove(name)
		}
	}()
	n, err := io.Copy(out, io.LimitReader(in, askOperatorMaxImage+1))
	if err != nil {
		return nil, err
	}
	if n > askOperatorMaxImage {
		return nil, fmt.Errorf("image too large (%s, max 10MB)", humanBytes(n))
	}
	if err := out.Close(); err != nil {
		return nil, err
	}
	committed = true
	return []chatAttachment{{Name: name, Path: "uploads/" + name, Size: n}}, nil
}
